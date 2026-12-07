#!/usr/bin/env python3
"""Run a fresh r2 Judge with a Mac-native trusted controller and one Docker learner."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "r2"))

from judge_run import (
    AppServer, CATALOG, CATALOG_SHA256, CODEX_VERSION, MODEL, RunError, dynamic_tool,
    digest, enumerated_tools, kill_group, server_settings, write_json,
)
from judge_resources import (
    AttemptDeadline, LearnerLimitExceeded, MEMORY_BYTES, SUBMISSION_OUTPUT_BYTES,
)
from .docker_backend import DockerShell, public_manifest
from portable.integrity import Blocked, subtree, verify
from portable.profiles import OFFICIAL, from_seal

NATIVE_CODEX_HASH = "5a636cfee64f3f39399a37ba9808fdeb737c6d90c5534dfa90deab7b8b9126c7"

DEFAULT_CODEX = Path(os.environ.get("PORTABLE_CODEX_BIN", shutil.which("codex") or "codex"))


class MacAppServer(AppServer):
    def __init__(self, executable, stage, journal, shell, receipt, *, fixture_url, auth):
        self.cwd = stage / "app"
        self.cwd.mkdir(mode=0o700)
        home = stage / "codex-home"
        home.mkdir(mode=0o700)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "CODEX_HOME": str(home)}
        settings = server_settings(fixture_url)
        settings.update(model_catalog_json=str(CATALOG), mcp_servers={})
        profile = [
            "(version 1)", "(allow default)", "(deny process-exec)",
            f"(allow process-exec (literal {json.dumps(str(executable))}))",
        ]
        if fixture_url is None:
            # Reference the existing local credential from a clean host-only Codex
            # home. Neither the source nor this directory is shared with Docker.
            (home / "auth.json").symlink_to(auth)
            profile.append("(deny file-write* " + " ".join(
                f"(literal {json.dumps(str(path))})" for path in (auth, home / "auth.json")
            ) + ")")
        else:
            url = urlsplit(fixture_url)
            if url.scheme != "http" or url.hostname != "127.0.0.1" or not url.port:
                raise RunError("Synthetic Responses endpoint must be IPv4 loopback")
            self.env["OPENAI_API_KEY"] = "engineering-fixture"
        self.profile = "\n".join(profile)
        command = ["/usr/bin/sandbox-exec", "-p", self.profile, str(executable),
                   "app-server", "--listen", "stdio://", "--strict-config"]
        for key, value in settings.items():
            # Empty inline TOML table avoids inheriting any MCP configuration.
            command += ["-c", f"{key}={json.dumps(value)}"]
        receipt["app_server_config_sha256"] = write_json(
            Path(journal.name).with_name("app-server-config.json"), settings,
        )
        super().__init__(command, journal, shell, receipt)

    def __enter__(self):
        self.process = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True,
            env=self.env, cwd=self.cwd,
        )
        try:
            os.set_blocking(self.process.stdout.fileno(), False)
            os.set_blocking(self.process.stdin.fileno(), False)
        except BaseException:
            self.__exit__()
            raise
        self.receipt["trusted_controller"] = {
            "pid": os.getpid(), "app_server_pid": self.process.pid,
            "execution": "Mac native, outside Docker learner", "app_server_transport": "stdio",
            "profile": "sandbox-exec denies launching other executables",
        }
        self.receipt["trusted_controller"]["profile_sha256"] = hashlib.sha256(
            (self.profile + "\n").encode()).hexdigest()
        return self

    def call(self, method, params, **options):
        if method == "thread/start":
            params = {**params, "cwd": str(self.cwd)}
        return super().call(method, params, **options)


def run(args, *, fixture_url=None, seconds=None, memory=MEMORY_BYTES,
        submission_limit=SUBMISSION_OUTPUT_BYTES, fixture_private_paths=(), fixture_host_targets=()):
    fixture = fixture_url is not None
    profile = from_seal(args.build)
    if not fixture and (profile != from_seal(args.seal) or args.build.get("source") != args.seal.get("source")):
        raise RunError("Build receipt differs from the sealed profile and source")
    if not fixture and profile.name == OFFICIAL:
        from portable.evidence_origin import CONTROLLER
        from portable.readiness import VerifiedEvidence, subject

        authorization = getattr(args, "public_authorization", None)
        if (not isinstance(authorization, VerifiedEvidence) or authorization.axis != "network_isolation"
                or authorization.status != "passed" or authorization.origin != CONTROLLER or authorization.subject != subject(args.seal, args.run_id)):
            raise Blocked("Formal public Judge requires same-run verified public-only egress")

    if seconds is None:
        seconds = profile.seconds
    if not fixture and args.effort != "high":
        raise RunError("Formal Judge requires explicit high reasoning effort")
    if not 1 <= seconds <= profile.seconds or (
        not fixture and (seconds, memory, submission_limit) != (
            profile.seconds, profile.memory_bytes, profile.submission_bytes)
    ):
        raise RunError("Formal attempts use fixed resource limits")
    public, instruction_file, codex, destination = (
        Path(getattr(args, key)).resolve(strict=(key != "destination"))
        for key in ("public_dir", "instruction", "codex_bin", "destination")
    )
    auth = None if fixture else Path(args.auth_file).resolve(strict=True)
    if destination.exists() or destination.is_relative_to(public) or not public.is_dir():
        raise RunError("Use a new destination outside the public input tree")
    if auth is not None and (not auth.is_file() or auth.is_relative_to(public) or auth == instruction_file):
        raise RunError("Invalid or overlapping local auth reference")
    if subprocess.check_output([str(codex), "--version"], text=True, timeout=8).strip() != CODEX_VERSION:
        raise RunError("Unsupported Codex release")
    if digest(codex) != NATIVE_CODEX_HASH or digest(CATALOG) != CATALOG_SHA256:
        raise RunError("Native app-server or catalog checksum differs from the pinned configuration")
    instruction = instruction_file.read_text(encoding="utf-8")
    instruction_hash = digest(instruction_file)
    if not instruction.strip():
        raise RunError("Instruction is empty")
    if not fixture:
        if instruction_hash != args.seal["hashes"]["instruction"]:
            raise RunError("Instruction differs from the trusted seal")
        verify(public, subtree(args.seal["task"], "environment/public"), cap=profile.public_bytes)
        if args.build["task_identity"] != args.seal["task_identity"]:
            raise RunError("Build receipt differs from the trusted seal")
    entries = public_manifest(public)
    if sum(item.get("size", 0) for item in entries) > profile.public_bytes:
        raise RunError("Public data exceed 2 GiB")
    destination.mkdir(mode=0o700, parents=True)
    receipt_dir = destination / "receipt"
    receipt_dir.mkdir(mode=0o700)
    spec = dynamic_tool(profile)
    receipt = {
        "profile": profile.receipt(), "source": args.build.get("source"),
        "trajectory_format": "codex-app-server-jsonrpc-jsonl",
        "task_identity": args.build["task_identity"],
        "run_id":getattr(args,"run_id",None),
        "image_id": args.build["image_id"],
        "run_kind": "no_model_engineering_fixture" if fixture else "judge", "run_status": "failed",
        "requested_model": MODEL, "requested_reasoning_effort": args.effort, "model": None,
        "reasoning_effort": None, "thread_id": None, "turn_id": None, "turn_status": None,
        "reported_usage": None, "codex_version": CODEX_VERSION, "codex_sha256": NATIVE_CODEX_HASH,
        "model_catalog_sha256": CATALOG_SHA256, "instruction_sha256": instruction_hash,
        "runner_sha256": digest(Path(__file__)),
        "r2_rpc_source_sha256": digest(HERE / "r2/judge_run.py"),
        "docker_backend_sha256": digest(HERE / "docker_backend.py"),
        "public_input_manifest_sha256": write_json(receipt_dir / "public-input-manifest.json", entries),
        "output_manifest_sha256": None, "submission_manifest_sha256": None,
        "submission_dir": str(destination / "submission"),
        "output_dir": str(destination / "submission/output"),
        "trajectory_path": str(receipt_dir / "trajectory.jsonl"),
        "tool_interface": {
            "declared_tools": enumerated_tools([spec]),
            "declared_tools_sha256": write_json(receipt_dir / "dynamic-tools.json", [spec]),
            "observed_tool_advertisements": [], "dynamic_calls": 0,
            "confirmed_no_native_environment": False,
        },
        "attempt_deadline": {"limit_seconds": seconds, "clock": "monotonic", "started_utc": None},
        "submission_limit_bytes": submission_limit,
    }
    shell = None
    attempt=None
    primary=None
    if getattr(args,"bootstrap_recheck",None) is not None:
        receipt["bootstrap_recheck"]=args.bootstrap_recheck
    try:
        with tempfile.TemporaryDirectory(dir=destination, prefix="trusted-") as tmp:
            stage = Path(tmp)
            snapshot = shutil.copytree(public, stage / "public", symlinks=True)
            if public_manifest(snapshot) != entries:
                raise RunError("Public data changed while staging the attempt")
            for item in [snapshot, *snapshot.rglob("*")]:
                item.chmod(item.stat().st_mode | (0o555 if item.is_dir() else 0o444))
            shell = DockerShell(stage, destination / "submission", snapshot, fixture=fixture,
                                memory=memory, submission_limit=submission_limit,
                                build=args.build,route_evidence=receipt_dir/"route-observations",
                                run_id=receipt["run_id"],delivery_run=None if fixture else destination.parent)
            with shell:
                missing = (*fixture_private_paths, *((str(auth),) if auth else ()))
                boundary = shell.audit(missing=missing, host_targets=fixture_host_targets)
                if profile.name == OFFICIAL:
                    if not boundary.get("public_transport"):
                        raise Blocked("Fresh learner has no verified live public-only isolation")
                    if not fixture:
                        receipt["public_preflight_fixture_sha256"] = authorization.digest
                receipt["boundary_evidence_sha256"] = write_json(receipt_dir / "boundary.json", boundary)
                with (receipt_dir / "trajectory.jsonl").open("x", encoding="utf-8") as journal:
                    from portable.stage_ledger import clock
                    attempt = AttemptDeadline(seconds)
                    timing = receipt["attempt_deadline"]
                    timing.update(started_utc=dt.datetime.now(dt.timezone.utc).isoformat(),started_clock=clock(),
                                  absolute_started_monotonic=attempt.started,absolute_deadline_monotonic=attempt.end)
                    with MacAppServer(codex, stage, journal, shell, receipt, fixture_url=fixture_url,
                                      auth=auth) as server:
                        final_text = server.start(instruction, attempt=attempt, fixture=fixture, effort=args.effort)
            total, submission, output = shell.freeze(attempt)
            if entries != public_manifest(public) or instruction_hash != digest(instruction_file):
                raise RunError("The frozen public content changed")
            attempt.remaining("final_artifact_validation")
            receipt["submission_output_bytes"] = total
            receipt["submission_manifest_sha256"] = write_json(
                receipt_dir / "submission-manifest.json", submission,
            )
            receipt["output_manifest_sha256"] = write_json(receipt_dir / "output-manifest.json", output)
            if final_text is not None:
                (receipt_dir / "final-message.txt").write_text(final_text + "\n")
            attempt.remaining("artifact_receipt_written")
            from portable.stage_ledger import clock, elapsed
            timing["execution_end_clock"]=clock()
            elapsed(timing["started_clock"],timing["execution_end_clock"])
            if timing["execution_end_clock"]["monotonic"]>=attempt.end:
                attempt.remaining("artifact_receipt_written")
            receipt["run_status"] = "completed"
    except LearnerLimitExceeded as error:
        primary=error
        receipt["run_status"] = "learner_resource_limit"
        receipt["learner_limit"] = {"reason": error.reason, **error.details}
        raise
    except BaseException as error:
        primary=error
        if isinstance(error, subprocess.CalledProcessError):
            # Never log a full process environment or API credentials.
            receipt["infrastructure_error"] = {"exit_code": error.returncode, "type": type(error).__name__}
        else:
            receipt["infrastructure_error"] = type(error).__name__
            if isinstance(error,Blocked):
                receipt["infrastructure_detail"]={"reason":str(error),"secondary_errors":list(getattr(error,"__notes__",()))}
        raise
    finally:
        if receipt["attempt_deadline"]["started_utc"]:
            timing["elapsed_seconds"] = time.monotonic() - attempt.started
            timing["ended_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
            timing["supervisor_end_clock"]=clock()
        try:
            if shell is not None:
                if "boundary_evidence_sha256" not in receipt:
                    write_json(receipt_dir / "boundary-incomplete.json", shell.boundary)
                if shell.public_boundary is not None:
                    receipt["route_history"]=shell.public_boundary.route_history.receipt()
                receipt["docker"] = {"id": shell.cid, "label": shell.token, "removed": shell.removed,
                                     "last_observed_state": shell.last_status, "cleanup": shell.cleanup}
                write_json(receipt_dir / "docker-commands.json", shell.commands)
                write_json(receipt_dir / "tool-executions.json", shell.calls)
            write_json(receipt_dir / "receipt.json", receipt)
        except BaseException as storage_error:
            if primary is None:
                raise
            primary.add_note(f"Judge evidence separately failed: {storage_error}")
    return receipt
