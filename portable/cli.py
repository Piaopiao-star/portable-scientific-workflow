"""Portable workflow command dispatcher."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from . import acceptance, live, reproduce, runtime, workflow
from .images import ROOT
from .integrity import Blocked, write
from .profiles import OFFICIAL, PROFILES


def base(command):
    parser = argparse.ArgumentParser(prog=f"./scripts/{command}")
    return parser


def config_run(parser, name="--run"):
    parser.add_argument(name, required=True, type=Path)


def config_runtime(parser, *, inherited=False):
    default = argparse.SUPPRESS if inherited else Path(os.environ.get("PORTABLE_RUNTIME_ROOT") or ROOT / ".runtime")
    parser.add_argument("--runtime-root", type=Path, default=default,
                        help="explicit runtime root (default: PORTABLE_RUNTIME_ROOT or project .runtime)")


def role_option(parser):
    parser.add_argument("--role", required=True, choices=workflow.ROLE_FILES)


def workflow_cli(args):
    parser = base("workflow")
    config_runtime(parser)
    commands = parser.add_subparsers(dest="command", required=True)
    attest = commands.add_parser("role-attest")
    config_runtime(attest, inherited=True)
    attest.add_argument("--request", required=True, type=Path)
    attest.add_argument("--artifacts", required=True, type=Path)
    for command in ("init", "status", "role-export", "role-import", "orca-dispatch", "freeze-plan",
                    "freeze-task", "validate-official", "prepare-helper", "engineering-import-prepared", "oracle-output-ingest", "scientific-review-export", "scientific-review-import", "build", "accept", "public-export", "export-task", "fixture-public", "judge", "score", "revision", "archive"):
        op = commands.add_parser(command)
        config_run(op)
        if command == "engineering-import-prepared":
            op.add_argument("--prepared-run", type=Path, required=True)
            op.add_argument("--prepare-receipt-sha256", required=True)
            op.add_argument("--prepared-seal-sha256", required=True)
        if command == "init":
            op.add_argument("--config", required=True, type=Path)
            op.add_argument("--profile", choices=PROFILES, default=OFFICIAL)
        if command == "export-task":
            op.add_argument("--output", required=True, type=Path)
        if command == "archive":
            op.add_argument("--delivery-root", type=Path)
        if command in {"role-export", "role-import", "orca-dispatch"}:
            role_option(op)
        if command == "scientific-review-import":
            op.add_argument("--artifacts", required=True, type=Path)
            op.add_argument("--rollout", required=True, type=Path)
            op.add_argument("--turn-id", required=True)
        if command == "role-import":
            for param in ("request", "artifacts", "rollout"):
                op.add_argument(f"--{param}", required=True, type=Path)
            op.add_argument("--turn-id", required=True)
            op.add_argument("--launch", type=Path, help="Optional raw Orca worker-show --json --full")
        if command == "orca-dispatch":
            op.add_argument("--orca-cli")
            op.add_argument("--orca-from", required=True)
        config_runtime(op, inherited=True)
        if command == "judge":
            op.add_argument("--auth-file", help="Existing local ChatGPT auth reference", type=Path, required=True)
        if command == "revision":
            op.add_argument("--reason", required=True)
    verify_archive = commands.add_parser("verify-archive")
    config_runtime(verify_archive, inherited=True)
    verify_archive.add_argument("--archive-root", required=True, type=Path)
    verify_archive.add_argument("--expected-manifest-sha256", required=True)
    native = commands.add_parser("native-analysis-input")
    config_runtime(native, inherited=True)
    native.add_argument("--trial-root", required=True, type=Path)
    native.add_argument("--result-sha256", required=True)
    native.add_argument("--trajectory-sha256", required=True)
    native.add_argument("--agent", required=True)
    native.add_argument("--model", required=True)
    native.add_argument("--output", required=True, type=Path)
    opts = parser.parse_args(args)
    if opts.command == "native-analysis-input":
        from .native_trajectory import analysis_input

        return analysis_input(opts.trial_root, opts.result_sha256, opts.trajectory_sha256,
                              opts.agent, opts.model, opts.runtime_root, opts.output)
    from . import delivery
    if opts.command == "verify-archive":
        return delivery.verify_archive(opts.archive_root, opts.expected_manifest_sha256)
    if opts.command == "export-task" and not (opts.run / "state.json").exists():
        return delivery.export_task(opts.run, opts.output)
    if opts.command == "archive" and opts.delivery_root is not None and not (opts.run / "state.json").exists():
        return delivery.deliver(opts.run, None, opts.delivery_root)
    if opts.command == "role-attest":
        return workflow.role_claim(opts.request, opts.artifacts)
    if opts.command == "engineering-import-prepared":
        return workflow.import_prepared_engineering(opts.run, opts.prepared_run,
                    expected_receipt=opts.prepare_receipt_sha256, expected_seal=opts.prepared_seal_sha256)
    if opts.command == "init":
        opts.run.parent.mkdir(parents=True, exist_ok=True)
        workflow.init(opts.run, opts.config, opts.profile)
    with workflow.locked(opts.run) as (run, state):
        command = opts.command
        if command in {"role-export", "role-import", "orca-dispatch", "freeze-plan", "freeze-task",
                       "scientific-review-export", "scientific-review-import", "judge", "score", "revision"}:
            workflow.require_role_backed(state)
        if command == "oracle-output-ingest":
            from .images import docker_ready, verified_build

            workflow.require(state, "public_exported")
            task, seal, _ = workflow.frozen(run, state)
            live.require_official(run, state, task, seal)
            engine = docker_ready()
            if verified_build(task, seal, run / "build")["docker_engine_id"] != engine:
                from .integrity import Invalid

                raise Invalid("Oracle output replay needs this run's audited engine")
            return reproduce.oracle_reingest(run, opts.runtime_root.resolve(), task, seal, engine, state["id"])
        if command in ("init", "status"):
            return state
        if command == "role-export":
            packet = workflow.export_role(run, state, opts.role)
            return {"status": "exported", "request": str(packet / "request.json")}
        if command == "role-import":
            return workflow.import_role(run, state, opts.role, opts.request.absolute(), opts.artifacts,
                                        opts.rollout, opts.turn_id, opts.launch)
        if command == "orca-dispatch":
            return live.orca_dispatch(run, state, opts)
        if command == "freeze-plan":
            return workflow.freeze_plan(run, state)
        if command == "freeze-task":
            return workflow.seal_task(run, state)
        if command == "validate-official":
            return live.validate_official(run, state, opts.runtime_root.resolve())
        if command in {"scientific-review-export", "scientific-review-import"}:
            from .scientific_review import export_review, import_review

            if command == "scientific-review-export":
                return export_review(run, state)
            return import_review(run, state, opts.artifacts, opts.rollout, opts.turn_id)
        if command == "prepare-helper":
            from .images import docker_ready
            from .judge.public_boundary import prepare_helper

            _, seal, _ = workflow.frozen(run, state)
            return prepare_helper(run, seal, state["id"], docker_ready())
        if command in {"build", "accept", "public-export"}:
            return live.build_accept_export(run, state, command, opts.runtime_root.resolve())
        if command == "export-task":
            return delivery.export_task(run, opts.output, state)
        if command == "fixture-public":
            return live.public_fixture(run, state)
        if command == "judge":
            return live.judge(run, state, opts.runtime_root.resolve(), opts.auth_file)
        if command == "score":
            return live.score(run, state, opts.runtime_root.resolve())
        if command == "revision":
            return workflow.revise(run, state, opts.reason)
        if opts.delivery_root is None:
            return workflow.archive(run, state)
        delivery.safe_target(opts.delivery_root, run)
        if state["state"] in {"easy", "hard_approved"}:
            task, seal, _ = workflow.frozen(run, state)
            if not workflow.scientific_example_excluded(task, seal, run=run, state=state):
                workflow.archive(run, state)
        return delivery.deliver(run, state, opts.delivery_root)


def run_cli(entry, args):
    if entry == "workflow":
        return workflow_cli(args)
    parser = base(entry)
    if entry == "bootstrap":
        parser.add_argument("--profile", required=True, choices=[item[0] for item in runtime.PROFILES.values()])
        config_runtime(parser)
        opts = parser.parse_args(args)
        return runtime.bootstrap(opts.profile, opts.runtime_root)
    if entry == "reproduce":
        parser.add_argument("--example", choices=("spatial-domain",), required=True)
        parser.add_argument("--profile", choices=PROFILES, default=OFFICIAL)
        parser.add_argument("--phase", choices=("prepare", "official", "helper", "build", "fixture", "public-boundary-fixture", "baselines", "frozen-output-ingest", "comparator", "comparator-ingest"), required=True)
        config_run(parser, "--run-root")
        config_runtime(parser)
        parser.add_argument("--seed-file", type=Path, help="Local seed file for prepare only")
        opts = parser.parse_args(args)
        if opts.seed_file and opts.phase != "prepare":
            parser.error("--seed-file applies only to prepare")
        result_file = opts.run_root / "phase-status" / f"{opts.phase}.json"
        detached = not opts.run_root.exists()
        try:
            result = reproduce.reproduce(opts.run_root.absolute(), opts.runtime_root.resolve(), opts.phase, opts.seed_file, opts.profile)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            if not detached or opts.run_root.is_dir():
                failure = result_file
                if failure.exists():
                    failure = failure.with_name(f"{opts.phase}-last-error.json")
                frozen_seal = opts.run_root / "frozen/seal.json"
                from .integrity import read
                seal = read(frozen_seal) if frozen_seal.is_file() else {}
                write(failure, {"status": "blocked" if isinstance(error, Blocked) else "failed",
                                "phase": opts.phase, "reason": str(error), "source": seal.get("source"),
                                "profile": seal.get("profile"), "task_identity": seal.get("task_identity")})
            raise
        write(result_file, result)
        return result
    from . import release
    if entry == "check":
        config_runtime(parser)
        parser.add_argument("--suite", choices=("source", "release", "official"), required=True)
        parser.add_argument("--evidence", required=True, type=Path)
        parser.add_argument("--task-root", type=Path)
        parser.add_argument("--official-root", type=Path)
        opts = parser.parse_args(args)
        if opts.suite == "official":
            from .official import check_official
            if not opts.task_root or not opts.official_root:
                parser.error("official checks require --task-root and --official-root")
            return check_official(opts.task_root, opts.official_root, opts.evidence, opts.runtime_root.resolve())
        if opts.task_root or opts.official_root:
            parser.error("task roots apply only to the official suite")
        return release.check(opts.suite, opts.evidence)
    config_runtime(parser)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--evidence-root", type=Path, help="directory with source and release check receipts")
    parser.add_argument("--repro-run-root", type=Path, help="directory supplying reproduction phase receipts")
    parser.add_argument("--official-receipt-sha256", help="Independent digest of official/RESULT.json for this frozen reproduction run")
    parser.add_argument("--delivery-archive-root", type=Path, help="Optional private archive used only to derive status")
    parser.add_argument("--delivery-manifest-sha256", help="Independent external SHA256 for the optional archive")
    opts = parser.parse_args(args)
    return release.package(opts.version, opts.output, evidence_root=opts.evidence_root,
                           repro_run_root=opts.repro_run_root, official_receipt_sha256=opts.official_receipt_sha256,
                           delivery_archive_root=opts.delivery_archive_root,
                           delivery_manifest_sha256=opts.delivery_manifest_sha256)


def main():
    os.umask(0o077)
    try:
        output = run_cli(sys.argv[1], sys.argv[2:])
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        status = "blocked" if isinstance(error, Blocked) else "failed"
        print(json.dumps({"status": status, "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 3 if status == "blocked" else 1
    print(json.dumps(output, ensure_ascii=False, sort_keys=True))
    return 1 if output.get("status") == "user_author_draft" else 0


if __name__ == "__main__":
    raise SystemExit(main())
