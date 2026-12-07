"""Gated live workflow and optional Orca role dispatch."""
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
from types import SimpleNamespace

from .acceptance import baselines, bytes_only, ingest
from .images import docker_ready, fresh_build, verified_build
from .integrity import Blocked, Invalid, OUTPUT_CAP, PUBLIC_CAP, identity, inventory, read, sha, subtree, verify, write
from .profiles import OFFICIAL, from_seal
from .runtime import component_codex
from .workflow import ROLES, classify, export_role, frozen, move, require, require_completed_judge


def orca_dispatch(run, state, args):
    if args.role == "Reviewer" and state["state"] != "hard_pending_review":
        raise Invalid("Reviewer dispatch requires a valid hard result")
    source = args.orca_cli or os.environ.get("ORCA_CLI_COMMAND") or "orca"
    cli = shlex.split(source) if not args.orca_cli else [source]
    if not cli or not shutil.which(cli[0]):
        raise Invalid("Orca CLI is unavailable; use role-export and role-import")
    packet = export_role(run, state, args.role)
    model, effort = ROLES[args.role]
    spec = (f"Run the {args.role} role from the role packet at {packet}. Read request.json and follow "
            "the repository's ROLE-PROTOCOL.md. Write the declared artifacts to a new directory, "
            "report its path to the coordinator and finish the scientific turn with the JSON from "
            "scripts/workflow role-attest. Keep all task files private.")
    call = [*cli, "orchestration", "worker-start", "--from", args.orca_from, "--spec", spec,
            "--worktree", "current", "--agent", "codex", "--model", model,
            "--effort", effort, "--json"]
    proc = subprocess.run(call, capture_output=True, text=True, timeout=120)
    if proc.returncode:
        raise Invalid(f"Orca worker-start exited {proc.returncode}; inspect the Orca session")
    result = json.loads(proc.stdout)
    write(run / f"orca-{args.role}-{packet.name}.json", result)
    launch = result.get("result", {}).get("worker", {}).get("startOptions", {}).get("launch", {})
    expected = {"model": model, "effort": effort}
    effective = {key: launch.get("effective", {}).get(key, "unknown") for key in expected}
    if any(value != "unknown" and value != expected[key] for key, value in effective.items()):
        raise Invalid(f"Orca launched a mismatched effective model or effort: {effective}")
    return {"status": "dispatched", "role": args.role, "request": str(packet / "request.json"),
            "requested": expected, "effective": effective, "actual_turn_context": "unknown"}


def build_accept_export(run, state, command, runtime):
    states = {"build": "task_frozen", "accept": "image_audited", "public-export": "accepted"}
    require(state, states[command])
    task, seal, proof = frozen(run, state)
    if command == "build":
        result = fresh_build(task, seal, run / "build")
        proof["build"] = inventory(run / "build")
        move(run, state, "image_audited", proof=proof)
    elif command == "accept":
        build = verified_build(task, seal, run / "build")
        result = baselines(run, runtime, run / "acceptance", engine_id=build["docker_engine_id"])
        proof["acceptance"] = inventory(run / "acceptance")
        move(run, state, "accepted", proof=proof)
    else:
        public = run / "public"
        public.mkdir(mode=0o700)
        shutil.copytree(task / "environment/public", public / "input-tree")
        shutil.copyfile(task / "instruction.md", public / "instruction.md")
        verify(public / "input-tree", subtree(seal["task"], "environment/public"), cap=PUBLIC_CAP)
        if sha(public / "instruction.md") != seal["hashes"]["instruction"]:
            raise Invalid("export instruction does not match trusted freeze")
        result = {"status": "passed", "task_identity": seal["task_identity"], "public_identity": seal["hashes"]["public"],
                  "instruction_sha256": seal["hashes"]["instruction"],
                  "profile": seal.get("profile"), "source": seal.get("source")}
        write(public / "export.json", result)
        proof["public"] = inventory(public)
        move(run, state, "public_exported", proof=proof)
    return result


def judge(run, state, runtime, auth_file):
    require(state, "public_exported")
    task, seal, proof = frozen(run, state)
    if from_seal(seal).name == OFFICIAL:
        raise Blocked("Formal public Judge requires verified public-only egress and private-network isolation")
    engine_id = docker_ready()
    build = verified_build(task, seal, run / "build")
    if engine_id != build["docker_engine_id"]:
        raise Invalid("Judge CLI context differs from the audited Docker engine")
    args = SimpleNamespace(public_dir=run / "public/input-tree", instruction=run / "public/instruction.md",
                           destination=run / "judge", codex_bin=component_codex(runtime),
                           auth_file=auth_file, build=build, seal=seal, effort="high")
    from .judge.local_judge import run as controller_run

    def interrupted(_signum, _frame):
        raise RuntimeError("Judge controller received SIGTERM")

    previous = signal.signal(signal.SIGTERM, interrupted)
    move(run, state, "judge_running")
    try:
        result = controller_run(args)
        proof["judge_output"] = inventory(run / "judge/submission/output", cap=OUTPUT_CAP)
        proof["judge_receipt"] = inventory(run / "judge/receipt")
        check_judge_output(run, result, proof["judge_output"])
        move(run, state, "judge_completed", proof=proof)
        return result
    except BaseException:
        move(run, state, "judge_invalid")
        raise
    finally:
        signal.signal(signal.SIGTERM, previous)


def check_judge_output(run, judge_receipt, entries):
    manifest = run / "judge/receipt/output-manifest.json"
    if judge_receipt.get("output_manifest_sha256") != sha(manifest):
        raise Invalid("Judge output receipt changed")
    judge_entries = read(manifest)
    receipts = [{"path": row["path"], "sha256": row["sha256"], "bytes": row["size"]}
                for row in judge_entries if row["type"] == "file"]
    if receipts != bytes_only(entries):
        raise Invalid("Judge submission does not match controller-generated manifest")


def scoring_input(run, state):
    task, seal, proof = frozen(run, state)
    if not {"public", "build", "judge_output", "judge_receipt"} <= proof.keys():
        raise Invalid("scoring requires the frozen public, build, Judge and output receipts")
    build = verified_build(task, seal, run / "build")
    attempt = read(run / "judge/receipt/receipt.json")
    require_completed_judge(attempt)
    if (attempt.get("task_identity") != seal["task_identity"] or attempt.get("image_id") != build["image_id"]
            or from_seal(attempt) != from_seal(seal) or attempt.get("source") != seal.get("source")):
        raise Invalid("Judge attempt belongs to a different task or image")
    check_judge_output(run, attempt, proof["judge_output"])
    subject = {"task_identity": seal["task_identity"], "seal_sha256": state["seal_sha256"],
               "output_identity": identity(proof["judge_output"]),
               "judge_receipt_sha256": sha(run / "judge/receipt/receipt.json"),
               "judge_output_manifest_sha256": attempt["output_manifest_sha256"],
               "public_identity": identity(proof["public"]), "build_identity": identity(proof["build"]),
               "judge_thread": attempt["thread_id"], "judge_turn": attempt["turn_id"],
               "profile": seal.get("profile"), "source": seal.get("source")}
    return attempt, build, proof, subject


def score(run, state, runtime):
    require(state, "judge_completed", "score_invalid")
    attempt, build, proof, subject = scoring_input(run, state)
    previous = state.get("score_attempt")
    if previous is not None:
        old = run / "score-attempts" / f"{previous['number']:04d}" / "attempt.json"
        if (sha(old) != previous.get("receipt_sha256") or read(old)["subject"] != subject
                or read(old)["status"] != "failed"):
            raise Invalid("previous score failure or its frozen input identity changed")
    number = previous["number"] + 1 if previous else 1
    base = run / "score-attempts" / f"{number:04d}"
    base.mkdir(mode=0o700, parents=True)
    receipt = base / "attempt.json"
    record = {"number": number, "subject": subject, "operation": "independent_judge_score",
              "status": "running"}
    write(receipt, record)
    move(run, state, "scoring", score_attempt={"number": number, "receipt_sha256": sha(receipt)})
    try:
        result = ingest(run, runtime, base / "harbor", run / "judge/submission/output",
                        kind="independent_judge_score", engine_id=build["docker_engine_id"])
        _, _, _, current = scoring_input(run, state)
        if (current != subject or result["output_identity"] != subject["output_identity"]
                or result["task_identity"] != subject["task_identity"]
                or result["docker_engine_id"] != build["docker_engine_id"]):
            raise Invalid("score is not bound to the original Judge output, task and engine")
        profile = from_seal(attempt)
        if profile.name == OFFICIAL and (result.get("reward") not in (0, 1) or from_seal(result) != profile
                                         or result.get("source") != attempt.get("source")):
            raise Invalid("official independent score requires the same profile and a binary reward")
        classification = classify(attempt, result)
        proof["score"] = inventory(base / "harbor")
        record.update(status="passed", official_score_sha256=sha(base / "harbor/receipt.json"))
        write(receipt, record)
    except BaseException as error:
        record.update(status="failed", error_type=type(error).__name__, reason=str(error))
        write(receipt, record)
        move(run, state, "score_invalid", score_attempt={"number": number, "receipt_sha256": sha(receipt)})
        raise
    move(run, state, "easy" if classification == "easy" else "hard_pending_review",
         proof=proof, reward=result["reward"], accepted_score_attempt=number,
         score_attempt={"number": number, "receipt_sha256": sha(receipt)})
    return {**result, "classification": classification, "score_attempt": number}
