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
                    "freeze-task", "build", "accept", "public-export", "judge", "score", "revision", "archive"):
        op = commands.add_parser(command)
        config_run(op)
        if command == "init":
            op.add_argument("--config", required=True, type=Path)
        if command in {"role-export", "role-import", "orca-dispatch"}:
            role_option(op)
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
    opts = parser.parse_args(args)
    if opts.command == "role-attest":
        return workflow.role_claim(opts.request, opts.artifacts)
    if opts.command == "init":
        opts.run.parent.mkdir(parents=True, exist_ok=True)
        workflow.init(opts.run, opts.config)
    with workflow.locked(opts.run) as (run, state):
        command = opts.command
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
        if command in {"build", "accept", "public-export"}:
            return live.build_accept_export(run, state, command, opts.runtime_root.resolve())
        if command == "judge":
            return live.judge(run, state, opts.runtime_root.resolve(), opts.auth_file)
        if command == "score":
            return live.score(run, state, opts.runtime_root.resolve())
        if command == "revision":
            return workflow.revise(run, state, opts.reason)
        return workflow.archive(run, state)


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
        parser.add_argument("--phase", choices=("prepare", "build", "fixture", "baselines", "frozen-output-ingest"), required=True)
        config_run(parser, "--run-root")
        config_runtime(parser)
        parser.add_argument("--seed-file", type=Path, help="Local seed file for prepare only")
        opts = parser.parse_args(args)
        if opts.seed_file and opts.phase != "prepare":
            parser.error("--seed-file applies only to prepare")
        result_file = opts.run_root / "phase-status" / f"{opts.phase}.json"
        detached = not opts.run_root.exists()
        try:
            result = reproduce.reproduce(opts.run_root.absolute(), opts.runtime_root.resolve(), opts.phase, opts.seed_file)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            if not detached or opts.run_root.is_dir():
                failure = result_file
                if failure.exists():
                    failure = failure.with_name(f"{opts.phase}-last-error.json")
                write(failure, {"status": "blocked" if isinstance(error, Blocked) else "failed",
                                "phase": opts.phase, "reason": str(error)})
            raise
        write(result_file, result)
        return result
    from . import release
    if entry == "check":
        config_runtime(parser)
        parser.add_argument("--suite", choices=("source", "release"), required=True)
        parser.add_argument("--evidence", required=True, type=Path)
        opts = parser.parse_args(args)
        return release.check(opts.suite, opts.evidence)
    config_runtime(parser)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--evidence-root", type=Path, help="directory with source and release check receipts")
    parser.add_argument("--repro-run-root", type=Path, help="directory supplying reproduction phase receipts")
    opts = parser.parse_args(args)
    return release.package(opts.version, opts.output, evidence_root=opts.evidence_root,
                           repro_run_root=opts.repro_run_root)


def main():
    os.umask(0o077)
    try:
        output = run_cli(sys.argv[1], sys.argv[2:])
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        status = "blocked" if isinstance(error, Blocked) else "failed"
        print(json.dumps({"status": status, "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 3 if status == "blocked" else 1
    print(json.dumps(output, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
