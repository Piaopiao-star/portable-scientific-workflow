"""Portable workflow command dispatcher."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from . import acceptance, live, reproduce, runtime, workflow
from .images import ROOT
from .integrity import Blocked, Invalid, write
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


def bootstrap_options(parser):
    parser.add_argument("--bootstrap-run",type=Path)
    parser.add_argument("--bootstrap-sha256")


def bootstrap_parameters(opts):
    if not opts.bootstrap_run or not opts.bootstrap_sha256:
        raise Blocked("Supply the bootstrap preflight root and independent SHA256")
    return opts.bootstrap_run.absolute(),opts.bootstrap_sha256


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
    bootstrap=commands.add_parser("preflight-bootstrap")
    config_runtime(bootstrap,inherited=True)
    config_run(bootstrap)
    bootstrap.add_argument("--profile",choices=PROFILES,default=OFFICIAL)
    bootstrap.add_argument("--dependency-run",type=Path)
    bootstrap.add_argument("--dependency-sha256")
    dependencies=commands.add_parser("preflight-dependencies")
    config_runtime(dependencies,inherited=True)
    config_run(dependencies)
    dependencies.add_argument("--profile",choices=PROFILES,default=OFFICIAL)
    for command in ("init", "status","target-preflight","science-controls","risk-review-export","risk-review-import","controls-export","controls-import", "role-export", "role-import", "orca-dispatch", "freeze-plan",
                    "freeze-task", "validate-official", "prepare-helper", "engineering-import-prepared", "oracle-output-ingest", "scientific-review-export", "scientific-review-import", "build", "accept", "public-export", "export-task", "fixture-public", "judge", "score", "revision", "archive"):
        op = commands.add_parser(command)
        config_run(op)
        if command in {"prepare-helper","target-preflight"}:
            bootstrap_options(op)
        if command in {"risk-review-export","risk-review-import"}:
            op.add_argument("--scope",choices=("plan","target"),default="plan")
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
            op.add_argument("--historical-modes",type=Path)
            op.add_argument("--historical-modes-sha256")
        if command in {"role-export", "role-import", "orca-dispatch"}:
            role_option(op)
        if command in {"scientific-review-import","risk-review-import","controls-import"}:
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
    if opts.command in {"role-attest","verify-archive","native-analysis-input","status"}:
        return workflow_operation(opts)
    return run_phase(opts.run,opts.command,opts.runtime_root,lambda:workflow_operation(opts))


def phase_directory(run, runtime_root):
    from .integrity import identity

    return runtime_root.resolve()/"command-ledger"/identity(str(run.absolute()))


def save_stage_originals(run,runtime_root):
    rows=phase_directory(run,runtime_root)
    if rows.is_dir():
        from .integrity import read
        import shutil

        for item in rows.glob("*.json"):
            entry=read(item)
            if entry.get("binding",{}).get("run")!=str(run.absolute()):
                raise Invalid("Run launcher ledger references another root")
            if entry["phase"]=="archive" and entry["status"]=="running":
                continue
            stored=run/"phase-ledger"/item.name
            stored.parent.mkdir(mode=0o700,exist_ok=True)
            shutil.copy2(item,stored)


def run_phase(run,stage,runtime_root,operation):
    from .stage_ledger import phase
    from .integrity import read
    from .official import source_identity

    root=phase_directory(run,runtime_root)
    state_file=run/"state.json"
    seal_file=run/"frozen/seal.json"
    known=read(state_file) if state_file.is_file() else read(seal_file) if seal_file.is_file() else {}
    context={"run":str(run.absolute()),"owner":known.get("id",run.name),"source":source_identity(),
             "profile":known.get("profile"),"task_identity":known.get("task_identity"),"revision":known.get("revision")}
    with phase(root,stage,binding=context) as ledger:
        primary=None
        try:
            result=operation()
        except BaseException as error:
            primary=error
            raise
        finally:
            if stage=="preflight-bootstrap":
                from .preflight import bootstrap_phase_reference

                try:
                    reference=bootstrap_phase_reference(run)
                    ledger["bootstrap_phase"]=reference
                    if reference is not None:
                        original=read(run/reference["path"])
                        ledger["evidence"]=original["evidence"]
                        ledger["cleanup"]=original["cleanup"]
                except BaseException as storage:
                    if primary is None:
                        raise
                    primary.add_note(f"Bootstrap phase reference separately failed: {storage}")
        ledger["result_status"]=result.get("status",result.get("state"))
        ledger["exit"]=result_exit(result)
        if ledger["exit"]:
            ledger["status"]=result["status"]
        if not ledger["exit"]:
            from .preflight import bind_command_product

            bind_command_product(run,stage,ledger)
        if "reward" in result:
            ledger["reward"],ledger["reward_valid"]=result["reward"],result.get("reward_valid")
        return result


def workflow_operation(opts):
    if opts.command == "native-analysis-input":
        from .native_trajectory import analysis_input

        return analysis_input(opts.trial_root, opts.result_sha256, opts.trajectory_sha256,
                              opts.agent, opts.model, opts.runtime_root, opts.output)
    from . import delivery, preflight
    if opts.command=="preflight-bootstrap":
        return preflight.bootstrap(opts.run.absolute(),opts.runtime_root.resolve(),PROFILES[opts.profile],
                                   dependency_root=opts.dependency_run,dependency_sha256=opts.dependency_sha256)
    if opts.command=="preflight-dependencies":
        return preflight.dependency_baseline(opts.run.absolute(),opts.runtime_root.resolve(),PROFILES[opts.profile])
    if opts.command == "verify-archive":
        return delivery.verify_archive(opts.archive_root, opts.expected_manifest_sha256)
    if opts.command == "export-task" and not (opts.run / "state.json").exists():
        return delivery.export_task(opts.run, opts.output)
    if opts.command == "archive" and opts.delivery_root is not None and not (opts.run / "state.json").exists():
        if opts.historical_modes or opts.historical_modes_sha256:
            if not opts.historical_modes or not opts.historical_modes_sha256:
                raise Invalid("Supply the historical mode manifest and its external SHA256")
            _,seal=workflow.check_seal(opts.run)
            delivery.attach_mode_authority(opts.run,seal,opts.historical_modes,opts.historical_modes_sha256,opts.run.name)
        save_stage_originals(opts.run,opts.runtime_root)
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
        if command == "target-preflight":
            from .profiles import from_seal
            task,seal,_=workflow.frozen(run,state)
            live.require_official(run,state,task,seal)
            source,expected=bootstrap_parameters(opts)
            return preflight.target(run,opts.runtime_root.resolve(),task,seal,state["id"],source,expected)
        if command == "science-controls":
            task,seal,_=workflow.frozen(run,state)
            return reproduce.science_controls(run,opts.runtime_root.resolve(),task,seal,state["id"])
        if command in {"controls-export","controls-import"}:
            from . import role_controls
            runtime_root=opts.runtime_root.resolve()
            return (role_controls.export_controls(run,state,runtime_root) if command=="controls-export"
                    else role_controls.import_controls(run,state,runtime_root,opts.artifacts,opts.rollout,opts.turn_id))
        if command in {"risk-review-export","risk-review-import"}:
            from . import risk_review
            return (risk_review.export_review(run,state,scope=opts.scope) if command=="risk-review-export"
                    else risk_review.import_review(run,state,opts.artifacts,opts.rollout,opts.turn_id,scope=opts.scope))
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
            from .profiles import from_seal
            from .evidence_origin import CONTROLLER,current
            options={}
            if current()==CONTROLLER:
                source,expected=bootstrap_parameters(opts)
                options["bootstrap_recheck"]=preflight.bootstrap_reference(
                    run,source,expected,opts.runtime_root.resolve(),from_seal(seal),phase="prepare-helper",
                    run_id=state["id"],task_identity=seal["task_identity"])
            result=prepare_helper(run,seal,state["id"],docker_ready(),**options)
            if options:
                state["bootstrap_preflight"]=options["bootstrap_recheck"]
                write(run/"state.json",state)
            return result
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
        if opts.historical_modes or opts.historical_modes_sha256:
            if not opts.historical_modes or not opts.historical_modes_sha256:
                raise Invalid("Supply the historical mode manifest and its external SHA256")
            _,seal,_=workflow.frozen(run,state)
            delivery.attach_mode_authority(run,seal,opts.historical_modes,opts.historical_modes_sha256,state["id"])
        if state["state"] in {"easy", "hard_approved"}:
            task, seal, _ = workflow.frozen(run, state)
            if not workflow.scientific_example_excluded(task, seal, run=run, state=state):
                workflow.archive(run, state)
        save_stage_originals(opts.run,opts.runtime_root)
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
        parser.add_argument("--phase", choices=("prepare","prepare-inputs","target-preflight","science-controls", "official", "helper", "build", "fixture", "public-boundary-fixture", "baselines", "frozen-output-ingest", "comparator", "comparator-ingest"), required=True)
        config_run(parser, "--run-root")
        config_runtime(parser)
        bootstrap_options(parser)
        parser.add_argument("--seed-file", type=Path, help="Local seed file for prepare only")
        opts = parser.parse_args(args)
        if opts.seed_file and opts.phase not in {"prepare","prepare-inputs"}:
            parser.error("--seed-file applies only to prepare")
        from .evidence_origin import CONTROLLER,current
        selectors={}
        if opts.phase=="target-preflight" or (opts.phase in {"prepare","prepare-inputs"} and current()==CONTROLLER):
            source,expected=bootstrap_parameters(opts)
            selectors={"bootstrap_run":source,"bootstrap_sha":expected}
        result_file = opts.run_root / "phase-status" / f"{opts.phase}.json"
        detached = not opts.run_root.exists()
        try:
            result=run_phase(opts.run_root,opts.phase,opts.runtime_root,lambda:reproduce.reproduce(
                opts.run_root.absolute(),opts.runtime_root.resolve(),opts.phase,opts.seed_file,opts.profile,**selectors))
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


def result_exit(output):
    status=output.get("status")
    if status=="blocked":
        return 3
    if status=="cancelled":
        return 130
    if status in {"user_author_draft","failed","policy_failed","evidence_incomplete","infrastructure_failed"}:
        code=output.get("operation_exit")
        return code if type(code) is int and 1<=code<=255 else 1
    return 0


def main():
    from .stage_ledger import failure

    os.umask(0o077)
    try:
        output = run_cli(sys.argv[1], sys.argv[2:])
    except (KeyboardInterrupt,OSError,KeyError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
        result=failure(error)
        print(json.dumps({**result,"error":str(error)},ensure_ascii=False),file=sys.stderr)
        return result["exit"]
    print(json.dumps(output, ensure_ascii=False, sort_keys=True))
    return result_exit(output)


if __name__ == "__main__":
    raise SystemExit(main())
