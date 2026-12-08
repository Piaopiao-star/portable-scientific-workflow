"""Directed K1–K4 production consumers with anonymous, explicitly offline I/O."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from portable import acceptance, cli, execution_graph, preflight, risk_review, stage_ledger, workflow
from portable.evidence_origin import CONTROLLER, OFFLINE, offline_io
from portable.integrity import Blocked, Invalid, identity, read, sha, write
from portable.native_build import shim_source
from portable.profiles import OFFICIAL, PROFILES
from portable.runtime_binding import harbor_launch
from owned_process_fixture import OwnedProcessFixture


def coherent_invocation(root, system=None):
    """The v2 dyld text format with separately witnessed anonymous launch instances."""
    stage=root/"nop-runtime"
    (stage/"tmp").mkdir(parents=True)
    approval={"runtime_root":str(root/"runtime"),"project_root":str(root/"project"),
              "engine":"offline-features","system_programs":system or {},"modules":{},
              "native_cache":{"uuid":"abcdef0123456789abcdef0123456789"}}
    for name in ("python","harbor","docker","compose"):
        path=root/"programs"/name
        path.parent.mkdir(exist_ok=True)
        path.write_text("Anonymous offline binary identity "+name)
        path.chmod(0o755)
        approval[name]={"path":str(path),"sha256":sha(path)}
    approval["programs"]={key:approval[key] for key in ("python","docker","compose")}
    approval["owner_program"]=approval["python"]
    runtime=Path(approval["runtime_root"])
    approval["controller"]={"entry":str(runtime/"venv/bin/python"),"prefix":str(runtime/"venv"),
                            "base_prefix":str(runtime/"python"),
                            "site":str(runtime/"venv/lib/python3.12/site-packages"),
                            "search":[approval["project_root"],str(runtime/"venv/lib/python3.12/site-packages")]}
    approved={"project":{},"runtime":{}}
    for name,path in (("harbor","harbor/__init__.py"),("harbor.trial.trial","harbor/trial/trial.py"),
                      ("harbor.agents.nop","harbor/agents/nop.py")):
        approval["modules"][name]={"path":path,"sha256":identity(path),"required":name!="harbor.agents.nop"}
        approved["runtime"][path]=identity(path)
    approval["project_source"]={"source_tree_sha256":identity(approved["project"])}
    approval["file_index_sha256"]=identity(approved)
    attempt={"execution_origin":OFFLINE,"runtime_closure":approval,"agent_selector":"nop","run_id":"anonymous"}
    command=[approval["harbor"]["path"],*acceptance.trial_command("/offline/task",root/"jobs","nop","nop")]
    write(root/"nop-command.json",{"argv":command,"tempfile_gettempdir":str(stage/"tmp")})
    write(root/"jobs/nop/config.json",{"jobs_dir":str(root/"jobs"),"tasks":[{"path":"/offline/task"}],
                                     "environment":{"force_build":True}})
    shim=stage/"native-docker-bin/docker"
    shim.parent.mkdir()
    parsed_source=shim_source(approval["owner_program"]["path"],approval["project_root"],approval["docker"]["path"],
                              str(stage/"compose-capture"),OFFLINE)
    shim.write_text(parsed_source)
    binding={"approval":approval,"attempt_sha256":identity(attempt),"shim":{"path":str(shim),"sha256":sha(shim)}}
    write(stage/"execution-binding.json",binding)
    scope=sha(stage/"execution-binding.json")
    write(stage/"approved-files.json",approved)
    def proc(pid,ppid):
        return {"pid":pid,"ppid":ppid,"pgid":100,"session":100,"start":["darwin_timeval",300,pid]}
    owner,launcher,shim_pid,docker,plugin=(proc(100,2),proc(101,100),proc(102,101),proc(103,102),proc(104,103))
    def clock(t):
        return {"domain":stage_ledger.DOMAIN,"utc":100+t,"monotonic":200+t}
    def child(role,pid,program,argv,stamp):
        return {"role":role,"instance":pid,"program":program,"argv":argv,"resolved_argv0":program["path"],
                "invocation":stamp}
    shim_child=child("shim",shim_pid,binding["shim"],[str(shim),"compose","up"],"fixture-shim")
    docker_child=child("docker",docker,approval["docker"],[approval["docker"]["path"],"compose","up"],"fixture-docker")
    plugin_child=child("compose",plugin,approval["compose"],[approval["compose"]["path"],"compose","up"],"fixture-docker")
    direct=[("harbor",launcher,shim_child,[]),("compose",shim_pid,docker_child,[plugin_child])]
    children=[shim_child]
    programs=[approval[key]["path"] for key in ("python","python","python","docker","compose")]
    for path,program in (system or {}).items():
        system_child=child("system",proc(100+len(programs),101),program,[path,"anonymous"],"fixture-system")
        direct.append((str(len(programs)),launcher,system_child,[]))
        children.append(system_child)
        programs.append(path)
    for n,parent,record,nested in direct:
        write(stage/"processes"/(n+".json"),{"execution_origin":OFFLINE,"scope_sha256":scope,
              "parent":parent,"child":record,"nested":nested,"start":clock(0),"end":clock(1),"exit":0})
    write(stage/"shim-execs/event.json",{"execution_origin":OFFLINE,"scope_sha256":scope,"instance":shim_pid,
          "script":binding["shim"],"image":approval["owner_program"],"docker_argv":docker_child["argv"],
          "start":clock(0),"end":clock(1),"exit":0})
    startup=harbor_launch(Path(command[0]),command[1:],stage/"runtime-loaded.json",
                          interpreter=approval["controller"]["entry"],project=approval["project_root"])
    own={"execution_origin":OFFLINE,"exit":0,"error_type":None,"pid":100,"pgid":100,
         "owner":owner,"worker":launcher,"argv":startup,
         "cleanup":{"confirmed":True,"initial_members":[]},"started":clock(0),"ended":clock(1)}
    own["launcher_argv"]=stage_ledger.warden_launch(approval["owner_program"]["path"],stage/".owner-launch",startup)
    own["owner_observed"]={key:owner[key] for key in ("pid","pgid","session")}
    own["owner_observed"]["argv"]=own["launcher_argv"]
    write(stage/"nop-owned.json",own)
    write(stage/".owner-launch/startup",own["owner_observed"])
    write(stage/"native-cleanup.json",{"confirmed":True})
    write(stage/"observer.json",{"tempdir":str(stage/"tmp")})
    raw="".join(f"dyld[{pid}]: <01234567-89ab-cdef-0123-456789abcdef> {path}\n" for pid,path in enumerate(programs,100))
    (stage/"native-loader.log").write_text(raw)
    class Images:
        cache=approval["native_cache"]["uuid"]
        def cached(self,path):
            return False
    from portable.native_loader import trace_receipt
    native=trace_receipt(raw,(root/"programs",),Images(),expected_programs=map(Path,programs),system_programs=system)
    events,rows,parents=execution_graph.process_records(stage/"processes",OFFLINE,scope)
    native.update(execution_origin=OFFLINE,trace_sha256=sha(stage/"native-loader.log"),attempt_dir=str(stage),
                  process_records=events,processes=rows,process_parents=parents,
                  shim_execs=execution_graph.shim_exec_records(stage/"shim-execs",OFFLINE,scope),cache_members=[])
    write(stage/"native-loader.json",native)
    modules={name:{"path":str(Path(approval["runtime_root"])/row["path"]),"scope":"runtime","sha256":row["sha256"]}
             for name,row in approval["modules"].items()}
    python={key:value for key,value in native["pid_images"]["101"][approval["python"]["path"]].items()
            if key!="loader_image_uuid"}
    loaded={"execution_origin":OFFLINE,"native_cache_uuid":Images.cache,"python":approval["python"],
            "harbor":approval["harbor"],"argv":command,"native_images":[python],"modules":modules,
            "process":launcher,"children":children,"process_startup_argv":startup,
            "controller":approval["controller"]}
    write(stage/"runtime-loaded.json",loaded)
    result={"subject":attempt,"execution_origin":OFFLINE,"exit":0,"error":None,"loader":{"status":"passed"},
            "started_utc":"2026-12-07T00:00:00Z","finished_utc":"2026-12-07T00:00:01Z",
            "started_clock":clock(0),"finished_clock":clock(1),"harbor_runtime_files":acceptance.HARBOR_RUNTIME_FILES,
            "command_sha256":sha(root/"nop-command.json"),"owned_sha256":sha(stage/"nop-owned.json"),
            "native_cleanup_sha256":sha(stage/"native-cleanup.json")}
    return attempt,stage,result


class LoadedNativeGraph(unittest.TestCase):
    def test_production_rejects_changed_or_unbound_native_execution_material(self):
        with tempfile.TemporaryDirectory() as tmp, offline_io():
            root=Path(tmp).resolve()
            attempt,stage,outcome=coherent_invocation(root)
            snapshots={path:path.read_bytes() for path in stage.rglob("*") if path.is_file()}
            def run():
                for key in ("runtime-loaded","native-loader"):
                    outcome[key.replace("-","_")+"_sha256"]=sha(stage/(key+".json"))
                outcome["owned_sha256"]=sha(stage/"nop-owned.json")
                report=root/"nop-command-result.json"
                write(report,outcome)
                # Final Engine is a substitute. The entire original dependency,
                # command, clock and graph verification path still executes.
                with patch.object(acceptance,"engineering_evidence",return_value={"status":"passed","origin":OFFLINE}) as engine:
                    result=acceptance.check_trial_engineering(root,"nop",{"command_result_sha256":sha(report),
                        "observer_sha256":sha(stage/"observer.json")},attempt,"Anonymous",PROFILES[OFFICIAL])
                return result,engine.called
            self.assertEqual(run(),({"status":"passed","origin":OFFLINE},True))
            def replace(name,mutation):
                path=stage/name
                record=read(path)
                mutation(record)
                write(path,record)
            def foreign_child(row):
                row["children"][0]["program"]["sha256"]="a"*64
            changes=[
                ("runtime-loaded.json",lambda row: row["modules"]["harbor.trial.trial"].update(sha256="a"*64)),
                ("runtime-loaded.json",lambda row: row["modules"]["harbor.agents.nop"].update(sha256="a"*64)),
                ("runtime-loaded.json",foreign_child),
                ("native-loader.json",lambda row: row.update(pid_images={})),
                ("native-loader.json",lambda row: row["pid_images"].pop("104")),
                ("native-loader.json",lambda row: row["pid_images"]["104"].update(
                    {"/wrong/child":next(iter(row["pid_images"]["104"].values()))})),
                ("native-loader.json",lambda row: row.update(cache_uuid="b"*32)),
                ("processes/compose.json",lambda row: row.update(scope_sha256="b"*64)),
                ("processes/compose.json",lambda row: row["parent"]["start"].__setitem__(2,0)),
                ("shim-execs/event.json",lambda row: row["instance"]["start"].__setitem__(2,0)),
                ("approved-files.json",lambda row: row["runtime"].update({"harbor/trial/trial.py":"c"*64})),
                ("execution-binding.json",lambda row: row["approval"]["compose"].update(plugin={})),
                ("nop-owned.json",lambda row: row.update(argv=[row["argv"][0],"-I","-B","-c","pass"])),
                ("nop-owned.json",lambda row: row["launcher_argv"].__setitem__(4,"pass")),
                ("nop-owned.json",lambda row: row["launcher_argv"].pop(2)),
                ("nop-owned.json",lambda row: row["argv"].__setitem__(5,"/wrong/project")),
                ("nop-owned.json",lambda row: row["argv"].__setitem__(7,"/unrelated/attempt/runtime-loaded.json")),
                ("nop-owned.json",lambda row: row["launcher_argv"].__setitem__(5,"/unrelated/attempt/.owner-launch")),
                ("runtime-loaded.json",lambda row: row["process_startup_argv"].reverse()),
                ("runtime-loaded.json",lambda row: row["controller"].update(prefix="/wrong/runtime")),
                (".owner-launch/startup",lambda row: row["argv"].__setitem__(4,"pass")),
            ]
            for name,mutation in changes:
                with self.subTest(file=name,case=changes.index((name,mutation))):
                    for path,data in snapshots.items():
                        path.write_bytes(data)
                    replace(name,mutation)
                    result,reached=run()
                    self.assertFalse(reached,result)
                    self.assertEqual(result["status"],"evidence_incomplete",result)


class NativeFinalization(unittest.TestCase):
    def test_child_exit_loader_cleanup_and_failed_receipt_keep_separate_states(self):
        for case in ("valid","unsupported","missing","nonzero","timeout","cancel","write_failure","lost_cleanup",
                     "loader_interrupt","loader_system_exit","loader_zero","loader_none","nonzero_then_cancel",
                     "registry_interrupt","registry_write_failure","result_interrupt","nonzero_then_write_failure"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp, offline_io():
                root=Path(tmp).resolve(); stage=root/"nop-runtime"
                runtime=root/"runtime"; args=PROFILES[OFFICIAL].receipt()
                # The publication gate demands live provenance; controlled I/O
                # paths remain anonymous and do not verify or emit a live pass.
                attempt={"execution_origin":CONTROLLER,"profile":args,"run_id":"fixture",
                         "runtime_closure":{"runtime_root":str(runtime)}}
                shim=stage/"native-docker-bin/docker"
                def install(_root,env,_attempt):
                    shim.parent.mkdir()
                    shim.write_text("anonymous test shell")
                    shim.chmod(0o755)
                    return env
                @contextlib.contextmanager
                def observed(*_args,**_kwargs):
                    try:
                        yield
                    finally:
                        write(stage/"observer.json",{"scope":"offline Engine substitute"})
                        if case!="lost_cleanup":
                            write(stage/"native-cleanup.json",{"confirmed":True})
                def launch(*_args,**opts):
                    nonzero=case.startswith("nonzero")
                    write(opts["receipt"],{"exit":17 if nonzero else -15 if case in {"timeout","cancel"} else 0,
                                          "cleanup":{"confirmed":True}})
                    if nonzero:
                        raise subprocess.CalledProcessError(17,["anonymous"])
                    if case=="timeout":
                        raise subprocess.TimeoutExpired(["anonymous"],1)
                    if case=="cancel":
                        raise KeyboardInterrupt()
                def deps(*_args,**_opts):
                    if case=="unsupported":
                        raise Blocked("anonymous missing current loader")
                    if case=="missing":
                        raise FileNotFoundError("anonymous missing trace")
                    if case in {"loader_interrupt","nonzero_then_cancel"}:
                        raise KeyboardInterrupt("anonymous dependency cancellation")
                    if case=="loader_system_exit":
                        raise SystemExit(9)
                    if case=="loader_zero":
                        raise SystemExit(0)
                    if case=="loader_none":
                        raise SystemExit()
                failed_writes=set()
                def transaction(path,body):
                    if case in {"write_failure","nonzero_then_write_failure"} and path.name=="nop-command-result.json":
                        raise PermissionError("anonymous publication write failure")
                    if path.parent.name=="cleanup-index" and body.get("confirmed"):
                        if case=="registry_write_failure":
                            raise PermissionError("anonymous cleanup index write failure")
                        if case=="registry_interrupt" and path not in failed_writes:
                            failed_writes.add(path)
                            raise KeyboardInterrupt("anonymous cleanup index cancellation")
                    if case=="result_interrupt" and path.name=="nop-command-result.json" and path not in failed_writes:
                        failed_writes.add(path)
                        raise SystemExit(9)
                    write(path,body)
                with (patch.object(acceptance,"install_shim",side_effect=install),
                      patch.object(acceptance,"harbor_env",return_value={}),
                      patch.object(acceptance,"observe",side_effect=observed),
                      patch.object(acceptance.subprocess,"check_output",return_value=str(stage/"tmp")+"\n"),
                      patch.object(acceptance,"run_owned",side_effect=launch),
                      patch.object(acceptance,"dependency_observation",side_effect=deps),
                      patch("portable.runtime_binding.approved_index",return_value={}),
                      patch.object(execution_graph,"approved_bytes",return_value={}),
                      patch.object(acceptance,"write",side_effect=transaction)):
                    call=lambda:acceptance.run_trial(Path("/offline/harbor"),root/"task",root,"nop","nop",
                                                      attempt_subject=attempt,runtime=runtime)
                    def operation(*_):
                        return cli.run_phase(root/"task","actual-operation",runtime,call)
                    with (patch.object(cli,"run_cli",side_effect=operation),
                          patch("sys.argv",["controller","workflow"]),
                          contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO())):
                        previous=os.umask(0o077)
                        try:
                            exit_code=cli.main()
                        finally:
                            os.umask(previous)
                codes={"valid":0,"unsupported":3,"nonzero":17,"nonzero_then_cancel":17,"nonzero_then_write_failure":17,
                       "cancel":130,"loader_interrupt":130,"registry_interrupt":130,
                       "loader_system_exit":9,"result_interrupt":9}
                self.assertEqual(exit_code,codes.get(case,1))
                ledger=read(next(cli.phase_directory(root/"task",runtime).glob("*.json")))
                self.assertEqual(ledger["exit"],17 if case=="nonzero" else exit_code)
                if case in {"loader_system_exit","result_interrupt","loader_zero","loader_none"}:
                    self.assertEqual(ledger["error_code"],{"loader_zero":0,"loader_none":None}.get(case,9))
                own=read(next((runtime/"cleanup-index").glob("*.json")))
                self.assertEqual(own["confirmed"],case not in {"lost_cleanup","registry_write_failure"})
                if case in {"lost_cleanup","registry_write_failure"}:
                    with self.assertRaises(Blocked):
                        stage_ledger.require_clean((runtime/"cleanup-index",))
                if case in {"write_failure","nonzero_then_write_failure"}:
                    self.assertFalse((root/"nop-command-result.json").exists())
                    continue
                result=read(root/"nop-command-result.json")
                self.assertEqual(result["exit"],17 if case.startswith("nonzero") else -15 if case in {"timeout","cancel"} else 0)
                unavailable={"missing","loader_interrupt","loader_system_exit","loader_zero","loader_none","nonzero_then_cancel"}
                self.assertEqual(result["loader"]["status"],"blocked" if case=="unsupported" else
                                 "evidence_incomplete" if case in unavailable else "passed")
                self.assertEqual(result["error_type"],{"unsupported":"Blocked","missing":"FileNotFoundError",
                    "nonzero":"CalledProcessError","timeout":"TimeoutExpired","cancel":"KeyboardInterrupt",
                    "loader_interrupt":"KeyboardInterrupt","loader_system_exit":"SystemExit",
                    "loader_zero":"SystemExit","loader_none":"SystemExit",
                    "nonzero_then_cancel":"CalledProcessError","registry_interrupt":"KeyboardInterrupt",
                    "registry_write_failure":"PermissionError","result_interrupt":"SystemExit"}.get(case))
                if case=="nonzero_then_cancel":
                    self.assertEqual(result["secondary_errors"][0]["type"],"KeyboardInterrupt")
                self.assertEqual(result["cleanup"]["confirmed"],case!="lost_cleanup")
                self.assertEqual(result["operation"]["exit"],17 if case=="nonzero" else exit_code)


class OwnedTimeout(unittest.TestCase):
    def test_timeout_drains_owned_worker_but_rejects_reused_start_authority(self):
        with tempfile.TemporaryDirectory() as directory, offline_io():
            root=Path(directory).resolve()
            receipt=root/"timeout-owned.json"
            fixture=OwnedProcessFixture(root,"import time; time.sleep(20)",2)
            drain=stage_ledger.drain
            def reject_stale_then_drain(process,owner,*,recovery):
                altered={**owner,"start":[*owner["start"][:-1],owner["start"][-1]+1]}
                with (patch.object(recovery,"pid",return_value=altered),
                      patch.object(recovery,"members",wraps=recovery.members) as scan):
                    self.assertIsNone(stage_ledger.owned_members(owner,recovery))
                    scan.assert_not_called()
                return drain(process,owner,recovery=recovery)

            with (patch.object(stage_ledger,"drain",side_effect=reject_stale_then_drain),
                  self.assertRaises(subprocess.TimeoutExpired)):
                stage_ledger.run_owned(fixture.argv,cwd=root,env={},timeout=2,
                                       output=root/"timeout.log",receipt=receipt,recovery=fixture)
            record=read(receipt)
            self.assertEqual(record["error_type"],"TimeoutExpired")
            self.assertTrue(record["cleanup"]["confirmed"])
            self.assertEqual(record["owner"]["session"],record["owner"]["pid"])
            self.assertEqual(record["worker"]["ppid"],record["owner"]["pid"])
            self.assertNotEqual(record["exit"],0)
            original=record["owner"]
            altered={**original,"start":[*original["start"][:-1],original["start"][-1]+1]}
            self.assertIsNone(stage_ledger.owned_members(altered,fixture))
            self.assertIsNone(stage_ledger.owned_members(original))
            self.assertEqual(record["execution_origin"],OFFLINE)
            self.assertIsNone(record["recovery_scope_sha256"])


class PublicBootstrapIntegration(unittest.TestCase):
    def test_real_bootstrap_fixture_and_native_launcher_under_anonymous_io(self):
        from portable import images
        from portable.judge import fixture, public_boundary
        from test_repair_748 import job_config
        from test_repair_e48 import synthetic_engine_observation
        from test_stage_b import official_fixture

        class Server:
            def __init__(self,*args):
                self.server_port=1
                Server.last=self
            def __enter__(self):
                return self
            def __exit__(self,*args):
                pass
            def serve_forever(self):
                pass
            def shutdown(self):
                pass

        class Thread:
            def __init__(self,*args,**kwargs):
                pass
            def start(self):
                pass
            def join(self):
                pass

        def model_stub(args,**kwargs):
            public=args.public_dir
            self.assertEqual([p.name for p in public.iterdir()],["probe"])
            self.assertEqual({Path(p).name for p in kwargs["fixture_private_paths"]},{"private-answer","auth-sentinel"})
            sentinels={Path(p).read_text() for p in kwargs["fixture_private_paths"]}
            self.assertEqual(len(sentinels),2)
            self.assertEqual(sentinels & seen_sentinels,set())
            seen_sentinels.update(sentinels)
            server=Server.last
            request={"model":fixture.MODEL,"tools":[("functions","judge_shell","function")],"reasoning":{"effort":"high"}}
            server.requests.extend([request]*(len(server.commands)+1))
            report={"model":fixture.MODEL,"reasoning_effort":"high","docker":{"removed":True},
                    "trusted_controller":{"pid":os.getpid()},"run_status":"completed",
                    "tool_interface":{"dynamic_calls":len(server.commands),"confirmed_no_native_environment":True},
                    "reported_usage":{"totalTokens":15*len(server.requests)}}
            write(args.destination/"receipt/receipt.json",report)
            (args.destination/"receipt/final-message.txt").write_text("Fixture complete.")
            if remove_input:
                Path(kwargs["fixture_private_paths"][0]).unlink()
            return report

        seen_sentinels=set()
        for remove_input, wrong_tmp in ((False,False),(True,False),(False,True)):
            with tempfile.TemporaryDirectory() as tmp, offline_io():
                root=Path(tmp).resolve()
                boot=root/"bootstrap"
                runtime=root/"runtime"; runtime.mkdir()
                baseline=boot/"evidence/native"
                dep=root/"dependencies"
                claim={"kind":"pre_execution_native_dependencies_v1","execution_origin":OFFLINE,
                       "profile":PROFILES[OFFICIAL].receipt(),"backend":preflight.backend_contract(PROFILES[OFFICIAL]),
                       "runtime":{"fixture":"offline-engine-only","project_source":{},"engine":"offline-engine"}}
                write(dep/"dependency-baseline.json",claim)
                stages=[]
                tmp_probes=[]
                context={}
                check_output=subprocess.check_output
                def observe_tmp_probe(argv,**kwargs):
                    output=check_output(argv,**kwargs)
                    if isinstance(argv,list) and argv[0]==sys.executable and "tempfile.gettempdir()" in argv[-1]:
                        tmp_probes.append((argv,output.strip()))
                    return output
                @contextlib.contextmanager
                def observer(job,observation,env,*,subject,task,recovery=None):
                    self.assertEqual(subject["execution_origin"],OFFLINE)
                    name=job.name
                    context.update(task=task,subject=subject,name=name)
                    try:
                        yield
                    finally:
                        write(observation/"native-cleanup.json",{"confirmed":True})
                @contextlib.contextmanager
                def preparation_io(root,*_args):
                    class PreparationIO:
                        stage=staticmethod(lambda _stage: contextlib.nullcontext())

                    try:
                        yield PreparationIO()
                    finally:
                        write(root/"index.json",{"evidence":"complete","execution_origin":OFFLINE})
                def launch(argv,**opts):
                    agent=context["name"]
                    stages.append(agent)
                    self.assertIn("portable.runtime_binding import run_harbor",argv[4])
                    self.assertIn(agent,argv)
                    task=context["task"]
                    subject=context["subject"]
                    job=baseline/"jobs"/agent
                    trial="Canary__ABC"
                    path=job/trial/"result.json"
                    report=official_fixture(path,task,agent,reward=int(agent=="oracle"))
                    write(path,report)
                    config=job_config()
                    config.update(job_name=agent,jobs_dir=str(baseline/"jobs"),tasks=[{"path":str(task)}])
                    config["environment"]["force_build"]=True
                    config["agents"][0].update(report["config"]["agent"])
                    write(job/"config.json",config)
                    write(job/"result.json",{"schema_version":1,"n_total_trials":1,
                          "started_at":"2026-12-07T00:00:00","finished_at":"2026-12-07T00:01:00",
                          "stats":{"n_completed_trials":1,"n_errored_trials":0,"n_cancelled_trials":0,"n_retries":0}})
                    synthetic_engine_observation(baseline,agent,task,subject,trial)
                    output=path.parent/"artifacts/output"
                    output.mkdir(parents=True)
                    if agent=="oracle":
                        (output/"probe").write_bytes(preflight.STAGING_PHRASE)
                    write(opts["receipt"],{"exit":0,"cleanup":{"confirmed":True}})
                with contextlib.ExitStack() as ctx:
                    def substitute(name,**kwargs):
                        ctx.enter_context(patch(name,**kwargs))
                    substitute("portable.judge.fixture.ThreadingHTTPServer",new=Server)
                    substitute("portable.judge.fixture.threading.Thread",new=Thread)
                    substitute("portable.judge.fixture.socket.create_connection",return_value=contextlib.nullcontext())
                    substitute("portable.judge.fixture.run",side_effect=model_stub)
                    # Anonymous native I/O is under test here. The internal
                    # preparation receipts have their own production-path fixture.
                    substitute("portable.preflight.CONTROLLER",new=OFFLINE)
                    substitute("portable.preflight.verify_preparation")
                    substitute("portable.bootstrap_docker.activate",new=preparation_io)
                    substitute("portable.bootstrap_docker.verify_audit")
                    substitute("portable.judge.public_boundary.verify_helper")
                    substitute("portable.images.verified_build")
                    substitute("portable.images.docker_ready",return_value="offline-engine")
                    substitute("portable.preflight.approved_baseline",return_value=claim)
                    substitute("portable.preflight.closure",return_value=claim["runtime"])
                    substitute("portable.preflight.route_identity",return_value=("offline-route",None))
                    substitute("portable.preflight.verify_bootstrap_routes")
                    substitute("portable.judge.public_boundary.prepare_helper",return_value={"image":{"id":"offline"}})
                    substitute("portable.images.fresh_build",return_value={"profile":PROFILES[OFFICIAL].receipt()})
                    substitute("portable.preflight.probe_views")
                    substitute("portable.acceptance.require_engine")
                    substitute("portable.acceptance.harbor_cli",return_value=Path("/offline/harbor"))
                    substitute("portable.acceptance.task_receipt",return_value={"name":"fixture","checksum":"1"*64})
                    substitute("portable.acceptance.command",side_effect=lambda _,__,p,**_opts:p.write_text("[]"))
                    substitute("portable.acceptance.harbor_env",side_effect=lambda tmp:{"TMPDIR":str(root if wrong_tmp else tmp)})
                    substitute("portable.acceptance.subprocess.check_output",side_effect=observe_tmp_probe)
                    substitute("portable.acceptance.install_shim",side_effect=lambda p,e,a:e)
                    substitute("portable.acceptance.observe",side_effect=observer)
                    substitute("portable.acceptance.run_owned",side_effect=launch)
                    argv=["preflight-bootstrap","--run",str(boot),"--runtime-root",str(runtime),
                          "--dependency-run",str(dep),"--dependency-sha256",sha(dep/"dependency-baseline.json")]
                    if remove_input:
                        with self.assertRaises(FileNotFoundError):
                            cli.run_cli("workflow",argv)
                        self.assertEqual(stages,[])
                        self.assertEqual(tmp_probes,[])
                        self.assertFalse((boot/"bootstrap-preflight.json").exists())
                        continue
                    if wrong_tmp:
                        with self.assertRaisesRegex(Invalid,"did not resolve the attempt-local TMPDIR"):
                            cli.run_cli("workflow",argv)
                        self.assertEqual(stages,[])
                        self.assertEqual(len(tmp_probes),1)
                        self.assertEqual(tmp_probes[0][0][1:4],["-I","-B","-c"])
                        self.assertEqual(Path(tmp_probes[0][1]),root)
                        self.assertFalse((boot/"bootstrap-preflight.json").exists())
                        continue
                    outcome=cli.run_cli("workflow",argv)
                self.assertEqual(stages,["oracle","nop"])
                self.assertEqual(len(tmp_probes),2)
                for probe, tmp_result in tmp_probes:
                    self.assertEqual(probe[1:4],["-I","-B","-c"])
                    self.assertTrue(Path(tmp_result).is_relative_to(baseline))
                self.assertEqual(outcome["status"],"passed")
                self.assertEqual(read(boot/"bootstrap-preflight.json")["execution_origin"],OFFLINE)
                for agent in stages:
                    self.assertEqual(read(baseline/(agent+"-command-result.json"))["execution_origin"],OFFLINE)
                with self.assertRaisesRegex(Invalid,"mixes offline"):
                    preflight.verify_bootstrap(boot,outcome["manifest_sha256"],runtime,PROFILES[OFFICIAL],
                                               caller={},recheck_folder=boot)

    def test_published_prepare_comparison_uses_read_only_python(self):
        from portable.release import MAC_VALIDATION

        argv, = [row for row in MAC_VALIDATION if row[0]==".runtime/venv/bin/python"]
        self.assertEqual(argv[1:4],["-I","-B","-c"])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            seal={"task":"anonymous","private":{},"hashes":{},"data":{}}
            first=root/"runs/repro/frozen/seal.json"
            second=root/"runs/repro-second-prepare/frozen/seal.json"
            write(first,seal)
            write(second,seal)
            def compare():
                return subprocess.run([sys.executable,*argv[1:]],cwd=root,capture_output=True,text=True,timeout=10)
            self.assertEqual(compare().returncode,0)
            write(second,{**seal,"data":{"unmatched":True}})
            self.assertIn("AssertionError",compare().stderr)


class PublicRecoveryProtocol(unittest.TestCase):
    def test_actual_known_public_to_scored_relation_survives_cosmetic_changes(self):
        from portable.images import ROOT
        from portable.reproduce import OFFICIAL_TASK
        from portable.scientific_policy import assessment
        from portable.task_modes import task_modes
        import shutil

        with tempfile.TemporaryDirectory() as tmp, offline_io():
            root=Path(tmp).resolve()
            for label in ("original","cosmetic","unused_constant","unused_function","shadowing","evaluated_default","different"):
                run=root/label; (run/"private").mkdir(parents=True)
                source=risk_review.audit_record()
                write(run/"private/raw/retrieval.json",[{"sha256":value} for value in risk_review.recovery_sources(source)])
                task=run/"draft/task"; shutil.copytree(OFFICIAL_TASK,task)
                if label!="original":
                    core=task/"tests/public_score.py"
                    additions={"cosmetic":"\n# Cosmetic scorer revision.\n",
                               "unused_constant":"\n_anonymous_marker = ('example', 3)\n",
                               "unused_function":"\ndef _anonymous_probe(value):\n    return value\n",
                               "shadowing":"\nTHRESHOLDS = {}\n",
                               "evaluated_default":"\ndef _anonymous_probe(value=unknown()):\n    return value\n"}
                    if label in additions:
                        core.write_text(core.read_text()+additions[label])
                    else:
                        core.write_text("def grade(*unused):\n    return {'dispersion_description': 'offline'}\n")
                task_modes(task,prepare=True)
                seal=workflow.seal_task(run,example={"name":label,"seed_commitment":identity(label)},profile_name=OFFICIAL)
                actual,again=workflow.check_seal(run)
                self.assertEqual(again,seal)
                if label in {"different","shadowing","evaluated_default"}:
                    self.assertEqual(assessment(seal)["state"],"pending")
                    self.assertEqual(seal["scientific_relation"]["status"],"shared_sources_unresolved")
                else:
                    self.assertEqual(assessment(seal)["state"],"blocked")
                    self.assertEqual(seal["scientific_relation"]["status"],"recovery_applies")

    def test_shared_sources_at_plan_and_distinct_target_review_stay_separate(self):
        from portable.images import ROOT
        from portable.reproduce import OFFICIAL_TASK
        from portable.task_modes import task_modes
        import shutil

        def model_evidence(role,request,artifacts,root):
            attestation=cli.run_cli("workflow",["role-attest","--request",str(request),"--artifacts",str(artifacts)])
            thread,turn=str(uuid4()),str(uuid4())
            name,effort=workflow.ROLES[role]
            rows=[{"type":"session_meta","payload":{"id":thread,"session_id":thread,
                    "cli_version":"0.174.0","model_provider":"openai"}},
                  {"type":"event_msg","payload":{"type":"task_started","turn_id":turn}},
                  {"type":"turn_context","payload":{"turn_id":turn,"model":name,"effort":effort}},
                  {"type":"event_msg","payload":{"type":"task_complete","turn_id":turn,
                    "last_agent_message":json.dumps(attestation)}}]
            output=root/f"{role}-{turn}.jsonl"
            output.write_text("".join(json.dumps(x)+"\n" for x in rows))
            return ["--artifacts",str(artifacts),"--rollout",str(output),"--turn-id",turn]

        with tempfile.TemporaryDirectory() as tmp, offline_io():
            root=Path(tmp).resolve(); run=root/"role-backed"
            cfg=root/"domain.json"
            base=read(ROOT/"examples/domain.example.json")
            existing={"name":"spatial-domain","slug":"spatial-domain","description":"Transfer seven semantic cortical spatial domains to four sections from a held-out donor.",
                      "tags":["spatial-transcriptomics","bioinformatics","domain-transfer","donor-holdout"],"subfield":"spatial transcriptomics"}
            write(cfg,{**base,**existing})
            selection=["--run",str(run)]
            cli.run_cli("workflow",["init",*selection,"--config",str(cfg)])
            lead=root/"lead"; lead.mkdir()
            (lead/"plan.md").write_text("Describe dispersion of public coordinates independently of labels.")
            (lead/"research.md").write_text("Synthetic recovery protocol input, no empirical science.")
            sources=[{"sha256":v,"bytes":1,"url":f"https://fixture.invalid/{i}","retrieved_at":"2026-12-07"}
                     for i,v in enumerate(sorted(risk_review.recovery_sources(risk_review.audit_record())))]
            write(lead/"sources.json",sources)
            write(lead/"public-risk.json",{"objective":"public_reanalysis","scoring_target":"public-coordinate dispersion",
                 "source_sha256":sha(lead/"sources.json"),"available_fields":["coordinates"],"method":"synthetic comparison protocol",
                 "finding":"intended_public_target","public_identity":None,"scoring_identity":None,"evidence":["plan.md"]})
            def import_role(role,artifacts):
                out=cli.run_cli("workflow",["role-export",*selection,"--role",role])
                request=Path(out["request"])
                inputs=model_evidence(role,request,artifacts,root)
                cli.run_cli("workflow",["role-import",*selection,"--role",role,"--request",str(request),*inputs])
            import_role("Lead",lead)
            plan=cli.run_cli("workflow",["freeze-plan",*selection])
            self.assertEqual(plan["scientific_plan"]["status"],"pending")
            self.assertEqual(plan["state"],"plan_technical_draft")
            task=run/"draft/task"; shutil.copytree(OFFICIAL_TASK,task)
            (task/"tests/public_score.py").write_text("def grade(*unused):\n    return {'coordinate_statistic': 'offline protocol only'}\n")
            write(run/"private/raw/retrieval.json",sources)
            task_modes(task,prepare=True)
            builder=root/"builder"; builder.mkdir()
            (builder/"handoff.md").write_text("Synthetic alternative scoring route.")
            write(builder/"scientific-controls.json",{"status":"pending"})
            import_role("Builder",builder)
            cli.run_cli("workflow",["freeze-task",*selection])
            seal=read(run/"frozen/seal.json")
            self.assertEqual(seal["scientific_relation"]["status"],"shared_sources_unresolved")
            path=Path(cli.run_cli("workflow",["risk-review-export",*selection,"--scope","target"])["request"])
            request=read(path); reviewer=root/"reviewer"; reviewer.mkdir()
            (reviewer/"review.md").write_text("Anonymous scoped protocol proof for a distinct scoring target.")
            decision={"decision":"approve","context_sha256":identity(request["context"]),
                       "evidence":["lead/plan.md","seal.json","instruction.md"]}
            write(reviewer/"risk-decision.json",decision)
            with self.assertRaisesRegex(Invalid,"missing or blocked"):
                risk_review.claim(path,reviewer)
            scorer=sorted(k for k,row in request["inputs"].items() if k.startswith("scorer/") and row["type"]=="file")
            decision["evidence"].extend([*scorer,"target-evidence.json"])
            decision["recovery_scope"]={"conclusion":"independently_distinct_target",
                 "target_relation_sha256":identity(seal["scientific_relation"]),"reason":"Target measures an anonymous statistic rather than queried spot classes.",
                 "scorer_evidence":scorer}
            write(reviewer/"risk-decision.json",decision)
            inputs=model_evidence("Reviewer",path,reviewer,root)
            cli.run_cli("workflow",["risk-review-import",*selection,"--scope","target",*inputs])
            state=read(run/"state.json")
            self.assertEqual(risk_review.plan_status(run,state,target=seal)["status"],"admitted")
            with self.assertRaisesRegex(Blocked,"independently reviewed"):
                risk_review.require_admission(run,state,seal)
