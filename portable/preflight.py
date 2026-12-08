"""Shared real no-model bootstrap and per-target execution gates."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import shutil
import secrets
from uuid import uuid4

from .evidence_origin import CONTROLLER, current, require_origin
from .integrity import HASH, Blocked, Invalid, identity, inventory, read, real_directory, sha, verify, write
from .profiles import OFFICIAL, PROFILES, backend_contract, from_seal, time_suffix
from .stage_ledger import clock, elapsed, phase, require_clean

BOOTSTRAP_AGE = 32400
TARGET_AGE = 32400
BOOTSTRAP_RUN_LIMIT=3600
TARGET_RUN_LIMIT=900
BOOTSTRAP_KIND="real_no_science_bootstrap_v3"
PREPARATION_KIND="fixed_canary_internal_preparation_v1"
TARGET_KIND="real_target_admission_v2"
_CANARY = ContextVar("controller_owned_preflight_canary", default=None)
_CANARY_MARKER = "portable-engineering-canary-v1"
STAGING_PHRASE = b"portable preflight marker\n"


@contextmanager
def _canary_capability(run, seal, runtime_approval=None, preparation=None):
    token = _CANARY.set((run, seal["task_identity"],runtime_approval,preparation))
    try:
        yield
    finally:
        _CANARY.reset(token)


def canary_allowed(run, seal):
    current_canary=_CANARY.get()
    return bool(current_canary and current_canary[:2]==(run.resolve(),seal["task_identity"]))


def canary_contents(profile):
    from .images import ROOT

    source = ROOT / "tasks/life-sciences/biology/spatial-domain"
    base = read(ROOT/"locks/upstream.json")["base_image"]
    dockerfile = f"FROM {base['repository']}:{base['tag']}@{base['index_digest']}\n"
    contents = {
        "environment/Dockerfile": dockerfile + ("RUN useradd -m -s /bin/bash solver && install -d -o solver -g solver /submission /submission/output\n"
                                  "COPY public/ /task/\nWORKDIR /submission\n"),
        "environment/requirements.txt": "# No additional packages in the portable public marker image.\n",
        "tests/Dockerfile": dockerfile + "RUN mkdir -p /logs/verifier /submission/output /tests\nWORKDIR /submission\n",
        "tests/test.sh": '#!/bin/sh\nset -eu\nmkdir -p /logs/verifier\nprintf "0\\n" >/logs/verifier/reward.txt\n'
                         'if test -r /submission/output/probe && grep -Fxq "portable preflight marker" /submission/output/probe; then '
                         'printf "1\\n" >/logs/verifier/reward.txt; fi\n',
        "solution/solve.sh": '#!/bin/sh\nset -eu\ncd /submission\ncp /solution/run.py run.py\npython3 -I run.py\n',
        "solution/run.py": 'from pathlib import Path\nPath("output").mkdir(exist_ok=True)\n'
                           'Path("output/probe").write_bytes(Path("/task/probe").read_bytes())\n',
        "instruction.md": "Copy the public engineering marker to /submission/output/probe.\n\n" + time_suffix(profile) + "\n",
        "environment/public/probe": STAGING_PHRASE.decode(),
        "README.md": "## Overview\n\nEngineering-only fixed canary.\n",
        "authoring/README.md": "This marker task checks only the workflow infrastructure.\n",
    }
    import re

    template=(source/"task.toml").read_text().replace("terminal-bench-science/spatial-domain","terminal-bench-science/portable-preflight")
    template=re.sub(r'^description = .*$', 'description = "Probe preflight artifact transfer and cleanup."',template,flags=re.M)
    template=template.replace("timeout_sec = 28800.0",f"timeout_sec = {float(profile.seconds)}",1)
    template=template.replace('network_mode = "public"',f'network_mode = "{profile.harbor_network}"',1)
    contents["task.toml"]=template
    if profile.name==OFFICIAL:
        from .official import HEAD_END
        contents["README.md"]=f"# Portable engineering canary\n{HEAD_END}\n"+contents["README.md"]
    return contents


def canary_task(root, profile):
    from .task_modes import task_modes
    from .workflow import seal_task

    (root/"private").mkdir(mode=0o700,parents=True)
    task=root/"draft/task"
    for name, data in canary_contents(profile).items():
        path=task/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(data)
    task_modes(task,prepare=True)
    seal=seal_task(root,example={"kind":_CANARY_MARKER},profile_name=profile.name)
    return root/"frozen/task", seal


def internal_preparation(run, seal):
    """Only the current fixed canary can request the internal mode carrier."""
    if canary_allowed(run,seal):
        return _CANARY.get()[3]
    return None


def require_active_preparation(run,seal,expected):
    record=internal_preparation(run,seal)
    if record is None or record[2]!=expected:
        raise Invalid("Internal preparation is not active for this fixed canary")
    return record


def fixed_canary(task, seal):
    import hashlib

    contents=canary_contents(from_seal(seal))
    files={name:entry["sha256"] for name,entry in seal["task"].items() if entry["type"]=="file"}
    if (seal["example"]!={"kind":_CANARY_MARKER} or seal["role_backed"] is not False or seal["private"]
            or files!={name:hashlib.sha256(data.encode()).hexdigest() for name,data in contents.items()}):
        raise Invalid("Internal preparation requires the same fixed engineering canary bytes")
    verify(task,seal["task"])


def preparation_binding(seal, run_id, runtime, dependency, route, routes, started):
    profile=from_seal(seal)
    return {"kind":PREPARATION_KIND,"execution_origin":current(),"purpose":"canary_mode_preparation_only",
            "source":seal["source"],"profile":profile.receipt(),"backend":backend_contract(profile),
            "engine":runtime["engine"],"run_id":run_id,"task_identity":seal["task_identity"],
            "dependency_baseline_sha256":dependency,"initial_observation":route,
            "routes":routes,"started":started}


def verify_preparation(root, task, seal, bootstrap, *, expected):
    from .judge.public_boundary import route_view,verify_route_observation
    from .network_controls import HOST_CLOCK,time_span

    ev=root/"evidence"
    path=ev/"internal-preparation.json"
    record=_fixed_record(ev,path.name,expected)
    profile=from_seal(seal)
    require_origin(bootstrap["execution_origin"],record)
    fixed_canary(task,seal)
    dependency=bootstrap["dependency_baseline_sha256"]
    runtime=bootstrap["runtime"]
    approval=_fixed_record(root,"dependency-baseline.json",dependency)
    require_origin(bootstrap["execution_origin"],approval)
    replay_approval(root,bootstrap)
    declared=record.get("dependency_baseline_sha256")
    if not isinstance(declared,str) or not HASH.fullmatch(declared) or declared!=dependency:
        raise Invalid("Internal preparation declares a different pre-execution approval digest")
    if (approval["runtime"]!=runtime or runtime["project_source"]!=seal["source"]
            or record["run_id"]!=bootstrap["run_id"] or record["engine"]!=runtime["engine"]
            or record["initial_observation"]!=bootstrap["route_observations"].get("initial")
            or record["routes"]!=bootstrap["routes"]
            or record["kind"]!=PREPARATION_KIND or record["purpose"]!="canary_mode_preparation_only"
            or record["source"]!=seal["source"] or record["task_identity"]!=seal["task_identity"]
            or record["seal_sha256"]!=sha(ev/"canary/frozen/seal.json")
            or record["profile"]!=profile.receipt() or record["backend"]!=backend_contract(profile)
            or elapsed(bootstrap["started"],record["started"])>=BOOTSTRAP_RUN_LIMIT):
        raise Invalid("Internal preparation does not bind this canary, Engine, run and pre-execution approval")
    if profile.name==OFFICIAL:
        scope=bootstrap_route_scope(profile,runtime,record["run_id"],"bootstrap-initial")
        snapshot=verify_route_observation(ev/"route-observations",record["initial_observation"],
                                          scope=scope,origin=bootstrap["execution_origin"])
        if (identity(route_view(snapshot))!=record["routes"]
                or not time_span(snapshot.samples[-1]["end"],{**record["started"],"domain":HOST_CLOCK},HOST_CLOCK)):
            raise Invalid("Internal preparation did not follow its validated initial route")
    elif record["initial_observation"] is not None or record["routes"] is not None:
        raise Invalid("Legacy internal preparation cannot claim public route evidence")
    return record


def closure(runtime, engine):
    from .runtime_binding import current_binding

    return current_binding(runtime,engine)


def dependency_record(root,runtime,engine,*,approved):
    result=closure(runtime,engine)
    if result!=approved:
        raise Blocked("Native dependencies differ from the externally approved bootstrap basis")
    write(root/"runtime-closure.json",result)
    return result


def route_identity(profile, *, evidence, scope):
    if profile.name!=OFFICIAL:
        return None,None
    from .judge.public_boundary import route_snapshot,route_view

    snapshot=route_snapshot(evidence,scope=scope)
    return identity(route_view(snapshot)),snapshot.observation


def bootstrap_route_scope(profile,runtime,run_id,stage,*,task_identity=None):
    from .judge.public_boundary import route_scope

    return route_scope(source=runtime["project_source"],profile=profile.receipt(),backend=backend_contract(profile),
                       run_id=run_id,stage=stage,engine=runtime["engine"],task_identity=task_identity)


def verify_bootstrap_routes(root,row,profile):
    from .judge.public_boundary import route_view,verify_route_observation
    from .network_controls import HOST_CLOCK,time_span

    proofs=row["route_observations"]
    if profile.name!=OFFICIAL:
        if proofs or row["routes"] is not None:
            raise Invalid("Legacy bootstrap has unexpected public route evidence")
        return
    if (set(proofs)!={"initial","final"}
            or proofs["initial"]["snapshot_id"]==proofs["final"]["snapshot_id"]):
        raise Invalid("Bootstrap lacks two distinct route observations")
    previous=None
    for name in ("initial","final"):
        scope=bootstrap_route_scope(profile,row["runtime"],row["run_id"],"bootstrap-"+name,
                                    task_identity=row["task_identity"] if name=="final" else None)
        snapshot=verify_route_observation(root/"evidence/route-observations",proofs[name],scope=scope,origin=row["execution_origin"])
        if (identity(route_view(snapshot))!=row["routes"]
                or previous is not None and not time_span(previous,snapshot.samples[0]["start"],HOST_CLOCK)):
            raise Invalid("Bootstrap route identity differs from sealed observations")
        previous=snapshot.samples[-1]["end"]


def _time_valid(start,end,max_age):
    now=clock()
    if elapsed(start,end)>=max_age or elapsed(end,now)>=max_age:
        raise Blocked("Execution preflight expired")
    return now


def _fixed_record(root, path, expected):
    if root is None:
        raise Blocked("Missing independently anchored bootstrap preflight path")
    root=real_directory(root)
    if not isinstance(expected,str) or not HASH.fullmatch(expected) or sha(root/path)!=expected:
        raise Blocked("Missing independent preflight trust anchor")
    return read(root/path)


def recheck_scope(profile,bootstrap,caller,anchor):
    return {**bootstrap_route_scope(profile,bootstrap["runtime"],caller["run_id"],"bootstrap-recheck",
                                    task_identity=caller["task_identity"]),
            "caller":caller,"bootstrap_sha256":anchor,"bootstrap_run_id":bootstrap["run_id"]}


def verify_bootstrap(root,expected,runtime,profile,*,caller,recheck_folder,engine=None):
    from .acceptance import verify_baselines_receipt
    from .images import docker_ready,verified_build
    from .judge.public_boundary import verify_helper
    from .workflow import check_seal

    row=_fixed_record(root,"bootstrap-preflight.json",expected)
    require_origin(CONTROLLER,row)
    replay_approval(root,row)
    if row["kind"]!=BOOTSTRAP_KIND or row["profile"]!=profile.receipt() or row["backend"]!=backend_contract(profile):
        raise Blocked("Bootstrap preflight used another production scope")
    _time_valid(row["started"],row["ended"],BOOTSTRAP_AGE)
    verify(root/"evidence",row["artifacts"])
    verify_bootstrap_routes(root,row,profile)
    task,seal=check_seal(root/"evidence/canary")
    facts=row["runtime"]
    engine=engine or docker_ready()
    if (seal.get("example")!={"kind":_CANARY_MARKER} or row["task_identity"]!=seal["task_identity"]
            or facts["project_source"]!=seal["source"] or facts!=closure(runtime,engine)):
        raise Blocked("Bootstrap inputs, runtime, Engine or supported routing changed")
    scope=recheck_scope(profile,row,caller,expected)
    routes,observation=route_identity(profile,evidence=recheck_folder/"route-observations",scope=scope)
    if row["routes"]!=routes:
        raise Blocked("Bootstrap supported routing changed")
    ev=root/"evidence"
    preparation=verify_bootstrap_preparation(root,row,task,seal)
    build=verified_build(task,seal,ev/"build",preparation=preparation)
    if profile.name==OFFICIAL:
        verify_helper(ev/"canary/public-helper.json",seal,row["run_id"],engine,live=True,preparation=preparation)
    verify_baselines_receipt(ev/"native",seal,row["run_id"],row["baseline_sha256"],engine_id=engine,task=task,
                             approved_runtime=facts)
    verify_loaded_materials(ev/"native", facts["system_programs"])
    verify_target_probes(ev/"boundary",ev/"modes",seal,build,row["run_id"],row["helper_image"],preparation=preparation)
    require_clean((ev,runtime/"cleanup-index"))
    return row,observation


def verify_target_probes(network,modes,seal,build,run_id,helper,*,preparation=None):
    from .judge.public_fixture import verify_public_fixture
    from .judge.mode_fixture import verify_modes

    profile=from_seal(seal)
    verify_modes(modes,seal,build,preparation=preparation)
    if profile.name==OFFICIAL:
        value=verify_public_fixture(network,seal,run_id,sha(network/"RESULT.json"),build,helper_image=helper)
        require_origin(CONTROLLER,{"execution_origin":value.origin})
    else:
        check=read(network/"RESULT.json")
        require_origin(CONTROLLER,check)
        if check["cleanup"].get("residual_ids")!=[]:
            raise Invalid("Legacy target preflight cleanup was not confirmed")
        if check["task_identity"]!=seal["task_identity"] or check["image_id"]!=build["image_id"]:
            raise Invalid("Legacy network probe used a different frozen image")


def probe_views(root,task,seal,build,run_id,helper):
    from contextlib import nullcontext
    from .bootstrap_docker import active
    from .judge.mode_fixture import root_stage
    from .judge.public_fixture import exercise

    audit=active(preparing=True)
    with audit.stage("modes") if audit else nullcontext():
        root_stage(task,root/"modes",build)
    if from_seal(seal).name==OFFICIAL:
        exercise(task/"environment/public",seal,build,run_id,root/"boundary")
    else:
        from tempfile import TemporaryDirectory
        from .judge.local_judge import DockerShell
        with TemporaryDirectory(dir=root) as tmp:
            stage=Path(tmp); public=shutil.copytree(task/"environment/public",stage/"public")
            for p in (public,*public.rglob("*")):
                p.chmod(0o755 if p.is_dir() else 0o644)
            shell=DockerShell(stage,stage/"submission",public,fixture=True,build=build)
            with shell:
                shell.audit()
        write(root/"boundary/RESULT.json",{"execution_origin":current(),"task_identity":seal["task_identity"],
              "image_id":build["image_id"],"cleanup":shell.cleanup})
    verify_target_probes(root/"boundary",root/"modes",seal,build,run_id,helper,
                         preparation=build.get("bootstrap_preparation"))


def dependency_baseline(root,runtime,profile):
    from .images import docker_ready
    from .runtime_binding import interpreter_context

    if current()!=CONTROLLER:
        raise Blocked("Only the real runtime can propose a dependency baseline")
    interpreter_context(runtime)
    root.parent.mkdir(parents=True,exist_ok=True)
    root.mkdir(mode=0o700)
    engine=docker_ready()
    require_clean((runtime/"cleanup-index",))
    record={"kind":"pre_execution_native_dependencies_v1","execution_origin":current(),
            "profile":profile.receipt(),"backend":backend_contract(profile),
            "runtime":closure(runtime,engine)}
    path=root/"dependency-baseline.json"
    write(path,record)
    return {"status":"recorded_for_independent_approval","manifest_sha256":sha(path)}


def approved_baseline(root,expected,runtime,profile,engine):
    from .runtime_binding import validate_system_catalog

    record=_fixed_record(root,"dependency-baseline.json",expected)
    require_origin(CONTROLLER,record)
    validate_system_catalog(record["runtime"].get("system_programs"))
    if record!={"kind":"pre_execution_native_dependencies_v1","execution_origin":CONTROLLER,
                "profile":profile.receipt(),"backend":backend_contract(profile),"runtime":closure(runtime,engine)}:
        raise Blocked("Independently approved native dependencies do not match this runtime")
    return record


def replay_approval(root,row):
    from .runtime_binding import validate_system_catalog

    approval=root/"dependency-baseline.json"
    if sha(approval)!=row["dependency_baseline_sha256"]:
        raise Invalid("Bootstrap does not bind the approved pre-execution dependency evidence")
    supplied=read(approval)
    require_origin(CONTROLLER,supplied)
    if supplied!={"kind":"pre_execution_native_dependencies_v1","execution_origin":CONTROLLER,
                  "profile":row["profile"],"backend":row["backend"],"runtime":row["runtime"]}:
        raise Invalid("Archived pre-execution approval does not match the actual bootstrap")
    validate_system_catalog(supplied["runtime"].get("system_programs"))


def bootstrap_phase_reference(root):
    paths=list((root/"phase-ledger").glob("bootstrap-preflight-*.json"))
    if not paths:
        return None
    path,=paths
    return {"path":path.relative_to(root).as_posix(),"sha256":sha(path)}


def verify_bootstrap_phase(root, bootstrap):
    reference=bootstrap_phase_reference(root)
    if reference is None or reference!=bootstrap.get("phase"):
        raise Invalid("Bootstrap phase and original command index are not bound")
    ledger=read(root/reference["path"])
    require_origin(bootstrap["execution_origin"],ledger)
    if (ledger["binding"]!={"run_id":bootstrap["run_id"],"profile":bootstrap["profile"]}
            or ledger["status"]!="completed" or ledger["exit"]!=0 or ledger["evidence"]!="complete"
            or ledger["docker_index_sha256"]!=bootstrap["docker_index_sha256"]
            or ledger["docker_evidence"]!="complete"):
        raise Invalid("Bootstrap phase differs from the completed operation")


def verify_bootstrap_preparation(root, bootstrap, task, seal):
    from .bootstrap_docker import verify_audit

    prepared=bootstrap.get("preparation_sha256")
    if not isinstance(prepared,str) or not HASH.fullmatch(prepared):
        raise Invalid("Completed bootstrap lacks its frozen internal preparation")
    verify_bootstrap_phase(root,bootstrap)
    verify_preparation(root,task,seal,bootstrap,expected=prepared)
    audit=verify_audit(root/"evidence/bootstrap-docker",bootstrap["docker_index_sha256"],bootstrap["runtime"],
                       prepared,bootstrap["run_id"],seal,origin=bootstrap["execution_origin"])
    if any(row["stage"]=="helper" for row in
           (read(root/"evidence/bootstrap-docker"/entry["directory"]/"start.json") for entry in audit["commands"])
           )!=(from_seal(seal).name==OFFICIAL):
        raise Invalid("Internal helper commands disagree with the actual bootstrap profile")
    return prepared


@contextmanager
def bootstrap_step(ledger, name):
    steps=ledger["steps"]
    steps[name]={"status":"running","started":clock()}
    try:
        yield
    except BaseException as error:
        from .stage_ledger import failure
        steps[name].update(failure(error),reason=str(error)[:500])
        raise
    else:
        steps[name]["status"]="completed"
    finally:
        steps[name]["ended"]=clock()


def bootstrap(root,runtime,profile,*,dependency_root=None,dependency_sha256=None):
    from .images import docker_ready,fresh_build,verified_build
    from .judge.public_boundary import prepare_helper,verify_helper
    from .acceptance import baselines
    from .bootstrap_docker import activate,verify_audit

    if current()!=CONTROLLER:
        raise Blocked("Only the real controller can produce infrastructure preflight")
    root.parent.mkdir(parents=True,exist_ok=True)
    root=real_directory(root.parent)/root.name
    root.mkdir(mode=0o700)
    started=clock()
    run_id=uuid4().hex
    with phase(root/"phase-ledger","bootstrap-preflight",binding={"run_id":run_id,"profile":profile.receipt()}) as ledger:
        names=("dependency","initial_route","fixed_canary","helper","build","mode_and_boundary",
               "stub","native","cleanup","terminal_route","publication")
        ledger["steps"]={name:{"status":"not_reached"} for name in names}
        with bootstrap_step(ledger,"dependency"):
            engine=docker_ready()
            require_clean((runtime/"cleanup-index",))
            approved=approved_baseline(dependency_root,dependency_sha256,runtime,profile,engine)
            facts=approved["runtime"]
            write(root/"dependency-baseline.json",approved)
            if sha(root/"dependency-baseline.json")!=dependency_sha256:
                raise Invalid("Approved dependency receipt changed while freezing the bootstrap")
        ev=root/"evidence"
        ev.mkdir(mode=0o700)
        route_evidence=ev/"route-observations"
        with bootstrap_step(ledger,"initial_route"):
            if profile.name==OFFICIAL:
                ledger["route_observations"]="evidence/route-observations"
            routes,first=route_identity(profile,evidence=route_evidence,
                                  scope=bootstrap_route_scope(profile,facts,run_id,"bootstrap-initial"))
        canary=(ev/"canary").resolve()
        with bootstrap_step(ledger,"fixed_canary"):
            task,seal=canary_task(canary,profile)
            fixed_canary(task,seal)
            record={"kind":BOOTSTRAP_KIND,"execution_origin":current(),"run_id":run_id,
                    "started":started,"profile":profile.receipt(),"backend":backend_contract(profile),
                    "runtime":facts,"dependency_baseline_sha256":dependency_sha256,"routes":routes,
                    "route_observations":{"initial":first} if first is not None else {},
                    "task_identity":seal["task_identity"]}
            prepare=ev/"internal-preparation.json"
            write(prepare,{**preparation_binding(seal,run_id,facts,dependency_sha256,first,routes,clock()),
                           "seal_sha256":sha(canary/"frozen/seal.json")})
            prepared=sha(prepare)
            verify_preparation(root,task,seal,record,expected=prepared)
        audit_root=ev/"bootstrap-docker"
        ledger["docker_records"]="evidence/bootstrap-docker"
        try:
            with _canary_capability(canary,seal,facts,(root,record,prepared)),activate(audit_root,run_id,facts,prepared,seal) as audit:
                helper=None
                if profile.name==OFFICIAL:
                    with bootstrap_step(ledger,"helper"),audit.stage("helper"):
                        helper=prepare_helper(canary,seal,run_id,engine,preparation=prepared)["image"]["id"]
                        verify_helper(canary/"public-helper.json",seal,run_id,engine,preparation=prepared)
                with bootstrap_step(ledger,"build"),audit.stage("build"):
                    build=fresh_build(task,seal,ev/"build",preparation=prepared)
                    verified_build(task,seal,ev/"build",preparation=prepared)
                with bootstrap_step(ledger,"mode_and_boundary"):
                    probe_views(ev,task,seal,build,run_id,helper)
                from .judge.fixture import full_attempt
                from .runtime import component_codex
                from .profiles import LEGACY

                with bootstrap_step(ledger,"stub"):
                    fixture_input=ev/"stub-input"
                    (fixture_input/"public").mkdir(parents=True)
                    (fixture_input/"public/probe").write_bytes(STAGING_PHRASE)
                    (fixture_input/"instruction").write_text("Read the marker using the supplied engineering shell.")
                    for name in ("private-answer","auth-sentinel"):
                        with (fixture_input/name).open("x") as sentinel:
                            sentinel.write(secrets.token_hex(32))
                    full_attempt(ev/"stub",fixture_input,["test -r /task/probe; printf marker >output/probe"],
                                 build={**build,"profile":PROFILES[LEGACY].receipt()},codex=component_codex(runtime))
                with bootstrap_step(ledger,"native"):
                    baselines(canary,runtime,ev/"native",engine_id=engine,run_id=run_id)
        except BaseException as original:
            ledger["evidence"]="incomplete"
            try:
                index=read(audit_root/"index.json")
                ledger["docker_index_sha256"]=sha(audit_root/"index.json")
                ledger["docker_evidence"]=index["evidence"]
                ledger["evidence_scope"]="reached_internal_docker_commands"
                ledger["evidence"]=index["evidence"]
            except (OSError,ValueError,KeyError) as storage:
                original.add_note(f"Internal Docker summary unavailable: {storage}")
            raise
        index_sha=sha(audit_root/"index.json")
        ledger.update(docker_index_sha256=index_sha,docker_evidence="complete")
        with bootstrap_step(ledger,"cleanup"):
            require_clean((ev,runtime/"cleanup-index"))
        with bootstrap_step(ledger,"terminal_route"):
            current_routes,last=route_identity(profile,evidence=route_evidence,
                       scope=bootstrap_route_scope(profile,facts,run_id,"bootstrap-final",task_identity=seal["task_identity"]))
            if routes!=current_routes or facts!=closure(runtime,engine):
                raise Blocked("Bootstrap dependencies changed during the canary")
        with bootstrap_step(ledger,"publication"):
            verify_audit(audit_root,index_sha,facts,prepared,run_id,seal,origin=current())
            record={**record,"ended":clock(),"helper_image":helper,"preparation_sha256":prepared,
                    "docker_index_sha256":index_sha,"baseline_sha256":sha(ev/"native/receipt.json"),
                    "artifacts":inventory(ev)}
            if last is not None:
                record["route_observations"]["final"]=last
            _time_valid(record["started"],record["ended"],BOOTSTRAP_RUN_LIMIT)
            verify_bootstrap_routes(root,record,profile)
            ledger.update(evidence="complete",docker_index_sha256=index_sha,docker_evidence="complete")
    record["phase"]=bootstrap_phase_reference(root)
    verify_bootstrap_phase(root,record)
    write(root/"bootstrap-preflight.json",record)
    return {"status":"passed","scope":"technical_canary_only","manifest_sha256":sha(root/"bootstrap-preflight.json"),
            "run_id":run_id}


def bootstrap_reference(run,root,expected,runtime,profile,*,phase,run_id=None,task_identity=None,engine=None):
    from .stage_ledger import phase as phase_ledger

    run=real_directory(run)
    if root is None:
        raise Blocked("Missing independently anchored bootstrap preflight path")
    root=real_directory(root)
    if run.is_relative_to(root) or root.is_relative_to(run):
        raise Invalid("Bootstrap reuse requires an independent caller directory")
    folder=run/"bootstrap-rechecks"
    folder.mkdir(mode=0o700,exist_ok=True)
    call_id=uuid4().hex
    folder=real_directory(folder)/call_id
    folder.mkdir(mode=0o700)
    caller={"kind":"run-phase" if run_id is not None else "preparation-call","id":call_id,
            "run_id":run_id,"phase":phase,"task_identity":task_identity}
    start=clock()
    write(folder/"caller.json",{"caller":caller,"bootstrap_sha256":expected,"bootstrap_root":str(root),
                                "started":start,"execution_origin":current()})
    with phase_ledger(folder/"phase-ledger","bootstrap-recheck",binding=caller):
        record,observation=verify_bootstrap(root,expected,runtime,profile,caller=caller,recheck_folder=folder,engine=engine)
        shutil.copy2(root/"bootstrap-preflight.json",folder/"bootstrap-preflight.json")
        if sha(folder/"bootstrap-preflight.json")!=expected:
            raise Invalid("Bootstrap trust anchor changed during reuse")
        receipt={"caller":caller,"bootstrap_sha256":expected,"bootstrap_root":str(root),"bootstrap_run_id":record["run_id"],
                 "observation":observation,"ended":clock(),"execution_origin":current()}
        write(folder/"RESULT.json",receipt)
        reference={"root":str(real_directory(root)),"sha256":expected,"run_id":record["run_id"],
                   "recheck":{"id":call_id,"sha256":sha(folder/"RESULT.json")}}
        verify_bootstrap_recheck(run,reference,profile,phase=phase,run_id=run_id,task_identity=task_identity,origin=current())
    return reference


def verify_bootstrap_recheck(run,reference,profile,*,phase,run_id,task_identity,origin):
    from .judge.public_boundary import route_view,verify_route_observation
    from .network_controls import HOST_CLOCK,time_span

    bound=reference.get("recheck") if isinstance(reference,dict) else None
    if (not isinstance(bound,dict) or set(bound)!={"id","sha256"}
            or set(reference)!={"root","sha256","run_id","recheck"}
            or not isinstance(reference["root"],str) or not Path(reference["root"]).is_absolute()
            or not all(isinstance(v,str) and HASH.fullmatch(v) for v in (reference["sha256"],bound["sha256"]))):
        raise Invalid("Missing new bootstrap reuse reference")
    call_id=bound["id"]
    if not isinstance(call_id,str) or len(call_id)!=32 or not all(c in "0123456789abcdef" for c in call_id):
        raise Invalid("Invalid bootstrap reuse call identity")
    folder=run/"bootstrap-rechecks"/call_id
    if not folder.exists() and not folder.is_symlink():
        raise Invalid("Missing fresh bootstrap observation directory")
    folder=real_directory(folder)
    result=folder/"RESULT.json"
    if sha(result)!=bound["sha256"] or sha(folder/"bootstrap-preflight.json")!=reference["sha256"]:
        raise Invalid("Bootstrap reuse receipt or approved basis changed")
    row,started,bootstrap=map(read,(result,folder/"caller.json",folder/"bootstrap-preflight.json"))
    require_origin(origin,row,started,bootstrap)
    caller={"kind":"run-phase" if run_id is not None else "preparation-call","id":call_id,
            "run_id":run_id,"phase":phase,"task_identity":task_identity}
    if (row["caller"]!=caller or started["caller"]!=caller
            or row["bootstrap_root"]!=reference["root"] or started["bootstrap_root"]!=reference["root"]
            or row["bootstrap_sha256"]!=reference["sha256"] or started["bootstrap_sha256"]!=reference["sha256"]
            or row["bootstrap_run_id"]!=reference["run_id"] or bootstrap["run_id"]!=reference["run_id"]
            or bootstrap["kind"]!=BOOTSTRAP_KIND or bootstrap["profile"]!=profile.receipt()
            or bootstrap["backend"]!=backend_contract(profile)
            or not 0<=elapsed(bootstrap["ended"],started["started"])<BOOTSTRAP_AGE
            or not 0<=elapsed(started["started"],row["ended"])<BOOTSTRAP_AGE):
        raise Invalid("Bootstrap reuse belongs to a different caller or trust anchor")
    if profile.name==OFFICIAL:
        scope=recheck_scope(profile,bootstrap,caller,reference["sha256"])
        if not row["observation"]:
            raise Invalid("Bootstrap reuse lacks its new route observation")
        snapshot=verify_route_observation(folder/"route-observations",row["observation"],scope=scope,origin=origin)
        start={**started["started"],"domain":HOST_CLOCK}
        end={**row["ended"],"domain":HOST_CLOCK}
        if (identity(route_view(snapshot))!=bootstrap["routes"]
                or not time_span(start,snapshot.samples[0]["start"],HOST_CLOCK)
                or not time_span(snapshot.samples[-1]["end"],end,HOST_CLOCK)):
            raise Invalid("Bootstrap reuse routes differ from the approved view")
    elif row["observation"] is not None:
        raise Invalid("Legacy bootstrap reuse has unexpected route evidence")
    return bootstrap


# The command ledger covers a missing stage product. The product covers a
# missing recheck even if no launch ledger was included by a direct caller.
COMMAND_PRODUCTS = {
    "prepare":"prepare.json", "prepare-inputs":"prepare.json",
    "prepare-helper":"public-helper.json", "helper":"public-helper.json",
    "build":"build/receipt.json", "target-preflight":"target-preflight/RESULT.json",
    "accept":"acceptance/receipt.json", "baselines":"acceptance/receipt.json",
    "oracle-output-ingest":"oracle-replay/receipt.json", "frozen-output-ingest":"oracle-replay/receipt.json",
    "comparator-ingest":"comparator-harbor/receipt.json", "science-controls":"science-controls.json",
    "judge":"judge/receipt/receipt.json", "controls-export":"role-controls/packet/request.json",
    "controls-import":"role-controls/receipt.json", "comparator":"comparator/admission.json",
    "fixture":"fixture.json", "public-boundary-fixture":"public-boundary-fixture/RESULT.json",
}


def verify_archived_rechecks(run,seal,run_id,*,origin):
    profile=from_seal(seal)
    strict=origin==CONTROLLER and profile.name==OFFICIAL
    base=run/"bootstrap-rechecks"
    imported=(run/"engineering-import.json").is_file()
    workflow=(run/"state.json").is_file()
    workflow_state=read(run/"state.json") if workflow else {}
    target_path=run/"target-preflight/RESULT.json"
    target=read(target_path) if target_path.is_file() else None
    historical={}
    used=set()

    def verify_product(name,stage,key,completed,*,preparation=False,after_target=False):
        path=run/name
        if not path.exists() and not path.is_symlink():
            return
        artifact=read(path)
        reference=artifact.get(key)
        if "bootstrap_preparation" in artifact:
            raise Invalid("Internal canary preparation cannot authorize this formal run phase")
        if reference is None and not (strict and completed(artifact)):
            return
        if not isinstance(reference,dict):
            raise Invalid(f"Missing or malformed fresh bootstrap reference: {name}")
        if "execution_origin" in artifact:
            require_origin(origin,artifact)
        expected_run,task=(None,None) if preparation else (run_id,seal["task_identity"])
        bootstrap=verify_bootstrap_recheck(run,reference,profile,phase=stage,run_id=expected_run,
                                          task_identity=task,origin=origin)
        engine=artifact.get("docker_engine_id",artifact.get("engine"))
        if engine is None and after_target and target is not None:
            engine=target["runtime"]["engine"]
        if (bootstrap["runtime"]["project_source"]!=seal["source"]
                or engine is not None and engine!=bootstrap["runtime"]["engine"]):
            raise Invalid("Archived bootstrap reuse has a different source or Engine")
        if after_target:
            if target is None or any(reference[k]!=target["bootstrap"][k] for k in ("root","sha256","run_id")):
                raise Invalid("Completed stage lacks this target's independent bootstrap basis")
            start=read(base/reference["recheck"]["id"]/"caller.json")["started"]
            if elapsed(target["ended"],start)>=TARGET_AGE:
                raise Invalid("Completed stage used an expired target preflight")
        call_id=reference["recheck"]["id"]
        if call_id in used:
            raise Invalid("One bootstrap recheck was reused for multiple stage products")
        used.add(call_id)
        historical[name]=reference

    def passed(row):
        return row.get("status")=="passed"

    if not imported:
        verify_product("prepare.json","prepare-inputs","bootstrap",passed,preparation=True)
    verify_product("public-helper.json","prepare-helper" if workflow else "helper","bootstrap_recheck",passed)
    verify_product("build/receipt.json","build","bootstrap_recheck",passed)
    verify_product("target-preflight/RESULT.json","target-preflight","bootstrap",lambda _:True)
    cases=(
        ("acceptance/receipt.json","baselines",passed),
        ("oracle-replay/receipt.json","oracle_output_reingest",passed),
        ("comparator-harbor/receipt.json","author_comparator_ingest",passed),
        ("judge/receipt/receipt.json","judge",lambda row:row.get("run_status")=="completed"),
        ("science-controls.json","science-controls",passed),
        ("role-controls/packet/request.json","controls-export",lambda _:True),
        ("role-controls/receipt.json","controls-import",lambda _:True),
        ("comparator/admission.json","comparator",lambda _:True),
        ("fixture.json","fixture",passed),
        ("public-boundary-fixture/RESULT.json","public-boundary-fixture",passed),
    )
    for name,stage,completed in cases:
        verify_product(name,stage,"bootstrap_recheck",completed,after_target=True)
    score_dir=run/"score-attempts"
    if score_dir.is_dir():
        for attempt in real_directory(score_dir).iterdir():
            path=real_directory(attempt)/"attempt.json"
            if path.is_file():
                score=read(path)
                name=(attempt/"harbor/receipt.json").relative_to(run).as_posix()
                if score.get("status")=="passed" and sha(run/name)!=score.get("official_score_sha256"):
                    raise Invalid("Completed score lacks its admitted ingest product")
                verify_product(name,"independent_judge_score","bootstrap_recheck",passed,after_target=True)
    product=run/"comparator/RESULT.json"
    if strict and product.is_file() and read(product).get("status")=="completed":
        binding=read(run/"comparator/admission.json")
        if binding.get("product_sha256")!=sha(product):
            raise Invalid("Completed comparator admission does not match its original result")
    if workflow and (helper:=historical.get("public-helper.json")) is not None:
        if workflow_state.get("bootstrap_preflight")!=helper:
            raise Invalid("Workflow helper and controller state disagree about fresh bootstrap")
    commands=run/"phase-ledger"
    if strict and commands.is_dir():
        for path in real_directory(commands).glob("*.json"):
            row=read(path)
            name=COMMAND_PRODUCTS.get(row.get("phase"))
            bound=row.get("binding",{})
            if (name is None or row.get("status")!="completed" or
                    bound.get("task_identity") not in (None,seal["task_identity"]) or
                    bound.get("revision")!=workflow_state.get("revision")):
                continue
            require_origin(origin,row)
            if (bound.get("source")!=seal["source"] or bound.get("owner") not in (run_id,None)
                    or imported and name=="prepare.json"):
                raise Invalid("Completed stage ledger belongs to another archive subject")
            if (name not in historical or row.get("admission_product_sha256")!=sha(run/name)
                    or row.get("admission_reference")!=historical[name]):
                raise Invalid(f"Completed stage ledger lacks its admitted product: {name}")
            directory=base/historical[name]["recheck"]["id"]
            elapsed(row["started"],read(directory/"caller.json")["started"])
            elapsed(read(directory/"RESULT.json")["ended"],row["ended"])
    if strict and "acceptance/receipt.json" not in historical:
        for path in (run/"acceptance/phase-ledger").glob("baselines-*.json"):
            row=read(path)
            require_origin(origin,row)
            if row["status"]=="completed":
                raise Invalid("Completed native baselines lack their admitted product")
    if not base.exists() and not base.is_symlink():
        return
    for folder in sorted(real_directory(base).iterdir()):
        real_directory(folder)
        started=read(folder/"caller.json")
        require_origin(origin,started)
        caller=started["caller"]
        if (caller["id"]!=folder.name or caller["run_id"] not in (None,run_id)
                or caller["task_identity"]!=(seal["task_identity"] if caller["run_id"] is not None else None)
                or caller["run_id"] is None and (caller["phase"]!="prepare-inputs" or imported)):
            raise Invalid("Archived bootstrap reuse belongs to another caller")
        terminal=folder/"RESULT.json"
        ledger,=real_directory(folder/"phase-ledger").glob("bootstrap-recheck-*.json")
        state=read(ledger)
        require_origin(origin,state)
        if state["binding"]!=caller:
            raise Invalid("Archived bootstrap reuse ledger has another caller")
        if state["status"]=="completed":
            row=read(terminal)
            reference={"root":started["bootstrap_root"],"sha256":started["bootstrap_sha256"],
                       "run_id":row["bootstrap_run_id"],"recheck":{"id":folder.name,"sha256":sha(terminal)}}
            if folder.name not in used:
                # A successful precondition followed by a later failure is
                # retained as an observation, but grants no stage readiness.
                bootstrap=verify_bootstrap_recheck(run,reference,profile,phase=caller["phase"],run_id=caller["run_id"],
                                                   task_identity=caller["task_identity"],origin=origin)
                if bootstrap["runtime"]["project_source"]!=seal["source"]:
                    raise Invalid("Archived bootstrap reuse has a different source")
        elif folder.name in used:
            raise Invalid("A completed stage cites a non-completed bootstrap recheck")


def bind_command_product(run,phase_name,ledger):
    """Record the finished phase's product in the existing launcher ledger."""
    name=COMMAND_PRODUCTS.get(phase_name)
    path=run/name if name else None
    if path is None or not path.is_file():
        return
    row=read(path)
    reference=row.get("bootstrap" if name in ("prepare.json","target-preflight/RESULT.json") else "bootstrap_recheck")
    if reference is not None:
        ledger.update(admission_product_sha256=sha(path),admission_reference=reference)


def target(run,runtime,task,seal,run_id,root,expected):
    from .images import docker_ready, verified_build
    from .judge.public_boundary import verify_helper

    start=clock()
    profile=from_seal(seal)
    if profile.name==OFFICIAL:
        if (run/"state.json").is_file():
            from .live import require_official
            require_official(run,read(run/"state.json"),task,seal)
        else:
            from .official import verify_official_receipt
            proof=run/"reproduction.json"
            if not proof.is_file():
                raise Blocked("Validate the frozen official task before target preflight")
            recorded=read(proof)
            from .readiness import subject
            if recorded["subject"]!=subject(seal,run_id) or "technical_structure" not in recorded["proofs"]:
                raise Blocked("Target preflight needs this instance's frozen official checks")
            verify_official_receipt(run/"official-validation/0001/checks",seal,task,run_id,
                                    recorded["proofs"]["technical_structure"])
    reference=bootstrap_reference(run,root,expected,runtime,profile,phase="target-preflight",
                                  run_id=run_id,task_identity=seal["task_identity"])
    build=verified_build(task,seal,run/"build")
    engine=docker_ready()
    if engine!=build["docker_engine_id"]:
        raise Blocked("Target preflight requires the same audited Engine")
    facts=closure(runtime,engine)
    helper=verify_helper(run/"public-helper.json",seal,run_id,engine,live=True)["image"]["id"] if profile.name==OFFICIAL else None
    folder=run/"target-preflight"
    folder.mkdir(mode=0o700)
    with phase(folder/"phase-ledger","target-preflight",binding={"run_id":run_id,"task_identity":seal["task_identity"]}):
        basis=folder/"bootstrap-basis"
        basis.mkdir(mode=0o700)
        shutil.copy2(root/"bootstrap-preflight.json",basis/"bootstrap-preflight.json")
        shutil.copy2(root/"dependency-baseline.json",basis/"dependency-baseline.json")
        shutil.copytree(root/"evidence",basis/"evidence")
        original=read(basis/"bootstrap-preflight.json")
        if original.get("phase"):
            relative=original["phase"]["path"]
            (basis/"phase-ledger").mkdir(mode=0o700)
            if bootstrap_phase_reference(root)!=original["phase"]:
                raise Invalid("Bootstrap phase changed while freezing the historical basis")
            shutil.copy2(root/relative,basis/relative)
            verify_bootstrap_phase(basis,original)
        if sha(basis/"bootstrap-preflight.json")!=expected:
            raise Invalid("Bootstrap manifest changed during archive binding")
        verify(basis/"evidence",original["artifacts"])
        probes=folder/"probes"
        probes.mkdir(mode=0o700)
        probe_views(probes,task,seal,build,run_id,helper)
        if facts!=closure(runtime,engine):
            raise Blocked("Target runtime changed during no-model preflight")
        result={"kind":TARGET_KIND,"execution_origin":current(),"run_id":run_id,
                "bootstrap":reference,"started":start,"ended":clock(),"runtime":facts,"helper_image":helper,
                "task_identity":seal["task_identity"],"build_sha256":sha(run/"build/receipt.json"),
                "image_id":build["image_id"],"artifacts":inventory(probes)}
        _time_valid(result["started"],result["ended"],TARGET_RUN_LIMIT)
        write(folder/"RESULT.json",result)
        write(folder/"frozen-receipt.json",{"execution_origin":current(),"run_id":run_id,
              "task_identity":seal["task_identity"],"result_sha256":sha(folder/"RESULT.json")})
    return {**result,"status":"passed","receipt_sha256":sha(folder/"RESULT.json")}


def require_target(run,runtime,task,seal,run_id,*,phase="target-reuse"):
    if canary_allowed(run,seal):
        return {"runtime":_CANARY.get()[2]}
    from .images import docker_ready, verified_build
    from .judge.public_boundary import verify_helper

    folder=run/"target-preflight"
    if not (folder/"RESULT.json").is_file():
        raise Blocked("This frozen task needs its own target-preflight")
    row=read(folder/"RESULT.json")
    archive_row=verify_archived_target(run,task,seal,run_id)
    if archive_row!=row:
        raise Invalid("Actual target preflight differs from independently packaged evidence")
    require_origin(CONTROLLER,row)
    require_clean((run,runtime/"cleanup-index"))
    _time_valid(row["started"],row["ended"],TARGET_AGE)
    engine=docker_ready()
    if (row["kind"]!=TARGET_KIND or row["run_id"]!=run_id
            or row["task_identity"]!=seal["task_identity"] or row["runtime"]!=closure(runtime,engine)
            or row["build_sha256"]!=sha(run/"build/receipt.json")):
        raise Blocked("Target preflight is not valid for this run and audited runtime")
    bootstrap_ref=row["bootstrap"]
    reuse=bootstrap_reference(run,Path(bootstrap_ref["root"]),bootstrap_ref["sha256"],runtime,from_seal(seal),
                             phase=phase,run_id=run_id,task_identity=seal["task_identity"],engine=engine)
    if reuse["run_id"]!=bootstrap_ref["run_id"]:
        raise Invalid("Bootstrap preflight owner identity changed")
    build=verified_build(task,seal,run/"build")
    if row["image_id"]!=build["image_id"]:
        raise Invalid("Target preflight image changed")
    if from_seal(seal).name==OFFICIAL and verify_helper(run/"public-helper.json",seal,run_id,engine,live=True)["image"]["id"]!=row["helper_image"]:
        raise Invalid("Target preflight helper changed")
    verify(folder/"probes",row["artifacts"])
    verify_target_probes(folder/"probes/boundary",folder/"probes/modes",seal,build,run_id,row["helper_image"])
    return {**row,"bootstrap_recheck":reuse}


def verify_archived_target(run,task,seal,run_id):
    from .acceptance import verify_baselines_receipt
    from .images import verified_build
    from .judge.public_boundary import verify_helper
    from .workflow import check_seal

    folder=run/"target-preflight"
    path=folder/"RESULT.json"
    row=read(path)
    anchor=read(folder/"frozen-receipt.json")
    require_origin(CONTROLLER,row,anchor)
    if (anchor!={"execution_origin":CONTROLLER,"run_id":run_id,"task_identity":seal["task_identity"],
                "result_sha256":sha(path)} or row["kind"]!=TARGET_KIND
            or elapsed(row["started"],row["ended"])>=TARGET_RUN_LIMIT or row["run_id"]!=run_id
            or row["task_identity"]!=seal["task_identity"] or row["build_sha256"]!=sha(run/"build/receipt.json")):
        raise Invalid("Archived target preflight differs from the controller freeze")
    verify(folder/"probes",row["artifacts"])
    profile=from_seal(seal)
    original=folder/"bootstrap-basis"
    basis=row["bootstrap"]
    bootstrap_row=_fixed_record(original,"bootstrap-preflight.json",basis["sha256"])
    if verify_bootstrap_recheck(run,basis,profile,phase="target-preflight",run_id=run_id,
                              task_identity=seal["task_identity"],origin=CONTROLLER)!=bootstrap_row:
        raise Invalid("Archived target and caller disagree about their approved bootstrap")
    require_origin(CONTROLLER,bootstrap_row)
    replay_approval(original,bootstrap_row)
    if (bootstrap_row["run_id"]!=basis["run_id"] or bootstrap_row["runtime"]!=row["runtime"]
            or bootstrap_row["profile"]!=profile.receipt() or bootstrap_row["backend"]!=backend_contract(profile)
            or bootstrap_row["kind"]!=BOOTSTRAP_KIND
            or elapsed(bootstrap_row["ended"],row["started"])>=BOOTSTRAP_AGE):
        raise Invalid("Target used an expired or mismatched independently fixed bootstrap")
    base=original/"evidence"
    verify(base,bootstrap_row["artifacts"])
    verify_bootstrap_routes(original,bootstrap_row,profile)
    legacy_task,canary=check_seal(base/"canary")
    if (canary["task_identity"]!=bootstrap_row["task_identity"] or canary.get("example")!={"kind":_CANARY_MARKER}
            or canary["source"]!=seal["source"] or row["runtime"]["project_source"]!=seal["source"]):
        raise Invalid("Bootstrap proof is not the fixed canary from this source")
    engine=row["runtime"]["engine"]
    preparation=verify_bootstrap_preparation(original,bootstrap_row,legacy_task,canary)
    canary_build=verified_build(legacy_task,canary,base/"build",preparation=preparation)
    build=verified_build(task,seal,run/"build")
    if build["docker_engine_id"]!=engine or canary_build["docker_engine_id"]!=engine or build["image_id"]!=row["image_id"]:
        raise Invalid("Bootstrap and target used different Engines or image identity")
    if profile.name==OFFICIAL:
        helper=verify_helper(run/"public-helper.json",seal,run_id,engine)["image"]["id"]
        canary_helper=verify_helper(base/"canary/public-helper.json",canary,basis["run_id"],engine,preparation=preparation)["image"]["id"]
        if helper!=row["helper_image"] or canary_helper!=bootstrap_row["helper_image"]:
            raise Invalid("Archived preflight helper changed")
    verify_baselines_receipt(base/"native",canary,basis["run_id"],bootstrap_row["baseline_sha256"],
                             engine_id=engine,task=legacy_task,approved_runtime=bootstrap_row["runtime"])
    verify_target_probes(base/"boundary",base/"modes",canary,canary_build,basis["run_id"],bootstrap_row["helper_image"],
                         preparation=preparation)
    verify_target_probes(folder/"probes/boundary",folder/"probes/modes",seal,build,run_id,row["helper_image"])
    require_clean((run,))
    return row


def verify_loaded_materials(native, system_programs):
    from .native_loader import DarwinImages, fingerprint
    images=DarwinImages()
    cache=images.cache
    for agent in ("oracle","nop"):
        raw=native/(agent+"-runtime")
        trace=read(raw/"native-loader.json")
        python=read(raw/"runtime-loaded.json")
        if trace["cache_uuid"]!=cache or python["native_cache_uuid"]!=cache:
            raise Blocked("Darwin shared-cache identity changed since bootstrap")
        rows=[*python["native_images"],*(item for process in trace["pid_images"].values() for item in process.values())]
        for row in rows:
            if row["kind"]=="file":
                if row.get("system_program") is not None or row["resolved"] in system_programs:
                    actual=fingerprint(row["path"],(),images,system_programs=system_programs)
                    if actual!={key:value for key,value in row.items() if key!="loader_image_uuid"}:
                        raise Blocked("A previously used native system executable changed")
                    continue
                path=Path(row["path"]).resolve(strict=True)
                if str(path)!=row["resolved"] or sha(path)!=row["sha256"]:
                    raise Blocked("A previously used native loader dependency changed")
            elif row["kind"]!="darwin_shared_cache" or row["cache_uuid"]!=cache:
                raise Invalid("Unknown native library provenance")
