"""Independent Harbor acceptance and byte-only submission ingest."""
from contextlib import contextmanager
from datetime import datetime
import fcntl
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
from uuid import UUID

from .evidence_origin import current, evidence_origin, operational_status, require_origin
from .harbor_observer import HARBOR_DOCKER, SIDECAR_ASSETS, STATIC_COMPOSE, engineering_evidence, observe
from .readiness import VerifiedEvidence, subject
from .profiles import from_seal
from .native_build import install_shim, role_contracts
from .images import ROOT, docker_ready, local_docker_env
from .integrity import HASH, OUTPUT_CAP, Blocked, Invalid, identity, inventory, read, real_directory, sha, subtree, verify, write
from .workflow import check_seal
from .stage_ledger import clock, elapsed, failure, phase as ledger_phase, raise_operation, require_clean, run_owned

INGEST_SELECTOR = "portable.harbor_ingest:SubmissionIngest"
TRIAL_AGENTS = {"oracle": "oracle", "nop": "nop", INGEST_SELECTOR: "submission-ingest"}


NATIVE_SIDECAR_REF = "harbor-prebuilt:harbor-docker-egress-control-sidecar--1486b700c7214c87"
HARBOR_RUNTIME_FILES = {
    "environments/definition.py": "6bb4a9bb5747fd3c8dcc92dfa57f4637749fef1dbf3adf932e7400dbe6b0e3ff",
    "models/task/verifier_mode.py": "9117b1ad53a7091d7c327361db50c57bdf062d602134f11d2747967728a48ad2",
    "trial/trial.py": "ae1ad82f754f4659f7b9734daf98580133639ed0ea3588af5958da5e577ebf86",
    HARBOR_DOCKER + "runtime.py": "4d483a7c3659a01a354269ae0055d11204e1bf91818bc35ec8e456de1a8a446c",
    "models/trial/config.py": "ef17f1ac8fa23c76e4a8e6e68dc1ed5424223e4db3de91a9091ebf3c1e9ebffe",
    HARBOR_DOCKER + "docker.py": "d71471e481c37c41031058b7e106b933d37b663e48399f8cd6a29bd86f148652",
    HARBOR_DOCKER + SIDECAR_ASSETS + "Dockerfile": "a2385dd6b3eee6e04c49b467df84ed2a273fd402a9cdd404a64fb535e9b26ff7",
    **{HARBOR_DOCKER + name: digest for name, digest in STATIC_COMPOSE.items()},
    "models/job/config.py": "efd5eab58dc89d93e1acf6a924854dae371a6b2eba25c63a130e2695c699f6aa",
    "environments/base.py": "2c49a582a77f10ca9624aa3476b32aa99dd1545e92d455763592bfc974f6887a",
}


def verify_harbor_install(executable):
    snippet = """
import hashlib,json,sys
from importlib.metadata import distribution
from harbor.environments.docker.docker import DockerEnvironment
from harbor.environments.docker.utils import docker_build_context_hash, _compute_image_name
pkg=distribution('harbor')
assert pkg.version=='0.28.0'
for key, expected in json.loads(sys.argv[1]).items():
    with open(pkg.locate_file('harbor/'+key),'rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=expected:
            raise RuntimeError('Harbor runtime source differs from the project lock: '+key)
sidecar=DockerEnvironment._EGRESS_CONTROL_SIDECAR_CONTEXT_PATH
identity=docker_build_context_hash(context=sidecar,dockerfile_path=sidecar/'Dockerfile',build_args={},platform='linux/arm64')
assert _compute_image_name(DockerEnvironment._EGRESS_CONTROL_SIDECAR_DOCKER_NAME,identity)==sys.argv[2]
"""
    subprocess.run([str(executable.with_name("python")), "-I", "-B", "-c", snippet,
                    json.dumps(HARBOR_RUNTIME_FILES), NATIVE_SIDECAR_REF], check=True, timeout=20, env=harbor_env())


def harbor_cli(runtime):
    receipt = read(runtime / "bootstrap.json")
    executable = runtime.resolve() / "venv/bin/harbor"
    if receipt.get("profile") != "macos-arm64" or not executable.is_file():
        raise Invalid("run the pinned Mac bootstrap first")
    version = subprocess.check_output([str(executable), "--version"], text=True, timeout=20,
                                      env=harbor_env()).strip()
    if version.split()[-1] != "0.28.0":
        raise Invalid("Harbor CLI must be exactly 0.28.0")
    verify_harbor_install(executable)
    return executable


@contextmanager
def verifier_serial(runtime):
    path = runtime / "harbor-verifier.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def harbor_env(tmp_root=None):
    source = local_docker_env()
    env = {key: source[key] for key in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG") if key in source}
    env.update(PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    if tmp_root is not None:
        env.update({key: str(tmp_root) for key in ("TMPDIR", "TMP", "TEMP")})
    return env


def command(executable, args, destination, *, env=None, timeout=120):
    with destination.open("x") as log:
        subprocess.run([str(executable), *args], cwd=ROOT, env=harbor_env() if env is None else env,
                       check=True, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)


def timestamp(value):
    if not isinstance(value, str):
        raise Invalid("Harbor trial is missing a completion timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise Invalid("Harbor trial has an invalid timestamp") from error
    if parsed.tzinfo is None:
        raise Invalid("Harbor trial timestamp lacks a timezone")
    return parsed


def official_validity(record, agent_name):
    steps, reward = record.get("step_results"), record.get("reward")
    if (record.get("reward_valid") is not True or "exception_info" not in record
            or record["exception_info"] is not None or "step_results" not in record
            or (steps is not None and (not isinstance(steps, list) or any(
                not isinstance(step, dict) or not isinstance(step.get("step_name"), str)
                or not step["step_name"] or "exception_info" not in step
                or step["exception_info"] is not None for step in steps)))):
        raise Invalid("Harbor trial has an invalid reward or recorded trial/step exception")
    if timestamp(record.get("finished_at")) <= timestamp(record.get("started_at")):
        raise Invalid("Harbor trial completion must follow its start")
    agent = record.get("agent_info")
    if (not isinstance(agent, dict) or agent.get("name") != agent_name
            or not isinstance(agent.get("version"), str) or not agent["version"]):
        raise Invalid(f"Harbor trial did not run the expected agent {agent_name}")
    if (type(reward) not in {int, float} or not 0 <= reward <= 1 or not math.isfinite(reward)):
        raise Invalid("Harbor trial reward must be finite and in [0, 1]")


def task_receipt(executable, task):
    # Use the locked Harbor distribution's own task name and checksum computation.
    snippet = ("import json,sys; from harbor.models.task.task import Task; "
               "t=Task(sys.argv[1]); print(json.dumps({'name':t.name,'checksum':t.checksum}))")
    return json.loads(subprocess.check_output([str(executable.with_name("python")), "-B", "-c",
                                              snippet, str(task)], cwd=ROOT,
                                             env=harbor_env(), text=True, timeout=120))


def official_object(value, label):
    if not isinstance(value, dict):
        raise Invalid(f"Harbor result is missing a valid {label} object")
    return value


def native_summary(trial, agent_name):
    if type(trial.get("schema_version")) is not int or trial["schema_version"] != 1:
        raise Invalid("unsupported Harbor trial result schema")
    if "reward" in trial:
        raise Invalid("non-native top-level Harbor reward")
    verifier = trial.get("verifier_result")
    rewards = verifier.get("rewards") if isinstance(verifier, dict) else None
    if not isinstance(rewards, dict) or set(rewards) != {"reward"}:
        raise Invalid("Harbor trial did not publish one official reward")
    summary = {key: trial[key] for key in
               ("reward_valid", "exception_info", "step_results", "started_at", "finished_at", "agent_info")
               if key in trial}
    summary["reward"] = rewards["reward"]
    official_validity(summary, agent_name)
    return summary



def native_local_task(config, path):
    # Harbor 0.28 serialized TaskConfig includes null source selectors and overwrite=false.
    # The minimal local input is equivalent when those native defaults are omitted.
    selectors = {"download_dir", "git_commit_id", "git_url", "name", "ref", "source"}
    if (not isinstance(config, dict) or set(config) - selectors - {"path", "overwrite"}
            or any(config.get(key) is not None for key in selectors)
            or config.get("overwrite", False) is not False
            or not isinstance(path, str) or path.startswith("//") or not Path(path).is_absolute()
            or Path(path).as_posix() != path or ".." in Path(path).parts
            or config.get("path") != path):
        raise Invalid("Harbor task is not the authorized native LocalTaskId")
    return config


def native_job_config(config, *, job_name, agent, task_path, kwargs):
    retry = config.get("retry")
    if (type(config.get("schema_version")) is not int or config["schema_version"] != 2
            or {"orchestrator", "n_attempts"} & config.keys()
            or any(type(config.get(key)) is not int or config[key] != 1
                   for key in ("n_samples", "n_concurrent_trials"))
            or not isinstance(retry, dict) or type(retry.get("max_retries")) is not int or retry["max_retries"] != 0
            or config.get("job_name") != job_name):
        raise Invalid("Harbor 0.28 job configuration is missing the exact one-trial schema-2 controls")
    agents, tasks = config.get("agents"), config.get("tasks")
    if (not isinstance(agents, list) or len(agents) != 1 or not isinstance(agents[0], dict)
            or not isinstance(tasks, list) or len(tasks) != 1 or not isinstance(tasks[0], dict)):
        raise Invalid("Harbor job needs exactly one native agent and task")
    native_local_task(tasks[0], task_path)
    env, verifier = config.get("environment"), config.get("verifier")
    required_agent = ("import_path", "override_timeout_sec", "override_setup_timeout_sec",
                      "max_timeout_sec", "n_concurrent", "load_trajectory")
    required_env = ("import_path", "override_cpus", "override_memory_mb", "override_gpus", "override_tpu",
                    "override_storage_mb", "mounts")
    time_overrides = ("agent_timeout_multiplier", "verifier_timeout_multiplier",
                      "agent_setup_timeout_multiplier", "environment_build_timeout_multiplier")
    if (not isinstance(env, dict) or not isinstance(verifier, dict)
            or agents[0].get("name") != agent or agents[0].get("kwargs") != kwargs
            or any(key not in agents[0] or agents[0][key] is not None for key in required_agent)
            or agents[0].get("resume_trajectory") is not False or agents[0].get("extra_allowed_hosts") != []
            or env.get("type") != "docker" or any(key not in env or env[key] is not None for key in required_env)
            or env.get("delete") is not True or env.get("kwargs") != {} or env.get("extra_allowed_hosts") != []
            or env.get("extra_docker_compose") != []
            or env.get("cpu_enforcement_policy") != "auto" or env.get("memory_enforcement_policy") != "auto"
            or verifier.get("disable") is not False or any(key not in verifier or verifier[key] is not None
                                                           for key in ("override_timeout_sec", "max_timeout_sec"))
            or type(config.get("timeout_multiplier")) not in {float, int} or config["timeout_multiplier"] != 1
            or any(key not in config or config[key] is not None for key in (*time_overrides, "user_agent"))
            or config.get("install_only") is not False or config.get("override_error_policy") != {}
            or any(config.get(key) != [] for key in ("datasets", "source_jobs", "extra_instructions",
                                                   "extra_instruction_paths"))):
        raise Invalid("Harbor job uses unexpected task/agent/verification controls or overrides")
    return config


def native_job_result(result, trial):
    try:
        # Harbor's final job aggregate uses local datetime.now(), unlike some trial timestamps.
        start, end = (datetime.fromisoformat(result[key]) for key in ("started_at", "finished_at"))
        if (start.tzinfo is None) != (end.tzinfo is None) or end <= start:
            raise ValueError("inconsistent job clock")
    except (KeyError, TypeError, ValueError) as error:
        raise Invalid("Harbor native job is not timestamped as complete") from error
    if (type(result.get("schema_version")) is not int or result["schema_version"] != 1
            or type(result.get("n_total_trials")) is not int or result["n_total_trials"] != 1):
        raise Invalid("Harbor native job did not finish exactly one known trial")
    stats = result.get("stats") or {}
    for key, expected in (("n_completed_trials", 1), ("n_errored_trials", 0),
                          ("n_cancelled_trials", 0), ("n_retries", 0)):
        if type(stats.get(key)) is not int or stats[key] != expected:
            raise Invalid(f"Harbor job has invalid final {key}")
    trials = result.get("trial_results")
    if "trial_results" in result and (not isinstance(trials, list) or len(trials) != 1 or trials[0] != trial):
        raise Invalid("Harbor final aggregate does not contain the same raw trial")


def trial_result(job, expected=None, *, agent, task, task_source, submission=None):
    results = list(job.glob("*/result.json"))
    if len(results) != 1:
        raise Invalid("expected one official Harbor trial result")
    result, = results
    real_directory(result.parent)
    trial = official_object(read(result), "trial")
    summary = native_summary(trial, TRIAL_AGENTS[agent])
    if expected is not None and summary["reward"] != expected:
        raise Invalid(f"unexpected Harbor reward {summary['reward']}")
    trial_id = trial.get("id")
    try:
        UUID(trial_id)
    except (TypeError, AttributeError, ValueError) as error:
        raise Invalid("invalid Harbor trial ID") from error
    config = official_object(trial.get("config"), "trial config")
    agent_config = official_object(config.get("agent"), "agent config")
    task_config = official_object(config.get("task"), "task config")
    environment = official_object(config.get("environment"), "environment config")
    task_id = official_object(trial.get("task_id"), "task ID")
    task_path = str(task.resolve())
    if trial["config"]["environment"].get("import_path") is not None:
        raise Invalid("Harbor trial must select the locked native Docker environment")
    native_local_task(task_config, task_path)
    checksum = task_source["checksum"]
    kwargs = {} if submission is None else {"submission_dir": str(submission)}
    if (trial.get("trial_name") != result.parent.name or config.get("trial_name") != result.parent.name
            or trial.get("trial_uri") != result.parent.resolve().as_uri()
            or trial.get("task_name") != task_source["name"] or trial.get("task_checksum") != checksum
            or not HASH.fullmatch(checksum) or task_id != {"path": task_path}
            or environment.get("type") != "docker"
            or agent_config.get("name") != agent or agent_config.get("import_path") is not None
            or agent_config.get("kwargs") != kwargs):
        raise Invalid("Harbor result does not match the selected trial, task, agent configuration or input")
    native_job_config(read(job / "config.json"), job_name=job.name, agent=agent, task_path=task_path, kwargs=kwargs)
    native_job_result(read(job / "result.json"), trial)
    return {**summary, "native_job_config_sha256": sha(job / "config.json"),
            "native_job_result_sha256": sha(job / "result.json"), "trial_id": trial_id, "task_checksum": checksum, "task_name": task_source["name"],
            "trial_result_sha256": sha(result), "trial_result": result.relative_to(job).as_posix(),
            "trial": result.parent.name, "agent_selector": agent}


def trial_command(task, jobs, agent, name, extra=()):
    return ["run", "-p", str(task), "-e", "docker", "-a", agent, *extra, "-n", "1", "-k", "1",
            "--jobs-dir", str(jobs), "--job-name", name, "--max-retries", "0", "--force-build"]


def artifact_digest(path):
    return sha(path) if path.is_file() else None


def dependency_observation(observation,attempt,owned,command):
    from .execution_graph import process_records,shim_exec_records,validate_graph
    from .native_loader import DarwinImages, trace_receipt

    expected=attempt["runtime_closure"]
    binding=read(observation/"execution-binding.json")
    if binding["approval"]!=expected or artifact_digest(observation/"native-docker-bin/docker")!=binding["shim"]["sha256"]:
        raise Invalid("Prepared native executable identities changed")
    approved=read(observation/"approved-files.json")
    runtime=Path(expected["runtime_root"])
    paths=[Path(row["path"]).parent for row in expected["programs"].values()]
    trace=observation/"native-loader.log"
    raw=trace.read_text()
    images=DarwinImages()
    if images.cache!=expected["native_cache"]["uuid"]:
        raise Blocked("Loader cache identity changed during the owned invocation")
    parsed=trace_receipt(raw,(runtime,*paths),images,expected_programs=[
        Path(expected["programs"][role]["path"]) for role in ("python","docker","compose")],
        system_programs=expected["system_programs"])
    scope=sha(observation/"execution-binding.json")
    evidence,processes,parents=process_records(observation/"processes",attempt["execution_origin"],scope)
    execs=shim_exec_records(observation/"shim-execs",attempt["execution_origin"],scope)
    cache_members=sorted({row["path"] for group in parsed["pid_images"].values()
                          for row in group.values() if row["kind"]=="darwin_shared_cache"})
    report={**parsed,"trace_sha256":sha(trace),"attempt_dir":str(observation),
            "process_records":evidence,"processes":processes,"process_parents":parents,"shim_execs":execs,
            "cache_members":cache_members,"execution_origin":attempt["execution_origin"]}
    validate_graph(expected,approved,read(owned),read(observation/"runtime-loaded.json"),report,raw,
                   command=command,attempt_dir=observation,shim=binding["shim"],proof_origin=attempt["execution_origin"])
    write(observation/"native-loader.json",report)


def run_trial(executable, task, destination, agent, name, extra=(), *, attempt_subject, runtime=None):
    from datetime import timezone
    from uuid import uuid4
    from .runtime_binding import approved_index, executable as resolved_program, harbor_launch

    args=trial_command(task,destination/"jobs",agent,name,extra)
    command=[str(executable),*args]
    observation=destination/(name+"-runtime")
    tmp=observation/"tmp"
    tmp.mkdir(mode=0o700,parents=True)
    owned=observation/(name+"-owned.json")
    native_cleanup=observation/"native-cleanup.json"
    command_path=destination/(name+"-command.json")
    command_result=destination/(name+"-command-result.json")
    observer=observation/"observer.json"
    started_clock=clock()
    started=datetime.now(timezone.utc).isoformat()
    live=attempt_subject["execution_origin"]!="offline_synthetic"
    budget=240 if attempt_subject.get("technical_canary") else attempt_subject["profile"]["definition"]["seconds"]+3600
    primary=None
    abort=False
    errors=[]
    loader={"status":"not_run"}
    runner_called=False
    observer_started=False
    registry=None
    child_exit=None
    recovery=None
    if runtime is not None:
        registry=runtime/"cleanup-index"/f"{uuid4().hex}.json"
    cleanup={"owned":"not_started","engine":"not_started","confirmed":False}

    def remember(stage,error):
        nonlocal primary,abort
        abort |= not isinstance(error,Exception)
        if primary is None:
            primary=error
        elif error is not primary:
            facts=failure(error)
            errors.append({"stage":stage,"type":facts.pop("error_type"),"reason":str(error),**facts})

    def digest(path):
        try:
            return artifact_digest(path)
        except BaseException as error:
            remember(path.name,error)
            return None

    def publish(path,body,stage):
        for retry in (False,True):
            try:
                write(path,body())
                return True
            except BaseException as error:
                remember(stage,error)
                # The receipt write is atomic. A one-shot cancellation can
                # interrupt it before replacement, so make one bounded recovery.
                if isinstance(error,Exception) or retry:
                    return False

    try:
        if registry is not None:
            write(registry,{"confirmed":False,"owner":attempt_subject["run_id"],"stage":name,"started":started_clock})
        observer_env=harbor_env(tmp)
        env=install_shim(observation,observer_env,attempt_subject)
        # Isolated Python ignores PYTHONDONTWRITEBYTECODE. Keep the sealed stdlib unchanged.
        resolved=subprocess.check_output([sys.executable,"-I","-B","-c","import tempfile; print(tempfile.gettempdir())"],
                                         text=True,env=observer_env).strip()
        if Path(resolved)!=tmp or Path(resolved).resolve()!=tmp.resolve():
            raise Invalid("Harbor process did not resolve the attempt-local TMPDIR")
        write(command_path,{"argv":command,"tempfile_gettempdir":resolved})
        if live or attempt_subject.get("runtime_closure",{}).get("recovery"):
            approval=attempt_subject["runtime_closure"]
            files=approved_index(Path(approval["runtime_root"]))
            from .execution_graph import approved_bytes
            approved_bytes(approval,files)
            write(observation/"approved-files.json",files)
            write(observation/"execution-binding.json",{"approval":approval,
                   "attempt_sha256":identity(attempt_subject),"shim":resolved_program(observation/"native-docker-bin/docker")})
            if current()!="offline_synthetic" or approval.get("recovery"):
                from .recovery import qualify
                recovery=qualify(attempt_subject,observation,observer_env)
            trace=str(observation/"native-loader.log")
            env.update(DYLD_PRINT_LIBRARIES="1",DYLD_PRINT_TO_FILE=trace,PORTABLE_LOADER_LOG=trace)
        # The observer has its own controller process tree, separate from the owned
        # Harbor trace. Its commands never become members of the Harbor launch graph.
        observer_started=True
        with observe(destination/"jobs"/name,observation,observer_env,subject=attempt_subject,task=task,recovery=recovery):
            runner_called=True
            try:
                run_owned(harbor_launch(executable,args,observation/"runtime-loaded.json"),
                          cwd=ROOT,env=env,timeout=budget,output=destination/(name+".log"),receipt=owned,
                          owner_scratch=observation/".owner-launch",recovery=recovery)
                child_exit=0
            except BaseException as error:
                remember("child",error)
                if isinstance(error,subprocess.CalledProcessError):
                    child_exit=error.returncode
                raise
    except BaseException as error:
        remember("observer" if observer_started else "preparation",error)
    finally:
        for part,path in (("owned",owned),("engine",native_cleanup)):
            try:
                if path.is_file():
                    record=read(path)
                    proof=record["cleanup"] if part=="owned" else record
                    cleanup[part]="confirmed" if proof.get("confirmed") is True else "unknown"
                    if part=="owned" and type(record.get("exit")) is int:
                        child_exit=record["exit"]
                elif runner_called or (part=="engine" and observer_started):
                    cleanup[part]="unknown"
            except BaseException as error:
                cleanup[part]="unknown"
                remember(part,error)
        cleanup["confirmed"]=all(cleanup[part] in {"confirmed","not_started"} for part in ("owned","engine"))
        if live and runner_called:
            try:
                dependency_observation(observation,attempt_subject,owned,
                                       [str(Path(executable).resolve()),*args])
                loader={"status":"passed"}
            except BaseException as error:
                loader={"status":"blocked" if isinstance(error,Blocked) else "evidence_incomplete",
                        "type":type(error).__name__,"reason":str(error)}
                if isinstance(error,SystemExit):
                    loader["error_code"]=failure(error)["error_code"]
                remember("dependency_observation",error)
        if recovery is not None:
            try:
                recovery.finish(observation/"recovery-actions.json",
                                owner=recovery.owner,engine=read(native_cleanup) if native_cleanup.is_file() else None)
            except BaseException as error:
                remember("recovery_evidence",error)
        native_sha=digest(native_cleanup)
        if registry is not None:
            publish(registry,lambda:{"confirmed":cleanup["confirmed"],"cleanup":cleanup,
                    "owner":attempt_subject["run_id"],"stage":name,"started":started_clock,"ended":clock(),
                    "native_sha256":native_sha},"cleanup_index")
        observed_digests={"owned_sha256":digest(owned),"native_cleanup_sha256":native_sha,
                          "native_loader_sha256":digest(observation/"native-loader.json"),
                          "runtime_loaded_sha256":digest(observation/"runtime-loaded.json"),
                          "recovery_actions_sha256":digest(observation/"recovery-actions.json"),
                          "observer_sha256":digest(observer),"command_sha256":digest(command_path)}
        def outcome():
            if primary is not None:
                return failure(primary)
            if not cleanup["confirmed"]:
                return {"status":"evidence_incomplete","exit":1}
            return {"status":"completed","exit":0}

        published=publish(command_result,lambda:{"subject":attempt_subject,"exit":child_exit,
                "error":str(primary) if primary is not None else None,
                "error_type":type(primary).__name__ if primary is not None else None,
                "operation":outcome(),
                "loader":loader,"cleanup":cleanup,"secondary_errors":errors,
                "started_utc":started,"finished_utc":datetime.now(timezone.utc).isoformat(),
                "started_clock":started_clock,"finished_clock":clock(),
                **observed_digests,"harbor_runtime_files":HARBOR_RUNTIME_FILES,
                "supervisor":{"bound_seconds":budget,"learner_extension_seconds":0},
                "execution_origin":attempt_subject["execution_origin"]},"command_result")
        if not published:
            primary.add_note(f"Native command evidence could not be published to {command_result.name}")
            for error in errors:
                primary.add_note(f"{error['stage']}: {error['type']}: {error['reason']}")
            raise_operation(primary)
    if primary is not None and (not runner_called or abort or isinstance(primary,InterruptedError)):
        raise_operation(primary)
    return {"status":outcome()["status"],"operation_exit":outcome()["exit"],"observer_sha256":artifact_digest(observer),
            "command_result_sha256":artifact_digest(command_result)}


def attempt_subject(seal, run_id, agent, phase, *, output=None, output_files=None, engine_id, origin=None, task=None, original_task=None, runtime_closure=None):
    native = None
    if task is not None and {"environment", "environment/Dockerfile"} <= seal["task"].keys():
        def file_map(root, destination):
            return {f"{destination}/{name}": row["sha256"] for name, row in subtree(seal["task"], root).items()
                    if row["type"] == "file"}

        learner = file_map("environment/public", "/task")
        if agent == "oracle":
            learner.update(file_map("solution", "/solution"))
        verifier = file_map("tests", "/tests")
        if "tests/Dockerfile" in seal["task"]:
            for build_only in ("/tests/Dockerfile", "/tests/requirements.txt", "/tests/.dockerignore"):
                verifier.pop(build_only, None)
        native = {"engine": engine_id, "task_context": identity(subtree(seal["task"], "environment")),
                  "dockerfile_sha256": seal["task"]["environment/Dockerfile"]["sha256"],
                  "instruction_sha256": seal["hashes"]["instruction"], "sidecar_ref": NATIVE_SIDECAR_REF,
                  "learner": learner, "verifier": verifier,
                  "task_path": str(original_task or task), "definitions": role_contracts(task, seal["task"]),
                  "base_diff_ids": read(ROOT / "locks/base-rootfs.json")["diff_ids"]}
        if output_files is not None:
            native["output_content"] = {f"/submission/output/{item['path']}": item["sha256"] for item in bytes_only(output_files)}
    return {**subject(seal, run_id), "agent_selector": agent, "phase": phase,
            "output_identity": output, "docker_engine_id": engine_id, "native_contract": native,
            "execution_origin": current() if origin is None else origin,
            **({"technical_canary":True} if (seal.get("example") or {}).get("kind")=="portable-engineering-canary-v1" else {}),
            **({"runtime_closure":runtime_closure} if runtime_closure else {})}


def check_trial_engineering(destination, name, observed, attempt, trial, profile):
    report = destination / (name + "-command-result.json")
    try:
        if sha(report) != observed["command_result_sha256"]:
            raise Invalid("Harbor command outcome digest changed")
        command_result = read(report)
        require_origin(attempt["execution_origin"], command_result)
        if (command_result["subject"] != attempt or command_result["exit"] != 0 or command_result["error"]
                or command_result["command_sha256"] != sha(destination / (name + "-command.json"))
                or not observed["observer_sha256"]):
            raise Invalid("missing successful same-attempt Harbor command or observer")
        command_info=read(destination/(name+"-command.json"))
        config=read(destination/"jobs"/name/"config.json")
        jobs, task_path=config["jobs_dir"],config["tasks"][0]["path"]
        native_agent=attempt["agent_selector"]
        attempt_path=Path(jobs).parent/(name+"-runtime")
        extra=()
        if native_agent==INGEST_SELECTOR:
            kwargs=config["agents"][0]["kwargs"]
            if set(kwargs)!={"submission_dir"} or Path(kwargs["submission_dir"])!=Path(jobs).parent/"frozen-output":
                raise Invalid("Harbor ingest was configured for another output")
            extra=("--ak","submission_dir="+kwargs["submission_dir"])
        args=trial_command(task_path,jobs,native_agent,name,extra)
        if (command_result["harbor_runtime_files"]!=HARBOR_RUNTIME_FILES
                or timestamp(command_result["finished_utc"])<timestamp(command_result["started_utc"])
                or command_info["argv"][1:]!=args or Path(command_info["argv"][0]).name!="harbor"
                or config["environment"]["force_build"] is not True
                or str(attempt_path/"tmp")!=command_info["tempfile_gettempdir"]
                or (attempt.get("native_contract") and attempt["native_contract"]["task_path"]!=task_path)):
            raise Invalid("native job config differs from the exact recorded launcher and temp root")
        if attempt["execution_origin"] != "offline_synthetic" or "runtime_closure" in attempt:
            owned = destination / (name + "-runtime") / (name + "-owned.json")
            receipt = read(owned)
            cleanup = read(owned.parent / "native-cleanup.json")
            if (sha(owned) != command_result["owned_sha256"] or receipt["exit"] != 0 or receipt["error_type"]
                    or receipt["pid"] != receipt["pgid"] or not receipt["cleanup"]["confirmed"]
                    or receipt["cleanup"]["initial_members"] or not cleanup["confirmed"]
                    or sha(owned.parent/"native-cleanup.json")!=command_result["native_cleanup_sha256"]):
                raise Invalid("Unconfirmed native launcher lifecycle or exact Engine cleanup")
            elapsed(command_result["started_clock"],command_result["finished_clock"])
            elapsed(receipt["started"],receipt["ended"])
            from .execution_graph import process_records,shim_exec_records,validate_graph

            loaded_path=owned.parent/"runtime-loaded.json"
            native_path=owned.parent/"native-loader.json"
            if (sha(loaded_path)!=command_result["runtime_loaded_sha256"]
                    or sha(native_path)!=command_result["native_loader_sha256"]
                    or command_result["loader"]["status"]!="passed"):
                raise Invalid("Actual loader or subprocess receipt changed")
            loaded=read(loaded_path)
            native=read(native_path)
            raw=owned.parent/"native-loader.log"
            binding=read(owned.parent/"execution-binding.json")
            files=read(owned.parent/"approved-files.json")
            scope=sha(owned.parent/"execution-binding.json")
            events,processes,parents=process_records(owned.parent/"processes",attempt["execution_origin"],scope)
            execs=shim_exec_records(owned.parent/"shim-execs",attempt["execution_origin"],scope)
            if (execs!=native["shim_execs"] or binding["attempt_sha256"]!=identity(attempt)
                    or native["trace_sha256"]!=sha(raw) or (events,processes,parents)!=(
                    native["process_records"],native["processes"],native["process_parents"])
                    or binding["approval"]!=attempt["runtime_closure"]
                    or binding["shim"]["sha256"]!=sha(owned.parent/"native-docker-bin/docker")):
                raise Invalid("Raw native process graph or executable material changed")
            if receipt["owner_observed"]!=read(owned.parent/".owner-launch/startup"):
                raise Invalid("The raw owner startup record differs from its receipt")
            if attempt["execution_origin"]!="offline_synthetic" or "recovery" in binding["approval"]:
                from .recovery import verify_recovery
                if command_result["recovery_actions_sha256"]!=sha(owned.parent/"recovery-actions.json"):
                    raise Invalid("The raw native recovery record changed")
                verify_recovery(owned.parent,attempt,attempt_path,receipt,cleanup)
            expected=attempt["runtime_closure"]
            from .native_build import shim_source
            import hashlib

            canonical=shim_source(expected["owner_program"]["path"],expected["project_root"],
                expected["programs"]["docker"]["path"],str(attempt_path/"compose-capture"),attempt["execution_origin"])
            if binding["shim"]["sha256"]!=hashlib.sha256(canonical.encode()).hexdigest():
                raise Invalid("Actual Docker shim bytes differ from the approved controller renderer")
            command_argv=[expected["harbor"]["path"],*args]
            if command_info["argv"]!=command_argv:
                raise Invalid("The actual Harbor entry point was not selected")
            validate_graph(expected,files,receipt,loaded,native,raw.read_text(),command=command_argv,
                           attempt_dir=attempt_path,shim=binding["shim"],proof_origin=attempt["execution_origin"])
            agent=attempt["agent_selector"]
            module={"oracle":"harbor.agents.oracle","nop":"harbor.agents.nop",INGEST_SELECTOR:"portable.harbor_ingest"}[agent]
            if loaded["modules"].get(module,{}).get("sha256")!=expected["modules"][module]["sha256"]:
                raise Invalid("Actual dynamically loaded Harbor agent is not the approved module")
        observer = read(destination / (name + "-runtime/observer.json"))
        if Path(command_info["tempfile_gettempdir"]).name != "tmp" or observer["tempdir"] != command_info["tempfile_gettempdir"]:
            raise Invalid("Harbor command does not bind an attempt-local TMPDIR")
        return engineering_evidence(destination / (name + "-runtime"), trial=trial, profile=profile,
                                    subject=attempt, expected_sha=observed["observer_sha256"])
    except (OSError, KeyError, TypeError, ValueError) as error:
        return {"status": "evidence_incomplete", "reason": str(error)}


def verify_baselines_receipt(destination, seal, run_id, expected, *, engine_id=None, task=None, approved_runtime=None):
    if sha(destination / "receipt.json") != expected:
        raise Invalid("Harbor acceptance differs from the trusted receipt")
    result = read(destination / "receipt.json")
    scope = evidence_origin(result)
    binding = subject(seal, run_id)
    if (result.get("producer") != "harbor_engineering_acceptance_v2" or result.get("subject") != binding
            or (engine_id is not None and result.get("docker_engine_id") != engine_id)
            or result.get("status") != "passed" or set(result["trials"]) != {"oracle", "nop"}
            or result["lint_sha256"] != sha(destination / "lint.json") or read(destination / "lint.json") != []):
        raise Invalid("Harbor acceptance has no trusted proof for this frozen run")
    if scope!="offline_synthetic" and approved_runtime is None:
        from .preflight import verify_archived_target
        approved_runtime=verify_archived_target(destination.parent,task,seal,run_id)["runtime"]
    for agent, reward in (("oracle", 1), ("nop", 0)):
        row = result["trials"][agent]
        from .integrity import path_key
        path = destination / "jobs" / agent / path_key(row["trial_result"])
        real_directory(path.parent)
        if (path.relative_to(destination / "jobs" / agent).as_posix() != row["trial"] + "/result.json"
                or sha(path) != row["trial_result_sha256"]):
            raise Invalid("Harbor native trial result changed")
        raw = read(path)
        job = destination / "jobs" / agent
        if (sha(job / "config.json") != row["native_job_config_sha256"]
                or sha(job / "result.json") != row["native_job_result_sha256"]):
            raise Invalid("Harbor native job changed")
        native_job_config(read(job / "config.json"), job_name=agent, agent=agent,
                          task_path=raw["task_id"]["path"], kwargs={})
        native_job_result(read(job / "result.json"), raw)
        summary = native_summary(raw, agent)
        if raw["config"]["environment"].get("import_path") is not None:
            raise Invalid("Archived native result specified an unapproved Environment selector")
        if (raw.get("trial_name") != row["trial"] or raw.get("id") != row["trial_id"]
                or raw.get("task_checksum") != row["task_checksum"] or raw.get("task_name") != row["task_name"]
                or summary["reward"] != reward or any(row[key] != value for key, value in summary.items())):
            raise Invalid("Harbor acceptance summary does not agree with its raw trial")
        dependency=destination/"runtime-closure.json"
        if scope!="offline_synthetic" and (not dependency.is_file() or sha(dependency)!=result.get("runtime_closure_sha256")):
            raise Invalid("Missing native runtime actual dependency binding")
        facts=read(dependency) if dependency.is_file() else None
        if scope!="offline_synthetic" and (facts is None or facts!=approved_runtime):
            raise Invalid("Native recovery origin differs from the independently anchored dependency baseline")
        attempt = attempt_subject(seal, run_id, agent, "baselines/" + agent, engine_id=result["docker_engine_id"], origin=scope, task=task,
                                  original_task=raw["task_id"]["path"],runtime_closure=facts)
        engineering = check_trial_engineering(destination, agent, row["engine_observation"], attempt,
                                              row["trial"], from_seal(seal))
        if engineering["status"] != "passed" or engineering != row["engineering"]:
            raise Invalid("Harbor acceptance did not pass independent engineering policy")
    oracle = destination / "jobs/oracle" / result["trials"]["oracle"]["trial"] / "artifacts/output"
    verify(oracle, result["oracle_output"], cap=OUTPUT_CAP)
    return VerifiedEvidence("runtime_reproduction", operational_status(scope), expected, binding, scope)


def require_engine(expected):
    engine = docker_ready()
    if not expected or engine != expected:
        raise Invalid("Harbor and the learner must use the Docker engine in the audited build receipt")
    return engine


def baselines(run, runtime, destination, *, engine_id, run_id=None):
    destination.mkdir(mode=0o700)
    report = {"producer":"harbor_engineering_acceptance_v2","status":"failed","trials":{},
              "execution_origin":current(),"remaining_phases":{"oracle":"not_run","nop":"not_run","frozen_output_ingest":"not_run"}}
    try:
        with ledger_phase(destination / "phase-ledger", "baselines", binding={"run_id":run_id or run.name,"engine":engine_id},
                          remaining=("oracle","nop","frozen_output_ingest")) as ledger:
            result = baseline_trials(run, runtime, destination, engine_id=engine_id, run_id=run_id, progress=report)
            ledger.update(evidence="complete",cleanup="confirmed",reward=1,reward_valid=True)
            return result
    except BaseException as error:
        target = destination / "receipt.json"
        if not target.exists():
            write(target, {**report,"error_type":type(error).__name__,"reason":str(error)[:500]})
        raise


def baseline_trials(run, runtime, destination, *, engine_id, run_id, progress):
    task, seal = check_seal(run)
    require_engine(engine_id)
    executable = harbor_cli(runtime)
    task_source = task_receipt(executable, task)
    profile = from_seal(seal)
    run_id = run_id or run.name
    from .preflight import dependency_record, require_target
    runtime_facts = None
    if current()!="offline_synthetic":
        approval=require_target(run,runtime,task,seal,run_id,phase="baselines")
        if "bootstrap_recheck" in approval:
            progress["bootstrap_recheck"]=approval["bootstrap_recheck"]
        runtime_facts=dependency_record(destination,runtime,engine_id,approved=approval["runtime"])
    progress.update(subject=subject(seal, run_id),task_identity=seal["task_identity"])
    with verifier_serial(runtime):
        require_clean((run, runtime / "cleanup-index"))
        tmp = destination / "lint-tmp"
        tmp.mkdir(mode=0o700)
        command(executable, ["lint", "--extend-select", "ALL", "--json", str(task)], destination / "lint.json",
                env=harbor_env(tmp))
        if json.loads((destination / "lint.json").read_text()) != []:
            raise Invalid("Harbor ALL lint reported findings")
        results = {}
        for name, expected in (("oracle", 1), ("nop", 0)):
            attempt = attempt_subject(seal, run_id, name, "baselines/" + name, engine_id=engine_id, task=task, runtime_closure=runtime_facts)
            progress["remaining_phases"][name] = "started"
            if runtime_facts:
                dependency_record(destination,runtime,engine_id,approved=runtime_facts)
            with ledger_phase(destination / "phase-ledger", name, binding=attempt,
                              remaining=tuple(k for k,v in progress["remaining_phases"].items() if v=="not_run")) as ledger:
                observations = run_trial(executable, task, destination, name, name, attempt_subject=attempt, runtime=runtime)
                outcome = read(destination / (name + "-command-result.json"))
                ledger.update(child_exit=outcome["exit"], command_result_sha256=observations["command_result_sha256"])
                results[name] = trial_result(destination / "jobs" / name, expected, agent=name,
                                             task=task, task_source=task_source)
                progress["trials"] = results
                ledger.update(reward=results[name]["reward"],reward_valid=results[name]["reward_valid"])
                results[name]["engine_observation"] = observations
                gate = check_trial_engineering(destination, name, observations, attempt, results[name]["trial"], profile)
                results[name]["engineering"] = gate
                ledger.update(evidence=gate["status"])
                if gate["status"] != "passed":
                    progress["status"]=gate["status"]
                    raise Invalid(f"Harbor {name} engineering {gate['status']}: {gate['reason']}")
                ledger.update(cleanup="confirmed")
                progress["remaining_phases"][name] = "completed"
    check_seal(run)
    oracle = destination / "jobs/oracle" / results["oracle"]["trial"] / "artifacts/output"
    result = {"status": "passed", "execution_origin": current(), "producer": "harbor_engineering_acceptance_v2",
              "subject": subject(seal, run_id), "task_identity": seal["task_identity"], "harbor": "0.28.0",
              "profile": from_seal(seal).receipt(), "source": seal.get("source"),
              "docker_engine_id": engine_id, "lint_sha256": sha(destination / "lint.json"), "trials": results,
              "oracle_output": inventory(oracle, cap=OUTPUT_CAP),
              **({"runtime_closure_sha256":sha(destination/"runtime-closure.json")} if runtime_facts else {})}
    if "bootstrap_recheck" in progress:
        result["bootstrap_recheck"]=progress["bootstrap_recheck"]
    write(destination / "receipt.json", result)
    return result


def bytes_only(entries):
    return [{"path": key, "bytes": row["bytes"], "sha256": row["sha256"]}
            for key, row in sorted(entries.items()) if row["type"] == "file"]


def verify_archived_ingest_recovery(destination,seal,run_id,approval,scope):
    receipt=read(destination/"receipt.json")
    require_origin(scope,receipt)
    if scope=="offline_synthetic" or receipt["status"]!="passed":
        return
    attempt=receipt["subject"]
    if (receipt["producer"]!="harbor_output_ingest_v2" or receipt["task_identity"]!=seal["task_identity"]
            or attempt["run_id"]!=run_id or attempt["runtime_closure"]!=approval
            or read(destination/"runtime-closure.json")!=approval
            or attempt["agent_selector"]!=INGEST_SELECTOR):
        raise Invalid("Archived ingest recovery does not use the approved run and runtime")
    gate=check_trial_engineering(destination,"submission",receipt["engine_observation"],attempt,
                                 receipt["trial"],from_seal(seal))
    if gate["status"]!="passed" or gate!=receipt["engineering"]:
        raise Invalid("Archived ingest recovery evidence did not pass qualification")


def ingest(run, runtime, destination, output, expected=None, *, kind, engine_id, origin=None, run_id=None):
    task, seal = check_seal(run)
    require_engine(engine_id)
    executable = harbor_cli(runtime)
    task_source = task_receipt(executable, task)
    from .preflight import dependency_record, require_target
    live=current()!="offline_synthetic"
    target_gate={}
    if live:
        target_gate=require_target(run,runtime,task,seal,run_id or run.name,phase=kind)
    entries = inventory(output, cap=OUTPUT_CAP)
    destination.mkdir(mode=0o700)
    stage = destination / "frozen-output"
    shutil.copytree(output, stage)
    verify(stage, entries, cap=OUTPUT_CAP)
    write(destination / "output-manifest.json", entries)
    runtime_facts=dependency_record(destination,runtime,engine_id,approved=target_gate["runtime"]) if live else None
    attempt = attempt_subject(seal, run_id or run.name, INGEST_SELECTOR, kind, runtime_closure=runtime_facts,
                              output=identity(entries), output_files=entries, engine_id=engine_id, task=task)
    with verifier_serial(runtime):
        require_clean((run,runtime/"cleanup-index"))
        observation = run_trial(executable, task, destination, INGEST_SELECTOR, "submission",
                                ("--ak", f"submission_dir={stage}"),
                                attempt_subject=attempt,runtime=runtime)
    result = trial_result(destination / "jobs/submission", expected, agent=INGEST_SELECTOR,
                          task=task, task_source=task_source, submission=stage)
    observed = destination / "jobs/submission" / result["trial"]
    verify(stage, entries, cap=OUTPUT_CAP)
    check_seal(run)
    if (read(observed / "agent/submission-manifest.json") != bytes_only(entries)
            or bytes_only(inventory(observed / "artifacts/output", cap=OUTPUT_CAP)) != bytes_only(entries)):
        raise Invalid("Harbor intake or post-verifier artifacts differ from frozen output bytes")
    result.update(status="passed", run_kind=kind, task_identity=seal["task_identity"],
                  output_identity=identity(entries), output_manifest_sha256=sha(destination / "output-manifest.json"),
                  docker_engine_id=engine_id, harbor="0.28.0", engine_observation=observation,
                  source=seal.get("source"), profile=from_seal(seal).receipt())
    if origin is not None:
        result["origin"] = origin
    if "bootstrap_recheck" in target_gate:
        result["bootstrap_recheck"]=target_gate["bootstrap_recheck"]
    gate = check_trial_engineering(destination, "submission", observation, attempt, result["trial"], from_seal(seal))
    result.update(status=gate["status"], engineering=gate, subject=attempt, producer="harbor_output_ingest_v2",
                  execution_origin=current())
    write(destination / "receipt.json", result)
    if gate["status"] != "passed":
        raise Invalid(f"Harbor ingest engineering {gate['status']}: {gate['reason']}")
    return result
