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

from .harbor_observer import observe
from .profiles import from_seal
from .images import ROOT, docker_ready, local_docker_env
from .integrity import HASH, OUTPUT_CAP, Invalid, identity, inventory, read, real_directory, sha, verify, write
from .workflow import check_seal

INGEST_SELECTOR = "portable.harbor_ingest:SubmissionIngest"
TRIAL_AGENTS = {"oracle": "oracle", "nop": "nop", INGEST_SELECTOR: "submission-ingest"}


def harbor_cli(runtime):
    receipt = read(runtime / "bootstrap.json")
    executable = runtime.resolve() / "venv/bin/harbor"
    if receipt.get("profile") != "macos-arm64" or not executable.is_file():
        raise Invalid("run the pinned Mac bootstrap first")
    version = subprocess.check_output([str(executable), "--version"], text=True, timeout=20).strip()
    if version.split()[-1] != "0.28.0":
        raise Invalid("Harbor CLI must be exactly 0.28.0")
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


def command(executable, args, destination, *, env=None):
    with destination.open("x") as log:
        subprocess.run([str(executable), *args], cwd=ROOT, env=harbor_env() if env is None else env,
                       check=True, stdout=log, stderr=subprocess.STDOUT)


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


def trial_result(job, expected=None, *, agent, task, task_source, submission=None):
    results = list(job.glob("*/result.json"))
    if len(results) != 1:
        raise Invalid("expected one official Harbor trial result")
    result, = results
    real_directory(result.parent)
    trial = official_object(read(result), "trial")
    if type(trial.get("schema_version")) is not int or trial["schema_version"] != 1:
        raise Invalid("unsupported Harbor trial result schema")
    verifier = trial.get("verifier_result")
    rewards = verifier.get("rewards") if isinstance(verifier, dict) else None
    if not isinstance(rewards, dict) or set(rewards) != {"reward"}:
        raise Invalid("Harbor trial did not publish one official reward")
    summary = {key: trial[key] for key in
               ("reward_valid", "exception_info", "step_results", "started_at", "finished_at", "agent_info")
               if key in trial}
    summary["reward"] = rewards["reward"]
    official_validity(summary, TRIAL_AGENTS[agent])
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
    checksum = task_source["checksum"]
    kwargs = {} if submission is None else {"submission_dir": str(submission)}
    if (trial.get("trial_name") != result.parent.name or config.get("trial_name") != result.parent.name
            or trial.get("trial_uri") != result.parent.resolve().as_uri()
            or trial.get("task_name") != task_source["name"] or trial.get("task_checksum") != checksum
            or not HASH.fullmatch(checksum) or task_id != {"path": task_path}
            or task_config.get("path") != task_path or environment.get("type") != "docker"
            or agent_config.get("name") != agent or agent_config.get("import_path") is not None
            or agent_config.get("kwargs") != kwargs):
        raise Invalid("Harbor result does not match the selected trial, task, agent configuration or input")
    return {**summary, "trial_id": trial_id, "task_checksum": checksum, "task_name": task_source["name"],
            "trial_result_sha256": sha(result), "trial_result": result.relative_to(job).as_posix(),
            "trial": result.parent.name, "agent_selector": agent}


def run_trial(executable, task, destination, agent, name, extra=(), *, public=False):
    args = ["run", "-p", str(task), "-e", "docker", "-a", agent, *extra, "-n", "1", "-k", "1",
            "--jobs-dir", str(destination / "jobs"), "--job-name", name, "--force-build"]
    observation = destination / (name + "-runtime")
    tmp = observation / "tmp"
    tmp.mkdir(mode=0o700, parents=True)
    env = harbor_env(tmp)
    resolved = subprocess.check_output([sys.executable, "-I", "-c",
                                       "import tempfile; print(tempfile.gettempdir())"],
                                      text=True, env=env).strip()
    if Path(resolved) != tmp or Path(resolved).resolve() != tmp.resolve():
        raise Invalid("Harbor process did not resolve the attempt-local TMPDIR")
    write(destination / (name + "-command.json"),
          {"argv": [str(executable), *args], "tempfile_gettempdir": resolved})
    with observe(destination / "jobs" / name, observation, env, public=public):
        command(executable, args, destination / (name + ".log"), env=env)
    return {"observer_sha256": sha(observation / "observer.json")}


def require_engine(expected):
    engine = docker_ready()
    if not expected or engine != expected:
        raise Invalid("Harbor and the learner must use the Docker engine in the audited build receipt")
    return engine


def baselines(run, runtime, destination, *, engine_id):
    task, seal = check_seal(run)
    require_engine(engine_id)
    executable = harbor_cli(runtime)
    task_source = task_receipt(executable, task)
    profile = from_seal(seal)
    destination.mkdir(mode=0o700)
    with verifier_serial(runtime):
        tmp = destination / "lint-tmp"
        tmp.mkdir(mode=0o700)
        command(executable, ["lint", "--extend-select", "ALL", "--json", str(task)], destination / "lint.json",
                env=harbor_env(tmp))
        if json.loads((destination / "lint.json").read_text()) != []:
            raise Invalid("Harbor ALL lint reported findings")
        results = {}
        for name, expected in (("oracle", 1), ("nop", 0)):
            observations = run_trial(executable, task, destination, name, name,
                                     public=profile.harbor_network == "public")
            results[name] = trial_result(destination / "jobs" / name, expected, agent=name,
                                         task=task, task_source=task_source)
            results[name]["engine_observation"] = observations
    check_seal(run)
    oracle = destination / "jobs/oracle" / results["oracle"]["trial"] / "artifacts/output"
    result = {"status": "passed", "task_identity": seal["task_identity"], "harbor": "0.28.0",
              "profile": from_seal(seal).receipt(), "source": seal.get("source"),
              "docker_engine_id": engine_id, "lint_sha256": sha(destination / "lint.json"), "trials": results,
              "oracle_output": inventory(oracle, cap=OUTPUT_CAP)}
    write(destination / "receipt.json", result)
    return result


def bytes_only(entries):
    return [{"path": key, "bytes": row["bytes"], "sha256": row["sha256"]}
            for key, row in sorted(entries.items()) if row["type"] == "file"]


def ingest(run, runtime, destination, output, expected=None, *, kind, engine_id, origin=None):
    task, seal = check_seal(run)
    require_engine(engine_id)
    executable = harbor_cli(runtime)
    task_source = task_receipt(executable, task)
    entries = inventory(output, cap=OUTPUT_CAP)
    destination.mkdir(mode=0o700)
    stage = destination / "frozen-output"
    shutil.copytree(output, stage)
    verify(stage, entries, cap=OUTPUT_CAP)
    write(destination / "output-manifest.json", entries)
    with verifier_serial(runtime):
        observation = run_trial(executable, task, destination, INGEST_SELECTOR, "submission",
                                ("--ak", f"submission_dir={stage}"),
                                public=from_seal(seal).harbor_network == "public")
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
    write(destination / "receipt.json", result)
    return result
