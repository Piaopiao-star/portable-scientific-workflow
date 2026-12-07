"""Run the published spatial-domain example without a model call."""
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from .evidence_origin import current, require_origin
from .acceptance import baselines, ingest, trial_result, verify_baselines_receipt
from .images import ROOT, docker_ready, fresh_build, verified_build
from .integrity import Invalid, identity, inventory, read, real_directory, sha, verify, write
from .runtime import component_codex, component_python, download_spatial
from .workflow import check_seal, seal_task
from .profiles import OFFICIAL, PROFILES, from_seal
from .task_modes import task_modes

EXAMPLE = ROOT / "examples/spatial-domain"
OFFICIAL_TASK = ROOT / "tasks/life-sciences/biology/spatial-domain"


def prepare(run, runtime, seed_file=None, *, profile_name=OFFICIAL, bootstrap=None):
    runtime_pin = read(runtime / "bootstrap.json")
    interpreter = component_python(runtime)
    if subprocess.check_output([str(interpreter), "--version"], text=True).strip() != runtime_pin["python"]:
        raise Invalid("prepare requires the bootstrapped interpreter")
    run.parent.mkdir(parents=True, exist_ok=True)
    real_directory(run.parent)
    run.mkdir(mode=0o700)
    if bootstrap is not None:
        from .preflight import bootstrap_reference

        source,expected=bootstrap
        bootstrap=bootstrap_reference(run,source,expected,runtime,PROFILES[profile_name],phase="prepare-inputs")
    private = run / "private"
    private.mkdir(mode=0o700)
    task = run / "draft/task"
    shutil.copytree(OFFICIAL_TASK if profile_name == OFFICIAL else EXAMPLE / "task", task, ignore=shutil.ignore_patterns("__pycache__"))
    raw = private / "raw"
    if seed_file is not None:
        token = seed_file.read_text().strip()
        if len(token) != 32 or any(c not in "0123456789abcdef" for c in token):
            raise Invalid("seed file must contain 32 lowercase hex digits")
        (private / "prepare-seed.hex").write_text(token + "\n")
    download_spatial(EXAMPLE, raw, runtime / "raw-downloads")
    env = os.environ.copy()
    env.update(PYTHONDONTWRITEBYTECODE="1", OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1",
               MKL_NUM_THREADS="1", NUMEXPR_NUM_THREADS="1")
    with (run / "prepare.log").open("x") as log:
        subprocess.run([str(interpreter), "-I", "-B", str(EXAMPLE / "prepare_inputs.py"),
                        "--raw", str(raw), "--private", str(private), "--task", str(task)],
                       env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    task_modes(task, prepare=True)
    write(private / "manifest.json", inventory(private))
    seal = seal_task(run, example={"name": "spatial-domain", "origin": "pinned sourced example",
                                   "data_lock_sha256": sha(EXAMPLE / "data.lock.json"),
                                   "prep_runtime": runtime_pin,
                                   "seed_commitment": read(private / "data-provenance.json")[
                                       "preparation_seed_commitment"]}, profile_name=profile_name)
    result = {"status": "passed", "run_kind": "example_preparation_inputs_v2", "task_identity": seal["task_identity"],
              "science_controls": "not_run", "bootstrap": bootstrap,
              "not_historical_identity": True, "original_sources": 29, "execution_origin": current(), "profile": seal["profile"],
              "backend": seal.get("backend"), "seal_file_sha256": sha(run / "frozen/seal.json"),
              "source": seal["source"], "data": seal["data"],
              "public_identity": seal["hashes"]["public"],
              "private_manifest_sha256": sha(private / "manifest.json"),
              "prepare_log_sha256": sha(run / "prepare.log")}
    write(run / "prepare.json", result)
    return result


def science_controls(run, runtime, task, seal, run_id):
    from .preflight import require_target
    gate=require_target(run,runtime,task,seal,run_id,phase="science-controls")
    if (seal.get("example") or {}).get("name")!="spatial-domain":
        raise Invalid("Published engineering controls apply only to the spatial example")
    interpreter=component_python(runtime)
    env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1",
         "MKL_NUM_THREADS":"1","NUMEXPR_NUM_THREADS":"1"}
    with (run / "scientific-controls.log").open("x") as log:
        controls = [str(interpreter), "-I", "-B", str(EXAMPLE / "scientific_controls.py"),
                    "--evidence", str(run / "scientific-controls")]
        subprocess.run(controls, env={**env, "PORTABLE_CONTROL_TASK": str(run / "frozen/task")},
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    check_seal(run)
    if from_seal(seal).name == OFFICIAL:
        subprocess.run([str(interpreter), "-B", "-m", "portable.scientific_equivalence",
                        str(run / "frozen/task"), str(run / "scientific-equivalence")],
                       cwd=ROOT, env=env, check=True)
    result={"kind":"same_input_controls_v1","status":"passed","execution_origin":current(),
            "task_identity":seal["task_identity"],"run_id":run_id,
            "target_preflight_sha256":sha(run/"target-preflight/RESULT.json"),
            "metrics_sha256":sha(run/"scientific-controls/metrics.json"),
            "controls_log_sha256":sha(run/"scientific-controls.log")}
    if "bootstrap_recheck" in gate:
        result["bootstrap_recheck"]=gate["bootstrap_recheck"]
    if from_seal(seal).name==OFFICIAL:
        result["equivalence_sha256"]=sha(run/"scientific-equivalence/RESULT.json")
    write(run/"science-controls.json",result)
    return result


def register(run, seal, phase, relative):
    from .readiness import subject
    from .integrity import HASH

    path = run / "reproduction.json"
    binding = subject(seal, run.name)
    record = read(path) if path.is_file() else {"schema": 1, "producer": "portable_reproduction_controller",
                                               "subject": binding, "proofs": {}, "execution_origin": current()}
    require_origin(current(), record)
    if phase != "technical_structure":
        require_origin(current(), read(run / relative))
    if (record["subject"] != binding or record["producer"] != "portable_reproduction_controller" or record["schema"] != 1
            or phase in record["proofs"] or not all(HASH.fullmatch(value) for value in record["proofs"].values())):
        raise Invalid("Reproduction record does not match this frozen run or already has that phase")
    checksum = sha(run / relative)
    record["proofs"][phase] = checksum
    write(path, record)
    return checksum


def validate_official(run, task, seal, runtime):
    from .delivery import export_task
    from .official import VENDOR, check_official, verify_official_receipt

    with TemporaryDirectory(dir=run.parent) as scratch:
        export = export_task(run, Path(scratch) / "export")
        destination = run / "official-validation/0001/checks"
        result = check_official(Path(export["task_root"]), VENDOR, destination, runtime)
    checksum = sha(destination / "RESULT.json")
    verify_official_receipt(destination, seal, task, run.name, checksum)
    register(run, seal, "technical_structure", "official-validation/0001/checks/RESULT.json")
    return {**result, "official_receipt_sha256": checksum}



def reproduce(run,runtime,phase,seed_file,profile_name=OFFICIAL, *, bootstrap_run=None, bootstrap_sha=None):
    from . import preflight
    from .evidence_origin import CONTROLLER

    if phase in {"prepare","prepare-inputs"}:
        reference=(bootstrap_run,bootstrap_sha) if current()==CONTROLLER else None
        return prepare(run,runtime,seed_file,profile_name=profile_name,bootstrap=reference)
    task, seal = check_seal(run)
    profile = from_seal(seal, profile_name)
    preparation = read(run / "prepare.json")
    require_origin(current(), preparation)
    if preparation["task_identity"] != seal["task_identity"] or (
            preparation.get("profile") != seal.get("profile")):
        raise Invalid("example preparation receipt differs from the task freeze")
    if phase == "official":
        return validate_official(run, task, seal, runtime)
    if phase == "target-preflight":
        return preflight.target(run,runtime,task,seal,run.name,bootstrap_run,bootstrap_sha)
    if phase == "science-controls":
        return science_controls(run,runtime,task,seal,run.name)
    options={}
    if current()==CONTROLLER:
        if phase in {"helper","build"}:
            source=preparation["bootstrap"]
            options["bootstrap_recheck"]=preflight.bootstrap_reference(run,Path(source["root"]),source["sha256"],runtime,profile,
                                          phase=phase,run_id=run.name,task_identity=seal["task_identity"])
        elif phase in {"comparator","fixture","public-boundary-fixture"}:
            gate=preflight.require_target(run,runtime,task,seal,run.name,phase=phase)
            options["bootstrap_recheck"]=gate["bootstrap_recheck"]
    if phase == "comparator":
        if profile.name != OFFICIAL:
            raise Invalid("comparator belongs to the official profile")
        interpreter = component_python(runtime)
        command = [str(interpreter), "-I", "-B", str(task / "authoring/evidence/comparator.py"),
                   "--task", str(task), "--destination", str(run / "comparator"),
                   "--task-identity", seal["task_identity"]]
        subprocess.run(command, cwd=ROOT, check=True)
        check_seal(run)
        result=read(run / "comparator/RESULT.json")
        if options:
            write(run/"comparator/admission.json",{"execution_origin":current(),
                    "product_sha256":sha(run/"comparator/RESULT.json"),**options})
        return {**result,**options,"profile":profile.receipt(),"source":seal["source"]}
    engine_id = docker_ready()
    from .judge.public_boundary import prepare_helper, verify_helper

    if phase == "helper":
        return prepare_helper(run, seal, run.name, engine_id, **options)
    if phase == "build":
        if profile.name == OFFICIAL:
            verify_helper(run / "public-helper.json", seal, run.name, engine_id, live=True)
        result = fresh_build(task, seal, run / "build", **options)
        if profile.name == OFFICIAL:
            register(run, seal, "build", "build/receipt.json")
        return result
    build = verified_build(task, seal, run / "build")
    if build.get("docker_engine_id") != engine_id:
        raise Invalid("current Docker engine differs from the audited build receipt")
    if phase == "public-boundary-fixture":
        from .judge.public_fixture import exercise

        from .judge.public_fixture import verify_public_fixture

        helper = verify_helper(run / "public-helper.json", seal, run.name, engine_id, live=True)
        result = exercise(task/"environment/public",seal,build,run.name,run/"public-boundary-fixture",**options)
        digest = sha(run / "public-boundary-fixture/RESULT.json")
        verify_public_fixture(run / "public-boundary-fixture", seal, run.name, digest, build, helper_image=helper["image"]["id"])
        register(run, seal, "network_isolation", "public-boundary-fixture/RESULT.json")
        return {**result,**options}
    if phase == "fixture":
        interpreter = component_python(runtime)
        subprocess.run([str(interpreter), "-B", "-m", "portable.judge.fixture", str(run / "fixture"),
                        "--build-receipt", str(run / "build/receipt.json"), "--task-root", str(task), "--codex-bin",
                        str(component_codex(runtime))], cwd=ROOT, check=True)
        subprocess.run([str(interpreter), "-B", "-m", "portable.auth.test_auth_preflight",
                        "--evidence", str(run / "auth-fixture")], cwd=ROOT, check=True,
                       env={**os.environ, "PORTABLE_CODEX_BIN": str(component_codex(runtime)),
                            "PORTABLE_AUTH_WORK_ROOT": str(runtime)})
        result = {"status": "passed", "run_kind": "no_model_fixture", "image_id": build["image_id"],
                  "synthetic_transport_network": "none",
                  "profile": profile.receipt(), "source": seal["source"],
                  "fixture_sha256":sha(run/"fixture/RESULT.json"),**options}
        write(run / "fixture.json", result)
        return result
    if phase == "baselines":
        if profile.name == OFFICIAL:
            from .official import verify_official_receipt

            proof = read(run / "reproduction.json")["proofs"]
            verify_official_receipt(run / "official-validation/0001/checks", seal, task, run.name, proof["technical_structure"])
            verify_helper(run / "public-helper.json", seal, run.name, engine_id, live=True)
        result = baselines(run, runtime, run / "acceptance", engine_id=engine_id)
        if profile.name == OFFICIAL:
            verify_baselines_receipt(run / "acceptance", seal, run.name, sha(run / "acceptance/receipt.json"), task=task)
            register(run, seal, "runtime_reproduction", "acceptance/receipt.json")
        return result
    if phase == "comparator-ingest":
        if profile.name != OFFICIAL:
            raise Invalid("comparator score belongs to the official profile")
        proof = read(run / "comparator/RESULT.json")
        root = run / "comparator/output"
        if (proof["task_identity"] != seal["task_identity"] or proof["status"] != "completed"
                or proof["selection_sha256"] != sha(run / "comparator/selection.json")
                or {item.name: sha(item) for item in root.iterdir()} != proof["output"]
                or type(proof["local_score"]) is not int or proof["local_score"] not in (0, 1)):
            raise Invalid("author comparator inputs or output identities changed")
        return ingest(run, runtime, run / "comparator-harbor", root, expected=proof["local_score"],
                      kind="author_comparator_ingest", engine_id=engine_id,
                      origin={"comparator_result_sha256": sha(run / "comparator/RESULT.json"),
                              "selection_sha256": proof["selection_sha256"]})
    return oracle_reingest(run, runtime, task, seal, engine_id, run.name)


def oracle_reingest(run, runtime, task, seal, engine_id, run_id):
    profile = from_seal(seal)
    baseline_receipt = run / "acceptance/receipt.json"
    proof = read(baseline_receipt)
    recorded = proof["trials"]["oracle"]
    if (proof["task_identity"] != seal["task_identity"] or proof["status"] != "passed"
            or proof["docker_engine_id"] != engine_id or from_seal(proof) != profile
            or proof.get("source") != seal.get("source")):
        raise Invalid("no valid Oracle from this task and Docker engine")
    job = run / "acceptance/jobs/oracle"
    oracle = trial_result(job, 1, agent="oracle", task=task,
                          task_source={"name": recorded["task_name"], "checksum": recorded["task_checksum"]})
    verify_baselines_receipt(run / "acceptance", seal, run_id, sha(baseline_receipt), task=task)
    if oracle != {key: value for key, value in recorded.items() if key not in {"engine_observation", "engineering"}}:
        raise Invalid("Oracle official result changed before ingest")
    output = job / oracle["trial"] / "artifacts/output"
    verify(output, proof["oracle_output"])
    origin = {"oracle_trial_id": oracle["trial_id"], "oracle_trial_result_sha256": oracle["trial_result_sha256"],
              "baseline_receipt_sha256": sha(baseline_receipt)}
    return ingest(run, runtime, run / "oracle-replay", output, expected=1,
                  kind="oracle_output_reingest", engine_id=engine_id, origin=origin, run_id=run_id)
