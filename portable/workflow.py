"""Trusted workflow state and model-evidence exchange."""
from contextlib import contextmanager
import hashlib
import fcntl
import os
import re
from pathlib import Path
import shutil
import tomllib
from uuid import UUID, uuid4

from .integrity import (HASH, OUTPUT_CAP, PUBLIC_CAP, Blocked, Invalid, identity, inventory, parse,
                        path_key, private_fingerprints, read, real_directory, regular, sha,
                        subtree, validate, verify, write)

from .evidence_origin import current
from .profiles import LEGACY, OFFICIAL, PROFILES, backend_contract, from_seal

ROLES = {"Lead": ("gpt-6-astra", "ultra"), "Builder": ("gpt-6.2-sol", "high"),
         "Judge": ("gpt-6.2-sol", "high"), "Reviewer": ("gpt-6-astra", "ultra")}
RESOURCES = {
    "learner_seconds": 7200, "learner_cpus": 4, "learner_memory_bytes": 8 * 1024**3,
    "learner_swap_bytes": 0, "learner_gpus": 0, "submission_bytes": OUTPUT_CAP,
    "public_bytes": PUBLIC_CAP, "verifier_seconds": 120, "verifier_cpus": 2,
    "verifier_memory_bytes": 2 * 1024**3,
}
ROLE_FILES = {
    "Lead": {"research.md", "sources.json", "plan.md"},
    "Builder": {"handoff.md", "scientific-controls.json"},
    "Reviewer": {"review.md", "decision.json"},
}


def init(run, config, profile_name=LEGACY):
    record = read(config)
    profile = PROFILES[profile_name]
    if profile_name == OFFICIAL:
        from .official import validate_config
        validate_config(record)
    elif not isinstance(record, dict) or set(record) != {"name", "domain", "question"} or not all(
            isinstance(value, str) and value.strip() for value in record.values()):
        raise Invalid("config requires nonempty name, domain, question")
    root = real_directory(run.parent)
    run = root / run.name
    run.mkdir(mode=0o700)
    for folder in ("role-exports", "roles", "draft", "private"):
        (run / folder).mkdir(mode=0o700)
    write(run / "config.json", record)
    write(run / "state.json", {"schema": 1, "state": "initialized", "revision": 1,
                              "config_sha256": sha(run / "config.json"), "history": [],
                              "id": uuid4().hex, "profile": profile.receipt(), "execution_origin": current()})


def import_prepared_engineering(run, source, *, expected_receipt, expected_seal):
    """Build a fresh engineering-only controller state from this source's prepared input."""
    from .evidence_origin import evidence_origin, require_origin
    from .official import source_identity
    from .profiles import backend_contract
    from .readiness import subject

    from tempfile import TemporaryDirectory

    source = real_directory(source)
    run = real_directory(run.parent) / run.name
    if run.exists() or run.is_symlink() or run.is_relative_to(source) or source.is_relative_to(run):
        raise Invalid("Engineering import needs a new independent run root")
    allowed = {"draft", "frozen", "private", "prepare.json", "prepare.log", "bootstrap-rechecks", "scientific-controls",
               "scientific-controls.log", "scientific-equivalence", "phase-status"}
    original = prepared_inventory(source, allowed)
    task, seal = check_seal(source)
    profile = from_seal(seal, OFFICIAL)
    prepare, original_seal = source / "prepare.json", source / "frozen/seal.json"
    if not HASH.fullmatch(expected_receipt) or not HASH.fullmatch(expected_seal) or (
            sha(prepare) != expected_receipt or sha(original_seal) != expected_seal):
        raise Invalid("The externally fixed preparation receipt or seal does not match")
    built = read(prepare)
    require_origin(current(), built)
    if current()=="live_controller":
        from .preflight import verify_bootstrap_recheck

        reference=built["bootstrap"]
        verify_bootstrap_recheck(source,reference,profile,phase="prepare-inputs",run_id=None,
                                task_identity=None,origin=current())
        if set((source/"bootstrap-rechecks").iterdir())!={source/"bootstrap-rechecks"/reference["recheck"]["id"]}:
            raise Invalid("Prepared engineering inputs must contain only their own bootstrap reuse")
    elif any(name.startswith("bootstrap-rechecks") for name in original):
        raise Invalid("Offline prepared inputs cannot carry production bootstrap reuse evidence")
    inputs_only=built.get("run_kind")=="example_preparation_inputs_v2"
    controls={"prepare.json":expected_receipt,"prepare.log":built.get("prepare_log_sha256")}
    if inputs_only:
        if built.get("science_controls")!="not_run" or any(name.startswith(("scientific-controls","scientific-equivalence"))
                                                           for name in original):
            raise Invalid("Prepared inputs cannot claim or carry later science controls")
    else:
        controls.update({"scientific-controls/metrics.json":built.get("science_controls_sha256"),
                         "scientific-equivalence/RESULT.json":built.get("scientific_equivalence_sha256"),
                         "scientific-controls.log":built.get("controls_log_sha256")})
    if (seal["role_backed"] is not False or seal["source"] != source_identity() or seal.get("backend") != backend_contract(profile)
            or (seal.get("example") or {}).get("name") != "spatial-domain"
            or built.get("status") != "passed" or built.get("run_kind") not in {"example_preparation","example_preparation_inputs_v2"}
            or (current()=="live_controller" and not inputs_only)
            or built.get("source") != seal["source"] or built.get("profile") != seal["profile"]
            or built.get("backend") != seal["backend"] or built.get("seal_file_sha256") != expected_seal
            or built.get("data") != seal["data"] or built.get("task_identity") != seal["task_identity"]
            or built.get("public_identity") != seal["hashes"]["public"] or built.get("original_sources") != 29
            or built.get("private_manifest_sha256") != sha(source / "private/manifest.json")
            or any(sha(source / name) != expected for name, expected in controls.items())):
        raise Invalid("The input is not the current official standalone prepared instance")

    run_id = uuid4().hex
    binding = {"prepared_subject": subject(seal, source.name), "subject": subject(seal, run_id),
               "prepared_receipt_sha256": expected_receipt, "seal_file_sha256": expected_seal,
               "control_sha256": controls, "execution_origin": evidence_origin(built),
               "role_backed": False, "scope": "engineering_prepared_import"}
    config = {"scope": "engineering_only", "kind": "prepared_spatial_domain", "source": seal["source"]}
    with TemporaryDirectory(dir=run.parent, prefix=".portable-prepared-") as scratch:
        stage = Path(scratch)
        (stage / "frozen").mkdir(mode=0o700)
        shutil.copytree(task, stage / "frozen/task")
        shutil.copytree(source / "private", stage / "private")
        shutil.copy2(original_seal, stage / "frozen/seal.json")
        for key in controls:
            (stage / key).parent.mkdir(exist_ok=True)
            shutil.copy2(source / key, stage / key)
        check_seal(stage)
        for name in ("frozen", "private"):
            if prepared_inventory(stage / name) != prepared_inventory(source / name):
                raise Invalid("Prepared engineering content or modes changed during transfer")
        if (prepared_inventory(source, allowed) != original or sha(stage / "frozen/seal.json") != expected_seal
                or any(sha(stage / name) != expected for name, expected in controls.items())):
            raise Invalid("Prepared engineering source changed during staging")
        write(stage / "config.json", config)
        write(stage / "engineering-import.json", binding)
        state = {"schema": 1, "state": "task_frozen", "revision": 1, "history": [], "id": run_id,
                 "profile": seal["profile"], "execution_origin": current(), "engineering_only": True, "proof": {},
                 "run_kind": "engineering_prepared_import",
                 "task_identity": seal["task_identity"], "seal_sha256": expected_seal,
                 "config_sha256": sha(stage / "config.json"), "engineering_import_sha256": sha(stage / "engineering-import.json")}
        # mkdir reserves the previously nonexistent path. Publish authoritative state last.
        run.mkdir(mode=0o700)
        for item in stage.iterdir():
            item.rename(run / item.name)
        write(run / "state.json", state)
    return {"status": "prepared_engineering_imported", **binding}


def prepared_inventory(root, allowed=None):
    import stat

    entries = inventory(root, cap=24 * 1024**3)
    names = {name.split("/", 1)[0] for name in entries}
    if allowed is not None:
        if names - allowed or not {"draft","frozen","private","prepare.json"} <= names:
            raise Invalid("Unapproved material mixed into the standalone preparation")
        if any(name not in {"phase-status", "phase-status/prepare.json","phase-status/prepare-inputs.json"}
               for name in entries if name.startswith("phase-status")):
            raise Invalid("Prepared input contains a prior runtime stage")
        if any(name != "frozen/seal.json" and name != "frozen/task" and not name.startswith("frozen/task/")
               for name in entries if name.startswith("frozen/")):
            raise Invalid("Unapproved material in the prepared frozen root")
    return {name: {**row, "mode": stat.S_IMODE((root / name).lstat().st_mode)} for name,row in entries.items()}


def require_role_backed(state):
    if state.get("engineering_only") or state.get("run_kind") == "engineering_prepared_import" or "engineering_import_sha256" in state:
        raise Blocked("Engineering-only imports cannot authorize model roles or scientific admission")


@contextmanager
def locked(run):
    run = real_directory(run)
    lock = os.open(run / ".controller.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock, "wb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        state = read(run / "state.json")
        from_seal(state)
        if state["config_sha256"] != sha(run / "config.json"):
            raise Invalid("run config changed")
        import_path = run / "engineering-import.json"
        engineering = state.get("run_kind") == "engineering_prepared_import"
        if (engineering or import_path.exists() or import_path.is_symlink()
                or state.get("engineering_only") or "engineering_import_sha256" in state):
            if (not engineering or state.get("engineering_only") is not True
                    or read(run / "config.json").get("kind") != "prepared_spatial_domain"
                    or state.get("engineering_import_sha256") != sha(import_path)):
                raise Invalid("The imported engineering lineage changed")
        yield run, state


def require(state, *allowed):
    if state["state"] not in allowed:
        raise Invalid(f"state {state['state']} cannot perform this action; expected {', '.join(allowed)}")


def move(run, state, target, **details):
    state.update(details)
    state["state"] = target
    state["history"].append({"revision": state["revision"], "state": target})
    write(run / "state.json", state)
    return state


def reviewer_lineage(session, turn_id, starts, completions, observed, first_record):
    # SessionMeta in Codex 0.174.0 omits None lineage fields and false attached_thread.
    version, thread = session.get("cli_version"), session.get("id")
    try:
        root_thread = str(UUID(thread)) == thread and session.get("session_id") == thread
    except (AttributeError, TypeError, ValueError):
        root_thread = False
    if version != "0.174.0" or not root_thread or not first_record:
        raise Invalid("unknown Reviewer lineage: require a full Codex 0.174.0 root-thread rollout")
    for field in ("forked_from_id", "forked_from_ordinal_exclusive", "parent_thread_id", "history_base",
                  "subagent_history_start_ordinal"):
        if session.get(field) is not None:
            raise Invalid(f"Reviewer has inherited thread history ({field})")
    if session.get("attached_thread", False) is not False:
        raise Invalid("Reviewer thread is attached to another thread")
    if observed != {turn_id} or starts != [turn_id] or completions != [turn_id]:
        raise Invalid("Reviewer must use the only completed turn in a new thread")
    return {"status": "verified", "source": "Codex 0.174.0 SessionMeta and full rollout",
            "session_id": thread, "forked_from_id": None, "prior_turns": 0}


def turn_evidence(role, rollout, *, turn_id, launch=None, expected_claim=None):
    regular(rollout)
    session = selected = completion = None
    starts, completions, observed = [], [], set()
    record_hashes = {}
    raw_digest = hashlib.sha256()
    failed = first_record = False
    with rollout.open("rb") as stream:
        for line_number, line in enumerate(stream, 1):
            raw_digest.update(line)
            row = parse(line)
            payload = row.get("payload", {})
            record_kind = row.get("type")
            if record_kind == "session_meta":
                if session is not None:
                    raise Invalid("repeated session_meta in rollout")
                session, first_record = payload, line_number == 1
                record_hashes["session_meta"] = hashlib.sha256(line).hexdigest()
            if record_kind == "turn_context":
                observed.add(payload.get("turn_id"))
                if payload.get("turn_id") == turn_id:
                    if selected is not None:
                        raise Invalid("repeated turn_context")
                    selected = payload
                    record_hashes["turn_context"] = hashlib.sha256(line).hexdigest()
            if record_kind != "event_msg":
                continue
            event, event_id = payload.get("type"), payload.get("turn_id")
            if event in ("task_started", "turn_started"):
                starts.append(event_id)
                if event_id == turn_id and payload.get("root_turn_id", turn_id) != turn_id:
                    failed = True
            if event in ("task_complete", "turn_completed"):
                completions.append(event_id)
                if event_id == turn_id:
                    if completion is not None:
                        raise Invalid("repeated turn completion")
                    completion = payload
                    record_hashes["completion"] = hashlib.sha256(line).hexdigest()
            if event_id == turn_id:
                failed |= event in {"turn_aborted", "task_failed", "model_rerouted"}
    model, effort = ROLES[role]
    actual = {"model": (selected or {}).get("model", "unknown"),
              "effort": (selected or {}).get("effort", "unknown"),
              "provider": (session or {}).get("model_provider", "unknown")}
    expected = {"model": model, "effort": effort}
    if (not session or not session.get("id") or completion is None or completion.get("error") is not None
            or failed or actual != {**expected, "provider": "openai"}):
        raise Invalid(f"missing successful completion or actual turn model mismatch: {actual}")
    if expected_claim is not None:
        completion_text = completion.get("last_agent_message")
        if not isinstance(completion_text, str) or parse(completion_text.strip()) != expected_claim:
            raise Invalid("completed role turn did not attest this exact request and artifact manifest")
    lineage = reviewer_lineage(session, turn_id, starts, completions, observed, first_record) if role == "Reviewer" else "not_checked"
    layers = {"requested": {**expected, "source": "workflow policy"}, "effective": "unknown"}
    if launch:
        info = read(launch).get("result", {}).get("worker", {}).get("startOptions", {}).get("launch", {})
        for item in ("requested", "effective"):
            observed_config = {key: info.get(item, {}).get(key) or "unknown" for key in expected}
            if any(value not in ("unknown", expected[key]) for key, value in observed_config.items()):
                raise Invalid(f"Orca {item} model mismatch: {observed_config}")
            layers[item] = {**observed_config, "source": "Orca worker-show"}
        layers["launch_sha256"] = sha(launch)
    return {**layers, "actual_turn_context": actual, "thread_id": session["id"], "turn_id": turn_id,
            "raw_rollout_sha256": raw_digest.hexdigest(), "record_sha256": record_hashes,
            "lineage": lineage, "artifact_attestation": expected_claim, "status": "completed"}


def check_role_thread(run, state, evidence, *, current_role_dir=None, require_judge=True):
    thread = evidence["thread_id"]
    for role_name, expected in state.get("role_import_sha256", {}).items():
        path_key(role_name)
        if "/" in role_name:
            raise Invalid("malformed stored role identity")
        role_dir = run / "roles" / role_name
        if role_dir == current_role_dir:
            continue
        if identity(inventory(role_dir)) != expected:
            raise Invalid("previous role evidence changed")
        if read(role_dir / "model.json")["thread_id"] == thread:
            raise Invalid("role thread has already been used by this run")
    if (run/"role-controls/receipt.json").is_file() and read(run/"role-controls/receipt.json")["model"]["thread_id"]==thread:
        raise Invalid("Cannot reuse the post-preflight Builder thread")
    risk_records=[run/"risk-review/receipt.json",run/"target-risk-review/receipt.json",
                  *(run/"revisions").glob("*/risk-review/receipt.json"),
                  *(run/"revisions").glob("*/target-risk-review/receipt.json")]
    if any(risk.is_file() and read(risk)["model"]["thread_id"]==thread for risk in risk_records):
        raise Invalid("Reviewer cannot reuse a public-risk thread")
    judges = [run / "judge/receipt/receipt.json", *(run / "revisions").glob("*/judge/receipt/receipt.json")]
    for judge in judges:
        if not judge.is_file():
            if require_judge and judge == judges[0]:
                raise Invalid("current Judge identity evidence is missing")
            continue
        judge_thread = read(judge).get("thread_id")
        if require_judge and judge == judges[0] and not judge_thread:
            raise Invalid("current Judge thread identity is unknown")
        if judge_thread == thread:
            raise Invalid("Reviewer cannot reuse a Judge thread")


def score_directory(run, state):
    number = state.get("accepted_score_attempt")
    if type(number) is not int or number < 1:
        raise Invalid("no accepted official scoring attempt")
    return run / "score-attempts" / f"{number:04d}" / "harbor"


def reviewer_subject(run, state, seal, proof):
    judge_path = run / "judge/receipt/receipt.json"
    score_path = score_directory(run, state) / "receipt.json"
    judge, score = read(judge_path), read(score_path)
    output_identity = identity(proof["judge_output"])
    if (classify(judge, score) != "hard" or judge.get("task_identity") != seal["task_identity"]
            or score.get("task_identity") != seal["task_identity"] or score["output_identity"] != output_identity):
        raise Invalid("Reviewer requires a valid hard score for the same frozen Judge and output")
    return {"judge_receipt": sha(judge_path), "judge_thread": judge["thread_id"],
            "score_receipt": sha(score_path), "output_identity": output_identity}


def reviewer_request(run, state, header):
    _, seal, proof = frozen(run, state)
    expected = reviewer_subject(run, state, seal, proof)
    if (header.get("role"), header.get("revision"), header.get("task_identity"), header.get("review_subject")) != (
            "Reviewer", state["revision"], seal["task_identity"], expected):
        raise Invalid("Reviewer request does not match the frozen Judge and accepted score")
    return expected


def verify_request(run, state, role, request):
    saved = state["role_requests"][role]
    exported = run / saved["path"]
    if request != exported / "request.json" or sha(request) != saved["sha256"]:
        raise Invalid("role request differs from the controller's export")
    header = read(request)
    current = inventory(exported)
    del current["request.json"]
    if current != validate(header["inputs"]):
        raise Invalid("role input bundle changed")
    return saved, header


def export_role(run, state, role):
    require_role_backed(state)
    allowed = {"Lead": "initialized", "Builder": "plan_frozen", "Reviewer": "hard_pending_review"}
    require(state, *(("plan_frozen","plan_technical_draft") if role=="Builder" else (allowed[role],)))
    destination = run / "role-exports" / (role + "-" + uuid4().hex)
    destination.mkdir(mode=0o700)
    if role == "Builder":
        verify(run / "plan", state["plan_manifest"])
        shutil.copytree(run / "plan", destination / "plan")
    if role == "Reviewer":
        task, seal, proof = frozen(run, state)
        verify(run / "judge/submission/output", proof["judge_output"], cap=OUTPUT_CAP)
        score = score_directory(run, state)
        verify(score, proof["score"])
        shutil.copytree(task, destination / "task")
        shutil.copytree(run / "plan", destination / "plan")
        shutil.copytree(run / "judge/submission/output", destination / "judge-output")
        shutil.copytree(score, destination / "score")
        verify(run / "plan", state["plan_manifest"])
        shutil.copytree(run / "acceptance", destination / "acceptance")
        shutil.copytree(run / "build", destination / "build")
        shutil.copytree(run / "judge/receipt", destination / "judge-evidence")
        for name in ("data-provenance.json", "manifest.json"):
            if (run / "private" / name).is_file():
                shutil.copyfile(run / "private" / name, destination / f"private-{name}")
        shutil.copyfile(run / "frozen/seal.json", destination / "seal.json")
    model, effort = ROLES[role]
    request = {"role": role, "model": model, "effort": effort, "revision": state["revision"],
               "run_config": read(run / "config.json"), "required_files": sorted(ROLE_FILES[role]),
               "optional_technical_draft_files": ["public-risk.json"] if role == "Lead" and from_seal(state).name == OFFICIAL else [],
               "inputs": inventory(destination), "task_identity": state.get("task_identity"),
               "profile": from_seal(state).receipt()}
    if role == "Reviewer":
        request["review_subject"] = reviewer_subject(run, state, seal, proof)
    write(destination / "request.json", request)
    state.setdefault("role_requests", {})[role] = {"path": destination.relative_to(run).as_posix(),
                                                     "sha256": sha(destination / "request.json")}
    write(run / "state.json", state)
    return destination


def role_claim(request, artifacts):
    header = read(request)
    if header.get("context", {}).get("phase") == "scientific-admission":
        from .scientific_review import claim

        return claim(request, artifacts)
    if header.get("context",{}).get("phase") == "builder-scientific-controls":
        from .role_controls import claim
        return claim(request,artifacts)
    if header.get("context",{}).get("phase") == "public-risk-preflight":
        from .risk_review import claim
        return claim(request,artifacts)
    role = header["role"]
    files = inventory(artifacts)
    if not ROLE_FILES[role] <= set(files) <= ROLE_FILES[role] | set(header.get("optional_technical_draft_files", [])) or any(x["type"] != "file" or not x["bytes"] for x in files.values()):
        raise Invalid("role artifacts differ from the declared protocol")
    claim = {"role": role, "request_sha256": sha(request), "artifacts_sha256": identity(files)}
    if role == "Reviewer":
        decision = read(artifacts / "decision.json")
        if set(decision) != {"task_identity", "decision"}:
            raise Invalid("invalid Reviewer decision schema")
        claim["decision"] = decision
    return claim


def import_role(run, state, role, request, artifacts, rollout, turn_id, launch=None):
    require_role_backed(state)
    requirements = {"Lead": "initialized", "Builder": "plan_frozen", "Reviewer": "hard_pending_review"}
    require(state, *(("plan_frozen","plan_technical_draft") if role=="Builder" else (requirements[role],)))
    saved, header = verify_request(run, state, role, request)
    if role == "Reviewer":
        reviewer_request(run, state, header)
    files = inventory(artifacts)
    if not ROLE_FILES[role] <= set(files) <= ROLE_FILES[role] | set(header.get("optional_technical_draft_files", [])) or any(x["type"] != "file" or not x["bytes"] for x in files.values()):
        raise Invalid("role artifacts differ from the declared protocol")
    claim = role_claim(request, artifacts)
    evidence = turn_evidence(role, rollout, turn_id=turn_id, launch=launch, expected_claim=claim)
    if role == "Reviewer":
        check_role_thread(run, state, evidence)
    elif any(evidence["thread_id"] == read(p)["thread_id"] for p in (run / "roles").glob("*/model.json")):
        raise Invalid("role thread has already been used by this run")
    details = {"role_import_sha256": {**state.get("role_import_sha256", {})}}
    if role == "Lead":
        from .risk_review import proposal
        if from_seal(state).name == OFFICIAL:
            proposal(artifacts)
        sources = read(artifacts / "sources.json")
        if (not isinstance(sources, list) or not sources or not all(
                isinstance(row, dict) and isinstance(row.get("url"), str)
                and row["url"].startswith("https://") and row.get("retrieved_at")
                and isinstance(row.get("sha256"), str) and HASH.fullmatch(row["sha256"])
                and type(row.get("bytes")) is int and row["bytes"] > 0 for row in sources)):
            raise Invalid("Lead must supply real-source URL, retrieval time, size and SHA256")
    if role == "Builder":
        controls=read(artifacts/"scientific-controls.json")
        expected="pending" if from_seal(state).name==OFFICIAL else "passed"
        if controls.get("status")!=expected:
            raise Invalid("Builder input handoff must declare separately gated controls")
        draft = inventory(run / "draft", cap=4 * PUBLIC_CAP)
        details["builder_draft"] = draft
    if role == "Reviewer":
        decision = read(artifacts / "decision.json")
        if (decision.get("task_identity") != state["task_identity"]
                or decision.get("decision") not in {"approve", "reject", "rework"}):
            raise Invalid("Reviewer decision must match this frozen task")
        details["review_decision"] = decision["decision"]
    destination = run / "roles" / f"{state['revision']}-{role}"
    shutil.copytree(artifacts, destination)
    verify(destination, files)
    write(destination / "model.json", evidence)
    imported = {"request_sha256": saved["sha256"], "artifacts": files}
    if role == "Reviewer":
        # Keep only local locators. Re-read these exact originals at archive time.
        imported["review_subject"] = header["review_subject"]
        imported["rollout_source"] = str(rollout.resolve())
        imported["launch_source"] = str(launch.resolve()) if launch else None
    write(destination / "import.json", imported)
    details["role_import_sha256"][f"{state['revision']}-{role}"] = identity(inventory(destination))
    target = {"Lead": "researched", "Builder": "built",
              "Reviewer": {"approve": "hard_approved", "reject": "review_rejected",
                           "rework": "rework_required"}.get(details.get("review_decision"))}[role]
    return move(run, state, target, **details)


def freeze_plan(run, state):
    require(state, "researched")
    role = run / "roles" / f"{state['revision']}-Lead"
    if identity(inventory(role)) != state["role_import_sha256"][role.name]:
        raise Invalid("Lead import changed after the completed turn")
    dst = run / "plan"
    shutil.copytree(role, dst)
    if from_seal(state).name == OFFICIAL:
        from .risk_review import plan_status
        risk = plan_status(run,state)
        return move(run,state,"plan_frozen" if risk["status"]=="admitted" else "plan_technical_draft",
                    plan_manifest=inventory(dst), scientific_plan=risk)
    return move(run, state, "plan_frozen", plan_manifest=inventory(dst))


def task_contract(task, profile=PROFILES[LEGACY], *, project_config=None):
    entries = inventory(task, cap=4 * PUBLIC_CAP)
    if any(entries.get(name, {}).get("type") != "file"
           for name in ("task.toml", "instruction.md", "tests/test.sh", "solution/solve.sh",
                        "environment/Dockerfile")):
        raise Invalid("task is missing required Harbor components")
    public = subtree(entries, "environment/public")
    if not public:
        raise Invalid("task has no public input")
    inventory(task / "environment/public", cap=PUBLIC_CAP)
    with (task / "task.toml").open("rb") as stream:
        config = tomllib.load(stream)
    agent, environment, verifier = (config[k] for k in ("agent", "environment", "verifier"))
    sidecar = verifier["environment"]
    if (agent.get("timeout_sec") != profile.seconds or agent.get("user") in {None,"root","0"}
            or verifier.get("environment_mode") != "separate" or verifier.get("timeout_sec") != 120
            or (environment.get("cpus"), environment.get("memory_mb"), environment.get("network_mode")) != (profile.cpus, profile.memory_bytes // 1024**2, profile.harbor_network)
            or (sidecar.get("cpus"), sidecar.get("memory_mb"), sidecar.get("network_mode")) != (profile.verifier_cpus, profile.verifier_memory_bytes // 1024**2, profile.verifier_network)
            or config.get("artifacts") != [{"source":"/submission/output","destination":"output"}]):
        raise Invalid("task.toml disagrees with the resource and output contract")
    if profile.name == OFFICIAL:
        from .official import official_task
        from .task_modes import task_modes

        task_modes(task, entries)
        if any(section.get("gpus") != 0 or type(section.get("storage_mb")) is not int
               or section["storage_mb"] < 1 for section in (environment, sidecar)):
            raise Invalid("official task requires explicit no GPU and storage declarations")
        official_task(task, project_config=project_config)
    for name in public:
        if any(p in {"auth.json", ".env", ".codex", ".ssh", "solution", "truth", "private"}
               for p in name.split("/")):
            raise Invalid(f"forbidden public path: {name}")
    return entries


def seal_task(run, state=None, *, example=None, profile_name=None):
    if state is not None:
        require_role_backed(state)
    from .official import source_identity

    profile = from_seal(state) if state is not None else PROFILES[profile_name or LEGACY]
    if state is not None:
        require(state, "built")
        verify(run / "draft", state["builder_draft"])
        builder = run / "roles" / f"{state['revision']}-Builder"
        if identity(inventory(builder)) != state["role_import_sha256"][builder.name]:
            raise Invalid("Builder import changed after the completed turn")
        verify(run / "plan", state["plan_manifest"])
    task = run / "draft/task"
    private = run / "private"
    entries = task_contract(task, profile, project_config=read(run / "config.json") if state else None)
    private_entries = inventory(private)
    frozen_root = run / "frozen"
    frozen_root.mkdir(mode=0o700)
    shutil.copytree(task, frozen_root / "task")
    verify(frozen_root / "task", entries)
    groups = {"task": entries["task.toml"]["sha256"], "instruction": entries["instruction.md"]["sha256"],
              "public": identity(subtree(entries, "environment/public")), "scorer": identity(subtree(entries, "tests")),
              "reference": identity(subtree(entries, "solution")), "resources": identity(RESOURCES),
              "config": state["config_sha256"] if state else identity(example)}
    data = {"private_truth_identity": identity(subtree(entries, "tests/truth")) if "tests/truth" in entries else None}
    retrieval = private / "raw/retrieval.json"
    if retrieval.is_file():
        data["original_objects"] = read(retrieval)
    record = {"schema": 2, "profile": profile.receipt(), "source": source_identity(), "data": data,
              "revision": state["revision"] if state else 1, "hashes": groups,
              "task": entries, "private": private_entries, "resources": RESOURCES, "example": example,
              "role_backed": state is not None}
    from .scientific_policy import assessment, frozen_relation

    if profile.name == OFFICIAL:
        record["backend"] = backend_contract(profile)
        record["scientific_relation"]=frozen_relation(frozen_root/"task",record)
    record["scientific_policy"] = assessment(record)
    if profile.name == OFFICIAL:
        from .risk_review import seal_status
        record["scientific_preflight"] = seal_status(run,state,record)
    record["task_identity"] = identity(record)
    write(frozen_root / "seal.json", record)
    if state is not None:
        move(run, state, "task_frozen", task_identity=record["task_identity"],
             seal_sha256=sha(frozen_root / "seal.json"))
    return record


def seal_fields(seal):
    common = {"schema", "revision", "hashes", "task", "private", "resources", "example", "role_backed", "task_identity"}
    extended = {"profile", "source", "data"}
    if "backend" in seal:
        if not isinstance(seal["backend"], dict) or from_seal(seal).name != OFFICIAL:
            raise Invalid("invalid frozen public backend")
        extended.add("backend")
    if "scientific_policy" in seal:
        from .scientific_policy import assessment

        if seal["scientific_policy"] != assessment(seal):
            raise Invalid("frozen scientific exclusion differs from fixed policy")
        extended.add("scientific_policy")
    if "scientific_relation" in seal:
        relation=seal["scientific_relation"]
        if (relation.get("schema")!=1 or relation.get("status") not in {
                "recovery_applies","shared_sources_unresolved","not_matched"}
                or from_seal(seal).name!=OFFICIAL or "scientific_policy" not in seal):
            raise Invalid("Unknown frozen recovery relation schema")
        extended.add("scientific_relation")
    if "scientific_preflight" in seal:
        if seal["scientific_preflight"].get("status") not in {"admitted","pending","blocked"}:
            raise Invalid("Invalid target public-risk status")
        if assessment(seal)["state"] == "blocked" and seal["scientific_preflight"]["status"]!="blocked":
            raise Invalid("Known public recovery cannot be overridden")
        extended.add("scientific_preflight")
    expected = common if seal.get("schema") == 1 else common | extended
    if seal.get("schema") not in (1, 2) or set(seal) != expected:
        raise Invalid("invalid task seal schema or unknown fields")
    if seal.get("schema") == 2:
        source, data = seal["source"], seal["data"]
        if (set(source) != {"commit", "git_tree", "source_tree_sha256"}
                or not HASH.fullmatch(source["source_tree_sha256"])
                or any(value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value))
                       for value in (source["commit"], source["git_tree"]))
                or data.keys() - {"private_truth_identity", "original_objects"}):
            raise Invalid("malformed seal source or data identity")
    return seal


def check_seal(run):
    path = run / "frozen/seal.json"
    real_directory(path.parent)
    seal = seal_fields(read(path))
    profile = from_seal(seal)
    if (seal.get("schema") not in (1, 2) or (profile.name == OFFICIAL and seal.get("schema") != 2)):
        raise Invalid("invalid task seal schema")
    fields = {key: value for key, value in seal.items() if key != "task_identity"}
    if seal["task_identity"] != identity(fields) or seal["resources"] != RESOURCES:
        raise Invalid("seal identity or resource contract changed")
    task = run / "frozen/task"
    verify(task, seal["task"], cap=4 * PUBLIC_CAP)
    if profile.name == OFFICIAL:
        from .task_modes import task_modes

        task_modes(task, seal["task"])
        from .scientific_policy import validate_relation
        validate_relation(task,seal)
    verify(run / "private", seal["private"])
    return task, seal


def frozen(run, state):
    task, seal = check_seal(run)
    if (from_seal(seal) != from_seal(state) or seal["task_identity"] != state["task_identity"]
            or sha(run / "frozen/seal.json") != state["seal_sha256"]):
        raise Invalid("run seal no longer agrees with trusted state")
    locations = {"build": "build", "acceptance": "acceptance", "public": "public",
                 "judge_output": "judge/submission/output", "judge_receipt": "judge/receipt"}
    for path, manifest in state.get("proof", {}).items():
        directory = score_directory(run, state) if path == "score" else run / locations[path]
        verify(directory, manifest, cap=OUTPUT_CAP if path == "judge_output" else None)
    return task, seal, state.get("proof", {})


def require_completed_judge(judge):
    if (judge.get("run_kind") != "judge" or judge.get("run_status") != "completed"
            or judge.get("turn_status") != "completed" or judge.get("model") != "gpt-6.2-sol"
            or judge.get("reasoning_effort") != "high" or judge.get("model_provider") != "openai"
            or judge.get("requested_model") != "gpt-6.2-sol"
            or judge.get("requested_reasoning_effort") != "high"
            or judge.get("tool_interface", {}).get("confirmed_no_native_environment") is not True
            or judge.get("allow_provider_model_fallback") is not False
            or judge.get("docker", {}).get("removed") is not True
            or not all(isinstance(judge.get(key), str) and judge[key] for key in ("thread_id", "turn_id"))):
        raise Invalid("incomplete, resource-limited, mismatched or non-Judge attempt")


def classify(judge, scoring):
    from .acceptance import INGEST_SELECTOR, official_validity

    require_completed_judge(judge)
    official_validity(scoring, "submission-ingest")
    if (scoring.get("run_kind") != "independent_judge_score" or scoring.get("harbor") != "0.28.0"
            or scoring.get("agent_selector") != INGEST_SELECTOR or scoring.get("status") != "passed"
            or not all(isinstance(scoring.get(key), str) and HASH.fullmatch(scoring[key])
                       for key in ("output_identity", "trial_result_sha256"))):
        raise Invalid("independent official score missing or invalid")
    return "easy" if scoring["reward"] == 1 else "hard"


def revise(run, state, reason):
    require_role_backed(state)
    require(state, "review_rejected", "rework_required", "scientific_rejected", "scientific_rework_required", "task_frozen", "image_audited", "accepted", "public_exported",
            "judge_invalid", "score_invalid")
    if not reason.strip():
        raise Invalid("revision requires a recorded reason")
    verify(run / "plan", state["plan_manifest"])
    history = run / "revisions"
    history.mkdir(exist_ok=True)
    prior = history / str(state["revision"])
    prior.mkdir()
    write(prior / "state.json", state)
    for name in ("draft", "private", "frozen", "build", "acceptance", "public", "judge", "score", "score-attempts",
                 "official-validation", "public-boundary-fixture", "scientific-review-request", "public-helper.json",
                 "bootstrap-rechecks"):
        path = run / name
        if path.exists():
            path.rename(prior / name)
    shutil.copytree(prior / "draft", run / "draft")
    shutil.copytree(prior / "private", run / "private")
    for key in ("task_identity", "seal_sha256", "proof", "builder_draft", "review_decision",
                "accepted_score_attempt", "score_attempt", "official_validation", "public_boundary_fixture", "bootstrap_preflight",
                "scientific_review", "scientific_review_request_sha256"):
        state.pop(key, None)
    if from_seal(state).name == OFFICIAL:
        for name in ("risk-review","target-risk-review","target-preflight","role-controls"):
            if (run/name).exists():
                (run/name).rename(prior/name)
        for key in ("risk_request_sha256","risk_receipt_sha256","scientific_plan","controls_request_sha256","controls_receipt_sha256","target_risk_request_sha256","target_risk_receipt_sha256"):
            state.pop(key,None)
        if (run/"plan").exists():
            (run/"plan").rename(prior/"plan")
        old_lead=run/"roles"/f"{state['revision']}-Lead"
        shutil.copytree(old_lead,run/"roles"/f"{state['revision']+1}-Lead")
        state["role_import_sha256"][f"{state['revision']+1}-Lead"]=identity(inventory(old_lead))
        return move(run,state,"researched", revision=state["revision"]+1,
                    revision_reason=reason, role_requests={})
    return move(run, state, "plan_frozen", revision=state["revision"] + 1,
                revision_reason=reason, role_requests={})


def scientific_example_excluded(task, seal, *, run=None, state=None):
    from .scientific_policy import prevents_admission
    from .scientific_review import verified_review

    decision = verified_review(run, task, state, seal) if state else None
    return prevents_admission(seal, decision=decision)



def archive(run, state):
    require_role_backed(state)
    require(state, "easy", "hard_approved")
    task, seal, _ = frozen(run, state)
    if scientific_example_excluded(task, seal, run=run, state=state):
        from .scientific_policy import assessment

        raise Blocked(assessment(seal)["reason"] + ": scientific archival is unavailable")
    if state["state"] == "hard_approved":
        role = run / "roles" / f"{state['revision']}-Reviewer"
        imported = read(role / "import.json")
        files = imported["artifacts"]
        current = inventory(role)
        if identity(current) != state["role_import_sha256"][role.name]:
            raise Invalid("Reviewer import changed after the completed turn")
        current.pop("import.json")
        model = read(role / "model.json")
        current.pop("model.json")
        decision = read(role / "decision.json")
        request = run / state["role_requests"]["Reviewer"]["path"] / "request.json"
        saved, header = verify_request(run, state, "Reviewer", request)
        subject = reviewer_request(run, state, header)
        claim = {"role": "Reviewer", "request_sha256": saved["sha256"],
                 "artifacts_sha256": identity(files), "decision": decision}
        if (current != files or decision != {"task_identity": seal["task_identity"], "decision": "approve"}
                or imported["request_sha256"] != saved["sha256"] or imported["review_subject"] != subject):
            raise Invalid("hard archive requires the frozen independent Reviewer approval")
        launch = Path(imported["launch_source"]) if imported["launch_source"] else None
        rechecked = turn_evidence("Reviewer", Path(imported["rollout_source"]),
                                  turn_id=model["turn_id"], launch=launch, expected_claim=claim)
        if rechecked != model:
            raise Invalid("original Reviewer model evidence changed after import")
        check_role_thread(run, state, rechecked, current_role_dir=role)
    target = run / ("easy" if state["state"] == "easy" else "bench_output")
    target.mkdir(mode=0o700)
    shutil.copytree(task, target / "task")
    verify(target / "task", seal["task"])
    shutil.copyfile(run / "frozen/seal.json", target / "seal.json")
    shutil.copyfile(score_directory(run, state) / "receipt.json", target / "score.json")
    shutil.copyfile(run / "judge/receipt/receipt.json", target / "judge.json")
    if state["state"] == "hard_approved":
        shutil.copytree(role, target / "review", ignore=shutil.ignore_patterns("import.json"))
        write(target / "review/import.json", {key: imported[key] for key in
              ("request_sha256", "artifacts", "review_subject")})
    write(target / "archive.json", {"task_identity": seal["task_identity"], "classification": state["state"]})
    return move(run, state, "archived", archive=target.name)
