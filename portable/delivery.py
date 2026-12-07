"""Sealed task exports and full private archival with an external trust root."""
import datetime as dt
import os
from pathlib import Path
import shutil
import stat

from .evidence_origin import current, evidence_origin, require_origin
from .integrity import HASH, Invalid, identity, inventory, path_key, read, real_directory, sha, validate, verify, write
from .official import official_task
from .profiles import OFFICIAL, from_seal
from .readiness import VerifiedEvidence, operational_readiness, subject, validate as validate_readiness
from .task_modes import task_modes

EXPORT = "export-manifest.json"
TASK_MODE_POLICY = {"ordinary_file": "0644", "entrypoint": "0755", "directory": "0755",
                    "entrypoints": ["solution/solve.sh", "tests/test.sh"]}
ARCHIVE = "archive-manifest.json"
CAP = 24 * 1024**3
MAX_MEMBERS = 30000
RAW_COMPONENTS = ("prepare.json", "prepare.log", "bootstrap-rechecks", "scientific-controls", "scientific-controls.log",
                  "scientific-equivalence", "science-controls.json", "risk-review", "target-risk-review", "role-controls", "target-preflight", "phase-ledger", "historical-authority", "comparator", "comparator-harbor", "build", "fixture", "fixture.json", "auth-fixture",
                  "acceptance", "oracle-replay", "public", "judge", "score", "score-attempts",
                  "roles", "plan", "phase-status", "state.json", "config.json", "archive.json",
                  "revisions", "official-validation", "public-boundary-fixture", "public-helper.json", "reproduction.json", "scientific-review-request", "engineering-import.json")


def safe_target(output, run):
    output = Path(os.path.abspath(output))
    real_directory(output.parent)
    if output.exists() or output.is_symlink() or output.is_relative_to(run) or run.is_relative_to(output):
        raise Invalid("delivery destination must be new and outside the source run")
    return output


def seal_valid(seal):
    from .workflow import seal_fields

    if not isinstance(seal, dict) or seal.get("schema") not in (1, 2):
        raise Invalid("invalid seal schema")
    seal_fields(seal)
    unsigned = {k: v for k, v in seal.items() if k != "task_identity"}
    if identity(unsigned) != seal.get("task_identity"):
        raise Invalid("invalid sealed task hash")
    validate(seal["task"])
    validate(seal["private"])
    return from_seal(seal)


def roots(task, seal):
    profile = seal_valid(seal)
    if profile.name == OFFICIAL:
        task_modes(task, seal["task"])
        from .scientific_policy import validate_relation
        validate_relation(task,seal)
        return official_task(task)
    return Path("task")


def taxonomy_permissions(root, stage, *, prepare=False):
    for parent in stage.parents:
        if parent == root:
            break
        if prepare:
            parent.chmod(0o755)
        if stat.S_IMODE(parent.lstat().st_mode) != 0o755:
            raise Invalid("official task taxonomy directory is not traversable")


def data_binding(seal):
    origin = seal.get("example") or {}
    return {"original_lock_sha256": origin.get("data_lock_sha256"),
            "seed_commitment": origin.get("seed_commitment"),
            "public_identity": seal["hashes"]["public"],
            "private_truth_identity": seal.get("data", {}).get("private_truth_identity"),
            "private_inventory_sha256": identity(seal["private"])}


def export_task(run, output, state=None):
    from .workflow import check_seal, frozen

    run = real_directory(run)
    task, seal = (frozen(run, state)[:2] if state is not None else check_seal(run))
    relative = roots(task, seal)
    output = safe_target(output, run)
    stage = output / relative
    output.mkdir(mode=0o700)
    stage.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(task, stage)
    verify(stage, seal["task"], cap=CAP)
    roots(stage, seal)
    if relative.parts[0] == "tasks":
        taxonomy_permissions(output, stage, prepare=True)
    run_id = state.get("id", run.name) if state else run.name
    validate_export_record = {"schema": 2, "kind": "local_frozen_task_export",
                              "subject": subject(seal, run_id),
                              "task_path": relative.as_posix(), "seal": seal, "data": data_binding(seal),
                              "scientific_preflight":seal.get("scientific_preflight"),
                              "task_runtime_mode_policy": TASK_MODE_POLICY if relative.parts[0] == "tasks" else None,
                              "readiness": operational_readiness(seal=seal, task=stage)}
    write(output / EXPORT, validate_export_record)
    return {"status": "exported", "task_root": str(stage), "manifest_sha256": sha(output / EXPORT),
            "task_identity": seal["task_identity"], "profile": from_seal(seal).receipt()}


def verify_export(task):
    task = real_directory(task)
    for root in task.parents:
        if len(task.relative_to(root).parts) not in (1, 4):
            continue
        path = root / EXPORT
        if path.is_file():
            payload = read(path)
            break
    else:
        raise Invalid("task root has no sealed project export manifest")
    if (set(payload) != {"schema", "kind", "task_path", "seal", "data", "readiness", "task_runtime_mode_policy", "subject","scientific_preflight"} or payload["schema"] != 2
            or payload["kind"] != "local_frozen_task_export"):
        raise Invalid("malformed sealed task export")
    seal = payload["seal"]
    seal_valid(seal)
    relative = task.relative_to(root).as_posix()
    if relative != path_key(payload["task_path"]) or relative != roots(task, seal).as_posix():
        raise Invalid("exported task root differs from its recorded taxonomy")
    verify(task, seal["task"], cap=CAP)
    official = relative.startswith("tasks/")
    if payload["task_runtime_mode_policy"] != (TASK_MODE_POLICY if official else None):
        raise Invalid("export task mode policy changed")
    if official:
        taxonomy_permissions(root, task)
    if payload["scientific_preflight"]!=seal.get("scientific_preflight"):
        raise Invalid("Export changed the sealed scientific preflight status")
    if payload["data"] != data_binding(seal):
        raise Invalid("exported data differs from sealed data binding")
    if payload["subject"] != subject(seal, payload["subject"]["run_id"]):
        raise Invalid("export receipt does not bind the actual sealed task")
    validate_readiness(payload["readiness"], expected=operational_readiness(seal=seal, task=task))
    return payload, relative


def member_origin(path):
    if path.startswith("tasks/") or path.startswith("task/"):
        return "harbor-task-source", "task_seal", "original"
    if path.endswith("/trajectory.jsonl") and "/raw/judge/" in path:
        return "codex-app-server-jsonrpc-jsonl", "host_judge_controller", "original"
    if "/jobs/" in path:
        return "harbor-native-job-artifact", "Harbor 0.28.0", "native"
    if "/raw/judge/submission/" in path:
        return "submission-bytes", "host_judge_controller", "original"
    return "local-evidence-file", "portable_workflow", "original"


def delivery_bytes(root, entries, *, cap):
    from .judge.route_history import NAME, logical_size

    total = sum(row["bytes"] for row in entries.values() if row["type"]=="file")
    if total>cap:
        raise Invalid("private delivery exceeds total byte limit")
    for name,row in entries.items():
        if row["type"]=="file" and Path(name).name==NAME:
            stored=row["bytes"]
            # A compressed frame occupies physical space while its original
            # bytes and framing consume the same delivery budget.
            total+=max(0,logical_size(root/name,cap-total+stored)-stored)
    return total


def manifest_inventory(root):
    entries = inventory(root, cap=CAP)
    if len(entries) > MAX_MEMBERS:
        raise Invalid("archive exceeds member limit")
    delivery_bytes(root,entries,cap=CAP)
    return entries


def mode_authority(run,seal):
    root=run/"historical-authority"
    anchor=root/"binding.json"
    if not anchor.is_file():
        return None
    binding=read(anchor)
    mode_file=root/"manifest.json"
    if sha(mode_file)!=binding["external_sha256"]:
        raise Invalid("Historical authority differs from its independent expected digest")
    evidence=read(mode_file)
    if (set(evidence)!={"schema","subject","source_archive_sha256","members"} or evidence["schema"]!=1
            or evidence["subject"]!=binding["subject"] or evidence["subject"]["task_identity"]!=seal["task_identity"]
            or not HASH.fullmatch(evidence["source_archive_sha256"]) or not isinstance(evidence["members"],dict)):
        raise Invalid("Invalid historical original mode authority")
    for name,row in evidence["members"].items():
        if (path_key(name).split("/")[0] not in set(RAW_COMPONENTS)-{"historical-authority"}
                or set(row)!={"type","sha256","mode"} or row["type"] not in {"file","directory"}
                or type(row["mode"]) is not int or not 0<=row["mode"]<=0o7777
                or (row["type"]=="file" and (not isinstance(row["sha256"],str) or not HASH.fullmatch(row["sha256"])))
                or (row["type"]=="directory" and row["sha256"] is not None)):
            raise Invalid("Invalid historical authority member")
    return {"binding":binding,"evidence":evidence}


def attach_mode_authority(run,seal,source,expected,run_id):
    if not HASH.fullmatch(expected) or sha(source)!=expected:
        raise Invalid("Historical authority requires its independent digest")
    authority=run/"historical-authority"
    if authority.exists():
        current_authority=mode_authority(run,seal)
        if not current_authority or current_authority["binding"]!={"external_sha256":expected,
                "subject":{"task_identity":seal["task_identity"],"run_id":run_id}}:
            raise Invalid("Cannot replace a frozen historical mode source")
        return
    authority.mkdir(mode=0o700)
    shutil.copy2(source,authority/"manifest.json")
    write(authority/"binding.json",{"external_sha256":expected,"subject":{"task_identity":seal["task_identity"],"run_id":run_id}})
    try:
        mode_authority(run,seal)
    except BaseException:
        shutil.rmtree(authority)
        raise


def origin_mode(origin, source, row, authority, frozen):
    work=stat.S_IMODE(source.lstat().st_mode)
    if authority and origin.split("/")[0] not in {"frozen","historical-authority"}:
        claimed=authority["evidence"]["members"].get(origin)
        if claimed is None:
            return {"kind":"unknown","observed_at":None,"authority_sha256":None,
                    "reason":"historical_source_member_mode_unavailable"}, None, work
        if (row["type"],row.get("sha256"))!=(claimed["type"],claimed["sha256"]):
            raise Invalid("Historical authority bytes or type differ from the working artifact")
        return {"kind":"historical_manifest","observed_at":None,"reason":None,
                "authority_sha256":authority["binding"]["external_sha256"]}, claimed["mode"], work
    return {"kind":"first_controller_freeze","observed_at":frozen,
            "authority_sha256":None,"reason":None}, work, work


def copy_original(run, source, output, destination, origins, *, authority=None, frozen=None):
    if source.is_dir() and not source.is_symlink():
        contents = manifest_inventory(source)
        original_modes={name:stat.S_IMODE((source/name).lstat().st_mode) for name in ("",*contents)}
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, destination)
        verify(destination, contents, cap=CAP)
        paths = ["", *contents]
    else:
        before = sha(source)
        original_modes={"":stat.S_IMODE(source.lstat().st_mode)}
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        if sha(destination) != before:
            raise Invalid("original file changed during archive staging")
        paths = [""]
    for name in paths:
        full = destination / name
        origin = (source / name).relative_to(run).as_posix()
        original=source/name
        row={"type":"directory","sha256":None} if original.is_dir() else {"type":"file","sha256":sha(original)}
        evidence,mode,work=origin_mode(origin,original,row,authority,frozen or dt.datetime.now(dt.timezone.utc).isoformat())
        if work!=original_modes[name] or stat.S_IMODE(full.lstat().st_mode)!=work:
            raise Invalid("Original permissions changed while creating the preservation copy")
        origins[full.relative_to(output).as_posix()] = (origin,mode,work,evidence)


def deliver(run, state, output):
    from .workflow import check_seal, frozen, scientific_example_excluded

    run = real_directory(run)
    if state is None:
        task, seal = check_seal(run)
        state = {"state": "task_frozen"}
    else:
        task, seal, _ = frozen(run, state)
    from .preflight import verify_archived_rechecks

    relative = roots(task, seal)
    verify_archived_rechecks(run,seal,state.get("id",run.name),origin=archive_origin(run))
    destination = safe_target(output, run)
    run_id = state.get("id", run.name)
    path_key(run_id)
    if "/" in run_id:
        raise Invalid("run identity must be one safe segment")
    accepted = (state["state"] == "archived" and state.get("archive") in {"easy", "bench_output"}
                and not scientific_example_excluded(task, seal, run=run, state=state))
    stage = state["state"]
    outcome = state["archive"] if accepted else "invalid" if stage.endswith("_invalid") else "incomplete"
    destination.mkdir(mode=0o700)
    raw = destination / "evidence" / run_id / "raw"
    raw.mkdir(parents=True)
    origins = {}
    authority=mode_authority(run,seal)
    when=dt.datetime.now(dt.timezone.utc).isoformat()
    copy_original(run, task, destination, destination / relative, origins,authority=authority,frozen=when)
    copy_original(run, run / "frozen/seal.json", destination, raw / "seal.json", origins,authority=authority,frozen=when)
    if relative.parts[0] == "tasks":
        taxonomy_permissions(destination, destination / relative, prepare=True)
    remaining = CAP - delivery_bytes(destination,manifest_inventory(destination),cap=CAP)
    for name in RAW_COMPONENTS:
        source = run / name
        if source.exists() or source.is_symlink():
            if source.is_dir() and not source.is_symlink():
                remaining -= delivery_bytes(source,inventory(source,cap=remaining),cap=remaining)
            else:
                sha(source)
                remaining -= source.stat().st_size
            if remaining < 0:
                raise Invalid("private delivery exceeds total byte limit")
            copy_original(run, source, destination, raw / name, origins,authority=authority,frozen=when)
    profile = from_seal(seal)
    verify(destination / relative, seal["task"], cap=CAP)
    roots(destination / relative, seal)
    if authority and set(authority["evidence"]["members"])-{x[0] for x in origins.values()}:
        raise Invalid("Historical authority names members missing from the delivery")
    members = {}
    for name, value in manifest_inventory(destination).items():
        mode = stat.S_IMODE((destination / name).lstat().st_mode)
        origin, initial_mode, work_mode, mode_source = origins.get(name,(None,None,None,None))
        kind, producer, lineage = member_origin(name)
        if value["type"] == "directory" and origin is None:
            lineage = "derived"
        members[name] = {**value, "archive_mode": mode, "original_mode": initial_mode,"workcopy_mode":work_mode,"mode_authority":mode_source,
                         "origin": origin, "source_sha256": value.get("sha256") if origin else None,
                         "format": kind, "producer": producer, "native_or_derived": lineage,
                         "profile": profile.name, "task_identity": seal["task_identity"], "run_id": run_id}
    origin = archive_origin(raw)
    readiness = archive_readiness(raw, destination / relative, seal, run_id)
    record = {"schema": 1, "kind": "complete_private_delivery", "run_id": run_id, "outcome": outcome,
              "task_path": relative.as_posix(), "seal_path": (raw / "seal.json").relative_to(destination).as_posix(),
              "task_identity": seal["task_identity"], "profile": profile.receipt(), "members": members, "execution_origin": origin,
              "source": seal.get("source"), "data": data_binding(seal), "readiness": readiness,
              "original_modes_complete":all(row["original_mode"] is not None for row in members.values() if row["origin"])}
    write(destination / ARCHIVE, record)
    digest = sha(destination / ARCHIVE)
    verify_archive(destination, digest)
    return {"status": "sealed", "outcome": outcome, "manifest_sha256": digest,
            "task_identity": seal["task_identity"], "archive_root": str(destination)}


def verify_archive(root, expected):
    root = real_directory(root)
    if not isinstance(expected, str) or not HASH.fullmatch(expected) or sha(root / ARCHIVE) != expected:
        raise Invalid("archive manifest does not match external trusted digest")
    record = read(root / ARCHIVE)
    required = {"schema", "kind", "run_id", "outcome", "task_path", "seal_path", "task_identity",
                "profile", "members", "source", "data", "readiness", "execution_origin","original_modes_complete"}
    if (not isinstance(record, dict) or set(record) != required or record["schema"] != 1
            or record["kind"] != "complete_private_delivery" or record["outcome"] not in
            {"easy", "bench_output", "invalid", "incomplete"}):
        raise Invalid("invalid private archive manifest schema")
    observed = manifest_inventory(root)
    del observed[ARCHIVE]
    members = record["members"]
    if not isinstance(members, dict) or set(members) != set(observed):
        raise Invalid("archive inventory has missing or unlisted members")
    extra = {"archive_mode", "original_mode", "mode_authority","workcopy_mode", "origin", "source_sha256", "format", "producer",
             "native_or_derived", "profile", "task_identity", "run_id"}
    run_id = path_key(record["run_id"])
    if "/" in run_id or record["seal_path"] != f"evidence/{run_id}/raw/seal.json":
        raise Invalid("archive seal path is not bound to the run identity")
    seal = read(root / record["seal_path"])
    profile = seal_valid(seal)
    task_path = root / path_key(record["task_path"])
    if (roots(task_path, seal).as_posix() != record["task_path"] or seal["task_identity"] != record["task_identity"]
            or profile.receipt() != record["profile"] or record["data"] != data_binding(seal)
            or record["source"] != seal.get("source")):
        raise Invalid("archive task, source, data or profile identity mismatch")
    verify(task_path, seal["task"], cap=CAP)
    raw = (root / record["seal_path"]).parent
    authority=mode_authority(raw,seal)
    if authority and authority["binding"]["subject"]["run_id"]!=run_id:
        raise Invalid("Historical mode source is bound to another run")
    all_known=True
    if profile.name == OFFICIAL:
        taxonomy_permissions(root, task_path)
    for name, entry in members.items():
        path_key(name)
        observed_row = observed[name]
        if (not isinstance(entry, dict) or set(entry) != set(observed_row) | extra
                or {key: entry[key] for key in observed_row} != observed_row
                or entry["archive_mode"] != stat.S_IMODE((root / name).lstat().st_mode)
                or (entry["run_id"], entry["profile"], entry["task_identity"]) !=
                (run_id, profile.name, seal["task_identity"])):
            raise Invalid(f"archive member identity mismatch at {name}")
        origin = entry["origin"]
        expected_kind, expected_producer, expected_lineage = member_origin(name)
        if origin is None:
            expected_lineage = "derived"
            if observed_row["type"] != "directory" or entry["original_mode"] is not None or entry["mode_authority"] is not None or entry["workcopy_mode"] is not None:
                raise Invalid(f"missing source provenance at {name}")
        elif (path_key(origin) != ("frozen/task/" + name[len(record["task_path"]) + 1:]
                                  if name.startswith(record["task_path"] + "/")
                                  else "frozen/task" if name == record["task_path"]
                                  else "frozen/seal.json" if name == record["seal_path"]
                                  else name.removeprefix(f"evidence/{run_id}/raw/"))):
            raise Invalid(f"invalid original mode at {name}")
        if origin is not None:
            mode=entry["mode_authority"]
            own=mode["kind"]=="first_controller_freeze"
            if set(mode)!={"kind","observed_at","authority_sha256","reason"} or type(entry["workcopy_mode"]) is not int:
                raise Invalid("Missing original mode authority")
            if own:
                stamp=dt.datetime.fromisoformat(mode["observed_at"])
                if stamp.tzinfo is None or mode["authority_sha256"] is not None or mode["reason"] is not None or (
                        entry["workcopy_mode"]!=entry["original_mode"]
                        or (authority and origin.split("/")[0] not in {"frozen","historical-authority"})):
                    raise Invalid("Invalid first-freeze mode authority")
            else:
                if not authority:
                    raise Invalid("Missing cited historical mode authority")
                claimed=authority["evidence"]["members"].get(origin)
                if claimed:
                    if (mode["kind"]!="historical_manifest" or mode["authority_sha256"]!=authority["binding"]["external_sha256"]
                            or entry["original_mode"]!=claimed["mode"] or (claimed["type"],claimed["sha256"])!=(
                                observed_row["type"],observed_row.get("sha256"))):
                        raise Invalid("Historical original mode or bytes changed")
                elif mode["kind"]!="unknown" or entry["original_mode"] is not None or not mode["reason"]:
                    raise Invalid("Unknown historical mode was guessed")
            if entry["original_mode"] is None:
                all_known=False
            elif type(entry["original_mode"]) is not int or not 0<=entry["original_mode"]<=0o7777:
                raise Invalid("Invalid original mode bits")
        if ((entry["format"], entry["producer"], entry["native_or_derived"]) !=
                (expected_kind, expected_producer, expected_lineage)
                or entry["source_sha256"] != (observed_row.get("sha256") if origin else None)):
            raise Invalid(f"archive original provenance mismatch at {name}")
    if authority and set(authority["evidence"]["members"])-{row["origin"] for row in members.values()}:
        raise Invalid("Historical authority lists unavailable originals")
    if all_known is not record["original_modes_complete"]:
        raise Invalid("Archive claims unverified historical mode completeness")
    if record["outcome"] in {"easy", "bench_output"}:
        from .workflow import scientific_example_excluded

        if scientific_example_excluded(task_path, seal, run=raw,
                                       state=read(raw / "state.json") if (raw / "state.json").is_file() else None):
            raise Invalid("scientific evidence cannot admit this accepted archive")
    judge_path=raw/"judge/receipt/receipt.json"
    if from_seal(seal).name==OFFICIAL and archive_origin(raw)=="live_controller" and judge_path.is_file():
        judge=read(judge_path)
        if judge.get("run_kind")=="judge" and judge.get("run_status")=="completed":
            from .judge.public_boundary import verify_archived_judge_routes

            verify_archived_judge_routes(judge_path.parent,judge,seal=seal,run_id=run_id,build=read(raw/"build/receipt.json"))
    from .preflight import verify_archived_rechecks

    verify_archived_rechecks(raw,seal,run_id,origin=archive_origin(raw))
    require_origin(archive_origin(raw), record)
    validate_readiness(record["readiness"], expected=archive_readiness(raw, task_path, seal, run_id))
    readiness = archive_readiness(raw, task_path, seal, run_id, verified_archive=expected)
    return {"status": "passed", "readiness": readiness, "manifest_sha256": expected, "task_identity": seal["task_identity"],
            "outcome": record["outcome"], "original_modes_complete": all_known, "members": len(members), "subject": subject(seal, run_id),
            "execution_origin": evidence_origin(record)}


def archive_origin(raw):
    for name in ("state.json","reproduction.json","prepare.json"):
        path = raw / name
        if path.is_file():
            record = read(path)
            # Pre-provenance records are only accepted for static legacy states.
            if "execution_origin" not in record and "profile" not in record and not record.get("proof"):
                continue
            return evidence_origin(record)
    return current()



def archive_readiness(raw, task, seal, run_id, *, verified_archive=None):
    from .official import verify_official_receipt
    from .acceptance import verify_archived_ingest_recovery, verify_baselines_receipt
    from .images import verified_build
    from .judge.public_boundary import verify_helper
    from .judge.public_fixture import verify_public_fixture

    collected = []
    scope = archive_origin(raw)
    binding = subject(seal, run_id)
    state_path, reproduction = raw / "state.json", raw / "reproduction.json"
    official = runtime = network = build_hash = state = None
    ingests=tuple(raw/name for name in ("oracle-replay","comparator-harbor")
                  if (raw/name/"receipt.json").is_file())
    if state_path.is_file():
        if reproduction.exists():
            raise Invalid("private delivery mixes workflow and standalone controller records")
        state = read(state_path)
        if state.get("id") != run_id or state.get("task_identity") != seal["task_identity"]:
            raise Invalid("archived run state does not match the task")
        origin_record = raw / "engineering-import.json"
        if (state.get("engineering_only") or origin_record.exists() or origin_record.is_symlink()
                or state.get("run_kind") == "engineering_prepared_import" or "engineering_import_sha256" in state):
            if state.get("run_kind") != "engineering_prepared_import" or state.get("engineering_only") is not True:
                raise Invalid("An engineering-only archive cannot be relabeled as role-backed")
            if sha(origin_record) != state["engineering_import_sha256"]:
                raise Invalid("The archived engineering import origin changed")
            original = read(origin_record)
            require_origin(scope, original)
            if (original["scope"] != "engineering_prepared_import" or original["role_backed"] is not False
                    or original["subject"] != binding or seal["role_backed"] is not False
                    or original["prepared_receipt_sha256"] != sha(raw / "prepare.json")
                    or original["seal_file_sha256"] != sha(raw / "seal.json")
                    or any(sha(raw / path_key(name)) != expected for name, expected in original["control_sha256"].items())):
                raise Invalid("The archived engineering lineage differs from its public controller import")
        recorded = state.get("official_validation")
        if recorded:
            official = (raw / "official-validation" / path_key(recorded["attempt"]) / "checks", recorded["sha256"])
        acceptance = (state.get("proof") or {}).get("acceptance")
        if acceptance and from_seal(seal).name == OFFICIAL:
            runtime = acceptance["receipt.json"]["sha256"]
        public_gate = state.get("public_boundary_fixture")
        if public_gate:
            network = (raw / "public-boundary-fixture" / path_key(public_gate["attempt"]), public_gate["sha256"])
        build_hash = (state.get("proof") or {}).get("build", {}).get("receipt.json", {}).get("sha256")
    elif reproduction.is_file():
        entry = read(reproduction)
        proofs = entry.get("proofs")
        if (set(entry) != {"schema", "producer", "subject", "proofs", "execution_origin"} or entry["schema"] != 1
                or entry["producer"] != "portable_reproduction_controller" or entry["subject"] != binding
                or not isinstance(proofs, dict) or set(proofs) - {"technical_structure", "runtime_reproduction", "network_isolation", "build"}
                or not all(HASH.fullmatch(value) for value in proofs.values())):
            raise Invalid("Standalone reproduction does not match the frozen archive subject")
        if "technical_structure" in proofs:
            official = (raw / "official-validation/0001/checks", proofs["technical_structure"])
        runtime = proofs.get("runtime_reproduction")
        if "network_isolation" in proofs:
            network = (raw / "public-boundary-fixture", proofs["network_isolation"])
        build_hash = proofs.get("build")

    if official:
        location, checksum = official
        collected.append(verify_official_receipt(location, seal, task, run_id, checksum))
    approved_runtime=None
    if (network or runtime or ingests) and scope=="live_controller":
        from .preflight import verify_archived_target
        approved_runtime=verify_archived_target(raw,task,seal,run_id)["runtime"]
        for destination in ingests:
            verify_archived_ingest_recovery(destination,seal,run_id,approved_runtime,scope)
    if network or runtime:
        if not build_hash or sha(raw / "build/receipt.json") != build_hash:
            raise Invalid("archived image receipt does not match the run proof")
        build = verified_build(task, seal, raw / "build")
        require_origin(scope, build)
        engine = build["docker_engine_id"]
        helper = verify_helper(raw / "public-helper.json", seal, run_id, engine)
        require_origin(scope, helper)
        if not official:
            raise Invalid("Runtime or network cannot precede this task's official checks")
        if runtime:
            collected.append(verify_baselines_receipt(raw / "acceptance", seal, run_id, runtime, engine_id=engine, task=task,
                                                       approved_runtime=approved_runtime))
        if network:
            location, checksum = network
            collected.append(verify_public_fixture(location, seal, run_id, checksum, build,
                                                  helper_image=helper["image"]["id"]))
    if state and state.get("scientific_review"):
        from .scientific_review import verified_review

        reviewed = verified_review(raw, task, state, seal)
        if reviewed:
            collected.append(VerifiedEvidence("scientific_validity", "passed" if reviewed["verdict"] == "approve" else "blocked",
                                              reviewed["proof_sha256"], binding))
            collected.append(VerifiedEvidence("scientific_calibration", "passed", reviewed["proof_sha256"], binding))
    if any(row.origin != scope for row in collected if row.axis in {"runtime_reproduction", "network_isolation"}):
        raise Invalid("Archived runtime proofs have mixed execution provenance")
    if verified_archive:
        if read(raw.parent.parent.parent / ARCHIVE).get("original_modes_complete") is True:
            collected.append(VerifiedEvidence("archive_integrity", "passed", verified_archive, binding))
    return operational_readiness(seal=seal, task=task, run_id=run_id, evidence=collected)
