"""An independent Reviewer stage for scientific admission, distinct from hard review."""
from pathlib import Path
import shutil

from .integrity import HASH, Blocked, Invalid, identity, inventory, path_key, read, sha, write
from .readiness import subject
from .scientific_policy import assessment

PHASE = "scientific-admission"
ALLOWED = ("easy", "hard_pending_review", "hard_approved")
CONTROLS = {"comparator", "public_answer_recovery", "scorer_sensitivity"}


def frozen_controls(task, seal):
    folder = "authoring/evidence/admission"
    output = {}
    for kind in sorted(CONTROLS):
        relative = f"{folder}/{kind}.json"
        path = task / relative
        record = read(path)
        expected = {"kind", "status", "public_identity", "truth_identity", "artifacts", "method"}
        if (set(record) != expected or record["kind"] != kind or record["status"] != "completed"
                or not isinstance(record["method"], str) or not record["method"].strip()
                or record["public_identity"] != seal["hashes"]["public"]
                or record["truth_identity"] != seal["data"]["private_truth_identity"]
                or not isinstance(record["artifacts"], dict) or not record["artifacts"]):
            raise Blocked("Missing same-data scientific control evidence for " + kind)
        for location, digest in record["artifacts"].items():
            location = path_key(location)
            if (not location.startswith(folder + "/") or location in {relative, *(f"{folder}/{key}.json" for key in CONTROLS)}
                    or seal["task"].get(location, {}).get("sha256") != digest or sha(task / location) != digest):
                raise Invalid("Scientific control raw evidence is missing or changed")
        if seal["task"].get(relative, {}).get("sha256") != sha(path):
            raise Invalid("Scientific control record is absent from the frozen task")
        output[kind] = {"receipt": f"task/{relative}", "attachments": [f"task/{location}" for location in sorted(record["artifacts"])]}
    return output



def request_context(root, task, state, seal, build):
    from .delivery import data_binding
    from .profiles import OFFICIAL, backend_contract, from_seal
    from .workflow import classify, score_directory

    if assessment(seal)["state"] == "blocked":
        raise Blocked("blocked_public_label_recovery")
    if (not seal["role_backed"] or from_seal(seal).name != OFFICIAL
            or seal.get("backend") != backend_contract(from_seal(seal))):
        raise Blocked("Scientific admission requires this official runner's role-backed frozen task")
    plan = inventory(root / "plan")
    if plan != state["plan_manifest"] or sha(root / "config.json") != state["config_sha256"]:
        raise Invalid("Independent scientific review inputs changed after the freeze")
    sources = read(root / "plan/sources.json")
    if not isinstance(sources, list) or not sources or not all(
            isinstance(row, dict) and isinstance(row.get("url"), str) and row["url"].startswith("https://")
            and row.get("retrieved_at") and HASH.fullmatch(row["sha256"]) and type(row["bytes"]) is int and row["bytes"] > 0
            for row in sources):
        raise Invalid("Scientific review requires the Lead's frozen source provenance")
    score_path = score_directory(root, state) / "receipt.json"
    judge_path = root / "judge/receipt/receipt.json"
    judge, score = read(judge_path), read(score_path)
    proof = state["proof"]
    if (classify(judge, score) not in {"easy", "hard"} or judge["task_identity"] != seal["task_identity"]
            or score["task_identity"] != seal["task_identity"] or score["source"] != seal["source"]
            or score["profile"] != seal["profile"] or score["docker_engine_id"] != build["docker_engine_id"]
            or score["output_identity"] != identity(proof["judge_output"])
            or proof["score"]["receipt.json"]["sha256"] != sha(score_path)
            or proof["judge_receipt"]["receipt.json"]["sha256"] != sha(judge_path)):
        raise Invalid("Scientific calibration does not point to this task's actual completed model and scorer")
    controls = root / "roles" / f"{state['revision']}-Builder" / "scientific-controls.json"
    if read(controls).get("status") != "passed" or identity(inventory(controls.parent)) != state["role_import_sha256"][controls.parent.name]:
        raise Invalid("Missing frozen Builder scientific controls")
    return {"phase": PHASE, "role": "Reviewer", "revision": state["revision"], "subject": subject(seal, state["id"]),
            "config_sha256": state["config_sha256"], "plan_sha256": identity(plan), "sources_sha256": sha(root / "plan/sources.json"),
            "data": data_binding(seal), "control_packet": frozen_controls(task, seal), "builder_controls_sha256": sha(controls), "judge_receipt_sha256": sha(judge_path),
            "score_receipt_sha256": sha(score_path), "image_id": build["image_id"], "engine_id": build["docker_engine_id"],
            "official_receipt_sha256": state["official_validation"]["sha256"],
            "runtime_receipt_sha256": proof["acceptance"]["receipt.json"]["sha256"],
            "network_receipt_sha256": state["public_boundary_fixture"]["sha256"]}


def context_for(root, task, state, seal):
    from .acceptance import verify_baselines_receipt
    from .images import verified_build
    from .judge.public_boundary import verify_helper
    from .judge.public_fixture import verify_public_fixture
    from .live import require_official

    build = verified_build(task, seal, root / "build")
    context = request_context(root, task, state, seal, build)
    require_official(root, state, task, seal)
    helper = verify_helper(root / "public-helper.json", seal, state["id"], build["docker_engine_id"])
    runtime_evidence = verify_baselines_receipt(root / "acceptance", seal, state["id"], context["runtime_receipt_sha256"],
                             engine_id=build["docker_engine_id"], task=task)
    attempt = state["public_boundary_fixture"]["attempt"]
    if not isinstance(attempt, str) or not attempt.isascii() or not attempt.isdecimal():
        raise Invalid("Malformed scientific-review fixture attempt")
    network_evidence = verify_public_fixture(root / "public-boundary-fixture" / attempt, seal, state["id"], context["network_receipt_sha256"],
                          build, helper_image=helper["image"]["id"])
    if any(row.status != "passed" for row in (runtime_evidence, network_evidence)):
        raise Blocked("Scientific review needs actual live engineering provenance")
    return context


def export_review(run, state):
    from .workflow import ROLES, frozen, require, require_role_backed

    require_role_backed(state)
    require(state, *ALLOWED)
    task, seal, _ = frozen(run, state)
    context = context_for(run, task, state, seal)
    destination = run / "scientific-review-request"
    destination.mkdir(mode=0o700)
    shutil.copytree(task, destination / "task")
    shutil.copytree(run / "plan", destination / "plan")
    for source, name in ((run / "frozen/seal.json", "seal.json"), (run / "judge/receipt/receipt.json", "judge.json"),
                         (run / "roles" / f"{state['revision']}-Builder" / "scientific-controls.json", "controls.json")):
        shutil.copyfile(source, destination / name)
    from .workflow import score_directory

    shutil.copyfile(score_directory(run, state) / "receipt.json", destination / "score.json")
    model, effort = ROLES["Reviewer"]
    request = {"context": context, "model": model, "effort": effort, "inputs": inventory(destination),
               "required_decision": ["analysis.json", "review.md"]}
    write(destination / "request.json", request)
    state["scientific_review_request_sha256"] = sha(destination / "request.json")
    write(run / "state.json", state)
    return {"status": "exported", "request": str(destination / "request.json"), "phase": PHASE}


def claim(request, artifacts):
    header = read(request)
    manifest = inventory(artifacts)
    if set(manifest) != {"analysis.json", "review.md"} or any(
            item["type"] != "file" or not item["bytes"] for item in manifest.values()):
        raise Invalid("A scientific-admission Reviewer must supply analysis and an independent rationale")
    result = read(artifacts / "analysis.json")
    required = {"context_sha256", "outcome", "controls", "calibration"}
    context = header["context"]
    controls = result.get("controls")
    if (set(result) != required or context.get("role") != "Reviewer" or context.get("phase") != PHASE
            or result["context_sha256"] != identity(context) or result["outcome"] not in {"approve", "reject", "rework"}
            or not isinstance(controls, dict) or set(controls) != CONTROLS
            or any(set(x) != {"method", "evidence", "conclusion"} or not isinstance(x["method"], str) or not x["method"].strip()
                   or not isinstance(x["evidence"], list) or not x["evidence"]
                   or any(not isinstance(cite, str) or not cite.strip() for cite in x["evidence"])
                   or x["conclusion"] not in {"supported", "failed", "inconclusive"} for x in controls.values())
            or result["calibration"] != {"judge": context["judge_receipt_sha256"], "score": context["score_receipt_sha256"]}):
        raise Invalid("Scientific decision lacks a valid control or calibrated evidence for the frozen subject")
    for kind, row in controls.items():
        bound = context["control_packet"][kind]
        if result["outcome"] == "approve" and not {bound["receipt"], *bound["attachments"]} <= set(row["evidence"]):
            raise Invalid("Approval omits original files from a required independent scientific control")
        for cite in row["evidence"]:
            record = header["inputs"].get(cite)
            if not isinstance(record, dict) or record["type"] != "file":
                raise Invalid("Scientific review cited a file outside the frozen evidence packet")
    if result["outcome"] == "approve" and any(x["conclusion"] != "supported" for x in controls.values()):
        raise Invalid("Approval cannot replace missing or adverse scientific controls")
    return {"role": "Reviewer", "phase": PHASE, "request_sha256": sha(request),
            "artifacts_sha256": identity(manifest), "outcome": result["outcome"]}


def verify_packet(root, task, state, seal):
    packet = root / "scientific-review-request"
    request = packet / "request.json"
    header = read(request)
    entries = inventory(packet)
    entries.pop("request.json")
    if (sha(request) != state.get("scientific_review_request_sha256") or header["inputs"] != entries
            or header["context"] != context_for(root, task, state, seal)):
        raise Invalid("Scientific-admission request or its original input evidence changed")
    return request


def import_review(run, state, artifacts, rollout, turn_id):
    from .integrity import regular
    from .workflow import check_role_thread, frozen, move, require, require_role_backed, turn_evidence

    require_role_backed(state)
    require(state, *ALLOWED)
    task, seal, _ = frozen(run, state)
    request = verify_packet(run, task, state, seal)
    attested = claim(request, artifacts)
    regular(rollout)
    evidence = turn_evidence("Reviewer", rollout, turn_id=turn_id, expected_claim=attested)
    check_role_thread(run, state, evidence)
    role = run / "roles" / f"{state['revision']}-Reviewer-scientific-admission"
    role.mkdir(mode=0o700)
    shutil.copytree(artifacts, role / "analysis")
    shutil.copyfile(rollout, role / "rollout.jsonl")
    if evidence != turn_evidence("Reviewer", role / "rollout.jsonl", turn_id=turn_id, expected_claim=claim(request, role / "analysis")):
        raise Invalid("Independent Reviewer original evidence changed during import")
    write(role / "model.json", evidence)
    state["role_import_sha256"][role.name] = identity(inventory(role))
    state["scientific_review"] = {"role": role.name, "decision": attested["outcome"]}
    target = {"reject": "scientific_rejected", "rework": "scientific_rework_required"}.get(attested["outcome"], state["state"])
    move(run, state, target)
    return {"status": "reviewed", "phase": PHASE, "decision": attested["outcome"]}


def verified_review(root, task, state, seal):
    from .workflow import check_role_thread, turn_evidence

    if assessment(seal)["state"] == "blocked" or not state or "scientific_review" not in state:
        return None
    location = state["scientific_review"]
    name = f"{state['revision']}-Reviewer-scientific-admission"
    if location["role"] != name:
        raise Invalid("Invalid scientific Reviewer enrollment")
    role = root / "roles" / name
    if identity(inventory(role)) != state["role_import_sha256"][name]:
        raise Invalid("Attested scientific Reviewer artifacts changed")
    request = verify_packet(root, task, state, seal)
    attested = claim(request, role / "analysis")
    model = read(role / "model.json")
    rescanned = turn_evidence("Reviewer", role / "rollout.jsonl", turn_id=model["turn_id"], expected_claim=attested)
    if rescanned != model or location["decision"] != attested["outcome"]:
        raise Invalid("Scientific Reviewer evidence does not attest the accepted decision")
    check_role_thread(root, state, rescanned, current_role_dir=role)
    return {"verdict": attested["outcome"], "proof_sha256": state["role_import_sha256"][name]}
