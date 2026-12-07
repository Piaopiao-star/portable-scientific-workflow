"""Scoped scientific-risk decisions before model execution."""
from pathlib import Path
import shutil

from .evidence_origin import CONTROLLER, current, require_origin
from .integrity import Invalid
from .integrity import HASH, Blocked, identity, inventory, read, sha, verify, write
from .profiles import OFFICIAL, backend_contract, from_seal
from .scientific_policy import RISK, assessment, audit_record, recovery_sources

PHASE = "public-risk-preflight"
KINDS = {"blind_prediction", "public_reanalysis", "other", "unknown"}
RESULTS = {"direct_recovery", "no_direct_recovery", "intended_public_target", "unknown"}


def digest(value):
    return isinstance(value, str) and HASH.fullmatch(value)


def proposal(folder):
    path = folder / "public-risk.json"
    if not path.is_file():
        return None
    record = read(path)
    fields = {"objective", "scoring_target", "source_sha256", "available_fields", "method",
              "finding", "public_identity", "scoring_identity", "evidence"}
    if (set(record) != fields or record["objective"] not in KINDS or record["finding"] not in RESULTS
            or not all(isinstance(record[key],str) and record[key].strip() for key in ("scoring_target","method"))
            or record["source_sha256"] != sha(folder / "sources.json")
            or not isinstance(record["available_fields"],list)
            or any(not isinstance(field,str) or not field.strip() for field in record["available_fields"])
            or any(record[key] is not None and not digest(record[key]) for key in ("public_identity","scoring_identity"))
            or not isinstance(record["evidence"],list)
            or any(row not in {"research.md", "plan.md", "sources.json"} for row in record["evidence"])):
        raise Invalid("Invalid typed public-risk proposal or source binding")
    return record


def decision_status(record, verdict=None, *, known=False, shared_unresolved=False):
    if known or (record and record["finding"] == "direct_recovery" and record["objective"] != "public_reanalysis"):
        return "blocked"
    if shared_unresolved or not record or record["objective"] == "unknown" or verdict != "approve" or not (
            record["evidence"] and record["available_fields"] and record["public_identity"] and record["scoring_identity"]):
        return "pending"
    if record["objective"] == "public_reanalysis":
        return "admitted" if record["finding"] in {"intended_public_target","no_direct_recovery"} else "pending"
    return "admitted" if record["finding"] == "no_direct_recovery" else "pending"


def context(run,state,*,target=None):
    from .official import source_identity

    lead = run / "roles" / f"{state['revision']}-Lead"
    if identity(inventory(lead)) != state["role_import_sha256"][lead.name]:
        raise Invalid("Lead risk and plan evidence changed")
    profile = from_seal(state, OFFICIAL)
    record = proposal(lead)
    originals = {row["sha256"] for row in read(lead/"sources.json")}
    audit=audit_record()
    shared=recovery_sources(audit)<=originals
    known=False
    if target is not None:
        known=assessment(target)["state"]=="blocked"
        shared=shared or target.get("scientific_relation",{}).get("status")=="shared_sources_unresolved"
        if record:
            record={**record,"public_identity":target["hashes"]["public"],"scoring_identity":target["hashes"]["scorer"]}
    return lead, {"phase":PHASE,"role":"Reviewer","run_id":state["id"],"revision":state["revision"],
           "source":source_identity(),"profile":profile.receipt(),"backend":backend_contract(profile),
           "config_sha256":state["config_sha256"],"plan_sha256":sha(lead/"plan.md"),"sources_sha256":sha(lead/"sources.json"),
           "lead_identity":state["role_import_sha256"][lead.name], "proposal":record,"blocked_known_source":known,
           "shared_sources_unresolved":shared and not known,
           "target":None if target is None else {"task_identity":target["task_identity"],"data":target["data"],
                  "public":target["hashes"]["public"],"scorer":target["hashes"]["scorer"],
                  "scientific_relation":target.get("scientific_relation")}}


def target_applicability(ctx,decision,inputs):
    """A distinct-target opinion is meaningful only with frozen scorer evidence."""
    comparison=decision.get("recovery_scope")
    target=ctx.get("target")
    if not (comparison and target and ctx.get("shared_sources_unresolved") and
            target.get("scientific_relation",{}).get("status")=="shared_sources_unresolved"):
        return False
    fields={"conclusion","target_relation_sha256","reason","scorer_evidence"}
    cited=comparison.get("scorer_evidence")
    if (set(comparison)!=fields or comparison["conclusion"]!="independently_distinct_target"
            or comparison["target_relation_sha256"]!=identity(target["scientific_relation"])
            or not isinstance(comparison["reason"],str) or not comparison["reason"].strip()
            or not isinstance(cited,list) or not cited or any(not isinstance(x,str) for x in cited)):
        return False
    files={name for name in inputs if name.startswith("scorer/") and inputs[name]["type"]=="file"}
    return bool(files) and set(cited)==files and files|{"target-evidence.json","seal.json","instruction.md"}<=set(decision["evidence"])


def claim(request, artifacts):
    packet = read(request)
    manifest = inventory(artifacts)
    decision = read(artifacts / "risk-decision.json")
    if (set(manifest) != {"review.md","risk-decision.json"} or any(row["type"] != "file" or not row["bytes"]
                for row in manifest.values()) or set(decision)-{"recovery_scope"}!={"context_sha256","decision","evidence"}
            or decision["context_sha256"] != identity(packet["context"]) or decision["decision"] not in {"approve","reject","rework"}
            or not isinstance(decision["evidence"],list) or not decision["evidence"]
            or any(name not in packet["inputs"] or packet["inputs"][name]["type"]!="file" for name in decision["evidence"])):
        raise Invalid("Risk Reviewer did not cite this frozen packet and scoped conclusion")
    ctx=packet["context"]
    distinct=target_applicability(ctx,decision,packet["inputs"])
    if "recovery_scope" in decision and not distinct:
        raise Invalid("Distinct recovery scope is not bound to the actual target and its scorer")
    if decision["decision"] == "approve":
        if (decision_status(ctx["proposal"],"approve",known=ctx["blocked_known_source"],
                            shared_unresolved=ctx["shared_sources_unresolved"] and not distinct) != "admitted"
                or not {f"lead/{name}" for name in ctx["proposal"]["evidence"]} <= set(decision["evidence"])
                or (ctx.get("target") and not {"seal.json","instruction.md"}<=set(decision["evidence"]))):
            raise Invalid("Public-risk approval cannot replace missing or blocked evidence")
    return {"role":"Reviewer","phase":PHASE,"request_sha256":sha(request),"artifacts_sha256":identity(manifest),
            "decision":decision["decision"],"distinct_target":distinct}


def export_review(run,state,*,scope="plan"):
    from .workflow import frozen, require, require_role_backed

    require_role_backed(state)
    target_seal=None
    if scope=="target":
        require(state,"task_frozen","image_audited","accepted","public_exported")
        _,target_seal,_=frozen(run,state)
    else:
        require(state,"researched")
    lead,ctx=context(run,state,target=target_seal)
    target=run/("risk-review" if scope=="plan" else "target-risk-review")
    target.mkdir(mode=0o700)
    (target/"packet/lead").mkdir(parents=True)
    for name in ("plan.md","research.md","sources.json","public-risk.json"):
        if (lead/name).is_file():
            shutil.copy2(lead/name,target/"packet/lead"/name)
    if target_seal:
        shutil.copy2(run/"frozen/seal.json",target/"packet/seal.json")
        task=run/"frozen/task"
        shutil.copy2(task/"instruction.md",target/"packet/instruction.md")
        if ctx["shared_sources_unresolved"]:
            # Copy reviewer-visible scorer code, not private labels or input data.
            scorer={}
            for name,row in sorted(target_seal["task"].items()):
                relative=Path(name)
                if (relative.parts[0]=="tests" and "truth" not in relative.parts[1:]
                        and row["type"]=="file" and relative.suffix in {".py",".sh",".toml"}):
                    path=target/"packet/scorer"/relative.relative_to("tests")
                    path.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copy2(task/name,path)
                    scorer[path.relative_to(target/"packet").as_posix()]=row["sha256"]
            write(target/"packet/target-evidence.json",{"target":ctx["target"],"scorer":scorer,
                  "source_sha256":ctx["sources_sha256"],"historical_recovery_sha256":sha(RISK)})
    header={"context":ctx,"inputs":inventory(target/"packet"),"model":"gpt-6-astra","effort":"ultra"}
    request=target/"packet/request.json"
    write(request,header)
    state[("risk_request_sha256" if scope=="plan" else "target_risk_request_sha256")]=sha(request)
    write(run/"state.json",state)
    return {"status":"exported","request":str(request),"phase":PHASE}


def check_packet(root, expected, ctx):
    request=root/"packet/request.json"
    header=read(request)
    if sha(request)!=expected or header["context"]!=ctx:
        raise Invalid("Public-risk approval is outside this run, source, plan or input scope")
    current_inputs=inventory(request.parent)
    del current_inputs["request.json"]
    if current_inputs!=header["inputs"]:
        raise Invalid("Public-risk review evidence changed")
    return request


def import_review(run,state,artifacts,rollout,turn,*,scope="plan"):
    from .workflow import check_role_thread, frozen, require, require_role_backed, turn_evidence

    require_role_backed(state)
    target_seal=None
    if scope=="target":
        require(state,"task_frozen","image_audited","accepted","public_exported")
        _,target_seal,_=frozen(run,state)
    else:
        require(state,"researched")
    _,ctx=context(run,state,target=target_seal)
    prefix="risk" if scope=="plan" else "target_risk"
    folder=run/("risk-review" if scope=="plan" else "target-risk-review")
    request=check_packet(folder,state[prefix+"_request_sha256"],ctx)
    attestation=claim(request,artifacts)
    actual=turn_evidence("Reviewer",rollout,turn_id=turn,expected_claim=attestation)
    check_role_thread(run,state,actual,require_judge=False)
    shutil.copytree(artifacts,folder/"artifacts")
    shutil.copy2(rollout,folder/"rollout.jsonl")
    write(folder/"receipt.json",{"execution_origin":current(),"context":ctx,"model":actual,"claim":attestation})
    state[prefix+"_receipt_sha256"]=sha(folder/"receipt.json")
    write(run/"state.json",state)
    return {"status":"imported","conclusion":attestation["decision"],"phase":PHASE}


def plan_status(run,state,*,target=None):
    from .workflow import turn_evidence

    _,ctx=context(run,state,target=target)
    verdict=None
    distinct=False
    prefix="target_risk" if target else "risk"
    expected=state.get(prefix+"_receipt_sha256")
    if expected:
        folder=run/("target-risk-review" if target else "risk-review")
        request=check_packet(folder,state[prefix+"_request_sha256"],ctx)
        record=read(folder/"receipt.json")
        require_origin(state["execution_origin"],record)
        attestation=claim(request,folder/"artifacts")
        observed=turn_evidence("Reviewer",folder/"rollout.jsonl",turn_id=record["model"]["turn_id"],expected_claim=attestation)
        if sha(folder/"receipt.json")!=expected or (record["context"],record["model"],record["claim"])!=(ctx,observed,attestation):
            raise Invalid("Public-risk review original receipt changed")
        verdict=attestation["decision"]
        distinct=attestation["distinct_target"]
    status=decision_status(ctx["proposal"],verdict,known=ctx["blocked_known_source"],
                           shared_unresolved=ctx["shared_sources_unresolved"] and not distinct)
    return {"status":status,"subject_sha256":identity(ctx),"receipt_sha256":expected,
            "proposal":ctx["proposal"],"execution_origin":state["execution_origin"]}


def seal_status(run,state,seal):
    risk=assessment(seal)
    if risk["state"]=="blocked":
        return {"status":"blocked","reason":risk["reason"]}
    if state is None:
        return {"status":"pending","reason":"engineering_or_unreviewed_example"}
    checked=plan_status(run,state)
    if checked!=state.get("scientific_plan"):
        raise Invalid("Public-risk evidence changed after plan freeze")
    if checked["status"]=="admitted":
        record=checked["proposal"]
        if (record["public_identity"],record["scoring_identity"])!=(
                seal["hashes"]["public"],seal["hashes"]["scorer"]):
            return {"status":"pending","reason":"target_data_or_scoring_object_changed"}
    return checked


def require_admission(run,state,seal):
    if from_seal(seal).name!=OFFICIAL:
        return
    if "scientific_relation" not in seal:
        raise Blocked("Formal execution requires the current frozen recovery-scope schema")
    report=seal_status(run,state,seal)
    if report!=seal.get("scientific_preflight") or report["status"]=="blocked":
        raise Blocked("Frozen public-risk assessment is blocked or differs from the source records")
    if report["status"]!="admitted" and state.get("target_risk_receipt_sha256"):
        report=plan_status(run,state,target=seal)
    if report["status"]!="admitted" or report.get("execution_origin")!=CONTROLLER:
        raise Blocked("Formal scientific execution requires current independently reviewed public-risk admission")
