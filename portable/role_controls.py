"""Post-preflight Builder control evidence for ordinary role-backed tasks."""
from pathlib import Path
import shutil

from .evidence_origin import CONTROLLER, current, require_origin
from .integrity import Blocked, Invalid, HASH, identity, inventory, path_key, read, sha, verify, write

PHASE="builder-scientific-controls"


def context(run,state,seal):
    return {"phase":PHASE,"role":"Builder","run_id":state["id"],"revision":state["revision"],
            "task_identity":seal["task_identity"],"source":seal["source"],"profile":seal["profile"],
            "builder_identity":state["role_import_sha256"][f"{state['revision']}-Builder"],
            "target_receipt_sha256":sha(run/"target-preflight/RESULT.json")}


def claim(request,artifacts):
    packet=read(request)
    files=inventory(artifacts)
    result=read(artifacts/"controls.json")
    if (set(result)!={"context_sha256","method","controls","status"}
            or result["context_sha256"]!=identity(packet["context"]) or result["status"]!="passed"
            or not isinstance(result["method"],str) or not result["method"].strip()):
        raise Invalid("Incomplete original Builder control evidence")
    artifact_names={name for name,row in files.items() if row["type"]=="file" and name!="controls.json"}
    cited=set()
    if not isinstance(result["controls"],dict) or set(result["controls"])!={"negative","legitimate_equivalent"}:
        raise Invalid("Builder controls must exercise both failure and legitimate equivalence")
    for entry in result["controls"].values():
        if not isinstance(entry,dict) or set(entry)!={"argv","exit","artifacts","observed","expected"} or (
                not isinstance(entry["argv"],list) or not entry["argv"] or not all(isinstance(x,str) and x for x in entry["argv"])
                or type(entry["exit"]) is not int or entry["exit"]!=0 or entry["observed"]!=entry["expected"]
                or not entry["artifacts"]):
            raise Invalid("Missing executed control command or known outcome")
        for name,digest in entry["artifacts"].items():
            if name not in artifact_names or not HASH.fullmatch(digest) or sha(artifacts/path_key(name))!=digest:
                raise Invalid("Missing or altered Builder control raw attachment")
            cited.add(name)
    if cited!=artifact_names:
        raise Invalid("Unlisted Builder control attachments")
    return {"role":"Builder","phase":PHASE,"request_sha256":sha(request),"artifacts_sha256":identity(files)}


def export_controls(run,state,runtime):
    from .preflight import require_target
    from .workflow import frozen,require_role_backed

    require_role_backed(state)
    task,seal,_=frozen(run,state)
    gate=require_target(run,runtime,task,seal,state["id"],phase="controls-export")
    folder=run/"role-controls"
    folder.mkdir(mode=0o700)
    packet=folder/"packet"
    packet.mkdir(mode=0o700)
    shutil.copytree(task,packet/"task")
    shutil.copytree(run/"plan",packet/"plan")
    write(packet/"request.json",{"context":context(run,state,seal),"inputs":inventory(packet),"model":"gpt-6.2-sol","effort":"high",
                                 **({"bootstrap_recheck":gate["bootstrap_recheck"]} if "bootstrap_recheck" in gate else {})})
    state["controls_request_sha256"]=sha(packet/"request.json")
    write(run/"state.json",state)
    return {"status":"exported","request":str(packet/"request.json"),"phase":PHASE}


def checked_request(run,state,seal):
    req=run/"role-controls/packet/request.json"
    model=read(req)
    original=inventory(req.parent)
    del original["request.json"]
    if (sha(req)!=state["controls_request_sha256"] or model["context"]!=context(run,state,seal)
            or model["inputs"]!=original):
        raise Invalid("Builder control request changed")
    return req


def import_controls(run,state,runtime,artifacts,rollout,turn):
    from .preflight import require_target
    from .workflow import check_role_thread,frozen,require_role_backed,turn_evidence

    require_role_backed(state)
    task,seal,_=frozen(run,state)
    gate=require_target(run,runtime,task,seal,state["id"],phase="controls-import")
    request=checked_request(run,state,seal)
    signed=claim(request,artifacts)
    model=turn_evidence("Builder",rollout,turn_id=turn,expected_claim=signed)
    check_role_thread(run,state,model,require_judge=False)
    root=run/"role-controls"
    shutil.copytree(artifacts,root/"artifacts")
    shutil.copy2(rollout,root/"rollout.jsonl")
    write(root/"receipt.json",{"execution_origin":current(),"model":model,"claim":signed,
                              **({"bootstrap_recheck":gate["bootstrap_recheck"]} if "bootstrap_recheck" in gate else {})})
    state["controls_receipt_sha256"]=sha(root/"receipt.json")
    write(run/"state.json",state)
    return {"status":"passed","phase":PHASE}


def require_scientific_controls(run,state,seal):
    from .workflow import turn_evidence

    if "controls_receipt_sha256" not in state:
        raise Blocked("Role-backed scientific execution requires post-preflight Builder controls")
    root=run/"role-controls"
    request=checked_request(run,state,seal)
    receipt=read(root/"receipt.json")
    signed=claim(request,root/"artifacts")
    observed=turn_evidence("Builder",root/"rollout.jsonl",turn_id=receipt["model"]["turn_id"],expected_claim=signed)
    require_origin(CONTROLLER,receipt)
    if sha(root/"receipt.json")!=state["controls_receipt_sha256"] or receipt["model"]!=observed or receipt["claim"]!=signed:
        raise Invalid("Post-preflight Builder control evidence changed")
    return root/"artifacts/controls.json"
