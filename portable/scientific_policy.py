"""Frozen applicability of the original public-label recovery evidence."""
import ast
from pathlib import Path
import re

from .integrity import Invalid, identity, read, sha
from .profiles import OFFICIAL, from_seal

ROOT = Path(__file__).resolve().parents[1]
RISK = ROOT / "historical/public-risk-v2.json"
RISK_SHA256 = "140851657084b4e96a0e22903ee6edee8d786fe98088cac9bd38f01906bd7630"
REFERENCE = ROOT/"tasks/life-sciences/biology/spatial-domain"
CORE = ("tests/verify.py","tests/public_score.py","tests/test_outputs.py")


def audit_record():
    if sha(RISK)!=RISK_SHA256:
        raise Invalid("fixed scientific exclusion evidence changed")
    return read(RISK)


def recovery_sources(audit):
    return {audit["label_object_sha256"],*audit["query_position_object_sha256"]}


def scorer_trees(task,entries):
    result={}
    for name in CORE:
        row=entries.get(name,{})
        if row.get("type")!="file" or row["bytes"]>2_000_000:
            continue
        try:
            tree=ast.parse((task/name).read_bytes())
        except (SyntaxError,ValueError):
            continue
        for node in ast.walk(tree):
            body=getattr(node,"body",None)
            if isinstance(body,list) and body and isinstance(body[0],ast.Expr):
                left=body[0].value
                if isinstance(left,ast.Constant) and isinstance(left.value,str):
                    del body[0]
        result[name]=tree
    return result


def inert_tail(reference, candidate):
    """Accept a preserved scoring core plus declarations with no import-time work."""
    if len(candidate.body)<len(reference.body):
        return False
    core=candidate.body[:len(reference.body)]
    if ast.dump(ast.Module(body=core,type_ignores=[]))!=ast.dump(reference):
        return False
    occupied=set()
    for node in ast.walk(reference):
        if isinstance(node,ast.Name):
            occupied.add(node.id)
        elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            occupied.add(node.name)
        elif isinstance(node,ast.alias):
            occupied.add(node.asname or node.name.split(".")[0])
    for node in candidate.body[len(core):]:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            try:
                ast.literal_eval(node.value)
            except (TypeError,ValueError):
                return False
        elif isinstance(node,ast.FunctionDef):
            args=node.args
            arguments=[*args.posonlyargs,*args.args,*args.kwonlyargs,args.vararg,args.kwarg]
            if (node.decorator_list or node.returns or node.type_params or args.defaults
                    or any(args.kw_defaults) or any(arg and arg.annotation for arg in arguments)):
                return False
            name=node.name
        else:
            return False
        if name in occupied or name.startswith("__"):
            return False
        occupied.add(name)
    return True


def frozen_relation(task,seal):
    """Derive input-to-target scope from the actual frozen contract, not a role label."""
    audit=audit_record()
    entries=seal["task"]
    sources=seal["data"].get("original_objects",[])
    originals={row.get("sha256") for row in sources if isinstance(row,dict)} if isinstance(sources,list) else set()
    origin=seal.get("example") or {}
    use_original_lock=origin.get("data_lock_sha256")==audit["data_lock_sha256"]
    public_match=seal["hashes"]["public"]==audit["public_identity"]
    shared=recovery_sources(audit)<=originals or use_original_lock or public_match
    current=scorer_trees(task,entries)
    reference=scorer_trees(REFERENCE,{name:{"type":"file","bytes":(REFERENCE/name).stat().st_size} for name in CORE})
    matched=sorted(name for name,tree in current.items() if name in reference and inert_tail(reference[name],tree))
    instructions=(task/"instruction.md").read_text() if entries["instruction.md"]["bytes"]<=2_000_000 else ""
    contract=re.sub(r"\s+"," ",instructions.casefold())
    named_target=("cortical" in contract and "domain" in contract and
                  ("query spot" in contract or "query sections" in contract) and "predict" in contract)
    label_truth=any(re.fullmatch(r"tests/truth/[^/]+/labels\.tsv",name) for name in entries)
    # Two exact semantic scorer components prove this contract even when the
    # instructions are relabeled. The instruction and truth format provide a
    # secondary signal when the same scorer is cosmetically rewrapped.
    same_target=shared and ("tests/public_score.py" in matched and (
        "tests/verify.py" in matched or named_target and label_truth) or public_match and named_target and label_truth)
    return {"schema":1,"audit_sha256":RISK_SHA256,"status":"recovery_applies" if same_target else (
            "shared_sources_unresolved" if shared else "not_matched"),"public_identity":seal["hashes"]["public"],
            "scorer_identity":seal["hashes"]["scorer"],"truth_identity":seal["data"]["private_truth_identity"],
            "instruction_sha256":entries["instruction.md"]["sha256"],"matched_scorer_components":matched,
            "source_evidence":{"direct_object_bundle":recovery_sources(audit)<=originals,
                               "example_data_lock":use_original_lock,"exact_public_input":public_match},
            "target_signals":{"instruction_describes_cortical_prediction":named_target,"query_label_truth":label_truth}}


def validate_relation(task,seal):
    if "scientific_relation" in seal and frozen_relation(task,seal)!=seal["scientific_relation"]:
        raise Invalid("Frozen recovery scope does not match actual public input and scorer")


def assessment(seal):
    if from_seal(seal).name!=OFFICIAL:
        return {"state":"legacy_scope","reason":"historical_offline_profile_only","evidence":[]}
    audit=audit_record()
    relation=seal.get("scientific_relation")
    if relation is None:
        # Verify artifacts frozen before relation-v1 under their original
        # semantics. Fresh scientific admission always requires relation-v1.
        sources=seal.get("data",{}).get("original_objects",[])
        originals={row.get("sha256") for row in sources if isinstance(row,dict)} if isinstance(sources,list) else set()
        origin=seal.get("example") or {}
        known=(origin.get("data_lock_sha256")==audit["data_lock_sha256"]
               or seal["hashes"]["public"]==audit["public_identity"] or recovery_sources(audit)<=originals)
    else:
        known=relation["status"]=="recovery_applies"
    if known:
        return {"state":"blocked","reason":"blocked_public_label_recovery","evidence":[RISK_SHA256]}
    return {"state":"pending","reason":"pending_public_mapping_applicability","evidence":[]}


def prevents_admission(seal,*,decision=None):
    state=assessment(seal)["state"]
    if state=="legacy_scope":
        return False
    return state=="blocked" or not decision or decision["verdict"]!="approve"
