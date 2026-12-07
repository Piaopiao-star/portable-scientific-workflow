"""Frozen exclusion rules for public scientific admission."""
from pathlib import Path

from .integrity import Invalid, read, sha
from .profiles import OFFICIAL, from_seal

ROOT = Path(__file__).resolve().parents[1]
RISK = ROOT / "historical/public-risk-v2.json"
RISK_SHA256 = "140851657084b4e96a0e22903ee6edee8d786fe98088cac9bd38f01906bd7630"


def assessment(seal):
    if from_seal(seal).name != OFFICIAL:
        return {"state": "legacy_scope", "reason": "historical_offline_profile_only", "evidence": []}
    if sha(RISK) != RISK_SHA256:
        raise Invalid("fixed scientific exclusion evidence changed")
    audit = read(RISK)
    sources = seal.get("data", {}).get("original_objects", [])
    originals = {row.get("sha256") for row in sources if isinstance(row, dict)} if isinstance(sources, list) else set()
    origin = seal.get("example") or {}
    known = (origin.get("data_lock_sha256") == audit["data_lock_sha256"]
             or seal["hashes"]["public"] == audit["public_identity"]
             or {audit["label_object_sha256"], *audit["query_position_object_sha256"]} <= originals)
    if known:
        return {"state": "blocked", "reason": "blocked_public_label_recovery", "evidence": [RISK_SHA256]}
    return {"state": "pending", "reason": "pending_public_mapping_applicability", "evidence": []}


def prevents_admission(seal, *, decision=None):
    state = assessment(seal)["state"]
    if state == "legacy_scope":
        return False
    return state == "blocked" or not decision or decision["verdict"] != "approve"
