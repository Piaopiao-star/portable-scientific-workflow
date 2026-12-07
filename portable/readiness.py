"""Independent readiness axes. Boolean gates are derived and validated."""
from .integrity import HASH, Invalid

DEFAULT = {
    "technical_structure": ("not_run", "official_static_unverified"),
    "runtime_reproduction": ("blocked", "new_profile_mac_docker_pending"),
    "network_isolation": ("blocked", "public_only_egress_private_boundary_unverified"),
    "archive_integrity": ("not_run", "complete_delivery_unverified"),
    "author_metadata": ("user_author_draft", "user_reserved_author_fields"),
    "scientific_provenance": ("scoped", "documented_origin_and_single_query_donor"),
    "scientific_validity": ("blocked", "pending_public_mapping_applicability"),
    "scientific_calibration": ("blocked", "legacy_evidence_only_and_new_profile_unverified"),
    "human_authorship": ("not_attested", "official_human_declaration_required"),
    "proposal_approval": ("not_submitted", "no_official_proposal"),
    "official_review": ("not_submitted", "no_official_review"),
    "official_ci_compatibility": ("not_run", "docker_unpinned_official_validation_not_executed"),
    "data_distribution": ("blocked", "official_mirror_and_data_redistribution_unresolved"),
    "native_harbor_model_trial": ("blocked", "no_authorized_native_trial_with_host_only_credentials"),
    "official_trajectory_analysis": ("blocked", "custom_rpc_is_not_native_harbor_trial"),
}
STATES = {"not_run", "passed", "failed", "blocked", "scoped", "user_author_draft",
          "passed_with_author_draft", "not_attested", "not_submitted"}
TECHNICAL = ("technical_structure", "runtime_reproduction", "archive_integrity")


def derive(axes):
    if set(axes) != set(DEFAULT):
        raise Invalid("readiness axes are incomplete or unknown")
    for value in axes.values():
        if (set(value) != {"status", "reason", "evidence_sha256"} or value["status"] not in STATES
                or not isinstance(value["reason"], str) or not value["reason"] or not isinstance(value["evidence_sha256"], list)
                or any(not isinstance(sha, str) or not HASH.fullmatch(sha) for sha in value["evidence_sha256"])
                or (value["status"] in {"passed", "passed_with_author_draft"} and not value["evidence_sha256"])):
            raise Invalid("invalid readiness evidence")
    def status(name):
        return axes[name]["status"]
    engineering = (status(TECHNICAL[0]) in {"passed", "passed_with_author_draft"}
                   and all(status(key) == "passed" for key in TECHNICAL[1:]))
    submission = all(status(key) == "passed" for key in axes if key != "official_review")
    example_science_ready = (status("scientific_validity") == "passed" and status("scientific_calibration") == "passed")
    return {"technical_delivery_ready": engineering, "example_science_ready": example_science_ready,
            "benchmark_admission": example_science_ready and submission,
            "github_private_release_ready": engineering,
            "submission_ready": submission,
            "official_release_ready": submission and status("official_review") == "passed"}


def operational_readiness(*, technical="not_run", evidence=None, scope="official", public_risk=None):
    axes = {key: {"status": status, "reason": reason, "evidence_sha256": []}
            for key, (status, reason) in DEFAULT.items()}
    if scope == "legacy":
        axes["scientific_calibration"]["reason"] = "historical_offline_profile_only"
    if technical != "not_run":
        axes["technical_structure"] = {"status": technical, "reason": "pinned_static_checks",
                                       "evidence_sha256": [evidence] if evidence else []}
    if public_risk is not None:
        axes["scientific_validity"] = {"status": "blocked", "reason": "blocked_public_label_recovery",
                                       "evidence_sha256": [public_risk]}
    return {"schema": 1, "axes": axes, **derive(axes)}


def validate(record):
    if not isinstance(record, dict) or record.get("schema") != 1:
        raise Invalid("invalid readiness version")
    derived = derive(record["axes"])
    if set(record) != {"schema", "axes", *derived} or any(record[key] is not value for key, value in derived.items()):
        raise Invalid("readiness flags disagree with derived evidence")
    return record
