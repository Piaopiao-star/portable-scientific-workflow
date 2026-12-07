"""Derive readiness from verified producer outputs and the frozen task."""
from dataclasses import dataclass

from .integrity import Invalid, encoded


@dataclass(frozen=True)
class VerifiedEvidence:
    axis: str
    status: str
    digest: str
    subject: dict
    origin: str = "controller_static"


DEFAULT = {
    "technical_structure": ("not_run", "official_static_unverified"),
    "runtime_reproduction": ("blocked", "new_profile_mac_docker_pending"),
    "network_isolation": ("blocked", "public_only_egress_private_boundary_unverified"),
    "archive_integrity": ("not_run", "complete_delivery_unverified"),
    "author_metadata": ("user_author_draft", "user_reserved_author_fields"),
    "scientific_provenance": ("scoped", "frozen_source_and_data_provenance"),
    "scientific_validity": ("pending", "pending_public_mapping_applicability"),
    "scientific_calibration": ("blocked", "legacy_evidence_only_and_new_profile_unverified"),
    "human_authorship": ("not_attested", "official_human_declaration_required"),
    "proposal_approval": ("not_submitted", "no_official_proposal"),
    "official_review": ("not_submitted", "no_official_review"),
    "official_ci_compatibility": ("not_run", "docker_unpinned_official_validation_not_executed"),
    "data_distribution": ("blocked", "official_mirror_and_data_redistribution_unresolved"),
    "native_harbor_model_trial": ("blocked", "no_authorized_native_trial_with_host_only_credentials"),
    "official_trajectory_analysis": ("blocked", "custom_rpc_is_not_native_harbor_trial"),
}
TECHNICAL = ("technical_structure", "runtime_reproduction", "network_isolation", "archive_integrity")
SCIENTIFIC = ("scientific_validity", "scientific_calibration")


def subject(seal, run_id):
    from .integrity import identity, path_key

    if "/" in path_key(run_id):
        raise Invalid("run identity must be a single segment")
    return {"run_id": run_id, "task_identity": seal["task_identity"], "source": seal.get("source"),
            "profile": seal.get("profile"), "backend": seal.get("backend"), "seal_identity": identity(seal), "public_identity": seal["hashes"]["public"]}


def operational_readiness(*, seal=None, task=None, run_id=None, evidence=()):
    from .official import author_blank
    from .scientific_policy import assessment
    import tomllib

    axes = {key: {"status": status, "reason": reason, "evidence_sha256": []}
            for key, (status, reason) in DEFAULT.items()}
    if seal is not None:
        scientific = assessment(seal)
        if scientific["state"] == "legacy_scope":
            axes["scientific_calibration"]["reason"] = scientific["reason"]
        else:
            axes["scientific_validity"] = {"status": scientific["state"], "reason": scientific["reason"],
                                          "evidence_sha256": scientific["evidence"]}
    from .profiles import OFFICIAL, from_seal

    if (task is not None and seal is not None and from_seal(seal).name == OFFICIAL
            and not author_blank(tomllib.loads((task / "task.toml").read_text()))):
        axes["author_metadata"] = {"status": "blocked", "reason": "no_verified_author_declaration",
                                   "evidence_sha256": []}
    expected = subject(seal, run_id) if evidence else None
    from .evidence_origin import CONTROLLER, OFFLINE

    for item in evidence:
        if item.axis in {"runtime_reproduction", "network_isolation"} and (
                (item.status, item.origin) not in {("passed", CONTROLLER), ("fixture_only", OFFLINE)}):
            raise Invalid("Dynamic readiness proof lacks live or offline producer provenance")
        if item.subject != expected or item.axis not in TECHNICAL + SCIENTIFIC or axes[item.axis]["evidence_sha256"]:
            raise Invalid("readiness producer has the wrong subject or a duplicate axis")
        axes[item.axis] = {"status": item.status, "reason": "verified_" + item.axis,
                          "evidence_sha256": [item.digest]}
    engineering = (axes["technical_structure"]["status"] in {"passed", "passed_with_author_draft"}
                   and all(axes[key]["status"] == "passed" for key in TECHNICAL[1:]))
    science = all(axes[key]["status"] == "passed" for key in SCIENTIFIC)
    return {"schema": 2, "axes": axes, "technical_delivery_ready": engineering,
            "github_private_release_ready": engineering, "example_science_ready": science,
            "benchmark_admission": engineering and science, "submission_ready": False, "official_release_ready": False}


def validate(record, *, expected=None):
    if encoded(record) != encoded(operational_readiness() if expected is None else expected):
        raise Invalid("readiness disagrees with verified producer evidence")
    return record
