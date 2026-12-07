"""Bind an existing native Harbor model trial to analysis argv without calling a model."""
import re

from .integrity import HASH, Invalid, read, real_directory, sha
from .official import VENDOR, verify_upstream
from .acceptance import official_validity


def analysis_input(trial, expected_result, expected_trajectory, agent, model, runtime, output):
    trial = real_directory(trial)
    if (not HASH.fullmatch(expected_result) or not HASH.fullmatch(expected_trajectory)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*", model)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", agent)):
        raise Invalid("native analysis needs externally supplied digests and explicit agent/model selectors")
    result_file = trial / "result.json"
    trajectory = trial / "agent/trajectory.json"
    real_directory(trajectory.parent)
    if sha(result_file) != expected_result or sha(trajectory) != expected_trajectory:
        raise Invalid("native trial result or original trajectory does not match its external digest")
    raw, trace = read(result_file), read(trajectory)
    observed_agent = (raw.get("agent_info") or {}).get("name")
    if (not observed_agent or observed_agent in {"oracle", "nop", "submission-ingest"}
            or raw.get("trial_name") != trial.name or not isinstance(trace, dict) or not trace.get("steps")
            or not re.fullmatch(r"ATIF-v[0-9]+\.[0-9]+", trace.get("schema_version", ""))):
        raise Invalid("original native Harbor model trial and ATIF trajectory are required")
    official_validity(raw, observed_agent)
    verify_upstream(VENDOR)
    rubric = VENDOR / "rubrics/trial-analysis.toml"
    return {"status": "input_bound", "analysis_executed": False, "runtime_version_required": "0.28.0",
            "format": trace["schema_version"], "producer": "native Harbor model trial",
            "native_or_derived": "native", "source_sha256": expected_trajectory, "result_sha256": expected_result,
            "rubric_sha256": sha(rubric), "argv": [str(runtime / "venv/bin/harbor"), "analyze", "-r", str(rubric),
            "-a", agent, "-m", model, "-n", "1", "-o", str(output), str(trial)]}
