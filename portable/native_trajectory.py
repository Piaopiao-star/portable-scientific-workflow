"""Bind immutable native Harbor and ATIF artifacts without invoking an agent."""
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote, urlsplit
from uuid import UUID

from .acceptance import native_summary
from .integrity import HASH, Invalid, read, real_directory, sha
from .official import VENDOR, verify_upstream

# Verified against the project-locked Harbor 0.28.0 wheel.
SCHEMA_FILES = {
    "models/trial/result.py": "dddddb1d838efdf15ee8f8361956b4fe4675fac7959d7f2aaf70271f5b7b18c4",
    "models/trajectories/trajectory.py": "74c3aa74f3de38cdcdf3727b771c7ad75d66c2f5a6b43ec7982ed5b1e56b6fbf",
    "models/trajectories/step.py": "6d8cc176449e0d5be46b40fdc9802bcb417f6b11d295c111e670055552abaa4a",
    "models/trajectories/agent.py": "ae26f91b1aa9cba2f9f308b3b1b6a8e92c0851bb191e4bd8df3042b49a0425c6",
}

VALIDATOR = """
from hashlib import file_digest
from importlib.metadata import distribution
from pathlib import Path
import json,sys
pkg=distribution("harbor")
if pkg.version != "0.28.0":
    raise ValueError("Harbor must be the pinned 0.28.0 release")
for name, expected in json.loads(sys.argv[3]).items():
    with Path(pkg.locate_file("harbor/" + name)).open("rb") as f:
        if file_digest(f,"sha256").hexdigest() != expected:
            raise ValueError("pinned Harbor validator source changed")
from harbor.models.trial.result import TrialResult
from harbor.models.trajectories.trajectory import Trajectory
TrialResult.model_validate_json(Path(sys.argv[1]).read_bytes())
Trajectory.model_validate_json(Path(sys.argv[2]).read_bytes())
"""


def validate_native_schema(runtime, result, trajectory):
    import json

    python = runtime / "venv/bin/python"
    if not python.is_file():
        raise Invalid("native analysis requires the pinned Harbor 0.28.0 environment")
    passed = subprocess.run([str(python), "-I", "-B", "-c", VALIDATOR, str(result), str(trajectory),
                             json.dumps(SCHEMA_FILES)], check=False, capture_output=True,
                            env={"PATH": os.defpath}, timeout=30)
    if passed.returncode:
        raise Invalid("native result or trajectory failed the locked Harbor 0.28.0 schema")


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
    try:
        info = raw["agent_info"]
        observed_agent = info["name"]
        uuid = UUID(raw["id"])
        uri = urlsplit(raw["trial_uri"])
        config = raw["config"]
        original_root = Path(unquote(uri.path))
        if (not observed_agent or observed_agent in {"oracle", "nop", "submission-ingest"}
                or uri.scheme != "file" or uri.netloc or uri.query or uri.fragment
                or original_root.name != trial.name or raw["trial_name"] != trial.name
                or config["trial_name"] != trial.name or Path(config["trials_dir"]) != original_root.parent
                or not HASH.fullmatch(raw["task_checksum"])
                or trace["agent"]["name"].casefold() != observed_agent.casefold()
                or trace["agent"]["version"] != info["version"]
                or not any(step["source"] == "agent" for step in trace["steps"])
                or not re.fullmatch(r"ATIF-v1\.[0-8]", trace["schema_version"])):
            raise Invalid("original native model trial and associated ATIF trajectory are required")
        native_summary(raw, observed_agent)
    except (TypeError, KeyError, AttributeError, ValueError) as error:
        raise Invalid(f"malformed native model evidence: {error}") from error
    validate_native_schema(runtime, result_file, trajectory)
    if sha(result_file) != expected_result or sha(trajectory) != expected_trajectory:
        raise Invalid("native evidence changed during parsing")
    verify_upstream(VENDOR)
    rubric = VENDOR / "rubrics/trial-analysis.toml"
    return {"status": "input_bound", "analysis_executed": False, "runtime_version_required": "0.28.0",
            "format": trace["schema_version"], "producer": "native Harbor model trial",
            "native_or_derived": "native", "trial_id": str(uuid), "original_agent": info,
            "analysis_agent": agent, "analysis_model": model, "source_sha256": expected_trajectory,
            "result_sha256": expected_result, "rubric_sha256": sha(rubric),
            "argv": [str(runtime / "venv/bin/harbor"), "analyze", "-r", str(rubric),
                     "-a", agent, "-m", model, "-n", "1", "-o", str(output), str(trial)]}
