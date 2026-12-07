"""Compare the unchanged private grader and learner-visible parser/metrics on real controls."""
import argparse
import ast
import importlib.util
from pathlib import Path
import sys
import tempfile

from .integrity import Invalid, read, sha, write
from .images import ROOT

EXAMPLE = ROOT / "examples/spatial-domain"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def run(task, destination):
    destination.mkdir(mode=0o700)
    old_path = EXAMPLE / "task/tests/public_score.py"
    private_path = task / "tests/public_score.py"
    public_path = task / "environment/public/public_score.py"
    verifier_path = task / "tests/verify.py"
    if sha(private_path) != sha(old_path) or sha(verifier_path) != sha(EXAMPLE / "task/tests/verify.py"):
        raise Invalid("private scientific grading policy or verifier changed")
    old_nodes = list(ast.parse(old_path.read_text()).body)
    expected = [node for node in old_nodes if not (
        isinstance(node, ast.FunctionDef) and node.name == "grade" or isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id in {"THRESHOLDS", "ABS_TOL"} for target in node.targets))]
    actual = ast.parse(public_path.read_text()).body
    if [ast.dump(node) for node in actual] != [ast.dump(node) for node in expected]:
        raise Invalid("learner-visible parser/metrics code changed beyond removal of private policy")
    old = load_module("legacy_metrics", old_path)
    priv = load_module("public_score", private_path)
    pub = load_module("learner_metrics", public_path)
    verifier = load_module("verify", verifier_path)
    import os
    os.environ["PORTABLE_CONTROL_TASK"] = str(task)
    controls = load_module("frozen_controls", EXAMPLE / "scientific_controls.py")
    truth = verifier.verified_sections(task / "tests/truth")
    count = dynamic_count = 0

    def joint_grade(output, sections):
        nonlocal count, dynamic_count
        score = priv.grade(output, sections)
        if old.grade(output, sections) != score:
            raise Invalid("legacy and current private grader disagree on the same submission")
        count += 1
        if score["status"] == "scored":
            pred = pub.read_predictions(output, sections)
            metrics = pub.evaluate(sections, pred)
            if metrics != {key: score[key] for key in metrics}:
                raise Invalid("public metrics differ from private metrics")
            dynamic_count += 1
        return score

    controls.grade = joint_grade
    with tempfile.TemporaryDirectory(dir=destination) as transient:
        controls.benchmark_controls(Path(transient), truth)
    write(destination / "RESULT.json", {"status": "passed", "legacy_policy_sha256": sha(old_path),
          "new_private_policy_sha256": sha(private_path), "public_metrics_sha256": sha(public_path),
          "verifier_sha256": sha(verifier_path), "private_thresholds": priv.THRESHOLDS,
          "private_abs_tolerance": priv.ABS_TOL, "same_output_private_comparisons": count,
          "same_output_public_metric_comparisons": dynamic_count})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    run(args.task, args.destination)
