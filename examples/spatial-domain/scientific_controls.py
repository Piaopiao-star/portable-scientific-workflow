"""Exercise scorer invariance and failure modes against synthetic and real truth."""

import argparse
from collections import Counter
import csv
import json
import math
import os
from pathlib import Path
import random
import shutil
import sys
from tempfile import TemporaryDirectory

from sklearn.metrics import adjusted_rand_score, f1_score

TASK = Path(os.environ.get("PORTABLE_CONTROL_TASK", Path(__file__).with_name("task")))
sys.path.insert(0, str(TASK / "tests"))
from public_score import FINAL_LABELS, QUERY_IDS, TRAIN_IDS, InputError, Section, evaluate, grade
from verify import verified_sections

DOC = {
    "seed": 0, "training_section_ids": list(TRAIN_IDS), "feature_ids": ["control"],
    "settings": {"control": True}, "preprocessing": {"control": True},
    "validation_metrics": {"control": True},
}


def tsv(path, entries):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("section_id", "spot_id", "label"))
        writer.writerows(entries)


def submit(base, name, predictions, mapping=None):
    path = base / name
    path.mkdir(parents=True)
    (path / "report.md").write_text("Frozen scientific control fixture.\n")
    (path / "method.json").write_text(json.dumps(DOC))
    if mapping is not None:
        (path / "label_map.json").write_text(json.dumps(mapping))
    if predictions is not None:
        tsv(path / "predictions.tsv", predictions)
    return path


def synthetic_controls():
    rng = random.Random(1234)
    for trial in range(60):
        truth = {f"s{i}": rng.choice(FINAL_LABELS[:3]) for i in range(1 + trial)}
        rows = {("synthetic", key): rng.choice(FINAL_LABELS) for key in truth}
        spots = frozenset([*truth, "masked"])
        rows["synthetic", "masked"] = "WM"
        section = Section("synthetic", spots, truth, ())
        our = evaluate({"synthetic": section}, rows)
        y = list(truth.values())
        p = [rows["synthetic", key] for key in truth]
        assert math.isclose(our["aggregate"]["A"], adjusted_rand_score(y, p), abs_tol=1e-12)
        assert math.isclose(our["aggregate"]["F"], f1_score(y, p, average="macro"), abs_tol=1e-12)
        assert our["sections"]["synthetic"]["boundary"]["F"] == 1.0
    section = Section("broken", frozenset({"id"}), {}, ())
    try:
        evaluate({"broken": section}, {("broken", "id"): "WM"})
    except InputError:
        pass
    else:
        raise AssertionError("empty truth failed to raise infrastructure error")


def benchmark_controls(base, sections):
    rng = random.Random(0)
    order = FINAL_LABELS
    all_labels = {(sec, key): section.truth.get(key, "WM") for sec, section in sections.items()
                  for key in sorted(section.spots)}
    rows = [(sec, key, value) for (sec, key), value in all_labels.items()]
    training_labels = Counter()
    for name in TRAIN_IDS:
        with (TASK / f"environment/public/input/train/{name}/labels.tsv").open() as stream:
            training_labels.update(row["label"] for row in csv.DictReader(stream, delimiter="\t"))
    majority = sorted(training_labels, key=lambda label: (-training_labels[label], label))[0]

    controls = {}

    def run(name, rows, expected, mapping=None):
        output = submit(base, name, rows, mapping)
        result = grade(output, sections)
        assert result["reward"] == expected, f"{name}: {result['reward']} != {expected}"
        controls[name] = result
        return result

    truth = run("oracle_truth", rows, 1)
    assert truth["aggregate"] == {"A": 1.0, "F": 1.0, "F_min": 1.0, "Q": 1.0}
    alias = {key: f" LaYeR {key[1]} " for key in order[:-1]} | {"WM": " White Matter "}
    shuffled = rows[:]
    rng.shuffle(shuffled)
    assert run("equivalent_alias_rows", [(s, k, alias[v]) for s, k, v in shuffled], 1) == truth
    mapped = {(label, parity): f"group-{i}-{parity}" for i, label in enumerate(order)
              for parity in (0, 1)}
    assert run("equivalent_split_and_map",
               [(s, k, mapped[v, i % 2]) for i, (s, k, v) in enumerate(shuffled)], 1,
               {key: alias[label] for (label, _), key in mapped.items()}) == truth
    assert run("masked_only_changed",
               [(s, k, v if k in sections[s].truth else "L1") for s, k, v in rows], 1) == truth

    invalid = {
        "missing_file": None,
        "header_only": [],
        "missing_one_row": rows[:-1],
        "duplicate_one_row": [*rows, rows[0]],
        "wrong_id": [*rows[:-1], (rows[-1][0], "not-a-query-key", rows[-1][2])],
        "invalid_label": [*rows[:-1], (*rows[-1][:2], "L23")],
        "nonsemantic_numeric_label": [*rows[:-1], (*rows[-1][:2], "1")],
    }
    for name, values in invalid.items():
        result = run(name, values, 0)
        assert result["status"] == "submission_error" and result["reason"]
    empty = submit(base, "empty_file", rows)
    (empty / "predictions.tsv").write_text("")
    controls["empty_file"] = grade(empty, sections)
    assert controls["empty_file"]["reward"] == 0
    assert controls["empty_file"]["status"] == "submission_error"

    for name, label in [("all_wm", "WM"), ("training_majority", majority)]:
        assert run(name, [(s, k, label) for s, k, _ in rows], 0)["status"] == "scored"
    wrong = dict(zip(order, order[1:] + order[:1], strict=True))
    cyclic = run("cyclic_wrong_semantics", [(s, k, wrong[v]) for s, k, v in rows], 0)
    assert cyclic["aggregate"]["A"] == 1.0 and cyclic["aggregate"]["F"] == 0.0
    for seed in range(5):
        randomizer = random.Random(seed)
        run(f"random_seed_{seed}", [(s, k, randomizer.choice(order)) for s, k, _ in rows], 0)
    permuted = []
    for section in QUERY_IDS:
        pairs = [(s, k, v) for s, k, v in rows if s == section]
        semantic = [v for _, _, v in pairs]
        rng.shuffle(semantic)
        permuted.extend((s, k, label) for (s, k, _), label in zip(pairs, semantic, strict=True))
    assert run("sectionwise_shuffled_labels", permuted, 0)["aggregate"]["F"] < 1
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    args.evidence.mkdir(parents=True, exist_ok=True)
    controls = args.evidence / "outputs"
    controls.mkdir()
    synthetic_controls()
    truth = TASK / "tests/truth"
    sections = verified_sections(truth)
    results = benchmark_controls(controls, sections)
    with TemporaryDirectory(dir=args.evidence) as broken:
        copy = Path(broken) / "truth"
        shutil.copytree(truth, copy)
        (copy / QUERY_IDS[0] / "labels.tsv").write_text("spot_id\tlabel\n")
        try:
            verified_sections(copy)
        except InputError:
            pass
        else:
            raise AssertionError("corrupt input was treated as a valid scientific score")
    results["synthetic_ari_f1"] = {"status": "passed", "cases": 60, "tolerance": 1e-12}
    results["corrupt_private_truth"] = {"status": "infrastructure_error", "reward": None}
    (args.evidence / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"Passed {len(results)} controls. Actual results in {args.evidence / 'metrics.json'}.")


if __name__ == "__main__":
    main()
