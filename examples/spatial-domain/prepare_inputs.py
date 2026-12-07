"""Build opaque, donor-separated CSR inputs and private verifier truth."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import secrets

import h5py
import numpy as np
from scipy import sparse

SPLIT = {
    "train": ("Br5292", ("151507", "151508", "151509", "151510")),
    "validation": ("Br5595", ("151669", "151670", "151671", "151672")),
    "query": ("Br8100", ("151673", "151674", "151675", "151676")),
}
EXPECTED = {"train": 18033, "validation": 15284, "query": 14364}
FORWARD_OFFSETS = ((0, 2), (1, -1), (1, 1))


def unique_add(values, key, value):
    if key in values:
        raise ValueError(f"duplicate source key: {key}")
    values[key] = value


def write_tsv(path, columns, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(columns)
        writer.writerows(rows)


def load_annotations():
    raw_labels = {}
    for name in ("first.csv", "second.csv"):
        with (RAW / name).open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                unique_add(raw_labels, (row["sample_name"], row["spot_name"]), row["layer"])
    compare = {}
    with (RAW / "barcode_map.tsv").open(encoding="utf-8", newline="") as stream:
        for barcode, section, label in csv.reader(stream, delimiter="\t"):
            unique_add(compare, (section, barcode), label)
    normalized = {key: "L3" if label == "Layer 2/3" else label.replace("Layer ", "L")
                  for key, label in raw_labels.items()}
    if normalized != compare or len(compare) != 47329:
        raise ValueError("primary annotations differ from pinned published barcode map")
    grouped = defaultdict(dict)
    for (section, barcode), label in raw_labels.items():
        grouped[section][barcode] = label
    return grouped


def load_positions(path):
    positions = {}
    coordinates = set()
    with path.open(encoding="utf-8", newline="") as stream:
        for barcode, tissue, array_row, array_col, pixel_row, pixel_col in csv.reader(stream):
            tissue, row, col = int(tissue), int(array_row), int(array_col)
            if tissue not in (0, 1) or (row - col) % 2 or (row, col) in coordinates:
                raise ValueError(f"invalid grid or tissue flag at {path}: {barcode}")
            coordinates.add((row, col))
            unique_add(positions, barcode, (tissue, row, col, int(pixel_col), int(pixel_row)))
    return positions


def read_counts(section):
    with h5py.File(RAW / f"{section}.h5") as source:
        matrix = source["matrix"]
        barcodes = matrix["barcodes"].asstr()[:]
        sizes = matrix["shape"][:]
        features = matrix["features"]
        expression = features["feature_type"].asstr()[:] == "Gene Expression"
        genes = features["id"].asstr()[:][expression]
        symbols = features["name"].asstr()[:][expression]
        counts = sparse.csr_matrix(
            (matrix["data"][:], matrix["indices"][:], matrix["indptr"][:]),
            shape=(int(sizes[1]), int(sizes[0])),
        )
    counts.check_format(full_check=True)
    if len(barcodes) != counts.shape[0] or len(set(barcodes)) != len(barcodes):
        raise ValueError(f"invalid count matrix barcodes in {section}")
    if len(set(genes)) != len(genes):
        raise ValueError(f"duplicate Gene Expression stable IDs in {section}; no aggregation performed")
    if np.any(counts.data < 0) or not np.isfinite(counts.data).all():
        raise ValueError(f"invalid counts in section {section}")
    if not counts.has_canonical_format:
        counts.sum_duplicates()
    counts.eliminate_zeros()
    order = np.argsort(genes, kind="stable")
    return barcodes, counts, np.flatnonzero(expression)[order], list(zip(genes[order], symbols[order]))


def semantic_label(label, role):
    if label == "WM":
        return label
    if label in {"Layer 2/3", "Layer 2", "Layer 3"} and role == "validation":
        return "L23"
    if label in {f"Layer {i}" for i in range(1, 7)}:
        return f"L{label[-1]}"
    raise ValueError(f"unexpected raw annotation for role {role}: {label}")


def prepare_section(section, role, annotations, rng, genes):
    barcodes, counts, cols, section_genes = read_counts(section)
    if genes is not None and section_genes != genes:
        raise ValueError(f"feature axis disagreement in {section}")
    positions = load_positions(RAW / f"{section}.positions")
    not_positioned = set(barcodes) - positions.keys()
    uncounted = {barcode for barcode, pos in positions.items() if pos[0]} - set(barcodes)
    if not_positioned:
        raise ValueError(f"{section} contains count rows without a position: {len(not_positioned)}")
    counts = counts[:, cols].tocsr()
    tissue = np.array([positions[barcode][0] for barcode in barcodes], dtype=bool)
    positive = np.asarray(counts.sum(axis=1)).ravel() > 0
    indices = np.flatnonzero(tissue & positive)
    indices = rng.permutation(indices)
    ordered_barcodes = barcodes[indices]
    inaccessible = annotations.keys() - set(ordered_barcodes)
    if inaccessible:
        raise ValueError(f"{section} has {len(inaccessible)} annotations outside retained tissue")
    spots = np.asarray([positions[barcode][1:] for barcode in ordered_barcodes])
    indices_by_grid = {tuple(position[:2]): i for i, position in enumerate(spots)}
    links = []
    for i, (row, col, _, _) in enumerate(spots):
        for dr, dc in FORWARD_OFFSETS:
            neighbor = indices_by_grid.get((row + dr, col + dc))
            if neighbor is not None:
                links.append((i, neighbor))
    xy = spots[:, 2:].astype(np.float64)
    start, end = np.asarray(links).T
    scale = float(np.median(np.linalg.norm(xy[start] - xy[end], axis=1)))
    if not np.isfinite(scale) or scale <= 0:
        raise ValueError(f"invalid coordinate scale in {section}")
    xy = (xy - xy.mean(axis=0)) / scale
    ids = [f"{section}-{token:016x}" for token in rng.integers(0, 2**63 - 1, size=len(spots))]
    if len(set(ids)) != len(ids) or len(set(tuple(sorted(edge)) for edge in links)) != len(links):
        raise ValueError(f"duplicate prepared IDs or graph edges in {section}")
    labeled = [(key, semantic_label(annotations[barcode], role))
               for barcode, key in zip(ordered_barcodes, ids, strict=True) if barcode in annotations]
    raw_counts = Counter(annotations.values())
    public_counts = Counter(label for _, label in labeled)

    folder = PUBLIC / role / section
    folder.mkdir(parents=True, exist_ok=True)
    sparse.save_npz(folder / "counts.npz", counts[indices], compressed=True)
    write_tsv(folder / "spots.tsv", ("spot_id", "x", "y"),
              ((key, f"{px:.10f}", f"{py:.10f}") for key, (px, py) in zip(ids, xy, strict=True)))
    write_tsv(folder / "edges.tsv", ("spot_id_a", "spot_id_b"),
              ((ids[i], ids[j]) for i, j in links))
    if role == "query":
        hidden = TRUTH / section
        hidden.mkdir(parents=True, exist_ok=True)
        for path in ("spots.tsv", "edges.tsv"):
            (hidden / path).write_bytes((folder / path).read_bytes())
        write_tsv(hidden / "labels.tsv", ("spot_id", "label"), labeled)
    else:
        write_tsv(folder / "labels.tsv", ("spot_id", "label"), labeled)
    private_rows = ((section, barcode, key, annotations.get(barcode, ""))
                    for barcode, key in zip(ordered_barcodes, ids, strict=True))
    write_tsv(PRIVATE / f"{section}.mapping.tsv", ("section", "barcode", "spot_id", "raw_label"), private_rows)

    summary = {
        "section": section, "role": role, "matrix_barcodes": len(barcodes),
        "in_tissue_positions": sum(value[0] for value in positions.values()),
        "count_barcodes_missing_position": len(not_positioned),
        "in_tissue_positions_missing_counts": len(uncounted),
        "count_barcodes_outside_tissue": int((~tissue).sum()),
        "in_tissue_count_barcodes_with_no_expression": int((tissue & ~positive).sum()),
        "retained": len(spots), "scored": len(labeled), "masked": len(spots) - len(labeled),
        "genes": len(cols), "edges": len(links), "coordinate_scale": scale,
        "raw_label_counts": dict(sorted(raw_counts.items())),
        "semantic_label_counts": dict(sorted(public_counts.items())),
    }
    return section_genes, summary


def hashes(root):
    output = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name not in {"manifest.json", "data-provenance.json"}:
            with path.open("rb") as stream:
                output[path.relative_to(root).as_posix()] = {
                    "bytes": path.stat().st_size,
                    "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                }
    return output


def main():
    api = argparse.ArgumentParser(description=__doc__)
    for name in ("raw", "private", "task"):
        api.add_argument("--" + name, type=Path, required=True)
    args = api.parse_args()
    global RAW, PRIVATE, TASK, PUBLIC, TRUTH
    RAW, PRIVATE, TASK = args.raw, args.private, args.task
    PUBLIC, TRUTH = TASK / "environment/public/input", TASK / "tests/truth"
    PUBLIC.mkdir(parents=True)
    TRUTH.mkdir(parents=True)
    PRIVATE.mkdir(parents=True, exist_ok=True)
    seed_path = PRIVATE / "prepare-seed.hex"
    if not seed_path.exists():
        seed_path.write_text(secrets.token_hex(16) + "\n")
    token = seed_path.read_text().strip()
    rng = np.random.default_rng(int(token, 16))
    annotations = load_annotations()
    summaries = []
    genes = None
    with (RAW / "donor_sample_metadata.csv").open(encoding="utf-8-sig", newline="") as stream:
        donor_rows = {row["10xID"]: row["Description"] for row in csv.DictReader(stream)}
    with (RAW / "sample_metrics.tsv").open(encoding="utf-8-sig", newline="") as stream:
        tissue_counts = next(csv.DictReader(stream, delimiter="\t"))
    if set(annotations) != {section for _, sections in SPLIT.values() for section in sections}:
        raise ValueError("unexpected set of annotated sections")
    public_sections = {}
    for role, (donor, sections) in SPLIT.items():
        public_sections[role] = []
        for section in sections:
            if f"_{donor}_" not in donor_rows[section]:
                raise ValueError(f"donor metadata mismatch: {section} {donor}")
            genes, summary = prepare_section(section, role, annotations[section], rng, genes)
            summary["published_tissue_count"] = int(tissue_counts[section].replace(",", ""))
            summaries.append(summary)
            public_sections[role].append({"section_id": section, "donor": donor, "spots": summary["retained"]})
            print(section, role, summary["retained"], summary["scored"], flush=True)
        total = sum(item["spots"] for item in public_sections[role])
        if total != EXPECTED[role]:
            print(f"Observed {total} retained spots for {role}; published expected {EXPECTED[role]}.",
                  flush=True)
    write_tsv(PUBLIC / "genes.tsv", ("feature_id", "gene_symbol"), genes)
    software = {name: version(name) for name in ("h5py", "numpy", "scipy")}
    manifest = {
        "format_version": 1, "feature_count": len(genes), "feature_order": "stable ID ascending",
        "sections": public_sections, "matrices": "scipy CSR; spots by genes",
        "coordinates": "pixel x/y centered by section and divided by median grid-edge length",
        "graph": "undirected first-ring Visium array edges: (0, +/-2), (+/-1, +/-1)",
        "train_labels": "seven semantic labels, annotated spots only",
        "validation_labels": "Layer 2, Layer 3 and Layer 2/3 -> L23; annotated spots only",
        "source": "Maynard et al., doi:10.1038/s41593-020-00787-0",
        "preparation_software": software, "files": hashes(PUBLIC),
    }
    (PUBLIC / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    truth_hashes = hashes(TRUTH)
    (TRUTH / "manifest.json").write_text(json.dumps(truth_hashes, indent=2) + "\n")
    provenance = {
        "original_source_files": json.loads((RAW / "retrieval.json").read_text()),
        "metadata_commit": "044446d6bd8fc154aa74f7be62ec67effb1ec376",
        "prepared_sections": summaries, "published_tissue_counts_before_joins": EXPECTED,
        "preparation_seed_commitment": hashlib.sha256(token.encode()).hexdigest(),
        "retention": "count-matrix barcodes in tissue with positive Gene Expression library",
        "ontology": "raw labels retained in private maps; only validation coarsened to L23",
        "license": "Source attribution retained; no separate dataset reuse license was established.",
        "public_manifest_file_sha256": hashlib.sha256((PUBLIC / "manifest.json").read_bytes()).hexdigest(),
        "private_verifier_inputs": truth_hashes, "private_mapping_receipts": hashes(PRIVATE),
    }
    (PRIVATE / "data-provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")


if __name__ == "__main__":
    main()
