"""Explicit source release and local, reproducible validation receipts."""
import gzip
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

from .images import ROOT
from .integrity import HASH, Invalid, identity, path_key, read, sha, write

OFFICIAL_PROFILE = "official-tbs-62f1ce92"
MAC_RUNTIME = ["--runtime-root", ".runtime"]
MAC_REPRO = ["./scripts/reproduce", "--example", "spatial-domain", "--profile", OFFICIAL_PROFILE,
             "--run-root", "runs/repro", *MAC_RUNTIME, "--phase"]
MAC_PACKAGE = ["./scripts/package-release", "--version", "v0.2.0", "--repro-run-root", "runs/repro",
               "--evidence-root", "evidence-local", "--official-receipt-sha256", "<OFFICIAL_RECEIPT_SHA256>",
               "--delivery-archive-root", "runs/repro-delivery", "--delivery-manifest-sha256",
               "<DELIVERY_MANIFEST_SHA256>", *MAC_RUNTIME, "--output"]
MAC_DEPENDENCY_RUN = "runs/dependency-baseline"
MAC_BOOTSTRAP_RUN = "runs/bootstrap-preflight"
MAC_BOOTSTRAP_ANCHOR = ["--bootstrap-run",MAC_BOOTSTRAP_RUN,"--bootstrap-sha256","<BOOTSTRAP_SHA256>"]
MAC_VALIDATION = [
    ["./scripts/bootstrap", "--profile", "macos-arm64", *MAC_RUNTIME],
    ["./scripts/check", "--suite", "source", "--evidence", "evidence-local/source", *MAC_RUNTIME],
    ["./scripts/workflow","preflight-dependencies","--run",MAC_DEPENDENCY_RUN,
     "--profile",OFFICIAL_PROFILE,*MAC_RUNTIME],
    ["./scripts/workflow","preflight-bootstrap","--run",MAC_BOOTSTRAP_RUN,
     "--profile",OFFICIAL_PROFILE,"--dependency-run",MAC_DEPENDENCY_RUN,
     "--dependency-sha256","<DEPENDENCY_SHA256>",*MAC_RUNTIME],
    [*MAC_REPRO,"prepare-inputs","--seed-file","<LOCAL_SEED_FILE>",*MAC_BOOTSTRAP_ANCHOR],
    ["./scripts/reproduce", "--example", "spatial-domain", "--profile", OFFICIAL_PROFILE, "--run-root",
     "runs/repro-second-prepare", *MAC_RUNTIME, "--phase", "prepare-inputs", "--seed-file", "<LOCAL_SEED_FILE>",*MAC_BOOTSTRAP_ANCHOR],
    [".runtime/venv/bin/python", "-I", "-B", "-c",
     'import json; from pathlib import Path; a,b=[json.loads(Path(f"runs/{n}/frozen/seal.json").read_text()) for n in ("repro","repro-second-prepare")]; assert all(a[k]==b[k] for k in ("task","private","hashes","data"))'],
    ["./scripts/workflow", "export-task", "--run", "runs/repro", "--output", "runs/repro-export", *MAC_RUNTIME],
    [*MAC_REPRO, "official"],
    *[[*MAC_REPRO, phase] for phase in ("helper","build")],
    [*MAC_REPRO,"target-preflight",*MAC_BOOTSTRAP_ANCHOR],
    *[[*MAC_REPRO, phase] for phase in ("science-controls","fixture","public-boundary-fixture","baselines",
                                       "frozen-output-ingest","comparator","comparator-ingest")],
    ["./scripts/workflow", "archive", "--run", "runs/repro", "--delivery-root", "runs/repro-delivery", *MAC_RUNTIME],
    ["./scripts/workflow", "verify-archive", "--archive-root", "runs/repro-delivery", "--expected-manifest-sha256",
     "<DELIVERY_MANIFEST_SHA256>", *MAC_RUNTIME],
    ["./scripts/check", "--suite", "release", "--evidence", "evidence-local/release", *MAC_RUNTIME],
    [*MAC_PACKAGE, "dist/candidate-mac-first"],
    [*MAC_PACKAGE, "dist/candidate-mac-second"],
    *[["cmp", "dist/candidate-mac-first/" + name, "dist/candidate-mac-second/" + name]
      for name in ("portable-scientific-workflow-v0.2.0.tar.gz", "CANDIDATE.json", "SHA256SUMS")],
]
MAC_ENGINEERING_RUN = "runs/engineering-B"
MAC_ENGINEERING_ARCHIVE = "runs/engineering-B-delivery"
MAC_ENGINEERING_WORKFLOW = ["./scripts/workflow"]
MAC_ENGINEERING_VALIDATION = [
    [*MAC_ENGINEERING_WORKFLOW, "engineering-import-prepared", "--run", MAC_ENGINEERING_RUN,
     "--prepared-run", "runs/repro-second-prepare", "--prepare-receipt-sha256", "<B_PREPARE_SHA256>",
     "--prepared-seal-sha256", "<B_SEAL_SHA256>", *MAC_RUNTIME],
    [*MAC_ENGINEERING_WORKFLOW,"validate-official","--run",MAC_ENGINEERING_RUN,*MAC_RUNTIME],
    [*MAC_ENGINEERING_WORKFLOW,"prepare-helper","--run",MAC_ENGINEERING_RUN,*MAC_RUNTIME,*MAC_BOOTSTRAP_ANCHOR],
    [*MAC_ENGINEERING_WORKFLOW,"build","--run",MAC_ENGINEERING_RUN,*MAC_RUNTIME],
    [*MAC_ENGINEERING_WORKFLOW,"target-preflight","--run",MAC_ENGINEERING_RUN,*MAC_RUNTIME,*MAC_BOOTSTRAP_ANCHOR],
    *[[*MAC_ENGINEERING_WORKFLOW, phase, "--run", MAC_ENGINEERING_RUN, *MAC_RUNTIME]
      for phase in ("accept","public-export","fixture-public","oracle-output-ingest")],
    [*MAC_ENGINEERING_WORKFLOW, "archive", "--run", MAC_ENGINEERING_RUN,
     "--delivery-root", MAC_ENGINEERING_ARCHIVE, *MAC_RUNTIME],
    [*MAC_ENGINEERING_WORKFLOW, "verify-archive", "--archive-root", MAC_ENGINEERING_ARCHIVE,
     "--expected-manifest-sha256", "<B_ARCHIVE_SHA256>", *MAC_RUNTIME],
    *[["./scripts/package-release", "--version", "v0.2.0", "--output", output, "--repro-run-root",
       MAC_ENGINEERING_RUN, "--evidence-root", "evidence-local", "--official-receipt-sha256",
       "<B_OFFICIAL_RECEIPT_SHA256>", "--delivery-archive-root", MAC_ENGINEERING_ARCHIVE,
       "--delivery-manifest-sha256", "<B_ARCHIVE_SHA256>", *MAC_RUNTIME]
      for output in ("dist/candidate-workflow-first", "dist/candidate-workflow-second")],
    *[["cmp", "dist/candidate-workflow-first/" + name, "dist/candidate-workflow-second/" + name]
      for name in ("portable-scientific-workflow-v0.2.0.tar.gz", "CANDIDATE.json", "SHA256SUMS")],
]
FORBIDDEN = re.compile(rb"/(?:Users/[^/\s]+|home/luchengxuan|private/tmp/pp-mac-)|orca_session_id:[0-9a-f]{8}-|"
                       rb"-----BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{40,}\.")


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True)


def allowlist():
    paths = (ROOT / "RELEASE-ALLOWLIST.txt").read_text().splitlines()
    if sorted(set(paths)) != paths:
        raise Invalid("release allowlist must be sorted and unique")
    for path in paths:
        path_key(path)
        if (path.split("/")[0] in {".git", ".private", ".runtime", "dist", "runs", "evidence-local"}
                or private_release_path(path)):
            raise Invalid(f"private or binary release path {path}")
    return paths


def private_release_path(path):
    return (Path(path).suffix in {".npz", ".h5", ".whl", ".gz", ".pem", ".pyc"}
            or any(x in {"truth", "auth.json", "__pycache__"} for x in path.split("/")))


def release_inventory():
    paths = allowlist()
    content = {}
    for path in paths:
        file = ROOT / path
        if file.resolve() != file or not stat.S_ISREG(file.lstat().st_mode):
            raise Invalid(f"non-regular or linked release file {path}")
        data = file.read_bytes()
        data.decode("utf-8")
        if FORBIDDEN.search(data) or b"\0" in data:
            raise Invalid(f"private path, token or binary marker in {path}")
        content[path] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                         "type": "file", "mode": "0755" if file.stat().st_mode & 0o111 else "0644",
                         "executable": bool(file.stat().st_mode & 0o111)}
    return content


def validate_release():
    content = release_inventory()
    if (ROOT / ".git").is_dir():
        if Path(git("rev-parse", "--show-toplevel").strip()).resolve() != ROOT:
            raise Invalid("release root is not an independent Git repository")
        tracked = sorted(git("ls-files", "-z").rstrip("\0").split("\0"))
        if tracked != list(content):
            raise Invalid("Git tracked tree differs from the explicit allowlist")
        if git("status", "--porcelain=v1", "--untracked-files=all"):
            raise Invalid("candidate has a dirty or untracked Git tree")
    return content


def check(suite, evidence):
    evidence.mkdir(parents=True, exist_ok=False)
    result = {"status": "failed", "suite": suite}
    try:
        if suite == "source":
            from .official import VENDOR, verify_upstream

            official_files, scripts = verify_upstream(VENDOR)
            result.update(verified_upstream_files=len(official_files), locked_official_checks=len(scripts))
            log = evidence / "unittest.log"
            with tempfile.TemporaryDirectory(dir=evidence.resolve()) as scratch, log.open("x") as output:
                subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"],
                               cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=True,
                               env={**os.environ, "TMPDIR": scratch})
            historic = read(ROOT / "historical/source.json")
            unchanged_suffixes = (
                "instruction.md", "task.toml", "solution/run.py", "solution/solve.sh",
                "solution/selection.json", "tests/verify.py", "tests/test.sh", "tests/test_outputs.py",
                "tests/public_score.py", "environment/public/public_score.py",
                "judge_model_catalog.json", "probe.py",
            )
            checked = {}
            for destination, source in historic["source_mapping"].items():
                if destination.endswith(unchanged_suffixes):
                    checked[destination] = sha(ROOT / destination)
                    if checked[destination] != source["sha256"]:
                        raise Invalid(f"source contract drift: {destination}")
            if len(checked) != len(unchanged_suffixes):
                raise Invalid("historical mapping does not identify all 12 pinned source contracts")
            data = read(ROOT / "examples/spatial-domain/data.lock.json")
            if (len(data["objects"]) != 29 or len({r["path"] for r in data["objects"]}) != 29
                    or not all(HASH.fullmatch(r["sha256"]) and r["bytes"] > 0 for r in data["objects"])):
                raise Invalid("incomplete original data lock")
            pins = read(ROOT / "locks/upstream.json")["python"]
            bootstrap_table = (ROOT / "locks/bootstrap.tsv").read_text().splitlines()
            if bootstrap_table != [
                    f"{profile}\t{row['sha256']}\t{row['bytes']}\t{row['url']}"
                    for profile, row in sorted(pins.items())]:
                raise Invalid("bootstrap shell and controller Python locks differ")
            for name in ("bootstrap", "check", "reproduce", "package-release", "workflow"):
                subprocess.run([str(ROOT / "scripts" / name), "--help"], check=True, cwd=ROOT,
                               stdout=subprocess.DEVNULL)
            payload = release_inventory()
            result.update(unit_log_sha256=sha(log), historical_result=historic["result"],
                          locked_source_objects=len(data["objects"]),
                          checked_source_contract_files=len(checked), checked_source_contract_sha256=identity(checked),
                          data_lock_sha256=sha(ROOT / "examples/spatial-domain/data.lock.json"),
                          current_release_files=len(payload), source_tree_sha256=identity(payload),
                          historical_snapshot={"reported_verified_files": historic["source_snapshot_files_verified"],
                                               "source": "historical/source.json",
                                               "summary_sha256": sha(ROOT / "historical/source.json")})
        else:
            payload = validate_release()
            result.update(allowlist_entries=len(payload), source_tree_sha256=identity(payload))
        result["status"] = "passed"
    finally:
        write(evidence / "RESULT.json", result)
    return result


def package(version, output, *, evidence_root=None, repro_run_root=None, official_receipt_sha256=None,
            delivery_archive_root=None, delivery_manifest_sha256=None):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
        raise Invalid("release version must be vMAJOR.MINOR.PATCH")
    if not (ROOT / ".git").is_dir():
        raise Invalid("package-release requires the independent Git checkout")
    payload = validate_release()
    source_tree_hash = identity(payload)
    evidence_root = evidence_root if evidence_root is not None else ROOT / "evidence-local"
    repro_run_root = repro_run_root if repro_run_root is not None else ROOT / "runs/repro"
    commit = git("rev-parse", "--verify", "HEAD").strip()
    git_tree = git("rev-parse", "HEAD^{tree}").strip()
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    basename = f"portable-scientific-workflow-{version}"
    archive = output / f"{basename}.tar.gz"
    if any((output / path).exists() or (output / path).is_symlink()
           for path in (archive.name, "CANDIDATE.json", "SHA256SUMS")):
        raise Invalid("candidate output already exists; use a new directory")
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        raw = Path(scratch) / "source.tar"
        subprocess.run(["git", "-C", str(ROOT), "-c", "tar.umask=0022", "archive", "--format=tar", f"--prefix={basename}/",
                        "-o", str(raw), commit, "--", *payload], check=True)
        actual = {}
        seen_members = set()
        with tarfile.open(raw, "r:") as bundle:
            for member in bundle:
                full = path_key(member.name)
                if (full.casefold() in seen_members or not (full == basename or full.startswith(basename + "/"))
                        or member.mode not in (0o644, 0o755) or (member.isdir() and member.mode != 0o755)):
                    raise Invalid("noncanonical source tar path, duplicate or mode")
                seen_members.add(full.casefold())
                if not member.isfile():
                    if not member.isdir():
                        raise Invalid("Git archive includes a nonregular object")
                    continue
                if not member.name.startswith(basename + "/"):
                    raise Invalid("archive path is outside its version root")
                path = path_key(member.name.removeprefix(basename + "/"))
                with bundle.extractfile(member) as stream:
                    fingerprint = hashlib.file_digest(stream, "sha256").hexdigest()
                if path in actual:
                    raise Invalid("duplicate archive member")
                actual[path] = {"bytes": member.size, "sha256": fingerprint,
                                "type": "file", "mode": f"{member.mode:04o}",
                                "executable": bool(member.mode & 0o111)}
        if payload != actual or validate_release() != payload or git("rev-parse", "HEAD").strip() != commit:
            raise Invalid("archive payload or Git source changed while packaging")
        packed = Path(scratch) / archive.name
        with packed.open("wb") as file, gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as compressed:
            with raw.open("rb") as content:
                while chunk := content.read(1024**2):
                    compressed.write(chunk)
        packed.replace(archive)
    checks = {}
    for key in ("source", "release"):
        path = evidence_root / key / "RESULT.json"
        if path.is_file():
            data = read(path)
            checks[key] = {"status": "reported_unverified", "reported_status": data.get("status"),
                           "receipt_sha256": sha(path)}
    for phase in ("prepare", "official", "helper", "build", "fixture", "baselines", "frozen-output-ingest", "comparator", "comparator-ingest", "public-boundary-fixture"):
        path = repro_run_root / "phase-status" / f"{phase}.json"
        if path.is_file():
            phase_receipt = read(path)
            matches = ((phase_receipt.get("source") or {}).get("source_tree_sha256") == source_tree_hash)
            checks[phase] = {"status": "reported_unverified" if matches else "different_or_unbound_source_tree",
                             "reported_status": phase_receipt["status"], "receipt_sha256": sha(path)}
        else:
            checks[phase] = {"status": "not_run"}
    for key, relative in (("codex_native_asset", "evidence-local/codex-asset.json"),
                          ("same_seed_prepare", "evidence-local/repeat.json"),
                          ("linux_reference_control", "evidence-local/reference-control/metrics.json")):
        path = ROOT / relative
        if path.is_file():
            proof = read(path)
            checks[key] = {"status": proof.get("status", "passed" if proof.get("reward") == 1 else "failed"),
                           "receipt_sha256": sha(path), "scope": "retained lab-dev evidence"}
    from .official import UPSTREAM, verify_official_receipt
    from .readiness import SCIENTIFIC, TECHNICAL, VerifiedEvidence, operational_readiness, subject

    from .workflow import check_seal
    from .scientific_policy import assessment

    if (delivery_archive_root is None) != (delivery_manifest_sha256 is None):
        raise Invalid("candidate archive status requires both external archive inputs")
    evidence = []
    task = seal = state = None
    run_id = repro_run_root.name
    if (repro_run_root / "frozen/seal.json").is_file():
        state_path = repro_run_root / "state.json"
        if state_path.is_file():
            from .workflow import locked, frozen

            with locked(repro_run_root) as (run, state):
                task, seal, _ = frozen(run, state)
                run_id = state["id"]
        else:
            task, seal = check_seal(repro_run_root)
        if seal.get("source", {}).get("source_tree_sha256") != source_tree_hash:
            task = seal = None
    attempt = (state or {}).get("official_validation", {}).get("attempt", "0001")
    if "/" in path_key(attempt):
        raise Invalid("candidate official evidence has an invalid workflow attempt")
    official = repro_run_root / "official-validation" / attempt / "checks"
    if not official.is_dir():
        official = evidence_root / "official"
    if official_receipt_sha256 is not None:
        if seal is None:
            raise Invalid("official evidence needs the same-source frozen reproduction run")
        validated = verify_official_receipt(official, seal, task, run_id, official_receipt_sha256)
        evidence.append(validated)
        checks["official"] = {"status": validated.status, "receipt_sha256": validated.digest,
                              "upstream_ci_resolution": "docker_unpinned", "project_harbor": "0.28.0"}
    if delivery_archive_root is not None:
        from .delivery import verify_archive

        if seal is None:
            raise Invalid("candidate archive status requires the same-source frozen run")
        archived = verify_archive(delivery_archive_root, delivery_manifest_sha256)
        if archived["subject"] != subject(seal, run_id):
            raise Invalid("candidate archive and reproduction run are not the same subject")
        for axis in TECHNICAL + SCIENTIFIC:
            row = archived["readiness"]["axes"][axis]
            known = next((item for item in evidence if item.axis == axis), None)
            if row["evidence_sha256"] and (axis in TECHNICAL or row["reason"] == "verified_" + axis):
                digest, = row["evidence_sha256"]
                if known and (known.digest != digest or known.status != row["status"]):
                    raise Invalid("candidate and archive proofs for one axis disagree")
                if not known:
                    evidence.append(VerifiedEvidence(axis, row["status"], digest, archived["subject"],
                                                     archived["execution_origin"] if axis in {"runtime_reproduction", "network_isolation"}
                                                     else "controller_static"))
        checks["archive"] = {"status": "passed", "receipt_sha256": delivery_manifest_sha256,
                             "outcome": archived["outcome"], "execution_origin": archived["execution_origin"]}
    if seal is not None:
        risk = assessment(seal)
        checks["public_risk"] = {"status": risk["reason"], "evidence_sha256": risk["evidence"]}
    harbor_test = evidence_root / "harbor-schema.json"
    if harbor_test.is_file():
        checks["harbor_schema"] = {"status": "reported_unverified", "receipt_sha256": sha(harbor_test)}
    result = {"schema": 2, "version": version, "commit": commit, "git_status": "clean", "git_tree": git_tree,
              "source_tree_sha256": source_tree_hash, "archive": {"path": archive.name,
              "bytes": archive.stat().st_size, "sha256": sha(archive)}, "allowlist": payload,
              "checks": checks, "official_upstream": UPSTREAM, "task_profile": OFFICIAL_PROFILE,
              "runner_backend": seal.get("backend") if seal else None,
              "readiness": operational_readiness(seal=seal, task=task, run_id=run_id, evidence=evidence),
              "appendix_sha256": "5186118baefe6966a7a63388dc6a59fa9326f229f509d2b0afab2c68a6bd7d3a",
              "official_ci_compatibility": "not_run", "upstream_ci_resolution": "docker_unpinned",
              "tested_harbor_versions": [],
              "mac_validation_argv": MAC_VALIDATION,
              "mac_engineering_validation_argv": MAC_ENGINEERING_VALIDATION,
              "mac_validation_inputs": {
                  "DEPENDENCY_SHA256":"operator-approved, run-external digest of the default bootstrapped venv, native dependencies and the bounded ps/libproc/Docker recovery prerequisites and local Engine endpoint, fixed before the canary",
                  "BOOTSTRAP_SHA256":"independent run-external ledger digest of real completed bootstrap and exact cleanup",
                  "B_PREPARE_SHA256":"independently fixed inputs-only prepare.json digest before B starts",
                  "B_SEAL_SHA256":"independently fixed second prepare seal.json digest before B starts",
                  "B_ARCHIVE_SHA256":"B archive manifest digest preserved by the independent verifier",
                  "B_OFFICIAL_RECEIPT_SHA256":"B's actual validate-official output digest",
                  "LOCAL_SEED_FILE": "new private 32-lowercase-hex seed reused for the second prepare; compare task inventories/hashes/data before building",
                  "OFFICIAL_RECEIPT_SHA256": "reproduce official's stdout official_receipt_sha256; exact author draft exits 1",
                  "DELIVERY_MANIFEST_SHA256": "workflow archive's stdout manifest_sha256, preserved outside the archive"},
              "formal_judge": "not-run by release validation"}
    write(output / "CANDIDATE.json", result)
    (output / "SHA256SUMS").write_text(f"{sha(archive)}  {archive.name}\n"
                                       f"{sha(output / 'CANDIDATE.json')}  CANDIDATE.json\n")
    return result
