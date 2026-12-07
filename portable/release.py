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

MAC_VALIDATION = [
    ["./scripts/bootstrap", "--profile", "macos-arm64", "--runtime-root", ".runtime"],
    ["./scripts/check", "--suite", "source", "--evidence", "evidence-local/source"],
    *[["./scripts/reproduce", "--example", "spatial-domain", "--phase", phase, "--run-root", "runs/repro"]
      for phase in ("prepare", "build", "fixture", "baselines", "frozen-output-ingest")],
    ["./scripts/check", "--suite", "release", "--evidence", "evidence-local/release"],
    ["./scripts/package-release", "--version", "v0.1.0", "--output", "dist"],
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


def package(version, output, *, evidence_root=None, repro_run_root=None):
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
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        raw = Path(scratch) / "source.tar"
        subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", f"--prefix={basename}/",
                        "-o", str(raw), commit, "--", *payload], check=True)
        actual = {}
        with tarfile.open(raw, "r:") as bundle:
            for member in bundle:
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
            checks[key] = {"status": data.get("status") if data.get("source_tree_sha256") == source_tree_hash
                           else "different_source_tree", "receipt_sha256": sha(path)}
    for phase in ("prepare", "build", "fixture", "baselines", "frozen-output-ingest"):
        path = repro_run_root / "phase-status" / f"{phase}.json"
        checks[phase] = {"status": read(path)["status"], "receipt_sha256": sha(path)} if path.is_file() else {"status": "not-run"}
    for key, relative in (("codex_native_asset", "evidence-local/codex-asset.json"),
                          ("same_seed_prepare", "evidence-local/repeat.json"),
                          ("linux_reference_control", "evidence-local/reference-control/metrics.json")):
        path = ROOT / relative
        if path.is_file():
            proof = read(path)
            checks[key] = {"status": proof.get("status", "passed" if proof.get("reward") == 1 else "failed"),
                           "receipt_sha256": sha(path), "scope": "retained lab-dev evidence"}
    result = {"version": version, "commit": commit, "git_status": "clean", "git_tree": git_tree,
              "source_tree_sha256": source_tree_hash, "archive": {"path": archive.name,
              "bytes": archive.stat().st_size, "sha256": sha(archive)}, "allowlist": payload,
              "checks": checks, "mac_validation_argv": MAC_VALIDATION,
              "formal_judge": "not-run by release validation"}
    write(output / "CANDIDATE.json", result)
    (output / "SHA256SUMS").write_text(f"{sha(archive)}  {archive.name}\n"
                                       f"{sha(output / 'CANDIDATE.json')}  CANDIDATE.json\n")
    return result
