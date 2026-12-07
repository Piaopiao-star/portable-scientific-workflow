"""Pinned local runtime and original-source retrieval."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .images import ROOT
from .integrity import HASH, Blocked, Invalid, path_key, read, real_directory, regular, sha, write

PROFILES = {
    ("Darwin", "arm64"): ("macos-arm64", "prep-aarch64-apple-darwin.txt"),
    ("Linux", "x86_64"): ("linux-x86_64-source", "prep-x86_64-manylinux_2_35.txt"),
}


def transfer_locked(url, output, expected, *, chunk_bytes=None):
    def copy(start, end, ranged=False):
        headers = {"Range": f"bytes={start}-{end}"} if ranged else {}
        with urlopen(Request(url, headers=headers), timeout=75) as source:
            if urlsplit(source.geturl()).scheme != "https":
                raise Invalid("upstream redirected outside HTTPS")
            if ranged and (source.status != 206 or
                           source.headers.get("Content-Range") != f"bytes {start}-{end}/{expected}"):
                raise Invalid("upstream returned an unexpected HTTP byte range")
            length = end - start + 1
            for block in iter(lambda: source.read(min(1024**2, length + 1)), b""):
                length -= len(block)
                if length < 0:
                    raise Invalid("upstream object exceeds fixed size")
                output.write(block)
                if length == 0:
                    break
            if length:
                raise Invalid("upstream object is shorter than its locked range")
            if source.read(1):
                raise Invalid("upstream returned bytes beyond the requested range")

    if chunk_bytes is None:
        copy(0, expected - 1)
        return
    for start in range(0, expected, chunk_bytes):
        copy(start, min(start + chunk_bytes, expected) - 1, ranged=True)


def fetch(row, cache, *, chunk_bytes=None):
    digest = row["sha256"]
    if not HASH.fullmatch(digest) or urlsplit(row["url"]).scheme != "https":
        raise Invalid("download requires a pinned SHA256 and HTTPS URL")
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / digest
    expected = row["bytes"]

    def valid(candidate):
        return sha(candidate) == digest and candidate.stat().st_size == expected

    if path.exists():
        if not valid(path):
            raise Invalid(f"cached object failed size or digest verification for {row['url']}")
        return path
    try:
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as out:
            temp = Path(out.name)
            try:
                transfer_locked(row["url"], out, expected, chunk_bytes=chunk_bytes)
                out.flush()
                if not valid(temp):
                    raise Invalid("upstream object differs from the locked bytes")
                temp.replace(path)
            finally:
                temp.unlink(missing_ok=True)
    except (OSError, Invalid) as exc:
        raise Invalid(f"locked upstream object unavailable or changed: {row['url']} ({type(exc).__name__})") from exc
    return path


def component_python(root):
    return root.resolve() / "venv/bin/python"


def component_codex(root):
    return root.resolve() / "bin/codex"


def install_packages(root,interpreter,requirements,tmp,build_env):
    if real_directory(tmp).parent!=root:
        raise Invalid("pip needs an attempt-local temporary directory")
    cache=root/"pip-cache"
    try:
        real_directory(cache)
    except FileNotFoundError:
        real_directory(cache.parent)
        cache.mkdir(mode=0o700)
    # Reuse only this runtime's cache. Detect links without following them or
    # sweeping the user's public pip cache.
    for directory, names, files in os.walk(cache,followlinks=False):
        for name in names:
            real_directory(Path(directory)/name)
        for name in files:
            regular(Path(directory)/name)

    wheelhouse=root/"wheels"
    if wheelhouse.exists() or wheelhouse.is_symlink():
        real_directory(wheelhouse)
        shutil.rmtree(wheelhouse)
    wheelhouse.mkdir()
    lock_args=[arg for lock in requirements for arg in ("-r",str(lock))]
    env={key:value for key,value in build_env.items()
         if not key.startswith("PIP_") and key!="SOURCE_DATE_EPOCH"}
    env.update(PIP_CONFIG_FILE=os.devnull,**{key:str(tmp) for key in ("TMPDIR","TMP","TEMP")})
    pip=[str(interpreter),"-I","-B","-m","pip","--isolated","--disable-pip-version-check","--cache-dir",str(cache)]
    calls=[
        ["download","--index-url","https://pypi.org/simple/","--dest",str(wheelhouse),
         "--require-hashes","--only-binary=:all:",*lock_args],
        ["install","--no-index","--find-links",str(wheelhouse),"--require-hashes","--only-binary=:all:",*lock_args],
        ["check"],
    ]
    cached=set()
    downloaded=set()
    for args in calls:
        try:
            command=subprocess.run([*pip,*args],check=True,env=env,text=True,
                                   stdout=subprocess.PIPE if args[0]=="download" else None)
        except subprocess.CalledProcessError as error:
            if error.stdout:
                sys.stdout.write(error.stdout)
            raise
        if args[0]=="download":
            sys.stdout.write(command.stdout)
            for line in command.stdout.splitlines():
                match=re.match(r"\s*(Using cached|Downloading)\s+(\S+\.whl)(?=\s|$)",line)
                if match:
                    (cached if match[1]=="Using cached" else downloaded).add(match[2])
    return {"cache_dir":str(cache),"temporary_dir":str(tmp),"configured_cache_scope":"selected_runtime_only",
            "whole_host_write_set":"not_observed",
            "config_file":os.devnull,"version_check":False,"argv":[[*pip,*args] for args in calls],
            "download_stdout_cache_hits":sorted(cached),"download_stdout_downloads":sorted(downloaded)}


def bootstrap(profile, root):
    detected = PROFILES.get((platform.system(), platform.machine()))
    if not detected or detected[0] != profile:
        raise Blocked(f"profile {profile} requires its native OS/architecture")
    root = root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    released = read(ROOT / "locks/upstream.json")
    python_lock = released["python"][profile]
    codex_lock = released["codex"].get(profile)
    python = root / "python/bin/python3.12"
    # Cache assets by digest and build the installation anew from verified archives.
    archive = fetch(python_lock, root / "downloads")
    if not (root / "python").exists():
        with tempfile.TemporaryDirectory(dir=root) as stage, tarfile.open(archive, "r:gz") as bundle:
            bundle.extractall(stage, filter="data")
            (Path(stage) / "python").rename(root / "python")
    observed = subprocess.check_output([str(python), "-I", "--version"], text=True, timeout=15).strip()
    if observed != "Python " + python_lock["version"]:
        raise Invalid("Python installation version differs from the lock")
    if codex_lock:
        # GitHub supports ranges, which also avoid response-size limits on this large asset.
        payload = fetch(codex_lock, root / "downloads", chunk_bytes=16 * 1024**2)
        binary = component_codex(root)
        if not binary.exists():
            with tempfile.TemporaryDirectory(dir=root) as stage, tarfile.open(payload, "r:gz") as bundle:
                item, = [item for item in bundle.getmembers()
                         if item.isfile() and Path(item.name).name == "codex-aarch64-apple-darwin"]
                target = Path(stage) / "codex"
                with target.open("wb") as out, bundle.extractfile(item) as src:
                    shutil.copyfileobj(src, out)
                if sha(target) != codex_lock["binary_sha256"]:
                    raise Invalid("Codex binary differs from the historical controller pin")
                target.chmod(0o755)
                binary.parent.mkdir(exist_ok=True)
                target.rename(binary)
        if sha(binary) != codex_lock["binary_sha256"]:
            raise Invalid("installed Codex binary digest mismatch")
        version = subprocess.check_output([str(binary), "--version"], text=True, timeout=15).strip()
        if version != "codex-cli " + codex_lock["version"]:
            raise Invalid("unexpected Codex version")
    build_env={key:value for key,value in os.environ.items() if not key.startswith(("PYTHON","PIP_"))}
    build_env["PYTHONDONTWRITEBYTECODE"]="1"
    requirements = [ROOT / "locks" / detected[1]]
    if profile == "macos-arm64":
        requirements.append(ROOT / "locks/harbor-macos-arm64.txt")
    interpreter = component_python(root)
    with tempfile.TemporaryDirectory(dir=root,prefix=".pip-tmp-") as stage:
        venv_env={**build_env,**{key:stage for key in ("TMPDIR","TMP","TEMP")}}
        subprocess.run([str(python),"-I","-B","-m","venv","--clear",str(root/"venv")],
                       check=True,env=venv_env)
        pip_scope=install_packages(root,interpreter,requirements,Path(stage),build_env)
    result = {"status": "passed", "profile": profile, "python": observed,
              "lock_sha256": {p.name: sha(p) for p in requirements},
              "upstream_sha256": sha(ROOT / "locks/upstream.json"),"pip_scope":pip_scope}
    if codex_lock:
        harbor = subprocess.check_output([str(root / "venv/bin/harbor"), "--version"], text=True,env=build_env).strip()
        if "0.28.0" not in harbor:
            raise Invalid("installed Harbor is not the locked release")
        result.update(codex=version, harbor=harbor, codex_sha256=sha(binary))
    from .runtime_binding import freeze
    result["installed_files_sha256"]=freeze(root,requirements,python_archive=archive,python_sha256=python_lock["sha256"])
    write(root / "bootstrap.json", result)
    return result


def download_spatial(example, raw, cache):
    lock = read(example / "data.lock.json")
    rows = lock["objects"]
    names = [path_key(row["path"]) for row in rows]
    if (len(rows) != 29 or len(set(names)) != 29 or any("/" in name for name in names)
            or not all(type(row["bytes"]) is int and row["bytes"] > 0 for row in rows)):
        raise Invalid("spatial raw lock requires exactly 29 unique files with positive sizes")
    for row in rows:
        url = urlsplit(row["url"])
        if (url.hostname not in {"raw.githubusercontent.com", "spatial-dlpfc.s3.us-east-2.amazonaws.com"}
                or (url.hostname == "raw.githubusercontent.com" and
                    not url.path.startswith(f"/LieberInstitute/HumanPilot/{lock['humanpilot_commit']}/"))):
            raise Invalid("raw source URL is outside the original pinned origins")
    raw.mkdir(mode=0o700)
    def download(row):
        source = fetch(row, cache)
        target = raw / row["path"]
        shutil.copyfile(source, target)
        if sha(target) != row["sha256"] or target.stat().st_size != row["bytes"]:
            raise Invalid("raw input changed while staging")
        return row
    with ThreadPoolExecutor(max_workers=4) as pool:
        receipts = list(pool.map(download, rows))
    write(raw / "retrieval.json", receipts)
