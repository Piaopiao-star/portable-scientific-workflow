"""Build and verify the actual Docker OCI image used by a new Judge."""
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
from uuid import uuid4

from .integrity import Blocked, Invalid, identity, inventory, parse, private_fingerprints, read, sha, subtree, write

from .evidence_origin import current
from .profiles import OFFICIAL, from_seal

OCI_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
LABEL = "org.portable-scientific-workflow.audit"
ROOT = Path(__file__).resolve().parents[1]
BLOCKED_PATHS = ("solution", "tests", "data/raw", "data/private", "run/docker.sock",
                 "var/run/docker.sock", "root/.codex", "root/.ssh", "root/.aws",
                 "home/solver/.codex", "home/solver/.ssh", "home/solver/.aws")


def learner_docker_host():
    return f"unix://{Path.home() / '.docker/run/docker.sock'}"


def local_docker_env():
    env = os.environ.copy()
    env.pop("DOCKER_CONTEXT", None)
    env["DOCKER_HOST"] = learner_docker_host()
    return env


def docker_ready():
    from .bootstrap_docker import active

    if (audit:=active()) is not None:
        return audit.engine()
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        raise Blocked("Docker execution requires the macos-arm64 validation profile")
    if shutil.which("docker") is None:
        raise Blocked("Docker executable is unavailable")
    argv = ["docker", "info", "--format", "{{json .}}"]
    try:
        cli = parse(subprocess.check_output(argv, text=True, stderr=subprocess.PIPE, timeout=15))
        local = parse(subprocess.check_output(argv, text=True, stderr=subprocess.PIPE, timeout=15,
                                             env=local_docker_env()))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise Blocked("Cannot inspect the selected Docker CLI context and local learner socket") from error
    if not local.get("ID") or cli.get("ID") != local["ID"]:
        raise Blocked("Selected Docker CLI engine differs from the local learner socket engine")
    if (local.get("OSType"), local.get("Architecture"), local.get("CgroupVersion")) != ("linux", "aarch64", "2"):
        raise Blocked("The shared Docker engine must be Linux arm64 with cgroup v2")
    return local["ID"]


def docker(*args, **kwargs):
    from .bootstrap_docker import active

    if (audit:=active()) is not None:
        return audit.run(args,**kwargs)
    return subprocess.run(["docker", *args], check=True, timeout=1800,
                          env=local_docker_env(), **kwargs)


def member_key(value):
    value = value.removeprefix("./").rstrip("/")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or "\x00" in value:
        raise Invalid("escaping image archive entry")
    return path.as_posix()


def streamed_digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def scan_tree(archive, forbidden, public, *, merged):
    observed = {}
    count = 0
    for member in archive:
        path = member_key(member.name)
        if any(path == prefix or path.startswith(prefix + "/") for prefix in BLOCKED_PATHS):
            raise Invalid(f"forbidden image path: {path}")
        count += 1
        fingerprint = None
        if member.isfile():
            with archive.extractfile(member) as stream:
                fingerprint = streamed_digest(stream)
            if fingerprint in forbidden:
                raise Invalid(f"private whole-file match: {path}")
        if path.startswith("task/") or path == "task":
            relative = path.removeprefix("task/")
            if path == "task" and member.isdir():
                continue
            if member.isdir():
                row = {"type": "directory"}
            elif member.isfile():
                row = {"type": "file", "sha256": fingerprint, "bytes": member.size}
            else:
                raise Invalid(f"non-regular public image path: {path}")
            if row != public.get(relative):
                raise Invalid(f"image public allowlist mismatch: {path}")
            if relative in observed:
                raise Invalid(f"duplicate public entry in image archive: {path}")
            observed[relative] = row
    if merged and observed != public:
        raise Invalid("merged image rootfs does not contain exactly the public allowlist")
    return count


def audit_saved(saved, inspect, forbidden, public):
    with tarfile.open(saved, "r:") as archive:
        def blob(digest):
            if not isinstance(digest, str) or not OCI_DIGEST.fullmatch(digest):
                raise Invalid("unexpected OCI digest")
            return archive.extractfile("blobs/sha256/" + digest[7:])

        def meta(digest):
            with blob(digest) as stream:
                data = stream.read(16 * 1024**2 + 1)
            if len(data) > 16 * 1024**2 or "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                raise Invalid("OCI metadata digest mismatch")
            return parse(data)

        members = [entry for entry in archive.getmembers() if not entry.isdir()]
        names = [member_key(entry.name) for entry in members]
        if len(names) != len(set(names)) or any(not entry.isfile() for entry in members):
            raise Invalid("duplicate or non-regular OCI archive entry")
        if not {"index.json", "manifest.json"} <= set(names):
            raise Invalid("Docker save must provide an OCI archive from the containerd image store")
        index = json.load(archive.extractfile("index.json"))
        compatibility, = json.load(archive.extractfile("manifest.json"))
        config_digest = "sha256:" + Path(compatibility["Config"]).name
        config = meta(config_digest)
        diff_ids = config["rootfs"]["diff_ids"]
        if config["architecture"] != "arm64" or config["os"] != "linux" or diff_ids != inspect["RootFS"]["Layers"]:
            raise Invalid("OCI config platform or DiffID order mismatch")
        candidates = []
        for descriptor in index["manifests"]:
            nested = meta(descriptor["digest"])
            if "manifests" in nested:
                for child in nested["manifests"]:
                    child_meta = meta(child["digest"])
                    if child_meta.get("config", {}).get("digest") == config_digest:
                        candidates.append((descriptor["digest"], child["digest"], child_meta))
                    elif child_meta.get("layers"):
                        raise Invalid("saved index includes unaudited filesystem layers")
            elif nested.get("config", {}).get("digest") == config_digest:
                candidates.append((None, descriptor["digest"], nested))
            elif nested.get("layers"):
                raise Invalid("saved archive has another image with unaudited layers")
        candidates = {(a, b): c for a, b, c in candidates}
        if len(candidates) != 1:
            raise Invalid("ambiguous image runtime manifest")
        (index_id, manifest_id), runtime = next(iter(candidates.items()))
        if inspect["Id"] not in {index_id, manifest_id, config_digest}:
            raise Invalid("image inspection is not bound to saved OCI data")
        layer_ids = [layer["digest"] for layer in runtime["layers"]]
        if compatibility["Layers"] != ["blobs/sha256/" + digest[7:] for digest in layer_ids]:
            raise Invalid("saved layers differ from OCI runtime graph")
        layers = []
        for layer_digest, diff_id in zip(layer_ids, diff_ids, strict=True):
            with blob(layer_digest) as raw:
                header = raw.read(2)
                raw.seek(0)
                if "sha256:" + streamed_digest(raw) != layer_digest:
                    raise Invalid("OCI layer blob digest mismatch")
                raw.seek(0)
                decoded = gzip.GzipFile(fileobj=raw) if header == b"\x1f\x8b" else raw
                if "sha256:" + streamed_digest(decoded) != diff_id:
                    raise Invalid("decoded layer DiffID mismatch")
            with blob(layer_digest) as raw, tarfile.open(fileobj=raw, mode="r|*") as tar:
                entries = scan_tree(tar, forbidden, public, merged=False)
            layers.append({"blob": layer_digest, "diff_id": diff_id, "entries": entries})
        # Ancillary index manifests, if present, must not supply unaudited filesystem layers.
        if index_id is not None:
            for ref in meta(index_id)["manifests"]:
                if ref["digest"] != manifest_id and meta(ref["digest"]).get("layers"):
                    raise Invalid("saved index contains unaudited auxiliary layers")
    return {"index_digest": index_id, "manifest_digest": manifest_id, "config_digest": config_digest,
            "layers": layers, "docker_save_sha256": sha(saved)}


def reserve_audit_container(label,name):
    from .bootstrap_docker import active

    if (audit:=active()) is not None:
        audit.reserve(label,name)


def finish_audit_container(destination,label,cid,primary=None):
    from .bootstrap_docker import active
    from .stage_ledger import failure

    audit=active()
    result={"label":label,"id":cid,"removed_ids":[],"residual_ids":None,"status":"unknown"}
    error=None
    try:
        if audit is not None:
            audit.cleanup(label,cid,result)
        else:
            ids=docker("ps","-aq","--no-trunc","--filter","label="+label,
                       capture_output=True,text=True).stdout.split()
            if not all(re.fullmatch(r"[a-f0-9]{64}",item) for item in ids):
                raise Invalid("invalid label-matched cleanup ID")
            for item in ids:
                docker("rm","-f",item,capture_output=True)
                result["removed_ids"].append(item)
            result["residual_ids"]=docker("ps","-aq","--no-trunc","--filter","label="+label,
                                          capture_output=True,text=True).stdout.split()
        if result["residual_ids"]!=[]:
            raise Invalid("Audit container cleanup still has residual IDs")
        result["status"]="confirmed"
    except BaseException as exc:
        error=exc
        result["error"]={**failure(exc),"reason":str(exc)}
    finally:
        try:
            write(destination/"cleanup.json",result)
        except BaseException as storage:
            if (parent:=primary or error) is None:
                raise
            parent.add_note(f"Audit container cleanup receipt separately failed: {storage}")
        if error is not None:
            if primary is None:
                raise error
            primary.add_note(f"Audit container cleanup separately failed: {error}")


def fresh_build(task, seal, destination, *, bootstrap_recheck=None, preparation=None):
    if preparation is not None:
        from .preflight import require_active_preparation
        require_active_preparation(task.parent.parent,seal,preparation)
        if bootstrap_recheck is not None:
            raise Invalid("Internal build preparation cannot claim a complete bootstrap reference")
    engine_id = docker_ready()
    profile = from_seal(seal)
    if profile.name == OFFICIAL:
        from .task_modes import task_modes

        task_modes(task, seal["task"])
    destination.mkdir(mode=0o700)
    context = task / "environment"
    entries = inventory(context)
    if {x.partition("/")[0] for x in entries} != {"Dockerfile", "requirements.txt", "public"}:
        raise Invalid("build context contains files outside the explicit public roots")
    base = read(ROOT / "locks/upstream.json")["base_image"]
    base_config = read(ROOT / "locks/base-rootfs.json")
    if base["config_digest"] != base_config["config_digest"]:
        raise Invalid("base rootfs lock differs from the official base config")
    dockerfile = context / "Dockerfile"
    from_lines = [line.split() for line in dockerfile.read_text().splitlines()
                  if re.match(r"^\s*FROM\s", line, re.I)]
    required = f"{base['repository']}:{base['tag']}@{base['index_digest']}"
    if from_lines != [["FROM", required]]:
        raise Invalid("Dockerfile must use the approved fixed base image")
    package_versions = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)(?:[ \\]|$)",
                                       (context / "requirements.txt").read_text(), re.MULTILINE))
    if not package_versions:
        from .preflight import canary_allowed
        if not canary_allowed(task.parent.parent,seal):
            raise Invalid("science image requires hashed exact requirements")
    public = {name: {k: v for k, v in row.items() if k != "executable"}
              for name, row in subtree(seal["task"], "environment/public").items()}
    forbidden = private_fingerprints(seal["task"], seal["private"])
    raw_entries = seal["private"].get("raw", {})
    if raw_entries and not forbidden:
        raise Invalid("private fingerprint calculation unexpectedly empty")
    with tempfile.TemporaryDirectory(dir=destination) as temp:
        scratch = Path(temp)
        isolated = scratch / "context"
        shutil.copytree(context, isolated)
        if inventory(isolated) != entries:
            raise Invalid("build context changed during staging")
        if any(row.get("sha256") in forbidden for row in entries.values()):
            raise Invalid("private fingerprint found in public build context")
        image_file = scratch / "id"
        image_tag = "portable-science:" + uuid4().hex
        log = destination / "build.log"
        with log.open("wb") as stream:
            docker("build", "--platform", "linux/arm64", "--provenance=false", "--sbom=false",
                   "--no-cache", "--tag", image_tag, "--iidfile", str(image_file), str(isolated),
                   stdout=stream, stderr=subprocess.STDOUT)
        build_id = image_file.read_text().strip()
        if not OCI_DIGEST.fullmatch(build_id):
            raise Invalid("Docker build returned invalid image identity")
        inspection, = json.loads(docker("image", "inspect", image_tag, capture_output=True, text=True).stdout)
        image_id = inspection["Id"]
        if not OCI_DIGEST.fullmatch(image_id) or inspection["Config"].get("Volumes"):
            raise Invalid("image has unexpected ID or implicit volumes")
        saved = scratch / "saved.tar"
        docker("image", "save", "--output", str(saved), image_id)
        result = audit_saved(saved, inspection, forbidden, public)
        if build_id not in {image_id, result["index_digest"], result["manifest_digest"], result["config_digest"]}:
            raise Invalid("build IID differs from the audited image graph")
        actual_base = [row["diff_id"] for row in result["layers"][:len(base_config["diff_ids"])]]
        if actual_base != base_config["diff_ids"]:
            raise Invalid("built image is not derived from the locked platform base layers")
        token = uuid4().hex
        label = LABEL + "=" + token
        cid=primary=None
        name="portable-audit-"+token
        reserve_audit_container(label,name)
        try:
            cid = docker("create", "--name", name, "--label", label, "--pull", "never",
                         "--platform", "linux/arm64", "--network", "none", "--read-only", "--user", "1000:1000",
                         "--entrypoint", "/bin/false", image_id, capture_output=True, text=True).stdout.strip()
            if not re.fullmatch(r"[a-f0-9]{64}", cid):
                raise Invalid("invalid audit container ID")
            merged = scratch / "rootfs.tar"
            docker("export", "--output", str(merged), cid)
            with tarfile.open(merged, "r|") as archive:
                count = scan_tree(archive, forbidden, public, merged=True)
            result.update(rootfs_sha256=sha(merged), rootfs_entries=count)
        except BaseException as error:
            primary=error
            raise
        finally:
            finish_audit_container(destination,label,cid,primary)
    if inventory(context) != entries:
        raise Invalid("build context changed while Docker was building")
    result.update(status="passed", execution_origin=current(), profile=profile.receipt(), source=seal.get("source"), docker_engine_id=engine_id, image_id=image_id, build_iid=build_id, image_tag=image_tag,
                  base_config_sha256=sha(ROOT / "locks/base-rootfs.json"), task_identity=seal["task_identity"],
                  platform="linux/arm64", context_sha256=identity(entries), dockerfile_sha256=sha(dockerfile),
                  base=base, science_package_versions=package_versions, inspector={key: inspection[key] for key in ("Id", "Architecture", "Os", "RootFS")},
                  public_entries=len(public), private_fingerprints=len(forbidden))
    if bootstrap_recheck is not None:
        result["bootstrap_recheck"]=bootstrap_recheck
    if preparation is not None:
        result["bootstrap_preparation"]=preparation
    write(destination / "receipt.json", result)
    return result


def verified_build(task, seal, destination, *, preparation=None):
    receipt = read(destination / "receipt.json")
    if (receipt.get("bootstrap_preparation")!=preparation
            or receipt["task_identity"] != seal["task_identity"] or receipt["status"] != "passed"
            or from_seal(receipt) != from_seal(seal) or receipt.get("source") != seal.get("source")
            or receipt["context_sha256"] != identity(inventory(task / "environment"))
            or receipt["dockerfile_sha256"] != sha(task / "environment/Dockerfile")
            or receipt["base"] != read(ROOT / "locks/upstream.json")["base_image"]
            or receipt["base_config_sha256"] != sha(ROOT / "locks/base-rootfs.json")
            or read(destination / "cleanup.json")["residual_ids"]!=[]):
        raise Invalid("no matching audited fresh build")
    return receipt
