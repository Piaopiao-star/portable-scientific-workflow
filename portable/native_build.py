"""Capture the Compose invocations actually used by the locked Harbor runtime."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from .compose_contract import INTERPOLATION, compare_container, compare_rendered, effective
from .evidence_origin import CONTROLLER, evidence_origin, require_origin
from .integrity import Invalid, identity, inventory, parse, read, real_directory, regular, sha, subtree, verify, write

STATIC = {
    "docker-compose-build.yaml": "e363cbb606a6a2b9781b8e7c26fb31a83140536d4d55c4a3cb937e3d176b762f",
    "docker-compose-egress-control.yaml": "6a7e63d3cdad6d7be919d110e536b8dbc52b871d0ee3a5195d65cbd0e5e36ca6",
}
SIDECAR = "harbor-docker-egress-control-sidecar"
DYNAMIC = {"docker-compose-environment.json", "docker-compose-mounts.json", "docker-compose-egress-control-services.json"}
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
SENSITIVE = re.compile(r"(?:auth|cookie|password|secret|token|credential|api.?key|proxy)", re.I)
ENTRY_CAP = 4 * 1024**2
CONTRACT_VERSION = "harbor-0.28.0-docker-compose-build-v1"


def content_hash(context, manifest):
    files = [(relative, row) for relative, row in sorted(manifest.items())
             if row["type"] == "file" and not {".DS_Store", ".git", "__pycache__"} & set(Path(relative).parts)]
    if not files:
        raise Invalid("Native force-build requires nonempty frozen inputs")
    wide = any(row["bytes"] >= 2**32 for _, row in files)
    result = hashlib.sha256(b"\x01" if wide else b"")
    for relative, row in files:
        encoded = relative.encode()
        result.update(len(encoded).to_bytes(4, "big"))
        result.update(encoded)
        result.update(row["bytes"].to_bytes(8 if wide else 4, "big"))
        path = context / relative
        regular(path)
        observed = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024**2):
                result.update(chunk)
                observed.update(chunk)
        if observed.hexdigest() != row["sha256"]:
            raise Invalid("Native build input changed during content hash")
    return result.hexdigest()[:32]


def role_contracts(task, entries):
    """Constrained native definitions: Dockerfiles, no external or task Compose overrides."""
    import tomllib

    config = tomllib.loads((task / "task.toml").read_text())
    if (config.get("steps") or config.get("environment", {}).get("docker_image")
            or config.get("verifier", {}).get("environment", {}).get("docker_image")
            or "environment/docker-compose.yaml" in entries or "tests/docker-compose.yaml" in entries):
        raise Invalid("Unsupported native force-build: task-supplied Compose, steps or prebuilt image")
    result = {}
    for role, directory in (("learner", "environment"), ("verifier", "tests" if "tests/Dockerfile" in entries else "environment")):
        inputs = subtree(entries, directory)
        dockerfile = inputs.get("Dockerfile", {})
        if dockerfile.get("type") != "file":
            raise Invalid("Native build role has no frozen Dockerfile")
        ctx = task / directory
        source = read(Path(__file__).resolve().parents[1] / "locks/upstream.json")["base_image"]
        expected = f"{source['repository']}:{source['tag']}@{source['index_digest']}"
        lines = [line.split() for line in (ctx / "Dockerfile").read_text().splitlines()
                 if re.match(r"^\s*FROM\s", line, flags=re.I)]
        if lines != [["FROM", expected]]:
            raise Invalid("Native role Dockerfile has an unapproved base image")
        result[role] = {"directory": directory, "entries": inputs, "context_sha256": identity(inputs),
                        "dockerfile_sha256": dockerfile["sha256"], "environment_id": content_hash(ctx, inputs)}
    return result


def compose_call(argv):
    if not argv or argv[0] != "compose" or len(argv) < 8 or argv[1] != "--project-name":
        return None
    project = argv[2]
    if argv[3] != "--project-directory" or not PROJECT.fullmatch(project):
        raise Invalid("Unexpected native Compose project syntax")
    directory = argv[4]
    sources, cursor = [], 5
    while cursor + 1 < len(argv) and argv[cursor] == "-f":
        sources.append(argv[cursor+1])
        cursor += 2
    rest = argv[cursor:]
    if not rest or rest[0] not in {"build", "up"}:
        return None
    if (not sources or len(sources) != len(set(sources))
            or rest not in (["build"], ["up", "--detach", "--wait"], ["up", "--detach"])):
        raise Invalid("Unexpected native force-build or Compose start argv")
    return project, directory, sources, rest[0], argv[:cursor]


def source_kind(path):
    if path.name in STATIC and path.parent.name == "docker":
        return "static"
    if path.name in DYNAMIC or path.name.endswith("-docker-compose-resources.json"):
        return "generated"
    raise Invalid("Unapproved native Compose source")


def safe_environment(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if "environment" == key and isinstance(child, dict) and any(SENSITIVE.search(name) for name in child):
                raise Invalid("Potentially sensitive values in native Compose environment")
            safe_environment(child)
    elif isinstance(value, list):
        for child in value:
            safe_environment(child)


def effective_image(document, project, role_def):
    services = document["services"]
    if (document.get("name") != project or not {"main"} <= set(services) <= {"main", SIDECAR}
            or any(services["main"].get(key) for key in ("volumes", "secrets", "configs", "ports", "privileged"))
            or services["main"].get("pull_policy") != "build"):
        raise Invalid("Rendered Compose has unapproved services, mounts or build policy")
    main = services["main"]
    specification = main["build"]
    if (set(specification) - {"context", "dockerfile"} or specification.get("dockerfile", "Dockerfile") != "Dockerfile"):
        raise Invalid("Rendered native build uses unsupported Dockerfile options")
    # The locked Harbor API's content tag and Compose's implicit service tag are
    # distinct. The implicit tag is only valid when the actual rendering omitted image.
    expected_tag = "hb__" + role_def["environment_id"]
    raw_tag = main.get("image")
    if raw_tag is not None and raw_tag not in {expected_tag, expected_tag + ":latest"}:
        raise Invalid("Rendered Compose names an image outside the frozen Harbor content identity")
    return raw_tag or project + "-main", specification["context"]


def checked_blob(image_config, image_id, diff_ids, base):
    if not DIGEST.fullmatch(image_id) or "sha256:" + hashlib.sha256(image_config).hexdigest() != image_id:
        raise Invalid("Raw Docker OCI config is not content-addressed by the observed runtime image ID")
    config = parse(image_config)
    if (config.get("os") != "linux" or config.get("architecture") != "arm64"
            or config["rootfs"]["type"] != "layers" or config["rootfs"]["diff_ids"] != diff_ids
            or not diff_ids or not all(DIGEST.fullmatch(x) for x in diff_ids)
            or not base or diff_ids[:len(base)] != base):
        raise Invalid("Observed image layers or platform differ from the OCI config and approved base")
    if any(SENSITIVE.search(v.split("=",1)[0]) for v in config.get("config", {}).get("Env", []) or []):
        raise Invalid("Potentially sensitive settings in captured native OCI config")


def take_image(docker, tag, root, *, base=None):
    inspect, = parse(subprocess.check_output([docker, "image", "inspect", tag], timeout=20))
    image_id = inspect["Id"]
    layers = inspect["RootFS"]["Layers"]
    if base is None:
        base = read(Path(__file__).resolve().parents[1] / "locks/base-rootfs.json")["diff_ids"]
    with TemporaryDirectory(dir=root) as scratch:
        packed = Path(scratch) / "image.tar"
        subprocess.run([docker, "image", "save", "--output", str(packed), image_id], check=True, timeout=180)
        with tarfile.open(packed) as tar:
            matches = [member for member in tar.getmembers() if member.name == f"blobs/sha256/{image_id[7:]}"]
            if len(matches) != 1 or not matches[0].isfile() or matches[0].size > ENTRY_CAP:
                raise Invalid("Native Docker save did not expose its bounded OCI config blob")
            raw = tar.extractfile(matches[0]).read()
    checked_blob(raw, image_id, layers, base)
    (root / "image-config.json").write_bytes(raw)
    return {"ref": tag, "id": image_id, "diff_ids": layers, "config_sha256": sha(root / "image-config.json")}


def shim_source(python,project,docker,capture,origin):
    call=[python,"-I","-B","-c",
          "import sys; sys.path.insert(0,sys.argv.pop(1)); from portable.native_build import shim; raise SystemExit(shim())",
          project,docker,capture,origin]
    trace=('if [ -n "${PORTABLE_LOADER_LOG:-}" ]; then\n'
           '  export DYLD_PRINT_LIBRARIES=1 DYLD_PRINT_TO_FILE="$PORTABLE_LOADER_LOG"\nfi\n')
    return "#!/bin/sh\n"+trace+"exec "+shlex.join(call)+' "$@"\n'


def install_shim(root, env, attempt):
    from .images import ROOT

    docker=shutil.which("docker",path=env.get("PATH"))
    if not docker:
        raise Invalid("Docker CLI was not found for the trusted native observer")
    directory=root/"native-docker-bin"
    directory.mkdir(mode=0o700)
    capture=root/"compose-capture"
    capture.mkdir(mode=0o700)
    source=shim_source(str(Path(sys.executable).resolve()),str(ROOT),str(Path(docker).resolve()),
                       str(capture),attempt["execution_origin"])
    (directory/"docker").write_text(source)
    (directory/"docker").chmod(0o700)
    return {**env,"PATH":str(directory)+os.pathsep+env["PATH"]}


def shim():
    from .process_capture import instrument
    from .runtime_binding import executable
    from .stage_ledger import clock,process_identity
    from uuid import uuid4

    docker,capture,origin,*argv=sys.argv[1:]
    root=Path(capture).parent
    binding=read(root/"execution-binding.json")
    if executable(root/"native-docker-bin/docker")!=binding["shim"]:
        raise Invalid("Attempt-local Docker shim changed")
    process=process_identity(os.getpid())
    exec_path=root/"shim-execs"/f"{uuid4().hex}.json"
    started=clock()
    result=None
    try:
        with instrument(root/"processes","shim",approval=binding["approval"],outer_program=binding["shim"]):
            result=shim_command(docker,capture,origin,argv)
            return result
    finally:
        write(exec_path,{"execution_origin":origin,"scope_sha256":sha(root/"execution-binding.json"),"instance":process,
                         "script":binding["shim"],"image":executable(sys.executable),"docker_argv":[docker,*argv],
                         "start":started,"end":clock(),"exit":result})


def shim_command(docker,capture,origin,argv):
    details = compose_call(argv)
    if details is None:
        return subprocess.run([docker,*argv],check=False).returncode
    project, directory, files, operation, prefix = details
    root = Path(capture) / project / operation
    root.mkdir(parents=True, mode=0o700)
    tmp = real_directory(Path(os.environ["TMPDIR"]))
    observed = []
    for i, filename in enumerate(files):
        path = Path(filename)
        kind = source_kind(path)
        real_directory(path.parent)
        regular(path)
        if not path.is_absolute() or path.stat().st_size > ENTRY_CAP or (
                kind == "generated" and (not path.is_relative_to(tmp) or len(path.relative_to(tmp).parts) != 2)):
            raise Invalid("Unbound native Compose overlay path")
        name = f"input-{i:02d}." + ("json" if kind == "generated" else "yaml")
        data = path.read_bytes()
        if kind == "generated":
            safe_environment(parse(data))
        archived = root / name
        archived.write_bytes(data)
        observed.append({"file": filename, "artifact": name, "kind": kind, "sha256": sha(archived)})
    from .runtime_binding import compose_identity

    environment = {key: os.environ[key] for key in INTERPOLATION if key in os.environ}
    renderer = compose_identity(docker, os.environ)
    raw = subprocess.check_output([docker, *prefix, "config", "--format", "json"], timeout=30)
    if len(raw) > ENTRY_CAP:
        raise Invalid("Native Compose rendering exceeds observation limit")
    document = parse(raw)
    safe_environment(document)
    compare_rendered(document, effective(root, observed, environment, project, directory), project)
    (root / "resolved.json").write_bytes(raw)
    build = document["services"]["main"]["build"]
    # This is the actual subprocess argument and actual interpolation; approval is rechecked independently.
    actual_context = real_directory(Path(build["context"]))
    if actual_context != Path(directory) or actual_context != Path.cwd():
        raise Invalid("The actual native build context differs from its declared project directory")
    write(root / "before.json", {"argv": argv, "cwd": str(Path.cwd()), "engine": subprocess.check_output(
        [docker, "info", "--format", "{{.ID}}"], text=True, timeout=15).strip(), "files": observed,
        "resolved_sha256": sha(root / "resolved.json"), "context": inventory(actual_context),
        "interpolation": environment, "renderer": renderer,
        "execution_origin": origin, "operation": operation})
    if any(sha(Path(row["file"])) != row["sha256"] for row in observed) or compose_identity(docker, os.environ) != renderer:
        raise Invalid("Native Compose source or renderer changed after capture")
    status = subprocess.run([docker, *argv], check=False).returncode
    image = sidecar = None
    if status == 0:
        tag = document["services"]["main"].get("image") or project + "-main"
        image = take_image(docker, tag, root)
        if SIDECAR in document["services"]:
            from .judge.public_boundary import NFT_IMAGE, image_identity

            base_info, = parse(subprocess.check_output([docker, "image", "inspect", NFT_IMAGE], timeout=20))
            base = image_identity(base_info)
            sidecar_dir = root / "sidecar"
            sidecar_dir.mkdir()
            sidecar = {"base": base, "derived": take_image(docker, document["services"][SIDECAR]["image"], sidecar_dir, base=base["layers"])}
    write(root / "completed.json", {"exit": status, "image": image, "sidecar": sidecar, "before_sha256": sha(root / "before.json"),
                                    "execution_origin": origin})
    return status


def verify_native_build(root, row, attempt, role, *, original_tmp):
    context = attempt["native_contract"]
    definition = context["definitions"][role]
    base = context["base_diff_ids"]
    project, container = row["project"], row["image"]
    if not PROJECT.fullmatch(project):
        raise Invalid("Invalid native Compose session")
    captures = root / "compose-capture" / project
    operations = {}
    for operation in ("build", "up"):
        work = real_directory(captures / operation)
        original, completed = read(work / "before.json"), read(work / "completed.json")
        require_origin(attempt["execution_origin"], original, completed)
        observed_project, directory, filenames, command, _ = compose_call(original["argv"])
        if (command != operation or original["operation"] != operation or observed_project != project
                or directory != context["task_path"] + "/" + definition["directory"] or directory != original["cwd"]
                or original["engine"] != attempt["docker_engine_id"] or original["context"] != definition["entries"]
                or identity(original["context"]) != definition["context_sha256"] or
                completed["before_sha256"] != sha(work / "before.json") or type(completed["exit"]) is not int or completed["exit"] != 0):
            raise Invalid("Wrong native Compose project, build context, role, Engine, or subprocess outcome")
        if sha(work / "resolved.json") != original["resolved_sha256"]:
            raise Invalid("Native Compose rendering changed")
        rendered = read(work / "resolved.json")
        tag, location = effective_image(rendered, project, definition)
        if str(Path(location)) != directory or (rendered["services"].get(SIDECAR) or {}).get("image") not in (
                None, context["sidecar_ref"]):
            raise Invalid("Effective native build or sidecar differs from the frozen Compose inputs")
        sources = original["files"]
        if [item["file"] for item in sources] != filenames:
            raise Invalid("Recorded Compose sources do not match all actual argv layers")
        recognized, generated = {}, set()
        for i, recorded in enumerate(sources):
            path = Path(recorded["file"])
            kind = source_kind(path)
            expected = f"input-{i:02d}." + ("json" if kind == "generated" else "yaml")
            received = sha(work / expected)
            if (recorded["kind"] != kind or recorded["artifact"] != expected or recorded["sha256"] != received
                    or not path.is_absolute() or ".." in path.parts):
                raise Invalid("Native Compose source bytes or identity changed")
            if kind == "static":
                if path.name in recognized or received != STATIC[path.name]:
                    raise Invalid("Incorrect locked native Compose source")
                recognized[path.name] = received
            elif not path.is_relative_to(Path(original_tmp)) or path.name in generated:
                raise Invalid("Native generated Compose source escaped its bound attempt")
            else:
                safe_environment(read(work / expected))
                generated.add(path.name)
        if (not generated or "docker-compose-build.yaml" not in recognized
                or (SIDECAR in rendered["services"]) != ("docker-compose-egress-control.yaml" in recognized)):
            raise Invalid("Missing generated Compose overlays or locked base")
        model = effective(work, sources, original.get("interpolation", {}), project, directory)
        compare_rendered(rendered, model, project)
        renderer = original.get("renderer")
        if not isinstance(renderer, dict) or not renderer or (
                attempt["execution_origin"] == CONTROLLER and renderer != attempt.get("runtime_closure", {}).get("compose")):
            raise Invalid("Native Compose renderer is not bound to the execution runtime")
        content = completed["image"]
        image_file = work / "image-config.json"
        if sha(image_file) != content["config_sha256"] or content["ref"] != tag:
            raise Invalid("Compose force-build did not resolve the captured native OCI object")
        checked_blob(image_file.read_bytes(), content["id"], content["diff_ids"], base)
        operations[operation] = (content, rendered, filenames)
    built, _, _ = operations["build"]
    running, rendered, filenames = operations["up"]
    allowed_tag = {running["ref"], running["ref"] + ":latest"} if ":" not in running["ref"] else {running["ref"]}
    if (built["ref"] != running["ref"] or container["ref"] not in allowed_tag or row["image_id"] != running["id"]
            or container["id"] != running["id"] or container["lookup_id"] != running["id"]
            or container["layers"] != running["diff_ids"] or row["compose_files"] != filenames):
        raise Invalid("Observed container does not use the actual native Compose image and definition")
    compare_container(row, compare_rendered(rendered, model, project)["services"]["main"],
                      read(captures / "up/image-config.json"), require_full=attempt["execution_origin"] == CONTROLLER)
    return rendered


def verify_sidecar_image(root, row, attempt):
    from .judge.public_boundary import NFT_IMAGE

    path = root / "compose-capture" / row["project"] / "up"
    completed = read(path / "completed.json")
    require_origin(attempt["execution_origin"], completed)
    box = completed["sidecar"]
    sidecar, base = box["derived"], box["base"]
    config = path / "sidecar/image-config.json"
    image = row["image"]
    if (completed["exit"] != 0 or not DIGEST.fullmatch(base["id"]) or base["registry_ref"] != NFT_IMAGE
            or base["platform"] != "linux/arm64" or base["layers"] != image["base_layers"]
            or sidecar["id"] != image["id"] or sidecar["ref"] != attempt["native_contract"]["sidecar_ref"]
            or sidecar["diff_ids"] != image["layers"] or sidecar["config_sha256"] != sha(config)):
        raise Invalid("Native sidecar did not use the captured derived image and fixed base identity")
    checked_blob(config.read_bytes(), sidecar["id"], sidecar["diff_ids"], base["layers"])
    before = read(path / "before.json")
    services = effective(path, before["files"], before["interpolation"], row["project"], before["cwd"])["services"]
    compare_container(row, services[SIDECAR], read(config), require_full=attempt["execution_origin"] == CONTROLLER)
