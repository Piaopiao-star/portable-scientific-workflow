"""Bind installed runtime files and executable selections without pinning the OS."""
import base64
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import zipfile

from .integrity import HASH, Blocked, Invalid, identity, inventory, parse, path_key, read, real_directory, regular, sha, write


ENTRY_CACHE_TAG = "cpython-312"
SYSTEM_PROGRAMS = {"/bin/bash": "bash", "/bin/sh": "sh", "/usr/bin/git": "git", "/usr/bin/uname": "uname"}
SYSTEM_OWNER = 0
PIP_WHEEL_INSTALLER = "pip/_internal/operations/install/wheel.py"
COMPILE_ENTRY = """from importlib._bootstrap_external import _code_to_timestamp_pyc
import sys
source = sys.stdin.buffer.read()
code = compile(source, sys.argv[1], "exec", dont_inherit=True, optimize=0)
sys.stdout.buffer.write(_code_to_timestamp_pyc(code, int(sys.argv[2]), len(source)))
"""


def executable(path):
    resolved = Path(path).resolve(strict=True)
    if not os.access(resolved, os.X_OK):
        raise Invalid("Resolved runtime program is not executable")
    return {"path":str(resolved), "sha256":sha(resolved)}


def system_program_source(path):
    if path not in SYSTEM_PROGRAMS:
        raise Invalid("Unapproved macOS system program path")
    return {"kind": "macos_system_installation", "program": SYSTEM_PROGRAMS[path],
            "approval": "external_pre_execution_dependency_ledger"}


def validate_system_program(path, record):
    """Check the shape and purpose of a witnessed node, not the operator's approval."""
    source = system_program_source(path)
    if (not isinstance(record, dict) or set(record) != {"path", "sha256", "source", "node"}
            or record["path"] != path or record["source"] != source
            or not isinstance(record["sha256"], str) or not HASH.fullmatch(record["sha256"])):
        raise Invalid("Missing or inconsistent system program source and purpose")
    validate_system_node(record["node"])


def validate_system_catalog(programs):
    if not isinstance(programs, dict):
        raise Invalid("Missing system executable catalog")
    if set(programs) != set(SYSTEM_PROGRAMS):
        raise Invalid("Incomplete system executable catalog")
    for path, record in programs.items():
        validate_system_program(path, record)


def system_program_argv(path, argv0, resolved):
    return resolved == path and argv0 in (path, Path(path).name)


def validate_system_node(node):
    if (not isinstance(node, dict)
            or set(node) != {"type", "mode", "uid", "gid", "nlink", "device", "inode", "bytes"}
            or node["type"] != "regular"
            or any(type(node[k]) is not int or node[k] < 0 for k in ("mode", "uid", "gid", "device"))
            or any(type(node[k]) is not int or node[k] <= 0 for k in ("nlink", "inode", "bytes"))
            or node["uid"] != SYSTEM_OWNER or node["mode"] > 0o7777
            or not node["mode"] & 0o111 or node["mode"] & 0o022):
        raise Invalid("Unsafe or incomplete system executable node")


def verify_system_directories(parent):
    for directory in (parent, *parent.parents):
        node = directory.lstat()
        if node.st_uid != SYSTEM_OWNER or node.st_mode & 0o022:
            raise Invalid("System program is in a replaceable directory")


def system_program(path, *, approved=None):
    """Observe a built-in system executable without applying the input-file nlink rule."""
    path = Path(path)
    name = str(path)
    source = system_program_source(name)
    if approved is not None:
        validate_system_program(name, approved)
    real_directory(path.parent)
    verify_system_directories(path.parent)

    def snapshot(info):
        return {"type": "regular" if stat.S_ISREG(info.st_mode) else "other",
                "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
                "nlink": info.st_nlink, "device": info.st_dev, "inode": info.st_ino, "bytes": info.st_size}

    def unchanged(first, later):
        return (snapshot(first), first.st_mtime_ns, first.st_ctime_ns) == (
            snapshot(later), later.st_mtime_ns, later.st_ctime_ns)

    before = path.lstat()
    validate_system_node(snapshot(before))
    if not os.access(path, os.X_OK):
        raise Invalid("Resolved system program is not executable")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not unchanged(before, opened):
            raise Invalid("System program changed before reading its executable bytes")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        real_directory(path.parent)
        verify_system_directories(path.parent)
        if not unchanged(opened, os.fstat(stream.fileno())) or not unchanged(opened, path.lstat()):
            raise Invalid("System program changed while reading its executable bytes")
    record = {"path": name, "source": source, "node": snapshot(opened), "sha256": digest}
    if approved is not None and record != approved:
        raise Blocked("Actual system program differs from its externally approved identity")
    return record


def compose_identity(docker, env):
    plugins = parse(subprocess.check_output([docker,"info","--format","{{json .ClientInfo.Plugins}}"],
                                            env=env,timeout=20))
    selected = [plugin for plugin in plugins if plugin["Name"] == "compose"]
    if len(selected)!=1 or not selected[0].get("Path"):
        raise Blocked("Unable to identify the actual Docker Compose CLI plugin")
    plugin = executable(selected[0]["Path"])
    version = subprocess.check_output([docker,"compose","version","--short"],env=env,text=True,timeout=15).strip()
    if not version or selected[0]["Version"].removeprefix("v") != version.removeprefix("v"):
        raise Invalid("Docker Compose selection and plugin image disagree")
    return {"docker":executable(docker),"plugin":plugin,"version":version}


def locked_wheels(requirements):
    output=set()
    for path in requirements:
        output.update(re.findall(r"--hash=sha256:([a-f0-9]{64})",path.read_text()))
    return output


def site_directory(runtime):
    sites=list((runtime/"venv/lib").glob("python*/site-packages"))
    if len(sites)!=1:
        raise Invalid("Runtime needs a single isolated site-packages tree")
    return sites[0]


def wheel_script(archive, name, distribution, digest, encoding, size, runtime):
    data=archive.read(name)
    member_hash=hashlib.sha256(data)
    check=base64.urlsafe_b64encode(member_hash.digest()).decode().rstrip("=")
    info=archive.getinfo(name)
    permissions=info.external_attr>>16
    if (archive.namelist().count(name)!=1 or stat.S_IFMT(permissions) not in (0,stat.S_IFREG)
            or encoding!="sha256="+check or len(data)!=int(size)):
        raise Invalid("Locked wheel script bytes or type differ from the wheel RECORD")
    transform="identity"
    if data.startswith(b"#!python"):
        first,newline,rest=data.partition(b"\n")
        if first.rstrip(b"\r") not in (b"#!python",b"#!pythonw") or not newline:
            raise Invalid("Unsupported wheel Python script shebang")
        data=b"#!"+os.fsencode(runtime/"venv/bin/python")+b"\n"+rest
        transform="pip-python-shebang"
    return {"distribution":distribution,"wheel_sha256":digest,"member":name,"member_sha256":member_hash.hexdigest(),
            "scheme":"scripts","transform":transform,
            "source_sha256":hashlib.sha256(data).hexdigest(),"source_bytes":len(data),
            "mode":"0711" if permissions&0o111 else "0600"}


def validate_wheels(runtime, requirements):
    installed=real_directory(site_directory(runtime))
    wheels=real_directory(runtime/"wheels")
    approved=locked_wheels(requirements)
    matched={}
    scripts={}
    for wheel in sorted(wheels.glob("*.whl")):
        fingerprint=sha(wheel)
        if fingerprint not in approved:
            raise Invalid("Runtime wheel is outside the hashed dependency locks")
        with zipfile.ZipFile(wheel) as archive:
            records=[name for name in archive.namelist() if name.endswith(".dist-info/RECORD")]
            if len(records)!=1:
                raise Invalid("Runtime wheel has no unique wheel RECORD")
            record=records[0]
            distribution=record.split("/")[0]
            if distribution in matched:
                raise Invalid("Runtime wheel appears more than once")
            matched[distribution]={"filename":wheel.name,"sha256":fingerprint}
            for name,encoding,size in csv.reader(io.StringIO(archive.read(record).decode())):
                path_key(name)
                if name==record:
                    continue
                scheme_prefix=distribution.removesuffix(".dist-info")+".data/"
                if name.startswith(scheme_prefix):
                    relative=name.removeprefix(scheme_prefix)
                    zone,_,content=relative.partition("/")
                    if zone in {"purelib","platlib"}:
                        target=installed/content
                    elif zone=="scripts" and content.endswith(".py"):
                        if "/" in content or content.casefold() in scripts:
                            raise Invalid("Wheel Python script has a conflicting or unsupported install path")
                        script=wheel_script(archive,name,distribution,fingerprint,encoding,size,runtime)
                        scripts[content.casefold()]=(content,script)
                        continue
                    elif zone in {"data","scripts","headers"}:
                        # Other installed resources retain their existing inventory policy.
                        continue
                    else:
                        raise Invalid("Unsupported wheel installation data scheme")
                else:
                    target=installed/name
                if (not encoding.startswith("sha256=") or spec_digest(target)!=encoding.removeprefix("sha256=")
                        or target.stat().st_size!=int(size)):
                    raise Invalid("Installed wheel module differs from fixed upstream RECORD: "+name)
    installed_dist={p.name for p in installed.glob("*.dist-info")}
    if not matched or installed_dist - set(matched) - {name for name in installed_dist if name.startswith("pip-")}:
        raise Invalid("Installed distribution has no matching locked wheel")
    if set(matched) - installed_dist:
        raise Invalid("Locked runtime wheel was not installed")
    return matched,dict(scripts.values())


def spec_digest(path):
    return base64.urlsafe_b64encode(bytes.fromhex(sha(path))).decode().rstrip("=")


def installer_identity(runtime,site):
    wheels=list((runtime/"python/lib/python3.12/ensurepip/_bundled").glob("pip-*.whl"))
    if len(wheels)!=1:
        raise Invalid("Pinned Python does not provide a unique bundled installer")
    wheel=wheels[0]
    with zipfile.ZipFile(wheel) as archive:
        digest=hashlib.sha256(archive.read(PIP_WHEEL_INSTALLER)).hexdigest()
    if sha(site/PIP_WHEEL_INSTALLER)!=digest:
        raise Invalid("Installed pip wheel transformer differs from the pinned bundled installer")
    return {"bundled_wheel":wheel.name,"wheel_sha256":sha(wheel),"script_installer_sha256":digest}


def generated_entrypoints(runtime,site,bin_dir,scripts):
    cache=bin_dir/"__pycache__"
    real_directory(cache)
    if stat.S_IMODE(cache.lstat().st_mode)!=0o700:
        raise Invalid("Unexpected permissions on runtime entry-point cache directory")
    expected={f"{Path(source).stem}.{ENTRY_CACHE_TAG}.pyc":source for source in scripts}
    if not expected or {path.name for path in cache.iterdir()}!=set(expected):
        raise Invalid("Unexpected file, directory or missing generated runtime entry-point cache")
    result={"__pycache__":{"type":"directory","mode":"0700"}}
    installer=installer_identity(runtime,site)
    interpreter=runtime/"python/bin/python3.12"
    for name,source in sorted(expected.items()):
        source_file=bin_dir/source
        generated=cache/name
        source_info=regular(source_file)
        cache_info=regular(generated)
        claim=scripts[source]
        raw=source_file.read_bytes()
        if (format(stat.S_IMODE(source_info.st_mode),"04o")!=claim["mode"]
                or len(raw)!=claim["source_bytes"] or hashlib.sha256(raw).hexdigest()!=claim["source_sha256"]):
            raise Invalid("Installed wheel script does not match its approved source and mode: "+source)
        if stat.S_IMODE(cache_info.st_mode)!=0o600:
            raise Invalid("Unexpected generated runtime entry-point cache mode: "+name)
        # pip casts compileall's input from the installed RECORD path, preserving
        # the relative steps as part of co_filename even on a canonical root.
        record_source=os.path.relpath(source_file,site)
        record_cache=os.path.relpath(generated,site)
        record_file=site/claim["distribution"]/"RECORD"
        real_directory(record_file.parent)
        regular(record_file)
        with record_file.open(newline="",encoding="utf-8") as stream:
            rows=[row for row in csv.reader(stream) if row and row[0] in (record_source,record_cache)]
        installed_digest=base64.urlsafe_b64encode(bytes.fromhex(claim["source_sha256"])).decode().rstrip("=")
        if sorted(rows)!=sorted([[record_source,"sha256="+installed_digest,str(len(raw))],[record_cache,"",""]]):
            raise Invalid("Installed RECORD does not agree with the approved script/cache mapping")
        compiled=subprocess.run([str(interpreter),"-I","-S","-B","-c",COMPILE_ENTRY,str(site/record_source),
                                 str(source_info.st_mtime_ns//10**9)],input=raw,capture_output=True,
                                check=True,timeout=15,env={}).stdout
        if cache_info.st_size!=len(compiled) or generated.read_bytes()!=compiled:
            raise Invalid("Generated entry-point bytecode does not match its approved compiler, header and body: "+name)
        result[source]={"type":"file","mode":claim["mode"],"bytes":len(raw),
                        "sha256":claim["source_sha256"],"wheel_source":claim}
        result[f"__pycache__/{name}"]={"type":"file","mode":"0600","bytes":len(compiled),
                                      "sha256":hashlib.sha256(compiled).hexdigest(),"source":source,
                                      "record_path":record_cache,"invalidation":"timestamp","optimization":0,
                                      "compiler":{"path":"python/bin/python3.12","sha256":sha(interpreter.resolve()),
                                                  "cache_tag":ENTRY_CACHE_TAG},"installer":installer}
    return result


def installation(runtime,scripts,*,python_installation=None):
    site=site_directory(runtime)
    real_directory(site)
    bin_dir=real_directory(runtime/"venv/bin")
    paths={}
    regular_names=set()
    for path in sorted(bin_dir.iterdir()):
        if path.name.casefold() in regular_names:
            raise Invalid("Case-colliding runtime entry-point paths")
        regular_names.add(path.name.casefold())
        mode=path.lstat().st_mode
        if path.name=="__pycache__":
            paths.update(generated_entrypoints(runtime,site,bin_dir,scripts))
        elif stat.S_ISDIR(mode):
            raise Invalid("Unexpected runtime entry-point directory")
        elif path.suffix==".pyc":
            raise Invalid("Unexpected runtime entry-point bytecode outside its approved cache")
        elif stat.S_ISLNK(mode):
            target=path.resolve(strict=True)
            if not target.is_relative_to(runtime):
                raise Invalid("Runtime interpreter links outside its locked root")
            paths[path.name]={"link":os.readlink(path),"sha256":sha(target)}
        elif path.name in scripts:
            # The complete script/cache pair comes from generated_entrypoints.
            continue
        else:
            paths[path.name]={"sha256":sha(path)}
    if scripts and "__pycache__" not in paths:
        raise Invalid("Approved runtime entry-point scripts lack their generated cache")
    # Compiled module caches are part of this inventory too. Normal workflows use -B.
    return {"site":inventory(site),"bin":paths,"python_installation":(
        python_tree(runtime/"python") if python_installation is None else python_installation)}


def python_tree(root):
    rows={}
    for path in sorted(root.rglob("*")):
        rel=path.relative_to(root).as_posix()
        if path.is_symlink():
            target=path.resolve(strict=True)
            if not target.is_relative_to(root):
                raise Invalid("Pinned Python installation has an external file link")
            rows[rel]={"link":os.readlink(path)}
        elif path.is_file():
            rows[rel]={"sha256":sha(path)}
        elif not path.is_dir():
            raise Invalid("Pinned Python installation has a special file")
    return rows


def validate_python_source(runtime,archive,expected):
    """Tie the actual stand-alone installation to the pinned distribution, including links."""
    import tarfile

    if sha(archive)!=expected:
        raise Invalid("Standalone Python archive differs from the upstream lock")
    rows={}
    deferred={}
    with tarfile.open(archive,"r:*") as bundle:
        for item in bundle:
            name=Path(item.name)
            if name.is_absolute() or ".." in name.parts or not name.parts or name.parts[0]!="python":
                raise Invalid("Unexpected path in the standalone Python distribution")
            if item.isdir():
                continue
            relative=name.relative_to("python").as_posix()
            if relative in rows or relative in deferred:
                raise Invalid("Duplicate Python distribution member")
            if item.issym():
                rows[relative]={"link":item.linkname}
            elif item.isfile():
                with bundle.extractfile(item) as stream:
                    rows[relative]={"sha256":hashlib.file_digest(stream,"sha256").hexdigest()}
            elif item.islnk():
                link=Path(item.linkname)
                if not link.parts or link.parts[0]!="python" or ".." in link.parts:
                    raise Invalid("Unbound Python distribution hard link")
                deferred[relative]=link.relative_to("python").as_posix()
            else:
                raise Invalid("Unknown Python distribution member")
    for key,link in deferred.items():
        if link not in rows or "sha256" not in rows[link]:
            raise Invalid("Python distribution hard link lacked original bytes")
        rows[key]=rows[link]
    if rows!=python_tree(runtime/"python"):
        raise Invalid("Actual interpreter/standard library does not match the approved distribution")
    return identity(rows)


def freeze(runtime, requirements, *, python_archive, python_sha256):
    python_source=validate_python_source(runtime,python_archive,python_sha256)
    items,scripts=validate_wheels(runtime,requirements)
    tree=installation(runtime,scripts)
    if identity(tree["python_installation"])!=python_source:
        raise Invalid("Pinned interpreter installation changed during freeze")
    result={"wheel_sources":items,"install_tree":tree,"install_sha256":identity(tree),
            "python_source":{"archive_sha256":python_sha256,"files_sha256":python_source}}
    write(runtime/"installed-files.json",result)
    return sha(runtime/"installed-files.json")


def verify_installed_runtime(runtime,requirements,manifest):
    # Check the compiler and stdlib before invoking the bytecode verifier.
    observed_python=python_tree(runtime/"python")
    if observed_python!=manifest["install_tree"]["python_installation"]:
        raise Invalid("Pinned interpreter installation changed since bootstrap")
    items,scripts=validate_wheels(runtime,requirements)
    if items!=manifest["wheel_sources"]:
        raise Invalid("Installed runtime wheel set differs from bootstrap")
    observed=installation(runtime,scripts,python_installation=observed_python)
    if observed!=manifest["install_tree"] or identity(observed)!=manifest["install_sha256"]:
        raise Invalid("Actual installed runtime changed since bootstrap")
    return observed


def approved_index(runtime, *, observed=None):
    from .images import ROOT
    from .release import release_inventory

    tree=observed or read(runtime/"installed-files.json")["install_tree"]
    site=site_directory(runtime).relative_to(runtime).as_posix()
    files={f"{site}/{name}":row["sha256"] for name,row in tree["site"].items()
           if row["type"]=="file"}
    files.update({f"python/{name}":row["sha256"] for name,row in tree["python_installation"].items()
                  if "sha256" in row})
    files.update({f"venv/bin/{name}":row["sha256"] for name,row in tree["bin"].items()
                  if "sha256" in row and "link" not in row})
    index={"runtime":files,"project":release_inventory()}
    derived={f"venv/bin/{name}":row for name,row in tree["bin"].items()
             if name=="__pycache__" or name.startswith("__pycache__/") or "wheel_source" in row}
    if derived:
        index["entrypoint_cache"]=derived
    return index


def interpreter_context(runtime, *, check_harbor=True):
    """Identify the virtual environment even when its Python is a base-binary link."""
    from importlib.util import find_spec
    from .images import ROOT

    runtime=runtime.resolve()
    prefix=runtime/"venv"
    entry=Path(sys.executable)
    site=site_directory(runtime)
    search=[Path(value).resolve() for value in sys.path if value]
    base=runtime/"python"
    if (not sys.flags.isolated or not sys.dont_write_bytecode or not entry.is_absolute()
            or entry.parent.resolve()!=prefix/"bin" or Path(sys.prefix).resolve()!=prefix
            or Path(sys.base_prefix).resolve()!=base or entry.resolve()!=(prefix/"bin/python").resolve()
            or search.count(ROOT)!=1 or search.count(site)!=1 or any(not value for value in sys.path)
            or any(path not in (ROOT,site) and not path.is_relative_to(base/"lib") for path in search)):
        raise Blocked("Use the selected runtime's bootstrapped virtual environment for the Harbor controller")
    if check_harbor:
        spec=find_spec("harbor")
        if spec is None or not spec.origin or not Path(spec.origin).resolve().is_relative_to(site/"harbor"):
            raise Blocked("Harbor is missing from the selected runtime's verified site-packages")
    return {"entry":str(prefix/"bin"/entry.name),"prefix":str(prefix),"base_prefix":str(base),
            "site":str(site),"search":[str(path) for path in search]}


def current_binding(runtime, engine):
    from .images import ROOT, local_docker_env
    from .runtime import component_codex, component_python

    root=runtime.resolve()
    controller=interpreter_context(root)
    boot=read(root/"bootstrap.json")
    record=root/"installed-files.json"
    if boot.get("installed_files_sha256")!=sha(record):
        raise Blocked("Runtime installation is not bound to bootstrap, install the fixed dependencies")
    manifest=read(record)
    locks=[ROOT/"locks"/name for name in boot["lock_sha256"]]
    distribution=read(ROOT/"locks/upstream.json")["python"][boot["profile"]]["sha256"]
    if (manifest["python_source"]["archive_sha256"]!=distribution or
            manifest["python_source"]["files_sha256"]!=identity(manifest["install_tree"]["python_installation"])
            or sha(root/"downloads"/distribution)!=distribution):
        raise Invalid("Actual bootstrap did not bind the approved interpreter distribution")
    observed=verify_installed_runtime(root,locks,manifest)
    env=local_docker_env()
    selected=shutil.which("docker",path=env.get("PATH"))
    if not selected:
        raise Blocked("Docker CLI selection is missing")
    from . import harbor_ingest, native_build, harbor_observer
    from .official import source_identity

    code={module.__name__:{"path":Path(module.__file__).relative_to(ROOT).as_posix(),"sha256":sha(Path(module.__file__))}
          for module in (harbor_ingest,native_build,harbor_observer)}
    # Resolve actual Harbor and agent import targets on the same isolated interpreter.
    check = ("import importlib,json; names=['harbor','harbor.agents.oracle','harbor.agents.nop',"
             "'harbor.environments.docker.docker','harbor.trial.trial']; "
             "print(json.dumps({name:importlib.import_module(name).__file__ for name in names}))")
    origins=parse(subprocess.check_output([str(component_python(root)),"-I","-B","-c",check],timeout=20))
    for name,path in origins.items():
        file=Path(path).resolve(strict=True)
        relative=file.relative_to(site_directory(root)).as_posix()
        if observed["site"][relative]["sha256"]!=sha(file):
            raise Invalid("Actual Harbor import path differs from verified installed module")
        code[name]={"path":relative,"sha256":sha(file)}
    from .native_loader import DarwinImages
    compose=compose_identity(selected,env)
    interpreter=executable(component_python(root))
    harbor=executable(root/"venv/bin/harbor")
    codex=executable(component_codex(root))
    owner=executable(sys.executable)
    if owner!=interpreter:
        raise Blocked("Native subprocess controller must use the verified runtime interpreter")
    image_api=DarwinImages()
    from .recovery import propose
    recovery=propose(engine,owner,compose["docker"],env,image_api)
    index=approved_index(root,observed=observed)
    system={candidate:system_program(candidate) for candidate in SYSTEM_PROGRAMS}
    for name in ("harbor","harbor.trial.trial"):
        code[name]["required"]=True
    return {"runtime_root":str(root),"project_root":str(ROOT),"bootstrap_sha256":sha(root/"bootstrap.json"),
            "installation_sha256":sha(record),"project_source":source_identity(),"engine":engine,
            "controller":controller,"recovery":recovery,
            "python":interpreter,"harbor":harbor,"codex":codex,"compose":compose,"modules":code,
            "owner_program":owner,"programs":{"python":interpreter,"docker":compose["docker"],"compose":compose["plugin"]},
            "system_programs":system,"native_cache":{"uuid":image_api.cache},
            "file_index_sha256":identity(index),
            **({"entrypoint_cache_sha256":identity(index["entrypoint_cache"])} if "entrypoint_cache" in index else {}),
            "agent_selectors":["oracle","nop","portable.harbor_ingest:SubmissionIngest"]}


def harbor_launch(executable, args, report, *, interpreter=None, project=None):
    from .images import ROOT
    code=("import sys; sys.path.insert(0,sys.argv.pop(1)); "
          "from portable.runtime_binding import run_harbor; run_harbor()")
    return [str(interpreter or executable.with_name("python")),"-I","-B","-c",code,str(project or ROOT),
            str(executable),str(report),*args]


def loaded_files(runtime,project):
    import sys

    paths={}
    for module in list(sys.modules.values()):
        name=getattr(module,"__name__",None)
        file=getattr(module,"__file__",None)
        if not name or not file or str(file).startswith("<"):
            continue
        path=Path(file).resolve(strict=True)
        if path.is_relative_to(runtime):
            scope="runtime"
        elif path.is_relative_to(project):
            scope="source"
        else:
            raise Invalid("Harbor Python loaded a module outside verified roots: "+name)
        paths[name]={"scope":scope,"path":str(path),"sha256":sha(path)}
    return paths


def run_harbor():
    import runpy
    import sys
    from .evidence_origin import CONTROLLER
    from .images import ROOT
    from .native_loader import DarwinImages,check_search,fingerprint
    from .process_capture import instrument
    from .stage_ledger import process_identity

    program,report,*args=sys.argv[1:]
    selected=Path(program).resolve(strict=True)
    out=Path(report)
    runtime=selected.parent.parent.parent
    check_search(os.environ)
    binding=read(out.parent/"execution-binding.json")
    shim=binding["shim"]
    expected=binding["approval"]
    context=interpreter_context(runtime)
    if context!={**expected["controller"],"entry":str(runtime/"venv/bin/python")}:
        raise Blocked("Actual Harbor virtual environment differs from the approved runtime")
    natives=DarwinImages(track=True)
    if natives.cache!=expected["native_cache"]["uuid"]:
        raise Blocked("Native cache changed between preparation and launch")
    from .execution_graph import approved_bytes,image_allowed
    approved=approved_bytes(expected,read(out.parent/"approved-files.json"))
    system=expected["system_programs"]
    def inspect_load(event,args):
        if event=="ctypes.dlopen" and args[0] is not None:
            image=fingerprint(os.fsdecode(args[0]),(runtime,),natives,system_programs=system)
            cache={"uuid":natives.cache,"members":[image["path"]]} if image["kind"]=="darwin_shared_cache" else expected["native_cache"]
            image_allowed(image,approved,cache,system_programs=system)
    sys.addaudithook(inspect_load)
    actual=process_identity(os.getpid())
    sys.argv=[str(selected),*args]
    claim=list(sys.argv)
    primary=None
    children=[]
    try:
        with instrument(out.parent/"processes","harbor",approval=expected,outer_program=shim) as children:
            runpy.run_path(str(selected),run_name="__main__")
    except BaseException as error:
        primary=error
        raise
    finally:
        try:
            write(out,{"python":executable(sys.executable),"harbor":executable(selected),"execution_origin":CONTROLLER,
                       "argv":claim,"process":actual,"controller":context,
                       "process_startup_argv":sys.orig_argv,
                       "modules":loaded_files(runtime,ROOT),"children":children,
                       "native_cache_uuid":natives.cache,
                       "native_images":[fingerprint(name,(runtime,),natives,system_programs=system)
                                        for name in natives.snapshot()]})
        except (OSError,ValueError,RuntimeError) as error:
            if primary is None or isinstance(primary,SystemExit) and primary.code in (None,0):
                raise
            primary.add_note(f"Harbor dependency observation separately failed: {error}")
