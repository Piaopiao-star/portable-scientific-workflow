"""Bind installed runtime files and executable selections without pinning the OS."""
import base64
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

from .integrity import Blocked, Invalid, identity, inventory, parse, path_key, read, sha, write


def executable(path):
    resolved = Path(path).resolve(strict=True)
    if not os.access(resolved, os.X_OK):
        raise Invalid("Resolved runtime program is not executable")
    return {"path":str(resolved), "sha256":sha(resolved)}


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


def validate_wheels(wheels, installed, requirements):
    approved=locked_wheels(requirements)
    matched={}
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
                if ".data/" in name:
                    base,relative=name.split(".data/",1)
                    zone,_,content=relative.partition("/")
                    if zone in {"purelib","platlib"}:
                        target=installed/content
                    elif zone in {"data","scripts","headers"}:
                        # pip uses scheme-specific paths and regenerates shebangs. They are
                        # independently frozen in the complete installation/entry-point tree.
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
    return matched


def spec_digest(path):
    return base64.urlsafe_b64encode(bytes.fromhex(sha(path))).decode().rstrip("=")


def installation(runtime):
    site=site_directory(runtime)
    paths={}
    for path in sorted((runtime/"venv/bin").iterdir()):
        if path.is_dir():
            raise Invalid("Unexpected runtime entry-point directory")
        if path.is_symlink():
            target=path.resolve(strict=True)
            if not target.is_relative_to(runtime):
                raise Invalid("Runtime interpreter links outside its locked root")
            paths[path.name]={"link":os.readlink(path),"sha256":sha(target)}
        else:
            paths[path.name]={"sha256":sha(path)}
    # Compiled module caches are part of this inventory too. Normal workflows use -B.
    return {"site":inventory(site),"bin":paths,"python_installation":python_tree(runtime/"python")}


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
    site=site_directory(runtime)
    items=validate_wheels(runtime/"wheels",site,requirements)
    tree=installation(runtime)
    python_source=validate_python_source(runtime,python_archive,python_sha256)
    result={"wheel_sources":items,"install_tree":tree,"install_sha256":identity(tree),
            "python_source":{"archive_sha256":python_sha256,"files_sha256":python_source}}
    write(runtime/"installed-files.json",result)
    return sha(runtime/"installed-files.json")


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
                  if "link" not in row})
    return {"runtime":files,"project":release_inventory()}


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
    if validate_wheels(root/"wheels",site_directory(root),locks)!=manifest["wheel_sources"]:
        raise Invalid("Installed runtime wheel set differs from bootstrap")
    observed=installation(root)
    if observed!=manifest["install_tree"] or identity(observed)!=manifest["install_sha256"]:
        raise Invalid("Actual installed runtime changed since bootstrap")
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
    system={}
    for candidate in ("/bin/bash","/bin/sh","/usr/bin/git","/usr/bin/uname"):
        if Path(candidate).is_file():
            item=executable(candidate)
            system[item["path"]]=item
    for name in ("harbor","harbor.trial.trial"):
        code[name]["required"]=True
    return {"runtime_root":str(root),"project_root":str(ROOT),"bootstrap_sha256":sha(root/"bootstrap.json"),
            "installation_sha256":sha(record),"project_source":source_identity(),"engine":engine,
            "controller":controller,"recovery":recovery,
            "python":interpreter,"harbor":harbor,"codex":codex,"compose":compose,"modules":code,
            "owner_program":owner,"programs":{"python":interpreter,"docker":compose["docker"],"compose":compose["plugin"]},
            "system_programs":system,"native_cache":{"uuid":image_api.cache},
            "file_index_sha256":identity(approved_index(root,observed=observed)),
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
    def inspect_load(event,args):
        if event=="ctypes.dlopen" and args[0] is not None:
            image=fingerprint(os.fsdecode(args[0]),(runtime,),natives)
            cache={"uuid":natives.cache,"members":[image["path"]]} if image["kind"]=="darwin_shared_cache" else expected["native_cache"]
            image_allowed(image,approved,cache)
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
                       "native_images":[fingerprint(name,(runtime,),natives) for name in natives.snapshot()]})
        except (OSError,ValueError,RuntimeError) as error:
            if primary is None or isinstance(primary,SystemExit) and primary.code in (None,0):
                raise
            primary.add_note(f"Harbor dependency observation separately failed: {error}")
