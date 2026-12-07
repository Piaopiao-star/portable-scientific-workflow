"""Rebuild the native Harbor execution graph from approved bytes and raw witnesses."""
from pathlib import Path
import re

from .integrity import HASH, Blocked, Invalid, identity, path_key
from .native_loader import TRACE

PROGRAM_ROLES = ("python", "docker", "compose")
START = {"linux_ticks":1, "darwin_timeval":2}
REQUIRED_FIELDS = {"pid","ppid","pgid","session","start"}


def instance_valid(row):
    if not isinstance(row,dict) or set(row)!=REQUIRED_FIELDS:
        return False
    start=row["start"]
    return (all(type(row[key]) is int and row[key]>0 for key in ("pid","ppid","pgid","session"))
            and isinstance(start,list) and len(start)>=2 and start[0] in START
            and len(start)==START[start[0]]+1 and all(type(x) is int and x>=0 for x in start[1:]))


def approved_path(path):
    p=Path(path)
    if not p.is_absolute() or p.as_posix()!=path or ".." in p.parts:
        raise Invalid("Invalid approved executable or module path")
    return p


def approved_bytes(expected,approved):
    from .runtime_binding import validate_system_program

    if identity(approved)!=expected["file_index_sha256"]:
        raise Invalid("Approved execution source-file manifest changed")
    generated=approved.get("entrypoint_cache")
    if generated is not None or "entrypoint_cache_sha256" in expected:
        bin_cache="venv/bin/__pycache__"
        if (not generated or identity(generated)!=expected.get("entrypoint_cache_sha256")
                or generated.get(bin_cache)!={"type":"directory","mode":"0700"}):
            raise Invalid("Approved generated entry-point inventory changed")
        sources={key for key,row in generated.items() if "wheel_source" in row}
        caches={key for key,row in generated.items() if "source" in row}
        if (set(generated)!=sources|caches|{bin_cache} or len(caches)!=len(sources)
                or not all(key.startswith(bin_cache+"/") and len(Path(key).parts)==4 for key in caches)
                or not all(key.startswith("venv/bin/") and len(Path(key).parts)==3 for key in sources)
                or {f"venv/bin/{generated[key]['source']}" for key in caches}!=sources
                or any(generated[key]["sha256"]!=approved["runtime"].get(key) for key in sources|caches)):
            raise Invalid("Approved generated entry points do not map to the indexed installed files")
    if identity(approved["project"])!=expected["project_source"]["source_tree_sha256"]:
        raise Invalid("Approved project tree does not match the sealed source")
    root=approved_path(expected["project_root"])
    runtime=approved_path(expected["runtime_root"])
    files={}
    for name,row in approved["project"].items():
        files[str(root/path_key(name))]=row["sha256"]
    for name,digest in approved["runtime"].items():
        path=str(runtime/path_key(name))
        if not HASH.fullmatch(digest) or path in files:
            raise Invalid("Invalid installed file identity")
        files[path]=digest
    for path, binary in expected["system_programs"].items():
        validate_system_program(path, binary)
    for binary in (*expected["programs"].values(),*expected["system_programs"].values()):
        path=str(approved_path(binary["path"]))
        if not HASH.fullmatch(binary["sha256"]) or (path in files and files[path]!=binary["sha256"]):
            raise Invalid("Executable digest disagrees with its approved file identity")
        files[path]=binary["sha256"]
    return files


def image_allowed(row,files,cache,*,system_programs=None):
    if row["kind"]=="file":
        path=str(approved_path(row["resolved"]))
        approved_path(row["path"])
        if files.get(path)!=row["sha256"]:
            raise Invalid("Observed native image does not match approved bytes")
        system=(system_programs or {}).get(path)
        if (row.get("system_program")!=system or
                system is not None and (row["path"]!=path or row["sha256"]!=system["sha256"])):
            raise Invalid("Native image disagrees with the exact approved system executable")
    elif row["kind"]=="darwin_shared_cache":
        approved_path(row["path"])
        if row["cache_uuid"]!=cache["uuid"] or row["path"] not in cache["members"]:
            raise Invalid("Observed native cache image has no approved membership evidence")
    else:
        raise Invalid("Unsupported native image provenance")


def raw_images(raw):
    result={}
    for line in raw.splitlines():
        match=TRACE.fullmatch(line)
        if match:
            pid,uuid,path=match.groups()
            prior=result.setdefault(pid,{}).setdefault(path,uuid)
            if uuid!=prior:
                raise Invalid("Raw loader reports conflicting image UUIDs")
        elif line.lstrip().startswith("dyld["):
            raise Invalid("Unrecognized raw Darwin loader event")
    return result


def validate_graph(expected,approved,owned,loaded,native,raw,*,command,attempt_dir,shim,proof_origin):
    from .evidence_origin import require_origin
    from .runtime_binding import harbor_launch, system_program_argv
    from .stage_ledger import warden_launch

    require_origin(proof_origin,owned,loaded,native)
    files=approved_bytes(expected,approved)
    system=expected["system_programs"]
    attempt_dir=approved_path(str(attempt_dir))
    launcher_entry=approved_path(expected["runtime_root"])/"venv/bin/python"
    interpreter_context={**expected["controller"],"entry":str(launcher_entry)}
    startup=harbor_launch(Path(expected["harbor"]["path"]),command[1:],attempt_dir/"runtime-loaded.json",
                         interpreter=launcher_entry,project=approved_path(expected["project_root"]))
    warden=warden_launch(expected["owner_program"]["path"],attempt_dir/".owner-launch",startup)
    if (native["attempt_dir"]!=str(attempt_dir) or command[0]!=expected["harbor"]["path"]
            or owned["argv"]!=startup or owned["launcher_argv"]!=warden or loaded["process_startup_argv"]!=startup
            or loaded["controller"]!=interpreter_context):
        raise Invalid("Native attempt startup, owner wrapper or controller search context differs")
    if (loaded["python"]!=expected["python"] or loaded["harbor"]!=expected["harbor"]
            or loaded["argv"]!=command or not loaded["modules"]):
        raise Invalid("Actual Harbor interpreter, entry point or argv differs")
    for name,row in loaded["modules"].items():
        path=str(approved_path(row["path"]))
        expected_scope="runtime" if Path(path).is_relative_to(expected["runtime_root"]) else "source"
        if not name or row["scope"]!=expected_scope or files.get(path)!=row["sha256"]:
            raise Invalid("Loaded Python module differs from approved bytes: "+str(name))
    for name,entry in expected["modules"].items():
        if entry.get("required") and loaded["modules"].get(name,{}).get("sha256")!=entry["sha256"]:
            raise Invalid("Missing or wrong required module: "+name)
    cache={**expected["native_cache"],"members":native["cache_members"]}
    if (cache["uuid"]!=loaded["native_cache_uuid"] or native["cache_uuid"]!=cache["uuid"]
            or native["cache_members"]!=sorted({row["path"] for entries in native["pid_images"].values()
                 for row in entries.values() if row["kind"]=="darwin_shared_cache"})):
        raise Invalid("Native loader cache identity differs from its approved source")
    owner=owned["owner"]
    primary=loaded["process"]
    if (not instance_valid(owner) or not instance_valid(primary) or owner["pid"]!=owner["pgid"]
            or owner["session"]!=owner["pid"] or primary["ppid"]!=owner["pid"]
            or (primary["pgid"],primary["session"])!=(owner["pgid"],owner["session"])
            or owned["worker"]!=primary or primary["start"][0]!=owner["start"][0] or primary["start"][1:]<owner["start"][1:]):
        raise Invalid("Harbor interpreter is not the owned process instance")
    if owned["owner_observed"]!={**{key:owner[key] for key in ("pid","pgid","session")},"argv":warden}:
        raise Invalid("The running owner did not observe the approved startup")
    nodes={str(owner["pid"]):{"instance":owner,"role":"owner","program":expected["owner_program"],
                             "argv":owned["launcher_argv"]},
           str(primary["pid"]):{"instance":primary,"role":"python","program":expected["python"],"argv":owned["argv"],
                                "resolved_argv0":expected["python"]["path"]}}
    if shim["path"]!=str(attempt_dir/"native-docker-bin/docker") or not HASH.fullmatch(shim["sha256"]):
        raise Invalid("The attempt-local Docker shim was not approved before launch")
    raw_parents=native["process_parents"]
    if raw_parents.get(str(primary["pid"]))!=primary:
        raise Invalid("Standalone Harbor launcher has no matching raw parent record")
    for child in native["processes"]:
        pid=str(child["instance"]["pid"])
        if pid in nodes or not instance_valid(child["instance"]):
            raise Invalid("Duplicate or invalid native child process instance")
        nodes[pid]=child
    by_observer={}
    for pid,item in nodes.items():
        if item["role"]=="owner":
            continue
        role=item["role"]
        instance=item["instance"]
        parent=nodes.get(str(instance["ppid"]))
        child_program=item["program"]
        if (parent is None or not item["argv"]
                or (instance["pgid"],instance["session"])!=(owner["pgid"],owner["session"])
                or instance["start"][0]!=owner["start"][0]
                or instance["start"][1:]<parent["instance"]["start"][1:] or instance==parent["instance"]):
            raise Invalid("Native child has no matching parent launch witness")
        possible={"python":{"owner"},"shim":{"python"},"docker":{"shim"},"compose":{"docker"},"system":{"python"}}
        if role not in possible or parent["role"] not in possible[role]:
            raise Invalid("Unexpected native process ancestry")
        expected_program=shim if role=="shim" else expected["programs"].get(role) if role!="system" else (
            system.get(child_program["path"]))
        entry_matches=(item["argv"][0]==str(launcher_entry) if role=="python" else
                       child_program["path"] in {item["argv"][0],item.get("resolved_argv0"),item.get("requested_argv0")})
        if role=="system":
            entry_matches=system_program_argv(child_program["path"],item["argv"][0],item.get("resolved_argv0"))
        if child_program!=expected_program or not entry_matches:
            raise Invalid("Native child executable does not match its actual argv and approved identity")
        if str(instance["ppid"]) in raw_parents and raw_parents[str(instance["ppid"])]!=parent["instance"]:
            raise Invalid("Raw subprocess record used a different parent launch instance")
        if role in {"shim","system"}:
            by_observer[pid]=item
        if role=="docker" and item["argv"][1:2]==["compose"]:
            matching=[x for x in nodes.values() if x["instance"]["ppid"]==instance["pid"] and x["role"]=="compose"]
            if len(matching)!=1 or matching[0].get("invocation")!=item.get("invocation"):
                raise Invalid("Compose plugin is not the observed child of this Docker invocation")
    shims={pid:item for pid,item in nodes.items() if item["role"]=="shim"}
    execs=native["shim_execs"]
    if set(shims)!=set(execs):
        raise Invalid("Missing shell-to-Python shim exec transition")
    for pid,item in shims.items():
        exec_node=execs[pid]
        if (exec_node["instance"]!=item["instance"] or exec_node["image"]!=expected["owner_program"]
                or exec_node["script"]!=shim or exec_node["docker_argv"]!=[expected["programs"]["docker"]["path"],*item["argv"][1:]]):
            raise Invalid("Shell-to-Python Docker exec changed identity or argv")
        direct=[child for child in nodes.values() if child["instance"]["ppid"]==item["instance"]["pid"]
                and child["role"]=="docker"]
        if not any(child["argv"]==exec_node["docker_argv"] for child in direct):
            raise Invalid("Docker shim did not launch its recorded argv")
    consumed={str(row["instance"]["pid"]):row for row in loaded["children"]}
    if not consumed or by_observer!=consumed or len(consumed)!=len(loaded["children"]):
        raise Invalid("Harbor child launcher records disagree with native process provenance")
    if not any(row["role"]=="docker" for row in nodes.values()) or not any(row["role"]=="compose" for row in nodes.values()):
        raise Invalid("No actual native Docker/Compose process graph")
    traces=raw_images(raw)
    graph=native["pid_images"]
    if set(traces)!=set(graph) or set(graph)-set(nodes):
        raise Invalid("Raw loader evidence contains unbound or missing process identities")
    for pid,item in nodes.items():
        role=item["role"]
        images=graph.get(pid,{})
        if role in (*PROGRAM_ROLES,"owner","shim"):
            required=item["program"]["path"]
            if role=="shim":
                required=expected["owner_program"]["path"]
            if required not in {row.get("resolved", row["path"]) for row in images.values()}:
                raise Invalid("Missing per-process loader evidence for "+role)
        observed={name:row["loader_image_uuid"] for name,row in images.items()}
        if observed!=traces.get(pid,{}) or any(name!=row["path"] for name,row in images.items()):
            raise Invalid("Parsed graph does not reproduce the raw loader trace")
        for row in images.values():
            image_allowed(row,files,cache,system_programs=system)
    if not loaded["native_images"]:
        raise Invalid("No actual Python native image observations")
    for row in loaded["native_images"]:
        image_allowed(row,files,cache,system_programs=system)
        matching=graph[str(primary["pid"])].get(row["path"])
        if matching is None or {k:v for k,v in matching.items() if k!="loader_image_uuid"}!=row:
            raise Invalid("In-process Python native observations differ from raw loader events")


def process_records(directory,origin,scope):
    from .evidence_origin import require_origin
    from .integrity import read, sha
    from .stage_ledger import elapsed

    events={}
    rows=[]
    parents={}
    for path in sorted(directory.glob("*.json")):
        record=read(path)
        require_origin(origin,record)
        if record["scope_sha256"]!=scope or type(record.get("exit")) is not int:
            raise Invalid("Native child record is incomplete or belongs to another attempt")
        elapsed(record["start"],record["end"])
        child=record["child"]
        parent=record["parent"]
        if child["instance"]["ppid"]!=parent["pid"]:
            raise Invalid("Raw launcher event does not bind the child to its parent")
        if parents.setdefault(str(parent["pid"]),parent)!=parent:
            raise Invalid("Reused PID in raw subprocess parent events")
        rows.append(child)
        for nested in record["nested"]:
            if child["instance"]["pid"]!=nested["instance"]["ppid"]:
                raise Invalid("Nested plugin differs from the witnessed Docker parent")
            rows.append(nested)
        events[path.name]=sha(path)
    identities={str(row["instance"]["pid"]):row["instance"] for row in rows}
    for pid,parent in parents.items():
        if pid in identities and parent!=identities[pid]:
            raise Invalid("Conflicting raw parent process instances")
    return events,rows,parents


def shim_exec_records(directory,origin,scope):
    from .evidence_origin import require_origin
    from .integrity import read
    from .stage_ledger import elapsed

    result={}
    for path in sorted(directory.glob("*.json")):
        row=read(path)
        require_origin(origin,row)
        pid=str(row["instance"]["pid"])
        if row["scope_sha256"]!=scope or pid in result or type(row.get("exit")) is not int:
            raise Invalid("Docker shim exec transition has no unique same-attempt witness")
        elapsed(row["start"],row["end"])
        result[pid]=row
    return result
