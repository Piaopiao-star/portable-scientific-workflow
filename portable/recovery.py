"""Preapproved helpers for recovering a single, owned native Harbor attempt."""
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys

from .evidence_origin import OFFLINE, current, require_origin
from .integrity import Blocked, Invalid, identity, parse, read, write

PS = "/bin/ps"
LIBPROC = "/usr/lib/libproc.dylib"
DYLD = "/usr/lib/dyld"
POLICY = "harbor-owned-process-and-engine-recovery-v1"
_CID = re.compile(r"[a-f0-9]{64}")
_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
_PROJ = re.compile(r"[a-z0-9][a-z0-9_-]{0,175}")
_HOST_PREFIX = "unix://"
_FORMAT = "{{json .}}"
_LABEL = "com.docker.compose.project"
_IMPORTS = {0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023}


def macho_loader(path):
    """Read direct dependencies without running or importing the helper."""
    with Path(path).open("rb") as stream:
        header = stream.read(8)
        magic, count = struct.unpack(">II", header)
        offset = 0
        if magic in (0xcafebabe, 0xcafebabf):
            if not 1 <= count <= 32:
                raise Blocked("Unsupported universal recovery helper")
            fmt = ">iiIII" if magic == 0xcafebabe else ">iiQQII"
            choices = [struct.unpack(fmt, stream.read(struct.calcsize(fmt))) for _ in range(count)]
            arm = [row for row in choices if row[0] == 0x0100000c]
            if len(arm) != 1:
                raise Blocked("Recovery helper lacks one native arm64 slice")
            offset = arm[0][2]
        stream.seek(offset)
        header = stream.read(32)
        magic, cpu, _, kind, count, size, _, _ = struct.unpack("<IIIIIIII", header)
        if (magic, cpu, kind) != (0xfeedfacf, 0x0100000c, 2) or not 1 <= count <= 4096 or size > 1024**2:
            raise Blocked("Recovery helper is not a supported native arm64 executable")
        tokens = stream.read(size)
    remaining = 0
    dylibs = set()
    linker = None
    for _ in range(count):
        command, length = struct.unpack_from("<II", tokens, remaining)
        if length < 8 or remaining + length > len(tokens):
            raise Invalid("Malformed executable loader commands")
        if command in _IMPORTS or command == 0xe:
            if length < (24 if command in _IMPORTS else 12):
                raise Invalid("Malformed executable dependency command")
            name_offset, = struct.unpack_from("<I", tokens, remaining + 8)
            name = tokens[remaining + name_offset:remaining + length]
            end = name.find(b"\0")
            if not 12 <= name_offset < length or end < 1:
                raise Invalid("Malformed executable dependency path")
            path = name[:end].decode()
            if command == 0xe:
                if linker is not None or path != DYLD:
                    raise Blocked("Unknown recovery helper dynamic linker")
                linker = path
            else:
                dylibs.add(path)
        remaining += length
    if remaining != size or (dylibs and linker != DYLD):
        raise Blocked("Incomplete recovery helper load commands")
    return {"loader":linker, "imports":sorted(dylibs)}


def program(path, images):
    from .runtime_binding import executable

    try:
        witness = executable(path)
        imports = macho_loader(witness["path"])
    except (OSError, struct.error, UnicodeError) as error:
        raise Blocked("Could not verify recovery helper executable and load commands") from error
    if any(not trusted_cache_path(name) or not images.cached(name) for name in imports["imports"]):
        raise Blocked("Recovery helper depends on an unapproved image outside the Darwin shared cache")
    return {**witness,**imports}


def trusted_cache_path(name):
    path=Path(name)
    return (path.as_posix()==name and ".." not in path.parts and
            (path.is_relative_to("/usr/lib") or path.is_relative_to("/System/Library")))


def endpoint_info(endpoint):
    if not endpoint.startswith("unix:///"):
        raise Blocked("Recovery requires an approved local Unix Docker endpoint")
    path=Path(endpoint.removeprefix(_HOST_PREFIX))
    info=path.stat()
    if not stat.S_ISSOCK(info.st_mode):
        raise Blocked("Recovery endpoint is not a Unix socket")
    return {"address":endpoint,"resolved":str(path.resolve()),"device":info.st_dev,"inode":info.st_ino}


def propose(engine,owner,docker,env,images):
    """Definition for the independently approved dependency baseline."""
    from .native_loader import check_search

    check_search(env)
    check_recovery_search(env)
    if not images.cached(LIBPROC):
        raise Blocked("Cannot qualify the controller's libproc in the Darwin shared cache")
    result={"policy":POLICY,"engine":engine,"endpoint":endpoint_info(env["DOCKER_HOST"]),
            "env":{key:env[key] for key in ("HOME","PATH","DOCKER_HOST")},
            "owner_program":owner,"cache":images.cache,"libproc":LIBPROC,
            "ps":program(PS,images),"docker":program(docker["path"],images)}
    validate_plan(result)
    return result


def validate_plan(plan):
    if set(plan)!={"policy","engine","endpoint","env","owner_program","cache","libproc","ps","docker"}:
        raise Invalid("Recovery dependency approval fields are incomplete")
    if (plan["policy"]!=POLICY or not isinstance(plan["engine"],str) or not plan["engine"]
            or plan["libproc"]!=LIBPROC or not re.fullmatch(r"[0-9a-f]{32}",plan["cache"])
            or set(plan["endpoint"])!={"address","resolved","device","inode"}
            or not Path(plan["endpoint"]["resolved"]).is_absolute()
            or any(type(plan["endpoint"][key]) is not int or plan["endpoint"][key]<0 for key in ("device","inode"))
            or set(plan["env"])!={"HOME","PATH","DOCKER_HOST"}
            or not Path(plan["env"]["HOME"]).is_absolute()
            or not all(Path(part).is_absolute() for part in plan["env"]["PATH"].split(os.pathsep))
            or plan["env"]["DOCKER_HOST"]!=plan["endpoint"]["address"]
            or not plan["endpoint"]["address"].startswith("unix:///")
            or plan["ps"]["path"]!=PS):
        raise Invalid("Recovery dependencies have an unsupported approval scope")
    for name in ("ps","docker","owner_program"):
        row=plan[name]
        if not Path(row["path"]).is_absolute() or not re.fullmatch(r"[a-f0-9]{64}",row["sha256"]):
            raise Invalid("Recovery program identity is invalid")
        if name!="owner_program" and (set(row)!={"path","sha256","loader","imports"}
                or row["loader"] not in (DYLD,None) or row["imports"]!=sorted(set(row["imports"]))
                or not all(trusted_cache_path(entry) for entry in row["imports"])):
            raise Invalid("Recovery program loader approval is invalid")


def phase_scope(attempt,directory,controller):
    from .execution_graph import instance_valid

    runtime=attempt["runtime_closure"]
    plan=runtime.get("recovery")
    if not plan:
        raise Blocked("Missing independently approved native recovery dependencies")
    validate_plan(plan)
    if (plan["engine"]!=attempt["docker_engine_id"] or plan["engine"]!=runtime["engine"]
            or plan["owner_program"]!=runtime["owner_program"]
            or plan["cache"]!=runtime["native_cache"]["uuid"]
            or any(plan["docker"][key]!=runtime["programs"]["docker"][key] for key in ("path","sha256"))
            or not instance_valid(controller)):
        raise Invalid("Recovery baseline differs from the approved runtime or Engine")
    return {"policy":POLICY,"execution_origin":attempt["execution_origin"],"run_id":attempt["run_id"],
            "attempt_sha256":identity(attempt),"directory":str(directory),"plan":plan,
            "controller":controller}


def check_recovery_search(env):
    if any(value and name.startswith(("DYLD_","LD_")) for name,value in env.items()):
        raise Blocked("Unexpected loader environment in the recovery controller")


class Recovery:
    def __init__(self, scope):
        self.scope=scope
        self.plan=scope["plan"]
        self.events=[]
        self.engine_actions=[]
        self.owner=None
        self.projects=set()
        self.observed_ids=set()
        self.listed={}
        self.inspected=set()
        self.verified_engine=None

    def check(self,name):
        from .native_loader import DarwinImages, check_search
        from .runtime_binding import executable

        check_search(os.environ)
        check_recovery_search(os.environ)
        images=DarwinImages()
        if (images.cache!=self.plan["cache"] or not images.cached(self.plan["libproc"])
                or executable(sys.executable)!=self.plan["owner_program"]):
            raise Blocked("Controller or libproc recovery qualification changed")
        # Recheck the actual approved program and import membership before starting it.
        if name in ("ps","docker"):
            if program(self.plan[name]["path"],images)!=self.plan[name]:
                raise Blocked(f"Approved recovery helper changed: {name}")
        if name=="docker":
            env=self.plan["env"]
            requested=shutil.which("docker",path=os.environ.get("PATH"))
            if (os.environ.get("PATH")!=env["PATH"] or os.environ.get("HOME")!=env["HOME"]
                    or not requested or executable(requested)["path"]!=self.plan["docker"]["path"]
                    or endpoint_info(env["DOCKER_HOST"])!=self.plan["endpoint"]):
                raise Blocked("Observer Docker resolution or local Engine endpoint changed")

    def pid(self,pid):
        from .stage_ledger import process_identity

        self.check("controller")
        return process_identity(pid)

    def bind_owner(self,owner):
        from .execution_graph import instance_valid
        from .stage_ledger import same_instance

        if (self.owner is not None or not instance_valid(owner) or owner["ppid"]!=self.scope["controller"]["pid"]
                or owner["pid"]!=owner["session"] or owner["pid"]!=owner["pgid"]
                or not same_instance(self.pid(os.getpid()),self.scope["controller"])):
            raise Invalid("Recovery owner was not the controller's newly observed session leader")
        self.owner=owner

    def require_scope(self,attempt,directory,env):
        if (self.scope!=phase_scope(attempt,directory,self.scope["controller"]) or
                env.get("DOCKER_HOST")!=self.plan["endpoint"]["address"]):
            raise Blocked("Recovery capability belongs to another attempt or endpoint")

    def _helper(self,name,args,kind):
        from .stage_ledger import same_instance

        self.check(name)
        if not same_instance(self.pid(os.getpid()),self.scope["controller"]):
            raise Blocked("Recovery helper invocation belongs to another controller process")
        argv=[self.plan[name]["path"],*args]
        env=self.plan["env"] if name=="docker" else {}
        with subprocess.Popen(argv,env=env,text=True,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            instance=None
            try:
                instance=self.pid(proc.pid)
                if instance["ppid"]!=self.scope["controller"]["pid"]:
                    raise Invalid("Recovery helper did not start as an owned controller child")
                stdout, stderr=proc.communicate(timeout=8 if name=="docker" else 3)
            except BaseException as failure:
                # Popen is the still-owned direct-child handle; it cannot refer to a reused PID.
                try:
                    proc.kill()
                    proc.communicate(timeout=2)
                except (OSError,subprocess.SubprocessError) as cleanup:
                    failure.add_note(f"Qualified helper cleanup separately failed: {cleanup}")
                raise
            finally:
                self.events.append({"helper":name,"purpose":kind,"argv_sha256":identity(argv),
                                    "argv":argv if kind!="native_observer" else None,
                                    "process":instance,"exit":proc.returncode})
        if proc.returncode:
            raise Invalid(f"Qualified {name} helper returned {proc.returncode}: {stderr[:300]}")
        return stdout

    def members(self,owner):
        from .stage_ledger import same_instance

        if owner!=self.owner or not same_instance(self.pid(owner["pid"]),owner):
            raise Blocked("Recovery refused another process-group owner")
        return self._helper("ps",("-axo","pid=,pgid=,stat="),"owned_member_scan")

    def allow_projects(self,projects,observed_ids):
        if (not all(_PROJ.fullmatch(name) for name in projects)
                or not all(_CID.fullmatch(cid) for cid in observed_ids)):
            raise Invalid("Recovery project label is not a native trial name")
        self.projects=set(projects)
        self.observed_ids=set(observed_ids)

    def docker(self,args,*,cleanup=False):
        args=tuple(args)
        if cleanup and not self.cleanup_command(args):
            raise Invalid("Recovery refused Docker command outside this trial's exact cleanup")
        if not cleanup and (not args or args[0] not in ("info","inspect","image","exec")
                            or (args[0]=="image" and args[1:2]!=("inspect",))):
            raise Invalid("Unapproved Docker observer command")
        kind="owned_engine_cleanup" if cleanup else "native_observer"
        response=self._helper("docker",("--host",self.plan["endpoint"]["address"],*args),kind)
        if not cleanup:
            return response
        if args[:1]==("info",):
            value=response.strip()
        elif args[-2]=="--filter":
            value=response.split()
        elif args[1:2]==("inspect",):
            details=parse(response)
            labels=details["Config"]["Labels"] if args[0]=="container" else details["Labels"]
            value=labels.get(_LABEL)
        else:
            value=args[-1]
        self.accept_engine_observation(args,value)
        self.engine_actions.append({"args":list(args),"observed":value})
        return response

    def accept_engine_observation(self,args,value):
        if args[:1]==("info",):
            self.verified_engine=value
            if value!=self.plan["engine"]:
                raise Invalid("Recovery observed a different Engine")
        elif args[-2]=="--filter":
            if type(value) is not list or len(value)>128:
                raise Invalid("Too many objects in the bounded recovery query")
            if args[-1].startswith("label="):
                project=args[-1].split("=",2)[-1]
                resource="container" if args[0]=="ps" else args[0]
                pattern=_RESOURCE if resource=="volume" else _CID
                for obj in value:
                    if not pattern.fullmatch(obj):
                        raise Invalid("Invalid object in recovery label query")
                    self.listed.setdefault((resource,obj),set()).add(project)
            elif any(obj!=args[-1][3:] for obj in value):
                raise Invalid("Recovery residual query returned an unrelated container")
        elif args[1:2]==("inspect",):
            key=(args[0],args[-1])
            if value not in self.listed[key]:
                raise Invalid("Recovery inspection found a different object owner")
            self.inspected.add(key)
        elif args[1:2]==("rm",):
            if value!=args[-1]:
                raise Invalid("Recovery removed object differs from its proof")
            self.inspected.remove((args[0],args[-1]))

    def cleanup_command(self,args):
        if args==("info","--format","{{.ID}}"):
            return True
        if self.verified_engine!=self.plan["engine"]:
            return False
        listings=(("ps","-aq","--no-trunc"),("network","ls","-q","--no-trunc"),("volume","ls","-q"))
        if len(args)>2 and args[:-2] in listings and args[-2]=="--filter":
            label=args[-1]
            return (label in {"label="+_LABEL+"="+project for project in self.projects} or
                    args[:-2]==listings[0] and label.startswith("id=") and label[3:] in self.observed_ids)
        resource=(_RESOURCE if args[:1]==("volume",) else _CID)
        if not args or args[0] not in ("container","network","volume") or not resource.fullmatch(args[-1]):
            return False
        key=(args[0],args[-1])
        return (args[1:-1]==("inspect","--format",_FORMAT) and key in self.listed or
                args[1:-1]==(("rm","-f") if args[0]=="container" else ("rm",)) and key in self.inspected)

    def finish(self,path,*,owner,engine):
        write(path,{**self.scope,"events":list(self.events),"owner":owner,"engine_cleanup":engine,
                    "engine_actions":list(self.engine_actions),"observed_ids":sorted(self.observed_ids)})


def qualify(attempt,directory,env):
    plan=attempt["runtime_closure"].get("recovery")
    if not plan:
        raise Blocked("Missing independently approved native recovery dependencies")
    validate_plan(plan)
    capability=Recovery({"plan":plan})
    scope=phase_scope(attempt,directory,capability.pid(os.getpid()))
    require_origin(current(),scope)
    capability.scope=scope
    for name in ("ps","docker"):
        capability.check(name)
    if env.get("DOCKER_HOST")!=capability.plan["endpoint"]["address"]:
        raise Blocked("Observer was given a different recovery endpoint")
    write(directory/"recovery-scope.json",scope)
    return capability


def verify_recovery(root,attempt,original,owned,cleanup):
    from .execution_graph import instance_valid

    scope=read(root/"recovery-scope.json")
    result=read(root/"recovery-actions.json")
    if (scope!=phase_scope(attempt,original,scope["controller"]) or
            {key:result[key] for key in scope}!=scope or result["owner"]!=owned["owner"]
            or owned["owner"]["ppid"]!=scope["controller"]["pid"]
            or result["engine_cleanup"]!=cleanup or cleanup["recovery_scope_sha256"]!=identity(scope)
            or owned["recovery_scope_sha256"]!=identity(scope)
            or cleanup["engine"]!=scope["plan"]["engine"] or cleanup["endpoint"]!=scope["plan"]["endpoint"]):
        raise Invalid("Recovery evidence differs from the approved attempt, owner or Engine")
    for helper,purpose in (("ps","owned_member_scan"),("docker","owned_engine_cleanup")):
        if not any(item["helper"]==helper and item["purpose"]==purpose for item in result["events"]):
            raise Invalid("Confirmed recovery has no actual qualified helper execution evidence")
    for item in result["events"]:
        if (item["helper"],item["purpose"]) not in {
                ("ps","owned_member_scan"),("docker","owned_engine_cleanup"),("docker","native_observer")}:
            raise Invalid("Unknown recovery helper purpose")
        if (not instance_valid(item["process"]) or item["process"]["ppid"]!=scope["controller"]["pid"]
                or item["process"]["start"][0]!=scope["controller"]["start"][0]
                or item["process"]["start"][1:]<scope["controller"]["start"][1:]
                or not re.fullmatch(r"[a-f0-9]{64}",item["argv_sha256"]) or item["exit"]!=0):
            raise Invalid("Recovery helper has no successful same-controller process witness")
        if item["purpose"]!="native_observer":
            argv=item["argv"]
            expected=[scope["plan"][item["helper"]]["path"]]
            expected+=["-axo","pid=,pgid=,stat="] if item["helper"]=="ps" else [
                "--host",scope["plan"]["endpoint"]["address"]]
            if argv[:len(expected)]!=expected or identity(argv)!=item["argv_sha256"]:
                raise Invalid("Recovery helper argv differs from the approved program or endpoint")
            if item["helper"]=="ps" and argv!=expected:
                raise Invalid("Recovery enumerator used an unapproved process selection")
    docker_actions=[item["argv"][3:] for item in result["events"] if item["purpose"]=="owned_engine_cleanup"]
    if docker_actions!=[item["args"] for item in result["engine_actions"]]:
        raise Invalid("Recovery observations do not match the executed Engine argv")
    if result["observed_ids"]!=read(root/"observer.json")["inspections"]:
        raise Invalid("Recovery container IDs differ from the bounded observation")
    replay=Recovery(scope)
    replay.allow_projects(cleanup["projects"],result["observed_ids"])
    removals=[]
    for item in result["engine_actions"]:
        args=tuple(item["args"])
        if not replay.cleanup_command(args):
            raise Invalid("Archived Engine command exceeded its owned scope")
        if args[1:2]==("rm",):
            removals.append((args[0],args[-1]))
        replay.accept_engine_observation(args,item["observed"])
    if removals!=[(row["kind"],row["id"]) for row in cleanup["removed"]]:
        raise Invalid("Archived removal claims differ from qualified recovery actions")


class LocalFixtureRecovery:
    """Anonymous offline exercise of the process-group code on the build host."""
    def __init__(self):
        if current()!=OFFLINE or not sys.platform.startswith("linux"):
            raise Blocked("Missing preapproved native recovery scope")
        self.owner=None
        self.scope=None

    def pid(self,pid):
        from .stage_ledger import process_identity

        return process_identity(pid)

    def bind_owner(self,owner):
        if self.owner is not None or owner["ppid"]!=os.getpid():
            raise Invalid("Offline fixture process was not created by this controller")
        self.owner=owner

    def members(self,owner):
        if owner!=self.owner:
            raise Invalid("Offline fixture cannot enumerate another owner")
        return subprocess.check_output([PS,"-axo","pid=,pgid=,stat="],text=True,timeout=3,env={})
