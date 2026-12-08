"""Scoped Docker evidence and container ownership for the internal bootstrap."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import os
import re
import shutil
import subprocess

from .evidence_origin import current, require_origin
from .execution_graph import instance_valid
from .integrity import Blocked, Invalid, identity, inventory, parse, read, sha, write
from .recovery import Recovery, phase_scope
from .stage_ledger import clock, elapsed, failure, process_identity, same_instance

_ACTIVE = ContextVar("bootstrap_docker_commands", default=None)
KIND = "internal_canary_docker_commands_v1"
CID = re.compile(r"[0-9a-f]{64}")
STAGES = ("helper", "build", "modes")
OPERATIONS = {"helper": {"info", "image inspect", "pull"},
              "build": {"info", "build", "image inspect", "image save", "create", "export", "ps", "container inspect", "rm"},
              "modes": {"info", "run", "ps", "container inspect", "rm"}}


def command_kind(args):
    return " ".join(args[:2]) if args[0] in {"image", "container"} else args[0]


def valid_process_start(instance):
    start=instance.get("start") if isinstance(instance,dict) else None
    if not isinstance(start,list) or not start or not isinstance(start[0],str) or not instance_valid(instance):
        return False
    return start[0]!="darwin_timeval" or (start[1]>0 and start[2]<1_000_000)


def owned_invocation(controller, child, pid):
    if not valid_process_start(controller) or not valid_process_start(child):
        return False
    parent_start,child_start=controller["start"],child["start"]
    # Linux records in whole ticks, so a child can share its parent's tick.
    return (type(pid) is int and child["pid"]==pid!=controller["pid"] and child["ppid"]==controller["pid"]
            and child_start[0]==parent_start[0] and child_start[1:]>=parent_start[1:])


def scope_for(root, run_id, runtime, preparation, seal, controller, *, origin):
    from .profiles import backend_contract, from_seal

    profile=from_seal(seal)
    subject={"source":seal["source"],"task_identity":seal["task_identity"],"profile":profile.receipt(),
             "backend":backend_contract(profile)}
    attempt={"runtime_closure":runtime,"docker_engine_id":runtime["engine"],"execution_origin":origin,
             "run_id":run_id,"purpose":KIND,"preparation_sha256":preparation,**subject}
    return {**phase_scope(attempt,root,controller),**subject}


@contextmanager
def activate(root, run_id, runtime, preparation, seal):
    root.mkdir(mode=0o700)
    scope=scope_for(root,run_id,runtime,preparation,seal,process_identity(os.getpid()),origin=current())
    audit=Audit(root,scope)
    token=_ACTIVE.set(audit)
    primary=None
    try:
        yield audit
    except BaseException as error:
        primary=error
        raise
    finally:
        _ACTIVE.reset(token)
        try:
            audit.seal(primary)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note(f"Bootstrap Docker evidence index separately failed: {error}")


def active(*, preparing=False):
    audit=_ACTIVE.get()
    return audit if audit is not None and (preparing or audit.phase is not None) else None


class Audit:
    def __init__(self, root, scope):
        self.root=root
        self.scope=scope
        self.plan=scope["plan"]
        self.recovery=Recovery(scope)
        self.phase=None
        self.entries=[]
        self.objects={}
        self.incomplete=False

    @contextmanager
    def stage(self,name):
        if self.phase is not None or name not in STAGES:
            raise Invalid("Invalid internal Docker stage")
        self.phase=name
        try:
            yield
        finally:
            self.phase=None

    def engine(self):
        result=self.run(("info","--format","{{json .}}"),capture_output=True,text=True,timeout=15)
        row=parse(result.stdout)
        if ((row.get("ID"),row.get("OSType"),row.get("Architecture"),row.get("CgroupVersion"))
                != (self.plan["engine"],"linux","aarch64","2")):
            raise Blocked("Internal Docker command observed a different Engine or VM contract")
        return row["ID"]

    def check(self):
        self.recovery.check("docker")
        if not same_instance(process_identity(os.getpid()),self.scope["controller"]):
            raise Blocked("Internal Docker command belongs to another controller instance")

    def run(self,args,*,capture_output=False,text=False,stdout=None,stderr=None,timeout=1800):
        if not args or command_kind(args) not in OPERATIONS.get(self.phase, ()):
            raise Invalid("Docker command outside this internal preparation stage")
        operation=command_kind(args)
        if operation in {"create","run","ps","container inspect","rm"}:
            self.authorize_object(args,operation)
        self.check()
        command=[self.plan["docker"]["path"],"--host",self.plan["endpoint"]["address"],*args]
        directory=self.root/f"{len(self.entries)+1:04d}"
        try:
            directory.mkdir(mode=0o700)
        except BaseException:
            self.incomplete=True
            raise
        start={"scope":self.scope,"execution_origin":current(),"stage":self.phase,"argv":command,"cwd":os.getcwd(),
               "env":self.plan["env"],"start":clock(),"timeout_seconds":timeout}
        row={"directory":directory.name,"result_sha256":None,"exit":None,"error":None}
        self.entries.append(row)
        proc=primary=None
        witness=observation_error=None
        try:
            write(directory/"start.json",start)
            def open_private(path,flags):
                return os.open(path,flags,0o600)

            with (open(directory/"stdout.bin","xb",opener=open_private) as out,
                  open(directory/"stderr.bin","xb",opener=open_private) as err):
                proc=subprocess.Popen(command,cwd=start["cwd"],env=start["env"],stdin=subprocess.DEVNULL,
                                      stdout=out,stderr=err)
                try:
                    witness=process_identity(proc.pid)
                except (OSError,Blocked) as error:
                    observation_error=f"{type(error).__name__}: {error}"
                if not owned_invocation(self.scope["controller"],witness,proc.pid):
                    self.incomplete=True
                    if observation_error is None:
                        observation_error="Missing or inconsistent controller/child process-start witness"
                # The direct Popen handle still owns this invocation. Wait
                # for its real result even when the observation cannot qualify.
                proc.wait(timeout=timeout)
            if observation_error is not None:
                raise Blocked("Unable to bind the Docker command to its launched instance")
            if proc.returncode:
                raise subprocess.CalledProcessError(proc.returncode,command)
        except BaseException as error:
            primary=error
            if observation_error is not None:
                error.add_note(f"Docker launch observation: {observation_error}")
                if proc.returncode not in (None,0):
                    error.add_note(f"Docker invocation also exited {proc.returncode}")
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except BaseException as cleanup:
                    error.add_note(f"Owned Docker invocation cleanup separately failed: {cleanup}")
            raise
        finally:
            row.update(exit=proc.returncode if proc is not None else None,error=failure(primary) if primary else None)
            try:
                streams={key:{"bytes":(directory/key).stat().st_size,"sha256":sha(directory/key)}
                         for key in ("stdout.bin","stderr.bin")}
                if proc is not None and proc.returncode is None:
                    self.incomplete=True
                terminal={**row,"streams":streams,"end":clock(),"pid":proc.pid if proc is not None else None,
                          "instance":witness if valid_process_start(witness) else None,
                          "start_sha256":sha(directory/"start.json"),
                          "secondary_errors":list(getattr(primary,"__notes__",()))}
                if observation_error is not None:
                    terminal["observation_error"]=observation_error
                if witness is not None and terminal["instance"] is None:
                    terminal["invalid_instance"]=repr(witness)
                write(directory/"result.json",terminal)
                row["result_sha256"]=sha(directory/"result.json")
            except BaseException as error:
                self.incomplete=True
                row["storage_error"]=str(error)
                if primary is None:
                    raise
                primary.add_note(f"Docker invocation evidence separately failed: {error}")
            if stdout is not None or stderr is not None:
                try:
                    for path,output in (("stdout.bin",stdout),("stderr.bin",stdout if stderr==subprocess.STDOUT else stderr)):
                        if output is not None and (directory/path).exists():
                            with (directory/path).open("rb") as source:
                                shutil.copyfileobj(source,output)
                except BaseException as error:
                    if primary is None:
                        raise
                    primary.add_note(f"Derived build log separately failed: {error}")
        if capture_output:
            parts=[(directory/name).read_bytes() for name in ("stdout.bin","stderr.bin")]
            if text:
                parts=[part.decode().replace("\r\n","\n").replace("\r","\n") for part in parts]
            return subprocess.CompletedProcess(command,0,*parts)
        return subprocess.CompletedProcess(command,0)

    def reserve(self,label,name):
        from .images import LABEL

        if (self.phase not in {"build","modes"} or label in self.objects
                or not re.fullmatch(rf"{re.escape(LABEL)}=(?:modes-)?[a-f0-9]{{32}}",label)
                or name not in {"portable-audit-"+label.split("=",1)[1], "portable-"+label.split("=",1)[1]}):
            raise Invalid("Internal cleanup requires a new exact label and name")
        self.engine()
        row={"label":label,"name":name,"stage":self.phase,"registered":clock(),
             "listed":[],"inspected":[],"initialized":False,"created":False}
        self.objects[label]=row
        primary=None
        try:
            if self.list_ids(label):
                raise Blocked("The reserved internal Docker label is already in use")
            row["initialized"]=True
        except BaseException as error:
            primary=error
            raise
        finally:
            try:
                write(self.root/"resources.json",self.objects)
            except BaseException as storage:
                self.incomplete=True
                if primary is None:
                    raise
                primary.add_note(f"Docker resource plan separately failed: {storage}")

    def authorize_object(self,args,operation):
        if operation in {"create","run"}:
            label=args[args.index("--label")+1]
            row=self.objects.get(label)
            if (row is None or row["stage"]!=self.phase or row["created"] or not row["initialized"]
                    or args[args.index("--name")+1]!=row["name"]):
                raise Invalid("Unqualified internal container creation")
            row["created"]=True
        elif operation=="ps":
            if tuple(args)!=("ps","-aq","--no-trunc","--filter",args[-1]) or not args[-1].startswith("label="):
                raise Invalid("Internal Docker enumeration must use the exact registered label")
            self.object_for(args[-1].removeprefix("label="))
        elif operation=="container inspect":
            if len(args)!=3 or not any(args[-1] in row["listed"] and row["stage"]==self.phase for row in self.objects.values()):
                raise Invalid("Internal Docker inspection may only use an exact listed ID")
        elif len(args)!=3 or args[1]!="-f" or not any(
                args[-1] in row["inspected"] and row["stage"]==self.phase for row in self.objects.values()):
            raise Invalid("Internal Docker removal may only use an exact owned and inspected ID")

    def object_for(self,label):
        row=self.objects.get(label)
        if row is None or row["stage"]!=self.phase:
            raise Invalid("Internal Docker object belongs to another preparation stage")
        return row

    def list_ids(self,label):
        row=self.object_for(label)
        ids=self.run(("ps","-aq","--no-trunc","--filter","label="+label),
                     capture_output=True,text=True,timeout=8).stdout.split()
        if len(ids)>1 or not all(CID.fullmatch(cid) for cid in ids):
            raise Invalid("The unique internal label did not select at most one precise container ID")
        row["listed"]=ids
        row["inspected"]=[]
        return ids

    def cleanup(self,label,cid,result):
        from .images import LABEL

        row=self.object_for(label)
        if not row["created"]:
            raise Invalid("Internal cleanup was called without an attempted creation")
        self.engine()
        ids=self.list_ids(label)
        result["matched_ids"]=ids
        if cid is not None and any(seen!=cid for seen in ids):
            raise Invalid("Internal Docker label selected a different created ID")
        for found in ids:
            detail,=parse(self.run(("container","inspect",found),capture_output=True,text=True,timeout=8).stdout)
            if (detail["Id"]!=found or detail["Name"]!="/"+row["name"]
                    or detail["Config"]["Labels"].get(LABEL)!=label.split("=",1)[1]):
                raise Invalid("Internal Docker removal ownership was not confirmed")
            row["inspected"].append(found)
            self.run(("rm","-f",found),timeout=8)
            result["removed_ids"].append(found)
        result["residual_ids"]=self.list_ids(label)

    def seal(self,primary):
        write(self.root/"resources.json",self.objects)
        write(self.root/"index.json",{"kind":KIND,"scope":self.scope,"execution_origin":current(),
              "commands":self.entries,"evidence":"incomplete" if self.incomplete else "complete",
              "operation":"failed" if primary else "completed","artifacts":inventory(self.root)})


def verify_audit(root, expected, runtime, preparation, run_id, seal, *, origin):
    path=root/"index.json"
    if sha(path)!=expected:
        raise Invalid("Internal Docker evidence index changed")
    index=read(path)
    require_origin(origin,index)
    if (index["kind"]!=KIND or index["evidence"]!="complete" or index["operation"]!="completed"
            or not valid_process_start(index["scope"]["controller"])):
        raise Invalid("Internal Docker preparation was not recorded completely")
    scope=index["scope"]
    expected_scope=scope_for(scope["directory"],run_id,runtime,preparation,seal,scope["controller"],origin=origin)
    if scope!=expected_scope:
        raise Invalid("Internal Docker evidence belongs to a different approved run or Engine")
    files=inventory(root)
    del files["index.json"]
    if files!=index["artifacts"]:
        raise Invalid("The archived internal Docker raw observations changed")
    resources=read(root/"resources.json")
    commands=[]
    previous=None
    for i,entry in enumerate(index["commands"],1):
        name=f"{i:04d}"
        folder=root/name
        start=read(folder/"start.json")
        result=read(folder/"result.json")
        require_origin(origin,start)
        argv=start["argv"]
        if (start["scope"]!=scope or start["env"]!=scope["plan"]["env"] or not Path(start["cwd"]).is_absolute()
                or argv[:3]!=[scope["plan"]["docker"]["path"],"--host",scope["plan"]["endpoint"]["address"]]
                or len(argv)<4 or command_kind(argv[3:]) not in OPERATIONS.get(start["stage"],())
                or type(start["timeout_seconds"]) is not int or not 0<start["timeout_seconds"]<=1800
                or result["start_sha256"]!=sha(folder/"start.json")
                or entry!={"directory":name,"result_sha256":sha(folder/"result.json"),
                           "exit":result["exit"],"error":result["error"]}
                or type(result["pid"]) is not int or result["pid"]<=0):
            raise Invalid("Invalid original internal Docker command identity or result")
        if (result.get("observation_error") is not None
                or not owned_invocation(scope["controller"],result.get("instance"),result["pid"])):
            raise Invalid("Docker command invocation lacks a consistent controller/child process-start witness")
        if previous is not None:
            elapsed(previous,start["start"])
        elapsed(start["start"],result["end"])
        previous=result["end"]
        for key in ("stdout.bin","stderr.bin"):
            file=folder/key
            if result["streams"][key]!={"bytes":file.stat().st_size,"sha256":sha(file)}:
                raise Invalid("An original Docker stream changed")
        if argv[3]=="info":
            info=parse((folder/"stdout.bin").read_bytes())
            if (argv[3:]!=["info","--format","{{json .}}"] or
                    (info.get("ID"),info.get("OSType"),info.get("Architecture"),info.get("CgroupVersion"))
                    != (runtime["engine"],"linux","aarch64","2")):
                raise Invalid("Archived internal Docker command used another Engine or VM contract")
        commands.append((start["stage"],argv[3:],result["exit"],folder))
    expected_files={"resources.json",*(f"{i:04d}/{name}" for i in range(1,len(commands)+1)
                     for name in ("start.json","result.json","stdout.bin","stderr.bin"))}
    expected_dirs={f"{i:04d}" for i in range(1,len(commands)+1)}
    if set(files)!=expected_files|expected_dirs:
        raise Invalid("Unexpected or unindexed internal Docker artifacts")
    verify_sequence(commands,resources,root.parent)
    return index


def verify_sequence(commands,resources,evidence):
    """Replay the pinned command sequence and its links to the build and mode receipts."""
    from .images import LABEL
    from .judge.mode_fixture import VIEW_ENTRIES, mode_argv, verify_mode_observations
    from .judge.public_boundary import NFT_IMAGE

    workloads=[(stage,command_kind(args)) for stage,args,_,_ in commands
               if command_kind(args) in {"build","create","run"}]
    if workloads!=[("build","build"),("build","create"),*[("modes","run")]*9] or len(resources)!=10:
        raise Invalid("Internal Docker command set lacks real build and nine mode views")
    helper=[(args,code) for stage,args,code,_ in commands if stage=="helper"]
    inspect=["image","inspect",NFT_IMAGE]
    info=["info","--format","{{json .}}"]
    cached=[(info,0),(inspect,0),(info,0)]
    if helper and helper!=cached and not (
            len(helper)==5 and helper[0]==(info,0) and helper[1][0]==inspect
            and type(helper[1][1]) is int and helper[1][1]>0
            and helper[2:]==[(["pull","--platform","linux/arm64",NFT_IMAGE],0),(inspect,0),(info,0)]):
        raise Invalid("Internal helper invocation is not the approved cache-or-pinned-pull sequence")
    if helper:
        helper_result=read(evidence/"canary/public-helper.json")
        original,=parse((commands[len(helper)-2][3]/"stdout.bin").read_bytes())
        if (helper_result["image"]["id"]!=original["Id"] or helper_result["action"]!=(
                "verified_cache" if helper==cached else "pinned_registry_pull")):
            raise Invalid("Helper receipt does not derive from the actual inspect sequence")
    if any(code!=0 for stage,_,code,_ in commands if stage!="helper"):
        raise Invalid("A completed internal Docker preparation has failed commands")
    build=read(evidence/"build/receipt.json")
    builder=[(args,folder) for stage,args,_,folder in commands if stage=="build"]
    expected=["info","build","image inspect","image save","info","ps","create","export","info","ps",
              "container inspect","rm","ps"]
    if [command_kind(args) for args,_ in builder]!=expected:
        raise Invalid("Unexpected internal build, export or cleanup sequence")
    build_args=builder[1][0]
    if len(build_args)!=11:
        raise Invalid("Unexpected internal Docker build parameters")
    scratch=Path(build_args[-2]).parent
    if (not scratch.is_absolute() or build_args!=["build","--platform","linux/arm64","--provenance=false","--sbom=false",
            "--no-cache","--tag",build["image_tag"],"--iidfile",str(scratch/"id"),str(scratch/"context")]
            or builder[2][0]!=["image","inspect",build["image_tag"]]
            or builder[3][0]!=["image","save","--output",str(scratch/"saved.tar"),build["image_id"]]):
        raise Invalid("The archived Docker build argv cannot match the audited image")
    inspected,=parse((builder[2][1]/"stdout.bin").read_bytes())
    if {key:inspected[key] for key in build["inspector"]}!=build["inspector"]:
        raise Invalid("Archived image inspection differs from the actual Docker output")
    cid=(builder[6][1]/"stdout.bin").read_text().strip()
    creator=builder[6][0]
    label,name=creator[4],creator[2]
    if (not CID.fullmatch(cid) or creator!=["create","--name",name,"--label",label,
            "--pull","never","--platform","linux/arm64","--network","none","--read-only",
            "--user","1000:1000","--entrypoint","/bin/false",build["image_id"]]
            or builder[7][0]!=["export","--output",str(scratch/"rootfs.tar"),cid]):
        raise Invalid("Internal export does not use the source image and exact created container")
    mode_kinds=[command_kind(args) for stage,args,_,_ in commands if stage=="modes"]
    if mode_kinds!=["info","ps","run","info","ps","container inspect","rm","ps"]*9:
        raise Invalid("Mode observations lack their exact original lifetime and cleanup calls")
    mode_views=iter(evidence/"modes"/f"{src}-{role}" for src in ("frozen","export","archive")
                    for role in ("learner","reference","verifier"))
    stage_sequence=[stage for stage,_,_,_ in commands]
    if stage_sequence!=["helper"]*len(helper)+["build"]*len(builder)+["modes"]*(len(commands)-len(helper)-len(builder)):
        raise Invalid("Internal Docker preparation stages are reordered")
    owned=[]
    for stage,args,_,directory in commands:
        if args[0] not in {"create","run"}:
            continue
        label=args[args.index("--label")+1]
        name=args[args.index("--name")+1]
        row=resources[label]
        if (not label.startswith(LABEL+"=") or row["stage"]!=stage or row["name"]!=name
                or row["listed"] or not row["initialized"] or not row["created"] or label in owned):
            raise Invalid("Internal Docker resource identity changed")
        view=evidence/"build" if stage=="build" else next(mode_views)
        if stage=="modes":
            stored=read(view/"RESULT.json")
            request=parse(args[-1])
            entry=VIEW_ENTRIES[view.name.split("-",1)[1]]
            if request["entry"]!=entry:
                raise Invalid("Mode command did not inspect the expected view entry")
            verify_mode_observations(stored["results"],view.name,entry)
            mount=args[args.index("--mount")+1]
            source=mount.removeprefix("type=bind,src=").removesuffix(",dst=/visible,readonly")
            if (not Path(source).is_absolute() or Path(source).name!=view.name
                    or request.get("view")!=view.name
                    or args!=mode_argv(source,label.split("=",1)[1],build["image_id"],request)
                    or stored["view_sha256"]!=identity(request)
                    or stored["results"]!=parse((directory/"stdout.bin").read_bytes())):
                raise Invalid("Mode result changed or does not use the exact bounded view command")
        entries=[(call,data) for observed_stage,call,_,data in commands if observed_stage==stage]
        lists=[(i,data) for i,(call,data) in enumerate(entries)
               if call==["ps","-aq","--no-trunc","--filter","label="+label]]
        i=next(i for i,(call,_) in enumerate(entries) if call==args)
        if len(lists)!=3 or not lists[0][0]<i<lists[1][0]<lists[2][0]:
            raise Invalid("Internal Docker object lacks pre-create and terminal cleanup observations")
        first,matches,last=[(data/"stdout.bin").read_text().split() for _,data in lists]
        if first or last or len(matches)!=1:
            raise Invalid("Internal Docker object is not exclusively resolved and clean")
        cleanup=read(view/"cleanup.json")
        if (cleanup["label"]!=label or cleanup["status"]!="confirmed" or cleanup["residual_ids"]!=[]
                or cleanup["matched_ids"]!=matches or cleanup["removed_ids"]!=matches
                or cleanup["id"]!=(cid if stage=="build" else None)
                or (stage=="build" and matches!=[cid])):
            raise Invalid("Container cleanup receipt differs from the recorded originals")
        for matched in matches:
            between=entries[lists[1][0]+1:lists[2][0]]
            if [a for a,_ in between]!=[["container","inspect",matched],["rm","-f",matched]] or not CID.fullmatch(matched):
                raise Invalid("Docker cleanup did not consume the exact owned container")
            detail,=parse((between[0][1]/"stdout.bin").read_text())
            if (detail["Id"]!=matched or detail["Name"]!="/"+name
                    or detail["Config"]["Labels"].get(LABEL)!=label.split("=",1)[1]):
                raise Invalid("Archived cleanup inspection does not verify container ownership")
        owned.append(label)
