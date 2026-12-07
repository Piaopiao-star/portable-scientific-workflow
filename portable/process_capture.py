"""Capture actual process instances for the isolated Harbor and Docker launchers."""
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from uuid import uuid4

from .integrity import Blocked, Invalid, sha, write
from .stage_ledger import clock, process_identity, same_instance


def darwin_children(pid):
    api=ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    api.proc_listchildpids.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_int]
    number=api.proc_listchildpids(pid,None,0)
    if number<0:
        raise ProcessLookupError(pid)
    array=(ctypes.c_int*(number+16))()
    amount=api.proc_listchildpids(pid,array,ctypes.sizeof(array))
    if amount<0:
        raise ProcessLookupError(pid)
    return [pid for pid in array if pid>0][:amount]


def darwin_program(pid):
    proc=ctypes.CDLL("/usr/lib/libproc.dylib",use_errno=True)
    proc.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]
    result=ctypes.create_string_buffer(4096)
    if proc.proc_pidpath(pid,result,len(result))<=0:
        raise ProcessLookupError(pid)
    path=Path(os.fsdecode(result.value)).resolve(strict=True)
    return path


def darwin_argv(pid):
    libc=ctypes.CDLL(None,use_errno=True)
    libc.sysctl.argtypes=[ctypes.POINTER(ctypes.c_int),ctypes.c_uint,ctypes.c_void_p,
                         ctypes.POINTER(ctypes.c_size_t),ctypes.c_void_p,ctypes.c_size_t]
    mib=(ctypes.c_int*3)(1,49,pid)
    result=ctypes.create_string_buffer(262144)
    size=ctypes.c_size_t(len(result))
    if libc.sysctl(mib,len(mib),result,ctypes.byref(size),None,0):
        raise ProcessLookupError(pid)
    data=result.raw[:size.value]
    argc=int.from_bytes(data[:4],byteorder="little",signed=True)
    _,_,tail=data[4:].partition(b"\0")
    if argc<=0 or argc>2048 or not tail:
        raise Invalid("Cannot prove actual Darwin child argv")
    values=tail.lstrip(b"\0").split(b"\0",argc)
    if len(values)<=argc:
        raise Invalid("Truncated Darwin child argv")
    return [os.fsdecode(x) for x in values[:argc]]


def observe_plugin(pid,parent,plugin,invocation,seen):
    from .runtime_binding import executable

    for child in darwin_children(pid):
        if child in seen:
            continue
        try:
            identity=process_identity(child)
            if identity["ppid"]!=pid or darwin_program(child)!=Path(plugin["path"]):
                continue
            argv=darwin_argv(child)
            if not same_instance(identity,process_identity(child)):
                continue
        except (FileNotFoundError,ProcessLookupError):
            continue
        approved=executable(plugin["path"])
        if approved!=plugin:
            raise Invalid("Resolved Compose child binary changed")
        seen[child]={"instance":identity,"role":"compose","program":approved,"argv":argv,
                     "resolved_argv0":str(darwin_program(child)), "invocation":invocation}


@contextmanager
def instrument(root,phase,*,approval,outer_program):
    from .evidence_origin import current
    from .native_loader import check_search
    from .runtime_binding import executable, system_program, system_program_argv

    original=subprocess.Popen
    records=[]
    outer=process_identity(os.getpid())
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    attempts=[]
    direct=[]
    scope=sha(root.parent/"execution-binding.json")
    docker_path=Path(approval["programs"]["docker"]["path"])
    plugin=approval["programs"]["compose"]
    system=approval["system_programs"]
    interpreter=approval["owner_program"]
    class BoundPopen(original):
        def __init__(self, args, *pos, **kwargs):
            if isinstance(args,(str,bytes)) or kwargs.get("shell") or kwargs.get("preexec_fn"):
                raise Invalid("Unbound shell launch in native controller")
            argv=[os.fsdecode(x) for x in args]
            env=kwargs.get("env") or os.environ
            check_search(env)
            name=os.fsdecode(kwargs.get("executable") or argv[0])
            selected=Path(shutil.which(name,path=env.get("PATH")) or name)
            path=selected.resolve(strict=True)
            if (phase=="harbor" and str(selected) in system
                    and system_program_argv(str(selected),argv[0],str(path))):
                actual=system_program(path,approved=system[str(selected)])
                role="system"
            elif phase=="shim" and path==docker_path:
                actual=executable(path)
                role="docker"
            elif phase=="harbor" and path==Path(outer_program["path"]):
                actual=executable(path)
                if actual!=outer_program:
                    raise Invalid("Resolved native Docker shim changed")
                role="shim"
            else:
                raise Invalid("Unapproved native subprocess executable: "+str(selected))
            if role=="docker" and actual!=approval["programs"]["docker"]:
                raise Invalid("Resolved native Docker child changed")
            record_path=root/f"{uuid4().hex}.json"
            step=uuid4().hex
            started=clock()
            super().__init__(args,*pos,**kwargs)
            try:
                witness=process_identity(self.pid)
                if witness["ppid"]!=outer["pid"]:
                    raise Invalid("Subprocess launch did not belong to its recorded parent")
            except ProcessLookupError as error:
                raise Blocked("Actual subprocess instance disappeared before launch observation") from error
            row={"instance":witness,"role":role,"program":actual,"argv":argv,
                 "resolved_argv0":str(path),"invocation":step}
            # Direct-child record is fixed before the terminal subprocess consumer.
            records.append(row)
            event={"execution_origin":current(),"scope_sha256":scope,"parent":outer,
                   "child":row,"nested":[],"start":started}
            direct.append((record_path,self,event))
            write(record_path,event)
            if role=="docker" and argv[1:2]==["compose"]:
                stop=threading.Event()
                seen={}
                failures=[]
                def monitor():
                    while not stop.is_set():
                        try:
                            observe_plugin(self.pid,witness,plugin,step,seen)
                        except ProcessLookupError:
                            return
                        except Exception as error:
                            failures.append(error)
                            return
                        stop.wait(.003)
                thread=threading.Thread(target=monitor,daemon=True)
                attempts.append((event,stop,thread,seen,failures))
                thread.start()
    subprocess.Popen=BoundPopen
    primary=None
    try:
        yield records
    except BaseException as error:
        primary=error
        raise
    finally:
        subprocess.Popen=original
        incomplete=False
        for _,stop,*_rest in attempts:
            stop.set()
        for event,stop,thread,seen,failures in attempts:
            thread.join(timeout=2)
            event["nested"]=list(seen.values())
            incomplete |= thread.is_alive() or bool(failures) or not seen
        for path,process,event in direct:
            try:
                status=process.poll()
                complete={**event,"exit":status,"end":clock()}
                write(path,complete)
                incomplete |= status is None
            except (OSError,ValueError,RuntimeError) as error:
                if primary is None:
                    raise
                primary.add_note(f"Subprocess record separately failed: {error}")
        if incomplete and primary is None:
            raise Blocked("Compose launch has no complete resolved child process witness")
