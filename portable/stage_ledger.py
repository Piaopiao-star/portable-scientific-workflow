"""Controller-owned phase records, bounded native processes and cleanup."""
import datetime as dt
import math
import os
from pathlib import Path
import signal
import subprocess
import time
import sys
from tempfile import TemporaryDirectory
from contextlib import contextmanager, nullcontext
from uuid import uuid4

from .evidence_origin import OFFLINE, current
from .integrity import Blocked, Invalid, identity, read, sha, write

DOMAIN = "controller-host-utc-monotonic-v1"


class OperationExit(RuntimeError):
    """SystemExit raised during work, after command-line parsing."""
    def __init__(self, original):
        super().__init__(str(original))
        self.original = original


def failure(error):
    original = error.original if isinstance(error, OperationExit) else error
    fields = {"error_type":type(original).__name__}
    if isinstance(original,(KeyboardInterrupt,InterruptedError)):
        return {"status":"cancelled","exit":130,**fields}
    if isinstance(original,Blocked):
        return {"status":"blocked","exit":3,**fields}
    code = 1
    if isinstance(original,SystemExit):
        value = original.code
        fields["error_code"] = value if value is None or type(value) in (int,str,bool) else str(value)
        if type(value) in (int,bool):
            code = value % 256 or 1
    elif isinstance(original, subprocess.CalledProcessError):
        value = original.returncode
        code = (128-value if value<0 else value) % 256 or 1
    return {"status":"failed","exit":code,**fields}


def raise_operation(error):
    if isinstance(error,SystemExit):
        raise OperationExit(error) from error
    raise error


def clock():
    return {"domain": DOMAIN, "utc": time.time(), "monotonic": time.monotonic()}


def elapsed(before, after):
    if any(row["domain"] != DOMAIN or not all(type(row[key]) in {int,float} and math.isfinite(row[key])
                                               for key in ("utc","monotonic")) for row in (before,after)):
        raise Invalid("Missing or invalid controller clock domain")
    utc = after["utc"] - before["utc"]
    mono = after["monotonic"] - before["monotonic"]
    if min(utc, mono) < 0 or abs(utc - mono) > 1:
        raise Invalid("Inconsistent controller clock window")
    return mono


def process_identity(pid):
    """Kernel process-instance witness, including start time at native precision."""
    if sys.platform.startswith("linux"):
        try:
            raw = Path(f"/proc/{pid}/stat").read_text()
        except FileNotFoundError as exc:
            raise ProcessLookupError(pid) from exc
        tail = raw.rsplit(")", 1)[1].split()
        return {"pid": pid, "ppid": int(tail[1]), "pgid": int(tail[2]), "session": int(tail[3]),
                "start": ["linux_ticks", int(tail[19])]}
    if sys.platform != "darwin":
        raise Blocked("Kernel process-instance provenance is unavailable on this platform")
    import ctypes

    class BSDInfo(ctypes.Structure):
        _fields_ = [(key, ctypes.c_uint32) for key in (
            "flags","status","xstatus","pid","ppid","uid","gid","ruid","rgid","svuid","svgid","rfu")] + [
            ("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32)] + [
            (key, ctypes.c_uint32) for key in ("nfiles","pgid","pjobc","tdev","tpgid","nice")] + [
            ("start_sec",ctypes.c_uint64),("start_usec",ctypes.c_uint64)]
    api = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    api.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    info = BSDInfo()
    if api.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info)) != ctypes.sizeof(info):
        if ctypes.get_errno() == 3:
            raise ProcessLookupError(pid)
        raise Blocked("Could not prove Darwin process-instance identity")
    session = os.getsid(pid)
    if info.pid != pid or info.start_sec <= 0:
        raise Blocked("Darwin process witness did not match the requested PID")
    return {"pid":pid, "ppid":info.ppid, "pgid":info.pgid, "session":session,
            "start":["darwin_timeval",info.start_sec,info.start_usec]}


def members(owner,recovery):
    output = recovery.members(owner)
    return sorted(int(pid) for pid, group, state in (line.split() for line in output.splitlines())
                  if int(group) == owner["pgid"] and not state.startswith("Z"))


def same_instance(left,right):
    return all(left[key]==right[key] for key in ("pid","pgid","session","start"))


def owned_members(owner,recovery=None):
    if recovery is None or recovery.owner!=owner:
        return None
    try:
        actual=recovery.pid(owner["pid"])
    except ProcessLookupError:
        return None
    if not same_instance(actual,owner) or owner["pid"]!=owner["pgid"] or owner["session"]!=owner["pid"]:
        return None
    rows=[]
    for pid in members(owner,recovery):
        if pid == owner["pid"]:
            continue
        try:
            instance=recovery.pid(pid)
        except ProcessLookupError:
            continue
        if instance["session"]!=owner["session"] or instance["pgid"]!=owner["pgid"]:
            return None
        rows.append(instance)
    return rows


def signal_instance(row,sig,recovery):
    """Signal a verified member, never a bare group ID after its owner disappears."""
    if hasattr(os,"pidfd_open") and hasattr(signal,"pidfd_send_signal"):
        try:
            fd=os.pidfd_open(row["pid"])
        except ProcessLookupError:
            return
        try:
            if same_instance(recovery.pid(row["pid"]),row):
                signal.pidfd_send_signal(fd,sig)
        except ProcessLookupError:
            return
        finally:
            os.close(fd)
    else:
        try:
            if same_instance(recovery.pid(row["pid"]),row):
                os.kill(row["pid"],sig)
        except ProcessLookupError:
            return


def drain(process,owner,seconds=8,*,recovery=None):
    start=clock()
    before=owned_members(owner,recovery)
    remaining=before
    if remaining:
        for sig in (signal.SIGTERM,signal.SIGKILL):
            if remaining is None:
                break
            for row in remaining:
                current_members=owned_members(owner,recovery)
                if current_members is None:
                    remaining=None
                    break
                if row in current_members:
                    signal_instance(row,sig,recovery)
            end=min(start["monotonic"]+seconds,time.monotonic()+2)
            while remaining and time.monotonic()<end:
                time.sleep(.04)
                remaining=owned_members(owner,recovery)
            if not remaining:
                break
    result={"clock_start":start,"clock_end":clock(),
            "initial_members":None if before is None else [row["pid"] for row in before],
            "remaining":None if remaining is None else [row["pid"] for row in remaining],
            "confirmed":remaining==[]}
    if result["confirmed"]:
        process.stdin.close()
        process.wait(timeout=max(.1,start["monotonic"]+seconds-time.monotonic()))
    return result


# The session leader stays alive after the worker exits, so no bare PID/PGID
# is ever re-acquired as a cleanup authority. Child stdout stays in the original log.
WARDEN = """
import json, os, pathlib, subprocess, sys
root=pathlib.Path(sys.argv[1])
def store(name,body):
    tmp=root/(name+'.tmp')
    tmp.write_text(json.dumps(body))
    tmp.rename(root/name)
store('startup',{'pid':os.getpid(),'pgid':os.getpgrp(),'session':os.getsid(0),'argv':sys.orig_argv})
if sys.stdin.buffer.read(1) != b'1':
    sys.exit(0)
p=subprocess.Popen(sys.argv[2:],stdin=subprocess.DEVNULL)
store('child',{'pid':p.pid})
store('exit',{'returncode':p.wait()})
sys.stdin.buffer.read(1)
"""


def warden_launch(program, scratch, argv):
    return [str(program),"-I","-B","-c",WARDEN,str(scratch),*argv]


def run_owned(argv, *, cwd, env, timeout, output, receipt, owner_scratch=None, recovery=None):
    if recovery is None:
        raise Blocked("Missing preapproved native recovery scope")
    if recovery.scope is None:
        if current()!=OFFLINE:
            raise Blocked("Offline process fixture cannot authorize a live launch")
        recovery.authorize(argv,cwd,env,timeout,output,receipt,owner_scratch)
    elif (recovery.scope["directory"]!=str(receipt.parent) or
          owner_scratch!=receipt.parent/".owner-launch"):
        raise Blocked("Native owner cannot use recovery from another attempt")
    started=clock()
    end=started["monotonic"]+timeout
    process=owner=worker=actual_exit=launcher=owner_observed=None
    launch_authorized=False
    primary=None
    cleanup={"confirmed":False,"reason":"process creation or identity not yet confirmed"}
    try:
        if owner_scratch is not None:
            owner_scratch.mkdir(mode=0o700)
        scratch_scope=(nullcontext(owner_scratch) if owner_scratch is not None else
                       TemporaryDirectory(dir=receipt.parent,prefix=".owner-"))
        with output.open("x") as log, scratch_scope as scratch:
            root=Path(scratch)
            def terminate(_signum,_frame):
                raise InterruptedError("Owned launcher received SIGTERM")
            flags=signal.signal(signal.SIGTERM,terminate)
            secondary=None
            try:
                launcher=warden_launch(Path(sys.executable).resolve(),scratch,argv)
                process=subprocess.Popen(launcher,
                    cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
                owner=recovery.pid(process.pid)
                recovery.bind_owner(owner)
                while not (root/"startup").is_file():
                    if process.poll() is not None:
                        raise Invalid("Owned launcher exited before reporting its actual startup")
                    if time.monotonic()>=end:
                        raise subprocess.TimeoutExpired(argv,timeout)
                    time.sleep(.01)
                owner_observed=read(root/"startup")
                expected_owner={key:owner[key] for key in ("pid","pgid","session")}
                if owner_observed!={**expected_owner,"argv":launcher}:
                    raise Invalid("Observed warden interpreter or invocation changed before launch")
                if time.monotonic()>=end:
                    raise subprocess.TimeoutExpired(argv,timeout)
                launch_authorized=True
                process.stdin.write(b"1")
                process.stdin.flush()
                while not (root/"exit").is_file():
                    if (root/"child").is_file() and worker is None:
                        child=read(root/"child")["pid"]
                        try:
                            worker=recovery.pid(child)
                        except ProcessLookupError:
                            pass
                    if process.poll() is not None:
                        raise Invalid("Owned launcher lost its session leader before completion")
                    if time.monotonic()>=end:
                        raise subprocess.TimeoutExpired(argv,timeout)
                    time.sleep(.015)
                actual_exit=read(root/"exit")["returncode"]
                if worker is None and (receipt.parent/"runtime-loaded.json").is_file():
                    observed=read(receipt.parent/"runtime-loaded.json")["process"]
                    if observed["pid"]==read(root/"child")["pid"] and observed["ppid"]==owner["pid"]:
                        worker=observed
                if actual_exit:
                    raise subprocess.CalledProcessError(actual_exit,argv)
            except BaseException as error:
                primary=error
                raise
            finally:
                if owner is not None:
                    try:
                        if launch_authorized:
                            # Never certify an empty session while the warden
                            # may still be in the middle of spawning its child.
                            handshake_end=time.monotonic()+2
                            while not (root/"child").is_file() and process.poll() is None:
                                if time.monotonic()>=handshake_end:
                                    process.stdin.close()
                                    raise Invalid("Owned child launch did not settle during cleanup")
                                time.sleep(.01)
                        cleanup=drain(process,owner,recovery=recovery)
                        if actual_exit is None and (root/"exit").is_file():
                            actual_exit=read(root/"exit")["returncode"]
                        if (root/"startup").is_file():
                            owner_observed=read(root/"startup")
                    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
                        cleanup={"confirmed":False,"reason":str(error),"error_type":type(error).__name__}
                        secondary=error
                signal.signal(signal.SIGTERM,flags)
                if secondary:
                    if primary is None:
                        raise secondary
                    primary.add_note(f"Cleanup separately failed: {secondary}")
            if not cleanup["confirmed"] or cleanup["initial_members"]:
                raise Invalid("Native launcher left an owned process group running")
            # Cleanup has its own bound; it does not extend the child's budget.
    except BaseException as error:
        primary=error
        raise
    finally:
        record={"execution_origin":current(),"argv":argv,"pid":owner["pid"] if owner else None,
                "pgid":owner["pgid"] if owner else None,"session_leader":owner["session"] if owner else None,
                "owner":owner,"worker":worker,"launcher_argv":launcher,"exit":actual_exit,
                "owner_observed":owner_observed,
                "recovery_scope_sha256":identity(recovery.scope) if recovery.scope else None,
                "error_type":type(primary).__name__ if primary else None,
                "started":started,"ended":clock(),"supervisor_limit_seconds":timeout,"cleanup":cleanup}
        try:
            write(receipt,record)
        except (OSError,ValueError) as error:
            if primary is None:
                raise
            primary.add_note(f"Could not persist owner receipt: {error}")
            print(f"owner receipt write failed: {error}",file=sys.stderr)


def require_clean(roots):
    for root in roots:
        if not root.is_dir():
            continue
        paths=(*root.glob("**/*-owned.json"), *root.glob("**/native-cleanup.json"))
        if root.name=="cleanup-index":
            paths=(*paths,*root.glob("*.json"))
        for path in paths:
            row = read(path)
            cleanup = row.get("cleanup", row)
            if cleanup.get("confirmed") is not True:
                raise Blocked(f"Owned process or Engine cleanup remains unconfirmed: {path.name}")


@contextmanager
def phase(root, name, *, binding, remaining=()):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = root / f"{name}-{uuid4().hex}.json"
    record = {"phase":name,"binding":binding,"started":clock(),"execution_origin":current(),
              "status":"running","exit":None,"evidence":"unknown","cleanup":"unknown",
              "reward":None,"reward_valid":None,
              "remaining_phases":{key:{"status":"not_run","because":name} for key in remaining}}
    try:
        write(path, record)
    except SystemExit as error:
        raise_operation(error)
    primary=None
    try:
        yield record
    except BaseException as error:
        primary=error
        record.update(failure(error),reason=str(error)[:500])
        if getattr(error,"__notes__",None):
            record["secondary_errors"]=[note[:500] for note in error.__notes__]
        raise_operation(error)
    else:
        if record["status"]=="running":
            record.update(status="completed",exit=record["exit"] if record["exit"] is not None else 0)
        elif record["status"]!="completed" and not record["exit"]:
            record["exit"]=1
    finally:
        record["ended"] = clock()
        try:
            record["elapsed_seconds"] = elapsed(record["started"], record["ended"])
            write(path,record)
        except BaseException as error:
            print(f"controller ledger could not close {name}: {type(error).__name__}",file=sys.stderr)
            if primary is None:
                raise_operation(error)
            primary.add_note(f"Phase ledger separately failed: {error}")
