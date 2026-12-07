"""Controller-owned phase records, bounded native processes and cleanup."""
import datetime as dt
import math
import os
from pathlib import Path
import signal
import subprocess
import time
from contextlib import contextmanager
from uuid import uuid4

from .evidence_origin import current
from .integrity import Blocked, Invalid, read, sha, write

DOMAIN = "controller-host-utc-monotonic-v1"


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


def members(pgid):
    output = subprocess.check_output(["/bin/ps", "-axo", "pid=,pgid=,stat="], text=True, timeout=3)
    return sorted(int(pid) for pid, group, state in (line.split() for line in output.splitlines())
                  if int(group) == pgid and not state.startswith("Z"))


def drain(process, seconds=8):
    start = clock()
    process.poll()
    before = members(process.pid)
    if before:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                break
            end = min(start["monotonic"] + seconds, time.monotonic() + 2)
            while time.monotonic() < end:
                process.poll()
                if not members(process.pid):
                    break
                time.sleep(0.04)
            if not members(process.pid):
                break
    remaining = members(process.pid)
    return {"clock_start":start,"clock_end":clock(),"initial_members":before,
            "remaining":remaining,"confirmed":not remaining}


def run_owned(argv, *, cwd, env, timeout, output, receipt):
    started = clock()
    process, failure = None, None
    cleanup = {"confirmed":False, "reason":"process creation or identity not yet confirmed"}
    try:
        with output.open("x") as log:
            flags = signal.getsignal(signal.SIGTERM)
            def terminate(_signum, _frame):
                raise InterruptedError("Owned launcher received SIGTERM")
            signal.signal(signal.SIGTERM, terminate)
            try:
                process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=log,
                                           stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    process.wait(timeout=max(0, started["monotonic"] + timeout - time.monotonic()))
                    if process.returncode:
                        raise subprocess.CalledProcessError(process.returncode, argv)
                finally:
                    cleanup = drain(process)
            finally:
                signal.signal(signal.SIGTERM, flags)
        if not cleanup["confirmed"] or cleanup["initial_members"]:
            raise Invalid("Native launcher left an owned process group running")
        if elapsed(started, clock()) >= timeout:
            raise subprocess.TimeoutExpired(argv, timeout)
    except BaseException as error:
        failure = type(error).__name__
        raise
    finally:
        write(receipt, {"execution_origin":current(),"argv":argv,"pid":process.pid if process else None,
                        "pgid":process.pid if process else None,"session_leader":process.pid if process else None,
                        "exit":process.returncode if process else None, "error_type":failure,
                        "started":started,"ended":clock(),"supervisor_limit_seconds":timeout,"cleanup":cleanup})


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
    write(path, record)
    try:
        yield record
    except BaseException as error:
        if isinstance(error,KeyboardInterrupt):
            status,exit_code="cancelled",130
        elif isinstance(error,Blocked):
            status,exit_code="blocked",3
        elif isinstance(error,SystemExit) and type(error.code) is int:
            status,exit_code="failed",error.code
        else:
            status,exit_code="failed",1
        record.update(status=status,exit=exit_code,error_type=type(error).__name__,reason=str(error)[:500])
        raise
    else:
        record.update(status="completed",exit=record.get("exit") if record.get("exit") is not None else 0)
    finally:
        record["ended"] = clock()
        try:
            record["elapsed_seconds"] = elapsed(record["started"], record["ended"])
            write(path,record)
        except (OSError,ValueError) as error:
            import sys

            print(f"controller ledger could not close {name}: {type(error).__name__}",file=sys.stderr)
            raise
