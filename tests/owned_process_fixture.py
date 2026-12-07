"""Single-use recovery for anonymous children launched by the source tests."""
import os
import subprocess
import sys

from portable import stage_ledger
from portable.evidence_origin import OFFLINE, current
from portable.integrity import Blocked, Invalid


class OwnedProcessFixture:
    scope = None

    def __init__(self, root, script, timeout):
        self.root = root
        self.argv = [sys.executable, "-I", "-B", "-c", script]
        self.timeout = timeout
        self.armed = False
        self.owner = None

    def authorize(self, argv, cwd, env, timeout, output, receipt, owner_scratch):
        if (current() != OFFLINE or self.armed or not (
                sys.platform == "darwin" or sys.platform.startswith("linux"))):
            raise Blocked("Missing unused local offline process fixture authority")
        if (argv != self.argv or cwd != self.root or env or timeout != self.timeout
                or not 0 < timeout <= 8 or output.parent != self.root or receipt.parent != self.root
                or owner_scratch is not None):
            raise Invalid("Offline process fixture cannot authorize this launch")
        self.armed = True

    def pid(self, pid):
        if current() != OFFLINE or not self.armed:
            raise Blocked("Offline process fixture is not active")
        row = stage_ledger.process_identity(pid)
        if self.owner is None:
            if row["ppid"] != os.getpid() or pid != row["pgid"] or pid != row["session"]:
                raise Invalid("Offline fixture did not launch this session leader")
        elif row["session"] != self.owner["session"] or row["pgid"] != self.owner["pgid"]:
            raise Invalid("Offline fixture refused a process outside its owned session")
        return row

    def bind_owner(self, owner):
        if self.owner is not None or self.pid(owner["pid"]) != owner:
            raise Invalid("Offline fixture could not verify its new owner")
        self.owner = owner

    def members(self, owner):
        if owner != self.owner or not stage_ledger.same_instance(self.pid(owner["pid"]), owner):
            raise Invalid("Offline fixture refused to enumerate a different owner")
        return subprocess.check_output(
            ["/bin/ps", "-axo", "pid=,pgid=,stat="], text=True, timeout=3, env={})
