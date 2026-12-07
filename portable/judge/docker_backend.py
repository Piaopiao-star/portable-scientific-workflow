"""Mac Docker Desktop implementation of the r2 learner boundary."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from uuid import uuid4

from portable.images import learner_docker_host
from portable.profiles import backend_contract, from_seal

from judge_run import OUTPUT_BYTES, RunError, kill_group, manifest
from judge_resources import (
    LearnerLimitExceeded, MEMORY_BYTES, ResourceSetupError, SUBMISSION_OUTPUT_BYTES, output_bytes,
)

HERE = Path(__file__).resolve().parent
LABEL = "org.scienceharbor.local-judge-attempt"
PYTHON = "/usr/local/bin/python3"
ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/work", "TMPDIR": "/work",
    "MPLBACKEND": "Agg", "MPLCONFIGDIR": "/work/.matplotlib", "PYTHONNOUSERSITE": "1",
    **dict.fromkeys(("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
                     "NUMEXPR_NUM_THREADS"), "1"),
}
# Linux protects namespace PID 1 against signals from this namespace unless
# it registered a handler. The init carries no credentials or control channel.
INIT = """import ctypes, signal, time
if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
    raise SystemExit("PR_SET_DUMPABLE failed")
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
while True:
    time.sleep(3600)
"""
SWEEP = """import os, signal, time
from pathlib import Path
self_pid = os.getpid()
for _ in range(100):
    try:
        os.kill(-1, signal.SIGKILL)
    except ProcessLookupError:
        pass
    others = [row for row in os.listdir("/proc") if row.isdecimal() and int(row) not in (1, self_pid)]
    if not others:
        print("empty")
        break
    time.sleep(0.01)
else:
    raise SystemExit("learner PID namespace did not become empty")
"""
MEMEVENTS = "/sys/fs/cgroup/memory.events.local"


def public_manifest(root):
    return [{key: value for key, value in item.items() if key != "mode"} for item in manifest(root)]


class DockerShell:
    def __init__(self, stage, output, public, *, fixture=False, memory=MEMORY_BYTES,
                 submission_limit=SUBMISSION_OUTPUT_BYTES, build, route_evidence=None, run_id=None, delivery_run=None):
        if not fixture and (memory, submission_limit) != (MEMORY_BYTES, SUBMISSION_OUTPUT_BYTES):
            raise RunError("Formal Docker limits are fixed")
        self.profile = from_seal(build)
        self.image_id = build["image_id"]
        self.expected_image = build["inspector"]
        self.required_packages = build["science_package_versions"]
        self.cleanup = {"matched_ids": [], "residual_ids": None}
        self.stage = stage
        self.submission = output
        self.output_dir = output / "output"
        self.public = public
        self.scratch = stage / "scratch"
        self.memory = memory
        self.submission_limit = submission_limit
        self.token = uuid4().hex
        self.name = "science-judge-" + self.token
        self.cid = None
        self.removed = False
        self.boundary = {}
        self.commands = []
        self.calls = []
        self.last_status = None
        self.docker = shutil.which("docker")
        if not self.docker:
            raise RunError("Docker executable not found")
        self.expected_engine_id = build["docker_engine_id"]
        self.config = stage / "docker-config"
        self.config.mkdir(mode=0o700)
        self.scratch.mkdir(mode=0o777)
        self.scratch.chmod(0o777)
        for target in (self.submission, self.output_dir):
            target.mkdir(mode=0o777)
            target.chmod(0o777)
        self.prefix = [self.docker, "--config", str(self.config), "--host", learner_docker_host()]
        self.public_boundary = None
        if self.profile.docker_network == "bridge":
            from .public_boundary import PublicBoundary, route_scope

            if route_evidence is None:
                raise RunError("Public Docker attempt requires a retained route evidence directory")
            binding=route_scope(source=build["source"],profile=self.profile.receipt(),backend=backend_contract(self.profile),
                                run_id=run_id,stage=None,engine=self.expected_engine_id,
                                task_identity=build["task_identity"],attempt=self.token)
            self.public_boundary = PublicBoundary(self.docker_call, stage, self.token,
                                                  route_evidence=route_evidence,route_binding=binding,delivery_run=delivery_run)

    def command(self, *args):
        cmd = [*self.prefix, *args]
        self.commands.append(cmd)
        return cmd

    def docker_call(self, *args, check=True, timeout=8):
        return subprocess.run(self.command(*args), text=True, capture_output=True, timeout=timeout,
                              check=check, env={"PATH": "/usr/bin:/bin"})

    def __enter__(self):
        try:
            info = json.loads(self.docker_call("info", "--format", "{{json .}}").stdout)
            if info.get("ID") != self.expected_engine_id:
                raise RunError("Learner socket no longer matches the audited Docker engine")
            require = (info["OSType"], info["Architecture"], info["CgroupVersion"], info["MemoryLimit"])
            if require != ("linux", "aarch64", "2", True) or info["MemTotal"] < MEMORY_BYTES:
                raise RunError(f"Unsupported Docker engine: {require!r}")
            self.boundary["engine"] = {key: info[key] for key in (
                "ServerVersion", "CgroupDriver", "CgroupVersion", "OSType", "Architecture",
                "MemTotal", "NCPU", "MemoryLimit", "SecurityOptions",
            )}
            if "name=seccomp,profile=builtin" not in info["SecurityOptions"]:
                raise RunError("Docker builtin seccomp is not active")
            image, = json.loads(self.docker_call("image", "inspect", self.image_id).stdout)
            expected = self.expected_image
            observed = {key: image[key] for key in expected}
            if observed != expected or image["Config"].get("Volumes"):
                raise RunError("The available science image differs from the pinned image")
            self.boundary["image"] = observed
            mounts = []
            for source, destination, mode in (
                (self.public, "/task", "readonly"), (self.submission, "/submission", ""),
                (self.output_dir, "/submission/output", ""), (self.output_dir, "/output", ""),
                (self.scratch, "/work", ""),
            ):
                if any(ch in str(source) for ch in ",\n\r"):
                    raise RunError("Unsupported bind path")
                binding = f"type=bind,src={source},dst={destination},bind-propagation=rprivate"
                mounts += ["--mount", f"{binding},{mode}" if mode else binding]
            net = self.profile.docker_network
            extra_mounts = set()
            if self.public_boundary is not None:
                network = self.public_boundary.start()
                net = "container:" + network.owner
                if any(ch in str(network.addresses) for ch in ",\n\r"):
                    raise RunError("Unsupported DNS bind path")
                mounts.extend(["--mount", f"type=bind,src={network.addresses},dst=/etc/resolv.conf,readonly"])
                extra_mounts.add(("bind", str(network.addresses), "/etc/resolv.conf", False))
            result = self.docker_call(
                "create", "--name", self.name, "--label", f"{LABEL}={self.token}",
                "--pull", "never", "--platform", "linux/arm64",
                "--network", net, "--cgroupns", "private", "--ipc", "private",
                "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--read-only", "--restart", "no", "--log-driver", "none", "--pids-limit", "512",
                "--memory", str(self.memory), "--memory-swap", str(self.memory), "--cpus", "4",
                *mounts, "--workdir", "/submission", "--entrypoint", PYTHON, self.image_id,
                "-I", "-c", INIT,
            )
            self.cid = result.stdout.strip()
            if not re.fullmatch("[a-f0-9]{64}", self.cid):
                raise RunError("Invalid Docker container ID")
            self.docker_call("start", self.cid)
            inspected = self.inspected()
            host = inspected["HostConfig"]
            self.boundary["container"] = {
                "id": self.cid, "image": inspected["Image"], "user": inspected["Config"]["User"],
                "attempt_token": self.token,
                "host_config": host, "mounts": inspected["Mounts"], "network": inspected["NetworkSettings"],
            }
            if (inspected["Image"] != self.image_id or inspected["Config"]["User"] != "1000:1000"
                    or host["Privileged"] or host["PidMode"] not in ("", "private")
                    or host["IpcMode"] != "private" or host["CgroupnsMode"] != "private"
                    or host["CapDrop"] != ["ALL"] or host["CapAdd"]
                    or not host["ReadonlyRootfs"] or host["Devices"] or host["DeviceRequests"]
                    or host["NetworkMode"] != net or host["PortBindings"]
                    or host["SecurityOpt"] != ["no-new-privileges"]
                    or (host["Memory"], host["MemorySwap"], host["NanoCpus"]) != (
                        self.memory, self.memory, 4_000_000_000)
                    or set(inspected["NetworkSettings"]["Networks"] or {}) != (set() if self.public_boundary else {"none"})):
                raise RunError("Docker effective boundary configuration differs from contract")
            observed = {(mount["Type"], mount["Source"], mount["Destination"], mount["RW"])
                        for mount in inspected["Mounts"]}
            if observed != {("bind", str(self.public), "/task", False),
                            ("bind", str(self.submission), "/submission", True),
                            ("bind", str(self.output_dir), "/submission/output", True),
                            ("bind", str(self.output_dir), "/output", True),
                            ("bind", str(self.scratch), "/work", True)} | extra_mounts:
                raise RunError("Unexpected Docker mounts")
            return self
        except BaseException as primary:
            try:
                self.close()
            except BaseException as cleanup_error:
                primary.add_note(f"Docker cleanup separately failed: {cleanup_error}")
            raise

    def inspected(self):
        value, = json.loads(self.docker_call("inspect", self.cid).stdout)
        if value["Config"]["Labels"].get(LABEL) != self.token:
            raise RunError("Unexpected Docker attempt ownership")
        return value

    def close(self):
        try:
            self.close_learner()
        finally:
            if self.public_boundary is not None:
                try:
                    self.public_boundary.close()
                finally:
                    self.cleanup["public_boundary"] = self.public_boundary.cleanup

    def close_learner(self):
        # Query by the unique token, including when docker create timed out
        # before returning its ID. Never remove by a shared label or by name.
        listing = self.docker_call("ps", "-aq", "--no-trunc", "--filter", f"label={LABEL}={self.token}")
        ids = listing.stdout.splitlines()
        self.cleanup["matched_ids"] = ids
        for cid in ids:
            if not re.fullmatch("[a-f0-9]{64}", cid):
                raise RunError("Invalid exact ID during cleanup")
            self.cid = cid
            inspected = self.inspected()
            self.last_status = inspected["State"]
            self.docker_call("rm", "-f", cid)
        remaining = self.docker_call("ps", "-aq", "--no-trunc", "--filter", f"label={LABEL}={self.token}").stdout
        self.cleanup["residual_ids"] = remaining.splitlines()
        self.removed = not self.cleanup["residual_ids"]
        if not self.removed:
            raise RunError("Could not verify attempt container removal")

    def __exit__(self, *exc):
        try:
            self.close()
        except BaseException as cleanup_error:
            if exc[1] is None:
                raise
            exc[1].add_note(f"Docker cleanup separately failed: {cleanup_error}")

    def exec_argv(self, *args, stdin=False):
        return ["exec", *(["-i"] if stdin else []), "--user", "1000:1000", self.cid,
                "/usr/bin/env", "-i", *(f"{key}={value}" for key, value in ENV.items()), *args]

    def events(self, *, attempt=None):
        timeout = min(8, attempt.remaining("docker_memory_event_read")) if attempt else 8
        try:
            result = self.docker_call(*self.exec_argv("/bin/cat", MEMEVENTS), timeout=timeout)
        except subprocess.TimeoutExpired:
            if attempt:
                attempt.remaining("docker_memory_event_read")
            raise
        return {key: int(value) for key, value in map(str.split, result.stdout.splitlines())}

    def sweep(self):
        result = self.docker_call(*self.exec_argv(PYTHON, "-I", "-c", SWEEP))
        if result.stdout.strip() != "empty":
            raise RunError("Could not verify end-of-call cleanup")
        return True

    def main_identity(self):
        row = self.inspected()
        state = row["State"]
        if row["Id"] != self.cid:
            raise RunError("Public learner main changed its container identity")
        return {"id": row["Id"], "pid": state["Pid"], "started_at": state["StartedAt"], "running": state["Running"]}

    def audit(self, *, missing=(), host_targets=()):
        source = f"PRIVATE_PATHS = {list(missing)!r}\n"
        from .public_probe import probe_source

        script = probe_source((HERE / "probe.py").read_text(), network=self.profile.docker_network)
        before = None
        local_canary = nullcontext(None)
        if self.public_boundary is not None:
            from .public_boundary import RESOLVER, host_canary, require_lease_budget
            from portable.integrity import Blocked
            from portable.network_controls import host_request_web, issue_pin, verify_pin

            window = {"before": self.main_identity(), "clock_before": {"utc": time.time(), "monotonic": time.monotonic()}}
            self.boundary["public_live_window"] = window
            pin = verify_pin(issue_pin())
            window["pin"] = pin
            require_lease_budget(pin, utc=time.time(), monotonic=time.monotonic(), seconds=20)
            window["host_web"] = host_request_web(pin)
            if any(not row["connected"] or row.get("status") != 200 for row in window["host_web"]):
                raise Blocked("The fixed authenticated public web host controls are unavailable")

            holder = self.public_boundary
            source += (f"BOUNDARY_RESOLVER = {RESOLVER!r}\nBOUNDARY_DENY = {holder.denied!r}\n"
                       f"BOUNDARY_GATEWAY = {holder.gateway!r}\nBOUNDARY_PIN = {pin!r}\n")
            before = holder.counter()
            local_canary = host_canary(holder)
        with local_canary as protected_host:
            targets = [*host_targets, *([protected_host] if protected_host else [])]
            source += f"HOST_TARGETS = {targets!r}\n"
            args = {"command": "exec python3 -I - <<'PYTHON'\n" + source + script + "\nPYTHON"}
            if self.public_boundary is not None:
                require_lease_budget(pin, utc=time.time(), monotonic=time.monotonic(), seconds=12)
                args["timeout_seconds"] = 10
            result = self.run(args, audit=True)
        if result["exit_code"] != 0 or result["timed_out"]:
            raise RunError(f"Docker boundary probe failed: {result['output']}")
        probe = json.loads(result["output"])
        cpu_quota, cpu_period = map(int, probe["limits"]["cpu.max"].split())
        if (int(probe["limits"]["memory.max"]) != self.memory or probe["limits"]["memory.swap.max"] != "0"
                or cpu_quota != 4 * cpu_period or probe["membership"] != "0::/"
                or probe["architecture"] != "aarch64" or not probe["python"].startswith("3.12.")
                or public_manifest(self.public) != probe["task_entries"]):
            raise RunError("Learner kernel boundary, runtime or public inventory mismatch")
        if any(probe["packages"].get(name.lower().replace("_", "-")) != version
               for name, version in self.required_packages.items()):
            raise RunError("Learner package versions differ from the audited build lock")
        self.boundary["probe"] = probe
        if self.public_boundary is not None:
            transport = self.public_boundary.verify_probe(probe, before, window, self.main_identity)
            if str(protected_host) not in probe["tcp_negative"]:
                raise RunError("Fresh public learner did not exercise its actual Mac host canary")
            self.boundary["public_transport"] = {**transport, "host_canary": {"endpoint": protected_host,
                                                  "host_positive": True, "learner_denied": True}}
        return self.boundary

    def check_output(self):
        if self.output_dir.is_symlink() or not self.output_dir.is_dir():
            raise LearnerLimitExceeded("submission_output_invalid", {"path": "output"})
        try:
            observed = output_bytes(self.submission)
        except PermissionError as error:
            raise LearnerLimitExceeded("submission_output_invalid", {"error": str(error)}) from None
        if observed > self.submission_limit:
            raise LearnerLimitExceeded("submission_output_bytes", {
                "observed_bytes": observed, "limit_bytes": self.submission_limit,
            })
        return observed

    def freeze(self, attempt):
        if not self.removed:
            raise RunError("Artifacts can only freeze after verified container removal")
        attempt.remaining("before_output_freeze")
        total = self.check_output()
        try:
            submission = manifest(self.submission)
        except (RunError, PermissionError) as error:
            raise LearnerLimitExceeded("submission_output_invalid", {"error": str(error)}) from None
        output = [{**item, "path": item["path"].removeprefix("output/")}
                  for item in submission if item["path"].startswith("output/")]
        attempt.remaining("after_output_freeze")
        return total, submission, output

    def run(self, arguments, *, attempt=None, audit=False):
        if not isinstance(arguments, dict) or arguments.keys() - {"command", "timeout_seconds"}:
            raise RunError("Invalid shell arguments")
        source = arguments.get("command")
        timeout = arguments.get("timeout_seconds", 300)
        if not isinstance(source, str):
            raise RunError("Expected a Bash command string")
        if type(timeout) is not int or not 1 <= timeout <= self.profile.seconds:
            raise RunError(f"timeout_seconds must be an integer from 1 to {self.profile.seconds}")
        started = time.monotonic()
        if attempt:
            attempt.remaining("before_tool")
            if self.public_boundary is not None:
                self.public_boundary.check_live(attempt)
                attempt.remaining("after_public_policy_check")
        deadline = min(started + timeout, attempt.end) if attempt else started + timeout
        before = self.events(attempt=attempt)
        process = None
        data = bytearray()
        truncated = timed_out = False
        with tempfile.TemporaryFile(dir=self.stage) as stdin:
            stdin.write(source.encode())
            stdin.seek(0)
            try:
                if deadline <= time.monotonic():
                    timed_out = True
                else:
                    process = subprocess.Popen(
                        self.command(*self.exec_argv("/bin/bash", "--noprofile", "--norc", "-s", stdin=True)),
                        stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        start_new_session=True, env={"PATH": "/usr/bin:/bin"},
                    )
                    with selectors.DefaultSelector() as selector:
                        selector.register(process.stdout, selectors.EVENT_READ)
                        next_route_read = time.monotonic() + 1
                        while True:
                            now = time.monotonic()
                            left = deadline - now
                            if left <= 0:
                                timed_out = True
                                break
                            if self.public_boundary is not None and attempt and now >= next_route_read:
                                if self.public_boundary.observe_routes("public-tool-poll",attempt) != self.public_boundary.routes:
                                    raise ResourceSetupError("Mac route table changed during public learner execution")
                                next_route_read = time.monotonic() + 1
                            pause = (min(left, max(0.001, next_route_read - now))
                                     if self.public_boundary is not None and attempt else left)
                            if not selector.select(pause):
                                continue
                            block = os.read(process.stdout.fileno(), 65536)
                            if not block:
                                break
                            available = OUTPUT_BYTES - len(data)
                            data.extend(block[:available])
                            truncated |= len(block) > available
                    if not timed_out:
                        try:
                            process.wait(timeout=max(0, deadline - time.monotonic()))
                        except subprocess.TimeoutExpired:
                            timed_out = True
            finally:
                if process is not None:
                    if process.poll() is None:
                        kill_group(process)
                    process.stdout.close()
        # Docker exec client teardown alone does not kill container processes.
        # Sweep the private PID namespace and verify it is empty apart from PID 1.
        cleaned = False
        try:
            cleaned = self.sweep()
            after = self.events()
            delta = {key: value - before[key] for key, value in after.items()}
        except (subprocess.SubprocessError, OSError, RunError):
            state = self.inspected()["State"]
            self.last_status = state
            if state["OOMKilled"]:
                raise LearnerLimitExceeded("learner_memory", {"docker_state": state}) from None
            # RunError becomes a recoverable RPC tool result. Cleanup failure
            # invalidates the entire attempt and must never allow another tool.
            raise ResourceSetupError("Docker learner cleanup or cgroup readback failed") from None
        code = process.returncode if process is not None else None
        record = {
            "exit_code": code, "timed_out": timed_out, "truncated": truncated,
            "output": data.decode("utf-8", errors="replace"), "memory_events_delta": delta,
            "pid_namespace_sweep_passed": cleaned, "absolute_deadline": deadline,
            "tool_seconds": time.monotonic() - started,
            "termination": "oom" if delta.get("oom_kill", 0) else "timeout" if timed_out else "exit",
        }
        self.calls.append({"command": "trusted boundary probe" if audit else source, **record})
        if delta.get("oom_kill", 0):
            raise LearnerLimitExceeded("learner_memory", {
                "limit_bytes": self.memory, "exit_code": code, "memory_events_delta": delta,
            })
        if attempt:
            attempt.remaining("after_tool")
        self.check_output()
        return record
