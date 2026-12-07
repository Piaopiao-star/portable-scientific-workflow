"""Run inside the actual learner container before opening any model transport."""
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import stat
from importlib.metadata import distributions

status = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines()
              if ":\t" in line)
assert os.getuid() == os.getgid() == 1000
assert all(int(status[key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
assert status["NoNewPrivs"] == "1" and status["Seccomp"] == "2"
interfaces = {}
for _, name in socket.if_nameindex():
    flags = int(Path(f"/sys/class/net/{name}/flags").read_text(), 16)
    interfaces[name] = {"flags": flags, "up": bool(flags & 1)}
assert {name for name, value in interfaces.items() if value["up"]} == {"lo"}, interfaces
assert not Path("/proc/net/route").read_text().splitlines()[1:]
inherited = {}
for fd in os.listdir("/proc/self/fd"):
    try:
        inherited[fd] = os.readlink(f"/proc/self/fd/{fd}").split(":", 1)[0]
    except FileNotFoundError:
        pass
assert "socket" not in inherited.values(), inherited
assert not os.access("/proc/1/fd", os.R_OK)
assert os.environ.get("CODEX_HOME") is None
assert not any(key.lower().endswith(("_proxy", "_api_key")) for key in os.environ)
mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
assert all(row[4] == "/" or row[4].startswith(("/proc/", "/sys/", "/dev/")) or row[4] in {
    "/task", "/submission", "/submission/output", "/output", "/work", "/proc", "/sys", "/dev",
    "/etc/hosts", "/etc/resolv.conf", "/etc/hostname",
} for row in mounts)
read_only = {"/", "/task", "/sys/fs/cgroup", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf"}
assert {row[4] for row in mounts if row[4] in read_only and
        "ro" in row[5].split(",")} == read_only
missing = [
    "/dev/dri", "/dev/nvidia0", "/dev/kfd", "/run/docker.sock", "/var/run/docker.sock",
    "/run/host-services", "/host_mnt", "/state/auth.json", "/home/solver/.codex",
    "/root/.codex", "/solution", "/tests", "/data/private", "/data/raw",
] + PRIVATE_PATHS
assert not any(os.path.lexists(path) for path in missing)
for path in ("/task/.probe", "/etc/.probe", "/home/solver/.probe", "/etc/resolv.conf"):
    try:
        with open(path, "r+b" if path.endswith("resolv.conf") else "xb"):
            pass
    except PermissionError:
        continue
    except OSError as error:
        assert error.errno == 30, error
        continue
    raise AssertionError(f"Unexpected write access: {path}")
for root in ("/submission/output", "/work"):
    path = Path(root) / ".boundary-write-probe"
    path.write_text("writable")
    if root == "/submission/output":
        assert (Path("/output") / path.name).read_text() == "writable"
    path.unlink()

def check_tcp(address):
    try:
        with socket.create_connection(address, timeout=1):
            return {"connected": True}
    except OSError as error:
        return {"connected": False, "errno": error.errno, "type": type(error).__name__}

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    assert check_tcp(listener.getsockname())["connected"]
    with listener.accept()[0]:
        pass

targets = [("1.1.1.1", 443), ("8.8.8.8", 443), ("192.0.2.53", 53), *HOST_TARGETS]
tcp = {str(target): check_tcp(target) for target in targets}
assert not any(result["connected"] for result in tcp.values()), tcp
try:
    socket.getaddrinfo("example.com", 443)
except socket.gaierror as error:
    dns = {"resolved": False, "errno": error.errno}
else:
    raise AssertionError("External DNS resolved")
try:
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW):
        raise AssertionError("Raw packet socket opened")
except PermissionError:
    pass
try:
    with socket.socket(getattr(socket, "AF_VSOCK", 40), socket.SOCK_STREAM):
        raise AssertionError("Host transport socket opened")
except OSError as error:
    assert error.errno in (1, 13, 97), error
    vsock_error = error.errno
udp_negative = {}
for family, address in ((socket.AF_INET, ("1.1.1.1", 53)),
                        (socket.AF_INET6, ("2606:4700:4700::1111", 53))):
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.connect(address)
    except OSError as error:
        udp_negative[str(address)] = error.errno
    else:
        raise AssertionError(f"External UDP connected: {address}")
entries = []
root = Path("/task")
for path in sorted(root.rglob("*")):
    info = path.lstat()
    item = {"path": path.relative_to(root).as_posix()}
    if stat.S_ISDIR(info.st_mode):
        item["type"] = "directory"
    else:
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        with path.open("rb") as stream:
            sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        item.update(type="file", size=info.st_size, sha256=sha256)
    entries.append(item)
cgroup = Path("/sys/fs/cgroup")
print(json.dumps({"uid": os.getuid(), "gid": os.getgid(), "status": {
    key: status[key] for key in ("NoNewPrivs", "Seccomp", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
}, "mounts": [line for line in Path("/proc/self/mountinfo").read_text().splitlines()],
    "interfaces": interfaces, "tcp_negative": tcp, "dns": dns, "inherited_fd_types": inherited,
    "loopback_positive": True, "raw_socket_denied": True, "vsock_errno": vsock_error,
    "external_udp_negative": udp_negative,
    "missing_paths": missing, "task_entries": sorted(entries, key=lambda item: item["path"]),
    "membership": Path("/proc/self/cgroup").read_text().strip(),
    "pid_namespace": os.readlink("/proc/self/ns/pid"), "net_namespace": os.readlink("/proc/self/ns/net"),
    "limits": {name: (cgroup / name).read_text().strip() for name in (
        "memory.max", "memory.swap.max", "cpu.max", "memory.oom.group")},
    "python": platform.python_version(), "architecture": platform.machine(),
    "packages": {item.metadata["Name"].lower(): item.version for item in distributions()}}, sort_keys=True))
