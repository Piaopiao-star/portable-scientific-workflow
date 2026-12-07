"""Capture native Harbor engineering evidence independently of its reward."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import inspect as python_inspect
import json
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from .evidence_origin import require_origin
from .integrity import Blocked, Invalid, identity, parse, read, sha, write
from .native_build import verify_native_build, verify_sidecar_image
from .network_controls import (CONTAINER_CLOCK, HOST, METHOD, TARGETS, clock_sample, host_request_batch, host_window,
                               issue_pin, pinned_request, pinned_tls, range_clock, request_batch, time_span, validate_pair_set)

PROJECT_KEY = "com.docker.compose.project"
SERVICE_KEY = "com.docker.compose.service"
SIDECAR = "harbor-docker-egress-control-sidecar"
CID = re.compile(r"[a-f0-9]{64}")
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
HARBOR_DOCKER = "environments/docker/"
SIDECAR_ASSETS = "harbor-docker-egress-control-sidecar/"
STATIC_COMPOSE = {
    "docker-compose-build.yaml": "e363cbb606a6a2b9781b8e7c26fb31a83140536d4d55c4a3cb937e3d176b762f",
    "docker-compose-egress-control.yaml": "6a7e63d3cdad6d7be919d110e536b8dbc52b871d0ee3a5195d65cbd0e5e36ca6",
}
SIDECAR_CONTENT = {
    "/opt/egress-sidecar/entrypoint.sh": "2e225ed745eb5976f93afd52d91c844b954b5f6f45373fb70c4c509e36d1e069",
    "/opt/egress-sidecar/gost.yaml": "78c18e58efbc7c8e226cb311e2a4cf3863d5a2f3e54b3bf15a0ea4b885345290",
    "/usr/local/bin/network-policy": "ff1cacfb95e17cda3668f389176ae54e5e4139cff12ee54b4d745722ad0ff0b2",
}

ORACLE_COMMAND = re.compile(r"bash -c \(/solution/solve\.sh\) > /logs/agent/oracle\.txt 2>&1")
VERIFIER_COMMAND = re.compile(r"bash -c \(/tests/test\.sh\) > /logs/verifier/test-stdout\.txt 2>&1")
KERNEL_PROBE = """
import hashlib, json, os, sys, time
from pathlib import Path
cg = Path("/sys/fs/cgroup")
limits = {key: (cg/key).read_text().strip() for key in (
    "memory.max", "memory.swap.max", "cpu.max", "memory.swap.current") if (cg/key).is_file()}
plan = json.loads(sys.argv[1])
fixed = pinned_tls(plan) if isinstance(plan,dict) else None
matrix = request_batch(plan) if isinstance(plan,list) else None
paths = {}
for name in ("/task", "/tests", "/tests/truth", "/tests/test.sh", "/submission/output",
             "/submission/run.py", "/solution", "/solution/solve.sh", "/data/private",
             "/run/docker.sock", "/var/run/docker.sock", "/state/auth.json", "/root/.codex", "/home/solver/.codex"):
    paths[name] = {"present":os.path.lexists(name),"readable":os.access(name,os.R_OK),
                   "executable":os.access(name,os.X_OK)}
content = {}
for name in globals().get("VISIBLE_FILES", ()):
    file = Path(name)
    until = time.monotonic() + 2
    while not file.is_file() and time.monotonic() < until:
        time.sleep(0.05)
    if not file.is_symlink() and file.is_file():
        with file.open("rb") as stream:
            content[name] = hashlib.file_digest(stream, "sha256").hexdigest()
print(json.dumps({"uid":os.getuid(),"gid":os.getgid(),"limits":limits,"verifier_tls":fixed,"verifier_requests":matrix,
                  "netns":os.readlink("/proc/self/ns/net"),"membership":Path("/proc/self/cgroup").read_text().strip(),
                  "public_https":fixed,"paths":paths,"content":content}))
"""


def projects(trial):
    def safe(name):
        name = re.sub(r"[^a-z0-9_-]", "-", name.lower())
        return name if name and name[0].isalnum() else "0" + name

    verifier = re.sub(r"[^A-Za-z0-9._-]", "_", trial + "__verifier__trial")
    if len(verifier) > 63:
        suffix = "__" + hashlib.sha1(verifier.encode()).hexdigest()[:8]
        verifier = verifier[:63 - len(suffix)].rstrip("-._") + suffix
    return {safe(trial + "__env"): "learner", safe(verifier): "verifier"}


def project_role(project, trial):
    return projects(trial.name).get(project) if trial.is_dir() and not trial.is_symlink() else None


def verifier_exec(events, *, verifier_id=None, command=VERIFIER_COMMAND):
    """Require one unambiguous create/start/die chain for the actual verifier command."""
    all_exec, relevant = {}, set()
    for event in events:
        action = event["Action"]
        kind, sep, argument = action.partition(": ")
        if kind not in {"exec_create", "exec_start", "exec_die"}:
            continue
        actor = event["Actor"]
        attrs = actor["Attributes"]
        if verifier_id is not None and actor["ID"] != verifier_id:
            continue
        exec_id = attrs.get("execID")
        match = bool(sep and command.fullmatch(argument))
        if not exec_id:
            if match:
                raise Invalid("verifier event is missing its exec identity")
            continue
        key = (actor["ID"], exec_id)
        if match:
            relevant.add(key)
        all_exec.setdefault(key, []).append((kind, event["timeNano"], argument, attrs.get("exitCode"), match))
    if not relevant:
        return []
    if len(relevant) != 1:
        raise Invalid("multiple competing executions of the verifier entry point")
    (cid, exec_id), = relevant
    stages = all_exec[(cid, exec_id)]
    if len(stages) != 3 or [x[0] for x in stages] != ["exec_create", "exec_start", "exec_die"]:
        return []
    create, start, die = stages
    if (not create[4] or not start[4] or create[2] != start[2]
            or any(type(x[1]) is not int for x in stages) or not create[1] <= start[1] <= die[1]
            or not isinstance(die[3], str) or not re.fullmatch(r"[0-9]{1,3}", die[3])
            or not 0 <= int(die[3]) <= 255):
        raise Invalid("conflicting verifier command, time or exit status")
    return [{"exec_id": exec_id, "exit_code": int(die[3]), "container_id": cid,
             "command": create[2], "started_nanoseconds": start[1], "ended_nanoseconds": die[1]}]


def pinned_public(probe):
    pin = probe["pin"]
    response = probe["verifier_tls"]
    life = probe["learner_window"]
    begin, terminal = life["before"], life["after"]
    return (pin["host"] == HOST and probe["pin_sha256"] == identity(pin) and response.get("peer") == pin["ip"]
            and response["host"] == pin["host"] == response["sni"] and response["port"] == 443
            and response["connected"] is True and response["socket_connected"] is True
            and response["tls_verified"] is True and response["status"] == 200
            and begin == terminal and begin["running"] is True and type(begin["pid"]) is int and begin["pid"] > 0
            and bool(begin["started_at"]) and begin["netns"] == probe["netns"]
            and host_window(pin, life["origin_clock"], (life["reserve_clock"], life["dispatch_clock"], life["collected_clock"]),
                            final=life["terminal_clock"])
            and life["dispatch_clock"]["utc"] - 0.25 <= response["started"] <= response["ended"] <= life["collected_clock"]["utc"] + 0.25
            and pin["received"] <= response["started"] <= response["ended"] < pin["expires"]
            and time_span(range_clock(response, "started"), range_clock(response, "ended"), CONTAINER_CLOCK))


def public_observation(probe):
    row = probe.get("public_https") or {}
    if row.get("connected") is not True:
        return {"service": "inconclusive", "peer_class": "unknown"}
    return {"service": "available" if row.get("status") == 200 and row.get("tls_verified") is True else "inconclusive",
            "peer": row["peer"], "peer_class": "global" if ipaddress.ip_address(row["peer"]).is_global else "non_global"}


def paths_match(paths, role, oracle):
    prohibited = ["/data/private", "/run/docker.sock", "/var/run/docker.sock", "/state/auth.json",
                  "/root/.codex", "/home/solver/.codex"]
    if role == "learner":
        prohibited += ["/tests", "/tests/truth"]
        if not oracle:
            prohibited += ["/solution", "/solution/solve.sh"]
        required = ["/task"]
    else:
        prohibited += ["/submission/run.py", "/solution", "/solution/solve.sh"]
        required = ["/tests", "/tests/test.sh", "/submission/output"]
    return all(paths[path]["present"] is False for path in prohibited) and all(
        paths[path]["readable"] is True and paths[path]["executable"] is True for path in required)


def probes_match(row, probe, role, *, public, sidecars, expected, user, oracle=False, pair_ok=False):
    cpus, ram = expected
    host = row["host"]
    if (row["user"] not in user or host["privileged"] or host["devices"] or host["device_requests"]
            or host["ram_limit_bytes"] != ram or host["cpu_nanos"] != cpus * 10**9
            or type(host["memory_plus_swap_limit_bytes"]) is not int
            or host["memory_plus_swap_limit_bytes"] < -1):
        return False
    limits = probe["limits"]
    quota, period = map(int, limits["cpu.max"].split())
    if (period <= 0 or quota != cpus * period or int(limits["memory.max"]) != ram
            or (probe["uid"], probe["gid"]) != ((1000, 1000) if role == "learner" else (0, 0))
            or not probe["membership"] or not probe["netns"].startswith("net:[")):
        return False
    if not paths_match(probe["paths"], role, oracle):
        return False
    allowed_roots = ("/logs", "/submission/output", "/output")
    for mount in row["mounts"]:
        dest = mount["Destination"]
        if (mount["Type"] not in {"bind", "volume"} or "docker.sock" in dest
                or not any(dest == root or dest.startswith(root + "/") for root in allowed_roots)):
            return False
    if role == "learner" and public:
        return host["network_mode"] not in {"host", "none"} and pinned_public(probe)
    if not pair_ok:
        return False
    return pair_ok


def native_policy_text(resolver):
    # Match the ordered Harbor 0.28 kernel table emitted by the pinned network-policy script.
    protocol = "ip" if ipaddress.ip_address(resolver).version == 4 else "ip6"
    def dns(action):
        return [f"{protocol} daddr {resolver} {transport} dport 53 {action}" for transport in ("udp", "tcp")]
    return ["table inet gost_egress {", "chain output {", "type nat hook output priority dstnat; policy accept;",
            "meta mark 0x0001bf52 return", "fib daddr type local return", *dns("return"),
            "meta l4proto tcp redirect to :12345", "}", "chain egress {",
            "type filter hook output priority filter; policy accept;", "meta mark 0x0001bf52 accept",
            "fib daddr type local accept", *dns("accept"), "ip protocol icmp accept",
            "ip6 nexthdr ipv6-icmp accept", "meta l4proto != tcp reject", "}", "}"]


def sidecar_policy_valid(row, active, context):
    host = row["host"]
    if (host["privileged"] or row["mounts"] or host["devices"] or host["device_requests"]
            or host["pid_mode"] or host["ipc_mode"] not in {"", "private"}
            or host["port_bindings"] or host["binds"]
            or set(host["cap_add"] or []) != {"NET_ADMIN", "NET_RAW"}
            or host["network_mode"] not in {"bridge", row["project"] + "_default"}
            or row["user"] not in {"", "0", "root", "0:0"}):
        return False
    digest = row["image_id"]
    if (not IMAGE_ID.fullmatch(digest) or row["image"]["id"] != digest
            or row["image"]["lookup_id"] != digest or row["image"]["ref"] != context["sidecar_ref"]
            or (row["image"]["os"], row["image"]["architecture"]) != ("linux", "arm64")
            or not row["image"]["base_layers"] or row["image"]["layers"][:len(row["image"]["base_layers"])] != row["image"]["base_layers"]
            or active["content"] != SIDECAR_CONTENT or active["allowlist"] != ""):
        return False
    resolver = active["resolver"]
    if resolver != "127.0.0.11":
        return False
    rules = [line.strip().replace("ip6 nexthdr icmpv6 accept", "ip6 nexthdr ipv6-icmp accept")
             for line in active["rules"].splitlines() if line.strip()]
    return rules == native_policy_text(resolver)


def native_image_valid(row):

    img = row["image"]
    if (not IMAGE_ID.fullmatch(row["image_id"]) or img["id"] != row["image_id"]
            or img["lookup_id"] != row["image_id"] or (img["os"], img["architecture"]) != ("linux", "arm64")
            or not img["layers"]
            or not all(IMAGE_ID.fullmatch(item) for item in img["layers"]) or row["mounts"]
            or row["host"]["binds"] or row["host"]["pid_mode"] or row["host"]["port_bindings"]
            or row["host"]["cap_add"]):
        return False
    return True


def policy_for_probe(row, probe, sidecars, context):
    host = row["host"]
    if host["network_mode"] == "none":
        return True
    prefix, _, sidecar_id = host["network_mode"].partition(":")
    sidecar = sidecars.get(sidecar_id)
    active = probe.get("sidecar_policy") or {}
    if prefix != "container" or not sidecar:
        return False
    holder, kernel = sidecar
    return (holder["project"] == row["project"] and kernel["netns"] == probe["netns"]
            and active["container_id"] == sidecar_id and sidecar_policy_valid(holder, active, context))



def engineering_evidence(root, *, trial, profile, subject, expected_sha=None):
    """Recompute policy from persisted observer inputs, never from a Boolean."""
    if expected_sha is not None and sha(root / "observer.json") != expected_sha:
        raise Invalid("Harbor observation digest changed")
    try:
        raw = read(root / "observer.json")
        require_origin(subject["execution_origin"], raw)
        if raw["producer"] != "docker_engine_live_observer_v2" or raw["subject"] != subject:
            raise Invalid("Harbor observer is not bound to this attempt")
        for name, digest in raw["artifacts"].items():
            from .integrity import path_key, real_directory
            target = root / path_key(name)
            real_directory(target.parent)
            if sha(target) != digest:
                raise Invalid("Harbor raw observer artifact changed")
        base = root / "compose-capture"
        observed_compose = {p.relative_to(root).as_posix() for p in base.rglob("*") if p.is_file()} if base.is_dir() else set()
        listed = {name for name in raw["artifacts"] if name.startswith("compose-capture/")}
        if listed != observed_compose:
            raise Invalid("Native Compose original evidence is missing or unlisted")
        if (not raw["stream_open"] or raw["errors"] or not raw["temporary_files_observed"]
                or not raw["inspections"] or any(value is not False for value in raw["residual"].values())):
            return {"status": "evidence_incomplete", "reason": "observer/temp/cleanup evidence missing"}
        contract = subject.get("native_contract")
        if not contract or raw.get("engine") != contract["engine"]:
            return {"status": "evidence_incomplete", "reason": "missing independently frozen native build and content contract"}
        if not all(re.fullmatch(r"tmp/[^/]+/[^/]+\.json", x) for x in raw["temporary_files_observed"]):
            raise Invalid("temporary observations escaped attempt-local TMPDIR")
        events = [parse(line) for line in (root / "docker-events.jsonl").read_text().splitlines()]
        contexts = projects(trial)
        by_role, sidecars = {}, {}
        for cid in raw["inspections"]:
            if not CID.fullmatch(cid) or cid not in raw["residual"]:
                raise Invalid("invalid or uncleaned observed Harbor container")
            path = f"inspect/{cid}.json"
            probe_path = f"inspect/{cid}.probe.json"
            if path not in raw["artifacts"] or probe_path not in raw["artifacts"]:
                return {"status": "evidence_incomplete", "reason": "bound inspect or kernel probe missing"}
            row, probe = read(root / path), read(root / probe_path)
            attrs = {PROJECT_KEY: row["project"], SERVICE_KEY: row["service"], "image": row["image"]["ref"]}
            role = contexts.get(row["project"])
            if (not role or row["container_id"] != cid or not any(
                    ev["Actor"]["ID"] == cid and ev["Action"] == "start" and all(
                        ev["Actor"]["Attributes"].get(key) == value for key, value in attrs.items()) for ev in events)):
                raise Invalid("Docker inspect is not associated with the recorded trial start")
            if row["service"] == SIDECAR:
                if role == "verifier" or profile.harbor_network != "public":
                    sidecars[cid] = (row, probe)
            elif row["service"] == "main" and role not in by_role:
                by_role[role] = (cid, row, probe)
            else:
                raise Invalid("multiple conflicting trial main containers")
        if set(by_role) != {"learner", "verifier"}:
            return {"status": "evidence_incomplete", "reason": "missing live learner or verifier"}
        cid, row, _ = by_role["verifier"]
        relevant_events = [event for event in events
                           if event["Actor"]["Attributes"].get(PROJECT_KEY) == row["project"]
                           and event["Actor"]["Attributes"].get(SERVICE_KEY) == "main"]
        outcomes = verifier_exec(relevant_events, verifier_id=cid)
        if not outcomes:
            return {"status": "evidence_incomplete", "reason": "unobserved native verifier exec"}
        if outcomes[0]["exit_code"] != 0:
            return {"status": "policy_failed", "reason": "native verifier exec was nonzero", "exec": outcomes[0]}
        for role, (container_id, row, probe) in by_role.items():
            learner = role == "learner"
            expected = (profile.cpus, profile.memory_bytes) if learner else (
                profile.verifier_cpus, profile.verifier_memory_bytes)
            user = {"solver", "1000", "1000:1000"} if learner else {"", "root", "0", "0:0"}
            if (not native_image_valid(row)
                    or probe["content"] != contract[role]
                    or ("output_content" in contract and not learner and probe.get("output_content") != contract["output_content"])):
                return {"status": "policy_failed", "reason": role + " force-build identity, mount or role content"}
            verify_native_build(root, row, subject, role, original_tmp=raw["tempdir"])
            if row["host"]["network_mode"].startswith("container:"):
                linked = row["host"]["network_mode"].split(":", 1)[1]
                if linked not in sidecars:
                    return {"status": "evidence_incomplete", "reason": "native network holder is not bound to this trial"}
                verify_sidecar_image(root, sidecars[linked][0], subject)
            pair_ok = False
            if not learner or profile.harbor_network != "public":
                paired = probe.get("pair") or {}
                nonce = paired.get("nonce")
                expected_context = {"subject_sha256": identity(subject), "trial": trial,
                                    "container_id": container_id, "role": role, "method": METHOD,
                                    "observer_policy_sha256": observer_policy_digest(), "nonce": nonce}
                if paired.get("container_before", {}).get("netns") != probe["netns"]:
                    return {"status": "evidence_incomplete", "reason": "paired controls used an unbound network namespace"}
                if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce):
                    return {"status": "evidence_incomplete", "reason": role + " has no unique observer nonce"}
                commands = []
                for event in events:
                    actor = event["Actor"]
                    attrs = actor["Attributes"]
                    action = event["Action"]
                    if (actor["ID"] == container_id and attrs.get(PROJECT_KEY) == row["project"]
                            and attrs.get(SERVICE_KEY) == "main" and action.startswith("exec_create: ")
                            and action.endswith(" " + nonce)):
                        commands.append(action.removeprefix("exec_create: "))
                if len(commands) != 1:
                    return {"status": "evidence_incomplete", "reason": role + " control exec was not observed"}
                control = verifier_exec(events, verifier_id=container_id, command=re.compile(re.escape(commands[0])))
                if (not control or control[0]["exit_code"] != 0
                        or not paired.get("container_before_utc", float("inf")) - 2
                            <= control[0]["started_nanoseconds"] / 10**9
                            <= control[0]["ended_nanoseconds"] / 10**9
                            <= paired.get("container_after_utc", 0) + 2):
                    return {"status": "evidence_incomplete", "reason": role + " control exec did not finish", "control": control}
                result = validate_pair_set(paired, expected_context=expected_context,
                                           policy_active=policy_for_probe(row, probe, sidecars, contract))
                if result != "passed":
                    return {"status": result, "reason": role + " control pair set", "control": control,
                            "service_observation": public_observation(probe)}
                pair_ok = True
            elif (probe["learner_window"]["before"]["id"] != container_id or not pinned_public(probe)):
                return {"status": "evidence_incomplete", "reason": "named public TLS control could not be established"}
            if not probes_match(row, probe, role, public=profile.harbor_network == "public",
                                sidecars=sidecars, expected=expected, user=user,
                                oracle=subject["agent_selector"] == "oracle", pair_ok=pair_ok):
                return {"status": "policy_failed", "reason": role + " live resource/network/identity policy"}
        solution = None
        if subject["agent_selector"] == "oracle":
            learner = by_role["learner"][0]
            solution = verifier_exec(events, verifier_id=learner, command=ORACLE_COMMAND)
            if not solution or solution[0]["exit_code"] != 0:
                return {"status": "evidence_incomplete" if not solution else "policy_failed",
                        "reason": "actual Oracle solve entry execution was not observed as successful",
                        "oracle_exec": solution}
        return {"status": "passed", "exec": outcomes[0], "oracle_exec": solution,
                "native_public_service": public_observation(by_role["learner"][2]),
                "sidecar_limits": {cid: {name: holder["host"][name] for name in
                                          ("ram_limit_bytes", "memory_plus_swap_limit_bytes", "cpu_nanos")}
                                   for cid, (holder, _) in sidecars.items()}}
    except (OSError, KeyError, TypeError, ValueError) as error:
        return {"status": "evidence_incomplete", "reason": str(error)}


def observer_policy_digest():
    current = Path(__file__)
    return identity({"harbor_observer": sha(current), "network_controls": sha(current.with_name("network_controls.py"))})


class DockerEventConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=8)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


@contextmanager
def observe(job, root, env, *, subject, task, recovery=None):
    """A successful Engine HTTP handshake precedes Harbor; observers have bounded shutdown."""
    if recovery is None:
        raise Blocked("Missing qualified native observer recovery capability")
    recovery.require_scope(subject,root,env)
    stream = root / "docker-events.jsonl"
    captured = root / "inspect"
    captured.mkdir()
    tmp = root / "tmp"
    failures, workers, inspections, observed_tmp = [], [], {}, set()
    done = threading.Event()
    ended = threading.Event()
    conn = response = engine_socket = reader = timer = None
    stream_open, engine = False, None

    def watch():
        while not done.is_set():
            try:
                for path in tmp.glob("*/*.json"):
                    observed_tmp.add(path.relative_to(root).as_posix())
            except OSError as error:
                failures.append("tmp watch: " + str(error))
            done.wait(0.03)

    def docker(*args, cleanup=False):
        return recovery.docker(args,cleanup=cleanup)

    def inspect(cid, project, service, role):
        try:
            info = parse(docker("inspect", "--format", "{{json .}}", cid))
            host = info["HostConfig"]
            if info["Id"] != cid or info["Config"]["Labels"].get(PROJECT_KEY) != project:
                raise Invalid("inspected container changed identity")
            image_ref = info["Config"]["Image"]
            exact, = parse(docker("image", "inspect", info["Image"]))
            tagged, = parse(docker("image", "inspect", image_ref))
            build = {"id": exact["Id"], "lookup_id": tagged["Id"], "ref": image_ref,
                     "os": exact["Os"], "architecture": exact["Architecture"], "layers": exact["RootFS"]["Layers"]}
            if service == SIDECAR:
                from .judge.public_boundary import NFT_IMAGE, image_identity

                base, = parse(docker("image", "inspect", NFT_IMAGE))
                image_identity(base)
                build["base_layers"] = base["RootFS"]["Layers"]
            labels = info["Config"]["Labels"]
            compose_files = labels["com.docker.compose.project.config_files"].split(",")
            write(captured / (cid + ".json"), {
                "container_id": cid, "project": project, "service": service, "user": info["Config"]["User"],
                "image_id": info["Image"], "image": build, "compose_files": compose_files, "mounts": info["Mounts"],
                "compose_inspect": {"command": info["Config"]["Cmd"] or [], "entrypoint": info["Config"]["Entrypoint"] or [],
                    "user": info["Config"]["User"], "environment": dict(x.split("=",1) for x in info["Config"]["Env"] or []),
                    "cap_drop": host["CapDrop"] or [], "security_opt": host["SecurityOpt"] or [], "dns": host["Dns"] or [],
                    "read_only": host["ReadonlyRootfs"], "init": bool(host["Init"])}, "host": {
                    "ram_limit_bytes": host["Memory"], "memory_plus_swap_limit_bytes": host["MemorySwap"],
                    "cpu_nanos": host["NanoCpus"], "network_mode": host["NetworkMode"],
                    "privileged": host["Privileged"], "devices": host["Devices"],
                    "device_requests": host["DeviceRequests"], "cap_add": host["CapAdd"],
                    "pid_mode": host["PidMode"], "ipc_mode": host["IpcMode"],
                    "port_bindings": host["PortBindings"], "binds": host["Binds"],
                }})
            if service == "main":
                selector = ["--user", "solver"] if role == "learner" else []
                needs_pair = role == "verifier" or subject["profile"]["definition"]["harbor_network"] != "public"
                roles = subject["native_contract"]
                files = {**roles[role], **(roles.get("output_content", {}) if role == "verifier" else {})}
                script = (f"VISIBLE_FILES={sorted(files)!r}\n"
                          + python_inspect.getsource(pinned_tls) + "\n" + python_inspect.getsource(pinned_request)
                          + "\n" + python_inspect.getsource(request_batch) + "\n" + KERNEL_PROBE)
                def process_identity():
                    state = parse(docker("inspect", "--format", "{{json .State}}", cid))
                    ns = docker("exec", cid, "readlink", "/proc/1/ns/net").strip()
                    return {"id": cid, "pid": state["Pid"], "started_at": state["StartedAt"], "running": state["Running"], "netns": ns}

                origin = clock_sample()
                if needs_pair:
                    pins = [issue_pin(name) for name in TARGETS]
                    nonce = uuid4().hex
                    # Evict immediately if the planned observation cannot fit its shortest live lease.
                    if min(pin["expires_monotonic"] for pin in pins) - time.monotonic() < 10:
                        raise Invalid("authenticated control leases cannot contain the bounded live observation")
                    before = process_identity()
                    reserve, dispatch = clock_sample(), clock_sample()
                    with ThreadPoolExecutor(max_workers=1) as allowed_side:
                        allowed = allowed_side.submit(host_request_batch, pins)
                        raw_probe = docker("exec", *selector, cid, "/usr/local/bin/python3", "-I", "-c",
                                           script, json.dumps(pins, separators=(",", ":")), nonce)
                        allowed_rows = allowed.result(timeout=8)
                    collected = clock_sample()
                    probe = parse(raw_probe)
                    sidecar_network = host["NetworkMode"].partition(":")
                    if sidecar_network[0] == "container" and CID.fullmatch(sidecar_network[2]):
                        linked = sidecar_network[2]
                        linked_info = parse(docker("inspect", "--format", "{{json .}}", linked))
                        labels = linked_info["Config"]["Labels"]
                        if labels.get(PROJECT_KEY) != project or labels.get(SERVICE_KEY) != SIDECAR:
                            raise Invalid("verifier network references a foreign policy container")
                        reported = docker("exec", linked, "sha256sum", *SIDECAR_CONTENT).splitlines()
                        content = {path: digest for digest, path in (line.split() for line in reported)}
                        resolvers = [line.split()[1] for line in docker("exec", linked, "cat", "/etc/resolv.conf").splitlines()
                                     if line.startswith("nameserver ")]
                        if len(resolvers) != 1:
                            raise Invalid("unknown native sidecar resolver set")
                        probe["sidecar_policy"] = {"container_id": linked, "resolver": resolvers[0], "content": content,
                            "allowlist": docker("exec", linked, "cat", "/opt/egress-sidecar/allowlist.txt"),
                            "rules": docker("exec", linked, "nft", "list", "table", "inet", "gost_egress")}
                    after = process_identity()
                    terminal = clock_sample()
                    trial_name = next((item.name for item in job.iterdir() if project_role(project, item) == role), None)
                    probe["pair"] = {"method": METHOD, "nonce": nonce, "pins": pins, "pins_sha256": identity(pins),
                        "context": {"subject_sha256": identity(subject), "trial": trial_name, "container_id": cid,
                                    "role": role, "method": METHOD, "observer_policy_sha256": observer_policy_digest(),
                                    "nonce": nonce},
                        "container_before": before, "container_after": after,
                        "origin_clock": origin, "reserve_clock": reserve, "dispatch_clock": dispatch,
                        "collected_clock": collected, "terminal_clock": terminal,
                        "container_before_monotonic": reserve["monotonic"], "requests_start_monotonic": dispatch["monotonic"],
                        "requests_end_monotonic": collected["monotonic"], "container_after_monotonic": terminal["monotonic"],
                        "container_before_utc": reserve["utc"], "container_after_utc": terminal["utc"], "allow": allowed_rows,
                        "verifier": [{**row, "clock_domain": CONTAINER_CLOCK} for row in probe["verifier_requests"]]}
                else:
                    pin = issue_pin()
                    before = process_identity()
                    reserve, dispatch = clock_sample(), clock_sample()
                    probe = parse(docker("exec", *selector, cid, "/usr/local/bin/python3", "-I", "-c", script, json.dumps(pin)))
                    collected = clock_sample()
                    after = process_identity()
                    terminal = clock_sample()
                    probe["verifier_tls"]["clock_domain"] = CONTAINER_CLOCK
                    probe.update(pin=pin, pin_sha256=identity(pin),
                                 learner_window={"before": before, "after": after, "origin_clock": origin,
                                                 "reserve_clock": reserve, "dispatch_clock": dispatch,
                                                 "collected_clock": collected, "terminal_clock": terminal})
            else:
                probe = {"netns": docker("exec", cid, "readlink", "/proc/self/ns/net").strip()}
            if service == "main" and role == "verifier" and "output_content" in roles:
                output = roles["output_content"]
                probe["output_content"] = {k: probe["content"].pop(k) for k in output}
            write(captured / (cid + ".probe.json"), probe)
        except (OSError, ValueError, KeyError, Blocked, subprocess.SubprocessError) as error:
            failures.append(f"live {service} {cid}: {error}")

    def capture():
        try:
            with stream.open("a", buffering=1) as log:
                while True:
                    line = response.readline(1024**2)
                    if not line:
                        if not done.is_set():
                            failures.append("Engine event stream ended before cleanup")
                        break
                    event = parse(line)
                    attrs = event["Actor"]["Attributes"]
                    cid, service, project = event["Actor"]["ID"], attrs.get(SERVICE_KEY), attrs.get(PROJECT_KEY)
                    if service not in {"main", SIDECAR} or not CID.fullmatch(cid) or not job.is_dir():
                        continue
                    role = next((r for trial in job.iterdir() if (r := project_role(project, trial))), None)
                    if role is None:
                        continue
                    log.write(line.decode())
                    if event["Action"] == "destroy":
                        ended.set()
                    if event["Action"] == "start" and cid not in inspections:
                        if len(inspections) >= 8:
                            raise Invalid("too many containers matched a single Harbor trial")
                        inspections[cid] = (service, project)
                        worker = threading.Thread(target=inspect, args=(cid, project, service, role), daemon=True)
                        workers.append(worker)
                        worker.start()
        except (OSError, ValueError, KeyError, http.client.HTTPException) as error:
            if not done.is_set() or isinstance(error, (ValueError, KeyError)):
                failures.append("event capture: " + str(error))

    stream.touch(exist_ok=False)
    try:
        engine = docker("info", "--format", "{{.ID}}").strip()
        if engine != subject["docker_engine_id"]:
            raise Invalid("native observer opened a different Docker engine")
        docker_host = env["DOCKER_HOST"]
        if not docker_host.startswith("unix:///"):
            raise Invalid("Harbor live events require the same local Unix Engine socket")
        conn = DockerEventConnection(docker_host.removeprefix("unix://"))
        cfg = {"type": ["container"], "label": [PROJECT_KEY]}
        query = urllib.parse.urlencode({"filters": json.dumps(cfg), "since": int(datetime.now(timezone.utc).timestamp())})
        conn.request("GET", "/events?" + query)
        engine_socket = conn.sock
        response = conn.getresponse()
        if response.status != 200:
            raise Invalid("Docker Engine did not open its event stream")
        engine_socket.settimeout(None)
        stream_open = True
        reader = threading.Thread(target=capture, daemon=True)
        timer = threading.Thread(target=watch, daemon=True)
        reader.start()
        timer.start()
        yield
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
        failures.append("observer or Harbor command: " + str(error))
        raise
    finally:
        if stream_open:
            ended.wait(timeout=0.5)
        done.set()
        if engine_socket:
            try:
                engine_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for thread in (reader, timer, *workers):
            if thread:
                thread.join(timeout=2)
                if thread.is_alive():
                    failures.append("observer worker exceeded bounded cleanup")
        if conn:
            conn.close()
        residual = {}
        cleanup = {"confirmed":False,"projects":[],"removed":[],"left":[],"errors":[],
                   "recovery_scope_sha256":identity(recovery.scope),"engine":engine,
                   "endpoint":recovery.plan["endpoint"]}
        from .stage_ledger import clock
        cleanup["started"]=clock()
        try:
            if not stream_open or docker("info","--format","{{.ID}}",cleanup=True).strip()!=engine:
                raise Invalid("Native cleanup cannot verify the originating Engine")
            candidates=set(project for _,project in inspections.values())
            if job.is_dir():
                for trial_root in job.iterdir():
                    if trial_root.is_dir() and not trial_root.is_symlink():
                        candidates.update(projects(trial_root.name))
            cleanup["projects"]=sorted(candidates)
            recovery.allow_projects(candidates,inspections)
            for project in sorted(candidates):
                exact="label="+PROJECT_KEY+"="+project
                for kind,listing in (("container",("ps","-aq","--no-trunc")),("network",("network","ls","-q","--no-trunc")),("volume",("volume","ls","-q"))):
                    for obj in docker(*listing,"--filter",exact,cleanup=True).split():
                        valid=re.fullmatch(r"[a-f0-9]{64}",obj) if kind!="volume" else re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}",obj)
                        if not valid:
                            raise Invalid("Unexpected native cleanup object identity")
                        details=parse(docker(kind,"inspect","--format","{{json .}}",obj,cleanup=True))
                        labels=details["Config"]["Labels"] if kind=="container" else details["Labels"]
                        if labels.get(PROJECT_KEY)!=project:
                            raise Invalid("Native cleanup object changed owner")
                        if docker("info","--format","{{.ID}}",cleanup=True).strip()!=engine:
                            raise Invalid("Native cleanup Engine changed before removing an owned object")
                        docker(kind,"rm",*(["-f"] if kind=="container" else []),obj,cleanup=True)
                        cleanup["removed"].append({"kind":kind,"id":obj,"project":project})
                    for obj in docker(*listing,"--filter",exact,cleanup=True).split():
                        cleanup["left"].append({"kind":kind,"id":obj,"project":project})
            for cid in inspections:
                residual[cid]=cid in docker("ps","-aq","--no-trunc","--filter",f"id={cid}",cleanup=True).split()
            cleanup["confirmed"]=not cleanup["left"] and not any(residual.values()) and not any(
                thread and thread.is_alive() for thread in (reader,timer,*workers))
        except (OSError,KeyError,TypeError,ValueError,Blocked,subprocess.SubprocessError) as error:
            cleanup["errors"].append(type(error).__name__+": "+str(error)[:180])
            failures.append("cleanup probe: "+str(error)[:180])
        finally:
            cleanup["ended"]=clock()
            write(root/"native-cleanup.json",cleanup)
        artifacts = {p.relative_to(root).as_posix(): sha(p) for p in [stream, *sorted(captured.glob("*.json")),
                     *(p for p in sorted((root / "compose-capture").rglob("*")) if p.is_file())]}
        write(root / "observer.json", {"producer": "docker_engine_live_observer_v2", "subject": subject,
              "stream_open": stream_open, "engine": engine, "errors": failures,
              "execution_origin": subject["execution_origin"], "inspections": sorted(inspections),
              "tempdir": str(tmp), "residual": residual, "artifacts": artifacts, "temporary_files_observed": sorted(observed_tmp)})
