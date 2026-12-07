"""Namespace-local public transport. The learner never receives NET_ADMIN."""
import base64
from dataclasses import dataclass, field, replace
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
from math import isfinite
import subprocess
import time
from contextlib import contextmanager
from uuid import uuid4

from portable.evidence_origin import CONTROLLER, current, evidence_origin, require_origin
from portable.integrity import Blocked, Invalid, encoded, identity, inventory, parse, read, real_directory, regular, sha, write
from portable.network_controls import HOST_CLOCK, clock_sample, time_span

# Already pinned by the Harbor 0.28.0 wheel's egress sidecar Dockerfile.
NFT_IMAGE = ("gogost/gost:3.2.7-nightly.20260602@"
             "sha256:afc0137758ab4ce399d47a299f9abbacbf522b52a17e59cbb4b4e7a1a66e9196")
EGRESS_LABEL = "org.scienceharbor.public-egress-attempt"
RESOLVER = "1.1.1.1"
TABLE = "portable_egress"
ROUTE_SCHEMA = "mac-ipv4-ifconfig-netstat-v2"
ROUTE_CAPTURE = "mac-ipv4-route-observation-v1"
ROUTE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
ROUTE_COMMANDS = {"ifconfig": ("/sbin/ifconfig", "-a"), "netstat": ("/usr/sbin/netstat", "-rn", "-f", "inet")}
ROUTE_STEPS = (*ROUTE_COMMANDS, "ifindex")
ROUTE_HISTORY_NAME = "tool-route-observations.jsonl.gz"
ID = re.compile(r"[0-9a-f]{64}")
SPECIAL = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)


class UnsupportedTopology(Blocked):
    """Complete route data in a form whose safe policy is outside this backend."""


class PolicyMismatch(Blocked):
    """The installed or observed rules violate the required policy."""


def image_identity(row):
    layers = row["RootFS"]["Layers"]
    if (row["Architecture"] != "arm64" or row["Os"] != "linux" or row["Config"].get("Volumes")
            or not ID.fullmatch(row["Id"].removeprefix("sha256:")) or not layers
            or not any(ref.split("@") == ["gogost/gost", NFT_IMAGE.split("@")[1]]
                       or ref.split("@") == ["docker.io/gogost/gost", NFT_IMAGE.split("@")[1]]
                       for ref in row["RepoDigests"])):
        raise Blocked("The fixed public helper does not resolve to the approved linux/arm64 image")
    return {"id": row["Id"], "layers": layers, "platform": "linux/arm64", "registry_ref": NFT_IMAGE}


def prepare_helper(run, seal, run_id, engine_id):
    from portable.images import docker, docker_ready
    from portable.readiness import subject

    def inspect():
        inspected, = json.loads(docker("image", "inspect", NFT_IMAGE, capture_output=True, text=True).stdout)
        return image_identity(inspected)

    destination = run / "public-helper.json"
    if destination.exists() or destination.is_symlink():
        raise Invalid("helper receipt already exists for this run")
    if docker_ready() != engine_id:
        raise Blocked("Helper preparation uses the audited local engine")
    try:
        image = inspect()
        action = "verified_cache"
    except subprocess.CalledProcessError:
        docker("pull", "--platform", "linux/arm64", NFT_IMAGE, capture_output=True, text=True)
        image = inspect()
        action = "pinned_registry_pull"
    if docker_ready() != engine_id:
        raise Blocked("Local engine changed during public helper preparation")
    result = {"producer": "portable_fixed_public_helper", "status": "passed", "subject": subject(seal, run_id),
              "image": image, "engine": engine_id, "action": action, "execution_origin": current()}
    write(destination, result)
    return result


def verify_helper(path, seal, run_id, engine_id, *, live=False):
    from portable.readiness import subject

    if not path.is_file():
        raise Blocked("Prepare the fixed public helper for this run before opening Docker trials")
    result = read(path)
    image = result.get("image", {})
    if (set(result) != {"producer", "status", "subject", "image", "engine", "action", "execution_origin"}
            or result["producer"] != "portable_fixed_public_helper" or result["status"] != "passed"
            or result["subject"] != subject(seal, run_id) or result["engine"] != engine_id
            or image.get("registry_ref") != NFT_IMAGE or image.get("platform") != "linux/arm64"
            or result["action"] not in {"verified_cache", "pinned_registry_pull"}):
        raise Invalid("The helper receipt belongs to another engine, task or pin")
    evidence_origin(result)
    if live:
        require_origin(current(), result)
        from portable.images import docker

        row, = json.loads(docker("image", "inspect", NFT_IMAGE, capture_output=True, text=True).stdout)
        if image != image_identity(row):
            raise Blocked("The public helper has changed since audited preparation")
    return result



@dataclass(frozen=True)
class RouteSnapshot:
    protected: frozenset
    default: tuple
    interfaces: tuple
    decisions: tuple
    samples: tuple = field(default=(), compare=False)
    observation: dict | None = field(default=None, compare=False)


def interface_values(raw):
    interfaces = {}
    current = None
    for line in raw.splitlines():
        header = re.match(r"^([^:\s]+): flags=([0-9a-f]+)<([^>]*)>", line)
        if header:
            flags = header[3].split(",") if header[3] else []
            if not flags and int(header[2],16)!=0:
                raise Blocked("Nonzero macOS interface flags have no decoded names")
            if flags and int(header[2],16)==0:
                raise Blocked("Zero macOS interface flags have decoded names")
            current = {"name": header[1], "flags": sorted(flags), "addresses": []}
            if current["name"] in interfaces:
                raise Blocked("Duplicate macOS interface identity")
            interfaces[current["name"]] = current
        if re.match(r"^\s*inet ", line):
            row = re.match(r"^\s*inet ([0-9.]+)(?: --> ([0-9.]+))? netmask (0x[0-9a-f]+)(?: |$)", line)
            if not current or not current["flags"] or not row:
                raise UnsupportedTopology("Unsupported macOS interface IPv4 address/mask")
            own = ipaddress.IPv4Address(row[1])
            peer = ipaddress.IPv4Address(row[2]) if row[2] else None
            mask = ipaddress.IPv4Address(int(row[3], 16))
            net = ipaddress.IPv4Network(f"{own}/{mask}", strict=False)
            if ("POINTOPOINT" in current["flags"]) != (peer is not None):
                raise Blocked("A macOS point-to-point interface lacks its explicit peer identity")
            current["addresses"].append((str(own), str(net), str(peer) if peer else None))
    return interfaces


def classified_routes(raw, interfaces, indices):
    protected, decisions = set(), []
    interface_ranges = {}
    for name, row in interfaces.items():
        owned = set()
        for own, net, peer in row["addresses"]:
            owned.add(ipaddress.IPv4Network(own))
            if not peer:
                owned.add(ipaddress.IPv4Network(net))
            if peer:
                owned.add(ipaddress.IPv4Network(peer))
        protected.update(owned)
        interface_ranges[name] = owned
    fixed = tuple(ipaddress.IPv4Network(item) for item in SPECIAL)
    header = None
    parsed = []
    for line in raw.splitlines():
        columns = line.split()
        if line.startswith("Destination "):
            if "Netif" not in columns or columns[:3] != ["Destination", "Gateway", "Flags"]:
                raise UnsupportedTopology("Unsupported macOS route table headers")
            header = columns.index("Netif")
            continue
        if header is None or not columns:
            continue
        if len(columns) <= header or len(columns) >= header + 3:
            raise Blocked("Cannot prove the macOS IPv4 route table")
        dest, gateway, flags, interface = *columns[:3], columns[header]
        if (not re.fullmatch(r"[UGHRSBCILWbimcPrYgD]+", flags) or interface not in interfaces
                or not interfaces[interface]["flags"] or "U" not in flags):
            raise UnsupportedTopology("Unclassified macOS route flags, state or interface")
        parsed.append((dest, gateway, flags, interface))
    if header is None:
        raise Blocked("Missing macOS IPv4 route table header")
    if not parsed:
        raise Blocked("Missing macOS IPv4 route table rows")
    defaults = [row for row in parsed if row[0] == "default"]
    if len(defaults) != 1:
        raise UnsupportedTopology("Expected one stable physical IPv4 default route")
    _, default_gateway, physical_flags, default_device = defaults[0]
    physical = interfaces[default_device]
    gate = ipaddress.IPv4Address(default_gateway)
    if (not re.fullmatch(r"en[0-9]+", default_device) or "G" not in physical_flags or "I" in physical_flags
            or {"UP", "RUNNING"} - set(physical["flags"]) or "POINTOPOINT" in physical["flags"]
            or not any(gate in ipaddress.IPv4Network(net) for _, net, _ in physical["addresses"])):
        raise UnsupportedTopology("The physical IPv4 default does not match a unique on-link gateway")
    transit_forms = {
        frozenset(f"{part}/1" for part in ("0.0.0.0", "128.0.0.0")),
        frozenset(f"{part}/2" for part in ("0.0.0.0", "64.0.0.0", "128.0.0.0", "192.0.0.0")),
        frozenset(("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2")),
        frozenset(("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1")),
    }
    by_group, retained, exact_dest = {}, [], set()
    for dest, gateway, flags, interface in parsed:
        if dest == "default":
            decisions.append((dest, gateway, flags, interface, "physical_default"))
            continue
        net, sep, prefix = dest.partition("/")
        parts = net.split(".")
        if not 1 <= len(parts) <= 4 or any(not p.isdecimal() for p in parts):
            raise UnsupportedTopology("Unsupported address in macOS IPv4 route table")
        address = ".".join(parts + ["0"] * (4 - len(parts)))
        try:
            network = ipaddress.IPv4Network(f"{address}/{prefix if sep else 8 * len(parts)}", strict=True)
        except ValueError as error:
            raise UnsupportedTopology("Malformed or non-aligned macOS IPv4 route prefix") from error
        if network in exact_dest:
            raise UnsupportedTopology("Repeated IPv4 prefix has an unsupported alternate route")
        exact_dest.add(network)
        facts = interfaces[interface]
        if gateway.startswith("link#") and gateway != f"link#{indices.get(interface)}":
            raise UnsupportedTopology("Route link gateway does not name its recorded interface index")
        if any(network.subnet_of(protect) for protect in (*interface_ranges[interface], *fixed)):
            classification = "independently_protected_link_or_reserved"
        elif interface == default_device and gateway == default_gateway and "I" not in flags:
            classification = "routed_through_verified_physical_gateway"
        elif (interface.startswith("utun") and 0 < network.prefixlen <= 8 and set(flags) <= {"U", "G"}
              and {"UP", "RUNNING", "POINTOPOINT"} <= set(facts["flags"]) and facts["addresses"]
              and all(peer for _, _, peer in facts["addresses"]) and gateway == f"link#{indices.get(interface)}"):
            classification = "delegated_default_range"
            by_group.setdefault((interface, gateway), set()).add(str(network))
            retained.append(network)
        else:
            raise UnsupportedTopology(f"Unsupported or ambiguous IPv4 route {network} on {interface}; no evidence of local scope or transit")
        decisions.append((str(network), gateway, flags, interface, classification))
    if by_group and (len(by_group) != 1 or frozenset(next(iter(by_group.values()))) not in transit_forms):
        raise UnsupportedTopology("The active tunnel has no uniquely supported split-default route structure")
    if any(a.overlaps(b) for i, a in enumerate(retained) for b in retained[i+1:]):
        raise UnsupportedTopology("Tunnel split-default routes overlap")
    facts = tuple((name, tuple(row["flags"]), tuple(sorted(row["addresses"])), indices.get(name))
                  for name, row in sorted(interfaces.items()))
    return RouteSnapshot(frozenset(protected), (default_gateway, default_device), facts, tuple(sorted(decisions)))


def host_routes(raw, interfaces_raw="", indices=None):
    view = classified_routes(raw, interface_values(interfaces_raw), indices or {})
    return view.protected, view.default


def restricted_ranges(local, subnets):
    deny = tuple(ipaddress.collapse_addresses([*(ipaddress.IPv4Network(x) for x in SPECIAL), *local,
                                               *(ipaddress.IPv4Network(x) for x in subnets)]))
    if any(ipaddress.IPv4Address(RESOLVER) in net for net in deny):
        raise Blocked("Public resolver is within a protected host or reserved route")
    return [str(net) for net in deny]


def nft_policy(deny):
    networks = ", ".join(deny)
    return f"""table inet {TABLE} {{
 set blocked_ipv4 {{ type ipv4_addr; flags interval; elements = {{ {networks} }}; }}
 counter blocked_addresses {{}}
 chain output {{
  type filter hook output priority -310; policy drop;
  oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 accept
  ip daddr @blocked_ipv4 counter name blocked_addresses drop
  ip daddr {RESOLVER} udp dport 53 accept
  ip daddr {RESOLVER} tcp dport 53 accept
  udp dport 53 drop
  tcp dport 53 drop
  meta nfproto ipv4 meta l4proto {{ tcp, udp }} accept
 }}
 chain input {{
  type filter hook input priority filter; policy drop;
  iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 accept
  meta nfproto ipv4 ct state established,related accept
 }}
 chain forward {{ type filter hook forward priority filter; policy drop; }}
}}
"""


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def meta(key):
    return {"meta": {"key": key}}


def payload(protocol, field):
    return {"payload": {"protocol": protocol, "field": field}}


def expected_rules():
    dst = payload("ip", "daddr")
    ipv4 = match(meta("nfproto"), "ipv4")
    accept, drop = {"accept": None}, {"drop": None}

    def loopback(interface):
        return [match(meta(interface), "lo"), match(payload("ip", "saddr"), "127.0.0.1"),
                match(dst, "127.0.0.1"), accept]

    return {
        "output": [
            loopback("oifname"),
            [match(dst, "@blocked_ipv4"), {"counter": "blocked_addresses"}, drop],
            [match(dst, RESOLVER), match(payload("udp", "dport"), 53), accept],
            [match(dst, RESOLVER), match(payload("tcp", "dport"), 53), accept],
            [match(payload("udp", "dport"), 53), drop],
            [match(payload("tcp", "dport"), 53), drop],
            [ipv4, match(meta("l4proto"), {"set": ["tcp", "udp"]}), accept],
        ],
        "input": [loopback("iifname"), [ipv4, match({"ct": {"key": "state"}}, {"set": ["established", "related"]}, "in"), accept]],
        "forward": [],
    }


def require_kernel_policy(rows, deny):
    objects = [(kind, item) for row in rows for kind, item in row.items() if kind != "metainfo"]
    if any(kind not in {"table", "chain", "rule", "set", "counter"}
           or item.get("family") != "inet"
           or (item.get("name") if kind == "table" else item.get("table")) != TABLE for kind, item in objects):
        raise Blocked("The installed nft policy contains an unexpected object")
    by_kind = {key: [item for kind, item in objects if kind == key] for key in ("table", "chain", "rule", "set", "counter")}
    chains = {item["name"]: item for item in by_kind["chain"]}
    if (len(by_kind["table"]) != 1 or len(by_kind["chain"]) != 3 or set(chains) != {"input", "forward", "output"}
            or any((item["hook"], item["prio"], item["type"], item["policy"]) !=
                   (name, -310 if name == "output" else 0, "filter", "drop") for name, item in chains.items())
            or len(by_kind["set"]) != 1 or len(by_kind["counter"]) != 1
            or by_kind["counter"][0]["name"] != "blocked_addresses"):
        raise Blocked("The installed nft hooks or objects differ from the planned policy")
    protected, = by_kind["set"]
    actual = []
    for item in protected["elem"]:
        if isinstance(item, str):
            actual.append(ipaddress.IPv4Network(item))
        else:
            prefix = item["prefix"]
            actual.append(ipaddress.IPv4Network(f"{prefix['addr']}/{prefix['len']}"))
    if ((protected["name"], protected["type"], protected["flags"]) != ("blocked_ipv4", "ipv4_addr", ["interval"])
            or [str(net) for net in ipaddress.collapse_addresses(actual)] != deny):
        raise Blocked("The effective nft destination exclusions differ from the protected ranges")
    actual = {name: [] for name in chains}
    for row in by_kind["rule"]:
        normalized = []
        for expr in row["expr"]:
            value = expr.get("match", {})
            if value.get("left") == meta("l4proto") and value.get("right") == {"set": [6, 17]}:
                expr = match(meta("l4proto"), {"set": ["tcp", "udp"]})
            elif isinstance(value.get("right"), (dict, str)) and value.get("op") in {"==", "in"}:
                if value.get("right") == "@blocked_ipv4" or value.get("right") == {"set": ["tcp", "udp"]}:
                    expr = {**expr, "match": {**value, "op": "=="}}
                elif value.get("right") == {"set": ["established", "related"]}:
                    expr = {**expr, "match": {**value, "op": "in"}}
            normalized.append(expr)
        actual[row["chain"]].append(normalized)
    if actual != expected_rules():
        raise PolicyMismatch("The installed nft firewall rule semantics or order differ from the planned policy")



def parse_route_samples(samples):
    if len(samples) != 2:
        raise Blocked("Mac topology requires two independent successive raw observations")
    views = []
    prior = None
    for sample in samples:
        if (sample["schema"] != ROUTE_SCHEMA or not time_span(sample["start"], sample["end"], HOST_CLOCK)
                or prior is not None and not time_span(prior, sample["start"], HOST_CLOCK)):
            raise Blocked("Raw route observation lacks a stable observer clock")
        prior = sample["end"]
        try:
            interfaces = interface_values(sample["ifconfig"])
        except UnsupportedTopology as error:
            raise Blocked("Incomplete macOS interface observation") from error
        indices = sample["ifindices"]
        if (set(indices) != set(interfaces) or not any(row["addresses"] for row in interfaces.values())
                or any(type(value) is not int or value < 1 for value in indices.values())
                or len(set(indices.values())) != len(indices)):
            raise Blocked("Raw interface and kernel ifindex observations disagree")
        views.append(classified_routes(sample["netstat"], interfaces, indices))
    if views[0] != views[1]:
        raise Blocked("Mac interface or route identity changed during the snapshot")
    return replace(views[0], samples=tuple(samples))


def route_view(snapshot):
    return {"protected": sorted(str(row) for row in snapshot.protected), "default": list(snapshot.default),
            "interfaces": json.loads(encoded(snapshot.interfaces)), "decisions": json.loads(encoded(snapshot.decisions))}


def route_scope(*, source, profile, backend, run_id, stage, engine, task_identity=None, attempt=None):
    return {"source":source,"profile":profile,"backend":backend,"run_id":run_id,
            "stage":stage,"engine":engine,"task_identity":task_identity,"attempt":attempt}


def route_json(path, value):
    with open(path,"xb",opener=route_opener) as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


def route_opener(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)


def route_error(error):
    return {"type":type(error).__name__,"message":str(error),
            "secondary":list(getattr(error,"__notes__",())),
            **({"code":error.code} if isinstance(error,SystemExit) and
               (error.code is None or type(error.code) in (int,str,bool)) else {})}


def route_step(folder, index, step, attempt):
    key = f"{index}-{step}"
    row = {"start":clock_sample(),"status":"failed"}
    argv=ROUTE_COMMANDS.get(step)
    if argv is None:
        row["api"]="socket.if_nameindex"
    else:
        row.update(argv=list(argv),cwd=str(folder),env=ROUTE_ENV,returncode=None)
    route_json(folder / f"{key}.start.json",{**row,"status":"running"})
    primary = None
    try:
        if step == "ifindex":
            if attempt:
                attempt.remaining("public_route_read")
            route_json(folder / f"{key}.value.json", socket.if_nameindex())
        else:
            timeout = min(4, attempt.remaining("public_route_read")) if attempt else 4
            row["timeout_seconds"] = timeout
            with (open(folder / f"{key}.stdout","xb",opener=route_opener) as out,
                  open(folder / f"{key}.stderr","xb",opener=route_opener) as err):
                result = subprocess.run(argv, stdout=out, stderr=err, env=ROUTE_ENV, cwd=folder, timeout=timeout)
                row["returncode"] = result.returncode
                result.check_returncode()
        row["status"] = "completed"
    except BaseException as error:
        primary=error
        row["error"]=route_error(error)
        raise
    finally:
        row["end"]=clock_sample()
        try:
            route_json(folder / f"{key}.command.json", row)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note(f"Route step evidence separately failed: {error}")


def route_artifact(folder, name):
    path=folder/name
    regular(path)
    return path.read_bytes()


def captured_route_samples(artifact, plan):
    samples, previous = [], plan["started"]
    for index in (1, 2):
        raw, start = {}, None
        for step in ROUTE_STEPS:
            key = f"{index}-{step}"
            row=parse(artifact(f"{key}.command.json").decode())
            began=parse(artifact(f"{key}.start.json").decode())
            start_keys=("start","api") if step=="ifindex" else ("start","argv","cwd","env")
            if (began["status"]!="running" or any(began[k]!=row[k] for k in start_keys)
                    or row["status"]!="completed" or not time_span(previous,row["start"],HOST_CLOCK)
                    or not time_span(row["start"],row["end"],HOST_CLOCK)):
                raise Blocked("Incomplete or inconsistent route command evidence")
            previous=row["end"]
            if start is None:
                start=row["start"]
            if step=="ifindex":
                if row["api"]!="socket.if_nameindex" or "returncode" in row:
                    raise Blocked("Unexpected interface index observation API")
                values=parse(artifact(f"{key}.value.json").decode())
                if (not isinstance(values,list) or any(not isinstance(v,list) or len(v)!=2
                        or type(v[0]) is not int or not isinstance(v[1],str) for v in values)
                        or len({v[1] for v in values})!=len(values)):
                    raise Blocked("Missing or duplicate interface index observation")
                raw["ifindices"]={name:index for index,name in values}
            else:
                if (row["argv"]!=list(ROUTE_COMMANDS[step]) or row["cwd"]!=plan["cwd"]
                        or row["env"]!=ROUTE_ENV or type(row["returncode"]) is not int or row["returncode"]!=0
                        or type(row["timeout_seconds"]) not in (int,float) or not 0<row["timeout_seconds"]<=4):
                    raise Blocked("Unexpected route command identity")
                raw[step]=artifact(f"{key}.stdout").decode("utf-8")
                artifact(f"{key}.stderr")
        samples.append({"schema":ROUTE_SCHEMA,"start":start,"end":previous,**raw})
    return samples


def route_snapshot(evidence, *, scope, attempt=None):
    """Record each real observation before classifying it; no replay or retries."""
    evidence=Path(evidence)
    real_directory(evidence.parent)
    evidence.mkdir(mode=0o700, exist_ok=True)
    evidence=real_directory(evidence)
    snapshot_id=uuid4().hex
    folder=evidence / snapshot_id
    folder.mkdir(mode=0o700)
    steps={f"{index}-{step}":"not_run" for index in (1,2) for step in ROUTE_STEPS}
    plan={"schema":ROUTE_CAPTURE,"snapshot_id":snapshot_id,"scope":scope,"cwd":str(folder),
          "execution_origin":current(),"started":clock_sample(),"source_sha256":sha(Path(__file__)),"steps":steps.copy()}
    route_json(folder / "plan.json",plan)
    primary = observed_error = snapshot = ended = None
    try:
        for index in (1,2):
            for step in ROUTE_STEPS:
                key=f"{index}-{step}"
                steps[key]="attempted"
                route_step(folder,index,step,attempt)
                steps[key]="completed"
        snapshot=parse_route_samples(captured_route_samples(lambda name: route_artifact(folder,name),plan))
        ended=clock_sample()
        if not time_span(snapshot.samples[-1]["end"],ended,HOST_CLOCK):
            raise Blocked("Route classification did not end within its observation clock")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        observed_error=error
        primary=Blocked("Cannot verify the current Mac IPv4 topology")
        for note in getattr(error,"__notes__",()):
            primary.add_note(note)
        raise primary from error
    except BaseException as error:
        primary=observed_error=error
        raise
    finally:
        try:
            state=("unsupported_topology" if isinstance(observed_error,UnsupportedTopology) else
                   "evidence_incomplete" if primary is not None else "passed")
            route_json(folder / "RESULT.json",{"schema":ROUTE_CAPTURE,"snapshot_id":snapshot_id,
                       "scope":scope,"execution_origin":current(),"ended":ended or clock_sample(),"status":state,
                       "steps":steps,"error":route_error(observed_error) if observed_error is not None else None,
                       "view":route_view(snapshot) if snapshot is not None else None,"artifacts":inventory(folder)})
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note(f"Route snapshot evidence separately failed: {error}")
    return replace(snapshot, observation={"snapshot_id":snapshot_id,"sha256":sha(folder / "RESULT.json")})


def verify_route_observation(evidence, reference, *, scope, origin):
    """Replay only sealed files. Nothing here performs a host query."""
    snapshot_id=reference["snapshot_id"]
    if not isinstance(snapshot_id,str) or not re.fullmatch(r"[0-9a-f]{32}",snapshot_id):
        raise Invalid("Invalid route observation identity")
    folder=real_directory(evidence / snapshot_id)
    return replay_route_observation(lambda name: route_artifact(folder,name),inventory(folder),
                                    reference,scope,origin,sha(Path(__file__)))


def replay_route_observation(artifact, entries, reference, scope, origin, source_sha):
    terminal=artifact("RESULT.json")
    if hashlib.sha256(terminal).hexdigest()!=reference["sha256"]:
        raise Invalid("Route observation receipt differs from the frozen reference")
    result=parse(terminal.decode())
    plan=parse(artifact("plan.json").decode())
    require_origin(origin,plan,result)
    if any(row["scope"]!=scope or row["snapshot_id"]!=reference["snapshot_id"] or row["schema"]!=ROUTE_CAPTURE
           for row in (plan,result)):
        raise Invalid("Route observation belongs to another source, caller or snapshot")
    if (result["status"]!="passed" or result["error"] is not None
            or result["steps"]!={f"{index}-{step}":"completed" for index in (1,2) for step in ROUTE_STEPS}
            or plan["source_sha256"]!=source_sha
            or {k:v for k,v in entries.items() if k!="RESULT.json"}!=result["artifacts"]):
        raise Invalid("Raw route observation is incomplete or changed")
    snapshot=parse_route_samples(captured_route_samples(artifact,plan))
    if (route_view(snapshot)!=result["view"] or not time_span(snapshot.samples[-1]["end"],result["ended"],HOST_CLOCK)):
        raise Invalid("Route observation does not reproduce its classified view")
    return snapshot


class RouteHistory:
    """Retain successful tool observations losslessly without a directory per poll."""
    def __init__(self, evidence):
        self.evidence=evidence
        self.count=0
        self.digest=hashlib.sha256()
        self.prefix=hashlib.sha256()
        self.raw_bytes=0
        self.size=0
        self.node=None

    def append(self, reference):
        snapshot_id=reference["snapshot_id"]
        if not isinstance(snapshot_id,str) or not re.fullmatch(r"[0-9a-f]{32}",snapshot_id):
            raise Invalid("Invalid route history observation identity")
        folder=real_directory(self.evidence/snapshot_id)
        entries=inventory(folder)
        if set(entries)!=ROUTE_HISTORY_FILES:
            raise Invalid("Missing route observation artifacts before retention")
        files={name:base64.b64encode(route_artifact(folder,name)).decode("ascii") for name in entries}
        if entries!=history_inventory(files) or entries["RESULT.json"]["sha256"]!=reference["sha256"]:
            raise Invalid("Route history observation changed before retention")
        raw=json.dumps({"reference":reference,"files":files},separators=(",",":")).encode()
        header={"sequence":self.count+1,"offset":self.raw_bytes,"length":len(raw),
                "sha256":hashlib.sha256(raw).hexdigest(),"prefix_sha256":self.prefix.hexdigest()}
        frame=gzip.compress(json.dumps(header,separators=(",",":")).encode()+b"\t"+raw+b"\n",mtime=0)
        mode="ab" if self.count else "xb"
        path=self.evidence/ROUTE_HISTORY_NAME
        if self.count:
            regular(path)
        with open(path,mode,opener=route_opener) as journal:
            node=os.fstat(journal.fileno())
            key=(node.st_dev,node.st_ino)
            observed=regular(path)
            if (node.st_nlink!=1 or node.st_size!=self.size or self.node not in (None,key)
                    or (observed.st_dev,observed.st_ino)!=key):
                raise Invalid("Route history file was replaced or modified")
            journal.write(frame)
            journal.flush()
            os.fsync(journal.fileno())
        self.node=key
        self.digest.update(frame)
        self.prefix.update(raw)
        self.raw_bytes+=len(raw)
        self.count+=1
        self.size+=len(frame)
        # The original files remain recoverable byte for byte in the synced frame.
        shutil.rmtree(folder)

    def receipt(self):
        return {"count":self.count,"sha256":self.digest.hexdigest(),"bytes":self.size,
                "committed_raw_bytes":self.raw_bytes,"committed_raw_sha256":self.prefix.hexdigest()}


def history_inventory(files):
    if not isinstance(files,dict) or any(name not in ROUTE_HISTORY_FILES for name in files):
        raise Invalid("Unexpected retained route observation artifact")
    return {name:{"type":"file","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"executable":False}
            for name,value in files.items() for data in (base64.b64decode(value,validate=True),)}


ROUTE_HISTORY_FILES={"plan.json","RESULT.json"} | {
    f"{index}-{step}.{suffix}" for index in (1,2) for step in ROUTE_STEPS
    for suffix in (("start.json","command.json","value.json") if step=="ifindex" else
                   ("start.json","command.json","stdout","stderr"))}


def verify_route_history(evidence, summary, scope, origin, initial):
    path=real_directory(evidence)/ROUTE_HISTORY_NAME
    if (not isinstance(summary,dict) or set(summary)!=set(RouteHistory(evidence).receipt())
            or any(type(summary[k]) is not int or summary[k]<0 for k in ("bytes","count","committed_raw_bytes"))):
        raise Invalid("Invalid route history receipt")
    if not summary["count"]:
        if path.exists() or path.is_symlink() or summary!=RouteHistory(evidence).receipt():
            raise Invalid("Unexpected route history without observations")
        return
    if regular(path).st_size!=summary["bytes"] or sha(path)!=summary["sha256"]:
        raise Invalid("Route history bytes differ from the receipt")
    source_sha=sha(Path(__file__))
    count,offset=0,0
    prefix=hashlib.sha256()
    seen=set()
    previous=initial.samples[-1]["end"]
    with gzip.open(path,"rb") as journal:
        for line in journal:
            if count>=summary["count"] or not line.endswith(b"\n"):
                raise Invalid("Incomplete route history record")
            header,separator,body=line[:-1].partition(b"\t")
            if not separator or parse(header.decode())!={"sequence":count+1,"offset":offset,"length":len(body),
                    "sha256":hashlib.sha256(body).hexdigest(),"prefix_sha256":prefix.hexdigest()}:
                raise Invalid("Route history frame sequence, offset or digest differs")
            row=parse(body.decode())
            snapshot_id=row["reference"]["snapshot_id"]
            if not re.fullmatch(r"[0-9a-f]{32}",snapshot_id) or snapshot_id in seen:
                raise Invalid("Invalid retained route observation identity")
            seen.add(snapshot_id)
            files=row["files"]
            entries=history_inventory(files)
            if set(entries)!=ROUTE_HISTORY_FILES:
                raise Invalid("Missing route history artifacts")
            def artifact(name):
                return base64.b64decode(files[name],validate=True)
            plan=parse(artifact("plan.json").decode())
            stage=plan["scope"]["stage"]
            if stage not in {"public-tool-poll","public-recheck"}:
                raise Invalid("Unexpected stage in retained tool route history")
            snapshot=replay_route_observation(artifact,entries,row["reference"],{**scope,"stage":stage},origin,source_sha)
            if snapshot!=initial or not time_span(previous,snapshot.samples[0]["start"],HOST_CLOCK):
                raise Invalid("Route history changed or is out of observation order")
            previous=snapshot.samples[-1]["end"]
            count+=1
            offset+=len(body)
            prefix.update(body)
    if (count!=summary["count"] or sha(path)!=summary["sha256"] or offset!=summary["committed_raw_bytes"]
            or prefix.hexdigest()!=summary["committed_raw_sha256"]):
        raise Invalid("Route history count or bytes changed during replay")


def verify_archived_judge_routes(directory, receipt, *, seal, run_id, build):
    from portable.profiles import backend_contract, from_seal

    path=directory/"boundary.json"
    if sha(path)!=receipt["boundary_evidence_sha256"]:
        raise Invalid("Archived public Judge boundary changed")
    report=read(path)
    proof=report["public_transport"]
    require_origin(CONTROLLER,proof)
    token=receipt["docker"]["label"]
    if (token!=proof["attempt_token"] or receipt["run_id"]!=run_id
            or receipt["source"]!=seal["source"] or receipt["task_identity"]!=seal["task_identity"]):
        raise Invalid("Archived public Judge route evidence belongs to another attempt")
    profile=from_seal(seal)
    scope=route_scope(source=seal["source"],profile=profile.receipt(),backend=backend_contract(profile),
                      run_id=run_id,stage=None,engine=build["docker_engine_id"],task_identity=seal["task_identity"],attempt=token)
    evidence=directory/"route-observations"
    verify_protected_routes(proof,report["container"],build["docker_engine_id"],report["public_live_window"],
                            report["probe"],evidence=evidence,scope=scope)
    initial=parse_route_samples(proof["route_initial"])
    verify_route_history(evidence,receipt["route_history"],scope,CONTROLLER,initial)


def bridge_identity(network, token, owner, network_id):
    if (network["Id"] != network_id or network["Labels"].get(EGRESS_LABEL) != token
            or network["Name"] != "portable-egress-" + token
            or network["Driver"] != "bridge" or network["Scope"] != "local"
            or network["EnableIPv6"] or network["Internal"]
            or network["Options"].get("com.docker.network.bridge.enable_icc") != "false"
            or set(network["Containers"] or {}) != {owner}):
        raise Blocked("Unexpected dedicated egress bridge, owner or isolation settings")
    subnet, = network["IPAM"]["Config"]
    cidr, gateway = ipaddress.IPv4Network(subnet["Subnet"]), ipaddress.IPv4Address(subnet["Gateway"])
    member = ipaddress.IPv4Interface(network["Containers"][owner]["IPv4Address"])
    if gateway not in cidr or member.network != cidr or member.ip == gateway:
        raise Blocked("Inconsistent dedicated network address, gateway or member")
    return cidr


def verify_public_route_receipts(proof, evidence, scope):
    initial = parse_route_samples(proof["route_initial"])
    final = parse_route_samples(proof["route_final"])
    references=proof.get("route_receipts")
    if references is not None or proof.get("execution_origin")==CONTROLLER:
        if (not references or set(references)!={"initial","final"} or evidence is None or scope is None
                or references["initial"]["snapshot_id"]==references["final"]["snapshot_id"]):
            raise Invalid("Public proof lacks bound raw route observations")
        for key,snapshot in (("initial",initial),("final",final)):
            captured=verify_route_observation(evidence,references[key],
                        scope={**scope,"stage":"public-start" if key=="initial" else "public-audit"},
                        origin=evidence_origin(proof))
            if identity(captured.samples)!=identity(snapshot.samples):
                raise Invalid("Public proof does not reproduce the captured route sample bytes")
        expected={key:value for key,value in route_view(initial).items() if key!="protected"}
        expected["routes"]=expected.pop("decisions")
        if (identity(proof["route_observation"])!=identity(expected)
                or not time_span(initial.samples[-1]["end"],final.samples[0]["start"],HOST_CLOCK)):
            raise Invalid("Public proof differs from the ordered classified route observations")
    if initial != final:
        raise Blocked("Archived public-route observations disagree")
    return initial,final


def verify_protected_routes(proof, container, engine, window, probe, *, evidence=None, scope=None):
    token, owner, network = (proof[key] for key in ("attempt_token", "namespace_owner_id", "network_id"))
    if (not re.fullmatch(r"[0-9a-f]{32}", token) or not ID.fullmatch(owner) or not ID.fullmatch(network)
            or proof["engine_id"] != engine or container["attempt_token"] != token
            or container["host_config"]["NetworkMode"] != "container:" + owner
            or proof["namespace_before"] != proof["netns"] or proof["namespace_after"] != proof["netns"]
            or proof["netns"] != probe["net_namespace"]):
        raise Blocked("The raw route/bridge observation belongs to another Engine, run or namespace")
    initial,final=verify_public_route_receipts(proof,evidence,scope)
    initial_bridge, final_bridge = proof["bridge_initial"], proof["bridge_final"]
    first = bridge_identity(initial_bridge, token, owner, network)
    last = bridge_identity(final_bridge, token, owner, network)
    stable_fields = ("Id", "Name", "Driver", "Scope", "EnableIPv6", "Internal", "Options", "IPAM", "Containers", "Labels")
    if first != last or any(initial_bridge[key] != final_bridge[key] for key in stable_fields):
        raise Blocked("The bridge changed between public policy install and live verification")
    terminal = final.samples[-1]["end"]
    origin = initial.samples[-1]["end"]
    before = {**window["clock_before"], "domain": HOST_CLOCK}
    after = {**window["clock_after"], "domain": HOST_CLOCK}
    if (not time_span(origin, before, HOST_CLOCK) or not time_span(before, terminal, HOST_CLOCK)
            or not time_span(terminal, after, HOST_CLOCK)):
        raise Blocked("The route evidence is outside the same live attempt window")
    expected = restricted_ranges(initial.protected, [str(first)])
    if proof["excluded_routes"] != expected:
        raise PolicyMismatch("The effective deny set omits original host, LAN, bridge or mandatory reserved protection")
    require_kernel_policy(proof["kernel_rules"], expected)
    return expected


@contextmanager
def host_canary(boundary):
    """A local positive for a private address the fixture actually probes."""
    interface = boundary.routes.default[1]
    try:
        addresses = [own for name, _, entries, _ in boundary.routes.interfaces if name==interface
                     for own, _, _ in entries]
        if len(addresses) != 1:
            raise Blocked("One bounded local host canary address is required")
        address = addresses[0]
        if not any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(x) for x in boundary.denied):
            raise Blocked("The Mac host canary address is not included in the effective deny set")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((address, 0))
            listener.listen(2)
            listener.settimeout(2)
            peer = (address, listener.getsockname()[1])
            with socket.create_connection(peer, timeout=2):
                accepted, _ = listener.accept()
                accepted.close()
            yield peer
    except (OSError, subprocess.SubprocessError) as error:
        raise Blocked("Cannot establish the same-run local private canary") from error


def require_lease_budget(pin, *, utc, monotonic, seconds):
    from portable.network_controls import verify_pin

    pin = verify_pin(pin)
    if (not all(type(pin.get(key)) in (int, float) and isfinite(pin[key])
                for key in ("started_monotonic", "received_monotonic", "expires_monotonic"))
            or pin["expires_monotonic"] != pin["started_monotonic"] + pin["ttl"]
            or not pin["started_monotonic"] <= pin["received_monotonic"] <= monotonic
            or not pin["received"] <= utc
            or pin["expires_monotonic"] - monotonic <= seconds or pin["expires"] - utc <= seconds):
        raise Blocked("The original authenticated DNS lease cannot cover the bounded public control window")
    return pin



def verify_live_window(window, probe, denied):
    from portable.network_controls import HOST, PROTOCOLS, verify_pin

    pin = verify_pin(window["pin"])
    if pin["host"] != HOST or pin["expires_monotonic"] != pin["started_monotonic"] + pin["ttl"]:
        raise Blocked("The public learner lease does not follow the expected authenticated DNS clock")
    physical = (window["before"], window["after"])
    if (physical[0] != physical[1] or not ID.fullmatch(physical[0]["id"])
            or type(physical[0]["pid"]) is not int or physical[0]["pid"] <= 0
            or not physical[0]["started_at"] or physical[0]["running"] is not True):
        raise Blocked("The public learner main changed or exited inside its live validation window")

    def in_order(*values):
        return (all(type(value) in (int, float) and isfinite(value) for value in values)
                and all(first <= second for first, second in zip(values, values[1:])))

    began, ended = window["clock_before"], window["clock_after"]
    if (not in_order(began["utc"], pin["started"], pin["received"], ended["utc"])
            or not in_order(began["monotonic"], pin["started_monotonic"], pin["received_monotonic"], ended["monotonic"])
            or not ended["utc"] < pin["expires"] or not ended["monotonic"] < pin["expires_monotonic"]
            or abs((ended["utc"] - began["utc"]) - (ended["monotonic"] - began["monotonic"])) > 1):
        raise Blocked("The fresh DNS lease, observer clocks or terminal main confirmation is invalid")

    def outside_protected(value):
        address = ipaddress.IPv4Address(value)
        return address.is_global and not address.is_multicast and not any(
            address in ipaddress.IPv4Network(network) for network in denied)

    network = probe["public_egress"]
    dns = network["dns"]
    if (dns["host"] != pin["host"] or dns["resolvers"] != [RESOLVER]
            or dns["dns_error"] is not None or not dns["resolved"] or not all(map(outside_protected, dns["resolved"]))
            or not in_order(pin["received"], dns["started"], dns["ended"], ended["utc"])):
        raise Blocked("The learner did not demonstrate ordinary public resolving on its fixed resolver")
    tcp_dns = network["tcp_dns"]
    if (tcp_dns["peer"] != [RESOLVER, 53] or tcp_dns["host"] != pin["host"]
            or type(tcp_dns["answers"]) is not int or tcp_dns["answers"] < 1
            or not in_order(pin["received"], tcp_dns["started"], tcp_dns["ended"], ended["utc"])):
        raise Blocked("The separately approved TCP DNS transport control is incomplete")
    for rows in (window["host_web"], network["web"]):
        if [(row["protocol"], row["port"]) for row in rows] != list(PROTOCOLS):
            raise Blocked("The public HTTP/HTTPS control set is incomplete")
        for row in rows:
            protocol = row["protocol"]
            if (row["host"] != pin["host"] or row["ip"] != pin["ip"] or row["peer"] != pin["ip"]
                    or not outside_protected(row["peer"]) or row["peer_port"] != row["port"]
                    or row["url"] != f"{protocol.lower()}://{pin['host']}/"
                    or row["sni"] != (pin["host"] if protocol == "HTTPS" else None)
                    or row["tls_verified"] is not (True if protocol == "HTTPS" else None)
                    or row["socket_connected"] is not True or row["connected"] is not True
                    or row["status"] != 200 or not row["body_prefix_bytes"]
                    or not in_order(pin["received"], row["started"], row["ended"], ended["utc"])
                    or not in_order(row["started_monotonic"], row["ended_monotonic"])):
                raise Blocked("The fixed public endpoint, response, certificate or request timing is incomplete")
            if rows is window["host_web"] and not in_order(
                    pin["received_monotonic"], row["started_monotonic"], row["ended_monotonic"], ended["monotonic"]):
                raise Blocked("The host web controls are outside the observer clock")
    return network


class PublicBoundary:
    def __init__(self, docker, stage, token, *, route_evidence=None, route_binding=None):
        self.docker, self.stage, self.token = docker, stage, token
        self.owner = self.network = None
        self.rules = self.routes = self.denied = self.gateway = self.netns = None
        self.image_id = None
        self.execution_origin = current()
        self.cleanup = {}
        self.addresses = stage / "public-resolv.conf"
        self.name = "portable-egress-" + token
        self.label = f"{EGRESS_LABEL}={token}"
        self.route_evidence, self.route_binding = route_evidence, route_binding
        self.route_history = RouteHistory(route_evidence)

    def observe_routes(self, stage, attempt=None):
        if self.route_evidence is None or self.route_binding is None:
            raise Blocked("Public route observation has no caller-owned retained evidence directory")
        snapshot=route_snapshot(self.route_evidence,scope={**self.route_binding,"stage":stage},attempt=attempt)
        if attempt is not None and stage in {"public-tool-poll","public-recheck"}:
            self.route_history.append(snapshot.observation)
        return snapshot

    def start(self):
        self.routes = self.observe_routes("public-start")
        try:
            self.engine_id = self.docker("info", "--format", "{{.ID}}").stdout.strip()
            if not self.engine_id:
                raise Blocked("The public helper Engine has no verified identity")
            inspected, = json.loads(self.docker("image", "inspect", NFT_IMAGE).stdout)
            self.image_id = image_identity(inspected)["id"]
            self.network = self.docker("network", "create", "--driver", "bridge", "--label", self.label,
                                       "--opt", "com.docker.network.bridge.enable_icc=false", self.name).stdout.strip()
            if not ID.fullmatch(self.network):
                raise Blocked("Invalid dedicated egress network identity")
            self.owner = self.docker("create", "--name", self.name, "--label", self.label, "--pull", "never",
                "--platform", "linux/arm64", "--network", self.network, "--read-only", "--user", "0:0",
                "--cgroupns", "private", "--ipc", "private", "--restart", "no", "--cap-drop", "ALL",
                "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges", "--log-driver", "none",
                "--cpus", "0.25", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "32",
                "--entrypoint", "/bin/sh", self.image_id, "-c", "exec sleep 86400").stdout.strip()
            if not ID.fullmatch(self.owner):
                raise Blocked("Invalid dedicated egress container identity")
            self.docker("start", self.owner)
            network = self.inspect_network()
            self.initial_bridge = network
            ipam = network["IPAM"]["Config"]
            if len(ipam) != 1:
                raise Blocked("Egress bridge must have one known IPv4 subnet")
            self.gateway = str(ipaddress.IPv4Address(ipam[0]["Gateway"]))
            self.denied = restricted_ranges(self.routes.protected, [ipam[0]["Subnet"]])
            self.rules = nft_policy(self.denied)
            self.docker(
                "exec", self.owner, "/bin/sh", "-c", "printf '%s' \"$1\" | nft -f -", "portable-nft", self.rules)
            self.addresses.write_text(f"nameserver {RESOLVER}\noptions timeout:2 attempts:1\n")
            self.addresses.chmod(0o444)
            self.netns = self.docker("exec", self.owner, "readlink", "/proc/self/ns/net").stdout.strip()
            if not re.fullmatch(r"net:\[\d+\]", self.netns):
                raise Blocked("Egress holder did not report a real network namespace")
            self.ruleset = self.inspect_rules()
            return self
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            raise Blocked(f"Public namespace could not be proven: {error}") from error

    def inspect_network(self, docker=None):
        docker = docker or self.docker
        network, = json.loads(docker("network", "inspect", self.network).stdout)
        bridge_identity(network, self.token, self.owner, self.network)
        return network

    def inspect_rules(self, docker=None):
        docker = docker or self.docker
        holder, = json.loads(docker("inspect", self.owner).stdout)
        host = holder["HostConfig"]
        if (holder["Config"]["Labels"].get(EGRESS_LABEL) != self.token or holder["Image"] != self.image_id
                or not holder["State"]["Running"] or holder["Mounts"] or host["Privileged"]
                or host["CapDrop"] != ["ALL"] or host["CapAdd"] not in (["NET_ADMIN"], ["CAP_NET_ADMIN"])
                or host["PortBindings"] or host["NetworkMode"] not in {self.network, self.name} or not host["ReadonlyRootfs"]
                or host["Memory"] != 64 * 1024**2 or host["MemorySwap"] != host["Memory"]
                or host["NanoCpus"] != 250000000 or host["PidsLimit"] != 32 or host["Devices"]
                or host["DeviceRequests"] or host["PidMode"] not in {"", "private"}):
            raise Blocked("Egress owner is no longer an isolated privileged-in-namespace helper")
        self.inspect_network(docker)
        nft = json.loads(docker("exec", self.owner, "nft", "-j", "-s", "list", "table", "inet", TABLE).stdout)
        rows = nft["nftables"]
        require_kernel_policy(rows, self.denied)
        # Ignore display-only tool metadata, retaining the exact installed policy thereafter.
        return [row for row in rows if "metainfo" not in row]

    def counter(self):
        data = json.loads(self.docker("exec", self.owner, "nft", "-j", "list", "counter", "inet",
                                     TABLE, "blocked_addresses").stdout)
        counters = [row["counter"]["packets"] for row in data["nftables"] if "counter" in row]
        if len(counters) != 1 or type(counters[0]) is not int:
            raise Blocked("Missing namespace-local deny counter")
        return counters[0]

    def verify_probe(self, probe, before, window, confirm):
        self.check_live(stage="public-audit")
        if (probe["net_namespace"] != self.netns or not probe["tcp_negative"]
                or any(row["connected"] for row in probe["tcp_negative"].values()) or self.counter() <= before):
            raise Blocked("Public learner private-route isolation was not established")
        window.update(after=confirm(), clock_after={"utc": time.time(), "monotonic": time.monotonic()})
        try:
            network = verify_live_window(window, probe, self.denied)
        except (KeyError, TypeError, ValueError) as error:
            raise Blocked("The fresh public transport window is incomplete") from error
        proof={"attempt_token": self.token, "engine_id": self.engine_id, "namespace_before": self.netns,
                "namespace_after": self.last_namespace, "route_initial": self.routes.samples,
                "route_final": self.last_routes.samples, "bridge_initial": self.initial_bridge, "bridge_final": self.last_bridge,
                **({"route_receipts":{"initial":self.routes.observation,"final":self.last_routes.observation}}
                   if self.routes.observation is not None else {}),
                "producer": "live_docker_namespace_public_egress_v1", "execution_origin": self.execution_origin, "network_id": self.network,
                "namespace_owner_id": self.owner, "helper_image": self.image_id, "netns": self.netns,
                "policy_sha256": identity(self.rules), "kernel_rules_sha256": identity(self.ruleset),
                "kernel_rules": self.ruleset,
                "excluded_routes_sha256": identity(self.denied),
                "helper_limits": {"cpu": 0.25, "ram_bytes": 64*1024**2, "swap_bytes": 0, "pids": 32},
                "scope": "public IPv4 TCP/UDP; fixed public destination for DNS53; IPv6 disabled",
                "route_observation": {"interfaces": self.routes.interfaces, "routes": self.routes.decisions,
                                      "default": self.routes.default},
                "probe": network, "deny_counter_increased": True, "excluded_routes": self.denied}
        if self.routes.observation is not None:
            verify_public_route_receipts(proof,self.route_evidence,self.route_binding)
        return proof

    def check_live(self, attempt=None, *, stage="public-recheck"):
        def bounded(*args):
            maximum = min(8, attempt.remaining("public_kernel_policy_read")) if attempt else 8
            return self.docker(*args, timeout=maximum)

        self.last_routes = self.observe_routes(stage,attempt)
        self.last_bridge = self.inspect_network(bounded)
        self.last_namespace = bounded("exec", self.owner, "readlink", "/proc/self/ns/net").stdout.strip()
        if (self.engine_id != bounded("info", "--format", "{{.ID}}").stdout.strip()
                or self.netns != self.last_namespace or self.routes != self.last_routes
                or self.inspect_rules(bounded) != self.ruleset):
            raise Blocked("Mac routes, Engine, namespace or the installed public policy changed")

    def close(self):
        for kind, argv in (("containers", ("ps", "-aq", "--no-trunc")),
                           ("networks", ("network", "ls", "-q", "--no-trunc"))):
            try:
                selector = (*argv, "--filter", "label=" + self.label)
                ids = self.docker(*selector).stdout.split()
                for item in ids:
                    if not ID.fullmatch(item):
                        raise Blocked("Unexpected ID in dedicated public cleanup")
                    self.docker(*(("rm", "-f") if kind == "containers" else ("network", "rm")), item)
                unremoved = self.docker(*selector).stdout.split()
                self.cleanup[kind] = {"selected": ids, "remaining": unremoved}
                if unremoved:
                    raise Blocked("Unclean dedicated public resources")
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                self.cleanup[kind] = {"error": type(error).__name__}
        if any(row.get("remaining") != [] for row in self.cleanup.values()):
            raise Blocked("Unverified dedicated public cleanup")


def policy_implementation_digest():
    folder = Path(__file__).parent
    return identity({name: sha(folder / name) for name in ("public_boundary.py", "public_probe.py", "docker_backend.py", "../network_controls.py")})
