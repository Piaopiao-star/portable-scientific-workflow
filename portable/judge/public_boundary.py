"""Namespace-local public transport. The learner never receives NET_ADMIN."""
from dataclasses import asdict, dataclass, field, replace
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
from math import isfinite
import subprocess
import time
from contextlib import contextmanager
from uuid import uuid4

from portable.evidence_origin import CONTROLLER, current, evidence_origin, require_origin
from portable.integrity import Blocked, Invalid, encoded, identity, inventory, parse, read, real_directory, regular, sha, write
from portable.network_controls import HOST_CLOCK, clock_sample, time_span

from .route_history import NAME as ROUTE_HISTORY_NAME, RouteHistory

# Already pinned by the Harbor 0.28.0 wheel's egress sidecar Dockerfile.
NFT_IMAGE = ("gogost/gost:3.2.7-nightly.20260602@"
             "sha256:afc0137758ab4ce399d47a299f9abbacbf522b52a17e59cbb4b4e7a1a66e9196")
EGRESS_LABEL = "org.scienceharbor.public-egress-attempt"
RESOLVER = "1.1.1.1"
TABLE = "portable_egress"
ROUTE_SCHEMA = "mac-ipv4-ifconfig-netstat-v2"
ROUTE_CAPTURE = "mac-ipv4-route-observation-v2"
ROUTE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
ROUTE_COMMANDS = {"ifconfig": ("/sbin/ifconfig", "-a"), "netstat": ("/usr/sbin/netstat", "-rn", "-f", "inet")}
ROUTE_STEPS = (*ROUTE_COMMANDS, "ifindex")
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


def prepare_helper(run, seal, run_id, engine_id, *, bootstrap_recheck=None, preparation=None):
    from portable.images import docker, docker_ready
    from portable.readiness import subject

    if preparation is not None:
        from portable.preflight import require_active_preparation
        _,binding,_=require_active_preparation(run,seal,preparation)
        if (bootstrap_recheck is not None or run_id!=binding["run_id"] or engine_id!=binding["runtime"]["engine"]):
            raise Invalid("Internal helper does not belong to this canary or Engine")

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
    if bootstrap_recheck is not None:
        result["bootstrap_recheck"]=bootstrap_recheck
    if preparation is not None:
        result["bootstrap_preparation"]=preparation
    write(destination, result)
    return result


def verify_helper(path, seal, run_id, engine_id, *, live=False, preparation=None):
    from portable.readiness import subject

    if not path.is_file():
        raise Blocked("Prepare the fixed public helper for this run before opening Docker trials")
    result = read(path)
    image = result.get("image", {})
    if (result.get("bootstrap_preparation")!=preparation
            or set(result)-{"bootstrap_recheck","bootstrap_preparation"} != {"producer", "status", "subject", "image", "engine", "action", "execution_origin"}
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



IP = ipaddress.IPv4Address
NET = ipaddress.IPv4Network
RESERVED = tuple(map(NET, SPECIAL))
DEFAULT_ROUTE = NET("0.0.0.0/0")
CANONICAL = "canonical_ipv4"
SCOPED_CARRIER = "p2p_primary_scoped_carrier"
LEGACY_SPLITS = tuple(frozenset(map(NET, form)) for form in (
    ("0.0.0.0/1", "128.0.0.0/1"),
    ("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"),
    ("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"),
    ("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"),
))
SCOPED_SPLIT = frozenset(map(NET, (
    "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4",
    "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
)))
IF_FLAGS = frozenset(
    "UP BROADCAST DEBUG LOOPBACK POINTOPOINT SMART RUNNING NOARP PROMISC ALLMULTI OACTIVE "
    "SIMPLEX LINK0 LINK1 LINK2 MULTICAST NOTRAILERS".split()
)
ROUTE_FLAGS = frozenset("UGHSCILWbimcrgD")
LINK_NEIGHBOR = re.compile(r"[0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5}", re.IGNORECASE)


@dataclass(frozen=True)
class RouteRow:
    prefix: ipaddress.IPv4Network
    gateway: str
    gateway_kind: str
    flags: str
    interface: str
    index: int
    scope: int | None
    expiry_kind: str

    @property
    def action(self):
        return self.interface, self.index, self.gateway_kind, self.gateway


@dataclass(frozen=True)
class InterfaceEvidence:
    name: str
    flags: tuple
    addresses: tuple
    index: int
    flag_mask: int
    status: str | None
    is_bridge: bool
    bridge_members: tuple


@dataclass(frozen=True)
class RouteSnapshot:
    branch: str
    roles: tuple
    protected: frozenset
    interfaces: tuple
    routes: tuple
    decisions: tuple
    partitions: tuple = ()
    samples: tuple = field(default=(), compare=False)
    observation: dict | None = field(default=None, compare=False)

    def carrier(self):
        role = "scoped_carrier" if self.branch == SCOPED_CARRIER else "physical_default"
        return dict(self.roles)[role]


def interface_values(raw):
    interfaces = {}
    current = None
    for line in raw.splitlines() if isinstance(raw, str) else raw:
        header = re.fullmatch(r"([^:\s]+): flags=([0-9a-f]+)<([^>]*)>(?:[ \t]+.*)?", line)
        if header:
            flags = header[3].split(",") if header[3] else []
            mask = int(header[2], 16)
            if not flags and mask != 0:
                raise Blocked("Nonzero macOS interface flags have no decoded names")
            if flags and mask == 0:
                raise Blocked("Zero macOS interface flags have decoded names")
            if len(set(flags)) != len(flags) or set(flags) - IF_FLAGS:
                raise UnsupportedTopology("Unknown or duplicate macOS interface flags")
            current = {"name": header[1], "flags": sorted(flags), "flag_mask": mask, "addresses": [],
                       "members": [], "bridge": bool(re.fullmatch(r"bridge[0-9]+", header[1])), "status": None}
            if current["name"] in interfaces:
                raise Blocked("Duplicate macOS interface identity")
            interfaces[current["name"]] = current
        elif line and not line[0].isspace():
            raise Blocked("Malformed macOS interface header")
        elif (entry := line.strip()).startswith("member:"):
            member = re.fullmatch(r"member: ([^\s]+) flags=[0-9a-f]+<[^>]*>", entry)
            if current is None or member is None or member[1] in current["members"]:
                raise Blocked("Invalid or duplicate macOS bridge member")
            current["bridge"] = True
            current["members"].append(member[1])
        elif current is not None and entry == "Configuration:":
            current["bridge"] = True
        elif current is not None and entry.startswith("status:"):
            status = entry.removeprefix("status:").strip()
            if current["status"] is not None or status not in {"active", "inactive"}:
                raise UnsupportedTopology("Unknown or duplicate macOS interface status")
            current["status"] = status
        elif re.match(r"^\s*inet ", line):
            row = re.fullmatch(r"\s*inet ([0-9.]+)(?: --> ([0-9.]+))? netmask (0x[0-9a-f]+)(?: broadcast ([0-9.]+))?\s*", line)
            if not current or not current["flags"] or not row:
                raise UnsupportedTopology("Unsupported macOS interface IPv4 address/mask")
            try:
                own = IP(row[1])
                peer = IP(row[2]) if row[2] else None
                mask = IP(int(row[3], 16))
                net = NET(f"{own}/{mask}", strict=False)
                if row[4] is not None and (peer is not None or IP(row[4]) not in net):
                    raise ValueError("broadcast is inconsistent with the local IPv4 subnet")
            except ValueError as error:
                raise UnsupportedTopology("Invalid macOS interface IPv4 address or mask") from error
            if ("POINTOPOINT" in current["flags"]) != (peer is not None):
                raise Blocked("A macOS point-to-point interface lacks its explicit peer identity")
            address = (str(own), str(net), str(peer) if peer is not None else None)
            if address in current["addresses"]:
                raise Blocked("Duplicate macOS interface IPv4 address")
            current["addresses"].append(address)
    if any(member == name or member not in interfaces for name, row in interfaces.items() for member in row["members"]):
        raise Blocked("The bridge member does not name a different observed interface")
    return interfaces


def route_prefix(destination):
    if destination == "default":
        return DEFAULT_ROUTE
    net, sep, prefix = destination.partition("/")
    parts = net.split(".")
    if not 1 <= len(parts) <= 4 or any(not re.fullmatch(r"0|[1-9][0-9]{0,2}", part) for part in parts):
        raise UnsupportedTopology("Unsupported address in macOS IPv4 route table")
    if sep and not re.fullmatch(r"0|[1-9][0-9]?", prefix):
        raise UnsupportedTopology("Unsupported macOS IPv4 route prefix length")
    address = ".".join(parts + ["0"] * (4 - len(parts)))
    try:
        return NET(f"{address}/{prefix if sep else 8 * len(parts)}", strict=True)
    except ValueError as error:
        raise UnsupportedTopology("Malformed or non-aligned macOS IPv4 route prefix") from error


def read_route_table(raw, interfaces, indices):
    header = None
    routes = []
    for line in raw.splitlines() if isinstance(raw, str) else raw:
        columns = line.split()
        if not columns:
            continue
        if columns[0] == "Destination":
            if header is not None or columns not in (
                    ["Destination", "Gateway", "Flags", "Netif"],
                    ["Destination", "Gateway", "Flags", "Netif", "Expire"]):
                raise UnsupportedTopology("Unsupported macOS route table headers")
            header = columns
            continue
        if header is None:
            if line.strip() not in {"Routing tables", "Internet:"}:
                raise Blocked("Cannot prove the macOS IPv4 route table header")
            continue
        if len(columns) != 4 and (len(header) != 5 or len(columns) != 5):
            raise Blocked("Cannot prove the macOS IPv4 route table")
        destination, gateway, flags, interface = columns[:4]
        if interface not in interfaces or not interfaces[interface]["flags"]:
            raise UnsupportedTopology("Unclassified macOS route interface")
        if "U" not in flags or len(set(flags)) != len(flags) or set(flags) - ROUTE_FLAGS:
            raise UnsupportedTopology("Unknown or non-forwarding macOS route action flags")
        prefix = route_prefix(destination)
        idx = indices[interface]
        if "H" in flags and prefix.prefixlen != 32:
            raise UnsupportedTopology("A macOS host route does not identify one address")
        if gateway.startswith("link#"):
            if gateway != f"link#{idx}" or "G" in flags or "L" in flags:
                raise UnsupportedTopology("Route link gateway does not name its recorded interface index or action")
            kind = "link"
        elif LINK_NEIGHBOR.fullmatch(gateway):
            if "L" not in flags or "G" in flags or prefix.prefixlen != 32:
                raise UnsupportedTopology("A macOS neighbor route lacks its link-layer host binding")
            kind = "neighbor"
        elif gateway == interface and "POINTOPOINT" in interfaces[interface]["flags"] and "G" not in flags:
            kind = "interface"
        else:
            try:
                IP(gateway)
            except ValueError as error:
                raise UnsupportedTopology("Unknown macOS route gateway action") from error
            if "L" in flags:
                raise UnsupportedTopology("A link-layer route does not carry a neighbor address")
            kind = "gateway" if "G" in flags else "address"
        expiry = columns[4] if len(columns) == 5 else None
        if expiry is not None and expiry != "!" and not re.fullmatch(r"[0-9]+", expiry):
            raise UnsupportedTopology("Unknown macOS route expiration field")
        # The raw snapshots retain the countdown. Its display value isn't
        # part of a route decision, but its presence and kind are.
        expiry_kind = "expires" if expiry is not None and expiry != "!" else expiry or "none"
        routes.append(RouteRow(prefix, gateway, kind, flags, interface, idx, idx if "I" in flags else None, expiry_kind))
    if header is None or not routes:
        raise Blocked("Missing macOS IPv4 route table header or rows")
    return tuple(routes)


def interface_networks(interfaces):
    return {name: frozenset(net for own, network, peer in row["addresses"]
                            for net in (NET(own), NET(peer if peer is not None else network)))
            for name, row in interfaces.items()}


def active(row):
    return {"UP", "RUNNING"} <= set(row["flags"]) and row["status"] != "inactive"


def point_to_point(row):
    return (active(row) and "POINTOPOINT" in row["flags"] and not row["bridge"]
            and bool(row["addresses"]) and all(
                peer is not None and all(not (ip.is_unspecified or ip.is_multicast or ip.is_loopback)
                                         for ip in (IP(own), IP(peer)))
                for own, _, peer in row["addresses"]))


def carries_gateway(route, interfaces):
    row = interfaces[route.interface]
    if (not active(row) or {"POINTOPOINT", "LOOPBACK"} & set(row["flags"]) or row["bridge"]
            or any(route.interface in item["members"] for item in interfaces.values())
            or route.gateway_kind != "gateway"):
        return False
    gate = IP(route.gateway)
    own_addresses = {own for item in interfaces.values() for own, _, _ in item["addresses"]}
    return (route.gateway not in own_addresses and not (gate.is_unspecified or gate.is_loopback or gate.is_multicast)
            and any(net.prefixlen < 32 and gate in net
                    and (net.prefixlen == 31 or gate not in {net.network_address, net.broadcast_address})
                    for _, network, _ in row["addresses"] for net in (NET(network),)))


def canonical_routes(routes, default, interfaces, owned):
    if (not re.fullmatch(r"en[0-9]+", default.interface) or default.scope is not None
            or not carries_gateway(default, interfaces) or set(default.flags) - set("UGSCcg")):
        raise UnsupportedTopology("The physical IPv4 default does not match a unique on-link gateway")
    by_group, decisions, exact_dest = {}, [], set()
    for route in routes:
        net, gateway, flags, interface = route.prefix, route.gateway, route.flags, route.interface
        if net in exact_dest:
            raise UnsupportedTopology("Repeated IPv4 prefix has an unsupported alternate route")
        exact_dest.add(net)
        if route == default:
            decision = "physical_default"
        elif any(net.subnet_of(protect) for protect in (*owned[interface], *RESERVED)):
            decision = "independently_protected_link_or_reserved"
        elif route.action == default.action and route.scope is None:
            decision = "routed_through_verified_physical_gateway"
        elif (interface.startswith("utun") and 0 < net.prefixlen <= 8 and set(flags) <= set("UG")
              and point_to_point(interfaces[interface]) and route.gateway_kind == "link"):
            decision = "delegated_default_range"
            by_group.setdefault((interface, gateway), set()).add(net)
        else:
            raise UnsupportedTopology(
                f"Unsupported or ambiguous IPv4 route {net} on {interface}; no evidence of local scope or transit")
        decisions.append(decision)
    if by_group and (len(by_group) != 1 or next(iter(by_group.values())) not in LEGACY_SPLITS):
        raise UnsupportedTopology("The active tunnel has no uniquely supported split-default route structure")
    return (("physical_default", default),), tuple(decisions)


def forwarding_partitions(routes, protected, roles):
    """Sweep all route and deny boundaries without selecting a kernel winner."""
    changes = {0: [], 1 << 32: []}
    for number, route in enumerate(routes):
        changes.setdefault(int(route.prefix.network_address), []).append((number, True))
        changes.setdefault(int(route.prefix.broadcast_address) + 1, []).append((number, False))
    for network in ipaddress.collapse_addresses(protected):
        changes.setdefault(int(network.network_address), []).append((None, True))
        changes.setdefault(int(network.broadcast_address) + 1, []).append((None, False))
    active_rows, partitions = set(), []
    denied = False
    approved = {row.action for _, row in roles}
    boundaries = sorted(changes)
    for start, end in zip(boundaries, boundaries[1:]):
        for key, begins in changes[start]:
            if key is None:
                denied = begins
            elif begins:
                active_rows.add(key)
            else:
                active_rows.remove(key)
        if not denied:
            candidates = tuple(sorted(active_rows))
            actions = {routes[index].action for index in candidates}
            if not actions or not actions <= approved:
                raise UnsupportedTopology(f"Unapproved route action for unprotected IPv4 range at {IP(start)}")
            partitions.append((str(IP(start)), str(IP(end - 1)), candidates))
    return tuple(partitions)


def scoped_carrier_routes(routes, defaults, interfaces, protected):
    # The Darwin if_flags bits that establish interface state and role.
    for facts in interfaces.values():
        for name, bit in (("UP", 0x1), ("LOOPBACK", 0x8), ("POINTOPOINT", 0x10), ("RUNNING", 0x40)):
            if bool(facts["flag_mask"] & bit) != (name in facts["flags"]):
                raise UnsupportedTopology("The interface role flags contradict their Darwin flag mask")
    primaries = [row for row in defaults if row.scope is None]
    carriers = [row for row in defaults if row.scope is not None]
    if len(primaries) != 1 or len(carriers) != 1:
        raise UnsupportedTopology("Expected one unscoped P2P primary and one scoped on-link carrier")
    primary, carrier = primaries[0], carriers[0]
    if (primary.gateway_kind != "link" or not point_to_point(interfaces[primary.interface])
            or set(primary.flags) - set("UCSg")):
        raise UnsupportedTopology("The unscoped default lacks the supported active P2P next hop")
    if (carrier.interface == primary.interface or not carries_gateway(carrier, interfaces)
            or set(carrier.flags) - set("UGCScIig")):
        raise UnsupportedTopology("The scoped default lacks the supported nonbridge on-link carrier")
    roles = (("p2p_primary", primary), ("scoped_carrier", carrier))
    # The raw table has already been validated, including covered rows.
    # Multiple identical actions can repeat; a given prefix/scope may not
    # disagree about its destination action, even in denied space.
    by_prefix_scope, aggregates, decisions = {}, set(), []
    for route in routes:
        net = route.prefix
        key = net, route.scope
        prior = by_prefix_scope.get(key)
        if prior is not None and prior != route.action:
            raise UnsupportedTopology(f"Conflicting macOS route actions for {net} in one scope")
        if route == primary:
            decision = "p2p_primary"
        elif route == carrier:
            decision = "scoped_carrier"
        elif (net in SCOPED_SPLIT and route.action == primary.action and route.scope is None
              and "S" in route.flags and set(route.flags) <= set("UCSg")):
            if net in aggregates:
                raise UnsupportedTopology("Repeated P2P aggregate")
            aggregates.add(net)
            decision = "p2p_aggregate"
        elif any(net.subnet_of(network) for network in protected):
            decision = "independently_protected"
        elif (net.prefixlen == 32 and route.scope == primary.index and route.action == primary.action
              and "H" in route.flags and set(route.flags) <= set("UHISWig")):
            decision = "scoped_same_p2p_host"
        else:
            raise UnsupportedTopology(f"Unsupported unprotected route {net} on {route.interface}")
        if prior is not None and decision != "independently_protected":
            raise UnsupportedTopology(f"Repeated unprotected macOS route for {net} in one scope")
        by_prefix_scope[key] = route.action
        decisions.append(decision)
    if aggregates != SCOPED_SPLIT:
        raise UnsupportedTopology("The P2P aggregates do not exactly cover IPv4 outside the reserved zero block")
    return roles, tuple(decisions), forwarding_partitions(routes, protected, roles)


def classified_routes(raw, interfaces, indices):
    if (set(indices) != set(interfaces) or not any(row["addresses"] for row in interfaces.values())
            or any(type(value) is not int or not 1 <= value <= 65535 for value in indices.values())
            or len(set(indices.values())) != len(indices)):
        raise Blocked("Raw interface and kernel ifindex observations disagree")
    routes = read_route_table(raw, interfaces, indices)
    defaults = [row for row in routes if row.prefix == DEFAULT_ROUTE]
    owned = interface_networks(interfaces)
    local = frozenset().union(*owned.values())
    if len(defaults) == 1:
        roles, decisions = canonical_routes(routes, defaults[0], interfaces, owned)
        branch, partitions = CANONICAL, ()
    elif len(defaults) == 2 and any(row.scope is None and row.gateway_kind == "link" for row in defaults):
        # Keep exact host/LAN networks in the snapshot. The sieve takes their
        # union with SPECIAL independently of what any route row claims.
        protected = protected_networks(local)
        roles, decisions, partitions = scoped_carrier_routes(routes, defaults, interfaces, protected)
        branch = SCOPED_CARRIER
    else:
        raise UnsupportedTopology("Expected one stable physical IPv4 default route or the supported P2P/carrier pair")
    facts = tuple(InterfaceEvidence(name, tuple(row["flags"]), tuple(sorted(row["addresses"])), indices[name],
                                    row["flag_mask"], row["status"], row["bridge"], tuple(sorted(row["members"])))
                  for name, row in sorted(interfaces.items()))
    return RouteSnapshot(branch, roles, local, facts, routes, decisions, partitions)


def host_routes(raw, interfaces_raw="", indices=None):
    view = classified_routes(raw, interface_values(interfaces_raw), indices or {})
    return view.protected, view.roles


def protected_networks(local, subnets=()):
    return tuple(ipaddress.collapse_addresses((*RESERVED, *local, *map(NET, subnets))))


def restricted_ranges(local, subnets):
    deny = protected_networks(local, subnets)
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
        views.append(classified_routes(sample["netstat"], interfaces, indices))
    if views[0] != views[1]:
        raise Blocked("Mac interface or route identity changed during the snapshot")
    return replace(views[0], samples=tuple(samples))


def route_view(snapshot, bridge=None):
    def describe(row):
        return {**asdict(row), "prefix": str(row.prefix)}

    deny = protected_networks(snapshot.protected, [bridge] if bridge is not None else [])
    partitions = snapshot.partitions
    if bridge is not None and snapshot.branch == SCOPED_CARRIER:
        partitions = forwarding_partitions(snapshot.routes, deny, snapshot.roles)
    action_roles = {row.action: name for name, row in snapshot.roles}
    return {"branch": snapshot.branch, "roles": {name: describe(row) for name, row in snapshot.roles},
            "host_protected": sorted(map(str, snapshot.protected)), "effective_protected": list(map(str, deny)),
            "interfaces": json.loads(encoded([asdict(row) for row in snapshot.interfaces])),
            "routes": [{**describe(row), "classification": decision}
                       for row, decision in zip(snapshot.routes, snapshot.decisions)],
            "partitions": [{"first": first, "last": last, "matching_rows": list(candidates),
                            "candidate_roles": sorted({action_roles[snapshot.routes[index].action]
                                                       for index in candidates})}
                           for first, last, candidates in partitions]}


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


def captured_route_samples(artifact, plan, text_lines=None):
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
                if text_lines is None:
                    raw[step]=artifact(f"{key}.stdout").decode("utf-8")
                    artifact(f"{key}.stderr")
                else:
                    raw[step]=text_lines(f"{key}.stdout")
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


def valid_snapshot_id(snapshot_id):
    if not isinstance(snapshot_id,str) or not re.fullmatch(r"[0-9a-f]{32}",snapshot_id):
        raise Invalid("Invalid route observation identity")
    return snapshot_id


def source_file_sha():
    return sha(Path(__file__))


def verify_route_observation(evidence, reference, *, scope, origin):
    """Replay only sealed files. Nothing here performs a host query."""
    snapshot_id=valid_snapshot_id(reference["snapshot_id"])
    folder=real_directory(evidence / snapshot_id)
    return replay_route_observation(lambda name: route_artifact(folder,name),inventory(folder),
                                    reference,scope,origin,source_file_sha())


def replay_route_observation(artifact, entries, reference, scope, origin, source_sha, text_lines=None):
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
    snapshot=parse_route_samples(captured_route_samples(artifact,plan,text_lines))
    if (route_view(snapshot)!=result["view"] or not time_span(snapshot.samples[-1]["end"],result["ended"],HOST_CLOCK)):
        raise Invalid("Route observation does not reproduce its classified view")
    return snapshot


ROUTE_HISTORY_FILES={"plan.json","RESULT.json"} | {
    f"{index}-{step}.{suffix}" for index in (1,2) for step in ROUTE_STEPS
    for suffix in (("start.json","command.json","value.json") if step=="ifindex" else
                   ("start.json","command.json","stdout","stderr"))}


def verify_route_history(evidence, summary, scope, origin, initial):
    from .route_history import verify as verify_frames

    verify_frames(real_directory(evidence),summary,scope,origin,initial)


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


BRIDGE_FIELDS = ("Id", "Name", "Driver", "Scope", "EnableIPv6", "Internal",
                 "Options", "IPAM", "Containers", "Labels")


def same_bridge(first, last):
    return all(first[key] == last[key] for key in BRIDGE_FIELDS)


def verify_public_route_receipts(proof, evidence, scope, bridge):
    initial = parse_route_samples(proof["route_initial"])
    final = parse_route_samples(proof["route_final"])
    references=proof.get("route_receipts")
    if references is not None or proof.get("execution_origin")==CONTROLLER or initial.branch==SCOPED_CARRIER:
        if (not references or set(references)!={"initial","final"} or evidence is None or scope is None
                or references["initial"]["snapshot_id"]==references["final"]["snapshot_id"]):
            raise Invalid("Public proof lacks bound raw route observations")
        for key,snapshot in (("initial",initial),("final",final)):
            captured=verify_route_observation(evidence,references[key],
                        scope={**scope,"stage":"public-start" if key=="initial" else "public-audit"},
                        origin=evidence_origin(proof))
            if identity(captured.samples)!=identity(snapshot.samples):
                raise Invalid("Public proof does not reproduce the captured route sample bytes")
        expected = route_view(initial, bridge)
        if (proof.get("route_observation")!=expected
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
    initial_bridge, final_bridge = proof["bridge_initial"], proof["bridge_final"]
    first = bridge_identity(initial_bridge, token, owner, network)
    last = bridge_identity(final_bridge, token, owner, network)
    if first != last or not same_bridge(initial_bridge, final_bridge):
        raise Blocked("The bridge changed between public policy install and live verification")
    initial, final = verify_public_route_receipts(proof, evidence, scope, first)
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
    carrier = boundary.routes.carrier()
    try:
        addresses = [own for row in boundary.routes.interfaces if row.name == carrier.interface
                     for own, network, _ in row.addresses if IP(carrier.gateway) in NET(network)]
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
    def __init__(self, docker, stage, token, *, route_evidence=None, route_binding=None, delivery_run=None):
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
        self.route_history = RouteHistory(route_evidence,delivery_run,stage if delivery_run is not None else None)

    def observe_routes(self, stage, attempt=None):
        if self.route_evidence is None or self.route_binding is None:
            raise Blocked("Public route observation has no caller-owned retained evidence directory")
        snapshot=route_snapshot(self.route_evidence,scope={**self.route_binding,"stage":stage},attempt=attempt)
        if attempt is not None and stage in {"public-tool-poll","public-recheck"}:
            self.route_history.append(snapshot.observation,remaining=attempt.remaining)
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
        bridge = (bridge_identity(self.initial_bridge, self.token, self.owner, self.network)
                  if self.routes.observation is not None else None)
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
                "route_observation": route_view(self.routes, bridge),
                "probe": network, "deny_counter_increased": True, "excluded_routes": self.denied}
        if self.routes.observation is not None:
            verify_public_route_receipts(proof, self.route_evidence, self.route_binding, bridge)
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
                or not same_bridge(self.initial_bridge, self.last_bridge)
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
