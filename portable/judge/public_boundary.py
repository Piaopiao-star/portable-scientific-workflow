"""Namespace-local public transport. The learner never receives NET_ADMIN."""
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
from contextlib import contextmanager

from portable.integrity import Blocked, identity, sha

# Already pinned by the Harbor 0.28.0 wheel's egress sidecar Dockerfile.
NFT_IMAGE = ("gogost/gost:3.2.7-nightly.20260602@"
             "sha256:afc0137758ab4ce399d47a299f9abbacbf522b52a17e59cbb4b4e7a1a66e9196")
EGRESS_LABEL = "org.scienceharbor.public-egress-attempt"
RESOLVER = "1.1.1.1"
TABLE = "portable_egress"
ID = re.compile(r"[0-9a-f]{64}")
SPECIAL = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)


def host_routes(raw):
    """Block locally scoped macOS IPv4 routes in addition to reserved address space."""
    routes, defaults, interfaces = set(), [], set()
    header = None
    for line in raw.splitlines():
        columns = line.split()
        if line.startswith("Destination "):
            if "Netif" not in columns:
                raise Blocked("Unsupported macOS route table columns")
            header = columns.index("Netif")
            continue
        if header is None or not columns:
            continue
        if len(columns) <= header:
            raise Blocked("Cannot prove the macOS IPv4 route table")
        dest, interface = columns[0], columns[header]
        if dest == "default":
            defaults.append((columns[1], interface))
            continue
        net, sep, prefix = dest.partition("/")
        parts = net.split(".")
        if not 1 <= len(parts) <= 4 or any(not p.isdecimal() for p in parts):
            raise Blocked("Unsupported address in macOS IPv4 route table")
        address = ".".join(parts + ["0"] * (4 - len(parts)))
        try:
            routes.add(ipaddress.IPv4Network(f"{address}/{prefix if sep else 8 * len(parts)}", strict=False))
        except ValueError as error:
            raise Blocked("Cannot validate local IPv4 route") from error
        if not interface.startswith("lo"):
            interfaces.add(interface)
    if len(defaults) != 1 or not re.fullmatch(r"en[0-9]+", defaults[0][1]):
        raise Blocked("One inspectable macOS physical default route is required for public isolation")
    # A VPN/interface-specific default path outside an inspectable single route is unsupported.
    if any(not re.fullmatch(r"(en|bridge|awdl|llw|ap|utun)[0-9]+", interface) for interface in interfaces):
        raise Blocked("Unsupported macOS IPv4 interface-specific routes for the public boundary")
    return routes, defaults[0]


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
  meta nfproto ipv4 tcp dport 443 accept
 }}
 chain input {{
  type filter hook input priority filter; policy drop;
  iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 accept
  meta nfproto ipv4 ct state established,related accept
 }}
 chain forward {{ type filter hook forward priority filter; policy drop; }}
}}
"""


def route_snapshot(attempt=None):
    try:
        raw = subprocess.check_output(["/usr/sbin/netstat", "-rn", "-f", "inet"], text=True, timeout=min(5, attempt.remaining("public_route_read")) if attempt else 5,
                                      env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as error:
        raise Blocked("Cannot inspect current Mac routes") from error
    return host_routes(raw)


@contextmanager
def host_canary(boundary):
    """A local positive for a private address the fixture actually probes."""
    interface = boundary.routes[1][1]
    try:
        raw = subprocess.check_output(["/sbin/ifconfig", interface], timeout=4, text=True)
        addresses = re.findall(r"(?m)^\s*inet ([0-9.]+)\s", raw)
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


class PublicBoundary:
    def __init__(self, docker, stage, token):
        self.docker, self.stage, self.token = docker, stage, token
        self.owner = self.network = None
        self.rules = self.routes = self.denied = self.gateway = self.netns = None
        self.image_id = None
        self.cleanup = {}
        self.addresses = stage / "public-resolv.conf"
        self.name = "portable-egress-" + token
        self.label = f"{EGRESS_LABEL}={token}"

    def start(self):
        self.routes = route_snapshot()
        try:
            inspected, = json.loads(self.docker("image", "inspect", NFT_IMAGE).stdout)
            if (inspected["Architecture"] != "arm64" or inspected["Os"] != "linux"
                    or inspected["Config"].get("Volumes") or not any(
                        ref.endswith(NFT_IMAGE.split("@")[1]) for ref in inspected["RepoDigests"])):
                raise Blocked("Public boundary image does not match the pinned release")
            self.image_id = inspected["Id"]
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
            ipam = network["IPAM"]["Config"]
            if len(ipam) != 1:
                raise Blocked("Egress bridge must have one known IPv4 subnet")
            self.gateway = str(ipaddress.IPv4Address(ipam[0]["Gateway"]))
            self.denied = restricted_ranges(self.routes[0], [ipam[0]["Subnet"]])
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
        if (network["Id"] != self.network or network["Labels"].get(EGRESS_LABEL) != self.token
                or network["Driver"] != "bridge" or network["Scope"] != "local"
                or network["EnableIPv6"] or network["Internal"]
                or set(network["Containers"] or {}) != {self.owner}):
            raise Blocked("Unexpected dedicated egress bridge or member")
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
        chains = {row["chain"]["name"]: row["chain"] for row in rows if "chain" in row}
        by_chain = {name: [row["rule"] for row in rows if "rule" in row and row["rule"]["chain"] == name]
                    for name in chains}
        if (set(chains) != {"input", "forward", "output"} or any(
                row["hook"] != name or row["policy"] != "drop" or row["type"] != "filter"
                for name, row in chains.items())
                or chains["output"]["prio"] != -310
                or [len(by_chain[name]) for name in ("output", "input", "forward")] != [5, 2, 0]):
            raise Blocked("Egress kernel omitted the expected default-deny chains")
        # Ignore display-only tool metadata, retaining the exact installed policy thereafter.
        return [row for row in rows if "metainfo" not in row]

    def counter(self):
        data = json.loads(self.docker("exec", self.owner, "nft", "-j", "list", "counter", "inet",
                                     TABLE, "blocked_addresses").stdout)
        counters = [row["counter"]["packets"] for row in data["nftables"] if "counter" in row]
        if len(counters) != 1 or type(counters[0]) is not int:
            raise Blocked("Missing namespace-local deny counter")
        return counters[0]

    def verify_probe(self, probe, before):
        self.check_live()
        network = probe["public_egress"]
        if (probe["net_namespace"] != self.netns or network.get("status") != 200 or
                network.get("resolver") != RESOLVER or not network.get("peer")
                or any(ipaddress.IPv4Address(network["peer"]) in ipaddress.IPv4Network(net) for net in self.denied)
                or not probe["tcp_negative"] or any(row["connected"] for row in probe["tcp_negative"].values())
                or self.counter() <= before):
            raise Blocked("Public TLS or private-route isolation proof did not pass")
        return {"producer": "live_docker_namespace_public_egress_v1", "network_id": self.network,
                "namespace_owner_id": self.owner, "helper_image": self.image_id, "netns": self.netns,
                "policy_sha256": identity(self.rules), "kernel_rules_sha256": identity(self.ruleset),
                "excluded_routes_sha256": identity(self.denied),
                "helper_limits": {"cpu": 0.25, "ram_bytes": 64*1024**2, "swap_bytes": 0, "pids": 32},
                "scope": "IPv4 HTTPS with fixed public DNS and namespace-local private-route blocking",
                "probe": network, "deny_counter_increased": True}

    def check_live(self, attempt=None):
        def bounded(*args):
            maximum = min(8, attempt.remaining("public_kernel_policy_read")) if attempt else 8
            return self.docker(*args, timeout=maximum)

        if self.routes != route_snapshot(attempt) or self.inspect_rules(bounded) != self.ruleset:
            raise Blocked("Mac routes or the installed public namespace policy changed")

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
