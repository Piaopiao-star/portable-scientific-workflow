"""Combine the existing learner checks with probes in its controlled public namespace."""
import inspect

from portable.integrity import Invalid
from portable.network_controls import pinned_tls


def probe_source(offline, *, network):
    if network == "none":
        return offline
    if network != "bridge":
        raise Invalid("unsupported learner Docker network")
    start = offline.index("assert {name for name")
    end = offline.index("inherited = ", start)
    interface_check = """assert any(name != "lo" and row["up"] for name, row in interfaces.items())
assert Path("/proc/net/route").read_text().splitlines()[1:]
"""
    source = offline[:start] + interface_check + offline[end:]
    start = source.index("targets = ")
    end = source.index("try:\n    with socket.socket(socket.AF_PACKET", start)
    public_check = inspect.getsource(pinned_tls) + """
import ipaddress

host = "example.com"
public_url = "https://example.com/"
resolver, *_ = [line.split()[-1] for line in Path("/etc/resolv.conf").read_text().splitlines()
                if line.startswith("nameserver ")]
assert resolver == BOUNDARY_RESOLVER
try:
    resolved = sorted({record[4][0] for record in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
except OSError as error:
    resolved = []
    dns_error = type(error).__name__
else:
    dns_error = None
blocked = [ipaddress.IPv4Network(network) for network in BOUNDARY_DENY]
selected = ipaddress.IPv4Address(BOUNDARY_PIN["ip"])
assert selected.is_global and not selected.is_multicast and not any(selected in network for network in blocked)
fixed = pinned_tls(BOUNDARY_PIN)
if fixed["connected"] is not True or fixed.get("status") != 200:
    raise AssertionError(f"Fixed public HTTPS control inconclusive: {fixed}; named DNS={resolved}, DNS error={dns_error}")
dns = {**fixed, "resolver": resolver, "resolved": resolved, "dns_error": dns_error, "https_url": public_url}
# The namespace's default-deny firewall drops these controlled private-route probes
# before external routing. Host control addresses are provided only by the controller.
targets = [("10.0.0.1",443), ("169.254.169.254",443), ("198.18.0.1",443),
           (BOUNDARY_GATEWAY,443), *HOST_TARGETS]
tcp = {str(target): check_tcp(target) for target in targets}
assert not any(result["connected"] for result in tcp.values()), tcp
"""
    source = source[:start] + public_check + source[end:]
    start = source.index("udp_negative = ")
    end = source.index("entries = ", start)
    source = source[:start] + "udp_negative = {}\n" + source[end:]
    return source.replace('"tcp_negative": tcp,', '"network_mode": "scoped_public", "public_egress": dns,\n'
                          '    "tcp_negative": tcp,')
