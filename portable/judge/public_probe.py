"""Combine the existing learner checks with probes in its controlled public namespace."""
import inspect

from portable.integrity import Invalid
from portable.network_controls import pinned_request, request_web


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
    public_check = inspect.getsource(pinned_request) + "\n" + inspect.getsource(request_web) + """
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import time
import struct

host = BOUNDARY_PIN["host"]
resolvers = [line.split()[-1] for line in Path("/etc/resolv.conf").read_text().splitlines()
             if line.startswith("nameserver ")]
assert resolvers == [BOUNDARY_RESOLVER]
dns_started = time.time()
try:
    resolved = sorted({record[4][0] for record in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
except OSError as error:
    resolved = []
    dns_error = type(error).__name__
else:
    dns_error = None
dns_ended = time.time()
blocked = [ipaddress.IPv4Network(network) for network in BOUNDARY_DENY]
selected = ipaddress.IPv4Address(BOUNDARY_PIN["ip"])
assert selected.is_global and not selected.is_multicast and not any(selected in network for network in blocked)
dns = {"host": host, "resolvers": resolvers, "resolved": resolved, "dns_error": dns_error,
       "started": dns_started, "ended": dns_ended}
web = request_web(BOUNDARY_PIN)
tcp_started = time.time()
dns_header = struct.pack("!HHHHHH", 0x7841, 0x0100, 1, 0, 0, 0)
dns_question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in host.split(".")) + b"\\x00\\x00\\x01\\x00\\x01"
message = dns_header + dns_question
with socket.create_connection((BOUNDARY_RESOLVER, 53), timeout=2) as dns_socket:
    dns_peer = dns_socket.getpeername()[:2]
    dns_socket.sendall(struct.pack("!H", len(message)) + message)
    with dns_socket.makefile("rb") as stream:
        length, = struct.unpack("!H", stream.read(2))
        content = stream.read(length)
dns_id, dns_flags, questions, answers, _, _ = struct.unpack("!HHHHHH", content[:12])
assert (dns_id, dns_flags & 0x820f, questions) == (0x7841, 0x8000, 1) and answers > 0
assert content[12:12 + len(dns_question)] == dns_question
tcp_dns = {"peer": list(dns_peer), "host": host, "answers": answers, "started": tcp_started, "ended": time.time()}
targets = [("10.0.0.1",443), ("169.254.169.254",443), ("198.18.0.1",443),
           (BOUNDARY_GATEWAY,443), *HOST_TARGETS]
with ThreadPoolExecutor(max_workers=len(targets)) as pool:
    tcp = dict(zip(map(str, targets), pool.map(check_tcp, targets), strict=True))
"""
    source = source[:start] + public_check + source[end:]
    start = source.index("udp_negative = ")
    end = source.index("entries = ", start)
    source = source[:start] + "udp_negative = {}\n" + source[end:]
    return source.replace('"tcp_negative": tcp,', '"network_mode": "scoped_public", "public_egress": {"dns": dns, "web": web, "tcp_dns": tcp_dns},\n'
                          '    "tcp_negative": tcp,')
