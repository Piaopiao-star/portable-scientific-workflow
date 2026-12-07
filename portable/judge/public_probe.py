"""Public bridge smoke test with the same non-network assertions as the offline probe."""
from portable.integrity import Invalid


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
    public_check = """from urllib.request import ProxyHandler, build_opener
tcp = {}
public_url = "https://example.com/"
with build_opener(ProxyHandler({})).open(public_url, timeout=10) as response:
    assert response.url == public_url and 200 <= response.status < 300
    response.read(1)
    dns = {"resolved": True, "https_url": public_url, "status": response.status}
"""
    source = source[:start] + public_check + source[end:]
    start = source.index("udp_negative = ")
    end = source.index("entries = ", start)
    source = source[:start] + "udp_negative = {}\n" + source[end:]
    return source.replace('"tcp_negative": tcp,', '"network_mode": "bridge", "public_egress": dns,\n'
                          '    "private_network_isolation": "unverified", "tcp_negative": tcp,')
