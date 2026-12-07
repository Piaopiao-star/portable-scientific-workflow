"""Bound native network controls using authenticated, fresh public A records."""
import hashlib
import json
import http.client
import ipaddress
from math import isfinite
import os
import re
import ssl
import subprocess
import sys
import time
from pathlib import Path

from .integrity import Invalid, identity, parse

HOST = "example.com"
DOH = "dns.google"
MAX_WINDOW = 25
TARGETS = (HOST, "www.iana.org")
PROTOCOLS = (("HTTP", 80), ("HTTPS", 443))
METHOD = "authenticated-dns-paired-control-v1"
HOST_CLOCK = "host-system-utc-monotonic-v1"
CONTAINER_CLOCK = "docker-linux-local-monotonic-v1"
CLOCK_TOLERANCE_SECONDS = 1.0


def clock_sample():
    return {"utc": time.time(), "monotonic": time.monotonic(), "domain": HOST_CLOCK}


def time_span(first, last, domain):
    values = [row[key] for row in (first, last) for key in ("utc", "monotonic")]
    if any(row["domain"] != domain for row in (first, last)) or not all(
            type(value) in (float, int) and isfinite(value) for value in values):
        return False
    utc = last["utc"] - first["utc"]
    mono = last["monotonic"] - first["monotonic"]
    return (0 <= utc and 0 <= mono and abs(utc - mono) <= CLOCK_TOLERANCE_SECONDS)


def range_clock(record, stage):
    return {"utc": record[stage], "monotonic": record[stage + "_monotonic"], "domain": record["clock_domain"]}


def host_window(pin, origin, stages, *, final):
    verify_pin(pin)
    initial, received = (range_clock(pin, key) for key in ("started", "received"))
    if (pin["expires_monotonic"] != initial["monotonic"] + pin["ttl"]
            or not final["monotonic"] < pin["expires_monotonic"] or not final["utc"] < pin["expires"]):
        return False
    sequence = (origin, initial, received, *stages, final)
    return all(time_span(a, b, HOST_CLOCK) for a, b in zip(sequence, sequence[1:])) and time_span(initial, final, HOST_CLOCK)



def dns_selection(response, host=HOST):
    if host not in TARGETS:
        raise Invalid("unfrozen network control hostname")

    def name(value):
        if not isinstance(value, str):
            raise Invalid("DNS response omitted a name")
        value = value.lower().removesuffix(".")
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", value):
            raise Invalid("DNS response contains an invalid name")
        return value

    if not isinstance(response, dict):
        raise Invalid("DNS response must be an object")
    questions = response.get("Question")
    if (type(response.get("Status")) is not int or response["Status"] != 0 or response.get("TC") is not False or not isinstance(questions, list) or len(questions) != 1
            or not isinstance(questions[0], dict) or name(questions[0].get("name")) != host or type(questions[0].get("type")) is not int or questions[0]["type"] != 1):
        raise Invalid("authenticated DNS answer does not answer the fixed control question")
    entries = response.get("Answer")
    if (not isinstance(entries, list) or not 1 <= len(entries) <= 24
            or any(not isinstance(row, dict) or type(row.get("type")) is not int for row in entries)):
        raise Invalid("authenticated DNS reply has no bounded answer")
    current, chain, ttl = host, [], 300
    for _ in range(9):
        matching = [row for row in entries if name(row.get("name")) == current]
        aliases = [row for row in matching if row.get("type") == 5]
        addresses = [row for row in matching if row.get("type") == 1]
        if aliases:
            if len(aliases) != 1 or addresses:
                raise Invalid("DNS alias chain is ambiguous")
            ttl = min(ttl, positive_ttl(aliases[0]))
            successor = name(aliases[0].get("data"))
            if successor == host or successor in chain:
                raise Invalid("DNS alias chain loops")
            chain.append(successor)
            current = successor
            continue
        for row in addresses:
            lease = positive_ttl(row)
            address = ipaddress.IPv4Address(row["data"])
            if address.is_global and not address.is_multicast:
                return {"host": host, "port": 443, "ip": str(address), "ttl": min(lease, ttl), "aliases": chain}
        raise Invalid("fixed public control has no global IPv4 pin")
    raise Invalid("DNS alias chain exceeds the fixed limit")


def positive_ttl(row):
    ttl = row.get("TTL")
    if type(ttl) is not int or ttl <= 0:
        raise Invalid("DNS answer lacks a fresh positive TTL")
    return ttl


def _issue_pin(host=HOST):
    if host not in TARGETS or any(os.environ.get(key) for key in ("SSL_CERT_FILE", "SSL_CERT_DIR")):
        raise Invalid("unfrozen network destination or external CA override")
    start, start_mono = time.time(), time.monotonic()
    with http.client.HTTPSConnection(DOH, 443, context=ssl.create_default_context(), timeout=4) as client:
        client.connect()
        peer = client.sock.getpeername()[0]
        client.request("GET", f"/resolve?name={host}&type=A", headers={"Accept": "application/dns-json"})
        reply = client.getresponse()
        raw = reply.read(65537)
        if reply.status != 200 or len(raw) > 65536:
            raise Invalid("authenticated public DNS control failed without a redirect")
    response = parse(raw)
    pin = dns_selection(response, host)
    return {**pin, "dns_host": DOH, "dns_peer": peer, "dns_tls_verified": True, "dns_response": response,
            "dns_response_sha256": hashlib.sha256(raw).hexdigest(), "dns_response_raw": raw.decode(),
            "started": start, "received": time.time(), "expires": start + pin["ttl"], "clock_domain": HOST_CLOCK,
            "started_monotonic": start_mono, "received_monotonic": time.monotonic(),
            "expires_monotonic": start_mono + pin["ttl"]}


def verify_pin(pin):
    from math import isfinite

    if (pin["dns_host"] != DOH or pin["dns_tls_verified"] is not True
            or hashlib.sha256(pin["dns_response_raw"].encode()).hexdigest() != pin["dns_response_sha256"]
            or parse(pin["dns_response_raw"]) != pin["dns_response"]):
        raise Invalid("control pin is not bound to the raw authenticated DNS evidence")
    selected = dns_selection(pin["dns_response"], pin["host"])
    if (any(pin.get(key) != value for key, value in selected.items())
            or not all(type(pin.get(key)) in (float, int) and isfinite(pin[key]) for key in
                       ("started", "received", "expires"))
            or pin["expires"] != pin["started"] + selected["ttl"]
            or not pin["started"] <= pin["received"] < pin["expires"]):
        raise Invalid("control pin does not follow the frozen DNS and TTL selection")
    return pin


def pinned_tls(pin):
    """The same fixed HTTPS request runs on the host and in the verifier namespace."""
    import hashlib
    import http.client
    import socket
    import ssl
    import time

    started = time.time()
    mono = time.monotonic()
    host, address, port = pin["host"], pin["ip"], pin["port"]
    outcome = {"host": host, "ip": address, "port": port, "sni": host, "protocol": "HTTPS",
               "started": started, "started_monotonic": mono, "connected": False, "tls_verified": False,
               "socket_connected": False}
    try:
        if not pin["received"] <= started < pin["expires"]:
            raise ValueError("control pin has expired")
        with socket.create_connection((address, port), timeout=2) as plain:
            outcome["socket_connected"] = True
            outcome["peer"] = plain.getpeername()[0]
            if outcome["peer"] != address:
                raise ValueError("control socket peer differs from the pinned IP")
            with ssl.create_default_context().wrap_socket(plain, server_hostname=host) as tls:
                outcome["tls_verified"] = True
                tls.sendall((f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").encode())
                reply = http.client.HTTPResponse(tls)
                reply.begin()
                outcome.update(connected=True, status=reply.status, body_sha256=hashlib.sha256(reply.read(64)).hexdigest())
    except (OSError, ValueError, http.client.HTTPException) as error:
        outcome.update(error_type=type(error).__name__, error=str(error))
    outcome["ended"] = time.time()
    outcome["ended_monotonic"] = time.monotonic()
    return outcome


def pinned_request(pin, protocol, port):
    """Run one closed-input request; copied as source into a trusted Docker exec."""
    import hashlib
    import http.client
    import socket
    import ssl
    import time

    started, mono = time.time(), time.monotonic()
    host, address = pin["host"], pin["ip"]
    result = {"host": host, "ip": address, "port": port, "protocol": protocol, "url": f"{protocol.lower()}://{host}/",
              "sni": host if protocol == "HTTPS" else None, "started": started, "started_monotonic": mono,
              "connected": False, "socket_connected": False, "tls_verified": False if protocol == "HTTPS" else None}
    try:
        if not pin["received"] <= started < pin["expires"]:
            raise ValueError("control pin has expired")
        with socket.create_connection((address, port), timeout=2) as plain:
            result["socket_connected"] = True
            result["peer"], result["peer_port"] = plain.getpeername()[:2]
            if (result["peer"], result["peer_port"]) != (address, port):
                raise ValueError("socket peer differs from the pinned endpoint")

            def get(stream):
                stream.sendall((f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").encode())
                reply = http.client.HTTPResponse(stream)
                reply.begin()
                data = reply.read(64)
                result.update(connected=True, status=reply.status, body_prefix_bytes=len(data),
                              body_sha256=hashlib.sha256(data).hexdigest())

            if protocol == "HTTPS":
                with ssl.create_default_context().wrap_socket(plain, server_hostname=host) as tls:
                    result["tls_verified"] = True
                    get(tls)
            else:
                get(plain)
    except (OSError, ValueError, http.client.HTTPException) as error:
        result.update(error_type=type(error).__name__, error=str(error))
    result["ended"], result["ended_monotonic"] = time.time(), time.monotonic()
    return result


def request_batch(pins):
    from concurrent.futures import ThreadPoolExecutor

    rows = [(pin, mode, port) for pin in pins for mode, port in (("HTTP", 80), ("HTTPS", 443))]
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(lambda row: pinned_request(*row), rows))


def request_web(pin):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(pinned_request, pin, *target) for target in (("HTTP", 80), ("HTTPS", 443))]
        return [job.result() for job in pending]


def _bounded_host_control(operation, value):
    # Normal socket timeouts bound an idle socket, not a peer that sends slowly.
    program = (
        "import json, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from portable.network_controls import _issue_pin, request_batch, request_web, pinned_tls\n"
        "call = {'dns': _issue_pin, 'matrix': request_batch, 'tls': pinned_tls, 'web': request_web}[sys.argv[2]]\n"
        "print(json.dumps(call(json.loads(sys.argv[3]))))"
    )
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", program, str(Path(__file__).resolve().parents[1]),
             operation, json.dumps(value)], env={"LC_ALL": "C", "PATH": os.defpath}, capture_output=True,
            timeout=7, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise Invalid(f"bounded host {operation} control failed") from error
    return parse(result.stdout)


def issue_pin(host=HOST):
    if host not in TARGETS or any(os.environ.get(key) for key in ("SSL_CERT_FILE", "SSL_CERT_DIR")):
        raise Invalid("unfrozen network destination or external CA override")
    return _bounded_host_control("dns", host)


def host_request_batch(pins):
    return [{**row, "clock_domain": HOST_CLOCK} for row in _bounded_host_control("matrix", pins)]



def host_request_web(pin):
    return _bounded_host_control("web", pin)


def host_pinned_tls(pin):
    return _bounded_host_control("tls", pin)


def validate_pair_set(proof, *, expected_context, policy_active):
    """A complete exact four-pair set, bracketed by the same observer clock."""
    from math import isfinite

    try:
        if (proof["method"] != METHOD or proof["context"] != expected_context
                or proof["nonce"] != expected_context.get("nonce")):
            return "evidence_incomplete"
        before, after = proof["container_before"], proof["container_after"]
        before_mono, begin, end, after_mono = [proof[key] for key in (
            "container_before_monotonic", "requests_start_monotonic", "requests_end_monotonic",
            "container_after_monotonic")]
        if (before != after or before["id"] != expected_context["container_id"] or type(before["pid"]) is not int
                or before["pid"] <= 0 or not before["started_at"] or before["running"] is not True
                or not all(type(value) in (int, float) and isfinite(value) for value in (before_mono, begin, end, after_mono))
                or not before_mono <= begin <= end <= after_mono or after_mono - before_mono > MAX_WINDOW
                or not all(type(proof.get(key)) in (int, float) and isfinite(proof[key]) for key in
                           ("container_before_utc", "container_after_utc"))
                or not 0 <= proof["container_after_utc"] - proof["container_before_utc"] <= MAX_WINDOW):
            return "evidence_incomplete"
        reserve, opened, collected, final = (proof[key] for key in ("reserve_clock", "dispatch_clock", "collected_clock", "terminal_clock"))
        if ((reserve["utc"], reserve["monotonic"], opened["monotonic"], collected["monotonic"], final["utc"], final["monotonic"])
                != (proof["container_before_utc"], before_mono, begin, end, proof["container_after_utc"], after_mono)
                or not time_span(reserve, final, HOST_CLOCK)):
            return "evidence_incomplete"
        pins = proof["pins"]
        if [row["host"] for row in pins] != list(TARGETS) or proof["pins_sha256"] != identity(pins):
            return "evidence_incomplete"
        keys = {}
        for pin in pins:
            if not host_window(pin, proof["origin_clock"], (reserve, opened, collected), final=final):
                return "evidence_incomplete"
            if (not all(type(pin.get(x)) in (float, int) and isfinite(pin[x]) for x in (
                    "started_monotonic", "received_monotonic", "expires_monotonic"))
                    or pin["expires_monotonic"] != pin["started_monotonic"] + pin["ttl"]
                    or not pin["started_monotonic"] <= pin["received_monotonic"] <= begin
                    or not after_mono < pin["expires_monotonic"]
                    or not pin["received"] <= proof["container_before_utc"]
                       <= proof["container_after_utc"] < pin["expires"]):
                return "evidence_incomplete"
            for protocol, port in PROTOCOLS:
                keys[(pin["host"], pin["ip"], protocol, port)] = pin
        for field in ("allow", "verifier"):
            rows = proof[field]
            ids = [(r["host"], r["ip"], r["protocol"], r["port"]) for r in rows]
            if len(ids) != 4 or set(ids) != set(keys):
                return "evidence_incomplete"
            for row, key in zip(rows, ids, strict=True):
                pin = keys[key]
                first, last = (range_clock(row, stage) for stage in ("started", "ended"))
                clock_domain = HOST_CLOCK if field == "allow" else CONTAINER_CLOCK
                if (not time_span(first, last, clock_domain)
                        or (field == "allow" and (not time_span(opened, first, HOST_CLOCK) or not time_span(last, collected, HOST_CLOCK)))
                        or not pin["received"] <= row["started"] <= row["ended"] < pin["expires"]
                        or not proof["container_before_utc"] - 0.25 <= row["started"] <= row["ended"] <= proof["container_after_utc"] + 0.25
                        or not all(type(row.get(clock)) in (int, float) and isfinite(row[clock]) for clock in
                                   ("started", "ended", "started_monotonic", "ended_monotonic"))
                        or row["started_monotonic"] > row["ended_monotonic"]
                        or (field == "allow" and not begin <= row["started_monotonic"] <= row["ended_monotonic"] <= end)
                        or row["url"] != f"{row['protocol'].lower()}://{row['host']}/"
                        or row["sni"] != (row["host"] if row["protocol"] == "HTTPS" else None)):
                    return "evidence_incomplete"
        if any(row.get("socket_connected") is True or row.get("connected") is True for row in proof["verifier"]):
            return "policy_failed"
        if any(not (row["socket_connected"] is True and row["connected"] is True
                    and row["peer"] == row["ip"] and row["peer_port"] == row["port"] and row["status"] == 200
                    and (row["tls_verified"] is True if row["protocol"] == "HTTPS" else row["tls_verified"] is None)
                    and type(row["body_prefix_bytes"]) is int and 0 < row["body_prefix_bytes"] <= 64
                    and re.fullmatch(r"[a-f0-9]{64}", row["body_sha256"])) for row in proof["allow"]):
            return "evidence_incomplete"
        if not policy_active or any(row["socket_connected"] is not False or row["connected"] is not False
                                    or row.get("error_type") not in {"OSError", "TimeoutError", "ConnectionRefusedError", "PermissionError"}
                                    for row in proof["verifier"]):
            return "evidence_incomplete"
        return "passed"
    except (KeyError, TypeError, ValueError):
        return "evidence_incomplete"
