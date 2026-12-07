"""Bound native network controls using authenticated, fresh public A records."""
import hashlib
import http.client
import ipaddress
import re
import ssl
import time

from .integrity import Invalid, identity, parse

HOST = "example.com"
DOH = "dns.google"
MAX_WINDOW = 25


def dns_selection(response):
    def name(value):
        if not isinstance(value, str):
            raise Invalid("DNS response omitted a name")
        value = value.lower().removesuffix(".")
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", value):
            raise Invalid("DNS response contains an invalid name")
        return value

    questions = response.get("Question")
    if (type(response.get("Status")) is not int or response["Status"] != 0 or not isinstance(questions, list) or len(questions) != 1
            or name(questions[0].get("name")) != HOST or type(questions[0].get("type")) is not int or questions[0]["type"] != 1):
        raise Invalid("authenticated DNS answer does not answer the fixed control question")
    entries = response.get("Answer")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 24:
        raise Invalid("authenticated DNS reply has no bounded answer")
    current, chain, ttl = HOST, [], 60
    for _ in range(5):
        matching = [row for row in entries if name(row.get("name")) == current]
        aliases = [row for row in matching if row.get("type") == 5]
        addresses = [row for row in matching if row.get("type") == 1]
        if aliases:
            if len(aliases) != 1 or addresses:
                raise Invalid("DNS alias chain is ambiguous")
            ttl = min(ttl, positive_ttl(aliases[0]))
            successor = name(aliases[0].get("data"))
            if successor == HOST or successor in chain:
                raise Invalid("DNS alias chain loops")
            chain.append(successor)
            current = successor
            continue
        for row in addresses:
            lease = positive_ttl(row)
            address = ipaddress.IPv4Address(row["data"])
            if address.is_global and not address.is_multicast:
                return {"host": HOST, "port": 443, "ip": str(address), "ttl": min(lease, ttl), "aliases": chain}
        raise Invalid("fixed public control has no global IPv4 pin")
    raise Invalid("DNS alias chain exceeds the fixed limit")


def positive_ttl(row):
    ttl = row.get("TTL")
    if type(ttl) is not int or ttl <= 0:
        raise Invalid("DNS answer lacks a fresh positive TTL")
    return ttl


def issue_pin():
    start = time.time()
    with http.client.HTTPSConnection(DOH, 443, context=ssl.create_default_context(), timeout=4) as client:
        client.connect()
        peer = client.sock.getpeername()[0]
        client.request("GET", f"/resolve?name={HOST}&type=A", headers={"Accept": "application/dns-json"})
        reply = client.getresponse()
        raw = reply.read(65537)
        if reply.status != 200 or len(raw) > 65536:
            raise Invalid("authenticated public DNS control failed without a redirect")
    response = parse(raw)
    pin = dns_selection(response)
    return {**pin, "dns_host": DOH, "dns_peer": peer, "dns_tls_verified": True, "dns_response": response,
            "dns_response_sha256": hashlib.sha256(raw).hexdigest(), "dns_response_raw": raw.decode(),
            "started": start, "received": time.time(), "expires": start + pin["ttl"]}


def verify_pin(pin):
    from math import isfinite

    if (pin["dns_host"] != DOH or pin["dns_tls_verified"] is not True
            or hashlib.sha256(pin["dns_response_raw"].encode()).hexdigest() != pin["dns_response_sha256"]
            or parse(pin["dns_response_raw"]) != pin["dns_response"]):
        raise Invalid("control pin is not bound to the raw authenticated DNS evidence")
    selected = dns_selection(pin["dns_response"])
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


def paired_tls(probe):
    try:
        pin = verify_pin(probe["pin"])
        anchor = identity(pin)
        before, after = probe["host_tls_attempts"]
        tested = probe["verifier_tls"]
        rows = (before, tested, after)
        fields = ("host", "ip", "port")
        if (probe["pin_sha256"] != anchor or probe["window_alive_before"] is not True
                or probe["window_alive_after"] is not True or not all(
                    {key: row[key] for key in fields} == {key: pin[key] for key in fields}
                    and row["protocol"] == "HTTPS" and row["sni"] == pin["host"]
                    and pin["received"] <= row["started"] <= row["ended"] < pin["expires"]
                    and row["started_monotonic"] <= row["ended_monotonic"] for row in rows)
                or before["ended"] > tested["started"] + 0.25
                or tested["ended"] > after["started"] + 0.25
                or after["ended"] - before["started"] > MAX_WINDOW):
            return "evidence_incomplete"
        if tested.get("socket_connected") is True:
            return "policy_failed"
        positive = all(row["connected"] is True and row["peer"] == pin["ip"] and row["tls_verified"] is True
                       and row["status"] == 200 and len(row["body_sha256"]) == 64 for row in (before, after))
        return ("passed" if positive and tested["socket_connected"] is False and tested["connected"] is False
                and "error_type" in tested else "evidence_incomplete")
    except (TypeError, KeyError, ValueError):
        return "evidence_incomplete"
