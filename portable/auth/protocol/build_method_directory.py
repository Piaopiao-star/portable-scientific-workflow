#!/usr/bin/env python3
"""Derive literal method names from the pinned binary's four direction schemas."""
import json
from pathlib import Path

SCHEMA_ROOT = Path(__file__).resolve().parent / "generated"


def method_names(file):
    definitions = json.loads((SCHEMA_ROOT / file).read_text())["oneOf"]
    return sorted({name for item in definitions for name in item["properties"]["method"]["enum"]})


directory = {kind: method_names(file) for kind, file in (
    ("server_notification", "ServerNotification.json"),
    ("server_request", "ServerRequest.json"),
    ("client_notification", "ClientNotification.json"),
    ("client_request", "ClientRequest.json"),
)}
print(json.dumps(directory, indent=2, sort_keys=True))
