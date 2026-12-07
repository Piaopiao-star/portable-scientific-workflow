"""Finite replay of the pinned Harbor Docker Compose files.

General task Compose, anchors, interpolation in generated JSON and host mounts
are outside the native copy-mode contract. The runtime still calls Compose and
this replay independently compares its effective output before accepting it.
"""
import math
from pathlib import Path
import re

from .integrity import Invalid, read

SIDECAR = "harbor-docker-egress-control-sidecar"
INTERPOLATION = ("CONTEXT_DIR", "EGRESS_CONTROL_SIDECAR_IMAGE_NAME",
                 "EGRESS_CONTROL_INITIAL_NETWORK_MODE", "EGRESS_CONTROL_INITIAL_ALLOWED_HOSTS")
ALLOWED = {"build", "image", "pull_policy", "command", "entrypoint", "init", "environment",
           "cap_add", "healthcheck", "cpus", "mem_limit", "memswap_limit", "deploy", "platform",
           "user", "privileged", "volumes", "network_mode", "depends_on", "cap_drop", "security_opt",
           "dns", "networks", "pid", "ipc", "read_only", "ports"}


def static_layer(name, env):
    if name == "docker-compose-build.yaml":
        return {"main": {"build": {"context": env["CONTEXT_DIR"]}, "pull_policy": "build",
                         "command": ["sh", "-c", "sleep infinity"]}}
    return {SIDECAR: {"image": env["EGRESS_CONTROL_SIDECAR_IMAGE_NAME"],
                      "entrypoint": ["/opt/egress-sidecar/entrypoint.sh"], "init": True,
                      "environment": {"EGRESS_CONTROL_INITIAL_NETWORK_MODE":
                                      env.get("EGRESS_CONTROL_INITIAL_NETWORK_MODE") or "public",
                                      "EGRESS_CONTROL_INITIAL_ALLOWED_HOSTS":
                                      env.get("EGRESS_CONTROL_INITIAL_ALLOWED_HOSTS") or ""},
                      "cap_add": ["NET_ADMIN", "NET_RAW"],
                      "healthcheck": {"test": ["CMD", "test", "-f", "/tmp/harbor-docker-egress-control-sidecar.ready"],
                                      "interval": "1s", "timeout": "5s", "retries": 30}}}


def merge(previous, next_value):
    result = dict(previous)
    for name, value in next_value.items():
        if isinstance(value, dict) and isinstance(result.get(name), dict):
            result[name] = merge(result[name], value)
        elif isinstance(value, list) and isinstance(result.get(name), list) and name not in {"command", "entrypoint", "test"}:
            raise Invalid("Unsupported multi-layer sequence in the native Compose contract")
        else:
            result[name] = value
    return result


def check_generated(value):
    if not isinstance(value, dict) or set(value) != {"services"} or not isinstance(value["services"], dict):
        raise Invalid("Unsupported native generated Compose root")
    stack = [value]
    while stack:
        entry = stack.pop()
        if isinstance(entry, str) and "$" in entry:
            raise Invalid("Unsupported generated Compose interpolation")
        if isinstance(entry, dict):
            stack.extend(entry.values())
        if isinstance(entry, list):
            stack.extend(entry)
    return value["services"]


def memory_bytes(value):
    match = re.fullmatch(r"(\d+)([kKmMgG][bB]?)?", str(value))
    if not match:
        raise Invalid("Unsupported native Compose memory unit")
    units = {"": 0, "k": 1, "m": 2, "g": 3}
    return int(match[1]) * 1024 ** units[(match[2] or "").lower()[:1]]


def canonical(name, properties):
    if not isinstance(properties, dict) or set(properties) - ALLOWED:
        raise Invalid("Unsupported field in native Compose service")
    result = dict(properties)
    if any(result.get(key) for key in ("privileged", "volumes", "ports", "security_opt", "devices", "pid", "ipc", "dns")):
        raise Invalid("Unapproved native Compose privilege, bind or namespace")
    if name == "main" and any(result.get(key) for key in ("cap_add", "cap_drop", "read_only", "init")):
        raise Invalid("Unapproved native Compose main capability override")
    for field in ("privileged", "volumes", "ports", "security_opt", "pid", "ipc", "dns",
                  "cap_add", "cap_drop", "read_only", "init", "environment", "depends_on"):
        if field in result and not result[field]:
            del result[field]
    if result.get("platform") not in {None,"linux/arm64"}:
        raise Invalid("Unapproved native Compose execution platform")
    network = result.get("network_mode")
    if network not in {None, "none", "bridge", "service:" + SIDECAR}:
        raise Invalid("Unapproved native Compose namespace")
    if result.get("networks") == {"default": None} or result.get("networks") == {"default": {}}:
        result.pop("networks")
    if "networks" in result:
        raise Invalid("Unapproved native Compose external network")
    if "build" in result:
        build = result["build"]
        if not isinstance(build, dict) or set(build) - {"context", "dockerfile"}:
            raise Invalid("Unsupported native Compose build definition")
        result["build"] = {**build, "dockerfile": build.get("dockerfile", "Dockerfile")}
    if "depends_on" in result:
        if set(result["depends_on"]) != {SIDECAR}:
            raise Invalid("Unknown native Compose dependency")
        dependency = dict(result["depends_on"][SIDECAR])
        if dependency.pop("required", True) is not True or dependency.pop("restart", False) is not False or (
                dependency != {"condition": "service_healthy"}):
            raise Invalid("Unsupported native Compose dependency behavior")
        result["depends_on"] = {SIDECAR: dependency}
    if "deploy" in result:
        deploy = result["deploy"]
        if (not isinstance(deploy, dict) or set(deploy) != {"resources"}
                or set(deploy["resources"]) != {"reservations"}):
            raise Invalid("Unsupported native Compose deployment controls")
        fields = deploy["resources"]["reservations"]
        if set(fields) - {"cpus", "memory"}:
            raise Invalid("Unsupported native Compose reservation")
        result["deploy"] = {"resources":{"reservations": {
            key: memory_bytes(value) if key == "memory" else float(value) for key,value in fields.items()}}}
    if "environment" in result and (not isinstance(result["environment"], dict)
            or not all(isinstance(k,str) and isinstance(v,str) for k,v in result["environment"].items())):
        raise Invalid("Native Compose requires explicit environment values")
    if "cpus" in result:
        result["cpus"] = float(result["cpus"])
        if not math.isfinite(result["cpus"]) or result["cpus"] <= 0:
            raise Invalid("Invalid native Compose CPU limit")
    for field in ("mem_limit", "memswap_limit"):
        if field in result:
            result[field] = memory_bytes(result[field])
    return result


def effective(work, files, environment, project, directory):
    if (not isinstance(environment, dict) or set(environment) - set(INTERPOLATION)
            or environment.get("CONTEXT_DIR") != directory or not all(isinstance(v,str) for v in environment.values())):
        raise Invalid("Missing or wrong native Compose interpolation inputs")
    model = {}
    for entry in files:
        if entry["kind"] == "static":
            raw = static_layer(Path(entry["file"]).name, environment)
        else:
            raw = check_generated(read(work / entry["artifact"]))
        if set(raw) - {"main", SIDECAR}:
            raise Invalid("Unapproved service in native Compose raw input")
        for name, properties in raw.items():
            canonical(name, properties)
            model[name] = merge(model.get(name, {}), properties)
    return {"name":project, "services":{name:canonical(name, props) for name,props in model.items()}}


def compare_rendered(rendered, replay, project):
    if set(rendered) - {"name", "services", "networks"}:
        raise Invalid("Unknown top-level resolved Compose input")
    networks = rendered.get("networks", {})
    if networks and networks != {"default":{"name":project+"_default"}}:
        raise Invalid("Resolved native Compose uses an external or overridden network")
    normalized = {"name":rendered["name"],
                  "services":{name:canonical(name, props) for name,props in rendered["services"].items()}}
    if normalized != replay:
        raise Invalid("Native raw Compose inputs and effective rendered configuration disagree")
    return normalized


def compare_container(row, service, config, *, require_full=True):
    host = row["host"]
    net = service.get("network_mode")
    if ((net == "service:" + SIDECAR and not host["network_mode"].startswith("container:"))
            or (net in {"none", "bridge"} and host["network_mode"] != net)
            or (net is None and host["network_mode"] not in {"bridge", row["project"] + "_default"})
            or bool(service.get("privileged", False)) != host["privileged"]
            or sorted(service.get("cap_add", [])) != sorted(host["cap_add"] or [])
            or service.get("cpus", 0) * 10**9 != host["cpu_nanos"]
            or service.get("mem_limit", 0) != host["ram_limit_bytes"]
            or ("memswap_limit" in service and service["memswap_limit"] != host["memory_plus_swap_limit_bytes"])):
        raise Invalid("Resolved native Compose does not match Engine resource or isolation state")
    if not require_full and "compose_inspect" not in row:
        return
    runtime = row["compose_inspect"]
    base = config.get("config", {})
    env = dict(pair.split("=", 1) for pair in base.get("Env") or [])
    env.update(service.get("environment", {}))
    expected = {"command": service.get("command", base.get("Cmd")) or [],
                "entrypoint": service.get("entrypoint", base.get("Entrypoint")) or [],
                "user": service.get("user", base.get("User")) or "",
                "environment": env, "cap_drop": [], "security_opt": [], "dns": [],
                "read_only": False, "init": bool(service.get("init"))}
    if runtime != expected:
        raise Invalid("Resolved native Compose does not match actual Engine command, user or security settings")
