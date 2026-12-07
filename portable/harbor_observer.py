"""Observe only Docker Compose trial containers associated with one Harbor job."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import re
import subprocess
import threading

from .integrity import sha, write

PROJECT_KEY = "com.docker.compose.project"
SERVICE_KEY = "com.docker.compose.service"

KERNEL_PROBE = """
import json, os
from pathlib import Path
import urllib.request
cg = Path("/sys/fs/cgroup")
limits = {key: (cg/key).read_text().strip() for key in (
    "memory.max", "memory.swap.max", "cpu.max", "memory.swap.current") if (cg/key).is_file()}
public = "not_probed"
if os.environ.get("PORTABLE_PUBLIC_PROBE") in {"expected_public", "expected_blocked"}:
    try:
        url = "https://example.com/"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=2) as reply:
            public = {"status": reply.status, "url": reply.url}
            reply.read(1)
    except OSError as error:
        public = {"error_type": type(error).__name__}
print(json.dumps({"uid": os.getuid(), "gid": os.getgid(), "limits": limits,
                  "kernel_membership": Path("/proc/self/cgroup").read_text().strip(),
                  "probe_expectation": os.environ.get("PORTABLE_PUBLIC_PROBE"), "public_https": public}))
"""


def project_role(project, trial):
    if not trial.is_dir() or trial.is_symlink():
        return None
    base = re.sub(r"[^a-z0-9_-]", "-", trial.name.lower())
    if not base or not base[0].isalnum():
        base = "0" + base
    verifier = re.sub(r"[^A-Za-z0-9._-]", "_", trial.name + "__verifier__trial")
    if len(verifier) > 63:
        suffix = "__" + hashlib.sha1(verifier.encode()).hexdigest()[:8]
        verifier = verifier[:63 - len(suffix)].rstrip("-._") + suffix
    verifier_project = verifier.lower().replace(".", "-")
    if not verifier_project[0].isalnum():
        verifier_project = "0" + verifier_project
    names = {base + "__env": "learner", verifier_project: "verifier"}
    return names.get(project)


def verifier_exec(events):
    outcomes = []
    for event in events:
        attributes = event["Actor"]["Attributes"]
        if event["Action"] == "exec_die" and event["Actor"]["ID"] and attributes.get("execID"):
            for start in events:
                data = start["Actor"]["Attributes"]
                created = any(prior["Actor"]["ID"] == event["Actor"]["ID"]
                              and prior["Action"].startswith("exec_create:") and "/tests/test.sh" in prior["Action"]
                              and prior["Actor"]["Attributes"].get("execID") == attributes["execID"]
                              and prior["timeNano"] <= start["timeNano"] for prior in events)
                if (created and start["Actor"]["ID"] == event["Actor"]["ID"]
                        and start["Action"].startswith("exec_start:")
                        and "/tests/test.sh" in start["Action"]
                        and data.get("execID") == attributes["execID"]
                        and start["timeNano"] <= event["timeNano"]
                        and re.fullmatch(r"\d+", attributes.get("exitCode", ""))):
                    outcomes.append({"exec_id": attributes["execID"], "exit_code": int(attributes["exitCode"]),
                                     "container_id": event["Actor"]["ID"], "ended_nanoseconds": event["timeNano"]})
                    break
    return outcomes


def observations_complete(host_configs):
    return {item["role"] for item in host_configs.values()
            if item["service"] == "main" and item.get("kernel_probe", {}).get("status") == "observed"} == {
                "learner", "verifier"
            }


@contextmanager
def observe(job, root, env, *, public):
    argv = ["docker", "events", "--filter", "type=container", "--filter", f"label={PROJECT_KEY}",
            "--since", datetime.now(timezone.utc).isoformat(), "--format", "{{json .}}"]
    stream = root / "docker-events.jsonl"
    inspections = {}
    probes = []
    observed_tmp = set()
    failure = []
    done = threading.Event()
    harbor_tmp = root / "tmp"
    args = {"env": env, "text": True}
    with stream.open("x", buffering=1) as log, (root / "docker-events.stderr").open("x") as err:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=err, **args)

        def watch_temp():
            while not done.is_set():
                try:
                    for path in harbor_tmp.glob("*/*.json"):
                        observed_tmp.add(path.relative_to(root).as_posix())
                except OSError:
                    pass
                done.wait(0.05)

        def observe_kernel(container_id, view):
            is_learner = view["role"] == "learner"
            selectors = ["--user", "solver"] if is_learner else []
            network = ("expected_public" if public and is_learner else "expected_blocked"
                       if not is_learner else "not_probed")
            command = ["docker", "exec", *selectors, "--env", f"PORTABLE_PUBLIC_PROBE={network}",
                       container_id, "/usr/local/bin/python3", "-I", "-c", KERNEL_PROBE]
            try:
                result = subprocess.run(command, capture_output=True, timeout=6, **args)
                data = json.loads(result.stdout) if result.returncode == 0 else {}
                view["kernel_probe"] = {"status": "observed" if data else "unknown",
                                        "exit": result.returncode, "data": data}
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                view["kernel_probe"] = {"status": "unknown", "reason": type(error).__name__}

        def read_events():
            try:
                for line in proc.stdout:
                    event = json.loads(line)
                    actor = event["Actor"]
                    attrs = actor["Attributes"]
                    project = attrs.get(PROJECT_KEY)
                    service = attrs.get(SERVICE_KEY)
                    if not job.is_dir() or service not in ("main", "harbor-docker-egress-control-sidecar"):
                        continue
                    for trial in job.iterdir():
                        role = project_role(project, trial)
                        if role is None:
                            continue
                        log.write(line)
                        if event["Action"] == "start" and re.fullmatch(r"[a-f0-9]{64}", actor["ID"]):
                            info = json.loads(subprocess.check_output(
                                ["docker", "inspect", "--format", "{{json .}}", actor["ID"]],
                                stderr=subprocess.DEVNULL, timeout=5, **args))
                            host = info["HostConfig"]
                            inspections[actor["ID"]] = {
                                "role": role, "service": service, "trial": trial.name, "container_id": actor["ID"],
                                "user": info["Config"]["User"], "image_id": info["Image"], "mounts": info["Mounts"],
                                "network_mode": host["NetworkMode"], "cpu_nanos": host["NanoCpus"],
                                "ram_limit_bytes": host["Memory"], "memory_plus_swap_limit_bytes": host["MemorySwap"],
                                "device_requests": host["DeviceRequests"], "cap_add": host["CapAdd"],
                                "observed_egress_policy": next((value for value in (info["Config"]["Env"] or [])
                                    if value.startswith("EGRESS_CONTROL_INITIAL_NETWORK_MODE=")), None),
                                "actual_swap_usage_bytes": "unknown", "swap_zero_verified": host["Memory"] > 0
                                and host["Memory"] == host["MemorySwap"],
                            }
                            if service == "main":
                                poller = threading.Thread(target=observe_kernel,
                                                          args=(actor["ID"], inspections[actor["ID"]]))
                                probes.append(poller)
                                poller.start()
                        break
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                failure.append(type(error).__name__)

        events = threading.Thread(target=read_events)
        temp = threading.Thread(target=watch_temp)
        events.start()
        temp.start()
        try:
            yield
        finally:
            done.set()
            temp.join()
            if proc.poll() is None:
                proc.terminate()
            else:
                failure.append(f"docker events exited early ({proc.returncode})")
            proc.wait(timeout=10)
            events.join()
            for poller in probes:
                poller.join()
            log.flush()
            with stream.open() as captured:
                verifier_events = [event for event in map(json.loads, captured)
                                   if "__verifier__" in event["Actor"]["Attributes"][PROJECT_KEY]]
            outcomes = verifier_exec(verifier_events)
            # Observation is independent of Harbor's official result and never creates a reward.
            residual = {}
            for container in inspections:
                query = subprocess.run(["docker", "ps", "-aq", "--no-trunc", "--filter", f"id={container}"],
                                       capture_output=True, timeout=8, **args)
                residual[container] = ("unknown" if query.returncode else container in query.stdout.split())
            write(root / "observer.json", {
                "argv": argv, "observer_errors": failure, "native_verifier_exec": outcomes,
                "native_verifier_exit": "observed" if outcomes else "unknown",
                "evidence_complete": bool(outcomes and observations_complete(inspections) and observed_tmp and not failure),
                "host_configs": inspections, "residual_after_harbor_cleanup": residual,
                "events_sha256": sha(stream),
                "stderr_sha256": sha(root / "docker-events.stderr"),
                "temporary_files_observed": sorted(observed_tmp), "tmpdir": str(harbor_tmp),
                "tmp_live_observation": "observed" if observed_tmp else "unknown",
            })
