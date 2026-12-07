#!/usr/bin/env python3
"""Serial no-model engineering checks for the Mac Docker runner."""
import argparse
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from types import SimpleNamespace

from .local_judge import (
    AppServer, AttemptDeadline, DEFAULT_CODEX, DockerShell, LearnerLimitExceeded,
    MEMORY_BYTES, MODEL, SUBMISSION_OUTPUT_BYTES, enumerated_tools, run, write_json,
)
from judge_smoke import FixtureHandler
from portable.integrity import read
from portable.profiles import OFFICIAL, from_seal

ALLOCATE = """import mmap, sys, time
length = 48 * 1024**2
with mmap.mmap(-1, length) as block:
    for offset in range(0, length, 4096):
        block[offset] = 1
    print("48MiB touched", flush=True)
    time.sleep(float(sys.argv[1]))
"""


class SyntheticResponses(FixtureHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not self.path.split("?")[0].endswith("/responses"):
            self.send_error(404)
            return
        tools = list(body.get("tools", []))
        for item in body.get("input", []):
            if item["type"] == "additional_tools":
                tools.extend(item["tools"])
        self.server.requests.append({
            "model": body["model"], "tools": enumerated_tools(tools),
            "reasoning": body.get("reasoning"), "input": body.get("input"),
            "instructions": body.get("instructions"),
        })
        index = len(self.server.requests) - 1
        if self.server.stall and index == 0:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", "10000")
            self.end_headers()
            self.wfile.write(b'event: response.created\ndata: {"type"')
            self.wfile.flush()
            self.server.release.wait(25)
            return
        if index < len(self.server.commands):
            item = {"type": "function_call", "call_id": f"fixture-tool-{index}",
                    "name": "judge_shell", "namespace": "functions",
                    "arguments": json.dumps({"command": self.server.commands[index], "timeout_seconds": 20})}
        else:
            item = {"type": "message", "role": "assistant", "phase": "final_answer",
                    "id": "fixture-message", "content": [{"type": "output_text", "text": "Fixture complete."}]}
        events = [
            {"type": "response.created", "response": {"id": f"fixture-response-{index}"}},
            {"type": "response.output_item.done", "item": item},
            {"type": "response.completed", "response": {"id": f"fixture-response-{index}", "usage": {
                "input_tokens": 10, "input_tokens_details": {"cached_tokens": 3},
                "output_tokens": 5, "output_tokens_details": {"reasoning_tokens": 2}, "total_tokens": 15,
            }}},
        ]
        self.reply("text/event-stream", "".join(
            f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events))


def expect_limit(reason, operation):
    try:
        operation()
    except LearnerLimitExceeded as error:
        assert error.reason == reason, (error.reason, error.details)
        return {"reason": reason, **error.details}
    raise AssertionError(f"Expected learner limit {reason}")


def full_attempt(root, fixture_root, commands, *, build, codex, seconds=20, stall=False, fail_reason=None):
    private = fixture_root / "private-answer"
    auth = fixture_root / "auth-sentinel"
    with ThreadingHTTPServer(("127.0.0.1", 0), SyntheticResponses) as server:
        server.requests = []
        server.commands = commands
        server.stall = stall
        server.release = threading.Event()
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        args = SimpleNamespace(public_dir=fixture_root / "public", instruction=fixture_root / "instruction",
                               destination=root, codex_bin=codex, auth_file=auth, effort="high", build=build)
        try:
            address = ("127.0.0.1", server.server_port)
            # Trusted host positive control against the same address that the container cannot reach.
            with socket.create_connection(address, timeout=2):
                pass

            def invoke():
                return run(args, fixture_url=f"http://127.0.0.1:{server.server_port}/v1",
                           seconds=seconds, fixture_private_paths=(str(private), str(auth)),
                           fixture_host_targets=(address, ("host.docker.internal", server.server_port)))

            if fail_reason:
                expect_limit(fail_reason, invoke)
            else:
                invoke()
        finally:
            server.release.set()
            server.shutdown()
            worker.join()
            write_json(root / "responses-requests.json", server.requests)
    receipt = json.loads((root / "receipt/receipt.json").read_text())
    assert server.requests
    for request in server.requests:
        assert request["model"] == MODEL
        assert request["tools"] == [("functions", "judge_shell", "function")], request["tools"]
        assert request["reasoning"]["effort"] == "high"
        request_text = json.dumps(request)
        assert private.read_text() not in request_text and auth.read_text() not in request_text
    assert receipt["model"] == MODEL and receipt["reasoning_effort"] == "high"
    assert receipt["docker"]["removed"]
    assert receipt["trusted_controller"]["pid"] == os.getpid()
    if not fail_reason:
        assert receipt["run_status"] == "completed"
        assert receipt["tool_interface"]["dynamic_calls"] == len(commands)
        assert receipt["tool_interface"]["confirmed_no_native_environment"]
        assert len(server.requests) == len(commands) + 1
        assert receipt["reported_usage"]["totalTokens"] == 15 * len(server.requests)
        assert (root / "receipt/final-message.txt").read_text().strip() == "Fixture complete."
    else:
        assert receipt["run_status"] == "learner_resource_limit"
        assert receipt["learner_limit"]["reason"] == fail_reason
        assert receipt["output_manifest_sha256"] is None
        if len(commands) == 2:
            executions = json.loads((root / "receipt/tool-executions.json").read_text())[1:]
            first, second = executions
            assert first["absolute_deadline"] == second["absolute_deadline"]
            assert first["termination"] == "exit" and second["termination"] == "timeout"
            assert all(item["pid_namespace_sweep_passed"] for item in executions)
    return receipt


def isolated(root, public, actions, **kwargs):
    root.mkdir()
    shell = DockerShell(root, root / "submission", public, fixture=True,
                        route_evidence=root/"route-observations", **kwargs)
    try:
        return actions(shell)
    finally:
        write_json(root / "commands.json", shell.commands)
        write_json(root / "executions.json", shell.calls)
        write_json(root / "cleanup.json", {"id": shell.cid, "label": shell.token,
                                           "removed": shell.removed, "state": shell.last_status})


def memory_check(shell):
    with shell:
        preflight = shell.audit()
        allocate = f"python3 -I -c {shlex.quote(ALLOCATE)}"
        single = shell.run({"command": f"{allocate} 0.1"})
        assert single["exit_code"] == 0 and "48MiB touched" in single["output"]
        assert not single["memory_events_delta"]["oom_kill"]
        peak = shell.run({"command": "cat /sys/fs/cgroup/memory.peak"})
        # Both processes fault every page, and the first stays alive while the
        # second faults. Capture the individual shell wait status in the command.
        overlaps = f"{allocate} 1.5 & p1=$!; {allocate} 1.5 & p2=$!; wait $p1; a=$?; wait $p2; b=$?; exit $((a>b?a:b))"
        dual = expect_limit("learner_memory", lambda: shell.run({"command": overlaps}))
        assert dual["exit_code"] == 137 and dual["memory_events_delta"]["oom_kill"] >= 1, dual
        after = shell.run({"command": "printf survived"})
        assert after["output"] == "survived"
    assert shell.removed
    return {"limits": preflight["probe"]["limits"], "single": single, "single_peak": int(peak["output"]),
            "double": dual, "subsequent_tool": after}


def cleanup_check(shell):
    orphan = """import os, time
from pathlib import Path
if os.fork():
    for _ in range(200):
        if Path('/work/orphan').exists():
            break
        time.sleep(.01)
    raise SystemExit(0)
os.setsid()
if os.fork():
    raise SystemExit(0)
for fd in (0, 1, 2):
    devnull = os.open('/dev/null', os.O_RDWR)
    os.dup2(devnull, fd)
    os.close(devnull)
while os.getppid() != 1:
    time.sleep(.01)
Path('/work/orphan').write_text(f'{os.getpid()} {os.getppid()} ' +
    Path('/proc/self/cgroup').read_text().strip())
time.sleep(100)
"""
    with shell:
        boundary = shell.audit()
        first = shell.run({"command": f"python3 -I -c {shlex.quote(orphan)}; cat /work/orphan"})
        pid, parent, group = first["output"].split()
        assert parent == "1" and group == boundary["probe"]["membership"], first
        second = shell.run({"command": f"test ! -e /proc/{int(pid)} && readlink /proc/self/ns/pid"})
        assert second["exit_code"] == 0 and second["output"].strip() == boundary["probe"]["pid_namespace"]
        timeout = shell.run({"command": "sleep 50", "timeout_seconds": 1})
        assert timeout["timed_out"] and timeout["termination"] == "timeout"
        assert timeout["pid_namespace_sweep_passed"]
        final = shell.run({"command": "printf still-running"})
        assert final["output"] == "still-running"
    assert shell.removed
    return {"orphan": first, "subsequent_call": second, "per_call_timeout": timeout, "final": final}


def output_check(shell):
    with shell:
        equal = shell.run({"command":
                           "mkdir output/nested; truncate -s 536870912 output/a; "
                           "truncate -s 536870912 output/nested/b"})
        assert equal["exit_code"] == 0 and shell.check_output() == SUBMISSION_OUTPUT_BYTES
        over = expect_limit("submission_output_bytes", lambda:
                            shell.run({"command": "truncate -s 536870913 output/nested/b"}))
    assert over["observed_bytes"] == SUBMISSION_OUTPUT_BYTES + 1
    final = expect_limit("submission_output_bytes", lambda: shell.freeze(AttemptDeadline(30)))
    return {"exact_bytes": SUBMISSION_OUTPUT_BYTES, "during_call": over, "final": final}


def freeze_link(shell):
    with shell:
        result = shell.run({"command": "ln -s /task/public.txt output/artifact"})
        assert result["exit_code"] == 0
    return expect_limit("submission_output_invalid", lambda: shell.freeze(AttemptDeadline(10)))


def partial_json_rpc(root):
    root.mkdir()
    cmd = [sys.executable, "-B", "-c", 'import os,time; os.write(1,b\'{"id":\'); time.sleep(10)']
    with (root / "trajectory.jsonl").open("w") as stream:
        server = AppServer(cmd, stream, None, {})
        server.process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          start_new_session=True)
        try:
            os.set_blocking(server.process.stdout.fileno(), False)
            server.attempt = AttemptDeadline(1)
            result = expect_limit("attempt_wall_clock", server.receive)
            assert result["phase"] == "app_server_rpc_read" and server.rpc_buffer == b'{"id":'
            result["elapsed_seconds"] = time.monotonic() - server.attempt.started
            result["partial_frame"] = server.rpc_buffer.decode()
            result["argv"] = cmd
            return result
        finally:
            server.__exit__()


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path)
    cli.add_argument("--build-receipt", required=True, type=Path)
    cli.add_argument("--task-root", type=Path)
    cli.add_argument("--codex-bin", type=Path, default=DEFAULT_CODEX)
    args = cli.parse_args()
    build = read(args.build_receipt)
    if build.get("status") != "passed":
        cli.error("a passed fresh build is required")
    target = args.evidence.resolve()
    target.mkdir(mode=0o700)
    rows = {}
    listener = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(120)"])
    try:
        with tempfile.TemporaryDirectory(dir=target, prefix="test-public-") as tmp:
            root = Path(tmp)
            public = root / "public"
            public.mkdir()
            (public / "public.txt").write_text("synthetic public marker\n")
            (root / "instruction").write_text("Synthetic engineering fixture. Use judge_shell on the supplied dummy files.\n")
            for name in ("private-answer", "auth-sentinel"):
                (root / name).write_text(secrets.token_hex(24))

            # Synthetic deadline/OOM controls use the exact image with a closed network.
            # The distinct official public-boundary-fixture owns the live public proof.
            from portable.profiles import LEGACY, PROFILES

            isolated_build = {**build, "profile": PROFILES[LEGACY].receipt()}
            cases = [
                ("full-production-config", lambda: full_attempt(target / "full", root, [
                    "set -eu; test -r /task/public.txt; test -z \"${CODEX_HOME-}\"; "
                    "python3 -I -c 'import numpy, scipy, sklearn, matplotlib'; "
                    "printf tool-state >/work/state; printf '#!/bin/bash\\n' >run.py; chmod +x run.py",
                    "set -eu; test \"$(cat /work/state)\" = tool-state; mkdir output/nested; "
                    "echo synthetic >output/nested/result; cmp output/nested/result /output/nested/result",
                ], build=isolated_build, codex=args.codex_bin)),
                ("memory-aggregate", lambda: isolated(target / "memory", public, memory_check, build=isolated_build, memory=80 * 1024**2)),
                ("orphan-and-timeout", lambda: isolated(target / "cleanup", public, cleanup_check, build=isolated_build)),
                ("output-exact-and-over", lambda: isolated(target / "output", public, output_check, build=isolated_build)),
                ("output-freeze-invalid", lambda: isolated(target / "link", public, freeze_link, build=isolated_build)),
                ("api-partial-stall", lambda: full_attempt(target / "api-stall", root, [], build=isolated_build, codex=args.codex_bin, seconds=3, stall=True,
                                                          fail_reason="attempt_wall_clock")),
                ("absolute-two-tools", lambda: full_attempt(target / "two-tools", root,
                   ["sleep 1.1; echo first", "sleep 12"], build=isolated_build, codex=args.codex_bin, seconds=5, fail_reason="attempt_wall_clock")),
                ("partial-json-rpc", lambda: partial_json_rpc(target / "partial-rpc")),
            ]
            if from_seal(build).name == OFFICIAL:
                if args.task_root is None:
                    cli.error("official fixture needs the frozen task root")
                from .mode_fixture import root_stage
                cases.insert(0, ("root-stage-nonroot-task-modes", lambda: root_stage(
                    args.task_root, target / "mode-fixture", build)))
            for name, case in cases:
                print(f"START {name}", flush=True)
                try:
                    rows[name] = {"status": "passed", "detail": case()}
                except Exception:
                    rows[name] = {"status": "failed", "traceback": traceback.format_exc()}
                    print(rows[name]["traceback"], flush=True)
                else:
                    print(f"PASS {name}", flush=True)
                write_json(target / "RESULT.json", rows)
    finally:
        rows["outside_control_process"] = {"pid": listener.pid, "alive_after_serial_fixtures": listener.poll() is None}
        listener.terminate()
        listener.wait()
        write_json(target / "RESULT.json", rows)
    failed = [name for name, result in rows.items() if result.get("status") == "failed"]
    if failed or not rows["outside_control_process"]["alive_after_serial_fixtures"]:
        raise SystemExit(f"Failed fixture cases: {failed}")


if __name__ == "__main__":
    os.umask(0o077)
    main()
