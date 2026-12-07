#!/usr/bin/env python3
"""Run focused fake-account protocol checks with a real sandboxed stdio subprocess."""
import argparse
import ast
from contextlib import closing
import inspect
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import textwrap
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from portable.auth.auth_preflight import (
    ALLOWED_NOTIFICATIONS, DEFAULT_CODEX, HERE, MAX_SERVER_METHODS, NATIVE_CODEX_HASH,
    REQUESTS, AuthOnlyServer, MacAppServer, session, sha256,
)

FAKE_EMAIL = "private-fixture-only@example.invalid"
FAKE_TOKEN = "fake-fixture-token-never-an-account-credential"
METHODS = ["initialize", "initialized", "account/read"]
UNKNOWN_METHOD = FAKE_EMAIL + "/" + FAKE_TOKEN
PRIVATE_PARAMS = {"email": FAKE_EMAIL, "token": FAKE_TOKEN}
LOOPBACK_MARKER = b"auth-only-trusted-controller"


def mock_server(case, port):
    def send(message):
        print(json.dumps(message), flush=True)

    def reply(number, result):
        send({"id": number, "result": result})

    def notice(method, **envelope):
        send({"method": method, "params": PRIVATE_PARAMS, **envelope})

    for index, expected in enumerate(REQUESTS):
        line = sys.stdin.readline()
        if not line:
            return 0  # A rejected outbound request must never reach this pipe.
        assert json.loads(line) == expected, "Unexpected client envelope"
        if index == 0:
            if case == "allowed-notifications":
                notice("configWarning")
            reply(1, {"userAgent": FAKE_EMAIL, "irrelevant": FAKE_TOKEN})
            if case == "allowed-notifications":
                notice("remoteControl/status/changed")
    if case == "timeout":
        print('{"id":2,"result":', end="", flush=True)
        time.sleep(10)
    elif case.startswith("rpc-error"):
        code, reason, message = {
            "rpc-error": (-32000, FAKE_EMAIL, FAKE_TOKEN),
            "rpc-error-government": (-32600, "governmentWorkspaceRequired", FAKE_TOKEN),
            "rpc-error-draining": (-32600, "serverShuttingDown", FAKE_TOKEN),
            "rpc-error-wrong-code": (-32603, "governmentWorkspaceRequired", FAKE_TOKEN),
            "rpc-error-text-only": (-32600, FAKE_EMAIL, "governmentWorkspaceRequired"),
            "rpc-error-code-only": (-32600, FAKE_EMAIL, FAKE_TOKEN),
            "rpc-error-bool-code": (True, "serverShuttingDown", FAKE_TOKEN),
            "rpc-error-string-code": (FAKE_EMAIL, "serverShuttingDown", FAKE_TOKEN),
            "rpc-error-huge-code": (2**64, "serverShuttingDown", FAKE_TOKEN),
        }[case]
        send({"id": 2, "error": {"code": code, "message": message,
                               "data": {"reason": reason, **PRIVATE_PARAMS}}})
        print(FAKE_EMAIL, FAKE_TOKEN, file=sys.stderr)
    elif case in ("item/tool/call", "thread/start", "turn/start"):
        send({"id": 2, "method": case, "params": {"private": FAKE_TOKEN}})
    elif case == "bad-id":
        reply(3, {"account": {"type": "chatgpt", "email": FAKE_EMAIL, "token": FAKE_TOKEN}})
    elif case == "no-account":
        reply(2, {"account": None})
    elif case == "allowed-notifications":
        notice("account/updated")
        reply(2, {"account": {"type": "chatgpt", **PRIVATE_PARAMS}})
        notice("account/updated")
    elif case == "known-with-id":
        notice("account/updated", id=None)
    elif case == "known-malformed":
        notice("configWarning", result=PRIVATE_PARAMS)
    elif case == "unknown-notification":
        notice(UNKNOWN_METHOD)
    elif case == "unknown-after-account":
        reply(2, {"account": {"type": "chatgpt", **PRIVATE_PARAMS}})
        notice(UNKNOWN_METHOD)
    elif case in ("thread/started", "turn/started", "item/started", "model/rerouted", "warning"):
        notice(case)
    elif case == "notification-cap":
        for _ in range(MAX_SERVER_METHODS + 1):
            notice("account/updated")
    elif case == "notification-deadline":
        for _ in range(60):
            notice("account/updated")
            time.sleep(0.08)
    else:
        if case == "success":
            with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                client.sendall(LOOPBACK_MARKER)
        kind = FAKE_EMAIL if case == "unknown-account-type" else "chatgpt"
        reply(2, {"account": {"type": kind, "email": FAKE_EMAIL, "token": FAKE_TOKEN},
                  "unrelated_secret": FAKE_TOKEN})
    return 0 if not sys.stdin.read(1) else 3


class StubAuthServer(AuthOnlyServer):
    def __init__(self, stage, receipt, case, port, forbidden=None):
        executable = Path(sys.executable).resolve()
        reference = stage / "synthetic-auth-ref"
        # There is no auth file in the fixture. The stub never opens the link.
        super().__init__(executable, stage.resolve(), receipt, reference)
        self.command = self.command[:4] + ["-B", str(Path(__file__).resolve()), "--stub", case, str(port)]
        self.forbidden = forbidden

    def read_account_type(self, attempt):
        if self.forbidden is None:
            return super().read_account_type(attempt)
        self.attempt = attempt
        self.call("initialize", REQUESTS[0]["params"])
        if self.forbidden == "start":
            return self.start("unreachable", attempt=attempt)
        if self.forbidden == "refresh":
            self.send({"method": "initialized"})
            self.call("account/read", {"refreshToken": True})
        self.call(self.forbidden, {})


def execute_case(case, port, *, expected_error=None, expected_kind=None,
                 timeout=3, forbidden=None, expected_methods=METHODS):
    def factory(stage, receipt):
        return StubAuthServer(stage, receipt, case, port, forbidden=forbidden)

    result = session(factory, mode="protocol_stub_fixture", timeout=timeout)
    assert result.get("error") == expected_error, result
    assert result["account_type"] == expected_kind, result
    assert result["rpc_methods_sent"] == expected_methods, result
    assert result["refresh_requested"] is False
    cleanup = result["cleanup"]
    assert cleanup["app_server_started"] and cleanup["app_server_stopped"]
    assert cleanup["temporary_state_removed"]
    assert cleanup["forced_stop"] is (expected_error == "preflight_timeout")
    expected_status = 0 if expected_error is None else 124 if expected_error == "preflight_timeout" else 1
    assert result["exit_status"] == expected_status, result
    if expected_error == "preflight_timeout":
        assert timeout <= result["elapsed_seconds"] <= timeout + 2.5, result
        assert cleanup["app_server_returncode"] == -9, result
    else:
        assert cleanup["app_server_returncode"] == 0, result
    return result


def check_formal_controller():
    # Run the two constructors at identical paths for an exact comparison.
    # Neither app-server is started, and the auth reference is a dummy path.
    executable = DEFAULT_CODEX.resolve(strict=True)
    assert sha256(executable) == NATIVE_CODEX_HASH
    with tempfile.TemporaryDirectory(prefix=".profile-test-", dir=Path(os.environ.get("PORTABLE_AUTH_WORK_ROOT", ".runtime"))) as temporary:
        root = Path(temporary)
        stage = root / "stage"
        reference = root / "synthetic-auth-ref"
        stage.mkdir()
        formal_receipt = {}
        formal = MacAppServer(executable, stage, SimpleNamespace(name=str(stage / "journal.jsonl")),
                              None, formal_receipt, fixture_url=None, auth=reference)
        shutil.rmtree(stage)
        stage.mkdir()
        preflight_receipt = {"rpc_methods_sent": []}
        candidate = AuthOnlyServer(executable, stage, preflight_receipt, reference)
        assert candidate.profile == formal.profile
        assert candidate.command == formal.command
        assert candidate.env == formal.env and candidate.cwd == formal.cwd
        assert preflight_receipt["app_server_config_sha256"] == formal_receipt["app_server_config_sha256"]
        assert (stage / "codex-home/auth.json").readlink() == reference
        assert not reference.exists()

    formal_start = ast.parse(textwrap.dedent(inspect.getsource(MacAppServer.start)))
    calls = [node for node in ast.walk(formal_start)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)]
    operational = []
    for node in sorted(calls, key=lambda call: call.lineno):
        if node.func.attr in ("call", "send") and isinstance(node.func.value, ast.Name):
            first = node.args[0]
            if node.func.attr == "send":
                operational.append(ast.literal_eval(first))
            elif isinstance(first, ast.Constant):
                if first.value == "thread/start":
                    break
                operational.append({"method": first.value, "params": ast.literal_eval(node.args[1])})
    assert operational == [{k: v for k, v in row.items() if k != "id"} for row in REQUESTS]
    return {
        "seatbelt_profile_byte_equal": True, "argv_byte_equal": True, "environment_equal": True,
        "app_server_config_sha256": formal_receipt["app_server_config_sha256"],
        "auth_reference_preserved": True, "formal_rpc_prefix_equal": True,
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--evidence", required=True, type=Path)
    destination = cli.parse_args().evidence
    controller = check_formal_controller()
    results = {}
    with closing(socket.socket()) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=1), listener.accept()[0]:
            pass
        results["success_redacted_and_loopback_reached"] = execute_case("success", port, expected_kind="chatgpt")
        with listener.accept()[0] as connection:
            connection.settimeout(1)
            with connection.makefile("rb") as stream:
                assert stream.read(len(LOOPBACK_MARKER)) == LOOPBACK_MARKER
        results["no_account"] = execute_case("no-account", port, expected_kind="none",
                                             expected_error="chatgpt_account_unavailable")
        results["unknown_account_type_redacted"] = execute_case("unknown-account-type", port,
            expected_kind="other", expected_error="chatgpt_account_unavailable")
        for case, code, reason in (
            ("rpc-error", -32000, "unknown"),
            ("rpc-error-government", -32600, "governmentWorkspaceRequired"),
            ("rpc-error-draining", -32600, "serverShuttingDown"),
            ("rpc-error-wrong-code", -32603, "unknown"),
            ("rpc-error-text-only", -32600, "unknown"),
            ("rpc-error-code-only", -32600, "unknown"),
            ("rpc-error-bool-code", None, "unknown"),
            ("rpc-error-string-code", None, "unknown"),
            ("rpc-error-huge-code", None, "unknown"),
        ):
            result = execute_case(case, port, expected_error="rpc_error")
            assert result["rpc_error"] == {"code": code, "reason": reason}, result
            results[case] = result
        results["partial_frame_timeout"] = execute_case("timeout", port, timeout=0.6,
                                                       expected_error="preflight_timeout")
        results["unexpected_response_id"] = execute_case("bad-id", port, expected_error="rpc_unexpected_response")
        for method in ("thread/start", "turn/start", "item/tool/call"):
            results["reject_inbound_" + method] = execute_case(method, port,
                expected_error="unexpected_server_method")
        for method in ("thread/start", "turn/start", "model/list", "item/tool/call", "start", "refresh"):
            sent = ["initialize", "initialized"] if method == "refresh" else ["initialize"]
            results["reject_outbound_" + method] = execute_case("success", port, forbidden=method,
                expected_error="rpc_denied", expected_methods=sent)
        allowed = execute_case("allowed-notifications", port, expected_kind="chatgpt")
        inbound = allowed["rpc_inbound"]
        assert inbound["method_messages"] == inbound["ignored_notifications"] == 4
        notifications = [row for row in inbound["counts"] if row["category"] == "notification"]
        assert {row["method"] for row in notifications} == ALLOWED_NOTIFICATIONS
        assert {row["phase"] for row in notifications} == {
            "initialize", "account/read", "after_account_response",
        }
        assert all(not row["has_id"] and row["schema_known"] and row["method_allowlisted"]
                   for row in notifications)
        results["known_notifications_around_rpc"] = allowed
        for case, category, method, known, allowlisted in (
            ("known-with-id", "server_method_with_id", "account/updated", True, True),
            ("known-malformed", "notification", "configWarning", True, True),
            ("unknown-notification", "notification", "unknown", False, False),
            ("unknown-after-account", "notification", "unknown", False, False),
            *((name, "notification", name, True, False) for name in (
                "thread/started", "turn/started", "item/started", "model/rerouted", "warning")),
        ):
            rejected = execute_case(case, port, expected_error="unexpected_server_method")
            observed = rejected["rpc_inbound"]
            assert observed["method_messages"] == 1 and observed["ignored_notifications"] == 0
            row = observed["counts"][-1]
            assert row == {
                "phase": "after_account_response" if case == "unknown-after-account" else "account/read",
                "category": category, "has_id": category == "server_method_with_id",
                "method": method, "schema_known": known, "method_allowlisted": allowlisted, "count": 1,
            }
            results["reject_" + case] = rejected
        cap = execute_case("notification-cap", port, expected_error="notification_limit")
        assert cap["rpc_inbound"]["method_messages"] == MAX_SERVER_METHODS + 1
        assert cap["rpc_inbound"]["ignored_notifications"] == MAX_SERVER_METHODS
        results["notification_count_cap"] = cap
        deadline = execute_case("notification-deadline", port, timeout=0.9,
                                expected_error="preflight_timeout")
        assert 2 <= deadline["rpc_inbound"]["ignored_notifications"] < MAX_SERVER_METHODS
        results["notification_shared_deadline"] = deadline
    summary = {
        "status": "passed", "cases": len(results), "real_account_accessed": False,
        "model_requests": 0, "docker_learners": 0, "stub_sensitive_markers_absent": True,
        "formal_controller": controller, "trusted_controller_loopback_reached": True,
        "results": results,
    }
    serialized = json.dumps(summary, sort_keys=True, indent=2) + "\n"
    assert not any(marker in serialized for marker in (FAKE_EMAIL, FAKE_TOKEN)), "Stub marker leaked"
    with destination.open("x", encoding="utf-8") as stream:
        stream.write(serialized)
    print(f"{len(results)} auth-only fixtures passed.")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--stub":
        raise SystemExit(mock_server(sys.argv[2], int(sys.argv[3])))
    main()
