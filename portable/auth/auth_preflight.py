#!/usr/bin/env python3
"""Read local ChatGPT account type through the frozen Mac Codex controller."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
FROZEN = HERE.parent / "judge"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


DEPENDENCY_NAMES = (
    "local_judge.py", "r2/judge_run.py", "r2/judge_resources.py",
    "docker_backend.py", "scripts/judge_model_catalog.json",
)
from portable.judge.local_judge import (  # noqa: E402
    AttemptDeadline, CODEX_VERSION, DEFAULT_CODEX, LearnerLimitExceeded, MacAppServer,
    NATIVE_CODEX_HASH,
)

TIMEOUT_SECONDS = 8
EXIT_GRACE_SECONDS = 1
MAX_FRAME_BYTES = 64 * 1024
MAX_SERVER_METHODS = 32
METHOD_DIRECTORY = HERE / "protocol/method-directory.json"
METHOD_DIRECTORY_SHA256 = "2dede944f6ceacfcae9a6f2fe74d6672839f8a9aa7931c82e47a3ca73eac7d93"
ALLOWED_NOTIFICATIONS = frozenset({"account/updated", "configWarning", "remoteControl/status/changed"})
method_directory_bytes = METHOD_DIRECTORY.read_bytes()
if hashlib.sha256(method_directory_bytes).hexdigest() != METHOD_DIRECTORY_SHA256:
    raise SystemExit("Server method directory validation failed")
directory = json.loads(method_directory_bytes)
if not ALLOWED_NOTIFICATIONS <= set(directory["server_notification"]):
    raise SystemExit("Notification allowlist is outside the server protocol")
KNOWN_METHODS = frozenset(name for names in directory.values() for name in names)
REQUESTS = (
    {"id": 1, "method": "initialize", "params": {
        "clientInfo": {"name": "spatial-domain-judge", "version": "1.0.0"},
        "capabilities": {"experimentalApi": True},
    }},
    {"method": "initialized"},
    {"id": 2, "method": "account/read", "params": {"refreshToken": False}},
)


class PreflightError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def redact_rpc_error(value, phase):
    value = value if isinstance(value, dict) else {}
    code = value.get("code")
    if type(code) is not int or not -(2**63) <= code < 2**63:
        code = None
    data = value.get("data")
    reason = data.get("reason") if isinstance(data, dict) else None
    # Codex 0.174.0 sets these structured reasons on invalid-request errors.
    if code == -32600 and reason == "serverShuttingDown":
        safe_reason = "serverShuttingDown"
    elif code == -32600 and phase == "account/read" and reason == "governmentWorkspaceRequired":
        safe_reason = "governmentWorkspaceRequired"
    else:
        safe_reason = "unknown"
    return {"code": code, "reason": safe_reason}


class AuthOnlyServer(MacAppServer):
    def __init__(self, executable, stage, receipt, auth):
        # Reuse the frozen native startup and auth alias. The frozen constructor
        # needs the journal's path for its two temporary control files only.
        journal = SimpleNamespace(name=str(stage / "unused.jsonl"))
        super().__init__(executable, stage, journal, None, receipt, fixture_url=None, auth=auth)
        self.methods = receipt["rpc_methods_sent"]
        self.shutdown_finished = False

    def start(self, *args, **kwargs):
        raise PreflightError("rpc_denied")

    def record(self, direction, _message):
        if direction != "client":
            raise PreflightError("unexpected_server_method")

    def send(self, message):
        index = len(self.methods)
        if index >= len(REQUESTS) or json.dumps(message, sort_keys=True) != json.dumps(
            REQUESTS[index], sort_keys=True,
        ):
            raise PreflightError("rpc_denied")
        super().send(message)
        self.methods.append(REQUESTS[index]["method"])

    def read_frame(self, *, allow_eof=False):
        # Use the same absolute deadline for buffered frames and pipe reads.
        fd = self.process.stdout.fileno()
        self.attempt.remaining("app_server_rpc_read")
        while (line_end := self.rpc_buffer.find(b"\n")) < 0:
            if len(self.rpc_buffer) >= MAX_FRAME_BYTES:
                raise PreflightError("rpc_frame_too_large")
            self.wait_for_rpc(fd, selectors.EVENT_READ, "app_server_rpc_read")
            try:
                block = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not block:
                if allow_eof and not self.rpc_buffer:
                    return None
                raise PreflightError("rpc_closed")
            self.rpc_buffer.extend(block)
        if line_end >= MAX_FRAME_BYTES:
            raise PreflightError("rpc_frame_too_large")
        line = bytes(self.rpc_buffer[:line_end])
        del self.rpc_buffer[:line_end + 1]
        try:
            message = json.loads(line)
        except (UnicodeError, ValueError, RecursionError):
            raise PreflightError("rpc_invalid_frame") from None
        if not isinstance(message, dict):
            raise PreflightError("rpc_invalid_frame")
        return message

    def observe_inbound(self, message, phase):
        inbound = self.receipt["rpc_inbound"]
        has_method = "method" in message
        has_id = "id" in message
        method = message.get("method")
        known = isinstance(method, str) and method in KNOWN_METHODS
        allowlisted = known and method in ALLOWED_NOTIFICATIONS
        if has_method:
            inbound["method_messages"] += 1
            category = "server_method_with_id" if has_id else "notification"
        elif has_id:
            category = "error_response" if "error" in message else "response"
        else:
            category = "unexpected_envelope"
        sanitized = {
            "phase": phase, "category": category, "has_id": has_id,
            "method": method if known else "unknown" if has_method else None,
            "schema_known": known, "method_allowlisted": allowlisted,
        }
        for row in inbound["counts"]:
            if all(row[key] == value for key, value in sanitized.items()):
                row["count"] += 1
                break
        else:
            inbound["counts"].append({**sanitized, "count": 1})
        return category, allowlisted

    def handle_notification(self, message, category, allowlisted):
        inbound = self.receipt["rpc_inbound"]
        if (category != "notification" or not allowlisted or "params" not in message
                or "result" in message or "error" in message):
            raise PreflightError("unexpected_server_method")
        if inbound["method_messages"] > MAX_SERVER_METHODS:
            raise PreflightError("notification_limit")
        inbound["ignored_notifications"] += 1

    def event(self, _message):
        # Never use the inherited general app-server dispatcher.
        raise PreflightError("unexpected_server_method")

    def receive(self, *, expected_id):
        phase = "initialize" if expected_id == 1 else "account/read"
        while True:
            message = self.read_frame()
            category, allowlisted = self.observe_inbound(message, phase)
            if "method" in message:
                self.handle_notification(message, category, allowlisted)
                continue
            if type(message.get("id")) is not int or message["id"] != expected_id:
                raise PreflightError("rpc_unexpected_response")
            if "error" in message:
                self.receipt["rpc_error"] = redact_rpc_error(message["error"], phase)
                raise PreflightError("rpc_error")
            if not isinstance(message.get("result"), dict):
                raise PreflightError("rpc_invalid_result")
            return message["result"]

    def drain_after_account(self):
        self.process.stdin.close()
        while (message := self.read_frame(allow_eof=True)) is not None:
            category, allowlisted = self.observe_inbound(message, "after_account_response")
            if "method" not in message:
                raise PreflightError("rpc_unexpected_response")
            self.handle_notification(message, category, allowlisted)

    def call(self, method, params, **_options):
        self.sequence += 1
        self.send({"id": self.sequence, "method": method, "params": params})
        return self.receive(expected_id=self.sequence)

    def read_account_type(self, attempt):
        self.attempt = attempt
        self.call("initialize", REQUESTS[0]["params"])
        self.send({"method": "initialized"})
        reply = self.call("account/read", {"refreshToken": False})
        self.attempt.remaining("account_read_complete")
        account = reply.get("account")
        if "account" not in reply or (account is not None and not isinstance(account, dict)):
            raise PreflightError("rpc_invalid_result")
        self.drain_after_account()
        if account is None:
            return "none"
        kind = account.get("type")
        return kind if kind in ("chatgpt", "apiKey", "chatgptAuthTokens") else "other"

    def __exit__(self, *_exception):
        self.finish()

    def finish(self):
        result = self.receipt["cleanup"]
        process = getattr(self, "process", None)
        if self.shutdown_finished or process is None:
            return
        result["app_server_started"] = True
        try:
            process.stdin.close()
            try:
                process.wait(timeout=EXIT_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                result["forced_stop"] = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=EXIT_GRACE_SECONDS)
        except (OSError, subprocess.SubprocessError):
            result["app_server_stopped"] = False
        finally:
            process.stdout.close()
            result["app_server_returncode"] = process.poll()
            result["app_server_stopped"] = process.returncode is not None
            self.shutdown_finished = result["app_server_stopped"]


def session(factory, *, mode, timeout=TIMEOUT_SECONDS, attempt=None, work_root=None):
    attempt = attempt if attempt is not None else AttemptDeadline(timeout)
    receipt = {
        "run_kind": mode, "status": "failed", "account_type": None,
        "config": {
            "codex_version": CODEX_VERSION if mode == "local_auth_preflight" else None,
            "native_codex_sha256": NATIVE_CODEX_HASH if mode == "local_auth_preflight" else None,
            "controller_dependencies_sha256": {name: sha256(FROZEN / name) for name in DEPENDENCY_NAMES},
            "preflight_source_sha256": sha256(Path(__file__)),
            "controller_network_policy": "frozen_mac_app_server",
            "timeout_seconds": timeout, "exit_grace_seconds": EXIT_GRACE_SECONDS,
            "method_directory_sha256": METHOD_DIRECTORY_SHA256,
            "allowed_notifications": sorted(ALLOWED_NOTIFICATIONS), "max_server_methods": MAX_SERVER_METHODS,
        },
        "rpc_methods_sent": [], "refresh_requested": False,
        "rpc_inbound": {"method_messages": 0, "ignored_notifications": 0, "counts": []},
        "cleanup": {"app_server_started": False, "app_server_stopped": None,
                    "app_server_returncode": None, "forced_stop": False, "temporary_state_removed": None},
    }
    stage = server = None
    try:
        attempt.remaining("before_app_server")
        work_root = Path(work_root or os.environ.get("PORTABLE_AUTH_WORK_ROOT", ".runtime")).resolve()
        work_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        stage = tempfile.TemporaryDirectory(prefix="auth-stage-", dir=work_root)
        server = factory(Path(stage.name), receipt)
        attempt.remaining("before_app_server")
        with server:
            receipt["account_type"] = server.read_account_type(attempt)
        if receipt["account_type"] != "chatgpt":
            raise PreflightError("chatgpt_account_unavailable")
        if receipt["cleanup"]["app_server_returncode"] != 0:
            raise PreflightError("app_server_exit")
        receipt["status"] = "passed"
    except PreflightError as error:
        receipt["error"] = error.code
    except LearnerLimitExceeded:
        receipt["error"] = "preflight_timeout"
    except KeyboardInterrupt:
        receipt["error"] = "interrupted"
    except Exception:
        # Avoid persisting exception text, server stderr, paths, or payloads.
        receipt["error"] = "app_server_or_local_failure"
    finally:
        if server is not None:
            server.finish()
        if stage is not None:
            try:
                stage.cleanup()
                receipt["cleanup"]["temporary_state_removed"] = not Path(stage.name).exists()
            except OSError:
                receipt["cleanup"]["temporary_state_removed"] = False
        receipt.pop("trusted_controller", None)
        if server is not None and hasattr(server, "profile"):
            receipt["config"]["seatbelt_profile_sha256"] = hashlib.sha256(
                (server.profile + "\n").encode(),
            ).hexdigest()
        cleanup = receipt["cleanup"]
        if cleanup["temporary_state_removed"] is False or cleanup["app_server_stopped"] is False:
            receipt["status"] = "failed"
            receipt["error"] = "cleanup_failed"
        receipt["elapsed_seconds"] = round(time.monotonic() - attempt.started, 6)
        receipt["exit_status"] = (0 if receipt["status"] == "passed" else
                                  124 if receipt.get("error") == "preflight_timeout" else 1)
    return receipt


def production_session(executable, auth, *, work_root):
    attempt = AttemptDeadline(TIMEOUT_SECONDS)

    def factory(stage, receipt):
        try:
            binary = executable.resolve(strict=True)
            if sha256(binary) != NATIVE_CODEX_HASH:
                raise PreflightError("native_binary_pin_failed")
            reference = auth.resolve(strict=True)
            if not reference.is_file():
                raise PreflightError("auth_reference_unavailable")
        except OSError:
            raise PreflightError("native_binary_or_auth_reference_unavailable") from None
        attempt.remaining("before_app_server")
        return AuthOnlyServer(binary, stage.resolve(), receipt, reference)

    return session(factory, mode="local_auth_preflight", attempt=attempt, work_root=work_root)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", required=True, type=Path, help="New local summary file")
    cli.add_argument("--codex-bin", default=DEFAULT_CODEX, type=Path)
    cli.add_argument("--auth-file", default=Path.home() / ".codex/auth.json", type=Path)
    args = cli.parse_args()
    os.umask(0o077)
    destination = args.receipt.resolve()
    if destination.is_relative_to(FROZEN):
        cli.error("Receipt must be outside the prior freezes")
    try:
        with args.receipt.open("x", encoding="utf-8") as output:
            result = production_session(args.codex_bin, args.auth_file, work_root=destination.parent)
            json.dump(result, output, indent=2, sort_keys=True)
            output.write("\n")
    except OSError:
        cli.exit(1, "Could not write the new preflight receipt\n")
    print(f"Auth-only preflight {result['status']}.")
    return result["exit_status"]


if __name__ == "__main__":
    raise SystemExit(main())
