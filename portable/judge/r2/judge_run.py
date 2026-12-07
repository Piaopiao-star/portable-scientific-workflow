"""Shared Codex app-server protocol and file receipts for the Mac controller."""
from copy import deepcopy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat

from judge_resources import LEARNER_SECONDS


ROOT = Path(__file__).resolve().parents[1]


MODEL = "gpt-6.2-sol"


CODEX_VERSION = "codex-cli 0.174.0"


CATALOG = ROOT / "scripts/judge_model_catalog.json"


CATALOG_SHA256 = "70bde7ac17a973c82e79f31ba5311aa23a8effc5d66506acfaa0440cc3f0de35"


TOOL = "judge_shell"


OUTPUT_BYTES = 64 * 1024


MAX_TOOL_SECONDS = LEARNER_SECONDS


CONFIG = {
    "analytics.enabled": False,
    "feedback.enabled": False,
    "cli_auth_credentials_store": "file",
    "forced_login_method": "chatgpt",
    "project_doc_max_bytes": 0,
    "model_catalog_json": "/model-catalog.json",
    "tools.experimental_request_user_input.enabled": False,
    "tools.update_plan.enabled": False,
    "skills.include_instructions": False,
    "cloud.skills.enabled": False,
    "include_permissions_instructions": False,
    "include_environment_context": False,
    "web_search": "disabled",
    **{f"features.{name}": False for name in (
        "apps", "browser_use", "browser_use_external", "browser_use_full_cdp_access",
        "code_mode", "computer_use", "goals", "hooks", "image_generation",
        "in_app_browser", "in_app_local_automation", "incremental_tools",
        "incremental_tools_legacy", "memories", "multi_agent",
        "multi_agent_v2", "plugins", "shell_snapshot", "shell_tool", "sleep_tool",
        "statsig_gates", "tool_suggest",
        "view_image", "workspace_dependencies",
    )},
    "features.skip_host_skill_discovery": True,
}


DYNAMIC_TOOL = {
    "type": "function",
    "name": TOOL,
    "description": (
        "Run a shell command in the isolated scientific environment. "
        "The working directory is /submission. Public inputs are under /task. "
        "Write output files to /submission/output, and use /work for "
        "scratch files that persist across calls. python and python3 use the "
        "scientific environment. Network is unavailable. Returns exit status "
        "and combined stdout/stderr, truncated after 64 KiB."
    ),
    "deferLoading": False,
    "inputSchema": {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "Bash source to execute."},
            "timeout_seconds": {
                "type": "integer", "minimum": 1, "maximum": MAX_TOOL_SECONDS,
                "description": "Optional per-command wall timeout. Defaults to 300 seconds and is capped by the remaining attempt time.",
            },
        },
        "required": ["command"],
        "additionalProperties": False,
    },
}


def dynamic_tool(profile):
    spec = deepcopy(DYNAMIC_TOOL)
    spec["inputSchema"]["properties"]["timeout_seconds"]["maximum"] = profile.seconds
    if profile.docker_network == "bridge":
        spec["description"] = spec["description"].replace(
            "Network is unavailable.", "The scientific environment has public IPv4 HTTPS and restricted DNS egress.")
    return spec


def enumerated_tools(specs):
    tools = []
    for spec in specs:
        if spec["type"] == "namespace":
            tools.extend((spec["name"], tool["name"], tool["type"]) for tool in spec["tools"])
        else:
            tools.append((None, spec.get("name"), spec["type"]))
    return tools


class RunError(Exception):
    pass


def digest(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def manifest(root):
    def fail(error):
        raise error

    entries = []
    for current, directories, files in os.walk(root, followlinks=False, onerror=fail):
        current = Path(current)
        for name in sorted(directories + files):
            path = current / name
            info = path.lstat()
            relative = path.relative_to(root).as_posix()
            if stat.S_ISDIR(info.st_mode):
                entries.append({"path": relative, "type": "directory"})
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                entries.append({
                    "path": relative, "type": "file", "size": info.st_size, "sha256": digest(path),
                    "mode": format(stat.S_IMODE(info.st_mode), "04o"),
                })
            else:
                raise RunError(f"Tree contains a link or non-regular file at {relative!r}")
    return sorted(entries, key=lambda item: item["path"])


def write_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)
    return digest(path)


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def server_settings(fixture_url):
    settings = CONFIG.copy()
    if fixture_url is not None:
        settings.update({"forced_login_method": "api", "openai_base_url": fixture_url})
    return settings


class AppServer:
    def __init__(self, command, journal, shell, receipt):
        self.command = command
        self.journal = journal
        self.shell = shell
        self.receipt = receipt
        self.sequence = 0
        self.final_text = None
        self.completed = None
        self.rpc_buffer = bytearray()
        self.rerouted = False
        self.violations = []

    def __exit__(self, *exception):
        kill_group(self.process)
        self.process.stdin.close()
        self.process.stdout.close()

    def record(self, direction, message):
        self.journal.write(json.dumps({
            "time_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "direction": direction, "message": message,
        }, ensure_ascii=False) + "\n")
        self.journal.flush()

    def wait_for_rpc(self, fd, event, phase):
        with selectors.DefaultSelector() as selector:
            selector.register(fd, event)
            while not selector.select(self.attempt.remaining(phase)):
                pass
            self.attempt.remaining(phase)

    def send(self, message):
        self.attempt.remaining("app_server_rpc_write")
        self.record("client", message)
        pending = memoryview((json.dumps(message) + "\n").encode())
        fd = self.process.stdin.fileno()
        while pending:
            self.wait_for_rpc(fd, selectors.EVENT_WRITE, "app_server_rpc_write")
            try:
                pending = pending[os.write(fd, pending):]
            except BlockingIOError:
                continue

    def receive(self, *, redact_account_id=None):
        self.attempt.remaining("app_server_rpc_read")
        fd = self.process.stdout.fileno()
        while (end := self.rpc_buffer.find(b"\n")) == -1:
            self.wait_for_rpc(fd, selectors.EVENT_READ, "app_server_rpc_read")
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                raise RunError("App-server closed the RPC stream")
            self.rpc_buffer.extend(chunk)
            if len(self.rpc_buffer) > 8 * 1024**2:
                raise RunError("App-server RPC frame exceeds the size limit")
        line = bytes(self.rpc_buffer[:end])
        del self.rpc_buffer[:end + 1]
        message = json.loads(line)
        method = message.get("method")
        if method in {"account/updated", "account/login/completed"}:
            self.record("server", {"method": method, "params": {"account_change": True}})
        elif method and "id" in message and method != "item/tool/call":
            self.record("server", {"method": method, "id": message["id"]})
        elif redact_account_id is not None and message.get("id") == redact_account_id:
            self.record("server", {"id": redact_account_id, "account_type": (
                message.get("result", {}).get("account") or {}
            ).get("type"), "error_code": message.get("error", {}).get("code")})
        else:
            self.record("server", message)
        return message

    def call(self, method, params, *, private=False):
        self.sequence += 1
        request_id = self.sequence
        self.send({"method": method, "id": request_id, "params": params})
        while True:
            message = self.receive(redact_account_id=request_id if private else None)
            if message.get("id") == request_id and "method" not in message:
                if "error" in message:
                    error = message["error"]
                    raise RunError(f"{method} failed with RPC code {error.get('code')}")
                return message["result"]
            self.event(message)

    def event(self, message):
        method = message.get("method")
        params = message.get("params", {})
        if "id" in message and method:
            if method != "item/tool/call" or params.get("tool") != TOOL:
                self.violations.append(method)
                self.send({"id": message["id"], "error": {
                    "code": -32601, "message": "The Judge only provides judge_shell.",
                }})
                return
            if (params.get("threadId") != self.receipt["thread_id"]
                    or params.get("turnId") != self.receipt["turn_id"]
                    or params.get("namespace") is not None):
                raise RunError("Dynamic tool request is outside the expected Judge turn")
            self.receipt["tool_interface"]["dynamic_calls"] += 1
            try:
                result = self.shell.run(params.get("arguments"), attempt=self.attempt)
                success = result["exit_code"] == 0 and not result["timed_out"]
            except RunError as error:
                result = {"error": str(error)}
                success = False
            self.send({"id": message["id"], "result": {
                "success": success,
                "contentItems": [{"type": "inputText", "text": json.dumps(result, ensure_ascii=False)}],
            }})
        elif method == "turn/started":
            self.receipt["turn_id"] = params["turn"]["id"]
        elif method == "thread/tokenUsage/updated":
            self.receipt["reported_usage"] = params["tokenUsage"].get("total")
        elif method == "rawResponseItem/completed" and params["item"]["type"] == "additional_tools":
            tools = enumerated_tools(params["item"]["tools"])
            self.receipt["tool_interface"]["observed_tool_advertisements"].append(tools)
            if any(name != TOOL or kind != "function" or namespace not in (None, "functions")
                   for namespace, name, kind in tools):
                raise RunError(f"App-server advertised unexpected tools: {tools!r}")
        elif method == "rawResponse/completed":
            self.receipt.setdefault("provider_responses", []).append({
                "response_id": params.get("responseId"), "usage": params.get("usage"),
            })
        elif method == "warning" and (
            "different model" in params.get("message", "").lower()
            or "model mismatch" in params.get("message", "").lower()
        ):
            self.rerouted = True
            self.receipt["model_warning"] = params
        elif method == "model/rerouted":
            self.rerouted = True
            self.receipt["model_reroute"] = params
        elif method == "model/verification":
            self.receipt.setdefault("model_verifications", []).append(params)
        elif method in ("item/started", "item/completed"):
            item = params["item"]
            if item["type"] in {
                "commandExecution", "fileChange", "imageView", "mcpToolCall",
                "collabAgentToolCall", "webSearch", "imageGeneration",
            }:
                self.violations.append(item["type"])
            if (method == "item/completed" and item["type"] == "agentMessage"
                    and item.get("phase") in (None, "final_answer", "finalAnswer")):
                self.final_text = item["text"]
        elif method == "turn/completed":
            self.completed = params["turn"]

    def start(self, instruction, *, attempt, fixture=False, effort=None):
        self.attempt = attempt
        self.call("initialize", {
            "clientInfo": {"name": "spatial-domain-judge", "version": "1.0.0"},
            "capabilities": {"experimentalApi": True},
        })
        self.send({"method": "initialized"})
        if not fixture:
            account = self.call("account/read", {"refreshToken": False}, private=True)
            if (account.get("account") or {}).get("type") != "chatgpt":
                raise RunError("App-server did not find a signed-in ChatGPT account")
        self.receipt["auth_mode"] = "fixture" if fixture else "chatgpt"
        spec = dynamic_tool(self.shell.profile) if self.shell is not None else DYNAMIC_TOOL
        params = {
            "model": MODEL, "modelProvider": "openai", "allowProviderModelFallback": False,
            "cwd": "/app", "environments": [], "ephemeral": True,
            "approvalPolicy": "never", "sandbox": "read-only",
            "baseInstructions": "You are solving a scientific task. Use the supplied isolated tool and task instruction.",
            "developerInstructions": spec["description"],
            "dynamicTools": [spec], "experimentalRawEvents": True,
        }
        if effort:
            params["config"] = {"model_reasoning_effort": effort}
        thread = self.call("thread/start", params)
        self.receipt.update(
            thread_id=thread["thread"]["id"], model=thread["model"],
            model_source="app-server thread/start",
            reasoning_effort=thread.get("reasoningEffort"),
            model_provider=thread["modelProvider"], service_tier=thread.get("serviceTier"),
        )
        if thread["model"] != MODEL or thread["modelProvider"] != "openai":
            raise RunError("App-server selected a different model or provider")
        metadata = thread["thread"]
        if (thread.get("instructionSources") != [] or thread["approvalPolicy"] != "never"
                or thread["sandbox"] != {"type": "readOnly", "networkAccess": False}
                or metadata.get("environments") != [] or not metadata.get("ephemeral")
                or metadata.get("turns") != [] or metadata.get("forkedFromId") is not None):
            raise RunError("App-server did not confirm the expected fresh, environment-less thread")
        self.receipt["tool_interface"]["confirmed_no_native_environment"] = True
        self.receipt["allow_provider_model_fallback"] = params["allowProviderModelFallback"]
        self.receipt["ephemeral"] = metadata["ephemeral"]
        self.receipt["environments"] = metadata["environments"]
        if effort and thread.get("reasoningEffort") != effort:
            raise RunError("App-server selected a different reasoning effort")
        result = self.call("turn/start", {
            "threadId": self.receipt["thread_id"], "environments": [],
            "input": [{"type": "text", "text": instruction, "text_elements": []}],
        })
        self.receipt["turn_id"] = result["turn"]["id"]
        while self.completed is None:
            self.event(self.receive())
        self.receipt["turn_status"] = self.completed["status"]
        if self.completed["id"] != self.receipt["turn_id"]:
            raise RunError("Mismatched turn id")
        if self.completed["status"] != "completed":
            raise RunError(f"App-server turn ended with status {self.completed['status']}")
        if self.rerouted or self.violations:
            raise RunError("The turn reported a model reroute or unexpected tool activity")
        if self.receipt["reported_usage"] is None:
            self.receipt.setdefault("warnings", []).append("App-server did not report token usage")
        self.attempt.remaining("turn_completion")
        return self.final_text
