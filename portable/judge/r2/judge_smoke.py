"""Loopback Responses server for synthetic app-server tests."""
from http.server import BaseHTTPRequestHandler
import json

from judge_run import MODEL, TOOL


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Upgrade") == "websocket":
            self.send_error(426)
            return
        self.reply("application/json", '{"models":[]}')

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not self.path.split("?")[0].endswith("/responses"):
            self.send_error(404)
            return
        items = body.get("input", [])
        tools = list(body.get("tools", []))
        for item in items:
            if item["type"] == "additional_tools":
                tools.extend(item["tools"])
        tools = enumerated_tools(tools)
        observed = {
            "model": body["model"], "tools": tools,
            "reasoning": body.get("reasoning"), "input": body.get("input"),
            "instructions": body.get("instructions"),
        }
        self.server.requests.append(observed)
        index = len(self.server.requests)
        identifier = f"fixture-response-{index}"
        created = {"type": "response.created", "response": {"id": identifier}}
        completed = {"type": "response.completed", "response": {"id": identifier, "usage": {
            "input_tokens": 10, "input_tokens_details": {"cached_tokens": 3},
            "output_tokens": 5, "output_tokens_details": {"reasoning_tokens": 2},
            "total_tokens": 15,
        }}}
        if not self.server.report_usage:
            completed["response"].pop("usage")
        if index == 1:
            item = {
                "type": "function_call", "call_id": "fixture-tool-1", "name": TOOL,
                "namespace": "functions",
                "arguments": json.dumps({"command": self.server.shell_check}),
            }
        else:
            item = {
                "type": "message", "role": "assistant", "phase": "final_answer",
                "id": "fixture-message", "content": [{"type": "output_text", "text": "Fixture complete."}],
            }
        finished = {"type": "response.output_item.done", "item": item}
        payload = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n"
                          for e in (created, finished, completed))
        self.reply("text/event-stream", payload)

    def reply(self, content_type, payload):
        body = payload.encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("openai-model", MODEL)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
