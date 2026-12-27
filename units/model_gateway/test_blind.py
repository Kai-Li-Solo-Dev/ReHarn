"""Blind unittest suite for reharn.units.model_gateway."""

import http.server
import json
import os
import threading
import unittest

from reharn.core.ir_core import ModelEndpoint
from reharn.units import model_gateway


class _GatewayHandler(http.server.BaseHTTPRequestHandler):
    captured_body: dict[str, object] = {}
    captured_auth: str = ""
    mode: str = "tool_call"

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        _GatewayHandler.captured_body = json.loads(raw)
        _GatewayHandler.captured_auth = self.headers.get("Authorization", "")
        if _GatewayHandler.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/evil")
            self.end_headers()
            return
        payload = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "thinking",
                        "tool_calls": [
                            {
                                "id": "call_abc123",
                                "type": "function",
                                "function": {
                                    "name": "read_repo_file",
                                    "arguments": '{"rel_path": "a.py"}',
                                },
                            }
                        ],
                    }
                }
            ]
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class TestModelGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _GatewayHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_dispatch_room_turn_wire_format_and_tool_call_preservation(self) -> None:
        _GatewayHandler.mode = "tool_call"
        old_key = os.environ.get("REHARN_BUILDER_API_KEY")
        try:
            os.environ["REHARN_BUILDER_API_KEY"] = "test-secret-token"
            endpoint = ModelEndpoint(
                role="code_builder",
                family="family_a",
                endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
                model="model-a",
                api_key_env="REHARN_BUILDER_API_KEY",
            )
            messages = [
                {"role": "user", "content": "start"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_prev",
                            "type": "function",
                            "function": {"name": "list_repo_tree", "arguments": "{}"},
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "call_prev", "content": "[]"},
            ]
            schemas = (("read_repo_file", '{"type": "object", "properties": {}}'),)
            status, text, calls = model_gateway.dispatch_room_turn(
                endpoint,
                "family_b",
                json.dumps(messages),
                schemas,
                5,
            )
            self.assertEqual(status, 200)
            self.assertEqual(text, "thinking")
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].call_id, "call_abc123")
            self.assertEqual(calls[0].fn_name, "read_repo_file")
            self.assertEqual(_GatewayHandler.captured_auth, "Bearer test-secret-token")
            sent_tools = _GatewayHandler.captured_body.get("tools", [])
            self.assertEqual(sent_tools[0]["type"], "function")
            self.assertIn("function", sent_tools[0])
            self.assertEqual(sent_tools[0]["function"]["name"], "read_repo_file")
            self.assertIn("description", sent_tools[0]["function"])
            self.assertIn("parameters", sent_tools[0]["function"])
            sent_msgs = _GatewayHandler.captured_body.get("messages", [])
            self.assertEqual(sent_msgs[1]["tool_calls"][0]["id"], "call_prev")
            self.assertEqual(sent_msgs[2]["role"], "tool")
            self.assertEqual(sent_msgs[2]["tool_call_id"], "call_prev")
        finally:
            if old_key is None:
                os.environ.pop("REHARN_BUILDER_API_KEY", None)
            else:
                os.environ["REHARN_BUILDER_API_KEY"] = old_key

    def test_dispatch_room_turn_rejects_redirect_same_family_and_bad_env(self) -> None:
        _GatewayHandler.mode = "redirect"
        ep_ok = ModelEndpoint(
            role="code_builder",
            family="family_a",
            endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
            model="model-a",
            api_key_env="REHARN_BUILDER_API_KEY",
        )
        status, _, calls = model_gateway.dispatch_room_turn(ep_ok, "family_b", "[]", (), 5)
        self.assertEqual(status, 302)
        self.assertEqual(calls, ())

        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(ep_ok, "family_a", "[]", (), 5)

        ep_bad_env = ModelEndpoint(
            role="code_builder",
            family="family_a",
            endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
            model="model-a",
            api_key_env="AWS_SECRET_ACCESS_KEY",
        )
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(ep_bad_env, "family_b", "[]", (), 5)

        ep_bad_scheme = ModelEndpoint(
            role="code_builder",
            family="family_a",
            endpoint="http://example.com/v1/chat/completions",
            model="model-a",
            api_key_env="REHARN_BUILDER_API_KEY",
        )
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(ep_bad_scheme, "family_b", "[]", (), 5)


if __name__ == "__main__":
    unittest.main()
