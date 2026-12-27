"""Blind unittest suite for reharn.units.model_gateway."""

import http.server
import json
import os
import threading
import unittest

from reharn.core import role_contract_core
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
        if _GatewayHandler.mode == "http_error":
            err_body = b"bad request schema"
            self.send_response(400)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            self.wfile.write(err_body)
            return
        fn_args: object = '{"rel_path": "a.py"}'
        if _GatewayHandler.mode == "dict_args":
            fn_args = {"rel_path": "b.py"}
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
                                    "arguments": fn_args,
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

    def _local_endpoint(
        self,
        role: str = "code_builder",
        family: str = "family_a",
        api_key_env: str = "REHARN_BUILDER_API_KEY",
    ) -> ModelEndpoint:
        return ModelEndpoint(
            role=role,
            family=family,
            endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
            model="model-a",
            api_key_env=api_key_env,
        )

    def test_dispatch_room_turn_real_role_contract_fn_schemas_non_nested(self) -> None:
        _GatewayHandler.mode = "tool_call"
        endpoint = self._local_endpoint()
        role_cases = (
            ("restructure_agent", "KP1a", None),
            ("overall_auditor", "KP1c", None),
            ("architect", "KP2a", "sample_unit"),
            ("cold_auditor", "KP2b", "sample_unit"),
            ("code_builder", "KP3", "sample_unit"),
            ("overall_auditor", "KP4", None),
        )
        for role, stage, unit_id in role_cases:
            role_spec = role_contract_core.get_role_spec(role, stage, unit_id)
            fn_schemas = role_contract_core.render_role_fn_schemas(role_spec)
            self.assertGreater(len(fn_schemas), 0)
            status, _, _ = model_gateway.dispatch_room_turn(
                endpoint,
                "family_b",
                json.dumps([{"role": "user", "content": "check schema"}]),
                fn_schemas,
                5,
            )
            self.assertEqual(status, 200)
            sent_tools = _GatewayHandler.captured_body.get("tools", [])
            self.assertIsInstance(sent_tools, list)
            self.assertEqual(len(sent_tools), len(fn_schemas))
            for tool, (expected_name, _) in zip(sent_tools, fn_schemas):
                self.assertEqual(tool["type"], "function")
                fn_obj = tool["function"]
                self.assertIsInstance(fn_obj, dict)
                self.assertEqual(fn_obj["name"], expected_name)
                self.assertIsInstance(fn_obj["description"], str)
                self.assertGreater(len(fn_obj["description"]), 0)
                params = fn_obj["parameters"]
                self.assertIsInstance(params, dict)
                self.assertEqual(params.get("type"), "object")
                self.assertNotIn("parameters", params)

    def test_dispatch_room_turn_unwraps_wrapped_and_preserves_raw_schemas(self) -> None:
        _GatewayHandler.mode = "tool_call"
        endpoint = self._local_endpoint()
        wrapped_with_desc = json.dumps(
            {
                "name": "custom_wrapped",
                "description": "Custom wrapped description",
                "parameters": {
                    "type": "object",
                    "properties": {"x": {"type": "string"}},
                    "required": ["x"],
                },
            }
        )
        wrapped_empty_desc = json.dumps(
            {
                "name": "read_repo_file",
                "description": "",
                "parameters": {
                    "type": "object",
                    "properties": {"rel_path": {"type": "string"}},
                    "required": ["rel_path"],
                },
            }
        )
        raw_known = json.dumps(
            {
                "type": "object",
                "properties": {"rel_path": {"type": "string"}},
            }
        )
        raw_unknown = json.dumps({"type": "object", "properties": {}})
        schemas = (
            ("custom_wrapped", wrapped_with_desc),
            ("read_repo_file", wrapped_empty_desc),
            ("read_repo_file", raw_known),
            ("unknown_custom_tool", raw_unknown),
        )
        status, _, _ = model_gateway.dispatch_room_turn(
            endpoint,
            "family_b",
            json.dumps([{"role": "user", "content": "mix"}]),
            schemas,
            5,
        )
        self.assertEqual(status, 200)
        sent_tools = _GatewayHandler.captured_body.get("tools", [])
        self.assertEqual(len(sent_tools), 4)
        known_desc = role_contract_core.get_fn_spec("read_repo_file").description

        self.assertEqual(sent_tools[0]["function"]["name"], "custom_wrapped")
        self.assertEqual(
            sent_tools[0]["function"]["description"],
            "Custom wrapped description",
        )
        self.assertEqual(sent_tools[0]["function"]["parameters"]["type"], "object")
        self.assertNotIn("parameters", sent_tools[0]["function"]["parameters"])
        self.assertIn("x", sent_tools[0]["function"]["parameters"]["properties"])

        self.assertEqual(sent_tools[1]["function"]["description"], known_desc)
        self.assertEqual(sent_tools[1]["function"]["parameters"]["type"], "object")
        self.assertNotIn("parameters", sent_tools[1]["function"]["parameters"])

        self.assertEqual(sent_tools[2]["function"]["description"], known_desc)
        self.assertEqual(sent_tools[2]["function"]["parameters"]["type"], "object")
        self.assertNotIn("parameters", sent_tools[2]["function"]["parameters"])

        self.assertEqual(sent_tools[3]["function"]["description"], "unknown_custom_tool")
        self.assertEqual(sent_tools[3]["function"]["parameters"]["type"], "object")
        self.assertNotIn("parameters", sent_tools[3]["function"]["parameters"])

    def test_dispatch_room_turn_wire_format_and_tool_call_preservation(self) -> None:
        _GatewayHandler.mode = "tool_call"
        old_key = os.environ.get("REHARN_BUILDER_API_KEY")
        try:
            os.environ["REHARN_BUILDER_API_KEY"] = "test-secret-token"
            endpoint = self._local_endpoint()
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
            self.assertEqual(calls[0].args_json, '{"rel_path": "a.py"}')
            self.assertEqual(_GatewayHandler.captured_auth, "Bearer test-secret-token")
            sent_tools = _GatewayHandler.captured_body.get("tools", [])
            self.assertEqual(sent_tools[0]["type"], "function")
            self.assertIn("function", sent_tools[0])
            self.assertEqual(sent_tools[0]["function"]["name"], "read_repo_file")
            self.assertIn("description", sent_tools[0]["function"])
            self.assertEqual(sent_tools[0]["function"]["parameters"]["type"], "object")
            self.assertNotIn("parameters", sent_tools[0]["function"]["parameters"])
            sent_msgs = _GatewayHandler.captured_body.get("messages", [])
            self.assertEqual(sent_msgs[1]["tool_calls"][0]["id"], "call_prev")
            self.assertEqual(sent_msgs[2]["role"], "tool")
            self.assertEqual(sent_msgs[2]["tool_call_id"], "call_prev")
        finally:
            if old_key is None:
                os.environ.pop("REHARN_BUILDER_API_KEY", None)
            else:
                os.environ["REHARN_BUILDER_API_KEY"] = old_key

    def test_dispatch_room_turn_static_allowlist_keys_dict_args_and_no_tools(self) -> None:
        _GatewayHandler.mode = "dict_args"
        old_auditor = os.environ.get("REHARN_AUDITOR_API_KEY")
        old_default = os.environ.get("REHARN_API_KEY")
        try:
            os.environ["REHARN_AUDITOR_API_KEY"] = "auditor-secret"
            ep_auditor = self._local_endpoint(
                role="cold_auditor",
                family="family_b",
                api_key_env="REHARN_AUDITOR_API_KEY",
            )
            status, _, calls = model_gateway.dispatch_room_turn(
                ep_auditor,
                "family_a",
                "[]",
                (),
                5,
            )
            self.assertEqual(status, 200)
            self.assertEqual(_GatewayHandler.captured_auth, "Bearer auditor-secret")
            self.assertNotIn("tools", _GatewayHandler.captured_body)
            self.assertEqual(json.loads(calls[0].args_json), {"rel_path": "b.py"})

            os.environ["REHARN_API_KEY"] = "shared-secret"
            ep_default = self._local_endpoint(api_key_env="REHARN_API_KEY")
            status_def, _, _ = model_gateway.dispatch_room_turn(
                ep_default,
                None,
                "[]",
                (),
                5,
            )
            self.assertEqual(status_def, 200)
            self.assertEqual(_GatewayHandler.captured_auth, "Bearer shared-secret")

            os.environ.pop("REHARN_API_KEY", None)
            status_empty, _, _ = model_gateway.dispatch_room_turn(
                ep_default,
                None,
                "[]",
                (),
                5,
            )
            self.assertEqual(status_empty, 200)
            self.assertEqual(_GatewayHandler.captured_auth, "")
        finally:
            if old_auditor is None:
                os.environ.pop("REHARN_AUDITOR_API_KEY", None)
            else:
                os.environ["REHARN_AUDITOR_API_KEY"] = old_auditor
            if old_default is None:
                os.environ.pop("REHARN_API_KEY", None)
            else:
                os.environ["REHARN_API_KEY"] = old_default

    def test_dispatch_room_turn_http_error_returns_status_and_empty_calls(self) -> None:
        _GatewayHandler.mode = "http_error"
        endpoint = self._local_endpoint()
        status, body, calls = model_gateway.dispatch_room_turn(
            endpoint,
            "family_b",
            "[]",
            (),
            5,
        )
        self.assertEqual(status, 400)
        self.assertIn("bad request schema", body)
        self.assertEqual(calls, ())

    def test_dispatch_room_turn_rejects_redirect_same_family_and_bad_env(self) -> None:
        _GatewayHandler.mode = "redirect"
        ep_ok = self._local_endpoint()
        status, _, calls = model_gateway.dispatch_room_turn(ep_ok, "family_b", "[]", (), 5)
        self.assertEqual(status, 302)
        self.assertEqual(calls, ())

        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(ep_ok, "family_a", "[]", (), 5)

        for bad_env in ("AWS_SECRET_ACCESS_KEY", "", "PATH"):
            ep_bad_env = self._local_endpoint(api_key_env=bad_env)
            with self.assertRaises(ValueError):
                model_gateway.dispatch_room_turn(ep_bad_env, "family_b", "[]", (), 5)

        bad_urls = (
            "http://example.com/v1/chat/completions",
            "file:///etc/passwd",
            "ftp://127.0.0.1/v1/chat/completions",
            "https:///v1/chat/completions",
        )
        for bad_url in bad_urls:
            ep_bad_url = ModelEndpoint(
                role="code_builder",
                family="family_a",
                endpoint=bad_url,
                model="model-a",
                api_key_env="REHARN_BUILDER_API_KEY",
            )
            with self.assertRaises(ValueError):
                model_gateway.dispatch_room_turn(ep_bad_url, "family_b", "[]", (), 5)

        _GatewayHandler.mode = "tool_call"
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(
                ep_ok,
                "family_b",
                "[]",
                (("read_repo_file", "{invalid-json"),),
                5,
            )


if __name__ == "__main__":
    unittest.main()
