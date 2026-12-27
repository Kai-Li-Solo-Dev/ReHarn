"""Blind unittest suite for reharn.units.model_gateway."""

import http.server
import json
import os
import tempfile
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

    def setUp(self) -> None:
        self._tmp_ctx = tempfile.TemporaryDirectory()
        self._tmp_root = self._tmp_ctx.name
        self._old_xdg = os.environ.get("XDG_STATE_HOME")
        self._old_home = os.environ.get("HOME")
        self._old_builder = os.environ.get("REHARN_BUILDER_API_KEY")
        self._old_auditor = os.environ.get("REHARN_AUDITOR_API_KEY")
        self._old_default = os.environ.get("REHARN_API_KEY")
        os.environ["XDG_STATE_HOME"] = os.path.join(self._tmp_root, "xdg_state")
        os.environ["HOME"] = os.path.join(self._tmp_root, "home")
        os.environ.pop("REHARN_BUILDER_API_KEY", None)
        os.environ.pop("REHARN_AUDITOR_API_KEY", None)
        os.environ.pop("REHARN_API_KEY", None)

    def tearDown(self) -> None:
        if self._old_xdg is None:
            os.environ.pop("XDG_STATE_HOME", None)
        else:
            os.environ["XDG_STATE_HOME"] = self._old_xdg
        if self._old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._old_home
        if self._old_builder is None:
            os.environ.pop("REHARN_BUILDER_API_KEY", None)
        else:
            os.environ["REHARN_BUILDER_API_KEY"] = self._old_builder
        if self._old_auditor is None:
            os.environ.pop("REHARN_AUDITOR_API_KEY", None)
        else:
            os.environ["REHARN_AUDITOR_API_KEY"] = self._old_auditor
        if self._old_default is None:
            os.environ.pop("REHARN_API_KEY", None)
        else:
            os.environ["REHARN_API_KEY"] = self._old_default
        self._tmp_ctx.cleanup()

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

    def _create_key_file(
        self,
        base_state_dir: str,
        key_name: str,
        value: str,
        dir_mode: int = 0o700,
        file_mode: int = 0o600,
    ) -> tuple[str, str]:
        keys_dir = os.path.join(base_state_dir, "reharn", "keys")
        os.makedirs(keys_dir, exist_ok=True)
        key_path = os.path.join(keys_dir, key_name)
        with open(key_path, "w", encoding="utf-8") as handle:
            handle.write(value)
        os.chmod(key_path, file_mode)
        os.chmod(keys_dir, dir_mode)
        return (keys_dir, key_path)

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

    def test_dispatch_room_turn_static_allowlist_keys_dict_args_and_no_tools(self) -> None:
        _GatewayHandler.mode = "dict_args"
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

    def test_host_key_file_preferred_over_env_and_not_cached(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        _, key_path = self._create_key_file(
            xdg_dir,
            "REHARN_BUILDER_API_KEY",
            "  file-builder-secret \n",
            dir_mode=0o700,
            file_mode=0o600,
        )
        os.environ["REHARN_BUILDER_API_KEY"] = "env-builder-secret"
        endpoint = self._local_endpoint(api_key_env="REHARN_BUILDER_API_KEY")
        status, _, _ = model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)
        self.assertEqual(status, 200)
        self.assertEqual(_GatewayHandler.captured_auth, "Bearer file-builder-secret")

        with open(key_path, "w", encoding="utf-8") as handle:
            handle.write("rotated-file-secret\n")
        os.chmod(key_path, 0o400)
        status_rotated, _, _ = model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)
        self.assertEqual(status_rotated, 200)
        self.assertEqual(_GatewayHandler.captured_auth, "Bearer rotated-file-secret")

    def test_host_key_file_uses_home_when_xdg_state_home_unset(self) -> None:
        _GatewayHandler.mode = "tool_call"
        os.environ.pop("XDG_STATE_HOME", None)
        home_state = os.path.join(os.environ["HOME"], ".local", "state")
        self._create_key_file(
            home_state,
            "REHARN_API_KEY",
            "home-custody-secret\n",
            dir_mode=0o700,
            file_mode=0o600,
        )
        os.environ["REHARN_API_KEY"] = "env-fallback-secret"
        endpoint = self._local_endpoint(api_key_env="REHARN_API_KEY")
        status, _, _ = model_gateway.dispatch_room_turn(endpoint, None, "[]", (), 5)
        self.assertEqual(status, 200)
        self.assertEqual(_GatewayHandler.captured_auth, "Bearer home-custody-secret")

    def test_host_key_store_rejects_open_dir_or_file_permissions(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        os.environ["REHARN_BUILDER_API_KEY"] = "env-should-not-be-used"
        endpoint = self._local_endpoint(api_key_env="REHARN_BUILDER_API_KEY")

        keys_dir, key_path = self._create_key_file(
            xdg_dir,
            "REHARN_BUILDER_API_KEY",
            "secret-val",
            dir_mode=0o750,
            file_mode=0o600,
        )
        for bad_dir_mode in (0o750, 0o755, 0o705, 0o770):
            os.chmod(keys_dir, bad_dir_mode)
            with self.assertRaises(ValueError):
                model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)

        os.chmod(keys_dir, 0o700)
        for bad_file_mode in (0o640, 0o644, 0o604, 0o660, 0o700):
            os.chmod(key_path, bad_file_mode)
            with self.assertRaises(ValueError):
                model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)

    def test_host_key_store_fails_closed_on_oserror_inaccessible_or_non_dir(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        os.environ["REHARN_BUILDER_API_KEY"] = "env-should-not-be-used"
        endpoint = self._local_endpoint(api_key_env="REHARN_BUILDER_API_KEY")

        keys_dir, _ = self._create_key_file(
            xdg_dir,
            "REHARN_BUILDER_API_KEY",
            "locked-secret",
            dir_mode=0o700,
            file_mode=0o600,
        )
        try:
            os.chmod(keys_dir, 0o600)
            with self.assertRaises(ValueError):
                model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)
        finally:
            os.chmod(keys_dir, 0o700)

        non_dir_xdg = os.path.join(self._tmp_root, "non_dir_xdg")
        reharn_dir = os.path.join(non_dir_xdg, "reharn")
        os.makedirs(reharn_dir, exist_ok=True)
        keys_as_file = os.path.join(reharn_dir, "keys")
        with open(keys_as_file, "w", encoding="utf-8") as handle:
            handle.write("not a directory")
        os.chmod(keys_as_file, 0o600)
        os.environ["XDG_STATE_HOME"] = non_dir_xdg
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)

    def test_host_key_store_rejects_multiline_and_control_chars_without_leak(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        endpoint = self._local_endpoint(api_key_env="REHARN_BUILDER_API_KEY")
        bad_values = (
            "secret-line-one\nsecret-line-two",
            "secret-header\r\nX-Injected: evil",
            "secret-with-\x00-nul",
        )
        for bad_val in bad_values:
            self._create_key_file(
                xdg_dir,
                "REHARN_BUILDER_API_KEY",
                bad_val,
                dir_mode=0o700,
                file_mode=0o600,
            )
            with self.assertRaises(ValueError) as ctx:
                model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)
            err_msg = str(ctx.exception)
            self.assertNotIn("secret-", err_msg)
            self.assertNotIn("X-Injected", err_msg)

    def test_host_key_store_ignores_relative_xdg_and_unset_home_cwd(self) -> None:
        _GatewayHandler.mode = "tool_call"
        cwd_sandbox = os.path.join(self._tmp_root, "untrusted_cwd")
        os.makedirs(cwd_sandbox, exist_ok=True)
        self._create_key_file(
            os.path.join(cwd_sandbox, "rel_xdg"),
            "REHARN_BUILDER_API_KEY",
            "untrusted-rel-xdg-secret",
            dir_mode=0o700,
            file_mode=0o600,
        )
        self._create_key_file(
            os.path.join(cwd_sandbox, ".local", "state"),
            "REHARN_BUILDER_API_KEY",
            "untrusted-cwd-home-secret",
            dir_mode=0o700,
            file_mode=0o600,
        )
        endpoint = self._local_endpoint(api_key_env="REHARN_BUILDER_API_KEY")
        orig_cwd = os.getcwd()
        try:
            os.chdir(cwd_sandbox)
            os.environ["XDG_STATE_HOME"] = "rel_xdg"
            os.environ.pop("HOME", None)
            os.environ["REHARN_BUILDER_API_KEY"] = "safe-static-env-key"
            status_rel, _, _ = model_gateway.dispatch_room_turn(
                endpoint,
                "family_b",
                "[]",
                (),
                5,
            )
            self.assertEqual(status_rel, 200)
            self.assertEqual(_GatewayHandler.captured_auth, "Bearer safe-static-env-key")

            os.environ.pop("XDG_STATE_HOME", None)
            os.environ.pop("HOME", None)
            os.environ.pop("REHARN_BUILDER_API_KEY", None)
            status_none, _, _ = model_gateway.dispatch_room_turn(
                endpoint,
                "family_b",
                "[]",
                (),
                5,
            )
            self.assertEqual(status_none, 200)
            self.assertEqual(_GatewayHandler.captured_auth, "")

            abs_home = os.path.join(self._tmp_root, "abs_home")
            self._create_key_file(
                os.path.join(abs_home, ".local", "state"),
                "REHARN_BUILDER_API_KEY",
                "trusted-abs-home-secret",
                dir_mode=0o700,
                file_mode=0o600,
            )
            os.environ["XDG_STATE_HOME"] = "rel_xdg"
            os.environ["HOME"] = abs_home
            status_abs_home, _, _ = model_gateway.dispatch_room_turn(
                endpoint,
                "family_b",
                "[]",
                (),
                5,
            )
            self.assertEqual(status_abs_home, 200)
            self.assertEqual(_GatewayHandler.captured_auth, "Bearer trusted-abs-home-secret")
        finally:
            os.chdir(orig_cwd)

    def test_host_key_store_rejects_regular_and_dangling_symlinks(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        os.environ["REHARN_BUILDER_API_KEY"] = "env-should-not-be-used"
        endpoint = self._local_endpoint(api_key_env="REHARN_BUILDER_API_KEY")

        keys_dir = os.path.join(xdg_dir, "reharn", "keys")
        os.makedirs(keys_dir, exist_ok=True)
        os.chmod(keys_dir, 0o700)

        real_secret = os.path.join(self._tmp_root, "outside_secret.txt")
        with open(real_secret, "w", encoding="utf-8") as handle:
            handle.write("symlinked-secret")
        os.chmod(real_secret, 0o600)

        key_path = os.path.join(keys_dir, "REHARN_BUILDER_API_KEY")
        os.symlink(real_secret, key_path)
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)

        os.unlink(key_path)
        os.symlink(os.path.join(self._tmp_root, "does_not_exist"), key_path)
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)

        os.unlink(key_path)
        os.rmdir(keys_dir)
        real_dir = os.path.join(self._tmp_root, "real_keys_dir")
        os.makedirs(real_dir, exist_ok=True)
        os.chmod(real_dir, 0o700)
        real_key_inside = os.path.join(real_dir, "REHARN_BUILDER_API_KEY")
        with open(real_key_inside, "w", encoding="utf-8") as handle:
            handle.write("dir-symlink-secret")
        os.chmod(real_key_inside, 0o600)
        os.symlink(real_dir, keys_dir)
        with self.assertRaises(ValueError):
            model_gateway.dispatch_room_turn(endpoint, "family_b", "[]", (), 5)

    def test_host_key_store_rejects_unknown_env_before_path_check(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        self._create_key_file(
            xdg_dir,
            "CUSTOM_UNALLOWED_KEY",
            "should-never-be-read",
            dir_mode=0o700,
            file_mode=0o600,
        )
        for bad_env in ("CUSTOM_UNALLOWED_KEY", "../outside_secret", "REHARN_OTHER_KEY"):
            ep_bad = self._local_endpoint(api_key_env=bad_env)
            with self.assertRaises(ValueError):
                model_gateway.dispatch_room_turn(ep_bad, "family_b", "[]", (), 5)

    def test_host_key_store_falls_back_to_static_env_when_no_key_file(self) -> None:
        _GatewayHandler.mode = "tool_call"
        xdg_dir = os.environ["XDG_STATE_HOME"]
        keys_dir = os.path.join(xdg_dir, "reharn", "keys")
        os.makedirs(keys_dir, exist_ok=True)
        os.chmod(keys_dir, 0o700)

        os.environ["REHARN_AUDITOR_API_KEY"] = "static-env-auditor-key"
        ep_auditor = self._local_endpoint(
            role="cold_auditor",
            family="family_b",
            api_key_env="REHARN_AUDITOR_API_KEY",
        )
        status, _, _ = model_gateway.dispatch_room_turn(ep_auditor, "family_a", "[]", (), 5)
        self.assertEqual(status, 200)
        self.assertEqual(_GatewayHandler.captured_auth, "Bearer static-env-auditor-key")

        os.environ.pop("REHARN_AUDITOR_API_KEY", None)
        status_empty, _, _ = model_gateway.dispatch_room_turn(ep_auditor, "family_a", "[]", (), 5)
        self.assertEqual(status_empty, 200)
        self.assertEqual(_GatewayHandler.captured_auth, "")


if __name__ == "__main__":
    unittest.main()
