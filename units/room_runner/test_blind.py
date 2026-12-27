"""Blind unittest suite for reharn.units.room_runner."""

import http.server
import json
import os
import tempfile
import threading
import unittest

from reharn.core.ir_core import ModelEndpoint, RoomManifest
from reharn.units import room_runner


class _RoomHandler(http.server.BaseHTTPRequestHandler):
    step: int = 0
    captured_messages: list[dict[str, object]] = []

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        req_body = json.loads(raw)
        _RoomHandler.captured_messages = req_body.get("messages", [])
        if _RoomHandler.step == 0:
            _RoomHandler.step = 1
            msg = {
                "role": "assistant",
                "content": "reading",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "list_repo_tree", "arguments": '{"rel_dir": ""}'},
                    }
                ],
            }
        else:
            msg = {"role": "assistant", "content": "done", "tool_calls": []}
        body = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class TestRoomRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _RoomHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_run_room_probe_and_publish_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = RoomManifest(
                stage="KP3",
                role="code_builder",
                unit_id="u1",
                work_dir=tmp,
                network_mode="online",
                network_allowlist=(),
                driver_name="clean_dir",
                allowed_env=(),
                mounts=(),
                allowed_system_fns=("submit_unit_source", "run_unit_probe"),
                max_steps=4,
                max_read_bytes=4096,
                child_trace_fd=None,
            )
            rc, out, _, _ = room_runner.run_room_probe(
                manifest,
                ("python3", "-c", "print('ok')"),
                b"",
                5,
            )
            self.assertEqual(rc, 0)
            self.assertIn(b"ok", out)
            pub = room_runner.run_room_publish(
                manifest,
                (("python3", "-c", "print('pub')"),),
                5,
            )
            self.assertTrue(pub.passed)
            bad_manifest = RoomManifest(
                stage="KP3",
                role="code_builder",
                unit_id="u1",
                work_dir=tmp,
                network_mode="offline",
                network_allowlist=(),
                driver_name="clean_dir",
                allowed_env=(),
                mounts=(),
                allowed_system_fns=("submit_unit_source",),
                max_steps=4,
                max_read_bytes=4096,
                child_trace_fd=None,
            )
            pub_bad = room_runner.run_room_publish(
                bad_manifest,
                (("python3", "-c", "print('nope')"),),
                5,
            )
            self.assertFalse(pub_bad.passed)

    def test_run_clean_room_session_filters_denied_and_preserves_tool_ids(self) -> None:
        _RoomHandler.step = 0
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "ok.py"), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            manifest = RoomManifest(
                stage="KP1a",
                role="restructure_agent",
                unit_id=None,
                work_dir=tmp,
                network_mode="offline",
                network_allowlist=(),
                driver_name="clean_dir",
                allowed_env=(),
                mounts=(),
                allowed_system_fns=("list_repo_tree", "read_repo_file", "submit_reconstruction_map"),
                max_steps=3,
                max_read_bytes=4096,
                child_trace_fd=None,
            )
            endpoint = ModelEndpoint(
                role="restructure_agent",
                family="family_a",
                endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
                model="model-a",
                api_key_env="REHARN_BUILDER_API_KEY",
            )
            env, results, trace, last_text = room_runner.run_clean_room_session(
                manifest,
                endpoint,
                "family_b",
                (("public_inventory.json", "{}"), ("test_blind.py", "SECRET")),
                tmp,
                None,
                None,
                None,
                None,
                5,
            )
            self.assertIsNotNone(env)
            self.assertIsNone(trace)
            self.assertEqual(last_text, "done")
            self.assertTrue(len(results) >= 1)
            roles = [m.get("role") for m in _RoomHandler.captured_messages]
            self.assertIn("tool", roles)
            tool_msgs = [m for m in _RoomHandler.captured_messages if m.get("role") == "tool"]
            self.assertEqual(tool_msgs[0].get("tool_call_id"), "call_1")
            serialized = json.dumps(_RoomHandler.captured_messages)
            self.assertNotIn("SECRET", serialized)

    def test_run_clean_room_session_rejects_bad_admission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = RoomManifest(
                stage="KP3",
                role="code_builder",
                unit_id="u1",
                work_dir=tmp,
                network_mode="offline",
                network_allowlist=(),
                driver_name="clean_dir",
                allowed_env=("REHARN_BUILDER_API_KEY",),
                mounts=(),
                allowed_system_fns=("bash",),
                max_steps=2,
                max_read_bytes=4096,
                child_trace_fd=None,
            )
            endpoint = ModelEndpoint(
                role="code_builder",
                family="family_a",
                endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
                model="model-a",
                api_key_env="REHARN_BUILDER_API_KEY",
            )
            env, results, _, _ = room_runner.run_clean_room_session(
                manifest,
                endpoint,
                "family_b",
                (),
                tmp,
                None,
                None,
                None,
                None,
                5,
            )
            self.assertTrue(len(env.findings) > 0)
            self.assertEqual(results, ())


if __name__ == "__main__":
    unittest.main()
