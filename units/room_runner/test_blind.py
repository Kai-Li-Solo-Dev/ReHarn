"""Blind unittest suite for reharn.units.room_runner."""

from dataclasses import replace
import http.server
import json
import os
import tempfile
import threading
import unittest

from reharn.adapters import registry as adapter_registry
from reharn.core import role_contract_core
from reharn.core.ir_core import (
    BlindTestSuite,
    ModelEndpoint,
    ProbeContext,
    ProbeTrace,
    RoomManifest,
    SpotTable,
    SupplyMount,
    SystemFnCall,
    SystemFnResult,
    TargetPolicy,
    TestDiscoveryPlan,
    UnitContract,
)
from reharn.core.ports_core import TestSupply, ToolchainSupply
from reharn.units import room_runner


def _make_submit_source_args(unit_file: str, source: str) -> str:
    spec = role_contract_core.get_fn_spec("submit_unit_source")
    raw = json.loads(spec.params_schema_json)
    params = raw.get("parameters", raw)
    props = params.get("properties", {})
    payload: dict[str, str] = {}
    if isinstance(props, dict):
        for name in props:
            lower = str(name).lower()
            if "file" in lower or "path" in lower:
                payload[str(name)] = unit_file
            elif "source" in lower or "code" in lower or "content" in lower:
                payload[str(name)] = source
            elif "unit" in lower:
                payload[str(name)] = "u1"
    if not payload:
        payload["source"] = source
    return json.dumps(payload)


def _make_run_probe_args() -> str:
    spec = role_contract_core.get_fn_spec("run_unit_probe")
    raw = json.loads(spec.params_schema_json)
    params = raw.get("parameters", raw)
    props = params.get("properties", {})
    required = params.get("required", [])
    payload: dict[str, object] = {}
    if isinstance(required, list) and isinstance(props, dict):
        for name in required:
            prop = props.get(name, {})
            ptype = "string"
            if isinstance(prop, dict):
                ptype = str(prop.get("type", "string"))
            if ptype == "integer":
                payload[str(name)] = 5
            elif ptype == "boolean":
                payload[str(name)] = True
            else:
                payload[str(name)] = "u1"
    return json.dumps(payload)


def _make_unit_contract(unit_file: str) -> UnitContract:
    return UnitContract(
        unit_id="u1",
        order=1,
        file=unit_file,
        zone="unit",
        cut_scope="reconstruct",
        depends_on=(),
        allowed_env=(),
        allowed_meta_imports=(),
        responsibility="Add two integers.",
        invariants=("Returns exact integer sum",),
        max_cc=6,
        max_nesting=3,
        max_lines=25,
        public_signatures=("def add(a: int, b: int) -> int:",),
    )


def _make_target_policy() -> TargetPolicy:
    return TargetPolicy(
        lang="python",
        stdlib_only=True,
        forbid_inline_branch=True,
        default_max_cc=6,
        default_max_nesting=3,
        default_max_lines=25,
        allowed_third_party=(),
        require_load_purity=True,
    )


def _make_builder_manifest(
    work_dir: str,
    driver_name: str = "clean_dir",
    network_mode: str = "online",
    child_trace_fd: int | None = None,
) -> RoomManifest:
    return RoomManifest(
        stage="KP3",
        role="code_builder",
        unit_id="u1",
        work_dir=work_dir,
        network_mode=network_mode,
        network_allowlist=(),
        driver_name=driver_name,
        allowed_env=(),
        mounts=(),
        allowed_system_fns=("submit_unit_source", "run_unit_probe"),
        max_steps=6,
        max_read_bytes=4096,
        child_trace_fd=child_trace_fd,
    )


class _ScriptedRoomHandler(http.server.BaseHTTPRequestHandler):
    responses: list[tuple[int, dict[str, object]]] = []
    step: int = 0
    captured_messages: list[dict[str, object]] = []

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        req_body = json.loads(raw)
        _ScriptedRoomHandler.captured_messages = req_body.get("messages", [])
        idx = _ScriptedRoomHandler.step
        _ScriptedRoomHandler.step = idx + 1
        if idx < len(_ScriptedRoomHandler.responses):
            status, msg = _ScriptedRoomHandler.responses[idx]
        else:
            status = 200
            msg = {"role": "assistant", "content": "done", "tool_calls": []}
        body = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def _set_script(turns: list[tuple[int, dict[str, object]]]) -> None:
    _ScriptedRoomHandler.responses = list(turns)
    _ScriptedRoomHandler.step = 0
    _ScriptedRoomHandler.captured_messages = []


def _tool_turn(content: str, call_id: str, fn_name: str, args_json: str) -> tuple[int, dict[str, object]]:
    return (
        200,
        {
            "role": "assistant",
            "content": content,
            "tool_calls": [
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": fn_name, "arguments": args_json},
                }
            ],
        },
    )


def _final_turn(content: str) -> tuple[int, dict[str, object]]:
    return (200, {"role": "assistant", "content": content, "tool_calls": []})


class TestRoomRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _ScriptedRoomHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _endpoint(self, role: str) -> ModelEndpoint:
        return ModelEndpoint(
            role=role,
            family="family_a",
            endpoint=f"http://127.0.0.1:{self.port}/v1/chat/completions",
            model="model-a",
            api_key_env="REHARN_BUILDER_API_KEY",
        )

    def test_run_room_probe_and_publish_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _make_builder_manifest(tmp, "clean_dir", "online", None)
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
            bad_manifest = _make_builder_manifest(tmp, "clean_dir", "offline", None)
            pub_bad = room_runner.run_room_publish(
                bad_manifest,
                (("python3", "-c", "print('nope')"),),
                5,
            )
            self.assertFalse(pub_bad.passed)

    def test_run_clean_room_session_filters_denied_and_preserves_tool_ids(self) -> None:
        _set_script(
            [
                _tool_turn("reading", "call_1", "list_repo_tree", '{"rel_dir": ""}'),
                _final_turn("done"),
            ]
        )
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
            env, results, trace, last_text = room_runner.run_clean_room_session(
                manifest,
                self._endpoint("restructure_agent"),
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
            roles = [m.get("role") for m in _ScriptedRoomHandler.captured_messages]
            self.assertIn("tool", roles)
            tool_msgs = [m for m in _ScriptedRoomHandler.captured_messages if m.get("role") == "tool"]
            self.assertEqual(tool_msgs[0].get("tool_call_id"), "call_1")
            serialized = json.dumps(_ScriptedRoomHandler.captured_messages)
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
            env, results, trace, final_text = room_runner.run_clean_room_session(
                manifest,
                self._endpoint("code_builder"),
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
            self.assertIsNone(trace)
            self.assertEqual(final_text, "")

    def test_code_builder_wires_test_supply_and_toolchain_supply_and_hides_raw_summary(self) -> None:
        unit_file = "pkg/calc.py"
        candidate_source = "def add(a: int, b: int) -> int:\n    return a + b\n"
        test_source = (
            "import unittest\n"
            "from pkg.calc import add\n\n"
            'BLIND_SECRET = "TOP_SECRET_BLIND_MARKER"\n\n'
            "class TestCalcSecret(unittest.TestCase):\n"
            "    def test_calc_secret_case(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n"
        )
        _set_script(
            [
                _tool_turn("submitting", "c_sub", "submit_unit_source", _make_submit_source_args(unit_file, candidate_source)),
                _tool_turn("probing", "c_prb", "run_unit_probe", _make_run_probe_args()),
                _final_turn("builder finished"),
            ]
        )
        base_adapter = adapter_registry.get_language_adapter("python")
        base_test_supply = adapter_registry.get_test_supply("python")
        base_toolchain_supply = adapter_registry.get_toolchain_supply("python")

        recorded_parse_calls: list[tuple[tuple[tuple[str, str], ...], tuple[tuple[str, tuple[str, ...]], ...], TargetPolicy]] = []
        recorded_test_supply_langs: list[str] = []
        recorded_toolchain_langs: list[str] = []
        recorded_stage_calls: list[tuple[str, str, str]] = []
        recorded_probe_plans: list[TestDiscoveryPlan] = []
        recorded_spot_tables: list[SpotTable] = []
        recorded_parse_fd_calls: list[int] = []
        recorded_supply_mount_calls: list[tuple[str, str | None, str | None]] = []

        def _rec_parse_and_map(
            code_files: tuple[tuple[str, str], ...],
            meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...],
            policy: TargetPolicy,
        ) -> tuple[SpotTable, tuple[object, ...], tuple[object, ...], tuple[object, ...]]:
            recorded_parse_calls.append((code_files, meta_whitelists, policy))
            return base_adapter.parse_and_map(code_files, meta_whitelists, policy)

        def _rec_stage_blind_test_path(work_dir: str, unit_id: str, test_file: str) -> str:
            recorded_stage_calls.append((work_dir, unit_id, test_file))
            return base_test_supply.stage_blind_test_path(work_dir, unit_id, test_file)

        def _rec_build_zone_probe_invocation(
            repo_root: str,
            test_plan: TestDiscoveryPlan,
            spot_table: SpotTable,
            cut_modules: tuple[str, ...],
            probe_nonce: str,
            target_venv: str | None,
        ) -> tuple[tuple[str, ...], bytes]:
            recorded_probe_plans.append(test_plan)
            recorded_spot_tables.append(spot_table)
            return base_test_supply.build_zone_probe_invocation(
                repo_root, test_plan, spot_table, cut_modules, probe_nonce, target_venv
            )

        def _rec_parse_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace:
            recorded_parse_fd_calls.append(exit_code)
            return base_test_supply.parse_fd_trace(fd_bytes, expected_nonce, exit_code)

        def _rec_resolve_supply_mounts(
            legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None
        ) -> tuple[SupplyMount, ...]:
            recorded_supply_mount_calls.append((legacy_root, target_venv, wheelhouse_dir))
            return base_toolchain_supply.resolve_supply_mounts(legacy_root, target_venv, wheelhouse_dir)

        recording_adapter = replace(base_adapter, parse_and_map=_rec_parse_and_map)
        recording_test_supply = replace(
            base_test_supply,
            stage_blind_test_path=_rec_stage_blind_test_path,
            build_zone_probe_invocation=_rec_build_zone_probe_invocation,
            parse_fd_trace=_rec_parse_fd_trace,
        )
        recording_toolchain_supply = replace(
            base_toolchain_supply,
            resolve_supply_mounts=_rec_resolve_supply_mounts,
        )

        orig_get_test_supply = adapter_registry.get_test_supply
        orig_get_toolchain_supply = adapter_registry.get_toolchain_supply

        def _fake_get_test_supply(lang: str) -> TestSupply:
            recorded_test_supply_langs.append(lang)
            return recording_test_supply

        def _fake_get_toolchain_supply(lang: str) -> ToolchainSupply:
            recorded_toolchain_langs.append(lang)
            return recording_toolchain_supply

        adapter_registry.get_test_supply = _fake_get_test_supply
        adapter_registry.get_toolchain_supply = _fake_get_toolchain_supply
        try:
            with tempfile.TemporaryDirectory() as tmp:
                legacy_dir = os.path.join(tmp, "legacy")
                overlay_dir = os.path.join(tmp, "overlay")
                work_dir = os.path.join(tmp, "work")
                os.makedirs(legacy_dir, exist_ok=True)
                os.makedirs(overlay_dir, exist_ok=True)
                os.makedirs(work_dir, exist_ok=True)
                policy = _make_target_policy()
                blind_suite = BlindTestSuite(
                    unit_id="u1",
                    slice_fp="slice_fp_1",
                    test_file="nested/tests/test_blind.py",
                    test_source=test_source,
                    test_fp="test_fp_1",
                )
                probe_ctx = ProbeContext(
                    unit_id="u1",
                    unit_file=unit_file,
                    unit_module="pkg.calc",
                    overlay_root=overlay_dir,
                    blind_suite=blind_suite,
                    ro_mounts=(),
                    allowed_env=(),
                    target_venv=None,
                    timeout_sec=15,
                )
                env, results, trace, raw_summary = room_runner.run_clean_room_session(
                    _make_builder_manifest(work_dir, "clean_dir", "online", None),
                    self._endpoint("code_builder"),
                    "family_b",
                    (("builder_projection.json", "{}"), ("test_blind.py", "TOP_SECRET_ARTIFACT")),
                    legacy_dir,
                    recording_adapter,
                    _make_unit_contract(unit_file),
                    policy,
                    probe_ctx,
                    15,
                )
                self.assertEqual(env.findings, ())
                staged_unit = os.path.join(overlay_dir, unit_file)
                staged_test = base_test_supply.stage_blind_test_path(work_dir, "u1", blind_suite.test_file)
                self.assertTrue(os.path.isfile(staged_unit))
                self.assertTrue(os.path.isfile(staged_test))
                with open(staged_unit, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), candidate_source)
                with open(staged_test, "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), test_source)
                self.assertEqual(recorded_test_supply_langs, ["python"])
                self.assertEqual(recorded_toolchain_langs, ["python"])
                self.assertEqual(recorded_stage_calls, [(work_dir, "u1", blind_suite.test_file)])
                self.assertEqual(len(recorded_probe_plans), 1)
                self.assertEqual(recorded_probe_plans[0].test_paths, (staged_test,))
                self.assertEqual(len(recorded_parse_fd_calls), 1)
                self.assertEqual(len(recorded_supply_mount_calls), 1)
                self.assertEqual(len(recorded_spot_tables), 1)
                self.assertTrue(len(recorded_spot_tables[0].spots) > 0)
                self.assertTrue(any(s[1] == unit_file for s in recorded_spot_tables[0].spots))
                self.assertTrue(
                    any(call[0] == ((unit_file, candidate_source),) and call[1] == () for call in recorded_parse_calls)
                )
                self.assertIsNotNone(trace)
                assert trace is not None
                self.assertEqual(trace.exit_code, 0)
                self.assertGreaterEqual(trace.cases_passed, 1)
                self.assertEqual(trace.cases_failed, 0)
                self.assertNotEqual(raw_summary, "builder finished")
                self.assertTrue(len(raw_summary) > 0)
                probe_results = [r for r in results if r.fn_name == "run_unit_probe"]
                self.assertEqual(len(probe_results), 1)
                self.assertTrue(probe_results[0].ok)
                probe_payload = json.loads(probe_results[0].payload_json)
                expected_keys = {
                    "exit_code",
                    "cases_passed",
                    "cases_failed",
                    "failure_categories",
                    "fault_origin",
                    "dark_spots",
                    "mock_cut",
                }
                self.assertEqual(set(probe_payload.keys()), expected_keys)
                serialized_msgs = json.dumps(_ScriptedRoomHandler.captured_messages)
                self.assertNotIn("TOP_SECRET_ARTIFACT", serialized_msgs)
                self.assertNotIn("TOP_SECRET_BLIND_MARKER", serialized_msgs)
                self.assertNotIn("test_calc_secret_case", serialized_msgs)
                self.assertNotIn("TOP_SECRET_BLIND_MARKER", probe_results[0].payload_json)
        finally:
            adapter_registry.get_test_supply = orig_get_test_supply
            adapter_registry.get_toolchain_supply = orig_get_toolchain_supply

    def test_code_builder_failing_probe_returns_raw_summary_without_leaking_to_builder(self) -> None:
        unit_file = "pkg/calc.py"
        buggy_source = "def add(a: int, b: int) -> int:\n    return a - b\n"
        test_source = (
            "import unittest\n"
            "from pkg.calc import add\n\n"
            'BLIND_SECRET = "TOP_SECRET_BLIND_MARKER"\n\n'
            "class TestCalcFail(unittest.TestCase):\n"
            "    def test_add_fails(self) -> None:\n"
            '        self.assertEqual(add(2, 3), 5, "RAW_FAILURE_DETAIL_MARKER_42")\n'
        )
        _set_script(
            [
                _tool_turn("submitting", "c_sub", "submit_unit_source", _make_submit_source_args(unit_file, buggy_source)),
                _tool_turn("probing", "c_prb", "run_unit_probe", _make_run_probe_args()),
                _final_turn("builder finished"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir = os.path.join(tmp, "legacy")
            overlay_dir = os.path.join(tmp, "overlay")
            work_dir = os.path.join(tmp, "work")
            os.makedirs(legacy_dir, exist_ok=True)
            os.makedirs(overlay_dir, exist_ok=True)
            os.makedirs(work_dir, exist_ok=True)
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source=test_source,
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file=unit_file,
                unit_module="pkg.calc",
                overlay_root=overlay_dir,
                blind_suite=blind_suite,
                ro_mounts=(),
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            _, results, trace, raw_summary = room_runner.run_clean_room_session(
                _make_builder_manifest(work_dir, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
                "family_b",
                (("builder_projection.json", "{}"),),
                legacy_dir,
                adapter_registry.get_language_adapter("python"),
                _make_unit_contract(unit_file),
                _make_target_policy(),
                probe_ctx,
                15,
            )
            self.assertIsNotNone(trace)
            assert trace is not None
            self.assertGreaterEqual(trace.cases_failed, 1)
            self.assertIn("RAW_FAILURE_DETAIL_MARKER_42", raw_summary)
            self.assertNotEqual(raw_summary, "builder finished")
            probe_results = [r for r in results if r.fn_name == "run_unit_probe"]
            self.assertEqual(len(probe_results), 1)
            self.assertFalse(probe_results[0].ok)
            self.assertNotIn("RAW_FAILURE_DETAIL_MARKER_42", probe_results[0].payload_json)
            self.assertNotIn("TOP_SECRET_BLIND_MARKER", probe_results[0].payload_json)
            self.assertNotIn("AssertionError", probe_results[0].payload_json)
            serialized_msgs = json.dumps(_ScriptedRoomHandler.captured_messages)
            self.assertNotIn("RAW_FAILURE_DETAIL_MARKER_42", serialized_msgs)
            self.assertNotIn("TOP_SECRET_BLIND_MARKER", serialized_msgs)

    def test_rejected_submit_unit_source_does_not_stage_file_and_returns_last_text(self) -> None:
        unit_file = "pkg/calc.py"
        bad_source = "def wrong(x: int) -> int:\n    return x if x > 0 else 0\n"
        _set_script(
            [
                _tool_turn("submitting bad", "c_bad", "submit_unit_source", _make_submit_source_args(unit_file, bad_source)),
                _final_turn("rejected_stop"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            overlay_dir = os.path.join(tmp, "overlay")
            work_dir = os.path.join(tmp, "work")
            os.makedirs(overlay_dir, exist_ok=True)
            os.makedirs(work_dir, exist_ok=True)
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source="import unittest\n",
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file=unit_file,
                unit_module="pkg.calc",
                overlay_root=overlay_dir,
                blind_suite=blind_suite,
                ro_mounts=(),
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            _, results, trace, final_text = room_runner.run_clean_room_session(
                _make_builder_manifest(work_dir, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
                "family_b",
                (("builder_projection.json", "{}"),),
                tmp,
                adapter_registry.get_language_adapter("python"),
                _make_unit_contract(unit_file),
                _make_target_policy(),
                probe_ctx,
                15,
            )
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].ok)
            self.assertFalse(os.path.exists(os.path.join(overlay_dir, unit_file)))
            self.assertIsNone(trace)
            self.assertEqual(final_text, "rejected_stop")

    def test_probe_ctx_without_probe_call_returns_last_text(self) -> None:
        _set_script([_final_turn("no_probe_done")])
        with tempfile.TemporaryDirectory() as tmp:
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source="import unittest\n",
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file="pkg/calc.py",
                unit_module="pkg.calc",
                overlay_root=tmp,
                blind_suite=blind_suite,
                ro_mounts=(),
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            _, results, trace, final_text = room_runner.run_clean_room_session(
                _make_builder_manifest(tmp, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
                "family_b",
                (("builder_projection.json", "{}"),),
                tmp,
                adapter_registry.get_language_adapter("python"),
                _make_unit_contract("pkg/calc.py"),
                _make_target_policy(),
                probe_ctx,
                15,
            )
            self.assertEqual(results, ())
            self.assertIsNone(trace)
            self.assertEqual(final_text, "no_probe_done")

    def test_run_unit_probe_without_prior_submit_fails_closed(self) -> None:
        _set_script(
            [
                _tool_turn("probing early", "c_prb", "run_unit_probe", _make_run_probe_args()),
                _final_turn("stopped_early"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source="import unittest\n",
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file="pkg/calc.py",
                unit_module="pkg.calc",
                overlay_root=tmp,
                blind_suite=blind_suite,
                ro_mounts=(),
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            _, results, trace, final_text = room_runner.run_clean_room_session(
                _make_builder_manifest(tmp, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
                "family_b",
                (("builder_projection.json", "{}"),),
                tmp,
                adapter_registry.get_language_adapter("python"),
                _make_unit_contract("pkg/calc.py"),
                _make_target_policy(),
                probe_ctx,
                15,
            )
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].ok)
            self.assertIsNone(trace)
            self.assertEqual(final_text, "stopped_early")

    def test_multi_turn_probe_overwrites_staged_source_and_returns_latest_summary(self) -> None:
        unit_file = "pkg/calc.py"
        buggy_source = "def add(a: int, b: int) -> int:\n    return a - b\n"
        fixed_source = "def add(a: int, b: int) -> int:\n    return a + b\n"
        test_source = (
            "import unittest\n"
            "from pkg.calc import add\n\n"
            "class TestCalcRetry(unittest.TestCase):\n"
            "    def test_add_retry(self) -> None:\n"
            '        self.assertEqual(add(4, 5), 9, "FIRST_PROBE_FAIL_MARKER")\n'
        )
        _set_script(
            [
                _tool_turn("try 1", "c_1", "submit_unit_source", _make_submit_source_args(unit_file, buggy_source)),
                _tool_turn("probe 1", "c_2", "run_unit_probe", _make_run_probe_args()),
                _tool_turn("try 2", "c_3", "submit_unit_source", _make_submit_source_args(unit_file, fixed_source)),
                _tool_turn("probe 2", "c_4", "run_unit_probe", _make_run_probe_args()),
                _final_turn("done_fixed"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            overlay_dir = os.path.join(tmp, "overlay")
            work_dir = os.path.join(tmp, "work")
            os.makedirs(overlay_dir, exist_ok=True)
            os.makedirs(work_dir, exist_ok=True)
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source=test_source,
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file=unit_file,
                unit_module="pkg.calc",
                overlay_root=overlay_dir,
                blind_suite=blind_suite,
                ro_mounts=(),
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            _, results, trace, raw_summary = room_runner.run_clean_room_session(
                _make_builder_manifest(work_dir, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
                "family_b",
                (("builder_projection.json", "{}"),),
                tmp,
                adapter_registry.get_language_adapter("python"),
                _make_unit_contract(unit_file),
                _make_target_policy(),
                probe_ctx,
                15,
            )
            with open(os.path.join(overlay_dir, unit_file), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), fixed_source)
            self.assertIsNotNone(trace)
            assert trace is not None
            self.assertEqual(trace.exit_code, 0)
            self.assertEqual(trace.cases_failed, 0)
            self.assertGreaterEqual(trace.cases_passed, 1)
            self.assertNotIn("FIRST_PROBE_FAIL_MARKER", raw_summary)
            self.assertNotEqual(raw_summary, "done_fixed")
            self.assertTrue(len(raw_summary) > 0)
            probe_results = [r for r in results if r.fn_name == "run_unit_probe"]
            self.assertEqual(len(probe_results), 2)
            self.assertFalse(probe_results[0].ok)
            self.assertTrue(probe_results[1].ok)
            serialized_msgs = json.dumps(_ScriptedRoomHandler.captured_messages)
            self.assertNotIn("FIRST_PROBE_FAIL_MARKER", serialized_msgs)

    def test_probe_attaches_deduplicated_ro_mounts_and_runtime_mounts(self) -> None:
        unit_file = "pkg/calc.py"
        candidate_source = "def add(a: int, b: int) -> int:\n    return a + b\n"
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir = os.path.join(tmp, "legacy")
            extra_ro_dir = os.path.join(tmp, "extra_ro")
            work_dir = os.path.join(tmp, "work")
            os.makedirs(legacy_dir, exist_ok=True)
            os.makedirs(extra_ro_dir, exist_ok=True)
            os.makedirs(work_dir, exist_ok=True)
            legacy_marker = os.path.join(legacy_dir, "legacy_marker.txt")
            ro_marker = os.path.join(extra_ro_dir, "ro_marker.txt")
            with open(legacy_marker, "w", encoding="utf-8") as fh:
                fh.write("LEGACY_OK")
            with open(ro_marker, "w", encoding="utf-8") as fh:
                fh.write("RO_OK")
            test_source = (
                "import unittest\n"
                "from pkg.calc import add\n\n"
                "class TestMounts(unittest.TestCase):\n"
                "    def test_mounts_visible(self) -> None:\n"
                "        self.assertEqual(add(1, 2), 3)\n"
                f"        with open({legacy_marker!r}, 'r', encoding='utf-8') as fh:\n"
                "            self.assertEqual(fh.read(), 'LEGACY_OK')\n"
                f"        with open({ro_marker!r}, 'r', encoding='utf-8') as fh:\n"
                "            self.assertEqual(fh.read(), 'RO_OK')\n"
            )
            dup_mounts = (
                SupplyMount(kind="legacy_ro", source_path=legacy_dir, target_path=legacy_dir, read_only=True),
                SupplyMount(kind="overlay_ro", source_path=extra_ro_dir, target_path=extra_ro_dir, read_only=True),
                SupplyMount(kind="overlay_ro", source_path=extra_ro_dir, target_path=extra_ro_dir, read_only=True),
            )
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source=test_source,
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file=unit_file,
                unit_module="pkg.calc",
                overlay_root=work_dir,
                blind_suite=blind_suite,
                ro_mounts=dup_mounts,
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            bwrap_probe = adapter_registry.get_sandbox_driver("bwrap").probe_driver("bwrap")
            drivers_to_test = [("clean_dir", "online")]
            if not bwrap_probe.findings:
                drivers_to_test.append(("bwrap", "offline"))
            for driver_name, net_mode in drivers_to_test:
                _set_script(
                    [
                        _tool_turn("sub", "c_s", "submit_unit_source", _make_submit_source_args(unit_file, candidate_source)),
                        _tool_turn("prb", "c_p", "run_unit_probe", _make_run_probe_args()),
                        _final_turn("done"),
                    ]
                )
                _, results, trace, raw_summary = room_runner.run_clean_room_session(
                    _make_builder_manifest(work_dir, driver_name, net_mode, 3),
                    self._endpoint("code_builder"),
                    "family_b",
                    (("builder_projection.json", "{}"),),
                    legacy_dir,
                    adapter_registry.get_language_adapter("python"),
                    _make_unit_contract(unit_file),
                    _make_target_policy(),
                    probe_ctx,
                    15,
                )
                self.assertIsNotNone(trace, f"expected ProbeTrace under {driver_name}")
                assert trace is not None
                self.assertEqual(trace.exit_code, 0, f"{driver_name} failed: {raw_summary}")
                self.assertEqual(trace.cases_failed, 0)
                self.assertGreaterEqual(trace.cases_passed, 1)
                probe_res = [r for r in results if r.fn_name == "run_unit_probe"]
                self.assertEqual(len(probe_res), 1)
                self.assertTrue(probe_res[0].ok)

    def test_non_200_model_response_fails_closed(self) -> None:
        _set_script([(500, {"error": "server_down"})])
        with tempfile.TemporaryDirectory() as tmp:
            env, results, trace, _ = room_runner.run_clean_room_session(
                _make_builder_manifest(tmp, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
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
            self.assertIsNone(trace)

    def test_next_probe_state_preserved_contract(self) -> None:
        trace_old = ProbeTrace(
            nonce="n1",
            exit_code=0,
            cases_passed=1,
            cases_failed=0,
            failure_categories=(),
            fault_origin="none",
            chains=(),
            hit_spots=("s1",),
            internal_mock=False,
        )
        trace_new = ProbeTrace(
            nonce="n2",
            exit_code=1,
            cases_passed=0,
            cases_failed=1,
            failure_categories=("assertion",),
            fault_origin="unit",
            chains=(),
            hit_spots=("s2",),
            internal_mock=False,
        )
        submit_call = SystemFnCall("c1", "submit_unit_source", "KP3", "code_builder", "u1", "{}")
        probe_call = SystemFnCall("c2", "run_unit_probe", "KP3", "code_builder", "u1", "{}")
        ok_res = SystemFnResult("c1", "submit_unit_source", True, "{}", ())
        bad_res = SystemFnResult("c1", "submit_unit_source", False, "{}", ())
        probe_res = SystemFnResult("c2", "run_unit_probe", False, "{}", ())

        cleared = room_runner._next_probe_state(submit_call, ok_res, None, "", trace_old, "old_summary")
        self.assertEqual(cleared, (None, ""))

        kept_on_reject = room_runner._next_probe_state(submit_call, bad_res, None, "", trace_old, "old_summary")
        self.assertEqual(kept_on_reject, (trace_old, "old_summary"))

        updated = room_runner._next_probe_state(probe_call, probe_res, trace_new, "new_summary", trace_old, "old_summary")
        self.assertEqual(updated, (trace_new, "new_summary"))

        preserved = room_runner._next_probe_state(probe_call, probe_res, None, "", trace_old, "old_summary")
        self.assertEqual(preserved, (trace_old, "old_summary"))

    def test_resubmit_without_reprobe_clears_stale_probe_trace(self) -> None:
        unit_file = "pkg/calc.py"
        src_v1 = "def add(a: int, b: int) -> int:\n    return a + b\n"
        src_v2 = "def add(a: int, b: int) -> int:\n    total = a + b\n    return total\n"
        test_source = (
            "import unittest\n"
            "from pkg.calc import add\n\n"
            "class TestCalc(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n"
        )
        _set_script(
            [
                _tool_turn("v1", "c_1", "submit_unit_source", _make_submit_source_args(unit_file, src_v1)),
                _tool_turn("probe v1", "c_2", "run_unit_probe", _make_run_probe_args()),
                _tool_turn("v2", "c_3", "submit_unit_source", _make_submit_source_args(unit_file, src_v2)),
                _final_turn("submitted_v2_unprobed"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            overlay_dir = os.path.join(tmp, "overlay")
            work_dir = os.path.join(tmp, "work")
            os.makedirs(overlay_dir, exist_ok=True)
            os.makedirs(work_dir, exist_ok=True)
            blind_suite = BlindTestSuite(
                unit_id="u1",
                slice_fp="slice_fp_1",
                test_file="test_blind.py",
                test_source=test_source,
                test_fp="test_fp_1",
            )
            probe_ctx = ProbeContext(
                unit_id="u1",
                unit_file=unit_file,
                unit_module="pkg.calc",
                overlay_root=overlay_dir,
                blind_suite=blind_suite,
                ro_mounts=(),
                allowed_env=(),
                target_venv=None,
                timeout_sec=15,
            )
            _, results, trace, final_text = room_runner.run_clean_room_session(
                _make_builder_manifest(work_dir, "clean_dir", "online", 3),
                self._endpoint("code_builder"),
                "family_b",
                (("builder_projection.json", "{}"),),
                tmp,
                adapter_registry.get_language_adapter("python"),
                _make_unit_contract(unit_file),
                _make_target_policy(),
                probe_ctx,
                15,
            )
            self.assertEqual(len(results), 3)
            self.assertIsNone(trace)
            self.assertEqual(final_text, "submitted_v2_unprobed")

    def test_repo_read_effect_failure_returns_effect_failed_finding(self) -> None:
        _set_script(
            [
                _tool_turn("reading invalid path", "c_err", "read_repo_file", '{"rel_path": "../escape.txt"}'),
                _final_turn("handled_error"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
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
            _env, results, trace, last_text = room_runner.run_clean_room_session(
                manifest,
                self._endpoint("restructure_agent"),
                "family_b",
                (),
                tmp,
                None,
                None,
                None,
                None,
                5,
            )
            self.assertIsNone(trace)
            self.assertEqual(last_text, "handled_error")
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].ok)
            self.assertEqual([f.code for f in results[0].findings], ["EFFECT_FAILED"])


if __name__ == "__main__":
    unittest.main()
