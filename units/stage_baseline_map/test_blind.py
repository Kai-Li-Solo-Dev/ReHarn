"""Blind unittest suite for reharn.units.stage_baseline_map."""

import contextlib
import dataclasses
import json
import os
import tempfile
import unittest
from typing import Iterator
from unittest import mock

from reharn.adapters import registry as adapter_registry
from reharn.core import ir_core, pipeline_core, room_core, verify_core
from reharn.units import room_runner, stage_baseline_map, trust_store_io


@contextlib.contextmanager
def _isolated_env(xdg_dir: str) -> Iterator[None]:
    old_xdg = os.environ.get("XDG_STATE_HOME")
    old_cfg = os.environ.pop("REHARN_CONFIG", None)
    os.environ["XDG_STATE_HOME"] = xdg_dir
    try:
        yield
    finally:
        if old_xdg is None:
            os.environ.pop("XDG_STATE_HOME", None)
        else:
            os.environ["XDG_STATE_HOME"] = old_xdg
        if old_cfg is not None:
            os.environ["REHARN_CONFIG"] = old_cfg


@contextlib.contextmanager
def _patch_dep(mod_path: str, attr: str, replacement: object) -> Iterator[None]:
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch(f"{mod_path}.{attr}", replacement))
        if hasattr(stage_baseline_map, attr):
            stack.enter_context(mock.patch.object(stage_baseline_map, attr, replacement))
        yield


def _make_config(
    target_venv: str | None = None,
    wheelhouse_dir: str | None = None,
    auditor_family: str = "anthropic",
) -> ir_core.HarnessConfig:
    return ir_core.HarnessConfig(
        max_audit_attempts=2,
        max_unit_roundtrips=2,
        max_seam_roundtrips=2,
        wheelhouse_dir=wheelhouse_dir,
        endpoints=(
            ir_core.ModelEndpoint(
                role="restructure_agent",
                family="openai",
                endpoint="https://api.example.test/v1/chat/completions",
                model="gpt-test",
                api_key_env="REHARN_BUILDER_API_KEY",
            ),
            ir_core.ModelEndpoint(
                role="overall_auditor",
                family=auditor_family,
                endpoint="https://api.example.test/v1/chat/completions",
                model="claude-test",
                api_key_env="REHARN_AUDITOR_API_KEY",
            ),
        ),
        network_mode="offline",
        network_allowlist=(),
        room_driver="bwrap",
        target_venv=target_venv,
        max_room_steps=4,
        max_repo_read_bytes=65536,
        http_timeout_sec=30,
    )


def _write_text(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _seed_legacy_repo(legacy: str, include_broken: bool = False) -> None:
    _write_text(os.path.join(legacy, "reharn.toml"), 'room_driver = "clean_dir"\nnetwork_mode = "online"\n')
    _write_text(os.path.join(legacy, "app.py"), "def hello(name: str) -> str:\n    return name\n")
    _write_text(
        os.path.join(legacy, "test_app.py"),
        "import app\n\ndef test_hello() -> None:\n    assert app.hello('ok') == 'ok'\n",
    )
    if include_broken:
        _write_text(os.path.join(legacy, "broken_legacy.py"), "def oops(:\n    pass\n")


def _make_stub_lang_adapter(
    passing: bool = True,
    override_unchecked: tuple[ir_core.UncheckedItem, ...] | None = None,
) -> object:
    real_adapter = adapter_registry.get_language_adapter("python")

    def _observe(code_files: tuple[tuple[str, str], ...]) -> tuple[object, ...]:
        spot_table, metrics, loads, unchecked = real_adapter.observe_legacy(code_files)
        if override_unchecked is not None:
            return (spot_table, metrics, loads, override_unchecked)
        return (spot_table, metrics, loads, unchecked)

    def _build_inv(
        repo_root: str,
        test_paths: tuple[str, ...],
        spot_table: ir_core.SpotTable,
        cut_modules: tuple[str, ...],
        probe_nonce: str,
        target_venv: str | None,
    ) -> tuple[tuple[str, ...], bytes]:
        return (("python3", "-c", "pass"), probe_nonce.encode("utf-8"))

    def _parse_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ir_core.ProbeTrace:
        decoded = fd_bytes.decode("utf-8", errors="replace")
        if decoded != expected_nonce:
            return ir_core.ProbeTrace(
                nonce="",
                exit_code=1,
                cases_passed=0,
                cases_failed=1,
                failure_categories=("nonce_mismatch",),
                fault_origin="environment_error",
                chains=(),
                hit_spots=(),
                internal_mock=False,
            )
        if not passing:
            return ir_core.ProbeTrace(
                nonce=expected_nonce,
                exit_code=1,
                cases_passed=0,
                cases_failed=1,
                failure_categories=("assertion",),
                fault_origin="unit_under_test",
                chains=(),
                hit_spots=(),
                internal_mock=False,
            )
        return ir_core.ProbeTrace(
            nonce=expected_nonce,
            exit_code=0,
            cases_passed=1,
            cases_failed=0,
            failure_categories=(),
            fault_origin="none",
            chains=(),
            hit_spots=(),
            internal_mock=False,
        )

    return dataclasses.replace(
        real_adapter,
        observe_legacy=_observe,
        build_zone_pytest_invocation=_build_inv,
        parse_fd_trace=_parse_trace,
    )


class TestStageBaselineMap(unittest.TestCase):
    def test_run_scan_and_reconstruct_fails_closed_on_missing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            _write_text(os.path.join(legacy, "app.py"), "def hello() -> str:\n    return 'hi'\n")
            with _isolated_env(xdg):
                try:
                    env, msg = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")
                    self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
                    self.assertTrue(len(msg) > 0)
                except (FileNotFoundError, ValueError):
                    pass

    def test_run_scan_and_reconstruct_rejects_unknown_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            _write_text(os.path.join(legacy, "reharn.toml"), 'room_driver = "clean_dir"\nnetwork_mode = "online"\n')
            with _isolated_env(xdg):
                try:
                    env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "cobol")
                    self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
                except (KeyError, ValueError):
                    pass

    def test_run_approve_and_audit_map_fails_closed_without_kp1a_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            _write_text(os.path.join(legacy, "reharn.toml"), 'room_driver = "clean_dir"\nnetwork_mode = "online"\n')
            with _isolated_env(xdg):
                try:
                    env, msg = stage_baseline_map.run_approve_and_audit_map(legacy)
                    self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
                    self.assertTrue(len(msg) > 0)
                except (FileNotFoundError, ValueError):
                    pass

    def test_run_approve_and_audit_map_non_tty_never_promotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            _write_text(os.path.join(legacy, "reharn.toml"), 'room_driver = "clean_dir"\nnetwork_mode = "online"\n')
            with _isolated_env(xdg):
                try:
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)
                    self.assertTrue(len(env.findings) > 0)
                except (FileNotFoundError, ValueError):
                    pass
                self.assertFalse(os.path.exists(os.path.join(legacy, "structure_map.md")))

    def test_kp0_uses_workspace_layout_creates_kp0_scratch_attaches_mounts_and_evaluates_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            venv = os.path.join(tmp, "venv")
            wh = os.path.join(tmp, "wheels")
            os.makedirs(xdg)
            os.makedirs(venv)
            os.makedirs(wh)
            _seed_legacy_repo(legacy, include_broken=True)
            cfg = _make_config(target_venv=venv, wheelhouse_dir=wh)

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                sentinel_mounts = (
                    ir_core.SupplyMount("legacy_ro", legacy, legacy, True),
                    ir_core.SupplyMount("runtime", venv, venv, True),
                    ir_core.SupplyMount("wheelhouse", wh, wh, True),
                )
                mount_calls: list[tuple[str, str | None, str | None]] = []
                probe_seen: dict[str, object] = {}
                kp1a_artifacts: dict[str, str] = {}
                transitions: list[tuple[str, tuple[ir_core.FactEnvelope, ...]]] = []
                real_eval = pipeline_core.evaluate_kp_transition
                real_driver = adapter_registry.get_sandbox_driver("clean_dir")
                stub_adapter = _make_stub_lang_adapter(passing=True)

                def _resolve_mounts(lr: str, tv: str | None, wd: str | None) -> tuple[ir_core.SupplyMount, ...]:
                    mount_calls.append((lr, tv, wd))
                    return sentinel_mounts

                stub_driver = dataclasses.replace(real_driver, resolve_runtime_mounts=_resolve_mounts)

                def _fake_probe(
                    manifest: ir_core.RoomManifest,
                    argv: tuple[str, ...],
                    stdin_bytes: bytes,
                    timeout_sec: int,
                ) -> tuple[int, bytes, bytes, bytes]:
                    probe_seen["work_dir"] = manifest.work_dir
                    probe_seen["work_dir_exists"] = os.path.isdir(manifest.work_dir)
                    probe_seen["mounts"] = manifest.mounts
                    probe_seen["driver_name"] = manifest.driver_name
                    return (0, b"", b"", stdin_bytes)

                def _fake_session(
                    manifest: ir_core.RoomManifest,
                    endpoint: ir_core.ModelEndpoint,
                    peer_family: str | None,
                    room_artifacts: tuple[tuple[str, str], ...],
                    legacy_root: str,
                    adapter: object,
                    unit_contract: object,
                    target_policy: object,
                    probe_ctx: object,
                    timeout_sec: int,
                ) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                    for key, val in room_artifacts:
                        kp1a_artifacts[key] = val
                    payload = json.dumps({"markdown": "# Reconstruction Map\ncut_scope = 'reconstruct'\n"})
                    res = ir_core.SystemFnResult(
                        call_id="c1",
                        fn_name="submit_reconstruction_map",
                        ok=True,
                        payload_json=payload,
                        findings=(),
                    )
                    ok_env = ir_core.seal_envelope("room_runner", "system", ("KP1a",), (), ())
                    return (ok_env, (res,), None, "IGNORED_RAW_LAST_TEXT")

                def _spy_eval(
                    stage: str,
                    gate_envelopes: tuple[ir_core.FactEnvelope, ...],
                ) -> ir_core.FactEnvelope:
                    transitions.append((stage, gate_envelopes))
                    return real_eval(stage, gate_envelopes)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_room_probe", _fake_probe))
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_session))
                    stack.enter_context(_patch_dep("reharn.core.pipeline_core", "evaluate_kp_transition", _spy_eval))

                    env, _msg = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")

                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(mount_calls, [(legacy, venv, wh)])
                self.assertEqual(probe_seen["work_dir"], layout["kp0_scratch"])
                self.assertTrue(probe_seen["work_dir_exists"])
                self.assertEqual(probe_seen["mounts"], sentinel_mounts)
                self.assertIn("public_inventory.json", kp1a_artifacts)
                self.assertIn("surface_baseline.json", kp1a_artifacts)

                baseline_raw = trust_store_io.read_surface_baseline(trust_root, repo_id)
                self.assertIsNotNone(baseline_raw)
                baseline_data = json.loads(baseline_raw or "{}")
                unchecked_items = [entry["item"] for entry in baseline_data.get("unchecked_scope", [])]
                self.assertIn("broken_legacy.py", unchecked_items)

                kp0_calls = [envs for stg, envs in transitions if stg == "KP0"]
                kp1a_calls = [envs for stg, envs in transitions if stg == "KP1a"]
                self.assertEqual(len(kp0_calls), 1)
                self.assertEqual(kp0_calls[0][0].source, "zone_legacy")
                self.assertEqual(kp0_calls[0][0].unchecked_scope, ())
                self.assertEqual(len(kp1a_calls), 1)
                self.assertEqual(kp1a_calls[0][0].source, "kp1a_map")

                self.assertTrue(os.path.isfile(layout["reconstruction_map"]))
                with open(layout["reconstruction_map"], "r", encoding="utf-8") as fh:
                    written_map = fh.read()
                self.assertIn("Reconstruction Map", written_map)
                self.assertNotIn("IGNORED_RAW_LAST_TEXT", written_map)
                self.assertFalse(os.path.exists(os.path.join(legacy, "reconstruction_map.md")))

                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertEqual(state.baseline_fp, baseline_data["baseline_fp"])

    def test_kp0_baseline_fp_hashes_unchecked_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fps: list[str] = []
            for idx, unchecked in enumerate(((), (ir_core.UncheckedItem("app.py", "dynamic_exec"),))):
                xdg = os.path.join(tmp, f"state_{idx}")
                legacy = os.path.join(tmp, f"legacy_{idx}")
                os.makedirs(xdg)
                _seed_legacy_repo(legacy, include_broken=False)
                cfg = _make_config()
                real_driver = adapter_registry.get_sandbox_driver("clean_dir")
                stub_driver = dataclasses.replace(real_driver, resolve_runtime_mounts=lambda _l, _v, _w: ())
                stub_adapter = _make_stub_lang_adapter(passing=True, override_unchecked=unchecked)

                def _fake_session(*_a: object, **_kw: object) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                    res = ir_core.SystemFnResult(
                        call_id="c1",
                        fn_name="submit_reconstruction_map",
                        ok=True,
                        payload_json=json.dumps({"markdown": "# Map\n"}),
                        findings=(),
                    )
                    return (ir_core.seal_envelope("room_runner", "system", ("KP1a",), (), ()), (res,), None, "")

                with _isolated_env(xdg):
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                        stack.enter_context(
                            _patch_dep(
                                "reharn.units.room_runner",
                                "run_room_probe",
                                lambda _m, _a, s, _t: (0, b"", b"", s),
                            )
                        )
                        stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_session))
                        env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")
                    self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                    raw = trust_store_io.read_surface_baseline(trust_root, repo_id)
                    fps.append(json.loads(raw or "{}")["baseline_fp"])
            self.assertNotEqual(fps[0], fps[1])

    def test_kp0_fails_closed_when_legacy_tests_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            real_driver = adapter_registry.get_sandbox_driver("clean_dir")
            stub_driver = dataclasses.replace(real_driver, resolve_runtime_mounts=lambda _l, _v, _w: ())
            stub_adapter = _make_stub_lang_adapter(passing=False)
            session_called = False

            def _should_not_run(*_a: object, **_kw: object) -> None:
                nonlocal session_called
                session_called = True

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.room_runner",
                            "run_room_probe",
                            lambda _m, _a, s, _t: (1, b"", b"fail", s),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _should_not_run))
                    env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertFalse(session_called)
                self.assertFalse(os.path.exists(layout["reconstruction_map"]))

    def test_kp1a_fails_closed_without_submit_payload_never_uses_last_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            real_driver = adapter_registry.get_sandbox_driver("clean_dir")
            stub_driver = dataclasses.replace(real_driver, resolve_runtime_mounts=lambda _l, _v, _w: ())
            stub_adapter = _make_stub_lang_adapter(passing=True)

            def _raw_text_only(*_a: object, **_kw: object) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                return (
                    ir_core.seal_envelope("room_runner", "system", ("KP1a",), (), ()),
                    (),
                    None,
                    "# Fake Map In Raw Text",
                )

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.room_runner",
                            "run_room_probe",
                            lambda _m, _a, s, _t: (0, b"", b"", s),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _raw_text_only))
                    env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertFalse(os.path.exists(layout["reconstruction_map"]))

    def test_kp1b_discloses_unchecked_scope_before_attestation_and_kp1c_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config(auditor_family="anthropic")
            map_text = "# Approved Structure Map\ncut_scope = 'reconstruct'\n"
            baseline_json = json.dumps(
                {
                    "legacy_fp": "abc",
                    "surfaces": [],
                    "surface_tests_fp": "def",
                    "public_inventory": {"exports": [], "signatures": [], "cli_scripts": [], "env_keys": []},
                    "live_files": [],
                    "unchecked_scope": [{"item": "legacy/unparseable.py", "reason": "SyntaxError"}],
                    "baseline_fp": "base123",
                },
                sort_keys=True,
            )

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                _write_text(layout["reconstruction_map"], map_text)
                trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)

                call_order: list[str] = []
                transitions: list[str] = []
                real_read_baseline = trust_store_io.read_surface_baseline
                real_eval = pipeline_core.evaluate_kp_transition

                def _spy_read_baseline(tr: str, rid: str) -> str | None:
                    call_order.append("read_surface_baseline")
                    return real_read_baseline(tr, rid)

                def _fake_attest(_tr: str) -> tuple[bool, str]:
                    call_order.append("verify_human_attestation")
                    return (True, "APPROVED")

                map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
                baseline_fp = ir_core.compute_fingerprint(baseline_json.encode("utf-8"))
                audit_report = ir_core.AuditReport(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=(
                        ("structure_map.md", map_fp),
                        ("surface_baseline.json", baseline_fp),
                    ),
                    findings=(),
                    citations=(("structure_map.md", "cut_scope = 'reconstruct'"),),
                )

                def _fake_kp1c_session(*_a: object, **_kw: object) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                    res = ir_core.SystemFnResult(
                        call_id="a1",
                        fn_name="submit_audit_report",
                        ok=True,
                        payload_json='{"verdict":"PASS"}',
                        findings=(),
                    )
                    return (ir_core.seal_envelope("room_runner", "system", ("KP1c",), (), ()), (res,), None, "")

                def _spy_eval(
                    stage: str,
                    gate_envelopes: tuple[ir_core.FactEnvelope, ...],
                ) -> ir_core.FactEnvelope:
                    transitions.append(stage)
                    return real_eval(stage, gate_envelopes)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.units.trust_store_io", "read_surface_baseline", _spy_read_baseline))
                    stack.enter_context(_patch_dep("reharn.units.trust_store_io", "verify_human_attestation", _fake_attest))
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_kp1c_session))
                    stack.enter_context(_patch_dep("reharn.core.verify_core", "parse_audit_report", lambda _raw: audit_report))
                    stack.enter_context(_patch_dep("reharn.core.pipeline_core", "evaluate_kp_transition", _spy_eval))

                    env, summary = stage_baseline_map.run_approve_and_audit_map(legacy)

                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertIn("read_surface_baseline", call_order)
                self.assertIn("verify_human_attestation", call_order)
                self.assertLess(call_order.index("read_surface_baseline"), call_order.index("verify_human_attestation"))
                self.assertIn("legacy/unparseable.py", summary)
                self.assertIn("KP1a", transitions)
                self.assertIn("KP1b", transitions)
                self.assertIn("KP1c", transitions)
                self.assertTrue(os.path.isfile(layout["structure_map"]))
                self.assertFalse(os.path.exists(os.path.join(legacy, "structure_map.md")))
                self.assertTrue(os.path.isfile(layout["events_log"]))
                with open(layout["events_log"], "r", encoding="utf-8") as fh:
                    self.assertIn("legacy/unparseable.py", fh.read())

                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertEqual(state.active_map_fp, map_fp)
                self.assertIsNotNone(state.kp1c_receipt_fp)

    def test_kp1b_rejected_discloses_unchecked_scope_and_never_promotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            baseline_json = json.dumps(
                {"unchecked_scope": [{"item": "legacy/dyn.py", "reason": "SyntaxError"}]},
                sort_keys=True,
            )

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                _write_text(layout["reconstruction_map"], "# Map\n")
                trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)
                kp1c_called = False

                def _no_kp1c(*_a: object, **_kw: object) -> None:
                    nonlocal kp1c_called
                    kp1c_called = True

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.trust_store_io",
                            "verify_human_attestation",
                            lambda _tr: (False, "user declined"),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _no_kp1c))
                    env, summary = stage_baseline_map.run_approve_and_audit_map(legacy)

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertIn("legacy/dyn.py", summary)
                self.assertFalse(kp1c_called)
                self.assertFalse(os.path.exists(layout["structure_map"]))
                self.assertFalse(os.path.exists(os.path.join(legacy, "structure_map.md")))

    def test_kp1b_fails_closed_when_surface_baseline_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                _write_text(layout["reconstruction_map"], "# Map\n")
                attest_called = False

                def _fail_if_attested(_tr: str) -> tuple[bool, str]:
                    nonlocal attest_called
                    attest_called = True
                    return (True, "APPROVED")

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.units.trust_store_io", "verify_human_attestation", _fail_if_attested))
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertFalse(attest_called)
                self.assertFalse(os.path.exists(layout["structure_map"]))

    def test_kp1c_fails_closed_without_submit_audit_report_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            baseline_json = json.dumps({"unchecked_scope": []}, sort_keys=True)

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                _write_text(layout["reconstruction_map"], "# Map\n")
                trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)

                def _raw_only(*_a: object, **_kw: object) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                    return (
                        ir_core.seal_envelope("room_runner", "system", ("KP1c",), (), ()),
                        (),
                        None,
                        '{"verdict":"PASS"}',
                    )

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.trust_store_io",
                            "verify_human_attestation",
                            lambda _tr: (True, "APPROVED"),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _raw_only))
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertIsNone(state.kp1c_receipt_fp)

    def test_kp1c_fails_closed_on_reject_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config(auditor_family="anthropic")
            map_text = "# Map\ncut_scope = 'reconstruct'\n"
            baseline_json = json.dumps({"unchecked_scope": []}, sort_keys=True)

            with _isolated_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                _write_text(layout["reconstruction_map"], map_text)
                trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)

                map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
                baseline_fp = ir_core.compute_fingerprint(baseline_json.encode("utf-8"))
                reject_report = ir_core.AuditReport(
                    scope="KP1c_map",
                    verdict="REJECT",
                    auditor_family="anthropic",
                    target_fingerprints=(
                        ("structure_map.md", map_fp),
                        ("surface_baseline.json", baseline_fp),
                    ),
                    findings=(),
                    citations=(("structure_map.md", "cut_scope = 'reconstruct'"),),
                )

                def _fake_kp1c(*_a: object, **_kw: object) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                    res = ir_core.SystemFnResult(
                        call_id="a1",
                        fn_name="submit_audit_report",
                        ok=True,
                        payload_json='{"verdict":"REJECT"}',
                        findings=(),
                    )
                    return (ir_core.seal_envelope("room_runner", "system", ("KP1c",), (), ()), (res,), None, "")

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.trust_store_io",
                            "verify_human_attestation",
                            lambda _tr: (True, "APPROVED"),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_kp1c))
                    stack.enter_context(_patch_dep("reharn.core.verify_core", "parse_audit_report", lambda _r: reject_report))
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertIsNone(state.kp1c_receipt_fp)


if __name__ == "__main__":
    unittest.main()
