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
def _patch_dep(mod_path: str, attr: str, replacement: object) -> Iterator[None]:
    with mock.patch(f"{mod_path}.{attr}", replacement):
        yield


@contextlib.contextmanager
def _isolated_trust_root(xdg_dir: str) -> Iterator[None]:
    def _resolve(legacy_root: str) -> tuple[str, str]:
        repo_id = ir_core.compute_fingerprint(os.path.realpath(legacy_root).encode("utf-8"))[:16]
        return (xdg_dir, repo_id)

    with _patch_dep("reharn.units.trust_store_io", "resolve_trust_root", _resolve):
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


def _seed_legacy_repo(
    legacy: str,
    include_broken: bool = False,
    include_doctest_cfg: bool = False,
) -> None:
    _write_text(os.path.join(legacy, "reharn.toml"), 'room_driver = "clean_dir"\nnetwork_mode = "online"\n')
    _write_text(os.path.join(legacy, "app.py"), "def hello(name: str) -> str:\n    return name\n")
    _write_text(
        os.path.join(legacy, "test_app.py"),
        "import app\n\ndef test_hello() -> None:\n    assert app.hello('ok') == 'ok'\n",
    )
    if include_broken:
        _write_text(os.path.join(legacy, "broken_legacy.py"), "def oops(:\n    pass\n")
    if include_doctest_cfg:
        _write_text(os.path.join(legacy, "pytest.ini"), "[pytest]\naddopts = --doctest-modules\n")


def _make_stub_lang_adapter(
    override_unchecked: tuple[ir_core.UncheckedItem, ...] | None = None,
) -> object:
    real_adapter = adapter_registry.get_language_adapter("python")

    def _observe(code_files: tuple[tuple[str, str], ...]) -> tuple[object, ...]:
        spot_table, metrics, loads, unchecked = real_adapter.observe_legacy(code_files)
        if override_unchecked is not None:
            return (spot_table, metrics, loads, override_unchecked)
        return (spot_table, metrics, loads, unchecked)

    return dataclasses.replace(real_adapter, observe_legacy=_observe)


def _make_stub_test_supply(
    passing: bool = True,
    cases_passed: int = 1,
    override_plan: ir_core.TestDiscoveryPlan | None = None,
    plan_capture: list[tuple[tuple[str, ...], tuple[tuple[str, str], ...]]] | None = None,
    inv_capture: list[ir_core.TestDiscoveryPlan] | None = None,
    root_capture: list[str] | None = None,
) -> object:
    real_supply = adapter_registry.get_test_supply("python")

    def _discover(
        repo_files: tuple[str, ...],
        config_texts: tuple[tuple[str, str], ...] = (),
    ) -> ir_core.TestDiscoveryPlan:
        if plan_capture is not None:
            plan_capture.append((repo_files, config_texts))
        if override_plan is not None:
            return override_plan
        return real_supply.discover_test_plan(repo_files, config_texts)

    def _build_inv(
        repo_root: str,
        test_plan: ir_core.TestDiscoveryPlan,
        spot_table: ir_core.SpotTable,
        cut_modules: tuple[str, ...],
        probe_nonce: str,
        target_venv: str | None,
    ) -> tuple[tuple[str, ...], bytes]:
        if root_capture is not None:
            root_capture.append(repo_root)
        if inv_capture is not None:
            inv_capture.append(test_plan)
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
            cases_passed=cases_passed,
            cases_failed=0,
            failure_categories=(),
            fault_origin="none",
            chains=(),
            hit_spots=(),
            internal_mock=False,
        )

    return dataclasses.replace(
        real_supply,
        discover_test_plan=_discover,
        build_zone_probe_invocation=_build_inv,
        parse_fd_trace=_parse_trace,
    )


def _make_stub_toolchain_supply(
    mounts: tuple[ir_core.SupplyMount, ...] = (),
    mount_calls: list[tuple[str, str | None, str | None]] | None = None,
) -> object:
    real_tc = adapter_registry.get_toolchain_supply("python")

    def _resolve_mounts(
        legacy_root: str,
        target_venv: str | None,
        wheelhouse_dir: str | None,
    ) -> tuple[ir_core.SupplyMount, ...]:
        if mount_calls is not None:
            mount_calls.append((legacy_root, target_venv, wheelhouse_dir))
        return mounts

    return dataclasses.replace(real_tc, resolve_supply_mounts=_resolve_mounts)


def _make_stub_driver(
    mounts: tuple[ir_core.SupplyMount, ...] = (),
    mount_calls: list[tuple[str, str | None, str | None]] | None = None,
) -> object:
    real_driver = adapter_registry.get_sandbox_driver("clean_dir")

    def _resolve_runtime_mounts(
        legacy_root: str,
        target_venv: str | None,
        wheelhouse_dir: str | None,
    ) -> tuple[ir_core.SupplyMount, ...]:
        if mount_calls is not None:
            mount_calls.append((legacy_root, target_venv, wheelhouse_dir))
        return mounts

    return dataclasses.replace(real_driver, resolve_runtime_mounts=_resolve_runtime_mounts)


def _fake_kp1a_session(
    *_a: object, **_kw: object,
) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
    res = ir_core.SystemFnResult(
        call_id="c1",
        fn_name="submit_reconstruction_map",
        ok=True,
        payload_json=json.dumps({"markdown": "# Map\n"}),
        findings=(),
    )
    return (ir_core.seal_envelope("room_runner", "system", ("KP1a",), (), ()), (res,), None, "")


class TestStageBaselineMap(unittest.TestCase):
    def test_run_scan_and_reconstruct_fails_closed_on_missing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            _write_text(os.path.join(legacy, "app.py"), "def hello() -> str:\n    return 'hi'\n")
            with _isolated_trust_root(xdg):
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
            with _isolated_trust_root(xdg):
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
            with _isolated_trust_root(xdg):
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
            with _isolated_trust_root(xdg):
                try:
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)
                    self.assertTrue(len(env.findings) > 0)
                except (FileNotFoundError, ValueError):
                    pass
                self.assertFalse(os.path.exists(os.path.join(legacy, "structure_map.md")))

    def test_kp0_wires_test_and_toolchain_supply_records_baseline_test_count_and_evaluates_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            venv = os.path.join(tmp, "venv")
            wh = os.path.join(tmp, "wheels")
            os.makedirs(xdg)
            os.makedirs(venv)
            os.makedirs(wh)
            _seed_legacy_repo(legacy, include_broken=True, include_doctest_cfg=True)
            cfg = _make_config(target_venv=venv, wheelhouse_dir=wh)

            with _isolated_trust_root(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                driver_mounts = (
                    ir_core.SupplyMount("legacy_ro", legacy, "/room/legacy", True),
                )
                supply_mounts = (
                    ir_core.SupplyMount("runtime", venv, venv, True),
                    ir_core.SupplyMount("wheelhouse", wh, wh, True),
                )
                driver_mount_calls: list[tuple[str, str | None, str | None]] = []
                mount_calls: list[tuple[str, str | None, str | None]] = []
                plan_capture: list[tuple[tuple[str, ...], tuple[tuple[str, str], ...]]] = []
                inv_capture: list[ir_core.TestDiscoveryPlan] = []
                root_capture: list[str] = []
                probe_seen: dict[str, object] = {}
                kp1a_artifacts: dict[str, str] = {}
                transitions: list[tuple[str, tuple[ir_core.FactEnvelope, ...]]] = []
                real_eval = pipeline_core.evaluate_kp_transition

                custom_plan = ir_core.TestDiscoveryPlan(
                    test_paths=("test_app.py",),
                    doctest_paths=("app.py",),
                    runner_hint="pytest",
                    config_files=("pytest.ini",),
                    extra_args=("--doctest-modules",),
                )
                stub_adapter = _make_stub_lang_adapter()
                stub_test_supply = _make_stub_test_supply(
                    passing=True,
                    cases_passed=7,
                    override_plan=custom_plan,
                    plan_capture=plan_capture,
                    inv_capture=inv_capture,
                    root_capture=root_capture,
                )
                stub_toolchain = _make_stub_toolchain_supply(
                    mounts=supply_mounts,
                    mount_calls=mount_calls,
                )
                stub_driver = _make_stub_driver(
                    mounts=driver_mounts,
                    mount_calls=driver_mount_calls,
                )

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
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_room_probe", _fake_probe))
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_session))
                    stack.enter_context(_patch_dep("reharn.core.pipeline_core", "evaluate_kp_transition", _spy_eval))

                    env, _msg = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")

                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(driver_mount_calls, [(legacy, venv, wh)])
                self.assertEqual(mount_calls, [(legacy, venv, wh)])
                self.assertEqual(len(plan_capture), 1)
                cfg_names = {p for p, _ in plan_capture[0][1]}
                self.assertIn("pytest.ini", cfg_names)
                self.assertEqual(inv_capture, [custom_plan])
                self.assertEqual(root_capture, ["/room/legacy"])
                self.assertEqual(probe_seen["work_dir"], layout["kp0_scratch"])
                self.assertTrue(probe_seen["work_dir_exists"])
                self.assertEqual(probe_seen["mounts"], driver_mounts + supply_mounts)
                self.assertIn("public_inventory.json", kp1a_artifacts)
                self.assertIn("surface_baseline.json", kp1a_artifacts)

                baseline_raw = trust_store_io.read_surface_baseline(trust_root, repo_id)
                self.assertIsNotNone(baseline_raw)
                baseline_data = json.loads(baseline_raw or "{}")
                self.assertEqual(baseline_data.get("baseline_test_count"), 7)
                unchecked_items = [entry["item"] for entry in baseline_data.get("unchecked_scope", [])]
                self.assertIn("broken_legacy.py", unchecked_items)

                kp0_calls = [envs for stg, envs in transitions if stg == "KP0"]
                kp1a_calls = [envs for stg, envs in transitions if stg == "KP1a"]
                self.assertEqual(len(kp0_calls), 1)
                self.assertEqual(kp0_calls[0][0].source, "zone_legacy")
                self.assertEqual(kp0_calls[0][0].unchecked_scope, ())
                self.assertIn("test_app.py", kp0_calls[0][0].checked_scope)
                self.assertIn("app.py", kp0_calls[0][0].checked_scope)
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
                stub_adapter = _make_stub_lang_adapter(override_unchecked=unchecked)
                stub_test_supply = _make_stub_test_supply(passing=True, cases_passed=2)
                stub_toolchain = _make_stub_toolchain_supply()
                stub_driver = _make_stub_driver()

                with _isolated_trust_root(xdg):
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                        stack.enter_context(
                            _patch_dep(
                                "reharn.units.room_runner",
                                "run_room_probe",
                                lambda _m, _a, s, _t: (0, b"", b"", s),
                            )
                        )
                        stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_kp1a_session))
                        env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")
                    self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                    raw = trust_store_io.read_surface_baseline(trust_root, repo_id)
                    fps.append(json.loads(raw or "{}")["baseline_fp"])
            self.assertNotEqual(fps[0], fps[1])

    def test_kp0_baseline_fp_hashes_baseline_test_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fps: list[str] = []
            counts: list[int] = []
            for idx, passed_count in enumerate((3, 5)):
                xdg = os.path.join(tmp, f"state_{idx}")
                legacy = os.path.join(tmp, f"legacy_{idx}")
                os.makedirs(xdg)
                _seed_legacy_repo(legacy, include_broken=False)
                cfg = _make_config()
                stub_adapter = _make_stub_lang_adapter(override_unchecked=())
                stub_test_supply = _make_stub_test_supply(passing=True, cases_passed=passed_count)
                stub_toolchain = _make_stub_toolchain_supply()
                stub_driver = _make_stub_driver()

                with _isolated_trust_root(xdg):
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
                        stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                        stack.enter_context(
                            _patch_dep(
                                "reharn.units.room_runner",
                                "run_room_probe",
                                lambda _m, _a, s, _t: (0, b"", b"", s),
                            )
                        )
                        stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_kp1a_session))
                        env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")
                    self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                    raw = trust_store_io.read_surface_baseline(trust_root, repo_id)
                    parsed = json.loads(raw or "{}")
                    counts.append(parsed["baseline_test_count"])
                    fps.append(parsed["baseline_fp"])
            self.assertEqual(counts, [3, 5])
            self.assertNotEqual(fps[0], fps[1])

    def test_kp0_accepts_doctest_only_plan_and_preserves_public_surface(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _write_text(os.path.join(legacy, "reharn.toml"), 'room_driver = "clean_dir"\nnetwork_mode = "online"\n')
            _write_text(os.path.join(legacy, "app.py"), "def hello(name: str) -> str:\n    return name\n")
            _write_text(os.path.join(legacy, "pytest.ini"), "[pytest]\naddopts = --doctest-modules\n")
            cfg = _make_config()
            doctest_plan = ir_core.TestDiscoveryPlan(
                test_paths=(),
                doctest_paths=("app.py",),
                runner_hint="pytest",
                config_files=("pytest.ini",),
                extra_args=("--doctest-modules",),
            )
            inv_capture: list[ir_core.TestDiscoveryPlan] = []
            stub_adapter = _make_stub_lang_adapter()
            stub_test_supply = _make_stub_test_supply(
                passing=True,
                cases_passed=4,
                override_plan=doctest_plan,
                inv_capture=inv_capture,
            )
            stub_toolchain = _make_stub_toolchain_supply()
            stub_driver = _make_stub_driver()

            with _isolated_trust_root(xdg):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.room_runner",
                            "run_room_probe",
                            lambda _m, _a, s, _t: (0, b"", b"", s),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _fake_kp1a_session))
                    env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")

                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(inv_capture, [doctest_plan])
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                raw = trust_store_io.read_surface_baseline(trust_root, repo_id)
                data = json.loads(raw or "{}")
                self.assertEqual(data["baseline_test_count"], 4)
                self.assertTrue(len(data["public_inventory"]["signatures"]) > 0)

    def test_kp0_fails_closed_when_legacy_tests_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            stub_adapter = _make_stub_lang_adapter()
            stub_test_supply = _make_stub_test_supply(passing=False)
            stub_toolchain = _make_stub_toolchain_supply()
            stub_driver = _make_stub_driver()
            session_called = False

            def _should_not_run(*_a: object, **_kw: object) -> None:
                nonlocal session_called
                session_called = True

            with _isolated_trust_root(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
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

    def test_kp0_fails_closed_when_zero_tests_passed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            stub_adapter = _make_stub_lang_adapter()
            stub_test_supply = _make_stub_test_supply(passing=True, cases_passed=0)
            stub_toolchain = _make_stub_toolchain_supply()
            stub_driver = _make_stub_driver()
            session_called = False

            def _should_not_run(*_a: object, **_kw: object) -> None:
                nonlocal session_called
                session_called = True

            with _isolated_trust_root(xdg):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_sandbox_driver", lambda _d: stub_driver))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.room_runner",
                            "run_room_probe",
                            lambda _m, _a, s, _t: (0, b"", b"", s),
                        )
                    )
                    stack.enter_context(_patch_dep("reharn.units.room_runner", "run_clean_room_session", _should_not_run))
                    env, _ = stage_baseline_map.run_scan_and_reconstruct(legacy, "python")

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertFalse(session_called)
                codes = {f.code for f in env.findings}
                self.assertIn("KP0_NO_TESTS_PASSED", codes)

    def test_kp1a_fails_closed_without_submit_payload_never_uses_last_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            cfg = _make_config()
            stub_adapter = _make_stub_lang_adapter()
            stub_test_supply = _make_stub_test_supply(passing=True, cases_passed=1)
            stub_toolchain = _make_stub_toolchain_supply()
            stub_driver = _make_stub_driver()

            def _raw_text_only(*_a: object, **_kw: object) -> tuple[ir_core.FactEnvelope, tuple[ir_core.SystemFnResult, ...], None, str]:
                return (
                    ir_core.seal_envelope("room_runner", "system", ("KP1a",), (), ()),
                    (),
                    None,
                    "# Fake Map In Raw Text",
                )

            with _isolated_trust_root(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (cfg, ())))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_language_adapter", lambda _l: stub_adapter))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_test_supply", lambda _l: stub_test_supply))
                    stack.enter_context(_patch_dep("reharn.adapters.registry", "get_toolchain_supply", lambda _l: stub_toolchain))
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
                    "baseline_test_count": 2,
                    "baseline_fp": "base123",
                },
                sort_keys=True,
            )

            with _isolated_trust_root(xdg):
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

            with _isolated_trust_root(xdg):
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

            with _isolated_trust_root(xdg):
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

            with _isolated_trust_root(xdg):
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

            with _isolated_trust_root(xdg):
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

    def test_private_helper_run_kp1b_attestation_preserved(self) -> None:
        self.assertTrue(hasattr(stage_baseline_map, "_run_kp1b_attestation"))
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            with _isolated_trust_root(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                with _patch_dep(
                    "reharn.units.trust_store_io",
                    "verify_human_attestation",
                    lambda _tr: (True, "APPROVED"),
                ):
                    env, reason = stage_baseline_map._run_kp1b_attestation(
                        trust_root, layout, "# Map\n", "unchecked_scope: x.py (SyntaxError)"
                    )
                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(reason, "APPROVED")
                self.assertTrue(os.path.isfile(layout["events_log"]))
                with open(layout["events_log"], "r", encoding="utf-8") as fh:
                    self.assertIn("kp1b_attestation_context", fh.read())

                with _patch_dep(
                    "reharn.units.trust_store_io",
                    "verify_human_attestation",
                    lambda _tr: (False, "denied"),
                ):
                    denied_env, denied_reason = stage_baseline_map._run_kp1b_attestation(
                        trust_root, layout, "# Map\n", ""
                    )
                self.assertNotEqual(ir_core.resolve_exit_code((denied_env,)), 0)
                self.assertEqual(denied_reason, "denied")

    def test_kp1c_manifest_error_seals_blocking_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            _seed_legacy_repo(legacy)
            bad_cfg = dataclasses.replace(_make_config(), room_driver="invalid_driver")
            baseline_json = json.dumps({"unchecked_scope": []}, sort_keys=True)

            with _isolated_trust_root(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                _write_text(layout["reconstruction_map"], "# Map\n")
                trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep("reharn.core.room_core", "parse_harness_config", lambda _t: (bad_cfg, ())))
                    stack.enter_context(
                        _patch_dep(
                            "reharn.units.trust_store_io",
                            "verify_human_attestation",
                            lambda _tr: (True, "APPROVED"),
                        )
                    )
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertTrue(len(env.findings) > 0)


if __name__ == "__main__":
    unittest.main()
