"""Blind unittest suite for reharn.units.stage_unit_verify."""

import contextlib
import dataclasses
import json
import os
import tempfile
import unittest
from unittest import mock

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    pipeline_core,
    room_core,
    verify_core,
    zone_chain_core,
)
from reharn.units import repo_io, room_runner, stage_unit_verify, trust_store_io


VALID_UNIT_SOURCE = (
    '"""Pure calc unit."""\n\n'
    "def add(a: int, b: int) -> int:\n"
    "    return a + b\n"
)

VALID_BLIND_TEST = (
    "import unittest\n"
    "from pkg.calc import add\n\n"
    "class TestCalc(unittest.TestCase):\n"
    "    def test_add(self) -> None:\n"
    "        self.assertEqual(add(2, 3), 5)\n"
)

VALID_DESIGN_MD = (
    "# Design: calc\n\n"
    "## Public Signatures\n"
    "- `def add(a: int, b: int) -> int:`\n"
)


@contextlib.contextmanager
def _patch_dep(mod: object, attr: str, replacement: object):
    """Patch external dependency on its owning module."""
    with mock.patch.object(mod, attr, replacement):
        yield


@contextlib.contextmanager
def _temp_xdg_env(xdg_dir: str):
    def _fake_resolve(legacy_root: str) -> tuple[str, str]:
        legacy_real = os.path.realpath(legacy_root)
        repo_id = ir_core.compute_fingerprint(legacy_real.encode("utf-8"))[:16]
        trust_root = os.path.realpath(os.path.join(xdg_dir, "reharn", "trust"))
        if os.path.commonpath([legacy_real, trust_root]) == legacy_real:
            raise ValueError("trust root must be outside legacy_root")
        return (trust_root, repo_id)

    with mock.patch.object(trust_store_io, "resolve_trust_root", _fake_resolve):
        yield


def _make_config(
    *,
    max_audit_attempts: int = 2,
    max_unit_roundtrips: int = 2,
    max_seam_roundtrips: int = 1,
    auditor_family: str = "family_b",
    target_venv: str | None = None,
) -> ir_core.HarnessConfig:
    endpoints = (
        ir_core.ModelEndpoint("architect", "family_a", "https://api.example/v1", "m-a", "REHARN_BUILDER_API_KEY"),
        ir_core.ModelEndpoint("code_builder", "family_a", "https://api.example/v1", "m-a", "REHARN_BUILDER_API_KEY"),
        ir_core.ModelEndpoint("cold_auditor", auditor_family, "https://api.example/v1", "m-b", "REHARN_AUDITOR_API_KEY"),
        ir_core.ModelEndpoint("overall_auditor", auditor_family, "https://api.example/v1", "m-b", "REHARN_AUDITOR_API_KEY"),
    )
    return ir_core.HarnessConfig(
        max_audit_attempts=max_audit_attempts,
        max_unit_roundtrips=max_unit_roundtrips,
        max_seam_roundtrips=max_seam_roundtrips,
        wheelhouse_dir=None,
        endpoints=endpoints,
        network_mode="online",
        network_allowlist=(),
        room_driver="clean_dir",
        target_venv=target_venv,
        max_room_steps=4,
        max_repo_read_bytes=131072,
        http_timeout_sec=30,
    )


def _make_target_policy() -> ir_core.TargetPolicy:
    return ir_core.TargetPolicy(
        lang="python",
        stdlib_only=True,
        forbid_inline_branch=True,
        default_max_cc=6,
        default_max_nesting=3,
        default_max_lines=25,
        allowed_third_party=(),
        require_load_purity=True,
    )


def _make_tier_policy() -> ir_core.TierPolicy:
    return ir_core.TierPolicy(
        tiers=("core",),
        allowed_deps=(("core", ("core",)),),
        unit_exceptions=(),
    )


def _make_unit_contract(
    unit_id: str = "calc",
    depends_on: tuple[str, ...] = (),
    file_path: str = "pkg/calc.py",
) -> ir_core.UnitContract:
    return ir_core.UnitContract(
        unit_id=unit_id,
        order=1,
        file=file_path,
        zone="core",
        cut_scope="reconstruct",
        depends_on=depends_on,
        allowed_env=(),
        allowed_meta_imports=(),
        responsibility="Provide pure integer addition.",
        invariants=("Pure stdlib",),
        max_cc=6,
        max_nesting=3,
        max_lines=25,
        public_signatures=("def add(a: int, b: int) -> int:",),
    )


def _make_design_parser(contract: ir_core.UnitContract):
    def _parse(unit_id: str, slice_fp: str, design_md: str, test_source: str):
        spec = ir_core.DesignSpec(
            unit_id=unit_id,
            slice_fp=slice_fp,
            unit_preamble="Pure calc",
            symbols=(("add", "def add(a: int, b: int) -> int:", "Add two ints", "return a + b"),),
        )
        suite = ir_core.BlindTestSuite(
            unit_id=unit_id,
            slice_fp=slice_fp,
            test_file=f"test_{unit_id}.py",
            test_source=test_source,
            test_fp=ir_core.compute_fingerprint(test_source.encode("utf-8")),
        )
        return spec, suite

    return _parse


def _parse_audit_json(raw_json: str) -> ir_core.AuditReport:
    data = json.loads(raw_json)
    findings = tuple(
        ir_core.Finding(
            code=f["code"],
            severity=f["severity"],
            unit_id=f["unit_id"],
            pointer=f["pointer"],
            message=f["message"],
            suggestion=f["suggestion"],
        )
        for f in data.get("findings", ())
    )
    return ir_core.AuditReport(
        scope=data["scope"],
        verdict=data["verdict"],
        auditor_family=data["auditor_family"],
        target_fingerprints=tuple((k, v) for k, v in data["target_fingerprints"]),
        findings=findings,
        citations=tuple((k, v) for k, v in data["citations"]),
    )


def _audit_report_json(
    *,
    scope: str,
    verdict: str,
    auditor_family: str,
    target_fingerprints: tuple[tuple[str, str], ...],
    citations: tuple[tuple[str, str], ...],
    findings: tuple[dict[str, str], ...] = (),
) -> str:
    return json.dumps(
        {
            "scope": scope,
            "verdict": verdict,
            "auditor_family": auditor_family,
            "target_fingerprints": [[k, v] for k, v in target_fingerprints],
            "findings": list(findings),
            "citations": [[k, v] for k, v in citations],
        },
        sort_keys=True,
    )


def _all_spot_ids(spot_table: ir_core.SpotTable) -> tuple[str, ...]:
    if not spot_table.spots:
        return ()
    for idx in (0, 3):
        candidate = tuple(str(spot[idx]) for spot in spot_table.spots)
        probe = ir_core.ProbeTrace(
            nonce="n",
            exit_code=0,
            cases_passed=1,
            cases_failed=0,
            failure_categories=(),
            fault_origin="none",
            chains=(ir_core.ExecutionChain("c1", "test_add", candidate),),
            hit_spots=candidate,
            internal_mock=False,
        )
        lock = zone_chain_core.seal_chain_lock(spot_table, (probe,))
        if len(lock.dark_spots) == 0:
            return candidate
    return tuple(str(spot[0]) for spot in spot_table.spots)


def _setup_legacy_repo(legacy_root: str) -> tuple[str, str]:
    os.makedirs(os.path.join(legacy_root, "pkg"), exist_ok=True)
    os.makedirs(os.path.join(legacy_root, "tests"), exist_ok=True)
    init_text = "from pkg.calc import add\n__all__ = ['add']\n"
    test_text = VALID_BLIND_TEST
    with open(os.path.join(legacy_root, "pkg", "__init__.py"), "w", encoding="utf-8") as fh:
        fh.write(init_text)
    with open(os.path.join(legacy_root, "pkg", "calc.py"), "w", encoding="utf-8") as fh:
        fh.write(VALID_UNIT_SOURCE)
    with open(os.path.join(legacy_root, "tests", "test_calc.py"), "w", encoding="utf-8") as fh:
        fh.write(test_text)
    with open(os.path.join(legacy_root, "reharn.toml"), "w", encoding="utf-8") as fh:
        fh.write('room_driver = "clean_dir"\n')
    init_hash = ir_core.compute_fingerprint(init_text.encode("utf-8"))
    test_hash = ir_core.compute_fingerprint(test_text.encode("utf-8"))
    return init_hash, test_hash


def _make_cut_plan(init_hash: str, test_hash: str) -> ir_core.RepoCutPlan:
    entries = (
        ir_core.RepoCutEntry("pkg/__init__.py", "preserve", "core", "KEEP_COMPAT", "public init"),
        ir_core.RepoCutEntry("pkg/calc.py", "reconstruct", "core", "KEEP_COMPAT", "rebuild core"),
        ir_core.RepoCutEntry("tests/test_calc.py", "preserve", "tests", "KEEP_COMPAT", "surface test"),
    )
    preserve_hashes = (
        ("pkg/__init__.py", init_hash),
        ("tests/test_calc.py", test_hash),
    )
    return ir_core.RepoCutPlan(entries=entries, preserve_hashes=preserve_hashes)


def _make_surfaces() -> tuple[ir_core.SurfaceEntry, ...]:
    return (
        ir_core.SurfaceEntry("s1", "public_api", "pkg.calc:add", "add two integers", "KEEP_COMPAT"),
    )


def _baseline_json_from_legacy(
    legacy_root: str,
    *,
    extra_removed_export: str | None = None,
    baseline_test_count: int = 0,
) -> str:
    adapter = adapter_registry.get_language_adapter("python")
    snap = repo_io.read_repo_snapshot(legacy_root, None)
    py_files = tuple((p, s) for p, s in snap.files if p.endswith(".py"))
    inv = adapter.extract_public_surface(py_files, "")
    exports = list(inv.exports)
    if extra_removed_export is not None and extra_removed_export not in exports:
        exports.append(extra_removed_export)
    payload = {
        "legacy_fp": ir_core.compute_fingerprint(b"legacy"),
        "surfaces": [dataclasses.asdict(s) for s in _make_surfaces()],
        "surface_tests_fp": ir_core.compute_fingerprint(b"tests"),
        "public_inventory": {
            "exports": exports,
            "signatures": [[k, v] for k, v in inv.signatures],
            "cli_scripts": [[k, v] for k, v in inv.cli_scripts],
            "env_keys": list(inv.env_keys),
        },
        "live_files": ["pkg/__init__.py", "pkg/calc.py"],
        "baseline_fp": ir_core.compute_fingerprint(b"baseline"),
        "unchecked_scope": [],
        "baseline_test_count": baseline_test_count,
    }
    return json.dumps(payload, sort_keys=True)


def _make_fake_venv(tmp_dir: str) -> str:
    venv_dir = os.path.join(tmp_dir, "fake_venv")
    bin_dir = os.path.join(venv_dir, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    py_path = os.path.join(bin_dir, "python")
    with open(py_path, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n")
    return venv_dir


def _seed_kp1c_receipt(
    trust_root: str,
    repo_id: str,
    map_text: str,
    verdict: str = "PASS",
) -> tuple[str, str]:
    map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    kp1c_json = json.dumps(
        {
            "scope": "KP1c_map",
            "verdict": verdict,
            "auditor_family": "anthropic",
            "target_fingerprints": [["structure_map.md", map_fp]],
            "findings": [],
            "citations": [],
        }
    )
    kp1c_fp = trust_store_io.write_audit_receipt(trust_root, repo_id, "KP1c", "map", kp1c_json)
    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
    trust_store_io.write_pipeline_state(
        trust_root,
        repo_id,
        dataclasses.replace(state, active_map_fp=map_fp, kp1c_receipt_fp=kp1c_fp),
    )
    return kp1c_fp, map_fp


class TestStageUnitVerifyStatusAndGuards(unittest.TestCase):
    def test_run_status_positive_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            with _temp_xdg_env(xdg):
                env, text = stage_unit_verify.run_status(legacy)
                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(env.source, "status")
                self.assertTrue(len(text) > 0)
                self.assertEqual(os.listdir(legacy), [])

    def test_run_status_fails_closed_when_trust_inside_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(legacy)
            with _temp_xdg_env(os.path.join(legacy, "trust")):
                with self.assertRaises(ValueError):
                    stage_unit_verify.run_status(legacy)

    def test_run_prepare_and_audit_unit_fails_closed_without_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            with _temp_xdg_env(xdg):
                try:
                    env, _ = stage_unit_verify.run_prepare_and_audit_unit(legacy, "calc")
                    self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                except (FileNotFoundError, ValueError):
                    pass

    def test_run_build_unit_fails_closed_without_kp2b_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            with _temp_xdg_env(xdg):
                try:
                    env, _ = stage_unit_verify.run_build_unit(legacy, "calc")
                    self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                except (FileNotFoundError, ValueError):
                    pass

    def test_run_verify_system_rejects_same_legacy_and_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            with _temp_xdg_env(xdg):
                try:
                    env, _ = stage_unit_verify.run_verify_system(legacy, legacy)
                    self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                except (FileNotFoundError, ValueError):
                    pass


class TestStageUnitVerifyKP2(unittest.TestCase):
    def _run_kp2_scenario(
        self,
        *,
        design_payload: dict[str, str] | None,
        auditor_verdict: str = "PASS",
        auditor_family: str = "family_b",
        max_audit_attempts: int = 2,
        last_text: str = "",
        kp1c_mode: str = "PASS",
    ):
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            init_hash, test_hash = _setup_legacy_repo(legacy)
            with _temp_xdg_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, "calc"))
                map_v1 = "# fake map\n"
                repo_io.write_atomic_text(layout["structure_map"], map_v1)
                if kp1c_mode in ("STALE_MAP_FILE", "STALE_ACTIVE_MAP_FP"):
                    kp1c_fp, _v1_fp = _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict="PASS")
                    map_v2 = "# fake map v2\n"
                    repo_io.write_atomic_text(layout["structure_map"], map_v2)
                    if kp1c_mode == "STALE_ACTIVE_MAP_FP":
                        st = trust_store_io.read_pipeline_state(trust_root, repo_id)
                        trust_store_io.write_pipeline_state(
                            trust_root,
                            repo_id,
                            dataclasses.replace(
                                st,
                                active_map_fp=ir_core.compute_fingerprint(map_v2.encode("utf-8")),
                                kp1c_receipt_fp=kp1c_fp,
                            ),
                        )
                elif kp1c_mode != "MISSING":
                    _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict=kp1c_mode)
                contract = _make_unit_contract()
                cut_plan = _make_cut_plan(init_hash, test_hash)
                surfaces = _make_surfaces()
                config = _make_config(
                    max_audit_attempts=max_audit_attempts,
                    auditor_family=auditor_family,
                )
                seen_roles: list[tuple[str, dict[str, str]]] = []
                transitions: list[tuple[str, tuple[str, ...]]] = []
                real_eval = pipeline_core.evaluate_kp_transition

                def spy_eval(stage: str, envs: tuple[ir_core.FactEnvelope, ...]):
                    transitions.append((stage, tuple(e.source for e in envs)))
                    return real_eval(stage, envs)

                def fake_session(
                    manifest, endpoint, peer_family, room_artifacts, *_args, **_kwargs
                ):
                    art = dict(room_artifacts)
                    seen_roles.append((manifest.role, art))
                    ok_env = ir_core.seal_envelope("room", "system", (manifest.role,), (), ())
                    if manifest.role == "architect":
                        if design_payload is None:
                            return ok_env, (), None, last_text
                        res = ir_core.SystemFnResult(
                            "c1", "submit_unit_design", True, json.dumps(design_payload), ()
                        )
                        return ok_env, (res,), None, ""
                    design_text = art.get("design.md", "")
                    test_text = art.get("test_blind.py", "")
                    slice_obj = json.loads(art.get("unit_slice.json", "{}"))
                    fps = (
                        ("slice_fp", slice_obj.get("slice_fp", "")),
                        ("design_fp", ir_core.compute_fingerprint(design_text.encode("utf-8"))),
                        ("test_fp", ir_core.compute_fingerprint(test_text.encode("utf-8"))),
                    )
                    first_line = design_text.splitlines()[0] if design_text else "x"
                    findings = ()
                    if auditor_verdict != "PASS":
                        findings = (
                            {
                                "code": "AUDIT_ISSUE",
                                "severity": "blocking",
                                "unit_id": "calc",
                                "pointer": "design.md",
                                "message": "needs improvement",
                                "suggestion": "fix design",
                            },
                        )
                    report_json = _audit_report_json(
                        scope="KP2b_unit",
                        verdict=auditor_verdict,
                        auditor_family=endpoint.family,
                        target_fingerprints=fps,
                        citations=(("design.md", first_line),),
                        findings=findings,
                    )
                    res = ir_core.SystemFnResult("c2", "submit_audit_report", True, report_json, ())
                    return ok_env, (res,), None, ""

                with contextlib.ExitStack() as stack:
                    stack.enter_context(
                        _patch_dep(room_core, "parse_harness_config", lambda _t: (config, ()))
                    )
                    stack.enter_context(
                        _patch_dep(
                            map_core,
                            "parse_structure_map",
                            lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                        )
                    )
                    stack.enter_context(
                        _patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",))
                    )
                    stack.enter_context(
                        _patch_dep(map_core, "parse_design_and_blind_suite", _make_design_parser(contract))
                    )
                    stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                    stack.enter_context(_patch_dep(pipeline_core, "evaluate_kp_transition", spy_eval))
                    stack.enter_context(_patch_dep(room_runner, "run_clean_room_session", fake_session))
                    env, msg = stage_unit_verify.run_prepare_and_audit_unit(legacy, "calc")
                    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                    design_exists = os.path.isfile(layout["design_md"])
                    test_exists = os.path.isfile(layout["test_blind_py"])
                    persisted_test = ""
                    if test_exists:
                        with open(layout["test_blind_py"], encoding="utf-8") as fh:
                            persisted_test = fh.read()
                    return env, msg, state, seen_roles, transitions, design_exists, test_exists, persisted_test

    def test_kp2_positive_persists_test_blind_py_key_and_validates_transitions(self) -> None:
        env, _msg, state, seen_roles, transitions, design_ok, test_ok, persisted = self._run_kp2_scenario(
            design_payload={"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST}
        )
        self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertTrue(design_ok)
        self.assertTrue(test_ok)
        self.assertEqual(persisted, VALID_BLIND_TEST)
        self.assertIn("calc", dict(state.kp2b_receipts))
        arch_arts = [arts for role, arts in seen_roles if role == "architect"][0]
        self.assertIn("unit_slice.json", arch_arts)
        aud_arts = [arts for role, arts in seen_roles if role == "cold_auditor"][0]
        self.assertNotIn("decisions.json", aud_arts)
        self.assertIn(("KP2a", ("unit_design",)), transitions)
        self.assertIn(("KP2b", ("cold_unit_audit",)), transitions)

    def test_kp2_positive_accepts_test_source_fallback_key(self) -> None:
        env, _msg, state, _roles, _trans, _dok, test_ok, persisted = self._run_kp2_scenario(
            design_payload={"design_md": VALID_DESIGN_MD, "test_source": VALID_BLIND_TEST}
        )
        self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertTrue(test_ok)
        self.assertEqual(persisted, VALID_BLIND_TEST)
        self.assertIn("calc", dict(state.kp2b_receipts))

    def test_kp2a_negative_empty_test_blind_fails_closed(self) -> None:
        env, _msg, state, _roles, _trans, _dok, test_ok, _persisted = self._run_kp2_scenario(
            design_payload={"design_md": VALID_DESIGN_MD, "test_blind_py": "   \n"}
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertFalse(test_ok)
        self.assertNotIn("calc", dict(state.kp2b_receipts))

    def test_kp2a_negative_never_falls_back_to_raw_last_text(self) -> None:
        env, _msg, state, _roles, _trans, _dok, test_ok, _persisted = self._run_kp2_scenario(
            design_payload=None,
            last_text=json.dumps({"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST}),
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertFalse(test_ok)
        self.assertNotIn("calc", dict(state.kp2b_receipts))

    def test_kp2b_negative_same_model_family_fails_closed(self) -> None:
        env, _msg, state, _roles, _trans, _dok, _tok, _persisted = self._run_kp2_scenario(
            design_payload={"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST},
            auditor_family="family_a",
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertNotIn("calc", dict(state.kp2b_receipts))

    def test_kp2b_negative_exhausted_audit_escalates_human_card(self) -> None:
        env, _msg, state, _roles, _trans, _dok, _tok, _persisted = self._run_kp2_scenario(
            design_payload={"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST},
            auditor_verdict="FAIL",
            max_audit_attempts=2,
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertNotIn("calc", dict(state.kp2b_receipts))
        self.assertTrue(len(state.pending_cards) >= 1)

    def test_kp2_negative_missing_or_reject_kp1c_receipt_fails_closed(self) -> None:
        for kp1c_mode in ("MISSING", "REJECT"):
            env, _msg, state, seen_roles, _trans, _dok, _tok, _persisted = self._run_kp2_scenario(
                design_payload={"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST},
                kp1c_mode=kp1c_mode,
            )
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(any(f.code == "KP1C_RECEIPT_MISSING_OR_INVALID" for f in env.findings))
            self.assertEqual(seen_roles, [])
            self.assertNotIn("calc", dict(state.kp2b_receipts))

    def test_kp2_negative_stale_kp1c_receipt_map_v2_fails_closed(self) -> None:
        for kp1c_mode in ("STALE_MAP_FILE", "STALE_ACTIVE_MAP_FP"):
            env, _msg, state, seen_roles, _trans, _dok, _tok, _persisted = self._run_kp2_scenario(
                design_payload={"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST},
                kp1c_mode=kp1c_mode,
            )
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(any(f.code == "KP1C_RECEIPT_MISSING_OR_INVALID" for f in env.findings))
            self.assertEqual(seen_roles, [])
            self.assertNotIn("calc", dict(state.kp2b_receipts))


class TestStageUnitVerifyKP3(unittest.TestCase):
    def _seed_kp2b_ready_unit(
        self,
        legacy: str,
        contract: ir_core.UnitContract,
        cut_plan: ir_core.RepoCutPlan,
        surfaces: tuple[ir_core.SurfaceEntry, ...],
        sealed_units: tuple[tuple[str, str], ...] = (),
        kp1c_mode: str = "PASS",
    ):
        trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
        layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, contract.unit_id))
        map_v1 = "# map\n"
        repo_io.write_atomic_text(layout["structure_map"], map_v1)
        repo_io.write_atomic_text(layout["design_md"], VALID_DESIGN_MD)
        repo_io.write_atomic_text(layout["test_blind_py"], VALID_BLIND_TEST)
        unit_slice = map_core.slice_unit_order((contract,), contract.unit_id, ("Finding = ...",), surfaces)
        design_fp = ir_core.compute_fingerprint(VALID_DESIGN_MD.encode("utf-8"))
        test_fp = ir_core.compute_fingerprint(VALID_BLIND_TEST.encode("utf-8"))
        receipt_json = _audit_report_json(
            scope="KP2b_unit",
            verdict="PASS",
            auditor_family="family_b",
            target_fingerprints=(
                ("slice_fp", unit_slice.slice_fp),
                ("design_fp", design_fp),
                ("test_fp", test_fp),
            ),
            citations=(("design.md", VALID_DESIGN_MD.splitlines()[0]),),
        )
        receipt_fp = trust_store_io.write_audit_receipt(trust_root, repo_id, "KP2b", contract.unit_id, receipt_json)
        kp1c_fp = None
        map_fp = ir_core.compute_fingerprint(map_v1.encode("utf-8"))
        if kp1c_mode in ("STALE_MAP_FILE", "STALE_ACTIVE_MAP_FP"):
            kp1c_fp, map_fp = _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict="PASS")
            map_v2 = "# map v2\n"
            repo_io.write_atomic_text(layout["structure_map"], map_v2)
            if kp1c_mode == "STALE_ACTIVE_MAP_FP":
                map_fp = ir_core.compute_fingerprint(map_v2.encode("utf-8"))
        elif kp1c_mode != "MISSING":
            kp1c_fp, map_fp = _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict=kp1c_mode)
        state = trust_store_io.read_pipeline_state(trust_root, repo_id)
        new_state = dataclasses.replace(
            state,
            baseline_fp=ir_core.compute_fingerprint(b"baseline"),
            active_map_fp=map_fp,
            kp1c_receipt_fp=kp1c_fp,
            kp2b_receipts=((contract.unit_id, receipt_fp),),
            sealed_units=sealed_units,
        )
        trust_store_io.write_pipeline_state(trust_root, repo_id, new_state)
        return trust_root, repo_id, layout

    def test_kp3_negative_missing_or_reject_kp1c_receipt_fails_closed(self) -> None:
        for kp1c_mode in ("MISSING", "REJECT"):
            with tempfile.TemporaryDirectory() as tmp:
                xdg = os.path.join(tmp, "state")
                legacy = os.path.join(tmp, "legacy")
                os.makedirs(xdg)
                init_hash, test_hash = _setup_legacy_repo(legacy)
                with _temp_xdg_env(xdg):
                    contract = _make_unit_contract()
                    cut_plan = _make_cut_plan(init_hash, test_hash)
                    surfaces = _make_surfaces()
                    trust_root, repo_id, _layout = self._seed_kp2b_ready_unit(
                        legacy, contract, cut_plan, surfaces, kp1c_mode=kp1c_mode
                    )
                    config = _make_config()
                    called: list[int] = []
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                        stack.enter_context(
                            _patch_dep(
                                map_core,
                                "parse_structure_map",
                                lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                            )
                        )
                        stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",)))
                        stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                        stack.enter_context(
                            _patch_dep(room_runner, "run_clean_room_session", lambda *a, **k: called.append(1))
                        )
                        env, _ = stage_unit_verify.run_build_unit(legacy, "calc")
                    self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                    self.assertTrue(any(f.code == "KP1C_RECEIPT_MISSING_OR_INVALID" for f in env.findings))
                    self.assertEqual(called, [])
                    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                    self.assertNotIn("calc", dict(state.sealed_units))

    def test_kp3_negative_stale_kp1c_receipt_map_v2_fails_closed(self) -> None:
        for kp1c_mode in ("STALE_MAP_FILE", "STALE_ACTIVE_MAP_FP"):
            with tempfile.TemporaryDirectory() as tmp:
                xdg = os.path.join(tmp, "state")
                legacy = os.path.join(tmp, "legacy")
                os.makedirs(xdg)
                init_hash, test_hash = _setup_legacy_repo(legacy)
                with _temp_xdg_env(xdg):
                    contract = _make_unit_contract()
                    cut_plan = _make_cut_plan(init_hash, test_hash)
                    surfaces = _make_surfaces()
                    trust_root, repo_id, _layout = self._seed_kp2b_ready_unit(
                        legacy, contract, cut_plan, surfaces, kp1c_mode=kp1c_mode
                    )
                    config = _make_config()
                    called: list[int] = []
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                        stack.enter_context(
                            _patch_dep(
                                map_core,
                                "parse_structure_map",
                                lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                            )
                        )
                        stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",)))
                        stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                        stack.enter_context(
                            _patch_dep(room_runner, "run_clean_room_session", lambda *a, **k: called.append(1))
                        )
                        env, _ = stage_unit_verify.run_build_unit(legacy, "calc")
                    self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                    self.assertTrue(any(f.code == "KP1C_RECEIPT_MISSING_OR_INVALID" for f in env.findings))
                    self.assertEqual(called, [])
                    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                    self.assertNotIn("calc", dict(state.sealed_units))

    def test_kp3_negative_unsealed_upstream_dependency_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            init_hash, test_hash = _setup_legacy_repo(legacy)
            with _temp_xdg_env(xdg):
                dep = _make_unit_contract(unit_id="base_dep", file_path="pkg/base.py")
                contract = _make_unit_contract(unit_id="calc", depends_on=("base_dep",))
                cut_plan = _make_cut_plan(init_hash, test_hash)
                surfaces = _make_surfaces()
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, "calc"))
                map_v1 = "# map\n"
                repo_io.write_atomic_text(layout["structure_map"], map_v1)
                _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict="PASS")
                config = _make_config()
                called = []

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                    stack.enter_context(
                        _patch_dep(
                            map_core,
                            "parse_structure_map",
                            lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (dep, contract)),
                        )
                    )
                    stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ()))
                    stack.enter_context(
                        _patch_dep(room_runner, "run_clean_room_session", lambda *a, **k: called.append(1))
                    )
                    env, _ = stage_unit_verify.run_build_unit(legacy, "calc")
                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(called, [])

    def test_kp3_positive_uses_probe_scratch_and_seals_manifest_outside_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            init_hash, test_hash = _setup_legacy_repo(legacy)
            with _temp_xdg_env(xdg):
                contract = _make_unit_contract()
                cut_plan = _make_cut_plan(init_hash, test_hash)
                surfaces = _make_surfaces()
                trust_root, repo_id, layout = self._seed_kp2b_ready_unit(legacy, contract, cut_plan, surfaces)
                config = _make_config()
                adapter = adapter_registry.get_language_adapter("python")
                spot_table, _, _, _ = adapter.parse_and_map(
                    ((contract.file, VALID_UNIT_SOURCE),),
                    ((contract.file, ()),),
                    _make_target_policy(),
                )
                hit_ids = _all_spot_ids(spot_table)
                observed_manifests: list[tuple[str, bool, dict[str, str]]] = []

                def fake_session(manifest, _ep, _peer, room_artifacts, *_args, **_kwargs):
                    art = dict(room_artifacts)
                    observed_manifests.append((manifest.work_dir, os.path.isdir(manifest.work_dir), art))
                    ok_env = ir_core.seal_envelope("room", "system", ("code_builder",), (), ())
                    res = ir_core.SystemFnResult(
                        "c1", "submit_unit_source", True, json.dumps({"source": VALID_UNIT_SOURCE}), ()
                    )
                    trace = ir_core.ProbeTrace(
                        nonce="n1",
                        exit_code=0,
                        cases_passed=1,
                        cases_failed=0,
                        failure_categories=(),
                        fault_origin="none",
                        chains=(ir_core.ExecutionChain("ch1", "test_add", hit_ids),),
                        hit_spots=hit_ids,
                        internal_mock=False,
                    )
                    return ok_env, (res,), trace, "1 passed"

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                    stack.enter_context(
                        _patch_dep(
                            map_core,
                            "parse_structure_map",
                            lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                        )
                    )
                    stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",)))
                    stack.enter_context(
                        _patch_dep(map_core, "parse_design_and_blind_suite", _make_design_parser(contract))
                    )
                    stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                    stack.enter_context(_patch_dep(room_runner, "run_clean_room_session", fake_session))
                    env, _msg = stage_unit_verify.run_build_unit(legacy, "calc")

                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(len(observed_manifests), 1)
                work_dir, existed, builder_arts = observed_manifests[0]
                self.assertEqual(work_dir, layout["probe_scratch"])
                self.assertTrue(existed)
                self.assertIn("builder_projection.json", builder_arts)
                self.assertNotIn("test_blind.py", builder_arts)
                overlay_file = os.path.join(layout["overlay_dir"], "pkg", "calc.py")
                self.assertTrue(os.path.isfile(overlay_file))
                self.assertTrue(os.path.isfile(layout["build_manifest"]))
                self.assertFalse(os.path.exists(os.path.join(layout["overlay_dir"], ".build_manifest.json")))
                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertIn("calc", dict(state.sealed_units))

    def test_kp3_negative_dark_spot_or_mock_cut_blocks_seal(self) -> None:
        for internal_mock, use_empty_hits in ((False, True), (True, False)):
            with tempfile.TemporaryDirectory() as tmp:
                xdg = os.path.join(tmp, "state")
                legacy = os.path.join(tmp, "legacy")
                os.makedirs(xdg)
                init_hash, test_hash = _setup_legacy_repo(legacy)
                with _temp_xdg_env(xdg):
                    contract = _make_unit_contract()
                    cut_plan = _make_cut_plan(init_hash, test_hash)
                    surfaces = _make_surfaces()
                    trust_root, repo_id, layout = self._seed_kp2b_ready_unit(legacy, contract, cut_plan, surfaces)
                    config = _make_config(max_unit_roundtrips=0)
                    adapter = adapter_registry.get_language_adapter("python")
                    spot_table, _, _, _ = adapter.parse_and_map(
                        ((contract.file, VALID_UNIT_SOURCE),),
                        ((contract.file, ()),),
                        _make_target_policy(),
                    )
                    hit_ids = () if use_empty_hits else _all_spot_ids(spot_table)

                    def fake_session(_manifest, _ep, _peer, _arts, *_args, **_kwargs):
                        ok_env = ir_core.seal_envelope("room", "system", ("code_builder",), (), ())
                        res = ir_core.SystemFnResult(
                            "c1", "submit_unit_source", True, json.dumps({"source": VALID_UNIT_SOURCE}), ()
                        )
                        trace = ir_core.ProbeTrace(
                            nonce="n1",
                            exit_code=0,
                            cases_passed=1,
                            cases_failed=0,
                            failure_categories=(),
                            fault_origin="none",
                            chains=(),
                            hit_spots=hit_ids,
                            internal_mock=internal_mock,
                        )
                        return ok_env, (res,), trace, "1 passed"

                    with contextlib.ExitStack() as stack:
                        stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                        stack.enter_context(
                            _patch_dep(
                                map_core,
                                "parse_structure_map",
                                lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                            )
                        )
                        stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",)))
                        stack.enter_context(
                            _patch_dep(map_core, "parse_design_and_blind_suite", _make_design_parser(contract))
                        )
                        stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                        stack.enter_context(_patch_dep(room_runner, "run_clean_room_session", fake_session))
                        env, _ = stage_unit_verify.run_build_unit(legacy, "calc")

                    self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                    self.assertNotIn("calc", dict(state.sealed_units))
                    self.assertFalse(os.path.exists(os.path.join(layout["overlay_dir"], "pkg", "calc.py")))

    def test_kp3_bounce_architect_loop_reruns_kp2_with_diagnosis_and_seals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            init_hash, test_hash = _setup_legacy_repo(legacy)
            with _temp_xdg_env(xdg):
                contract = _make_unit_contract()
                cut_plan = _make_cut_plan(init_hash, test_hash)
                surfaces = _make_surfaces()
                trust_root, repo_id, layout = self._seed_kp2b_ready_unit(legacy, contract, cut_plan, surfaces)
                config = _make_config(max_unit_roundtrips=2)
                adapter = adapter_registry.get_language_adapter("python")
                spot_table, _, _, _ = adapter.parse_and_map(
                    ((contract.file, VALID_UNIT_SOURCE),),
                    ((contract.file, ()),),
                    _make_target_policy(),
                )
                hit_ids = _all_spot_ids(spot_table)
                role_sequence: list[str] = []
                architect_diagnoses: list[dict[str, object]] = []
                builder_runs = [0]

                def fake_session(manifest, endpoint, _peer, room_artifacts, *_args, **_kwargs):
                    art = dict(room_artifacts)
                    role_sequence.append(manifest.role)
                    ok_env = ir_core.seal_envelope("room", "system", (manifest.role,), (), ())
                    if manifest.role == "code_builder":
                        self.assertNotIn("test_blind.py", art)
                        builder_runs[0] += 1
                        res = ir_core.SystemFnResult(
                            "cb", "submit_unit_source", True, json.dumps({"source": VALID_UNIT_SOURCE}), ()
                        )
                        if builder_runs[0] == 1:
                            fail_trace = ir_core.ProbeTrace(
                                nonce="n1",
                                exit_code=1,
                                cases_passed=0,
                                cases_failed=1,
                                failure_categories=("AssertionError",),
                                fault_origin="blind_test_bug",
                                chains=(),
                                hit_spots=(),
                                internal_mock=False,
                            )
                            return ok_env, (res,), fail_trace, "FAILED test_calc.py::test_add"
                        pass_trace = ir_core.ProbeTrace(
                            nonce="n2",
                            exit_code=0,
                            cases_passed=1,
                            cases_failed=0,
                            failure_categories=(),
                            fault_origin="none",
                            chains=(ir_core.ExecutionChain("ch2", "test_add", hit_ids),),
                            hit_spots=hit_ids,
                            internal_mock=False,
                        )
                        return ok_env, (res,), pass_trace, "1 passed"
                    if manifest.role == "architect":
                        self.assertIn("diagnosis.json", art)
                        architect_diagnoses.append(json.loads(art["diagnosis.json"]))
                        updated_test = VALID_BLIND_TEST + "        self.assertEqual(add(0, 0), 0)\n"
                        res = ir_core.SystemFnResult(
                            "ar",
                            "submit_unit_design",
                            True,
                            json.dumps({"design_md": VALID_DESIGN_MD, "test_blind_py": updated_test}),
                            (),
                        )
                        return ok_env, (res,), None, ""
                    design_text = art["design.md"]
                    test_text = art["test_blind.py"]
                    slice_obj = json.loads(art["unit_slice.json"])
                    fps = (
                        ("slice_fp", slice_obj["slice_fp"]),
                        ("design_fp", ir_core.compute_fingerprint(design_text.encode("utf-8"))),
                        ("test_fp", ir_core.compute_fingerprint(test_text.encode("utf-8"))),
                    )
                    report_json = _audit_report_json(
                        scope="KP2b_unit",
                        verdict="PASS",
                        auditor_family=endpoint.family,
                        target_fingerprints=fps,
                        citations=(("design.md", design_text.splitlines()[0]),),
                    )
                    res = ir_core.SystemFnResult("ca", "submit_audit_report", True, report_json, ())
                    return ok_env, (res,), None, ""

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                    stack.enter_context(
                        _patch_dep(
                            map_core,
                            "parse_structure_map",
                            lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                        )
                    )
                    stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",)))
                    stack.enter_context(
                        _patch_dep(map_core, "parse_design_and_blind_suite", _make_design_parser(contract))
                    )
                    stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                    stack.enter_context(_patch_dep(room_runner, "run_clean_room_session", fake_session))
                    env, _ = stage_unit_verify.run_build_unit(legacy, "calc")

                self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
                self.assertEqual(role_sequence, ["code_builder", "architect", "cold_auditor", "code_builder"])
                self.assertEqual(len(architect_diagnoses), 1)
                diag = architect_diagnoses[0]
                self.assertEqual(diag["unit_id"], "calc")
                self.assertEqual(diag["roundtrip"], 0)
                self.assertIn("FAILED test_calc.py", str(diag["raw_test_summary"]))
                self.assertIn("chain_lock", diag)
                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertIn("calc", dict(state.sealed_units))
                self.assertTrue(os.path.isfile(layout["build_manifest"]))

    def test_kp3_negative_bounce_architect_exhausted_escalates_human_card(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            init_hash, test_hash = _setup_legacy_repo(legacy)
            with _temp_xdg_env(xdg):
                contract = _make_unit_contract()
                cut_plan = _make_cut_plan(init_hash, test_hash)
                surfaces = _make_surfaces()
                trust_root, repo_id, _layout = self._seed_kp2b_ready_unit(legacy, contract, cut_plan, surfaces)
                config = _make_config(max_unit_roundtrips=1)

                def fake_session(manifest, endpoint, _peer, room_artifacts, *_args, **_kwargs):
                    art = dict(room_artifacts)
                    ok_env = ir_core.seal_envelope("room", "system", (manifest.role,), (), ())
                    if manifest.role == "code_builder":
                        res = ir_core.SystemFnResult(
                            "cb", "submit_unit_source", True, json.dumps({"source": VALID_UNIT_SOURCE}), ()
                        )
                        fail_trace = ir_core.ProbeTrace(
                            nonce="n",
                            exit_code=1,
                            cases_passed=0,
                            cases_failed=1,
                            failure_categories=("AssertionError",),
                            fault_origin="blind_test_bug",
                            chains=(),
                            hit_spots=(),
                            internal_mock=False,
                        )
                        return ok_env, (res,), fail_trace, "FAILED persistent bug"
                    if manifest.role == "architect":
                        res = ir_core.SystemFnResult(
                            "ar",
                            "submit_unit_design",
                            True,
                            json.dumps({"design_md": VALID_DESIGN_MD, "test_blind_py": VALID_BLIND_TEST}),
                            (),
                        )
                        return ok_env, (res,), None, ""
                    design_text = art["design.md"]
                    test_text = art["test_blind.py"]
                    slice_obj = json.loads(art["unit_slice.json"])
                    fps = (
                        ("slice_fp", slice_obj["slice_fp"]),
                        ("design_fp", ir_core.compute_fingerprint(design_text.encode("utf-8"))),
                        ("test_fp", ir_core.compute_fingerprint(test_text.encode("utf-8"))),
                    )
                    report_json = _audit_report_json(
                        scope="KP2b_unit",
                        verdict="PASS",
                        auditor_family=endpoint.family,
                        target_fingerprints=fps,
                        citations=(("design.md", design_text.splitlines()[0]),),
                    )
                    res = ir_core.SystemFnResult("ca", "submit_audit_report", True, report_json, ())
                    return ok_env, (res,), None, ""

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                    stack.enter_context(
                        _patch_dep(
                            map_core,
                            "parse_structure_map",
                            lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                        )
                    )
                    stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ("Finding = ...",)))
                    stack.enter_context(
                        _patch_dep(map_core, "parse_design_and_blind_suite", _make_design_parser(contract))
                    )
                    stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                    stack.enter_context(_patch_dep(room_runner, "run_clean_room_session", fake_session))
                    env, _ = stage_unit_verify.run_build_unit(legacy, "calc")

                self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                self.assertNotIn("calc", dict(state.sealed_units))
                self.assertTrue(len(state.pending_cards) >= 1)


class TestStageUnitVerifyKP4(unittest.TestCase):
    def _run_kp4_scenario(
        self,
        *,
        overlay_unit_source: str = VALID_UNIT_SOURCE,
        tamper_preserve_hash: bool = False,
        tamper_manifest_hash: bool = False,
        extra_removed_export: str | None = None,
        zone_dark: bool = False,
        zone_mock_cut: bool = False,
        publish_passed: bool = True,
        audit_verdict: str = "PASS",
        kp1c_mode: str = "PASS",
        baseline_test_count: int = 0,
        zone_cases_passed: int = 1,
        plan_extra_args: tuple[str, ...] = (),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            target = os.path.join(tmp, "target")
            os.makedirs(xdg)
            venv_dir = _make_fake_venv(tmp)
            init_hash, test_hash = _setup_legacy_repo(legacy)
            with _temp_xdg_env(xdg):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
                map_v1 = "# map\n"
                repo_io.write_atomic_text(layout["structure_map"], map_v1)
                overlay_file = os.path.join(layout["overlay_dir"], "pkg", "calc.py")
                repo_io.write_atomic_text(overlay_file, overlay_unit_source)
                unit_hash = ir_core.compute_fingerprint(overlay_unit_source.encode("utf-8"))
                manifest_hash = "0" * 64 if tamper_manifest_hash else unit_hash
                baseline_json = _baseline_json_from_legacy(
                    legacy,
                    extra_removed_export=extra_removed_export,
                    baseline_test_count=baseline_test_count,
                )
                baseline_fp = trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)
                repo_io.write_build_manifest(
                    layout["build_manifest"],
                    (("pkg/calc.py", manifest_hash),),
                    baseline_fp,
                )
                kp1c_fp = None
                map_fp = ir_core.compute_fingerprint(map_v1.encode("utf-8"))
                if kp1c_mode in ("STALE_MAP_FILE", "STALE_ACTIVE_MAP_FP"):
                    kp1c_fp, map_fp = _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict="PASS")
                    map_v2 = "# map v2\n"
                    repo_io.write_atomic_text(layout["structure_map"], map_v2)
                    if kp1c_mode == "STALE_ACTIVE_MAP_FP":
                        map_fp = ir_core.compute_fingerprint(map_v2.encode("utf-8"))
                elif kp1c_mode != "MISSING":
                    kp1c_fp, map_fp = _seed_kp1c_receipt(trust_root, repo_id, map_v1, verdict=kp1c_mode)
                state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                trust_store_io.write_pipeline_state(
                    trust_root,
                    repo_id,
                    dataclasses.replace(
                        state,
                        baseline_fp=baseline_fp,
                        active_map_fp=map_fp,
                        kp1c_receipt_fp=kp1c_fp,
                        sealed_units=(("calc", unit_hash),),
                    ),
                )
                contract = _make_unit_contract()
                cut_plan = _make_cut_plan("f" * 64 if tamper_preserve_hash else init_hash, test_hash)
                surfaces = _make_surfaces()
                config = _make_config(target_venv=venv_dir)
                real_adapter = adapter_registry.get_language_adapter("python")
                real_test_supply = adapter_registry.get_test_supply("python")
                real_toolchain_supply = adapter_registry.get_toolchain_supply("python")
                spot_table, _, _, _ = real_adapter.parse_and_map(
                    ((contract.file, VALID_UNIT_SOURCE),),
                    ((contract.file, ()),),
                    _make_target_policy(),
                )
                hit_ids = () if zone_dark else _all_spot_ids(spot_table)
                probe_manifests: list[ir_core.RoomManifest] = []
                kp4_transitions: list[tuple[str, tuple[str, ...]]] = []
                captured_plans: list[ir_core.TestDiscoveryPlan] = []
                publish_step_calls: list[int] = []
                real_eval = pipeline_core.evaluate_kp_transition

                def spy_eval(stage: str, envs: tuple[ir_core.FactEnvelope, ...]):
                    kp4_transitions.append((stage, tuple(e.source for e in envs)))
                    return real_eval(stage, envs)

                def spy_discover_test_plan(repo_files, config_texts=()):
                    plan = real_test_supply.discover_test_plan(repo_files, config_texts)
                    if plan_extra_args:
                        plan = dataclasses.replace(plan, extra_args=plan_extra_args)
                    return plan

                def spy_build_zone_probe_invocation(
                    repo_root, test_plan, spots, cut_mods, probe_nonce, target_venv
                ):
                    captured_plans.append(test_plan)
                    return real_test_supply.build_zone_probe_invocation(
                        repo_root, test_plan, spots, cut_mods, probe_nonce, target_venv
                    )

                def fake_parse_fd_trace(_fd: bytes, expected_nonce: str, exit_code: int):
                    return ir_core.ProbeTrace(
                        nonce=expected_nonce,
                        exit_code=exit_code,
                        cases_passed=zone_cases_passed,
                        cases_failed=0,
                        failure_categories=(),
                        fault_origin="none",
                        chains=(ir_core.ExecutionChain("kp4", "test_add", hit_ids),),
                        hit_spots=hit_ids,
                        internal_mock=zone_mock_cut,
                    )

                wrapped_test_supply = dataclasses.replace(
                    real_test_supply,
                    discover_test_plan=spy_discover_test_plan,
                    build_zone_probe_invocation=spy_build_zone_probe_invocation,
                    parse_fd_trace=fake_parse_fd_trace,
                )

                def spy_build_publish_steps(
                    target_root, surface_tests_dir, wheelhouse_dir, target_venv, target_policy
                ):
                    publish_step_calls.append(1)
                    return real_toolchain_supply.build_publish_steps(
                        target_root, surface_tests_dir, wheelhouse_dir, target_venv, target_policy
                    )

                wrapped_toolchain_supply = dataclasses.replace(
                    real_toolchain_supply,
                    build_publish_steps=spy_build_publish_steps,
                )

                def fake_probe(manifest, _argv, _stdin, _timeout):
                    probe_manifests.append(manifest)
                    return 0, b"ok", b"", b"{}"

                def fake_publish(_manifest, _steps, _timeout):
                    return ir_core.PublishResult(
                        passed=publish_passed,
                        steps_run=2,
                        exit_code=0 if publish_passed else 1,
                        summary="publish ok" if publish_passed else "wheel smoke failed",
                    )

                def fake_session(manifest, endpoint, _peer, room_artifacts, *_args, **_kwargs):
                    art = dict(room_artifacts)
                    self.assertNotIn("decisions.json", art)
                    diff_text = art.get("patch_diff.txt", "")
                    summary_text = art.get("system_gate_summary.json", "")
                    fps = (
                        ("patch_diff", ir_core.compute_fingerprint(diff_text.encode("utf-8"))),
                        ("system_gate_summary", ir_core.compute_fingerprint(summary_text.encode("utf-8"))),
                    )
                    quote = summary_text[:20] if len(summary_text) >= 20 else summary_text
                    findings = ()
                    if audit_verdict != "PASS":
                        findings = (
                            {
                                "code": "KP4_SECURITY_RISK",
                                "severity": "blocking",
                                "unit_id": "system",
                                "pointer": "patch_diff.txt",
                                "message": "security regression",
                                "suggestion": "remediate",
                            },
                        )
                    report_json = _audit_report_json(
                        scope="KP4_patch_security",
                        verdict=audit_verdict,
                        auditor_family=endpoint.family,
                        target_fingerprints=fps,
                        citations=(("system_gate_summary.json", quote),),
                        findings=findings,
                    )
                    ok_env = ir_core.seal_envelope("room", "system", ("overall_auditor",), (), ())
                    res = ir_core.SystemFnResult("aud", "submit_audit_report", True, report_json, ())
                    return ok_env, (res,), None, ""

                with contextlib.ExitStack() as stack:
                    stack.enter_context(_patch_dep(room_core, "parse_harness_config", lambda _t: (config, ())))
                    stack.enter_context(
                        _patch_dep(
                            map_core,
                            "parse_structure_map",
                            lambda _t: (_make_target_policy(), _make_tier_policy(), cut_plan, surfaces, (contract,)),
                        )
                    )
                    stack.enter_context(_patch_dep(map_core, "parse_ir_definitions", lambda _t: ()))
                    stack.enter_context(
                        _patch_dep(adapter_registry, "get_test_supply", lambda _lang: wrapped_test_supply)
                    )
                    stack.enter_context(
                        _patch_dep(adapter_registry, "get_toolchain_supply", lambda _lang: wrapped_toolchain_supply)
                    )
                    stack.enter_context(_patch_dep(verify_core, "parse_audit_report", _parse_audit_json))
                    stack.enter_context(_patch_dep(pipeline_core, "evaluate_kp_transition", spy_eval))
                    stack.enter_context(_patch_dep(room_runner, "run_room_probe", fake_probe))
                    stack.enter_context(_patch_dep(room_runner, "run_room_publish", fake_publish))
                    stack.enter_context(_patch_dep(room_runner, "run_clean_room_session", fake_session))
                    env, msg = stage_unit_verify.run_verify_system(legacy, target)
                    final_state = trust_store_io.read_pipeline_state(trust_root, repo_id)
                    return (
                        env,
                        msg,
                        final_state,
                        probe_manifests,
                        kp4_transitions,
                        venv_dir,
                        captured_plans,
                        publish_step_calls,
                    )

    def test_kp4_positive_all_7_gates_pass_and_seal_receipt(self) -> None:
        (
            env,
            _msg,
            state,
            probe_manifests,
            transitions,
            venv_dir,
            captured_plans,
            publish_step_calls,
        ) = self._run_kp4_scenario(
            baseline_test_count=1,
            zone_cases_passed=1,
            plan_extra_args=("--doctest-modules",),
        )
        self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNotNone(state.kp4_receipt_fp)
        kp4_calls = [sources for stage, sources in transitions if stage == "KP4"]
        self.assertEqual(len(kp4_calls), 1)
        self.assertEqual(
            set(kp4_calls[0]),
            {"preserve", "manifest_policy", "zone", "public_surface", "handoff", "publish", "cold_audit"},
        )
        self.assertEqual(len(probe_manifests), 1)
        mount_paths = [m.source_path for m in probe_manifests[0].mounts if m.read_only]
        self.assertTrue(any(os.path.realpath(venv_dir) == os.path.realpath(p) for p in mount_paths))
        self.assertEqual(len(captured_plans), 1)
        self.assertEqual(captured_plans[0].extra_args, ("--doctest-modules",))
        self.assertEqual(len(publish_step_calls), 1)

    def test_kp4_negative_test_count_regression_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(
            baseline_test_count=5,
            zone_cases_passed=3,
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)
        self.assertTrue(any(f.code == "TEST_COUNT_REGRESSION" for f in env.findings))

    def test_kp4_negative_preserve_mismatch_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(tamper_preserve_hash=True)
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_unchecked_cut_path_emits_KP4_UNCHECKED_CUT_PATH(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(
            overlay_unit_source="def add(:\n    return 1\n"
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)
        self.assertTrue(any(f.code == "KP4_UNCHECKED_CUT_PATH" for f in env.findings))

    def test_kp4_negative_manifest_hash_mismatch_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(tamper_manifest_hash=True)
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_zone_dark_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(zone_dark=True)
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_zone_mock_cut_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(zone_mock_cut=True)
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_public_surface_removed_export_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(
            extra_removed_export="legacy_removed_api"
        )
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_handoff_signature_mismatch_blocks(self) -> None:
        bad_sig_src = '"""Wrong sig."""\n\ndef add(x: str) -> str:\n    return x\n'
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(overlay_unit_source=bad_sig_src)
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_publish_gate_failure_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(publish_passed=False)
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_cold_audit_reject_blocks(self) -> None:
        env, _msg, state, _pm, _tr, _vd, _cp, _ps = self._run_kp4_scenario(audit_verdict="FAIL")
        self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
        self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_missing_or_reject_kp1c_receipt_fails_closed(self) -> None:
        for kp1c_mode in ("MISSING", "REJECT"):
            env, _msg, state, probe_manifests, _tr, _vd, _cp, _ps = self._run_kp4_scenario(kp1c_mode=kp1c_mode)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(any(f.code == "KP1C_RECEIPT_MISSING_OR_INVALID" for f in env.findings))
            self.assertEqual(probe_manifests, [])
            self.assertIsNone(state.kp4_receipt_fp)

    def test_kp4_negative_stale_kp1c_receipt_map_v2_fails_closed(self) -> None:
        for kp1c_mode in ("STALE_MAP_FILE", "STALE_ACTIVE_MAP_FP"):
            env, _msg, state, probe_manifests, _tr, _vd, _cp, _ps = self._run_kp4_scenario(kp1c_mode=kp1c_mode)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(any(f.code == "KP1C_RECEIPT_MISSING_OR_INVALID" for f in env.findings))
            self.assertEqual(probe_manifests, [])
            self.assertIsNone(state.kp4_receipt_fp)


if __name__ == "__main__":
    unittest.main()
