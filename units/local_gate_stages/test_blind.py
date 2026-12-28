from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

from reharn.core import ir_core, map_core, verify_core
from reharn.core.ir_core import (
    ChainLock,
    FactEnvelope,
    Finding,
    ProbeTrace,
    PublishResult,
    SpotTable,
    UncheckedItem,
)
from reharn.units import local_gate_stages, repo_io

_UNIT_SOURCE = (
    "from __future__ import annotations\n\n\n"
    "def add_one(x: int) -> int:\n"
    "    return x + 1\n"
)

_OVERLAY_UNIT_SOURCE = (
    "from __future__ import annotations\n\n\n"
    "def add_one(x: int) -> int:\n"
    "    result = x + 1\n"
    "    return result\n"
)

_OVERLAY_MUTATED_SOURCE = (
    "from __future__ import annotations\n\n\n"
    "def add_one(x: int) -> int:\n"
    "    step = x + 2\n"
    "    return step - 1\n"
)

_BLIND_TEST_SOURCE = (
    "from __future__ import annotations\n\n"
    "import unittest\n"
    "from pkg import sample\n\n\n"
    "class TestSample(unittest.TestCase):\n"
    "    def test_add_one(self) -> None:\n"
    "        self.assertEqual(sample.add_one(1), 2)\n"
)

_BAD_AST_BLIND_TEST = (
    "from __future__ import annotations\n\n"
    "import unittest\n\n\n"
    "class TestBad(unittest.TestCase):\n"
    "    def test_eval(self) -> None:\n"
    "        self.assertEqual(eval('1 + 1'), 2)\n"
)


def _write(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def _write_bytes(path: str, content: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(content)


def _make_map_md(
    preserve_hash: str,
    unit_sig: str = "def add_one(x: int) -> int:",
    include_cycle: bool = False,
) -> str:
    dep_line = 'depends_on = ["sample"]' if include_cycle else "depends_on = []"
    preserve_block = ""
    if preserve_hash:
        preserve_block = f'"pkg/__init__.py" = "{preserve_hash}"\n'
    return (
        "# Test Map\n\n"
        "```toml\n"
        "[map_meta]\n"
        'version = "0.6.0"\n'
        'baseline_commit = "abc123"\n'
        'scenarios_sha256 = ""\n\n'
        "[target_policy]\n"
        'lang = "python"\n'
        "stdlib_only = true\n"
        "forbid_inline_branch = true\n"
        "default_max_cc = 6\n"
        "default_max_nesting = 3\n"
        "default_max_lines = 25\n"
        "allowed_third_party = []\n"
        "require_load_purity = true\n\n"
        "[tier_policy]\n"
        'tiers = ["core"]\n\n'
        "[tier_policy.allowed_deps]\n"
        'core = ["core"]\n\n'
        "[tier_policy.unit_exceptions]\n\n"
        "[repo_cut.pkg_init]\n"
        'path = "pkg/__init__.py"\n'
        'cut_scope = "preserve"\n'
        'subsystem = "pkg"\n'
        'compat_verdict = "KEEP_COMPAT"\n'
        'rationale = "init"\n\n'
        "[repo_cut.sample]\n"
        'path = "pkg/sample.py"\n'
        'cut_scope = "adapt"\n'
        'subsystem = "pkg"\n'
        'compat_verdict = "KEEP_COMPAT"\n'
        'rationale = "sample"\n\n'
        "[repo_cut.preserve_hashes]\n"
        f"{preserve_block}\n"
        "[unit.sample]\n"
        'unit_id = "sample"\n'
        "order = 1\n"
        'file = "pkg/sample.py"\n'
        'zone = "core"\n'
        'cut_scope = "adapt"\n'
        f"{dep_line}\n"
        "allowed_env = []\n"
        "allowed_meta_imports = []\n"
        'responsibility = "Add one."\n'
        'invariants = ["Returns x + 1"]\n'
        "max_cc = 6\n"
        "max_nesting = 3\n"
        "max_lines = 25\n"
        f'public_signatures = ["{unit_sig}"]\n'
        "```\n"
    )


def _write_baseline(
    metadata_dir: str,
    legacy_root: str,
    baseline_test_count: int = 0,
    test_paths: list[str] | None = None,
    partial_batches: bool = False,
) -> None:
    snap = repo_io.read_repo_snapshot(legacy_root, None)
    plan_obj = {
        "test_paths": test_paths or [],
        "doctest_paths": [],
        "extra_args": [],
        "test_runner": "pytest",
    }
    core_obj = {
        "lang": "python",
        "py_file_count": 2,
        "symbols": ["add_one"],
        "env_signal_count": 0,
        "file_hashes": dict(sorted(snap.file_hashes)),
        "baseline_test_count": baseline_test_count,
        "baseline_test_plan": plan_obj,
    }
    raw = json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    core_obj["baseline_fp"] = ir_core.compute_fingerprint(raw)
    if partial_batches:
        core_obj["partial_batches"] = True
    _write(
        os.path.join(metadata_dir, "surface_baseline.json"),
        json.dumps(core_obj, indent=2, sort_keys=True),
    )


def _create_signed_key(tmp_dir: str) -> tuple[str, bytes]:
    key_path = os.path.join(tmp_dir, "audit_signing.key")
    key_bytes = b"0123456789abcdef0123456789abcdef_secret_key"
    _write_bytes(key_path, key_bytes)
    os.chmod(key_path, 0o600)
    return (key_path, key_bytes)


def _write_signed_receipts(
    run_dir: str,
    map_text: str,
    design_text: str,
    blind_text: str,
    key_bytes: bytes,
    kp4_diff_fp: str | None = None,
) -> None:
    receipts_dir = os.path.join(run_dir, "metadata", "receipts")
    os.makedirs(receipts_dir, exist_ok=True)
    map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    _, _, _, surfaces, units = map_core.parse_structure_map(map_text)
    unit_slice = map_core.slice_unit_order(units, "sample", (), surfaces)
    design_fp = ir_core.compute_fingerprint(design_text.encode("utf-8"))
    test_fp = ir_core.compute_fingerprint(blind_text.encode("utf-8"))

    index: dict[str, object] = {}

    def _add_receipt(
        stage: str,
        scope_id: str,
        scope_name: str,
        fps: dict[str, str],
        citations: list[list[str]],
    ) -> None:
        report = {
            "scope": scope_name,
            "verdict": "PASS",
            "auditor_family": "auditor_fam",
            "target_fingerprints": [[k, v] for k, v in fps.items()],
            "findings": [],
            "citations": citations,
        }
        raw = json.dumps(report, sort_keys=True)
        receipt_file = f"{stage}_{scope_id}.json"
        rpath = os.path.join(receipts_dir, receipt_file)
        _write(rpath, raw)
        rfp = ir_core.compute_fingerprint(raw.encode("utf-8"))
        sig = verify_core.compute_receipt_hmac(
            key_bytes, stage, scope_id, rfp, "builder_fam", "auditor_fam"
        )
        index[f"{stage}:{scope_id}"] = {
            "receipt_file": receipt_file,
            "expected_fp": rfp,
            "builder_family": "builder_fam",
            "auditor_family": "auditor_fam",
            "custody_scheme": "hmac-sha256-v1",
            "hmac_sha256": sig,
        }

    _add_receipt(
        "kp1c",
        "map",
        "KP1c_map",
        {"structure_map.md": map_fp},
        [["structure_map.md", 'version = "0.6.0"']],
    )
    _add_receipt(
        "kp2b",
        "sample",
        "KP2b_unit",
        {
            "slice_fp": unit_slice.slice_fp,
            "design_fp": design_fp,
            "test_fp": test_fp,
        },
        [["design.md", "# Design sample"]],
    )
    if kp4_diff_fp is not None:
        _add_receipt(
            "kp4",
            "kp4",
            "KP4_patch_security",
            {"structure_map.md": map_fp, "kp4.diff": kp4_diff_fp},
            [["structure_map.md", 'version = "0.6.0"']],
        )
    _write(os.path.join(receipts_dir, "index.json"), json.dumps(index, indent=2, sort_keys=True))


def _passing_zone_result(
    spot_table: SpotTable,
    cases_passed: int = 1,
) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    hit_ids = tuple(s[0] for s in spot_table.spots)
    trace = ProbeTrace(
        nonce="n1",
        exit_code=0,
        cases_passed=cases_passed,
        cases_failed=0,
        failure_categories=(),
        fault_origin="none",
        chains=(),
        hit_spots=hit_ids,
        internal_mock=False,
    )
    lock = ChainLock(chains=(), dark_spots=(), mock_cut=False, lock_fp="fp")
    return (0, trace, lock, "", (), ())


def _setup_workspace(tmp_dir: str, blind_source: str = _BLIND_TEST_SOURCE) -> dict[str, str]:
    legacy_root = os.path.join(tmp_dir, "legacy")
    run_dir = os.path.join(tmp_dir, "run")
    overlay_dir = os.path.join(run_dir, "overlay")
    units_dir = os.path.join(run_dir, "units")
    metadata_dir = os.path.join(run_dir, "metadata")

    _write(os.path.join(legacy_root, "pkg", "__init__.py"), "")
    _write(os.path.join(legacy_root, "pkg", "sample.py"), _UNIT_SOURCE)
    _write(os.path.join(overlay_dir, "pkg", "sample.py"), _OVERLAY_UNIT_SOURCE)

    init_hash = ir_core.compute_fingerprint(b"")
    map_text = _make_map_md(init_hash)
    map_path = os.path.join(run_dir, "structure_map.md")
    _write(map_path, map_text)
    design_text = "# Design sample\n"
    _write(os.path.join(units_dir, "sample", "design.md"), design_text)
    _write(os.path.join(units_dir, "sample", "test_blind.py"), blind_source)
    _write_baseline(metadata_dir, legacy_root)
    return {
        "legacy_root": legacy_root,
        "run_dir": run_dir,
        "overlay_dir": overlay_dir,
        "units_dir": units_dir,
        "metadata_dir": metadata_dir,
        "map_path": map_path,
        "map_text": map_text,
        "design_text": design_text,
        "blind_text": blind_source,
    }


def _finding_codes(env: FactEnvelope) -> set[str]:
    return {f.code for f in env.findings}


class TestLocalGateStagesEntry(unittest.TestCase):
    def test_unknown_stage_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            env, text = local_gate_stages.execute_local_gate("kp99", tmp_dir, (("json", "true"),))
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertIn("UNKNOWN_GATE_STAGE", _finding_codes(env))
            data = json.loads(text)
            self.assertFalse(data["ok"])

    def test_missing_legacy_root_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing = os.path.join(tmp_dir, "does_not_exist")
            env, text = local_gate_stages.execute_local_gate("kp1", missing, (("json", "true"),))
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertIn("LEGACY_ROOT_NOT_FOUND", _finding_codes(env))
            self.assertFalse(json.loads(text)["ok"])


class TestLocalGateKP1(unittest.TestCase):
    def test_kp1_valid_map_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            opts = (("run_dir", ws["run_dir"]), ("json", "true"))
            env, text = local_gate_stages.execute_local_gate("kp1", ws["legacy_root"], opts)
            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            payload = json.loads(text)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["details"]["stage"], "kp1")
            self.assertEqual(payload["details"]["unit_count"], "1")

    def test_kp1_missing_preserve_hash_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(ws["map_path"], _make_map_md(preserve_hash=""))
            opts = (("run_dir", ws["run_dir"]), ("json", "true"))
            env, _ = local_gate_stages.execute_local_gate("kp1", ws["legacy_root"], opts)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertIn("PRESERVE_HASH_MISSING", _finding_codes(env))

    def test_kp1_invalid_signature_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(ws["map_path"], _make_map_md(ir_core.compute_fingerprint(b""), unit_sig="def add_one(x):"))
            opts = (("run_dir", ws["run_dir"]), ("json", "true"))
            env, _ = local_gate_stages.execute_local_gate("kp1", ws["legacy_root"], opts)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertIn("INVALID_SIGNATURE", _finding_codes(env))

    def test_kp1_cycle_dag_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(ws["map_path"], _make_map_md(ir_core.compute_fingerprint(b""), include_cycle=True))
            opts = (("run_dir", ws["run_dir"]), ("json", "true"))
            env, _ = local_gate_stages.execute_local_gate("kp1", ws["legacy_root"], opts)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)

    def test_kp1_missing_map_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            os.unlink(ws["map_path"])
            opts = (("run_dir", ws["run_dir"]), ("json", "true"))
            env, _ = local_gate_stages.execute_local_gate("kp1", ws["legacy_root"], opts)
            self.assertIn("MAP_NOT_FOUND", _finding_codes(env))


class TestLocalGateKP3(unittest.TestCase):
    def test_kp3_allow_unverified_receipts_lists_unchecked_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            opts = (
                ("run_dir", ws["run_dir"]),
                ("allow_unverified_receipts", "true"),
                ("json", "true"),
            )

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                spot_table = args[5]
                return _passing_zone_result(spot_table, cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, text = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            payload = json.loads(text)
            self.assertFalse(payload["ok"])
            self.assertIn("unchecked_scope", payload["details"])
            self.assertIn("audit_receipt_custody", payload["details"]["unchecked_scope"])

    def test_kp3_signed_receipts_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _write_signed_receipts(ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes)
            opts = (("run_dir", ws["run_dir"]), ("audit_key", key_path), ("json", "true"))

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, text = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            payload = json.loads(text)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["details"]["blind_passed"], "1")
            self.assertEqual(payload["details"]["zone_dark_count"], "0")

    def test_kp3_audit_key_with_unsandboxed_fails_before_running_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _write_signed_receipts(ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes)
            opts = (
                ("run_dir", ws["run_dir"]),
                ("audit_key", key_path),
                ("allow_unsandboxed", "true"),
                ("json", "true"),
            )
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox") as m_zone:
                env, _ = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            self.assertIn("AUDIT_KEY_UNSANDBOXED_FORBIDDEN", _finding_codes(env))
            m_zone.assert_not_called()

    def test_kp3_preserves_environment_error_fault_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _write_signed_receipts(ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes)
            opts = (("run_dir", ws["run_dir"]), ("audit_key", key_path), ("json", "true"))

            def _env_err_zone(*args: object, **kwargs: object) -> tuple:
                spot_table = args[5]
                trace = ProbeTrace(
                    nonce="n1",
                    exit_code=124,
                    cases_passed=0,
                    cases_failed=0,
                    failure_categories=("timeout", "sandbox_env_error"),
                    fault_origin="environment_error",
                    chains=(),
                    hit_spots=(),
                    internal_mock=False,
                )
                lock = ChainLock(
                    chains=(),
                    dark_spots=tuple(s[0] for s in spot_table.spots),
                    mock_cut=False,
                    lock_fp="fp",
                )
                return (124, trace, lock, "Could not determine home directory", (), ())

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_env_err_zone):
                env, _ = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            codes = _finding_codes(env)
            self.assertIn("SANDBOX_ENVIRONMENT_ERROR", codes)
            self.assertNotIn("BLIND_TEST_FAILED", codes)

    def test_kp3_pre_exec_blind_ast_gate_blocks_before_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir, blind_source=_BAD_AST_BLIND_TEST)
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox") as m_zone:
                env, _ = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            self.assertIn("FORBIDDEN_EVAL_EXEC", _finding_codes(env))
            m_zone.assert_not_called()

    def test_kp3_legacy_root_mutated_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(os.path.join(ws["legacy_root"], "pkg", "sample.py"), _UNIT_SOURCE + "\n# mutated\n")
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, _ = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            self.assertIn("LEGACY_ROOT_MUTATED", _finding_codes(env))

    def test_kp3_unknown_unit_and_invalid_runner_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            env_u, _ = local_gate_stages.execute_local_gate(
                "kp3", ws["legacy_root"], (("run_dir", ws["run_dir"]), ("unit", "nope"), ("json", "true"))
            )
            self.assertIn("UNKNOWN_UNIT", _finding_codes(env_u))
            env_r, _ = local_gate_stages.execute_local_gate(
                "kp3", ws["legacy_root"], (("run_dir", ws["run_dir"]), ("test_runner", "bogus"), ("json", "true"))
            )
            self.assertIn("INVALID_TEST_RUNNER", _finding_codes(env_r))

    def test_kp3_propagates_sandbox_unchecked_and_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _write_signed_receipts(ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes)
            opts = (("run_dir", ws["run_dir"]), ("audit_key", key_path), ("json", "true"))

            def _sb_err_zone(*args: object, **kwargs: object) -> tuple:
                spot_table = args[5]
                trace = ProbeTrace(
                    nonce="n1",
                    exit_code=1,
                    cases_passed=0,
                    cases_failed=0,
                    failure_categories=("sandbox",),
                    fault_origin="environment_error",
                    chains=(),
                    hit_spots=(),
                    internal_mock=False,
                )
                lock = ChainLock(
                    chains=(),
                    dark_spots=tuple(s[0] for s in spot_table.spots),
                    mock_cut=False,
                    lock_fp="fp",
                )
                sb_unch = (UncheckedItem(item="os_sandbox_isolation", reason="clean_dir fallback"),)
                sb_find = (
                    Finding(
                        code="SANDBOX_MOUNT_ERROR",
                        severity="BLOCKING",
                        unit_id="local_sandbox",
                        pointer="/bad_venv",
                        message="invalid mount",
                        suggestion="fix mount",
                    ),
                )
                return (1, trace, lock, "", sb_unch, sb_find)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_sb_err_zone):
                env, text = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            codes = _finding_codes(env)
            self.assertIn("SANDBOX_MOUNT_ERROR", codes)
            self.assertNotIn("BLIND_TEST_FAILED", codes)
            payload = json.loads(text)
            self.assertIn("os_sandbox_isolation", payload["details"]["unchecked_scope"])


class TestLocalGateKP4(unittest.TestCase):
    def test_kp4_non_utf8_overlay_file_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write_bytes(os.path.join(ws["overlay_dir"], "pkg", "bad.bin"), b"\xff\xfe\x80\x81")
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))
            env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("KP4_OVERLAY_NON_UTF8", _finding_codes(env))

    def test_kp4_require_kp4_receipt_blocks_on_stale_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            stale_fp = ir_core.compute_fingerprint(b"stale diff text")
            _write_signed_receipts(
                ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes, kp4_diff_fp=stale_fp
            )
            opts = (
                ("run_dir", ws["run_dir"]),
                ("audit_key", key_path),
                ("require_kp4_receipt", "true"),
                ("json", "true"),
            )

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("AUDIT_RECEIPT_STALE_DIFF", _finding_codes(env))

    def test_kp4_require_kp4_receipt_accepts_live_diff_fp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _, _, cut_plan, _, _ = map_core.parse_structure_map(ws["map_text"])
            with tempfile.TemporaryDirectory() as probe_target:
                applied = repo_io.apply_overlay_as_patch(ws["legacy_root"], ws["overlay_dir"], probe_target, cut_plan)
            self.assertTrue(applied.diff_text.strip())
            live_diff_fp = ir_core.compute_fingerprint(applied.diff_text.encode("utf-8"))
            _write_signed_receipts(
                ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes, kp4_diff_fp=live_diff_fp
            )
            opts = (
                ("run_dir", ws["run_dir"]),
                ("audit_key", key_path),
                ("require_kp4_receipt", "true"),
                ("json", "true"),
            )

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            audit_codes = [c for c in _finding_codes(env) if c.startswith("AUDIT_")]
            self.assertEqual(audit_codes, [])

    def test_kp4_post_signing_overlay_mutation_triggers_stale_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _, _, cut_plan, _, _ = map_core.parse_structure_map(ws["map_text"])
            with tempfile.TemporaryDirectory() as probe_target:
                applied = repo_io.apply_overlay_as_patch(ws["legacy_root"], ws["overlay_dir"], probe_target, cut_plan)
            self.assertTrue(applied.diff_text.strip())
            initial_diff_fp = ir_core.compute_fingerprint(applied.diff_text.encode("utf-8"))
            _write_signed_receipts(
                ws["run_dir"],
                ws["map_text"],
                ws["design_text"],
                ws["blind_text"],
                key_bytes,
                kp4_diff_fp=initial_diff_fp,
            )
            _write(os.path.join(ws["overlay_dir"], "pkg", "sample.py"), _OVERLAY_MUTATED_SOURCE)
            opts = (
                ("run_dir", ws["run_dir"]),
                ("audit_key", key_path),
                ("require_kp4_receipt", "true"),
                ("json", "true"),
            )

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("AUDIT_RECEIPT_STALE_DIFF", _finding_codes(env))

    def test_kp4_batched_replay_propagates_sandbox_unchecked_and_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(os.path.join(ws["legacy_root"], "t_normal.py"), "def test_a(): assert True\n")
            _write_baseline(
                ws["metadata_dir"],
                ws["legacy_root"],
                baseline_test_count=1,
                test_paths=["t_normal.py"],
            )
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                unit_id = args[4]
                spot_table = args[5]
                if unit_id is None:
                    trace = ProbeTrace(
                        nonce="n1",
                        exit_code=1,
                        cases_passed=0,
                        cases_failed=0,
                        failure_categories=("sandbox",),
                        fault_origin="environment_error",
                        chains=(),
                        hit_spots=(),
                        internal_mock=False,
                    )
                    lock = ChainLock(chains=(), dark_spots=(), mock_cut=False, lock_fp="fp")
                    sb_unch = (UncheckedItem(item="replay_sandbox_note", reason="replay fallback"),)
                    sb_find = (
                        Finding(
                            code="SANDBOX_UNAVAILABLE",
                            severity="BLOCKING",
                            unit_id="local_sandbox",
                            pointer="bwrap",
                            message="sandbox unavailable",
                            suggestion="install bwrap",
                        ),
                    )
                    return (1, trace, lock, "", sb_unch, sb_find)
                return _passing_zone_result(spot_table, cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, text = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("SANDBOX_UNAVAILABLE", _finding_codes(env))
            payload = json.loads(text)
            self.assertIn("replay_sandbox_note", payload["details"]["unchecked_scope"])

    def test_kp4_batched_baseline_replay_and_publish_unchecked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(os.path.join(ws["legacy_root"], "t_normal.py"), "def test_a(): assert True\n")
            _write(os.path.join(ws["legacy_root"], "t_pty.py"), "import pexpect\ndef test_b(): assert True\n")
            _write_baseline(
                ws["metadata_dir"],
                ws["legacy_root"],
                baseline_test_count=3,
                test_paths=["t_normal.py", "t_pty.py"],
            )
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))
            replay_calls: list[tuple[str, tuple[str, ...]]] = []

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                unit_id = args[4]
                spot_table = args[5]
                test_plan = args[7]
                trace_mode = str(kwargs.get("trace_mode", "full_chains"))
                if unit_id is None:
                    replay_calls.append((trace_mode, test_plan.test_paths))
                    passed = 2 if "t_normal.py" in test_plan.test_paths else 1
                    return _passing_zone_result(spot_table, cases_passed=passed)
                return _passing_zone_result(spot_table, cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, text = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            payload = json.loads(text)
            self.assertEqual(len(replay_calls), 2)
            self.assertEqual(payload["details"]["baseline_test_count"], "3")
            self.assertEqual(payload["details"]["post_test_count"], "3")
            self.assertEqual(payload["details"]["replay_strategy"], "batched")
            self.assertNotIn("TEST_COUNT_REGRESSION", _finding_codes(env))
            self.assertIn("kp4_publish_gate", payload["details"]["unchecked_scope"])

    def test_kp4_batched_baseline_replay_regression_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(os.path.join(ws["legacy_root"], "t_normal.py"), "def test_a(): assert True\n")
            _write_baseline(
                ws["metadata_dir"],
                ws["legacy_root"],
                baseline_test_count=5,
                test_paths=["t_normal.py"],
            )
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                unit_id = args[4]
                return _passing_zone_result(args[5], cases_passed=2 if unit_id is None else 1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("TEST_COUNT_REGRESSION", _finding_codes(env))

    def test_kp4_publish_gate_failure_emits_blocking_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(os.path.join(ws["run_dir"], "surface_tests", "test_smoke.py"), "def test_ok(): assert True\n")
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))

            fake_driver = mock.MagicMock()
            fake_driver.probe_driver.return_value = ir_core.seal_envelope("probe", "deterministic", ("bwrap",), (), ())
            fake_driver.resolve_runtime_mounts.return_value = ()
            fake_driver.run_publish_steps.return_value = PublishResult(
                passed=False, steps_run=1, exit_code=1, summary="wheel smoke failed"
            )

            fake_tc = mock.MagicMock()
            fake_tc.check_toolchain.return_value = ("/usr/bin/python3", ())
            fake_tc.resolve_supply_mounts.return_value = ()
            fake_tc.build_publish_steps.return_value = (("/usr/bin/python3", "-m", "pip", "check"),)

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with (
                mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone),
                mock.patch("reharn.adapters.registry.get_sandbox_driver", return_value=fake_driver),
                mock.patch("reharn.adapters.registry.get_toolchain_supply", return_value=fake_tc),
            ):
                env, text = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("KP4_PUBLISH_GATE_FAILED", _finding_codes(env))
            self.assertEqual(json.loads(text)["details"]["publish_gate_passed"], "false")

    def test_kp4_target_disjoint_violation_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            bad_target = os.path.join(ws["legacy_root"], "sub_target")
            opts = (
                ("run_dir", ws["run_dir"]),
                ("target_repo", bad_target),
                ("allow_unverified_receipts", "true"),
                ("json", "true"),
            )
            env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("TARGET_DISJOINT_VIOLATION", _finding_codes(env))

    def test_kp3_tampered_baseline_emits_baseline_tampered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            _write(os.path.join(ws["metadata_dir"], "surface_baseline.json"), '{"baseline_fp": "wrong"}')
            opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))

            def _fake_zone(*args: object, **kwargs: object) -> tuple:
                return _passing_zone_result(args[5], cases_passed=1)

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                env, _ = local_gate_stages.execute_local_gate("kp3", ws["legacy_root"], opts)
            self.assertIn("BASELINE_TAMPERED", _finding_codes(env))

    def test_kp4_audit_key_unsandboxed_returns_early_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = _setup_workspace(tmp_dir)
            key_path, key_bytes = _create_signed_key(tmp_dir)
            _write_signed_receipts(ws["run_dir"], ws["map_text"], ws["design_text"], ws["blind_text"], key_bytes)
            opts = (
                ("run_dir", ws["run_dir"]),
                ("audit_key", key_path),
                ("allow_unsandboxed", "true"),
                ("json", "true"),
            )
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox") as m_zone:
                env, text = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
            self.assertIn("AUDIT_KEY_UNSANDBOXED_FORBIDDEN", _finding_codes(env))
            self.assertEqual(json.loads(text)["details"]["stage"], "kp4")
            m_zone.assert_not_called()

    def test_kp4_baseline_replay_failure_and_env_error_findings(self) -> None:
        for fault_origin, expected_code in (
            ("unit_under_test", "KP4_BASELINE_REPLAY_FAILED"),
            ("environment_error", "SANDBOX_ENVIRONMENT_ERROR"),
        ):
            with self.subTest(fault_origin=fault_origin):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    ws = _setup_workspace(tmp_dir)
                    _write(os.path.join(ws["legacy_root"], "t_normal.py"), "def test_a(): assert True\n")
                    _write_baseline(
                        ws["metadata_dir"],
                        ws["legacy_root"],
                        baseline_test_count=1,
                        test_paths=["t_normal.py"],
                    )
                    opts = (("run_dir", ws["run_dir"]), ("allow_unverified_receipts", "true"), ("json", "true"))

                    def _fake_zone(*args: object, **kwargs: object) -> tuple:
                        unit_id = args[4]
                        spot_table = args[5]
                        if unit_id is None:
                            trace = ProbeTrace(
                                nonce="n1",
                                exit_code=1,
                                cases_passed=0,
                                cases_failed=1,
                                failure_categories=("assertion",),
                                fault_origin=fault_origin,
                                chains=(),
                                hit_spots=(),
                                internal_mock=False,
                            )
                            lock = ChainLock(chains=(), dark_spots=(), mock_cut=False, lock_fp="fp")
                            return (1, trace, lock, "replay fail", (), ())
                        return _passing_zone_result(spot_table, cases_passed=1)

                    with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=_fake_zone):
                        env, _ = local_gate_stages.execute_local_gate("kp4", ws["legacy_root"], opts)
                    self.assertIn(expected_code, _finding_codes(env))


if __name__ == "__main__":
    unittest.main()
