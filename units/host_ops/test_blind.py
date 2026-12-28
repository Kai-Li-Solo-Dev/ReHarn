from __future__ import annotations

import ast
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from reharn.core.ir_core import FactEnvelope, Finding, seal_envelope
from reharn.core.room_core import parse_harness_config
from reharn.units.host_ops import (
    run_host_doctor,
    run_host_init,
    run_role_packet,
)

_FORBIDDEN_IMPORTS = frozenset({
    "model_gateway",
    "room_runner",
    "local_gates",
    "stage_baseline_map",
    "stage_unit_verify",
    "cli",
    "tempfile",
})

_FORBIDDEN_IMPORT_PREFIXES = (
    "reharn.adapters.sandbox",
    "reharn.adapters.lang",
)

_TARGET_POLICY_KEYS = (
    "[target_policy]",
    "lang",
    "stdlib_only",
    "forbid_inline_branch",
    "default_max_cc",
    "default_max_nesting",
    "default_max_lines",
    "allowed_third_party",
    "require_load_purity",
)

_EXPECTED_API_ROLES = frozenset({
    "restructure_agent",
    "architect",
    "code_builder",
    "overall_auditor",
    "cold_auditor",
})


class _FakeSandboxDriver:
    def __init__(self, probe_envelope: FactEnvelope) -> None:
        self._probe_envelope = probe_envelope

    def probe_driver(self, driver_name: str) -> FactEnvelope:
        return self._probe_envelope


def _write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_valid_structure_map(unit_file: str) -> str:
    return (
        "# Structure Map\n\n"
        "```toml\n"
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
        'tiers = ["unit"]\n\n'
        "[tier_policy.allowed_deps]\n"
        'unit = ["unit"]\n\n'
        "[unit.sample_unit]\n"
        'unit_id = "sample_unit"\n'
        "order = 1\n"
        f'file = "{unit_file}"\n'
        'zone = "unit"\n'
        'cut_scope = "adapt"\n'
        "depends_on = []\n"
        "allowed_env = []\n"
        "allowed_meta_imports = []\n"
        'responsibility = "Sample unit."\n'
        "invariants = []\n"
        "max_cc = 6\n"
        "max_nesting = 3\n"
        "max_lines = 25\n"
        'public_signatures = ["def f() -> int:"]\n'
        "```\n"
    )


def _init_git_repo(repo_dir: pathlib.Path) -> None:
    _write_text(repo_dir / "README.md", "hello\n")
    subprocess.run(
        ["git", "-C", str(repo_dir), "init", "-q"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "add", "README.md"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"],
        check=True,
        capture_output=True,
    )


def _create_run_fixture(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    legacy_dir = root / "legacy_repo"
    run_dir = root / "run_dir"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    _write_text(legacy_dir / "pkg" / "sample_unit.py", "def f() -> int:\n    return 1\n")
    _write_text(run_dir / "structure_map.md", "# Map\n")
    _write_text(run_dir / "surface_baseline.json", '{"surfaces": []}\n')
    _write_text(run_dir / "decisions.json", '[{"id": "d1"}]\n')
    _write_text(run_dir / "decisions.json.bak", '[{"id": "d1"}]\n')
    _write_text(run_dir / "metadata" / "kp4.diff", "--- a/x\n+++ b/x\n")
    unit_dir = run_dir / "units" / "sample_unit"
    _write_text(unit_dir / "design.md", "# Design\n")
    blind_file = unit_dir / "test_blind.py"
    _write_text(blind_file, "def test_secret():\n    assert True\n")
    _write_text(unit_dir / "test_blind.py.bak", "backup\n")
    _write_text(unit_dir / ".test_blind.py.swp", "swap\n")
    os.symlink(str(blind_file), str(unit_dir / "notes.txt"))
    _write_text(
        unit_dir / "__pycache__" / "test_blind.cpython-312.pyc",
        "pyc-bytes",
    )
    return (legacy_dir, run_dir)


def _extract_details_map(receipt_json: str) -> dict[str, str]:
    parsed = json.loads(receipt_json)
    details = parsed.get("details", {})
    if isinstance(details, dict):
        return {str(k): str(v) for k, v in details.items()}
    return {str(k): str(v) for k, v in details}


class TestHostOpsAstIsolation(unittest.TestCase):
    def _host_ops_ast(self) -> ast.Module:
        import reharn.units.host_ops as mod

        src_path = pathlib.Path(mod.__file__ or "")
        self.assertTrue(src_path.is_file(), "host_ops.py source must exist")
        return ast.parse(src_path.read_text(encoding="utf-8"))

    def test_no_forbidden_imports_or_direct_adapter_imports(self) -> None:
        tree = self._host_ops_ast()
        imported: set[str] = set()
        full_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    full_modules.add(alias.name)
                    imported.update(alias.name.split("."))
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    full_modules.add(node.module)
                    imported.update(node.module.split("."))
                for alias in node.names:
                    imported.add(alias.name)
        overlap = imported.intersection(_FORBIDDEN_IMPORTS)
        self.assertEqual(overlap, set(), f"forbidden imports found: {overlap}")
        for mod_name in full_modules:
            for prefix in _FORBIDDEN_IMPORT_PREFIXES:
                self.assertFalse(
                    mod_name.startswith(prefix),
                    f"direct adapter import forbidden: {mod_name}",
                )

    def test_no_inline_ifexp_or_open_calls(self) -> None:
        tree = self._host_ops_ast()
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.IfExp, "ast.IfExp is forbidden")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotEqual(node.func.id, "open", "builtin open() is forbidden")

    def test_static_env_discipline(self) -> None:
        tree = self._host_ops_ast()
        parent_map: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parent_map[child] = parent
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr == "environ"
            ):
                parent = parent_map.get(node)
                self.assertIsInstance(
                    parent,
                    ast.Attribute,
                    "bare os.environ is forbidden; use os.environ.get('PATH', '')",
                )
                self.assertEqual(parent.attr, "get")
                grandparent = parent_map.get(parent)
                self.assertIsInstance(grandparent, ast.Call)
                self.assertGreaterEqual(len(grandparent.args), 1)
                first_arg = grandparent.args[0]
                self.assertIsInstance(first_arg, ast.Constant)
                self.assertEqual(first_arg.value, "PATH")


class TestRunRolePacket(unittest.TestCase):
    def test_kp3_physically_omits_test_blind_variants_symlinks_and_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("role"), "code_builder")
            self.assertEqual(details.get("stage"), "KP3")
            read_only = details.get("read_only_files", "")
            self.assertIn("design.md", read_only)
            self.assertNotIn("test_blind.py", read_only)
            self.assertNotIn("test_blind.py.bak", read_only)
            self.assertNotIn(".test_blind.py.swp", read_only)
            self.assertNotIn("test_blind.cpython-312.pyc", read_only)
            self.assertNotIn("notes.txt", read_only)
            self.assertNotIn("decisions.json", read_only)
            self.assertNotIn("decisions.json.bak", read_only)
            self.assertIn("blindness_contract", details)
            self.assertIn("denied_artifacts", details)
            blind_abs = str(run_dir / "units" / "sample_unit" / "test_blind.py")
            self.assertNotIn(blind_abs, receipt)

    def test_kp3_omits_kp4_diff_and_surface_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertIn("structure_map.md", read_only)
            self.assertIn("design.md", read_only)
            self.assertNotIn("kp4.diff", read_only)
            self.assertNotIn("surface_baseline.json", read_only)
            self.assertNotIn("test_blind.py", read_only)
            self.assertNotIn("decisions.json", read_only)
            self.assertNotIn("kp4.diff", receipt)
            self.assertNotIn("surface_baseline.json", receipt)

    def test_kp1a_includes_surface_baseline_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (("run-dir", str(run_dir)), ("json", "true"))
            env, receipt = run_role_packet("kp1a", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("role"), "restructure_agent")
            self.assertEqual(details.get("stage"), "KP1a")
            read_only = details.get("read_only_files", "")
            self.assertIn("surface_baseline.json", read_only)

    def test_kp3_symlink_design_to_test_blind_is_stripped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            unit_dir = run_dir / "units" / "sample_unit"
            design_path = unit_dir / "design.md"
            design_path.unlink()
            os.symlink(str(unit_dir / "test_blind.py"), str(design_path))
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertNotIn("test_blind.py", read_only)
            self.assertNotIn("design.md", read_only)

    def test_legacy_file_valid_in_tree_is_included(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            _write_text(
                run_dir / "structure_map.md",
                _build_valid_structure_map("pkg/sample_unit.py"),
            )
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertIn("sample_unit.py", read_only)

    def test_large_map_and_legacy_file_included(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            large_map = _build_valid_structure_map("pkg/sample_unit.py") + (
                "\n<!-- " + ("x" * 300_000) + " -->\n"
            )
            large_legacy = "def f() -> int:\n    return 1\n# " + ("y" * 300_000) + "\n"
            _write_text(run_dir / "structure_map.md", large_map)
            _write_text(legacy_dir / "pkg" / "sample_unit.py", large_legacy)
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertIn("structure_map.md", read_only)
            self.assertIn("sample_unit.py", read_only)

    def test_legacy_file_traversal_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir = _create_run_fixture(root)
            outside_file = root / "outside_secret.py"
            _write_text(outside_file, "SECRET = 'top-secret'\n")
            _write_text(
                run_dir / "structure_map.md",
                _build_valid_structure_map("../outside_secret.py"),
            )
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertNotIn("outside_secret.py", read_only)
            self.assertNotIn("outside_secret.py", receipt)

    def test_legacy_file_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir = _create_run_fixture(root)
            outside_file = root / "outside_target.py"
            _write_text(outside_file, "SECRET = 'escaped'\n")
            escape_link = legacy_dir / "pkg" / "escape_link.py"
            os.symlink(str(outside_file), str(escape_link))
            _write_text(
                run_dir / "structure_map.md",
                _build_valid_structure_map("pkg/escape_link.py"),
            )
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertNotIn("escape_link.py", read_only)
            self.assertNotIn("outside_target.py", read_only)
            self.assertNotIn("outside_target.py", receipt)

    def test_legacy_file_denylisted_secret_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            _write_text(legacy_dir / ".env", "API_KEY=secret\n")
            _write_text(
                run_dir / "structure_map.md",
                _build_valid_structure_map(".env"),
            )
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            read_only = details.get("read_only_files", "")
            self.assertNotIn(".env", read_only)

    def test_kp2b_includes_test_blind_and_omits_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "true"),
            )
            env, receipt = run_role_packet("kp2b", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("role"), "cold_auditor")
            self.assertEqual(details.get("stage"), "KP2b")
            read_only = details.get("read_only_files", "")
            self.assertIn("design.md", read_only)
            self.assertIn("test_blind.py", read_only)
            self.assertNotIn("decisions.json", read_only)
            self.assertNotIn("decisions.json.bak", read_only)

    def test_kp1c_and_kp4_include_expected_files_and_omit_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (("run-dir", str(run_dir)), ("json", "true"))

            env_1c, receipt_1c = run_role_packet("kp1c", str(legacy_dir), opts)
            self.assertEqual(env_1c.findings, ())
            details_1c = _extract_details_map(receipt_1c)
            self.assertEqual(details_1c.get("stage"), "KP1c")
            ro_1c = details_1c.get("read_only_files", "")
            self.assertIn("structure_map.md", ro_1c)
            self.assertNotIn("decisions.json", ro_1c)
            self.assertNotIn("decisions.json.bak", ro_1c)

            env_4, receipt_4 = run_role_packet("kp4", str(legacy_dir), opts)
            self.assertEqual(env_4.findings, ())
            details_4 = _extract_details_map(receipt_4)
            self.assertEqual(details_4.get("stage"), "KP4")
            ro_4 = details_4.get("read_only_files", "")
            self.assertIn("structure_map.md", ro_4)
            self.assertIn("kp4.diff", ro_4)
            self.assertNotIn("decisions.json", ro_4)
            self.assertNotIn("decisions.json.bak", ro_4)

    def test_canonical_mode_without_run_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir = root / "legacy_repo"
            legacy_dir.mkdir(parents=True, exist_ok=True)
            map_file = root / "custom_map.md"
            _write_text(map_file, "# Canonical Map\n")
            opts = (("map", str(map_file)), ("json", "true"))
            env, receipt = run_role_packet("kp1c", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("stage"), "KP1c")
            self.assertIn("custom_map.md", details.get("read_only_files", ""))

    def test_invalid_unit_id_traversal_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            for bad_unit in ("../escape", "a/b", "a\\b"):
                opts = (
                    ("run-dir", str(run_dir)),
                    ("unit", bad_unit),
                    ("json", "true"),
                )
                env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
                blocking = [f for f in env.findings if f.severity == "BLOCKING"]
                self.assertTrue(blocking, f"bad unit_id {bad_unit!r} must fail closed")
                self.assertFalse(json.loads(receipt).get("ok"))

    def test_kp3_without_unit_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (("run-dir", str(run_dir)), ("json", "true"))
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            blocking = [f for f in env.findings if f.severity == "BLOCKING"]
            self.assertTrue(blocking, "missing --unit for kp3 must fail closed")
            parsed = json.loads(receipt)
            self.assertFalse(parsed.get("ok"))

    def test_text_receipt_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy_dir, run_dir = _create_run_fixture(pathlib.Path(tmp))
            opts = (
                ("run-dir", str(run_dir)),
                ("unit", "sample_unit"),
                ("json", "false"),
            )
            env, receipt = run_role_packet("kp3", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            self.assertIn("code_builder", receipt)
            blind_abs = str(run_dir / "units" / "sample_unit" / "test_blind.py")
            self.assertNotIn(blind_abs, receipt)


class TestRunHostDoctor(unittest.TestCase):
    def test_clean_git_repo_and_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = pathlib.Path(tmp) / "clean_repo"
            _init_git_repo(repo_dir)
            env, receipt = run_host_doctor(
                (("legacy-repo", str(repo_dir)), ("json", "true"))
            )
            codes = {f.code for f in env.findings}
            self.assertNotIn("DOCTOR_LEGACY_DIRTY", codes)
            parsed = json.loads(receipt)
            self.assertEqual(parsed.get("command"), "doctor")
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("legacy_git_clean"), "true")

    def test_dirty_git_repo_emits_blocking_finding_without_mutating(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = pathlib.Path(tmp) / "dirty_repo"
            _init_git_repo(repo_dir)
            dirty_file = repo_dir / "untracked.txt"
            _write_text(dirty_file, "dirty\n")
            env, receipt = run_host_doctor(
                (("legacy-repo", str(repo_dir)), ("json", "true"))
            )
            dirty_findings = [
                f for f in env.findings if f.code == "DOCTOR_LEGACY_DIRTY"
            ]
            self.assertTrue(dirty_findings, "dirty repo must emit DOCTOR_LEGACY_DIRTY")
            self.assertEqual(dirty_findings[0].severity, "BLOCKING")
            self.assertTrue(dirty_file.is_file(), "doctor must never mutate legacy_root")
            parsed = json.loads(receipt)
            self.assertFalse(parsed.get("ok"))

    def test_uv_standalone_venv_flags_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            uv_py = (
                root
                / ".local"
                / "share"
                / "uv"
                / "python"
                / "cpython-3.12"
                / "bin"
                / "python3"
            )
            _write_text(uv_py, "#!/bin/sh\n")
            venv_dir = root / "venv"
            (venv_dir / "bin").mkdir(parents=True, exist_ok=True)
            os.symlink(str(uv_py), str(venv_dir / "bin" / "python"))
            env, receipt = run_host_doctor(
                (("venv", str(venv_dir)), ("json", "true"))
            )
            uv_findings = [
                f
                for f in env.findings
                if "uv" in f.code.lower() or "uv" in f.message.lower()
            ]
            self.assertTrue(
                uv_findings,
                "standalone uv CPython symlink must emit warning/blocking finding",
            )
            self.assertIn(uv_findings[0].severity, ("WARNING", "BLOCKING"))
            parsed = json.loads(receipt)
            self.assertEqual(parsed.get("command"), "doctor")

    def test_bwrap_smoke_failed_reports_failed_status_and_ok_false(self) -> None:
        smoke_finding = Finding(
            code="DRIVER_SMOKE_FAILED",
            severity="BLOCKING",
            unit_id="room_driver",
            pointer="bwrap",
            message="bwrap smoke test failed: userns denied",
            suggestion="enable unprivileged user namespaces or adjust AppArmor profile",
        )
        probe_env = seal_envelope(
            "room_driver.probe",
            "SANDBOX_PROBE",
            ("bwrap",),
            (),
            (smoke_finding,),
        )
        fake_driver = _FakeSandboxDriver(probe_env)
        with patch("reharn.units.host_ops.get_sandbox_driver", return_value=fake_driver):
            env, receipt = run_host_doctor((("json", "true"),))
        parsed = json.loads(receipt)
        details = _extract_details_map(receipt)
        self.assertEqual(details.get("bwrap"), "failed")
        self.assertFalse(parsed.get("ok"))
        self.assertIn("DRIVER_SMOKE_FAILED", {f.code for f in env.findings})

    def test_bwrap_unavailable_reports_missing_status_and_ok_false(self) -> None:
        unavail_finding = Finding(
            code="DRIVER_UNAVAILABLE",
            severity="BLOCKING",
            unit_id="room_driver",
            pointer="bwrap",
            message="bwrap executable not found on PATH",
            suggestion="install bubblewrap (bwrap)",
        )
        probe_env = seal_envelope(
            "room_driver.probe",
            "SANDBOX_PROBE",
            ("bwrap",),
            (),
            (unavail_finding,),
        )
        fake_driver = _FakeSandboxDriver(probe_env)
        with patch("reharn.units.host_ops.get_sandbox_driver", return_value=fake_driver):
            env, receipt = run_host_doctor((("json", "true"),))
        parsed = json.loads(receipt)
        details = _extract_details_map(receipt)
        self.assertEqual(details.get("bwrap"), "missing")
        self.assertFalse(parsed.get("ok"))
        self.assertIn("DRIVER_UNAVAILABLE", {f.code for f in env.findings})

    def test_bwrap_ok_when_probe_returns_no_blocking_findings(self) -> None:
        probe_env = seal_envelope(
            "room_driver.probe",
            "SANDBOX_PROBE",
            ("bwrap",),
            (),
            (),
        )
        fake_driver = _FakeSandboxDriver(probe_env)
        with patch("reharn.units.host_ops.get_sandbox_driver", return_value=fake_driver):
            env, receipt = run_host_doctor((("json", "true"),))
        parsed = json.loads(receipt)
        details = _extract_details_map(receipt)
        self.assertEqual(details.get("bwrap"), "ok")
        bwrap_blocking = [
            f
            for f in env.findings
            if f.severity == "BLOCKING"
            and f.code in ("DRIVER_SMOKE_FAILED", "DRIVER_UNAVAILABLE", "DOCTOR_BWRAP_UNAVAILABLE")
        ]
        self.assertEqual(bwrap_blocking, [])
        if details.get("trust_root_writable") == "true":
            self.assertTrue(parsed.get("ok"))

    def test_bwrap_smoke_failed_takes_precedence_over_other_blocking_findings(self) -> None:
        findings = (
            Finding(
                code="DRIVER_UNAVAILABLE",
                severity="BLOCKING",
                unit_id="room_driver",
                pointer="bwrap",
                message="other error",
                suggestion="check bwrap",
            ),
            Finding(
                code="DRIVER_SMOKE_FAILED",
                severity="BLOCKING",
                unit_id="room_driver",
                pointer="bwrap",
                message="smoke failed",
                suggestion="enable userns",
            ),
        )
        probe_env = seal_envelope(
            "room_driver.probe",
            "SANDBOX_PROBE",
            ("bwrap",),
            (),
            findings,
        )
        fake_driver = _FakeSandboxDriver(probe_env)
        with patch("reharn.units.host_ops.get_sandbox_driver", return_value=fake_driver):
            _env, receipt = run_host_doctor((("json", "true"),))
        parsed = json.loads(receipt)
        details = _extract_details_map(receipt)
        self.assertEqual(details.get("bwrap"), "failed")
        self.assertFalse(parsed.get("ok"))

    def test_bwrap_probe_exception_reports_missing_and_ok_false(self) -> None:
        with patch(
            "reharn.units.host_ops.get_sandbox_driver",
            side_effect=RuntimeError("driver registry error"),
        ):
            env, receipt = run_host_doctor((("json", "true"),))
        parsed = json.loads(receipt)
        details = _extract_details_map(receipt)
        self.assertEqual(details.get("bwrap"), "missing")
        self.assertFalse(parsed.get("ok"))
        self.assertIn("DOCTOR_BWRAP_UNAVAILABLE", {f.code for f in env.findings})


class TestRunHostInit(unittest.TestCase):
    def test_host_agent_mode_no_target_policy_keys(self) -> None:
        env, receipt = run_host_init((("mode", "host_agent"), ("json", "true")))
        self.assertEqual(env.findings, ())
        parsed = json.loads(receipt)
        self.assertTrue(parsed.get("ok"))
        details = _extract_details_map(receipt)
        template = details.get("template", "")
        self.assertIn("host_agent", template)
        for forbidden_key in _TARGET_POLICY_KEYS:
            self.assertNotIn(forbidden_key, template)
        _cfg, cfg_findings = parse_harness_config(template)
        self.assertEqual(cfg_findings, (), f"host_agent template failed parse_harness_config: {cfg_findings}")

    def test_api_mode_no_target_policy_keys_and_parses_cleanly(self) -> None:
        env, receipt = run_host_init((("mode", "api"), ("json", "true")))
        self.assertEqual(env.findings, ())
        parsed = json.loads(receipt)
        self.assertTrue(parsed.get("ok"))
        details = _extract_details_map(receipt)
        template = details.get("template", "")
        self.assertIn("api", template)
        for forbidden_key in _TARGET_POLICY_KEYS:
            self.assertNotIn(forbidden_key, template)
        config, cfg_findings = parse_harness_config(template)
        self.assertEqual(cfg_findings, (), f"api template failed parse_harness_config: {cfg_findings}")
        self.assertGreaterEqual(len(config.endpoints), 1)

    def test_api_mode_emits_all_five_role_endpoints_with_cross_family_diversity(self) -> None:
        env, receipt = run_host_init((("mode", "api"), ("json", "true")))
        self.assertEqual(env.findings, ())
        details = _extract_details_map(receipt)
        template = details.get("template", "")
        config, cfg_findings = parse_harness_config(template)
        self.assertEqual(cfg_findings, (), f"api template failed parse_harness_config: {cfg_findings}")
        by_role = {ep.role: ep for ep in config.endpoints}
        self.assertEqual(set(by_role.keys()), _EXPECTED_API_ROLES)
        auditor_families = {
            by_role["overall_auditor"].family,
            by_role["cold_auditor"].family,
        }
        for author_role in ("restructure_agent", "architect", "code_builder"):
            self.assertNotIn(
                by_role[author_role].family,
                auditor_families,
                f"{author_role} must use a distinct model family from auditors",
            )
            self.assertEqual(by_role[author_role].family, "openai")
            self.assertTrue(
                by_role[author_role].endpoint.endswith("/v1/chat/completions"),
                f"{author_role} must target OpenAI /v1/chat/completions",
            )
        for auditor_role in ("overall_auditor", "cold_auditor"):
            self.assertEqual(by_role[auditor_role].family, "anthropic")
            self.assertTrue(
                by_role[auditor_role].endpoint.endswith("/v1/messages"),
                f"{auditor_role} must target Anthropic /v1/messages",
            )

    def test_atomic_write_and_existing_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "reharn.toml"
            env1, receipt1 = run_host_init(
                (("mode", "host_agent"), ("output", str(out_path)), ("json", "true"))
            )
            self.assertEqual(env1.findings, ())
            self.assertTrue(json.loads(receipt1).get("ok"))
            self.assertTrue(out_path.is_file())
            written_text = out_path.read_text(encoding="utf-8")
            for forbidden_key in _TARGET_POLICY_KEYS:
                self.assertNotIn(forbidden_key, written_text)

            out_path.write_text("# sentinel\n", encoding="utf-8")
            env2, receipt2 = run_host_init(
                (("mode", "api"), ("output", str(out_path)), ("json", "true"))
            )
            codes = {f.code for f in env2.findings}
            self.assertIn("INIT_TARGET_EXISTS", codes)
            self.assertFalse(json.loads(receipt2).get("ok"))
            self.assertEqual(out_path.read_text(encoding="utf-8"), "# sentinel\n")

    def test_invalid_mode_fails_closed(self) -> None:
        env, receipt = run_host_init((("mode", "bogus"), ("json", "true")))
        blocking = [f for f in env.findings if f.severity == "BLOCKING"]
        self.assertTrue(blocking)
        self.assertFalse(json.loads(receipt).get("ok"))


if __name__ == "__main__":
    unittest.main()
