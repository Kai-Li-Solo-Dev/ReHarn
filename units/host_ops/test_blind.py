from __future__ import annotations

import ast
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    FactEnvelope,
    Finding,
    compute_fingerprint,
)
from reharn.core.map_core import (
    parse_ir_definitions,
    parse_structure_map,
    slice_unit_order,
)
from reharn.core.room_core import parse_harness_config
from reharn.core.verify_core import verify_receipt_hmac
from reharn.units.host_ops import (
    run_host_doctor,
    run_host_init,
    run_record_audit,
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

_VALID_KEY_BYTES = b"reharn-060-test-audit-signing-key-material-64bytes!!"


def _write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _create_signing_key(
    path: pathlib.Path,
    key_bytes: bytes = _VALID_KEY_BYTES,
    mode: int = 0o600,
) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key_bytes)
    path.chmod(mode)
    return path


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


def _make_audit_report_json(
    scope: str,
    verdict: str,
    auditor_family: str,
    target_fingerprints: list[list[str]],
    citations: list[list[str]],
    findings: list[dict[str, str]] | None = None,
) -> str:
    payload = {
        "scope": scope,
        "verdict": verdict,
        "auditor_family": auditor_family,
        "target_fingerprints": target_fingerprints,
        "findings": findings if findings is not None else [],
        "citations": citations,
    }
    return json.dumps(payload, sort_keys=True)


def _create_audit_fixture(
    root: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, dict[str, str]]:
    legacy_dir = root / "legacy_repo"
    run_dir = root / "run_dir"
    key_path = _create_signing_key(root / "operator_keys" / "audit.key")
    legacy_dir.mkdir(parents=True, exist_ok=True)
    _write_text(legacy_dir / "pkg" / "sample_unit.py", "def f() -> int:\n    return 1\n")
    map_text = _build_valid_structure_map("pkg/sample_unit.py")
    design_text = "# Unit Design: sample_unit\n\ndef f() -> int:\n"
    test_text = "def test_sample_behavior():\n    assert 1 == 1\n"
    diff_text = "--- a/pkg/sample_unit.py\n+++ b/pkg/sample_unit.py\n@@ -1 +1 @@\n-return 1\n+return 2\n"
    _write_text(run_dir / "structure_map.md", map_text)
    _write_text(run_dir / "units" / "sample_unit" / "design.md", design_text)
    _write_text(run_dir / "units" / "sample_unit" / "test_blind.py", test_text)
    _write_text(run_dir / "metadata" / "kp4.diff", diff_text)
    _tp, _tier, _cut, surfaces, units = parse_structure_map(map_text)
    ir_defs = parse_ir_definitions(map_text)
    unit_slice = slice_unit_order(units, "sample_unit", ir_defs, surfaces)
    fps = {
        "map_fp": compute_fingerprint(map_text.encode("utf-8")),
        "slice_fp": unit_slice.slice_fp,
        "design_fp": compute_fingerprint(design_text.encode("utf-8")),
        "test_fp": compute_fingerprint(test_text.encode("utf-8")),
        "diff_fp": compute_fingerprint(diff_text.encode("utf-8")),
    }
    return (legacy_dir, run_dir, key_path, fps)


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

    def test_doctor_delegates_venv_to_toolchain_supply_ast(self) -> None:
        tree = self._host_ops_ast()
        imported_tc = False
        called_check_tc = False
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "reharn.adapters.registry"
                and any(alias.name == "get_toolchain_supply" for alias in node.names)
            ):
                imported_tc = True
            if isinstance(node, ast.Attribute) and node.attr == "check_toolchain":
                called_check_tc = True
        self.assertTrue(
            imported_tc,
            "host_ops must import get_toolchain_supply from reharn.adapters.registry",
        )
        self.assertTrue(
            called_check_tc,
            "host_ops must delegate python toolchain checks to ToolchainSupply.check_toolchain",
        )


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
            self.assertIn("default_python", details)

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

    def test_doctor_venv_missing_reports_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_venv = pathlib.Path(tmp) / "no_such_venv"
            env, receipt = run_host_doctor(
                (("venv", str(missing_venv)), ("json", "true"))
            )
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("venv_python"), "missing")
            self.assertIn("DOCTOR_VENV_MISSING", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_doctor_venv_without_pip_propagates_toolchain_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv_dir = pathlib.Path(tmp) / "venv_no_pip"
            py_bin = venv_dir / "bin" / "python"
            _write_text(py_bin, "#!/bin/sh\nexit 1\n")
            py_bin.chmod(py_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            env, receipt = run_host_doctor(
                (("venv", str(venv_dir)), ("json", "true"))
            )
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("venv_python"), os.path.realpath(str(py_bin)))
            pip_findings = [
                f for f in env.findings if f.code == "DOCTOR_VENV_PIP_MISSING"
            ]
            self.assertTrue(pip_findings, "missing pip must propagate DOCTOR_VENV_PIP_MISSING")
            self.assertEqual(pip_findings[0].severity, "BLOCKING")
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_doctor_venv_healthy_stub_emits_no_venv_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv_dir = pathlib.Path(tmp) / "venv_ok"
            py_bin = venv_dir / "bin" / "python"
            pip_bin = venv_dir / "bin" / "pip"
            _write_text(py_bin, "#!/bin/sh\nexit 0\n")
            _write_text(pip_bin, "#!/bin/sh\nexit 0\n")
            py_bin.chmod(py_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            pip_bin.chmod(pip_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            env, receipt = run_host_doctor(
                (("venv", str(venv_dir)), ("json", "true"))
            )
            details = _extract_details_map(receipt)
            self.assertEqual(details.get("venv_python"), os.path.realpath(str(py_bin)))
            venv_codes = {f.code for f in env.findings if "VENV" in f.code or "UV" in f.code}
            self.assertEqual(venv_codes, set())

    def test_doctor_bwrap_status_and_ok_consistency(self) -> None:
        env, receipt = run_host_doctor((("json", "true"),))
        parsed = json.loads(receipt)
        details = _extract_details_map(receipt)
        self.assertIn(details.get("bwrap"), ("ok", "failed", "missing"))
        self.assertIn(details.get("dev_pts"), ("ok", "missing"))
        self.assertIn(details.get("trust_root_writable"), ("true", "false"))
        self.assertIn("default_python", details)
        self.assertNotIn("venv_python", details)
        self.assertTrue(details.get("default_python"))
        has_blocking = any(
            f.severity.upper() in BLOCKING_SEVERITIES for f in env.findings
        )
        self.assertEqual(parsed.get("ok"), not has_blocking)

    def test_doctor_without_venv_missing_pip_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_prefix = pathlib.Path(tmp) / "sys_no_pip"
            fake_py = fake_prefix / "bin" / "python3.12"
            _write_text(fake_py, "#!/bin/sh\nexit 0\n")
            fake_py.chmod(fake_py.stat().st_mode | stat.S_IXUSR)
            real_which = shutil.which

            def _fake_which(
                cmd: str,
                mode: int = os.F_OK | os.X_OK,
                path: str | None = None,
            ) -> str | None:
                if cmd == "python3":
                    return str(fake_py)
                return real_which(cmd, mode=mode, path=path)

            with mock.patch("shutil.which", side_effect=_fake_which):
                env, receipt = run_host_doctor((("json", "true"),))
            details = _extract_details_map(receipt)
            self.assertEqual(
                details.get("default_python"),
                os.path.realpath(str(fake_py)),
            )
            pip_findings = [
                f for f in env.findings if f.code == "DOCTOR_VENV_PIP_MISSING"
            ]
            self.assertTrue(
                pip_findings,
                "doctor without --venv must fail closed when default python3 lacks pip",
            )
            self.assertEqual(pip_findings[0].severity, "BLOCKING")
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_doctor_without_venv_missing_python3_fails_closed(self) -> None:
        real_which = shutil.which

        def _fake_which(
            cmd: str,
            mode: int = os.F_OK | os.X_OK,
            path: str | None = None,
        ) -> str | None:
            if cmd == "python3":
                return None
            return real_which(cmd, mode=mode, path=path)

        with mock.patch("shutil.which", side_effect=_fake_which):
            env, receipt = run_host_doctor((("json", "true"),))
        details = _extract_details_map(receipt)
        self.assertEqual(details.get("default_python"), "missing")
        py_findings = [f for f in env.findings if f.code == "DOCTOR_PYTHON_MISSING"]
        self.assertTrue(
            py_findings,
            "doctor without --venv must emit DOCTOR_PYTHON_MISSING when /usr/bin/python3 absent",
        )
        self.assertEqual(py_findings[0].severity, "BLOCKING")
        self.assertFalse(json.loads(receipt).get("ok"))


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


class TestRunRecordAudit(unittest.TestCase):
    def test_kp1c_valid_writes_signed_receipt_and_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_report.json"
            raw_report = _make_audit_report_json(
                scope="KP1c_map",
                verdict="PASS",
                auditor_family="anthropic",
                target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                citations=[["structure_map.md", 'unit_id = "sample_unit"']],
            )
            _write_text(report_path, raw_report)
            opts = (
                ("report", str(report_path)),
                ("run-dir", str(run_dir)),
                ("builder-family", "openai"),
                ("auditor-family", "anthropic"),
                ("audit-key", str(key_path)),
                ("json", "true"),
            )
            env, receipt = run_record_audit("kp1c", str(legacy_dir), opts)
            self.assertEqual(env.findings, ())
            parsed = json.loads(receipt)
            self.assertTrue(parsed.get("ok"))
            self.assertEqual(parsed.get("command"), "record-audit")
            receipt_file = run_dir / "metadata" / "receipts" / "kp1c_map.json"
            index_file = run_dir / "metadata" / "receipts" / "index.json"
            self.assertTrue(receipt_file.is_file())
            self.assertEqual(receipt_file.read_text(encoding="utf-8"), raw_report)
            index_data = json.loads(index_file.read_text(encoding="utf-8"))
            entry = index_data["kp1c:map"]
            self.assertEqual(entry["stage"], "kp1c")
            self.assertEqual(entry["scope_id"], "map")
            self.assertEqual(entry["builder_family"], "openai")
            self.assertEqual(entry["auditor_family"], "anthropic")
            expected_fp = compute_fingerprint(raw_report.encode("utf-8"))
            self.assertEqual(entry["expected_fp"], expected_fp)
            self.assertEqual(
                entry["target_fingerprints"],
                [["structure_map.md", fps["map_fp"]]],
            )
            self.assertEqual(entry["custody_scheme"], "hmac-sha256-v1")
            ok_sig, sig_msg = verify_receipt_hmac(
                _VALID_KEY_BYTES,
                "kp1c",
                "map",
                expected_fp,
                "openai",
                "anthropic",
                entry["hmac_sha256"],
            )
            self.assertTrue(ok_sig, f"stored hmac_sha256 must verify: {sig_msg}")
            tampered_ok, _ = verify_receipt_hmac(
                _VALID_KEY_BYTES,
                "kp1c",
                "map",
                expected_fp,
                "openai",
                "google",
                entry["hmac_sha256"],
            )
            self.assertFalse(tampered_ok, "tampered auditor_family must fail HMAC verification")

    def test_kp2b_valid_reads_test_blind_and_preserves_existing_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            kp1c_report = root / "kp1c_report.json"
            _write_text(
                kp1c_report,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env1, _r1 = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(kp1c_report)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertEqual(env1.findings, ())

            kp2b_report = root / "kp2b_report.json"
            raw_kp2b = _make_audit_report_json(
                scope="KP2b_unit",
                verdict="PASS",
                auditor_family="anthropic",
                target_fingerprints=[
                    ["slice_fp", fps["slice_fp"]],
                    ["design_fp", fps["design_fp"]],
                    ["test_fp", fps["test_fp"]],
                ],
                citations=[
                    ["design.md", "def f() -> int:"],
                    ["test_blind.py", "def test_sample_behavior():"],
                ],
            )
            _write_text(kp2b_report, raw_kp2b)
            env2, receipt2 = run_record_audit(
                "kp2b",
                str(legacy_dir),
                (
                    ("report", str(kp2b_report)),
                    ("unit", "sample_unit"),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertEqual(env2.findings, ())
            self.assertTrue(json.loads(receipt2).get("ok"))
            receipt_file = run_dir / "metadata" / "receipts" / "kp2b_sample_unit.json"
            self.assertTrue(receipt_file.is_file())
            self.assertEqual(receipt_file.read_text(encoding="utf-8"), raw_kp2b)
            index_data = json.loads(
                (run_dir / "metadata" / "receipts" / "index.json").read_text(encoding="utf-8")
            )
            self.assertIn("kp1c:map", index_data)
            self.assertIn("kp2b:sample_unit", index_data)
            entry = index_data["kp2b:sample_unit"]
            expected_fp = compute_fingerprint(raw_kp2b.encode("utf-8"))
            self.assertEqual(entry["expected_fp"], expected_fp)
            self.assertEqual(entry["custody_scheme"], "hmac-sha256-v1")
            ok_sig, _ = verify_receipt_hmac(
                _VALID_KEY_BYTES,
                "kp2b",
                "sample_unit",
                expected_fp,
                "openai",
                "anthropic",
                entry["hmac_sha256"],
            )
            self.assertTrue(ok_sig)

    def test_kp4_valid_writes_signed_receipt_and_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp4_report.json"
            raw_report = _make_audit_report_json(
                scope="KP4_patch_security",
                verdict="PASS",
                auditor_family="anthropic",
                target_fingerprints=[
                    ["structure_map.md", fps["map_fp"]],
                    ["kp4.diff", fps["diff_fp"]],
                ],
                citations=[["kp4.diff", "+return 2"]],
            )
            _write_text(report_path, raw_report)
            env, receipt = run_record_audit(
                "kp4",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertEqual(env.findings, ())
            self.assertTrue(json.loads(receipt).get("ok"))
            receipt_file = run_dir / "metadata" / "receipts" / "kp4_kp4.json"
            self.assertTrue(receipt_file.is_file())
            index_data = json.loads(
                (run_dir / "metadata" / "receipts" / "index.json").read_text(encoding="utf-8")
            )
            self.assertIn("kp4:kp4", index_data)
            entry = index_data["kp4:kp4"]
            self.assertEqual(entry["stage"], "kp4")
            self.assertEqual(entry["custody_scheme"], "hmac-sha256-v1")
            ok_sig, _ = verify_receipt_hmac(
                _VALID_KEY_BYTES,
                "kp4",
                "kp4",
                entry["expected_fp"],
                "openai",
                "anthropic",
                entry["hmac_sha256"],
            )
            self.assertTrue(ok_sig)

    def test_omitted_auditor_family_rejected_without_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_report.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn(
                "RECORD_AUDIT_MISSING_AUDITOR_FAMILY",
                {f.code for f in env.findings},
            )
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_blank_auditor_family_rejected_without_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_report.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "   "),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn(
                "RECORD_AUDIT_MISSING_AUDITOR_FAMILY",
                {f.code for f in env.findings},
            )
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_missing_audit_key_rejected_as_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, _key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_report.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", ""),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_KEY_UNAVAILABLE", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_insecure_audit_key_permissions_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, _key_path, fps = _create_audit_fixture(root)
            bad_key = _create_signing_key(root / "operator_keys" / "loose.key", mode=0o644)
            report_path = root / "kp1c_report.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(bad_key)),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_KEY_INSECURE", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_audit_key_inside_run_dir_or_legacy_root_rejected_as_insecure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, _key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_report.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            key_in_run = _create_signing_key(run_dir / "secret.key", mode=0o600)
            key_in_legacy = _create_signing_key(legacy_dir / "secret.key", mode=0o600)
            for forbidden_key in (key_in_run, key_in_legacy):
                env, receipt = run_record_audit(
                    "kp1c",
                    str(legacy_dir),
                    (
                        ("report", str(report_path)),
                        ("run-dir", str(run_dir)),
                        ("builder-family", "openai"),
                        ("auditor-family", "anthropic"),
                        ("audit-key", str(forbidden_key)),
                        ("json", "true"),
                    ),
                )
                self.assertIn("AUDIT_KEY_INSECURE", {f.code for f in env.findings})
                self.assertFalse(json.loads(receipt).get("ok"))
                self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_short_audit_key_rejected_as_insecure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, _key_path, fps = _create_audit_fixture(root)
            short_key = _create_signing_key(
                root / "operator_keys" / "short.key",
                key_bytes=b"too-short-key",
                mode=0o600,
            )
            report_path = root / "kp1c_report.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(short_key)),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_KEY_INSECURE", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_same_family_rejected_without_writing_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_same_family.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="openai",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "openai"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_MODEL_DIVERSITY_FAIL", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_spoofed_auditor_family_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_spoof.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "google"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_FAMILY_MISMATCH", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())

    def test_citation_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_bad_cite.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", "NON_EXISTENT_QUOTE_12345"]],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_CITATION_MISMATCH", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())

    def test_fingerprint_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, _fps = _create_audit_fixture(root)
            report_path = root / "kp1c_bad_fp.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", "0" * 64]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("AUDIT_FINGERPRINT_MISMATCH", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())

    def test_kp2b_missing_unit_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp2b_no_unit.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP2b_unit",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[
                        ["slice_fp", fps["slice_fp"]],
                        ["design_fp", fps["design_fp"]],
                        ["test_fp", fps["test_fp"]],
                    ],
                    citations=[["design.md", "def f() -> int:"]],
                ),
            )
            env, receipt = run_record_audit(
                "kp2b",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("RECORD_AUDIT_MISSING_UNIT", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "index.json").exists())

    def test_kp2b_invalid_unit_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp2b_bad_unit.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP2b_unit",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[
                        ["slice_fp", fps["slice_fp"]],
                        ["design_fp", fps["design_fp"]],
                        ["test_fp", fps["test_fp"]],
                    ],
                    citations=[["design.md", "def f() -> int:"]],
                ),
            )
            env, receipt = run_record_audit(
                "kp2b",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("unit", "../escape"),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            blocking = [f for f in env.findings if f.severity == "BLOCKING"]
            self.assertTrue(blocking)
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_invalid_stage_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, _key_path, _fps = _create_audit_fixture(root)
            env, receipt = run_record_audit(
                "kp99",
                str(legacy_dir),
                (("run-dir", str(run_dir)), ("json", "true")),
            )
            self.assertIn("RECORD_AUDIT_INVALID_STAGE", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_missing_report_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, _fps = _create_audit_fixture(root)
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(root / "does_not_exist.json")),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("RECORD_AUDIT_REPORT_MISSING", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_fail_verdict_rejected_without_writing_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_fail.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="FAIL",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            blocking = [f for f in env.findings if f.severity == "BLOCKING"]
            self.assertTrue(blocking)
            self.assertFalse(json.loads(receipt).get("ok"))
            self.assertFalse((run_dir / "metadata" / "receipts" / "kp1c_map.json").exists())

    def test_scope_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_wrong_scope.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP2b_unit",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "kp1c",
                str(legacy_dir),
                (
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertIn("RECORD_AUDIT_SCOPE_MISMATCH", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))

    def test_stage_fallback_from_opts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_dir, run_dir, key_path, fps = _create_audit_fixture(root)
            report_path = root / "kp1c_fallback.json"
            _write_text(
                report_path,
                _make_audit_report_json(
                    scope="KP1c_map",
                    verdict="PASS",
                    auditor_family="anthropic",
                    target_fingerprints=[["structure_map.md", fps["map_fp"]]],
                    citations=[["structure_map.md", 'unit_id = "sample_unit"']],
                ),
            )
            env, receipt = run_record_audit(
                "",
                str(legacy_dir),
                (
                    ("stage", "kp1c"),
                    ("report", str(report_path)),
                    ("run-dir", str(run_dir)),
                    ("builder-family", "openai"),
                    ("auditor-family", "anthropic"),
                    ("audit-key", str(key_path)),
                    ("json", "true"),
                ),
            )
            self.assertEqual(env.findings, ())
            self.assertTrue(json.loads(receipt).get("ok"))


if __name__ == "__main__":
    unittest.main()
