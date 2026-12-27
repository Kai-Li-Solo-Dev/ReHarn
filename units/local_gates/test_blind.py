from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

from reharn.core.ir_core import FactEnvelope, resolve_exit_code
from reharn.core.pipeline_core import resolve_workspace_layout
from reharn.units import local_gates, trust_store_io


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _snapshot_tree(root: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for cur_root, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(cur_root, fname)
            if os.path.islink(full) and not os.path.exists(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            with open(full, "rb") as handle:
                result[rel] = _sha256_bytes(handle.read())
    return result


def _write_text(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def _extract_details_map(parsed_receipt: dict[str, object]) -> dict[str, str]:
    details = parsed_receipt.get("details")
    if isinstance(details, dict):
        return {str(k): str(v) for k, v in details.items()}
    if isinstance(details, list):
        mapping: dict[str, str] = {}
        for item in details:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                mapping[str(item[0])] = str(item[1])
        return mapping
    return {}


def _make_sample_map(
    preserve_hash: str,
    pkg_prefix: str = "sample_pkg",
    extra_cut_toml: str = "",
) -> str:
    init_rel = f"{pkg_prefix}/__init__.py"
    math_rel = f"{pkg_prefix}/math_ops.py"
    return f"""# Sample Structure Map

```toml
[map_meta]
version = "0.1.0"
baseline_commit = "abc1234"
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = true
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = []
require_load_purity = true

[tier_policy]
tiers = ["core"]

[tier_policy.allowed_deps]
core = ["core"]

[tier_policy.unit_exceptions]

[repo_cut.pkg_init]
path = "{init_rel}"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Package marker."

[repo_cut.math_ops]
path = "{math_rel}"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Target adapted module."
{extra_cut_toml}
[repo_cut.preserve_hashes]
"{init_rel}" = "{preserve_hash}"

[surface.sample_pkg]
surface_id = "sample_pkg"
kind = "library"
entrypoint = "sample_pkg.math_ops:add_one"
description = "Public add_one function."
keep_verdict = "KEEP_COMPAT"

[unit.math_ops]
unit_id = "math_ops"
order = 1
file = "{math_rel}"
zone = "core"
cut_scope = "adapt"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Provide add_one helper."
invariants = ["Pure integer addition."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def add_one(value: int) -> int:",
]
```
"""


def _make_no_pytest_venv(base_dir: str) -> str:
    fake_venv = os.path.join(base_dir, "fake_venv")
    fake_bin = os.path.join(fake_venv, "bin")
    os.makedirs(fake_bin, exist_ok=True)
    tool_script = os.path.join(fake_bin, "reharn_dummy_venv_tool")
    _write_text(tool_script, "#!/bin/sh\necho ok\n")
    os.chmod(tool_script, stat.S_IRWXU)
    shim_py = os.path.join(fake_bin, "python")
    _write_text(
        shim_py,
        (
            f"#!{sys.executable}\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "if '-m' in args and 'pytest' in args:\n"
            "    sys.stderr.write('No module named pytest\\n')\n"
            "    sys.exit(1)\n"
            f"os.execv({sys.executable!r}, [{sys.executable!r}] + args)\n"
        ),
    )
    os.chmod(shim_py, stat.S_IRWXU)
    return fake_venv


class TestLocalGates(unittest.TestCase):
    def _create_workspace(
        self,
        src_layout: bool = False,
    ) -> tuple[tempfile.TemporaryDirectory[str], str, str, str]:
        tmp = tempfile.TemporaryDirectory()
        base = tmp.name
        legacy_root = os.path.join(base, "legacy_repo")
        run_dir = os.path.join(base, "run_dir")
        overlay_dir = os.path.join(run_dir, "overlay")
        os.makedirs(legacy_root, exist_ok=True)
        os.makedirs(overlay_dir, exist_ok=True)

        pkg_prefix = "src/sample_pkg" if src_layout else "sample_pkg"
        init_content = ""
        _write_text(os.path.join(legacy_root, pkg_prefix, "__init__.py"), init_content)
        _write_text(
            os.path.join(legacy_root, pkg_prefix, "math_ops.py"),
            "def add_one(value: int) -> int:\n    return value + 1\n",
        )
        _write_text(
            os.path.join(legacy_root, "tests", "test_ok.py"),
            (
                "import unittest\n"
                "from sample_pkg.math_ops import add_one\n\n"
                "class TestOk(unittest.TestCase):\n"
                "    def test_add(self) -> None:\n"
                "        self.assertEqual(add_one(2), 3)\n"
            ),
        )
        _write_text(
            os.path.join(legacy_root, "tests", "test_pty_skip.py"),
            (
                "import unittest\n\n"
                "class TestPty(unittest.TestCase):\n"
                "    def test_fail_if_run(self) -> None:\n"
                "        self.fail('should be excluded')\n"
            ),
        )
        preserve_hash = _sha256_bytes(init_content.encode("utf-8"))
        _write_text(
            os.path.join(run_dir, "structure_map.md"),
            _make_sample_map(preserve_hash, pkg_prefix=pkg_prefix),
        )
        _write_text(
            os.path.join(overlay_dir, pkg_prefix, "math_ops.py"),
            "def add_one(value: int) -> int:\n    result = value + 1\n    return result\n",
        )
        return (tmp, legacy_root, run_dir, overlay_dir)

    def test_ast_zero_llm_and_zero_env_isolation(self) -> None:
        src_path = pathlib.Path(local_gates.__file__).resolve()
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))
        forbidden_modules = {"model_gateway", "room_runner"}
        forbidden_os_names = {"environ", "getenv", "environb"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = set(alias.name.split("."))
                    self.assertTrue(
                        parts.isdisjoint(forbidden_modules),
                        f"Forbidden LLM import in local_gates: {alias.name}",
                    )
            elif isinstance(node, ast.ImportFrom):
                mod_parts = set((node.module or "").split("."))
                name_parts = {alias.name for alias in node.names}
                self.assertTrue(
                    mod_parts.isdisjoint(forbidden_modules),
                    f"Forbidden LLM import-from in local_gates: {node.module}",
                )
                self.assertTrue(
                    name_parts.isdisjoint(forbidden_modules),
                    f"Forbidden LLM symbol import in local_gates: {name_parts}",
                )
                if node.module == "os":
                    self.assertTrue(
                        name_parts.isdisjoint(forbidden_os_names),
                        f"Forbidden os env import in local_gates: {name_parts}",
                    )
            elif isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name) and node.value.id == "os":
                    self.assertNotIn(
                        node.attr,
                        forbidden_os_names,
                        "local_gates has allowed_env=[] and must never touch os.environ/os.getenv",
                    )

    def test_run_local_scan_isolated_tests_and_no_legacy_mutation(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            before = _snapshot_tree(legacy_root)
            opts = (
                ("--run-dir", run_dir),
                ("--test-paths", "tests/test_ok.py,tests/test_pty_skip.py"),
                ("--exclude-tests", "tests/test_pty_skip.py"),
                ("--json", "true"),
            )
            env, receipt = local_gates.run_local_scan(legacy_root, "python", opts)
            after = _snapshot_tree(legacy_root)

            self.assertIsInstance(env, FactEnvelope)
            self.assertEqual(before, after)
            self.assertFalse(os.path.exists(os.path.join(legacy_root, ".pytest_cache")))
            self.assertEqual(resolve_exit_code((env,)), 0)
            self.assertEqual(env.unchecked_scope, ())

            parsed = json.loads(receipt)
            self.assertTrue(parsed.get("ok"))
            details = _extract_details_map(parsed)
            self.assertIn("pty_skipped", details)

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            self.assertTrue(os.path.isfile(baseline_path))
            baseline_data = json.loads(pathlib.Path(baseline_path).read_text(encoding="utf-8"))
            self.assertIsInstance(baseline_data, dict)

            cmd_env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (
                    ("--run-dir", run_dir),
                    ("--test-cmd", "python -m unittest tests/test_ok.py"),
                    ("--json", "true"),
                ),
            )
            self.assertEqual(resolve_exit_code((cmd_env,)), 0)
            self.assertEqual(before, _snapshot_tree(legacy_root))
        finally:
            tmp.cleanup()

    def test_run_local_scan_canonical_mode_preserves_porcelain_baseline(self) -> None:
        tmp, legacy_root, _, _ = self._create_workspace()
        try:
            xdg_home = os.path.join(tmp.name, "xdg_state")
            os.makedirs(xdg_home, exist_ok=True)
            porcelain_json = json.dumps(
                {
                    "public_inventory": {"symbols": ["sample_pkg.math_ops:add_one"]},
                    "unchecked_scope": [],
                },
                sort_keys=True,
            )
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": xdg_home}):
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
                layout = dict(resolve_workspace_layout(trust_root, repo_id, None))
                trust_store_io.write_surface_baseline(trust_root, repo_id, porcelain_json)

                env, receipt = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (("--json", "true"),),
                )
                self.assertEqual(resolve_exit_code((env,)), 0)
                parsed = json.loads(receipt)
                self.assertTrue(parsed.get("ok"))

                meta_baseline = os.path.join(
                    layout["repo_dir"],
                    "metadata",
                    "surface_baseline.json",
                )
                self.assertTrue(os.path.isfile(meta_baseline))
                meta_data = json.loads(pathlib.Path(meta_baseline).read_text(encoding="utf-8"))
                self.assertIsInstance(meta_data, dict)

                after_porcelain = trust_store_io.read_surface_baseline(trust_root, repo_id)
                self.assertEqual(after_porcelain, porcelain_json)
        finally:
            tmp.cleanup()

    def test_run_local_gate_kp1_valid_and_missing_map(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            env, receipt = local_gates.run_local_gate(
                "kp1",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((env,)), 0)
            parsed = json.loads(receipt)
            self.assertTrue(parsed.get("ok"))
            self.assertIn("math_ops", json.dumps(parsed))

            bad_env, _ = local_gates.run_local_gate(
                "kp1",
                legacy_root,
                (("--map", os.path.join(run_dir, "nonexistent.md")), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((bad_env,)), 0)
        finally:
            tmp.cleanup()

    def test_run_local_gate_kp3_strips_pycache_and_passes(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            pycache_dir = os.path.join(overlay_dir, "sample_pkg", "__pycache__")
            os.makedirs(pycache_dir, exist_ok=True)
            _write_text(os.path.join(pycache_dir, "math_ops.cpython-312.pyc"), "stale")

            blind_path = os.path.join(run_dir, "units", "math_ops", "test_blind.py")
            _write_text(
                blind_path,
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindMath(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(41), 42)\n"
                ),
            )
            before = _snapshot_tree(legacy_root)
            env, receipt = local_gates.run_local_gate(
                "kp3",
                legacy_root,
                (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
            )
            after = _snapshot_tree(legacy_root)

            self.assertEqual(before, after)
            self.assertFalse(os.path.exists(pycache_dir))
            self.assertEqual(resolve_exit_code((env,)), 0)
            parsed = json.loads(receipt)
            self.assertTrue(parsed.get("ok"))
        finally:
            tmp.cleanup()

    def test_run_local_gate_kp3_fails_closed_when_blind_suite_missing(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            env, _ = local_gates.run_local_gate(
                "kp3",
                legacy_root,
                (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            codes = {f.code for f in env.findings}
            self.assertIn("MISSING_BLIND_SUITE", codes)
        finally:
            tmp.cleanup()

    def test_run_local_gate_kp3_opaque_blind_failure(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            sentinel = "SECRET_BLIND_ASSERTION_SENTINEL_7741"
            blind_path = os.path.join(run_dir, "units", "math_ops", "test_blind.py")
            _write_text(
                blind_path,
                (
                    "import unittest\n\n"
                    "class TestBlindFail(unittest.TestCase):\n"
                    "    def test_boom(self) -> None:\n"
                    f"        self.fail('{sentinel}')\n"
                ),
            )
            env, receipt = local_gates.run_local_gate(
                "kp3",
                legacy_root,
                (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            codes = {f.code for f in env.findings}
            self.assertIn("BLIND_TEST_FAILED", codes)
            self.assertNotIn(sentinel, receipt)
            for finding in env.findings:
                self.assertNotIn(sentinel, finding.message)
                self.assertNotIn(sentinel, finding.pointer)
                self.assertNotIn(sentinel, finding.suggestion)
        finally:
            tmp.cleanup()

    def test_overlay_disjoint_violation_protects_legacy_pycache(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            legacy_pycache = os.path.join(legacy_root, "sample_pkg", "__pycache__")
            os.makedirs(legacy_pycache, exist_ok=True)
            marker = os.path.join(legacy_pycache, "keep_me.pyc")
            _write_text(marker, "keep")

            for bad_overlay in (legacy_root, os.path.join(legacy_root, "sample_pkg")):
                env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--overlay", bad_overlay),
                        ("--unit", "math_ops"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((env,)), 0)
                codes = {f.code for f in env.findings}
                self.assertIn("OVERLAY_DISJOINT_VIOLATION", codes)
                self.assertTrue(os.path.isfile(marker))
        finally:
            tmp.cleanup()

    def test_run_local_gate_kp4_preserve_and_cold_audit_flags(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            blind_path = os.path.join(run_dir, "units", "math_ops", "test_blind.py")
            _write_text(
                blind_path,
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindKp4(unittest.TestCase):\n"
                    "    def test_add(self) -> None:\n"
                    "        self.assertEqual(add_one(9), 10)\n"
                ),
            )
            before = _snapshot_tree(legacy_root)
            env, receipt = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            after = _snapshot_tree(legacy_root)

            self.assertEqual(before, after)
            self.assertEqual(resolve_exit_code((env,)), 0)
            parsed = json.loads(receipt)
            self.assertTrue(parsed.get("ok"))
            details = _extract_details_map(parsed)
            self.assertEqual(details.get("preserve_verified"), "true")
            self.assertEqual(details.get("deterministic_gates_only"), "true")
            self.assertEqual(details.get("cold_audit_required"), "true")
        finally:
            tmp.cleanup()

    def test_run_local_gate_kp4_missing_blind_and_preserve_mismatch(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            missing_env, _ = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((missing_env,)), 0)
            self.assertIn("MISSING_BLIND_SUITE", {f.code for f in missing_env.findings})

            _write_text(
                os.path.join(run_dir, "structure_map.md"),
                _make_sample_map("0" * 64),
            )
            env, receipt = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            self.assertIn("PRESERVE_HASH_MISMATCH", {f.code for f in env.findings})
            parsed = json.loads(receipt)
            details = _extract_details_map(parsed)
            self.assertEqual(details.get("cold_audit_required"), "true")
        finally:
            tmp.cleanup()

    def test_run_export_patch_outside_overlay_and_fail_closed(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            pycache_dir = os.path.join(overlay_dir, "__pycache__")
            os.makedirs(pycache_dir, exist_ok=True)
            _write_text(os.path.join(pycache_dir, "junk.pyc"), "x")

            before = _snapshot_tree(legacy_root)
            env, _ = local_gates.run_export_patch(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            after = _snapshot_tree(legacy_root)

            self.assertEqual(before, after)
            self.assertFalse(os.path.exists(pycache_dir))
            self.assertEqual(resolve_exit_code((env,)), 0)

            diff_path = os.path.join(run_dir, "metadata", "kp4.diff")
            manifest_path = os.path.join(run_dir, "metadata", ".build_manifest.json")
            self.assertTrue(os.path.isfile(diff_path))
            self.assertTrue(os.path.isfile(manifest_path))
            self.assertNotEqual(
                os.path.commonpath([os.path.realpath(overlay_dir), os.path.realpath(diff_path)]),
                os.path.realpath(overlay_dir),
            )
            diff_text = pathlib.Path(diff_path).read_text(encoding="utf-8")
            self.assertIn("sample_pkg/math_ops.py", diff_text)
            manifest_data = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
            self.assertIn("sample_pkg/math_ops.py", manifest_data.get("files", {}))

            bad_out = os.path.join(overlay_dir, "kp4.diff")
            bad_env, _ = local_gates.run_export_patch(
                legacy_root,
                (("--run-dir", run_dir), ("--output", bad_out), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((bad_env,)), 0)
            self.assertFalse(os.path.exists(bad_out))

            _write_text(
                os.path.join(run_dir, "structure_map.md"),
                _make_sample_map("0" * 64),
            )
            mismatch_env, _ = local_gates.run_export_patch(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((mismatch_env,)), 0)
            self.assertIn("PRESERVE_HASH_MISMATCH", {f.code for f in mismatch_env.findings})
        finally:
            tmp.cleanup()

    def test_run_local_report_markdown_and_json(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            local_gates.run_local_scan(legacy_root, "python", (("--run-dir", run_dir),))
            local_gates.run_export_patch(legacy_root, (("--run-dir", run_dir),))

            before = _snapshot_tree(legacy_root)
            md_env, md_out = local_gates.run_local_report(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "false")),
            )
            json_env, json_out = local_gates.run_local_report(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            after = _snapshot_tree(legacy_root)

            self.assertEqual(before, after)
            self.assertEqual(resolve_exit_code((md_env,)), 0)
            self.assertEqual(resolve_exit_code((json_env,)), 0)
            self.assertIn("#", md_out)
            parsed = json.loads(json_out)
            self.assertTrue(parsed.get("ok"))
        finally:
            tmp.cleanup()

    def test_unknown_gate_stage_fails_closed(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            env, _ = local_gates.run_local_gate(
                "kp99",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
        finally:
            tmp.cleanup()

    # --- 0.4.3 H5 / H6 / H7 + KP0 SHA-256 + Dangling Symlink Blind Tests ---

    def test_src_layout_scan_kp3_and_kp4(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace(src_layout=True)
        try:
            blind_path = os.path.join(run_dir, "units", "math_ops", "test_blind.py")
            _write_text(
                blind_path,
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestSrcLayout(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(5), 6)\n"
                ),
            )
            scan_env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (
                    ("--run-dir", run_dir),
                    ("--test-paths", "tests/test_ok.py"),
                    ("--json", "true"),
                ),
            )
            self.assertEqual(resolve_exit_code((scan_env,)), 0)

            kp3_env, _ = local_gates.run_local_gate(
                "kp3",
                legacy_root,
                (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((kp3_env,)), 0)

            kp4_env, kp4_receipt = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((kp4_env,)), 0)
            details = _extract_details_map(json.loads(kp4_receipt))
            self.assertEqual(details.get("preserve_verified"), "true")
        finally:
            tmp.cleanup()

    def test_scan_records_file_hashes_and_tolerates_dangling_symlink(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            docs_dir = os.path.join(legacy_root, "docs")
            os.makedirs(docs_dir, exist_ok=True)
            os.symlink("/nonexistent/reharn_dangling_target_043", os.path.join(docs_dir, "broken.md"))

            env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (
                    ("--run-dir", run_dir),
                    ("--test-paths", "tests/test_ok.py"),
                    ("--json", "true"),
                ),
            )
            self.assertEqual(resolve_exit_code((env,)), 0)

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            data = json.loads(pathlib.Path(baseline_path).read_text(encoding="utf-8"))
            file_hashes = data.get("file_hashes")
            self.assertIsInstance(file_hashes, dict)
            expected_hash = _sha256_bytes(
                pathlib.Path(os.path.join(legacy_root, "sample_pkg", "math_ops.py")).read_bytes()
            )
            self.assertEqual(file_hashes.get("sample_pkg/math_ops.py"), expected_hash)
            self.assertTrue(isinstance(data.get("baseline_fp"), str) and len(data["baseline_fp"]) == 64)
        finally:
            tmp.cleanup()

    def test_kp4_excludes_tests_from_surface_diff_and_handles_class_init(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            preserve_hash = _sha256_bytes(b"")
            extra_cut = (
                '\n[repo_cut.test_extra]\n'
                'path = "tests/test_extra.py"\n'
                'cut_scope = "adapt"\n'
                'subsystem = "tests"\n'
                'compat_verdict = "KEEP_COMPAT"\n'
                'rationale = "Test file edit."\n'
            )
            _write_text(
                os.path.join(run_dir, "structure_map.md"),
                _make_sample_map(preserve_hash, extra_cut_toml=extra_cut),
            )
            _write_text(
                os.path.join(legacy_root, "tests", "test_extra.py"),
                "def helper_only_in_tests() -> int:\n    return 1\n",
            )
            _write_text(
                os.path.join(overlay_dir, "tests", "test_extra.py"),
                "def renamed_test_helper() -> int:\n    return 2\n",
            )
            _write_text(
                os.path.join(overlay_dir, "sample_pkg", "math_ops.py"),
                (
                    "class BoxA:\n"
                    "    def __init__(self, val: int) -> None:\n"
                    "        self.val = val\n\n"
                    "class BoxB:\n"
                    "    def __init__(self, val: int) -> None:\n"
                    "        self.val = val\n\n"
                    "def add_one(value: int) -> int:\n"
                    "    return BoxA(value).val + BoxB(1).val\n"
                ),
            )
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindClasses(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(3), 4)\n"
                ),
            )
            env, _ = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((env,)), 0)
        finally:
            tmp.cleanup()

    def test_kp4_blocks_non_test_public_export_removal(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            _write_text(
                os.path.join(legacy_root, "sample_pkg", "math_ops.py"),
                (
                    "def add_one(value: int) -> int:\n"
                    "    return value + 1\n\n"
                    "def helper_public(value: int) -> int:\n"
                    "    return value * 2\n"
                ),
            )
            _write_text(
                os.path.join(overlay_dir, "sample_pkg", "math_ops.py"),
                "def add_one(value: int) -> int:\n    return value + 1\n",
            )
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindKeep(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(3), 4)\n"
                ),
            )
            env, _ = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            codes = {f.code for f in env.findings}
            self.assertTrue(
                any("SURFACE" in code for code in codes),
                f"Expected a SURFACE_* blocking finding, got: {codes}",
            )
        finally:
            tmp.cleanup()

    def test_kp4_rejects_incomplete_overlay(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            os.unlink(os.path.join(overlay_dir, "sample_pkg", "math_ops.py"))
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlind(unittest.TestCase):\n"
                    "    def test_add(self) -> None:\n"
                    "        self.assertEqual(add_one(1), 2)\n"
                ),
            )
            env, _ = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            self.assertIn("MISSING_OVERLAY_UNIT", {f.code for f in env.findings})
        finally:
            tmp.cleanup()

    def test_export_patch_rejects_empty_overlay_and_uses_baseline_fp(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            saved_code = pathlib.Path(
                os.path.join(overlay_dir, "sample_pkg", "math_ops.py")
            ).read_text(encoding="utf-8")
            os.unlink(os.path.join(overlay_dir, "sample_pkg", "math_ops.py"))

            empty_env, _ = local_gates.run_export_patch(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((empty_env,)), 0)
            self.assertIn("MISSING_OVERLAY_UNIT", {f.code for f in empty_env.findings})
            self.assertFalse(os.path.exists(os.path.join(run_dir, "metadata", "kp4.diff")))
            self.assertFalse(os.path.exists(os.path.join(run_dir, "metadata", ".build_manifest.json")))

            _write_text(os.path.join(overlay_dir, "sample_pkg", "math_ops.py"), saved_code)
            scan_env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((scan_env,)), 0)
            baseline_data = json.loads(
                pathlib.Path(os.path.join(run_dir, "metadata", "surface_baseline.json")).read_text(
                    encoding="utf-8"
                )
            )
            expected_fp = baseline_data["baseline_fp"]

            exp_env, _ = local_gates.run_export_patch(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((exp_env,)), 0)
            manifest_data = json.loads(
                pathlib.Path(os.path.join(run_dir, "metadata", ".build_manifest.json")).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(manifest_data.get("baseline_fp"), expected_fp)
        finally:
            tmp.cleanup()

    def test_scan_unittest_fallback_honors_test_paths_and_venv_path(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            fake_venv = _make_no_pytest_venv(tmp.name)
            _write_text(
                os.path.join(legacy_root, "tests", "test_ok.py"),
                (
                    "import shutil, unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_and_venv_path(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                    "        self.assertIsNotNone(shutil.which('reharn_dummy_venv_tool'))\n"
                ),
            )
            env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (
                    ("--run-dir", run_dir),
                    ("--venv", fake_venv),
                    ("--test-paths", "tests/test_ok.py,tests/test_pty_skip.py"),
                    ("--exclude-tests", "tests/test_pty_skip.py"),
                    ("--json", "true"),
                ),
            )
            self.assertEqual(resolve_exit_code((env,)), 0)
        finally:
            tmp.cleanup()

    def test_scan_unittest_fallback_setupclass_error_not_masked_as_zero_tests(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            fake_venv = _make_no_pytest_venv(tmp.name)
            _write_text(
                os.path.join(legacy_root, "tests", "test_setup_err.py"),
                (
                    "import unittest\n\n"
                    "class TestSetupErr(unittest.TestCase):\n"
                    "    @classmethod\n"
                    "    def setUpClass(cls) -> None:\n"
                    "        raise RuntimeError('setup boom')\n\n"
                    "    def test_never_reached(self) -> None:\n"
                    "        self.assertTrue(True)\n"
                ),
            )
            env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (
                    ("--run-dir", run_dir),
                    ("--venv", fake_venv),
                    ("--test-paths", "tests/test_setup_err.py,tests/test_ok.py"),
                    ("--json", "true"),
                ),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            self.assertIn("SCAN_TESTS_FAILED", {f.code for f in env.findings})
        finally:
            tmp.cleanup()

    def test_undecodable_py_returns_blocking_snapshot_finding(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            bad_py = os.path.join(legacy_root, "sample_pkg", "bad_utf8.py")
            with open(bad_py, "wb") as handle:
                handle.write(b"\xff\xfe\x00invalid_utf8\n")
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlind(unittest.TestCase):\n"
                    "    def test_add(self) -> None:\n"
                    "        self.assertEqual(add_one(1), 2)\n"
                ),
            )
            scan_env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((scan_env,)), 0)
            self.assertIn("SNAPSHOT_READ_FAILED", {f.code for f in scan_env.findings})

            kp4_env, _ = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((kp4_env,)), 0)
            self.assertIn("SNAPSHOT_READ_FAILED", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_kp4_allows_typing_overload_top_level_defs(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            _write_text(
                os.path.join(overlay_dir, "sample_pkg", "math_ops.py"),
                (
                    "from typing import overload\n\n"
                    "@overload\n"
                    "def add_one(value: int) -> int: ...\n\n"
                    "@overload\n"
                    "def add_one(value: bool) -> int: ...\n\n"
                    "def add_one(value: int) -> int:\n"
                    "    return value + 1\n"
                ),
            )
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOverload(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(10), 11)\n"
                ),
            )
            env, _ = local_gates.run_local_gate(
                "kp4",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((env,)), 0)
            self.assertEqual(env.findings, ())
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
