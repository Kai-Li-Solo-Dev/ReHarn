from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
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


def _make_sample_map(preserve_hash: str) -> str:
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
path = "sample_pkg/__init__.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Package marker."

[repo_cut.math_ops]
path = "sample_pkg/math_ops.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Target adapted module."

[repo_cut.preserve_hashes]
"sample_pkg/__init__.py" = "{preserve_hash}"

[surface.sample_pkg]
surface_id = "sample_pkg"
kind = "library"
entrypoint = "sample_pkg.math_ops:add_one"
description = "Public add_one function."
keep_verdict = "KEEP_COMPAT"

[unit.math_ops]
unit_id = "math_ops"
order = 1
file = "sample_pkg/math_ops.py"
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


class TestLocalGates(unittest.TestCase):
    def _create_workspace(self) -> tuple[tempfile.TemporaryDirectory[str], str, str, str]:
        tmp = tempfile.TemporaryDirectory()
        base = tmp.name
        legacy_root = os.path.join(base, "legacy_repo")
        run_dir = os.path.join(base, "run_dir")
        overlay_dir = os.path.join(run_dir, "overlay")
        os.makedirs(legacy_root, exist_ok=True)
        os.makedirs(overlay_dir, exist_ok=True)

        init_content = ""
        _write_text(os.path.join(legacy_root, "sample_pkg", "__init__.py"), init_content)
        _write_text(
            os.path.join(legacy_root, "sample_pkg", "math_ops.py"),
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
            _make_sample_map(preserve_hash),
        )
        _write_text(
            os.path.join(overlay_dir, "sample_pkg", "math_ops.py"),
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


if __name__ == "__main__":
    unittest.main()
