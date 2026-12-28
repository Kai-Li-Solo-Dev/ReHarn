from __future__ import annotations

import ast
import dataclasses
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from reharn.adapters import registry as adapter_registry
from reharn.core import map_core
from reharn.core.ir_core import FactEnvelope, Finding, resolve_exit_code, seal_envelope
from reharn.core.pipeline_core import resolve_workspace_layout
from reharn.core.ports_core import SandboxDriver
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
    omit_preserve_hashes: bool = False,
) -> str:
    init_rel = f"{pkg_prefix}/__init__.py"
    math_rel = f"{pkg_prefix}/math_ops.py"
    preserve_block = (
        ""
        if omit_preserve_hashes
        else f'[repo_cut.preserve_hashes]\n"{init_rel}" = "{preserve_hash}"\n'
    )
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
{preserve_block}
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


def _write_valid_receipts(
    run_dir: str,
    unit_ids: tuple[str, ...] = ("math_ops",),
    builder_family: str = "openai",
    auditor_family: str = "anthropic",
    kp1c_citation: str | None = None,
    kp2b_verdict: str = "PASS",
    kp2b_extra_citations: list[list[str]] | None = None,
) -> str:
    """Create valid KP1c and KP2b audit receipts and index.json under <run_dir>/metadata/receipts/."""
    map_path = os.path.join(run_dir, "structure_map.md")
    map_text = pathlib.Path(map_path).read_text(encoding="utf-8")
    map_fp = _sha256_bytes(map_text.encode("utf-8"))
    _, _, _, surfaces, units = map_core.parse_structure_map(map_text)
    ir_defs = map_core.parse_ir_definitions(map_text)

    receipts_dir = os.path.join(run_dir, "metadata", "receipts")
    os.makedirs(receipts_dir, exist_ok=True)
    index: dict[str, object] = {}

    cite_text = kp1c_citation if kp1c_citation is not None else "# Sample Structure Map"
    kp1c_obj = {
        "scope": "KP1c_map",
        "verdict": "PASS",
        "auditor_family": auditor_family,
        "target_fingerprints": [["structure_map.md", map_fp]],
        "findings": [],
        "citations": [["structure_map.md", cite_text]],
    }
    kp1c_raw = json.dumps(kp1c_obj, sort_keys=True, indent=2) + "\n"
    kp1c_file = os.path.join(receipts_dir, "kp1c_map.json")
    _write_text(kp1c_file, kp1c_raw)
    index["kp1c_map"] = {
        "stage": "kp1c",
        "scope_id": "map",
        "receipt_file": "kp1c_map.json",
        "expected_fp": _sha256_bytes(kp1c_raw.encode("utf-8")),
        "builder_family": builder_family,
        "auditor_family": auditor_family,
        "target_fingerprints": [["structure_map.md", map_fp]],
    }

    for uid in unit_ids:
        unit_dir = os.path.join(run_dir, "units", uid)
        design_path = os.path.join(unit_dir, "design.md")
        if not os.path.isfile(design_path):
            _write_text(design_path, f"# Unit Design: {uid}\n\nProvide add_one helper.\n")
        design_md = pathlib.Path(design_path).read_text(encoding="utf-8")
        test_path = os.path.join(unit_dir, "test_blind.py")
        test_src = pathlib.Path(test_path).read_text(encoding="utf-8")
        unit_slice = map_core.slice_unit_order(units, uid, ir_defs, surfaces)
        design_fp = _sha256_bytes(design_md.encode("utf-8"))
        test_fp = _sha256_bytes(test_src.encode("utf-8"))
        kp2b_fps = [
            ["slice_fp", unit_slice.slice_fp],
            ["design_fp", design_fp],
            ["test_fp", test_fp],
        ]
        kp2b_citations = [
            ["design.md", design_md.splitlines()[0]],
            ["test_blind.py", test_src.splitlines()[0]],
        ]
        if kp2b_extra_citations:
            kp2b_citations.extend(kp2b_extra_citations)
        kp2b_obj = {
            "scope": "KP2b_unit",
            "verdict": kp2b_verdict,
            "auditor_family": auditor_family,
            "target_fingerprints": kp2b_fps,
            "findings": [],
            "citations": kp2b_citations,
        }
        kp2b_raw = json.dumps(kp2b_obj, sort_keys=True, indent=2) + "\n"
        kp2b_fname = f"kp2b_{uid}.json"
        _write_text(os.path.join(receipts_dir, kp2b_fname), kp2b_raw)
        index[f"kp2b_{uid}"] = {
            "stage": "kp2b",
            "scope_id": uid,
            "receipt_file": kp2b_fname,
            "expected_fp": _sha256_bytes(kp2b_raw.encode("utf-8")),
            "builder_family": builder_family,
            "auditor_family": auditor_family,
            "target_fingerprints": kp2b_fps,
        }

    index_path = os.path.join(receipts_dir, "index.json")
    _write_text(index_path, json.dumps(index, sort_keys=True, indent=2) + "\n")
    return index_path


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


def _make_deterministic_sandbox_factory(
    recorded_stdins: list[bytes] | None = None,
    recorded_manifests: list[object] | None = None,
) -> object:
    """Wrap clean_dir so OS-sandbox tests stay 100% deterministic even without nested bwrap."""
    real_get_driver = adapter_registry.get_sandbox_driver
    clean_driver = real_get_driver("clean_dir")

    def _run_via_clean(manifest, argv, stdin_bytes, timeout_sec):
        if recorded_manifests is not None:
            recorded_manifests.append(manifest)
        if recorded_stdins is not None:
            recorded_stdins.append(stdin_bytes)
        adapted = dataclasses.replace(
            manifest,
            driver_name="clean_dir",
            network_mode="online",
        )
        return clean_driver.run_in_room(adapted, argv, stdin_bytes, timeout_sec)

    def _get_driver(driver_name: str) -> SandboxDriver:
        if driver_name in ("bwrap", "seatbelt"):
            return SandboxDriver(
                stage_slice=clean_driver.stage_slice,
                resolve_runtime_mounts=clean_driver.resolve_runtime_mounts,
                probe_driver=lambda name: seal_envelope(
                    "room_driver", "os_sandbox", (name,), (), ()
                ),
                run_in_room=_run_via_clean,
                run_publish_steps=clean_driver.run_publish_steps,
            )
        return real_get_driver(driver_name)

    return _get_driver


def _make_failing_os_sandbox_factory() -> object:
    """Simulate unavailable/failed OS sandbox (bwrap/seatbelt) while keeping clean_dir real."""
    real_get_driver = adapter_registry.get_sandbox_driver
    clean_driver = real_get_driver("clean_dir")

    def _fail_probe(name: str) -> FactEnvelope:
        finding = Finding(
            code="DRIVER_SMOKE_FAILED",
            severity="BLOCKING",
            unit_id="room_driver",
            pointer=name,
            message=f"{name} smoke test failed",
            suggestion="Configure unprivileged user namespaces",
        )
        return seal_envelope("room_driver", "os_sandbox", (name,), (), (finding,))

    def _forbid_run(*_args, **_kwargs):
        raise AssertionError("OS sandbox run_in_room must NOT be called when probe failed")

    def _get_driver(driver_name: str) -> SandboxDriver:
        if driver_name in ("bwrap", "seatbelt"):
            return SandboxDriver(
                stage_slice=clean_driver.stage_slice,
                resolve_runtime_mounts=clean_driver.resolve_runtime_mounts,
                probe_driver=_fail_probe,
                run_in_room=_forbid_run,
                run_publish_steps=clean_driver.run_publish_steps,
            )
        return real_get_driver(driver_name)

    return _get_driver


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

    def _seed_kp0_scan(
        self,
        legacy_root: str,
        run_dir: str,
        test_paths: str = "tests/test_ok.py",
        test_runner: str = "unittest",
    ) -> None:
        opts: list[tuple[str, str]] = [("--run-dir", run_dir), ("--json", "true")]
        if test_paths:
            opts.append(("--test-paths", test_paths))
            opts.append(("--test-runner", test_runner))
        env, _ = local_gates.run_local_scan(legacy_root, "python", tuple(opts))
        self.assertEqual(resolve_exit_code((env,)), 0)

    def test_ast_zero_llm_zero_env_and_test_supply_wiring(self) -> None:
        src_path = pathlib.Path(local_gates.__file__).resolve()
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))
        forbidden_modules = {"model_gateway", "room_runner"}
        forbidden_os_names = {"environ", "getenv", "environb"}
        saw_test_supply = False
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
                if node.attr == "build_zone_pytest_invocation":
                    self.fail("local_gates must use TestSupply, not build_zone_pytest_invocation")
                if node.attr == "get_test_supply":
                    saw_test_supply = True
                if isinstance(node.value, ast.Name) and node.value.id == "os":
                    self.assertNotIn(
                        node.attr,
                        forbidden_os_names,
                        "local_gates has allowed_env=[] and must never touch os.environ/os.getenv",
                    )
        self.assertTrue(saw_test_supply, "local_gates must resolve TestSupply via get_test_supply")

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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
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
                self.assertIn("zone_hit_count", details)
                self.assertIn("zone_dark_count", details)

                baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
                self.assertTrue(os.path.isfile(baseline_path))
                baseline_data = json.loads(pathlib.Path(baseline_path).read_text(encoding="utf-8"))
                self.assertIsInstance(baseline_data, dict)
                self.assertGreaterEqual(int(baseline_data.get("baseline_test_count", 0)), 1)
                self.assertIn("baseline_test_plan", baseline_data)

                cmd_env, cmd_receipt = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--test-cmd", "python -m unittest tests/test_ok.py"),
                        ("--json", "true"),
                    ),
                )
                self.assertEqual(resolve_exit_code((cmd_env,)), 0)
                cmd_details = _extract_details_map(json.loads(cmd_receipt))
                self.assertEqual(cmd_details.get("zone_skipped"), "true")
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
            with mock.patch.object(
                trust_store_io,
                "resolve_trust_root",
                return_value=(xdg_home, "sample_repo_id"),
            ):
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
            _write_valid_receipts(run_dir, ("math_ops",))
            before = _snapshot_tree(legacy_root)
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                env, receipt = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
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
                        ("--allow-unverified-receipts", "true"),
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
            _write_valid_receipts(run_dir, ("math_ops",))
            before = _snapshot_tree(legacy_root)
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                missing_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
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
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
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
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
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

            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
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
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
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
                (
                    ("--run-dir", run_dir),
                    ("--allow-unverified-receipts", "true"),
                    ("--json", "true"),
                ),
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--venv", fake_venv),
                        ("--test-paths", "tests/test_ok.py,tests/test_pty_skip.py"),
                        ("--exclude-tests", "tests/test_pty_skip.py"),
                        ("--test-runner", "unittest"),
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--venv", fake_venv),
                        ("--test-paths", "tests/test_setup_err.py,tests/test_ok.py"),
                        ("--test-runner", "unittest"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((env,)), 0)
                self.assertIn("SCAN_TESTS_FAILED", {f.code for f in env.findings})

                cmd_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--venv", fake_venv),
                        ("--test-cmd", "python -m unittest tests/test_setup_err.py"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((cmd_env,)), 0)
                self.assertIn("SCAN_TESTS_FAILED", {f.code for f in cmd_env.findings})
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
                (
                    ("--run-dir", run_dir),
                    ("--allow-unverified-receipts", "true"),
                    ("--json", "true"),
                ),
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
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
            self.assertEqual(resolve_exit_code((env,)), 0)
            self.assertEqual(env.findings, ())
        finally:
            tmp.cleanup()

    # --- 0.4.4 H1 / H2 / H3 / H4 / H5 Blind Tests ---

    def test_h1_sandbox_unavailable_fails_closed_by_default(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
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
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_failing_os_sandbox_factory(),
            ):
                scan_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--test-paths", "tests/test_ok.py"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((scan_env,)), 0)
                self.assertIn("SANDBOX_UNAVAILABLE", {f.code for f in scan_env.findings})

                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((kp3_env,)), 0)
                self.assertIn("SANDBOX_UNAVAILABLE", {f.code for f in kp3_env.findings})

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((kp4_env,)), 0)
                self.assertIn("SANDBOX_UNAVAILABLE", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_h1_allow_unsandboxed_emits_unchecked_and_catches_legacy_mutation(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_failing_os_sandbox_factory(),
            ):
                env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--test-paths", "tests/test_ok.py"),
                        ("--allow-unsandboxed", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertEqual(env.findings, ())
                self.assertTrue(
                    any(item.item == "os_sandbox_isolation" for item in env.unchecked_scope),
                    f"Expected UncheckedItem('os_sandbox_isolation'), got: {env.unchecked_scope}",
                )
                self.assertEqual(resolve_exit_code((env,)), 1)

                target_file = os.path.join(legacy_root, "sample_pkg", "math_ops.py")
                _write_text(
                    os.path.join(legacy_root, "tests", "test_mutator.py"),
                    (
                        "import unittest\n\n"
                        "class TestMutator(unittest.TestCase):\n"
                        "    def test_mutate_legacy(self) -> None:\n"
                        f"        with open({target_file!r}, 'a', encoding='utf-8') as fh:\n"
                        "            fh.write('\\n# mutated\\n')\n"
                    ),
                )
                mut_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--test-paths", "tests/test_mutator.py"),
                        ("--allow-unsandboxed", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((mut_env,)), 0)
                self.assertIn("LEGACY_ROOT_MUTATED", {f.code for f in mut_env.findings})
        finally:
            tmp.cleanup()

    def test_h2_scan_hotspots_preserve_baseline_fp_and_unit_scan_isolated(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(legacy_root, "sample_pkg", "hotspot.py"),
                (
                    "import os\n\n"
                    "def complex_env_fn(a: int, b: int, c: int, d: int, e: int, f: int, k: str) -> int:\n"
                    "    _ = os.environ.get(k)\n"
                    "    total = 0\n"
                    "    if a > 0:\n"
                    "        total += 1\n"
                    "    if b > 0:\n"
                    "        total += 1\n"
                    "    if c > 0:\n"
                    "        total += 1\n"
                    "    if d > 0:\n"
                    "        total += 1\n"
                    "    if e > 0:\n"
                    "        total += 1\n"
                    "    if f > 0:\n"
                    "        total += 1\n"
                    "    return total\n"
                ),
            )
            env, receipt = local_gates.run_local_scan(
                legacy_root,
                "python",
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertEqual(resolve_exit_code((env,)), 0)
            details = _extract_details_map(json.loads(receipt))
            self.assertGreater(int(details.get("hotspot_count", "0")), 0)
            self.assertGreater(int(details.get("max_cc", "0")), 6)
            self.assertGreater(int(details.get("dynamic_env_count", "0")), 0)

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            baseline_before = pathlib.Path(baseline_path).read_text(encoding="utf-8")
            baseline_data = json.loads(baseline_before)
            core_obj = {
                "lang": baseline_data["lang"],
                "py_file_count": baseline_data["py_file_count"],
                "symbols": baseline_data["symbols"],
                "env_signal_count": baseline_data["env_signal_count"],
                "file_hashes": baseline_data["file_hashes"],
                "baseline_test_count": baseline_data["baseline_test_count"],
                "baseline_test_plan": baseline_data["baseline_test_plan"],
            }
            expected_fp = _sha256_bytes(
                json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
            self.assertEqual(baseline_data["baseline_fp"], expected_fp)
            self.assertIn("hotspots", baseline_data)
            self.assertGreater(baseline_data["hotspot_count"], 0)
            self.assertIn("static_env_count", baseline_data)
            self.assertIn("dynamic_env_count", baseline_data)
            self.assertIn("spot_count", baseline_data)
            self.assertIn("hit_count", baseline_data)
            self.assertIn("dark_count", baseline_data)
            self.assertIn("live_files", baseline_data)

            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindUnitScan(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(7), 8)\n"
                ),
            )
            recorded_stdins: list[bytes] = []
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(recorded_stdins),
            ):
                unit_env, unit_receipt = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
            self.assertEqual(resolve_exit_code((unit_env,)), 0)
            unit_details = _extract_details_map(json.loads(unit_receipt))
            self.assertEqual(unit_details.get("unit_id"), "math_ops")
            self.assertGreaterEqual(int(unit_details.get("zone_hit_count", "0")), 1)
            self.assertEqual(len(recorded_stdins), 1)
            payload = json.loads(recorded_stdins[0].decode("utf-8"))
            self.assertEqual(payload.get("test_runner"), "unittest")
            self.assertEqual(
                pathlib.Path(baseline_path).read_text(encoding="utf-8"),
                baseline_before,
            )
        finally:
            tmp.cleanup()

    def test_h3_invalid_test_runner_fails_closed(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            env, _ = local_gates.run_local_scan(
                legacy_root,
                "python",
                (
                    ("--run-dir", run_dir),
                    ("--test-runner", "nose2"),
                    ("--json", "true"),
                ),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            self.assertIn("INVALID_TEST_RUNNER", {f.code for f in env.findings})

            kp3_env, _ = local_gates.run_local_gate(
                "kp3",
                legacy_root,
                (
                    ("--run-dir", run_dir),
                    ("--unit", "math_ops"),
                    ("--test-runner", "bogus"),
                    ("--json", "true"),
                ),
            )
            self.assertNotEqual(resolve_exit_code((kp3_env,)), 0)
            self.assertIn("INVALID_TEST_RUNNER", {f.code for f in kp3_env.findings})
        finally:
            tmp.cleanup()

    def test_h4_unknown_lang_and_corrupt_manifest_return_structured_receipts(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            scan_env, scan_out = local_gates.run_local_scan(
                legacy_root,
                "rust",
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((scan_env,)), 0)
            self.assertIn("UNKNOWN_LANG_ADAPTER", {f.code for f in scan_env.findings})
            self.assertFalse(json.loads(scan_out).get("ok"))

            _write_text(
                os.path.join(run_dir, "metadata", ".build_manifest.json"),
                "{not valid json!!!",
            )
            rep_env, rep_out = local_gates.run_local_report(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((rep_env,)), 0)
            self.assertIn("MANIFEST_CORRUPT", {f.code for f in rep_env.findings})
            self.assertFalse(json.loads(rep_out).get("ok"))

            _write_text(
                os.path.join(run_dir, "metadata", ".build_manifest.json"),
                '["not", "a", "dict"]',
            )
            rep_env2, _ = local_gates.run_local_report(
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((rep_env2,)), 0)
            self.assertIn("MANIFEST_CORRUPT", {f.code for f in rep_env2.findings})
        finally:
            tmp.cleanup()

    def test_h5_gate_kp1_blocks_when_preserve_hashes_missing(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "structure_map.md"),
                _make_sample_map("", omit_preserve_hashes=True),
            )
            env, receipt = local_gates.run_local_gate(
                "kp1",
                legacy_root,
                (("--run-dir", run_dir), ("--json", "true")),
            )
            self.assertNotEqual(resolve_exit_code((env,)), 0)
            self.assertIn("PRESERVE_HASH_MISSING", {f.code for f in env.findings})
            self.assertFalse(json.loads(receipt).get("ok"))
        finally:
            tmp.cleanup()

    def test_m2_kp3_and_unit_scan_block_on_mock_cut(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            # Dynamic patch target bypasses static AST to verify runtime Zone MOCK_CUT detection.
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from unittest import mock\n"
                    "import sample_pkg.math_ops as math_ops\n\n"
                    "class TestMockCut(unittest.TestCase):\n"
                    "    def test_patches_cut_unit(self) -> None:\n"
                    "        target = 'sample_pkg.' + 'math_ops.add_one'\n"
                    "        with mock.patch(target, return_value=99):\n"
                    "            self.assertEqual(math_ops.add_one(1), 99)\n"
                ),
            )
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((kp3_env,)), 0)
                self.assertIn("MOCK_CUT", {f.code for f in kp3_env.findings})

                unit_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertNotEqual(resolve_exit_code((unit_env,)), 0)
                self.assertIn("MOCK_CUT", {f.code for f in unit_env.findings})
        finally:
            tmp.cleanup()

    def test_b2_zone_fails_closed_on_os_exit_zero(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            exit_test_code = (
                "import os, unittest\n\n"
                "class TestOsExit(unittest.TestCase):\n"
                "    def test_silent_exit(self) -> None:\n"
                "        os._exit(0)\n"
            )
            _write_text(os.path.join(legacy_root, "tests", "test_os_exit.py"), exit_test_code)
            _write_text(os.path.join(run_dir, "units", "math_ops", "test_blind.py"), exit_test_code)

            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                scan_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--test-paths", "tests/test_os_exit.py"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((scan_env,)), 0)
                self.assertIn("SCAN_TESTS_FAILED", {f.code for f in scan_env.findings})

                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((kp3_env,)), 0)
                kp3_codes = {f.code for f in kp3_env.findings}
                self.assertTrue(
                    bool(kp3_codes & {"FORBIDDEN_PROBE_TAMPER", "BLIND_TEST_FAILED"}),
                    f"Expected FORBIDDEN_PROBE_TAMPER or BLIND_TEST_FAILED, got {kp3_codes}",
                )
        finally:
            tmp.cleanup()

    def test_b3_test_cmd_sandbox_unavailable_fails_closed(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_failing_os_sandbox_factory(),
            ):
                cmd_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--test-cmd", "pytest -q tests"),
                        ("--json", "true"),
                    ),
                )
                self.assertNotEqual(resolve_exit_code((cmd_env,)), 0)
                self.assertIn("SANDBOX_UNAVAILABLE", {f.code for f in cmd_env.findings})
        finally:
            tmp.cleanup()

    def test_b1_allow_unsandboxed_propagates_unchecked_and_mutation_in_unit_kp3_kp4(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            blind_path = os.path.join(run_dir, "units", "math_ops", "test_blind.py")
            _write_text(
                blind_path,
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(3), 4)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_failing_os_sandbox_factory(),
            ):
                unit_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unsandboxed", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertTrue(
                    any(i.item == "os_sandbox_isolation" for i in unit_env.unchecked_scope)
                )
                self.assertEqual(resolve_exit_code((unit_env,)), 1)

                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unsandboxed", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertTrue(
                    any(i.item == "os_sandbox_isolation" for i in kp3_env.unchecked_scope)
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unsandboxed", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertTrue(
                    any(i.item == "os_sandbox_isolation" for i in kp4_env.unchecked_scope)
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)

                target_file = os.path.join(legacy_root, "sample_pkg", "math_ops.py")
                _write_text(
                    blind_path,
                    (
                        "import unittest\n\n"
                        "class TestMutateKp3(unittest.TestCase):\n"
                        "    def test_mutate(self) -> None:\n"
                        f"        with open({target_file!r}, 'a', encoding='utf-8') as fh:\n"
                        "            fh.write('\\n# mutated_kp3\\n')\n"
                    ),
                )
                mut_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unsandboxed", "true"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertIn("LEGACY_ROOT_MUTATED", {f.code for f in mut_env.findings})
                self.assertTrue(
                    any(i.item == "os_sandbox_isolation" for i in mut_env.unchecked_scope)
                )
        finally:
            tmp.cleanup()

    def test_b2_sandbox_room_manifest_invariants(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            blind_dir = os.path.join(run_dir, "units", "math_ops")
            _write_text(
                os.path.join(blind_dir, "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindManifest(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(1), 2)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            recorded_manifests: list[object] = []
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(
                    recorded_manifests=recorded_manifests
                ),
            ):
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

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 0)

            self.assertEqual(len(recorded_manifests), 4)
            forbidden_sources = {
                "/",
                "/home",
                "/Users",
                "/root",
                "/tmp",
                os.path.realpath(os.path.expanduser("~")),
            }
            for manifest in recorded_manifests:
                self.assertIn(manifest.driver_name, ("bwrap", "seatbelt"))
                self.assertEqual(manifest.network_mode, "offline")
                self.assertEqual(manifest.allowed_env, ())
                self.assertEqual(manifest.child_trace_fd, 3)
                for mount in manifest.mounts:
                    self.assertTrue(mount.read_only)
                    self.assertNotIn(os.path.realpath(mount.source_path), forbidden_sources)

            for gate_manifest in (recorded_manifests[1], recorded_manifests[2]):
                mounted_sources = {os.path.realpath(m.source_path) for m in gate_manifest.mounts}
                self.assertNotIn(os.path.realpath(blind_dir), mounted_sources)
        finally:
            tmp.cleanup()

    def test_b1_invalid_test_cmd_empty_or_env_assignment_fails_closed(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                for bad_cmd in ("", "   ", "X=1"):
                    env, _ = local_gates.run_local_scan(
                        legacy_root,
                        "python",
                        (
                            ("--run-dir", run_dir),
                            ("--test-cmd", bad_cmd),
                            ("--json", "true"),
                        ),
                    )
                    self.assertNotEqual(resolve_exit_code((env,)), 0)
                    self.assertIn("INVALID_TEST_CMD", {f.code for f in env.findings})
        finally:
            tmp.cleanup()

    # --- 0.5.0 B1 / B2 / B3 / B5 / F1 / F2 / Zero-Dark Blind Tests ---

    def test_v050_b1_kp3_and_kp4_block_when_receipts_missing(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)
                self.assertIn("AUDIT_RECEIPT_MISSING", {f.code for f in kp3_env.findings})

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
                self.assertIn("AUDIT_RECEIPT_MISSING", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_b1_kp3_and_kp4_block_on_tampered_receipt_or_stale_artifact(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            blind_path = os.path.join(run_dir, "units", "math_ops", "test_blind.py")
            _write_text(
                blind_path,
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)

                # Case 1: Tamper with kp2b receipt file so SHA-256 != expected_fp
                kp2b_file = os.path.join(run_dir, "metadata", "receipts", "kp2b_math_ops.json")
                _write_text(kp2b_file, pathlib.Path(kp2b_file).read_text(encoding="utf-8") + " ")
                env_sha, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((env_sha,)), 1)
                self.assertIn("AUDIT_RECEIPT_INVALID", {f.code for f in env_sha.findings})

                # Case 2: Re-write valid receipts, then mutate design.md after sealing
                _write_valid_receipts(run_dir, ("math_ops",))
                design_path = os.path.join(run_dir, "units", "math_ops", "design.md")
                _write_text(design_path, pathlib.Path(design_path).read_text(encoding="utf-8") + "\n# drifted\n")
                env_stale, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((env_stale,)), 1)
                self.assertIn("AUDIT_RECEIPT_INVALID", {f.code for f in env_stale.findings})
        finally:
            tmp.cleanup()

    def test_v050_b1_blocks_same_family_and_bad_citation_receipt(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)

                _write_valid_receipts(
                    run_dir,
                    ("math_ops",),
                    builder_family="openai",
                    auditor_family="openai",
                )
                same_fam_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((same_fam_env,)), 1)
                self.assertIn("AUDIT_RECEIPT_INVALID", {f.code for f in same_fam_env.findings})

                _write_valid_receipts(
                    run_dir,
                    ("math_ops",),
                    kp1c_citation="NONEXISTENT_VERBATIM_QUOTE_999",
                )
                bad_cite_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((bad_cite_env,)), 1)
                self.assertIn("AUDIT_RECEIPT_INVALID", {f.code for f in bad_cite_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_b1_allow_unverified_receipts_emits_unchecked_and_exit_1(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertEqual(kp3_env.findings, ())
                self.assertTrue(
                    any(i.item == "audit_receipt_custody" for i in kp3_env.unchecked_scope)
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertEqual(kp4_env.findings, ())
                self.assertTrue(
                    any(i.item == "audit_receipt_custody" for i in kp4_env.unchecked_scope)
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
        finally:
            tmp.cleanup()

    def test_v050_b2_f1_baseline_fp_tamper_detection_in_kp3_and_kp4(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir, test_runner="unittest")
                baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
                data = json.loads(pathlib.Path(baseline_path).read_text(encoding="utf-8"))
                self.assertEqual(data["baseline_test_count"], 1)
                self.assertEqual(data["baseline_test_plan"]["test_runner"], "unittest")
                self.assertEqual(data["baseline_test_plan"]["test_paths"], ["tests/test_ok.py"])

                # Tamper with test_runner inside baseline_test_plan without updating baseline_fp
                tampered_runner = dict(data)
                tampered_runner["baseline_test_plan"] = dict(data["baseline_test_plan"])
                tampered_runner["baseline_test_plan"]["test_runner"] = "pytest"
                _write_text(baseline_path, json.dumps(tampered_runner, sort_keys=True, indent=2))
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)
                self.assertIn("BASELINE_TAMPERED", {f.code for f in kp3_env.findings})

                # Tamper with baseline_test_count
                tampered_cnt = dict(data)
                tampered_cnt["baseline_test_count"] = 0
                _write_text(baseline_path, json.dumps(tampered_cnt, sort_keys=True, indent=2))
                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
                self.assertIn("BASELINE_TAMPERED", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_f2_kp4_replays_baseline_and_blocks_test_count_regression(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            _write_text(
                os.path.join(legacy_root, "tests", "test_ok.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_one(self) -> None:\n"
                    "        self.assertEqual(add_one(1), 2)\n"
                    "    def test_two(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            preserve_hash = _sha256_bytes(b"")
            extra_cut = (
                '\n[repo_cut.test_ok]\n'
                'path = "tests/test_ok.py"\n'
                'cut_scope = "adapt"\n'
                'subsystem = "tests"\n'
                'compat_verdict = "KEEP_COMPAT"\n'
                'rationale = "Test file edit."\n'
            )
            _write_text(
                os.path.join(run_dir, "structure_map.md"),
                _make_sample_map(preserve_hash, extra_cut_toml=extra_cut),
            )
            # Overlay drops one of the two baseline tests!
            _write_text(
                os.path.join(overlay_dir, "tests", "test_ok.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_one(self) -> None:\n"
                    "        self.assertEqual(add_one(1), 2)\n"
                ),
            )
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlind(unittest.TestCase):\n"
                    "    def test_add(self) -> None:\n"
                    "        self.assertEqual(add_one(4), 5)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir, test_paths="tests/test_ok.py")
                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
            self.assertEqual(resolve_exit_code((kp4_env,)), 1)
            self.assertIn("TEST_COUNT_REGRESSION", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_f2_kp4_zero_baseline_test_count_emits_unchecked(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlind(unittest.TestCase):\n"
                    "    def test_add(self) -> None:\n"
                    "        self.assertEqual(add_one(4), 5)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                # Static-only scan => baseline_test_count == 0
                self._seed_kp0_scan(legacy_root, run_dir, test_paths="")
                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
            self.assertEqual(kp4_env.findings, ())
            self.assertTrue(
                any(i.item == "test_count_regression" for i in kp4_env.unchecked_scope)
            )
            self.assertEqual(resolve_exit_code((kp4_env,)), 1)
        finally:
            tmp.cleanup()

    def test_v050_b3_blind_test_ast_blocks_before_sandbox_execution(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            # Static mock targeting internal module must be blocked by validate_blind_test_ast BEFORE sandbox runs.
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from unittest import mock\n"
                    "import sample_pkg.math_ops as math_ops\n\n"
                    "class TestStaticMock(unittest.TestCase):\n"
                    "    def test_bad(self) -> None:\n"
                    "        with mock.patch('sample_pkg.math_ops.add_one', return_value=0):\n"
                    "            self.assertEqual(math_ops.add_one(1), 0)\n"
                ),
            )
            recorded_manifests: list[object] = []
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(
                    recorded_manifests=recorded_manifests
                ),
            ):
                scan_env, _ = local_gates.run_local_scan(
                    legacy_root,
                    "python",
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((scan_env,)), 1)
                self.assertIn("INTERNAL_MOCK", {f.code for f in scan_env.findings})
                self.assertEqual(len(recorded_manifests), 0)

                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--unit", "math_ops"),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)
                self.assertIn("INTERNAL_MOCK", {f.code for f in kp3_env.findings})
                self.assertEqual(len(recorded_manifests), 0)

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (
                        ("--run-dir", run_dir),
                        ("--allow-unverified-receipts", "true"),
                        ("--json", "true"),
                    ),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
                self.assertIn("INTERNAL_MOCK", {f.code for f in kp4_env.findings})
                self.assertEqual(len(recorded_manifests), 0)
        finally:
            tmp.cleanup()

    def test_v050_b5_kp3_and_kp4_block_on_legacy_root_mutated_vs_kp0(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                # Mutate legacy_root AFTER KP0 scan (non-git repo)
                _write_text(
                    os.path.join(legacy_root, "sample_pkg", "math_ops.py"),
                    "def add_one(value: int) -> int:\n    return value + 1  # edited\n",
                )
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)
                self.assertIn("LEGACY_ROOT_MUTATED", {f.code for f in kp3_env.findings})

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
                self.assertIn("LEGACY_ROOT_MUTATED", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_b5_kp3_and_kp4_block_on_legacy_root_git_dirty(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            subprocess.run(["git", "init", "-q", legacy_root], check=True)
            subprocess.run(["git", "-C", legacy_root, "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", legacy_root, "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", legacy_root, "add", "."], check=True)
            subprocess.run(["git", "-C", legacy_root, "commit", "-q", "-m", "init"], check=True)

            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(2), 3)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                # Make git working tree dirty with an untracked file
                _write_text(os.path.join(legacy_root, "untracked_dirty.txt"), "dirty\n")
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)
                self.assertIn("LEGACY_ROOT_DIRTY", {f.code for f in kp3_env.findings})

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
                self.assertIn("LEGACY_ROOT_DIRTY", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_zero_dark_blocks_in_kp3_and_kp4(self) -> None:
        tmp, legacy_root, run_dir, overlay_dir = self._create_workspace()
        try:
            _write_text(
                os.path.join(overlay_dir, "sample_pkg", "math_ops.py"),
                (
                    "def _dead_helper(x: int) -> int:\n"
                    "    return x * 2\n\n"
                    "def add_one(value: int) -> int:\n"
                    "    return value + 1\n"
                ),
            )
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindPartial(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(5), 6)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 1)
                self.assertIn("ZONE_DARK_SPOT", {f.code for f in kp3_env.findings})

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 1)
                self.assertIn("ZONE_DARK_SPOT", {f.code for f in kp4_env.findings})
        finally:
            tmp.cleanup()

    def test_v050_f2_blind_conftest_not_mounted_and_not_loaded(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            blind_dir = os.path.join(run_dir, "units", "math_ops")
            marker_path = os.path.join(tmp.name, "conftest_loaded.flag")
            _write_text(
                os.path.join(blind_dir, "conftest.py"),
                (
                    f"with open({marker_path!r}, 'w', encoding='utf-8') as fh:\n"
                    "    fh.write('loaded')\n"
                    "raise RuntimeError('conftest.py must never be loaded')\n"
                ),
            )
            _write_text(
                os.path.join(blind_dir, "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindIsolated(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(10), 11)\n"
                ),
            )
            _write_valid_receipts(run_dir, ("math_ops",))
            recorded_stdins: list[bytes] = []
            recorded_manifests: list[object] = []
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(
                    recorded_stdins=recorded_stdins,
                    recorded_manifests=recorded_manifests,
                ),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                recorded_stdins.clear()
                recorded_manifests.clear()

                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 0)
                self.assertEqual(kp3_env.findings, ())

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 0)
                self.assertEqual(kp4_env.findings, ())

            self.assertFalse(os.path.exists(marker_path))
            real_blind_dir = os.path.realpath(blind_dir)
            for manifest in recorded_manifests:
                mounted = {os.path.realpath(m.source_path) for m in manifest.mounts}
                self.assertNotIn(real_blind_dir, mounted)
            for raw_stdin in (recorded_stdins[0], recorded_stdins[1]):
                payload = json.loads(raw_stdin.decode("utf-8"))
                self.assertIn("--noconftest", payload.get("extra_args", []))
        finally:
            tmp.cleanup()

    def test_v050_f3_kp2b_receipt_citing_structure_map_passes_kp3_and_kp4(self) -> None:
        tmp, legacy_root, run_dir, _ = self._create_workspace()
        try:
            _write_text(
                os.path.join(run_dir, "units", "math_ops", "test_blind.py"),
                (
                    "import unittest\n"
                    "from sample_pkg.math_ops import add_one\n\n"
                    "class TestBlindCiteMap(unittest.TestCase):\n"
                    "    def test_add_one(self) -> None:\n"
                    "        self.assertEqual(add_one(7), 8)\n"
                ),
            )
            _write_valid_receipts(
                run_dir,
                ("math_ops",),
                kp2b_extra_citations=[["structure_map.md", "# Sample Structure Map"]],
            )
            with mock.patch.object(
                adapter_registry,
                "get_sandbox_driver",
                side_effect=_make_deterministic_sandbox_factory(),
            ):
                self._seed_kp0_scan(legacy_root, run_dir)
                kp3_env, _ = local_gates.run_local_gate(
                    "kp3",
                    legacy_root,
                    (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp3_env,)), 0)
                self.assertEqual(kp3_env.findings, ())

                kp4_env, _ = local_gates.run_local_gate(
                    "kp4",
                    legacy_root,
                    (("--run-dir", run_dir), ("--json", "true")),
                )
                self.assertEqual(resolve_exit_code((kp4_env,)), 0)
                self.assertEqual(kp4_env.findings, ())
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
