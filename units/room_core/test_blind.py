from __future__ import annotations

import json
import unittest

from reharn.core import ir_core, map_to_env_core, role_contract_core as rcc, room_core

_VALID_TOML = """
max_audit_attempts = 3
max_unit_roundtrips = 3
max_seam_roundtrips = 2
network_mode = "offline"
network_allowlist = []
room_driver = "bwrap"
max_room_steps = 20
max_repo_read_bytes = 65536
http_timeout_sec = 60

[[endpoints]]
role = "code_builder"
family = "openai"
endpoint = "https://api.example.com/v1/chat/completions"
model = "gpt-test"
api_key_env = "REHARN_BUILDER_API_KEY"
"""

_SAMPLE_DESIGN_MD = """# Unit Design: `demo_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations
```

## Function Specifications

### 1. `compute`
```python
def compute(x: int) -> int:
```
- Returns `x + 1`.
"""

_SAMPLE_TEST_PY = """from __future__ import annotations

import unittest


class TestDemoCore(unittest.TestCase):
    def test_compute_positive(self) -> None:
        self.assertEqual(1 + 1, 2)
"""

_SAMPLE_SOURCE_PY = """from __future__ import annotations


def compute(x: int) -> int:
    return x + 1
"""

_SAMPLE_MAP_MD = """# Reconstruction Map

```toml
[map_meta]
version = "0.4.1"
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

[repo_cut.keep]
path = "demo/keep.py"
cut_scope = "preserve"
subsystem = "legacy"
compat_verdict = "KEEP_COMPAT"
rationale = "Keep untouched"

[repo_cut.seam]
path = "demo/seam.py"
cut_scope = "adapt"
subsystem = "seam"
compat_verdict = "KEEP_COMPAT"
rationale = "Minimal seam wiring"

[repo_cut.core]
path = "demo/core.py"
cut_scope = "reconstruct"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Reconstruct core"

[surface.s_drop_export]
surface_id = "s_drop_export"
kind = "public_api"
entrypoint = "demo.legacy.removed_fn"
description = "Deprecated API"
keep_verdict = "INTENTIONAL_BREAK"

[surface.s_drop_cli]
surface_id = "s_drop_cli"
kind = "cli"
entrypoint = "old-cli"
description = "Deprecated CLI"
keep_verdict = "INTENTIONAL_BREAK"

[unit.demo_core]
unit_id = "demo_core"
order = 1
file = "demo/core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Demo core logic"
invariants = ["Pure stdlib"]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_demo(x: int) -> int:",
]

[unit.demo_seam]
unit_id = "demo_seam"
order = 2
file = "demo/seam.py"
zone = "core"
cut_scope = "adapt"
depends_on = ["demo_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Demo seam adapter"
invariants = ["Thin seam"]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def seam_entry() -> int:",
]
```
"""


class _StubAdapter3:
    def __init__(self, findings: tuple[ir_core.Finding, ...] = ()) -> None:
        self.calls: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = []
        self._findings = findings

    def validate_blind_test_ast(
        self,
        test_source: str,
        internal_modules: tuple[str, ...],
        allowed_env: tuple[str, ...],
    ) -> tuple[ir_core.Finding, ...]:
        self.calls.append((test_source, internal_modules, allowed_env))
        return self._findings


class _StubAdapter2:
    def __init__(self, findings: tuple[ir_core.Finding, ...] = ()) -> None:
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self._findings = findings

    def validate_blind_test_ast(
        self,
        test_source: str,
        internal_modules: tuple[str, ...],
    ) -> tuple[ir_core.Finding, ...]:
        self.calls.append((test_source, internal_modules))
        return self._findings


class _StubSourceAdapter:
    def __init__(
        self,
        metrics: tuple[ir_core.ComplexityMetric, ...] = (),
        load_events: tuple[ir_core.LoadEvent, ...] = (),
        ast_findings: tuple[ir_core.Finding, ...] = (),
        env_signals: tuple[ir_core.EnvSignal, ...] = (),
    ) -> None:
        self._metrics = metrics
        self._load_events = load_events
        self._ast_findings = ast_findings
        self._env_signals = env_signals
        self.parse_calls = 0
        self.env_calls = 0

    def parse_and_map(
        self,
        code_files: tuple[tuple[str, str], ...],
        meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...],
        target_policy: ir_core.TargetPolicy,
    ) -> tuple[
        ir_core.SpotTable,
        tuple[ir_core.ComplexityMetric, ...],
        tuple[ir_core.LoadEvent, ...],
        tuple[ir_core.Finding, ...],
    ]:
        self.parse_calls += 1
        return (ir_core.SpotTable(()), self._metrics, self._load_events, self._ast_findings)

    def extract_static_env(
        self,
        code_files: tuple[tuple[str, str], ...],
        env_declarations: tuple[tuple[str, str], ...],
    ) -> tuple[ir_core.EnvSignal, ...]:
        self.env_calls += 1
        return self._env_signals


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


def _make_unit_contract(
    file_path: str = "demo/core.py",
    allowed_env: tuple[str, ...] = (),
) -> ir_core.UnitContract:
    return ir_core.UnitContract(
        unit_id="demo_core",
        order=1,
        file=file_path,
        zone="core",
        cut_scope="reconstruct",
        depends_on=(),
        allowed_env=allowed_env,
        allowed_meta_imports=(),
        responsibility="Demo core",
        invariants=("Pure stdlib",),
        max_cc=6,
        max_nesting=3,
        max_lines=25,
        public_signatures=("def compute(x: int) -> int:",),
    )


def _valid_public_inventory_json(
    exports: list[str] | None = None,
    cli_scripts: list[list[str]] | None = None,
) -> str:
    if exports is None:
        exports = [
            "demo.keep.kept_fn",
            "demo.core.run_demo",
            "demo.legacy.removed_fn",
        ]
    if cli_scripts is None:
        cli_scripts = [
            ["demo-cli", "demo.core:run_demo"],
            ["old-cli", "demo.old:main"],
        ]
    return json.dumps(
        {
            "exports": exports,
            "signatures": [],
            "cli_scripts": cli_scripts,
            "env_keys": [],
        }
    )


def _valid_surface_baseline_json(
    unchecked_scope: list[dict[str, str]] | None = None,
) -> str:
    if unchecked_scope is None:
        unchecked_scope = []
    return json.dumps(
        {
            "legacy_fp": "abc123",
            "surfaces": [],
            "surface_tests_fp": "def456",
            "public_inventory": {
                "exports": [],
                "signatures": [],
                "cli_scripts": [],
                "env_keys": [],
            },
            "live_files": ["demo/core.py"],
            "baseline_fp": "base789",
            "unchecked_scope": unchecked_scope,
        }
    )


def _build_kp1a_context() -> tuple[ir_core.RoomManifest, ir_core.RoleSpec, ir_core.DispatchContext]:
    cfg, _ = room_core.parse_harness_config(_VALID_TOML)
    manifest, findings = room_core.build_room_manifest(
        "KP1a", "restructure_agent", None, "/work", cfg, (), (), False
    )
    assert manifest is not None and findings == ()
    role_spec = rcc.get_role_spec("restructure_agent", "KP1a", None)
    ctx = ir_core.DispatchContext(None, None, "", False, 0)
    return (manifest, role_spec, ctx)


def _build_kp2a_context(
    unit_contract: ir_core.UnitContract | None,
    unit_id: str = "demo_core",
) -> tuple[ir_core.RoomManifest, ir_core.RoleSpec, ir_core.DispatchContext]:
    cfg, _ = room_core.parse_harness_config(_VALID_TOML)
    manifest, findings = room_core.build_room_manifest(
        "KP2a", "architect", unit_id, "/work", cfg, (), (), False
    )
    assert manifest is not None and findings == ()
    role_spec = rcc.get_role_spec("architect", "KP2a", unit_id)
    ctx = ir_core.DispatchContext(unit_contract, None, "", False, 0)
    return (manifest, role_spec, ctx)


def _build_kp3_context(
    unit_contract: ir_core.UnitContract | None,
    target_policy: ir_core.TargetPolicy | None,
    unit_id: str = "demo_core",
) -> tuple[ir_core.RoomManifest, ir_core.RoleSpec, ir_core.DispatchContext]:
    cfg, _ = room_core.parse_harness_config(_VALID_TOML)
    manifest, findings = room_core.build_room_manifest(
        "KP3", "code_builder", unit_id, "/work", cfg, (), (), True
    )
    assert manifest is not None and findings == ()
    role_spec = rcc.get_role_spec("code_builder", "KP3", unit_id)
    ctx = ir_core.DispatchContext(unit_contract, target_policy, "", False, 0)
    return (manifest, role_spec, ctx)


class TestRoomCore(unittest.TestCase):
    def test_parse_harness_config_positive(self) -> None:
        cfg, findings = room_core.parse_harness_config(_VALID_TOML)
        self.assertEqual(findings, ())
        self.assertEqual(cfg.room_driver, "bwrap")
        self.assertEqual(cfg.endpoints[0].api_key_env, "REHARN_BUILDER_API_KEY")

    def test_parse_harness_config_rejects_policy_key_and_bad_env(self) -> None:
        top_level_bad = "stdlib_only = true\n" + _VALID_TOML
        _, f_top = room_core.parse_harness_config(top_level_bad)
        self.assertIn("CONFIG_FORBIDDEN_POLICY_KEY", {f.code for f in f_top})

        nested_endpoint_bad = _VALID_TOML + "\nstdlib_only = true\n"
        _, f_nested = room_core.parse_harness_config(nested_endpoint_bad)
        self.assertIn("CONFIG_FORBIDDEN_POLICY_KEY", {f.code for f in f_nested})

        nested_table_bad = _VALID_TOML + "\n[harness]\nforbid_inline_branch = true\n"
        _, f_table = room_core.parse_harness_config(nested_table_bad)
        self.assertIn("CONFIG_FORBIDDEN_POLICY_KEY", {f.code for f in f_table})

        bad_env = _VALID_TOML.replace("REHARN_BUILDER_API_KEY", "AWS_SECRET_ACCESS_KEY")
        _, findings2 = room_core.parse_harness_config(bad_env)
        self.assertIn("CONFIG_DISALLOWED_API_KEY_ENV", {f.code for f in findings2})

    def test_parse_harness_config_invalid_toml_driver_and_network(self) -> None:
        _, f_toml = room_core.parse_harness_config("not = [valid toml")
        self.assertIn("CONFIG_TOML_INVALID", {f.code for f in f_toml})
        bad_net = _VALID_TOML.replace('network_mode = "offline"', 'network_mode = "unrestricted"')
        _, f_net = room_core.parse_harness_config(bad_net)
        self.assertIn("CONFIG_INVALID_NETWORK_MODE", {f.code for f in f_net})
        bad_drv = _VALID_TOML.replace('room_driver = "bwrap"', 'room_driver = "docker"')
        _, f_drv = room_core.parse_harness_config(bad_drv)
        self.assertIn("CONFIG_INVALID_DRIVER", {f.code for f in f_drv})

    def test_build_room_manifest_and_admission_positive(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        mounts = (
            ir_core.SupplyMount("slice", "/ro", "/slice", True),
            ir_core.SupplyMount("work_dir", "/work", "/work", False),
        )
        manifest, findings = room_core.build_room_manifest(
            "KP3", "code_builder", "ir_core", "/work", cfg, ("PATH",), mounts, True
        )
        self.assertIsNotNone(manifest)
        self.assertEqual(findings, ())
        assert manifest is not None
        self.assertEqual(manifest.child_trace_fd, 3)
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        self.assertEqual(room_core.validate_room_admission(manifest, role_spec), ())

    def test_build_room_manifest_blocks_api_key_env_leak(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        manifest, findings = room_core.build_room_manifest(
            "KP3",
            "code_builder",
            "ir_core",
            "/work",
            cfg,
            ("REHARN_API_KEY",),
            (),
            False,
        )
        self.assertIsNone(manifest)
        self.assertIn("MANIFEST_FORBIDDEN_API_KEY_ENV", {f.code for f in findings})

    def test_validate_room_admission_rejects_writable_mount_and_api_key(self) -> None:
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        bad_manifest = ir_core.RoomManifest(
            stage="KP3",
            role="code_builder",
            unit_id="ir_core",
            work_dir="/work",
            network_mode="offline",
            network_allowlist=(),
            driver_name="bwrap",
            allowed_env=("REHARN_BUILDER_API_KEY",),
            mounts=(ir_core.SupplyMount("legacy_ro", "/l", "/l", False),),
            allowed_system_fns=("bash",),
            max_steps=5,
            max_read_bytes=1024,
            child_trace_fd=3,
        )
        codes = {f.code for f in room_core.validate_room_admission(bad_manifest, role_spec)}
        self.assertIn("ADMISSION_API_KEY_LEAK", codes)
        self.assertIn("ADMISSION_WRITABLE_MOUNT", codes)
        self.assertIn("ADMISSION_FORBIDDEN_TOOL", codes)

    def test_validate_room_admission_role_mismatch_and_unauthorized_fn(self) -> None:
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        bad_manifest = ir_core.RoomManifest(
            stage="KP2a",
            role="architect",
            unit_id="ir_core",
            work_dir="/work",
            network_mode="offline",
            network_allowlist=(),
            driver_name="bwrap",
            allowed_env=(),
            mounts=(),
            allowed_system_fns=("submit_reconstruction_map",),
            max_steps=5,
            max_read_bytes=1024,
            child_trace_fd=None,
        )
        codes = {f.code for f in room_core.validate_room_admission(bad_manifest, role_spec)}
        self.assertIn("ADMISSION_ROLE_MISMATCH", codes)
        self.assertIn("ADMISSION_UNAUTHORIZED_FN", codes)

    def test_dispatch_system_fn_effect_and_denied_artifact(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        manifest, _ = room_core.build_room_manifest(
            "KP3", "code_builder", "ir_core", "/work", cfg, (), (), True
        )
        assert manifest is not None
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        ctx = ir_core.DispatchContext(None, None, "", False, 0)
        probe_call = ir_core.SystemFnCall("c1", "run_unit_probe", "KP3", "code_builder", "ir_core", "{}")
        res, eff = room_core.dispatch_system_fn(probe_call, manifest, role_spec, (), None, ctx)
        self.assertIsNone(res)
        self.assertIsNotNone(eff)
        assert eff is not None
        self.assertEqual(eff.effect_kind, "run_unit_probe")
        read_call = ir_core.SystemFnCall(
            "c2",
            "read_artifact",
            "KP3",
            "code_builder",
            "ir_core",
            json.dumps({"key": "units/ir_core/test_blind.py"}),
        )
        res2, eff2 = room_core.dispatch_system_fn(
            read_call,
            manifest,
            role_spec,
            (("units/ir_core/test_blind.py", "secret"),),
            None,
            ctx,
        )
        self.assertIsNone(eff2)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)

    def test_submit_unit_design_preserves_test_blind_py_and_passes_3_args(self) -> None:
        unit_contract = _make_unit_contract("src/demo/core.py", ("DEMO_MODE",))
        manifest, role_spec, ctx = _build_kp2a_context(unit_contract)
        adapter = _StubAdapter3()
        call = ir_core.SystemFnCall(
            "d1",
            "submit_unit_design",
            "KP2a",
            "architect",
            "demo_core",
            json.dumps({"design_md": _SAMPLE_DESIGN_MD, "test_blind_py": _SAMPLE_TEST_PY}),
        )
        res, eff = room_core.dispatch_system_fn(call, manifest, role_spec, (), adapter, ctx)
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res.ok)
        payload = json.loads(res.payload_json)
        self.assertEqual(payload["design_md"], _SAMPLE_DESIGN_MD)
        self.assertEqual(payload["test_blind_py"], _SAMPLE_TEST_PY)
        self.assertTrue(isinstance(payload.get("test_fp"), str) and len(payload["test_fp"]) > 0)
        self.assertEqual(len(adapter.calls), 1)
        seen_src, seen_mods, seen_env = adapter.calls[0]
        self.assertEqual(seen_src, _SAMPLE_TEST_PY)
        self.assertIn("demo.core", seen_mods)
        self.assertEqual(seen_env, ("DEMO_MODE",))

    def test_submit_unit_design_falls_back_safely_for_2_arg_mock_adapter(self) -> None:
        unit_contract = _make_unit_contract("demo/core.py", ("DEMO_MODE",))
        manifest, role_spec, ctx = _build_kp2a_context(unit_contract)
        adapter = _StubAdapter2()
        call = ir_core.SystemFnCall(
            "d2",
            "submit_unit_design",
            "KP2a",
            "architect",
            "demo_core",
            json.dumps({"design_md": _SAMPLE_DESIGN_MD, "test_blind_py": _SAMPLE_TEST_PY}),
        )
        res, eff = room_core.dispatch_system_fn(call, manifest, role_spec, (), adapter, ctx)
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res.ok)
        payload = json.loads(res.payload_json)
        self.assertEqual(payload["test_blind_py"], _SAMPLE_TEST_PY)
        self.assertEqual(len(adapter.calls), 1)
        seen_src, seen_mods = adapter.calls[0]
        self.assertEqual(seen_src, _SAMPLE_TEST_PY)
        self.assertIn("demo.core", seen_mods)

    def test_submit_unit_design_blocks_on_ast_finding_and_api_key_env(self) -> None:
        unit_contract = _make_unit_contract("demo/core.py", ("DEMO_MODE",))
        manifest, role_spec, ctx = _build_kp2a_context(unit_contract)
        blocking = ir_core.Finding(
            "BLIND_TEST_UNSAFE", "blocking", "demo_core", "test_blind.py", "Internal mock", "Remove mock"
        )
        adapter = _StubAdapter3((blocking,))
        call = ir_core.SystemFnCall(
            "d3",
            "submit_unit_design",
            "KP2a",
            "architect",
            "demo_core",
            json.dumps({"design_md": _SAMPLE_DESIGN_MD, "test_blind_py": _SAMPLE_TEST_PY}),
        )
        res, eff = room_core.dispatch_system_fn(call, manifest, role_spec, (), adapter, ctx)
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        self.assertIn("BLIND_TEST_UNSAFE", {f.code for f in res.findings})

        bad_contract = _make_unit_contract("demo/core.py", ("REHARN_API_KEY",))
        manifest2, role_spec2, ctx2 = _build_kp2a_context(bad_contract)
        res2, _ = room_core.dispatch_system_fn(call, manifest2, role_spec2, (), _StubAdapter3(), ctx2)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("DESIGN_FORBIDDEN_API_KEY_ENV", {f.code for f in res2.findings})

    def test_submit_unit_design_fails_closed_on_missing_context(self) -> None:
        call = ir_core.SystemFnCall(
            "d4",
            "submit_unit_design",
            "KP2a",
            "architect",
            "demo_core",
            json.dumps({"design_md": _SAMPLE_DESIGN_MD, "test_blind_py": _SAMPLE_TEST_PY}),
        )
        manifest_no_uc, role_no_uc, ctx_no_uc = _build_kp2a_context(None)
        res_no_uc, eff1 = room_core.dispatch_system_fn(
            call, manifest_no_uc, role_no_uc, (), _StubAdapter3(), ctx_no_uc
        )
        self.assertIsNone(eff1)
        self.assertIsNotNone(res_no_uc)
        assert res_no_uc is not None
        self.assertFalse(res_no_uc.ok)
        self.assertIn("DISPATCH_MISSING_CONTEXT", {f.code for f in res_no_uc.findings})

        manifest_ok, role_ok, ctx_ok = _build_kp2a_context(_make_unit_contract())
        res_no_adapter, eff2 = room_core.dispatch_system_fn(
            call, manifest_ok, role_ok, (), None, ctx_ok
        )
        self.assertIsNone(eff2)
        self.assertIsNotNone(res_no_adapter)
        assert res_no_adapter is not None
        self.assertFalse(res_no_adapter.ok)
        self.assertIn("DISPATCH_MISSING_CONTEXT", {f.code for f in res_no_adapter.findings})

    def test_submit_reconstruction_map_positive_all_coverage_and_preserve_unchecked(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        artifacts = (
            ("public_inventory.json", _valid_public_inventory_json()),
            (
                "surface_baseline.json",
                _valid_surface_baseline_json(
                    [{"item": "demo/keep.py", "reason": "Dynamic legacy preserved file"}]
                ),
            ),
        )
        call = ir_core.SystemFnCall(
            "m1",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        res, eff = room_core.dispatch_system_fn(call, manifest, role_spec, artifacts, None, ctx)
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res.ok)
        self.assertEqual(res.findings, ())

    def test_submit_reconstruction_map_missing_or_invalid_public_inventory(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        call = ir_core.SystemFnCall(
            "m2",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        baseline_only = (("surface_baseline.json", _valid_surface_baseline_json()),)
        res, _ = room_core.dispatch_system_fn(call, manifest, role_spec, baseline_only, None, ctx)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        self.assertIn("MAP_MISSING_PUBLIC_INVENTORY", {f.code for f in res.findings})

        bad_json_artifacts = (
            ("public_inventory.json", "{not-json"),
            ("surface_baseline.json", _valid_surface_baseline_json()),
        )
        res2, _ = room_core.dispatch_system_fn(call, manifest, role_spec, bad_json_artifacts, None, ctx)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("MAP_MISSING_PUBLIC_INVENTORY", {f.code for f in res2.findings})

        empty_obj_artifacts = (
            ("public_inventory.json", "{}"),
            ("surface_baseline.json", _valid_surface_baseline_json()),
        )
        res3, _ = room_core.dispatch_system_fn(call, manifest, role_spec, empty_obj_artifacts, None, ctx)
        self.assertIsNotNone(res3)
        assert res3 is not None
        self.assertFalse(res3.ok)
        self.assertIn("MAP_MISSING_PUBLIC_INVENTORY", {f.code for f in res3.findings})

    def test_submit_reconstruction_map_missing_or_invalid_surface_baseline(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        call = ir_core.SystemFnCall(
            "m3",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        inv_only = (("public_inventory.json", _valid_public_inventory_json()),)
        res, _ = room_core.dispatch_system_fn(call, manifest, role_spec, inv_only, None, ctx)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        self.assertIn("MAP_MISSING_SURFACE_BASELINE", {f.code for f in res.findings})

        bad_base = (
            ("public_inventory.json", _valid_public_inventory_json()),
            ("surface_baseline.json", "not-json"),
        )
        res2, _ = room_core.dispatch_system_fn(call, manifest, role_spec, bad_base, None, ctx)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("MAP_MISSING_SURFACE_BASELINE", {f.code for f in res2.findings})

        empty_base = (
            ("public_inventory.json", _valid_public_inventory_json()),
            ("surface_baseline.json", "{}"),
        )
        res3, _ = room_core.dispatch_system_fn(call, manifest, role_spec, empty_base, None, ctx)
        self.assertIsNotNone(res3)
        assert res3 is not None
        self.assertFalse(res3.ok)
        self.assertIn("MAP_MISSING_SURFACE_BASELINE", {f.code for f in res3.findings})

    def test_submit_reconstruction_map_missing_both_kp0_artifacts(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        call = ir_core.SystemFnCall(
            "m4",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        res, _ = room_core.dispatch_system_fn(call, manifest, role_spec, (), None, ctx)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        codes = {f.code for f in res.findings}
        self.assertIn("MAP_MISSING_PUBLIC_INVENTORY", codes)
        self.assertIn("MAP_MISSING_SURFACE_BASELINE", codes)

    def test_submit_reconstruction_map_rejects_uncovered_export_and_cli_script(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        call = ir_core.SystemFnCall(
            "m5",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        uncovered_export_inv = _valid_public_inventory_json(
            exports=["demo.core.run_demo", "demo.core.dropped_without_break"],
            cli_scripts=[],
        )
        res, _ = room_core.dispatch_system_fn(
            call,
            manifest,
            role_spec,
            (
                ("public_inventory.json", uncovered_export_inv),
                ("surface_baseline.json", _valid_surface_baseline_json()),
            ),
            None,
            ctx,
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        self.assertIn("MAP_UNCOVERED_SURFACE", {f.code for f in res.findings})

        uncovered_cli_inv = _valid_public_inventory_json(
            exports=["demo.core.run_demo"],
            cli_scripts=[["forgotten-cli", "demo.core:missing_main"]],
        )
        res2, _ = room_core.dispatch_system_fn(
            call,
            manifest,
            role_spec,
            (
                ("public_inventory.json", uncovered_cli_inv),
                ("surface_baseline.json", _valid_surface_baseline_json()),
            ),
            None,
            ctx,
        )
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("MAP_UNCOVERED_SURFACE", {f.code for f in res2.findings})

    def test_submit_reconstruction_map_rejects_unchecked_reconstruct_and_adapt_paths(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        call = ir_core.SystemFnCall(
            "m6",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        reconstruct_unchecked = (
            ("public_inventory.json", _valid_public_inventory_json()),
            (
                "surface_baseline.json",
                _valid_surface_baseline_json(
                    [{"item": "demo/core.py", "reason": "SyntaxError in legacy file"}]
                ),
            ),
        )
        res, _ = room_core.dispatch_system_fn(
            call, manifest, role_spec, reconstruct_unchecked, None, ctx
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        self.assertIn("MAP_UNCHECKED_CUT_PATH", {f.code for f in res.findings})

        adapt_unchecked = (
            ("public_inventory.json", _valid_public_inventory_json()),
            (
                "surface_baseline.json",
                _valid_surface_baseline_json(
                    [{"item": "./demo/seam.py", "reason": "UnicodeDecodeError"}]
                ),
            ),
        )
        res2, _ = room_core.dispatch_system_fn(
            call, manifest, role_spec, adapt_unchecked, None, ctx
        )
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("MAP_UNCHECKED_CUT_PATH", {f.code for f in res2.findings})

    def test_submit_unit_source_positive_passes_map_to_env(self) -> None:
        unit_contract = _make_unit_contract("demo/core.py", ("DEMO_MODE",))
        policy = _make_target_policy()
        manifest, role_spec, ctx = _build_kp3_context(unit_contract, policy)
        adapter = _StubSourceAdapter(
            metrics=(ir_core.ComplexityMetric("demo/core.py", "compute", 2, 1, 5),),
            load_events=(),
            ast_findings=(),
            env_signals=(ir_core.EnvSignal("demo/core.py", "DEMO_MODE", True, False),),
        )
        call = ir_core.SystemFnCall(
            "s_ok",
            "submit_unit_source",
            "KP3",
            "code_builder",
            "demo_core",
            json.dumps({"source": _SAMPLE_SOURCE_PY}),
        )
        res, eff = room_core.dispatch_system_fn(call, manifest, role_spec, (), adapter, ctx)
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res.ok)
        self.assertEqual(res.findings, ())
        self.assertEqual(adapter.parse_calls, 1)
        self.assertEqual(adapter.env_calls, 1)
        payload = json.loads(res.payload_json)
        self.assertEqual(payload["source"], _SAMPLE_SOURCE_PY)

    def test_submit_unit_source_fails_closed_on_missing_context(self) -> None:
        call = ir_core.SystemFnCall(
            "s_ctx",
            "submit_unit_source",
            "KP3",
            "code_builder",
            "demo_core",
            json.dumps({"source": _SAMPLE_SOURCE_PY}),
        )
        unit_contract = _make_unit_contract()
        policy = _make_target_policy()
        adapter = _StubSourceAdapter()

        m1, r1, c1 = _build_kp3_context(None, policy)
        res1, _ = room_core.dispatch_system_fn(call, m1, r1, (), adapter, c1)
        self.assertIsNotNone(res1)
        assert res1 is not None
        self.assertFalse(res1.ok)
        self.assertIn("DISPATCH_MISSING_CONTEXT", {f.code for f in res1.findings})

        m2, r2, c2 = _build_kp3_context(unit_contract, None)
        res2, _ = room_core.dispatch_system_fn(call, m2, r2, (), adapter, c2)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("DISPATCH_MISSING_CONTEXT", {f.code for f in res2.findings})

        m3, r3, c3 = _build_kp3_context(unit_contract, policy)
        res3, _ = room_core.dispatch_system_fn(call, m3, r3, (), None, c3)
        self.assertIsNotNone(res3)
        assert res3 is not None
        self.assertFalse(res3.ok)
        self.assertIn("DISPATCH_MISSING_CONTEXT", {f.code for f in res3.findings})

    def test_submit_unit_source_rejects_ast_complexity_purity_and_static_env(self) -> None:
        unit_contract = _make_unit_contract("demo/core.py", ("DEMO_MODE",))
        policy = _make_target_policy()
        manifest, role_spec, ctx = _build_kp3_context(unit_contract, policy)
        call = ir_core.SystemFnCall(
            "s_bad",
            "submit_unit_source",
            "KP3",
            "code_builder",
            "demo_core",
            json.dumps({"source": _SAMPLE_SOURCE_PY}),
        )

        ast_finding = ir_core.Finding(
            "AST_FORBIDDEN_IFEXP", "blocking", "demo_core", "demo/core.py", "IfExp forbidden", "Use if/else"
        )
        bad_metrics = (ir_core.ComplexityMetric("demo/core.py", "compute", 12, 5, 40),)
        bad_loads = (ir_core.LoadEvent("demo/core.py", 1, "module_io"),)
        bad_env = (
            ir_core.EnvSignal("demo/core.py", "UNDECLARED_SECRET", False, False),
            ir_core.EnvSignal("demo/core.py", "<dynamic>", False, True),
        )
        adapter = _StubSourceAdapter(
            metrics=bad_metrics,
            load_events=bad_loads,
            ast_findings=(ast_finding,),
            env_signals=bad_env,
        )
        res, eff = room_core.dispatch_system_fn(call, manifest, role_spec, (), adapter, ctx)
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        actual_codes = {f.code for f in res.findings}
        self.assertIn("AST_FORBIDDEN_IFEXP", actual_codes)

        expected_purity_codes = {
            f.code
            for f in map_to_env_core.check_complexity_and_purity(
                bad_metrics, bad_loads, unit_contract, policy
            )
        }
        expected_env_codes = {
            f.code for f in map_to_env_core.verify_static_env((unit_contract,), bad_env)
        }
        self.assertTrue(len(expected_purity_codes) > 0)
        self.assertTrue(len(expected_env_codes) > 0)
        self.assertTrue(expected_purity_codes.issubset(actual_codes))
        self.assertTrue(expected_env_codes.issubset(actual_codes))

    def test_submit_unit_source_rejects_api_key_env_and_dispatch_blocks_forbidden_fn(self) -> None:
        bad_contract = _make_unit_contract("demo/core.py", ("REHARN_BUILDER_API_KEY",))
        policy = _make_target_policy()
        manifest, role_spec, ctx = _build_kp3_context(bad_contract, policy)
        src_call = ir_core.SystemFnCall(
            "s1",
            "submit_unit_source",
            "KP3",
            "code_builder",
            "demo_core",
            json.dumps({"source": _SAMPLE_SOURCE_PY}),
        )
        res, eff = room_core.dispatch_system_fn(
            src_call, manifest, role_spec, (), _StubSourceAdapter(), ctx
        )
        self.assertIsNone(eff)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.ok)
        self.assertIn("SOURCE_FORBIDDEN_API_KEY_ENV", {f.code for f in res.findings})

        bash_call = ir_core.SystemFnCall("s2", "bash", "KP3", "code_builder", "demo_core", "{}")
        res2, eff2 = room_core.dispatch_system_fn(bash_call, manifest, role_spec, (), None, ctx)
        self.assertIsNone(eff2)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)

    def test_submit_audit_report_valid_and_invalid(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        manifest, findings = room_core.build_room_manifest(
            "KP1c", "overall_auditor", None, "/work", cfg, (), (), False
        )
        self.assertIsNotNone(manifest)
        self.assertEqual(findings, ())
        assert manifest is not None
        role_spec = rcc.get_role_spec("overall_auditor", "KP1c", None)
        ctx = ir_core.DispatchContext(None, None, "", False, 0)

        valid_report = json.dumps(
            {
                "scope": "KP1c_map",
                "verdict": "PASS",
                "auditor_family": "anthropic",
                "target_fingerprints": [["structure_map.md", "abc123"]],
                "findings": [],
                "citations": [["structure_map.md", "version"]],
            }
        )
        ok_call = ir_core.SystemFnCall(
            "a1",
            "submit_audit_report",
            "KP1c",
            "overall_auditor",
            None,
            json.dumps({"report_json": valid_report}),
        )
        res_ok, eff_ok = room_core.dispatch_system_fn(ok_call, manifest, role_spec, (), None, ctx)
        self.assertIsNone(eff_ok)
        self.assertIsNotNone(res_ok)
        assert res_ok is not None
        self.assertTrue(res_ok.ok)
        self.assertEqual(res_ok.payload_json, valid_report)

        bad_call = ir_core.SystemFnCall(
            "a2",
            "submit_audit_report",
            "KP1c",
            "overall_auditor",
            None,
            json.dumps({"report_json": "{not-valid-json"}),
        )
        res_bad, eff_bad = room_core.dispatch_system_fn(bad_call, manifest, role_spec, (), None, ctx)
        self.assertIsNone(eff_bad)
        self.assertIsNotNone(res_bad)
        assert res_bad is not None
        self.assertFalse(res_bad.ok)
        self.assertIn("DISPATCH_AUDIT_INVALID", {f.code for f in res_bad.findings})

    def test_submit_reconstruction_map_accepts_dict_cli_scripts_and_rejects_malformed(self) -> None:
        manifest, role_spec, ctx = _build_kp1a_context()
        call = ir_core.SystemFnCall(
            "m_dict",
            "submit_reconstruction_map",
            "KP1a",
            "restructure_agent",
            None,
            json.dumps({"reconstruction_map_md": _SAMPLE_MAP_MD}),
        )
        dict_inv = json.dumps(
            {
                "exports": ["demo.keep.kept_fn", "demo.core.run_demo"],
                "signatures": [],
                "cli_scripts": {"demo-cli": "demo.core:run_demo", "old-cli": "demo.old:main"},
                "env_keys": [],
            }
        )
        res_ok, _ = room_core.dispatch_system_fn(
            call,
            manifest,
            role_spec,
            (
                ("public_inventory.json", dict_inv),
                ("surface_baseline.json", _valid_surface_baseline_json()),
            ),
            None,
            ctx,
        )
        self.assertIsNotNone(res_ok)
        assert res_ok is not None
        self.assertTrue(res_ok.ok)

        bad_dict_inv = json.dumps(
            {
                "exports": ["demo.core.run_demo"],
                "signatures": [],
                "cli_scripts": {"demo-cli": 123},
                "env_keys": [],
            }
        )
        res_bad, _ = room_core.dispatch_system_fn(
            call,
            manifest,
            role_spec,
            (
                ("public_inventory.json", bad_dict_inv),
                ("surface_baseline.json", _valid_surface_baseline_json()),
            ),
            None,
            ctx,
        )
        self.assertIsNotNone(res_bad)
        assert res_bad is not None
        self.assertFalse(res_bad.ok)
        self.assertIn("MAP_MISSING_PUBLIC_INVENTORY", {f.code for f in res_bad.findings})


if __name__ == "__main__":
    unittest.main()
