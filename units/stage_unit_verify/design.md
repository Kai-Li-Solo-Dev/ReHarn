# Design: `stage_unit_verify` (`reharn/units/stage_unit_verify.py`)

## unit_preamble

```python
from __future__ import annotations

import dataclasses
import json
import secrets

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    map_to_env_core,
    pipeline_core,
    role_contract_core,
    room_core,
    verify_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    AuditReport,
    BuilderProjection,
    ChainLock,
    FactEnvelope,
    Finding,
    HarnessConfig,
    HumanCard,
    LinkGraph,
    ModelEndpoint,
    PatchApplyResult,
    PipelineState,
    ProbeContext,
    ProbeTrace,
    PublicSurfaceDiff,
    PublicSurfaceInventory,
    PublishResult,
    RepoCutPlan,
    RepoSnapshot,
    SpotTable,
    SupplyMount,
    SurfaceEntry,
    SystemFnResult,
    TargetPolicy,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
    UnitDiagnosisPackage,
    UnitSlice,
)
from reharn.core.ports_core import (
    LanguageAdapter,
    SandboxDriver,
    TestSupply,
    ToolchainSupply,
)
from reharn.units import repo_io, room_runner, trust_store_io
```

## Public Signatures

def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:
def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only (`dataclasses`, `json`, `secrets`). Zero third-party imports.
- Zero `ast.IfExp` anywhere in the module.
- Every function and helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- `allowed_meta_imports = []` (zero direct `os`, `sys`, `pathlib`, `shutil`, `subprocess`, `tempfile`, or `open` calls — delegate all file/dir/sandbox/trust I/O strictly to `repo_io`, `trust_store_io`, `adapter_registry`, and `room_runner`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Zero calls to retired `0.4.4` `LanguageAdapter` ops (`discover_legacy_tests`, `build_zone_pytest_invocation`, `parse_fd_trace`, `build_publish_steps`). All Zone probing and publish/supply-mount ops MUST go through `adapter_registry.get_test_supply(lang)` and `adapter_registry.get_toolchain_supply(lang)`.
- Allowed internal imports:
  - `reharn.core`: `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `verify_core`, `room_core`, `pipeline_core`
  - `reharn.adapters`: `registry as adapter_registry`
  - `reharn.units`: `repo_io`, `trust_store_io`, `room_runner`

## Preserved Private Helpers (KP1c F5 — Called by `tests/test_e2e_open_repo.py`)

The following 4 private helpers MUST be preserved with exact names, parameter signatures, and behavior:

1. `_module_from_file(rel_path: str) -> str`:
   - Normalize `\` to `/`, strip leading `"src/"` if present, strip trailing `".py"` if present, and replace `"/"` with `"."` (e.g., `"src/minilib/core.py"` -> `"minilib.core"`).
2. `_check_unsealed_units(units: tuple[UnitContract, ...], state: PipelineState) -> tuple[Finding, ...]`:
   - Check `sealed = dict(state.sealed_units)`. For each `unit` in `units` where `unit.unit_id not in sealed`, emit blocking `Finding("KP4_UNSEALED_UNIT", "BLOCKING", unit.unit_id, unit.file, f"Unit not sealed: {unit.unit_id}", "Seal unit in KP3.")`.
3. `_verify_kp1c_gate(trust_root: str, repo_id: str, state: PipelineState, actual_map_fp: str) -> FactEnvelope | None`:
   - Fail closed with `KP1C_RECEIPT_MISSING_OR_INVALID` if `not state.kp1c_receipt_fp` or `state.active_map_fp != actual_map_fp`.
   - Read verified receipt via `trust_store_io.read_verified_audit_receipt(trust_root, repo_id, "KP1c", "map", state.kp1c_receipt_fp)` and parse via `verify_core.parse_audit_report(raw)` (catching `OSError`/`ValueError` into `KP1C_RECEIPT_MISSING_OR_INVALID`).
   - Verify `report.verdict.upper() == "PASS"` and `dict(report.target_fingerprints).get("structure_map.md") == actual_map_fp`; return `None` on pass, else failing `FactEnvelope`.
4. `_check_unchecked_cut_paths(unchecked: tuple[UncheckedItem, ...], cut_plan: RepoCutPlan, units: tuple[UnitContract, ...]) -> tuple[Finding, ...]`:
   - Collect `cut_paths = {e.path for e in cut_plan.entries if e.cut_scope in ("reconstruct", "adapt")} | {u.file for u in units}`.
   - For each `item` in `unchecked` whose `item.item in cut_paths`, emit blocking `Finding("KP4_UNCHECKED_CUT_PATH", "BLOCKING", "system", item.item, item.reason, "Fix syntax/unanalyzable cut file.")`.

## Preserved Envelope Sources, Artifact Keys & Fingerprint Keys

To preserve full compatibility with blind tests, `pipeline_core.evaluate_kp_transition`, `verify_core.verify_auditor_report`, and legacy callers, the following exact string keys MUST NOT be renamed:

- **Envelope `source` names**:
  - KP2a: `"unit_design"` (passed to `evaluate_kp_transition("KP2a", ...)`)
  - KP2b: `"cold_unit_audit"` (passed to `evaluate_kp_transition("KP2b", ...)`)
  - KP3: `"unit_build"` (passed to `evaluate_kp_transition("KP3", ...)`)
  - KP4 (all 7 gates passed to `evaluate_kp_transition("KP4", ...)`): `"preserve"`, `"manifest_policy"`, `"zone"`, `"public_surface"`, `"handoff"`, `"publish"`, `"cold_audit"`
  - Status: `"status"`
- **Clean-room artifact keys**:
  - KP2a (`architect`): `"unit_slice.json"`, `"structure_map.md"`, plus optional `"diagnosis.json"` (on KP3 bounce) and `"audit_feedback.json"` (on KP2b retry).
  - KP2b (`cold_auditor`): `"unit_slice.json"`, `"design.md"`, `"test_blind.py"` (strictly NO `"decisions.json"`).
  - KP3 (`code_builder`): `"builder_projection.json"` (strictly NO `"test_blind.py"`).
  - KP4 (`overall_auditor`): `"patch_diff.txt"`, `"system_gate_summary.json"` (strictly NO `"decisions.json"`).
- **Audit target fingerprint keys**:
  - KP1c gate (`_verify_kp1c_gate`): `"structure_map.md"`.
  - KP2b (`_eval_kp2b_report`): `"slice_fp"`, `"design_fp"`, `"test_fp"`.
  - KP4 (`_eval_kp4_audit`): `"patch_diff"`, `"system_gate_summary"`.

## Workspace Layout Contract (Mandatory Everywhere)

Every stage (`run_prepare_and_audit_unit`, `run_build_unit`, `run_verify_system`, `run_status`) MUST compute all workspace paths exclusively via:
```python
layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id))
```
- Repo-level paths: `repo_dir`, `structure_map`, `overlay_dir`, `build_manifest` (STRICTLY outside `overlay_dir`), `events_log`.
- Unit-level paths (when `unit_id` is set): `unit_dir`, `design_md`, `test_blind_py`, `probe_scratch`.
- Creating scratch directories without `os`/`pathlib`: call `repo_io.write_atomic_text(dir_path + "/.ready", "")`.
- Reading unit artifacts without `open`: read via `repo_io.read_repo_snapshot(layout["unit_dir"], None)` and extract `"design.md"` and `"test_blind.py"`.

## Internal Helpers (All `CC <= 6`, `nesting <= 3`, `<= 25` lines, zero `ast.IfExp`)

1. Context dataclasses: `_Kp2Ctx`, `_Kp3Eval`, `_Kp4Ctx` (frozen dataclasses holding stage state, config, policy, adapter, driver, and layout).
2. Parsing & utility helpers:
   - `_extract_submitted(results, fn_name) -> str | None`: latest `res.ok is True` matching `fn_name` (NEVER fall back to raw `last_text`).
   - `_fail_envelope(source, code, pointer, msg) -> FactEnvelope`: seal single blocking `Finding`.
   - `_find_endpoint(endpoints, role) -> ModelEndpoint | None`, `_find_unit(units, unit_id) -> UnitContract | None`.
   - `_check_upstream_sealed(contract, state) -> tuple[str, ...]`.
   - `_slice_to_json`, `_projection_to_json`, `_diagnosis_to_json`, `_parse_json_obj`, `_parse_design_payload`, `_parse_source_payload`, `_pairs_from_raw`, `_parse_manifest_entries`, `_parse_baseline_inventory`.
   - `_parse_baseline_test_count(baseline_json: str | None) -> int`: parse `baseline_test_count` from KP0 `surface_baseline.json`; return `0` if missing, non-`int`, `bool`, or `< 0`.
   - `_collect_test_config_texts(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]`: extract `(rel_path, content)` pairs whose basename is in `("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini")` for `TestSupply.discover_test_plan`.
   - `_merge_mounts(*groups: tuple[SupplyMount, ...]) -> tuple[SupplyMount, ...]`: deduplicate mounts by `(kind, source_path, target_path, read_only)` preserving order.
   - `_replace_pair`, `_append_event`, `_load_map_text`, `_load_stage_context`.
3. KP2 helpers (`_kp2a_findings`, `_seal_kp2a_result`, `_run_kp2a_step`, `_eval_kp2b_report`, `_run_kp2b_step`, `_with_card`, `_accept_kp2b`, `_make_kp2_ctx`, `_kp2_extras`, `_check_kp2_endpoints`, `_kp2_handle_outcome`, `_kp2_run_one_attempt`, `_run_kp2_cycle`, `_build_kp2_unit_ctx`, `_prepare_kp2_ctx`):
   - Enforce `_verify_kp1c_gate` before starting KP2a/KP2b.
   - Validate design + `adapter.validate_blind_test_ast` before sealing KP2a.
   - Verify cross-model diversity (`role_contract_core.verify_cross_model_diversity`) and cold audit report (`verify_core.verify_auditor_report`) in KP2b.
   - Route via `pipeline_core.route_cold_audit_outcome`; persist KP2b receipt on PASS or escalate `HumanCard` on exhaustion.
4. KP3 helpers (`_seal_unit_overlay`, `_trace_summary_ok`, `_classify_trace_pair`, `_evaluate_kp3_submission`, `_copy_snapshot_files`, `_seed_probe_overlay`, `_run_kp3_builder_turn`, `_read_unit_pair`, `_verify_kp2b_receipt`, `_kp3_seal_transition`, `_kp3_escalate`, `_kp3_bounce`, `_kp3_route_step`, `_run_kp3_roundtrips`, `_check_kp3_preconditions`, `_start_kp3_build`):
   - Enforce `_verify_kp1c_gate`, upstream sealed deps (`_check_upstream_sealed`), and KP2b seal (`verify_kp3_audit_seal`).
   - Run blind `code_builder` in `layout["probe_scratch"]` (never passing `test_blind.py`), evaluate submission (`parse_and_map`, `check_complexity_and_purity`, `verify_static_env`, `seal_chain_lock`, `verify_zero_dark_and_mocks`), route via `route_unit_loop_outcome`, bounce to architect with `diagnosis.json` when needed, and seal unit into `layout["overlay_dir"]` + `layout["build_manifest"]` (outside `overlay_dir`).
5. KP4 gate helpers:
   - `_gate_preserve(patch_res, cut_plan, target_snap) -> FactEnvelope` + `_reverify_preserve_after_kp4(ctx, e_pres) -> FactEnvelope`.
   - `_check_kp4_manifest_file(layout, units, target_snap, max_bytes, state) -> tuple[Finding, ...]` (calls `_check_unsealed_units` and `verify_build_manifest`).
   - `_gate_manifest_policy(ctx) -> tuple[FactEnvelope, SpotTable, LinkGraph]` (calls `observe_legacy` + `_check_unchecked_cut_paths`, `parse_and_map`, `check_complexity_and_purity`, `extract_links`, `verify_registered_files_and_signatures`, `extract_static_env`, `verify_static_env`).
   - `_kp4_scratch_mounts(ctx: _Kp4Ctx) -> tuple[str, tuple[SupplyMount, ...]]`:
     - Create `kp4_scratch = ctx.layout["repo_dir"] + "/kp4_scratch"` via `repo_io.write_atomic_text(kp4_scratch + "/.ready", "")`.
     - Resolve `toolchain = adapter_registry.get_toolchain_supply(ctx.policy.lang)`.
     - Merge `ctx.driver.resolve_runtime_mounts(...)`, `toolchain.resolve_supply_mounts(ctx.target_root, ctx.config.target_venv, ctx.config.wheelhouse_dir)`, and `SupplyMount("legacy_ro", ctx.target_root, ctx.target_root, True)` via `_merge_mounts`.
   - `_evaluate_zone_findings(ctx: _Kp4Ctx, spot_table: SpotTable, lock: ChainLock, trace: ProbeTrace) -> tuple[Finding, ...]`:
     - Collect `zone_chain_core.verify_zero_dark_and_mocks(lock, spot_table)`.
     - Parse `baseline_test_count = _parse_baseline_test_count(ctx.baseline_json)`.
     - Enforce `zone_chain_core.verify_test_count_preserved(baseline_test_count, trace.cases_passed, ctx.target_root)` (emits blocking `TEST_COUNT_REGRESSION` when `baseline_test_count > 0 and trace.cases_passed < baseline_test_count`).
     - If `trace.exit_code != 0 or trace.cases_failed > 0 or trace.fault_origin != "none"`, append blocking `KP4_ZONE_TEST_FAILURE`.
   - `_gate_zone(ctx: _Kp4Ctx, spot_table: SpotTable) -> tuple[FactEnvelope, ChainLock, ProbeTrace | None]`:
     - Resolve `test_supply = adapter_registry.get_test_supply(ctx.policy.lang)`.
     - Discover `plan = test_supply.discover_test_plan(tuple(p for p, _ in ctx.target_snap.files), _collect_test_config_texts(ctx.target_snap.files))`.
     - Fail closed with `KP4_NO_TESTS` if `not plan.test_paths and not plan.doctest_paths`.
     - Generate `nonce = secrets.token_hex(16)` and `cut_mods = tuple(_module_from_file(u.file) for u in ctx.units)`.
     - Build invocation via `argv, stdin_b = test_supply.build_zone_probe_invocation(ctx.target_root, plan, spot_table, cut_mods, nonce, ctx.config.target_venv)` (preserving `plan.extra_args` and `plan.doctest_paths`).
     - Build manifest via `room_core.build_room_manifest("KP4", "overall_auditor", None, kp4_scratch, ctx.config, (), mounts, True)` (which sets `child_trace_fd=3` on `RoomManifest`), execute `room_runner.run_room_probe`, and parse `trace = test_supply.parse_fd_trace(fd_b, nonce, rc)`.
     - Seal `lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))` and compute `findings = _evaluate_zone_findings(ctx, spot_table, lock, trace)`.
     - Return `(ir_core.seal_envelope("zone", "system", ("zone_tests", ctx.target_root), (), findings), lock, trace)`.
   - `_gate_public_surface(ctx) -> tuple[FactEnvelope, PublicSurfaceDiff | None]`.
   - `_gate_handoff(ctx, link_graph) -> FactEnvelope`.
   - `_gate_publish(ctx: _Kp4Ctx) -> tuple[FactEnvelope, PublishResult | None]`:
     - Select `tests_dir` (`"surface_tests"` if any path starts with `"surface_tests/"`, else `"tests"`).
     - Resolve `toolchain = adapter_registry.get_toolchain_supply(ctx.policy.lang)`.
     - Build `steps = toolchain.build_publish_steps(ctx.target_root, abs_tests_dir, ctx.config.wheelhouse_dir, ctx.config.target_venv, ctx.policy)`.
     - Build manifest via `room_core.build_room_manifest("KP4", "overall_auditor", None, kp4_scratch, ctx.config, ("PATH",), mounts, False)` with `kp4_scratch, mounts = _kp4_scratch_mounts(ctx)`, run `room_runner.run_room_publish`, and emit blocking `KP4_PUBLISH_FAILED` if `not pub.passed or pub.exit_code != 0`.
   - `_eval_kp4_audit`, `_gate_cold_audit`, `_record_kp4_seam_plan`, `_build_kp4_summary`, `_run_kp4_gates`, `_prepare_kp4_ctx`.

## Public Function Specifications

### `def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:`
- Load context, enforce `_verify_kp1c_gate`, slice unit order, and execute `_run_kp2_cycle` (KP2a architect -> KP2b cold_auditor -> receipt seal or human escalation).

### `def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:`
- Load context, enforce `_verify_kp1c_gate`, verify upstream sealed dependencies and KP2b seal (`verify_kp3_audit_seal`), and execute `_run_kp3_roundtrips` (blind `code_builder` -> Zone probe -> seal into overlay + build manifest or bounce/escalate).

### `def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:`
- Load context, enforce `_verify_kp1c_gate`, apply sealed overlay via `repo_io.apply_overlay_as_patch` (rejecting `legacy_root == target_root`), and execute all 7 KP4 gates (`preserve`, `manifest_policy`, `zone`, `public_surface`, `handoff`, `publish`, `cold_audit`) wired to `TestSupply` and `ToolchainSupply` with `verify_test_count_preserved` enforcement.
- Evaluate `pipeline_core.evaluate_kp_transition("KP4", all_envs)`; persist KP4 receipt on PASS or record seam roundtrip plan on failure.

### `def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:`
- Strictly read-only trust-store status inspection; never mutates `legacy_root` or trust store.
