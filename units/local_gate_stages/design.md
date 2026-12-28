# Design Specification: `local_gate_stages` (`reharn/units/local_gate_stages.py`)

## 1. Unit Contract & Scope

- **Unit ID**: `local_gate_stages` (order `26`, zone `unit`, `cut_scope = "reconstruct"`).
- **Dependencies**: `ir_core`, `ports_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `pipeline_core`, `scan_plan_core`, `adapter_registry`, `repo_io`, `local_sandbox`, `local_receipts` (exact upper bound from `[unit.local_gate_stages].depends_on`) + Python stdlib (`__future__`, `ast`, `dataclasses`, `json`, `os`, `shutil`, `tempfile`).
- **Purity & Complexity Policy**:
  - Pure Python stdlib only (`stdlib_only = true`, `allowed_third_party = []`).
  - `allowed_env = []` (MUST NEVER read `os.environ` or `os.getenv`).
  - `allowed_meta_imports = ["os", "shutil", "tempfile", "open"]` (MUST NOT import `sys`, `subprocess`, `pathlib`, `urllib`, `importlib`, `model_gateway`, or `room_runner`).
  - `0` module-level load events (`require_load_purity = true`).
  - Every function strictly satisfies `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, and `0 ast.IfExp` (`forbid_inline_branch = true`).

## 2. Exact Imports (`unit_preamble`)

```python
from __future__ import annotations

import ast
import dataclasses
import json
import os
import shutil
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    map_to_env_core,
    pipeline_core,
    scan_plan_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    ChainLock,
    FactEnvelope,
    Finding,
    PatchApplyResult,
    ProbeTrace,
    RepoCutPlan,
    RepoSnapshot,
    RoomManifest,
    SpotTable,
    SupplyMount,
    SurfaceEntry,
    TargetPolicy,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
)
from reharn.core.scan_plan_core import BatchTraceResult
from reharn.units import local_receipts, local_sandbox, repo_io
```

## 3. Exact Public Signature (1 Function)

```python
def execute_local_gate(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
```

## 4. Module Constants & Internal Dataclasses

- `_ACTIVE_SCOPES: tuple[str, ...] = ("adapt", "reconstruct")`
- `_VALID_TEST_RUNNERS: tuple[str, ...] = ("auto", "pytest", "unittest")`
- `_SKIP_COPY_DIRS: frozenset[str] = frozenset({".git", ".venv", "venv", "__pycache__", ".pytest_cache"})`
- `_BASELINE_CORE_KEYS: tuple[str, ...] = ("lang", "py_file_count", "symbols", "env_signal_count", "file_hashes", "baseline_test_count", "baseline_test_plan")`
- `_PRE_EXEC_ERROR_CODES: frozenset[str] = frozenset({"UNKNOWN_LANG_ADAPTER", "INVALID_TEST_RUNNER", "SANDBOX_UNAVAILABLE", "SANDBOX_MOUNT_ERROR", "SNAPSHOT_READ_FAILED"})`
- Frozen internal dataclasses (to keep helper parameter lists short and clean):
  - `_GatePaths`: `base_dir: str`, `metadata_dir: str`, `units_dir: str`, `map_path: str`, `overlay_dir: str`, `target_repo: str`
  - `_ZoneRunSummary`: `findings: tuple[Finding, ...]`, `unchecked: tuple[UncheckedItem, ...]`, `passed: int`, `failed: int`, `hits: int`, `darks: int`

## 5. Behavioral Specifications

### 5.1 Entrypoint & Receipt Formatting (P5)
- `execute_local_gate(stage, legacy_root, opts)`:
  - Resolves `as_json = _opt_bool(opts, "json")`.
  - Validates `stage in ("kp1", "kp3", "kp4")`; otherwise fails closed with `BLOCKING` `UNKNOWN_GATE_STAGE` via `local_sandbox.seal_and_format_receipt("gate", "local_gates.gate", (), (), (err,), as_json)`.
  - Validates `os.path.isdir(legacy_root)`; otherwise fails closed with `BLOCKING` `LEGACY_ROOT_NOT_FOUND`.
  - Resolves workspace paths via `dict(local_sandbox.resolve_local_paths(legacy_root, opts))`.
  - Dispatches to `_gate_kp1`, `_gate_kp3`, or `_gate_kp4`.
- **P5 Guarantee**: ALL gate receipts (pass, fail, or unchecked) MUST be formatted via `local_sandbox.seal_and_format_receipt(...)` so every `UncheckedItem` is explicitly listed in `unchecked_count` and `unchecked_scope` whenever present. Duplicate `UncheckedItem`s (same `(item, reason)`) are deduplicated deterministically while preserving first-seen order.

### 5.2 `gate kp1` (`_gate_kp1`)
1. Loads and parses `paths.map_path` via `map_core.parse_structure_map`:
   - Missing file -> `BLOCKING` `MAP_NOT_FOUND`.
   - Parse exception -> `BLOCKING` `MAP_PARSE_ERROR`.
2. Unpacks `(policy, tier_policy, cut_plan, _surfaces, units) = parsed`.
3. Resolves language adapter via `adapter_registry.get_language_adapter(policy.lang or "python")` (on `ValueError` -> `BLOCKING` `UNKNOWN_LANG_ADAPTER`).
4. Runs deterministic KP1 checks and concatenates findings:
   - `map_core.validate_unit_dag(tier_policy, units)`
   - `adapter.validate_signatures(all_public_signatures)` where `all_public_signatures` is the flattened tuple of `unit.public_signatures` across all `units` (when adapter resolved).
   - `_check_kp1_preserve_hashes(cut_plan)`: emits `PRESERVE_HASH_MISSING` for any `preserve` cut entry lacking a non-empty hash in `cut_plan.preserve_hashes`, then appends deduplicated findings from `map_to_env_core.verify_preserve_hashes(cut_plan, cut_plan.preserve_hashes)`.
5. Builds details:
   - `("stage", "kp1")`, `("unit_count", str(len(units)))`, `("active_units", ",".join(active_ids))`.
6. Seals and formats via `local_sandbox.seal_and_format_receipt("gate", "local_gates.gate.kp1", details, (), findings, as_json)`.

### 5.3 `gate kp3` (`_gate_kp3`)
1. Strips `__pycache__` directories and `.pyc` files in `paths.overlay_dir` via `_strip_pycache_safe(paths.overlay_dir, legacy_root)` (failing closed with `OVERLAY_DISJOINT_VIOLATION` if `overlay_dir` is not disjoint from `legacy_root`).
2. Loads and parses `paths.map_path` (`MAP_NOT_FOUND` / `MAP_PARSE_ERROR`).
3. Validates `--test-runner` (default `"auto"`, allowed `("auto", "pytest", "unittest")`, failing with `INVALID_TEST_RUNNER` otherwise).
4. Selects target units (`_select_kp3_units`):
   - If `--unit` is provided: matches `unit_id` or fails closed with `UNKNOWN_UNIT`.
   - Else: selects all units with `cut_scope in ("adapt", "reconstruct")` whose `unit.file` exists in `paths.overlay_dir`; if none, fails closed with `NO_OVERLAY_UNITS`.
5. Runs pre-gate guards (`_run_pre_gate_guards`):
   - Loads & verifies `<metadata_dir>/surface_baseline.json`:
     - Missing -> `UncheckedItem("kp0_baseline_integrity", ...)`.
     - Invalid JSON / non-dict / `baseline_fp` mismatch -> `BLOCKING` `BASELINE_TAMPERED`.
     - Missing/empty `file_hashes` -> `UncheckedItem("kp0_legacy_file_hashes", ...)`.
   - Calls `local_sandbox.verify_legacy_integrity(legacy_root, paths.metadata_dir)` (`LEGACY_ROOT_MUTATED` + `LEGACY_ROOT_DIRTY`).
   - Calls `local_receipts.verify_stage_audit_receipts(legacy_root, paths.metadata_dir, paths.map_path, paths.units_dir, opts, units, surfaces, selected, require_kp4=False, live_diff_fp=None)`.
   - **P9 Fail-Fast Guard**: If `AUDIT_KEY_UNSANDBOXED_FORBIDDEN` appears in receipt findings, immediately return the sealed receipt WITHOUT executing any sandbox tests.
6. Resolves language ports (`adapter`, `test_supply`) via `adapter_registry` (`UNKNOWN_LANG_ADAPTER` on error).
7. For each unit in `selected`:
   - Static checks (`_check_unit_static`):
     - Checks `<overlay_dir>/<unit.file>` exists (`UNIT_FILE_MISSING`).
     - Runs `adapter.parse_and_map`, `map_to_env_core.check_complexity_and_purity`, `adapter.extract_static_env`, and `map_to_env_core.verify_static_env`.
   - Computes unit `spot_table` via `adapter.observe_legacy(((unit.file, source),))`.
   - In a fresh `tempfile.TemporaryDirectory()` (`merged_dir`):
     - Copies `legacy_root` then `paths.overlay_dir` via `_copy_tree_isolated`.
     - Verifies `<units_dir>/<unit_id>/test_blind.py` exists (`MISSING_BLIND_SUITE`).
     - Runs pre-execution blind-test AST gating via `adapter.validate_blind_test_ast(test_source, (_file_to_module_name(unit.file),), unit.allowed_env)`. If blocking findings exist, skips sandbox execution and records them.
     - Stages blind test via `test_supply.stage_blind_test_path(merged_dir, unit.unit_id, "test_blind.py")` and `repo_io.write_atomic_text(staged_path, test_source)`.
     - Builds `TestDiscoveryPlan(test_paths=(staged_path,), doctest_paths=(), runner_hint=test_runner, config_files=(), extra_args=("--noconftest",))`.
     - Executes sandboxed Zone probe via `rc, trace, chain_lock, stderr_tail, sb_unchecked, sb_findings = local_sandbox.run_zone_in_sandbox(legacy_root, merged_dir, lang_id, "kp3", unit.unit_id, spot_table, (_file_to_module_name(unit.file),), plan, (), opts, trace_mode="full_chains")`.
     - **Sandbox Result Propagation**: `sb_unchecked` MUST be merged (and deduplicated via `_dedup_unchecked`) into the gate's overall `unchecked` tuple, and `sb_findings` MUST be merged into the gate's overall `findings` tuple — never dropped.
     - Runs `zone_chain_core.verify_zero_dark_and_mocks(chain_lock, spot_table)`.
     - Evaluates blind findings (`_zone_blind_findings(unit.unit_id, unit.file, rc, trace, stderr_tail, sb_findings)`):
       - Starts with `list(sb_findings)` so all sandbox findings are always preserved.
       - `_PRE_EXEC_ERROR_CODES` checks `sb_findings` so pre-execution sandbox errors (`SANDBOX_UNAVAILABLE`, `SANDBOX_MOUNT_ERROR`, `UNKNOWN_LANG_ADAPTER`, `INVALID_TEST_RUNNER`, `SNAPSHOT_READ_FAILED`) are always preserved in `findings` while suppressing redundant `BLIND_TEST_FAILED` / `SANDBOX_ENVIRONMENT_ERROR`.
       - If `trace.internal_mock`: emits `BLOCKING` `MOCK_CUT`.
       - **P8 (`environment_error` preservation)**: If test failed without a `_PRE_EXEC_ERROR_CODES` finding in `sb_findings`:
         - Resolves `fault_origin = trace.fault_origin`; if empty or `"none"`, calls `zone_chain_core.classify_probe_fault(trace, unit.file, "test_blind.py")`.
         - When `fault_origin == "environment_error"`: emits `BLOCKING` `SANDBOX_ENVIRONMENT_ERROR` with `fault_origin=environment_error`, `trace.failure_categories`, and redacted `stderr_tail` (never misattributing sandbox/timeout/env failures to `unit_under_test` or `BLIND_TEST_FAILED`).
         - Otherwise: emits `BLOCKING` `BLIND_TEST_FAILED` with exit code, `fault_origin`, `trace.failure_categories`, and redacted `stderr_tail`.
8. Seals and formats via `local_sandbox.seal_and_format_receipt("gate", "local_gates.gate.kp3", details, unchecked, findings, as_json)` with details `stage`, `checked_units`, `blind_passed`, `blind_failed`, `pycache_stripped`, `zone_hit_count`, `zone_dark_count`.

### 5.4 `gate kp4` (`_gate_kp4`)
1. Strips `__pycache__` / `.pyc` in `paths.overlay_dir` (`OVERLAY_DISJOINT_VIOLATION` if not disjoint).
2. Loads and parses `paths.map_path` (`MAP_NOT_FOUND` / `MAP_PARSE_ERROR`).
3. Validates `--test-runner` (default `"auto"` -> `INVALID_TEST_RUNNER`).
4. Checks overlay completeness (`_check_overlay_completeness(units, paths.overlay_dir)` -> `MISSING_OVERLAY_UNIT`).
5. **Strict UTF-8 Overlay Validation (0.6.0 `KP4_OVERLAY_NON_UTF8`)**:
   - Walks `paths.overlay_dir` (skipping `_SKIP_COPY_DIRS`, `followlinks=False`) and strictly decodes every file's raw bytes with `.decode("utf-8")` (no `errors="replace"`).
   - For any file raising `(UnicodeDecodeError, OSError)`, emits `BLOCKING` `KP4_OVERLAY_NON_UTF8` pointing at the relative path and fails closed immediately before calling `apply_overlay_as_patch`.
6. Target root isolation:
   - If `paths.target_repo` is empty: uses a fresh `tempfile.TemporaryDirectory()`.
   - Else: verifies `target_repo` is disjoint from both `legacy_root` and `paths.overlay_dir` (`TARGET_DISJOINT_VIOLATION`).
7. Applies overlay onto fresh `target_root`:
   - `patch_res = repo_io.apply_overlay_as_patch(legacy_root, paths.overlay_dir, target_root, cut_plan)` (on `(ValueError, FileExistsError, OSError)` -> `PATCH_APPLY_FAILED`).
   - Computes `live_diff_fp = ir_core.compute_fingerprint(patch_res.diff_text.encode("utf-8"))`.
   - If `not patch_res.preserve_verified`: appends `BLOCKING` `PRESERVE_HASH_MISMATCH`.
8. Takes repo snapshots of `legacy_root` and `target_root` via `repo_io.read_repo_snapshot` (`SNAPSHOT_READ_FAILED` on error).
9. Runs pre-gate guards on `active_units`:
   - `_load_verified_baseline(paths.metadata_dir)`
   - `local_sandbox.verify_legacy_integrity(legacy_root, paths.metadata_dir)`
   - `local_receipts.verify_stage_audit_receipts(legacy_root, paths.metadata_dir, paths.map_path, paths.units_dir, opts, units, surfaces, active_units, require_kp4=_opt_bool(opts, "require_kp4_receipt"), live_diff_fp=live_diff_fp)`
   - **P9 Fail-Fast Guard**: If `AUDIT_KEY_UNSANDBOXED_FORBIDDEN` is present, fail closed immediately BEFORE running any sandbox tests or publish steps.
10. Resolves language ports (`adapter`, `test_supply`, `toolchain_supply`).
11. Structural verification (`_check_kp4_structural`):
    - `map_core.validate_unit_dag(tier_policy, units)`
    - `adapter.extract_links(_filter_py_files(tgt_snap.files))` + `map_to_env_core.verify_registered_files_and_signatures(units, link_graph)`
    - `_check_kp4_handoffs(adapter, units, tgt_snap.files)` (`map_core.check_cross_unit_handoffs`)
    - `_check_kp4_surface_snaps(adapter, leg_snap, tgt_snap, cut_plan, surfaces)` (`compute_public_surface_diff` + `verify_public_surface_diff`)
12. Per-unit static + blind Zone verification across all `active_units` on `target_root` (reusing `_check_unit_static` and `_run_blind_zone_in_dir` with `stage="kp4"`, merging and deduplicating every `sb_unchecked` and `sb_findings` returned by `local_sandbox.run_zone_in_sandbox` into the gate's overall `unchecked` and `findings`).
13. **Batched KP4 Baseline Replay (0.6.0)**:
    - Extracts `(base_cnt, replay_plan, replay_runner, kp0_partial)` from `baseline_data`:
      - If `kp0_partial` is `True` (`baseline_data.get("partial_batches") is True`), records `UncheckedItem("kp4_baseline_partial", "KP0 surface_baseline.json recorded partial batch failures")`.
      - If `base_cnt <= 0` or `replay_plan is None`: records `UncheckedItem("test_count_regression", "No structured KP0 baseline_test_count available")` and skips replay.
    - Otherwise:
      - Collects source texts of `replay_plan.test_paths` from `tgt_snap.files` and computes `test_risks = scan_plan_core.classify_test_risks(test_pairs)`.
      - Resolves `timeout_sec = local_sandbox.resolve_timeout_sec(opts)` and `spot_count = _positive_int_or_zero(baseline_data.get("spot_count"))`.
      - Plans batches via `exec_plan = scan_plan_core.plan_repo_scan(spot_count, replay_plan, test_risks, timeout_sec=timeout_sec)`.
      - For each `batch` in `exec_plan.batches`, converts `ScanBatch` to `TestDiscoveryPlan(test_paths=batch.test_paths, doctest_paths=batch.doctest_paths, runner_hint=replay_runner, config_files=(), extra_args=batch.extra_args)` and executes on a fresh isolated copy of `target_root` via `rc, trace, _lock, stderr_tail, sb_unchecked, sb_findings = local_sandbox.run_zone_in_sandbox(legacy_root, replay_dir, lang_id, "kp4", None, SpotTable(spots=()), (), batch_plan, (), opts, trace_mode=exec_plan.trace_mode)`.
      - **Sandbox Result Propagation**: Every batch's `sb_unchecked` and `sb_findings` MUST be merged (and deduplicated) into the gate's overall `unchecked` and `findings` tuples — never dropped when wrapping `BatchTraceResult`! `_PRE_EXEC_ERROR_CODES` checks `sb_findings` so pre-execution sandbox errors (`SANDBOX_UNAVAILABLE` / `SANDBOX_MOUNT_ERROR`) are always preserved in `findings`.
      - Wraps each batch outcome as `BatchTraceResult(batch_id=batch.batch_id, test_paths=batch.test_paths, exit_code=rc, trace=trace, stderr_tail=stderr_tail, risk_tags=batch.risk_tags)`.
      - Merges all batch results via `merged = scan_plan_core.merge_batch_traces(SpotTable(spots=()), tuple(batch_results))`.
      - Enforces `zone_chain_core.verify_test_count_preserved(base_cnt, merged.cases_passed, target_root)`.
      - If `not merged.all_passed` (and no `_PRE_EXEC_ERROR_CODES` finding already explains the failure): emits `BLOCKING` `SANDBOX_ENVIRONMENT_ERROR` when every failed batch had `fault_origin == "environment_error"`, else `BLOCKING` `KP4_BASELINE_REPLAY_FAILED`.
      - Appends replay details: `baseline_test_count`, `post_test_count`, `replay_strategy`, `replay_batches`.
14. **KP4 Publish Wheel Gate (0.6.0)**:
    - Locates `surface_tests_dir`: prefers `<base_dir>/surface_tests` if it is a directory, else `<target_root>/tests` if it is a directory. If neither exists -> records `UncheckedItem("kp4_publish_gate", "No surface_tests or tests directory found for KP4 publish gate")`.
    - Checks toolchain readiness via `toolchain_supply.check_toolchain(target_venv)`; if blocking findings exist -> records `UncheckedItem("kp4_publish_gate", "Toolchain unavailable for KP4 publish gate")`.
    - Resolves sandbox driver (`"seatbelt"` on Darwin via `os.uname().sysname == "Darwin"`, else `"bwrap"`):
      - Probes via `driver.probe_driver(os_name)`.
      - If unavailable and `not allow_unsandboxed` -> records `UncheckedItem("kp4_publish_gate", f"Sandbox driver '{os_name}' unavailable for KP4 publish gate")`.
      - If unavailable and `allow_unsandboxed` -> uses `"clean_dir"` and records `UncheckedItem("os_sandbox_isolation", ...)`.
    - In a fresh `tempfile.TemporaryDirectory()` (`pub_work`):
      - Copies `surface_tests_dir` into `<pub_work>/surface_tests`.
      - Calls `steps = toolchain_supply.build_publish_steps(target_root, staged_tests, None, target_venv, policy)`.
      - Builds mounts from `driver.resolve_runtime_mounts`, `toolchain_supply.resolve_supply_mounts`, and read-only `target_root` mount (deduplicated).
      - Runs `pub = driver.run_publish_steps(manifest, steps, local_sandbox.resolve_timeout_sec(opts))`.
      - If `not pub.passed or pub.exit_code != 0`: emits `BLOCKING` `KP4_PUBLISH_GATE_FAILED` with pointer `target_root` and `pub.summary`.
      - Appends `("publish_gate_passed", _bool_str(pub.passed and pub.exit_code == 0))`.
15. Seals and formats via `local_sandbox.seal_and_format_receipt("gate", "local_gates.gate.kp4", details, dedup_unchecked, all_findings, as_json)`.

## 6. Helper Decomposition & Complexity Budget

| Function | Responsibility | Est. CC | Est. Nesting | Est. Lines | `ast.IfExp` |
|---|---|---|---|---|---|
| `_blocking_finding` | Build `BLOCKING` `Finding` (`unit_id="local_gate_stages"`) | 1 | 0 | 9 | 0 |
| `_has_blocking` | Check for any blocking finding | 3 | 2 | 5 | 0 |
| `_has_finding_code` | Check if a specific finding code is present | 3 | 2 | 5 | 0 |
| `_dedup_unchecked` | Deduplicate `UncheckedItem`s preserving order | 3 | 2 | 9 | 0 |
| `_normalize_opt_key` | Normalize CLI flag key | 1 | 0 | 2 | 0 |
| `_get_opt` | Read last matching option from `opts` | 3 | 2 | 7 | 0 |
| `_opt_bool` | Parse boolean option (`true`/`1`/`yes`) | 1 | 0 | 2 | 0 |
| `_bool_str` | Format bool as `"true"` / `"false"` | 2 | 1 | 4 | 0 |
| `_resolve_test_runner` | Validate `--test-runner` option | 3 | 1 | 11 | 0 |
| `_resolve_target_venv` | Resolve absolute `--venv` path or `None` | 2 | 1 | 5 | 0 |
| `_paths_from_opts` | Build `_GatePaths` from `local_sandbox.resolve_local_paths` | 1 | 0 | 10 | 0 |
| `_read_text_file` | Read UTF-8 file text | 1 | 1 | 3 | 0 |
| `_is_inside` / `_are_disjoint` | Check path containment and disjointness | 2 | 1 | 8 | 0 |
| `_copy_ignore` / `_copy_tree_isolated` | Isolated `shutil.copytree` skipping caches/dangling links | 3 | 2 | 12 | 0 |
| `_strip_pycache_safe` | Strip `__pycache__` / `.pyc` in disjoint overlay | 4 | 2 | 15 | 0 |
| `_validate_overlay_utf8` | Verify all overlay files are strictly valid UTF-8 | 5 | 3 | 19 | 0 |
| `_load_parsed_map` | Read and parse `structure_map.md` | 3 | 1 | 12 | 0 |
| `_safe_get_adapter` / `_safe_get_lang_ports` | Resolve language ports with fail-closed `UNKNOWN_LANG_ADAPTER` | 4 | 1 | 14 | 0 |
| `_check_kp1_preserve_hashes` | Validate KP1 preserve hash completeness | 5 | 2 | 19 | 0 |
| `_collect_all_public_sigs` | Flatten `public_signatures` across all units | 2 | 1 | 5 | 0 |
| `_gate_kp1` | Evaluate `gate kp1` (DAG + signatures + preserve hashes) | 4 | 1 | 18 | 0 |
| `_recompute_baseline_fp` / `_load_verified_baseline` | Load and verify KP0 `surface_baseline.json` | 5 | 1 | 18 | 0 |
| `_run_pre_gate_guards` | Run baseline + `verify_legacy_integrity` + `verify_stage_audit_receipts` | 2 | 0 | 14 | 0 |
| `_check_unit_static` / `_unit_spot_table` | Per-unit static/complexity/env/load checks and spot table | 3 | 1 | 15 | 0 |
| `_select_kp3_units` | Select `--unit` or overlay cut units | 5 | 2 | 16 | 0 |
| `_format_zone_fail_msg` / `_zone_blind_findings` | Build `MOCK_CUT`, `SANDBOX_ENVIRONMENT_ERROR` (P8), or `BLIND_TEST_FAILED` | 5 | 2 | 19 | 0 |
| `_run_blind_zone_in_dir` | AST-gate, stage, execute `local_sandbox.run_zone_in_sandbox`, check zero-dark | 5 | 1 | 22 | 0 |
| `_run_kp3_unit_check` / `_collect_kp3_results` | Run static + sandboxed blind Zone check per KP3 unit | 3 | 1 | 18 | 0 |
| `_execute_kp3_units` / `_gate_kp3` | Orchestrate `gate kp3` with P9 fail-fast guard | 5 | 1 | 22 | 0 |
| `_check_overlay_completeness` | Verify all active cut units exist in overlay | 4 | 2 | 13 | 0 |
| `_extract_top_level_sigs` / `_check_kp4_handoffs` / `_check_kp4_surface_snaps` / `_check_kp4_structural` | KP4 DAG, links, handoffs, and PublicSurfaceDiff checks | 4 | 2 | 18 | 0 |
| `_extract_replay_plan` | Extract KP0 `baseline_test_count`, `TestDiscoveryPlan`, and `partial_batches` | 5 | 1 | 19 | 0 |
| `_run_replay_batches` / `_replay_kp4_baseline_tests` | Batched KP4 replay via `scan_plan_core` + `local_sandbox` + `verify_test_count_preserved` | 5 | 2 | 22 | 0 |
| `_find_surface_tests_dir` / `_resolve_publish_driver` / `_run_kp4_publish_gate` | KP4 publish wheel gate via `toolchain_supply.build_publish_steps` + `driver.run_publish_steps` | 5 | 1 | 22 | 0 |
| `_evaluate_kp4_with_snaps` / `_evaluate_kp4_target` / `_execute_kp4_in_target` / `_run_kp4_with_target` / `_gate_kp4` | Orchestrate `gate kp4` with `live_diff_fp` binding | 5 | 1 | 22 | 0 |
| `execute_local_gate` | Public entrypoint dispatching `kp1` / `kp3` / `kp4` | 4 | 1 | 18 | 0 |
