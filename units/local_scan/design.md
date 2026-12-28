# Unit Design: `local_scan`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json
import os
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    scan_plan_core,
)
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    ChainLock,
    FactEnvelope,
    Finding,
    ProbeTrace,
    SpotTable,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
)
from reharn.units import local_sandbox, repo_io
```
- Pure stdlib only; `allowed_env = []` (never access `os.environ`, `os.getenv`, or `os.environb`); `allowed_meta_imports = ["os", "tempfile", "open"]` (do NOT import `shutil`, `subprocess`, `sys`, or `pathlib`).
- Dependencies strictly limited to `[unit.local_scan].depends_on`: `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `pipeline_core`, `scan_plan_core`, `adapter_registry`, `repo_io`, `local_sandbox`.
- Zero LLM imports (`model_gateway` and `room_runner` are strictly forbidden).
- Every function MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, `0` `ast.IfExp` (no inline ternary expressions), and `0` load events (no module-level I/O or impure calls).

## Exact Public Signature
```python
def execute_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

## Module Constants
- `_SKIP_COPY_DIRS: frozenset[str] = frozenset({".git", ".venv", "venv", "__pycache__", ".pytest_cache"})`
- `_CONFIG_FILE_NAMES: frozenset[str] = frozenset({"pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"})`
- `_VALID_TEST_RUNNERS: tuple[str, ...] = ("auto", "pytest", "unittest")`
- `_PRE_EXEC_CODES: frozenset[str] = frozenset({"INVALID_TEST_CMD", "SANDBOX_MOUNT_ERROR", "SANDBOX_UNAVAILABLE", "UNKNOWN_LANG_ADAPTER", "INVALID_TEST_RUNNER"})`
- `_MAX_DARK_SPOTS_DETAIL: int = 50`
- `_MAX_DARK_SPOTS_MSG: int = 10`
- `_MAX_STDERR_TAIL_CHARS: int = 1000`

## Behavioral Specifications

### 1. Entrypoint & Dispatch (`execute_local_scan`)
- Checks `as_json = _opt_bool(opts, "json")`.
- If `not os.path.isdir(legacy_root)`: returns fail receipt with `BLOCKING` `LEGACY_ROOT_NOT_FOUND`.
- Resolves `unit_opt = _get_opt(opts, "unit").strip()`, `lang_id = lang` (default `"python"` when empty), and `default_runner = "unittest"` when `unit_opt` is non-empty else `"auto"`.
- Validates `--test-runner` against `("auto", "pytest", "unittest")`; fails closed with `BLOCKING` `INVALID_TEST_RUNNER` otherwise.
- Resolves language ports (`get_language_adapter`, `get_test_supply`, `get_toolchain_supply`) via `adapter_registry`; fails closed with `BLOCKING` `UNKNOWN_LANG_ADAPTER` on `ValueError`.
- Dispatches to `_execute_unit_scan(...)` when `unit_opt` is non-empty, else `_execute_repo_scan(...)`.

### 2. Explicit `scan_mode` & Doctest-Aware Auto-Discovery (P6)
- In `_execute_repo_scan`:
  1. Resolves workspace paths via `dict(local_sandbox.resolve_local_paths(legacy_root, opts))`.
  2. Snapshots `legacy_root` via `repo_io.read_repo_snapshot(legacy_root, None)` (on `(ValueError, OSError)` -> `BLOCKING` `SNAPSHOT_READ_FAILED`).
  3. Extracts `code_files` (`.py` files), runs `adapter.observe_legacy(code_files)`, `adapter.extract_public_surface(code_files, pyproject_text)`, `adapter.extract_static_env(code_files, ())`, and `_extract_static_hotspots(metrics, load_events, env_signals)`.
  4. **Always** runs `discovered = test_supply.discover_test_plan(repo_files, config_texts)` where `repo_files = tuple(rel for rel, _ in snapshot.files)` and `config_texts = tuple((rel, txt) for rel, txt in snapshot.files if rel in _CONFIG_FILE_NAMES)`.
  5. Determines `scan_mode` deterministically:
     - `"cmd"` if `_has_opt(opts, "test_cmd")` is True.
     - `"zone_auto"` if `_opt_bool(opts, "run_tests")` is True OR `_get_opt(opts, "test_paths").strip().lower() == "auto"`.
     - `"zone_paths"` if `_get_opt(opts, "test_paths").strip()` is non-empty.
     - `"static_only"` otherwise.
  6. Always includes in receipt `details`:
     - `("scan_mode", scan_mode)`
     - `("discovered_test_count", str(len(discovered.test_paths)))`
     - `("discovered_doctest_count", str(len(discovered.doctest_paths)))`

### 3. Execution Modes
- **`static_only`**:
  - Skips sandbox execution completely.
  - Returns default `zone_meta` (`spot_count`, `hit_count=0`, `dark_count=spot_count`, `live_files=[]`, `dark_spots=[]`), `baseline_test_count=0`, `_empty_baseline_test_plan(test_runner)`.
  - Does **NOT** emit `SCAN_DARK_SPOTS_PRESENT`.
- **`zone_auto`**:
  - Filters `discovered.test_paths` and `discovered.doctest_paths` by removing any path in `--exclude-tests` (CSV).
  - Preserves `discovered.config_files` and `discovered.extra_args`.
  - Runs `_run_batched_zone_scan(...)` when at least one test or doctest path remains.
- **`zone_paths`**:
  - Splits `--test-paths` CSV and removes paths in `--exclude-tests`.
  - Partitions selected paths against non-excluded `discovered.doctest_paths`: exact matches go to `doctest_paths`, other paths go to `test_paths`, and any non-excluded discovered doctest path nested under a selected directory prefix (`dp.startswith(p.rstrip("/") + "/")`) is also included in `doctest_paths`.
  - Preserves `discovered.config_files` and `discovered.extra_args`.
  - Runs `_run_batched_zone_scan(...)` when at least one test or doctest path remains.
- **`cmd`**:
  - Copies `legacy_root` into a `tempfile.TemporaryDirectory()` using pure `os` + `open` (`_copy_tree_isolated`, skipping `_SKIP_COPY_DIRS` and dangling symlinks).
  - Calls `local_sandbox.run_cmd_in_sandbox(legacy_root, tmp_dir, lang_id, test_cmd, opts)`.
  - Emits `("zone_skipped", "true")` in receipt details and does NOT emit `SCAN_DARK_SPOTS_PRESENT`.
  - On non-zero `rc` without pre-exec error: emits `SCAN_TESTS_TIMEOUT` (`rc == 124`) or `SCAN_TESTS_FAILED`, embedding redacted `stderr_tail` in both the finding message and `("stderr_tail", stderr_tail)` in details.

### 4. Pre-Scan Batch Planning, Execution & Trace Merging (`scan_plan_core` + `local_sandbox` — P3, P4, P7)
- `_run_batched_zone_scan`:
  1. Extracts `(rel_path, source_text)` pairs for `effective_plan.test_paths` from `snapshot.files` and computes `test_risks = scan_plan_core.classify_test_risks(test_pairs)`.
  2. Resolves `timeout_sec = local_sandbox.resolve_timeout_sec(opts)`.
  3. Plans batches via `exec_plan = scan_plan_core.plan_repo_scan(len(spot_table.spots), effective_plan, test_risks, timeout_sec=timeout_sec)`.
  4. Copies `legacy_root` into a `tempfile.TemporaryDirectory()` via `_copy_tree_isolated`.
  5. For each `batch` in `exec_plan.batches`:
     - Builds `batch_plan = TestDiscoveryPlan(test_paths=batch.test_paths, doctest_paths=batch.doctest_paths, runner_hint=test_runner, config_files=effective_plan.config_files, extra_args=batch.extra_args)`.
     - Executes `local_sandbox.run_zone_in_sandbox(legacy_root, tmp_dir, lang_id, "scan", None, spot_table, (), batch_plan, (), opts, trace_mode=exec_plan.trace_mode)`.
     - Deduplicates `sb_unchecked` and collects `extra_f`.
     - If `_has_pre_exec_error(extra_f)`: stops iterating further batches and returns pre-exec findings immediately.
     - Appends `scan_plan_core.BatchTraceResult(batch_id=batch.batch_id, test_paths=batch.test_paths + batch.doctest_paths, exit_code=rc, trace=trace, stderr_tail=stderr_tail, risk_tags=batch.risk_tags)`.
  6. Merges all batch traces via `merged = scan_plan_core.merge_batch_traces(spot_table, tuple(batch_results))`.
  7. Computes `baseline_test_count` as the sum of `r.trace.cases_passed` across **succeeded** batches (`r.exit_code == 0 and r.trace.exit_code == 0 and r.trace.cases_failed == 0`).
  8. If `merged.partial_batches` is True: appends `UncheckedItem(item="baseline_partial_batches", reason=...)` to both `baseline_unchecked` (written to `surface_baseline.json`) and receipt `unchecked`.
  9. **P3 Rich Failure Diagnostics**: for every entry `(batch_id, eff_rc, fault_origin, failure_categories, stderr_tail)` in `merged.failed_batches`, emits `SCAN_TESTS_TIMEOUT` (when `eff_rc == 124` or `"timeout"` in `failure_categories`) or `SCAN_TESTS_FAILED` with `batch_id`, `eff_rc`, `fault_origin`, `failure_categories`, and redacted `stderr_tail` in the message, and adds `fault_origin`, `failure_categories`, `stderr_tail`, and `failed_batch_count` to receipt `details`.
  10. **P4 Dark Spot Listing**:
      - Computes `sorted_dark = sorted(merged.chain_lock.dark_spots)`.
      - Stores full `sorted_dark` in `zone_meta["dark_spots"]` (serialized into `surface_baseline.json`).
      - Adds `("dark_spots", ",".join(sorted_dark[:50]))` to receipt `details`.
      - When `len(sorted_dark) > 0`: appends non-blocking `Finding(code="SCAN_DARK_SPOTS_PRESENT", severity="WARNING", unit_id="local_scan", pointer="scan", message=..., suggestion=...)` so `ok: true` (exit `0`) is preserved for reconnaissance scans.

### 5. Receipt `details` Contract (Exact Keys & Serialization Formats)
All receipts are sealed and formatted via `local_sandbox.seal_and_format_receipt("scan", "local_scan.scan", details, unchecked, findings, as_json)` (which automatically appends `unchecked_count` and `unchecked_scope` whenever `unchecked` is non-empty per P5).

- **Common repo scan keys** (always emitted in `static_only`, `zone_auto`, `zone_paths`, and `cmd` modes):
  - `("lang", lang_id)`
  - `("py_file_count", str(len(code_files)))`
  - `("env_signal_count", str(len(env_signals)))`
  - `("pty_skipped", _get_opt(opts, "exclude_tests"))`
  - `("scan_mode", scan_mode)` — one of `"static_only"`, `"zone_auto"`, `"zone_paths"`, `"cmd"`
  - `("discovered_test_count", str(len(discovered.test_paths)))`
  - `("discovered_doctest_count", str(len(discovered.doctest_paths)))`
  - Static hotspot keys: `("hotspot_count", str(...))`, `("load_event_count", str(...))`, `("static_env_count", str(...))`, `("dynamic_env_count", str(...))`, `("max_cc", str(...))`
  - Zone summary keys: `("spot_count", str(zone_meta["spot_count"]))`, `("hit_count", str(zone_meta["hit_count"]))`, `("dark_count", str(zone_meta["dark_count"]))`
- **`static_only` extra keys**: none (omits `zone_hit_count`, `zone_dark_count`, `live_files`, `dark_spots`, `zone_skipped`; emits no `SCAN_DARK_SPOTS_PRESENT`).
- **`zone_auto` & `zone_paths` extra keys** (when dynamic Zone batches execute without pre-exec abort):
  - `("zone_hit_count", str(hit_count))`
  - `("zone_dark_count", str(dark_count))`
  - `("live_files", ",".join(live_files))` (sorted relative file paths, comma-joined)
  - `("dark_spots", ",".join(sorted_dark[:50]))` (sorted dark spot IDs, bounded to first 50, comma-joined)
  - When `len(merged.failed_batches) > 0` (P3 failure diagnostics):
    - `("failed_batch_count", str(len(merged.failed_batches)))`
    - `("fault_origin", ",".join(unique_origins))` — deduplicated non-empty `fault_origin` strings across failed batches in deterministic first-seen batch order, comma-joined (or `"none"` if all empty).
    - `("failure_categories", ",".join(unique_categories))` — deduplicated non-empty `failure_categories` strings across failed batches in deterministic first-seen order, comma-joined (or `""` if none).
    - `("stderr_tail", combined_stderr_tail)` — non-empty redacted `stderr_tail` strings across failed batches joined by `"\n---\n"` and bounded to the last `1000` characters (`_MAX_STDERR_TAIL_CHARS`) (included when non-empty).
- **`cmd` extra keys**:
  - `("zone_skipped", "true")`
  - When `rc != 0` and redacted `stderr_tail` is non-empty: `("stderr_tail", stderr_tail[-1000:])`
- **`--unit` scan keys** (when sandbox execution runs without pre-exec abort):
  - `("unit_id", unit.unit_id)`
  - `("lang", lang_id)`
  - `("test_runner", test_runner)`
  - Static hotspot keys: `hotspot_count`, `load_event_count`, `static_env_count`, `dynamic_env_count`, `max_cc`
  - `("spot_count", str(len(spot_table.spots)))`
  - `("hit_count", str(len(hit_spots)))`
  - `("dark_count", str(len(sorted_dark)))`
  - `("zone_hit_count", str(len(hit_spots)))`
  - `("zone_dark_count", str(len(sorted_dark)))`
  - `("live_files", ",".join(live_files))`
  - `("dark_spots", ",".join(sorted_dark[:50]))`
  - When `_zone_test_failed_without_mock(rc, trace)` and no pre-exec error:
    - `("fault_origin", trace.fault_origin)`
    - `("failure_categories", ",".join(trace.failure_categories))`
    - `("stderr_tail", stderr_tail[-1000:])` (when non-empty)

### 6. `surface_baseline.json` Persistence & Top-Level Shape
- Core hashed object (`_BASELINE_CORE_KEYS`, all at top level of `surface_baseline.json`):
  `lang`, `py_file_count`, `symbols`, `env_signal_count`, `file_hashes`, `baseline_test_count`, `baseline_test_plan`.
- Computes `baseline_fp = ir_core.compute_fingerprint(json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8"))` and sets `core_obj["baseline_fp"] = baseline_fp`.
- Flattens non-hashed metadata dictionaries directly onto the **top level** of `surface_baseline.json` via `core_obj.update(...)` (matching legacy `_build_baseline_json`; NOT nested under `"hotspot_obj"` or `"zone_meta"`):
  - Flattened hotspot fields: `hotspot_count`, `load_event_count`, `static_env_count`, `dynamic_env_count`, `max_cc`, `hotspots`.
  - Flattened `zone_meta` fields: `spot_count`, `hit_count`, `dark_count`, `live_files`, `dark_spots` (full sorted list of dark spot IDs; `[]` in `static_only` / `cmd`).
  - Optional top-level `unchecked_scope`: `[{"item": u.item, "reason": u.reason} for u in baseline_unchecked]` included when `baseline_unchecked` is non-empty (e.g. `baseline_partial_batches`).
- Verifies `metadata_dir` is outside `legacy_root` (`INVALID_METADATA_PATH` if inside) and writes atomically via `repo_io.write_atomic_text(os.path.join(meta_dir, "surface_baseline.json"), baseline_json)`.

### 7. `--unit` Scan (`_execute_unit_scan`)
- Validates `overlay_dir` is disjoint from `legacy_root` (`OVERLAY_DISJOINT_VIOLATION`).
- Parses `structure_map.md` (`MAP_NOT_FOUND` / `INVALID_STRUCTURE_MAP`) and locates `unit` (`UNKNOWN_UNIT`).
- Resolves unit source file from `overlay_dir/<unit.file>` or `legacy_root/<unit.file>` (`UNIT_FILE_MISSING`) and verifies `units/<unit_id>/test_blind.py` exists (`MISSING_BLIND_SUITE`).
- Runs `adapter.observe_legacy`, `adapter.extract_static_env`, and `_extract_static_hotspots`.
- **Pre-execution blind-test AST gate**: calls `adapter.validate_blind_test_ast(test_source, (_file_to_module_name(unit.file),), unit.allowed_env)`. If blocking findings exist, returns immediately without invoking `local_sandbox`.
- Stages `legacy_root` + `overlay_dir` (if present) into a `tempfile.TemporaryDirectory()` via `_copy_tree_isolated`, stages `test_blind.py` via `test_supply.stage_blind_test_path(...)` + `repo_io.write_atomic_text(...)`.
- Invokes `local_sandbox.run_zone_in_sandbox(legacy_root, merged_dir, lang_id, "scan", unit.unit_id, spot_table, (_file_to_module_name(unit.file),), plan, (), opts, trace_mode="full_chains")` with `extra_args=("--noconftest",)`.
- Emits `MOCK_CUT` if `trace.internal_mock`, and P3 rich `BLIND_TEST_FAILED` (with `trace.fault_origin`, `trace.failure_categories`, and redacted `stderr_tail` in message and details) if execution failed without pre-exec error.
- When no pre-exec error aborted execution, lists bounded `dark_spots` (first 50) in receipt `details` and emits non-blocking `WARNING` `SCAN_DARK_SPOTS_PRESENT` if `len(chain_lock.dark_spots) > 0`.
- Seals and formats all receipts via `local_sandbox.seal_and_format_receipt("scan", "local_scan.scan", details, unchecked, findings, as_json)`.

## Helper Decomposition
- Option & path helpers: `_normalize_opt_key`, `_get_opt`, `_has_opt`, `_opt_bool`, `_split_csv`, `_is_inside`, `_are_disjoint`, `_file_to_module_name`, `_resolve_scan_defaults`, `_resolve_test_runner`, `_safe_get_lang_ports`.
- Pure `os`+`open` file/tree helpers: `_read_text_file`, `_copy_file_bytes`, `_is_dangling_symlink`, `_copy_dir_files`, `_copy_tree_isolated`.
- Static analysis & hotspot helpers: `_safe_snapshot`, `_filter_py_files`, `_find_pyproject_text`, `_collect_config_texts`, `_collect_complexity_hotspots`, `_collect_load_and_env_hotspots`, `_hotspot_sort_key`, `_extract_static_hotspots`.
- Mode & test-plan helpers: `_resolve_scan_mode`, `_filter_excluded`, `_select_zone_paths_plan`, `_build_effective_plan`, `_serialize_test_plan`, `_empty_baseline_test_plan`.
- Batched Zone & cmd execution helpers: `_dedup_unchecked`, `_is_batch_succeeded`, `_sum_succeeded_passed`, `_run_plan_batches`, `_run_batched_zone_scan`, `_run_repo_scan_cmd`, `_run_repo_scan_tests`.
- P3/P4 diagnostic & baseline helpers: `_blocking_finding`, `_warning_finding`, `_has_blocking`, `_has_pre_exec_error`, `_format_batch_failure_finding`, `_collect_batch_failure_findings`, `_collect_batch_diag_details`, `_dark_spot_warning`, `_build_zone_meta`, `_build_baseline_json`, `_write_baseline_artifact`, `_repo_scan_details`.
- `--unit` scan helpers: `_load_parsed_map`, `_find_unit_by_id`, `_resolve_unit_scan_source`, `_prepare_unit_scan`, `_zone_test_failed_without_mock`, `_unit_scan_findings`, `_unit_scan_details`, `_run_unit_scan_in_sandbox`, `_execute_unit_scan`.
- Every helper is single-purpose and adheres strictly to `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0` `ast.IfExp`.
