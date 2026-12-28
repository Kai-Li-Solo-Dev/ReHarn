# Unit Design: `local_gates`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import ast
import dataclasses
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    map_to_env_core,
    pipeline_core,
    verify_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    FactEnvelope,
    Finding,
    ProbeTrace,
    RepoCutPlan,
    TargetPolicy,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
)
from reharn.units import repo_io, trust_store_io
```
- Pure stdlib only; `allowed_env = []` (never access `os.environ`, `os.getenv`, or `os.environb`); `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]`.
- Zero LLM imports (`model_gateway` and `room_runner` are strictly forbidden).
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, and `0` `ast.IfExp` (no inline ternary expressions).

## Public Signatures
```python
def run_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_export_patch(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_report(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

## Architecture & Supply Port Wiring (`0.5.0`)
- Replace all `adapter.build_zone_pytest_invocation` and `adapter.parse_fd_trace` calls with `TestSupply` (`adapter_registry.get_test_supply(lang_id)`) and `ToolchainSupply` (`adapter_registry.get_toolchain_supply(lang_id)`):
  - `_safe_get_adapter(lang_id)` -> `adapter_registry.get_language_adapter(lang_id)` (catches `ValueError` -> `UNKNOWN_LANG_ADAPTER`).
  - `_safe_get_test_supply(lang_id)` -> `adapter_registry.get_test_supply(lang_id)` (catches `ValueError` -> `UNKNOWN_LANG_ADAPTER`).
  - `_safe_get_toolchain_supply(lang_id)` -> `adapter_registry.get_toolchain_supply(lang_id)` (catches `ValueError` -> `UNKNOWN_LANG_ADAPTER`).
- `_prepare_zone_call(...)` takes `test_supply` and a `TestDiscoveryPlan` (`test_paths`, `doctest_paths`, `runner_hint=test_runner`, `config_files`, `extra_args`), calls `test_supply.build_zone_probe_invocation(work_dir, test_plan, spot_table, cut_modules, probe_nonce, target_venv)`, wraps `argv` with `/usr/bin/env PATH=... PYTHONPATH=... PYTHONDONTWRITEBYTECODE=1`, and ensures `test_runner` is set in the JSON stdin payload.
- `_exec_zone_manifest(...)` executes inside the OS sandbox (`bwrap`/`seatbelt`, or `clean_dir` only with `--allow-unsandboxed`) and parses FD-3 trace via `test_supply.parse_fd_trace(fd3_b, nonce, rc)`.
- `_build_sandbox_mounts(...)` merges `driver.resolve_runtime_mounts(...)`, `toolchain_supply.resolve_supply_mounts(...)`, Python RO prefixes, and `extra_ro_dirs` (deduplicated, read-only, rejecting `/`, `/home`, `/Users`, `/root`, `/tmp`, and home roots). For blind test execution (`scan --unit`, `gate kp3`, `gate kp4`), `extra_ro_dirs` MUST be `()` so `units/<unit_id>/` is never mounted into the sandbox.

## Hardening Specifications (`B1`, `B2`, `B3`, `B5`, `F1`, `F2`, Zero-Dark)

### 1. Pre-Execution Blind Test AST Gating & Single-File Staging (`B3` + `F2`)
- Before executing any blind test in `scan --unit`, `gate kp3`, and `gate kp4`, read `test_blind.py` and call:
  ```python
  ast_findings = adapter.validate_blind_test_ast(
      test_source,
      (_file_to_module_name(unit.file),),
      unit.allowed_env,
  )
  ```
- If `_has_blocking(ast_findings)` is `True`, short-circuit immediately and return `ast_findings` WITHOUT invoking the sandbox driver or executing the blind test.
- **Single-File Staging & `--noconftest` (`F2`)**:
  - In both `_run_unit_scan_in_sandbox` and `_run_blind_zone_in_dir`, NEVER mount the `units/<unit_id>/` directory (`blind_dir`) into the sandbox (`extra_ro_dirs=()`).
  - Instead, stage ONLY the single AST-verified `test_blind.py` file into `work_dir` via:
    ```python
    staged_path = test_supply.stage_blind_test_path(work_dir, unit.unit_id, "test_blind.py")
    repo_io.write_atomic_text(staged_path, test_source)
    ```
  - Execute ONLY `staged_path` with `TestDiscoveryPlan(test_paths=(staged_path,), doctest_paths=(), runner_hint=test_runner, config_files=(), extra_args=("--noconftest",))` and `extra_ro_dirs=()`, preventing unsealed `conftest.py` or sibling helper files in `units/<unit_id>/` from being mounted or imported.

### 2. Zero-Dark Enforcement (`gate kp3` & `gate kp4`)
- In `_run_blind_zone_in_dir`, after executing the blind test in the sandbox and sealing `chain_lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))`, call:
  ```python
  zone_findings = zone_chain_core.verify_zero_dark_and_mocks(chain_lock, spot_table)
  ```
- Combine `findings = _zone_blind_findings(unit.unit_id, rc, trace, extra_f) + zone_findings`.
- Any `ZONE_DARK_SPOT`, `ZONE_MOCK_CUT`, or `ZONE_UNCOVERED_SPOT` is BLOCKING, so `dark_spots > 0` or `zone_hit_count == 0` on non-empty spot tables fails closed (`passed = 0, failed = 1`).

### 3. Baseline Integrity & Test-Count Replay (`B2` + `F1` + `F2`)
- **KP0 Scan (`run_local_scan`)**:
  - For repo scans with `--test-paths`, build `TestDiscoveryPlan(test_paths=selected, doctest_paths=(), runner_hint=test_runner, config_files=(), extra_args=())` and run Zone probe via `TestSupply`.
  - Set `baseline_test_count = trace.cases_passed` if `_zone_run_passed(rc, trace)` else `0` (and `0` for static-only or `--test-cmd` scans).
  - Set `baseline_test_plan = {"test_paths": list(plan.test_paths), "doctest_paths": list(plan.doctest_paths), "extra_args": list(plan.extra_args), "test_runner": test_runner}` (empty lists when no structured Zone plan ran).
  - In `_build_baseline_json(...)`, place BOTH `baseline_test_count` AND `baseline_test_plan` INSIDE `core_obj` BEFORE computing `baseline_fp`:
    ```python
    core_obj = {
        "lang": lang_id,
        "py_file_count": py_file_count,
        "symbols": list(symbols),
        "env_signal_count": env_signal_count,
        "file_hashes": dict(sorted(file_hashes)),
        "baseline_test_count": baseline_test_count,
        "baseline_test_plan": baseline_test_plan,
    }
    raw = json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    core_obj["baseline_fp"] = ir_core.compute_fingerprint(raw)
    ```
- **Baseline Integrity Verification (`gate kp3` & `gate kp4`)**:
  - Read `<base_dir>/metadata/surface_baseline.json`:
    - If file is missing: emit `UncheckedItem("kp0_baseline_integrity", "metadata/surface_baseline.json missing; cannot verify baseline_fp or KP0 legacy file_hashes")`.
    - If file is present: parse JSON; if invalid JSON or not a dict, emit blocking `BASELINE_TAMPERED`.
    - Recompute `expected_fp` from the 7 core keys (`lang`, `py_file_count`, `symbols`, `env_signal_count`, `file_hashes`, `baseline_test_count`, `baseline_test_plan`). If any key is missing or `data.get("baseline_fp") != expected_fp`, emit blocking `BASELINE_TAMPERED`.
    - If `file_hashes` is missing or not a non-empty dict, emit `UncheckedItem("kp0_legacy_file_hashes", "surface_baseline.json missing file_hashes")`.
- **KP4 Baseline Test-Count Replay (`_gate_kp4`)**:
  - Runs **after** all active unit blind-test checks (keeping sandbox manifest execution order deterministic: unit blind tests first, followed by baseline replay).
  - When verified `surface_baseline.json` has `baseline_test_count > 0` and non-empty `baseline_test_plan` (`test_paths` or `doctest_paths`):
    - Reconstruct `TestDiscoveryPlan` using `baseline_test_plan["test_paths"]`, `baseline_test_plan["doctest_paths"]`, `runner_hint = baseline_test_plan["test_runner"]` (falling back to `test_runner`), and `baseline_test_plan["extra_args"]`.
    - Copy `target_root` into an isolated temporary directory and replay that exact plan inside the sandbox via `TestSupply` with the same `test_runner`.
    - Compute `post_passed = trace.cases_passed` if `_zone_run_passed(rc, trace)` else `0`.
    - Call `zone_chain_core.verify_test_count_preserved(baseline_test_count, post_passed, target_root)` (emits blocking `TEST_COUNT_REGRESSION` if `post_passed < baseline_test_count`).
    - Include `("baseline_test_count", str(baseline_test_count))` and `("post_test_count", str(post_passed))` in `kp4` details.
  - When `baseline_test_count <= 0` or no valid baseline exists:
    - Emit `UncheckedItem("test_count_regression", "No structured KP0 baseline_test_count available")`.

### 4. Legacy Root Integrity (`B5`: `LEGACY_ROOT_MUTATED` + `LEGACY_ROOT_DIRTY`)
- In both `gate kp3` and `gate kp4`:
  1. **KP0 `file_hashes` comparison**: Whenever `surface_baseline.json` has a valid `file_hashes` dict, snapshot live `legacy_root` via `_snapshot_legacy_hashes(legacy_root)` and compare `dict(live_hashes)` against `baseline_data["file_hashes"]`. Any mismatch emits blocking `LEGACY_ROOT_MUTATED`.
  2. **Auxiliary Git dirty check**: Whenever `<legacy_root>/.git` exists (directory or file), run `git --no-optional-locks -c core.fsmonitor=false -C <legacy_root> status --porcelain` via `subprocess.run(..., capture_output=True, text=True, timeout=15, check=False)` (preventing host RCE via `.git/config` `core.fsmonitor` and preventing `.git/index` mutation). Non-zero return code, exception, or non-empty stdout emits blocking `LEGACY_ROOT_DIRTY`.

### 5. Fail-Closed Host-Agent Audit Receipt Custody (`B1`)
- Default-on in `gate kp3` (requires verified `kp1c` map receipt + `kp2b` receipts for all selected units) and `gate kp4` (requires verified `kp1c` map receipt + `kp2b` receipts for all active `adapt`/`reconstruct` units).
- Bypass flag: when `--allow-unverified-receipts` is true (`_opt_bool(opts, "allow_unverified_receipts")`), skip receipt blocking and emit `UncheckedItem("audit_receipt_custody", "explicitly bypassed via --allow-unverified-receipts")` (resolving to exit code `1` when no blocking findings exist).
- Verification procedure when default-on:
  1. Read `<base_dir>/metadata/receipts/index.json`:
     - Missing file -> blocking `AUDIT_RECEIPT_MISSING`.
     - Invalid JSON or non-dict -> blocking `AUDIT_RECEIPT_INVALID`.
  2. Look up each required `(stage, scope_id)` (`("kp1c", "map")` and `("kp2b", unit.unit_id)`) in `index.json` (accepting keys `f"{stage}_{scope_id}"` or `f"{stage}:{scope_id}"` at top-level or under `"receipts"` dict):
     - Missing entry or missing receipt file `<base_dir>/metadata/receipts/<stage>_<scope_id>.json` -> blocking `AUDIT_RECEIPT_MISSING`.
  3. Read receipt file bytes and verify `ir_core.compute_fingerprint(raw_bytes) == entry["expected_fp"]`:
     - Missing `expected_fp` or SHA-256 mismatch -> blocking `AUDIT_RECEIPT_INVALID`.
  4. Parse `AuditReport` via `verify_core.parse_audit_report(raw_text)` and check `report.scope` (`"KP1c_map"` for `kp1c`, `"KP2b_unit"` for `kp2b`) and `report.verdict.upper() == "PASS"`.
  5. Recompute live `source_texts` and `expected_fingerprints` from current files on disk:
     - `kp1c`: `structure_map.md` (and `surface_baseline.json` if present on disk; verified in `expected_fingerprints` if referenced in `report.target_fingerprints`).
     - `kp2b`: live `unit_slice` via `map_core.slice_unit_order(units, unit.unit_id, ir_defs, surfaces)` (`slice_fp`), live `units/<unit_id>/design.md` (`design_fp`), and live `units/<unit_id>/test_blind.py` (`test_fp`); include `("structure_map.md", map_text)` in `source_texts` alongside `("unit_slice.json", slice_json)`, `("design.md", design_md)`, and `("test_blind.py", test_src)` so KP2b receipts recorded via `host_ops.run_record_audit` citing `structure_map.md` verify seamlessly.
  6. Re-run `verify_core.verify_auditor_report(report, source_texts, expected_fingerprints, builder_family, auditor_family, ())` (enforcing `builder_family != auditor_family`, verbatim citations, exact live file SHA-256s, zero blocking findings).
  7. For `kp2b`, also call `pipeline_core.verify_kp3_audit_seal(slice_fp, design_fp, test_fp, report)`.
  8. Any parse error, scope mismatch, non-PASS verdict, `verify_auditor_report` blocking finding, or `verify_kp3_audit_seal` failure emits blocking `AUDIT_RECEIPT_INVALID`.

## Preserved Behaviors (`run_local_gate("kp1")`, `run_export_patch`, `run_local_report`)
- `gate kp1`: validates unit DAG and `PRESERVE_HASH_MISSING` / `verify_preserve_hashes`.
- `run_export_patch`: strips `__pycache__`, validates overlay disjointness & completeness, verifies preserve hashes, writes `kp4.diff` and `.build_manifest.json` outside overlay and `legacy_root`, uses `baseline_fp` from `surface_baseline.json` when present.
- `run_local_report`: renders Markdown or JSON summary of map, baseline, manifest (`MANIFEST_CORRUPT` on invalid JSON/structure), and diff.

## Helper Decomposition
- Supply & sandbox helpers: `_safe_get_adapter`, `_safe_get_test_supply`, `_safe_get_toolchain_supply`, `_build_sandbox_mounts`, `_prepare_zone_call`, `_exec_zone_manifest`, `_run_zone_in_sandbox`.
- Baseline & legacy integrity helpers: `_build_baseline_json`, `_recompute_baseline_fp`, `_load_verified_baseline`, `_check_legacy_baseline_hashes`, `_check_legacy_git_dirty`, `_check_legacy_integrity`.
- Receipt custody helpers: `_lookup_receipt_entry`, `_verify_receipt_bytes`, `_kp1c_live_targets`, `_kp2b_live_targets`, `_verify_single_receipt`, `_verify_audit_receipts`.
- Blind AST & Zone helpers: `_gate_blind_test_ast`, `_run_blind_zone_in_dir`, `_replay_kp4_baseline_tests`.
- All helpers decomposed cleanly so every function stays within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, and `0` `ast.IfExp`.
