# Unit Design: `local_sandbox`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json
import os
import secrets
import shlex
import subprocess
import sys

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    pipeline_core,
    role_contract_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    ChainLock,
    FactEnvelope,
    Finding,
    ProbeTrace,
    RoomManifest,
    SpotTable,
    SupplyMount,
    TestDiscoveryPlan,
    UncheckedItem,
)
from reharn.units import repo_io, trust_store_io
```
- Pure stdlib only; `allowed_env = []` (never access `os.environ`, `os.getenv`, or `os.environb`); `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]`.
- Dependencies strictly limited to `[unit.local_sandbox].depends_on`: `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `zone_chain_core`, `pipeline_core`, `adapter_registry`, `repo_io`, `trust_store_io`.
- Zero LLM imports (`model_gateway` and `room_runner` are strictly forbidden).
- Every function MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, `0` `ast.IfExp` (no inline ternary expressions), and `0` load events (no module-level I/O or impure calls).

## Exact Public Signatures
```python
def resolve_local_paths(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
def resolve_timeout_sec(opts: tuple[tuple[str, str], ...], default_sec: int = 60) -> int:
def seal_and_format_receipt(command: str, source: str, details: tuple[tuple[str, str], ...], unchecked: tuple[UncheckedItem, ...], findings: tuple[Finding, ...], as_json: bool) -> tuple[FactEnvelope, str]:
def verify_legacy_integrity(legacy_root: str, metadata_dir: str) -> tuple[Finding, ...]:
def run_zone_in_sandbox(legacy_root: str, work_dir: str, lang_id: str, stage: str, unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...], test_plan: TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...], opts: tuple[tuple[str, str], ...], trace_mode: str = 'full_chains') -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
def run_cmd_in_sandbox(legacy_root: str, work_dir: str, lang_id: str, test_cmd: str, opts: tuple[tuple[str, str], ...]) -> tuple[int, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
```

## Module Constants
- `_MIN_TIMEOUT_SEC = 5`
- `_GIT_TIMEOUT_SEC = 15`
- `_STDERR_TAIL_CHARS = 1000`
- `_STDERR_REDACT_MAX_BYTES = 65536`
- `_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"`
- `_VALID_TEST_RUNNERS = ("auto", "pytest", "unittest")`
- `_SYS_RO_PREFIXES = ("/usr", "/lib", "/lib64", "/bin")`
- `_FORBIDDEN_EXTRA_MOUNTS = frozenset({"/", "/home", "/Users", "/root", "/tmp"})`

## Behavioral Specifications

### 1. Option Parsing & `resolve_local_paths`
- Option key normalization (`_normalize_opt_key(key)`): strips leading `"-"`, replaces `"-"` with `"_"`, lowercases. Both `"--run-dir"` and `"run_dir"` resolve identically. Last matching entry in `opts` wins.
- `resolve_local_paths(legacy_root, opts)` returns a deterministic sorted `tuple[tuple[str, str], ...]` containing these 10 keys:
  1. `"base_dir"`: `os.path.realpath(run_dir_opt)` if `--run-dir` is provided, else `layout["repo_dir"]` from `pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_opt)`.
  2. `"map_path"`: `os.path.realpath(map_opt)` if `--map` is provided; else `os.path.join(base_dir, "structure_map.md")` when `use_run_dir` is true; else `layout.get("structure_map", default_map)`.
  3. `"metadata_dir"`: `os.path.join(base_dir, "metadata")`.
  4. `"overlay_dir"`: `os.path.realpath(overlay_opt)` if `--overlay` is provided; else `os.path.join(base_dir, "overlay")`.
  5. `"python_exe"`: when `--venv` is provided, `<abs_venv>/bin/python` if it exists as a file, else `<abs_venv>/bin/python3` if it exists as a file, else `sys.executable`; when `--venv` is omitted, `sys.executable`.
  6. `"repo_id"`: returned by `trust_store_io.resolve_trust_root(legacy_root)`.
  7. `"target_repo"`: `os.path.realpath(target_repo_opt)` if `--target-repo` is provided, else `""`.
  8. `"trust_root"`: returned by `trust_store_io.resolve_trust_root(legacy_root)`.
  9. `"units_dir"`: `os.path.join(base_dir, "units")`.
  10. `"use_run_dir"`: `"true"` if `--run-dir` is provided, else `"false"`.

### 2. Configurable Timeout Resolution (`resolve_timeout_sec` — P7)
- Reads `--timeout` (or `timeout`) from `opts`.
- If missing or blank, starts from `default_sec` (default `60`).
- If present, parses `int(raw.strip())`; on `ValueError`, falls back to `default_sec`.
- Clamps any value `< 5` up to `5` (`_MIN_TIMEOUT_SEC = 5`) so `deadline_sec = max(1, timeout_sec - 2)` is always well-formed and >= 3s.

### 3. Explicit `UncheckedItem` Receipt Formatting (`seal_and_format_receipt` — P5)
- Seals `FactEnvelope` via `ir_core.seal_envelope(source, "deterministic", (command,), unchecked, findings)`.
- Computes `ok = ir_core.resolve_exit_code((env,)) == 0`.
- Sets `summary = f"{command} passed"` if `ok`, else `f"{command} failed"`.
- Whenever `unchecked` is non-empty (`len(unchecked) > 0`), appends two entries to `details`:
  - `("unchecked_count", str(len(unchecked)))`
  - `("unchecked_scope", scope_str)` where:
    - When `as_json` is `True`: `json.dumps([{"item": u.item, "reason": u.reason} for u in unchecked], sort_keys=True)`.
    - When `as_json` is `False`: `"; ".join(f"{u.item}: {u.reason}" for u in unchecked)`.
- When `unchecked` is empty, forwards `details` unchanged.
- Formats output via `pipeline_core.format_cli_receipt(command, ok, summary, effective_details, findings, as_json)`.
- Returns `(env, text)`.

### 4. Legacy Root Integrity Verification (`verify_legacy_integrity`)
- Performs two independent checks and returns their concatenated `tuple[Finding, ...]`:
  1. **KP0 `surface_baseline.json` `file_hashes` check**:
     - Checks `bpath = os.path.join(metadata_dir, "surface_baseline.json")`.
     - If `bpath` does not exist: returns `()` for this check.
     - If `bpath` exists: reads and parses JSON. On `(ValueError, TypeError, OSError)` or non-dict JSON root, returns a `BLOCKING` finding with code `BASELINE_TAMPERED`, pointer `bpath`.
     - If `data.get("file_hashes")` is missing, empty, or not a `dict`, fail closed by returning a `BLOCKING` finding with code `BASELINE_TAMPERED`, pointer `bpath` (never silently skipping an existing baseline file).
     - Otherwise, snapshots `legacy_root` via `repo_io.read_repo_snapshot(legacy_root, None)` (catching `(ValueError, OSError)` -> `BLOCKING` `SNAPSHOT_READ_FAILED`) and compares `dict(snap.file_hashes) != file_hashes`. On mismatch, returns a `BLOCKING` finding with code `LEGACY_ROOT_MUTATED`, pointer `legacy_root`.
  2. **Auxiliary Git dirty check**:
     - If `os.path.exists(os.path.join(legacy_root, ".git"))` (directory or file):
       - Runs `["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", legacy_root, "status", "--porcelain"]` via `subprocess.run(..., capture_output=True, text=True, timeout=_GIT_TIMEOUT_SEC, check=False)`.
       - On `(subprocess.TimeoutExpired, OSError)` or `proc.returncode != 0` or non-empty `proc.stdout.strip()`, returns a `BLOCKING` finding with code `LEGACY_ROOT_DIRTY`, pointer `legacy_root`.

### 5. Bounded & Secret-Redacted Stderr Tail (P3)
- Helper `_redact_stderr_tail(err_bytes: bytes) -> str`:
  - Decodes `err_bytes[-_STDERR_REDACT_MAX_BYTES:]` with `errors="replace"` (bounding memory on huge stderr without truncating near the final 1000-char window).
  - Runs `redacted, _ = role_contract_core.sanitize_display_output(text)` **FIRST** on the decoded text so secrets straddling the 1000-char cutoff are redacted in full before truncation.
  - **ONLY THEN** slices the bounded tail `redacted[-_STDERR_TAIL_CHARS:]` (at most the last `1000` characters) and returns it.

### 6. Sandboxed Zone Probe Execution (`run_zone_in_sandbox` — P3, P7)
- Returns `(rc, trace, chain_lock, stderr_tail, unchecked, findings)`.
- Execution steps (failing closed on every error):
  1. Resolve `test_supply = adapter_registry.get_test_supply(lang_id)` and `toolchain_supply = adapter_registry.get_toolchain_supply(lang_id)`. On `ValueError` -> return `(1, _error_trace(), empty_lock, "", (), (UNKNOWN_LANG_ADAPTER,))`.
  2. Resolve `test_runner` from `--test-runner` (default `test_plan.runner_hint or "auto"`). Reject values not in `("auto", "pytest", "unittest")` -> `INVALID_TEST_RUNNER`.
  3. Resolve sandbox driver via `_resolve_sandbox_driver(_opt_bool(opts, "allow_unsandboxed"))`:
     - Preferred driver: `"seatbelt"` on `sys.platform == "darwin"`, `"bwrap"` otherwise.
     - Probe via `driver.probe_driver(os_name)`; if probe succeeds, always use the OS sandbox driver (NEVER downgrade a healthy OS sandbox even if `--allow-unsandboxed` is passed).
     - If probe fails and `not allow_unsandboxed` -> `SANDBOX_UNAVAILABLE`.
     - Fall back to `"clean_dir"` (emitting `UncheckedItem(item="os_sandbox_isolation", reason=...)`) ONLY when the OS sandbox probe fails AND `--allow-unsandboxed` is true.
  4. Resolve `target_venv`, `python_exe`, and `timeout_sec = resolve_timeout_sec(opts)`.
  5. Build mounts via `_build_sandbox_mounts(driver, toolchain_supply, legacy_root, target_venv, python_exe, extra_ro_dirs)`:
     - Merges `driver.resolve_runtime_mounts(...)`, `toolchain_supply.resolve_supply_mounts(...)`, Python RO prefixes, and `extra_ro_dirs`.
     - For every candidate in `extra_ro_dirs` (and Python RO prefixes), resolves `os.path.realpath(path)` BEFORE comparing against `_FORBIDDEN_EXTRA_MOUNTS` (`/` , `/home`, `/Users`, `/root`, `/tmp`), home roots, `_SYS_RO_PREFIXES` (`/usr`, `/lib`, `/lib64`, `/bin`), and checking `os.path.isdir(real)`.
     - On `ValueError` -> `SANDBOX_MOUNT_ERROR`.
  6. Prepare Zone invocation:
     - `probe_nonce = secrets.token_hex(16)`.
     - `raw_argv, raw_stdin = test_supply.build_zone_probe_invocation(work_dir, test_plan, spot_table, cut_modules, probe_nonce, target_venv)`.
     - Replace leading `"python3"` with `python_exe` when `target_venv is None`.
     - Wrap argv with `/usr/bin/env PATH=... PYTHONPATH=... PYTHONDONTWRITEBYTECODE=1`.
     - **P7 Payload Injection**: parse `raw_stdin` JSON and inject:
       - `payload["test_runner"] = test_runner`
       - `payload["trace_mode"] = trace_mode`
       - `payload["deadline_sec"] = max(1, timeout_sec - 2)`
       - Re-encode as sorted JSON UTF-8 bytes.
  7. Build `RoomManifest` (`stage=stage`, `role="local_sandbox"`, `unit_id=unit_id`, `work_dir=work_dir`, `network_mode="online"` if `clean_dir` else `"offline"`, `driver_name=driver_name`, `mounts=mounts`, `child_trace_fd=3`, `max_steps=1`, `max_read_bytes=0`).
  8. Execute via `_run_in_sandbox_checked(driver, driver_name, legacy_root, manifest, wrapped_argv, stdin_bytes, timeout_sec)`:
     - For `clean_dir`, snapshot `legacy_root` file hashes before calling `driver.run_in_room(..., timeout_sec)` and verify unchanged afterwards (`LEGACY_ROOT_MUTATED` on mutation).
  9. Compute `stderr_tail = _redact_stderr_tail(err_b)`, parse `trace = test_supply.parse_fd_trace(fd3_b, probe_nonce, rc)`, and seal `chain_lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))`.
  10. Return `(rc, trace, chain_lock, stderr_tail, sb_unchecked, extra_findings)`.

### 7. Sandboxed Command Execution (`run_cmd_in_sandbox` — P3, P7)
- Returns `(rc, stderr_tail, unchecked, findings)`.
- Execution steps:
  1. Resolve `toolchain_supply = adapter_registry.get_toolchain_supply(lang_id)` (on `ValueError` -> `UNKNOWN_LANG_ADAPTER`).
  2. Resolve `target_venv`, `python_exe`, and `timeout_sec = resolve_timeout_sec(opts)`.
  3. Parse `test_cmd` with `shlex.split(test_cmd)` (on `ValueError`, empty tokens, or `"=" in tokens[0]` -> `INVALID_TEST_CMD`).
     - Rewrite leading `"pytest"` -> `[python_exe, "-B", "-m", "pytest", "-p", "no:cacheprovider", "--import-mode=importlib", *tokens[1:]]`.
     - Rewrite leading `"python"` or `"python3"` -> `[python_exe, "-B", *tokens[1:]]`.
  4. Resolve sandbox driver (`SANDBOX_UNAVAILABLE` if unavailable without `--allow-unsandboxed`).
  5. Build mounts (`extra_ro_dirs=()`), returning `SANDBOX_MOUNT_ERROR` on `ValueError`.
  6. Wrap argv with `/usr/bin/env PATH=... PYTHONPATH=... PYTHONDONTWRITEBYTECODE=1` and build `RoomManifest` (`stage="scan"`, `unit_id=None`, `child_trace_fd=None`).
  7. Run via `_run_in_sandbox_checked(..., b"", timeout_sec)`.
  8. Normalize exit code (`_normalize_test_rc`): when `rc == 5` or (`rc == 0` and `"Ran 0 tests"` in stdout/stderr), return `1` if any of `"ERROR"`, `"FAILED"`, `"Traceback"` appears in combined stdout/stderr, else `5`.
  9. Compute `stderr_tail = _redact_stderr_tail(err_b)` and return `(norm_rc, stderr_tail, sb_unchecked, extra_findings)`.

## Helper Decomposition
- Option & path helpers: `_normalize_opt_key`, `_get_opt`, `_opt_bool`, `_resolve_target_venv`, `_resolve_python_exe`, `_resolve_map_path`, `_optional_realpath`.
- Findings & trace helpers: `_blocking_finding`, `_empty_error_trace`, `_redact_stderr_tail`, `_append_unchecked_details`.
- Integrity helpers: `_safe_snapshot`, `_verify_legacy_unmutated`, `_check_legacy_baseline_hashes`, `_check_legacy_git_dirty`.
- Sandbox & mount helpers: `_preferred_os_driver`, `_probe_os_driver`, `_resolve_sandbox_driver`, `_is_unsafe_home_mount`, `_is_under_sys_prefix`, `_needs_extra_ro_mount`, `_collect_python_ro_prefixes`, `_append_extra_ro_mount`, `_merge_supply_mounts`, `_build_sandbox_mounts`, `_build_path_value`, `_build_py_path`, `_wrap_env_argv`, `_build_room_manifest`, `_run_in_sandbox_checked`.
- Zone & command helpers: `_safe_get_test_supply`, `_safe_get_toolchain_supply`, `_resolve_test_runner`, `_inject_zone_stdin`, `_replace_python_bin`, `_prepare_zone_call`, `_parse_test_cmd`, `_rewrite_test_tokens`, `_normalize_test_rc`.
- Every helper is kept small and single-purpose so all functions satisfy `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0` `ast.IfExp`.
