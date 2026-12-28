# Unit Design: `local_gates` (`reharn/units/local_gates.py`)

## 1. Unit Contract & Boundaries

- **Unit ID**: `local_gates` (order 21, `zone = "unit"`, `cut_scope = "adapt"`)
- **File**: `reharn/units/local_gates.py`
- **Responsibility**: Zero-LLM Host-Agent plumbing unit for `scan`, `gate` (`kp1` / `kp3` / `kp4`), `export-patch`, and `report`, upgraded in `0.4.4` to route all test execution through OS sandbox drivers (`bwrap`/`seatbelt`) + Zone FD-3 tracing via `adapter_registry` and `zone_chain_core`, emit full Map-to-Env static hotspots + Zone HIT/DARK + targeted `scan --unit <id>`, support explicit `--test-runner` (`auto`|`pytest`|`unittest`) handoff with Python 3.12 `setUpClass` exit-code-5 hardening, enforce fail-closed `preserve_hashes` completeness in `gate kp1`, and return structured `BLOCKING` receipts for unknown `--lang` and corrupt `.build_manifest.json`.
- **Depends On (unchanged)**: `ir_core`, `ports_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `pipeline_core`, `adapter_registry`, `repo_io`, `trust_store_io`
  - Access sandbox drivers (`get_sandbox_driver`) and language adapters (`get_language_adapter`) **strictly** through `adapter_registry` (zero direct imports from `reharn.adapters.sandbox.*` or `reharn.adapters.lang.*`).
- **Forbidden Imports (Zero-LLM Wall)**: MUST NEVER import `model_gateway` or `room_runner` (neither directly nor via relative/dynamic imports).
- **TCB Constraints**:
  - `allowed_env = []` — **NEVER read or reference `os.environ`, `from os import environ`, `os.getenv`, or `os.environb`** anywhere in this module.
  - `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]` (plus pure stdlib modules such as `ast`, `json`, `secrets`, `shlex`).
  - `stdlib_only = true`, `forbid_inline_branch = true` (`0 ast.IfExp`), `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25` per function, `require_load_purity = true` (`0` module-level I/O or execution).

## 2. Exact Public Signatures (100% KEEP_COMPAT)

```python
def run_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_export_patch(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_report(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

## 3. IR Construction & Structured Error Helpers (H4, H3)

Every function MUST stay `<= 25` lines, `CC <= 6`, `nesting <= 3`, with `0 ast.IfExp`.

- `_blocking_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding`: constructs `Finding(code=code, severity="BLOCKING", unit_id="local_gates", pointer=pointer, message=message, suggestion=suggestion)`.
- `_seal_and_format(command, source, details, unchecked, findings, as_json)`: seals `FactEnvelope` via `ir_core.seal_envelope(source, "deterministic", (command,), unchecked, findings)` and formats receipt via `pipeline_core.format_cli_receipt`. `ok = ir_core.resolve_exit_code((env,)) == 0`.
- `_safe_get_adapter(lang_id: str) -> tuple[object | None, Finding | None]` (**H4**):
  - Wraps `adapter_registry.get_language_adapter(lang_id)` in `try ... except ValueError as exc:`.
  - On `ValueError`, returns `(None, _blocking_finding("UNKNOWN_LANG_ADAPTER", lang_id, str(exc), "Use an installed language adapter such as 'python'"))`.
  - Used in `scan` (both repo-wide and `--unit`), `gate kp3`, and `gate kp4`.
- `_VALID_TEST_RUNNERS = ("auto", "pytest", "unittest")`
- `_resolve_test_runner(opts: tuple[tuple[str, str], ...], default_runner: str) -> tuple[str, Finding | None]` (**H3, N3-a, N3-c**):
  - Reads `--test-runner` from `opts`; if empty, returns `(default_runner, None)`.
  - Normalizes `.strip().lower()`. If not in `_VALID_TEST_RUNNERS`, returns `("", _blocking_finding("INVALID_TEST_RUNNER", raw, f"Invalid --test-runner: {raw}", "Use one of: auto, pytest, unittest"))`.
  - Otherwise returns `(normalized, None)`.

## 4. Shared Workspace, Module Name & Snapshot Helpers

- Retain 0.4.3 option helpers (`_normalize_opt_key`, `_get_opt`, `_opt_bool`, `_split_csv`), path resolution (`_resolve_paths`, `_resolve_map_path`, `_resolve_python_exe`), `_safe_snapshot`, containment/disjointness guards (`_is_inside`, `_are_disjoint`), `_strip_pycache_safe`, `_check_overlay_completeness`, dangling-symlink-safe `_copy_tree_isolated`, `_filter_py_files`, `_filter_non_test_py_files`, and deduplicated `_extract_top_level_sigs`.
- `_file_to_module_name(rel_file: str) -> str` (**M2**):
  - Normalizes `\` to `/`, strips leading `./`.
  - Strips optional `src/` prefix (`if path.startswith("src/"): path = path[4:]`).
  - Strips `.py` suffix (`if path.endswith(".py"): path = path[:-3]`).
  - Replaces `/` with `.`.
  - Strips trailing `.__init__` (`if mod.endswith(".__init__"): mod = mod[:-9]`).
  - Used to derive `cut_modules = (_file_to_module_name(unit.file),)` for `scan --unit <id>`, `gate kp3`, and `gate kp4`.
- `_snapshot_legacy_hashes(legacy_root: str) -> tuple[tuple[tuple[str, str], ...], Finding | None]` (**N1**):
  - Calls `_safe_snapshot(legacy_root)` (catching `(ValueError, OSError)` -> `SNAPSHOT_READ_FAILED`) and returns `(snap.file_hashes, None)` on success or `((), err)` on failure.
- `_verify_legacy_unmutated(legacy_root: str, before_hashes: tuple[tuple[str, str], ...]) -> Finding | None`:
  - Re-snapshots `legacy_root` via `_snapshot_legacy_hashes(legacy_root)`; returns any `SNAPSHOT_READ_FAILED` finding, or if `after_hashes != before_hashes`, returns `_blocking_finding("LEGACY_ROOT_MUTATED", legacy_root, "legacy_root was modified during unsandboxed test execution", "Restore legacy_root and fix tests that write outside work_dir")`.

## 5. Sandbox Custody & Zone Execution Layer (H1, H3, N1, N2, N3-d, M3, M4)

### 5.1 OS Sandbox Driver Resolution (Fail-Closed Default)
- `_preferred_os_driver() -> str`: returns `"seatbelt"` when `sys.platform == "darwin"`, else `"bwrap"`.
- `_probe_os_driver(os_name: str) -> tuple[object | None, bool]`:
  - Calls `adapter_registry.get_sandbox_driver(os_name)` (catching `ValueError`) and `driver.probe_driver(os_name)`.
  - Returns `(driver, ir_core.resolve_exit_code((probe_env,)) == 0)`.
- `_resolve_sandbox_driver(allow_unsandboxed: bool) -> tuple[object | None, str, tuple[UncheckedItem, ...], Finding | None]`:
  1. `os_name = _preferred_os_driver()`, `driver, ok = _probe_os_driver(os_name)`.
  2. If `ok`: return `(driver, os_name, (), None)`.
  3. If `not allow_unsandboxed`: **FAIL CLOSED** — return `(None, os_name, (), _blocking_finding("SANDBOX_UNAVAILABLE", os_name, f"OS sandbox driver '{os_name}' is unavailable or failed smoke probe", "Install/configure OS sandbox or pass --allow-unsandboxed explicitly"))`.
  4. If `allow_unsandboxed`: return `(adapter_registry.get_sandbox_driver("clean_dir"), "clean_dir", (UncheckedItem(item="os_sandbox_isolation", reason="Executed via clean_dir fallback (--allow-unsandboxed); no OS filesystem/network isolation"),), None)`.
     - Note (**N1**): Returning `UncheckedItem("os_sandbox_isolation", ...)` in `FactEnvelope.unchecked_scope` intentionally causes `ir_core.resolve_exit_code` to return exit code `1`.

### 5.2 Safe Sandbox Mounts & Target Venv `PATH` Preservation (B3, N2, N3-d, M3)
- `_SYS_RO_PREFIXES = ("/usr", "/lib", "/lib64", "/bin")`
- `_FORBIDDEN_EXTRA_MOUNTS = frozenset({"/", "/home", "/Users", "/root", "/tmp"})`
- `_is_unsafe_home_mount(real_path: str) -> bool` (**M3**):
  - Rejects `real_path in _FORBIDDEN_EXTRA_MOUNTS` AND rejects user home roots (`/home/<user>` or `/Users/<user>`, i.e., `parts` length `<= 3` under `/home` or `/Users`). Never mounts `/` or `$HOME` directly.
- `_is_under_sys_prefix(real_path: str) -> bool`:
  - Returns `True` if `real_path == prefix or real_path.startswith(prefix + "/")` for any `prefix` in `_SYS_RO_PREFIXES`.
- `_needs_extra_ro_mount(path_str: str) -> bool`:
  - Resolves `real = os.path.realpath(path_str)`.
  - Returns `False` if not `os.path.isdir(real)`, or `_is_unsafe_home_mount(real)`, or `_is_under_sys_prefix(real)`.
  - Returns `True` otherwise.
- `_collect_python_ro_prefixes(python_exe: str, target_venv: str | None) -> tuple[str, ...]`:
  - Candidates: `target_venv` (if set), `sys.base_prefix`, `sys.prefix`, `os.path.dirname(os.path.abspath(python_exe))`, `os.path.dirname(os.path.realpath(python_exe))`.
  - Filters to directories passing `_needs_extra_ro_mount`.
- `_build_sandbox_mounts(driver: object, legacy_root: str, target_venv: str | None, python_exe: str, extra_ro_dirs: tuple[str, ...]) -> tuple[SupplyMount, ...]`:
  - Callers normalize `target_venv = _get_opt(opts, "venv") or None` so an omitted `--venv` passes `None` (never `""`) to `resolve_runtime_mounts`, `build_zone_pytest_invocation`, and `_replace_python_bin`.
  - Starts with `list(driver.resolve_runtime_mounts(legacy_root, target_venv, None))` and tracks `seen = {m.source_path for m in mounts}`.
  - For each candidate in `_collect_python_ro_prefixes(python_exe, target_venv) + extra_ro_dirs`:
    - If `_needs_extra_ro_mount(cand)`: `real = os.path.realpath(cand)`; if `real not in seen`, append `ir_core.SupplyMount(kind="runtime", source_path=real, target_path=real, read_only=True)` (**B3, N3** — `"runtime"` is in `ir_core.SUPPLY_MOUNT_KINDS`).
- `_build_py_path(work_dir: str) -> str`:
  - `root = os.path.realpath(work_dir)`; returns `f"{src_dir}{os.pathsep}{root}"` if `os.path.isdir(os.path.join(root, "src"))`, else `root`.
- `_wrap_env_argv(argv: tuple[str, ...], work_dir: str, python_exe: str) -> tuple[str, ...]` (**N2**):
  - Returns `("/usr/bin/env", f"PATH={_build_path_value(python_exe)}", f"PYTHONPATH={_build_py_path(work_dir)}", "PYTHONDONTWRITEBYTECODE=1", *argv)`.
- `_build_room_manifest(driver_name: str, stage: str, unit_id: str | None, work_dir: str, mounts: tuple[SupplyMount, ...], enable_trace_fd: bool) -> ir_core.RoomManifest`:
  - `network_mode = "online"` when `driver_name == "clean_dir"`, else `"offline"`.
  - `child_trace_fd = 3` when `enable_trace_fd`, else `None`.
  - `allowed_env = ()`.

### 5.3 Decomposed Zone Execution & Runner Normalization (H1, H3, M4)
Split cleanly into small helpers (`<= 25` lines, `CC <= 6`, `nesting <= 3`, `0 ast.IfExp`):
- `_inject_test_runner(stdin_bytes: bytes, test_runner: str) -> bytes`:
  - Decodes JSON dict, sets `payload["test_runner"] = test_runner`, re-encodes with `sort_keys=True`.
- `_replace_python_bin(argv: tuple[str, ...], python_exe: str, target_venv: str | None) -> tuple[str, ...]`:
  - If `target_venv` is None and `argv` starts with `"python3"`, replaces `argv[0]` with `python_exe`; otherwise returns `argv`.
- `_prepare_zone_call(adapter, work_dir, test_paths, spot_table, cut_modules, target_venv, python_exe, test_runner) -> tuple[str, tuple[str, ...], bytes]`:
  - Generates `probe_nonce = secrets.token_hex(16)`.
  - Calls `raw_argv, raw_stdin = adapter.build_zone_pytest_invocation(work_dir, test_paths, spot_table, cut_modules, probe_nonce, target_venv)`.
  - Returns `(probe_nonce, _wrap_env_argv(_replace_python_bin(raw_argv, python_exe, target_venv), work_dir, python_exe), _inject_test_runner(raw_stdin, test_runner))`.
- `_zone_run_passed(rc: int, trace: ir_core.ProbeTrace) -> bool` (**B2**):
  - Shared fail-closed Zone pass criterion used by ALL 3 Zone paths (`scan --test-paths`, `scan --unit`, `gate kp3`/`kp4`):
  - Returns `True` **ONLY** if `rc == 0 and trace.exit_code == 0 and trace.fault_origin == "none" and trace.cases_failed == 0 and not trace.internal_mock`.
  - Any empty/malformed FD-3 trace (e.g., child calling `os._exit(0)` -> `trace.fault_origin == "environment_error"`) fails closed!
- `_run_in_sandbox_checked(driver, driver_name, legacy_root, manifest, argv, stdin_bytes) -> tuple[int, bytes, bytes, bytes, tuple[Finding, ...]]`:
  - If `driver_name == "clean_dir"`, captures `before_hashes, snap_err = _snapshot_legacy_hashes(legacy_root)` (returning early with `(1, b"", b"", b"", (snap_err,))` if `snap_err is not None`), runs `driver.run_in_room(manifest, argv, stdin_bytes, _SUBPROCESS_TIMEOUT_SEC)`, and verifies `_verify_legacy_unmutated(legacy_root, before_hashes)` afterward (returning `(mut_finding,)` if mutated or unreadable).
  - Otherwise runs `driver.run_in_room(...)` directly and returns `()` for extra findings.
- `_run_zone_in_sandbox(sandbox_ctx, adapter, spot_table, cut_modules, test_paths, extra_ro_dirs) -> tuple[int, ProbeTrace, ChainLock, tuple[Finding, ...]]`:
  - `sandbox_ctx` is a small dict/tuple holding `(driver, driver_name, legacy_root, work_dir, target_venv, python_exe, test_runner, stage, unit_id)`.
  - Calls `_prepare_zone_call(...)`, `_build_sandbox_mounts(...)`, `_build_room_manifest(..., enable_trace_fd=True)`, and `_run_in_sandbox_checked(...)`.
  - Parses `trace = adapter.parse_fd_trace(fd3_bytes, probe_nonce, rc)` and seals `chain_lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))`.
  - Returns `(rc, trace, chain_lock, extra_findings)`.
- `_has_test_error_markers(stdout: str, stderr: str) -> bool`:
  - Checks if any of `("ERROR", "FAILED", "Traceback")` is in `stdout` or `stderr`.
- `_normalize_zero_tests(stdout: str, stderr: str) -> int`:
  - Returns `1` if `_has_test_error_markers(stdout, stderr)` else `5`.
- `_normalize_test_rc(rc: int, stdout: str, stderr: str) -> int` (**H3, M4**):
  - If `rc == 5`: return `_normalize_zero_tests(stdout, stderr)`.
  - If `rc == 0` and (`"Ran 0 tests" in stderr` or `"Ran 0 tests" in stdout`): return `_normalize_zero_tests(stdout, stderr)`.
  - Return `rc`.
- `_validate_test_cmd_tokens(tokens: list[str], raw_cmd: str) -> Finding | None` (**B-1**):
  - If `not tokens` (e.g., `--test-cmd ""` or `--test-cmd "   "`) OR `"=" in tokens[0]` (e.g., `--test-cmd "X=1"`, which `/usr/bin/env` would interpret as an env assignment and exit 0 without running any test): returns `_blocking_finding("INVALID_TEST_CMD", raw_cmd, "Invalid or empty --test-cmd", "Pass an executable test command")`.
  - Also catch `ValueError` from `shlex.split(test_cmd)` and return `INVALID_TEST_CMD`.
- `_has_opt(opts: tuple[tuple[str, str], ...], name: str) -> bool`:
  - Returns `True` if any key in `opts` normalizes to `_normalize_opt_key(name)` (distinguishing an explicitly passed `--test-cmd ""` from an omitted `--test-cmd`).
- `_run_cmd_in_sandbox(sandbox_ctx, test_cmd) -> tuple[int, tuple[Finding, ...]]` (**N-d, N7, B-1**):
  - Rewrites `test_cmd` via `_rewrite_test_cmd` (catching `ValueError` from `shlex.split`) and validates via `_validate_test_cmd_tokens(tokens, test_cmd)` BEFORE invoking `/usr/bin/env` (returning `(1, (invalid_finding,))` on failure).
  - Wraps via `_wrap_env_argv`, builds `manifest` with `enable_trace_fd=False`, executes `_run_in_sandbox_checked`, decodes `out_bytes` and `err_bytes` with `decode("utf-8", errors="replace")`, and normalizes `rc` via `_normalize_test_rc`.

## 6. Map-to-Env Static Hotspots & Zone Summary (B2, M1)

Exact `ir_core` field names (**B2**):
- `ComplexityMetric`: `file`, `symbol`, `cc`, `nesting`, `lines`
- `LoadEvent`: `file`, `line`, `kind`
- `EnvSignal`: `file`, `key`, `has_default`, `is_dynamic`

Split into small helpers (`<= 25` lines, `CC <= 6`):
- `_collect_complexity_hotspots(metrics) -> tuple[list[dict[str, object]], int]`:
  - Tracks `max_cc` and appends `{"kind": "complexity", "file": m.file, "symbol": m.symbol, "cc": m.cc, "nesting": m.nesting, "lines": m.lines}` whenever `m.cc > 6 or m.nesting > 3 or m.lines > 25`.
- `_collect_load_and_env_hotspots(load_events, env_signals) -> tuple[list[dict[str, object]], int, int]`:
  - Appends `{"kind": "load_event", "file": ev.file, "line": ev.line, "event": ev.kind}` for each `LoadEvent`.
  - Counts `static_env_count` (`not sig.is_dynamic`) and `dynamic_env_count` (`sig.is_dynamic`), appending `{"kind": "dynamic_env", "file": sig.file, "key": sig.key, "has_default": sig.has_default}` for each dynamic `EnvSignal`.
- `_extract_static_hotspots(metrics, load_events, env_signals) -> tuple[dict[str, object], tuple[tuple[str, str], ...]]`:
  - Combines and deterministically sorts `hotspots` by `(item["kind"], item["file"], str(item.get("symbol", item.get("key", item.get("line", "")))))`.
  - Returns `hotspot_obj` containing `hotspot_count`, `load_event_count`, `static_env_count`, `dynamic_env_count`, `max_cc`, `hotspots`, plus `summary_details` tuples (`hotspot_count`, `load_event_count`, `static_env_count`, `dynamic_env_count`, `max_cc`).
- `_extract_live_files(spot_table: SpotTable, hit_spots: tuple[str, ...]) -> list[str]` (**M1**):
  - Maps `spot_id -> file_path` from `spot_table.spots` (`(sid, fpath, line, sym)`) and returns sorted unique file paths for all `sid in hit_spots`.

## 7. Public Function Designs

### 7.1 `run_local_scan(legacy_root, lang, opts)` (H1, H2, H3, H4, M1, M2, M4)
Split into thin dispatcher + `_execute_unit_scan` + `_execute_repo_scan`:
1. `run_local_scan`:
   - Validates `os.path.isdir(legacy_root)` (`LEGACY_ROOT_NOT_FOUND`).
   - Checks `unit_opt = _get_opt(opts, "unit")`.
   - Sets default runner with explicit `if/else` (**N5**, `0 ast.IfExp`):
     ```python
     default_runner = "auto"
     if unit_opt:
         default_runner = "unittest"
     ```
   - Validates `--test-runner` via `_resolve_test_runner(opts, default_runner)` -> `INVALID_TEST_RUNNER`.
   - Loads adapter via `_safe_get_adapter(lang or "python")` -> `UNKNOWN_LANG_ADAPTER`.
   - Dispatches to `_execute_unit_scan(...)` when `unit_opt` is non-empty, else `_execute_repo_scan(...)`.
2. `_execute_unit_scan` (**N-c, N6, B2, M1, M2**):
   - Does **NOT** overwrite `surface_baseline.json`.
   - Checks `_are_disjoint(paths["overlay_dir"], legacy_root)` (**N6**): if `False`, fails closed with `OVERLAY_DISJOINT_VIOLATION`.
   - Loads `structure_map.md` (`MAP_NOT_FOUND` / `MAP_PARSE_ERROR`) and locates `unit` (`UNKNOWN_UNIT`).
   - Reads unit source from `overlay_dir/<unit.file>` if present else `legacy_root/<unit.file>` (`UNIT_FILE_MISSING`).
   - Computes focused `spot_table`, `metrics`, `load_events`, `env_signals`, and static hotspots.
   - Verifies `units/<id>/test_blind.py` exists (`MISSING_BLIND_SUITE`).
   - Resolves sandbox driver (`SANDBOX_UNAVAILABLE` unless `--allow-unsandboxed`).
   - Copies `legacy_root` (plus `overlay_dir` if it exists) into `TemporaryDirectory`, runs `_run_zone_in_sandbox` with `cut_modules=(_file_to_module_name(unit.file),)`, `test_runner` (default `"unittest"`), `extra_ro_dirs=(blind_dir,)`.
   - Blocks via `_zone_run_passed(rc, trace)` (**B2**): emits `MOCK_CUT` if `trace.internal_mock`, and `BLIND_TEST_FAILED` if `not _zone_run_passed(rc, trace)` (when not solely `MOCK_CUT`, or whenever `rc != 0 or trace.exit_code != 0 or trace.fault_origin != "none" or trace.cases_failed != 0`).
   - **Propagation (B1)**: Propagates BOTH `unchecked` (`observe_legacy` `unchecked` + `sb_unchecked`, containing `UncheckedItem("os_sandbox_isolation", ...)` when `--allow-unsandboxed` is used) AND `extra_findings` (including `LEGACY_ROOT_MUTATED`) into `_seal_and_format(...)` (never passing `()` for `unchecked`).
   - Details include `unit_id`, `lang`, `test_runner`, hotspot summary (`hotspot_count`, `load_event_count`, `static_env_count`, `dynamic_env_count`, `max_cc`), `spot_count`, `hit_count`, `dark_count`, `zone_hit_count`, `zone_dark_count`, `live_files`.
3. `_execute_repo_scan` (**B1, B2, N3, N-d, N7, M1**):
   - Reads `snapshot, snap_err = _safe_snapshot(legacy_root)`.
   - Runs `spot_table, metrics, load_events, unchecked = adapter.observe_legacy(code_files)`, `inv = adapter.extract_public_surface(...)`, `env_signals = adapter.extract_static_env(code_files, ())`.
   - Extracts static hotspots via `_extract_static_hotspots`.
   - **Test execution dispatch (`--test-cmd` takes precedence over `--test-paths`, N7)**:
     - Check flag presence via `has_test_cmd = _has_opt(opts, "test_cmd")` in `_run_repo_scan_tests` (so an explicitly passed `--test-cmd ""` enters the `--test-cmd` branch and fails closed with `INVALID_TEST_CMD` instead of being treated as omitted).
     - **No auto-test execution (N3)**: If neither `has_test_cmd` nor `--test-paths` is provided, skips sandbox/test execution (`zone_meta = {"spot_count": len(spot_table.spots), "hit_count": 0, "dark_count": len(spot_table.spots), "live_files": []}`).
     - If `has_test_cmd` is `True` (**N-d, N7**): validates `test_cmd` via `_validate_test_cmd_tokens` (failing closed with `INVALID_TEST_CMD` if empty/whitespace/`VAR=VAL`), resolves sandbox driver (`SANDBOX_UNAVAILABLE` unless `--allow-unsandboxed`), copies `legacy_root` into `TemporaryDirectory`, runs `_run_cmd_in_sandbox`, records `("zone_skipped", "true")` in details, emits `SCAN_TESTS_TIMEOUT` (if `rc == 124`) / `SCAN_TESTS_FAILED` (if `rc != 0`).
     - Else if `--test-paths` is provided (**B1, B2**): filters `test_paths` using `--exclude-tests` (`excluded = set(_split_csv(_get_opt(opts, "exclude_tests")))`, `selected = tuple(p for p in _split_csv(test_paths_raw) if p not in excluded)`). If `not selected`, treats as no test paths to execute (skips sandbox). Otherwise resolves sandbox driver, copies `legacy_root` into `TemporaryDirectory`, runs `_run_zone_in_sandbox` on `selected` with `test_runner` (default `"auto"`), populates `spot_count`, `hit_count`, `dark_count`, `live_files` (plus `zone_hit_count`, `zone_dark_count` in details), and fails closed via `_zone_run_passed(rc, trace)` (`SCAN_TESTS_TIMEOUT` if `rc == 124`, else `SCAN_TESTS_FAILED`).
   - Retains `("pty_skipped", _get_opt(opts, "exclude_tests"))` in repo-wide scan receipt details (**B1**).
   - Builds `surface_baseline.json`:
     - Computes `baseline_fp` strictly from the 5 core fields (`lang`, `py_file_count`, `symbols`, `env_signal_count`, `file_hashes`) so `baseline_fp` is **NOT** perturbed by hotspots or Zone HIT/DARK (**N3**).
     - Attaches `hotspot_count`, `load_event_count`, `static_env_count`, `dynamic_env_count`, `max_cc`, `hotspots`, `spot_count`, `hit_count`, `dark_count`, `live_files` to the JSON object before writing `metadata/surface_baseline.json`.
   - Seals `FactEnvelope` (merging `unchecked` + any `UncheckedItem("os_sandbox_isolation", ...)`) and formats receipt.

### 7.2 `run_local_gate(stage, legacy_root, opts)` (H1, H3, H4, H5, M2, M5)
- **`stage == "kp1"` (`_gate_kp1`)** (**H5**):
  - Parses `structure_map.md` -> `(_, tier_policy, cut_plan, _, units)`.
  - Runs `dag_findings = map_core.validate_unit_dag(tier_policy, units)`.
  - Runs `_check_kp1_preserve_hashes(cut_plan)`: verifies every `preserve` entry in `cut_plan.entries` has a non-empty hash in `cut_plan.preserve_hashes` (emitting `PRESERVE_HASH_MISSING`) and merges unique findings from `map_to_env_core.verify_preserve_hashes(cut_plan, cut_plan.preserve_hashes)`.
- **`stage == "kp3"` (`_gate_kp3`)** (**H1, H3, H4, B2, M2, N7**):
  - Strips `__pycache__`, parses map, selects units, validates `--test-runner` (default `"auto"`, N3-a), loads adapter via `_safe_get_adapter` (`UNKNOWN_LANG_ADAPTER`).
  - Resolves sandbox driver (`SANDBOX_UNAVAILABLE` unless `--allow-unsandboxed`).
  - For each selected unit: runs `_check_unit_static`, builds `spot_table` via `adapter.observe_legacy(((unit.file, src),))` (**N7**), checks `units/<id>/test_blind.py` (`MISSING_BLIND_SUITE`), copies `legacy_root` + `overlay_dir` into `TemporaryDirectory`, runs `_run_zone_in_sandbox` with `cut_modules=(_file_to_module_name(unit.file),)` and `extra_ro_dirs=(blind_dir,)`.
  - Evaluates pass/fail strictly via `_zone_run_passed(rc, trace)` (**B2**): emits `MOCK_CUT` if `trace.internal_mock`, and `BLIND_TEST_FAILED` whenever `rc != 0 or trace.exit_code != 0 or trace.fault_origin != "none" or trace.cases_failed != 0` (preserving strict opacity: NEVER leak stdout/stderr/assertions!), plus `LEGACY_ROOT_MUTATED`.
  - **Propagation (B1)**: Propagates BOTH `sb_unchecked` (`UncheckedItem("os_sandbox_isolation", ...)` when `--allow-unsandboxed` is used) AND `extra_findings` (`LEGACY_ROOT_MUTATED`) into `_seal_and_format(...)` (never passing `()` for `unchecked`).
  - Reports `stage="kp3"`, `checked_units`, `blind_passed`, `blind_failed`, `pycache_stripped`, `zone_hit_count`, `zone_dark_count`.
- **`stage == "kp4"` (`_gate_kp4`)** (**H1, H3, H4, B1, B2, M2, M5, N7**):
  - **Strict check order (M5)**:
    1. Strip `__pycache__`, parse map, validate `--test-runner` (default `"auto"`), check overlay completeness (`MISSING_OVERLAY_UNIT`), resolve disjoint `target_root`, apply overlay (`apply_overlay_as_patch`), check `PRESERVE_HASH_MISMATCH`.
    2. **Run `_kp4_snapshot_pair(legacy_root, target_root)` BEFORE sandbox driver resolution** so `SNAPSHOT_READ_FAILED` is returned deterministically even when `bwrap` is unavailable in CI!
    3. Load adapter via `_safe_get_adapter` (`UNKNOWN_LANG_ADAPTER`) and run `_check_kp4_structural` (DAG, registered files/sigs, top-level handoffs, non-test `PublicSurfaceDiff`).
    4. Resolve sandbox driver (`SANDBOX_UNAVAILABLE` unless `--allow-unsandboxed`) and for each active cut unit run static checks + sandboxed Zone blind tests inside a fresh `TemporaryDirectory` copy of `target_root` (`_copy_tree_isolated(target_root, unit_work_dir)` so `--target-repo` is never mutated by test execution, **B-2**), with `spot_table` from `adapter.observe_legacy` on unit/target code files (**N7**), `cut_modules=(_file_to_module_name(unit.file),)`, `extra_ro_dirs=(blind_dir,)` (**B-2**), and fail-closed `_zone_run_passed(rc, trace)` check (**B2**).
    5. **Propagation (B1)**: Propagates BOTH `sb_unchecked` (`UncheckedItem("os_sandbox_isolation", ...)` when `--allow-unsandboxed` is used) AND `extra_findings` (`LEGACY_ROOT_MUTATED`) into `_seal_and_format(...)` (never passing `()` for `unchecked`).
  - Reports `stage="kp4"`, `preserve_verified`, `deterministic_gates_only="true"`, `cold_audit_required="true"`, `blind_passed`, `blind_failed`, `zone_hit_count`, `zone_dark_count`.

### 7.3 `run_export_patch(legacy_root, opts)`
- Preserved unchanged from 0.4.3.

### 7.4 `run_local_report(legacy_root, opts)` (H4)
- `_read_manifest_summary(metadata_dir: str) -> tuple[str, Finding | None]`:
  - Missing -> `("missing", None)`.
  - Catches `(ValueError, TypeError, OSError)` and validates `isinstance(data, dict)` and `isinstance(data.get("files", {}), dict)`; on failure returns `("corrupt", _blocking_finding("MANIFEST_CORRUPT", ...))`.
- `run_local_report` seals any `MANIFEST_CORRUPT` finding into `FactEnvelope` (`resolve_exit_code((env,)) != 0`, JSON `ok: false`).

## 8. Error & Fail-Closed Strategy

- All sandbox unavailability (`SANDBOX_UNAVAILABLE`), unsandboxed mutation (`LEGACY_ROOT_MUTATED`), invalid runner (`INVALID_TEST_RUNNER`), unknown language adapter (`UNKNOWN_LANG_ADAPTER`), corrupt manifest (`MANIFEST_CORRUPT`), missing preserve hashes (`PRESERVE_HASH_MISSING`), internal mocking (`MOCK_CUT`), snapshot errors (`SNAPSHOT_READ_FAILED`), and blind/scan test failures convert cleanly into `BLOCKING` `Finding` records sealed via `ir_core.seal_envelope`.
- `legacy_root` is strictly read-only across all 4 public functions.
