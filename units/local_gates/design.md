# Unit Design: `local_gates` (`reharn/units/local_gates.py`)

## 1. Unit Contract & Boundaries

- **Unit ID**: `local_gates` (order 21, `zone = "unit"`, `cut_scope = "reconstruct"`)
- **File**: `reharn/units/local_gates.py`
- **Responsibility**: Zero-LLM Host-Agent plumbing unit for C1 `gate` (`kp1` / `kp3` / `kp4`), C3 standalone `scan` (Map-to-Env + optional isolated test runner with `pty_skipped`), and C4 `export-patch` & phone-ready `report`.
- **Depends On**: `ir_core`, `ports_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `pipeline_core`, `adapter_registry`, `repo_io`, `trust_store_io`
- **Forbidden Imports (Zero-LLM Wall)**: MUST NEVER import `model_gateway` or `room_runner` (neither directly nor via relative/dynamic imports).
- **TCB Constraints**:
  - `allowed_env = []` — **NEVER read or reference `os.environ`, `from os import environ`, or `os.getenv`** anywhere in this module. When spawning subprocesses, pass an explicit minimal `env` dictionary (e.g., `{"PYTHONPATH": ..., "PYTHONDONTWRITEBYTECODE": "1"}`) constructed purely from resolved path arguments.
  - `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]` (plus pure stdlib modules such as `json`, `shlex`).
  - `stdlib_only = true`, `forbid_inline_branch = true` (`0 ast.IfExp`), `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25` per function, `require_load_purity = true` (`0` module-level I/O or execution).

## 2. Exact Public Signatures

```python
def run_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_export_patch(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_report(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

## 3. IR Construction Rules (`ir_core`)

- Every `Finding` MUST populate all 6 fields of `ir_core.Finding`:
  ```python
  Finding(
      code=code,
      severity="BLOCKING",  # uppercase, matching ir_core.BLOCKING_SEVERITIES
      unit_id="local_gates",
      pointer=pointer,
      message=message,
      suggestion=suggestion,
  )
  ```
  Provide a thin helper `_blocking_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding`.
- Every `FactEnvelope` MUST be constructed via `ir_core.seal_envelope(source=..., trust_tier="deterministic", checked_scope=..., unchecked_scope=..., findings=...)`.

## 4. Shared Workspace, Option, and Safety Helpers

Keep every helper `<= 25` lines, `CC <= 6`, `nesting <= 3`, and free of inline ternary (`ast.IfExp`) expressions.

### 4.1 Option Parsing
- `_normalize_opt_key(key: str) -> str`: strips leading `-` characters, replaces `-` with `_`, lowercases.
- `_get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str`: looks up normalized `name` in `opts` (last value wins).
- `_opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool`: returns `True` when `_get_opt(opts, name)` lowercased is in `("true", "1", "yes")`.
- `_split_csv(value: str) -> tuple[str, ...]`: splits comma-separated non-empty stripped items.

### 4.2 Workspace Layout Resolution
- `_resolve_paths(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> dict[str, str]`:
  - Canonical default: calls `trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)` and `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id or None))`.
  - Base `repo_dir`: if `--run-dir` is provided, `base_dir = os.path.realpath(run_dir_opt)` and `use_run_dir = "true"`; otherwise `base_dir = layout["repo_dir"]` and `use_run_dir = "false"`.
  - Derive subpaths explicitly from `base_dir` (with CLI overrides taking precedence):
    - `metadata_dir = os.path.join(base_dir, "metadata")`
    - `units_dir = os.path.join(base_dir, "units")`
    - `map_path = --map` override, else `os.path.join(base_dir, "structure_map.md")` (when `use_run_dir == "true"`) or `layout.get("map_path", os.path.join(base_dir, "structure_map.md"))`.
    - `overlay_dir = --overlay` override, else `os.path.join(base_dir, "overlay")`.
    - `target_repo = --target-repo` override (empty string if omitted so callers create a fresh `TemporaryDirectory`).
  - Records `trust_root`, `repo_id`, `use_run_dir`, and `python_exe` (from `--venv` -> `<venv>/bin/python` or `<venv>/bin/python3`, else `sys.executable`).

### 4.3 Containment, Disjointness & `__pycache__` Stripping Guards
- `_is_inside(parent: str, child: str) -> bool`: compares `os.path.commonpath([os.path.realpath(parent), os.path.realpath(child)]) == os.path.realpath(parent)`.
- `_are_disjoint(path_a: str, path_b: str) -> bool`: returns `not _is_inside(path_a, path_b) and not _is_inside(path_b, path_a)` (neither equals nor contains the other).
- **Never mutate `legacy_root`**: Any write path (`metadata_dir`, `diff_path`, `manifest_path`, `target_repo`) MUST satisfy `not _is_inside(legacy_root, path)`. Fail closed with a `BLOCKING` `Finding` if violated.
- `_strip_pycache_safe(overlay_dir: str, legacy_root: str) -> tuple[int, Finding | None]`:
  - FIRST checks `_are_disjoint(overlay_dir, legacy_root)`. If `False`, returns `(0, _blocking_finding("OVERLAY_DISJOINT_VIOLATION", overlay_dir, "overlay_dir must be disjoint from legacy_root", "Pass an --overlay directory outside legacy_root"))` WITHOUT deleting anything!
  - If `overlay_dir` does not exist, returns `(0, None)`.
  - Walks `overlay_dir` (`followlinks=False`), removes every `__pycache__` directory via `shutil.rmtree` and any `.pyc` file via `os.unlink`, and returns `(removed_count, None)`.

### 4.4 Opaque Subprocess Execution (Zero `os.environ`, `timeout=60`)
- `_SUBPROCESS_TIMEOUT_SEC = 60`
- `_build_py_env(pythonpath: str) -> dict[str, str]`: returns `{"PYTHONPATH": os.path.realpath(pythonpath), "PYTHONDONTWRITEBYTECODE": "1"}` without referencing `os.environ`.
- `_copy_tree_isolated(src_root: str, dst_root: str) -> None`: copies `src_root` into `dst_root` skipping `.git`, `.venv`, `venv`, `__pycache__`, `.pytest_cache` so test execution never writes `.pytest_cache` or bytecode into `legacy_root`.
- `_run_blind_test_file(python_exe: str, work_dir: str, test_file: str) -> tuple[int, int, int]`:
  - Runs `[python_exe, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--import-mode=importlib", test_file]` with `cwd=work_dir`, `env=_build_py_env(work_dir)`, `capture_output=True`, `text=True`, `check=False`, `timeout=60`.
  - If `pytest` is unavailable (stderr contains `"No module named pytest"`), falls back to:
    `[python_exe, "-B", "-m", "unittest", "discover", "-s", os.path.dirname(os.path.realpath(test_file)), "-p", os.path.basename(test_file)]`
    with `cwd=work_dir`, `env=_build_py_env(work_dir)`, `timeout=60`.
  - On `subprocess.TimeoutExpired`, returns `(124, 0, 1)`.
  - Returns `(returncode, passed_flag, failed_flag)`.
  - **CRITICAL OPACITY RULE**: Discards raw stdout/stderr tracebacks and NEVER echoes `test_blind.py` source, assertion text, or pytest failure details into any `Finding`, `summary`, or receipt `details`.

## 5. Public Function Designs

### 5.1 `run_local_scan(legacy_root, lang, opts)` (C3)
1. Validate `os.path.isdir(legacy_root)`; if missing, return `BLOCKING` `Finding(code="LEGACY_ROOT_NOT_FOUND", ...)` sealed via `seal_envelope`.
2. Resolve `lang_id = lang or "python"` and load `adapter = adapter_registry.get_language_adapter(lang_id)`.
3. Read snapshot via `repo_io.read_repo_snapshot(legacy_root, None)`.
4. Filter `.py` files into `code_files` and locate `pyproject.toml` text (empty string if absent).
5. Execute deterministic Map-to-Env observations:
   - `spot_table, metrics, load_events, unchecked = adapter.observe_legacy(code_files)`
   - `surface_inv = adapter.extract_public_surface(code_files, pyproject_text)`
   - `env_signals = adapter.extract_static_env(code_files, ())`
6. Serialize deterministic `surface_baseline.json` (`sort_keys=True`) containing `lang`, `py_file_count`, `symbols`, `env_signal_count`, and `baseline_fp`.
   - In BOTH `--run-dir` mode and canonical mode (no `--run-dir`), verify `not _is_inside(legacy_root, metadata_dir)` and write `os.path.join(metadata_dir, "surface_baseline.json")` (`<repo_dir>/metadata/surface_baseline.json` in canonical mode) via `repo_io.write_atomic_text`.
   - **NEVER call `trust_store_io.write_surface_baseline`**: Porcelain's privileged KP0 `surface_baseline.json` at `<trust_root>/<repo_id>/surface_baseline.json` has a distinct schema (`public_inventory`, `unchecked_scope`) and MUST NOT be overwritten by Plumbing `scan`.
7. Optional test execution when `--test-cmd` or `--test-paths` is provided:
   - Parse `--exclude-tests` CSV. Record `("pty_skipped", exclude_raw)` in receipt `details` — NEVER add explicit exclusions to `FactEnvelope.unchecked_scope` so clean test runs exit 0.
   - Copy `legacy_root` into a fresh `tempfile.TemporaryDirectory()` via `_copy_tree_isolated` and run all tests with `cwd=temp_copy` and `_build_py_env(temp_copy)` (`timeout=60`) — NEVER `cwd=legacy_root` so `.pytest_cache` can never be written into `legacy_root`.
   - `--test-paths`: filter out excluded paths; run `[python_exe, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--import-mode=importlib", *selected_paths]` (falling back to `unittest discover` if pytest is unavailable).
   - `--test-cmd`: tokenize via `shlex.split(test_cmd)`; if first token is `"pytest"`, rewrite to `[python_exe, "-B", "-m", "pytest", "-p", "no:cacheprovider", "--import-mode=importlib", *rest]`; if `"python"`/`"python3"`, rewrite to `[python_exe, "-B", *rest]`; run in `temp_copy` with `timeout=60`.
   - Non-zero exit code -> `BLOCKING` `Finding(code="SCAN_TESTS_FAILED", ...)`; timeout -> `BLOCKING` `Finding(code="SCAN_TESTS_TIMEOUT", ...)`.
8. Seal `FactEnvelope` via `ir_core.seal_envelope(source="local_gates.scan", trust_tier="deterministic", checked_scope=..., unchecked_scope=unchecked, findings=tuple(findings))` and format via `pipeline_core.format_cli_receipt("scan", ok, summary, details, findings, as_json)`.

### 5.2 `run_local_gate(stage, legacy_root, opts)` (C1)
Use a module-level dict dispatch table `_GATE_HANDLERS = {"kp1": _gate_kp1, "kp3": _gate_kp3, "kp4": _gate_kp4}` (keeps `CC <= 6`). Unknown stages fail closed with `BLOCKING` `Finding(code="UNKNOWN_GATE_STAGE", ...)`.

- **`stage == "kp1"` (`_gate_kp1`)**:
  1. Read `structure_map.md` from `paths["map_path"]`; if absent, fail closed with `BLOCKING` `Finding(code="MAP_NOT_FOUND", ...)`.
  2. Call `target_policy, tier_policy, cut_plan, surfaces, units = map_core.parse_structure_map(map_text)`.
  3. Call `dag_findings = map_core.validate_unit_dag(tier_policy, units)`.
  4. Collect active units (`cut_scope in ("adapt", "reconstruct")`).
  5. Seal via `ir_core.seal_envelope` and format receipt with `("stage", "kp1")`, `("unit_count", str(len(units)))`, `("active_units", ",".join(active_ids))`.

- **`stage == "kp3"` (`_gate_kp3`)**:
  1. Call `_strip_pycache_safe(overlay_dir, legacy_root)`. If a disjointness `Finding` is returned, fail closed immediately without touching any file.
  2. Read and parse `structure_map.md`.
  3. Select target units: if `--unit <id>` is provided, match that exact unit (`BLOCKING` `Finding(code="UNKNOWN_UNIT", ...)` if not found); otherwise select all cut units whose `unit.file` exists in `overlay_dir`. If empty, fail closed with `BLOCKING` `Finding(code="NO_OVERLAY_UNITS", ...)`.
  4. For each selected unit:
     - Read source from `os.path.join(overlay_dir, unit.file)`.
     - Run `adapter.parse_and_map`, `map_to_env_core.check_complexity_and_purity`, `adapter.extract_static_env`, and `map_to_env_core.verify_static_env`.
     - Check `blind_path = os.path.join(units_dir, unit.unit_id, "test_blind.py")`:
       - If missing -> emit `BLOCKING` `Finding(code="MISSING_BLIND_SUITE", unit_id="local_gates", pointer=unit.unit_id, message="blind test suite missing", suggestion="Create units/<unit_id>/test_blind.py")` (NEVER silently skip!).
       - If present -> merge `legacy_root` + `overlay_dir` into a fresh `tempfile.TemporaryDirectory()` (never mutating `legacy_root`), run `_run_blind_test_file(python_exe, merged_dir, blind_path)`.
       - If `rc != 0`, emit opaque `BLOCKING` `Finding(code="BLIND_TEST_FAILED", unit_id="local_gates", pointer=unit.unit_id, message=f"blind suite failed with exit code {rc}", suggestion="Inspect unit implementation against design.md")` (zero traceback / source leakage).
  5. Seal via `ir_core.seal_envelope` and format receipt with `("stage", "kp3")`, `("checked_units", ...)`, `("blind_passed", ...)`, `("blind_failed", ...)`, `("pycache_stripped", ...)`.

- **`stage == "kp4"` (`_gate_kp4`)**:
  1. Call `_strip_pycache_safe(overlay_dir, legacy_root)`. If a disjointness `Finding` is returned, fail closed immediately.
  2. Read and parse `structure_map.md`.
  3. Resolve `target_root`: if `--target-repo` is provided, verify it is disjoint from `legacy_root` and `overlay_dir`; otherwise create a fresh `tempfile.TemporaryDirectory()`.
  4. Apply overlay via `patch_res = repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_root, cut_plan)` (catching `ValueError`/`FileExistsError` as `BLOCKING` `Finding`).
  5. Verify `patch_res.preserve_verified` is `True`; if `False`, append `BLOCKING` `Finding(code="PRESERVE_HASH_MISMATCH", ...)`.
  6. Extract `PublicSurfaceInventory` on `legacy_root` and `target_root`, compute `diff = map_to_env_core.compute_public_surface_diff(legacy_inv, target_inv)`, and verify via `map_to_env_core.verify_public_surface_diff(diff, cut_plan, surfaces)`.
  7. For all cut units (`cut_scope in ("adapt", "reconstruct")`):
     - Run `parse_and_map`, `check_complexity_and_purity`, `extract_static_env`, and `verify_static_env` against `target_root`.
     - Check `units/<unit_id>/test_blind.py`: if missing, emit `BLOCKING` `Finding(code="MISSING_BLIND_SUITE", ...)` (NEVER silently skip!); if present, run `_run_blind_test_file(python_exe, target_root, blind_path)` (opaque pass/fail counts only).
  8. Seal via `ir_core.seal_envelope` and format receipt with mandatory details:
     - `("stage", "kp4")`
     - `("preserve_verified", "true" | "false")`
     - `("deterministic_gates_only", "true")`
     - `("cold_audit_required", "true")`
     - `("blind_passed", str(passed))`
     - `("blind_failed", str(failed))`

### 5.3 `run_export_patch(legacy_root, opts)` (C4)
1. Call `_strip_pycache_safe(overlay_dir, legacy_root)`. If disjointness fails, fail closed immediately.
2. Read and parse `structure_map.md` to get `cut_plan` and `baseline_fp = compute_fingerprint(map_text.encode("utf-8"))`.
3. Resolve `diff_path` (`--output` override or `os.path.join(metadata_dir, "kp4.diff")`) and `manifest_path = os.path.join(metadata_dir, ".build_manifest.json")`.
4. Verify BOTH `diff_path` and `manifest_path` are strictly OUTSIDE `overlay_dir` and OUTSIDE `legacy_root`; if either is inside, fail closed with `BLOCKING` `Finding(code="INVALID_EXPORT_PATH", ...)`.
5. Apply overlay via `repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_dir, cut_plan)` (using `--target-repo` if provided, else a fresh `tempfile.TemporaryDirectory()`).
6. **Fail-closed preserve check**: If `not patch_res.preserve_verified`, emit `BLOCKING` `Finding(code="PRESERVE_HASH_MISMATCH", ...)` and return the non-zero `FactEnvelope` (do NOT exit 0).
7. Write `patch_res.diff_text` to `diff_path` via `repo_io.write_atomic_text`.
8. Compute SHA-256 hashes of each file in `patch_res.applied_files` from `target_dir` and write `manifest_path` via `repo_io.write_build_manifest(manifest_path, file_hashes, baseline_fp)`.
9. Seal via `ir_core.seal_envelope` and format receipt with `diff_path`, `manifest_path`, `applied_count`, and `preserve_verified`.

### 5.4 `run_local_report(legacy_root, opts)` (C4)
1. Read available artifacts without mutating `legacy_root`:
   - `structure_map.md` (if present: parse unit count & active units)
   - `metadata/surface_baseline.json` (checked first in all modes; only fall back read-only to `trust_store_io.read_surface_baseline` if `metadata/surface_baseline.json` does not exist)
   - `metadata/.build_manifest.json` (if present: parse built file count & `baseline_fp`)
   - `metadata/kp4.diff` (if present: line count & byte size)
2. Build compact summary `details` tuple covering each artifact's status.
3. Seal `FactEnvelope` via `ir_core.seal_envelope(source="local_gates.report", trust_tier="deterministic", checked_scope=..., unchecked_scope=(), findings=())`.
4. If `--json=true`: return `(envelope, pipeline_core.format_cli_receipt("report", True, summary, details, (), True))`.
5. If `--json=false`: render a compact, phone-ready Markdown report (`# ReHarn Report` + concise bullet lines for Map, Baseline, Manifest, and Diff) and return `(envelope, markdown_text)`.

## 6. Error & Fail-Closed Strategy

- All I/O, parse, path-containment, disjointness, preserve-hash, missing-blind-suite, and subprocess timeout/exit failures convert cleanly into `BLOCKING` `Finding` instances sealed via `ir_core.seal_envelope`.
- `legacy_root` is strictly read-only across all 4 functions (including during test execution in `scan`, `kp3`, and `kp4`).
- `FactEnvelope.unchecked_scope` is populated only by real unobserved items (never by explicit `--exclude-tests`).
