# Unit Design: `local_gates` (`reharn/units/local_gates.py`)

## 1. Unit Contract & Boundaries

- **Unit ID**: `local_gates` (order 21, `zone = "unit"`, `cut_scope = "adapt"`)
- **File**: `reharn/units/local_gates.py`
- **Responsibility**: Zero-LLM Host-Agent plumbing unit for C1 `gate` (`kp1` / `kp3` / `kp4`), C3 standalone `scan` (Map-to-Env + optional isolated test runner with `pty_skipped`), and C4 `export-patch` & phone-ready `report`, hardened for `src/`-layout `PYTHONPATH`, custom venv `bin/` on `PATH`, selective `unittest` fallback, complete KP4 deterministic gating (DAG, top-level cross-unit handoffs, registered files/signatures, non-test `PublicSurfaceDiff`, overlay completeness), complete `export-patch` overlays with `surface_baseline.json` `baseline_fp`, per-file SHA-256 `file_hashes` in `surface_baseline.json`, and dangling-symlink-safe isolated copies.
- **Depends On**: `ir_core`, `ports_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `pipeline_core`, `adapter_registry`, `repo_io`, `trust_store_io`
- **Forbidden Imports (Zero-LLM Wall)**: MUST NEVER import `model_gateway` or `room_runner` (neither directly nor via relative/dynamic imports).
- **TCB Constraints**:
  - `allowed_env = []` — **NEVER read or reference `os.environ`, `from os import environ`, `os.getenv`, or `os.environb`** anywhere in this module. When spawning subprocesses, pass an explicit minimal `env` dictionary constructed purely from resolved path arguments and `_DEFAULT_PATH`.
  - `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]` (plus pure stdlib modules such as `ast`, `json`, `shlex`).
  - `stdlib_only = true`, `forbid_inline_branch = true` (`0 ast.IfExp`), `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25` per function, `require_load_purity = true` (`0` module-level I/O or execution).

## 2. Exact Public Signatures (100% KEEP_COMPAT)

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

## 4. Shared Workspace, Option, Environment, and Safety Helpers

Keep every helper `<= 25` lines, `CC <= 6`, `nesting <= 3`, and free of inline ternary (`ast.IfExp`) expressions.

### 4.1 Option Parsing
- `_normalize_opt_key(key: str) -> str`: strips leading `-` characters, replaces `-` with `_`, lowercases.
- `_get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str`: looks up normalized `name` in `opts` (last value wins).
- `_opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool`: returns `True` when `_get_opt(opts, name)` lowercased is in `("true", "1", "yes")`.
- `_split_csv(value: str) -> tuple[str, ...]`: splits comma-separated non-empty stripped items.

### 4.2 Workspace Layout Resolution & Safe Snapshot Helper
- `_resolve_paths(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> dict[str, str]`:
  - Canonical default: calls `trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)` and `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id or None))`.
  - Base `repo_dir`: if `--run-dir` is provided, `base_dir = os.path.realpath(run_dir_opt)` and `use_run_dir = "true"`; otherwise `base_dir = layout["repo_dir"]` and `use_run_dir = "false"`.
  - Derive subpaths explicitly from `base_dir` (with CLI overrides taking precedence):
    - `metadata_dir = os.path.join(base_dir, "metadata")`
    - `units_dir = os.path.join(base_dir, "units")`
    - `map_path = --map` override, else `os.path.join(base_dir, "structure_map.md")` (when `use_run_dir == "true"`) or `layout.get("structure_map", os.path.join(base_dir, "structure_map.md"))`.
    - `overlay_dir = --overlay` override, else `os.path.join(base_dir, "overlay")`.
    - `target_repo = --target-repo` override (empty string if omitted so callers create a fresh `TemporaryDirectory`).
  - Records `trust_root`, `repo_id`, `use_run_dir`, and `python_exe` (from `--venv` -> `<venv>/bin/python` or `<venv>/bin/python3`, else `sys.executable`).
- `_safe_snapshot(root_dir: str) -> tuple[ir_core.RepoSnapshot | None, Finding | None]`:
  - Calls `repo_io.read_repo_snapshot(root_dir, None)` inside `try ... except (ValueError, OSError) as exc:`.
  - On exception (e.g., undecodable `.py` file raising `UnicodeDecodeError`/`ValueError`, out-of-tree symlink, or unreadable path), returns `(None, _blocking_finding("SNAPSHOT_READ_FAILED", root_dir, str(exc), "Fix unreadable or invalid source files in repository"))` instead of propagating an unhandled traceback.
  - Used by both `_execute_local_scan` and `_evaluate_kp4_target` / `_check_kp4_surface`.

### 4.3 Containment, Disjointness, `__pycache__` Stripping & Overlay Completeness Guards
- `_is_inside(parent: str, child: str) -> bool`: compares `os.path.commonpath([os.path.realpath(parent), os.path.realpath(child)]) == os.path.realpath(parent)`.
- `_are_disjoint(path_a: str, path_b: str) -> bool`: returns `not _is_inside(path_a, path_b) and not _is_inside(path_b, path_a)`.
- **Never mutate `legacy_root`**: Any write path (`metadata_dir`, `diff_path`, `manifest_path`, `target_repo`) MUST satisfy `not _is_inside(legacy_root, path)`. Fail closed with a `BLOCKING` `Finding` if violated.
- `_strip_pycache_safe(overlay_dir: str, legacy_root: str) -> tuple[int, Finding | None]`:
  - FIRST checks `_are_disjoint(overlay_dir, legacy_root)`. If `False`, returns `(0, _blocking_finding("OVERLAY_DISJOINT_VIOLATION", ...))` WITHOUT deleting anything.
  - If `overlay_dir` does not exist, returns `(0, None)`.
  - Walks `overlay_dir` (`followlinks=False`), removes every `__pycache__` directory via `shutil.rmtree` and any `.pyc` file via `os.unlink`, and returns `(removed_count, None)`.
- `_check_overlay_completeness(units: tuple[UnitContract, ...], overlay_dir: str) -> tuple[Finding, ...]` (**H6**):
  - For every `unit` in `units` with `unit.cut_scope in _ACTIVE_SCOPES` (`"adapt"`, `"reconstruct"`):
    - Verify `os.path.isfile(os.path.join(overlay_dir, unit.file))`.
    - If missing, append `_blocking_finding("MISSING_OVERLAY_UNIT", unit.file, f"Active cut unit '{unit.unit_id}' missing from overlay: {unit.file}", "Build and place all adapt/reconstruct unit files in overlay_dir")`.
  - Used by BOTH `gate kp4` and `export-patch` so empty or partial overlays fail closed instead of silently falling back to legacy files.

### 4.4 Isolated Copy, `src/`-Layout + Venv `PATH` Env, and Opaque Subprocess Execution (**H5**, **H7**)
- `_SUBPROCESS_TIMEOUT_SEC = 60`
- `_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"`
- `_is_dangling_symlink(dirpath: str, name: str) -> bool`: returns `os.path.islink(full) and not os.path.exists(full)`.
- `_copy_ignore(dirpath: str, names: list[str]) -> set[str]`: ignores entries in `_SKIP_COPY_DIRS` (`.git`, `.venv`, `venv`, `__pycache__`, `.pytest_cache`) AND any dangling symlink detected by `_is_dangling_symlink`.
- `_copy_tree_isolated(src_root: str, dst_root: str) -> None` (**H7**): calls `shutil.copytree(src_root, dst_root, symlinks=False, ignore=_copy_ignore, ignore_dangling_symlinks=True, dirs_exist_ok=True)` so dangling symlinks in real-world repos never crash isolated test runs.
- `_build_path_value(python_exe: str) -> str` (**H5**):
  - Starts from `_DEFAULT_PATH.split(os.pathsep)`.
  - When `python_exe` is non-empty, extracts `abs_bin = os.path.dirname(os.path.abspath(python_exe))` and `real_bin = os.path.dirname(os.path.realpath(python_exe))` and prepends non-empty unique directories ahead of `_DEFAULT_PATH` (so both symlinked venv interpreters `<venv>/bin/python -> /usr/bin/python3` and real binaries get `<venv>/bin` and `dirname(realpath(python_exe))` on `PATH`).
- `_build_py_env(pythonpath: str, python_exe: str = "") -> dict[str, str]` (**H5**):
  - `root = os.path.realpath(pythonpath)`
  - `src_dir = os.path.join(root, "src")`
  - If `os.path.isdir(src_dir)`: `py_path = f"{src_dir}{os.pathsep}{root}"`, else `py_path = root`.
  - Returns `{"PYTHONPATH": py_path, "PYTHONDONTWRITEBYTECODE": "1", "PATH": _build_path_value(python_exe)}` without referencing `os.environ`.
- `_normalize_test_rc(rc: int, stdout: str, stderr: str) -> int`:
  - If `rc == 5`: returns `5`.
  - If `rc == 0` and (`"Ran 0 tests" in stderr` or `"Ran 0 tests" in stdout`): returns `5`.
  - Otherwise returns `rc` unchanged! (Crucial: converts `"Ran 0 tests"` to `5` **ONLY when `rc in (0, 5)`**; a real error such as `setUpClass` / `setUpModule` raising an exception prints `Ran 0 tests` with `rc == 1` and MUST return `1`, never `5`.)
- Every subprocess invocation (`_run_blind_test_file`, `_run_scan_test_paths`, `_dispatch_scan_exec`) passes `python_exe` to `_build_py_env(work_dir, python_exe)`.
- `_run_blind_test_file(python_exe: str, work_dir: str, test_file: str) -> tuple[int, int, int]`:
  - Uses `_build_py_env(work_dir, python_exe)`.
  - Runs `[python_exe, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--import-mode=importlib", test_file]` (`timeout=60`).
  - If `"No module named pytest" in err`, falls back to `[python_exe, "-B", "-m", "unittest", "discover", "-s", os.path.dirname(os.path.realpath(test_file)), "-p", os.path.basename(test_file)]`.
  - **CRITICAL OPACITY RULE**: Discards raw stdout/stderr tracebacks and NEVER echoes `test_blind.py` source, assertion text, or pytest failure details into any `Finding`, `summary`, or receipt `details`.

### 4.5 Non-Test Python Filter & Top-Level Signature Extraction (**H6**)
- `_is_test_py_path(rel_path: str) -> bool`:
  - Normalizes `\` to `/`, splits into `parts`.
  - Returns `True` if `"tests"` or `"test"` is in `parts[:-1]`, OR if `parts[-1].startswith("test_")` or `parts[-1].endswith("_test.py")`.
- `_filter_non_test_py_files(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]`:
  - Returns `tuple((rel, text) for rel, text in files if rel.endswith(".py") and not _is_test_py_path(rel))`.
- `_format_top_fn_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str`:
  - Formats `f"{prefix}def {node.name}({ast.unparse(node.args)}){ret}:"` (where `prefix` is `"async "` for `AsyncFunctionDef`, `ret` is `f" -> {ast.unparse(node.returns)}"` when `node.returns is not None`).
- `_extract_top_level_sigs(source: str) -> tuple[str, ...]`:
  - Parses `source` with `ast.parse` (returning `()` on `SyntaxError`) and inspects ONLY top-level `node` in `tree.body` that is `ast.FunctionDef` or `ast.AsyncFunctionDef` (skipping class methods such as `__init__` so multiple classes defining `__init__` never trigger false `HANDOFF_DUPLICATE_SIG_IR`).
  - **Deduplicates by function name (`node.name`), keeping the last (implementation) `def` per function name** (e.g. `sigs_by_name[node.name] = _format_top_fn_sig(node)` and returning `tuple(sigs_by_name.values())`), so `@typing.overload` stubs and `@functools.singledispatch` registrations never trigger false `HANDOFF_DUPLICATE_SIG_IR` findings in `gate kp4`.

## 5. Public Function Designs

### 5.1 `run_local_scan(legacy_root, lang, opts)` (C3 + H5 + H7 + KP0 SHA-256)
1. Validate `os.path.isdir(legacy_root)`; if missing, fail closed with `LEGACY_ROOT_NOT_FOUND`.
2. Resolve `lang_id = lang or "python"`, load `adapter = adapter_registry.get_language_adapter(lang_id)`, and read `snapshot, snap_err = _safe_snapshot(legacy_root)`. If `snap_err is not None`, fail closed via `_fail_receipt("scan", "local_gates.scan", snap_err, as_json)` (`SNAPSHOT_READ_FAILED`).
3. Filter `.py` files into `code_files` and locate `pyproject.toml` text.
4. Run deterministic Map-to-Env observations (`observe_legacy`, `extract_public_surface`, `extract_static_env`).
5. Serialize deterministic `surface_baseline.json` (`sort_keys=True`) containing:
   - `lang`: `lang_id`
   - `py_file_count`: `len(code_files)`
   - `symbols`: `list(inv.exports)`
   - `env_signal_count`: `len(env_signals)`
   - `file_hashes`: `dict(sorted(snapshot.file_hashes))` (per-file SHA-256 hashes from KP0 snapshot)
   - `baseline_fp`: SHA-256 of canonical JSON of the above fields
   - Write to `os.path.join(metadata_dir, "surface_baseline.json")` via `repo_io.write_atomic_text` (verifying `not _is_inside(legacy_root, metadata_dir)`). NEVER call `trust_store_io.write_surface_baseline`.
6. Optional test execution when `--test-cmd` or `--test-paths` is provided:
   - Copy `legacy_root` into a fresh `tempfile.TemporaryDirectory()` via dangling-symlink-safe `_copy_tree_isolated`.
   - Use `_build_py_env(tmp_dir, python_exe)` (supporting `src/` layout and venv `bin/` on `PATH`).
   - `--test-paths`: filter out `--exclude-tests` CSV entries into `selected`; run pytest on `*selected`.
   - **`unittest` fallback (H7)**: When `"No module named pytest" in err`, call `_run_scan_unittest_paths(python_exe, work_dir, selected, env)` which executes ONLY each `path` in `selected` WITHOUT passing `-t <work_dir>` (omitting `-t` avoids CPython's `ImportError: Start directory is not importable` when `tests/` has no `__init__.py`, while `PYTHONPATH` already includes `<work_dir>/src` and `<work_dir>`):
     - Compute `full_path = os.path.join(work_dir, path)`.
     - Directory path (`os.path.isdir(full_path)`): `[python_exe, "-B", "-m", "unittest", "discover", "-s", full_path]`.
     - File path: `[python_exe, "-B", "-m", "unittest", "discover", "-s", os.path.dirname(os.path.realpath(full_path)), "-p", os.path.basename(full_path)]`.
     - **Multi-path rc aggregation**: normalize each path's rc via `_normalize_test_rc(rc, out, err)` (which converts `"Ran 0 tests"` to `5` **ONLY when `rc in (0, 5)`**; any other non-zero `rc`, such as `rc == 1` from a failing `setUpClass`/`setUpModule` that prints `Ran 0 tests`, is returned unchanged). Any non-0 and non-5 failure (including `124` timeout) returns immediately (fail-fast). Track `any_ran = True` whenever a path returns `0`; ignore `5` (0 tests in that individual path) while other paths remain. After all paths finish, return `0` if `any_ran` is `True`, else return `5` (all selected paths ran 0 tests).
   - `--test-cmd`: rewrite `pytest`/`python`/`python3` head token and run in `tmp_dir` with `_build_py_env(tmp_dir, python_exe)`.
7. Seal `FactEnvelope` and format receipt with `lang`, `py_file_count`, `env_signal_count`, `pty_skipped`.

### 5.2 `run_local_gate(stage, legacy_root, opts)` (C1 + H5 + H6)
Dispatch via `_GATE_HANDLERS = {"kp1": _gate_kp1, "kp3": _gate_kp3, "kp4": _gate_kp4}`.

- **`stage == "kp1"` (`_gate_kp1`)**: unchanged — parses `structure_map.md`, runs `map_core.validate_unit_dag(tier_policy, units)`, reports `stage`, `unit_count`, `active_units`.
- **`stage == "kp3"` (`_gate_kp3`)**:
  - Same flow as 0.4.2, now benefiting from `_build_py_env(merged_dir, python_exe)` (`src/` layout + venv `bin/` on `PATH`) and dangling-symlink-safe `_copy_tree_isolated`.
- **`stage == "kp4"` (`_gate_kp4`)** (**H6**):
  1. Call `_strip_pycache_safe(overlay_dir, legacy_root)` (fail closed on `OVERLAY_DISJOINT_VIOLATION`).
  2. Read and parse `structure_map.md` -> `(policy, tier_policy, cut_plan, surfaces, units)`.
  3. **Overlay completeness check**: Call `_check_overlay_completeness(units, paths["overlay_dir"])`. If any active cut unit (`adapt`/`reconstruct`) is missing from `overlay_dir`, fail closed with those `MISSING_OVERLAY_UNIT` findings.
  4. Resolve disjoint `target_root` (explicit `--target-repo` or fresh `TemporaryDirectory`) and apply overlay via `repo_io.apply_overlay_as_patch`.
  5. Verify `patch_res.preserve_verified` (`PRESERVE_HASH_MISMATCH` if `False`).
  6. **DAG check**: Run `map_core.validate_unit_dag(tier_policy, units)` and append findings.
  7. **Safe snapshots**: Read `leg_snap, leg_err = _safe_snapshot(legacy_root)` and `tgt_snap, tgt_err = _safe_snapshot(target_root)`. If either fails (`SNAPSHOT_READ_FAILED`), append the `BLOCKING` finding and seal/return the KP4 failure receipt without propagating an unhandled exception.
  8. **Registered files/signatures & top-level cross-unit handoffs**:
     - Extract `link_graph = adapter.extract_links(_filter_py_files(tgt_snap.files))`.
     - Run `map_to_env_core.verify_registered_files_and_signatures(units, link_graph)`.
     - Build deduplicated top-level `SignatureIR`s across `units` via `_extract_top_level_sigs(src)` + `adapter.extract_signature_ir(unit.unit_id, top_sigs)` and run `map_core.check_cross_unit_handoffs(units, tuple(all_irs))`.
  9. **Non-test `PublicSurfaceDiff`**:
     - Extract `PublicSurfaceInventory` on `_filter_non_test_py_files(leg_snap.files)` and `_filter_non_test_py_files(tgt_snap.files)` so test files (`tests/`, `test/`, `test_*.py`, `*_test.py`) never trigger false surface removal/change errors, while non-test public export removals remain blocked.
     - Run `compute_public_surface_diff` + `verify_public_surface_diff(diff, cut_plan, surfaces)`.
  10. **Active cut unit static + blind checks**:
      - For every active cut unit (`adapt`/`reconstruct`), run `_check_unit_static` and `_run_blind_check_in_dir(paths["python_exe"], target_root, unit.unit_id, paths["units_dir"])` (failing closed with `MISSING_BLIND_SUITE` if absent).
  11. Seal `FactEnvelope` and format receipt with mandatory details: `stage="kp4"`, `preserve_verified`, `deterministic_gates_only="true"`, `cold_audit_required="true"`, `blind_passed`, `blind_failed`.

### 5.3 `run_export_patch(legacy_root, opts)` (C4 + H6)
1. Call `_strip_pycache_safe(overlay_dir, legacy_root)` (fail closed on disjointness violation).
2. Read and parse `structure_map.md` -> `(policy, tier_policy, cut_plan, surfaces, units)`.
3. Resolve `diff_path` and `manifest_path` and verify BOTH are outside `overlay_dir` and `legacy_root` (`INVALID_EXPORT_PATH`).
4. **Overlay completeness check (H6)**: Call `_check_overlay_completeness(units, paths["overlay_dir"])`. If non-empty (empty or incomplete overlay), fail closed immediately without writing `kp4.diff` or `.build_manifest.json`.
5. **Resolve `baseline_fp` (H6)**: Call `_resolve_export_baseline_fp(paths)`:
   - Read `os.path.join(paths["metadata_dir"], "surface_baseline.json")` if present; if JSON contains non-empty string `baseline_fp`, use it.
   - Otherwise fall back to `ir_core.compute_fingerprint(_read_text_file(paths["map_path"]).encode("utf-8"))`.
6. Apply overlay via `repo_io.apply_overlay_as_patch`, fail closed on `not patch_res.preserve_verified` (`PRESERVE_HASH_MISMATCH`), write `diff_path` and `manifest_path` atomically, and return sealed receipt.

### 5.4 `run_local_report(legacy_root, opts)` (C4)
Unchanged — read-only summary of map, baseline, manifest, and diff in JSON or phone-ready Markdown without mutating `legacy_root`.

## 6. Error & Fail-Closed Strategy

- All I/O, snapshot (`SNAPSHOT_READ_FAILED`), parse, path-containment, disjointness, overlay-completeness, preserve-hash, DAG/handoff/signature, missing-blind-suite, and subprocess timeout/exit failures convert cleanly into `BLOCKING` `Finding` instances sealed via `ir_core.seal_envelope`.
- `legacy_root` is strictly read-only across all 4 functions.
- `FactEnvelope.unchecked_scope` is populated only by real unobserved items (never by explicit `--exclude-tests`).
