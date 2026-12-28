# Design Spec: `py_zone_probe`

## `unit_preamble`
```python
from __future__ import annotations

import hmac
import json
import secrets

from reharn.core.ir_core import (
    ExecutionChain,
    ProbeTrace,
    SpotTable,
    TargetPolicy,
)
```

## Public Signatures
```python
def discover_legacy_tests(repo_files: tuple[str, ...]) -> tuple[str, ...]: ...
def build_zone_pytest_invocation(repo_root: str, test_paths: tuple[str, ...], spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]: ...
def parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace: ...
def build_publish_gate_steps(target_root: str, surface_tests_dir: str, wheelhouse_dir: str | None, target_venv: str | None, target_policy: TargetPolicy) -> tuple[tuple[str, ...], ...]: ...
```

## Policy & Coding Constraints
- Pure stdlib only (`hmac`, `json`, `secrets`). Zero filesystem or subprocess I/O inside `py_zone_probe.py` itself.
- `allowed_env = []`, `allowed_meta_imports = []`, strict load purity (only immutable module constants and string literals at import time).
- Zero `ast.IfExp` anywhere in `py_zone_probe.py`.
- Every function in `py_zone_probe.py` MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- All 4 public signatures MUST match `structure_map.md` `[unit.py_zone_probe]` verbatim (`100% KEEP_COMPAT`).
- Callers generating a `probe_nonce` MUST use CSPRNG `secrets.token_hex(16)`. If `build_zone_pytest_invocation` receives an empty or whitespace-only `probe_nonce`, generate one via `secrets.token_hex(16)`.

## Module Constants & Helper Decomposition

To keep every function under `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, decompose into small single-purpose helpers and module-level constant strings:

- `_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", ".venv", "venv", "__pycache__", "build", "dist", ".reharn", ".tox", ".nox", ".pytest_cache", "node_modules"})`
- `_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "__init__.py"})`
- `_VALID_FAULT_ORIGINS: frozenset[str] = frozenset({"none", "unit_under_test", "blind_test_bug", "environment_error"})`
- `_ZONE_RUNNER_SCRIPT: str` — inline Python runner script executed in-process by `build_zone_pytest_invocation`.
- `_SURFACE_TEST_STEP_SCRIPT: str` — inline Python script for KP4 publish gate Step 1 (`pytest` if importable else fail-closed `unittest discover`).
- `_WHEEL_SMOKE_STEP_SCRIPT: str` — inline Python script for KP4 publish gate Step 3 (isolated `.whl` unpack + top-level module import check).

Recommended internal helpers (each `max_cc <= 5`, `max_nesting <= 2`, `max_lines <= 15`, zero `ast.IfExp`):
- `_has_excluded_dir(parts: list[str]) -> bool`
- `_is_test_filename(name: str) -> bool`
- `_select_python_bin(target_venv: str | None) -> str`
- `_resolve_nonce(probe_nonce: str) -> str`
- `_env_error_trace(expected_nonce: str, exit_code: int, category: str) -> ProbeTrace`
- `_decode_fd_json(fd_bytes: bytes) -> dict[str, object] | None`
- `_parse_non_neg_int(value: object) -> int`
- `_parse_exit_code(value: object, fallback: int) -> int`
- `_parse_str_tuple(value: object) -> tuple[str, ...]`
- `_parse_chain_entry(item: object) -> ExecutionChain | None`
- `_parse_chains(value: object) -> tuple[ExecutionChain, ...]`
- `_parse_fault_origin(value: object) -> str`
- `_build_verified_trace(actual_nonce: str, data: dict[str, object], exit_code: int) -> ProbeTrace`
- `_has_valid_nonce(expected_nonce: str) -> bool`
- `_verify_nonce(actual_nonce: object, expected_nonce: str) -> str | None`
- `_resolve_wheel_out(target_root: str, wheelhouse_dir: str | None) -> str`
- `_build_wheel_step(python_bin: str, target_root: str, wheelhouse_dir: str | None) -> tuple[str, ...]`

## Public Function Specifications

### 1. `discover_legacy_tests(repo_files: tuple[str, ...]) -> tuple[str, ...]`
- Match ONLY real Python test files without misclassifying non-test helper `.py` files inside `tests/`:
  - Normalize path separators (`path.replace("\\", "/")`) and split into segments `parts`.
  - Exclude any path where any directory segment (`parts[:-1]`) is in `_EXCLUDED_DIRS`:
    `".git"`, `".venv"`, `"venv"`, `"__pycache__"`, `"build"`, `"dist"`, `".reharn"`, `".tox"`, `".nox"`, `".pytest_cache"`, `"node_modules"`.
  - Inspect `name = parts[-1]`:
    - Must end with `".py"`.
    - Must NOT be in `_EXCLUDED_NAMES` (`"conftest.py"`, `"__init__.py"`).
    - Must match Python test naming: `name.startswith("test_")` OR `name.endswith("_test.py")`.
    - Do NOT match arbitrary `.py` files merely because they live under `tests/` (e.g. `tests/helpers.py`, `tests/fixtures.py`, `tests/utils/fake_client.py`, `tests/test.py` MUST be excluded).
- Preserve original path strings, deduplicate, sort lexicographically, and return as `tuple[str, ...]`.

### 2. `build_zone_pytest_invocation(repo_root: str, test_paths: tuple[str, ...], spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]`
- **Python binary selection (`_select_python_bin`)**:
  - If `target_venv` is not `None` and `target_venv.strip()` is non-empty: `f"{target_venv.strip().rstrip('/')}/bin/python"`.
  - Otherwise: `"python3"`.
- **Nonce resolution (`_resolve_nonce`)**:
  - If `not probe_nonce.strip()`: generate CSPRNG nonce via `secrets.token_hex(16)`.
  - Otherwise: use `probe_nonce` verbatim.
- **Command `argv`**:
  - `(python_bin, "-I", "-B", "-c", _ZONE_RUNNER_SCRIPT)` (`-I` isolates from user site-packages and host `PYTHONPATH` while preserving `target_venv` site-packages; `-B` prevents writing `.pyc` files).
- **`stdin_bytes`**:
  - UTF-8 encoded JSON object (`sort_keys=True`) with keys:
    - `"repo_root"`: `repo_root`
    - `"test_paths"`: `list(test_paths)`
    - `"spots"`: `[[sid, fpath, line, sym] for sid, fpath, line, sym in spot_table.spots]`
    - `"cut_modules"`: `list(cut_modules)`
    - `"probe_nonce"`: resolved nonce string.
  - Note: Callers such as `local_gates` may enrich this JSON object with the optional `"test_runner"` key (`"auto" | "pytest" | "unittest"`). When omitted (e.g. `room_runner`), `_ZONE_RUNNER_SCRIPT` defaults to `"auto"`.
- **Inline `_ZONE_RUNNER_SCRIPT` behavior**:
  1. **Parse stdin JSON & validate `"test_runner"` (H3)**:
     - Parse stdin JSON into `cfg` (`repo_root`, `test_paths`, `spots`, `cut_modules`, `probe_nonce`, and optional `test_runner`).
     - Read `test_runner = cfg.get("test_runner", "auto")`.
     - Valid values are strictly `"auto"`, `"pytest"`, and `"unittest"` (must be a `str` in `{"auto", "pytest", "unittest"}`).
     - **Fail-closed on invalid `test_runner`**: For any other value (including non-`str`, `None`, `""`, or unknown runner name), write an error message to `sys.stderr`, set `exit_code = 2`, `fault_origin = "environment_error"`, `failure_categories = ["invalid_test_runner"]`, emit the FD-3 JSON payload in `finally`, and exit `2` without running any tests.
  2. **`src/` layout `sys.path` setup**:
     - Resolve `abs_root = os.path.abspath(repo_root)`.
     - Insert `abs_root` at `sys.path[0]` if not present.
     - Compute `src_dir = os.path.join(abs_root, "src")`; if `os.path.isdir(src_dir)`, move/insert `src_dir` at `sys.path[0]` (so `<repo_root>/src` has highest priority, followed by `<repo_root>`).
  3. **Duplicate test basename detection & conditional `--import-mode=importlib` + sibling helper `sys.path` preservation (B4 / H8 / KP1c)**:
     - Resolve `test_paths` relative to `abs_root` (keep absolute paths as-is) into `resolved_paths`.
     - Check whether duplicate test basenames exist among `resolved_paths` (`_has_duplicate_basenames(resolved_paths)` compares `os.path.basename(p.replace("\\", "/").rstrip("/"))` across entries and returns `True` iff any basename occurs more than once).
     - **ONLY when duplicate test basenames exist (`use_importlib = True`)**:
       - Collect the unique parent directories of `resolved_paths` (for each path `p`: `os.path.abspath(p)` if `os.path.isdir(p)` else `os.path.abspath(os.path.dirname(p) or abs_root)`), preserving order.
       - Append each unique parent directory to `sys.path` if not already present (appending preserves `src_dir` and `abs_root` priority while ensuring sibling helper imports such as `import helpers` never regress under `--import-mode=importlib`).
       - Pass `"--import-mode=importlib"` in `pytest.main(...)` args.
     - **When all test basenames are unique (`use_importlib = False`)**:
       - Do NOT pass `"--import-mode=importlib"` to `pytest.main(...)`.
  4. **Ordered `ExecutionChain` tracer (`sys.settrace` + `threading.settrace`, B4 / H8)**:
     - Import `threading` inside `_ZONE_RUNNER_SCRIPT`.
     - Index `spots` by `(normalized_rel_path, symbol_name)` (also matching stripping a leading `"src/"` prefix if `spot` path omits `"src/"`).
     - Guard shared trace state (`hit_seen`, `hit_spots`, `chain_map`, `chain_order`) with a `threading.Lock()` so concurrent worker threads never drop hits or duplicate spot IDs.
     - Install BOTH `sys.settrace(tracer)` AND `threading.settrace(tracer)` before executing tests so worker-thread calls are traced and never falsely marked `DARK`.
     - Always uninstall BOTH `sys.settrace(None)` AND `threading.settrace(None)` in a `finally:` block.
  5. **`MOCK_CUT` guard (`unittest.mock.patch` & `patch.object`)**:
     - Wrap `unittest.mock.patch` and `unittest.mock.patch.object` (preserving `.dict`, `.multiple`, `.stopall`, `.TEST_PREFIX` attributes on `unittest.mock.patch`).
     - Set `internal_mock = True` **strictly** when the patched target string or object module equals a module in `cut_modules` or starts with `<cut_mod>.`.
     - Patching stdlib or external modules NOT in `cut_modules` MUST NOT set `internal_mock = True`.
  6. **Explicit non-guessing test runner dispatch (`"auto"` | `"pytest"` | `"unittest"`, H3)**:
     - If `resolved_paths` is empty, skip execution and report `cases_passed=0, cases_failed=0, exit_code=0, fault_origin="none"`.
     - Otherwise dispatch strictly according to `test_runner`:
       - **`test_runner == "unittest"`**:
         - NEVER attempt `import pytest` (even if `pytest` is installed or shadowed in `repo_root`).
         - Run pure stdlib `_run_with_unittest(resolved_paths, abs_root, current_ep)` directly.
       - **`test_runner == "pytest"`**:
         - Attempt `import pytest`.
         - If `ImportError` is raised: **fail closed** (do NOT fall back to `unittest`). Write an error to `sys.stderr`, return `rc = 2`, `passed = 0`, `failed = 0`, `cats = ["pytest_unavailable"]`, `origin = "environment_error"`.
         - If importable: run `_run_with_pytest(...)`.
       - **`test_runner == "auto"`**:
         - Attempt `import pytest`.
         - If importable: run `_run_with_pytest(...)`.
         - If `ImportError`: run `_run_with_unittest(resolved_paths, abs_root, current_ep)`.
     - **`_run_with_pytest` behavior**:
       - Register a lightweight in-process pytest plugin implementing `pytest_runtest_logstart`, `pytest_runtest_logreport`, and `pytest_collectreport`.
       - Base args: `["-q", "--tb=short", "-p", "no:cacheprovider", "-o", "addopts="]`.
       - If `use_importlib` is `True`, append `"--import-mode=importlib"` before `resolved_paths`.
       - Invoke `pytest.main(args + resolved_paths, plugins=[plugin])`.
       - Aggregate `cases_passed = plugin.passed`, `cases_failed = plugin.failed + plugin.errors + plugin.collect_errors`.
       - Classify `fault_origin`: `"none"` when `rc == 0 and failed == 0`, `"environment_error"` on `rc in (3, 4)` or `rc == 5`, `"blind_test_bug"` on `collect_errors > 0`, `"unit_under_test"` on `plugin.failed > 0 or plugin.errors > 0`, else `"environment_error"`.
     - **`_run_with_unittest` behavior (H3 — duplicate basenames + fail-closed `setUpClass` / 0-tests)**:
       - Use a custom `unittest.TestResult` subclass updating `current_ep[0] = test.id()` on `startTest(test)`.
       - For each `idx, path` in `enumerate(resolved_paths)`:
         - If `not os.path.exists(path)`: increment `load_errors`, write error to `sys.stderr`, add `"collection_error"` to `cats`.
         - If `os.path.isdir(path)`: load via `loader.discover(start_dir=path)`.
         - If `path` is a file: load it isolated via `importlib.util.spec_from_file_location(unique_mod_name, path)` (where `unique_mod_name` includes `idx` so duplicate basenames such as `tests/a/test_blind.py` and `tests/b/test_blind.py` NEVER collide in `sys.modules`), ensuring the file's parent directory is on `sys.path` (appended after `src_dir` and `abs_root` if absent) before executing the module, registering `sys.modules[unique_mod_name] = mod`, calling `spec.loader.exec_module(mod)`, and adding `loader.loadTestsFromModule(mod)` to `suite`.
         - If any exception occurs during loading/import: increment `load_errors`, write the exception/traceback to `sys.stderr`, and add `"collection_error"` to `cats`.
       - Run `suite` with `unittest.TextTestRunner(stream=io.StringIO(), verbosity=0, resultclass=_ReharnResult)`.
       - Write any `result.failures` and `result.errors` (including `setUpClass` `_ErrorHolder` entries) to `sys.stderr`.
       - Compute `failed = len(result.failures) + len(result.errors) + len(result.unexpectedSuccesses) + load_errors` and `passed = max(0, result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped) - len(result.unexpectedSuccesses))`.
       - **Fail-closed exit & classification (NEVER masking Python 3.12 `setUpClass` exit-code-5)**:
         - If `failed == 0 and result.testsRun == 0`: `rc = 1`, `origin = "environment_error"`, add `"no_tests_collected"` to `cats`.
         - Else if `failed == 0 and result.wasSuccessful()`: `rc = 0`, `origin = "none"`.
         - Else if `load_errors > 0 or has_failed_test`: `rc = 1`, `origin = "blind_test_bug"`.
         - Else (any failure, `setUpClass` error, runtime error, or `not result.wasSuccessful()`): `rc = 1`, `origin = "unit_under_test"`.
  7. **Guaranteed FD-3 nonce-verified JSON emission**:
     - Always emit a single UTF-8 JSON object to file descriptor `3` (`os.write(3, ...)` in a loop until all bytes are written) inside a `finally:` block, even on unexpected exceptions (`fault_origin="environment_error"`, `exit_code=1`).
     - JSON keys (strictly opaque — NEVER raw test source or assertion text):
       `nonce`, `exit_code`, `cases_passed`, `cases_failed`, `failure_categories`, `fault_origin`, `chains` (list of `{"chain_id", "entrypoint", "ordered_spots"}`), `hit_spots` (list of spot IDs), `internal_mock` (bool).
     - Exit with `sys.exit(exit_code)`.
- Return `(argv, stdin_bytes)`.

### 3. `parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace`
- **Fail-closed validation** — any of the following returns `_env_error_trace(expected_nonce, exit_code, category)` with `fault_origin="environment_error"`, `cases_passed=0`, `cases_failed=0`, `chains=()`, `hit_spots=()`, `internal_mock=False` (NEVER falling back to `exit_code == 0`):
  1. `not fd_bytes` (`"missing_fd_trace"`).
  2. `not expected_nonce or not expected_nonce.strip()` (`"missing_nonce"`).
  3. Invalid UTF-8, invalid JSON, or decoded root is not a `dict` (`"malformed_fd_trace"`).
  4. `nonce` key missing, not a `str`, or constant-time digest mismatch (`"nonce_mismatch"`): encode both `actual_nonce` and `expected_nonce` via `.encode("utf-8", "surrogatepass")` before calling `hmac.compare_digest(...)` (so non-ASCII strings NEVER raise `TypeError`).
- **Verified payload parsing**:
  - `cases_passed`: non-negative `int` (reject `bool`; invalid values become `0`).
  - `cases_failed`: non-negative `int` (reject `bool`; invalid values become `0`).
  - `failure_categories`: `tuple[str, ...]` from list of `str`.
  - `fault_origin`: if string in `_VALID_FAULT_ORIGINS` use it, else `"environment_error"`.
  - `chains`: `tuple[ExecutionChain, ...]` where each valid dict entry has `chain_id: str`, `entrypoint: str`, `ordered_spots: tuple[str, ...]`.
  - `hit_spots`: `tuple[str, ...]`.
  - `internal_mock`: `True` iff `data.get("internal_mock") is True`, else `False`.
  - `exit_code`: `data["exit_code"]` if `isinstance(data.get("exit_code"), int) and not isinstance(data.get("exit_code"), bool)` else `exit_code`.
  - Return `ProbeTrace(...)`.

### 4. `build_publish_gate_steps(target_root: str, surface_tests_dir: str, wheelhouse_dir: str | None, target_venv: str | None, target_policy: TargetPolicy) -> tuple[tuple[str, ...], ...]`
- Select `python_bin = _select_python_bin(target_venv)`.
- Resolve `wheel_out = wheelhouse_dir.strip()` if `wheelhouse_dir` is non-empty, else `".reharn_wheels"`.
- Return an ordered 3-step `tuple[tuple[str, ...], ...]`:
  1. **Step 1 — Surface tests replay (`pytest` if available, else fail-closed `unittest discover`, H3)**:
     - Command: `(python_bin, "-c", _SURFACE_TEST_STEP_SCRIPT, target_root, surface_tests_dir)`.
     - Prepends `target_root` and (if present) `<target_root>/src` onto `sys.path`; runs `pytest.main(["-q", "-p", "no:cacheprovider", tests_dir])` if importable.
     - In the `unittest` fallback:
       - Fail closed (`sys.exit(1)`) if `tests_dir` does not exist or discovery raises an exception.
       - Run `suite = unittest.defaultTestLoader.discover(start_dir=tests_dir)` via `unittest.TextTestRunner(verbosity=1).run(suite)`.
       - Exit `0` **ONLY** when `result.wasSuccessful()` AND `result.testsRun > 0` AND `not result.errors` AND `not result.failures`.
       - Otherwise (including `0` tests discovered or `setUpClass` errors, whether standalone or alongside passing tests), print a diagnostic to `sys.stderr` if `testsRun == 0` and exit `1` (NEVER exit `0`).
  2. **Step 2 — Clean wheel build via `pip wheel --no-deps --no-build-isolation`**:
     - If `wheelhouse_dir` is provided (non-empty):
       `(python_bin, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--no-index", "--find-links", wheel_out, "--wheel-dir", wheel_out, target_root)`
     - Else:
       `(python_bin, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--wheel-dir", wheel_out, target_root)`
  3. **Step 3 — Real isolated wheel smoke check**:
     - Command: `(python_bin, "-I", "-c", _WHEEL_SMOKE_STEP_SCRIPT, wheel_out, target_policy.lang)`.
     - Verifies `wheel_out` exists and contains at least one `.whl` artifact, safely extracts the newest wheel into a `tempfile.TemporaryDirectory()` (rejecting path traversal), discovers top-level modules from `*.dist-info/top_level.txt` or top-level packages/modules, and imports each under `-I` isolation.
