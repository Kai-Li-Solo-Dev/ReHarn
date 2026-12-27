# Design Spec: `py_zone_probe`

## `unit_preamble`
```python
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

## Policy & Coding Constraints
- Pure stdlib only (`hmac`, `json`, `secrets`). Zero filesystem/subprocess I/O in this adapter.
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Callers generating a `probe_nonce` MUST use CSPRNG `secrets.token_hex(16)` (32 hex chars). If `build_zone_pytest_invocation` receives an empty `probe_nonce`, generate one via `secrets.token_hex(16)`.

## Function Specifications

### `discover_legacy_tests(repo_files)`
- Filter `repo_files` to Python test files:
  - Filename ends with `.py`.
  - Basename starts with `test_` or ends with `_test.py`, OR path includes a `/tests/` or `tests/` segment (excluding `conftest.py` and `__init__.py`).
  - Exclude paths inside `.git/`, `.venv/`, `venv/`, `__pycache__/`, `build/`, `dist/`, `.reharn/`.
- Return sorted deduplicated `tuple[str, ...]`.

### `build_zone_pytest_invocation(repo_root, test_paths, spot_table, cut_modules, probe_nonce, target_venv)`
- Python binary selection:
  - If `target_venv` is non-empty: `python_bin = f"{target_venv.rstrip('/')}/bin/python"`.
  - Else: `python_bin = "python3"`.
- Nonce handling:
  - If `probe_nonce` is empty or whitespace-only (`not probe_nonce.strip()`), generate a CSPRNG nonce via `secrets.token_hex(16)`.
  - Otherwise use `probe_nonce` verbatim. Always embed the resolved nonce in the stdin JSON payload so the runner writes it back over FD-3.
- Build `argv: tuple[str, ...]`:
  - `(python_bin, "-I", "-")` (reads harness runner script from stdin, or `(python_bin, "-c", _RUNNER_SOURCE)` with JSON config on `stdin_bytes`).
  - Using `(python_bin, "-c", runner_source)` with JSON payload on `stdin_bytes` is preferred because the harness script can read `repo_root`, `test_paths`, `spots`, `cut_modules`, and `probe_nonce` cleanly from `sys.stdin` without shell quoting issues.
- The embedded Zone runner script (sent in `argv` or `stdin_bytes`):
  - Prepends `repo_root` to `sys.path`.
  - Installs a call/return tracer collecting ordered `caller -> callee` `ExecutionChain`s (`chain_id`, `entrypoint`, `ordered_spots`) for spots defined in `spot_table`.
  - Wraps/checks `unittest.mock.patch` / `patch.object` strictly against `cut_modules` (exact match or `<mod>.` prefix) to set `internal_mock = True` **only** when a module in `cut_modules` is patched (`MOCK_CUT`). Patching stdlib or external modules NOT in `cut_modules` does NOT set `internal_mock`.
  - Runs `test_paths` via `unittest` (or `pytest` if installed) and captures opaque `cases_passed`, `cases_failed`, `failure_categories`, `fault_origin` (`"none"`, `"unit_under_test"`, `"blind_test_bug"`, `"environment_error"`).
  - Writes a single JSON object containing `nonce`, `exit_code`, `cases_passed`, `cases_failed`, `failure_categories`, `fault_origin`, `chains`, `hit_spots`, `internal_mock` to FD-3 (`os.write(3, payload_bytes)`). Never writes raw test source code.
- `stdin_bytes`: UTF-8 encoded JSON object with keys `repo_root`, `test_paths`, `spots`, `cut_modules`, `probe_nonce`.
- Return `(argv, stdin_bytes)`.

### `parse_verified_fd_trace(fd_bytes, expected_nonce, exit_code)`
- Fail-closed checks (ALL return a `ProbeTrace` with `fault_origin="environment_error"`, `exit_code=exit_code`, `cases_passed=0`, `cases_failed=0`, `chains=()`, `hit_spots=()`, `internal_mock=False`):
  1. `not fd_bytes` (missing or empty FD-3 bytes).
  2. `not expected_nonce` (empty expected nonce).
  3. Invalid UTF-8 or invalid JSON, or decoded root is not a `dict`.
  4. `nonce` field missing, not a `str`, or `not hmac.compare_digest(actual_nonce, expected_nonce)` (nonce mismatch).
- Note: NEVER fall back to `exit_code == 0` as a passing trace when FD-3 is missing, empty, malformed, or nonce-mismatched.
- When nonce matches:
  - Parse `cases_passed` (int >= 0), `cases_failed` (int >= 0).
  - Parse `failure_categories` as `tuple[str, ...]`.
  - Parse `fault_origin` restricted to `{"none", "unit_under_test", "blind_test_bug", "environment_error"}`; default to `"environment_error"` for unknown values.
  - Parse `chains` as `tuple[ExecutionChain, ...]`, each with `chain_id`, `entrypoint`, and `ordered_spots: tuple[str, ...]`.
  - Parse `hit_spots` as `tuple[str, ...]`.
  - Parse `internal_mock` as `bool`.
  - Return `ProbeTrace(...)`.

### `build_publish_gate_steps(target_root, surface_tests_dir, wheelhouse_dir, target_venv, target_policy)`
- Select `python_bin`: `f"{target_venv.rstrip('/')}/bin/python"` if `target_venv`, else `"python3"`.
- Build an ordered tuple of command tuples:
  1. Surface test replay: `(python_bin, "-m", "unittest", "discover", "-s", surface_tests_dir)`
  2. Clean-install wheel build step: `(python_bin, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", wheelhouse_dir or "/tmp/reharn_wheels", target_root)` (if `wheelhouse_dir` is provided, include `"--no-index"`, `"--find-links", wheelhouse_dir`).
  3. Smoke import check respecting `target_policy.lang`: `(python_bin, "-c", "import sys; print(sys.version_info[:2])")`.
- Return `tuple[tuple[str, ...], ...]`.
