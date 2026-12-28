# Design Spec: `py_zone_probe`

## `unit_preamble`
```python
from __future__ import annotations

import configparser
import hmac
import json
import secrets
import tomllib

from reharn.core.ir_core import (
    ExecutionChain,
    ProbeTrace,
    SpotTable,
    TestDiscoveryPlan,
)
```

## Public Signatures
```python
def discover_test_plan(repo_files: tuple[str, ...], config_texts: tuple[tuple[str, str], ...]=()) -> TestDiscoveryPlan: ...
def stage_blind_test_path(work_dir: str, unit_id: str, test_file: str) -> str: ...
def build_zone_probe_invocation(repo_root: str, test_plan: TestDiscoveryPlan, spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]: ...
def parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace: ...
```

## Retired `0.4.4` Symbols (`INTENTIONAL_BREAK`)
- `discover_legacy_tests` — retired; replaced by `discover_test_plan`.
- `build_zone_pytest_invocation` — retired; replaced by language-neutral `build_zone_probe_invocation`.
- `build_publish_gate_steps` — moved to `reharn/adapters/lang/python/py_toolchain.py` (`ToolchainSupply`).

## Policy & Coding Constraints
- Pure stdlib only (`configparser`, `hmac`, `json`, `secrets`, `tomllib`). Zero filesystem or subprocess I/O inside `py_zone_probe.py` itself.
- `allowed_env = []`, `allowed_meta_imports = []`, strict load purity (only immutable module constants and string literals at import time).
- Zero `ast.IfExp` anywhere in `py_zone_probe.py`.
- Every function in `py_zone_probe.py` MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- All 4 public signatures MUST match `structure_map.md` `[unit.py_zone_probe]` verbatim.
- Callers generating a `probe_nonce` MUST use CSPRNG `secrets.token_hex(16)`. If `build_zone_probe_invocation` receives an empty or whitespace-only `probe_nonce`, generate one via `secrets.token_hex(16)`.

## Module Constants & Helper Decomposition

To keep every function under `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, decompose into small single-purpose helpers and module-level constant strings:

- `_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", ".venv", "venv", "__pycache__", "build", "dist", ".reharn", ".tox", ".nox", ".pytest_cache", "node_modules"})`
- `_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "__init__.py"})`
- `_DOCTEST_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "setup.py"})`
- `_PYTEST_CONFIG_NAMES: frozenset[str] = frozenset({"pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"})`
- `_VALID_FAULT_ORIGINS: frozenset[str] = frozenset({"none", "unit_under_test", "blind_test_bug", "environment_error"})`
- `_ZONE_SUPERVISOR_SCRIPT: str` — inline Python Parent Supervisor script executed inside the sandbox by `build_zone_probe_invocation`. Owns `probe_nonce` and FD 3, calls Linux `PR_SET_DUMPABLE=0` (best-effort), strips `probe_nonce`, spawns the untrusted child with `close_fds=True` over a dedicated one-shot framed internal pipe, verifies framing and `returncode`/trace consistency, attaches `nonce`, and writes FD 3.

Recommended internal helpers (each `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, zero `ast.IfExp`):
- `_has_excluded_dir(parts: list[str]) -> bool`
- `_is_test_filename(name: str) -> bool`
- `_collect_test_paths(repo_files: tuple[str, ...]) -> tuple[str, ...]`
- `_collect_config_files(repo_files: tuple[str, ...], config_texts: tuple[tuple[str, str], ...]) -> tuple[str, ...]`
- `_tokens_have_doctest(raw_value: object) -> bool`
- `_pyproject_has_doctest(cfg_text: str) -> bool`
- `_ini_has_doctest(cfg_text: str, sections: tuple[str, ...]) -> bool`
- `_config_has_doctest(cfg_path: str, cfg_text: str) -> bool`
- `_has_doctest_modules(config_texts: tuple[tuple[str, str], ...]) -> bool`
- `_collect_doctest_paths(repo_files: tuple[str, ...], test_paths: tuple[str, ...]) -> tuple[str, ...]`
- `_validate_work_dir(work_dir: str) -> str`
- `_validate_unit_id(unit_id: str) -> str`
- `_extract_safe_test_basename(test_file: str) -> str`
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

## Public Function Specifications

### 1. `discover_test_plan(repo_files: tuple[str, ...], config_texts: tuple[tuple[str, str], ...]=()) -> TestDiscoveryPlan`
- **Standard test file discovery (`test_paths`)**:
  - Normalize path separators (`path.replace("\\", "/")`) and split into segments `parts`.
  - Exclude any path where any directory segment (`parts[:-1]`) is in `_EXCLUDED_DIRS`:
    `".git"`, `".venv"`, `"venv"`, `"__pycache__"`, `"build"`, `"dist"`, `".reharn"`, `".tox"`, `".nox"`, `".pytest_cache"`, `"node_modules"`.
  - Inspect `name = parts[-1]`:
    - Must end with `".py"`.
    - Must NOT be in `_EXCLUDED_NAMES` (`"conftest.py"`, `"__init__.py"`).
    - Must match Python test naming: `name.startswith("test_")` OR `name.endswith("_test.py")`.
    - Do NOT match arbitrary `.py` files merely because they live under `tests/` (e.g. `tests/helpers.py`, `tests/fixtures.py`, `tests/utils/fake_client.py`, `tests/test.py` MUST be excluded).
  - Preserve original path strings, deduplicate, sort lexicographically -> `test_paths`.
- **Config file discovery (`config_files`)**:
  - Collect any path from `repo_files` or the path keys of `config_texts` whose directory segments do not intersect `_EXCLUDED_DIRS` and whose basename is in `_PYTEST_CONFIG_NAMES` (`"pytest.ini"`, `"pyproject.toml"`, `"setup.cfg"`, `"tox.ini"`).
  - Deduplicate and sort lexicographically -> `config_files`.
- **Doctest configuration detection (`doctest_paths`, `extra_args`)**:
  - Inspect each `(cfg_path, cfg_text)` in `config_texts` (ignoring paths in `_EXCLUDED_DIRS` or basenames not in `_PYTEST_CONFIG_NAMES`):
    - **`pyproject.toml`**: parse via `tomllib.loads(cfg_text)` (catching `tomllib.TOMLDecodeError`); read `data["tool"]["pytest"]["ini_options"]["addopts"]` (supporting both `str` split on whitespace and `list[str]`); check for exact token `"--doctest-modules"`.
    - **`pytest.ini`**: parse via `configparser.ConfigParser(interpolation=None)` (catching `configparser.Error`); check section `pytest` option `addopts` for exact token `"--doctest-modules"`.
    - **`setup.cfg` / `tox.ini`**: parse via `configparser.ConfigParser(interpolation=None)` (catching `configparser.Error`); check sections `tool:pytest` and `pytest` option `addopts` for exact token `"--doctest-modules"`.
    - Commented-out lines (`# --doctest-modules`) and unrelated sections (e.g. `[flake8]`) MUST NOT trigger doctest detection.
  - When `--doctest-modules` is detected:
    - Set `extra_args = ("--doctest-modules",)`.
    - Populate `doctest_paths` with all `.py` files from `repo_files` that are NOT in `_EXCLUDED_DIRS`, NOT in `test_paths`, and whose basename is NOT in `_DOCTEST_EXCLUDED_NAMES` (`"conftest.py"`, `"setup.py"`), deduplicated and sorted lexicographically.
  - When `--doctest-modules` is NOT detected:
    - Set `extra_args = ()` and `doctest_paths = ()`.
- **`runner_hint`**:
  - Return `runner_hint = "auto"` so callers work across both `pytest`-equipped environments and stdlib-only environments while still honoring explicit `"pytest"` or `"unittest"` overrides on `TestDiscoveryPlan`.
- Return `TestDiscoveryPlan(test_paths=test_paths, doctest_paths=doctest_paths, runner_hint="auto", config_files=config_files, extra_args=extra_args)`.

### 2. `stage_blind_test_path(work_dir: str, unit_id: str, test_file: str) -> str`
- Pure, zero-I/O, traversal-safe path computation inside `work_dir`:
  1. **Validate `work_dir`**:
     - Reject empty/whitespace-only strings or strings containing NUL (`"\x00"`) with `ValueError`.
     - Normalize backslashes to `"/"` and strip trailing `"/"` (preserving `"/"` if root).
  2. **Validate `unit_id`**:
     - Reject empty/whitespace-only strings, `"."`, `".."`, any string containing `"/"`, `"\\"`, `".."`, or `"\x00"`, or any character outside `[A-Za-z0-9_.-]` with `ValueError`.
  3. **Validate `test_file`**:
     - Reject empty/whitespace-only strings or strings containing `"\x00"` with `ValueError`.
     - Normalize `"\\"` to `"/"`, split into segments, and reject if any segment equals `".."` with `ValueError`.
     - Extract `base = parts[-1]`. Reject if `base` is empty, `"."`, `".."`, or does not end with `".py"` with `ValueError`.
  4. **Build staged path**:
     - If normalized `work_dir == "/"`: return `f"/.reharn_blind/{unit_id}/{base}"`.
     - Else: return `f"{clean_work_dir}/.reharn_blind/{unit_id}/{base}"`.
  - Guarantees distinct staging locations per `unit_id` (preventing collisions between `units/<unit_a>/test_blind.py` and `units/<unit_b>/test_blind.py`), preserves `.py` test naming, and prevents directory traversal outside `work_dir`.

### 3. `build_zone_probe_invocation(repo_root: str, test_plan: TestDiscoveryPlan, spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]`
- **Python binary selection (`_select_python_bin`)**:
  - If `target_venv` is not `None` and `target_venv.strip()` is non-empty: `f"{target_venv.strip().rstrip('/')}/bin/python"`.
  - Otherwise: `"python3"`.
- **Nonce resolution (`_resolve_nonce`)**:
  - If `not probe_nonce.strip()`: generate CSPRNG nonce via `secrets.token_hex(16)`.
  - Otherwise: use `probe_nonce` verbatim.
- **Command `argv`**:
  - `(python_bin, "-I", "-B", "-c", _ZONE_SUPERVISOR_SCRIPT)` (`-I` isolates from user site-packages and host `PYTHONPATH` while preserving `target_venv` site-packages; `-B` prevents writing `.pyc` files).
- **`stdin_bytes`**:
  - UTF-8 encoded JSON object (`sort_keys=True`) with keys:
    - `"repo_root"`: `repo_root`
    - `"test_paths"`: `list(test_plan.test_paths)`
    - `"doctest_paths"`: `list(test_plan.doctest_paths)`
    - `"extra_args"`: `list(test_plan.extra_args)`
    - `"test_runner"`: `test_plan.runner_hint`
    - `"spots"`: `[[sid, fpath, line, sym] for sid, fpath, line, sym in spot_table.spots]`
    - `"cut_modules"`: `list(cut_modules)`
    - `"probe_nonce"`: resolved nonce string.
- **Two-Process Parent Supervisor (`_ZONE_SUPERVISOR_SCRIPT`) behavior**:
  1. **Linux `PR_SET_DUMPABLE=0` hardening (best-effort)**:
     - Call `ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)` inside a `try/except Exception` block so `/proc/<ppid>/mem`, `/proc/<ppid>/fd`, and `ptrace` attachment from the untrusted child are blocked on Linux without breaking non-Linux platforms.
  2. **Parse parent stdin JSON & validate `"test_runner"`**:
     - Parse stdin JSON into `cfg` and retain `nonce = cfg.get("probe_nonce", "")` exclusively inside the parent process.
     - Validate `test_runner = cfg.get("test_runner", "auto")` is strictly a `str` in `("auto", "pytest", "unittest")`.
     - On invalid `test_runner`: write an error message to `sys.stderr`, emit fail-closed FD-3 JSON (`nonce=nonce`, `exit_code=2`, `fault_origin="environment_error"`, `failure_categories=["invalid_test_runner"]`), and `sys.exit(2)` without spawning a child.
  3. **Strip `probe_nonce` & spawn untrusted child with `close_fds=True`**:
     - Create dedicated internal pipe `r_fd, w_fd = os.pipe()`. Ensure neither `r_fd` nor `w_fd` aliases FD `3`.
     - Build `child_cfg` WITHOUT `"probe_nonce"`: include only `repo_root`, `test_paths`, `doctest_paths`, `extra_args`, `test_runner`, `spots`, `cut_modules`, and `pipe_fd = w_fd`.
     - Spawn child with `subprocess.Popen([sys.executable, "-I", "-B", "-c", _CHILD_SCRIPT], stdin=subprocess.PIPE, close_fds=True, pass_fds=(w_fd,))`.
     - FD `3` is NOT passed to the child (`close_fds=True`, `pass_fds=(w_fd,)`).
     - Immediately close parent's copy of `w_fd`.
     - Feed `child_stdin` bytes to `proc.stdin` (using a helper thread to prevent pipe deadlock on large spot tables) and close `proc.stdin`.
  4. **One-shot framed internal pipe validation (deadlock-free oversized rejection)**:
     - Frame format: 4-byte big-endian unsigned length (`>I`) followed by exact UTF-8 JSON bytes.
     - Hard frame size cap: `_MAX_FRAME_BYTES = 4 * 1024 * 1024` (4 MiB).
     - Read `r_fd` in chunks (up to `_MAX_FRAME_BYTES + 5` bytes total: 4-byte header + 4 MiB max payload + 1 sentinel byte so trailing bytes at exact max are caught).
     - **Immediate deadlock-free oversized abort**: as soon as total bytes read exceed `_MAX_FRAME_BYTES + 4` (i.e. reaching `_MAX_FRAME_BYTES + 5`) OR the first 4 bytes declare `frame_len > _MAX_FRAME_BYTES`, **IMMEDIATELY** close `r_fd` (`os.close(r_fd)`), call `proc.kill()`, and ONLY THEN call `proc.wait()` to reap the child (preventing pipe-buffer deadlock when an untrusted child writes > 4 MiB + OS pipe buffer), then emit a fail-closed FD-3 trace with `failure_categories=["oversized_child_trace"]`, `fault_origin="environment_error"`, `cases_passed=0`, `cases_failed=0`, `exit_code=1`.
     - Otherwise (normal EOF within cap): close `r_fd`, call `child_rc = proc.wait()`, and fail closed (emit parent error trace on FD 3 with `fault_origin="environment_error"`, `cases_passed=0`, `cases_failed=0`, non-zero exit code) on any of:
       - Empty pipe (`len(buf) == 0`, e.g. `os._exit(0)` or abrupt crash) -> `"missing_child_trace"`.
       - Truncated header (`len(buf) < 4`) -> `"malformed_child_trace"`.
       - Zero-length frame (`frame_len == 0`) -> `"missing_child_trace"`.
       - Truncated payload (`len(buf) < 4 + frame_len`) -> `"truncated_child_trace"`.
       - Extra trailing bytes / multiple frames (`len(buf) > 4 + frame_len`) -> `"multiple_child_frames"`.
       - Invalid UTF-8, invalid JSON, or decoded JSON is not a `dict` -> `"malformed_child_trace"`.
  5. **Consistency verification between child `returncode` and trace**:
     - Validate field types: `exit_code` is non-bool `int`, `cases_passed` and `cases_failed` are non-bool non-negative `int`, `fault_origin` is in `_VALID_FAULT_ORIGINS`, `chains`/`hit_spots`/`failure_categories` are `list`, `internal_mock` is `bool`.
     - Reject as `"child_exit_code_mismatch"` if `child_rc != trace_exit_code`.
     - Reject as `"child_trace_inconsistent"` if `child_rc == 0` and (`cases_failed > 0` or `fault_origin != "none"`).
     - Reject as `"child_trace_inconsistent"` if `child_rc != 0` and `fault_origin == "none"`.
  6. **Attach `nonce` and write FD 3**:
     - Parent ALWAYS sets `"nonce": nonce` itself (never copying any `"nonce"` key from child).
     - Parent writes the verified (or fail-closed error) UTF-8 JSON object to FD `3` in a `finally:` block via `_write_fd3(payload)` and exits with `sys.exit(exit_code)`.
- **Untrusted Child Script (`_CHILD_SCRIPT`, embedded in `_ZONE_SUPERVISOR_SCRIPT`) behavior**:
  1. **`src/` layout `sys.path` setup**: insert `abs_root`, then prioritize `<abs_root>/src` at `sys.path[0]` if it exists.
  2. **Target resolution & `extra_args` / `doctest_paths`**:
     - Resolve `test_paths` and `doctest_paths` relative to `abs_root` (keeping absolute paths as-is).
     - Deduplicate combined pytest targets (`resolved_test_paths` followed by any `resolved_doctest_paths` not already present).
     - Check duplicate basenames across `resolved_test_paths`: ONLY when duplicates exist, append unique test parent directories to `sys.path` and add `"--import-mode=importlib"` to pytest args.
     - Preserve `extra_args` (e.g. `"--doctest-modules"`) in `pytest.main(...)` args: `["-q", "--tb=short", "-p", "no:cacheprovider", "-o", "addopts=", *extra_args, ...]`.
     - When falling back to stdlib `unittest` and `"--doctest-modules"` is in `extra_args` with `resolved_doctest_paths` non-empty, load doctest suites via `doctest.DocTestSuite(mod)` so doctests still execute in stdlib-only environments.
  3. **Multi-thread `ExecutionChain` tracer (`sys.settrace` + `threading.settrace`)**:
     - Index `spots` by `(normalized_rel_path, symbol_name)` (also stripping leading `"src/"`).
     - Guard shared trace state with `threading.Lock()`.
     - Install both `sys.settrace(tracer)` and `threading.settrace(tracer)` before running tests and uninstall both in `finally:`.
  4. **`MOCK_CUT` guard (`unittest.mock.patch` & `patch.object`)**:
     - Wrap `unittest.mock.patch` and `unittest.mock.patch.object` (preserving `.dict`, `.multiple`, `.stopall`, `.TEST_PREFIX`).
     - Set `internal_mock = True` strictly when the patched target or object module matches `cut_modules`.
  5. **Explicit non-guessing test runner dispatch (`"auto"` | `"pytest"` | `"unittest"`)**:
     - Preserves exact 0.4.4 semantics: `"unittest"` never imports `pytest`; `"pytest"` fails closed (`rc=2`, `"pytest_unavailable"`) if `pytest` is missing; `"auto"` prefers `pytest` and falls back to `unittest`.
     - Preserves Python 3.12 `setUpClass` fail-closed handling and 0-tests fail-closed (`"no_tests_collected"`).
  6. **One-shot framed write to `pipe_fd`**:
     - In `finally:`, serialize opaque JSON (no raw test source or assertion text, no `nonce`), write `struct.pack(">I", len(raw)) + raw` to `pipe_fd`, close `pipe_fd`, and `sys.exit(exit_code)`.

### 4. `parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace`
- **Fail-closed validation** — any of the following returns `_env_error_trace(expected_nonce, exit_code, category)` with `fault_origin="environment_error"`, `cases_passed=0`, `cases_failed=0`, `chains=()`, `hit_spots=()`, `internal_mock=False`:
  1. `not fd_bytes` (`"missing_fd_trace"`).
  2. `not expected_nonce or not expected_nonce.strip()` (`"missing_nonce"`).
  3. Invalid UTF-8, invalid JSON, or decoded root is not a `dict` (`"malformed_fd_trace"`).
  4. `nonce` key missing, not a `str`, or constant-time digest mismatch (`"nonce_mismatch"`): encode both `actual_nonce` and `expected_nonce` via `.encode("utf-8", "surrogatepass")` before calling `hmac.compare_digest(...)`.
- **Verified payload parsing**:
  - `cases_passed`, `cases_failed`: non-negative `int` (reject `bool`; invalid values become `0`).
  - `failure_categories`: `tuple[str, ...]` from list of `str`.
  - `fault_origin`: if string in `_VALID_FAULT_ORIGINS` use it, else `"environment_error"`.
  - `chains`: `tuple[ExecutionChain, ...]` where each valid dict entry has `chain_id: str`, `entrypoint: str`, `ordered_spots: tuple[str, ...]`.
  - `hit_spots`: `tuple[str, ...]`.
  - `internal_mock`: `True` iff `data.get("internal_mock") is True`, else `False`.
  - `exit_code`: `data["exit_code"]` if non-bool `int`, else `exit_code`.

## Security Model & Residual Risk (KP1c F6)

### What the Two-Process Parent Supervisor Prevents
- **Nonce exfiltration via frame/memory inspection**: `probe_nonce` never enters the untrusted child process (`sys._getframe()`, `inspect.currentframe()`, `gc.get_objects()`, and `os.environ` inside the child cannot read it).
- **Direct FD-3 forgery**: `close_fds=True` with `pass_fds=(w_fd,)` closes FD `3` in the child; `os.write(3, ...)` fails with `EBADF` and cannot reach the host FD-3 pipe.
- **Silent early-exit bypass (`os._exit(0)`)**: terminating the child before the `finally:` block leaves the internal pipe empty; the parent rejects `"missing_child_trace"` and fails closed with `exit_code=1`, `fault_origin="environment_error"`, `cases_passed=0`.
- **Cross-process `/proc/<ppid>` snooping on Linux**: `PR_SET_DUMPABLE=0` blocks non-root `/proc/<ppid>/mem` and `/proc/<ppid>/fd` reads from the child.
- **Pipe framing & exit-code desync attacks**: empty, truncated, malformed, oversized (`> 4 MiB`), or multi-frame pipe writes and `child.returncode` vs. trace `exit_code`/`cases_failed`/`fault_origin` mismatches are rejected fail-closed.

### Residual Risk
- When a unit under test or blind test legitimately has access to `os`/`sys` or `inspect`/`gc` inside the untrusted child process, in-process tampering of the child's own in-memory trace state (e.g., mutating child tracer structures via `inspect`/`gc` or forging a self-consistent framed JSON payload directly onto `pipe_fd` and exiting with a matching exit code) cannot be 100% eliminated by OS process separation alone, because the child runs the tracer in-process and holds the write end of `pipe_fd`.
- **Defense in Depth**: This residual risk is mitigated by (1) `py_static` unconditional `FORBIDDEN_PROBE_TAMPER` AST blocking (`sys._getframe`, `sys.settrace`, `sys.setprofile`, `sys.monitoring`, `sys._current_frames`, `threading.settrace`, `os._exit`, and dynamic `getattr` forms) on both unit source and blind tests, (2) KP2b/KP4 cross-family cold diff audits, and (3) negative forgery regression tests in `test_blind.py`.
