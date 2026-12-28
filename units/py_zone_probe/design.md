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

## Policy & Coding Constraints
- Pure stdlib only (`configparser`, `hmac`, `json`, `secrets`, `tomllib`). Zero filesystem or subprocess I/O inside `py_zone_probe.py` itself.
- `allowed_env = []`, `allowed_meta_imports = []`, strict load purity (only immutable module constants and string literals at import time).
- Zero `ast.IfExp` anywhere in `py_zone_probe.py`.
- Every function in `py_zone_probe.py` MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- All 4 public signatures MUST match `reharn_self_060_structure_map.md` `[unit.py_zone_probe]` verbatim (`KEEP_COMPAT`).
- Callers generating a `probe_nonce` MUST use CSPRNG `secrets.token_hex(16)`. If `build_zone_probe_invocation` receives an empty or whitespace-only `probe_nonce`, generate one via `secrets.token_hex(16)`.

## Module Constants & Helper Decomposition

To keep every function under `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, decompose into small single-purpose helpers and module-level constant strings:

- `_EXCLUDED_DIRS: frozenset[str] = frozenset({".git", ".venv", "venv", "__pycache__", "build", "dist", ".reharn", ".tox", ".nox", ".pytest_cache", "node_modules"})`
- `_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "__init__.py"})`
- `_DOCTEST_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "setup.py"})`
- `_PYTEST_CONFIG_NAMES: frozenset[str] = frozenset({"pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"})`
- `_VALID_FAULT_ORIGINS: frozenset[str] = frozenset({"none", "unit_under_test", "blind_test_bug", "environment_error"})`
- `_ZONE_CHILD_SCRIPT: str` — inline Python untrusted child tracer script supporting P2 qualified `co_qualname` + `co_firstlineno` matching, P1 compact integer-indexed tracing + O(1) `compact_hits` skip set + 4 MiB summary compaction, P7 lock-free `SIGTERM` partial-hit flush, and P8 sandbox environment error classification.
- `_ZONE_SUPERVISOR_SCRIPT: str` — inline Python Parent Supervisor script executed inside the sandbox by `build_zone_probe_invocation`. Owns `probe_nonce` and FD 3, calls Linux `PR_SET_DUMPABLE=0` (best-effort), validates `test_runner` / `trace_mode` / `deadline_sec`, strips `probe_nonce`, spawns the untrusted child with `close_fds=True` over a dedicated one-shot framed internal pipe, enforces `deadline_sec` via `select.select` + `SIGTERM` grace + `SIGKILL` fallback (P7), verifies framing and `returncode`/trace consistency (accepting `child_rc == 124`), decodes integer spot indices back to string spot IDs via `cfg["spots"]` (rejecting out-of-range indices as `malformed_child_trace`), attaches `nonce`, and writes FD 3.

Recommended internal helpers in `py_zone_probe.py` (each `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, zero `ast.IfExp`):
- `_has_excluded_dir(parts: list[str]) -> bool`
- `_is_test_filename(name: str) -> bool`
- `_collect_test_paths(repo_files: tuple[str, ...]) -> tuple[str, ...]`
- `_is_pytest_config_path(path: str) -> bool`
- `_collect_config_files(repo_files: tuple[str, ...], config_texts: tuple[tuple[str, str], ...]) -> tuple[str, ...]`
- `_tokens_have_doctest(raw_value: object) -> bool`
- `_pyproject_has_doctest(cfg_text: str) -> bool`
- `_ini_has_doctest(cfg_text: str, sections: tuple[str, ...]) -> bool`
- `_config_has_doctest(cfg_path: str, cfg_text: str) -> bool`
- `_has_doctest_modules(config_texts: tuple[tuple[str, str], ...]) -> bool`
- `_is_doctest_candidate(path: str, test_set: set[str]) -> bool`
- `_collect_doctest_paths(repo_files: tuple[str, ...], test_paths: tuple[str, ...]) -> tuple[str, ...]`
- `_validate_work_dir(work_dir: str) -> str`
- `_is_unit_id_char(ch: str) -> bool`
- `_has_invalid_unit_chars(unit_id: str) -> bool`
- `_validate_unit_id(unit_id: str) -> str`
- `_validate_test_basename(base: str, test_file: str) -> str`
- `_extract_safe_test_basename(test_file: str) -> str`
- `_select_python_bin(target_venv: str | None) -> str`
- `_resolve_nonce(probe_nonce: str) -> str`
- `_render_supervisor_script() -> str`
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
- Unchanged from `0.5.0`:
  - Normalizes separators, excludes `_EXCLUDED_DIRS` and `_EXCLUDED_NAMES` (`conftest.py`, `__init__.py`), matches `test_*.py` and `*_test.py` (never arbitrary helpers under `tests/`), deduplicates and sorts -> `test_paths`.
  - Collects pytest config files (`pytest.ini`, `pyproject.toml`, `setup.cfg`, `tox.ini`) outside `_EXCLUDED_DIRS` -> `config_files`.
  - Detects `--doctest-modules` in `addopts` across `pyproject.toml`, `pytest.ini`, `setup.cfg`, `tox.ini` (ignoring commented lines, unrelated sections, malformed TOML/INI). When present, sets `extra_args = ("--doctest-modules",)` and populates `doctest_paths` with non-test `.py` files outside `_EXCLUDED_DIRS` and `_DOCTEST_EXCLUDED_NAMES`.
  - Returns `TestDiscoveryPlan(..., runner_hint="auto", ...)`.

### 2. `stage_blind_test_path(work_dir: str, unit_id: str, test_file: str) -> str`
- Unchanged from `0.5.0`:
  - Pure, zero-I/O, traversal-safe staging path `<clean_work_dir>/.reharn_blind/<unit_id>/<basename>.py` (or `/.reharn_blind/<unit_id>/<basename>.py` for root).
  - Rejects empty/whitespace/NUL `work_dir`, invalid `unit_id` (outside `[A-Za-z0-9_.-]`, `.`, `..`, path separators), and invalid/traversal/non-`.py` `test_file` with `ValueError`.

### 3. `build_zone_probe_invocation(repo_root: str, test_plan: TestDiscoveryPlan, spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]`
- **Python binary & nonce**:
  - `python_bin`: `f"{target_venv.strip().rstrip('/')}/bin/python"` if `target_venv` is non-empty, else `"python3"`.
  - `nonce`: `secrets.token_hex(16)` if `not probe_nonce.strip()`, else `probe_nonce`.
- **Command `argv`**:
  - `(python_bin, "-I", "-B", "-c", _render_supervisor_script())`.
- **`stdin_bytes`**:
  - UTF-8 encoded JSON object (`sort_keys=True`) containing:
    - `"repo_root"`: `repo_root`
    - `"test_paths"`: `list(test_plan.test_paths)`
    - `"doctest_paths"`: `list(test_plan.doctest_paths)`
    - `"extra_args"`: `list(test_plan.extra_args)`
    - `"test_runner"`: `test_plan.runner_hint`
    - `"spots"`: `[[sid, fpath, line, sym] for sid, fpath, line, sym in spot_table.spots]`
    - `"cut_modules"`: `list(cut_modules)`
    - `"probe_nonce"`: resolved nonce string
    - `"trace_mode"`: `"full_chains"` (callers such as `local_sandbox` may override to `"compact_hits"` before piping to the supervisor; supervisor also defaults to `"full_chains"` if omitted)
    - `"deadline_sec"`: `0` (callers such as `local_sandbox` may override to `max(1, timeout_sec - 2)`; supervisor also defaults to `0` if omitted)
    - `"grace_sec"`: `1.0` (optional positive `int | float`, default `1.0`; supervisor validates non-bool `int | float > 0`, failing closed with `exit_code=2`, `failure_categories=["invalid_grace_sec"]` if invalid)

#### Parent Supervisor (`_ZONE_SUPERVISOR_SCRIPT`) Behavior
1. **Linux `PR_SET_DUMPABLE=0` hardening** (best-effort `ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)`).
2. **Parse stdin JSON & validate options**:
   - Retain `nonce = cfg.get("probe_nonce", "")` exclusively in parent.
   - Validate `test_runner = cfg.get("test_runner", "auto")` is a `str` in `("auto", "pytest", "unittest")` -> else fail closed (`exit_code=2`, `failure_categories=["invalid_test_runner"]`).
   - Validate `trace_mode = cfg.get("trace_mode", "full_chains")` is a `str` in `("full_chains", "compact_hits")` -> else fail closed (`exit_code=2`, `failure_categories=["invalid_trace_mode"]`).
   - Validate `deadline_sec = cfg.get("deadline_sec", 0)` is a non-bool `int >= 0` -> else fail closed (`exit_code=2`, `failure_categories=["invalid_deadline_sec"]`).
   - Validate `grace_sec = cfg.get("grace_sec", 1.0)` is a non-bool `int | float > 0` -> else fail closed (`exit_code=2`, `failure_categories=["invalid_grace_sec"]`).
3. **Strip `probe_nonce` & spawn untrusted child**:
   - Create internal pipe `r_fd, w_fd = os.pipe()` avoiding FD 3.
   - Build `child_cfg` WITHOUT `"probe_nonce"`, passing `repo_root`, `test_paths`, `doctest_paths`, `extra_args`, `test_runner`, `trace_mode`, `spots`, `cut_modules`, and `pipe_fd = w_fd`.
   - Strip `nonce` and `PROBE_NONCE` / `REHARN_PROBE_NONCE` from `child_env`.
   - Spawn child with `subprocess.Popen([sys.executable, "-I", "-B", "-c", _CHILD_SCRIPT], stdin=subprocess.PIPE, env=child_env, close_fds=True, pass_fds=(w_fd,))`.
   - Close parent's `w_fd` and feed `child_stdin` via daemon thread.
4. **Deadline-aware, deadlock-free framed read (`_read_child_frame(r_fd, proc, deadline_sec, grace_sec)`)** (P7):
   - Frame cap: `_MAX_FRAME_BYTES = 4 * 1024 * 1024` (4 MiB), `_MAX_READ_BYTES = _MAX_FRAME_BYTES + 5`.
   - Immediate oversized abort: if declared 4-byte length `> _MAX_FRAME_BYTES` OR total read bytes `> _MAX_FRAME_BYTES + 4`, immediately close `r_fd`, `proc.kill()`, `proc.wait()`, and return `"oversized_child_trace"`.
   - When `deadline_sec > 0`:
     - Compute absolute `deadline = time.monotonic() + deadline_sec` and use validated `grace_sec` (default `1.0`).
     - Use `select.select([r_fd], [], [], wait_slice)` before every `os.read(r_fd, ...)` so the supervisor NEVER blocks forever waiting for EOF (even if a grandchild process inherited `w_fd`).
     - **Early complete-frame completion (grandchild FD-inheritance safety)**:
       - Once `header_checked and declared_len <= _MAX_FRAME_BYTES and len(buf) >= 4 + declared_len`:
         - If `proc.poll() is not None`: break immediately out of the read loop, close `r_fd`, and validate the received frame normally (even if a grandchild still holds `w_fd` open!).
         - Otherwise, cap `wait_slice = min(remaining, 0.05)` so child exit is detected promptly without waiting for `deadline_sec`.
     - On deadline expiry without EOF:
       1. First check if a complete frame has already been received (`header_checked and declared_len <= _MAX_FRAME_BYTES and len(buf) == 4 + declared_len`) AND `proc.poll() is not None`: if so, close `r_fd` and return `(bytes(buf), proc.returncode, None)` to validate and accept normally rather than discarding it as a timeout.
       2. Otherwise, send `SIGTERM` ONLY to the child (`proc.terminate()`).
       3. Compute `grace_deadline = time.monotonic() + grace_sec` and drain `r_fd` via `select.select` until EOF, oversized, or `grace_deadline` expires (breaking early if `header_checked and declared_len <= _MAX_FRAME_BYTES and len(buf) >= 4 + declared_len` and `proc.poll() is not None`).
       4. Close `r_fd`.
       5. Wait for child up to remaining grace (`proc.wait(timeout=...)`).
       6. If child is still alive after grace, `proc.kill()` and `proc.wait()`.
       7. If a complete frame was received (`header_checked and declared_len <= _MAX_FRAME_BYTES and len(buf) == 4 + declared_len`) and `child_rc` is valid (e.g. `124` from child `SIGTERM` flush, or `0`/`1` if child finished normally during grace), return `(bytes(buf), child_rc, None)` for normal parsing, validation (`child_rc == exit_code`), and integer-index decoding.
       8. Otherwise (grace expired without a usable frame), return a timeout-hard sentinel so the supervisor writes a nonce-signed FD-3 frame with `exit_code=124`, `cases_passed=0`, `cases_failed=0`, `fault_origin="environment_error"`, `failure_categories=["timeout"]`, `chains=[]`, `hit_spots=[]`, `internal_mock=False`, and exits `124`.
   - When `deadline_sec == 0`: read `r_fd` until EOF or oversized, close `r_fd`, and `child_rc = proc.wait()`.
5. **Frame parsing, consistency validation, and P1 integer-index decoding**:
   - `_parse_child_frame(raw_buf)` rejects empty (`missing_child_trace`), `< 4` bytes (`malformed_child_trace`), `frame_len == 0` (`missing_child_trace`), `> _MAX_FRAME_BYTES` (`oversized_child_trace`), truncated (`truncated_child_trace`), trailing bytes (`multiple_child_frames`), or invalid UTF-8/JSON/non-dict (`malformed_child_trace`).
   - `_validate_child_trace(data, child_rc)` checks all field types and consistency (`child_rc == ec`, including `child_rc == 124` matching `ec == 124`; `child_rc == 0` requires `failed == 0 and origin == "none"`; `child_rc != 0` requires `origin != "none"`).
   - `_decode_spot_indices(data, spots_cfg)`:
     - Builds lookup table `spot_ids` from `cfg["spots"]` (`0..N-1`).
     - Decodes every element of `data["hit_spots"]`: MUST be a non-bool `int` with `0 <= idx < len(spot_ids)`; maps `idx -> spot_ids[idx]`. Rejects any non-int, bool, or out-of-range index as `"malformed_child_trace"`.
     - Decodes every element of `data["chains"]`: MUST be a `dict` with `chain_id: str`, `entrypoint: str`, `ordered_spots: list` where every element of `ordered_spots` is a valid non-bool `int` with `0 <= idx < len(spot_ids)`; maps each `idx -> spot_ids[idx]`. Rejects any malformed chain entry or out-of-range index as `"malformed_child_trace"`.
6. **Attach `nonce` and write FD 3**:
   - Parent always sets `"nonce": nonce` itself, writes decoded string-spot-ID JSON to FD 3 in `finally:`, and exits with `sys.exit(exit_code)`.

#### Untrusted Child Script (`_ZONE_CHILD_SCRIPT`) Behavior
1. **P2 Qualified Spot Indexing (`_build_spot_index(spots, abs_root)`)**:
   - Iterates `enumerate(spots)` to assign each spot its integer index `spot_idx` (`0..N-1`).
   - Normalizes `fpath` relative to `abs_root` and computes `src/`-stripped alias.
   - Detects disambiguated spots: any entry whose `(rel, sym)` appears more than once in `spots` OR whose `sid` ends with `f":L{line}"` (covering `@property` getter/setter/deleter AND conditional `if`/`else` definitions).
   - Stores disambiguated entries in `line_index[(rel, sym, line)] = spot_idx` (plus `src/`-stripped alias `(stripped, sym, line)`) and NEVER in `unique_index`.
   - Stores unique entries in `unique_index[(rel, sym)] = spot_idx` (plus `src/`-stripped alias `(stripped, sym)`).
2. **P1 + P2 Tracer (`_make_tracer(...)`)**:
   - Returns immediately on `event != "call"`.
   - Extracts `code = frame.f_code`, `qual = getattr(code, "co_qualname", None) or code.co_name`, `lineno = code.co_firstlineno`.
   - **P1 `compact_hits` O(1) fast skip**: when `trace_mode == "compact_hits"`, checks `code_key = (code.co_filename, qual, lineno)` against `seen_codes` (NOT raw `CodeType` objects, which ignore `co_filename` in `__eq__`!). If already seen, returns `None` immediately without path normalization or locking; otherwise adds `code_key` to `seen_codes`.
   - Resolves `rel` under `abs_root`, then looks up `spot_idx` in order:
     1. `line_index.get((rel, qual, lineno))`
     2. `line_index.get((rel[4:], qual, lineno))` if `rel.startswith("src/")`
     3. `unique_index.get((rel, qual))`
     4. `unique_index.get((rel[4:], qual))` if `rel.startswith("src/")`
   - Under `trace_lock`:
     - Records `spot_idx` in `hit_spots` (deduplicated via `hit_seen`).
     - When `trace_mode == "full_chains"`, records `spot_idx` in `chain_map[ep]` deduplicated per entrypoint in first-seen order via `chain_seen[ep]` (each spot recorded at most once per entrypoint).
     - When `trace_mode == "compact_hits"`, skips `chain_map` recording entirely.
3. **P7 Lock-Free `SIGTERM` Handler (Fork-Safe)**:
   - Record `owner_pid = os.getpid()` when installing `signal.signal(signal.SIGTERM, _on_sigterm)` once `pipe_fd` is parsed.
   - Uses single-flush guard `flushed = [False]`.
   - **Fork safety**:
     - If `os.getpid() != owner_pid` inside `_on_sigterm`: MUST NOT write to `pipe_fd`! Restore `signal.signal(signal.SIGTERM, signal.SIG_DFL)` and re-raise via `os.kill(os.getpid(), signal.SIGTERM)` (with `os._exit(143)` fallback).
     - If `os.getpid() != owner_pid` inside the normal `finally:` block: MUST NOT write to `pipe_fd`!
   - **Re-entrancy / double-flush guard**:
     - If `flushed[0]` is already `True` inside `_on_sigterm`: simply `return` (do NOT call `os._exit(124)` mid-normal-flush).
   - MUST NOT acquire `trace_lock` (avoids deadlock if signal interrupts main thread holding `trace_lock`).
   - Takes a lock-free snapshot `partial_hits = list(hit_spots)`, builds summary chain `[{"chain_id": "c0", "entrypoint": "<timeout_partial>", "ordered_spots": partial_hits}]` (if non-empty), sets `exit_code = 124`, `fault_origin = "environment_error"`, `failure_categories` including `"timeout"`, writes framed JSON to `pipe_fd`, closes `pipe_fd`, and calls `os._exit(124)` immediately so pytest/unittest cannot catch `SystemExit`.
   - Normal `finally:` flush checks `os.getpid() == owner_pid and not flushed[0]`, sets `flushed[0] = True`, writes framed JSON, and closes `pipe_fd`.
4. **P8 Sandbox Environment Error Classification**:
   - Helper `_is_sandbox_env_error(text)` checks failure output / tracebacks case-insensitively for sandbox/environment error patterns:
     - `"could not determine home directory"`, `"can't determine home directory"`, `"cannot determine home directory"`, `"home directory is not set"`
     - `"read-only file system"`, `"errno 30"`
     - `"sandbox permission"`, `"permission denied: '/home"`, `"permission denied: '/root"`, `"permission denied: '/etc"`, `"permission denied: '/usr"`
   - In `_run_with_pytest` (inspecting `report.longrepr` / `report.longreprtext` on failed call/setup/teardown/collect reports) and `_run_with_unittest` (inspecting failure/error/load tracebacks), when a sandbox environment error is detected and the run fails, appends `"sandbox_env_error"` to `cats` and classifies `origin = "environment_error"`.
5. **P1 4 MiB Graceful Chain Compaction**:
   - When finalizing `payload` in `finally:`:
     - In `compact_hits` mode, emits a single summary chain `[{"chain_id": "c0", "entrypoint": "<compact_hits>", "ordered_spots": hit_spots}]` (if `hit_spots` is non-empty, else `[]`).
     - In `full_chains` mode, emits per-entrypoint chains from `chain_order`/`chain_map`.
     - Serializes `raw = json.dumps(payload, sort_keys=True).encode("utf-8")`. If `len(raw) > _MAX_FRAME_BYTES` (4 MiB), compacts `payload["chains"]` to `[{"chain_id": "c0", "entrypoint": "<truncated_summary>", "ordered_spots": hit_spots}]` (if `hit_spots` is non-empty, else `[]`), appends `"chains_truncated"` to `payload["failure_categories"]` without altering `exit_code` or `fault_origin` (non-fatal when tests pass), and re-serializes `raw = json.dumps(payload, sort_keys=True).encode("utf-8")`.
     - Writes `struct.pack(">I", len(raw)) + raw` to `pipe_fd`, closes `pipe_fd`, and calls `sys.exit(exit_code)`.

### 4. `parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace`
- Unchanged from `0.5.0`:
  - Fail-closed validation of empty `fd_bytes`, missing `expected_nonce`, invalid UTF-8/JSON/non-dict, and constant-time `hmac.compare_digest` nonce check.
  - Parses string `hit_spots` and `chains` (decoded by Parent Supervisor from integer indices), non-negative int counts, `failure_categories`, `fault_origin`, `internal_mock`, and `exit_code`.

## Security Model & Residual Risk
- Retains all 0.5.0 two-process Parent Supervisor guarantees (nonce isolation, FD-3 isolation, `PR_SET_DUMPABLE=0`, deadlock-free oversized frame abort, pipe framing and exit-code consistency checks).
- Adds strict bounds-checked integer-index decoding in the Parent Supervisor so a compromised child cannot inject forged arbitrary spot ID strings or out-of-range indices.
- Adds supervisor-owned `select`-based deadline enforcement so a hung test or grandchild holding the pipe cannot stall the supervisor indefinitely, while preserving partial hits on `SIGTERM` and guaranteeing a nonce-signed `exit_code=124` frame on `SIGKILL` fallback.
