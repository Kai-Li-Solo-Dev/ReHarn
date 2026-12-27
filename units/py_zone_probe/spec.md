# Unit Contract: `py_zone_probe`

- **unit_id**: `py_zone_probe`
- **order**: `11`
- **file**: `reharn/adapters/lang/python/py_zone_probe.py`
- **zone**: `adapter_lang`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `[]`
- **complexity ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec links**: `SPEC-REHARN-02`, `SPEC-REHARN-04`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility
Python Zone + `pytest`/`unittest` adapter: discover legacy surface tests, build FD-3 nonce-verified Zone `pytest`/`unittest` invocations recording ordered `caller -> callee` `ExecutionChain`s and internal-module `MOCK_CUT` only, parse FD-3 traces + `fault_origin`, and build KP4 clean-install wheel smoke + publish steps.

## Invariants
1. Zone supports real `pytest` suites (with `src/` layout on `sys.path`) and falls back cleanly to `unittest` when `pytest` is unavailable.
2. Zone records ordered `caller -> callee` `ExecutionChain`s and checks `MOCK_CUT` strictly on `cut_modules` (code-under-test modules).
3. `probe_nonce` is CSPRNG-generated per run (`secrets.token_hex`); missing, empty, malformed, or nonce-mismatched FD-3 traces always yield `fault_origin="environment_error"` (never falling back to `exit_code == 0`).
4. FD-3 trace carries only opaque pass/fail counts, categories, `fault_origin`, `chains`, `hit_spots`, and `internal_mock` (never raw hidden test source).
5. Selects `<target_venv>/bin/python` when `target_venv` is configured; otherwise `python3`; KP4 publish steps run a real wheel build + isolated smoke import check.
6. Pure stdlib Python `>=3.11`, zero I/O, zero `ast.IfExp`, every function `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def discover_legacy_tests(repo_files: tuple[str, ...]) -> tuple[str, ...]:
def build_zone_pytest_invocation(repo_root: str, test_paths: tuple[str, ...], spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]:
def parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace:
def build_publish_gate_steps(target_root: str, surface_tests_dir: str, wheelhouse_dir: str | None, target_venv: str | None, target_policy: TargetPolicy) -> tuple[tuple[str, ...], ...]:
```
