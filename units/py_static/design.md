# Design Spec: `py_static`

## `unit_preamble`
```python
import ast
import tomllib

from reharn.core.ir_core import (
    ComplexityMetric,
    EnvSignal,
    Finding,
    LinkGraph,
    LoadEvent,
    PublicSurfaceInventory,
    SignatureIR,
    SpotTable,
    TargetPolicy,
    UncheckedItem,
)
```

## Policy & Coding Constraints
- Pure stdlib only (`ast`, `tomllib`). Zero I/O, zero third-party packages.
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Decompose AST walking and env-alias resolution into small, cohesive private helper functions (`_...`).

## Alias & Env-Access Resolution (shared by `extract_static_env_signals` and `validate_blind_test_ast`)
Build a per-module alias map from `ast.Import` and `ast.ImportFrom`:
- `os_aliases: set[str]`: local names bound to module `os` (default empty; adds `alias.asname or "os"` for `import os [as X]`).
- `sys_aliases: set[str]`: local names bound to module `sys` (adds `alias.asname or "sys"` for `import sys [as X]`).
- `direct_env_funcs: set[str]`: local names from `from os import getenv [as X]`, `from os import getenvb [as X]`.
- `direct_env_maps: set[str]`: local names from `from os import environ [as X]`, `from os import environb [as X]`.
- `direct_sys_trace: set[str]`: local names from `from sys import settrace [as X]`.
- `direct_os_fd_funcs: set[str]`: local names from `from os import write [as X]`, `from os import fdopen [as X]`.

Recognize ALL of the following env access forms:
1. `os.getenv(key, default=...)` and `os.getenvb(key, default=...)` (including aliased `os` or `from os import getenv/getenvb`).
2. `os.environ.get(key, default=...)` and `os.environb.get(key, default=...)` (including aliased `os` or `from os import environ/environb`).
3. `os.environ[key]` / `os.environb[key]` subscript reads (including aliased forms).
4. `os.environ.copy()` / `os.environb.copy()` (always treated as dynamic key `key="*"` with `is_dynamic=True`).
5. Bare `os.environ` / `os.environb` references not already consumed by `.get`, `.copy`, or `[key]` (treated as dynamic `key="*"`, `is_dynamic=True`).

Key literal extraction:
- For `ast.Constant` with `str` or `bytes` value: decode `bytes` via `latin-1`/`utf-8` (`errors="replace"`), `is_dynamic=False`.
- Otherwise (variable, f-string, call, binary op, `.copy()`, bare environ): `key="<dynamic>"` (or `"*"` for `.copy()`/bare environ), `is_dynamic=True`.
- `has_default`: `True` when `getenv`/`getenvb`/`environ.get`/`environb.get` has a second positional arg or `default=` keyword; `False` otherwise.

## Function Specifications

### `observe_legacy_python(code_files)`
- For each `(file_path, source)` in `code_files`:
  - Parse with `ast.parse(source, filename=file_path)`.
  - On `SyntaxError`, append `UncheckedItem(item=file_path, reason=f"SyntaxError: {exc.msg}")` and continue without raising.
  - Extract function/method spots `(spot_id, file_path, node.lineno, qualname)` where `spot_id = f"{file_path}:{qualname}"`.
  - Compute `ComplexityMetric(file=file_path, symbol=qualname, cc=..., nesting=..., lines=...)` for each `FunctionDef` / `AsyncFunctionDef`.
  - Record module-level `LoadEvent`s (top-level calls outside defs/classes, excluding `__name__ == "__main__"` guards and pure literals).
- Return `(SpotTable(spots=tuple(spots)), tuple(metrics), tuple(load_events), tuple(unchecked))`.

### `extract_python_public_surface(code_files, pyproject_text)`
- Parse `pyproject_text` with `tomllib.loads` (on `TOMLDecodeError`, treat as empty dict).
- Extract CLI scripts from `[project.scripts]` as `(name, target)` sorted tuples.
- For each `(file_path, source)` in `code_files`:
  - Parse tolerantly (skip files with `SyntaxError`).
  - Collect public top-level exports (if `__all__` is a literal list/tuple of strings, use it; else non-underscore top-level `FunctionDef`, `AsyncFunctionDef`, `ClassDef`).
  - Format public signatures as `(qualname, ast.unparse_or_sig)` including parameter names and defaults.
  - Collect env keys via `extract_static_env_signals` (non-dynamic keys only, sorted unique).
- Return `PublicSurfaceInventory(exports=..., signatures=..., cli_scripts=..., env_keys=...)`.

### `parse_and_map_python(code_files, meta_whitelists, target_policy)`
- Parse each `(file_path, source)` with `ast.parse`. On `SyntaxError`, emit a blocking `Finding(code="SYNTAX_ERROR", severity="error", unit_id=file_path, pointer=f"{file_path}:{exc.lineno or 1}", message=..., suggestion=...)`.
- Collect `SpotTable`, `ComplexityMetric`, and `LoadEvent` records.
- Check `target_policy`:
  - If `target_policy.forbid_inline_branch`: flag every `ast.IfExp` as blocking finding `INLINE_BRANCH_FORBIDDEN`.
  - If `target_policy.stdlib_only`: flag imports whose top-level module is not in `sys.stdlib_module_names`, not in `target_policy.allowed_third_party`, not a relative import, and not in local repo modules / `meta_whitelists`.
  - If `target_policy.require_load_purity`: flag module-level `LoadEvent`s with blocking finding `IMPURE_MODULE_LOAD`.
  - Check complexity ceilings against `target_policy.default_max_cc`, `default_max_nesting`, `default_max_lines`.
  - Check controlled meta imports (`os`, `sys`, `subprocess`, `shutil`, `signal`, `pathlib`, `tempfile`, `urllib`, `socket`, `ctypes`, `importlib`, `open`, `eval`, `exec`, `compile`, `__import__`) against `meta_whitelists` for that file.
- Return `(spot_table, metrics, load_events, tuple(findings))`.

### `extract_links_and_typed_signatures(code_files)`
- Build sorted `files` tuple.
- Extract `import_edges` as `(file_path, imported_module)` tuples (sorted unique).
- Extract `call_edges` as `(caller_qual, callee_name)` tuples (sorted unique).
- Extract `signatures` as `(file_path, signature_str)` for top-level functions and class methods (sorted unique).
- Return `LinkGraph(files=..., import_edges=..., call_edges=..., signatures=...)`.

### `extract_python_signature_ir(unit_id, signatures)`
- Parse each signature string (e.g., `"def foo(a: int, b: str = 'x') -> bool:"`) using `ast.parse(sig + "\n    pass")`.
- Extract `symbol = fn.name`, `param_types` as tuple of `ast.unparse(arg.annotation)` (or `"Any"` if unannotated), `return_type` as `ast.unparse(fn.returns)` (or `"Any"`).
- Return `tuple[SignatureIR, ...]`.

### `validate_python_signatures(signatures)`
- For each signature string, parse with `ast.parse(sig + "\n    pass")`.
- Emit blocking `Finding(code="INVALID_SIGNATURE", ...)` if syntax fails, not a single `FunctionDef`/`AsyncFunctionDef`, missing parameter type annotations, or missing return type annotation.
- Return `tuple[Finding, ...]`.

### `extract_static_env_signals(code_files, env_declarations)`
- Scan each `(file_path, source)` using the alias & env-access resolution rules above.
- Record `EnvSignal(file=file_path, key=key, has_default=has_default, is_dynamic=is_dynamic)` for every detected access.
- `env_declarations` is accepted for interface parity (can be used to normalize/filter callers if needed; must still emit undeclared/dynamic signals so `map_to_env_core.verify_static_env` can gate them).
- Return `tuple[EnvSignal, ...]`.

### `validate_blind_test_ast(test_source, internal_modules, allowed_env)`
- Parse `test_source` with `ast.parse`. On `SyntaxError`, return blocking `Finding(code="TEST_SYNTAX_ERROR", ...)`.
- Reject with blocking findings:
  1. `FD3_TAMPER`: any call to `os.write(3, ...)`, `os.fdopen(3, ...)`, or `open(3, ...)` (including aliased `os` or `from os import write/fdopen`).
  2. `TRACE_TAMPER`: any call/reference to `sys.settrace` (including aliased `sys` or `from sys import settrace`).
  3. `FORBIDDEN_EVAL_EXEC`: any call to `eval(...)`, `exec(...)`, `compile(...)`, or `__import__(...)`.
  4. `INTERNAL_MOCK`: any `unittest.mock.patch` / `patch` / `patch.object` call whose first string argument matches or starts with any module name in `internal_modules` (exact or `<mod>.` prefix).
  5. `UNDECLARED_ENV_READ` / `DYNAMIC_ENV_READ`: any env access matching the alias & env-access rules above where `is_dynamic` is `True` or `key not in allowed_env`.
- Return `tuple[Finding, ...]`.
