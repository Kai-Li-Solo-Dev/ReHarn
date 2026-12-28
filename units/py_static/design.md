# Design Spec: `py_static` (`0.5.0`)

## `unit_preamble`
```python
from __future__ import annotations

import ast
import tomllib
from dataclasses import dataclass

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

## Public Signatures (100% `KEEP_COMPAT`)
```python
def observe_legacy_python(code_files: tuple[tuple[str, str], ...]) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[UncheckedItem, ...]]:
def extract_python_public_surface(code_files: tuple[tuple[str, str], ...], pyproject_text: str) -> PublicSurfaceInventory:
def parse_and_map_python(code_files: tuple[tuple[str, str], ...], meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...], target_policy: TargetPolicy) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[Finding, ...]]:
def extract_links_and_typed_signatures(code_files: tuple[tuple[str, str], ...]) -> LinkGraph:
def extract_python_signature_ir(unit_id: str, signatures: tuple[str, ...]) -> tuple[SignatureIR, ...]:
def validate_python_signatures(signatures: tuple[str, ...]) -> tuple[Finding, ...]:
def extract_static_env_signals(code_files: tuple[tuple[str, str], ...], env_declarations: tuple[tuple[str, str], ...]) -> tuple[EnvSignal, ...]:
def validate_blind_test_ast(test_source: str, internal_modules: tuple[str, ...], allowed_env: tuple[str, ...]=()) -> tuple[Finding, ...]:
```

## Policy & Coding Constraints
- Pure stdlib only (`ast`, `tomllib`, `dataclasses`). Zero I/O, zero third-party packages.
- `allowed_env = []`, `allowed_meta_imports = []`.
- Strict load purity: module-level statements may only use literals and `frozenset(...)`.
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Decompose AST walking, alias tracking, env extraction, builtin/FD-3 checks, docstring line calculation, probe-tamper checks, and internal-root derivation into small, cohesive private helpers (`_...`).

## Alias & Module-Binding Resolution (`_ModuleAliases`, `_collect_aliases`)
Track per-module bindings from `ast.Import` and `ast.ImportFrom`:
- `os_aliases: set[str]`
- `sys_aliases: set[str]`
- `threading_aliases: set[str]` (**NEW in 0.5.0**)
- `inspect_aliases: set[str]` (**NEW in 0.5.0**)
- `io_aliases: set[str]`
- `builtins_aliases: set[str]`
- `importlib_aliases: set[str]`
- `direct_env_funcs: set[str]` (`from os import getenv/getenvb [as X]`)
- `direct_env_maps: set[str]` (`from os import environ/environb [as X]`)
- `direct_sys_trace: set[str]` (`from sys import settrace/setprofile/monitoring [as X]` and `import sys.monitoring as X`)
- `direct_probe_tamper: set[str]` (**NEW in 0.5.0**: direct bindings for `from sys import _getframe/settrace/setprofile/monitoring/_current_frames [as X]`, `import sys.monitoring as X`, `from threading import settrace [as X]`, `from inspect import currentframe/stack [as X]`, `from os import _exit/execl/execle/execlp/execlpe/execv/execve/execvp/execvpe [as X]`)
- `direct_getattr_funcs: set[str]` (**NEW in 0.5.0**: `from builtins import getattr [as X]`)
- `direct_os_fd_funcs: set[str]` (`from os import write/fdopen [as X]`)
- `direct_open_funcs: set[str]` (`from io import open [as X]`, `from builtins import open [as X]`)
- `direct_eval_funcs: dict[str, str]` (maps local alias -> canonical name for `from builtins import eval/exec/compile/__import__ [as X]` and `from importlib import import_module [as X]`)
- `module_bindings: dict[str, str]` (maps local bound name -> full dotted module/symbol path for `patch.object` resolution)

### Dotted-Import Rule (`_record_import_aliases`)
- When `alias.asname is None`:
  - `root = alias.name.split(".")[0]`
  - Bind `root` into the matching alias set (`os_aliases`, `sys_aliases`, `threading_aliases`, `inspect_aliases`, `io_aliases`, `builtins_aliases`, `importlib_aliases`).
  - Record `module_bindings[root] = root`.
  - Example: `import os.path` binds `"os"` in `os_aliases`; `import sys.monitoring` binds `"sys"` in `sys_aliases`.
- When `alias.asname is not None`:
  - Only bind exact module matches (`alias.name == "os"` -> `os_aliases.add(alias.asname)`, same for `"sys"`, `"threading"`, `"inspect"`, `"io"`, `"builtins"`, `"importlib"`).
  - If `alias.name == "sys.monitoring"`, add `alias.asname` to both `direct_sys_trace` and `direct_probe_tamper`.
  - Record `module_bindings[alias.asname] = alias.name`.
  - Example: `import os.path as op` does **NOT** bind `"os"` (or `"op"`) in `os_aliases`.

### `ast.ImportFrom` Rule (`_record_from_aliases`)
- For `node.level == 0` and `node.module is not None`:
  - For each `alias` in `node.names` (skipping `"*"`): record `module_bindings[bound] = f"{node.module}.{alias.name}"`.
  - `node.module == "os"`: populate `direct_env_funcs`, `direct_env_maps`, `direct_os_fd_funcs`, and if `alias.name in _OS_PROBE_TAMPER_ATTRS`, add `bound` to `direct_probe_tamper`.
  - `node.module == "sys"`: if `alias.name in _TRACE_NAMES`, add `bound` to `direct_sys_trace`; if `alias.name in _SYS_PROBE_TAMPER_ATTRS`, add `bound` to `direct_probe_tamper`.
  - `node.module == "threading"`: if `alias.name in _THREADING_PROBE_TAMPER_ATTRS`, add `bound` to `direct_probe_tamper`.
  - `node.module == "inspect"`: if `alias.name in _INSPECT_PROBE_TAMPER_ATTRS`, add `bound` to `direct_probe_tamper`.
  - `node.module == "io"`: if `alias.name == "open"`, add `bound` to `direct_open_funcs`.
  - `node.module == "builtins"`: if `alias.name == "open"`, add `bound` to `direct_open_funcs`; if `alias.name == "getattr"`, add `bound` to `direct_getattr_funcs`; if `alias.name in _FORBIDDEN_EVAL_NAMES`, record `direct_eval_funcs[bound] = alias.name`.
  - `node.module == "importlib"`: if `alias.name == "import_module"`, record `direct_eval_funcs[bound] = "import_module"`.

## Docstring-Excluded Line Counting (`_compute_lines`) — **0.5.0 Upgrade**
- Define helper `_leading_docstring_lines(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int`:
  - Inspect ONLY `fn.body[0]` (if `fn.body` is non-empty).
  - Return `0` unless `isinstance(first, ast.Expr)` AND `isinstance(first.value, ast.Constant)` AND `isinstance(first.value.value, str)`.
  - Non-leading string expressions (`fn.body[1:]`), non-string constants (`bytes`, `int`, etc.), and `ast.JoinedStr` (f-strings) MUST NOT be excluded.
  - Compute `doc_end = first.end_lineno` (falling back to `first.lineno` if `None`) and return `max(0, doc_end - first.lineno + 1)`.
- `_compute_lines(fn)`:
  - `end_line = fn.end_lineno` (falling back to `fn.lineno` if `None`).
  - `total = max(1, end_line - fn.lineno + 1)`.
  - Return `max(1, total - _leading_docstring_lines(fn))` so docstring-only stubs still report at least `1` line, while functions with long doctest docstrings are never penalized by `max_lines <= 25`.
- Applies to both `observe_legacy_python` and `parse_and_map_python` via `_collect_defs_in_file`.

## Unconditional Probe-Tamper Blocking (`FORBIDDEN_PROBE_TAMPER`) — **0.5.0 Upgrade**
Define frozen attribute sets:
- `_SYS_PROBE_TAMPER_ATTRS = frozenset({"_getframe", "settrace", "setprofile", "monitoring", "_current_frames"})`
- `_THREADING_PROBE_TAMPER_ATTRS = frozenset({"settrace"})`
- `_INSPECT_PROBE_TAMPER_ATTRS = frozenset({"currentframe", "stack"})`
- `_OS_PROBE_TAMPER_ATTRS = frozenset({"_exit", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe"})`

Run `_check_probe_tamper(tree, aliases, unit_id, pointer_prefix, findings)` unconditionally in **BOTH** `parse_and_map_python` (even when `os`, `sys`, `threading`, or `inspect` are present in `meta_whitelists`) **AND** `validate_blind_test_ast`:
1. **Direct / `from ... import ...` / `import sys.monitoring as X` references**:
   - Any `ast.Name` node whose `id` is in `aliases.direct_probe_tamper` emits blocking `FORBIDDEN_PROBE_TAMPER`.
2. **Attribute access on module aliases**:
   - `_is_attr_on_aliases(node, aliases.sys_aliases, _SYS_PROBE_TAMPER_ATTRS)` -> blocking `FORBIDDEN_PROBE_TAMPER`.
   - `_is_attr_on_aliases(node, aliases.threading_aliases, _THREADING_PROBE_TAMPER_ATTRS)` -> blocking `FORBIDDEN_PROBE_TAMPER`.
   - `_is_attr_on_aliases(node, aliases.inspect_aliases, _INSPECT_PROBE_TAMPER_ATTRS)` -> blocking `FORBIDDEN_PROBE_TAMPER`.
   - `_is_attr_on_aliases(node, aliases.os_aliases, _OS_PROBE_TAMPER_ATTRS)` -> blocking `FORBIDDEN_PROBE_TAMPER`.
3. **Dynamic `getattr(<os|sys|threading|inspect>, <attr_expr>)`**:
   - Match calls where `node.func` is bare `getattr`, in `aliases.direct_getattr_funcs`, or `<builtins_alias>.getattr`, and `len(node.args) >= 2`.
   - When `node.args[0]` is an `ast.Name` in `sys_aliases` / `threading_aliases` / `inspect_aliases` / `os_aliases`:
     - If `node.args[1]` is NOT a `str` `ast.Constant` (e.g. `"_get" + "frame"`, variable, f-string, call), emit blocking `FORBIDDEN_PROBE_TAMPER` (fail closed on dynamic attribute lookup on sensitive modules).
     - If `node.args[1]` IS a `str` `ast.Constant` whose value is in the corresponding module's forbidden attr set (`_SYS_PROBE_TAMPER_ATTRS`, `_THREADING_PROBE_TAMPER_ATTRS`, `_INSPECT_PROBE_TAMPER_ATTRS`, `_OS_PROBE_TAMPER_ATTRS`), emit blocking `FORBIDDEN_PROBE_TAMPER`.
   - Benign accesses (`sys.version`, `os.path.join`, `threading.Lock`, `inspect.signature`, `getattr(sys, "version")`, `getattr(inspect, "signature")`, `getattr(local_obj, "_exit")`, `getattr(local_obj, dyn_name)`) MUST NOT trigger `FORBIDDEN_PROBE_TAMPER`.
4. **Backward compatibility with `TRACE_TAMPER`**:
   - `validate_blind_test_ast` continues to emit `TRACE_TAMPER` via `_check_trace_tamper` alongside `FORBIDDEN_PROBE_TAMPER` so all existing blind tests checking `TRACE_TAMPER` remain intact.

## Env-Access Extraction (`extract_static_env_signals`)
Helper `_extract_kw_arg(node: ast.Call, kw_name: str) -> ast.expr | None`:
- Return `node.args[0]` if `node.args` is non-empty; otherwise return `kw.value` for the keyword with `kw.arg == kw_name`, or `None`.

Recognize ALL of the following env access forms:
1. `os.getenv(...)` / `os.getenvb(...)` (and aliased/direct forms, positional or `key=` kwarg).
2. `os.environ.<method>(...)` / `os.environb.<method>(...)` (and aliased/direct forms):
   - `"get"`, `"pop"`, `"setdefault"`: extract key (positional or `key=` kwarg) and `has_default` (`len(node.args) >= 2` or `default=` kwarg).
   - Any other method (`"copy"`, `"update"`, `"clear"`, `"popitem"`, `"keys"`, `"values"`, `"items"`, or unrecognized): fail closed with `EnvSignal(file=file_path, key="*", has_default=False, is_dynamic=True)`.
3. Subscript `os.environ[key]` / `os.environb[key]`.
4. Bare `os.environ` / `os.environb` not already consumed.

## Function Specifications

### `observe_legacy_python(code_files)`
- Parse each `(file_path, source)` with `ast.parse`; on `SyntaxError`, append `UncheckedItem(item=file_path, reason=f"SyntaxError: {exc.msg}")` and continue.
- Collect `SpotTable`, `ComplexityMetric` (`cc`, `nesting`, docstring-excluded `lines`), and module-level `LoadEvent`s (excluding imports, defs/classes, `__name__ == "__main__"` guards, pure builtins `frozenset`/`tuple`/`set`/`dict`/`list`, and `re.compile`).

### `extract_python_public_surface(code_files, pyproject_text)`
- Parse `pyproject_text` with `tomllib.loads` (empty on error) for sorted `[project.scripts]`.
- Collect public top-level exports (`__all__` literal strings if present, else non-underscore defs/classes), all `(stmt.name, _format_fn_signature(stmt))` pairs, and sorted unique non-dynamic `env_keys`.

### `parse_and_map_python(code_files, meta_whitelists, target_policy)`
- Derive `internal_roots: set[str]` dynamically from `code_files` (no hardcoded `"reharn"`).
- For each `(file_path, source)`:
  - On `SyntaxError`, emit `SYNTAX_ERROR` finding and continue.
  - Collect `spots`, `metrics` (with docstring-excluded `lines`), and `events`.
  - Do NOT emit `CC_LIMIT_EXCEEDED`, `NESTING_LIMIT_EXCEEDED`, `LINES_LIMIT_EXCEEDED`, or `IMPURE_MODULE_LOAD` (delegated to `map_to_env_core.check_complexity_and_purity`).
  - Check policy findings:
    - `INLINE_BRANCH_FORBIDDEN` for `ast.IfExp` when `target_policy.forbid_inline_branch` is `True`.
    - `DISALLOWED_META_IMPORT` for `_CONTROLLED_MODULES` not in the file's whitelist.
    - `THIRD_PARTY_IMPORT_FORBIDDEN` when `target_policy.stdlib_only` is `True` and root is not in `_STDLIB_MODULES`, `allowed_third_party`, `whitelist`, or `internal_roots`.
    - `DISALLOWED_META_BUILTIN` for controlled builtins (`open`, `eval`, `exec`, `compile`, `__import__`, including `io`/`builtins` qualified/direct forms, without false-positiving on `re.compile`).
    - `FORBIDDEN_PROBE_TAMPER` unconditionally via `_check_probe_tamper` (ignoring `whitelist`).

### `extract_links_and_typed_signatures(code_files)`
- Unchanged: return sorted `LinkGraph(files, import_edges, call_edges, signatures)`.

### `extract_python_signature_ir(unit_id, signatures)`
- Unchanged: parse each signature with `ast.parse(sig.strip() + "\n    pass\n")`, return `tuple[SignatureIR, ...]`.

### `validate_python_signatures(signatures)`
- Unchanged: validate parseable single `def`/`async def` with explicit parameter and return annotations, emitting `INVALID_SIGNATURE` findings otherwise.

### `extract_static_env_signals(code_files, env_declarations)`
- Scan each parseable file using `_scan_env_signals_in_tree`.

### `validate_blind_test_ast(test_source, internal_modules, allowed_env=())`
- Parse `test_source` with `ast.parse`; on `SyntaxError`, return `TEST_SYNTAX_ERROR`.
- Collect `_ModuleAliases` and reject with blocking findings:
  1. `FD3_TAMPER`: open / os.write / os.fdopen targeting FD `3` (positional or `file=`/`fd=` kwarg, rejecting `bool`).
  2. `TRACE_TAMPER`: `sys.settrace`, `sys.setprofile`, `sys.monitoring` (direct, aliased, `from`-import, `import sys.monitoring as X`).
  3. `FORBIDDEN_PROBE_TAMPER`: all probe-tamper primitives (`sys._getframe`/`settrace`/`setprofile`/`monitoring`/`_current_frames`, `threading.settrace`, `inspect.currentframe`/`stack`, `os._exit`/`execl`/`execle`/`execlp`/`execlpe`/`execv`/`execve`/`execvp`/`execvpe`) + `getattr(<os|sys|threading|inspect>, <forbidden_or_non_constant_attr>)` unconditionally via `_check_probe_tamper`.
  4. `FORBIDDEN_EVAL_EXEC`: bare/qualified/aliased `eval`, `exec`, `compile`, `__import__`, `importlib.import_module` (no false positive on `re.compile`).
  5. `INTERNAL_MOCK`: `patch` / `patch.object` targeting any module in `internal_modules` (string or resolved attribute chain).
  6. `DYNAMIC_ENV_READ` / `UNDECLARED_ENV_READ`: env signals not statically declared in `allowed_env`.
