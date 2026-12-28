# Design Spec: `py_static` (`0.6.0`)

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
- Decompose AST walking, scope-qualified spot collection, `@overload` filtering, alias tracking, env extraction, builtin/FD-3 checks, docstring line calculation, probe-tamper checks, and internal-root derivation into small, cohesive private helpers (`_...`).

## Qualified Spot IDs & Scope-Tracking Collector (`_collect_defs_in_file`) — **0.6.0 Upgrade (P2)**
Replace flat `ast.walk(tree)` function collection in `_collect_defs_in_file` with a recursive scope-tracking walker so spot IDs and `ComplexityMetric.symbol` match Python 3.11+ `code.co_qualname` and `code.co_firstlineno`:

1. **`@overload` Alias Discovery (`_collect_overload_aliases`)**:
   - Define `_TYPING_MODULES = frozenset({"typing", "typing_extensions"})`.
   - Initialize `typing_aliases: set[str] = set(_TYPING_MODULES)` and `direct_overloads: set[str] = {"overload"}`.
   - Walk `tree`:
     - `ast.Import`: for each `alias` in `node.names`, if `alias.name in _TYPING_MODULES`, add `_alias_name(alias)` to `typing_aliases` (handles `import typing as t`, `import typing_extensions as te`).
     - `ast.ImportFrom`: when `node.level == 0` and `node.module in _TYPING_MODULES`, for each `alias` in `node.names`, if `alias.name == "overload"`, add `_alias_name(alias)` to `direct_overloads` (handles `from typing import overload as ov`, `from typing_extensions import overload as te_ov`).
   - Helper `_is_overload_decorator(dec: ast.expr, typing_aliases: set[str], direct_overloads: set[str]) -> bool`:
     - `isinstance(dec, ast.Name)` -> `dec.id in direct_overloads`.
     - `isinstance(dec, ast.Attribute)` and `isinstance(dec.value, ast.Name)` -> `dec.attr == "overload" and dec.value.id in typing_aliases`.
     - Otherwise `False`.
   - Helper `_is_overload_def(fn, typing_aliases, direct_overloads) -> bool`: returns `True` if any decorator in `fn.decorator_list` matches `_is_overload_decorator`.

2. **First Line Number (`_fn_first_lineno`)**:
   - Compute `first_lineno = min([fn.lineno] + [d.lineno for d in fn.decorator_list])`.
   - Use `first_lineno` for **BOTH** the `SpotTable` tuple's line field `(spot_id, file_path, first_lineno, qual)` **AND** the `:L<first_lineno>` disambiguation suffix when duplicates exist.

3. **Recursive Scope-Tracking Walker (`_walk_scope_defs`, `_visit_fn_def`)**:
   - Maintain `prefix: tuple[str, ...]` starting at `()` at module root.
   - Iterate `ast.iter_child_nodes(node)`:
     - On `ast.ClassDef`: recurse with `prefix + (child.name,)` (produces `Cls.method`, `Outer.Inner.method`).
     - On `ast.FunctionDef | ast.AsyncFunctionDef`:
       - If `_is_overload_def(child, typing_aliases, direct_overloads)`: skip completely (emit no spot, no `ComplexityMetric`, do not count toward duplicate qualnames, and do not recurse into the stub body).
       - Compute `qual = ".".join(prefix + (child.name,))`.
       - Append `(qual, _fn_first_lineno(child), child)` to `collected`.
       - Recurse into `child` with `prefix + (child.name, "<locals>")` (produces `outer.<locals>.inner`, `Cls.method.<locals>.helper`, `outer.<locals>.LocalCls.act`).
     - On any other AST node (e.g. `ast.If`, `ast.Try`, `ast.For`, `ast.With`, `ast.Match`): recurse with the same `prefix` so conditional or block-scoped definitions are visited in their enclosing scope.

4. **Duplicate `(relpath, qualname)` Disambiguation (`_count_qualnames`, `_collect_defs_in_file`)**:
   - Count occurrences of each `qual` across all non-overload definitions in `collected`.
   - For each `(qual, first_lineno, fn)` in `collected`:
     - When `counts[qual] == 1` (unique in file): `spot_id = f"{file_path}:{qual}"`.
     - When `counts[qual] > 1` (2 or more definitions share `(file_path, qual)`, including `@property` getter/setter/deleter AND `if`/`else` conditional definitions): `spot_id = f"{file_path}:{qual}:L{first_lineno}"` on **ALL** of them.
     - Append `(spot_id, file_path, first_lineno, qual)` to `spots`.
     - Append `ComplexityMetric(file=file_path, symbol=qual, cc=_compute_cc(fn), nesting=_compute_nesting(fn, 0), lines=_compute_lines(fn))` to `metrics`.
   - Applies uniformly to both `observe_legacy_python` and `parse_and_map_python` via `_collect_defs_in_file`.

## Alias & Module-Binding Resolution (`_ModuleAliases`, `_collect_aliases`)
Track per-module bindings from `ast.Import` and `ast.ImportFrom`:
- `os_aliases: set[str]`
- `sys_aliases: set[str]`
- `threading_aliases: set[str]`
- `inspect_aliases: set[str]`
- `io_aliases: set[str]`
- `builtins_aliases: set[str]`
- `importlib_aliases: set[str]`
- `direct_env_funcs: set[str]` (`from os import getenv/getenvb [as X]`)
- `direct_env_maps: set[str]` (`from os import environ/environb [as X]`)
- `direct_sys_trace: set[str]` (`from sys import settrace/setprofile/monitoring [as X]` and `import sys.monitoring as X`)
- `direct_probe_tamper: set[str]` (direct bindings for `from sys import _getframe/settrace/setprofile/monitoring/_current_frames [as X]`, `import sys.monitoring as X`, `from threading import settrace [as X]`, `from inspect import currentframe/stack [as X]`, `from os import _exit/execl/execle/execlp/execlpe/execv/execve/execvp/execvpe [as X]`)
- `direct_getattr_funcs: set[str]` (`from builtins import getattr [as X]`)
- `direct_os_fd_funcs: set[str]` (`from os import write/fdopen [as X]`)
- `direct_open_funcs: set[str]` (`from io import open [as X]`, `from builtins import open [as X]`)
- `direct_eval_funcs: dict[str, str]` (maps local alias -> canonical name for `from builtins import eval/exec/compile/__import__ [as X]` and `from importlib import import_module [as X]`)
- `module_bindings: dict[str, str]` (maps local bound name -> full dotted module/symbol path for `patch.object` resolution)

### Dotted-Import Rule (`_record_import_aliases`)
- When `alias.asname is None`:
  - `root = alias.name.split(".")[0]`
  - Bind `root` into the matching alias set (`os_aliases`, `sys_aliases`, `threading_aliases`, `inspect_aliases`, `io_aliases`, `builtins_aliases`, `importlib_aliases`).
  - Record `module_bindings[root] = root`.
- When `alias.asname is not None`:
  - Only bind exact module matches (`alias.name == "os"` -> `os_aliases.add(alias.asname)`, same for `"sys"`, `"threading"`, `"inspect"`, `"io"`, `"builtins"`, `"importlib"`).
  - If `alias.name == "sys.monitoring"`, add `alias.asname` to both `direct_sys_trace` and `direct_probe_tamper`.
  - Record `module_bindings[alias.asname] = alias.name`.

### `ast.ImportFrom` Rule (`_record_from_aliases`)
- For `node.level == 0` and `node.module is not None`:
  - For each `alias` in `node.names` (skipping `"*"`): record `module_bindings[bound] = f"{node.module}.{alias.name}"`.
  - Populate `os`, `sys`, `threading`, `inspect`, `io`, `builtins`, and `importlib` direct alias sets identically to `0.5.0`.

## Docstring-Excluded Line Counting (`_compute_lines`) — Preserved
- Helper `_leading_docstring_lines(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int`:
  - Inspect ONLY `fn.body[0]` (if `fn.body` is non-empty).
  - Return `0` unless `isinstance(first, ast.Expr)` AND `isinstance(first.value, ast.Constant)` AND `isinstance(first.value.value, str)`.
  - Non-leading string expressions (`fn.body[1:]`), non-string constants (`bytes`, `int`, etc.), and `ast.JoinedStr` (f-strings) MUST NOT be excluded.
  - Compute `doc_end = first.end_lineno` (falling back to `first.lineno` if `None`) and return `max(0, doc_end - first.lineno + 1)`.
- `_compute_lines(fn)`:
  - `end_line = fn.end_lineno` (falling back to `fn.lineno` if `None`).
  - `total = max(1, end_line - fn.lineno + 1)`.
  - Return `max(1, total - _leading_docstring_lines(fn))`.

## Unconditional Probe-Tamper Blocking (`FORBIDDEN_PROBE_TAMPER`) — Preserved
Define frozen attribute sets:
- `_SYS_PROBE_TAMPER_ATTRS = frozenset({"_getframe", "settrace", "setprofile", "monitoring", "_current_frames"})`
- `_THREADING_PROBE_TAMPER_ATTRS = frozenset({"settrace"})`
- `_INSPECT_PROBE_TAMPER_ATTRS = frozenset({"currentframe", "stack"})`
- `_OS_PROBE_TAMPER_ATTRS = frozenset({"_exit", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe"})`

Run `_check_probe_tamper(tree, aliases, unit_id, pointer_prefix, findings)` unconditionally in **BOTH** `parse_and_map_python` (even when `os`, `sys`, `threading`, or `inspect` are present in `meta_whitelists`) **AND** `validate_blind_test_ast`:
1. Direct / `from ... import ...` / `import sys.monitoring as X` references in `aliases.direct_probe_tamper`.
2. Attribute access on module aliases (`sys`, `threading`, `inspect`, `os`).
3. Dynamic `getattr(<os|sys|threading|inspect>, <attr_expr>)` (blocking forbidden static names and failing closed on non-constant attr expressions while permitting benign attributes and `getattr` on non-sensitive objects).
4. `validate_blind_test_ast` continues to emit `TRACE_TAMPER` via `_check_trace_tamper` alongside `FORBIDDEN_PROBE_TAMPER`.

## Env-Access Extraction (`extract_static_env_signals`) — Preserved
Recognize ALL env access forms:
1. `os.getenv(...)` / `os.getenvb(...)` (aliased/direct, positional or `key=` kwarg).
2. `os.environ.<method>(...)` / `os.environb.<method>(...)`:
   - `"get"`, `"pop"`, `"setdefault"`: extract key (positional or `key=` kwarg) and `has_default` (`len(node.args) >= 2` or `default=` kwarg).
   - Any other method: fail closed with `EnvSignal(file=file_path, key="*", has_default=False, is_dynamic=True)`.
3. Subscript `os.environ[key]` / `os.environb[key]`.
4. Bare `os.environ` / `os.environb` not already consumed.

## Function Specifications

### `observe_legacy_python(code_files)`
- Parse each `(file_path, source)` with `ast.parse`; on `SyntaxError`, append `UncheckedItem(item=file_path, reason=f"SyntaxError: {exc.msg}")` and continue.
- Collect qualified `SpotTable` (with `first_lineno`, `@overload` skipping, and `:L<first_lineno>` disambiguation on all duplicates), qualified `ComplexityMetric` (`cc`, `nesting`, docstring-excluded `lines`), and module-level `LoadEvent`s.

### `extract_python_public_surface(code_files, pyproject_text)`
- Parse `pyproject_text` with `tomllib.loads` (empty on error) for sorted `[project.scripts]`.
- Collect public top-level exports (`__all__` literal strings via `_literal_str_elts` if present, else non-underscore defs/classes), all `(stmt.name, _format_fn_signature(stmt))` pairs, and sorted unique non-dynamic `env_keys`.

### `parse_and_map_python(code_files, meta_whitelists, target_policy)`
- Derive `internal_roots: set[str]` dynamically from `code_files` (no hardcoded `"reharn"`).
- For each `(file_path, source)`:
  - On `SyntaxError`, emit `SYNTAX_ERROR` finding and continue.
  - Collect qualified `spots`, qualified `metrics` (with docstring-excluded `lines`), and `events`.
  - Do NOT emit `CC_LIMIT_EXCEEDED`, `NESTING_LIMIT_EXCEEDED`, `LINES_LIMIT_EXCEEDED`, or `IMPURE_MODULE_LOAD` (delegated to `map_to_env_core.check_complexity_and_purity`).
  - Check policy findings: `INLINE_BRANCH_FORBIDDEN`, `DISALLOWED_META_IMPORT`, `THIRD_PARTY_IMPORT_FORBIDDEN`, `DISALLOWED_META_BUILTIN`, and unconditional `FORBIDDEN_PROBE_TAMPER`.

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
- Collect `_ModuleAliases` and reject with blocking findings: `FD3_TAMPER`, `TRACE_TAMPER`, `FORBIDDEN_PROBE_TAMPER`, `FORBIDDEN_EVAL_EXEC`, `INTERNAL_MOCK`, `DYNAMIC_ENV_READ`, and `UNDECLARED_ENV_READ`.
