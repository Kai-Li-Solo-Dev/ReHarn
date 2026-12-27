# Design Spec: `py_static` (`0.4.3`)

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
- Decompose AST walking, alias tracking, env extraction, builtin/FD-3 checks, and internal-root derivation into small, cohesive private helpers (`_...`).

## Alias & Module-Binding Resolution (`_ModuleAliases`, `_collect_aliases`) — **H1 & H3**
Track per-module bindings from `ast.Import` and `ast.ImportFrom`:
- `os_aliases: set[str]`
- `sys_aliases: set[str]`
- `io_aliases: set[str]`
- `builtins_aliases: set[str]`
- `importlib_aliases: set[str]`
- `direct_env_funcs: set[str]` (`from os import getenv/getenvb [as X]`)
- `direct_env_maps: set[str]` (`from os import environ/environb [as X]`)
- `direct_sys_trace: set[str]` (`from sys import settrace/setprofile/monitoring [as X]` and `import sys.monitoring as X`)
- `direct_os_fd_funcs: set[str]` (`from os import write/fdopen [as X]`)
- `direct_open_funcs: set[str]` (`from io import open [as X]`, `from builtins import open [as X]`)
- `direct_eval_funcs: dict[str, str]` (maps local alias -> canonical name for `from builtins import eval/exec/compile/__import__ [as X]` and `from importlib import import_module [as X]`)
- `module_bindings: dict[str, str]` (maps local bound name -> full dotted module/symbol path for `patch.object` resolution)

### **H1** Dotted-Import Rule (`_record_import_aliases`)
- When `alias.asname is None`:
  - `root = alias.name.split(".")[0]`
  - Bind `root` into the matching alias set (`os_aliases` for `"os"`, `sys_aliases` for `"sys"`, `io_aliases` for `"io"`, `builtins_aliases` for `"builtins"`, `importlib_aliases` for `"importlib"`).
  - Record `module_bindings[root] = root`.
  - Example: `import os.path` binds `"os"` in `os_aliases`; `import sys.monitoring` binds `"sys"` in `sys_aliases`.
- When `alias.asname is not None`:
  - Only bind exact module matches (`alias.name == "os"` -> `os_aliases.add(alias.asname)`, same for `"sys"`, `"io"`, `"builtins"`, `"importlib"`).
  - If `alias.name == "sys.monitoring"`, add `alias.asname` to `direct_sys_trace`.
  - Record `module_bindings[alias.asname] = alias.name`.
  - Example: `import os.path as op` does **NOT** bind `"os"` (or `"op"`) in `os_aliases`.

### `ast.ImportFrom` Rule (`_record_from_aliases`)
- For `node.level == 0` and `node.module is not None`:
  - For each `alias` in `node.names` (skipping `"*"`): record `module_bindings[bound] = f"{node.module}.{alias.name}"`.
  - `node.module == "os"`: populate `direct_env_funcs`, `direct_env_maps`, `direct_os_fd_funcs`.
  - `node.module == "sys"`: if `alias.name in ("settrace", "setprofile", "monitoring")`, add `bound` to `direct_sys_trace`.
  - `node.module == "io"`: if `alias.name == "open"`, add `bound` to `direct_open_funcs`.
  - `node.module == "builtins"`: if `alias.name == "open"`, add `bound` to `direct_open_funcs`; if `alias.name in _FORBIDDEN_EVAL_NAMES`, record `direct_eval_funcs[bound] = alias.name`.
  - `node.module == "importlib"`: if `alias.name == "import_module"`, record `direct_eval_funcs[bound] = "import_module"`.

## Env-Access Extraction (`extract_static_env_signals`) — **H2 & L1**
Helper `_extract_call_key_arg(node: ast.Call) -> ast.expr | None`:
- Return `node.args[0]` if `node.args` is non-empty; otherwise return `kw.value` for the keyword with `kw.arg == "key"`, or `None`.

Recognize ALL of the following env access forms:
1. `os.getenv(...)` / `os.getenvb(...)` (and aliased/direct forms):
   - Resolve key expression via `_extract_call_key_arg(node)` (supports both positional and `key=` keyword arg — **L1**).
   - If no key expression found: emit `EnvSignal(file=file_path, key="<dynamic>", has_default=False, is_dynamic=True)`.
   - Otherwise extract `(key, is_dyn)` via `_extract_key_literal`, `has_default = _call_has_default(node)` (`len(node.args) >= 2` or `default=` kwarg).
2. `os.environ.<method>(...)` / `os.environb.<method>(...)` (and aliased/direct forms) — **H2 & L1**:
   - Mark `consumed.add(id(node.func.value))` and call `_env_signal_from_map_method(file_path, node)`, which **MUST NEVER return `None`** (fail-closed):
   - If `func.attr in ("get", "pop", "setdefault")`:
     - Resolve key expression via `_extract_call_key_arg(node)` (supports positional and `key=` kwarg).
     - If missing: return `EnvSignal(file=file_path, key="<dynamic>", has_default=False, is_dynamic=True)`.
     - Extract `(key, is_dyn) = _extract_key_literal(key_expr)` and `has_default = _call_has_default(node)` (`len(node.args) >= 2` or `default=` kwarg).
     - Return `EnvSignal(file=file_path, key=key, has_default=has_default, is_dynamic=is_dyn)`.
   - For `"copy"`, `"update"`, `"clear"`, `"popitem"`, `"keys"`, `"values"`, `"items"`, and **any other unrecognized method**:
     - Fail closed: return `EnvSignal(file=file_path, key="*", has_default=False, is_dynamic=True)`.
3. Subscript `os.environ[key]` / `os.environb[key]`: mark `consumed.add(id(node.value))`, extract literal or `<dynamic>`, `has_default=False`.
4. Bare `os.environ` / `os.environb` not in `consumed`: emit `EnvSignal(file=file_path, key="*", has_default=False, is_dynamic=True)`.

## Function Specifications

### `observe_legacy_python(code_files)`
- Parse each `(file_path, source)` with `ast.parse`; on `SyntaxError`, append `UncheckedItem(item=file_path, reason=f"SyntaxError: {exc.msg}")` and continue.
- Collect `SpotTable`, `ComplexityMetric` (`cc`, `nesting`, `lines`), and module-level `LoadEvent`s (excluding imports, defs/classes, `__name__ == "__main__"` guards, pure builtins `frozenset`/`tuple`/`set`/`dict`/`list`, and `re.compile`).

### `extract_python_public_surface(code_files, pyproject_text)`
- Parse `pyproject_text` with `tomllib.loads` (empty on error) for sorted `[project.scripts]`.
- For each parseable file, collect public top-level exports (`__all__` literal strings if present, else non-underscore defs/classes) and append `(stmt.name, _format_fn_signature(stmt))` to a list (do NOT collapse into a dict, so multi-module duplicate names are preserved for `map_to_env_core.compute_public_surface_diff`).
- Collect sorted unique non-dynamic `env_keys` via `extract_static_env_signals`.

### `parse_and_map_python(code_files, meta_whitelists, target_policy)` — **H3, H4, M1**
- Derive `internal_roots: set[str]` dynamically from `code_files` (**H4**, NO hardcoded `"reharn"`):
  - Normalize `\` to `/`, strip leading `./` and `/`, split into non-empty path segments.
  - If segments start with `"src"` and `len(segments) >= 2`, strip the leading `"src"`.
  - If `len(segments) >= 2`, add `segments[0]` to `internal_roots`.
  - If `len(segments) == 1` and `segments[0].endswith(".py")`, add `segments[0][:-3]` (when non-empty and not `"__init__"`).
- For each `(file_path, source)`:
  - On `SyntaxError`, emit `SYNTAX_ERROR` finding and continue.
  - Collect `spots`, `metrics`, and `events` (for callers to inspect).
  - **M1**: Do **NOT** emit `CC_LIMIT_EXCEEDED`, `NESTING_LIMIT_EXCEEDED`, `LINES_LIMIT_EXCEEDED`, or `IMPURE_MODULE_LOAD` in `parse_and_map_python`. Those findings are delegated solely to `map_to_env_core.check_complexity_and_purity` so per-unit `UnitContract` ceilings are respected without duplicate findings.
  - Check policy findings:
    - `INLINE_BRANCH_FORBIDDEN` for any `ast.IfExp` when `target_policy.forbid_inline_branch` is `True`.
    - `DISALLOWED_META_IMPORT` for any root in `_CONTROLLED_MODULES` not in the file's whitelist.
    - `THIRD_PARTY_IMPORT_FORBIDDEN` when `target_policy.stdlib_only` is `True` and `root` is not in `_STDLIB_MODULES`, `target_policy.allowed_third_party`, `whitelist`, or `internal_roots`.
    - `DISALLOWED_META_BUILTIN` (**H3**): detect bare `open`/`eval`/`exec`/`compile`/`__import__`, direct imports from `io`/`builtins` (`direct_open_funcs`, `direct_eval_funcs` excluding `"import_module"`), `<io_alias>.open(...)`, and `<builtins_alias>.<name>(...)` for `_CONTROLLED_BUILTINS` when canonical builtin name is not in `whitelist`. Must NOT false-positive on `re.compile(...)`.

### `extract_links_and_typed_signatures(code_files)`
- Unchanged: return sorted `LinkGraph(files, import_edges, call_edges, signatures)`.

### `extract_python_signature_ir(unit_id, signatures)`
- Unchanged: parse each signature with `ast.parse(sig.strip() + "\n    pass\n")`, return `tuple[SignatureIR, ...]`.

### `validate_python_signatures(signatures)`
- Unchanged: validate parseable single `def`/`async def` with explicit parameter and return annotations, emitting `INVALID_SIGNATURE` findings otherwise.

### `extract_static_env_signals(code_files, env_declarations)`
- Scan each parseable file using `_scan_env_signals_in_tree` with the **H1**, **H2**, and **L1** rules above.

### `validate_blind_test_ast(test_source, internal_modules, allowed_env=())` — **H1, H2, H3, L1**
- Parse `test_source` with `ast.parse`; on `SyntaxError`, return `TEST_SYNTAX_ERROR`.
- Collect `_ModuleAliases` (with H1 dotted imports and H3 module bindings).
- Reject with blocking findings:
  1. `FD3_TAMPER` (**H1 & H3**):
     - Open calls (`open`, `direct_open_funcs`, `<io_alias>.open`, `<builtins_alias>.open`) with positional `args[0] == 3` OR keyword `file=3`.
     - OS FD calls (`direct_os_fd_funcs`, `<os_alias>.write`, `<os_alias>.fdopen`) with positional `args[0] == 3` OR keyword `fd=3`.
     - Reject `bool` (`isinstance(v, bool)` is not integer `3`).
  2. `TRACE_TAMPER` (**H1 & H3**):
     - `ast.Name` in `aliases.direct_sys_trace` (`settrace`, `setprofile`, `monitoring`, or `import sys.monitoring as m`).
     - `<sys_alias>.settrace`, `<sys_alias>.setprofile`, or `<sys_alias>.monitoring`.
  3. `FORBIDDEN_EVAL_EXEC` (**H3**):
     - Bare `eval`/`exec`/`compile`/`__import__`.
     - Direct alias in `aliases.direct_eval_funcs` (from `builtins` or `importlib.import_module`).
     - `<builtins_alias>.<name>(...)` for `name in _FORBIDDEN_EVAL_NAMES`.
     - `<importlib_alias>.import_module(...)`.
     - Must **NOT** false-positive on `re.compile(...)` (or arbitrary `<obj>.compile(...)`).
  4. `INTERNAL_MOCK` (**H3 & L1**):
     - For `patch(...)` / `<mod>.patch(...)` / `patch.object(...)` / `<mod>.patch.object(...)`:
       - Extract target arg (`args[0]` or `target=` kwarg).
       - If string literal: check `_matches_internal_module(target_str, internal_modules)`.
       - If `ast.Name` or `ast.Attribute` chain (e.g. `patch.object(ir_core, "fn")` or `patch.object(reharn.core.ir_core, "fn")`): resolve root name through `aliases.module_bindings`, append attribute segments, and check `_matches_internal_module(resolved, internal_modules)`.
  5. `DYNAMIC_ENV_READ` / `UNDECLARED_ENV_READ` (**H1, H2, L1**):
     - Run `_scan_env_signals_in_tree("test_blind.py", tree)` and flag any dynamic signal (`DYNAMIC_ENV_READ`) or undeclared key (`UNDECLARED_ENV_READ`).
