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

_CONTROLLED_MODULES: frozenset[str] = frozenset(
    {
        "os",
        "sys",
        "subprocess",
        "shutil",
        "signal",
        "pathlib",
        "tempfile",
        "urllib",
        "socket",
        "ctypes",
        "importlib",
    }
)
_CONTROLLED_BUILTINS: frozenset[str] = frozenset(
    {"open", "eval", "exec", "compile", "__import__"}
)
_FORBIDDEN_EVAL_NAMES: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__"}
)
_ENV_FUNC_NAMES: frozenset[str] = frozenset({"getenv", "getenvb"})
_ENV_MAP_NAMES: frozenset[str] = frozenset({"environ", "environb"})
_KEY_ENV_METHODS: frozenset[str] = frozenset({"get", "pop", "setdefault"})
_TRACE_NAMES: frozenset[str] = frozenset({"settrace", "setprofile", "monitoring"})
_OS_FD_NAMES: frozenset[str] = frozenset({"write", "fdopen"})
_SYS_PROBE_TAMPER_ATTRS: frozenset[str] = frozenset(
    {"_getframe", "settrace", "setprofile", "monitoring", "_current_frames"}
)
_THREADING_PROBE_TAMPER_ATTRS: frozenset[str] = frozenset({"settrace"})
_INSPECT_PROBE_TAMPER_ATTRS: frozenset[str] = frozenset({"currentframe", "stack"})
_OS_PROBE_TAMPER_ATTRS: frozenset[str] = frozenset(
    {
        "_exit",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
    }
)


@dataclass
class _ModuleAliases:
    os_aliases: set[str]
    sys_aliases: set[str]
    threading_aliases: set[str]
    inspect_aliases: set[str]
    io_aliases: set[str]
    builtins_aliases: set[str]
    importlib_aliases: set[str]
    direct_env_funcs: set[str]
    direct_env_maps: set[str]
    direct_sys_trace: set[str]
    direct_probe_tamper: set[str]
    direct_getattr_funcs: set[str]
    direct_os_fd_funcs: set[str]
    direct_open_funcs: set[str]
    direct_eval_funcs: dict[str, str]
    module_bindings: dict[str, str]


def _new_aliases() -> _ModuleAliases:
    return _ModuleAliases(
        os_aliases=set(),
        sys_aliases=set(),
        threading_aliases=set(),
        inspect_aliases=set(),
        io_aliases=set(),
        builtins_aliases=set(),
        importlib_aliases=set(),
        direct_env_funcs=set(),
        direct_env_maps=set(),
        direct_sys_trace=set(),
        direct_probe_tamper=set(),
        direct_getattr_funcs=set(),
        direct_os_fd_funcs=set(),
        direct_open_funcs=set(),
        direct_eval_funcs={},
        module_bindings={},
    )


def _make_finding(
    code: str,
    unit_id: str,
    pointer: str,
    message: str,
    suggestion: str,
) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id=unit_id,
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _alias_name(alias: ast.alias) -> str:
    if alias.asname is not None:
        return alias.asname
    return alias.name


def _bind_module_alias(root: str, bound: str, aliases: _ModuleAliases) -> None:
    target = {
        "os": aliases.os_aliases,
        "sys": aliases.sys_aliases,
        "threading": aliases.threading_aliases,
        "inspect": aliases.inspect_aliases,
        "io": aliases.io_aliases,
        "builtins": aliases.builtins_aliases,
        "importlib": aliases.importlib_aliases,
    }.get(root)
    if target is not None:
        target.add(bound)


def _record_import_aliases(node: ast.Import, aliases: _ModuleAliases) -> None:
    for alias in node.names:
        if alias.asname is None:
            root = alias.name.split(".")[0]
            _bind_module_alias(root, root, aliases)
            aliases.module_bindings[root] = root
            continue
        aliases.module_bindings[alias.asname] = alias.name
        _bind_module_alias(alias.name, alias.asname, aliases)
        if alias.name == "sys.monitoring":
            aliases.direct_sys_trace.add(alias.asname)
            aliases.direct_probe_tamper.add(alias.asname)


def _record_from_os_alias(name: str, bound: str, aliases: _ModuleAliases) -> None:
    if name in _ENV_FUNC_NAMES:
        aliases.direct_env_funcs.add(bound)
        return
    if name in _ENV_MAP_NAMES:
        aliases.direct_env_maps.add(bound)
        return
    if name in _OS_FD_NAMES:
        aliases.direct_os_fd_funcs.add(bound)
        return
    if name in _OS_PROBE_TAMPER_ATTRS:
        aliases.direct_probe_tamper.add(bound)


def _record_from_builtin_alias(name: str, bound: str, aliases: _ModuleAliases) -> None:
    if name == "open":
        aliases.direct_open_funcs.add(bound)
        return
    if name == "getattr":
        aliases.direct_getattr_funcs.add(bound)
        return
    if name in _FORBIDDEN_EVAL_NAMES:
        aliases.direct_eval_funcs[bound] = name


def _record_from_sys_alias(name: str, bound: str, aliases: _ModuleAliases) -> None:
    if name in _TRACE_NAMES:
        aliases.direct_sys_trace.add(bound)
    if name in _SYS_PROBE_TAMPER_ATTRS:
        aliases.direct_probe_tamper.add(bound)


def _record_from_other_alias(
    module: str,
    name: str,
    bound: str,
    aliases: _ModuleAliases,
) -> None:
    if (module, name) == ("io", "open"):
        aliases.direct_open_funcs.add(bound)
        return
    if (module, name) == ("importlib", "import_module"):
        aliases.direct_eval_funcs[bound] = "import_module"
        return
    tamper_map = {
        "threading": _THREADING_PROBE_TAMPER_ATTRS,
        "inspect": _INSPECT_PROBE_TAMPER_ATTRS,
    }
    attrs = tamper_map.get(module)
    if attrs is not None and name in attrs:
        aliases.direct_probe_tamper.add(bound)


def _dispatch_from_alias(
    module: str,
    name: str,
    bound: str,
    aliases: _ModuleAliases,
) -> None:
    if module == "os":
        _record_from_os_alias(name, bound, aliases)
        return
    if module == "builtins":
        _record_from_builtin_alias(name, bound, aliases)
        return
    if module == "sys":
        _record_from_sys_alias(name, bound, aliases)
        return
    _record_from_other_alias(module, name, bound, aliases)


def _record_from_aliases(node: ast.ImportFrom, aliases: _ModuleAliases) -> None:
    if node.level != 0 or node.module is None:
        return
    for alias in node.names:
        if alias.name == "*":
            continue
        bound = _alias_name(alias)
        aliases.module_bindings[bound] = f"{node.module}.{alias.name}"
        _dispatch_from_alias(node.module, alias.name, bound, aliases)


def _collect_aliases(tree: ast.Module) -> _ModuleAliases:
    aliases = _new_aliases()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _record_import_aliases(node, aliases)
        elif isinstance(node, ast.ImportFrom):
            _record_from_aliases(node, aliases)
    return aliases


def _extract_key_literal(node: ast.AST) -> tuple[str, bool]:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return (node.value, False)
        if isinstance(node.value, bytes):
            return (node.value.decode("utf-8", errors="replace"), False)
    return ("<dynamic>", True)


def _extract_kw_arg(node: ast.Call, kw_name: str) -> ast.expr | None:
    if node.args:
        return node.args[0]
    for kw in node.keywords:
        if kw.arg == kw_name:
            return kw.value
    return None


def _call_has_default(node: ast.Call) -> bool:
    if len(node.args) >= 2:
        return True
    for kw in node.keywords:
        if kw.arg == "default":
            return True
    return False


def _is_attr_on_aliases(
    node: ast.AST,
    mod_aliases: set[str],
    attrs: frozenset[str] | tuple[str, ...],
) -> bool:
    if not isinstance(node, ast.Attribute):
        return False
    if not isinstance(node.value, ast.Name):
        return False
    return node.value.id in mod_aliases and node.attr in attrs


def _is_env_map_node(node: ast.AST, aliases: _ModuleAliases) -> bool:
    if isinstance(node, ast.Name) and node.id in aliases.direct_env_maps:
        return True
    return _is_attr_on_aliases(node, aliases.os_aliases, _ENV_MAP_NAMES)


def _is_env_func_call(node: ast.Call, aliases: _ModuleAliases) -> bool:
    func = node.func
    if isinstance(func, ast.Name) and func.id in aliases.direct_env_funcs:
        return True
    return _is_attr_on_aliases(func, aliases.os_aliases, _ENV_FUNC_NAMES)


def _env_signal_from_key_call(file_path: str, node: ast.Call) -> EnvSignal:
    key_expr = _extract_kw_arg(node, "key")
    if key_expr is None:
        return EnvSignal(file=file_path, key="<dynamic>", has_default=False, is_dynamic=True)
    key, is_dyn = _extract_key_literal(key_expr)
    return EnvSignal(file=file_path, key=key, has_default=_call_has_default(node), is_dynamic=is_dyn)


def _env_signal_from_call(
    file_path: str,
    node: ast.Call,
    aliases: _ModuleAliases,
    consumed: set[int],
) -> EnvSignal | None:
    if _is_env_func_call(node, aliases):
        return _env_signal_from_key_call(file_path, node)
    if isinstance(node.func, ast.Attribute) and _is_env_map_node(node.func.value, aliases):
        consumed.add(id(node.func.value))
        return _env_signal_from_map_method(file_path, node)
    return None


def _env_signal_from_map_method(file_path: str, node: ast.Call) -> EnvSignal:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr in _KEY_ENV_METHODS:
        return _env_signal_from_key_call(file_path, node)
    return EnvSignal(file=file_path, key="*", has_default=False, is_dynamic=True)


def _scan_env_signals_in_tree(file_path: str, tree: ast.Module) -> list[EnvSignal]:
    aliases = _collect_aliases(tree)
    consumed: set[int] = set()
    signals: list[EnvSignal] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            sig = _env_signal_from_call(file_path, node, aliases, consumed)
            if sig is not None:
                signals.append(sig)
        elif isinstance(node, ast.Subscript) and _is_env_map_node(node.value, aliases):
            consumed.add(id(node.value))
            key, is_dyn = _extract_key_literal(node.slice)
            signals.append(EnvSignal(file=file_path, key=key, has_default=False, is_dynamic=is_dyn))
    _append_bare_env_signals(file_path, tree, aliases, consumed, signals)
    return signals


def _append_bare_env_signals(
    file_path: str,
    tree: ast.Module,
    aliases: _ModuleAliases,
    consumed: set[int],
    signals: list[EnvSignal],
) -> None:
    for node in ast.walk(tree):
        if _is_env_map_node(node, aliases) and id(node) not in consumed:
            signals.append(EnvSignal(file=file_path, key="*", has_default=False, is_dynamic=True))


def _node_branch_delta(node: ast.AST) -> int:
    if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
        return 1
    if isinstance(node, ast.BoolOp):
        return max(0, len(node.values) - 1)
    if isinstance(node, ast.comprehension):
        return len(node.ifs)
    return 0


def _compute_cc(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    cc = 1
    for node in ast.walk(fn):
        cc += _node_branch_delta(node)
    return cc


def _compute_nesting(node: ast.AST, depth: int) -> int:
    max_depth = depth
    for child in ast.iter_child_nodes(node):
        child_depth = depth
        if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)):
            child_depth = depth + 1
        candidate = _compute_nesting(child, child_depth)
        if candidate > max_depth:
            max_depth = candidate
    return max_depth


def _leading_docstring_lines(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    if not fn.body:
        return 0
    first = fn.body[0]
    if not isinstance(first, ast.Expr):
        return 0
    val = first.value
    if not isinstance(val, ast.Constant):
        return 0
    if not isinstance(val.value, str):
        return 0
    doc_end = first.end_lineno
    if doc_end is None:
        doc_end = first.lineno
    return max(0, doc_end - first.lineno + 1)


def _compute_lines(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    end_line = fn.end_lineno
    if end_line is None:
        end_line = fn.lineno
    total = max(1, end_line - fn.lineno + 1)
    return max(1, total - _leading_docstring_lines(fn))


def _is_main_guard(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.If):
        return False
    test = stmt.test
    if not isinstance(test, ast.Compare):
        return False
    return isinstance(test.left, ast.Name) and test.left.id == "__name__"


_TYPING_MODULES: frozenset[str] = frozenset({"typing", "typing_extensions"})


def _record_typing_import(
    node: ast.Import,
    typing_aliases: set[str],
) -> None:
    for alias in node.names:
        if alias.name in _TYPING_MODULES:
            typing_aliases.add(_alias_name(alias))


def _record_overload_from_import(
    node: ast.ImportFrom,
    direct_overloads: set[str],
) -> None:
    if node.level != 0 or node.module not in _TYPING_MODULES:
        return
    for alias in node.names:
        if alias.name == "overload":
            direct_overloads.add(_alias_name(alias))


def _collect_overload_aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    typing_aliases: set[str] = set(_TYPING_MODULES)
    direct_overloads: set[str] = {"overload"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _record_typing_import(node, typing_aliases)
        elif isinstance(node, ast.ImportFrom):
            _record_overload_from_import(node, direct_overloads)
    return (typing_aliases, direct_overloads)


def _is_overload_decorator(
    dec: ast.expr,
    typing_aliases: set[str],
    direct_overloads: set[str],
) -> bool:
    if isinstance(dec, ast.Name):
        return dec.id in direct_overloads
    if isinstance(dec, ast.Attribute) and isinstance(dec.value, ast.Name):
        return dec.attr == "overload" and dec.value.id in typing_aliases
    return False


def _is_overload_def(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    typing_aliases: set[str],
    direct_overloads: set[str],
) -> bool:
    for dec in fn.decorator_list:
        if _is_overload_decorator(dec, typing_aliases, direct_overloads):
            return True
    return False


def _fn_first_lineno(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    lines = [fn.lineno] + [d.lineno for d in fn.decorator_list]
    return min(lines)


def _visit_fn_def(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    prefix: tuple[str, ...],
    typing_aliases: set[str],
    direct_overloads: set[str],
    collected: list[tuple[str, int, ast.FunctionDef | ast.AsyncFunctionDef]],
) -> None:
    if _is_overload_def(fn, typing_aliases, direct_overloads):
        return
    qual = ".".join(prefix + (fn.name,))
    collected.append((qual, _fn_first_lineno(fn), fn))
    _walk_scope_defs(
        fn,
        prefix + (fn.name, "<locals>"),
        typing_aliases,
        direct_overloads,
        collected,
    )


def _walk_scope_defs(
    node: ast.AST,
    prefix: tuple[str, ...],
    typing_aliases: set[str],
    direct_overloads: set[str],
    collected: list[tuple[str, int, ast.FunctionDef | ast.AsyncFunctionDef]],
) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.ClassDef):
            _walk_scope_defs(child, prefix + (child.name,), typing_aliases, direct_overloads, collected)
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn_def(child, prefix, typing_aliases, direct_overloads, collected)
        else:
            _walk_scope_defs(child, prefix, typing_aliases, direct_overloads, collected)


def _count_qualnames(
    collected: list[tuple[str, int, ast.FunctionDef | ast.AsyncFunctionDef]],
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for qual, _, _ in collected:
        counts[qual] = counts.get(qual, 0) + 1
    return counts


def _format_spot_id(file_path: str, qual: str, first_lineno: int, count: int) -> str:
    if count > 1:
        return f"{file_path}:{qual}:L{first_lineno}"
    return f"{file_path}:{qual}"


def _collect_defs_in_file(
    file_path: str,
    tree: ast.Module,
    spots: list[tuple[str, str, int, str]],
    metrics: list[ComplexityMetric],
) -> None:
    typing_aliases, direct_overloads = _collect_overload_aliases(tree)
    collected: list[tuple[str, int, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    _walk_scope_defs(tree, (), typing_aliases, direct_overloads, collected)
    counts = _count_qualnames(collected)
    for qual, first_lineno, node in collected:
        spot_id = _format_spot_id(file_path, qual, first_lineno, counts[qual])
        spots.append((spot_id, file_path, first_lineno, qual))
        metrics.append(
            ComplexityMetric(
                file=file_path,
                symbol=qual,
                cc=_compute_cc(node),
                nesting=_compute_nesting(node, 0),
                lines=_compute_lines(node),
            )
        )


_PURE_LOAD_BUILTINS: frozenset[str] = frozenset(
    {"frozenset", "tuple", "set", "dict", "list"}
)


def _is_pure_load_call(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id in _PURE_LOAD_BUILTINS
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return func.value.id == "re" and func.attr == "compile"
    return False


def _has_impure_load_call(stmt: ast.stmt) -> bool:
    for node in ast.walk(stmt):
        if isinstance(node, ast.Call) and not _is_pure_load_call(node):
            return True
    return False


def _collect_load_events(file_path: str, tree: ast.Module, events: list[LoadEvent]) -> None:
    skip_types = (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for stmt in tree.body:
        if _is_main_guard(stmt) or isinstance(stmt, skip_types):
            continue
        if _has_impure_load_call(stmt):
            events.append(LoadEvent(file_path, stmt.lineno, "module_call"))


def observe_legacy_python(
    code_files: tuple[tuple[str, str], ...],
) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[UncheckedItem, ...]]:
    spots: list[tuple[str, str, int, str]] = []
    metrics: list[ComplexityMetric] = []
    events: list[LoadEvent] = []
    unchecked: list[UncheckedItem] = []
    for file_path, source in code_files:
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as exc:
            unchecked.append(UncheckedItem(item=file_path, reason=f"SyntaxError: {exc.msg}"))
            continue
        _collect_defs_in_file(file_path, tree, spots, metrics)
        _collect_load_events(file_path, tree, events)
    return (SpotTable(spots=tuple(spots)), tuple(metrics), tuple(events), tuple(unchecked))


def _extract_cli_scripts(pyproject_text: str) -> tuple[tuple[str, str], ...]:
    if not pyproject_text.strip():
        return ()
    try:
        data = tomllib.loads(pyproject_text)
    except tomllib.TOMLDecodeError:
        return ()
    project = data.get("project")
    if not isinstance(project, dict):
        return ()
    scripts = project.get("scripts")
    if not isinstance(scripts, dict):
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in scripts.items()))


def _is_dunder_all_assign(stmt: ast.stmt) -> ast.List | ast.Tuple | None:
    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
        return None
    target = stmt.targets[0]
    if isinstance(target, ast.Name) and target.id == "__all__":
        if isinstance(stmt.value, (ast.List, ast.Tuple)):
            return stmt.value
    return None


def _extract_dunder_all(tree: ast.Module) -> list[str] | None:
    for stmt in tree.body:
        seq = _is_dunder_all_assign(stmt)
        if seq is not None:
            return _literal_str_elts(seq.elts)
    return None


def _literal_str_elts(elts: list[ast.expr]) -> list[str]:
    names: list[str] = []
    for elt in elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            names.append(elt.value)
    return names


def _format_fn_signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "def"
    if isinstance(fn, ast.AsyncFunctionDef):
        prefix = "async def"
    args_src = ast.unparse(fn.args)
    if fn.returns is not None:
        return f"{prefix} {fn.name}({args_src}) -> {ast.unparse(fn.returns)}:"
    return f"{prefix} {fn.name}({args_src}):"


def _record_public_stmt(
    stmt: ast.stmt,
    has_dunder: bool,
    exports: set[str],
    sigs: list[tuple[str, str]],
) -> None:
    if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    if stmt.name.startswith("_"):
        return
    if not has_dunder:
        exports.add(stmt.name)
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        sigs.append((stmt.name, _format_fn_signature(stmt)))


def _collect_public_exports_and_sigs(
    tree: ast.Module,
    exports: set[str],
    sigs: list[tuple[str, str]],
) -> None:
    dunder = _extract_dunder_all(tree)
    has_dunder = dunder is not None
    if dunder is not None:
        exports.update(dunder)
    for stmt in tree.body:
        _record_public_stmt(stmt, has_dunder, exports, sigs)


def extract_python_public_surface(
    code_files: tuple[tuple[str, str], ...],
    pyproject_text: str,
) -> PublicSurfaceInventory:
    cli_scripts = _extract_cli_scripts(pyproject_text)
    exports: set[str] = set()
    sigs: list[tuple[str, str]] = []
    for _, source in code_files:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        _collect_public_exports_and_sigs(tree, exports, sigs)
    env_sigs = extract_static_env_signals(code_files, ())
    env_keys = tuple(sorted({s.key for s in env_sigs if not s.is_dynamic}))
    return PublicSurfaceInventory(
        exports=tuple(sorted(exports)),
        signatures=tuple(sorted(sigs)),
        cli_scripts=cli_scripts,
        env_keys=env_keys,
    )


def _strip_leading_dotslash(path: str) -> str:
    norm = path.replace("\\", "/").lstrip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _root_from_single_file(stem: str) -> str | None:
    if not stem.endswith(".py"):
        return None
    name = stem[:-3]
    if name and name != "__init__":
        return name
    return None


def _extract_internal_root(file_path: str) -> str | None:
    parts = [p for p in _strip_leading_dotslash(file_path).split("/") if p]
    if not parts:
        return None
    if parts[0] == "src" and len(parts) >= 2:
        parts = parts[1:]
    if len(parts) >= 2:
        return parts[0]
    return _root_from_single_file(parts[0])


def _derive_internal_roots(code_files: tuple[tuple[str, str], ...]) -> set[str]:
    roots: set[str] = set()
    for file_path, _ in code_files:
        root = _extract_internal_root(file_path)
        if root is not None:
            roots.add(root)
    return roots


def _lookup_whitelist(
    file_path: str,
    meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...],
) -> set[str]:
    for path_key, allowed in meta_whitelists:
        if path_key == file_path:
            return set(allowed)
    return set()


def _check_inline_branch(file_path: str, tree: ast.Module, findings: list[Finding]) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.IfExp):
            findings.append(
                _make_finding(
                    "INLINE_BRANCH_FORBIDDEN",
                    file_path,
                    f"{file_path}:{node.lineno}",
                    "Inline ternary branch (ast.IfExp) is forbidden by policy",
                    "Replace with an explicit if/else statement.",
                )
            )


def _import_roots_from_node(node: ast.AST) -> list[tuple[str, int]]:
    if isinstance(node, ast.Import):
        return [(alias.name.split(".")[0], node.lineno) for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
        return [(node.module.split(".")[0], node.lineno)]
    return []


def _check_top_imports(
    file_path: str,
    tree: ast.Module,
    target_policy: TargetPolicy,
    whitelist: set[str],
    internal_roots: set[str],
    findings: list[Finding],
) -> None:
    allowed_3p = set(target_policy.allowed_third_party)
    for node in ast.walk(tree):
        for root, lineno in _import_roots_from_node(node):
            _validate_import_root(
                file_path, root, lineno, target_policy, whitelist, allowed_3p, internal_roots, findings
            )


_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "__future__", "abc", "argparse", "array", "ast", "asyncio", "base64",
        "bisect", "builtins", "calendar", "collections", "concurrent",
        "configparser", "contextlib", "copy", "csv", "ctypes", "dataclasses",
        "datetime", "decimal", "difflib", "email", "enum", "errno", "fnmatch",
        "fractions", "functools", "gc", "getpass", "glob", "gzip", "hashlib",
        "heapq", "hmac", "html", "http", "importlib", "inspect", "io",
        "ipaddress", "itertools", "json", "keyword", "linecache", "locale",
        "logging", "math", "mimetypes", "multiprocessing", "numbers",
        "operator", "os", "pathlib", "pickle", "platform", "plistlib",
        "posixpath", "pprint", "queue", "random", "re", "secrets", "select",
        "selectors", "shlex", "shutil", "signal", "socket", "sqlite3", "ssl",
        "stat", "statistics", "string", "struct", "subprocess", "sys",
        "sysconfig", "tarfile", "tempfile", "textwrap", "threading", "time",
        "timeit", "tokenize", "tomllib", "traceback", "types", "typing",
        "unicodedata", "unittest", "urllib", "uuid", "warnings", "weakref",
        "xml", "zipfile", "zlib",
    }
)


def _is_forbidden_third_party(
    root: str,
    target_policy: TargetPolicy,
    whitelist: set[str],
    allowed_3p: set[str],
    internal_roots: set[str],
) -> bool:
    if not target_policy.stdlib_only or root in internal_roots:
        return False
    return root not in _STDLIB_MODULES and root not in allowed_3p and root not in whitelist


def _validate_import_root(
    file_path: str,
    root: str,
    lineno: int,
    target_policy: TargetPolicy,
    whitelist: set[str],
    allowed_3p: set[str],
    internal_roots: set[str],
    findings: list[Finding],
) -> None:
    if root in _CONTROLLED_MODULES and root not in whitelist:
        msg = f"Controlled module '{root}' is not in allowed_meta_imports"
        findings.append(_make_finding("DISALLOWED_META_IMPORT", file_path, f"{file_path}:{lineno}", msg, "Declare in allowed_meta_imports."))
    if _is_forbidden_third_party(root, target_policy, whitelist, allowed_3p, internal_roots):
        msg = f"Non-stdlib import '{root}' is forbidden when stdlib_only=True"
        findings.append(_make_finding("THIRD_PARTY_IMPORT_FORBIDDEN", file_path, f"{file_path}:{lineno}", msg, "Use standard library modules only."))


def _controlled_name_from_ident(name: str, aliases: _ModuleAliases) -> str | None:
    if name in _CONTROLLED_BUILTINS:
        return name
    if name in aliases.direct_open_funcs:
        return "open"
    canonical = aliases.direct_eval_funcs.get(name)
    if canonical is not None and canonical != "import_module":
        return canonical
    return None


def _controlled_builtin_name(func: ast.AST, aliases: _ModuleAliases) -> str | None:
    if isinstance(func, ast.Name):
        return _controlled_name_from_ident(func.id, aliases)
    if _is_attr_on_aliases(func, aliases.io_aliases, ("open",)):
        return "open"
    if _is_attr_on_aliases(func, aliases.builtins_aliases, _CONTROLLED_BUILTINS):
        return func.attr
    return None


def _check_meta_builtins(
    file_path: str,
    tree: ast.Module,
    aliases: _ModuleAliases,
    whitelist: set[str],
    findings: list[Finding],
) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _controlled_builtin_name(node.func, aliases)
        if name is not None and name not in whitelist:
            findings.append(_make_finding("DISALLOWED_META_BUILTIN", file_path, f"{file_path}:{node.lineno}", f"Controlled builtin '{name}' not whitelisted", "Remove or whitelist."))


def _match_module_tamper_attr(
    mod_name: str,
    attr_name: str,
    aliases: _ModuleAliases,
) -> str | None:
    checks = (
        (aliases.sys_aliases, _SYS_PROBE_TAMPER_ATTRS),
        (aliases.threading_aliases, _THREADING_PROBE_TAMPER_ATTRS),
        (aliases.inspect_aliases, _INSPECT_PROBE_TAMPER_ATTRS),
        (aliases.os_aliases, _OS_PROBE_TAMPER_ATTRS),
    )
    for mod_aliases, forbidden_attrs in checks:
        if mod_name in mod_aliases and attr_name in forbidden_attrs:
            return f"{mod_name}.{attr_name}"
    return None


def _is_sensitive_module_name(mod_name: str, aliases: _ModuleAliases) -> bool:
    return (
        mod_name in aliases.sys_aliases
        or mod_name in aliases.threading_aliases
        or mod_name in aliases.inspect_aliases
        or mod_name in aliases.os_aliases
    )


def _extract_static_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_getattr_call(node: ast.Call, aliases: _ModuleAliases) -> bool:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "getattr" or func.id in aliases.direct_getattr_funcs
    return _is_attr_on_aliases(func, aliases.builtins_aliases, ("getattr",))


def _getattr_module_name(node: ast.Call, aliases: _ModuleAliases) -> str | None:
    if not _is_getattr_call(node, aliases) or len(node.args) < 2:
        return None
    obj = node.args[0]
    if isinstance(obj, ast.Name) and _is_sensitive_module_name(obj.id, aliases):
        return obj.id
    return None


def _tampered_getattr_target(node: ast.Call, aliases: _ModuleAliases) -> str | None:
    mod_name = _getattr_module_name(node, aliases)
    if mod_name is None:
        return None
    attr_name = _extract_static_str(node.args[1])
    if attr_name is None:
        return f"{mod_name}.<dynamic>"
    return _match_module_tamper_attr(mod_name, attr_name, aliases)


def _probe_tamper_on_node(node: ast.expr, aliases: _ModuleAliases) -> str | None:
    if isinstance(node, ast.Name):
        if node.id in aliases.direct_probe_tamper:
            return node.id
        return None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return _match_module_tamper_attr(node.value.id, node.attr, aliases)
    if isinstance(node, ast.Call):
        return _tampered_getattr_target(node, aliases)
    return None


def _check_probe_tamper(
    tree: ast.Module,
    aliases: _ModuleAliases,
    unit_id: str,
    pointer_prefix: str,
    findings: list[Finding],
) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.expr):
            continue
        hit = _probe_tamper_on_node(node, aliases)
        if hit is not None:
            findings.append(
                _make_finding(
                    "FORBIDDEN_PROBE_TAMPER",
                    unit_id,
                    f"{pointer_prefix}:{node.lineno}",
                    f"Probe-tampering primitive '{hit}' is forbidden",
                    "Remove probe-tampering primitive.",
                )
            )


def _check_policy_on_file(
    file_path: str,
    tree: ast.Module,
    target_policy: TargetPolicy,
    whitelist: set[str],
    internal_roots: set[str],
    findings: list[Finding],
) -> None:
    if target_policy.forbid_inline_branch:
        _check_inline_branch(file_path, tree, findings)
    _check_top_imports(file_path, tree, target_policy, whitelist, internal_roots, findings)
    aliases = _collect_aliases(tree)
    _check_meta_builtins(file_path, tree, aliases, whitelist, findings)
    _check_probe_tamper(tree, aliases, file_path, file_path, findings)


def parse_and_map_python(
    code_files: tuple[tuple[str, str], ...],
    meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...],
    target_policy: TargetPolicy,
) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[Finding, ...]]:
    spots: list[tuple[str, str, int, str]] = []
    metrics: list[ComplexityMetric] = []
    events: list[LoadEvent] = []
    findings: list[Finding] = []
    internal_roots = _derive_internal_roots(code_files)
    for file_path, source in code_files:
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as exc:
            findings.append(_make_finding("SYNTAX_ERROR", file_path, f"{file_path}:{exc.lineno or 1}", f"SyntaxError: {exc.msg}", "Fix Python syntax."))
            continue
        _collect_defs_in_file(file_path, tree, spots, metrics)
        _collect_load_events(file_path, tree, events)
        _check_policy_on_file(file_path, tree, target_policy, _lookup_whitelist(file_path, meta_whitelists), internal_roots, findings)
    return (SpotTable(spots=tuple(spots)), tuple(metrics), tuple(events), tuple(findings))


def _callee_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _record_link_node(
    file_path: str,
    node: ast.AST,
    imports: set[tuple[str, str]],
    calls: set[tuple[str, str]],
    sigs: set[tuple[str, str]],
) -> None:
    if isinstance(node, ast.Import):
        imports.update((file_path, alias.name) for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.module is not None:
        imports.add((file_path, node.module))
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        sigs.add((file_path, _format_fn_signature(node)))
        _collect_fn_calls(node, calls)


def _collect_links_in_file(
    file_path: str,
    tree: ast.Module,
    imports: set[tuple[str, str]],
    calls: set[tuple[str, str]],
    sigs: set[tuple[str, str]],
) -> None:
    for node in ast.walk(tree):
        _record_link_node(file_path, node, imports, calls, sigs)


def _collect_fn_calls(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    calls: set[tuple[str, str]],
) -> None:
    for inner in ast.walk(fn):
        if isinstance(inner, ast.Call):
            name = _callee_name(inner)
            if name is not None:
                calls.add((fn.name, name))


def extract_links_and_typed_signatures(
    code_files: tuple[tuple[str, str], ...],
) -> LinkGraph:
    files: list[str] = []
    imports: set[tuple[str, str]] = set()
    calls: set[tuple[str, str]] = set()
    sigs: set[tuple[str, str]] = set()
    for file_path, source in code_files:
        files.append(file_path)
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError:
            continue
        _collect_links_in_file(file_path, tree, imports, calls, sigs)
    return LinkGraph(
        files=tuple(sorted(files)),
        import_edges=tuple(sorted(imports)),
        call_edges=tuple(sorted(calls)),
        signatures=tuple(sorted(sigs)),
    )


def _parse_single_fn_sig(sig: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    try:
        tree = ast.parse(sig.strip() + "\n    pass\n")
    except SyntaxError:
        return None
    if len(tree.body) != 1:
        return None
    stmt = tree.body[0]
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return stmt
    return None


def _extract_param_types(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    types: list[str] = []
    for arg in fn.args.args:
        if arg.annotation is not None:
            types.append(ast.unparse(arg.annotation))
        else:
            types.append("Any")
    return tuple(types)


def extract_python_signature_ir(
    unit_id: str,
    signatures: tuple[str, ...],
) -> tuple[SignatureIR, ...]:
    records: list[SignatureIR] = []
    for sig in signatures:
        fn = _parse_single_fn_sig(sig)
        if fn is None:
            continue
        ret = "Any"
        if fn.returns is not None:
            ret = ast.unparse(fn.returns)
        records.append(
            SignatureIR(
                unit_id=unit_id,
                symbol=fn.name,
                param_types=_extract_param_types(fn),
                return_type=ret,
            )
        )
    return tuple(records)


def _check_sig_annotations(
    sig: str,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    findings: list[Finding],
) -> None:
    for arg in fn.args.args:
        if arg.annotation is None:
            findings.append(_make_finding("INVALID_SIGNATURE", "py_static", fn.name, f"Missing type annotation for parameter '{arg.arg}' in {sig}", "Add explicit parameter type annotation."))
    if fn.returns is None:
        findings.append(_make_finding("INVALID_SIGNATURE", "py_static", fn.name, f"Missing return type annotation in {sig}", "Add explicit return type annotation."))


def validate_python_signatures(signatures: tuple[str, ...]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for sig in signatures:
        fn = _parse_single_fn_sig(sig)
        if fn is None:
            findings.append(_make_finding("INVALID_SIGNATURE", "py_static", sig, f"Could not parse function signature: {sig}", "Provide a valid single def/async def signature."))
            continue
        _check_sig_annotations(sig, fn, findings)
    return tuple(findings)


def extract_static_env_signals(
    code_files: tuple[tuple[str, str], ...],
    env_declarations: tuple[tuple[str, str], ...],
) -> tuple[EnvSignal, ...]:
    _ = env_declarations
    signals: list[EnvSignal] = []
    for file_path, source in code_files:
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError:
            continue
        signals.extend(_scan_env_signals_in_tree(file_path, tree))
    return tuple(signals)


def _is_fd3_arg(arg: ast.expr) -> bool:
    return isinstance(arg, ast.Constant) and arg.value == 3 and not isinstance(arg.value, bool)


def _arg_is_fd3(node: ast.Call, kw_name: str) -> bool:
    arg = _extract_kw_arg(node, kw_name)
    return arg is not None and _is_fd3_arg(arg)


def _is_fd3_open_func(func: ast.AST, aliases: _ModuleAliases) -> bool:
    if isinstance(func, ast.Name):
        return func.id == "open" or func.id in aliases.direct_open_funcs
    return _is_attr_on_aliases(func, aliases.io_aliases | aliases.builtins_aliases, ("open",))


def _is_fd3_os_func(func: ast.AST, aliases: _ModuleAliases) -> bool:
    if isinstance(func, ast.Name):
        return func.id in aliases.direct_os_fd_funcs
    return _is_attr_on_aliases(func, aliases.os_aliases, _OS_FD_NAMES)


def _check_fd3_call(node: ast.Call, aliases: _ModuleAliases, findings: list[Finding]) -> None:
    is_open_fd3 = _is_fd3_open_func(node.func, aliases) and _arg_is_fd3(node, "file")
    is_os_fd3 = _is_fd3_os_func(node.func, aliases) and _arg_is_fd3(node, "fd")
    if is_open_fd3 or is_os_fd3:
        findings.append(_make_finding("FD3_TAMPER", "test_blind.py", f"line:{node.lineno}", "Direct access to FD-3 is forbidden in blind tests", "Remove FD-3 access."))


def _check_trace_tamper(node: ast.AST, aliases: _ModuleAliases, findings: list[Finding]) -> None:
    if isinstance(node, ast.Name) and node.id in aliases.direct_sys_trace:
        findings.append(_make_finding("TRACE_TAMPER", "test_blind.py", f"line:{node.lineno}", f"Referencing '{node.id}' is forbidden in blind tests", "Remove tracer tampering."))
        return
    if _is_attr_on_aliases(node, aliases.sys_aliases, _TRACE_NAMES):
        findings.append(_make_finding("TRACE_TAMPER", "test_blind.py", f"line:{node.lineno}", "Calling or referencing sys trace/monitoring is forbidden", "Remove tracer tampering."))


def _forbidden_eval_name(func: ast.AST, aliases: _ModuleAliases) -> str | None:
    if isinstance(func, ast.Name):
        if func.id in _FORBIDDEN_EVAL_NAMES:
            return func.id
        return aliases.direct_eval_funcs.get(func.id)
    if _is_attr_on_aliases(func, aliases.builtins_aliases, _FORBIDDEN_EVAL_NAMES):
        return func.attr
    if _is_attr_on_aliases(func, aliases.importlib_aliases, ("import_module",)):
        return "import_module"
    return None


def _is_mock_patch_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name) and func.id == "patch":
        return True
    if isinstance(func, ast.Attribute) and func.attr in ("patch", "object"):
        return True
    return False


def _matches_internal_module(target: str, internal_modules: tuple[str, ...]) -> bool:
    for mod in internal_modules:
        if target == mod or target.startswith(f"{mod}."):
            return True
    return False


def _resolve_attr_chain(node: ast.expr, bindings: dict[str, str]) -> str | None:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    base = bindings.get(cur.id, cur.id)
    parts.reverse()
    if parts:
        return base + "." + ".".join(parts)
    return base


def _resolve_mock_target(expr: ast.expr, bindings: dict[str, str]) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    return _resolve_attr_chain(expr, bindings)


def _check_internal_mock(
    node: ast.Call,
    aliases: _ModuleAliases,
    internal_modules: tuple[str, ...],
    findings: list[Finding],
) -> None:
    if not _is_mock_patch_call(node):
        return
    first = _extract_kw_arg(node, "target")
    if first is None:
        return
    target = _resolve_mock_target(first, aliases.module_bindings)
    if target is not None and _matches_internal_module(target, internal_modules):
        findings.append(_make_finding("INTERNAL_MOCK", "test_blind.py", f"line:{node.lineno}", f"Mocking internal module '{target}' is forbidden", "Test real internal code without mocking it."))


def _check_blind_env_signals(
    tree: ast.Module,
    allowed_env: tuple[str, ...],
    findings: list[Finding],
) -> None:
    allowed_set = set(allowed_env)
    for sig in _scan_env_signals_in_tree("test_blind.py", tree):
        if sig.is_dynamic:
            findings.append(_make_finding("DYNAMIC_ENV_READ", "test_blind.py", "test_blind.py", f"Dynamic env read '{sig.key}' is forbidden in blind tests", "Use static declared env keys only."))
        elif sig.key not in allowed_set:
            findings.append(_make_finding("UNDECLARED_ENV_READ", "test_blind.py", "test_blind.py", f"Undeclared env read '{sig.key}' is forbidden in blind tests", "Declare key in allowed_env or remove."))


def _check_blind_call(
    node: ast.Call,
    aliases: _ModuleAliases,
    internal_modules: tuple[str, ...],
    findings: list[Finding],
) -> None:
    _check_fd3_call(node, aliases, findings)
    eval_name = _forbidden_eval_name(node.func, aliases)
    if eval_name is not None:
        findings.append(_make_finding("FORBIDDEN_EVAL_EXEC", "test_blind.py", f"line:{node.lineno}", f"Call to '{eval_name}' is forbidden in blind tests", "Remove dynamic code execution."))
    _check_internal_mock(node, aliases, internal_modules, findings)


def validate_blind_test_ast(
    test_source: str,
    internal_modules: tuple[str, ...],
    allowed_env: tuple[str, ...] = (),
) -> tuple[Finding, ...]:
    try:
        tree = ast.parse(test_source, filename="test_blind.py")
    except SyntaxError as exc:
        return (_make_finding("TEST_SYNTAX_ERROR", "test_blind.py", f"test_blind.py:{exc.lineno or 1}", f"SyntaxError: {exc.msg}", "Fix syntax in test_blind.py."),)
    aliases = _collect_aliases(tree)
    findings: list[Finding] = []
    for node in ast.walk(tree):
        _check_trace_tamper(node, aliases, findings)
        if isinstance(node, ast.Call):
            _check_blind_call(node, aliases, internal_modules, findings)
    _check_probe_tamper(tree, aliases, "test_blind.py", "line", findings)
    _check_blind_env_signals(tree, allowed_env, findings)
    return tuple(findings)
