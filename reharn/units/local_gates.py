from __future__ import annotations

import ast
import dataclasses
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    map_to_env_core,
    pipeline_core,
    verify_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    FactEnvelope,
    Finding,
    ProbeTrace,
    RepoCutPlan,
    TargetPolicy,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
)
from reharn.units import repo_io, trust_store_io

_SUBPROCESS_TIMEOUT_SEC = 60
_GIT_TIMEOUT_SEC = 15
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_SKIP_COPY_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", ".pytest_cache"})
_ACTIVE_SCOPES = ("adapt", "reconstruct")
_VALID_TEST_RUNNERS = ("auto", "pytest", "unittest")
_SYS_RO_PREFIXES = ("/usr", "/lib", "/lib64", "/bin")
_FORBIDDEN_EXTRA_MOUNTS = frozenset({"/", "/home", "/Users", "/root", "/tmp"})
_BASELINE_CORE_KEYS = (
    "lang",
    "py_file_count",
    "symbols",
    "env_signal_count",
    "file_hashes",
    "baseline_test_count",
    "baseline_test_plan",
)
_RECEIPT_STAGE_SCOPES = {
    "kp1c": "KP1c_map",
    "kp2b": "KP2b_unit",
}


def _blocking_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="local_gates",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _fail_receipt(
    command: str,
    source: str,
    finding: Finding,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    env = ir_core.seal_envelope(source, "deterministic", (), (), (finding,))
    text = pipeline_core.format_cli_receipt(command, False, finding.message, (), (finding,), as_json)
    return (env, text)


def _seal_and_format(
    command: str,
    source: str,
    details: tuple[tuple[str, str], ...],
    unchecked: tuple[UncheckedItem, ...],
    findings: tuple[Finding, ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    env = ir_core.seal_envelope(source, "deterministic", (command,), unchecked, findings)
    ok = ir_core.resolve_exit_code((env,)) == 0
    summary = f"{command} passed"
    if not ok:
        summary = f"{command} failed"
    text = pipeline_core.format_cli_receipt(command, ok, summary, details, findings, as_json)
    return (env, text)


def _safe_get_adapter(lang_id: str) -> tuple[object | None, Finding | None]:
    try:
        return (adapter_registry.get_language_adapter(lang_id), None)
    except ValueError as exc:
        err = _blocking_finding(
            "UNKNOWN_LANG_ADAPTER",
            lang_id,
            str(exc),
            "Use an installed language adapter such as 'python'",
        )
        return (None, err)


def _safe_get_test_supply(lang_id: str) -> tuple[object | None, Finding | None]:
    try:
        return (adapter_registry.get_test_supply(lang_id), None)
    except ValueError as exc:
        err = _blocking_finding(
            "UNKNOWN_LANG_ADAPTER",
            lang_id,
            str(exc),
            "Use an installed language test supply such as 'python'",
        )
        return (None, err)


def _safe_get_toolchain_supply(lang_id: str) -> tuple[object | None, Finding | None]:
    try:
        return (adapter_registry.get_toolchain_supply(lang_id), None)
    except ValueError as exc:
        err = _blocking_finding(
            "UNKNOWN_LANG_ADAPTER",
            lang_id,
            str(exc),
            "Use an installed language toolchain supply such as 'python'",
        )
        return (None, err)


def _safe_get_lang_ports(
    lang_id: str,
) -> tuple[object | None, object | None, object | None, Finding | None]:
    adapter, err = _safe_get_adapter(lang_id)
    if err is not None:
        return (None, None, None, err)
    test_supply, err = _safe_get_test_supply(lang_id)
    if err is not None:
        return (None, None, None, err)
    toolchain_supply, err = _safe_get_toolchain_supply(lang_id)
    if err is not None:
        return (None, None, None, err)
    return (adapter, test_supply, toolchain_supply, None)


def _normalize_opt_key(key: str) -> str:
    return key.lstrip("-").replace("-", "_").lower()


def _get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str:
    target = _normalize_opt_key(name)
    value = default
    for key, val in opts:
        if _normalize_opt_key(key) == target:
            value = val
    return value


def _has_opt(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    target = _normalize_opt_key(name)
    for key, _ in opts:
        if _normalize_opt_key(key) == target:
            return True
    return False


def _opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    return _get_opt(opts, name).strip().lower() in ("true", "1", "yes")


def _split_csv(value: str) -> tuple[str, ...]:
    items: list[str] = []
    for part in value.split(","):
        cleaned = part.strip()
        if cleaned:
            items.append(cleaned)
    return tuple(items)


def _resolve_test_runner(
    opts: tuple[tuple[str, str], ...],
    default_runner: str,
) -> tuple[str, Finding | None]:
    raw = _get_opt(opts, "test_runner").strip()
    if not raw:
        return (default_runner, None)
    norm = raw.lower()
    if norm not in _VALID_TEST_RUNNERS:
        err = _blocking_finding(
            "INVALID_TEST_RUNNER",
            raw,
            f"Invalid --test-runner: {raw}",
            "Use one of: auto, pytest, unittest",
        )
        return ("", err)
    return (norm, None)


def _resolve_target_venv(opts: tuple[tuple[str, str], ...]) -> str | None:
    venv_raw = _get_opt(opts, "venv").strip()
    if not venv_raw:
        return None
    return os.path.abspath(venv_raw)


def _resolve_python_exe(venv_dir: str | None) -> str:
    if not venv_dir:
        return sys.executable
    cand_py = os.path.join(venv_dir, "bin", "python")
    if os.path.isfile(cand_py):
        return cand_py
    cand_py3 = os.path.join(venv_dir, "bin", "python3")
    if os.path.isfile(cand_py3):
        return cand_py3
    return sys.executable


def _resolve_map_path(
    base_dir: str,
    layout: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    use_run_dir: bool,
) -> str:
    map_opt = _get_opt(opts, "map")
    if map_opt:
        return os.path.realpath(map_opt)
    default_map = os.path.join(base_dir, "structure_map.md")
    if use_run_dir:
        return default_map
    return layout.get("structure_map", default_map)


def _optional_realpath(path_str: str) -> str:
    if path_str:
        return os.path.realpath(path_str)
    return ""


def _resolve_paths(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> dict[str, str]:
    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
    unit_opt = _get_opt(opts, "unit") or None
    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_opt))
    run_dir_opt = _get_opt(opts, "run_dir")
    use_run_dir = bool(run_dir_opt)
    base_dir = layout["repo_dir"]
    if use_run_dir:
        base_dir = os.path.realpath(run_dir_opt)
    overlay_opt = _get_opt(opts, "overlay")
    overlay_dir = os.path.join(base_dir, "overlay")
    if overlay_opt:
        overlay_dir = os.path.realpath(overlay_opt)
    return _build_paths_dict(trust_root, repo_id, base_dir, overlay_dir, layout, opts, use_run_dir)


def _build_paths_dict(
    trust_root: str,
    repo_id: str,
    base_dir: str,
    overlay_dir: str,
    layout: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    use_run_dir: bool,
) -> dict[str, str]:
    run_dir_flag = "false"
    if use_run_dir:
        run_dir_flag = "true"
    target_venv = _resolve_target_venv(opts)
    return {
        "trust_root": trust_root,
        "repo_id": repo_id,
        "use_run_dir": run_dir_flag,
        "base_dir": base_dir,
        "metadata_dir": os.path.join(base_dir, "metadata"),
        "units_dir": os.path.join(base_dir, "units"),
        "map_path": _resolve_map_path(base_dir, layout, opts, use_run_dir),
        "overlay_dir": overlay_dir,
        "target_repo": _optional_realpath(_get_opt(opts, "target_repo")),
        "python_exe": _resolve_python_exe(target_venv),
    }


def _safe_snapshot(root_dir: str) -> tuple[ir_core.RepoSnapshot | None, Finding | None]:
    try:
        return (repo_io.read_repo_snapshot(root_dir, None), None)
    except (ValueError, OSError) as exc:
        err = _blocking_finding(
            "SNAPSHOT_READ_FAILED",
            root_dir,
            str(exc),
            "Fix unreadable or invalid source files in repository",
        )
        return (None, err)


def _snapshot_legacy_hashes(
    legacy_root: str,
) -> tuple[tuple[tuple[str, str], ...], Finding | None]:
    snap, err = _safe_snapshot(legacy_root)
    if err is not None:
        return ((), err)
    return (snap.file_hashes, None)


def _verify_legacy_unmutated(
    legacy_root: str,
    before_hashes: tuple[tuple[str, str], ...],
) -> Finding | None:
    after_hashes, err = _snapshot_legacy_hashes(legacy_root)
    if err is not None:
        return err
    if after_hashes != before_hashes:
        return _blocking_finding(
            "LEGACY_ROOT_MUTATED",
            legacy_root,
            "legacy_root was modified during unsandboxed test execution",
            "Restore legacy_root and fix tests that write outside work_dir",
        )
    return None


def _is_inside(parent: str, child: str) -> bool:
    try:
        p_real = os.path.realpath(parent)
        c_real = os.path.realpath(child)
        return os.path.commonpath([p_real, c_real]) == p_real
    except ValueError:
        return False


def _are_disjoint(path_a: str, path_b: str) -> bool:
    return not _is_inside(path_a, path_b) and not _is_inside(path_b, path_a)


def _unlink_pyc_files(dirpath: str, filenames: list[str]) -> int:
    removed = 0
    for fname in filenames:
        if fname.endswith(".pyc"):
            os.unlink(os.path.join(dirpath, fname))
            removed += 1
    return removed


def _remove_pycache_dirs(dirpath: str, dirnames: list[str]) -> int:
    removed = 0
    kept: list[str] = []
    for dname in dirnames:
        if dname == "__pycache__":
            shutil.rmtree(os.path.join(dirpath, dname))
            removed += 1
        else:
            kept.append(dname)
    dirnames[:] = kept
    return removed


def _strip_pycache_safe(overlay_dir: str, legacy_root: str) -> tuple[int, Finding | None]:
    if not _are_disjoint(overlay_dir, legacy_root):
        finding = _blocking_finding(
            "OVERLAY_DISJOINT_VIOLATION",
            overlay_dir,
            "overlay_dir must be disjoint from legacy_root",
            "Pass an --overlay directory outside legacy_root",
        )
        return (0, finding)
    if not os.path.isdir(overlay_dir):
        return (0, None)
    removed = 0
    for dirpath, dirnames, filenames in os.walk(overlay_dir, followlinks=False):
        removed += _remove_pycache_dirs(dirpath, dirnames)
        removed += _unlink_pyc_files(dirpath, filenames)
    return (removed, None)


def _check_overlay_completeness(
    units: tuple[UnitContract, ...],
    overlay_dir: str,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for unit in units:
        if unit.cut_scope not in _ACTIVE_SCOPES:
            continue
        if not os.path.isfile(os.path.join(overlay_dir, unit.file)):
            findings.append(
                _blocking_finding(
                    "MISSING_OVERLAY_UNIT",
                    unit.file,
                    f"Active cut unit '{unit.unit_id}' missing from overlay: {unit.file}",
                    "Build and place all adapt/reconstruct unit files in overlay_dir",
                )
            )
    return tuple(findings)


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _read_bytes_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _filter_py_files(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple((rel, text) for rel, text in files if rel.endswith(".py"))


def _is_test_py_path(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    if "tests" in parts[:-1] or "test" in parts[:-1]:
        return True
    name = parts[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def _filter_non_test_py_files(
    files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    return tuple(
        (rel, text) for rel, text in files if rel.endswith(".py") and not _is_test_py_path(rel)
    )


def _file_to_module_name(rel_file: str) -> str:
    path = rel_file.replace("\\", "/")
    if path.startswith("./"):
        path = path[2:]
    if path.startswith("src/"):
        path = path[4:]
    if path.endswith(".py"):
        path = path[:-3]
    mod = path.replace("/", ".")
    if mod.endswith(".__init__"):
        return mod[:-9]
    return mod


def _format_top_fn_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = ""
    if isinstance(node, ast.AsyncFunctionDef):
        prefix = "async "
    ret = ""
    if node.returns is not None:
        ret = f" -> {ast.unparse(node.returns)}"
    return f"{prefix}def {node.name}({ast.unparse(node.args)}){ret}:"


def _extract_top_level_sigs(source: str) -> tuple[str, ...]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ()
    sigs_by_name: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sigs_by_name[node.name] = _format_top_fn_sig(node)
    return tuple(sigs_by_name.values())


def _find_pyproject_text(files: tuple[tuple[str, str], ...]) -> str:
    for rel, text in files:
        if rel == "pyproject.toml":
            return text
    return ""


def _is_dangling_symlink(dirpath: str, name: str) -> bool:
    full = os.path.join(dirpath, name)
    return os.path.islink(full) and not os.path.exists(full)


def _copy_ignore(dirpath: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        if name in _SKIP_COPY_DIRS or _is_dangling_symlink(dirpath, name):
            ignored.add(name)
    return ignored


def _copy_tree_isolated(src_root: str, dst_root: str) -> None:
    shutil.copytree(
        src_root,
        dst_root,
        symlinks=False,
        ignore=_copy_ignore,
        ignore_dangling_symlinks=True,
        dirs_exist_ok=True,
    )


def _hash_applied_files(target_dir: str, rel_files: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for rel in rel_files:
        full_path = os.path.join(target_dir, rel)
        pairs.append((rel, ir_core.compute_fingerprint(_read_bytes_file(full_path))))
    return tuple(sorted(pairs))


def _append_unique(entries: list[str], item: str) -> None:
    if item and item not in entries:
        entries.append(item)


def _build_path_value(python_exe: str) -> str:
    entries: list[str] = []
    if python_exe:
        _append_unique(entries, os.path.dirname(os.path.abspath(python_exe)))
        _append_unique(entries, os.path.dirname(os.path.realpath(python_exe)))
    for part in _DEFAULT_PATH.split(os.pathsep):
        _append_unique(entries, part)
    return os.pathsep.join(entries)


def _build_py_path(work_dir: str) -> str:
    root = os.path.realpath(work_dir)
    src_dir = os.path.join(root, "src")
    if os.path.isdir(src_dir):
        return f"{src_dir}{os.pathsep}{root}"
    return root


def _wrap_env_argv(
    argv: tuple[str, ...],
    work_dir: str,
    python_exe: str,
) -> tuple[str, ...]:
    return (
        "/usr/bin/env",
        f"PATH={_build_path_value(python_exe)}",
        f"PYTHONPATH={_build_py_path(work_dir)}",
        "PYTHONDONTWRITEBYTECODE=1",
        *argv,
    )


def _preferred_os_driver() -> str:
    if sys.platform == "darwin":
        return "seatbelt"
    return "bwrap"


def _probe_os_driver(os_name: str) -> tuple[object | None, bool]:
    try:
        driver = adapter_registry.get_sandbox_driver(os_name)
    except ValueError:
        return (None, False)
    probe_env = driver.probe_driver(os_name)
    return (driver, ir_core.resolve_exit_code((probe_env,)) == 0)


def _resolve_sandbox_driver(
    allow_unsandboxed: bool,
) -> tuple[object | None, str, tuple[UncheckedItem, ...], Finding | None]:
    os_name = _preferred_os_driver()
    driver, ok = _probe_os_driver(os_name)
    if ok:
        return (driver, os_name, (), None)
    if not allow_unsandboxed:
        err = _blocking_finding(
            "SANDBOX_UNAVAILABLE",
            os_name,
            f"OS sandbox driver '{os_name}' is unavailable or failed smoke probe",
            "Install/configure OS sandbox or pass --allow-unsandboxed explicitly",
        )
        return (None, os_name, (), err)
    clean = adapter_registry.get_sandbox_driver("clean_dir")
    item = UncheckedItem(
        item="os_sandbox_isolation",
        reason="Executed via clean_dir fallback (--allow-unsandboxed); no OS filesystem/network isolation",
    )
    return (clean, "clean_dir", (item,), None)


def _is_unsafe_home_mount(real_path: str) -> bool:
    if real_path in _FORBIDDEN_EXTRA_MOUNTS:
        return True
    stripped = real_path.strip("/")
    if not stripped:
        return True
    parts = stripped.split("/")
    return len(parts) <= 2 and parts[0] in ("home", "Users")


def _is_under_sys_prefix(real_path: str) -> bool:
    for prefix in _SYS_RO_PREFIXES:
        if real_path == prefix or real_path.startswith(prefix + "/"):
            return True
    return False


def _needs_extra_ro_mount(path_str: str) -> bool:
    if not path_str:
        return False
    real = os.path.realpath(path_str)
    if not os.path.isdir(real):
        return False
    if _is_unsafe_home_mount(real) or _is_under_sys_prefix(real):
        return False
    return True


def _collect_python_ro_prefixes(python_exe: str, target_venv: str | None) -> tuple[str, ...]:
    cands: list[str] = []
    if target_venv:
        cands.append(target_venv)
    cands.append(sys.base_prefix)
    cands.append(sys.prefix)
    if python_exe:
        cands.append(os.path.dirname(os.path.abspath(python_exe)))
        cands.append(os.path.dirname(os.path.realpath(python_exe)))
    return tuple(c for c in cands if _needs_extra_ro_mount(c))


def _append_extra_ro_mount(
    mounts: list[ir_core.SupplyMount],
    seen: set[str],
    cand: str,
) -> None:
    if not _needs_extra_ro_mount(cand):
        return
    real = os.path.realpath(cand)
    if real in seen:
        return
    seen.add(real)
    mounts.append(
        ir_core.SupplyMount(kind="runtime", source_path=real, target_path=real, read_only=True)
    )


def _merge_supply_mounts(
    mounts: list[ir_core.SupplyMount],
    seen: set[str],
    supply_mounts: tuple[ir_core.SupplyMount, ...],
) -> None:
    for mount in supply_mounts:
        real = os.path.realpath(mount.source_path)
        if real not in seen:
            seen.add(real)
            mounts.append(mount)


def _build_sandbox_mounts(
    driver: object,
    toolchain_supply: object | None,
    legacy_root: str,
    target_venv: str | None,
    python_exe: str,
    extra_ro_dirs: tuple[str, ...],
) -> tuple[tuple[ir_core.SupplyMount, ...], Finding | None]:
    try:
        mounts = list(driver.resolve_runtime_mounts(legacy_root, target_venv, None))
        seen = {os.path.realpath(m.source_path) for m in mounts}
        if toolchain_supply is not None:
            tc_mounts = toolchain_supply.resolve_supply_mounts(legacy_root, target_venv, None)
            _merge_supply_mounts(mounts, seen, tc_mounts)
    except ValueError as exc:
        err = _blocking_finding(
            "SANDBOX_MOUNT_ERROR",
            target_venv or legacy_root,
            str(exc),
            "Pass a valid --venv directory or fix runtime mounts",
        )
        return ((), err)
    for cand in _collect_python_ro_prefixes(python_exe, target_venv) + extra_ro_dirs:
        _append_extra_ro_mount(mounts, seen, cand)
    return (tuple(mounts), None)


def _build_room_manifest(
    driver_name: str,
    stage: str,
    unit_id: str | None,
    work_dir: str,
    mounts: tuple[ir_core.SupplyMount, ...],
    enable_trace_fd: bool,
) -> ir_core.RoomManifest:
    net_mode = "offline"
    if driver_name == "clean_dir":
        net_mode = "online"
    trace_fd: int | None = None
    if enable_trace_fd:
        trace_fd = 3
    return ir_core.RoomManifest(
        stage=stage, role="local_gates", unit_id=unit_id, work_dir=work_dir,
        network_mode=net_mode, network_allowlist=(), driver_name=driver_name,
        allowed_env=(), mounts=mounts, allowed_system_fns=(),
        max_steps=1, max_read_bytes=0, child_trace_fd=trace_fd,
    )


def _inject_test_runner(stdin_bytes: bytes, test_runner: str) -> bytes:
    payload = json.loads(stdin_bytes.decode("utf-8"))
    payload["test_runner"] = test_runner
    return json.dumps(payload, sort_keys=True).encode("utf-8")


def _replace_python_bin(
    argv: tuple[str, ...],
    python_exe: str,
    target_venv: str | None,
) -> tuple[str, ...]:
    if target_venv is None and argv and argv[0] == "python3":
        return (python_exe, *argv[1:])
    return argv


def _prepare_zone_call(
    test_supply: object,
    work_dir: str,
    test_plan: TestDiscoveryPlan,
    spot_table: ir_core.SpotTable,
    cut_modules: tuple[str, ...],
    target_venv: str | None,
    python_exe: str,
    test_runner: str,
) -> tuple[str, tuple[str, ...], bytes]:
    probe_nonce = secrets.token_hex(16)
    raw_argv, raw_stdin = test_supply.build_zone_probe_invocation(
        work_dir, test_plan, spot_table, cut_modules, probe_nonce, target_venv
    )
    py_argv = _replace_python_bin(raw_argv, python_exe, target_venv)
    wrapped_argv = _wrap_env_argv(py_argv, work_dir, python_exe)
    return (probe_nonce, wrapped_argv, _inject_test_runner(raw_stdin, test_runner))


def _zone_run_passed(rc: int, trace: ProbeTrace) -> bool:
    if rc != 0 or trace.exit_code != 0:
        return False
    if trace.fault_origin != "none" or trace.cases_failed != 0:
        return False
    return not trace.internal_mock


def _run_in_sandbox_checked(
    driver: object,
    driver_name: str,
    legacy_root: str,
    manifest: ir_core.RoomManifest,
    argv: tuple[str, ...],
    stdin_bytes: bytes,
) -> tuple[int, bytes, bytes, bytes, tuple[Finding, ...]]:
    before_hashes: tuple[tuple[str, str], ...] = ()
    if driver_name == "clean_dir":
        before_hashes, snap_err = _snapshot_legacy_hashes(legacy_root)
        if snap_err is not None:
            return (1, b"", b"", b"", (snap_err,))
    rc, out_b, err_b, fd3_b = driver.run_in_room(
        manifest, argv, stdin_bytes, _SUBPROCESS_TIMEOUT_SEC
    )
    if driver_name != "clean_dir":
        return (rc, out_b, err_b, fd3_b, ())
    mut_err = _verify_legacy_unmutated(legacy_root, before_hashes)
    if mut_err is not None:
        return (rc, out_b, err_b, fd3_b, (mut_err,))
    return (rc, out_b, err_b, fd3_b, ())


def _exec_zone_manifest(
    sandbox_ctx: dict[str, object],
    test_supply: object,
    spot_table: ir_core.SpotTable,
    mounts: tuple[ir_core.SupplyMount, ...],
    nonce: str,
    argv: tuple[str, ...],
    stdin_b: bytes,
) -> tuple[int, ProbeTrace, ir_core.ChainLock, tuple[Finding, ...]]:
    dname = str(sandbox_ctx["driver_name"])
    manifest = _build_room_manifest(
        dname, str(sandbox_ctx["stage"]), sandbox_ctx["unit_id"], str(sandbox_ctx["work_dir"]), mounts, True
    )
    rc, _, _, fd3_b, extra_f = _run_in_sandbox_checked(
        sandbox_ctx["driver"], dname, str(sandbox_ctx["legacy_root"]), manifest, argv, stdin_b
    )
    trace = test_supply.parse_fd_trace(fd3_b, nonce, rc)
    return (rc, trace, zone_chain_core.seal_chain_lock(spot_table, (trace,)), extra_f)


def _run_zone_in_sandbox(
    sandbox_ctx: dict[str, object],
    test_supply: object,
    toolchain_supply: object | None,
    spot_table: ir_core.SpotTable,
    cut_modules: tuple[str, ...],
    test_plan: TestDiscoveryPlan,
    extra_ro_dirs: tuple[str, ...],
) -> tuple[int, ProbeTrace, ir_core.ChainLock, tuple[Finding, ...]]:
    mounts, mount_err = _build_sandbox_mounts(
        sandbox_ctx["driver"], toolchain_supply, str(sandbox_ctx["legacy_root"]),
        sandbox_ctx["target_venv"], str(sandbox_ctx["python_exe"]), extra_ro_dirs,
    )
    if mount_err is not None:
        err_trace = test_supply.parse_fd_trace(b"", "", 1)
        return (1, err_trace, zone_chain_core.seal_chain_lock(spot_table, ()), (mount_err,))
    nonce, argv, stdin_b = _prepare_zone_call(
        test_supply, str(sandbox_ctx["work_dir"]), test_plan, spot_table, cut_modules,
        sandbox_ctx["target_venv"], str(sandbox_ctx["python_exe"]), str(sandbox_ctx["test_runner"]),
    )
    return _exec_zone_manifest(sandbox_ctx, test_supply, spot_table, mounts, nonce, argv, stdin_b)


def _has_test_error_markers(stdout: str, stderr: str) -> bool:
    combined = stdout + "\n" + stderr
    for marker in ("ERROR", "FAILED", "Traceback"):
        if marker in combined:
            return True
    return False


def _normalize_zero_tests(stdout: str, stderr: str) -> int:
    if _has_test_error_markers(stdout, stderr):
        return 1
    return 5


def _normalize_test_rc(rc: int, stdout: str, stderr: str) -> int:
    if rc == 5:
        return _normalize_zero_tests(stdout, stderr)
    if rc == 0 and ("Ran 0 tests" in stderr or "Ran 0 tests" in stdout):
        return _normalize_zero_tests(stdout, stderr)
    return rc


def _validate_test_cmd_tokens(tokens: list[str], raw_cmd: str) -> Finding | None:
    if not tokens or "=" in tokens[0]:
        return _blocking_finding(
            "INVALID_TEST_CMD",
            raw_cmd,
            "Invalid or empty --test-cmd",
            "Pass an executable test command",
        )
    return None


def _rewrite_test_tokens(tokens: list[str], python_exe: str) -> list[str]:
    head = tokens[0]
    if head == "pytest":
        return [
            python_exe,
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "--import-mode=importlib",
            *tokens[1:],
        ]
    if head in ("python", "python3"):
        return [python_exe, "-B", *tokens[1:]]
    return tokens


def _parse_test_cmd(test_cmd: str, python_exe: str) -> tuple[list[str], Finding | None]:
    try:
        tokens = shlex.split(test_cmd)
    except ValueError as exc:
        err = _blocking_finding(
            "INVALID_TEST_CMD", test_cmd, str(exc), "Pass a valid shell-quoted --test-cmd"
        )
        return ([], err)
    invalid_err = _validate_test_cmd_tokens(tokens, test_cmd)
    if invalid_err is not None:
        return ([], invalid_err)
    return (_rewrite_test_tokens(tokens, python_exe), None)


def _exec_cmd_manifest(
    sandbox_ctx: dict[str, object],
    mounts: tuple[ir_core.SupplyMount, ...],
    argv: tuple[str, ...],
) -> tuple[int, tuple[Finding, ...]]:
    manifest = _build_room_manifest(
        str(sandbox_ctx["driver_name"]),
        str(sandbox_ctx["stage"]),
        None,
        str(sandbox_ctx["work_dir"]),
        mounts,
        False,
    )
    rc, out_b, err_b, _, extra_f = _run_in_sandbox_checked(
        sandbox_ctx["driver"],
        str(sandbox_ctx["driver_name"]),
        str(sandbox_ctx["legacy_root"]),
        manifest,
        argv,
        b"",
    )
    out_s = out_b.decode("utf-8", errors="replace")
    err_s = err_b.decode("utf-8", errors="replace")
    return (_normalize_test_rc(rc, out_s, err_s), extra_f)


def _run_cmd_in_sandbox(
    sandbox_ctx: dict[str, object],
    toolchain_supply: object | None,
    test_cmd: str,
) -> tuple[int, tuple[Finding, ...]]:
    python_exe = str(sandbox_ctx["python_exe"])
    tokens, cmd_err = _parse_test_cmd(test_cmd, python_exe)
    if cmd_err is not None:
        return (1, (cmd_err,))
    mounts, mount_err = _build_sandbox_mounts(
        sandbox_ctx["driver"],
        toolchain_supply,
        str(sandbox_ctx["legacy_root"]),
        sandbox_ctx["target_venv"],
        python_exe,
        (),
    )
    if mount_err is not None:
        return (1, (mount_err,))
    argv = _wrap_env_argv(tuple(tokens), str(sandbox_ctx["work_dir"]), python_exe)
    return _exec_cmd_manifest(sandbox_ctx, mounts, argv)


def _collect_complexity_hotspots(
    metrics: tuple[ir_core.ComplexityMetric, ...],
) -> tuple[list[dict[str, object]], int]:
    items: list[dict[str, object]] = []
    max_cc = 0
    for metric in metrics:
        if metric.cc > max_cc:
            max_cc = metric.cc
        if metric.cc > 6 or metric.nesting > 3 or metric.lines > 25:
            items.append(
                {
                    "kind": "complexity",
                    "file": metric.file,
                    "symbol": metric.symbol,
                    "cc": metric.cc,
                    "nesting": metric.nesting,
                    "lines": metric.lines,
                }
            )
    return (items, max_cc)


def _collect_load_and_env_hotspots(
    load_events: tuple[ir_core.LoadEvent, ...],
    env_signals: tuple[ir_core.EnvSignal, ...],
) -> tuple[list[dict[str, object]], int, int]:
    items: list[dict[str, object]] = []
    for ev in load_events:
        items.append({"kind": "load_event", "file": ev.file, "line": ev.line, "event": ev.kind})
    static_count = 0
    dynamic_count = 0
    for sig in env_signals:
        if sig.is_dynamic:
            dynamic_count += 1
            items.append(
                {
                    "kind": "dynamic_env",
                    "file": sig.file,
                    "key": sig.key,
                    "has_default": sig.has_default,
                }
            )
        else:
            static_count += 1
    return (items, static_count, dynamic_count)


def _hotspot_sort_key(item: dict[str, object]) -> tuple[str, str, str]:
    tail = item.get("symbol")
    if tail is None:
        tail = item.get("key")
    if tail is None:
        tail = item.get("line", "")
    return (str(item["kind"]), str(item["file"]), str(tail))


def _extract_static_hotspots(
    metrics: tuple[ir_core.ComplexityMetric, ...],
    load_events: tuple[ir_core.LoadEvent, ...],
    env_signals: tuple[ir_core.EnvSignal, ...],
) -> tuple[dict[str, object], tuple[tuple[str, str], ...]]:
    comp_items, max_cc = _collect_complexity_hotspots(metrics)
    le_items, static_cnt, dyn_cnt = _collect_load_and_env_hotspots(load_events, env_signals)
    hotspots = sorted(comp_items + le_items, key=_hotspot_sort_key)
    obj: dict[str, object] = {
        "hotspot_count": len(hotspots),
        "load_event_count": len(load_events),
        "static_env_count": static_cnt,
        "dynamic_env_count": dyn_cnt,
        "max_cc": max_cc,
        "hotspots": hotspots,
    }
    details = (
        ("hotspot_count", str(len(hotspots))),
        ("load_event_count", str(len(load_events))),
        ("static_env_count", str(static_cnt)),
        ("dynamic_env_count", str(dyn_cnt)),
        ("max_cc", str(max_cc)),
    )
    return (obj, details)


def _compute_hit_spots(
    spot_table: ir_core.SpotTable,
    chain_lock: ir_core.ChainLock,
) -> tuple[str, ...]:
    dark_set = set(chain_lock.dark_spots)
    return tuple(spot[0] for spot in spot_table.spots if spot[0] not in dark_set)


def _extract_live_files(
    spot_table: ir_core.SpotTable,
    hit_spots: tuple[str, ...],
) -> list[str]:
    spot_map = {spot[0]: spot[1] for spot in spot_table.spots}
    files: set[str] = set()
    for sid in hit_spots:
        fpath = spot_map.get(sid)
        if fpath:
            files.add(fpath)
    return sorted(files)


def _empty_baseline_test_plan(test_runner: str = "auto") -> dict[str, object]:
    return {
        "test_paths": [],
        "doctest_paths": [],
        "extra_args": [],
        "test_runner": test_runner,
    }


def _recompute_baseline_fp(data: dict[str, object]) -> tuple[str | None, bool]:
    core_obj: dict[str, object] = {}
    for key in _BASELINE_CORE_KEYS:
        if key not in data:
            return (None, False)
        core_obj[key] = data[key]
    raw = json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return (ir_core.compute_fingerprint(raw), True)


def _build_baseline_json(
    lang_id: str, py_file_count: int, symbols: tuple[str, ...], env_signal_count: int,
    file_hashes: tuple[tuple[str, str], ...] = (), hotspot_obj: dict[str, object] | None = None,
    zone_meta: dict[str, object] | None = None, baseline_test_count: int = 0,
    baseline_test_plan: dict[str, object] | None = None,
) -> str:
    plan_obj = baseline_test_plan
    if plan_obj is None:
        plan_obj = _empty_baseline_test_plan()
    core_obj: dict[str, object] = {
        "lang": lang_id, "py_file_count": py_file_count, "symbols": list(symbols),
        "env_signal_count": env_signal_count, "file_hashes": dict(sorted(file_hashes)),
        "baseline_test_count": baseline_test_count, "baseline_test_plan": plan_obj,
    }
    raw = json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    core_obj["baseline_fp"] = ir_core.compute_fingerprint(raw)
    if hotspot_obj:
        core_obj.update(hotspot_obj)
    if zone_meta:
        core_obj.update(zone_meta)
    return json.dumps(core_obj, indent=2, sort_keys=True) + "\n"


def _load_verified_baseline(
    paths: dict[str, str],
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    bpath = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if not os.path.isfile(bpath):
        item = UncheckedItem(
            item="kp0_baseline_integrity",
            reason="metadata/surface_baseline.json missing; cannot verify baseline_fp or KP0 legacy file_hashes",
        )
        return (None, (item,), ())
    try:
        data = json.loads(_read_text_file(bpath))
    except (ValueError, TypeError, OSError) as exc:
        err = _blocking_finding(
            "BASELINE_TAMPERED", bpath, f"Invalid surface_baseline.json: {exc}", "Regenerate via reharn scan"
        )
        return (None, (), (err,))
    return _validate_baseline_dict(bpath, data)


def _validate_baseline_dict(
    bpath: str,
    data: object,
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    if not isinstance(data, dict):
        err = _blocking_finding(
            "BASELINE_TAMPERED", bpath, "surface_baseline.json root must be a JSON object", "Regenerate via reharn scan"
        )
        return (None, (), (err,))
    expected_fp, complete = _recompute_baseline_fp(data)
    if not complete or data.get("baseline_fp") != expected_fp:
        err = _blocking_finding(
            "BASELINE_TAMPERED", bpath, "surface_baseline.json baseline_fp mismatch or missing core fields", "Regenerate via reharn scan"
        )
        return (None, (), (err,))
    file_hashes = data.get("file_hashes")
    if not isinstance(file_hashes, dict) or not file_hashes:
        item = UncheckedItem(item="kp0_legacy_file_hashes", reason="surface_baseline.json missing file_hashes")
        return (data, (item,), ())
    return (data, (), ())


def _check_legacy_baseline_hashes(
    legacy_root: str,
    baseline_data: dict[str, object] | None,
) -> tuple[Finding, ...]:
    if baseline_data is None:
        return ()
    file_hashes = baseline_data.get("file_hashes")
    if not isinstance(file_hashes, dict) or not file_hashes:
        return ()
    live_hashes, snap_err = _snapshot_legacy_hashes(legacy_root)
    if snap_err is not None:
        return (snap_err,)
    if dict(live_hashes) != file_hashes:
        err = _blocking_finding(
            "LEGACY_ROOT_MUTATED",
            legacy_root,
            "legacy_root file_hashes differ from KP0 surface_baseline.json",
            "Restore legacy_root to its exact KP0 baseline state",
        )
        return (err,)
    return ()


def _check_legacy_git_dirty(legacy_root: str) -> tuple[Finding, ...]:
    if not os.path.exists(os.path.join(legacy_root, ".git")):
        return ()
    cmd = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", legacy_root, "status", "--porcelain"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=_GIT_TIMEOUT_SEC, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        err = _blocking_finding(
            "LEGACY_ROOT_DIRTY", legacy_root, f"git status check failed: {exc}", "Ensure legacy_root git repository is clean"
        )
        return (err,)
    if proc.returncode != 0 or proc.stdout.strip():
        err = _blocking_finding(
            "LEGACY_ROOT_DIRTY", legacy_root, "legacy_root has uncommitted git changes or git error", "Clean or restore legacy_root git working tree"
        )
        return (err,)
    return ()


def _check_legacy_integrity(
    legacy_root: str,
    baseline_data: dict[str, object] | None,
) -> tuple[Finding, ...]:
    return _check_legacy_baseline_hashes(legacy_root, baseline_data) + _check_legacy_git_dirty(legacy_root)


def _lookup_receipt_entry(
    index_data: dict[str, object],
    stage: str,
    scope_id: str,
) -> dict[str, object] | None:
    keys = (f"{stage}_{scope_id}", f"{stage}:{scope_id}")
    for key in keys:
        val = index_data.get(key)
        if isinstance(val, dict):
            return val
    nested = index_data.get("receipts")
    if isinstance(nested, dict):
        for key in keys:
            val = nested.get(key)
            if isinstance(val, dict):
                return val
    return None


def _verify_receipt_bytes(
    receipt_path: str,
    entry: dict[str, object],
) -> tuple[str | None, Finding | None]:
    if not os.path.isfile(receipt_path):
        err = _blocking_finding(
            "AUDIT_RECEIPT_MISSING", receipt_path, "Audit receipt file missing", "Record audit receipt via reharn record-audit"
        )
        return (None, err)
    expected_fp = entry.get("expected_fp")
    if not isinstance(expected_fp, str) or not expected_fp:
        err = _blocking_finding(
            "AUDIT_RECEIPT_INVALID", receipt_path, "Receipt index entry missing expected_fp", "Re-record audit receipt via reharn record-audit"
        )
        return (None, err)
    raw_bytes = _read_bytes_file(receipt_path)
    if ir_core.compute_fingerprint(raw_bytes) != expected_fp:
        err = _blocking_finding(
            "AUDIT_RECEIPT_INVALID", receipt_path, "Audit receipt SHA-256 does not match index expected_fp", "Re-record audit receipt via reharn record-audit"
        )
        return (None, err)
    return (raw_bytes.decode("utf-8", errors="strict"), None)


def _find_baseline_for_receipt(paths: dict[str, str]) -> str | None:
    meta_b = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if os.path.isfile(meta_b):
        return _read_text_file(meta_b)
    base_b = os.path.join(paths["base_dir"], "surface_baseline.json")
    if os.path.isfile(base_b):
        return _read_text_file(base_b)
    return None


def _kp1c_live_targets(
    paths: dict[str, str],
    report: ir_core.AuditReport,
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    map_path = paths["map_path"]
    if not os.path.isfile(map_path):
        err = _blocking_finding("AUDIT_RECEIPT_INVALID", map_path, "structure_map.md missing", "Restore structure_map.md")
        return ((), (), err)
    map_text = _read_text_file(map_path)
    sources: list[tuple[str, str]] = [("structure_map.md", map_text)]
    expected: list[tuple[str, str]] = [("structure_map.md", ir_core.compute_fingerprint(map_text.encode("utf-8")))]
    base_text = _find_baseline_for_receipt(paths)
    if base_text is not None:
        sources.append(("surface_baseline.json", base_text))
        if "surface_baseline.json" in dict(report.target_fingerprints):
            expected.append(("surface_baseline.json", ir_core.compute_fingerprint(base_text.encode("utf-8"))))
    return (tuple(sources), tuple(expected), None)


def _read_kp2b_live_files(
    paths: dict[str, str],
    unit_id: str,
) -> tuple[tuple[str, str, str] | None, Finding | None]:
    map_path = paths["map_path"]
    design_path = os.path.join(paths["units_dir"], unit_id, "design.md")
    test_path = os.path.join(paths["units_dir"], unit_id, "test_blind.py")
    for path, label in ((map_path, "structure_map.md"), (design_path, "design.md"), (test_path, "test_blind.py")):
        if not os.path.isfile(path):
            err = _blocking_finding("AUDIT_RECEIPT_INVALID", path, f"{label} missing for KP2b receipt verification", f"Ensure {label} exists")
            return (None, err)
    return ((_read_text_file(map_path), _read_text_file(design_path), _read_text_file(test_path)), None)


def _kp2b_live_targets(
    paths: dict[str, str], units: tuple[UnitContract, ...],
    surfaces: tuple[object, ...], unit_id: str,
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    loaded, err = _read_kp2b_live_files(paths, unit_id)
    if err is not None:
        return ((), (), err)
    map_text, design_md, test_src = loaded
    try:
        ir_defs = map_core.parse_ir_definitions(map_text)
        unit_slice = map_core.slice_unit_order(units, unit_id, ir_defs, surfaces)
    except ValueError as exc:
        err = _blocking_finding("AUDIT_RECEIPT_INVALID", unit_id, str(exc), "Ensure unit exists in structure_map.md")
        return ((), (), err)
    slice_json = json.dumps(dataclasses.asdict(unit_slice), sort_keys=True)
    sources = (
        ("structure_map.md", map_text), ("unit_slice.json", slice_json),
        ("design.md", design_md), ("test_blind.py", test_src),
    )
    expected = (
        ("slice_fp", unit_slice.slice_fp),
        ("design_fp", ir_core.compute_fingerprint(design_md.encode("utf-8"))),
        ("test_fp", ir_core.compute_fingerprint(test_src.encode("utf-8"))),
    )
    return (sources, expected, None)


def _parse_and_check_receipt_header(
    raw_text: str,
    stage: str,
    receipt_path: str,
) -> tuple[ir_core.AuditReport | None, Finding | None]:
    try:
        report = verify_core.parse_audit_report(raw_text)
    except ValueError as exc:
        err = _blocking_finding("AUDIT_RECEIPT_INVALID", receipt_path, f"Invalid AuditReport JSON: {exc}", "Re-record valid audit receipt")
        return (None, err)
    if report.scope != _RECEIPT_STAGE_SCOPES.get(stage):
        err = _blocking_finding("AUDIT_RECEIPT_INVALID", receipt_path, f"Receipt scope '{report.scope}' mismatches stage '{stage}'", "Record matching stage receipt")
        return (None, err)
    if report.verdict.upper() != "PASS":
        err = _blocking_finding("AUDIT_RECEIPT_INVALID", receipt_path, f"Receipt verdict is '{report.verdict}', expected PASS", "Pass cold audit and re-record receipt")
        return (None, err)
    return (report, None)


def _verify_receipt_report_body(
    stage: str,
    receipt_path: str,
    report: ir_core.AuditReport,
    entry: dict[str, object],
    sources: tuple[tuple[str, str], ...],
    expected_fps: tuple[tuple[str, str], ...],
) -> Finding | None:
    builder_fam = str(entry.get("builder_family", ""))
    auditor_fam = str(entry.get("auditor_family", "") or report.auditor_family)
    env, _ = verify_core.verify_auditor_report(report, sources, expected_fps, builder_fam, auditor_fam, ())
    if _has_blocking(env.findings):
        msg = env.findings[0].message
        return _blocking_finding("AUDIT_RECEIPT_INVALID", receipt_path, f"Audit receipt failed verification: {msg}", "Re-run cold audit and record-audit")
    if stage == "kp2b":
        fp_map = dict(expected_fps)
        ok_seal, seal_msg = pipeline_core.verify_kp3_audit_seal(fp_map["slice_fp"], fp_map["design_fp"], fp_map["test_fp"], report)
        if not ok_seal:
            return _blocking_finding("AUDIT_RECEIPT_INVALID", receipt_path, f"KP2b audit seal invalid: {seal_msg}", "Re-record valid KP2b receipt")
    return None


def _load_receipt_targets(
    stage: str,
    scope_id: str,
    paths: dict[str, str],
    units: tuple[UnitContract, ...],
    surfaces: tuple[object, ...],
    report: ir_core.AuditReport,
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    if stage == "kp1c":
        return _kp1c_live_targets(paths, report)
    return _kp2b_live_targets(paths, units, surfaces, scope_id)


def _read_verified_receipt_text(
    receipt_path: str,
    entry: dict[str, object],
) -> tuple[str | None, Finding | None]:
    try:
        return _verify_receipt_bytes(receipt_path, entry)
    except (UnicodeDecodeError, OSError) as exc:
        err = _blocking_finding("AUDIT_RECEIPT_INVALID", receipt_path, f"Unreadable audit receipt: {exc}", "Re-record audit receipt")
        return (None, err)


def _verify_single_receipt(
    index_data: dict[str, object], paths: dict[str, str], units: tuple[UnitContract, ...],
    surfaces: tuple[object, ...], stage: str, scope_id: str,
) -> Finding | None:
    entry = _lookup_receipt_entry(index_data, stage, scope_id)
    if entry is None:
        return _blocking_finding("AUDIT_RECEIPT_MISSING", f"{stage}:{scope_id}", f"Missing receipt index entry for {stage}:{scope_id}", "Run reharn record-audit")
    receipt_path = os.path.join(paths["metadata_dir"], "receipts", f"{stage}_{scope_id}.json")
    raw_text, byte_err = _read_verified_receipt_text(receipt_path, entry)
    if byte_err is not None:
        return byte_err
    report, hdr_err = _parse_and_check_receipt_header(raw_text, stage, receipt_path)
    if hdr_err is not None:
        return hdr_err
    sources, expected_fps, tgt_err = _load_receipt_targets(stage, scope_id, paths, units, surfaces, report)
    if tgt_err is not None:
        return tgt_err
    return _verify_receipt_report_body(stage, receipt_path, report, entry, sources, expected_fps)


def _load_receipt_index_strict(
    paths: dict[str, str],
) -> tuple[dict[str, object] | None, Finding | None]:
    index_path = os.path.join(paths["metadata_dir"], "receipts", "index.json")
    if not os.path.isfile(index_path):
        err = _blocking_finding(
            "AUDIT_RECEIPT_MISSING", index_path, "metadata/receipts/index.json missing", "Record KP1c/KP2b audit receipts via reharn record-audit"
        )
        return (None, err)
    try:
        data = json.loads(_read_text_file(index_path))
    except (ValueError, TypeError, OSError) as exc:
        err = _blocking_finding(
            "AUDIT_RECEIPT_INVALID", index_path, f"Invalid receipts/index.json: {exc}", "Re-record audit receipts via reharn record-audit"
        )
        return (None, err)
    if not isinstance(data, dict):
        err = _blocking_finding(
            "AUDIT_RECEIPT_INVALID", index_path, "receipts/index.json must be a JSON object", "Re-record audit receipts via reharn record-audit"
        )
        return (None, err)
    return (data, None)


def _verify_audit_receipts(
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    units: tuple[UnitContract, ...],
    surfaces: tuple[object, ...],
    required_units: tuple[UnitContract, ...],
) -> tuple[tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    if _opt_bool(opts, "allow_unverified_receipts"):
        item = UncheckedItem(
            item="audit_receipt_custody",
            reason="explicitly bypassed via --allow-unverified-receipts",
        )
        return ((item,), ())
    index_data, idx_err = _load_receipt_index_strict(paths)
    if idx_err is not None:
        return ((), (idx_err,))
    findings: list[Finding] = []
    required_pairs = [("kp1c", "map")] + [("kp2b", u.unit_id) for u in required_units]
    for stage, scope_id in required_pairs:
        err = _verify_single_receipt(index_data, paths, units, surfaces, stage, scope_id)
        if err is not None:
            findings.append(err)
    return ((), tuple(findings))


def _write_baseline_artifact(
    paths: dict[str, str],
    legacy_root: str,
    baseline_json: str,
) -> Finding | None:
    meta_dir = paths["metadata_dir"]
    if _is_inside(legacy_root, meta_dir):
        return _blocking_finding(
            "INVALID_METADATA_PATH",
            meta_dir,
            "metadata_dir must be outside legacy_root",
            "Choose a --run-dir outside legacy_root",
        )
    repo_io.write_atomic_text(os.path.join(meta_dir, "surface_baseline.json"), baseline_json)
    return None


def _scan_rc_to_finding(rc: int) -> Finding | None:
    if rc == 0:
        return None
    if rc == 124:
        return _blocking_finding(
            "SCAN_TESTS_TIMEOUT",
            "scan",
            "Scan tests timed out",
            "Check slow or hanging tests in isolated run",
        )
    return _blocking_finding(
        "SCAN_TESTS_FAILED",
        "scan",
        f"Scan tests failed with exit code {rc}",
        "Inspect failing tests locally before proceeding",
    )


def _has_pre_exec_error(findings: tuple[Finding, ...]) -> bool:
    for fnd in findings:
        if fnd.code in ("INVALID_TEST_CMD", "SANDBOX_MOUNT_ERROR"):
            return True
    return False


def _zone_test_failed_without_mock(rc: int, trace: ProbeTrace) -> bool:
    if rc != 0 or trace.exit_code != 0:
        return True
    return trace.fault_origin != "none" or trace.cases_failed != 0


def _zone_blind_findings(
    unit_id: str,
    rc: int,
    trace: ProbeTrace,
    extra_f: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = list(extra_f)
    if trace.internal_mock:
        findings.append(
            _blocking_finding(
                "MOCK_CUT", unit_id,
                "Internal mocking of cut module detected during blind test",
                "Remove mocks targeting the unit under test",
            )
        )
    if _zone_test_failed_without_mock(rc, trace) and not _has_pre_exec_error(extra_f):
        findings.append(
            _blocking_finding(
                "BLIND_TEST_FAILED", unit_id,
                f"blind suite failed with exit code {rc}",
                "Inspect unit implementation against design.md",
            )
        )
    return tuple(findings)


def _make_sandbox_ctx(
    driver: object,
    driver_name: str,
    legacy_root: str,
    work_dir: str,
    target_venv: str | None,
    python_exe: str,
    test_runner: str,
    stage: str,
    unit_id: str | None,
) -> dict[str, object]:
    return {
        "driver": driver,
        "driver_name": driver_name,
        "legacy_root": legacy_root,
        "work_dir": work_dir,
        "target_venv": target_venv,
        "python_exe": python_exe,
        "test_runner": test_runner,
        "stage": stage,
        "unit_id": unit_id,
    }


def _default_zone_meta(spot_table: ir_core.SpotTable) -> dict[str, object]:
    total = len(spot_table.spots)
    return {"spot_count": total, "hit_count": 0, "dark_count": total, "live_files": []}


def _run_repo_scan_cmd(
    legacy_root: str, paths: dict[str, str], opts: tuple[tuple[str, str], ...],
    toolchain_supply: object | None, spot_table: ir_core.SpotTable, test_cmd: str,
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    zone_meta = _default_zone_meta(spot_table)
    empty_plan = _empty_baseline_test_plan("auto")
    driver, driver_name, sb_unchecked, sb_err = _resolve_sandbox_driver(_opt_bool(opts, "allow_unsandboxed"))
    if sb_err is not None:
        return (zone_meta, (("zone_skipped", "true"),), sb_unchecked, (sb_err,), 0, empty_plan)
    with tempfile.TemporaryDirectory() as tmp_dir:
        _copy_tree_isolated(legacy_root, tmp_dir)
        ctx = _make_sandbox_ctx(driver, driver_name, legacy_root, tmp_dir, _resolve_target_venv(opts), paths["python_exe"], "auto", "scan", None)
        rc, extra_f = _run_cmd_in_sandbox(ctx, toolchain_supply, test_cmd)
    findings: list[Finding] = list(extra_f)
    if rc != 0 and not _has_pre_exec_error(extra_f):
        rc_err = _scan_rc_to_finding(rc)
        if rc_err is not None:
            findings.append(rc_err)
    return (zone_meta, (("zone_skipped", "true"),), sb_unchecked, tuple(findings), 0, empty_plan)


def _build_zone_meta(spot_table: ir_core.SpotTable, chain_lock: ir_core.ChainLock) -> tuple[dict[str, object], list[str]]:
    hit_spots = _compute_hit_spots(spot_table, chain_lock)
    live_files = _extract_live_files(spot_table, hit_spots)
    meta: dict[str, object] = {
        "spot_count": len(spot_table.spots),
        "hit_count": len(hit_spots),
        "dark_count": len(chain_lock.dark_spots),
        "live_files": live_files,
    }
    return (meta, live_files)


def _serialize_test_plan(plan: TestDiscoveryPlan, test_runner: str) -> dict[str, object]:
    return {
        "test_paths": list(plan.test_paths),
        "doctest_paths": list(plan.doctest_paths),
        "extra_args": list(plan.extra_args),
        "test_runner": test_runner,
    }


def _run_repo_scan_zone_paths(
    legacy_root: str, paths: dict[str, str], opts: tuple[tuple[str, str], ...],
    test_supply: object, toolchain_supply: object | None, spot_table: ir_core.SpotTable,
    selected: tuple[str, ...], test_runner: str,
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    plan = TestDiscoveryPlan(test_paths=selected, doctest_paths=(), runner_hint=test_runner, config_files=(), extra_args=())
    plan_dict = _serialize_test_plan(plan, test_runner)
    driver, driver_name, sb_unchecked, sb_err = _resolve_sandbox_driver(_opt_bool(opts, "allow_unsandboxed"))
    if sb_err is not None:
        return (_default_zone_meta(spot_table), (), sb_unchecked, (sb_err,), 0, plan_dict)
    with tempfile.TemporaryDirectory() as tmp_dir:
        _copy_tree_isolated(legacy_root, tmp_dir)
        ctx = _make_sandbox_ctx(driver, driver_name, legacy_root, tmp_dir, _resolve_target_venv(opts), paths["python_exe"], test_runner, "scan", None)
        rc, trace, chain_lock, extra_f = _run_zone_in_sandbox(ctx, test_supply, toolchain_supply, spot_table, (), plan, ())
    zone_meta, live_files = _build_zone_meta(spot_table, chain_lock)
    extra_d = _zone_scan_extra_details(int(zone_meta["hit_count"]), int(zone_meta["dark_count"]), live_files)
    passed_count = 0
    if _zone_run_passed(rc, trace):
        passed_count = trace.cases_passed
    return (zone_meta, extra_d, sb_unchecked, _zone_scan_findings(rc, trace, extra_f), passed_count, plan_dict)


def _zone_scan_extra_details(
    hit_count: int,
    dark_count: int,
    live_files: list[str],
) -> tuple[tuple[str, str], ...]:
    return (
        ("zone_hit_count", str(hit_count)),
        ("zone_dark_count", str(dark_count)),
        ("live_files", ",".join(live_files)),
    )


def _zone_scan_findings(
    rc: int,
    trace: ProbeTrace,
    extra_f: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = list(extra_f)
    if not _zone_run_passed(rc, trace) and not _has_pre_exec_error(extra_f):
        fail_rc = rc
        if fail_rc == 0:
            fail_rc = 1
        rc_err = _scan_rc_to_finding(fail_rc)
        if rc_err is not None:
            findings.append(rc_err)
    return tuple(findings)


def _run_repo_scan_tests(
    legacy_root: str,
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    test_supply: object,
    toolchain_supply: object | None,
    spot_table: ir_core.SpotTable,
    test_runner: str,
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    if _has_opt(opts, "test_cmd"):
        return _run_repo_scan_cmd(legacy_root, paths, opts, toolchain_supply, spot_table, _get_opt(opts, "test_cmd"))
    test_paths_raw = _get_opt(opts, "test_paths")
    if not test_paths_raw:
        return (_default_zone_meta(spot_table), (), (), (), 0, _empty_baseline_test_plan(test_runner))
    excluded = set(_split_csv(_get_opt(opts, "exclude_tests")))
    selected = tuple(p for p in _split_csv(test_paths_raw) if p not in excluded)
    if not selected:
        return (_default_zone_meta(spot_table), (), (), (), 0, _empty_baseline_test_plan(test_runner))
    return _run_repo_scan_zone_paths(legacy_root, paths, opts, test_supply, toolchain_supply, spot_table, selected, test_runner)


def _repo_scan_details(
    lang_id: str,
    code_count: int,
    env_count: int,
    opts: tuple[tuple[str, str], ...],
    hotspot_details: tuple[tuple[str, str], ...],
    zone_meta: dict[str, object],
    extra_details: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    base = (
        ("lang", lang_id),
        ("py_file_count", str(code_count)),
        ("env_signal_count", str(env_count)),
        ("pty_skipped", _get_opt(opts, "exclude_tests")),
    )
    zone_counts = (
        ("spot_count", str(zone_meta["spot_count"])),
        ("hit_count", str(zone_meta["hit_count"])),
        ("dark_count", str(zone_meta["dark_count"])),
    )
    return base + hotspot_details + zone_counts + extra_details


def _execute_repo_scan(
    legacy_root: str, lang_id: str, ports: tuple[object, object, object], test_runner: str,
    opts: tuple[tuple[str, str], ...], as_json: bool,
) -> tuple[FactEnvelope, str]:
    adapter, test_supply, toolchain_supply = ports
    paths = _resolve_paths(legacy_root, opts)
    snapshot, snap_err = _safe_snapshot(legacy_root)
    if snap_err is not None:
        return _fail_receipt("scan", "local_gates.scan", snap_err, as_json)
    code_files = _filter_py_files(snapshot.files)
    spot_table, metrics, load_events, obs_unchecked = adapter.observe_legacy(code_files)
    inv = adapter.extract_public_surface(code_files, _find_pyproject_text(snapshot.files))
    env_signals = adapter.extract_static_env(code_files, ())
    hotspot_obj, hotspot_details = _extract_static_hotspots(metrics, load_events, env_signals)
    zone_meta, extra_details, sb_unchecked, test_f, base_cnt, base_plan = _run_repo_scan_tests(
        legacy_root, paths, opts, test_supply, toolchain_supply, spot_table, test_runner
    )
    baseline_json = _build_baseline_json(
        lang_id, len(code_files), inv.exports, len(env_signals),
        snapshot.file_hashes, hotspot_obj, zone_meta, base_cnt, base_plan,
    )
    findings = _merge_scan_findings(paths, legacy_root, baseline_json, test_f)
    details = _repo_scan_details(lang_id, len(code_files), len(env_signals), opts, hotspot_details, zone_meta, extra_details)
    return _seal_and_format("scan", "local_gates.scan", details, obs_unchecked + sb_unchecked, findings, as_json)


def _merge_scan_findings(
    paths: dict[str, str],
    legacy_root: str,
    baseline_json: str,
    test_findings: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    write_err = _write_baseline_artifact(paths, legacy_root, baseline_json)
    if write_err is not None:
        findings.append(write_err)
    findings.extend(test_findings)
    return tuple(findings)


def _resolve_unit_scan_source(unit_file: str, overlay_dir: str, legacy_root: str) -> str:
    overlay_path = os.path.join(overlay_dir, unit_file)
    if os.path.isfile(overlay_path):
        return overlay_path
    legacy_path = os.path.join(legacy_root, unit_file)
    if os.path.isfile(legacy_path):
        return legacy_path
    return ""


def _gate_blind_test_ast(
    adapter: object,
    unit: UnitContract,
    test_source: str,
) -> tuple[Finding, ...]:
    return adapter.validate_blind_test_ast(
        test_source,
        (_file_to_module_name(unit.file),),
        unit.allowed_env,
    )


def _unit_scan_details(
    unit_id: str,
    lang_id: str,
    test_runner: str,
    hotspot_details: tuple[tuple[str, str], ...],
    spot_table: ir_core.SpotTable,
    chain_lock: ir_core.ChainLock,
) -> tuple[tuple[str, str], ...]:
    hit_spots = _compute_hit_spots(spot_table, chain_lock)
    live_files = _extract_live_files(spot_table, hit_spots)
    return (
        ("unit_id", unit_id),
        ("lang", lang_id),
        ("test_runner", test_runner),
        *hotspot_details,
        ("spot_count", str(len(spot_table.spots))),
        ("hit_count", str(len(hit_spots))),
        ("dark_count", str(len(chain_lock.dark_spots))),
        ("zone_hit_count", str(len(hit_spots))),
        ("zone_dark_count", str(len(chain_lock.dark_spots))),
        ("live_files", ",".join(live_files)),
    )


def _run_unit_scan_in_sandbox(
    legacy_root: str, paths: dict[str, str], opts: tuple[tuple[str, str], ...],
    ports: tuple[object, object, object], unit: UnitContract, spot_table: ir_core.SpotTable,
    blind_path: str, test_runner: str,
) -> tuple[ir_core.ChainLock | None, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    adapter, test_supply, toolchain_supply = ports
    test_source = _read_text_file(blind_path)
    ast_f = _gate_blind_test_ast(adapter, unit, test_source)
    if _has_blocking(ast_f):
        return (None, (), ast_f)
    driver, driver_name, sb_unchecked, sb_err = _resolve_sandbox_driver(_opt_bool(opts, "allow_unsandboxed"))
    if sb_err is not None:
        return (None, sb_unchecked, (sb_err,))
    with tempfile.TemporaryDirectory() as merged_dir:
        _copy_tree_isolated(legacy_root, merged_dir)
        if os.path.isdir(paths["overlay_dir"]):
            _copy_tree_isolated(paths["overlay_dir"], merged_dir)
        staged_path = test_supply.stage_blind_test_path(merged_dir, unit.unit_id, "test_blind.py")
        repo_io.write_atomic_text(staged_path, test_source)
        plan = TestDiscoveryPlan(test_paths=(staged_path,), doctest_paths=(), runner_hint=test_runner, config_files=(), extra_args=("--noconftest",))
        ctx = _make_sandbox_ctx(driver, driver_name, legacy_root, merged_dir, _resolve_target_venv(opts), paths["python_exe"], test_runner, "scan", unit.unit_id)
        rc, trace, chain_lock, extra_f = _run_zone_in_sandbox(ctx, test_supply, toolchain_supply, spot_table, (_file_to_module_name(unit.file),), plan, ())
    return (chain_lock, sb_unchecked, _zone_blind_findings(unit.unit_id, rc, trace, extra_f))


def _prepare_unit_scan(
    legacy_root: str,
    paths: dict[str, str],
    unit_opt: str,
) -> tuple[UnitContract | None, str, str, Finding | None]:
    if not _are_disjoint(paths["overlay_dir"], legacy_root):
        err = _blocking_finding(
            "OVERLAY_DISJOINT_VIOLATION", paths["overlay_dir"], "overlay_dir must be disjoint from legacy_root", "Pass an --overlay directory outside legacy_root"
        )
        return (None, "", "", err)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return (None, "", "", map_err)
    matched = _find_unit_by_id(parsed[4], unit_opt)
    if not matched:
        return (None, "", "", _blocking_finding("UNKNOWN_UNIT", unit_opt, "unit not in map", "Check --unit"))
    unit = matched[0]
    src_path = _resolve_unit_scan_source(unit.file, paths["overlay_dir"], legacy_root)
    if not src_path:
        return (None, "", "", _blocking_finding("UNIT_FILE_MISSING", unit.file, "unit file missing", "Build unit"))
    blind_path = os.path.join(paths["units_dir"], unit.unit_id, "test_blind.py")
    if not os.path.isfile(blind_path):
        err = _blocking_finding("MISSING_BLIND_SUITE", unit.unit_id, "blind test suite missing", f"Create units/{unit.unit_id}/test_blind.py")
        return (None, "", "", err)
    return (unit, src_path, blind_path, None)


def _execute_unit_scan(
    legacy_root: str,
    lang_id: str,
    ports: tuple[object, object, object],
    unit_opt: str,
    test_runner: str,
    opts: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    adapter = ports[0]
    paths = _resolve_paths(legacy_root, opts)
    unit, src_path, blind_path, prep_err = _prepare_unit_scan(legacy_root, paths, unit_opt)
    if prep_err is not None:
        return _fail_receipt("scan", "local_gates.scan", prep_err, as_json)
    code_files = ((unit.file, _read_text_file(src_path)),)
    spot_table, metrics, load_events, obs_unchecked = adapter.observe_legacy(code_files)
    env_signals = adapter.extract_static_env(code_files, ())
    _, hotspot_details = _extract_static_hotspots(metrics, load_events, env_signals)
    chain_lock, sb_unchecked, findings = _run_unit_scan_in_sandbox(
        legacy_root, paths, opts, ports, unit, spot_table, blind_path, test_runner
    )
    if chain_lock is None:
        return _seal_and_format("scan", "local_gates.scan", (), obs_unchecked + sb_unchecked, findings, as_json)
    details = _unit_scan_details(unit.unit_id, lang_id, test_runner, hotspot_details, spot_table, chain_lock)
    return _seal_and_format("scan", "local_gates.scan", details, obs_unchecked + sb_unchecked, findings, as_json)


def _resolve_scan_defaults(lang: str, unit_opt: str) -> tuple[str, str]:
    lang_id = lang
    if not lang_id:
        lang_id = "python"
    default_runner = "auto"
    if unit_opt:
        default_runner = "unittest"
    return (lang_id, default_runner)


def run_local_scan(
    legacy_root: str,
    lang: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    if not os.path.isdir(legacy_root):
        missing = _blocking_finding(
            "LEGACY_ROOT_NOT_FOUND", legacy_root, "legacy_root not found", "Pass an existing repo"
        )
        return _fail_receipt("scan", "local_gates.scan", missing, as_json)
    unit_opt = _get_opt(opts, "unit")
    lang_id, default_runner = _resolve_scan_defaults(lang, unit_opt)
    test_runner, runner_err = _resolve_test_runner(opts, default_runner)
    if runner_err is not None:
        return _fail_receipt("scan", "local_gates.scan", runner_err, as_json)
    adapter, test_supply, toolchain_supply, port_err = _safe_get_lang_ports(lang_id)
    if port_err is not None:
        return _fail_receipt("scan", "local_gates.scan", port_err, as_json)
    ports = (adapter, test_supply, toolchain_supply)
    if unit_opt:
        return _execute_unit_scan(legacy_root, lang_id, ports, unit_opt, test_runner, opts, as_json)
    return _execute_repo_scan(legacy_root, lang_id, ports, test_runner, opts, as_json)


def _load_parsed_map(
    map_path: str,
) -> tuple[tuple[TargetPolicy, object, RepoCutPlan, tuple[object, ...], tuple[UnitContract, ...]] | None, Finding | None]:
    if not os.path.isfile(map_path):
        finding = _blocking_finding(
            "MAP_NOT_FOUND", map_path, "structure_map.md not found", "Provide valid --map path"
        )
        return (None, finding)
    try:
        parsed = map_core.parse_structure_map(_read_text_file(map_path))
        return (parsed, None)
    except Exception as exc:
        finding = _blocking_finding(
            "MAP_PARSE_ERROR", map_path, str(exc), "Fix structure_map.md syntax"
        )
        return (None, finding)


def _check_unit_static(
    adapter: object,
    unit: UnitContract,
    policy: TargetPolicy,
    src_root: str,
) -> tuple[Finding, ...]:
    src_path = os.path.join(src_root, unit.file)
    if not os.path.isfile(src_path):
        return (_blocking_finding("UNIT_FILE_MISSING", unit.file, "unit file missing", "Build unit"),)
    code_files = ((unit.file, _read_text_file(src_path)),)
    whitelists = ((unit.file, unit.allowed_meta_imports),)
    _, metrics, load_events, parse_findings = adapter.parse_and_map(code_files, whitelists, policy)
    comp_findings = map_to_env_core.check_complexity_and_purity(metrics, load_events, unit, policy)
    env_signals = adapter.extract_static_env(code_files, ())
    env_findings = map_to_env_core.verify_static_env((unit,), env_signals)
    return parse_findings + comp_findings + env_findings


def _unit_spot_table(adapter: object, unit_file: str, src_root: str) -> ir_core.SpotTable:
    src_path = os.path.join(src_root, unit_file)
    if not os.path.isfile(src_path):
        return ir_core.SpotTable(spots=())
    spot_table, _, _, _ = adapter.observe_legacy(((unit_file, _read_text_file(src_path)),))
    return spot_table


def _is_cut_unit_in_overlay(unit: UnitContract, overlay_dir: str) -> bool:
    if unit.cut_scope not in _ACTIVE_SCOPES:
        return False
    return os.path.isfile(os.path.join(overlay_dir, unit.file))


def _find_unit_by_id(units: tuple[UnitContract, ...], unit_id: str) -> tuple[UnitContract, ...]:
    for unit in units:
        if unit.unit_id == unit_id:
            return (unit,)
    return ()


def _select_kp3_units(
    units: tuple[UnitContract, ...],
    unit_opt: str,
    overlay_dir: str,
) -> tuple[tuple[UnitContract, ...], Finding | None]:
    if unit_opt:
        matched = _find_unit_by_id(units, unit_opt)
        if matched:
            return (matched, None)
        return ((), _blocking_finding("UNKNOWN_UNIT", unit_opt, "unit not in map", "Check --unit"))
    present = tuple(u for u in units if _is_cut_unit_in_overlay(u, overlay_dir))
    if present:
        return (present, None)
    err = _blocking_finding("NO_OVERLAY_UNITS", overlay_dir, "no cut units in overlay", "Check --overlay")
    return ((), err)


def _stage_and_build_blind_plan(
    test_supply: object,
    work_dir: str,
    unit_id: str,
    test_source: str,
    test_runner: str,
) -> TestDiscoveryPlan:
    staged_path = test_supply.stage_blind_test_path(work_dir, unit_id, "test_blind.py")
    repo_io.write_atomic_text(staged_path, test_source)
    return TestDiscoveryPlan(
        test_paths=(staged_path,), doctest_paths=(), runner_hint=test_runner,
        config_files=(), extra_args=("--noconftest",),
    )


def _run_blind_zone_in_dir(
    sandbox_cfg: dict[str, object], ports: tuple[object, object, object], unit: UnitContract,
    spot_table: ir_core.SpotTable, work_dir: str, units_dir: str,
) -> tuple[tuple[Finding, ...], int, int, int, int]:
    adapter, test_supply, toolchain_supply = ports
    blind_path = os.path.join(units_dir, unit.unit_id, "test_blind.py")
    if not os.path.isfile(blind_path):
        err = _blocking_finding("MISSING_BLIND_SUITE", unit.unit_id, "blind test suite missing", f"Create units/{unit.unit_id}/test_blind.py")
        return ((err,), 0, 0, 0, len(spot_table.spots))
    test_source = _read_text_file(blind_path)
    ast_f = _gate_blind_test_ast(adapter, unit, test_source)
    if _has_blocking(ast_f):
        return (ast_f, 0, 1, 0, len(spot_table.spots))
    plan = _stage_and_build_blind_plan(test_supply, work_dir, unit.unit_id, test_source, str(sandbox_cfg["test_runner"]))
    ctx = dict(sandbox_cfg)
    ctx["work_dir"] = work_dir
    ctx["unit_id"] = unit.unit_id
    rc, trace, chain_lock, extra_f = _run_zone_in_sandbox(ctx, test_supply, toolchain_supply, spot_table, (_file_to_module_name(unit.file),), plan, ())
    zone_f = zone_chain_core.verify_zero_dark_and_mocks(chain_lock, spot_table)
    findings = _zone_blind_findings(unit.unit_id, rc, trace, extra_f) + zone_f
    hit_count = len(_compute_hit_spots(spot_table, chain_lock))
    if _zone_run_passed(rc, trace) and not _has_blocking(zone_f):
        return (findings, 1, 0, hit_count, len(chain_lock.dark_spots))
    return (findings, 0, 1, hit_count, len(chain_lock.dark_spots))


def _check_kp1_preserve_hashes(cut_plan: RepoCutPlan) -> tuple[Finding, ...]:
    hash_map = dict(cut_plan.preserve_hashes)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for entry in cut_plan.entries:
        if entry.cut_scope == "preserve" and not hash_map.get(entry.path, "").strip():
            key = ("PRESERVE_HASH_MISSING", entry.path)
            seen.add(key)
            findings.append(
                _blocking_finding(
                    "PRESERVE_HASH_MISSING",
                    entry.path,
                    f"Preserved file missing SHA-256 in preserve_hashes: {entry.path}",
                    "Add the KP0 SHA-256 hash under [repo_cut.preserve_hashes]",
                )
            )
    for fnd in map_to_env_core.verify_preserve_hashes(cut_plan, cut_plan.preserve_hashes):
        if (fnd.code, fnd.pointer) not in seen:
            seen.add((fnd.code, fnd.pointer))
            findings.append(fnd)
    return tuple(findings)


def _gate_kp1(
    _legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    paths: dict[str, str],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    parsed, err = _load_parsed_map(paths["map_path"])
    if err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp1", err, as_json)
    _, tier_policy, cut_plan, _, units = parsed
    findings = map_core.validate_unit_dag(tier_policy, units) + _check_kp1_preserve_hashes(cut_plan)
    active_ids = [u.unit_id for u in units if u.cut_scope in _ACTIVE_SCOPES]
    details = (
        ("stage", "kp1"),
        ("unit_count", str(len(units))),
        ("active_units", ",".join(active_ids)),
    )
    return _seal_and_format("gate", "local_gates.gate.kp1", details, (), findings, as_json)


def _run_kp3_unit_check(
    ports: tuple[object, object, object],
    unit: UnitContract,
    policy: TargetPolicy,
    legacy_root: str,
    paths: dict[str, str],
    sandbox_cfg: dict[str, object],
) -> tuple[tuple[Finding, ...], int, int, int, int]:
    adapter = ports[0]
    static_f = _check_unit_static(adapter, unit, policy, paths["overlay_dir"])
    spot_table = _unit_spot_table(adapter, unit.file, paths["overlay_dir"])
    with tempfile.TemporaryDirectory() as merged_dir:
        _copy_tree_isolated(legacy_root, merged_dir)
        _copy_tree_isolated(paths["overlay_dir"], merged_dir)
        blind_f, passed, failed, hits, darks = _run_blind_zone_in_dir(
            sandbox_cfg, ports, unit, spot_table, merged_dir, paths["units_dir"]
        )
    return (static_f + blind_f, passed, failed, hits, darks)


def _kp3_details(
    selected: tuple[UnitContract, ...],
    passed: int,
    failed: int,
    stripped: int,
    hits: int,
    darks: int,
) -> tuple[tuple[str, str], ...]:
    return (
        ("stage", "kp3"),
        ("checked_units", ",".join(u.unit_id for u in selected)),
        ("blind_passed", str(passed)),
        ("blind_failed", str(failed)),
        ("pycache_stripped", str(stripped)),
        ("zone_hit_count", str(hits)),
        ("zone_dark_count", str(darks)),
    )


def _run_pre_gate_guards(
    legacy_root: str,
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    units: tuple[UnitContract, ...],
    surfaces: tuple[object, ...],
    required_units: tuple[UnitContract, ...],
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    baseline_data, base_unch, base_f = _load_verified_baseline(paths)
    legacy_f = _check_legacy_integrity(legacy_root, baseline_data)
    rcpt_unch, rcpt_f = _verify_audit_receipts(paths, opts, units, surfaces, required_units)
    return (baseline_data, base_unch + rcpt_unch, base_f + legacy_f + rcpt_f)


def _execute_kp3_units(
    legacy_root: str, parsed: tuple, selected: tuple[UnitContract, ...], paths: dict[str, str],
    opts: tuple[tuple[str, str], ...], stripped: int, test_runner: str, as_json: bool,
) -> tuple[FactEnvelope, str]:
    policy, _, _, surfaces, units = parsed
    _, pre_unch, pre_f = _run_pre_gate_guards(legacy_root, paths, opts, units, surfaces, selected)
    adapter, test_supply, toolchain_supply, port_err = _safe_get_lang_ports(policy.lang or "python")
    if port_err is not None:
        return _seal_and_format("gate", "local_gates.gate.kp3", _kp3_details(selected, 0, 0, stripped, 0, 0), pre_unch, pre_f + (port_err,), as_json)
    driver, driver_name, sb_unchecked, sb_err = _resolve_sandbox_driver(_opt_bool(opts, "allow_unsandboxed"))
    if sb_err is not None:
        return _seal_and_format("gate", "local_gates.gate.kp3", _kp3_details(selected, 0, 0, stripped, 0, 0), pre_unch + sb_unchecked, pre_f + (sb_err,), as_json)
    sandbox_cfg = _make_sandbox_ctx(
        driver, driver_name, legacy_root, "", _resolve_target_venv(opts), paths["python_exe"], test_runner, "kp3", None
    )
    u_f, passed, failed, hits, darks = _collect_kp3_results(
        (adapter, test_supply, toolchain_supply), selected, policy, legacy_root, paths, sandbox_cfg
    )
    details = _kp3_details(selected, passed, failed, stripped, hits, darks)
    return _seal_and_format("gate", "local_gates.gate.kp3", details, pre_unch + sb_unchecked, pre_f + u_f, as_json)


def _collect_kp3_results(
    ports: tuple[object, object, object],
    selected: tuple[UnitContract, ...],
    policy: TargetPolicy,
    legacy_root: str,
    paths: dict[str, str],
    sandbox_cfg: dict[str, object],
) -> tuple[tuple[Finding, ...], int, int, int, int]:
    findings: list[Finding] = []
    passed = 0
    failed = 0
    hits = 0
    darks = 0
    for unit in selected:
        u_f, u_p, u_fl, u_h, u_d = _run_kp3_unit_check(
            ports, unit, policy, legacy_root, paths, sandbox_cfg
        )
        findings.extend(u_f)
        passed += u_p
        failed += u_fl
        hits += u_h
        darks += u_d
    return (tuple(findings), passed, failed, hits, darks)


def _gate_kp3(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    paths: dict[str, str],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    stripped, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", map_err, as_json)
    test_runner, runner_err = _resolve_test_runner(opts, "auto")
    if runner_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", runner_err, as_json)
    selected, sel_err = _select_kp3_units(parsed[4], _get_opt(opts, "unit"), paths["overlay_dir"])
    if sel_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", sel_err, as_json)
    return _execute_kp3_units(legacy_root, parsed, selected, paths, opts, stripped, test_runner, as_json)


def _check_kp4_surface_snaps(
    adapter: object,
    leg_snap: ir_core.RepoSnapshot,
    tgt_snap: ir_core.RepoSnapshot,
    cut_plan: RepoCutPlan,
    surfaces: tuple[object, ...],
) -> tuple[Finding, ...]:
    leg_inv = adapter.extract_public_surface(
        _filter_non_test_py_files(leg_snap.files), _find_pyproject_text(leg_snap.files)
    )
    tgt_inv = adapter.extract_public_surface(
        _filter_non_test_py_files(tgt_snap.files), _find_pyproject_text(tgt_snap.files)
    )
    diff = map_to_env_core.compute_public_surface_diff(leg_inv, tgt_inv)
    return map_to_env_core.verify_public_surface_diff(diff, cut_plan, surfaces)


def _check_kp4_handoffs(
    adapter: object,
    units: tuple[UnitContract, ...],
    target_files: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    file_map = dict(target_files)
    all_irs: list[object] = []
    for unit in units:
        src = file_map.get(unit.file)
        if src is None:
            continue
        top_sigs = _extract_top_level_sigs(src)
        all_irs.extend(adapter.extract_signature_ir(unit.unit_id, top_sigs))
    return map_core.check_cross_unit_handoffs(units, tuple(all_irs))


def _check_kp4_structural(
    adapter: object,
    leg_snap: ir_core.RepoSnapshot,
    tgt_snap: ir_core.RepoSnapshot,
    parsed: tuple,
) -> tuple[Finding, ...]:
    _, tier_policy, cut_plan, surfaces, units = parsed
    findings: list[Finding] = []
    findings.extend(map_core.validate_unit_dag(tier_policy, units))
    link_graph = adapter.extract_links(_filter_py_files(tgt_snap.files))
    findings.extend(map_to_env_core.verify_registered_files_and_signatures(units, link_graph))
    findings.extend(_check_kp4_handoffs(adapter, units, tgt_snap.files))
    findings.extend(_check_kp4_surface_snaps(adapter, leg_snap, tgt_snap, cut_plan, surfaces))
    return tuple(findings)


def _kp4_snapshot_pair(
    legacy_root: str,
    target_root: str,
) -> tuple[ir_core.RepoSnapshot | None, ir_core.RepoSnapshot | None, tuple[Finding, ...]]:
    leg_snap, leg_err = _safe_snapshot(legacy_root)
    if leg_err is not None:
        return (None, None, (leg_err,))
    tgt_snap, tgt_err = _safe_snapshot(target_root)
    if tgt_err is not None:
        return (leg_snap, None, (tgt_err,))
    return (leg_snap, tgt_snap, ())


def _run_one_kp4_unit(
    ports: tuple[object, object, object],
    unit: UnitContract,
    policy: TargetPolicy,
    target_root: str,
    paths: dict[str, str],
    sandbox_cfg: dict[str, object],
) -> tuple[tuple[Finding, ...], int, int, int, int]:
    adapter = ports[0]
    static_f = _check_unit_static(adapter, unit, policy, target_root)
    spot_table = _unit_spot_table(adapter, unit.file, target_root)
    with tempfile.TemporaryDirectory() as unit_work_dir:
        _copy_tree_isolated(target_root, unit_work_dir)
        b_f, b_p, b_fl, b_h, b_d = _run_blind_zone_in_dir(
            sandbox_cfg, ports, unit, spot_table, unit_work_dir, paths["units_dir"]
        )
    return (static_f + b_f, b_p, b_fl, b_h, b_d)


def _run_kp4_unit_checks(
    ports: tuple[object, object, object],
    units: tuple[UnitContract, ...],
    policy: TargetPolicy,
    target_root: str,
    paths: dict[str, str],
    sandbox_cfg: dict[str, object],
) -> tuple[tuple[Finding, ...], int, int, int, int]:
    findings: list[Finding] = []
    passed = 0
    failed = 0
    hits = 0
    darks = 0
    for unit in units:
        if unit.cut_scope not in _ACTIVE_SCOPES:
            continue
        u_f, b_p, b_fl, b_h, b_d = _run_one_kp4_unit(
            ports, unit, policy, target_root, paths, sandbox_cfg
        )
        findings.extend(u_f)
        passed += b_p
        failed += b_fl
        hits += b_h
        darks += b_d
    return (tuple(findings), passed, failed, hits, darks)


def _str_tuple_from_obj(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(item for item in raw if isinstance(item, str))


def _resolve_replay_runner(plan_obj: dict[str, object], fallback_runner: str) -> str:
    runner = plan_obj.get("test_runner")
    if isinstance(runner, str) and runner in _VALID_TEST_RUNNERS:
        return runner
    return fallback_runner


def _positive_int_or_zero(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return 0
    return value


def _extract_replay_plan(
    baseline_data: dict[str, object] | None,
    fallback_runner: str,
) -> tuple[int, TestDiscoveryPlan | None, str]:
    if baseline_data is None:
        return (0, None, fallback_runner)
    count = _positive_int_or_zero(baseline_data.get("baseline_test_count"))
    plan_obj = baseline_data.get("baseline_test_plan")
    if count <= 0 or not isinstance(plan_obj, dict):
        return (0, None, fallback_runner)
    t_paths = _str_tuple_from_obj(plan_obj.get("test_paths"))
    d_paths = _str_tuple_from_obj(plan_obj.get("doctest_paths"))
    if not t_paths and not d_paths:
        return (0, None, fallback_runner)
    e_args = _str_tuple_from_obj(plan_obj.get("extra_args"))
    runner = _resolve_replay_runner(plan_obj, fallback_runner)
    plan = TestDiscoveryPlan(test_paths=t_paths, doctest_paths=d_paths, runner_hint=runner, config_files=(), extra_args=e_args)
    return (count, plan, runner)


def _replay_kp4_baseline_tests(
    target_root: str,
    baseline_data: dict[str, object] | None,
    sandbox_cfg: dict[str, object],
    ports: tuple[object, object, object],
) -> tuple[tuple[Finding, ...], tuple[UncheckedItem, ...], tuple[tuple[str, str], ...]]:
    fallback_runner = str(sandbox_cfg["test_runner"])
    base_cnt, plan, runner = _extract_replay_plan(baseline_data, fallback_runner)
    if plan is None:
        item = UncheckedItem(item="test_count_regression", reason="No structured KP0 baseline_test_count available")
        return ((), (item,), ())
    _, test_supply, toolchain_supply = ports
    with tempfile.TemporaryDirectory() as replay_dir:
        _copy_tree_isolated(target_root, replay_dir)
        ctx = dict(sandbox_cfg)
        ctx["work_dir"] = replay_dir
        ctx["test_runner"] = runner
        ctx["unit_id"] = None
        rc, trace, _, extra_f = _run_zone_in_sandbox(ctx, test_supply, toolchain_supply, ir_core.SpotTable(spots=()), (), plan, ())
    post_passed = 0
    if _zone_run_passed(rc, trace):
        post_passed = trace.cases_passed
    reg_f = zone_chain_core.verify_test_count_preserved(base_cnt, post_passed, target_root)
    details = (("baseline_test_count", str(base_cnt)), ("post_test_count", str(post_passed)))
    return (extra_f + reg_f, (), details)


def _bool_str(flag: bool) -> str:
    if flag:
        return "true"
    return "false"


def _kp4_details(
    preserve_ok: bool,
    passed: int,
    failed: int,
    hits: int = 0,
    darks: int = 0,
    extra: tuple[tuple[str, str], ...] = (),
) -> tuple[tuple[str, str], ...]:
    return (
        ("stage", "kp4"),
        ("preserve_verified", _bool_str(preserve_ok)),
        ("deterministic_gates_only", "true"),
        ("cold_audit_required", "true"),
        ("blind_passed", str(passed)),
        ("blind_failed", str(failed)),
        ("zone_hit_count", str(hits)),
        ("zone_dark_count", str(darks)),
        *extra,
    )


def _run_kp4_sandbox_units(
    legacy_root: str,
    target_root: str,
    ports: tuple[object, object, object],
    policy: TargetPolicy,
    units: tuple[UnitContract, ...],
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    test_runner: str,
    baseline_data: dict[str, object] | None,
) -> tuple[tuple[Finding, ...], tuple[UncheckedItem, ...], int, int, int, int, tuple[tuple[str, str], ...]]:
    driver, driver_name, sb_unchecked, sb_err = _resolve_sandbox_driver(_opt_bool(opts, "allow_unsandboxed"))
    if sb_err is not None:
        return ((sb_err,), sb_unchecked, 0, 0, 0, 0, ())
    sandbox_cfg = _make_sandbox_ctx(
        driver, driver_name, legacy_root, "", _resolve_target_venv(opts),
        paths["python_exe"], test_runner, "kp4", None,
    )
    u_f, passed, failed, hits, darks = _run_kp4_unit_checks(
        ports, units, policy, target_root, paths, sandbox_cfg
    )
    rep_f, rep_unch, rep_details = _replay_kp4_baseline_tests(target_root, baseline_data, sandbox_cfg, ports)
    return (u_f + rep_f, sb_unchecked + rep_unch, passed, failed, hits, darks, rep_details)


def _evaluate_kp4_with_snaps(
    legacy_root: str, target_root: str, preserve_ok: bool, leg_snap: ir_core.RepoSnapshot,
    tgt_snap: ir_core.RepoSnapshot, parsed: tuple, paths: dict[str, str],
    opts: tuple[tuple[str, str], ...], test_runner: str, base_findings: list[Finding], as_json: bool,
) -> tuple[FactEnvelope, str]:
    policy, _, _, surfaces, units = parsed
    active_units = tuple(u for u in units if u.cut_scope in _ACTIVE_SCOPES)
    baseline_data, pre_unch, pre_f = _run_pre_gate_guards(legacy_root, paths, opts, units, surfaces, active_units)
    base_findings.extend(pre_f)
    adapter, test_supply, toolchain_supply, port_err = _safe_get_lang_ports(policy.lang or "python")
    if port_err is not None:
        base_findings.append(port_err)
        return _seal_and_format("gate", "local_gates.gate.kp4", _kp4_details(preserve_ok, 0, 0), pre_unch, tuple(base_findings), as_json)
    base_findings.extend(_check_kp4_structural(adapter, leg_snap, tgt_snap, parsed))
    u_f, sb_unch, passed, failed, hits, darks, rep_d = _run_kp4_sandbox_units(
        legacy_root, target_root, (adapter, test_supply, toolchain_supply), policy, units, paths, opts, test_runner, baseline_data
    )
    base_findings.extend(u_f)
    details = _kp4_details(preserve_ok, passed, failed, hits, darks, rep_d)
    return _seal_and_format("gate", "local_gates.gate.kp4", details, pre_unch + sb_unch, tuple(base_findings), as_json)


def _evaluate_kp4_target(
    legacy_root: str,
    target_root: str,
    patch_res: ir_core.PatchApplyResult,
    parsed: tuple,
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    test_runner: str,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    findings: list[Finding] = []
    if not patch_res.preserve_verified:
        findings.append(_blocking_finding("PRESERVE_HASH_MISMATCH", target_root, "preserve hash mismatch", "Restore preserved files"))
    leg_snap, tgt_snap, snap_findings = _kp4_snapshot_pair(legacy_root, target_root)
    if snap_findings:
        findings.extend(snap_findings)
        return _seal_and_format("gate", "local_gates.gate.kp4", _kp4_details(patch_res.preserve_verified, 0, 0), (), tuple(findings), as_json)
    return _evaluate_kp4_with_snaps(
        legacy_root, target_root, patch_res.preserve_verified, leg_snap, tgt_snap,
        parsed, paths, opts, test_runner, findings, as_json,
    )


def _execute_kp4_in_target(
    legacy_root: str,
    target_root: str,
    parsed: tuple,
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    test_runner: str,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    _, _, cut_plan, _, _ = parsed
    try:
        patch_res = repo_io.apply_overlay_as_patch(
            legacy_root, paths["overlay_dir"], target_root, cut_plan
        )
    except (ValueError, FileExistsError, OSError) as exc:
        err = _blocking_finding("PATCH_APPLY_FAILED", target_root, str(exc), "Fix overlay/target")
        return _fail_receipt("gate", "local_gates.gate.kp4", err, as_json)
    return _evaluate_kp4_target(
        legacy_root, target_root, patch_res, parsed, paths, opts, test_runner, as_json
    )


def _run_kp4_with_target(
    legacy_root: str,
    target_opt: str,
    parsed: tuple,
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    test_runner: str,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    if not target_opt:
        with tempfile.TemporaryDirectory() as tmp_target:
            return _execute_kp4_in_target(
                legacy_root, tmp_target, parsed, paths, opts, test_runner, as_json
            )
    disjoint = _are_disjoint(target_opt, legacy_root) and _are_disjoint(target_opt, paths["overlay_dir"])
    if not disjoint:
        err = _blocking_finding(
            "TARGET_DISJOINT_VIOLATION", target_opt, "target must be disjoint", "Use clean target"
        )
        return _fail_receipt("gate", "local_gates.gate.kp4", err, as_json)
    return _execute_kp4_in_target(
        legacy_root, target_opt, parsed, paths, opts, test_runner, as_json
    )


def _gate_kp4(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    paths: dict[str, str],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    _, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp4", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp4", map_err, as_json)
    test_runner, runner_err = _resolve_test_runner(opts, "auto")
    if runner_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp4", runner_err, as_json)
    missing = _check_overlay_completeness(parsed[4], paths["overlay_dir"])
    if missing:
        return _seal_and_format("gate", "local_gates.gate.kp4", (("stage", "kp4"),), (), missing, as_json)
    return _run_kp4_with_target(legacy_root, paths["target_repo"], parsed, paths, opts, test_runner, as_json)


_GATE_HANDLERS = {
    "kp1": _gate_kp1,
    "kp3": _gate_kp3,
    "kp4": _gate_kp4,
}


def run_local_gate(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    handler = _GATE_HANDLERS.get(stage)
    if handler is None:
        err = _blocking_finding(
            "UNKNOWN_GATE_STAGE", stage, f"Unknown gate stage: {stage}", "Use kp1, kp3, or kp4"
        )
        return _fail_receipt("gate", "local_gates.gate", err, as_json)
    if not os.path.isdir(legacy_root):
        err = _blocking_finding(
            "LEGACY_ROOT_NOT_FOUND", legacy_root, "legacy_root not found", "Pass an existing repo"
        )
        return _fail_receipt("gate", "local_gates.gate", err, as_json)
    paths = _resolve_paths(legacy_root, opts)
    return handler(legacy_root, opts, paths)


def _validate_export_paths(
    diff_path: str,
    manifest_path: str,
    overlay_dir: str,
    legacy_root: str,
) -> Finding | None:
    for label, path in (("diff_path", diff_path), ("manifest_path", manifest_path)):
        if _is_inside(overlay_dir, path) or _is_inside(legacy_root, path):
            return _blocking_finding(
                "INVALID_EXPORT_PATH",
                path,
                f"{label} must be outside overlay_dir and legacy_root",
                "Pass --output or --run-dir outside overlay_dir and legacy_root",
            )
    return None


def _read_baseline_fp(bpath: str) -> str:
    try:
        data = json.loads(_read_text_file(bpath))
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    fp = data.get("baseline_fp", "")
    if isinstance(fp, str) and fp:
        return fp
    return ""


def _resolve_export_baseline_fp(paths: dict[str, str]) -> str:
    bpath = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if os.path.isfile(bpath):
        fp = _read_baseline_fp(bpath)
        if fp:
            return fp
    return ir_core.compute_fingerprint(_read_text_file(paths["map_path"]).encode("utf-8"))


def _export_details(
    diff_path: str,
    manifest_path: str,
    count: int,
    preserve_ok: bool,
) -> tuple[tuple[str, str], ...]:
    return (
        ("diff_path", diff_path),
        ("manifest_path", manifest_path),
        ("applied_count", str(count)),
        ("preserve_verified", _bool_str(preserve_ok)),
    )


def _export_into_target(
    legacy_root: str,
    target_dir: str,
    cut_plan: RepoCutPlan,
    baseline_fp: str,
    diff_path: str,
    manifest_path: str,
    overlay_dir: str,
) -> tuple[tuple[Finding, ...], int, bool]:
    try:
        patch_res = repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_dir, cut_plan)
    except (ValueError, FileExistsError, OSError) as exc:
        err = _blocking_finding("PATCH_APPLY_FAILED", target_dir, str(exc), "Fix overlay/target")
        return ((err,), 0, False)
    if not patch_res.preserve_verified:
        err = _blocking_finding(
            "PRESERVE_HASH_MISMATCH", target_dir, "preserve hash mismatch", "Restore preserved files"
        )
        return ((err,), len(patch_res.applied_files), False)
    repo_io.write_atomic_text(diff_path, patch_res.diff_text)
    file_hashes = _hash_applied_files(target_dir, patch_res.applied_files)
    repo_io.write_build_manifest(manifest_path, file_hashes, baseline_fp)
    return ((), len(patch_res.applied_files), True)


def run_export_patch(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    paths = _resolve_paths(legacy_root, opts)
    _, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt("export-patch", "local_gates.export_patch", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt("export-patch", "local_gates.export_patch", map_err, as_json)
    return _execute_export_patch(legacy_root, parsed[2], parsed[4], paths, opts, as_json)


def _run_export_with_target(
    legacy_root: str,
    cut_plan: RepoCutPlan,
    baseline_fp: str,
    diff_path: str,
    manifest_path: str,
    paths: dict[str, str],
) -> tuple[tuple[Finding, ...], int, bool]:
    overlay_dir = paths["overlay_dir"]
    target_opt = paths["target_repo"]
    if target_opt:
        return _export_into_target(
            legacy_root, target_opt, cut_plan, baseline_fp, diff_path, manifest_path, overlay_dir
        )
    with tempfile.TemporaryDirectory() as tmp_target:
        return _export_into_target(
            legacy_root, tmp_target, cut_plan, baseline_fp, diff_path, manifest_path, overlay_dir
        )


def _execute_export_patch(
    legacy_root: str,
    cut_plan: RepoCutPlan,
    units: tuple[UnitContract, ...],
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    diff_path = _optional_realpath(_get_opt(opts, "output"))
    if not diff_path:
        diff_path = os.path.join(paths["metadata_dir"], "kp4.diff")
    manifest_path = os.path.join(paths["metadata_dir"], ".build_manifest.json")
    path_err = _validate_export_paths(diff_path, manifest_path, paths["overlay_dir"], legacy_root)
    if path_err is not None:
        return _fail_receipt("export-patch", "local_gates.export_patch", path_err, as_json)
    missing = _check_overlay_completeness(units, paths["overlay_dir"])
    if missing:
        return _seal_and_format("export-patch", "local_gates.export_patch", (), (), missing, as_json)
    baseline_fp = _resolve_export_baseline_fp(paths)
    findings, count, preserve_ok = _run_export_with_target(
        legacy_root, cut_plan, baseline_fp, diff_path, manifest_path, paths
    )
    details = _export_details(diff_path, manifest_path, count, preserve_ok)
    return _seal_and_format("export-patch", "local_gates.export_patch", details, (), findings, as_json)


def _read_map_summary(map_path: str) -> tuple[str, str]:
    parsed, err = _load_parsed_map(map_path)
    if err is not None:
        return ("missing", "0")
    units = parsed[4]
    active = sum(1 for u in units if u.cut_scope in _ACTIVE_SCOPES)
    return (str(len(units)), str(active))


def _read_baseline_summary(paths: dict[str, str]) -> str:
    bpath = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if os.path.isfile(bpath):
        return "present"
    raw = trust_store_io.read_surface_baseline(paths["trust_root"], paths["repo_id"])
    if raw:
        return "present"
    return "missing"


def _read_manifest_summary(metadata_dir: str) -> tuple[str, Finding | None]:
    mpath = os.path.join(metadata_dir, ".build_manifest.json")
    if not os.path.isfile(mpath):
        return ("missing", None)
    try:
        data = json.loads(_read_text_file(mpath))
    except (ValueError, TypeError, OSError) as exc:
        err = _blocking_finding(
            "MANIFEST_CORRUPT", mpath, f"Corrupt build manifest: {exc}", "Regenerate via export-patch"
        )
        return ("corrupt", err)
    if not isinstance(data, dict) or not isinstance(data.get("files", {}), dict):
        err = _blocking_finding(
            "MANIFEST_CORRUPT", mpath, "Invalid build manifest structure", "Regenerate via export-patch"
        )
        return ("corrupt", err)
    files = data.get("files", {})
    fp = str(data.get("baseline_fp", ""))[:12]
    return (f"files={len(files)},fp={fp}", None)


def _read_diff_summary(metadata_dir: str) -> str:
    dpath = os.path.join(metadata_dir, "kp4.diff")
    if not os.path.isfile(dpath):
        return "missing"
    text = _read_text_file(dpath)
    lines = len(text.splitlines())
    return f"lines={lines},bytes={len(text.encode('utf-8'))}"


def _format_markdown_report(details: tuple[tuple[str, str], ...]) -> str:
    lines = ["# ReHarn Report", ""]
    for key, val in details:
        lines.append(f"- **{key}**: {val}")
    return "\n".join(lines) + "\n"


def _format_report_output(
    ok: bool,
    details: tuple[tuple[str, str], ...],
    findings: tuple[Finding, ...],
    as_json: bool,
) -> str:
    if not as_json:
        return _format_markdown_report(details)
    summary = "report generated"
    if not ok:
        summary = "report failed"
    return pipeline_core.format_cli_receipt("report", ok, summary, details, findings, True)


def run_local_report(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    paths = _resolve_paths(legacy_root, opts)
    unit_count, active_count = _read_map_summary(paths["map_path"])
    manifest_summary, manifest_err = _read_manifest_summary(paths["metadata_dir"])
    findings: tuple[Finding, ...] = ()
    if manifest_err is not None:
        findings = (manifest_err,)
    details = (
        ("map_units", unit_count),
        ("active_units", active_count),
        ("baseline", _read_baseline_summary(paths)),
        ("manifest", manifest_summary),
        ("diff", _read_diff_summary(paths["metadata_dir"])),
    )
    env = ir_core.seal_envelope("local_gates.report", "deterministic", ("report",), (), findings)
    ok = ir_core.resolve_exit_code((env,)) == 0
    return (env, _format_report_output(ok, details, findings, as_json))
