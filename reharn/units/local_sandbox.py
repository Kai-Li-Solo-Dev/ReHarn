from __future__ import annotations

import json
import os
import secrets
import shlex
import subprocess
import sys

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    pipeline_core,
    role_contract_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    ChainLock,
    FactEnvelope,
    Finding,
    ProbeTrace,
    RoomManifest,
    SpotTable,
    SupplyMount,
    TestDiscoveryPlan,
    UncheckedItem,
)
from reharn.units import repo_io, trust_store_io

_MIN_TIMEOUT_SEC = 5
_GIT_TIMEOUT_SEC = 15
_STDERR_TAIL_CHARS = 1000
_STDERR_REDACT_MAX_BYTES = 65536
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_VALID_TEST_RUNNERS = ("auto", "pytest", "unittest")
_SYS_RO_PREFIXES = ("/usr", "/lib", "/lib64", "/bin")
_FORBIDDEN_EXTRA_MOUNTS = ("/", "/home", "/Users", "/root", "/tmp")


def _blocking_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="local_sandbox",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _empty_error_trace() -> ProbeTrace:
    return ProbeTrace(
        nonce="",
        exit_code=1,
        cases_passed=0,
        cases_failed=0,
        failure_categories=("sandbox_error",),
        fault_origin="environment_error",
        chains=(),
        hit_spots=(),
        internal_mock=False,
    )


def _normalize_opt_key(key: str) -> str:
    return key.lstrip("-").replace("-", "_").lower()


def _get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str:
    target = _normalize_opt_key(name)
    value = default
    for key, val in opts:
        if _normalize_opt_key(key) == target:
            value = val
    return value


def _opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    return _get_opt(opts, name).strip().lower() in ("true", "1", "yes")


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


def _build_local_paths_pairs(
    trust_root: str,
    repo_id: str,
    base_dir: str,
    overlay_dir: str,
    layout: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    use_run_dir: bool,
) -> tuple[tuple[str, str], ...]:
    run_dir_flag = "false"
    if use_run_dir:
        run_dir_flag = "true"
    pairs = (
        ("base_dir", base_dir),
        ("map_path", _resolve_map_path(base_dir, layout, opts, use_run_dir)),
        ("metadata_dir", os.path.join(base_dir, "metadata")),
        ("overlay_dir", overlay_dir),
        ("python_exe", _resolve_python_exe(_resolve_target_venv(opts))),
        ("repo_id", repo_id),
        ("target_repo", _optional_realpath(_get_opt(opts, "target_repo"))),
        ("trust_root", trust_root),
        ("units_dir", os.path.join(base_dir, "units")),
        ("use_run_dir", run_dir_flag),
    )
    return tuple(sorted(pairs))


def resolve_local_paths(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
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
        overlay_dir = os.path.abspath(overlay_opt)
    return _build_local_paths_pairs(
        trust_root, repo_id, base_dir, overlay_dir, layout, opts, use_run_dir
    )


def resolve_timeout_sec(
    opts: tuple[tuple[str, str], ...],
    default_sec: int = 60,
) -> int:
    raw = _get_opt(opts, "timeout").strip()
    value = default_sec
    if raw:
        try:
            value = int(raw)
        except ValueError:
            value = default_sec
    if value < _MIN_TIMEOUT_SEC:
        return _MIN_TIMEOUT_SEC
    return value


def _format_unchecked_scope(unchecked: tuple[UncheckedItem, ...], as_json: bool) -> str:
    if as_json:
        items = [{"item": item.item, "reason": item.reason} for item in unchecked]
        return json.dumps(items, sort_keys=True)
    return "; ".join(f"{item.item}: {item.reason}" for item in unchecked)


def _append_unchecked_details(
    details: tuple[tuple[str, str], ...],
    unchecked: tuple[UncheckedItem, ...],
    as_json: bool,
) -> tuple[tuple[str, str], ...]:
    if not unchecked:
        return details
    scope_str = _format_unchecked_scope(unchecked, as_json)
    return details + (
        ("unchecked_count", str(len(unchecked))),
        ("unchecked_scope", scope_str),
    )


def seal_and_format_receipt(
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
    effective_details = _append_unchecked_details(details, unchecked, as_json)
    text = pipeline_core.format_cli_receipt(
        command, ok, summary, effective_details, findings, as_json
    )
    return (env, text)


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


def _verify_legacy_unmutated(
    legacy_root: str,
    before_hashes: tuple[tuple[str, str], ...],
) -> Finding | None:
    snap, err = _safe_snapshot(legacy_root)
    if err is not None:
        return err
    if snap.file_hashes != before_hashes:
        return _blocking_finding(
            "LEGACY_ROOT_MUTATED",
            legacy_root,
            "legacy_root was modified during unsandboxed test execution",
            "Restore legacy_root and fix tests that write outside work_dir",
        )
    return None


def _baseline_tampered(bpath: str, message: str) -> Finding:
    return _blocking_finding(
        "BASELINE_TAMPERED",
        bpath,
        message,
        "Re-run scan to regenerate a valid KP0 surface_baseline.json",
    )


def _load_baseline_hashes(bpath: str) -> tuple[dict[str, str] | None, Finding | None]:
    try:
        with open(bpath, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (ValueError, TypeError, OSError) as exc:
        return (None, _baseline_tampered(bpath, f"Failed to read baseline JSON: {exc}"))
    if not isinstance(data, dict):
        return (None, _baseline_tampered(bpath, "Baseline JSON root must be an object"))
    file_hashes = data.get("file_hashes")
    if not isinstance(file_hashes, dict) or not file_hashes:
        return (None, _baseline_tampered(bpath, "Baseline JSON missing non-empty file_hashes"))
    return (file_hashes, None)


def _check_legacy_baseline_hashes(legacy_root: str, metadata_dir: str) -> tuple[Finding, ...]:
    bpath = os.path.join(metadata_dir, "surface_baseline.json")
    if not os.path.exists(bpath):
        return ()
    file_hashes, err = _load_baseline_hashes(bpath)
    if err is not None:
        return (err,)
    snap, snap_err = _safe_snapshot(legacy_root)
    if snap_err is not None:
        return (snap_err,)
    if dict(snap.file_hashes) != file_hashes:
        finding = _blocking_finding(
            "LEGACY_ROOT_MUTATED",
            legacy_root,
            "legacy_root file_hashes differ from KP0 surface_baseline.json",
            "Restore legacy_root or re-run KP0 scan from a clean baseline",
        )
        return (finding,)
    return ()


def _check_legacy_git_dirty(legacy_root: str) -> tuple[Finding, ...]:
    if not os.path.exists(os.path.join(legacy_root, ".git")):
        return ()
    cmd = [
        "git", "--no-optional-locks", "-c", "core.fsmonitor=false",
        "-C", legacy_root, "status", "--porcelain",
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=_GIT_TIMEOUT_SEC, check=False
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return (_blocking_finding(
            "LEGACY_ROOT_DIRTY", legacy_root, f"git status failed: {exc}",
            "Ensure legacy_root is a clean git repository",
        ),)
    if proc.returncode != 0 or proc.stdout.strip():
        return (_blocking_finding(
            "LEGACY_ROOT_DIRTY", legacy_root, "legacy_root git working tree is dirty",
            "Commit or discard uncommitted changes in legacy_root",
        ),)
    return ()


def verify_legacy_integrity(legacy_root: str, metadata_dir: str) -> tuple[Finding, ...]:
    baseline_findings = _check_legacy_baseline_hashes(legacy_root, metadata_dir)
    git_findings = _check_legacy_git_dirty(legacy_root)
    return baseline_findings + git_findings


def _redact_stderr_tail(err_bytes: bytes) -> str:
    if not err_bytes:
        return ""
    text = err_bytes[-_STDERR_REDACT_MAX_BYTES:].decode("utf-8", errors="replace")
    redacted, _ = role_contract_core.sanitize_display_output(text)
    return redacted[-_STDERR_TAIL_CHARS:]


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


def _audit_key_configured(opts: tuple[tuple[str, str], ...]) -> bool:
    if _get_opt(opts, "audit_key").strip():
        return True
    _, reason = trust_store_io.load_audit_signing_key(None, ())
    return reason != "audit_key_missing"


def _fallback_clean_dir(
    opts: tuple[tuple[str, str], ...],
) -> tuple[object | None, str, tuple[UncheckedItem, ...], Finding | None]:
    if _audit_key_configured(opts):
        err = _blocking_finding(
            "AUDIT_KEY_UNSANDBOXED_FORBIDDEN",
            "clean_dir",
            "Cannot run unsandboxed clean_dir when an audit signing key is configured",
            "Use an OS sandbox driver or unset --audit-key and REHARN_AUDIT_KEY_FILE",
        )
        return (None, "clean_dir", (), err)
    clean = adapter_registry.get_sandbox_driver("clean_dir")
    item = UncheckedItem(
        item="os_sandbox_isolation",
        reason="Executed via clean_dir fallback (--allow-unsandboxed); no OS filesystem/network isolation",
    )
    return (clean, "clean_dir", (item,), None)


def _resolve_sandbox_driver(
    opts: tuple[tuple[str, str], ...],
) -> tuple[object | None, str, tuple[UncheckedItem, ...], Finding | None]:
    os_name = _preferred_os_driver()
    driver, ok = _probe_os_driver(os_name)
    if ok:
        return (driver, os_name, (), None)
    if not _opt_bool(opts, "allow_unsandboxed"):
        err = _blocking_finding(
            "SANDBOX_UNAVAILABLE",
            os_name,
            f"OS sandbox driver '{os_name}' is unavailable or failed smoke probe",
            "Install/configure OS sandbox or pass --allow-unsandboxed explicitly",
        )
        return (None, os_name, (), err)
    return _fallback_clean_dir(opts)


def _is_forbidden_mount(real_path: str) -> bool:
    for root in _FORBIDDEN_EXTRA_MOUNTS:
        if real_path == root or real_path == os.path.realpath(root):
            return True
    return False


def _is_unsafe_home_mount(real_path: str) -> bool:
    if _is_forbidden_mount(real_path):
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
    return tuple(cand for cand in cands if _needs_extra_ro_mount(cand))


def _append_extra_ro_mount(
    mounts: list[SupplyMount],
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
        SupplyMount(kind="runtime", source_path=real, target_path=real, read_only=True)
    )


def _merge_supply_mounts(
    mounts: list[SupplyMount],
    seen: set[str],
    supply_mounts: tuple[SupplyMount, ...],
) -> None:
    for mount in supply_mounts:
        real = os.path.realpath(mount.source_path)
        if real not in seen:
            seen.add(real)
            mounts.append(mount)


def _collect_base_mounts(
    driver: object,
    toolchain_supply: object | None,
    legacy_root: str,
    target_venv: str | None,
) -> tuple[list[SupplyMount], set[str], Finding | None]:
    pointer = target_venv or legacy_root
    try:
        mounts = list(driver.resolve_runtime_mounts(legacy_root, target_venv, None))
        seen = {os.path.realpath(m.source_path) for m in mounts}
        if toolchain_supply is not None:
            tc_mounts = toolchain_supply.resolve_supply_mounts(legacy_root, target_venv, None)
            _merge_supply_mounts(mounts, seen, tc_mounts)
        return (mounts, seen, None)
    except ValueError as exc:
        err = _blocking_finding(
            "SANDBOX_MOUNT_ERROR",
            pointer,
            str(exc),
            "Pass a valid --venv directory or fix runtime mounts",
        )
        return ([], set(), err)


def _build_sandbox_mounts(
    driver: object,
    toolchain_supply: object | None,
    legacy_root: str,
    target_venv: str | None,
    python_exe: str,
    extra_ro_dirs: tuple[str, ...],
) -> tuple[tuple[SupplyMount, ...], Finding | None]:
    mounts, seen, err = _collect_base_mounts(driver, toolchain_supply, legacy_root, target_venv)
    if err is not None:
        return ((), err)
    for cand in _collect_python_ro_prefixes(python_exe, target_venv) + extra_ro_dirs:
        _append_extra_ro_mount(mounts, seen, cand)
    return (tuple(mounts), None)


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


def _build_room_manifest(
    driver_name: str,
    stage: str,
    unit_id: str | None,
    work_dir: str,
    mounts: tuple[SupplyMount, ...],
    enable_trace_fd: bool,
) -> RoomManifest:
    net_mode = "offline"
    if driver_name == "clean_dir":
        net_mode = "online"
    trace_fd: int | None = None
    if enable_trace_fd:
        trace_fd = 3
    return RoomManifest(
        stage=stage, role="local_sandbox", unit_id=unit_id, work_dir=work_dir,
        network_mode=net_mode, network_allowlist=(), driver_name=driver_name,
        allowed_env=(), mounts=mounts, allowed_system_fns=(),
        max_steps=1, max_read_bytes=0, child_trace_fd=trace_fd,
    )


def _run_in_sandbox_checked(
    driver: object,
    driver_name: str,
    legacy_root: str,
    manifest: RoomManifest,
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout_sec: int,
) -> tuple[int, bytes, bytes, bytes, tuple[Finding, ...]]:
    before_hashes: tuple[tuple[str, str], ...] = ()
    if driver_name == "clean_dir":
        snap, snap_err = _safe_snapshot(legacy_root)
        if snap_err is not None:
            return (1, b"", b"", b"", (snap_err,))
        before_hashes = snap.file_hashes
    rc, out_b, err_b, fd3_b = driver.run_in_room(manifest, argv, stdin_bytes, timeout_sec)
    if driver_name != "clean_dir":
        return (rc, out_b, err_b, fd3_b, ())
    mut_err = _verify_legacy_unmutated(legacy_root, before_hashes)
    if mut_err is not None:
        return (rc, out_b, err_b, fd3_b, (mut_err,))
    return (rc, out_b, err_b, fd3_b, ())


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


def _inject_zone_stdin(
    stdin_bytes: bytes,
    test_runner: str,
    trace_mode: str,
    timeout_sec: int,
) -> bytes:
    payload = json.loads(stdin_bytes.decode("utf-8"))
    payload["test_runner"] = test_runner
    payload["trace_mode"] = trace_mode
    payload["deadline_sec"] = max(1, timeout_sec - 2)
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
    spot_table: SpotTable,
    cut_modules: tuple[str, ...],
    target_venv: str | None,
    python_exe: str,
    test_runner: str,
    trace_mode: str,
    timeout_sec: int,
) -> tuple[str, tuple[str, ...], bytes]:
    probe_nonce = secrets.token_hex(16)
    raw_argv, raw_stdin = test_supply.build_zone_probe_invocation(
        work_dir, test_plan, spot_table, cut_modules, probe_nonce, target_venv
    )
    py_argv = _replace_python_bin(raw_argv, python_exe, target_venv)
    wrapped_argv = _wrap_env_argv(py_argv, work_dir, python_exe)
    stdin_bytes = _inject_zone_stdin(raw_stdin, test_runner, trace_mode, timeout_sec)
    return (probe_nonce, wrapped_argv, stdin_bytes)


def _zone_fail(
    spot_table: SpotTable,
    unchecked: tuple[UncheckedItem, ...],
    err: Finding,
) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    empty_lock = zone_chain_core.seal_chain_lock(spot_table, ())
    return (1, _empty_error_trace(), empty_lock, "", unchecked, (err,))


def _setup_zone_env(
    lang_id: str,
    test_plan: TestDiscoveryPlan,
    opts: tuple[tuple[str, str], ...],
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], Finding | None]:
    test_supply, err = _safe_get_test_supply(lang_id)
    if err is not None:
        return (None, (), err)
    toolchain_supply, err = _safe_get_toolchain_supply(lang_id)
    if err is not None:
        return (None, (), err)
    runner, err = _resolve_test_runner(opts, test_plan.runner_hint or "auto")
    if err is not None:
        return (None, (), err)
    driver, dname, sb_unchecked, err = _resolve_sandbox_driver(opts)
    if err is not None:
        return (None, (), err)
    target_venv = _resolve_target_venv(opts)
    ctx: dict[str, object] = {
        "test_supply": test_supply, "toolchain_supply": toolchain_supply,
        "test_runner": runner, "driver": driver, "driver_name": dname,
        "target_venv": target_venv, "python_exe": _resolve_python_exe(target_venv),
        "timeout_sec": resolve_timeout_sec(opts),
    }
    return (ctx, sb_unchecked, None)


def _execute_zone_ctx(
    ctx: dict[str, object], legacy_root: str, work_dir: str, stage: str, unit_id: str | None,
    spot_table: SpotTable, cut_modules: tuple[str, ...], test_plan: TestDiscoveryPlan,
    mounts: tuple[SupplyMount, ...], trace_mode: str, sb_unchecked: tuple[UncheckedItem, ...],
) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    test_supply = ctx["test_supply"]
    timeout_sec = int(ctx["timeout_sec"])
    nonce, argv, stdin_b = _prepare_zone_call(
        test_supply, work_dir, test_plan, spot_table, cut_modules,
        ctx["target_venv"], str(ctx["python_exe"]), str(ctx["test_runner"]),
        trace_mode, timeout_sec,
    )
    dname = str(ctx["driver_name"])
    manifest = _build_room_manifest(dname, stage, unit_id, work_dir, mounts, True)
    rc, _, err_b, fd3_b, extra_f = _run_in_sandbox_checked(
        ctx["driver"], dname, legacy_root, manifest, argv, stdin_b, timeout_sec
    )
    stderr_tail = _redact_stderr_tail(err_b)
    trace = test_supply.parse_fd_trace(fd3_b, nonce, rc)
    chain_lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))
    return (rc, trace, chain_lock, stderr_tail, sb_unchecked, extra_f)


def run_zone_in_sandbox(
    legacy_root: str, work_dir: str, lang_id: str, stage: str, unit_id: str | None,
    spot_table: SpotTable, cut_modules: tuple[str, ...], test_plan: TestDiscoveryPlan,
    extra_ro_dirs: tuple[str, ...], opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    ctx, sb_unchecked, err = _setup_zone_env(lang_id, test_plan, opts)
    if err is not None:
        return _zone_fail(spot_table, sb_unchecked, err)
    mounts, mount_err = _build_sandbox_mounts(
        ctx["driver"], ctx["toolchain_supply"], legacy_root,
        ctx["target_venv"], str(ctx["python_exe"]), extra_ro_dirs,
    )
    if mount_err is not None:
        return _zone_fail(spot_table, sb_unchecked, mount_err)
    return _execute_zone_ctx(
        ctx, legacy_root, work_dir, stage, unit_id, spot_table,
        cut_modules, test_plan, mounts, trace_mode, sb_unchecked,
    )


def _rewrite_test_tokens(tokens: list[str], python_exe: str) -> tuple[str, ...]:
    head = tokens[0]
    if head == "pytest":
        return (
            python_exe, "-B", "-m", "pytest",
            "-p", "no:cacheprovider", "--import-mode=importlib",
            *tokens[1:],
        )
    if head in ("python", "python3"):
        return (python_exe, "-B", *tokens[1:])
    return tuple(tokens)


def _parse_test_cmd(test_cmd: str, python_exe: str) -> tuple[tuple[str, ...], Finding | None]:
    try:
        tokens = shlex.split(test_cmd)
    except ValueError as exc:
        err = _blocking_finding(
            "INVALID_TEST_CMD", test_cmd, f"Invalid --test-cmd syntax: {exc}",
            "Pass a valid shell-quoted test command",
        )
        return ((), err)
    if not tokens or "=" in tokens[0]:
        err = _blocking_finding(
            "INVALID_TEST_CMD", test_cmd, "Invalid or empty --test-cmd",
            "Pass an executable test command",
        )
        return ((), err)
    return (_rewrite_test_tokens(tokens, python_exe), None)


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


def _setup_cmd_env(
    lang_id: str,
    test_cmd: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], Finding | None]:
    toolchain_supply, err = _safe_get_toolchain_supply(lang_id)
    if err is not None:
        return (None, (), err)
    target_venv = _resolve_target_venv(opts)
    python_exe = _resolve_python_exe(target_venv)
    cmd_argv, err = _parse_test_cmd(test_cmd, python_exe)
    if err is not None:
        return (None, (), err)
    driver, dname, sb_unchecked, err = _resolve_sandbox_driver(opts)
    if err is not None:
        return (None, (), err)
    ctx: dict[str, object] = {
        "toolchain_supply": toolchain_supply, "target_venv": target_venv,
        "python_exe": python_exe, "cmd_argv": cmd_argv,
        "driver": driver, "driver_name": dname,
        "timeout_sec": resolve_timeout_sec(opts),
    }
    return (ctx, sb_unchecked, None)


def run_cmd_in_sandbox(
    legacy_root: str,
    work_dir: str,
    lang_id: str,
    test_cmd: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[int, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    ctx, sb_unchecked, err = _setup_cmd_env(lang_id, test_cmd, opts)
    if err is not None:
        return (1, "", sb_unchecked, (err,))
    mounts, mount_err = _build_sandbox_mounts(
        ctx["driver"], ctx["toolchain_supply"], legacy_root,
        ctx["target_venv"], str(ctx["python_exe"]), (),
    )
    if mount_err is not None:
        return (1, "", sb_unchecked, (mount_err,))
    dname = str(ctx["driver_name"])
    wrapped = _wrap_env_argv(ctx["cmd_argv"], work_dir, str(ctx["python_exe"]))
    manifest = _build_room_manifest(dname, "scan", None, work_dir, mounts, False)
    rc, out_b, err_b, _, extra_f = _run_in_sandbox_checked(
        ctx["driver"], dname, legacy_root, manifest, wrapped, b"", int(ctx["timeout_sec"])
    )
    out_s = out_b.decode("utf-8", errors="replace")
    err_s = err_b.decode("utf-8", errors="replace")
    return (_normalize_test_rc(rc, out_s, err_s), _redact_stderr_tail(err_b), sb_unchecked, extra_f)
