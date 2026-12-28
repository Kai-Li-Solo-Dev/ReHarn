from __future__ import annotations

import ast
import dataclasses
import json
import os
import shutil
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    map_to_env_core,
    scan_plan_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    ChainLock,
    FactEnvelope,
    Finding,
    PatchApplyResult,
    ProbeTrace,
    RepoCutPlan,
    RepoSnapshot,
    RoomManifest,
    SpotTable,
    SupplyMount,
    SurfaceEntry,
    TargetPolicy,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
)
from reharn.core.scan_plan_core import BatchTraceResult
from reharn.units import local_receipts, local_sandbox, repo_io

_ACTIVE_SCOPES: tuple[str, ...] = ("adapt", "reconstruct")
_VALID_TEST_RUNNERS: tuple[str, ...] = ("auto", "pytest", "unittest")
_SKIP_COPY_DIRS: tuple[str, ...] = (
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache",
)
_BASELINE_CORE_KEYS: tuple[str, ...] = (
    "lang", "py_file_count", "symbols", "env_signal_count",
    "file_hashes", "baseline_test_count", "baseline_test_plan",
    "partial_batches",
)
_PRE_EXEC_ERROR_CODES: tuple[str, ...] = (
    "UNKNOWN_LANG_ADAPTER", "INVALID_TEST_RUNNER",
    "SANDBOX_UNAVAILABLE", "SANDBOX_MOUNT_ERROR", "SNAPSHOT_READ_FAILED",
)


@dataclasses.dataclass(frozen=True)
class _GatePaths:
    base_dir: str
    metadata_dir: str
    units_dir: str
    map_path: str
    overlay_dir: str
    target_repo: str


@dataclasses.dataclass(frozen=True)
class _ZoneRunSummary:
    findings: tuple[Finding, ...]
    unchecked: tuple[UncheckedItem, ...]
    passed: int
    failed: int
    hits: int
    darks: int


def _blocking_finding(
    code: str, pointer: str, message: str, suggestion: str
) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="local_gate_stages",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _has_blocking_prefix(findings: tuple[Finding, ...], prefix: str) -> bool:
    for item in findings:
        if item.severity.upper() in BLOCKING_SEVERITIES and item.code.startswith(prefix):
            return True
    return False


def _has_any_code(findings: tuple[Finding, ...], codes: tuple[str, ...]) -> bool:
    for item in findings:
        if item.code in codes:
            return True
    return False


def _dedup_unchecked(items: tuple[UncheckedItem, ...]) -> tuple[UncheckedItem, ...]:
    seen: set[tuple[str, str]] = set()
    result: list[UncheckedItem] = []
    for entry in items:
        key = (entry.item, entry.reason)
        if key not in seen:
            seen.add(key)
            result.append(entry)
    return tuple(result)


def _normalize_opt_key(key: str) -> str:
    return key.strip().lstrip("-").replace("-", "_").lower()


def _get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str:
    target = _normalize_opt_key(name)
    val = default
    for key, raw in opts:
        if _normalize_opt_key(key) == target:
            val = raw
    return val


def _opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    return _get_opt(opts, name).strip().lower() in ("1", "true", "yes")


def _bool_str(flag: bool) -> str:
    if flag:
        return "true"
    return "false"


def _fail_receipt(source: str, err: Finding, as_json: bool) -> tuple[FactEnvelope, str]:
    return local_sandbox.seal_and_format_receipt(
        "gate", source, (), (), (err,), as_json
    )


def _resolve_test_runner(
    opts: tuple[tuple[str, str], ...], default_runner: str = "auto"
) -> tuple[str, Finding | None]:
    raw = _get_opt(opts, "test_runner").strip()
    if not raw:
        return (default_runner, None)
    norm = raw.lower()
    if norm not in _VALID_TEST_RUNNERS:
        err = _blocking_finding(
            "INVALID_TEST_RUNNER", raw, f"Invalid --test-runner: {raw}",
            "Use one of: auto, pytest, unittest",
        )
        return ("", err)
    return (norm, None)


def _resolve_target_venv(opts: tuple[tuple[str, str], ...]) -> str | None:
    raw = _get_opt(opts, "venv").strip()
    if not raw:
        return None
    return os.path.abspath(raw)


def _paths_from_opts(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> _GatePaths:
    raw = dict(local_sandbox.resolve_local_paths(legacy_root, opts))
    return _GatePaths(
        base_dir=raw["base_dir"],
        metadata_dir=raw["metadata_dir"],
        units_dir=raw["units_dir"],
        map_path=raw["map_path"],
        overlay_dir=raw["overlay_dir"],
        target_repo=raw["target_repo"],
    )


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _is_inside(child: str, parent: str) -> bool:
    real_child = os.path.realpath(child)
    real_parent = os.path.realpath(parent)
    return real_child == real_parent or real_child.startswith(real_parent + os.sep)


def _are_disjoint(path_a: str, path_b: str) -> bool:
    return not _is_inside(path_a, path_b) and not _is_inside(path_b, path_a)


def _copy_ignore(src_dir: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        full = os.path.join(src_dir, name)
        if name in _SKIP_COPY_DIRS or os.path.islink(full):
            ignored.add(name)
    return ignored


def _copy_tree_isolated(src_dir: str, dst_dir: str) -> None:
    if not os.path.isdir(src_dir):
        return
    shutil.copytree(
        src_dir, dst_dir, dirs_exist_ok=True, ignore=_copy_ignore, symlinks=False
    )


def _strip_pycache_in_dir(
    root: str, dirnames: list[str], filenames: list[str]
) -> int:
    removed = 0
    if "__pycache__" in dirnames:
        dirnames.remove("__pycache__")
        shutil.rmtree(os.path.join(root, "__pycache__"))
        removed += 1
    for name in filenames:
        if name.endswith(".pyc"):
            os.unlink(os.path.join(root, name))
            removed += 1
    return removed


def _first_symlink_in_entries(root: str, names: list[str]) -> str:
    for name in sorted(names):
        full = os.path.join(root, name)
        if os.path.islink(full):
            return full
    return ""


def _find_tree_symlink(root_dir: str) -> str:
    if os.path.islink(root_dir):
        return root_dir
    if not os.path.isdir(root_dir):
        return ""
    for root, dirnames, filenames in os.walk(root_dir, followlinks=False):
        found = _first_symlink_in_entries(root, dirnames + filenames)
        if found:
            return found
    return ""


def _check_overlay_symlink(overlay_dir: str) -> Finding | None:
    sym = _find_tree_symlink(overlay_dir)
    if not sym:
        return None
    return _blocking_finding(
        "OVERLAY_SYMLINK_FORBIDDEN", sym,
        f"Symlink forbidden in overlay_dir: {sym}",
        "Remove symlinks from overlay directory",
    )


def _check_surface_tests_symlink(surface_tests_dir: str) -> Finding | None:
    sym = _find_tree_symlink(surface_tests_dir)
    if not sym:
        return None
    return _blocking_finding(
        "SURFACE_TESTS_SYMLINK_FORBIDDEN", sym,
        f"Symlink forbidden in surface_tests_dir: {sym}",
        "Remove symlinks from surface_tests directory",
    )


def _walk_and_strip_pycache(overlay_dir: str) -> tuple[int, Finding | None]:
    stripped = 0
    try:
        for root, dirnames, filenames in os.walk(overlay_dir, followlinks=False):
            stripped += _strip_pycache_in_dir(root, dirnames, filenames)
    except OSError as exc:
        err = _blocking_finding(
            "OVERLAY_CLEANUP_FAILED", overlay_dir,
            f"Failed to strip pycache in overlay_dir: {exc}",
            "Fix permissions or unreadable entries in overlay directory",
        )
        return (0, err)
    return (stripped, None)


def _strip_pycache_safe(overlay_dir: str, legacy_root: str) -> tuple[int, Finding | None]:
    sym_err = _check_overlay_symlink(overlay_dir)
    if sym_err is not None:
        return (0, sym_err)
    if not os.path.isdir(overlay_dir):
        return (0, None)
    if not _are_disjoint(overlay_dir, legacy_root):
        err = _blocking_finding(
            "OVERLAY_DISJOINT_VIOLATION", overlay_dir,
            "overlay_dir must be disjoint from legacy_root",
            "Use an overlay directory outside legacy_root",
        )
        return (0, err)
    return _walk_and_strip_pycache(overlay_dir)


def _check_file_utf8(overlay_dir: str, full_path: str) -> Finding | None:
    rel = os.path.relpath(full_path, overlay_dir).replace("\\", "/")
    try:
        with open(full_path, "rb") as handle:
            handle.read().decode("utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        return _blocking_finding(
            "KP4_OVERLAY_NON_UTF8", rel,
            f"Overlay file is not valid UTF-8: {exc}",
            "Fix or remove non-UTF-8 file from overlay",
        )
    return None


def _prune_skip_dirs(dirnames: list[str]) -> None:
    kept = [d for d in dirnames if d not in _SKIP_COPY_DIRS]
    dirnames[:] = kept


def _validate_overlay_utf8(overlay_dir: str) -> tuple[Finding, ...]:
    if not os.path.isdir(overlay_dir):
        return ()
    findings: list[Finding] = []
    for root, dirnames, filenames in os.walk(overlay_dir, followlinks=False):
        _prune_skip_dirs(dirnames)
        for name in sorted(filenames):
            err = _check_file_utf8(overlay_dir, os.path.join(root, name))
            if err is not None:
                findings.append(err)
    return tuple(findings)


def _load_parsed_map(map_path: str) -> tuple[tuple | None, Finding | None]:
    if not os.path.isfile(map_path):
        err = _blocking_finding(
            "MAP_NOT_FOUND", map_path, "structure_map.md not found",
            "Provide a valid --map path",
        )
        return (None, err)
    try:
        parsed = map_core.parse_structure_map(_read_text_file(map_path))
        return (parsed, None)
    except Exception as exc:
        err = _blocking_finding(
            "MAP_PARSE_ERROR", map_path, str(exc), "Fix structure_map.md syntax"
        )
        return (None, err)


def _safe_get_adapter(lang_id: str) -> tuple[object | None, Finding | None]:
    try:
        return (adapter_registry.get_language_adapter(lang_id), None)
    except ValueError as exc:
        err = _blocking_finding(
            "UNKNOWN_LANG_ADAPTER", lang_id, str(exc),
            "Use an installed language adapter such as 'python'",
        )
        return (None, err)


def _safe_get_lang_ports(
    lang_id: str,
) -> tuple[object | None, object | None, object | None, Finding | None]:
    try:
        adapter = adapter_registry.get_language_adapter(lang_id)
        test_supply = adapter_registry.get_test_supply(lang_id)
        tc_supply = adapter_registry.get_toolchain_supply(lang_id)
        return (adapter, test_supply, tc_supply, None)
    except ValueError as exc:
        err = _blocking_finding(
            "UNKNOWN_LANG_ADAPTER", lang_id, str(exc),
            "Use an installed language adapter such as 'python'",
        )
        return (None, None, None, err)


def _collect_all_public_sigs(units: tuple[UnitContract, ...]) -> tuple[str, ...]:
    sigs: list[str] = []
    for unit in units:
        sigs.extend(unit.public_signatures)
    return tuple(sigs)


def _missing_preserve_findings(
    cut_plan: RepoCutPlan,
) -> tuple[list[Finding], set[tuple[str, str]]]:
    hash_map = dict(cut_plan.preserve_hashes)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for entry in cut_plan.entries:
        if entry.cut_scope == "preserve" and not hash_map.get(entry.path, "").strip():
            seen.add(("PRESERVE_HASH_MISSING", entry.path))
            findings.append(_blocking_finding(
                "PRESERVE_HASH_MISSING", entry.path,
                f"Preserved file missing SHA-256 in preserve_hashes: {entry.path}",
                "Add the KP0 SHA-256 hash under [repo_cut.preserve_hashes]",
            ))
    return (findings, seen)


def _check_kp1_preserve_hashes(cut_plan: RepoCutPlan) -> tuple[Finding, ...]:
    findings, seen = _missing_preserve_findings(cut_plan)
    for fnd in map_to_env_core.verify_preserve_hashes(cut_plan, cut_plan.preserve_hashes):
        key = (fnd.code, fnd.pointer)
        if key not in seen:
            seen.add(key)
            findings.append(fnd)
    return tuple(findings)


def _collect_kp1_findings(
    policy: TargetPolicy, tier_policy: object,
    cut_plan: RepoCutPlan, units: tuple[UnitContract, ...],
) -> tuple[Finding, ...]:
    adapter, port_err = _safe_get_adapter(policy.lang or "python")
    findings: list[Finding] = list(map_core.validate_unit_dag(tier_policy, units))
    if port_err is not None:
        findings.append(port_err)
    else:
        findings.extend(adapter.validate_signatures(_collect_all_public_sigs(units)))
    findings.extend(_check_kp1_preserve_hashes(cut_plan))
    return tuple(findings)


def _active_unit_ids(units: tuple[UnitContract, ...]) -> tuple[str, ...]:
    ids: list[str] = []
    for unit in units:
        if unit.cut_scope in _ACTIVE_SCOPES:
            ids.append(unit.unit_id)
    return tuple(ids)


def _gate_kp1(
    _legacy_root: str, opts: tuple[tuple[str, str], ...], paths: _GatePaths
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    parsed, err = _load_parsed_map(paths.map_path)
    if err is not None:
        return _fail_receipt("local_gates.gate.kp1", err, as_json)
    policy, tier_policy, cut_plan, _, units = parsed
    findings = _collect_kp1_findings(policy, tier_policy, cut_plan, units)
    details = (
        ("stage", "kp1"),
        ("unit_count", str(len(units))),
        ("active_units", ",".join(_active_unit_ids(units))),
    )
    return local_sandbox.seal_and_format_receipt(
        "gate", "local_gates.gate.kp1", details, (), findings, as_json
    )


def _recompute_baseline_fp(data: dict[str, object]) -> str:
    core_obj: dict[str, object] = {}
    for key in _BASELINE_CORE_KEYS:
        if key in data:
            core_obj[key] = data[key]
    raw = json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return ir_core.compute_fingerprint(raw)


def _baseline_tampered(bpath: str, message: str) -> Finding:
    return _blocking_finding(
        "BASELINE_TAMPERED", bpath, message,
        "Re-run scan to regenerate a valid KP0 surface_baseline.json",
    )


def _load_baseline_json(bpath: str) -> tuple[dict[str, object] | None, Finding | None]:
    try:
        data = json.loads(_read_text_file(bpath))
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
        return (None, _baseline_tampered(bpath, f"Failed to read baseline JSON: {exc}"))
    if not isinstance(data, dict):
        return (None, _baseline_tampered(bpath, "Baseline JSON root must be an object"))
    recorded = data.get("baseline_fp")
    if not isinstance(recorded, str) or recorded != _recompute_baseline_fp(data):
        return (None, _baseline_tampered(bpath, "Baseline baseline_fp mismatch"))
    return (data, None)


def _load_verified_baseline(
    metadata_dir: str,
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    bpath = os.path.join(metadata_dir, "surface_baseline.json")
    if not os.path.isfile(bpath):
        item = UncheckedItem(
            item="kp0_baseline_integrity",
            reason="KP0 surface_baseline.json not found",
        )
        return (None, (item,), ())
    data, err = _load_baseline_json(bpath)
    if err is not None:
        return (None, (), (err,))
    file_hashes = data.get("file_hashes")
    if not isinstance(file_hashes, dict) or not file_hashes:
        item = UncheckedItem(
            item="kp0_legacy_file_hashes",
            reason="surface_baseline.json missing non-empty file_hashes",
        )
        return (data, (item,), ())
    return (data, (), ())


def _run_pre_gate_guards(
    legacy_root: str, paths: _GatePaths, opts: tuple[tuple[str, str], ...],
    units: tuple[UnitContract, ...], surfaces: tuple[SurfaceEntry, ...],
    required_units: tuple[UnitContract, ...],
    require_kp4: bool = False, live_diff_fp: str | None = None,
) -> tuple[dict[str, object] | None, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    baseline_data, base_unch, base_f = _load_verified_baseline(paths.metadata_dir)
    legacy_f = local_sandbox.verify_legacy_integrity(legacy_root, paths.metadata_dir)
    rcpt_unch, rcpt_f = local_receipts.verify_stage_audit_receipts(
        legacy_root, paths.metadata_dir, paths.map_path, paths.units_dir,
        opts, units, surfaces, required_units,
        require_kp4=require_kp4, live_diff_fp=live_diff_fp,
    )
    return (
        baseline_data,
        _dedup_unchecked(base_unch + rcpt_unch),
        base_f + legacy_f + rcpt_f,
    )


def _file_to_module_name(rel_file: str) -> str:
    norm = rel_file.replace("\\", "/")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        norm = norm[: -len("/__init__.py")]
    elif norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _check_unit_static(
    adapter: object, unit: UnitContract, policy: TargetPolicy, src_root: str
) -> tuple[Finding, ...]:
    src_path = os.path.join(src_root, unit.file)
    if not os.path.isfile(src_path):
        return (_blocking_finding(
            "UNIT_FILE_MISSING", unit.file, "unit file missing", "Build unit"
        ),)
    code_files = ((unit.file, _read_text_file(src_path)),)
    whitelists = ((unit.file, unit.allowed_meta_imports),)
    _, metrics, load_events, parse_f = adapter.parse_and_map(code_files, whitelists, policy)
    comp_f = map_to_env_core.check_complexity_and_purity(metrics, load_events, unit, policy)
    env_signals = adapter.extract_static_env(code_files, ())
    env_f = map_to_env_core.verify_static_env((unit,), env_signals)
    return parse_f + comp_f + env_f


def _unit_spot_table(adapter: object, unit_file: str, src_root: str) -> SpotTable:
    src_path = os.path.join(src_root, unit_file)
    if not os.path.isfile(src_path):
        return SpotTable(spots=())
    spot_table, _, _, _ = adapter.observe_legacy(((unit_file, _read_text_file(src_path)),))
    return spot_table


def _is_cut_unit_in_overlay(unit: UnitContract, overlay_dir: str) -> bool:
    if unit.cut_scope not in _ACTIVE_SCOPES:
        return False
    return os.path.isfile(os.path.join(overlay_dir, unit.file))


def _find_unit_by_id(
    units: tuple[UnitContract, ...], unit_id: str
) -> tuple[UnitContract, ...]:
    for unit in units:
        if unit.unit_id == unit_id:
            return (unit,)
    return ()


def _select_kp3_units(
    units: tuple[UnitContract, ...], unit_opt: str, overlay_dir: str
) -> tuple[tuple[UnitContract, ...], Finding | None]:
    if unit_opt:
        matched = _find_unit_by_id(units, unit_opt)
        if matched:
            return (matched, None)
        return ((), _blocking_finding("UNKNOWN_UNIT", unit_opt, "unit not in map", "Check --unit"))
    present = tuple(u for u in units if _is_cut_unit_in_overlay(u, overlay_dir))
    if present:
        return (present, None)
    err = _blocking_finding(
        "NO_OVERLAY_UNITS", overlay_dir, "no cut units in overlay", "Check --overlay"
    )
    return ((), err)


def _zone_run_passed(rc: int, trace: ProbeTrace) -> bool:
    if rc != 0 or trace.exit_code != 0:
        return False
    if trace.fault_origin != "none":
        return False
    return trace.cases_failed == 0 and not trace.internal_mock


def _count_hit_spots(spot_table: SpotTable, chain_lock: ChainLock) -> int:
    dark_set = set(chain_lock.dark_spots)
    hits = 0
    for spot in spot_table.spots:
        if spot[0] not in dark_set:
            hits += 1
    return hits


def _format_zone_fail_msg(
    unit_id: str, rc: int, fault_origin: str,
    categories: tuple[str, ...], stderr_tail: str,
) -> str:
    cats = ",".join(categories)
    msg = f"unit={unit_id} rc={rc} fault_origin={fault_origin}"
    if cats:
        msg = f"{msg} categories={cats}"
    if stderr_tail.strip():
        msg = f"{msg} stderr={stderr_tail.strip()}"
    return msg


def _build_zone_failure_finding(
    unit_id: str, unit_file: str, rc: int, trace: ProbeTrace, stderr_tail: str
) -> Finding:
    fault_origin = trace.fault_origin
    if not fault_origin or fault_origin == "none":
        fault_origin = zone_chain_core.classify_probe_fault(
            trace, unit_file, "test_blind.py"
        )
    msg = _format_zone_fail_msg(
        unit_id, rc, fault_origin, trace.failure_categories, stderr_tail
    )
    if fault_origin == "environment_error":
        return _blocking_finding(
            "SANDBOX_ENVIRONMENT_ERROR", unit_id, msg,
            "Fix sandbox/environment issue or increase --timeout",
        )
    return _blocking_finding(
        "BLIND_TEST_FAILED", unit_id, msg,
        "Fix unit implementation or blind test failure",
    )


def _zone_blind_findings(
    unit_id: str, unit_file: str, rc: int, trace: ProbeTrace,
    stderr_tail: str, sb_findings: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = list(sb_findings)
    if trace.internal_mock:
        findings.append(_blocking_finding(
            "MOCK_CUT", unit_id,
            f"Internal mock detected in blind test for {unit_id}",
            "Remove mocks of unit internals from test_blind.py",
        ))
    if not _zone_run_passed(rc, trace) and not _has_any_code(sb_findings, _PRE_EXEC_ERROR_CODES):
        findings.append(_build_zone_failure_finding(unit_id, unit_file, rc, trace, stderr_tail))
    return tuple(findings)


def _stage_and_build_blind_plan(
    test_supply: object, work_dir: str, unit_id: str,
    test_source: str, test_runner: str,
) -> TestDiscoveryPlan:
    staged_path = test_supply.stage_blind_test_path(work_dir, unit_id, "test_blind.py")
    repo_io.write_atomic_text(staged_path, test_source)
    return TestDiscoveryPlan(
        test_paths=(staged_path,), doctest_paths=(), runner_hint=test_runner,
        config_files=(), extra_args=("--noconftest",),
    )


def _load_and_gate_blind_test(
    adapter: object, unit: UnitContract, units_dir: str
) -> tuple[str | None, tuple[Finding, ...]]:
    blind_path = os.path.join(units_dir, unit.unit_id, "test_blind.py")
    if not os.path.isfile(blind_path):
        err = _blocking_finding(
            "MISSING_BLIND_SUITE", unit.unit_id, "blind test suite missing",
            f"Create units/{unit.unit_id}/test_blind.py",
        )
        return (None, (err,))
    test_source = _read_text_file(blind_path)
    mod_name = _file_to_module_name(unit.file)
    ast_f = adapter.validate_blind_test_ast(test_source, (mod_name,), unit.allowed_env)
    return (test_source, ast_f)


def _summarize_blind_zone(
    unit: UnitContract, spot_table: SpotTable, rc: int, trace: ProbeTrace,
    chain_lock: ChainLock, stderr_tail: str,
    sb_unch: tuple[UncheckedItem, ...], sb_f: tuple[Finding, ...],
) -> _ZoneRunSummary:
    zone_f = zone_chain_core.verify_zero_dark_and_mocks(chain_lock, spot_table)
    blind_f = _zone_blind_findings(unit.unit_id, unit.file, rc, trace, stderr_tail, sb_f)
    hits = _count_hit_spots(spot_table, chain_lock)
    darks = len(chain_lock.dark_spots)
    passed_ok = (
        _zone_run_passed(rc, trace)
        and not _has_blocking(zone_f)
        and not _has_blocking(sb_f)
    )
    if passed_ok:
        return _ZoneRunSummary(blind_f + zone_f, _dedup_unchecked(sb_unch), 1, 0, hits, darks)
    return _ZoneRunSummary(blind_f + zone_f, _dedup_unchecked(sb_unch), 0, 1, hits, darks)


def _run_blind_zone_in_dir(
    legacy_root: str, work_dir: str, lang_id: str, stage: str,
    ports: tuple[object, object], unit: UnitContract, spot_table: SpotTable,
    units_dir: str, test_runner: str, opts: tuple[tuple[str, str], ...],
) -> _ZoneRunSummary:
    adapter, test_supply = ports
    test_source, pre_f = _load_and_gate_blind_test(adapter, unit, units_dir)
    if test_source is None:
        return _ZoneRunSummary(pre_f, (), 0, 0, 0, len(spot_table.spots))
    if _has_blocking(pre_f):
        return _ZoneRunSummary(pre_f, (), 0, 1, 0, len(spot_table.spots))
    plan = _stage_and_build_blind_plan(test_supply, work_dir, unit.unit_id, test_source, test_runner)
    rc, trace, lock, stderr_tail, sb_unch, sb_f = local_sandbox.run_zone_in_sandbox(
        legacy_root, work_dir, lang_id, stage, unit.unit_id, spot_table,
        (_file_to_module_name(unit.file),), plan, (), opts, trace_mode="full_chains",
    )
    return _summarize_blind_zone(unit, spot_table, rc, trace, lock, stderr_tail, sb_unch, sb_f)


def _run_kp3_unit_check(
    legacy_root: str, lang_id: str, ports: tuple[object, object],
    unit: UnitContract, policy: TargetPolicy, paths: _GatePaths,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> _ZoneRunSummary:
    sym_err = _check_overlay_symlink(paths.overlay_dir)
    if sym_err is not None:
        return _ZoneRunSummary((sym_err,), (), 0, 1, 0, 0)
    adapter = ports[0]
    static_f = _check_unit_static(adapter, unit, policy, paths.overlay_dir)
    spot_table = _unit_spot_table(adapter, unit.file, paths.overlay_dir)
    with tempfile.TemporaryDirectory() as merged_dir:
        _copy_tree_isolated(legacy_root, merged_dir)
        _copy_tree_isolated(paths.overlay_dir, merged_dir)
        res = _run_blind_zone_in_dir(
            legacy_root, merged_dir, lang_id, "kp3", ports,
            unit, spot_table, paths.units_dir, test_runner, opts,
        )
    return _ZoneRunSummary(
        static_f + res.findings, res.unchecked, res.passed, res.failed, res.hits, res.darks
    )


def _collect_kp3_results(
    legacy_root: str, lang_id: str, ports: tuple[object, object],
    selected: tuple[UnitContract, ...], policy: TargetPolicy, paths: _GatePaths,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> _ZoneRunSummary:
    findings: list[Finding] = []
    unchecked: list[UncheckedItem] = []
    passed = 0
    failed = 0
    hits = 0
    darks = 0
    for unit in selected:
        res = _run_kp3_unit_check(
            legacy_root, lang_id, ports, unit, policy, paths, test_runner, opts
        )
        findings.extend(res.findings)
        unchecked.extend(res.unchecked)
        passed += res.passed
        failed += res.failed
        hits += res.hits
        darks += res.darks
    return _ZoneRunSummary(tuple(findings), _dedup_unchecked(tuple(unchecked)), passed, failed, hits, darks)


def _kp3_details(
    selected: tuple[UnitContract, ...], passed: int, failed: int,
    stripped: int, hits: int, darks: int,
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


def _execute_kp3_units(
    legacy_root: str, parsed: tuple, selected: tuple[UnitContract, ...],
    paths: _GatePaths, opts: tuple[tuple[str, str], ...],
    stripped: int, test_runner: str, as_json: bool,
) -> tuple[FactEnvelope, str]:
    policy, _, _, surfaces, units = parsed
    _, pre_unch, pre_f = _run_pre_gate_guards(legacy_root, paths, opts, units, surfaces, selected)
    if _has_blocking_prefix(pre_f, "AUDIT_KEY_"):
        det = _kp3_details(selected, 0, 0, stripped, 0, 0)
        return local_sandbox.seal_and_format_receipt("gate", "local_gates.gate.kp3", det, pre_unch, pre_f, as_json)
    lang_id = policy.lang or "python"
    adapter, test_supply, _, port_err = _safe_get_lang_ports(lang_id)
    if port_err is not None:
        det = _kp3_details(selected, 0, 0, stripped, 0, 0)
        return local_sandbox.seal_and_format_receipt("gate", "local_gates.gate.kp3", det, pre_unch, pre_f + (port_err,), as_json)
    res = _collect_kp3_results(legacy_root, lang_id, (adapter, test_supply), selected, policy, paths, test_runner, opts)
    details = _kp3_details(selected, res.passed, res.failed, stripped, res.hits, res.darks)
    return local_sandbox.seal_and_format_receipt(
        "gate", "local_gates.gate.kp3", details, _dedup_unchecked(pre_unch + res.unchecked), pre_f + res.findings, as_json
    )


def _gate_kp3(
    legacy_root: str, opts: tuple[tuple[str, str], ...], paths: _GatePaths
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    sym_err = _check_overlay_symlink(paths.overlay_dir)
    if sym_err is not None:
        return _fail_receipt("local_gates.gate.kp3", sym_err, as_json)
    stripped, strip_err = _strip_pycache_safe(paths.overlay_dir, legacy_root)
    if strip_err is not None:
        return _fail_receipt("local_gates.gate.kp3", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths.map_path)
    if map_err is not None:
        return _fail_receipt("local_gates.gate.kp3", map_err, as_json)
    test_runner, runner_err = _resolve_test_runner(opts, "auto")
    if runner_err is not None:
        return _fail_receipt("local_gates.gate.kp3", runner_err, as_json)
    selected, sel_err = _select_kp3_units(parsed[4], _get_opt(opts, "unit"), paths.overlay_dir)
    if sel_err is not None:
        return _fail_receipt("local_gates.gate.kp3", sel_err, as_json)
    return _execute_kp3_units(legacy_root, parsed, selected, paths, opts, stripped, test_runner, as_json)


def _check_overlay_completeness(
    units: tuple[UnitContract, ...], overlay_dir: str
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for unit in units:
        if unit.cut_scope not in _ACTIVE_SCOPES:
            continue
        if not os.path.isfile(os.path.join(overlay_dir, unit.file)):
            findings.append(_blocking_finding(
                "MISSING_OVERLAY_UNIT", unit.file,
                f"Active cut unit missing in overlay: {unit.unit_id}",
                "Build all adapt/reconstruct units into overlay before gate kp4",
            ))
    return tuple(findings)


def _filter_py_files(
    files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    return tuple((p, s) for p, s in files if p.endswith(".py"))


def _is_test_py_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    base = os.path.basename(norm)
    if norm.startswith("tests/") or "/tests/" in norm:
        return True
    return base.startswith("test_") or base.endswith("_test.py")


def _filter_non_test_py_files(
    files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    return tuple((p, s) for p, s in files if p.endswith(".py") and not _is_test_py_path(p))


def _find_pyproject_text(files: tuple[tuple[str, str], ...]) -> str:
    for rel_path, text in files:
        if rel_path == "pyproject.toml":
            return text
    return ""


def _format_func_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "def"
    if isinstance(node, ast.AsyncFunctionDef):
        prefix = "async def"
    args_s = ast.unparse(node.args)
    if node.returns is not None:
        return f"{prefix} {node.name}({args_s}) -> {ast.unparse(node.returns)}:"
    return f"{prefix} {node.name}({args_s}):"


def _extract_top_level_sigs(src: str) -> tuple[str, ...]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ()
    sigs: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sigs.append(_format_func_sig(node))
    return tuple(sigs)


def _check_kp4_handoffs(
    adapter: object, units: tuple[UnitContract, ...],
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


def _check_kp4_surface_snaps(
    adapter: object, leg_snap: RepoSnapshot, tgt_snap: RepoSnapshot,
    cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...],
) -> tuple[Finding, ...]:
    leg_inv = adapter.extract_public_surface(
        _filter_non_test_py_files(leg_snap.files), _find_pyproject_text(leg_snap.files)
    )
    tgt_inv = adapter.extract_public_surface(
        _filter_non_test_py_files(tgt_snap.files), _find_pyproject_text(tgt_snap.files)
    )
    diff = map_to_env_core.compute_public_surface_diff(leg_inv, tgt_inv)
    return map_to_env_core.verify_public_surface_diff(diff, cut_plan, surfaces)


def _check_kp4_structural(
    adapter: object, leg_snap: RepoSnapshot, tgt_snap: RepoSnapshot, parsed: tuple
) -> tuple[Finding, ...]:
    _, tier_policy, cut_plan, surfaces, units = parsed
    findings: list[Finding] = []
    findings.extend(map_core.validate_unit_dag(tier_policy, units))
    link_graph = adapter.extract_links(_filter_py_files(tgt_snap.files))
    findings.extend(map_to_env_core.verify_registered_files_and_signatures(units, link_graph))
    findings.extend(_check_kp4_handoffs(adapter, units, tgt_snap.files))
    findings.extend(_check_kp4_surface_snaps(adapter, leg_snap, tgt_snap, cut_plan, surfaces))
    return tuple(findings)


def _safe_snapshot(root_dir: str) -> tuple[RepoSnapshot | None, Finding | None]:
    try:
        return (repo_io.read_repo_snapshot(root_dir, None), None)
    except (ValueError, OSError) as exc:
        err = _blocking_finding(
            "SNAPSHOT_READ_FAILED", root_dir, str(exc),
            "Fix unreadable or invalid source files in repository",
        )
        return (None, err)


def _kp4_snapshot_pair(
    legacy_root: str, target_root: str
) -> tuple[RepoSnapshot | None, RepoSnapshot | None, tuple[Finding, ...]]:
    leg_snap, leg_err = _safe_snapshot(legacy_root)
    if leg_err is not None:
        return (None, None, (leg_err,))
    tgt_snap, tgt_err = _safe_snapshot(target_root)
    if tgt_err is not None:
        return (leg_snap, None, (tgt_err,))
    return (leg_snap, tgt_snap, ())


def _run_one_kp4_unit(
    legacy_root: str, target_root: str, lang_id: str, ports: tuple[object, object],
    unit: UnitContract, policy: TargetPolicy, paths: _GatePaths,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> _ZoneRunSummary:
    adapter = ports[0]
    static_f = _check_unit_static(adapter, unit, policy, target_root)
    spot_table = _unit_spot_table(adapter, unit.file, target_root)
    with tempfile.TemporaryDirectory() as unit_work_dir:
        _copy_tree_isolated(target_root, unit_work_dir)
        res = _run_blind_zone_in_dir(
            legacy_root, unit_work_dir, lang_id, "kp4", ports,
            unit, spot_table, paths.units_dir, test_runner, opts,
        )
    return _ZoneRunSummary(
        static_f + res.findings, res.unchecked, res.passed, res.failed, res.hits, res.darks
    )


def _run_kp4_unit_checks(
    legacy_root: str, target_root: str, lang_id: str, ports: tuple[object, object],
    active_units: tuple[UnitContract, ...], policy: TargetPolicy, paths: _GatePaths,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> _ZoneRunSummary:
    findings: list[Finding] = []
    unchecked: list[UncheckedItem] = []
    passed = 0
    failed = 0
    hits = 0
    darks = 0
    for unit in active_units:
        res = _run_one_kp4_unit(
            legacy_root, target_root, lang_id, ports, unit, policy, paths, test_runner, opts
        )
        findings.extend(res.findings)
        unchecked.extend(res.unchecked)
        passed += res.passed
        failed += res.failed
        hits += res.hits
        darks += res.darks
    return _ZoneRunSummary(tuple(findings), _dedup_unchecked(tuple(unchecked)), passed, failed, hits, darks)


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


def _has_partial_unchecked_entry(raw_scope: object) -> bool:
    if not isinstance(raw_scope, (list, tuple)):
        return False
    for entry in raw_scope:
        if isinstance(entry, dict) and entry.get("item") == "baseline_partial_batches":
            return True
    return False


def _is_partial_baseline(baseline_data: dict[str, object]) -> bool:
    if baseline_data.get("partial_batches") is True:
        return True
    return _has_partial_unchecked_entry(baseline_data.get("unchecked_scope"))


def _extract_replay_plan(
    baseline_data: dict[str, object] | None, fallback_runner: str
) -> tuple[int, TestDiscoveryPlan | None, str, bool]:
    if baseline_data is None:
        return (0, None, fallback_runner, False)
    kp0_partial = _is_partial_baseline(baseline_data)
    count = _positive_int_or_zero(baseline_data.get("baseline_test_count"))
    plan_obj = baseline_data.get("baseline_test_plan")
    if count <= 0 or not isinstance(plan_obj, dict):
        return (0, None, fallback_runner, kp0_partial)
    t_paths = _str_tuple_from_obj(plan_obj.get("test_paths"))
    d_paths = _str_tuple_from_obj(plan_obj.get("doctest_paths"))
    if not t_paths and not d_paths:
        return (0, None, fallback_runner, kp0_partial)
    runner = _resolve_replay_runner(plan_obj, fallback_runner)
    plan = TestDiscoveryPlan(
        test_paths=t_paths, doctest_paths=d_paths, runner_hint=runner,
        config_files=(), extra_args=_str_tuple_from_obj(plan_obj.get("extra_args")),
    )
    return (count, plan, runner, kp0_partial)


def _collect_replay_test_pairs(
    tgt_files: tuple[tuple[str, str], ...], test_paths: tuple[str, ...]
) -> tuple[tuple[str, str], ...]:
    file_map = dict(tgt_files)
    pairs: list[tuple[str, str]] = []
    for path in test_paths:
        if path in file_map:
            pairs.append((path, file_map[path]))
    return tuple(pairs)


def _run_single_replay_batch(
    legacy_root: str, target_root: str, lang_id: str,
    batch: scan_plan_core.ScanBatch, replay_runner: str,
    trace_mode: str, opts: tuple[tuple[str, str], ...],
) -> tuple[BatchTraceResult, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    batch_plan = TestDiscoveryPlan(
        test_paths=batch.test_paths, doctest_paths=batch.doctest_paths,
        runner_hint=replay_runner, config_files=(), extra_args=batch.extra_args,
    )
    with tempfile.TemporaryDirectory() as replay_dir:
        _copy_tree_isolated(target_root, replay_dir)
        rc, trace, _, stderr_tail, sb_unch, sb_f = local_sandbox.run_zone_in_sandbox(
            legacy_root, replay_dir, lang_id, "kp4", None,
            SpotTable(spots=()), (), batch_plan, (), opts, trace_mode=trace_mode,
        )
    result = BatchTraceResult(
        batch_id=batch.batch_id, test_paths=batch.test_paths, exit_code=rc,
        trace=trace, stderr_tail=stderr_tail, risk_tags=batch.risk_tags,
    )
    return (result, sb_unch, sb_f)


def _run_replay_batches(
    legacy_root: str, target_root: str, lang_id: str,
    exec_plan: scan_plan_core.ScanExecutionPlan,
    replay_runner: str, opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[BatchTraceResult, ...], tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    results: list[BatchTraceResult] = []
    unchecked: list[UncheckedItem] = []
    findings: list[Finding] = []
    for batch in exec_plan.batches:
        res, sb_unch, sb_f = _run_single_replay_batch(
            legacy_root, target_root, lang_id, batch,
            replay_runner, exec_plan.trace_mode, opts,
        )
        results.append(res)
        unchecked.extend(sb_unch)
        findings.extend(sb_f)
    return (tuple(results), _dedup_unchecked(tuple(unchecked)), tuple(findings))


def _all_failed_env_error(
    failed_batches: tuple[tuple[str, int, str, tuple[str, ...], str], ...],
) -> bool:
    if not failed_batches:
        return False
    for item in failed_batches:
        if item[2] != "environment_error":
            return False
    return True


def _replay_failure_finding(
    target_root: str, merged: scan_plan_core.MergedScanResult
) -> Finding:
    summary_parts = [
        f"{b[0]}(rc={b[1]},origin={b[2]})" for b in merged.failed_batches
    ]
    msg = f"KP4 baseline replay failed: {'; '.join(summary_parts)}"
    if _all_failed_env_error(merged.failed_batches):
        return _blocking_finding(
            "SANDBOX_ENVIRONMENT_ERROR", target_root, msg,
            "Fix sandbox/environment issue or increase --timeout",
        )
    return _blocking_finding(
        "KP4_BASELINE_REPLAY_FAILED", target_root, msg,
        "Fix regression causing KP4 baseline replay batch failures",
    )


def _replay_initial_unchecked(kp0_partial: bool) -> list[UncheckedItem]:
    if not kp0_partial:
        return []
    return [UncheckedItem(
        item="kp4_baseline_partial",
        reason="KP0 surface_baseline.json recorded partial batch failures",
    )]


def _replay_kp4_baseline_tests(
    legacy_root: str, target_root: str, lang_id: str,
    tgt_snap: RepoSnapshot, baseline_data: dict[str, object] | None,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[Finding, ...], tuple[UncheckedItem, ...], tuple[tuple[str, str], ...]]:
    base_cnt, plan, runner, kp0_partial = _extract_replay_plan(baseline_data, test_runner)
    unchecked = _replay_initial_unchecked(kp0_partial)
    if base_cnt <= 0 or plan is None:
        unchecked.append(UncheckedItem(
            item="test_count_regression",
            reason="No structured KP0 baseline_test_count available",
        ))
        return ((), _dedup_unchecked(tuple(unchecked)), ())
    test_risks = scan_plan_core.classify_test_risks(
        _collect_replay_test_pairs(tgt_snap.files, plan.test_paths)
    )
    spot_cnt = _positive_int_or_zero(baseline_data.get("spot_count"))
    exec_plan = scan_plan_core.plan_repo_scan(
        spot_cnt, plan, test_risks, timeout_sec=local_sandbox.resolve_timeout_sec(opts)
    )
    return _finish_kp4_replay(
        legacy_root, target_root, lang_id, base_cnt, exec_plan, runner, opts, unchecked
    )


def _finish_kp4_replay(
    legacy_root: str, target_root: str, lang_id: str, base_cnt: int,
    exec_plan: scan_plan_core.ScanExecutionPlan, runner: str,
    opts: tuple[tuple[str, str], ...], unchecked: list[UncheckedItem],
) -> tuple[tuple[Finding, ...], tuple[UncheckedItem, ...], tuple[tuple[str, str], ...]]:
    results, sb_unch, sb_f = _run_replay_batches(
        legacy_root, target_root, lang_id, exec_plan, runner, opts
    )
    unchecked.extend(sb_unch)
    findings: list[Finding] = list(sb_f)
    merged = scan_plan_core.merge_batch_traces(SpotTable(spots=()), results)
    findings.extend(
        zone_chain_core.verify_test_count_preserved(base_cnt, merged.cases_passed, target_root)
    )
    if not merged.all_passed and not _has_any_code(sb_f, _PRE_EXEC_ERROR_CODES):
        findings.append(_replay_failure_finding(target_root, merged))
    details = (
        ("baseline_test_count", str(base_cnt)),
        ("post_test_count", str(merged.cases_passed)),
        ("replay_strategy", exec_plan.strategy),
        ("replay_batches", str(len(exec_plan.batches))),
    )
    return (tuple(findings), _dedup_unchecked(tuple(unchecked)), details)


def _find_surface_tests_dir(base_dir: str, target_root: str) -> str | None:
    cand1 = os.path.join(base_dir, "surface_tests")
    if os.path.isdir(cand1):
        return cand1
    cand2 = os.path.join(target_root, "tests")
    if os.path.isdir(cand2):
        return cand2
    return None


def _preferred_publish_os_driver() -> str:
    if os.uname().sysname == "Darwin":
        return "seatbelt"
    return "bwrap"


def _resolve_publish_driver(
    allow_unsandboxed: bool,
) -> tuple[object | None, str, tuple[UncheckedItem, ...]]:
    os_name = _preferred_publish_os_driver()
    try:
        driver = adapter_registry.get_sandbox_driver(os_name)
        if ir_core.resolve_exit_code((driver.probe_driver(os_name),)) == 0:
            return (driver, os_name, ())
    except ValueError:
        pass
    if not allow_unsandboxed:
        item = UncheckedItem(
            item="kp4_publish_gate",
            reason=f"Sandbox driver '{os_name}' unavailable for KP4 publish gate",
        )
        return (None, os_name, (item,))
    clean = adapter_registry.get_sandbox_driver("clean_dir")
    item = UncheckedItem(
        item="os_sandbox_isolation",
        reason="Executed via clean_dir fallback (--allow-unsandboxed); no OS filesystem/network isolation",
    )
    return (clean, "clean_dir", (item,))


def _merge_unique_mounts(
    groups: tuple[tuple[SupplyMount, ...], ...],
) -> tuple[SupplyMount, ...]:
    seen: set[str] = set()
    merged: list[SupplyMount] = []
    for group in groups:
        for mount in group:
            real = os.path.realpath(mount.source_path)
            if real not in seen:
                seen.add(real)
                merged.append(mount)
    return tuple(merged)


def _build_publish_mounts(
    driver: object, toolchain_supply: object,
    legacy_root: str, target_root: str, target_venv: str | None,
) -> tuple[tuple[SupplyMount, ...], Finding | None]:
    try:
        rt_mounts = driver.resolve_runtime_mounts(legacy_root, target_venv, None)
        tc_mounts = toolchain_supply.resolve_supply_mounts(legacy_root, target_venv, None)
    except ValueError as exc:
        err = _blocking_finding(
            "SANDBOX_MOUNT_ERROR", target_venv or legacy_root, str(exc),
            "Pass a valid --venv directory or fix runtime mounts",
        )
        return ((), err)
    real_tgt = os.path.realpath(target_root)
    tgt_mount = (SupplyMount(kind="runtime", source_path=real_tgt, target_path=real_tgt, read_only=True),)
    return (_merge_unique_mounts((rt_mounts, tc_mounts, tgt_mount)), None)


def _build_publish_manifest(
    driver_name: str, pub_work: str, mounts: tuple[SupplyMount, ...]
) -> RoomManifest:
    net_mode = "offline"
    if driver_name == "clean_dir":
        net_mode = "online"
    return RoomManifest(
        stage="kp4", role="local_gate_stages", unit_id=None, work_dir=pub_work,
        network_mode=net_mode, network_allowlist=(), driver_name=driver_name,
        allowed_env=(), mounts=mounts, allowed_system_fns=(),
        max_steps=1, max_read_bytes=0, child_trace_fd=None,
    )


def _format_publish_outcome(
    pub: object, target_root: str
) -> tuple[tuple[Finding, ...], tuple[tuple[str, str], ...]]:
    pub_ok = bool(pub.passed and pub.exit_code == 0)
    details = (("publish_gate_passed", _bool_str(pub_ok)),)
    if pub_ok:
        return ((), details)
    msg = f"KP4 publish gate failed (exit_code={pub.exit_code})"
    if pub.summary:
        msg = pub.summary[-1000:]
    err = _blocking_finding(
        "KP4_PUBLISH_GATE_FAILED", target_root, msg,
        "Fix package build or surface tests for KP4 publish gate",
    )
    return ((err,), details)


def _exec_publish_in_room(
    driver: object, driver_name: str, toolchain_supply: object,
    legacy_root: str, target_root: str, surface_tests_dir: str,
    target_venv: str | None, policy: TargetPolicy, timeout_sec: int,
) -> tuple[tuple[Finding, ...], tuple[tuple[str, str], ...]]:
    sym_err = _check_surface_tests_symlink(surface_tests_dir)
    if sym_err is not None:
        return ((sym_err,), ())
    mounts, mount_err = _build_publish_mounts(
        driver, toolchain_supply, legacy_root, target_root, target_venv
    )
    if mount_err is not None:
        return ((mount_err,), ())
    with tempfile.TemporaryDirectory() as pub_work:
        staged_tests = os.path.join(pub_work, "surface_tests")
        _copy_tree_isolated(surface_tests_dir, staged_tests)
        steps = toolchain_supply.build_publish_steps(
            target_root, staged_tests, None, target_venv, policy
        )
        manifest = _build_publish_manifest(driver_name, pub_work, mounts)
        pub = driver.run_publish_steps(manifest, steps, timeout_sec)
    return _format_publish_outcome(pub, target_root)


def _run_kp4_publish_gate(
    legacy_root: str, target_root: str, paths: _GatePaths,
    toolchain_supply: object, policy: TargetPolicy, opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[Finding, ...], tuple[UncheckedItem, ...], tuple[tuple[str, str], ...]]:
    surface_tests_dir = _find_surface_tests_dir(paths.base_dir, target_root)
    if surface_tests_dir is None:
        item = UncheckedItem("kp4_publish_gate", "No surface_tests or tests directory found for KP4 publish gate")
        return ((), (item,), ())
    sym_err = _check_surface_tests_symlink(surface_tests_dir)
    if sym_err is not None:
        return ((sym_err,), (), ())
    target_venv = _resolve_target_venv(opts)
    _, tc_findings = toolchain_supply.check_toolchain(target_venv)
    if _has_blocking(tc_findings):
        item = UncheckedItem("kp4_publish_gate", "Toolchain unavailable for KP4 publish gate")
        return ((), (item,), ())
    driver, dname, drv_unch = _resolve_publish_driver(_opt_bool(opts, "allow_unsandboxed"))
    if driver is None:
        return ((), drv_unch, ())
    pub_f, pub_d = _exec_publish_in_room(
        driver, dname, toolchain_supply, legacy_root, target_root,
        surface_tests_dir, target_venv, policy, local_sandbox.resolve_timeout_sec(opts),
    )
    return (pub_f, drv_unch, pub_d)


def _kp4_details(
    preserve_ok: bool, passed: int, failed: int,
    hits: int = 0, darks: int = 0, extra: tuple[tuple[str, str], ...] = (),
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


def _kp4_early_receipt(
    preserve_ok: bool, unchecked: tuple[UncheckedItem, ...],
    findings: tuple[Finding, ...], as_json: bool,
) -> tuple[FactEnvelope, str]:
    det = _kp4_details(preserve_ok, 0, 0)
    return local_sandbox.seal_and_format_receipt(
        "gate", "local_gates.gate.kp4", det, unchecked, findings, as_json
    )


def _evaluate_kp4_with_snaps(
    legacy_root: str, target_root: str, preserve_ok: bool, live_diff_fp: str,
    leg_snap: RepoSnapshot, tgt_snap: RepoSnapshot, parsed: tuple,
    paths: _GatePaths, opts: tuple[tuple[str, str], ...],
    test_runner: str, base_findings: list[Finding], as_json: bool,
) -> tuple[FactEnvelope, str]:
    policy, _, _, surfaces, units = parsed
    active = tuple(u for u in units if u.cut_scope in _ACTIVE_SCOPES)
    base_data, pre_unch, pre_f = _run_pre_gate_guards(
        legacy_root, paths, opts, units, surfaces, active,
        require_kp4=_opt_bool(opts, "require_kp4_receipt"), live_diff_fp=live_diff_fp,
    )
    base_findings.extend(pre_f)
    if _has_blocking_prefix(pre_f, "AUDIT_KEY_"):
        return _kp4_early_receipt(preserve_ok, pre_unch, tuple(base_findings), as_json)
    lang_id = policy.lang or "python"
    adapter, test_sup, tc_sup, port_err = _safe_get_lang_ports(lang_id)
    if port_err is not None:
        base_findings.append(port_err)
        return _kp4_early_receipt(preserve_ok, pre_unch, tuple(base_findings), as_json)
    base_findings.extend(_check_kp4_structural(adapter, leg_snap, tgt_snap, parsed))
    return _finish_kp4_execution(
        legacy_root, target_root, preserve_ok, lang_id, (adapter, test_sup), tc_sup,
        active, policy, tgt_snap, base_data, paths, opts, test_runner, base_findings, pre_unch, as_json,
    )


def _finish_kp4_execution(
    legacy_root: str, target_root: str, preserve_ok: bool, lang_id: str,
    ports: tuple[object, object], tc_supply: object,
    active_units: tuple[UnitContract, ...], policy: TargetPolicy,
    tgt_snap: RepoSnapshot, baseline_data: dict[str, object] | None,
    paths: _GatePaths, opts: tuple[tuple[str, str], ...], test_runner: str,
    base_findings: list[Finding], pre_unch: tuple[UncheckedItem, ...], as_json: bool,
) -> tuple[FactEnvelope, str]:
    u_res = _run_kp4_unit_checks(
        legacy_root, target_root, lang_id, ports, active_units, policy, paths, test_runner, opts
    )
    rep_f, rep_unch, rep_d = _replay_kp4_baseline_tests(
        legacy_root, target_root, lang_id, tgt_snap, baseline_data, test_runner, opts
    )
    pub_f, pub_unch, pub_d = _run_kp4_publish_gate(
        legacy_root, target_root, paths, tc_supply, policy, opts
    )
    all_findings = tuple(base_findings) + u_res.findings + rep_f + pub_f
    all_unch = _dedup_unchecked(pre_unch + u_res.unchecked + rep_unch + pub_unch)
    details = _kp4_details(preserve_ok, u_res.passed, u_res.failed, u_res.hits, u_res.darks, rep_d + pub_d)
    return local_sandbox.seal_and_format_receipt(
        "gate", "local_gates.gate.kp4", details, all_unch, all_findings, as_json
    )


def _evaluate_kp4_target(
    legacy_root: str, target_root: str, patch_res: PatchApplyResult,
    parsed: tuple, paths: _GatePaths, opts: tuple[tuple[str, str], ...],
    test_runner: str, as_json: bool,
) -> tuple[FactEnvelope, str]:
    findings: list[Finding] = []
    if not patch_res.preserve_verified:
        findings.append(_blocking_finding(
            "PRESERVE_HASH_MISMATCH", target_root, "preserve hash mismatch",
            "Restore preserved files",
        ))
    leg_snap, tgt_snap, snap_f = _kp4_snapshot_pair(legacy_root, target_root)
    if snap_f:
        findings.extend(snap_f)
        return _kp4_early_receipt(patch_res.preserve_verified, (), tuple(findings), as_json)
    live_diff_fp = ir_core.compute_fingerprint(patch_res.diff_text.encode("utf-8"))
    return _evaluate_kp4_with_snaps(
        legacy_root, target_root, patch_res.preserve_verified, live_diff_fp,
        leg_snap, tgt_snap, parsed, paths, opts, test_runner, findings, as_json,
    )


def _execute_kp4_in_target(
    legacy_root: str, target_root: str, parsed: tuple, paths: _GatePaths,
    opts: tuple[tuple[str, str], ...], test_runner: str, as_json: bool,
) -> tuple[FactEnvelope, str]:
    _, _, cut_plan, _, _ = parsed
    try:
        patch_res = repo_io.apply_overlay_as_patch(
            legacy_root, paths.overlay_dir, target_root, cut_plan
        )
    except (ValueError, FileExistsError, OSError) as exc:
        err = _blocking_finding(
            "PATCH_APPLY_FAILED", target_root, str(exc), "Fix overlay/target"
        )
        return _fail_receipt("local_gates.gate.kp4", err, as_json)
    return _evaluate_kp4_target(
        legacy_root, target_root, patch_res, parsed, paths, opts, test_runner, as_json
    )


def _run_kp4_with_target(
    legacy_root: str, target_opt: str, parsed: tuple, paths: _GatePaths,
    opts: tuple[tuple[str, str], ...], test_runner: str, as_json: bool,
) -> tuple[FactEnvelope, str]:
    if not target_opt:
        with tempfile.TemporaryDirectory() as tmp_target:
            return _execute_kp4_in_target(
                legacy_root, tmp_target, parsed, paths, opts, test_runner, as_json
            )
    disjoint = _are_disjoint(target_opt, legacy_root) and _are_disjoint(target_opt, paths.overlay_dir)
    if not disjoint:
        err = _blocking_finding(
            "TARGET_DISJOINT_VIOLATION", target_opt, "target must be disjoint",
            "Use clean target",
        )
        return _fail_receipt("local_gates.gate.kp4", err, as_json)
    return _execute_kp4_in_target(
        legacy_root, target_opt, parsed, paths, opts, test_runner, as_json
    )


def _validate_kp4_overlay(
    units: tuple[UnitContract, ...], overlay_dir: str
) -> tuple[Finding, ...]:
    missing = _check_overlay_completeness(units, overlay_dir)
    if missing:
        return missing
    return _validate_overlay_utf8(overlay_dir)


def _gate_kp4(
    legacy_root: str, opts: tuple[tuple[str, str], ...], paths: _GatePaths
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    sym_err = _check_overlay_symlink(paths.overlay_dir)
    if sym_err is not None:
        return _fail_receipt("local_gates.gate.kp4", sym_err, as_json)
    _, strip_err = _strip_pycache_safe(paths.overlay_dir, legacy_root)
    if strip_err is not None:
        return _fail_receipt("local_gates.gate.kp4", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths.map_path)
    if map_err is not None:
        return _fail_receipt("local_gates.gate.kp4", map_err, as_json)
    test_runner, runner_err = _resolve_test_runner(opts, "auto")
    if runner_err is not None:
        return _fail_receipt("local_gates.gate.kp4", runner_err, as_json)
    overlay_errs = _validate_kp4_overlay(parsed[4], paths.overlay_dir)
    if overlay_errs:
        return local_sandbox.seal_and_format_receipt("gate", "local_gates.gate.kp4", (("stage", "kp4"),), (), overlay_errs, as_json)
    return _run_kp4_with_target(legacy_root, paths.target_repo, parsed, paths, opts, test_runner, as_json)


def _dispatch_gate(
    stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...], paths: _GatePaths
) -> tuple[FactEnvelope, str]:
    if stage == "kp1":
        return _gate_kp1(legacy_root, opts, paths)
    if stage == "kp3":
        return _gate_kp3(legacy_root, opts, paths)
    return _gate_kp4(legacy_root, opts, paths)


def execute_local_gate(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    if stage not in ("kp1", "kp3", "kp4"):
        err = _blocking_finding(
            "UNKNOWN_GATE_STAGE", stage, f"Unknown gate stage: {stage}",
            "Use kp1, kp3, or kp4",
        )
        return _fail_receipt("local_gates.gate", err, as_json)
    if not os.path.isdir(legacy_root):
        err = _blocking_finding(
            "LEGACY_ROOT_NOT_FOUND", legacy_root, "legacy_root not found",
            "Pass an existing repo",
        )
        return _fail_receipt("local_gates.gate", err, as_json)
    paths = _paths_from_opts(legacy_root, opts)
    return _dispatch_gate(stage, legacy_root, opts, paths)
