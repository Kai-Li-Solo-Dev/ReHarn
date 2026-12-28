from __future__ import annotations

import json
import os
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    scan_plan_core,
)
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    ChainLock,
    FactEnvelope,
    Finding,
    ProbeTrace,
    SpotTable,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
)
from reharn.units import local_sandbox, repo_io

_SKIP_COPY_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", ".pytest_cache"}
)
_CONFIG_FILE_NAMES: frozenset[str] = frozenset(
    {"pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"}
)
_VALID_TEST_RUNNERS: tuple[str, ...] = ("auto", "pytest", "unittest")
_PRE_EXEC_CODES: frozenset[str] = frozenset(
    {
        "INVALID_TEST_CMD",
        "SANDBOX_MOUNT_ERROR",
        "SANDBOX_UNAVAILABLE",
        "UNKNOWN_LANG_ADAPTER",
        "INVALID_TEST_RUNNER",
    }
)
_MAX_DARK_SPOTS_DETAIL: int = 50
_MAX_DARK_SPOTS_MSG: int = 10
_MAX_STDERR_TAIL_CHARS: int = 1000
_HOTSPOT_MAX_CC: int = 6
_HOTSPOT_MAX_NESTING: int = 3
_HOTSPOT_MAX_LINES: int = 25


def _blocking_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding:
    return Finding(
        code=code, severity="BLOCKING", unit_id="local_scan",
        pointer=pointer, message=message, suggestion=suggestion,
    )


def _warning_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding:
    return Finding(
        code=code, severity="WARNING", unit_id="local_scan",
        pointer=pointer, message=message, suggestion=suggestion,
    )


def _fail_receipt(finding: Finding, as_json: bool) -> tuple[FactEnvelope, str]:
    return local_sandbox.seal_and_format_receipt(
        "scan", "local_scan.scan", (), (), (finding,), as_json
    )


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.severity in BLOCKING_SEVERITIES:
            return True
    return False


def _has_pre_exec_error(findings: tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.code in _PRE_EXEC_CODES:
            return True
    return False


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


def _split_csv(raw: str) -> tuple[str, ...]:
    parts: list[str] = []
    for item in raw.split(","):
        cleaned = item.strip()
        if cleaned:
            parts.append(cleaned)
    return tuple(parts)


def _is_inside(candidate: str, root: str) -> bool:
    cand_real = os.path.realpath(candidate)
    root_real = os.path.realpath(root)
    if cand_real == root_real:
        return True
    return cand_real.startswith(root_real + os.sep)


def _are_disjoint(path_a: str, path_b: str) -> bool:
    if _is_inside(path_a, path_b):
        return False
    return not _is_inside(path_b, path_a)


def _file_to_module_name(rel_file: str) -> str:
    norm = rel_file.replace("\\", "/")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        norm = norm[: -len("/__init__.py")]
    elif norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _resolve_scan_defaults(lang: str, unit_opt: str) -> tuple[str, str]:
    lang_id = lang
    if not lang_id:
        lang_id = "python"
    default_runner = "auto"
    if unit_opt:
        default_runner = "unittest"
    return (lang_id, default_runner)


def _resolve_test_runner(
    opts: tuple[tuple[str, str], ...], default_runner: str
) -> tuple[str, Finding | None]:
    raw = _get_opt(opts, "test_runner").strip()
    if not raw:
        return (default_runner, None)
    norm = raw.lower()
    if norm not in _VALID_TEST_RUNNERS:
        err = _blocking_finding(
            "INVALID_TEST_RUNNER", raw,
            f"Invalid --test-runner: {raw}", "Use one of: auto, pytest, unittest",
        )
        return ("", err)
    return (norm, None)


def _safe_get_lang_ports(
    lang_id: str,
) -> tuple[object | None, object | None, object | None, Finding | None]:
    try:
        adapter = adapter_registry.get_language_adapter(lang_id)
        test_supply = adapter_registry.get_test_supply(lang_id)
        toolchain_supply = adapter_registry.get_toolchain_supply(lang_id)
        return (adapter, test_supply, toolchain_supply, None)
    except ValueError as exc:
        err = _blocking_finding(
            "UNKNOWN_LANG_ADAPTER", lang_id, str(exc),
            "Use an installed language adapter such as 'python'",
        )
        return (None, None, None, err)


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _find_entry_symlink(root: str, names: list[str]) -> str:
    for name in names:
        candidate = os.path.join(root, name)
        if os.path.islink(candidate):
            return candidate
    return ""


def _find_tree_symlink(root_dir: str) -> str:
    if os.path.islink(root_dir):
        return root_dir
    for root, dirs, files in os.walk(root_dir, followlinks=False):
        hit = _find_entry_symlink(root, dirs) or _find_entry_symlink(root, files)
        if hit:
            return hit
    return ""


def _check_overlay_symlink(overlay_dir: str) -> Finding | None:
    if not os.path.lexists(overlay_dir):
        return None
    link_path = _find_tree_symlink(overlay_dir)
    if not link_path:
        return None
    return _blocking_finding(
        "OVERLAY_SYMLINK_FORBIDDEN", link_path,
        f"Symlink forbidden in overlay directory: {link_path}",
        "Remove symlinks from --overlay before running unit scan",
    )


def _copy_file_bytes(src_path: str, dst_path: str) -> None:
    if os.path.islink(src_path):
        return
    parent = os.path.dirname(dst_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(src_path, "rb") as src_h:
        data = src_h.read()
    with open(dst_path, "wb") as dst_h:
        dst_h.write(data)


def _copy_dir_files(root: str, dst_dir: str, filenames: list[str]) -> None:
    os.makedirs(dst_dir, exist_ok=True)
    for fname in filenames:
        src_path = os.path.join(root, fname)
        if os.path.islink(src_path):
            continue
        if os.path.isfile(src_path):
            _copy_file_bytes(src_path, os.path.join(dst_dir, fname))


def _copy_tree_isolated(src_root: str, dst_root: str) -> None:
    src_real = os.path.realpath(src_root)
    for root, dirs, files in os.walk(src_real):
        dirs[:] = [d for d in dirs if d not in _SKIP_COPY_DIRS]
        rel = os.path.relpath(root, src_real)
        target_dir = dst_root
        if rel != ".":
            target_dir = os.path.join(dst_root, rel)
        _copy_dir_files(root, target_dir, files)


def _safe_snapshot(root_dir: str) -> tuple[ir_core.RepoSnapshot | None, Finding | None]:
    try:
        return (repo_io.read_repo_snapshot(root_dir, None), None)
    except (ValueError, OSError) as exc:
        err = _blocking_finding(
            "SNAPSHOT_READ_FAILED", root_dir, str(exc),
            "Fix unreadable or invalid source files in repository",
        )
        return (None, err)


def _filter_py_files(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple((rel, txt) for rel, txt in files if rel.endswith(".py"))


def _find_pyproject_text(files: tuple[tuple[str, str], ...]) -> str:
    for rel, txt in files:
        if rel == "pyproject.toml":
            return txt
    return ""


def _collect_config_texts(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple((rel, txt) for rel, txt in files if rel in _CONFIG_FILE_NAMES)


def _is_dynamic_env_signal(sig: object) -> bool:
    if getattr(sig, "is_dynamic", False) or getattr(sig, "dynamic", False):
        return True
    if str(getattr(sig, "kind", "")).lower() == "dynamic":
        return True
    return getattr(sig, "key", "") in (None, "", "<dynamic>")


def _collect_complexity_hotspots(
    metrics: tuple[object, ...],
) -> tuple[list[dict[str, object]], int]:
    hotspots: list[dict[str, object]] = []
    max_cc = 0
    for item in metrics:
        cc = int(getattr(item, "cc", 0))
        nesting = int(getattr(item, "nesting", 0))
        lines = int(getattr(item, "lines", 0))
        if cc > max_cc:
            max_cc = cc
        if cc > _HOTSPOT_MAX_CC or nesting > _HOTSPOT_MAX_NESTING or lines > _HOTSPOT_MAX_LINES:
            hotspots.append({
                "kind": "complexity", "file": str(getattr(item, "file", "")),
                "symbol": str(getattr(item, "symbol", "")),
                "cc": cc, "nesting": nesting, "lines": lines,
            })
    return (hotspots, max_cc)


def _collect_load_and_env_hotspots(
    load_events: tuple[object, ...], env_signals: tuple[object, ...],
) -> tuple[list[dict[str, object]], int, int]:
    hotspots: list[dict[str, object]] = [
        {
            "kind": "load_event", "file": str(getattr(ev, "file", "")),
            "symbol": str(getattr(ev, "kind", "load_event")),
            "line": int(getattr(ev, "line", 0)),
        }
        for ev in load_events
    ]
    static_cnt = 0
    dynamic_cnt = 0
    for sig in env_signals:
        if _is_dynamic_env_signal(sig):
            dynamic_cnt += 1
            hotspots.append({
                "kind": "dynamic_env", "file": str(getattr(sig, "file", "")),
                "symbol": str(getattr(sig, "key", "") or "<dynamic>"),
                "line": int(getattr(sig, "line", 0)),
            })
        else:
            static_cnt += 1
    return (hotspots, static_cnt, dynamic_cnt)


def _hotspot_sort_key(item: dict[str, object]) -> tuple[str, str, str]:
    return (str(item.get("file", "")), str(item.get("kind", "")), str(item.get("symbol", "")))


def _extract_static_hotspots(
    metrics: tuple[object, ...], load_events: tuple[object, ...], env_signals: tuple[object, ...],
) -> tuple[dict[str, object], tuple[tuple[str, str], ...]]:
    cc_hotspots, max_cc = _collect_complexity_hotspots(metrics)
    le_hotspots, static_cnt, dynamic_cnt = _collect_load_and_env_hotspots(load_events, env_signals)
    hotspots = sorted(cc_hotspots + le_hotspots, key=_hotspot_sort_key)
    hotspot_obj: dict[str, object] = {
        "hotspot_count": len(hotspots), "load_event_count": len(load_events),
        "static_env_count": static_cnt, "dynamic_env_count": dynamic_cnt,
        "max_cc": max_cc, "hotspots": hotspots,
    }
    hotspot_details = (
        ("hotspot_count", str(len(hotspots))), ("load_event_count", str(len(load_events))),
        ("static_env_count", str(static_cnt)), ("dynamic_env_count", str(dynamic_cnt)),
        ("max_cc", str(max_cc)),
    )
    return (hotspot_obj, hotspot_details)


def _resolve_scan_mode(opts: tuple[tuple[str, str], ...]) -> str:
    if _has_opt(opts, "test_cmd"):
        return "cmd"
    test_paths_raw = _get_opt(opts, "test_paths").strip()
    if _opt_bool(opts, "run_tests") or test_paths_raw.lower() == "auto":
        return "zone_auto"
    if test_paths_raw:
        return "zone_paths"
    return "static_only"


def _filter_excluded(paths: tuple[str, ...], excluded: set[str]) -> tuple[str, ...]:
    return tuple(p for p in paths if p not in excluded)


def _matches_dir_prefix(path: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        norm = prefix.rstrip("/")
        if norm and path.startswith(norm + "/"):
            return True
    return False


def _select_zone_paths_plan(
    discovered: TestDiscoveryPlan, selected: tuple[str, ...], excluded: set[str], test_runner: str,
) -> TestDiscoveryPlan:
    allowed_dt = _filter_excluded(discovered.doctest_paths, excluded)
    allowed_dt_set = set(allowed_dt)
    test_paths: list[str] = []
    doctest_paths: list[str] = []
    for path in selected:
        if path in allowed_dt_set:
            doctest_paths.append(path)
        else:
            test_paths.append(path)
    for dp in allowed_dt:
        if dp not in doctest_paths and _matches_dir_prefix(dp, selected):
            doctest_paths.append(dp)
    return TestDiscoveryPlan(
        test_paths=tuple(test_paths), doctest_paths=tuple(doctest_paths),
        runner_hint=test_runner, config_files=discovered.config_files,
        extra_args=discovered.extra_args,
    )


def _build_effective_plan(
    scan_mode: str, discovered: TestDiscoveryPlan, opts: tuple[tuple[str, str], ...], test_runner: str,
) -> TestDiscoveryPlan:
    excluded = set(_split_csv(_get_opt(opts, "exclude_tests")))
    if scan_mode == "zone_auto":
        return TestDiscoveryPlan(
            test_paths=_filter_excluded(discovered.test_paths, excluded),
            doctest_paths=_filter_excluded(discovered.doctest_paths, excluded),
            runner_hint=test_runner, config_files=discovered.config_files,
            extra_args=discovered.extra_args,
        )
    selected = _filter_excluded(_split_csv(_get_opt(opts, "test_paths")), excluded)
    return _select_zone_paths_plan(discovered, selected, excluded, test_runner)


def _serialize_test_plan(plan: TestDiscoveryPlan, test_runner: str) -> dict[str, object]:
    return {
        "test_paths": list(plan.test_paths), "doctest_paths": list(plan.doctest_paths),
        "extra_args": list(plan.extra_args), "test_runner": test_runner,
    }


def _empty_baseline_test_plan(test_runner: str) -> dict[str, object]:
    return {"test_paths": [], "doctest_paths": [], "extra_args": [], "test_runner": test_runner}


def _default_zone_meta(spot_table: SpotTable) -> dict[str, object]:
    total = len(spot_table.spots)
    return {"spot_count": total, "hit_count": 0, "dark_count": total, "live_files": [], "dark_spots": []}


def _compute_hit_spots(spot_table: SpotTable, chain_lock: ChainLock) -> tuple[str, ...]:
    dark_set = set(chain_lock.dark_spots)
    return tuple(s[0] for s in spot_table.spots if s[0] not in dark_set)


def _extract_live_files(spot_table: SpotTable, hit_spots: tuple[str, ...]) -> list[str]:
    hit_set = set(hit_spots)
    return sorted({s[1] for s in spot_table.spots if s[0] in hit_set})


def _build_zone_meta(
    spot_table: SpotTable, chain_lock: ChainLock
) -> tuple[dict[str, object], list[str], list[str]]:
    hit_spots = _compute_hit_spots(spot_table, chain_lock)
    live_files = _extract_live_files(spot_table, hit_spots)
    sorted_dark = sorted(chain_lock.dark_spots)
    meta: dict[str, object] = {
        "spot_count": len(spot_table.spots), "hit_count": len(hit_spots),
        "dark_count": len(sorted_dark), "live_files": live_files, "dark_spots": sorted_dark,
    }
    return (meta, live_files, sorted_dark)


def _dedup_unchecked(items: list[UncheckedItem], new_items: tuple[UncheckedItem, ...]) -> None:
    seen = {(u.item, u.reason) for u in items}
    for entry in new_items:
        key = (entry.item, entry.reason)
        if key not in seen:
            seen.add(key)
            items.append(entry)


def _is_batch_succeeded(result: scan_plan_core.BatchTraceResult) -> bool:
    if result.exit_code != 0 or result.trace.exit_code != 0:
        return False
    return result.trace.cases_failed == 0 and result.trace.fault_origin == "none"


def _sum_succeeded_passed(results: tuple[scan_plan_core.BatchTraceResult, ...]) -> int:
    total = 0
    for result in results:
        if _is_batch_succeeded(result):
            total += result.trace.cases_passed
    return total


def _format_batch_failure_finding(
    batch_id: str, eff_rc: int, fault_origin: str,
    failure_categories: tuple[str, ...], stderr_tail: str,
) -> Finding:
    code = "SCAN_TESTS_FAILED"
    suggestion = "Inspect failing tests locally before proceeding"
    if eff_rc == 124 or "timeout" in failure_categories:
        code = "SCAN_TESTS_TIMEOUT"
        suggestion = "Check slow or hanging tests or raise --timeout"
    cats = ",".join(failure_categories) or "none"
    msg = f"Batch {batch_id} failed (exit={eff_rc}, fault_origin={fault_origin}, categories={cats})"
    if stderr_tail:
        msg = f"{msg}; stderr: {stderr_tail[-_MAX_STDERR_TAIL_CHARS:]}"
    return _blocking_finding(code, batch_id, msg, suggestion)


def _collect_batch_failure_findings(
    failed_batches: tuple[tuple[str, int, str, tuple[str, ...], str], ...],
) -> tuple[Finding, ...]:
    return tuple(
        _format_batch_failure_finding(bid, rc, orig, cats, tail)
        for bid, rc, orig, cats, tail in failed_batches
    )


def _append_unique_str(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _collect_batch_diag_fields(
    failed_batches: tuple[tuple[str, int, str, tuple[str, ...], str], ...],
) -> tuple[list[str], list[str], list[str]]:
    origins: list[str] = []
    cats: list[str] = []
    tails: list[str] = []
    for _, _, origin, batch_cats, stderr_tail in failed_batches:
        _append_unique_str(origins, origin)
        for cat in batch_cats:
            _append_unique_str(cats, cat)
        if stderr_tail:
            tails.append(stderr_tail)
    return (origins, cats, tails)


def _collect_batch_diag_details(
    failed_batches: tuple[tuple[str, int, str, tuple[str, ...], str], ...],
) -> tuple[tuple[str, str], ...]:
    if not failed_batches:
        return ()
    origins, cats, tails = _collect_batch_diag_fields(failed_batches)
    origin_str = ",".join(origins) or "none"
    details: list[tuple[str, str]] = [
        ("failed_batch_count", str(len(failed_batches))),
        ("fault_origin", origin_str),
        ("failure_categories", ",".join(cats)),
    ]
    if tails:
        combined = "\n---\n".join(tails)
        details.append(("stderr_tail", combined[-_MAX_STDERR_TAIL_CHARS:]))
    return tuple(details)


def _dark_spot_warning(sorted_dark: list[str]) -> Finding:
    sample = ", ".join(sorted_dark[:_MAX_DARK_SPOTS_MSG])
    suffix = ""
    if len(sorted_dark) > _MAX_DARK_SPOTS_MSG:
        suffix = f" (+{len(sorted_dark) - _MAX_DARK_SPOTS_MSG} more)"
    msg = f"{len(sorted_dark)} dark spot(s) not executed during scan: {sample}{suffix}"
    return _warning_finding(
        "SCAN_DARK_SPOTS_PRESENT", "scan", msg,
        "Add tests covering dark spots or inspect dark_spots in surface_baseline.json",
    )


def _run_single_batch(
    legacy_root: str, lang_id: str, spot_table: SpotTable,
    config_files: tuple[str, ...], batch: scan_plan_core.ScanBatch,
    trace_mode: str, test_runner: str, opts: tuple[tuple[str, str], ...],
) -> tuple[scan_plan_core.BatchTraceResult, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    bplan = TestDiscoveryPlan(
        test_paths=batch.test_paths, doctest_paths=batch.doctest_paths,
        runner_hint=test_runner, config_files=config_files, extra_args=batch.extra_args,
    )
    with tempfile.TemporaryDirectory() as tmp_dir:
        _copy_tree_isolated(legacy_root, tmp_dir)
        rc, trace, _, stderr_tail, sb_unc, extra_f = local_sandbox.run_zone_in_sandbox(
            legacy_root, tmp_dir, lang_id, "scan", None, spot_table,
            (), bplan, (), opts, trace_mode=trace_mode,
        )
    res = scan_plan_core.BatchTraceResult(
        batch_id=batch.batch_id, test_paths=batch.test_paths + batch.doctest_paths,
        exit_code=rc, trace=trace, stderr_tail=stderr_tail, risk_tags=batch.risk_tags,
    )
    return (res, sb_unc, extra_f)


def _run_plan_batches(
    legacy_root: str, lang_id: str, spot_table: SpotTable,
    effective_plan: TestDiscoveryPlan, exec_plan: scan_plan_core.ScanExecutionPlan,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[scan_plan_core.BatchTraceResult, ...], list[UncheckedItem], list[Finding], bool]:
    results: list[scan_plan_core.BatchTraceResult] = []
    unchecked: list[UncheckedItem] = []
    extra_findings: list[Finding] = []
    for batch in exec_plan.batches:
        res, sb_unc, extra_f = _run_single_batch(
            legacy_root, lang_id, spot_table, effective_plan.config_files,
            batch, exec_plan.trace_mode, test_runner, opts,
        )
        _dedup_unchecked(unchecked, sb_unc)
        extra_findings.extend(extra_f)
        if _has_pre_exec_error(extra_f):
            return (tuple(results), unchecked, extra_findings, True)
        results.append(res)
    return (tuple(results), unchecked, extra_findings, False)


def _build_zone_scan_details(
    zone_meta: dict[str, object], live_files: list[str], sorted_dark: list[str],
    failed_batches: tuple[tuple[str, int, str, tuple[str, ...], str], ...],
) -> tuple[tuple[str, str], ...]:
    base = (
        ("zone_hit_count", str(zone_meta["hit_count"])),
        ("zone_dark_count", str(zone_meta["dark_count"])),
        ("live_files", ",".join(live_files)),
        ("dark_spots", ",".join(sorted_dark[:_MAX_DARK_SPOTS_DETAIL])),
    )
    return base + _collect_batch_diag_details(failed_batches)


def _record_partial_batch_item(
    merged: scan_plan_core.MergedScanResult, total_batches: int, unchecked: list[UncheckedItem],
) -> tuple[UncheckedItem, ...]:
    if not merged.partial_batches:
        return ()
    reason = f"{len(merged.failed_batches)} of {total_batches} scan batches failed; baseline coverage is partial"
    item = UncheckedItem(item="baseline_partial_batches", reason=reason)
    _dedup_unchecked(unchecked, (item,))
    return (item,)


def _finalize_batched_zone_scan(
    spot_table: SpotTable, results: tuple[scan_plan_core.BatchTraceResult, ...],
    unchecked: list[UncheckedItem], extra_findings: list[Finding], plan_dict: dict[str, object],
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    merged = scan_plan_core.merge_batch_traces(spot_table, results)
    base_cnt = _sum_succeeded_passed(results)
    base_unc = _record_partial_batch_item(merged, len(results), unchecked)
    zone_meta, live_files, sorted_dark = _build_zone_meta(spot_table, merged.chain_lock)
    findings = list(extra_findings)
    findings.extend(_collect_batch_failure_findings(merged.failed_batches))
    if sorted_dark:
        findings.append(_dark_spot_warning(sorted_dark))
    extra_d = _build_zone_scan_details(zone_meta, live_files, sorted_dark, merged.failed_batches)
    return (zone_meta, extra_d, tuple(unchecked), base_unc, tuple(findings), base_cnt, plan_dict)


def _run_batched_zone_scan(
    legacy_root: str, lang_id: str, snapshot_files: tuple[tuple[str, str], ...],
    spot_table: SpotTable, effective_plan: TestDiscoveryPlan,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    file_map = dict(snapshot_files)
    test_pairs = tuple((p, file_map[p]) for p in effective_plan.test_paths if p in file_map)
    risks = scan_plan_core.classify_test_risks(test_pairs)
    timeout_sec = local_sandbox.resolve_timeout_sec(opts)
    exec_plan = scan_plan_core.plan_repo_scan(
        len(spot_table.spots), effective_plan, risks, timeout_sec=timeout_sec
    )
    plan_dict = _serialize_test_plan(effective_plan, test_runner)
    results, unchecked, extra_f, aborted = _run_plan_batches(
        legacy_root, lang_id, spot_table, effective_plan, exec_plan, test_runner, opts
    )
    if aborted:
        return (_default_zone_meta(spot_table), (), tuple(unchecked), (), tuple(extra_f), 0, plan_dict)
    return _finalize_batched_zone_scan(spot_table, results, unchecked, extra_f, plan_dict)


def _cmd_rc_to_finding(rc: int, stderr_tail: str) -> Finding:
    code = "SCAN_TESTS_FAILED"
    msg = f"Scan tests failed with exit code {rc}"
    suggestion = "Inspect failing tests locally before proceeding"
    if rc == 124:
        code = "SCAN_TESTS_TIMEOUT"
        msg = "Scan tests timed out (exit code 124)"
        suggestion = "Check slow or hanging tests or raise --timeout"
    if stderr_tail:
        msg = f"{msg}; stderr: {stderr_tail[-_MAX_STDERR_TAIL_CHARS:]}"
    return _blocking_finding(code, "scan", msg, suggestion)


def _run_repo_scan_cmd(
    legacy_root: str, lang_id: str, opts: tuple[tuple[str, str], ...],
    spot_table: SpotTable, test_cmd: str,
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    zone_meta = _default_zone_meta(spot_table)
    empty_plan = _empty_baseline_test_plan("auto")
    with tempfile.TemporaryDirectory() as tmp_dir:
        _copy_tree_isolated(legacy_root, tmp_dir)
        rc, stderr_tail, sb_unc, extra_f = local_sandbox.run_cmd_in_sandbox(
            legacy_root, tmp_dir, lang_id, test_cmd, opts
        )
    extra_d: list[tuple[str, str]] = [("zone_skipped", "true")]
    findings = list(extra_f)
    if rc != 0 and not _has_pre_exec_error(extra_f):
        findings.append(_cmd_rc_to_finding(rc, stderr_tail))
        if stderr_tail:
            extra_d.append(("stderr_tail", stderr_tail[-_MAX_STDERR_TAIL_CHARS:]))
    return (zone_meta, tuple(extra_d), sb_unc, (), tuple(findings), 0, empty_plan)


def _run_repo_scan_tests(
    legacy_root: str, lang_id: str, scan_mode: str, discovered: TestDiscoveryPlan,
    snapshot_files: tuple[tuple[str, str], ...], spot_table: SpotTable,
    test_runner: str, opts: tuple[tuple[str, str], ...],
) -> tuple[dict[str, object], tuple[tuple[str, str], ...], tuple[UncheckedItem, ...], tuple[UncheckedItem, ...], tuple[Finding, ...], int, dict[str, object]]:
    if scan_mode == "cmd":
        return _run_repo_scan_cmd(legacy_root, lang_id, opts, spot_table, _get_opt(opts, "test_cmd"))
    if scan_mode == "static_only":
        return (_default_zone_meta(spot_table), (), (), (), (), 0, _empty_baseline_test_plan(test_runner))
    effective_plan = _build_effective_plan(scan_mode, discovered, opts, test_runner)
    if not effective_plan.test_paths and not effective_plan.doctest_paths:
        return (_default_zone_meta(spot_table), (), (), (), (), 0, _empty_baseline_test_plan(test_runner))
    return _run_batched_zone_scan(
        legacy_root, lang_id, snapshot_files, spot_table, effective_plan, test_runner, opts
    )


def _build_baseline_json(
    lang_id: str, py_file_count: int, symbols: tuple[str, ...], env_signal_count: int,
    file_hashes: tuple[tuple[str, str], ...], hotspot_obj: dict[str, object],
    zone_meta: dict[str, object], baseline_test_count: int,
    baseline_test_plan: dict[str, object], baseline_unchecked: tuple[UncheckedItem, ...],
) -> str:
    core_obj: dict[str, object] = {
        "lang": lang_id, "py_file_count": py_file_count, "symbols": list(symbols),
        "env_signal_count": env_signal_count, "file_hashes": dict(file_hashes),
        "baseline_test_count": baseline_test_count, "baseline_test_plan": baseline_test_plan,
        "partial_batches": bool(baseline_unchecked),
    }
    raw_core = json.dumps(core_obj, sort_keys=True, separators=(",", ":"))
    core_obj["baseline_fp"] = ir_core.compute_fingerprint(raw_core.encode("utf-8"))
    core_obj.update(hotspot_obj)
    core_obj.update(zone_meta)
    if baseline_unchecked:
        core_obj["unchecked_scope"] = [
            {"item": u.item, "reason": u.reason} for u in baseline_unchecked
        ]
    return json.dumps(core_obj, indent=2, sort_keys=True) + "\n"


def _write_baseline_artifact(
    paths: dict[str, str], legacy_root: str, baseline_json: str
) -> Finding | None:
    meta_dir = paths["metadata_dir"]
    if _is_inside(meta_dir, legacy_root):
        return _blocking_finding(
            "INVALID_METADATA_PATH", meta_dir,
            "metadata_dir must be outside legacy_root", "Choose a --run-dir outside legacy_root",
        )
    repo_io.write_atomic_text(os.path.join(meta_dir, "surface_baseline.json"), baseline_json)
    return None


def _repo_scan_details(
    lang_id: str, code_count: int, env_count: int, scan_mode: str,
    discovered: TestDiscoveryPlan, opts: tuple[tuple[str, str], ...],
    hotspot_details: tuple[tuple[str, str], ...], zone_meta: dict[str, object],
    extra_details: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    base = (
        ("lang", lang_id), ("py_file_count", str(code_count)),
        ("env_signal_count", str(env_count)), ("pty_skipped", _get_opt(opts, "exclude_tests")),
        ("scan_mode", scan_mode), ("discovered_test_count", str(len(discovered.test_paths))),
        ("discovered_doctest_count", str(len(discovered.doctest_paths))),
    )
    zone_counts = (
        ("spot_count", str(zone_meta["spot_count"])),
        ("hit_count", str(zone_meta["hit_count"])),
        ("dark_count", str(zone_meta["dark_count"])),
    )
    return base + hotspot_details + zone_counts + extra_details


def _merge_scan_findings(
    paths: dict[str, str], legacy_root: str, baseline_json: str, test_findings: tuple[Finding, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    write_err = _write_baseline_artifact(paths, legacy_root, baseline_json)
    if write_err is not None:
        findings.append(write_err)
    findings.extend(test_findings)
    return tuple(findings)


def _observe_repo_static(
    adapter: object, test_supply: object, snapshot: ir_core.RepoSnapshot,
) -> tuple[
    tuple[tuple[str, str], ...], SpotTable, object, tuple[object, ...],
    tuple[UncheckedItem, ...], dict[str, object], tuple[tuple[str, str], ...], TestDiscoveryPlan,
]:
    code_files = _filter_py_files(snapshot.files)
    spot_table, metrics, load_events, obs_unc = adapter.observe_legacy(code_files)
    inv = adapter.extract_public_surface(code_files, _find_pyproject_text(snapshot.files))
    env_signals = adapter.extract_static_env(code_files, ())
    hotspot_obj, hotspot_details = _extract_static_hotspots(metrics, load_events, env_signals)
    repo_files = tuple(rel for rel, _ in snapshot.files)
    discovered = test_supply.discover_test_plan(repo_files, _collect_config_texts(snapshot.files))
    return (code_files, spot_table, inv, env_signals, obs_unc, hotspot_obj, hotspot_details, discovered)


def _execute_repo_scan(
    legacy_root: str, lang_id: str, ports: tuple[object, object, object],
    test_runner: str, opts: tuple[tuple[str, str], ...], as_json: bool,
) -> tuple[FactEnvelope, str]:
    adapter, test_supply, _ = ports
    paths = dict(local_sandbox.resolve_local_paths(legacy_root, opts))
    snapshot, snap_err = _safe_snapshot(legacy_root)
    if snap_err is not None:
        return _fail_receipt(snap_err, as_json)
    cfiles, spot_t, inv, env_s, obs_u, h_obj, h_det, disc = _observe_repo_static(adapter, test_supply, snapshot)
    mode = _resolve_scan_mode(opts)
    z_meta, ext_d, sb_u, base_u, test_f, base_c, base_p = _run_repo_scan_tests(
        legacy_root, lang_id, mode, disc, snapshot.files, spot_t, test_runner, opts
    )
    bjson = _build_baseline_json(
        lang_id, len(cfiles), inv.exports, len(env_s), snapshot.file_hashes,
        h_obj, z_meta, base_c, base_p, base_u,
    )
    findings = _merge_scan_findings(paths, legacy_root, bjson, test_f)
    details = _repo_scan_details(lang_id, len(cfiles), len(env_s), mode, disc, opts, h_det, z_meta, ext_d)
    return local_sandbox.seal_and_format_receipt("scan", "local_scan.scan", details, obs_u + sb_u, findings, as_json)


def _load_parsed_map(
    map_path: str,
) -> tuple[tuple[object, object, object, tuple[object, ...], tuple[UnitContract, ...]] | None, Finding | None]:
    if not os.path.isfile(map_path):
        err = _blocking_finding(
            "MAP_NOT_FOUND", map_path, "structure_map.md not found", "Provide valid --map path"
        )
        return (None, err)
    try:
        return (map_core.parse_structure_map(_read_text_file(map_path)), None)
    except (ValueError, OSError) as exc:
        err = _blocking_finding(
            "INVALID_STRUCTURE_MAP", map_path, str(exc),
            "Fix structure_map.md syntax and contract fields",
        )
        return (None, err)


def _find_unit_by_id(units: tuple[UnitContract, ...], unit_id: str) -> tuple[UnitContract, ...]:
    return tuple(u for u in units if u.unit_id == unit_id)


def _resolve_unit_scan_source(unit_file: str, overlay_dir: str, legacy_root: str) -> str:
    overlay_path = os.path.join(overlay_dir, unit_file)
    if os.path.isfile(overlay_path):
        return overlay_path
    legacy_path = os.path.join(legacy_root, unit_file)
    if os.path.isfile(legacy_path):
        return legacy_path
    return ""


def _resolve_unit_artifacts(
    legacy_root: str, paths: dict[str, str], unit: UnitContract
) -> tuple[str, str, Finding | None]:
    src_path = _resolve_unit_scan_source(unit.file, paths["overlay_dir"], legacy_root)
    if not src_path:
        err = _blocking_finding("UNIT_FILE_MISSING", unit.file, "unit file missing", "Build unit")
        return ("", "", err)
    blind_path = os.path.join(paths["units_dir"], unit.unit_id, "test_blind.py")
    if not os.path.isfile(blind_path):
        err = _blocking_finding(
            "MISSING_BLIND_SUITE", unit.unit_id, "blind test suite missing",
            f"Create units/{unit.unit_id}/test_blind.py",
        )
        return ("", "", err)
    return (src_path, blind_path, None)


def _validate_overlay_dir(overlay_dir: str, legacy_root: str) -> Finding | None:
    if not _are_disjoint(overlay_dir, legacy_root):
        return _blocking_finding(
            "OVERLAY_DISJOINT_VIOLATION", overlay_dir,
            "overlay_dir must be disjoint from legacy_root",
            "Pass an --overlay directory outside legacy_root",
        )
    return _check_overlay_symlink(overlay_dir)


def _prepare_unit_scan(
    legacy_root: str, paths: dict[str, str], unit_opt: str,
) -> tuple[UnitContract | None, str, str, Finding | None]:
    overlay_err = _validate_overlay_dir(paths["overlay_dir"], legacy_root)
    if overlay_err is not None:
        return (None, "", "", overlay_err)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return (None, "", "", map_err)
    matched = _find_unit_by_id(parsed[4], unit_opt)
    if not matched:
        err = _blocking_finding("UNKNOWN_UNIT", unit_opt, "unit not in map", "Check --unit")
        return (None, "", "", err)
    src_path, blind_path, art_err = _resolve_unit_artifacts(legacy_root, paths, matched[0])
    if art_err is not None:
        return (None, "", "", art_err)
    return (matched[0], src_path, blind_path, None)


def _zone_test_failed_without_mock(rc: int, trace: ProbeTrace) -> bool:
    if rc != 0 or trace.exit_code != 0:
        return True
    return trace.fault_origin != "none" or trace.cases_failed > 0


def _format_blind_fail_finding(
    unit_id: str, rc: int, trace: ProbeTrace, stderr_tail: str
) -> Finding:
    cats = ",".join(trace.failure_categories) or "none"
    msg = (
        f"Blind suite failed (exit={rc}, trace_exit={trace.exit_code}, "
        f"fault_origin={trace.fault_origin}, categories={cats})"
    )
    if stderr_tail:
        msg = f"{msg}; stderr: {stderr_tail[-_MAX_STDERR_TAIL_CHARS:]}"
    return _blocking_finding(
        "BLIND_TEST_FAILED", unit_id, msg, "Inspect unit implementation against design.md"
    )


def _unit_scan_findings(
    unit_id: str, rc: int, trace: ProbeTrace, stderr_tail: str,
    extra_f: tuple[Finding, ...], sorted_dark: list[str],
) -> tuple[Finding, ...]:
    findings = list(extra_f)
    if _has_pre_exec_error(extra_f):
        return tuple(findings)
    if trace.internal_mock:
        findings.append(_blocking_finding(
            "MOCK_CUT", unit_id,
            "Internal mocking of cut module detected during blind test",
            "Remove mocks targeting the unit under test",
        ))
    if _zone_test_failed_without_mock(rc, trace):
        findings.append(_format_blind_fail_finding(unit_id, rc, trace, stderr_tail))
    if sorted_dark:
        findings.append(_dark_spot_warning(sorted_dark))
    return tuple(findings)


def _unit_scan_details(
    unit_id: str, lang_id: str, test_runner: str, hotspot_details: tuple[tuple[str, str], ...],
    spot_table: SpotTable, chain_lock: ChainLock, rc: int, trace: ProbeTrace, stderr_tail: str,
) -> tuple[tuple[str, str], ...]:
    hit_spots = _compute_hit_spots(spot_table, chain_lock)
    live_files = _extract_live_files(spot_table, hit_spots)
    sorted_dark = sorted(chain_lock.dark_spots)
    details: list[tuple[str, str]] = [
        ("unit_id", unit_id), ("lang", lang_id), ("test_runner", test_runner), *hotspot_details,
        ("spot_count", str(len(spot_table.spots))), ("hit_count", str(len(hit_spots))),
        ("dark_count", str(len(sorted_dark))), ("zone_hit_count", str(len(hit_spots))),
        ("zone_dark_count", str(len(sorted_dark))), ("live_files", ",".join(live_files)),
        ("dark_spots", ",".join(sorted_dark[:_MAX_DARK_SPOTS_DETAIL])),
    ]
    if _zone_test_failed_without_mock(rc, trace):
        details.append(("fault_origin", trace.fault_origin))
        details.append(("failure_categories", ",".join(trace.failure_categories)))
        if stderr_tail:
            details.append(("stderr_tail", stderr_tail[-_MAX_STDERR_TAIL_CHARS:]))
    return tuple(details)


def _stage_and_run_unit_sandbox(
    legacy_root: str, lang_id: str, overlay_dir: str, opts: tuple[tuple[str, str], ...],
    test_supply: object, unit: UnitContract, spot_table: SpotTable,
    test_source: str, cut_mod: str, test_runner: str,
) -> tuple[int, ProbeTrace | None, ChainLock | None, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    sym_err = _check_overlay_symlink(overlay_dir)
    if sym_err is not None:
        return (1, None, None, "", (), (sym_err,))
    with tempfile.TemporaryDirectory() as merged_dir:
        _copy_tree_isolated(legacy_root, merged_dir)
        if os.path.isdir(overlay_dir):
            _copy_tree_isolated(overlay_dir, merged_dir)
        staged = test_supply.stage_blind_test_path(merged_dir, unit.unit_id, "test_blind.py")
        repo_io.write_atomic_text(staged, test_source)
        plan = TestDiscoveryPlan(
            test_paths=(staged,), doctest_paths=(), runner_hint=test_runner,
            config_files=(), extra_args=("--noconftest",),
        )
        return local_sandbox.run_zone_in_sandbox(
            legacy_root, merged_dir, lang_id, "scan", unit.unit_id,
            spot_table, (cut_mod,), plan, (), opts, trace_mode="full_chains",
        )


def _run_unit_scan_in_sandbox(
    legacy_root: str, lang_id: str, paths: dict[str, str], opts: tuple[tuple[str, str], ...],
    ports: tuple[object, object, object], unit: UnitContract,
    spot_table: SpotTable, blind_path: str, test_runner: str,
) -> tuple[int, ProbeTrace | None, ChainLock | None, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    adapter, test_supply, _ = ports
    test_source = _read_text_file(blind_path)
    cut_mod = _file_to_module_name(unit.file)
    ast_f = adapter.validate_blind_test_ast(test_source, (cut_mod,), unit.allowed_env)
    if _has_blocking(ast_f):
        return (1, None, None, "", (), ast_f)
    return _stage_and_run_unit_sandbox(
        legacy_root, lang_id, paths["overlay_dir"], opts, test_supply,
        unit, spot_table, test_source, cut_mod, test_runner,
    )


def _finalize_unit_scan(
    unit_id: str, lang_id: str, test_runner: str, hotspot_details: tuple[tuple[str, str], ...],
    spot_table: SpotTable, obs_unc: tuple[UncheckedItem, ...],
    sb_res: tuple[int, ProbeTrace | None, ChainLock | None, str, tuple[UncheckedItem, ...], tuple[Finding, ...]],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    rc, trace, chain_lock, stderr_tail, sb_unc, extra_f = sb_res
    if chain_lock is None or trace is None or _has_pre_exec_error(extra_f):
        return local_sandbox.seal_and_format_receipt(
            "scan", "local_scan.scan", (), obs_unc + sb_unc, extra_f, as_json
        )
    sorted_dark = sorted(chain_lock.dark_spots)
    findings = _unit_scan_findings(unit_id, rc, trace, stderr_tail, extra_f, sorted_dark)
    details = _unit_scan_details(
        unit_id, lang_id, test_runner, hotspot_details,
        spot_table, chain_lock, rc, trace, stderr_tail,
    )
    return local_sandbox.seal_and_format_receipt(
        "scan", "local_scan.scan", details, obs_unc + sb_unc, findings, as_json
    )


def _execute_unit_scan(
    legacy_root: str, lang_id: str, ports: tuple[object, object, object],
    unit_opt: str, test_runner: str, opts: tuple[tuple[str, str], ...], as_json: bool,
) -> tuple[FactEnvelope, str]:
    adapter = ports[0]
    paths = dict(local_sandbox.resolve_local_paths(legacy_root, opts))
    unit, src_path, blind_path, prep_err = _prepare_unit_scan(legacy_root, paths, unit_opt)
    if prep_err is not None:
        return _fail_receipt(prep_err, as_json)
    code_files = ((unit.file, _read_text_file(src_path)),)
    spot_table, metrics, load_events, obs_unc = adapter.observe_legacy(code_files)
    env_signals = adapter.extract_static_env(code_files, ())
    _, hotspot_details = _extract_static_hotspots(metrics, load_events, env_signals)
    sb_res = _run_unit_scan_in_sandbox(
        legacy_root, lang_id, paths, opts, ports, unit, spot_table, blind_path, test_runner
    )
    return _finalize_unit_scan(
        unit.unit_id, lang_id, test_runner, hotspot_details, spot_table, obs_unc, sb_res, as_json
    )


def execute_local_scan(
    legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    if not os.path.isdir(legacy_root):
        missing = _blocking_finding(
            "LEGACY_ROOT_NOT_FOUND", legacy_root, "legacy_root not found", "Pass an existing repo"
        )
        return _fail_receipt(missing, as_json)
    unit_opt = _get_opt(opts, "unit").strip()
    lang_id, default_runner = _resolve_scan_defaults(lang, unit_opt)
    test_runner, runner_err = _resolve_test_runner(opts, default_runner)
    if runner_err is not None:
        return _fail_receipt(runner_err, as_json)
    adapter, test_supply, toolchain_supply, port_err = _safe_get_lang_ports(lang_id)
    if port_err is not None:
        return _fail_receipt(port_err, as_json)
    ports = (adapter, test_supply, toolchain_supply)
    if unit_opt:
        return _execute_unit_scan(legacy_root, lang_id, ports, unit_opt, test_runner, opts, as_json)
    return _execute_repo_scan(legacy_root, lang_id, ports, test_runner, opts, as_json)
