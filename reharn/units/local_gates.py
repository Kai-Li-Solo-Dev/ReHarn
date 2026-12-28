"""Thin public facade for Host-Agent local scan, gate, export-patch, and report."""

from __future__ import annotations

import json
import os
import tempfile

from reharn.core import (
    ir_core,
    map_core,
    pipeline_core,
)
from reharn.core.ir_core import (
    FactEnvelope,
    Finding,
    RepoCutPlan,
    UnitContract,
)
from reharn.units import (
    local_gate_stages,
    local_sandbox,
    local_scan,
    repo_io,
)

_ACTIVE_SCOPES = ("adapt", "reconstruct")


def _normalize_opt_key(key: str) -> str:
    return key.lstrip("-").replace("-", "_").lower()


def _get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str:
    target = _normalize_opt_key(name)
    value = default
    for key, raw_val in opts:
        if _normalize_opt_key(key) == target:
            value = raw_val
    return value


def _opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    raw = _get_opt(opts, name, "").strip().lower()
    return raw in ("1", "true", "yes")


def _optional_realpath(path: str) -> str:
    if not path:
        return ""
    return os.path.realpath(path)


def _bool_str(flag: bool) -> str:
    if flag:
        return "true"
    return "false"


def _blocking_finding(
    code: str,
    pointer: str,
    message: str,
    suggestion: str = "Fix the reported blocking issue and retry.",
) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="local_gates",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _fail_receipt(
    findings: tuple[Finding, ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    return local_sandbox.seal_and_format_receipt(
        "export-patch", "local_gates.export_patch", (), (), findings, as_json
    )


def _is_inside(child: str, parent: str) -> bool:
    real_child = os.path.realpath(child)
    real_parent = os.path.realpath(parent)
    try:
        return os.path.commonpath([real_child, real_parent]) == real_parent
    except ValueError:
        return False


def _are_disjoint(path_a: str, path_b: str) -> bool:
    if _is_inside(path_a, path_b):
        return False
    if _is_inside(path_b, path_a):
        return False
    return True


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _read_bytes_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _symlink_finding(path: str) -> Finding:
    return _blocking_finding(
        "OVERLAY_SYMLINK_FORBIDDEN",
        path,
        f"Symlink forbidden in overlay: {path}",
    )


def _first_symlink(root: str, dirs: list[str], files: list[str]) -> str:
    for dname in dirs:
        dpath = os.path.join(root, dname)
        if os.path.islink(dpath):
            return dpath
    for fname in files:
        fpath = os.path.join(root, fname)
        if os.path.islink(fpath):
            return fpath
    return ""


def _find_overlay_symlink(overlay_dir: str) -> str:
    if os.path.islink(overlay_dir):
        return overlay_dir
    if not os.path.isdir(overlay_dir):
        return ""
    for root, dirs, files in os.walk(overlay_dir, topdown=True, followlinks=False):
        sym = _first_symlink(root, dirs, files)
        if sym:
            return sym
    return ""


def _unlink_pyc_files(root: str, files: list[str]) -> int:
    removed = 0
    for fname in files:
        fpath = os.path.join(root, fname)
        if fname.endswith(".pyc") and not os.path.islink(fpath):
            os.unlink(fpath)
            removed += 1
    return removed


def _unlink_all_files(root: str, files: list[str]) -> int:
    removed = 0
    for fname in files:
        os.unlink(os.path.join(root, fname))
        removed += 1
    return removed


def _remove_pycache_tree(cache_dir: str) -> tuple[int, Finding | None]:
    if os.path.islink(cache_dir):
        return 0, _symlink_finding(cache_dir)
    removed = 0
    for root, dirs, files in os.walk(cache_dir, topdown=False, followlinks=False):
        sym = _first_symlink(root, dirs, files)
        if sym:
            return removed, _symlink_finding(sym)
        removed += _unlink_all_files(root, files)
        os.rmdir(root)
    return removed, None


def _clean_overlay_pycache(overlay_dir: str) -> tuple[int, Finding | None]:
    removed = 0
    for root, dirs, files in os.walk(overlay_dir, topdown=False, followlinks=False):
        removed += _unlink_pyc_files(root, files)
        if "__pycache__" in dirs:
            count, sym_err = _remove_pycache_tree(os.path.join(root, "__pycache__"))
            removed += count
            if sym_err is not None:
                return removed, sym_err
    return removed, None


def _clean_overlay_safe(overlay_dir: str) -> tuple[int, Finding | None]:
    try:
        sym_path = _find_overlay_symlink(overlay_dir)
        if sym_path:
            return 0, _symlink_finding(sym_path)
        return _clean_overlay_pycache(overlay_dir)
    except OSError as exc:
        finding = _blocking_finding(
            "OVERLAY_CLEANUP_FAILED",
            overlay_dir,
            f"Failed to clean overlay pycache: {exc}",
        )
        return 0, finding


def _strip_pycache_safe(overlay_dir: str, legacy_root: str) -> tuple[int, Finding | None]:
    if os.path.islink(overlay_dir):
        return 0, _symlink_finding(overlay_dir)
    if not _are_disjoint(overlay_dir, legacy_root):
        finding = _blocking_finding(
            "OVERLAY_DISJOINT_VIOLATION",
            overlay_dir,
            "overlay_dir must be strictly disjoint from legacy_root",
        )
        return 0, finding
    if not os.path.isdir(overlay_dir):
        return 0, None
    return _clean_overlay_safe(overlay_dir)


def _load_parsed_map(
    map_path: str,
) -> tuple[str, RepoCutPlan | None, tuple[UnitContract, ...], Finding | None]:
    if not os.path.isfile(map_path):
        finding = _blocking_finding("MAP_NOT_FOUND", map_path, "structure_map.md not found")
        return "", None, (), finding
    try:
        map_text = _read_text_file(map_path)
        parsed = map_core.parse_structure_map(map_text)
    except (ValueError, OSError) as exc:
        finding = _blocking_finding(
            "MAP_PARSE_ERROR", map_path, f"Failed to parse structure map: {exc}"
        )
        return "", None, (), finding
    return map_text, parsed[2], parsed[4], None


def _check_overlay_completeness(
    overlay_dir: str,
    units: tuple[UnitContract, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for unit in units:
        if unit.cut_scope not in _ACTIVE_SCOPES:
            continue
        unit_path = os.path.join(overlay_dir, unit.file)
        if not os.path.isfile(unit_path):
            findings.append(
                _blocking_finding(
                    "MISSING_OVERLAY_UNIT",
                    unit.file,
                    f"Missing overlay file for unit {unit.unit_id}: {unit_path}",
                )
            )
    return tuple(findings)


def _validate_export_paths(
    diff_path: str,
    manifest_path: str,
    overlay_dir: str,
    legacy_root: str,
) -> Finding | None:
    for candidate in (diff_path, manifest_path):
        if _is_inside(candidate, overlay_dir) or _is_inside(candidate, legacy_root):
            return _blocking_finding(
                "INVALID_EXPORT_PATH",
                candidate,
                "Export path must be strictly outside overlay_dir and legacy_root",
            )
    return None


def _read_baseline_fp(metadata_dir: str) -> str:
    bpath = os.path.join(metadata_dir, "surface_baseline.json")
    if not os.path.isfile(bpath):
        return ""
    try:
        data = json.loads(_read_text_file(bpath))
    except (ValueError, TypeError, OSError):
        return ""
    if not isinstance(data, dict):
        return ""
    fp = data.get("baseline_fp")
    if isinstance(fp, str) and fp:
        return fp
    return ""


def _resolve_export_baseline_fp(metadata_dir: str, map_text: str) -> str:
    fp = _read_baseline_fp(metadata_dir)
    if fp:
        return fp
    return ir_core.compute_fingerprint(map_text.encode("utf-8"))


def _hash_applied_files(
    target_dir: str,
    applied_files: tuple[str, ...],
) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for rel_path in sorted(applied_files):
        full_path = os.path.join(target_dir, rel_path)
        digest = ir_core.compute_fingerprint(_read_bytes_file(full_path))
        pairs.append((rel_path, digest))
    return tuple(pairs)


def _export_details(
    diff_path: str,
    manifest_path: str,
    applied_count: int,
    preserve_verified: bool,
) -> tuple[tuple[str, str], ...]:
    return (
        ("diff_path", diff_path),
        ("manifest_path", manifest_path),
        ("applied_count", str(applied_count)),
        ("preserve_verified", _bool_str(preserve_verified)),
    )


def _export_into_target(
    legacy_root: str,
    overlay_dir: str,
    target_dir: str,
    cut_plan: RepoCutPlan,
    diff_path: str,
    manifest_path: str,
    baseline_fp: str,
) -> tuple[int, bool, tuple[Finding, ...]]:
    try:
        patch_res = repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_dir, cut_plan)
    except (ValueError, FileExistsError, OSError) as exc:
        err = _blocking_finding("PATCH_APPLY_FAILED", target_dir, f"Overlay patch apply failed: {exc}")
        return 0, False, (err,)
    applied_count = len(patch_res.applied_files)
    if not patch_res.preserve_verified:
        err = _blocking_finding("PRESERVE_HASH_MISMATCH", target_dir, "Preserved file hash mismatch")
        return applied_count, False, (err,)
    repo_io.write_atomic_text(diff_path, patch_res.diff_text)
    file_hashes = _hash_applied_files(target_dir, patch_res.applied_files)
    repo_io.write_build_manifest(manifest_path, file_hashes, baseline_fp)
    return applied_count, True, ()


def _run_export_with_target(
    legacy_root: str,
    paths: dict[str, str],
    cut_plan: RepoCutPlan,
    diff_path: str,
    manifest_path: str,
    baseline_fp: str,
) -> tuple[int, bool, tuple[Finding, ...]]:
    overlay_dir = paths["overlay_dir"]
    target_repo = paths["target_repo"]
    if target_repo:
        return _export_into_target(
            legacy_root, overlay_dir, target_repo, cut_plan,
            diff_path, manifest_path, baseline_fp,
        )
    with tempfile.TemporaryDirectory() as tmp_target:
        return _export_into_target(
            legacy_root, overlay_dir, tmp_target, cut_plan,
            diff_path, manifest_path, baseline_fp,
        )


def _resolve_diff_path(opts: tuple[tuple[str, str], ...], metadata_dir: str) -> str:
    output_opt = _optional_realpath(_get_opt(opts, "output", ""))
    if output_opt:
        return output_opt
    return os.path.join(metadata_dir, "kp4.diff")


def _execute_export_patch(
    legacy_root: str,
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    _, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt((strip_err,), as_json)
    map_text, cut_plan, units, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt((map_err,), as_json)
    diff_path = _resolve_diff_path(opts, paths["metadata_dir"])
    manifest_path = os.path.join(paths["metadata_dir"], ".build_manifest.json")
    path_err = _validate_export_paths(
        diff_path, manifest_path, paths["overlay_dir"], legacy_root
    )
    if path_err is not None:
        return _fail_receipt((path_err,), as_json)
    missing = _check_overlay_completeness(paths["overlay_dir"], units)
    if missing:
        return _fail_receipt(missing, as_json)
    return _finish_export_patch(
        legacy_root, paths, cut_plan, map_text, diff_path, manifest_path, as_json
    )


def _finish_export_patch(
    legacy_root: str,
    paths: dict[str, str],
    cut_plan: RepoCutPlan | None,
    map_text: str,
    diff_path: str,
    manifest_path: str,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    if cut_plan is None:
        err = _blocking_finding("MAP_PARSE_ERROR", paths["map_path"], "Missing cut plan")
        return _fail_receipt((err,), as_json)
    baseline_fp = _resolve_export_baseline_fp(paths["metadata_dir"], map_text)
    count, verified, findings = _run_export_with_target(
        legacy_root, paths, cut_plan, diff_path, manifest_path, baseline_fp
    )
    details = _export_details(diff_path, manifest_path, count, verified)
    return local_sandbox.seal_and_format_receipt(
        "export-patch", "local_gates.export_patch", details, (), findings, as_json
    )


def _is_nonempty_file(path: str) -> bool:
    if not os.path.isfile(path):
        return False
    try:
        return os.path.getsize(path) > 0
    except OSError:
        return False


def _read_map_summary(map_path: str) -> tuple[str, str]:
    _, _, units, err = _load_parsed_map(map_path)
    if err is not None:
        return "missing", "0"
    active = 0
    for unit in units:
        if unit.cut_scope in _ACTIVE_SCOPES:
            active += 1
    return str(len(units)), str(active)


def _read_baseline_summary(paths: dict[str, str]) -> str:
    local_bpath = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if os.path.isfile(local_bpath):
        return "present"
    trust_bpath = os.path.join(
        paths["trust_root"], paths["repo_id"], "surface_baseline.json"
    )
    if _is_nonempty_file(trust_bpath):
        return "present"
    return "missing"


def _read_manifest_summary(metadata_dir: str) -> tuple[str, tuple[Finding, ...]]:
    mpath = os.path.join(metadata_dir, ".build_manifest.json")
    if not os.path.isfile(mpath):
        return "missing", ()
    try:
        data = json.loads(_read_text_file(mpath))
    except (ValueError, TypeError, OSError) as exc:
        finding = _blocking_finding(
            "MANIFEST_CORRUPT", mpath, f"Corrupt build manifest: {exc}"
        )
        return "corrupt", (finding,)
    if not isinstance(data, dict) or not isinstance(data.get("files", {}), dict):
        finding = _blocking_finding(
            "MANIFEST_CORRUPT", mpath, "Invalid build manifest structure"
        )
        return "corrupt", (finding,)
    files = data.get("files", {})
    fp_short = str(data.get("baseline_fp", ""))[:12]
    return f"files={len(files)},fp={fp_short}", ()


def _read_diff_summary(metadata_dir: str) -> str:
    dpath = os.path.join(metadata_dir, "kp4.diff")
    if not os.path.isfile(dpath):
        return "missing"
    try:
        text = _read_text_file(dpath)
    except OSError:
        return "missing"
    line_count = len(text.splitlines())
    byte_count = len(text.encode("utf-8"))
    return f"lines={line_count},bytes={byte_count}"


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
    summary = "report failed"
    if ok:
        summary = "report generated"
    return pipeline_core.format_cli_receipt(
        "report", ok, summary, details, findings, True
    )


def run_local_scan(
    legacy_root: str,
    lang: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    """Delegate standalone repo or unit scan to local_scan."""
    return local_scan.execute_local_scan(legacy_root, lang, opts)


def run_local_gate(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    """Delegate deterministic KP1/KP3/KP4 gate evaluation to local_gate_stages."""
    return local_gate_stages.execute_local_gate(stage, legacy_root, opts)


def run_export_patch(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    """Export unified diff and build manifest from overlay without mutating legacy_root."""
    as_json = _opt_bool(opts, "json")
    paths = dict(local_sandbox.resolve_local_paths(legacy_root, opts))
    return _execute_export_patch(legacy_root, paths, opts, as_json)


def run_local_report(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    """Generate deterministic local status report in Markdown or JSON."""
    as_json = _opt_bool(opts, "json")
    paths = dict(local_sandbox.resolve_local_paths(legacy_root, opts))
    unit_count, active_count = _read_map_summary(paths["map_path"])
    baseline_status = _read_baseline_summary(paths)
    manifest_summary, findings = _read_manifest_summary(paths["metadata_dir"])
    diff_summary = _read_diff_summary(paths["metadata_dir"])
    details = (
        ("map_units", unit_count),
        ("active_units", active_count),
        ("baseline", baseline_status),
        ("manifest", manifest_summary),
        ("diff", diff_summary),
    )
    env = ir_core.seal_envelope(
        "local_gates.report", "deterministic", ("report",), (), findings
    )
    ok = ir_core.resolve_exit_code((env,)) == 0
    return env, _format_report_output(ok, details, findings, as_json)
