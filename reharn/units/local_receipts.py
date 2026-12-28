from __future__ import annotations

import dataclasses
import json
import os

from reharn.core import ir_core, map_core, pipeline_core, verify_core
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    Finding,
    SurfaceEntry,
    UncheckedItem,
    UnitContract,
)
from reharn.units import trust_store_io

_CUSTODY_SCHEME: str = "hmac-sha256-v1"
_AUDIT_KEY_MISSING_ERR: str = "audit_key_missing"
_UNAVAILABLE_KEY_TOKENS: tuple[str, ...] = (
    "missing", "not_found", "unreadable", "open_failed", "enoent",
)
_RECEIPT_STAGE_SCOPES: dict[str, str] = {
    "kp1c": "KP1c_map",
    "kp2b": "KP2b_unit",
    "kp4": "KP4_patch_security",
}


@dataclasses.dataclass(frozen=True)
class _ReceiptContext:
    metadata_dir: str
    base_dir: str
    map_path: str
    units_dir: str
    units: tuple[UnitContract, ...]
    surfaces: tuple[SurfaceEntry, ...]
    key_bytes: bytes
    live_diff_fp: str | None


def _blocking_finding(
    code: str, pointer: str, message: str, suggestion: str
) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="local_receipts",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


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
    return _get_opt(opts, name, "").strip().lower() in ("1", "true", "yes")


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _read_bytes_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def _collect_forbidden_roots(
    legacy_root: str, metadata_dir: str, opts: tuple[tuple[str, str], ...]
) -> tuple[str, ...]:
    base_dir = os.path.dirname(os.path.abspath(metadata_dir))
    candidates = (
        legacy_root,
        base_dir,
        _get_opt(opts, "overlay"),
        _get_opt(opts, "target_repo"),
        _get_opt(opts, "venv"),
    )
    roots: list[str] = []
    for raw in candidates:
        cleaned = raw.strip()
        if cleaned and cleaned not in roots:
            roots.append(cleaned)
    return tuple(roots)


def _check_unsandboxed_key_conflict(
    opts: tuple[tuple[str, str], ...], forbidden_roots: tuple[str, ...]
) -> Finding | None:
    if not _opt_bool(opts, "allow_unsandboxed"):
        return None
    suggestion = "Remove --allow-unsandboxed when using an audit signing key."
    if _get_opt(opts, "audit_key").strip():
        return _blocking_finding(
            "AUDIT_KEY_UNSANDBOXED_FORBIDDEN", "audit_key",
            "Cannot combine --audit-key with --allow-unsandboxed.", suggestion,
        )
    key_bytes, key_err = trust_store_io.load_audit_signing_key(None, forbidden_roots)
    if key_bytes is not None or key_err != _AUDIT_KEY_MISSING_ERR:
        return _blocking_finding(
            "AUDIT_KEY_UNSANDBOXED_FORBIDDEN", "REHARN_AUDIT_KEY_FILE",
            "Cannot combine REHARN_AUDIT_KEY_FILE with --allow-unsandboxed.",
            suggestion,
        )
    return None


def _classify_key_load_code(key_err: str) -> str:
    lowered = key_err.lower()
    for token in _UNAVAILABLE_KEY_TOKENS:
        if token in lowered:
            return "AUDIT_KEY_UNAVAILABLE"
    return "AUDIT_KEY_INSECURE"


def _load_signing_key(
    opts: tuple[tuple[str, str], ...], forbidden_roots: tuple[str, ...]
) -> tuple[bytes | None, Finding | None]:
    raw_opt = _get_opt(opts, "audit_key").strip()
    key_arg: str | None = None
    if raw_opt:
        key_arg = raw_opt
    key_bytes, key_err = trust_store_io.load_audit_signing_key(key_arg, forbidden_roots)
    if key_bytes is not None:
        return (key_bytes, None)
    code = _classify_key_load_code(key_err)
    finding = _blocking_finding(
        code, "audit_key",
        f"Audit signing key rejected: {key_err}",
        "Provide a valid 0o600 external signing key via --audit-key or REHARN_AUDIT_KEY_FILE.",
    )
    return (None, finding)


def _load_receipt_index_strict(
    metadata_dir: str,
) -> tuple[dict[str, object] | None, Finding | None]:
    index_path = os.path.join(metadata_dir, "receipts", "index.json")
    if not os.path.isfile(index_path):
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_MISSING", index_path,
            "Missing audit receipt index.",
            "Record signed audit receipts with `reharn record-audit`.",
        ))
    try:
        data = json.loads(_read_text_file(index_path))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", index_path,
            f"Invalid audit receipt index: {exc}",
            "Fix or regenerate metadata/receipts/index.json.",
        ))
    if not isinstance(data, dict):
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", index_path,
            "Audit receipt index must be a JSON object.",
            "Fix or regenerate metadata/receipts/index.json.",
        ))
    return (data, None)


def _find_raw_entry(
    index: dict[str, object], keys: tuple[str, str]
) -> tuple[bool, object]:
    for key in keys:
        if key in index:
            return (True, index[key])
    nested = index.get("receipts")
    if isinstance(nested, dict):
        for key in keys:
            if key in nested:
                return (True, nested[key])
    return (False, None)


def _lookup_receipt_entry(
    index: dict[str, object], stage: str, scope_id: str
) -> tuple[dict[str, object] | None, Finding | None]:
    keys = (f"{stage}_{scope_id}", f"{stage}:{scope_id}")
    found, raw = _find_raw_entry(index, keys)
    pointer = f"{stage}:{scope_id}"
    if not found:
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_MISSING", pointer,
            f"Missing audit receipt entry for {pointer}.",
            "Run `reharn record-audit` with --audit-key.",
        ))
    if not isinstance(raw, dict):
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", pointer,
            f"Receipt index entry for {pointer} must be a JSON object.",
            "Re-record the audit receipt with `reharn record-audit`.",
        ))
    return (raw, None)


def _check_custody_fields(
    entry: dict[str, object], pointer: str
) -> tuple[str, Finding | None]:
    scheme = entry.get("custody_scheme")
    sig = entry.get("hmac_sha256")
    if scheme != _CUSTODY_SCHEME or not isinstance(sig, str) or not sig.strip():
        return ("", _blocking_finding(
            "AUDIT_RECEIPT_UNSIGNED", pointer,
            f"Audit receipt {pointer} lacks a valid {_CUSTODY_SCHEME} signature.",
            "Re-record the audit receipt with --audit-key.",
        ))
    return (sig.strip(), None)


def _read_verified_receipt_text(
    receipt_path: str, expected_fp: str, pointer: str
) -> tuple[str, Finding | None]:
    try:
        raw_bytes = _read_bytes_file(receipt_path)
        raw_text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return ("", _blocking_finding(
            "AUDIT_RECEIPT_INVALID", receipt_path,
            f"Unreadable audit receipt for {pointer}: {exc}",
            "Re-record the audit receipt.",
        ))
    if ir_core.compute_fingerprint(raw_bytes) != expected_fp:
        return ("", _blocking_finding(
            "AUDIT_RECEIPT_INVALID", receipt_path,
            f"Audit receipt fingerprint mismatch for {pointer}.",
            "Re-record the audit receipt.",
        ))
    return (raw_text, None)


def _verify_receipt_bytes(
    metadata_dir: str, stage: str, scope_id: str, entry: dict[str, object]
) -> tuple[str, str, Finding | None]:
    pointer = f"{stage}:{scope_id}"
    receipt_path = os.path.join(metadata_dir, "receipts", f"{stage}_{scope_id}.json")
    if not os.path.isfile(receipt_path):
        return ("", "", _blocking_finding(
            "AUDIT_RECEIPT_MISSING", receipt_path,
            f"Missing audit receipt file for {pointer}.",
            "Run `reharn record-audit` with --audit-key.",
        ))
    raw_fp = entry.get("expected_fp")
    if not isinstance(raw_fp, str) or not raw_fp.strip():
        return ("", "", _blocking_finding(
            "AUDIT_RECEIPT_INVALID", pointer,
            f"Audit receipt entry {pointer} missing expected_fp.",
            "Re-record the audit receipt.",
        ))
    fp_clean = raw_fp.strip()
    raw_text, err = _read_verified_receipt_text(receipt_path, fp_clean, pointer)
    return (raw_text, fp_clean, err)


def _verify_entry_hmac(
    key_bytes: bytes, stage: str, scope_id: str,
    expected_fp: str, entry: dict[str, object], sig_hex: str,
) -> Finding | None:
    builder_raw = entry.get("builder_family")
    auditor_raw = entry.get("auditor_family")
    builder_fam = ""
    if isinstance(builder_raw, str):
        builder_fam = builder_raw
    auditor_fam = ""
    if isinstance(auditor_raw, str):
        auditor_fam = auditor_raw
    ok, reason = verify_core.verify_receipt_hmac(
        key_bytes, stage, scope_id, expected_fp, builder_fam, auditor_fam, sig_hex
    )
    if not ok:
        pointer = f"{stage}:{scope_id}"
        return _blocking_finding(
            "AUDIT_RECEIPT_SIGNATURE_INVALID", pointer,
            f"Audit receipt HMAC invalid for {pointer}: {reason}",
            "Re-record the audit receipt with the operator signing key.",
        )
    return None


def _verify_signed_receipt_envelope(
    ctx: _ReceiptContext, index: dict[str, object], stage: str, scope_id: str
) -> tuple[str, str, str, Finding | None]:
    pointer = f"{stage}:{scope_id}"
    entry, err = _lookup_receipt_entry(index, stage, scope_id)
    if err is not None:
        return ("", "", "", err)
    assert entry is not None
    sig_hex, err = _check_custody_fields(entry, pointer)
    if err is not None:
        return ("", "", "", err)
    raw_text, expected_fp, err = _verify_receipt_bytes(
        ctx.metadata_dir, stage, scope_id, entry
    )
    if err is not None:
        return ("", "", "", err)
    err = _verify_entry_hmac(
        ctx.key_bytes, stage, scope_id, expected_fp, entry, sig_hex
    )
    if err is not None:
        return ("", "", "", err)
    return (raw_text, str(entry.get("builder_family", "")), str(entry.get("auditor_family", "")), None)


def _parse_and_check_receipt_header(
    raw_text: str, stage: str, scope_id: str
) -> tuple[ir_core.AuditReport | None, Finding | None]:
    pointer = f"{stage}:{scope_id}"
    try:
        report = verify_core.parse_audit_report(raw_text)
    except (ValueError, TypeError) as exc:
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", pointer,
            f"Invalid audit report JSON for {pointer}: {exc}",
            "Re-record a valid audit report.",
        ))
    expected_scope = _RECEIPT_STAGE_SCOPES.get(stage, "")
    if report.scope != expected_scope or report.verdict.upper() != "PASS":
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", pointer,
            f"Audit receipt {pointer} has scope={report.scope} verdict={report.verdict}.",
            "Provide a PASS audit report with matching stage scope.",
        ))
    return (report, None)


def _find_baseline_for_receipt(metadata_dir: str, base_dir: str) -> str | None:
    for root in (metadata_dir, base_dir):
        candidate = os.path.join(root, "surface_baseline.json")
        if os.path.isfile(candidate):
            return candidate
    return None


def _append_optional_baseline(
    ctx: _ReceiptContext, report: ir_core.AuditReport,
    sources: list[tuple[str, str]], expected: list[tuple[str, str]],
) -> Finding | None:
    base_path = _find_baseline_for_receipt(ctx.metadata_dir, ctx.base_dir)
    if base_path is None:
        return None
    try:
        base_text = _read_text_file(base_path)
    except (OSError, UnicodeDecodeError) as exc:
        return _blocking_finding(
            "AUDIT_RECEIPT_INVALID", base_path,
            f"Cannot read surface_baseline.json for kp1c receipt: {exc}",
            "Ensure surface_baseline.json is readable.",
        )
    sources.append(("surface_baseline.json", base_text))
    if "surface_baseline.json" in dict(report.target_fingerprints):
        base_fp = ir_core.compute_fingerprint(base_text.encode("utf-8"))
        expected.append(("surface_baseline.json", base_fp))
    return None


def _kp1c_live_targets(
    ctx: _ReceiptContext, report: ir_core.AuditReport
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    try:
        map_text = _read_text_file(ctx.map_path)
    except (OSError, UnicodeDecodeError) as exc:
        return ((), (), _blocking_finding(
            "AUDIT_RECEIPT_INVALID", ctx.map_path,
            f"Cannot read structure_map.md for kp1c receipt: {exc}",
            "Ensure structure_map.md is present and readable.",
        ))
    map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    sources: list[tuple[str, str]] = [("structure_map.md", map_text)]
    expected: list[tuple[str, str]] = [("structure_map.md", map_fp)]
    err = _append_optional_baseline(ctx, report, sources, expected)
    if err is not None:
        return ((), (), err)
    return (tuple(sources), tuple(expected), None)


def _read_kp2b_live_files(
    ctx: _ReceiptContext, unit_id: str
) -> tuple[tuple[str, str, str] | None, Finding | None]:
    design_path = os.path.join(ctx.units_dir, unit_id, "design.md")
    test_path = os.path.join(ctx.units_dir, unit_id, "test_blind.py")
    try:
        map_text = _read_text_file(ctx.map_path)
        design_text = _read_text_file(design_path)
        test_text = _read_text_file(test_path)
    except (OSError, UnicodeDecodeError) as exc:
        return (None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", f"kp2b:{unit_id}",
            f"Cannot read live KP2b target files for {unit_id}: {exc}",
            "Ensure structure_map.md, design.md, and test_blind.py are readable.",
        ))
    return ((map_text, design_text, test_text), None)


def _kp2b_live_targets(
    ctx: _ReceiptContext, unit_id: str
) -> tuple[
    tuple[tuple[str, str], ...], tuple[tuple[str, str], ...],
    tuple[str, str, str] | None, Finding | None,
]:
    files, err = _read_kp2b_live_files(ctx, unit_id)
    if err is not None or files is None:
        return ((), (), None, err)
    map_text, design_text, test_text = files
    try:
        ir_defs = map_core.parse_ir_definitions(map_text)
        unit_slice = map_core.slice_unit_order(ctx.units, unit_id, ir_defs, ctx.surfaces)
    except (ValueError, KeyError) as exc:
        msg = f"Cannot slice unit {unit_id}: {exc}"
        return ((), (), None, _blocking_finding(
            "AUDIT_RECEIPT_INVALID", f"kp2b:{unit_id}", msg,
            "Ensure unit contract exists in structure_map.md.",
        ))
    design_fp = ir_core.compute_fingerprint(design_text.encode("utf-8"))
    test_fp = ir_core.compute_fingerprint(test_text.encode("utf-8"))
    sources = (("structure_map.md", map_text), ("design.md", design_text), ("test_blind.py", test_text))
    expected = (("slice_fp", unit_slice.slice_fp), ("design_fp", design_fp), ("test_fp", test_fp))
    return (sources, expected, (unit_slice.slice_fp, design_fp, test_fp), None)


def _read_kp4_sources(
    ctx: _ReceiptContext,
) -> tuple[tuple[tuple[str, str], ...], str, Finding | None]:
    try:
        map_text = _read_text_file(ctx.map_path)
    except (OSError, UnicodeDecodeError) as exc:
        return ((), "", _blocking_finding(
            "AUDIT_RECEIPT_INVALID", ctx.map_path,
            f"Cannot read structure_map.md for kp4 receipt: {exc}",
            "Ensure structure_map.md is present and readable.",
        ))
    sources: list[tuple[str, str]] = [("structure_map.md", map_text)]
    diff_path = os.path.join(ctx.metadata_dir, "kp4.diff")
    if os.path.isfile(diff_path):
        try:
            sources.append(("kp4.diff", _read_text_file(diff_path)))
        except (OSError, UnicodeDecodeError) as exc:
            return ((), "", _blocking_finding(
                "AUDIT_RECEIPT_INVALID", diff_path,
                f"Cannot read kp4.diff for kp4 receipt: {exc}",
                "Ensure metadata/kp4.diff is readable.",
            ))
    return (tuple(sources), ir_core.compute_fingerprint(map_text.encode("utf-8")), None)


def _kp4_live_targets(
    ctx: _ReceiptContext, report: ir_core.AuditReport
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    if ctx.live_diff_fp is None or not ctx.live_diff_fp.strip():
        return ((), (), _blocking_finding(
            "AUDIT_RECEIPT_STALE_DIFF", "kp4:kp4",
            "KP4 receipt verification requires a non-empty live_diff_fp.",
            "Pass the live apply_overlay_as_patch diff fingerprint.",
        ))
    recorded_diff_fp = dict(report.target_fingerprints).get("kp4.diff")
    if recorded_diff_fp != ctx.live_diff_fp:
        return ((), (), _blocking_finding(
            "AUDIT_RECEIPT_STALE_DIFF", "kp4.diff",
            f"KP4 receipt kp4.diff mismatch: recorded={recorded_diff_fp}, live={ctx.live_diff_fp}.",
            "Re-export patch and re-record KP4 audit receipt.",
        ))
    sources, map_fp, err = _read_kp4_sources(ctx)
    if err is not None:
        return ((), (), err)
    expected = (("structure_map.md", map_fp), ("kp4.diff", ctx.live_diff_fp))
    return (sources, expected, None)


def _load_receipt_targets(
    ctx: _ReceiptContext, stage: str, scope_id: str, report: ir_core.AuditReport
) -> tuple[
    tuple[tuple[str, str], ...],
    tuple[tuple[str, str], ...],
    tuple[str, str, str] | None,
    Finding | None,
]:
    if stage == "kp1c":
        sources, expected, err = _kp1c_live_targets(ctx, report)
        return (sources, expected, None, err)
    if stage == "kp2b":
        return _kp2b_live_targets(ctx, scope_id)
    sources, expected, err = _kp4_live_targets(ctx, report)
    return (sources, expected, None, err)


def _verify_receipt_report_body(
    report: ir_core.AuditReport, sources: tuple[tuple[str, str], ...],
    expected: tuple[tuple[str, str], ...], seal_fps: tuple[str, str, str] | None,
    builder_fam: str, auditor_fam: str, pointer: str,
) -> Finding | None:
    env, _ = verify_core.verify_auditor_report(
        report, sources, expected, builder_fam, auditor_fam, ()
    )
    if _has_blocking(env.findings):
        reasons = "; ".join(f"{item.code}: {item.message}" for item in env.findings)
        return _blocking_finding(
            "AUDIT_RECEIPT_INVALID", pointer,
            f"Audit receipt verification failed for {pointer}: {reasons}",
            "Fix audit report mismatches and re-record.",
        )
    if seal_fps is not None:
        ok, reason = pipeline_core.verify_kp3_audit_seal(seal_fps[0], seal_fps[1], seal_fps[2], report)
        if not ok:
            return _blocking_finding(
                "AUDIT_RECEIPT_INVALID", pointer, f"KP3 audit seal failed for {pointer}: {reason}",
                "Re-audit unit slice/design/tests and re-record.",
            )
    return None


def _verify_single_receipt(
    ctx: _ReceiptContext, index: dict[str, object], stage: str, scope_id: str
) -> Finding | None:
    raw_text, builder_fam, auditor_fam, err = _verify_signed_receipt_envelope(
        ctx, index, stage, scope_id
    )
    if err is not None:
        return err
    report, err = _parse_and_check_receipt_header(raw_text, stage, scope_id)
    if err is not None or report is None:
        return err
    sources, expected, seal_fps, err = _load_receipt_targets(
        ctx, stage, scope_id, report
    )
    if err is not None:
        return err
    return _verify_receipt_report_body(
        report, sources, expected, seal_fps, builder_fam, auditor_fam,
        f"{stage}:{scope_id}",
    )


def _verify_kp4_receipt(
    ctx: _ReceiptContext, index: dict[str, object]
) -> Finding | None:
    if ctx.live_diff_fp is None or not ctx.live_diff_fp.strip():
        return _blocking_finding(
            "AUDIT_RECEIPT_STALE_DIFF", "kp4:kp4",
            "KP4 receipt verification requires a non-empty live_diff_fp.",
            "Pass the live apply_overlay_as_patch diff fingerprint.",
        )
    return _verify_single_receipt(ctx, index, "kp4", "kp4")


def _verify_required_receipts(
    ctx: _ReceiptContext, index: dict[str, object],
    required_units: tuple[UnitContract, ...], require_kp4: bool,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    kp1c_err = _verify_single_receipt(ctx, index, "kp1c", "map")
    if kp1c_err is not None:
        findings.append(kp1c_err)
    for unit in required_units:
        unit_err = _verify_single_receipt(ctx, index, "kp2b", unit.unit_id)
        if unit_err is not None:
            findings.append(unit_err)
    if require_kp4:
        kp4_err = _verify_kp4_receipt(ctx, index)
        if kp4_err is not None:
            findings.append(kp4_err)
    return tuple(findings)


def _prepare_context_and_index(
    metadata_dir: str, map_path: str, units_dir: str,
    units: tuple[UnitContract, ...], surfaces: tuple[SurfaceEntry, ...],
    key_bytes: bytes, live_diff_fp: str | None,
) -> tuple[_ReceiptContext | None, dict[str, object] | None, Finding | None]:
    index, index_err = _load_receipt_index_strict(metadata_dir)
    if index_err is not None:
        return (None, None, index_err)
    base_dir = os.path.dirname(os.path.abspath(metadata_dir))
    ctx = _ReceiptContext(
        metadata_dir=metadata_dir, base_dir=base_dir, map_path=map_path,
        units_dir=units_dir, units=units, surfaces=surfaces,
        key_bytes=key_bytes, live_diff_fp=live_diff_fp,
    )
    return (ctx, index, None)


def verify_stage_audit_receipts(
    legacy_root: str, metadata_dir: str, map_path: str, units_dir: str,
    opts: tuple[tuple[str, str], ...], units: tuple[UnitContract, ...],
    surfaces: tuple[SurfaceEntry, ...], required_units: tuple[UnitContract, ...],
    require_kp4: bool = False, live_diff_fp: str | None = None,
) -> tuple[tuple[UncheckedItem, ...], tuple[Finding, ...]]:
    forbidden = _collect_forbidden_roots(legacy_root, metadata_dir, opts)
    conflict = _check_unsandboxed_key_conflict(opts, forbidden)
    if conflict is not None:
        return ((), (conflict,))
    if _opt_bool(opts, "allow_unverified_receipts"):
        reason = "explicitly bypassed via --allow-unverified-receipts"
        return ((UncheckedItem(item="audit_receipt_custody", reason=reason),), ())
    key_bytes, key_err = _load_signing_key(opts, forbidden)
    if key_err is not None:
        return ((), (key_err,))
    assert key_bytes is not None
    ctx, index, idx_err = _prepare_context_and_index(
        metadata_dir, map_path, units_dir, units, surfaces, key_bytes, live_diff_fp
    )
    if idx_err is not None:
        return ((), (idx_err,))
    assert ctx is not None
    assert index is not None
    return ((), _verify_required_receipts(ctx, index, required_units, require_kp4))
