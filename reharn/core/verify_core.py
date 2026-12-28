from __future__ import annotations

import hashlib
import hmac
import json

from reharn.core.ir_core import (
    AUDIT_REPORT_SCOPES,
    BLOCKING_SEVERITIES,
    AuditReport,
    DecisionRecord,
    FactEnvelope,
    Finding,
    HumanCard,
    seal_envelope,
)
from reharn.core.role_contract_core import verify_cross_model_diversity

_DECIDED_VERDICTS: tuple[str, ...] = ("ACCEPT", "WAIVE", "ACCEPTED", "WAIVED")
_HMAC_DOMAIN: str = "reharn-audit-v1"
_MIN_HMAC_KEY_BYTES: int = 32
_SHA256_HEX_LEN: int = 64
_HEX_CHARS: str = "0123456789abcdefABCDEF"


def _make_finding(code: str, pointer: str, message: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="verify_core",
        pointer=pointer,
        message=message,
        suggestion="Fix audit report verification error.",
    )


def _parse_finding_dict(raw: object) -> Finding:
    if not isinstance(raw, dict):
        raise ValueError("finding entry must be an object")
    return Finding(
        code=str(raw.get("code", "")),
        severity=str(raw.get("severity", "BLOCKING")),
        unit_id=str(raw.get("unit_id", "")),
        pointer=str(raw.get("pointer", "")),
        message=str(raw.get("message", "")),
        suggestion=str(raw.get("suggestion", "")),
    )


def _parse_str_pair_list(raw: object, field_name: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw, list):
        raise ValueError(f"{field_name} must be a list")
    pairs: list[tuple[str, str]] = []
    for item in raw:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"{field_name} entries must be 2-element arrays")
        pairs.append((str(item[0]), str(item[1])))
    return tuple(pairs)


def _match_decision(finding: Finding, history: tuple[DecisionRecord, ...]) -> str | None:
    for record in history:
        if record.target_unit != finding.unit_id:
            continue
        if record.verdict.upper() not in _DECIDED_VERDICTS:
            continue
        if record.decision_id == finding.code or finding.code in record.why_text:
            return record.decision_id
    return None


def _check_fingerprints(
    report_fps: tuple[tuple[str, str], ...],
    expected_fps: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    report_map = dict(report_fps)
    findings: list[Finding] = []
    for key, expected in expected_fps:
        actual = report_map.get(key)
        if actual != expected:
            msg = f"Fingerprint mismatch for {key}: expected {expected}, got {actual}"
            findings.append(_make_finding("AUDIT_FINGERPRINT_MISMATCH", key, msg))
    return tuple(findings)


def _is_bad_citation(quote: str, text: str | None) -> bool:
    return text is None or not quote or quote not in text


def _check_citations(
    citations: tuple[tuple[str, str], ...],
    source_texts: tuple[tuple[str, str], ...],
    verdict: str,
) -> tuple[Finding, ...]:
    source_map = dict(source_texts)
    findings: list[Finding] = []
    if verdict.upper() == "PASS" and source_texts and not citations:
        findings.append(_make_finding("AUDIT_MISSING_CITATIONS", "citations", "PASS requires citations"))
    for source_key, quote in citations:
        if _is_bad_citation(quote, source_map.get(source_key)):
            findings.append(_make_finding("AUDIT_CITATION_MISMATCH", source_key, f"Citation missing in {source_key}"))
    return tuple(findings)


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for f in findings:
        if f.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _parse_decision_item(item: object) -> DecisionRecord:
    if not isinstance(item, dict):
        raise ValueError("decision entry must be an object")
    for key in ("decision_id", "target_unit", "verdict", "why_text"):
        if key not in item or not isinstance(item[key], str):
            raise ValueError(f"decision missing string field: {key}")
    return DecisionRecord(
        decision_id=item["decision_id"],
        target_unit=item["target_unit"],
        verdict=item["verdict"],
        why_text=item["why_text"],
    )


def parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]:
    if raw_json is None or raw_json.strip() == "":
        return ()
    data = json.loads(raw_json)
    if not isinstance(data, list):
        raise ValueError("decisions.json must be a JSON list")
    return tuple(_parse_decision_item(item) for item in data)


def partition_already_decided_findings(
    findings: tuple[Finding, ...],
    history: tuple[DecisionRecord, ...],
) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]:
    remaining: list[Finding] = []
    matched: list[tuple[str, Finding]] = []
    for finding in findings:
        dec_id = _match_decision(finding, history)
        if dec_id is not None:
            matched.append((dec_id, finding))
        else:
            remaining.append(finding)
    return (tuple(remaining), tuple(matched))


def build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[HumanCard] = []
    for item in items:
        key = (item.card_id, item.pointer, item.stop_reason)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return tuple(unique)


def _validate_report_header(data: dict[str, object]) -> tuple[str, str]:
    required = ("scope", "verdict", "auditor_family", "target_fingerprints", "findings", "citations")
    for key in required:
        if key not in data:
            raise ValueError(f"audit report missing key: {key}")
    scope = str(data["scope"])
    if scope not in AUDIT_REPORT_SCOPES:
        raise ValueError(f"invalid audit scope: {scope}")
    verdict = str(data["verdict"])
    if verdict.upper() not in ("PASS", "FAIL"):
        raise ValueError(f"invalid audit verdict: {verdict}")
    return (scope, verdict)


def parse_audit_report(raw_json: str) -> AuditReport:
    data = json.loads(raw_json)
    if not isinstance(data, dict):
        raise ValueError("audit report must be a JSON object")
    scope, verdict = _validate_report_header(data)
    raw_findings = data["findings"]
    if not isinstance(raw_findings, list):
        raise ValueError("findings must be a list")
    return AuditReport(
        scope=scope,
        verdict=verdict,
        auditor_family=str(data["auditor_family"]),
        target_fingerprints=_parse_str_pair_list(data["target_fingerprints"], "target_fingerprints"),
        findings=tuple(_parse_finding_dict(f) for f in raw_findings),
        citations=_parse_str_pair_list(data["citations"], "citations"),
    )


def verify_auditor_report(
    report: AuditReport,
    source_texts: tuple[tuple[str, str], ...],
    expected_fingerprints: tuple[tuple[str, str], ...],
    builder_family: str,
    dispatched_auditor_family: str,
    optional_history: tuple[DecisionRecord, ...],
) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]:
    verify_findings: list[Finding] = []
    ok, reason = verify_cross_model_diversity(builder_family, dispatched_auditor_family)
    if not ok:
        verify_findings.append(_make_finding("AUDIT_MODEL_DIVERSITY_FAIL", "model_family", reason))
    if report.auditor_family.strip().lower() != dispatched_auditor_family.strip().lower():
        verify_findings.append(_make_finding("AUDIT_FAMILY_MISMATCH", "auditor_family", "Spoofed auditor family"))
    verify_findings.extend(_check_fingerprints(report.target_fingerprints, expected_fingerprints))
    verify_findings.extend(_check_citations(report.citations, source_texts, report.verdict))
    remaining, decided = partition_already_decided_findings(report.findings, optional_history)
    combined = list(verify_findings) + list(remaining)
    if report.verdict.upper() == "FAIL" and not _has_blocking(tuple(combined)):
        combined.append(_make_finding("AUDIT_VERDICT_FAIL", report.scope, "Audit reported FAIL"))
    env = seal_envelope("verify_core", "system", (report.scope,), (), tuple(combined))
    return (env, decided)


def _validate_hmac_key(key_bytes: object) -> str | None:
    if not isinstance(key_bytes, bytes):
        return "key_bytes must be bytes"
    if len(key_bytes) < _MIN_HMAC_KEY_BYTES:
        return f"key_bytes must be at least {_MIN_HMAC_KEY_BYTES} bytes"
    return None


def _validate_hmac_fields(fields: tuple[tuple[str, object], ...]) -> str | None:
    for name, value in fields:
        if not isinstance(value, str) or not value.strip():
            return f"{name} must be a non-empty string"
    return None


def _build_receipt_payload(
    stage: str,
    scope_id: str,
    receipt_fp: str,
    builder_family: str,
    auditor_family: str,
) -> bytes:
    items = [_HMAC_DOMAIN, stage, scope_id, receipt_fp, builder_family, auditor_family]
    return json.dumps(items, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _prepare_receipt_payload(
    key_bytes: object,
    stage: str,
    scope_id: str,
    receipt_fp: str,
    builder_family: str,
    auditor_family: str,
) -> tuple[bytes | None, str]:
    key_err = _validate_hmac_key(key_bytes)
    if key_err is not None:
        return (None, key_err)
    fields: tuple[tuple[str, object], ...] = (
        ("stage", stage), ("scope_id", scope_id), ("receipt_fp", receipt_fp),
        ("builder_family", builder_family), ("auditor_family", auditor_family),
    )
    field_err = _validate_hmac_fields(fields)
    if field_err is not None:
        return (None, field_err)
    payload = _build_receipt_payload(stage, scope_id, receipt_fp, builder_family, auditor_family)
    return (payload, "")


def _is_valid_sha256_hex(sig: object) -> bool:
    if not isinstance(sig, str) or len(sig) != _SHA256_HEX_LEN:
        return False
    for ch in sig:
        if ch not in _HEX_CHARS:
            return False
    return True


def compute_receipt_hmac(
    key_bytes: bytes,
    stage: str,
    scope_id: str,
    receipt_fp: str,
    builder_family: str,
    auditor_family: str,
) -> str:
    payload, err = _prepare_receipt_payload(
        key_bytes, stage, scope_id, receipt_fp, builder_family, auditor_family
    )
    if payload is None:
        raise ValueError(err)
    return hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()


def verify_receipt_hmac(
    key_bytes: bytes,
    stage: str,
    scope_id: str,
    receipt_fp: str,
    builder_family: str,
    auditor_family: str,
    signature_hex: str,
) -> tuple[bool, str]:
    payload, err = _prepare_receipt_payload(
        key_bytes, stage, scope_id, receipt_fp, builder_family, auditor_family
    )
    if payload is None:
        return (False, err)
    if not _is_valid_sha256_hex(signature_hex):
        return (False, "malformed signature hex")
    expected = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    if hmac.compare_digest(expected, signature_hex.lower()):
        return (True, "ok")
    return (False, "signature mismatch")
