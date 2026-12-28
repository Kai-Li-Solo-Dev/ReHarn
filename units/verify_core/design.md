# Unit Design: `verify_core`

## Exact Imports (`unit_preamble`)
```python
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
```
Pure stdlib only (`hashlib`, `hmac`, `json`). Zero I/O, zero `ast.IfExp`, zero module-level load events.

## Module Constants
- `_DECIDED_VERDICTS: tuple[str, ...] = ("ACCEPT", "WAIVE", "ACCEPTED", "WAIVED")`
- `_HMAC_DOMAIN: str = "reharn-audit-v1"`
- `_MIN_HMAC_KEY_BYTES: int = 32`
- `_SHA256_HEX_LEN: int = 64`
- `_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")`

## Public Signatures
```python
def parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]: ...
def partition_already_decided_findings(findings: tuple[Finding, ...], history: tuple[DecisionRecord, ...]) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]: ...
def build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]: ...
def parse_audit_report(raw_json: str) -> AuditReport: ...
def verify_auditor_report(report: AuditReport, source_texts: tuple[tuple[str, str], ...], expected_fingerprints: tuple[tuple[str, str], ...], builder_family: str, dispatched_auditor_family: str, optional_history: tuple[DecisionRecord, ...]) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]: ...
def compute_receipt_hmac(key_bytes: bytes, stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str) -> str: ...
def verify_receipt_hmac(key_bytes: bytes, stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str, signature_hex: str) -> tuple[bool, str]: ...
```

## Public Function Specifications

### 1. `def parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]:`
- If `raw_json is None` or `raw_json.strip() == ""`: return `()`.
- Parse JSON list of objects; raise `ValueError` if not a JSON list or if any element is not a `dict` or is missing string keys `decision_id`, `target_unit`, `verdict`, `why_text`.
- Return `tuple[DecisionRecord, ...]`.

### 2. `def partition_already_decided_findings(findings: tuple[Finding, ...], history: tuple[DecisionRecord, ...]) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]:`
- Match a finding to a `DecisionRecord` when `record.target_unit == finding.unit_id` and `record.verdict.upper() in _DECIDED_VERDICTS` and (`record.decision_id == finding.code` or `finding.code in record.why_text`).
- Return `(remaining_findings, matched_pairs)` where `matched_pairs` is a tuple of `(decision_id, finding)`.

### 3. `def build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]:`
- Deduplicate by `(item.card_id, item.pointer, item.stop_reason)`, preserving first-seen order.
- Return `tuple[HumanCard, ...]`.

### 4. `def parse_audit_report(raw_json: str) -> AuditReport:`
- Parse JSON object; raise `ValueError` if root is not a `dict`.
- Validate required keys: `scope`, `verdict`, `auditor_family`, `target_fingerprints`, `findings`, `citations`.
- Validate `scope in AUDIT_REPORT_SCOPES`; raise `ValueError` otherwise.
- Validate `verdict.upper() in ("PASS", "FAIL")`; raise `ValueError` otherwise.
- Validate `findings` is a `list` of `dict` entries and convert into `tuple[Finding, ...]`.
- Convert `target_fingerprints` and `citations` (lists of 2-element arrays) to `tuple[tuple[str, str], ...]`.
- Return `AuditReport(...)`.

### 5. `def verify_auditor_report(report: AuditReport, source_texts: tuple[tuple[str, str], ...], expected_fingerprints: tuple[tuple[str, str], ...], builder_family: str, dispatched_auditor_family: str, optional_history: tuple[DecisionRecord, ...]) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]:`
- Collect verification findings:
  1. Cross-model diversity: `verify_cross_model_diversity(builder_family, dispatched_auditor_family)` -> if False, blocking `AUDIT_MODEL_DIVERSITY_FAIL`.
  2. Spoofed auditor family: `report.auditor_family.strip().lower() != dispatched_auditor_family.strip().lower()` -> blocking `AUDIT_FAMILY_MISMATCH`.
  3. Fingerprints: every `(key, expected_fp)` in `expected_fingerprints` must match `report.target_fingerprints` exactly -> else blocking `AUDIT_FINGERPRINT_MISMATCH`.
  4. Verbatim citations: every `(source_key, quote)` in `report.citations` must have `source_key in source_map`, non-empty `quote`, and `quote in source_map[source_key]` -> else blocking `AUDIT_CITATION_MISMATCH`.
  5. Empty citations on a `PASS` verdict when `source_texts` is non-empty -> blocking `AUDIT_MISSING_CITATIONS`.
- Partition `report.findings` via `partition_already_decided_findings(report.findings, optional_history)`.
- Combine verification findings + remaining report findings into `combined`.
- If `report.verdict.upper() == "FAIL"` and `not _has_blocking(tuple(combined))`, append blocking `AUDIT_VERDICT_FAIL`.
- Seal and return `(seal_envelope("verify_core", "system", (report.scope,), (), tuple(combined)), decided)`.

### 6. `def compute_receipt_hmac(key_bytes: bytes, stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str) -> str:`
- Validate `key_bytes` via `_validate_hmac_key(key_bytes)`: must be `isinstance(key_bytes, bytes)` and `len(key_bytes) >= 32`; otherwise raise `ValueError`.
- Validate all 5 string fields `(stage, scope_id, receipt_fp, builder_family, auditor_family)` via `_validate_hmac_fields(...)`: each must be `isinstance(val, str)` and `bool(val.strip())`; otherwise raise `ValueError`.
- Build canonical payload via `_build_receipt_payload`:
  `json.dumps(["reharn-audit-v1", stage, scope_id, receipt_fp, builder_family, auditor_family], separators=(",", ":"), ensure_ascii=True).encode("utf-8")`
  (compact JSON array prevents `|` delimiter collision across fields).
- Return lowercase hex digest `hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()`.

### 7. `def verify_receipt_hmac(key_bytes: bytes, stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str, signature_hex: str) -> tuple[bool, str]:`
- Fail-closed validation (never raises on bad input; returns `(False, "<reason>")`):
  1. Validate `key_bytes` via `_validate_hmac_key(key_bytes)` -> if error, return `(False, err)`.
  2. Validate all 5 string fields via `_validate_hmac_fields(...)` -> if error, return `(False, err)`.
  3. Validate `signature_hex` via `_is_valid_sha256_hex(signature_hex)` (must be `str`, exact length `64`, every char in `_HEX_CHARS`) -> if False, return `(False, "malformed signature hex")`.
- Compute expected digest over `_build_receipt_payload(...)` with `hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()`.
- Compare using constant-time `hmac.compare_digest(expected, signature_hex.lower())`:
  - If match: return `(True, "ok")`.
  - Otherwise: return `(False, "signature mismatch")`.

## Helper Decomposition
- `_make_finding(code: str, pointer: str, message: str) -> Finding`
- `_parse_finding_dict(raw: object) -> Finding`
- `_parse_str_pair_list(raw: object, field_name: str) -> tuple[tuple[str, str], ...]`
- `_match_decision(finding: Finding, history: tuple[DecisionRecord, ...]) -> str | None`
- `_check_fingerprints(report_fps: tuple[tuple[str, str], ...], expected_fps: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- `_is_bad_citation(quote: str, text: str | None) -> bool`
- `_check_citations(citations: tuple[tuple[str, str], ...], source_texts: tuple[tuple[str, str], ...], verdict: str) -> tuple[Finding, ...]`
- `_has_blocking(findings: tuple[Finding, ...]) -> bool`
- `_parse_decision_item(item: object) -> DecisionRecord`
- `_validate_report_header(data: dict[str, object]) -> tuple[str, str]`
- `_validate_hmac_key(key_bytes: object) -> str | None`
- `_validate_hmac_fields(fields: tuple[tuple[str, object], ...]) -> str | None`
- `_build_receipt_payload(stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str) -> bytes`
- `_is_valid_sha256_hex(sig: object) -> bool`

Every function strictly satisfies `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, zero `ast.IfExp`, and zero load events.
