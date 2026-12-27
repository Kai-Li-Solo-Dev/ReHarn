# Unit Design: `verify_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json

from reharn.core.ir_core import (
    AUDIT_REPORT_SCOPES,
    AuditReport,
    DecisionRecord,
    FactEnvelope,
    Finding,
    HumanCard,
    seal_envelope,
)
from reharn.core.role_contract_core import verify_cross_model_diversity
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

## Function Specifications

### 1. `parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]`
- If `raw_json is None` or `raw_json.strip() == ""`: return `()`.
- Parse JSON list of objects; raise `ValueError` if not a JSON list or if any element is missing string keys `decision_id`, `target_unit`, `verdict`, `why_text`.
- Return `tuple[DecisionRecord, ...]`.

### 2. `partition_already_decided_findings(findings: tuple[Finding, ...], history: tuple[DecisionRecord, ...]) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]`
- Match finding to a `DecisionRecord` when `record.target_unit == finding.unit_id` and `record.verdict.upper() in ("ACCEPT", "WAIVE", "ACCEPTED", "WAIVED")` and (`record.decision_id == finding.code` or `finding.code in record.why_text`).
- Return `(remaining_findings, matched_pairs)` where `matched_pairs` is a tuple of `(decision_id, finding)`.

### 3. `build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]`
- Deduplicate by `(item.card_id, item.pointer, item.stop_reason)`, preserving first-seen order.
- Return `tuple[HumanCard, ...]`.

### 4. `parse_audit_report(raw_json: str) -> AuditReport`
- Parse JSON object; validate required keys: `scope`, `verdict`, `auditor_family`, `target_fingerprints`, `findings`, `citations`.
- Validate `scope in AUDIT_REPORT_SCOPES`; raise `ValueError` otherwise.
- Validate `verdict.upper() in ("PASS", "FAIL")`; raise `ValueError` otherwise.
- Convert `target_fingerprints` and `citations` to `tuple[tuple[str, str], ...]`.
- Convert `findings` list of dicts into `tuple[Finding, ...]`.
- Return `AuditReport(...)`.

### 5. `verify_auditor_report(report: AuditReport, source_texts: tuple[tuple[str, str], ...], expected_fingerprints: tuple[tuple[str, str], ...], builder_family: str, dispatched_auditor_family: str, optional_history: tuple[DecisionRecord, ...]) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]`
- Collect verification findings:
  1. Cross-model diversity: `verify_cross_model_diversity(builder_family, dispatched_auditor_family)` -> if False, blocking `AUDIT_MODEL_DIVERSITY_FAIL`.
  2. Spoofed auditor family: `report.auditor_family.strip().lower() != dispatched_auditor_family.strip().lower()` -> blocking `AUDIT_FAMILY_MISMATCH`.
  3. Fingerprints: every `(key, expected_fp)` in `expected_fingerprints` must match `report.target_fingerprints` exactly -> else blocking `AUDIT_FINGERPRINT_MISMATCH`.
  4. Verbatim citations: every `(source_key, quote)` in `report.citations` must have `source_key in source_map`, non-empty `quote`, and `quote in source_map[source_key]` -> else blocking `AUDIT_CITATION_MISMATCH`.
  5. Empty citations on a `PASS` verdict when `source_texts` is non-empty -> blocking `AUDIT_MISSING_CITATIONS`.
- Partition `report.findings` via `partition_already_decided_findings(report.findings, optional_history)`.
- Combine verification findings + remaining report findings into `all_findings`.
- If `report.verdict.upper() == "FAIL"` and no blocking finding exists in `all_findings`, append blocking `AUDIT_VERDICT_FAIL`.
- Seal and return `(seal_envelope("verify_core", "system", (report.scope,), (), all_findings), already_decided_pairs)`.

## Helper Decomposition
- `_parse_finding_dict(raw: dict[str, object]) -> Finding`
- `_parse_str_pair_list(raw: object, field_name: str) -> tuple[tuple[str, str], ...]`
- `_check_fingerprints(report_fps: tuple[tuple[str, str], ...], expected_fps: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- `_check_citations(citations: tuple[tuple[str, str], ...], source_texts: tuple[tuple[str, str], ...], verdict: str) -> tuple[Finding, ...]`
- `_match_decision(finding: Finding, history: tuple[DecisionRecord, ...]) -> str | None`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
