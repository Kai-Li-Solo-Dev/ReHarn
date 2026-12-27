# Unit Spec: `verify_core`

- **Layer / Tier**: Layer 1 / `core` (Order `7`)
- **Target File**: `reharn/core/verify_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core", "role_contract_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility
Parse `AuditReport` JSON (for `KP1c_map`, `KP2b_unit`, and `KP4_patch_security`), verify fingerprints, verbatim citations, and cross-model diversity, parse optional `decisions.json`, partition already-decided findings, and deduplicate `HumanCard` queues.

## Invariants
- Every citation must match verbatim inside the referenced `source_texts` entry.
- Builder and auditor model families must be strictly distinct (`verify_cross_model_diversity`).
- `decisions.json` is optional and applied only after cold audit verification.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]:
def partition_already_decided_findings(findings: tuple[Finding, ...], history: tuple[DecisionRecord, ...]) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]:
def build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]:
def parse_audit_report(raw_json: str) -> AuditReport:
def verify_auditor_report(report: AuditReport, source_texts: tuple[tuple[str, str], ...], expected_fingerprints: tuple[tuple[str, str], ...], builder_family: str, dispatched_auditor_family: str, optional_history: tuple[DecisionRecord, ...]) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]:
```
