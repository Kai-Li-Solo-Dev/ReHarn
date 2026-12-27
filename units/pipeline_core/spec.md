# Unit Spec: `pipeline_core`

- **Layer / Tier**: Layer 1 / `core` (Order `9`)
- **Target File**: `reharn/core/pipeline_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility
Parse/validate CLI commands (`--legacy-repo`, `--target-repo`, `--unit`, `--lang`), evaluate fail-closed KP transitions, route KP2b cold-audit outcomes, route KP3 -> `architect` 3-role unit bounce-backs (explicitly halting/escalating on `environment_error`), verify KP3 audit seals, and plan bounded KP4 seam roundtrips.

## Invariants
- Fail-closed transition if any upstream `FactEnvelope` contains blocking findings or non-empty `unchecked_scope`.
- `route_unit_loop_outcome` MUST treat `fault_origin == "environment_error"` as an unmasked halt/escalation (`("halt_environment_error", ...)`)—NEVER routed to `architect` or `code_builder`.
- Routes `blind_test_bug` or exhausted KP3 builder failures back to `architect` up to `max_unit_roundtrips` before `HumanCard` escalation.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def list_registered_commands() -> tuple[tuple[str, str, bool], ...]:
def parse_cli_args(argv: tuple[str, ...]) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]:
def evaluate_kp_transition(stage: str, gate_envelopes: tuple[FactEnvelope, ...]) -> FactEnvelope:
def route_cold_audit_outcome(report: AuditReport, attempt: int, max_attempts: int) -> tuple[str, str]:
def route_unit_loop_outcome(probe_passed: bool, fault_origin: str, roundtrip: int, max_roundtrips: int) -> tuple[str, str]:
def verify_kp3_audit_seal(slice_fp: str, design_fp: str, test_fp: str, audit_receipt: AuditReport) -> tuple[bool, str]:
def plan_seam_roundtrip(impacted_units: tuple[str, ...], roundtrip_count: int, max_roundtrips: int) -> tuple[str, tuple[str, ...], bool]:
```
