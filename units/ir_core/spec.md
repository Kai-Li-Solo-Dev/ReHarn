# Unit Spec: `ir_core`

- **Layer / Tier**: Layer 1 / `core` (Order `1`)
- **Target File**: `reharn/core/ir_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `[]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-01`, `SPEC-REHARN-02`, `SPEC-REHARN-03`, `SPEC-REHARN-04`, `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility
Define all 46 frozen immutable IR dataclasses (including `SurfaceBaseline`, `RepoCutPlan`, `ExecutionChain`, `UnitDiagnosisPackage`, `PatchApplyResult`), export the shared `ALLOWED_API_KEY_ENVS` constant, validate deep immutability, compute deterministic SHA-256 fingerprints, seal `FactEnvelope` records, and resolve fail-closed exit codes.

## Invariants
- All IR records are frozen dataclasses (`@dataclass(frozen=True)`) registered in `IR_RECORD_TYPES`.
- No mutable `list`, `dict`, `set`, `bytearray`, or callable values inside validated IR records.
- Any blocking finding (`severity == "BLOCKING"` or `"ERROR"`) or non-empty `unchecked_scope` yields a non-zero exit code.
- `ALLOWED_API_KEY_ENVS` is hoisted as the single shared constant: `("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY")`.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def compute_fingerprint(payload: bytes) -> str:
def seal_envelope(source: str, trust_tier: str, checked_scope: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...], findings: tuple[Finding, ...]) -> FactEnvelope:
def resolve_exit_code(envelopes: tuple[FactEnvelope, ...]) -> int:
def validate_ir_record(record: object) -> tuple[str, ...]:
```

## Shared Constants Exported
- `ALLOWED_API_KEY_ENVS: tuple[str, ...] = ("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY")`
- `IR_RECORD_TYPES: tuple[type, ...]` containing all 46 frozen IR dataclass types.
- Enum/domain tuples: `REPO_CUT_SCOPES`, `REPO_CUT_COMPAT`, `SURFACE_ENTRY_KINDS`, `FAULT_ORIGINS`, `SUPPLY_MOUNT_KINDS`, `NETWORK_MODES`, `ROOM_DRIVERS`, `SYSTEM_FN_KINDS`, `ROOM_EFFECT_KINDS`, `AUDIT_REPORT_SCOPES`.
