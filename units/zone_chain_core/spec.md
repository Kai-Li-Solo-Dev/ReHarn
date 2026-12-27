# Unit Spec: `zone_chain_core`

- **Layer / Tier**: Layer 1 / `core` (Order `6`)
- **Target File**: `reharn/core/zone_chain_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-04`, `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility
Engine 2 (`Zone + pytest/unittest`): Lock ordered `caller -> callee` `ExecutionChain`s, enforce `0 DARK` and `0 MOCK_CUT` on reconstructed backbone modules, classify test-bug vs. unit-under-test vs. `environment_error` fault origins, build `UnitDiagnosisPackage` for architect bounce-back, and compute impacted units from seam breaks.

## Invariants
- Records ordered `caller -> callee` `ExecutionChain`s rather than flat hit-sets alone.
- Any unhit spot (`DARK`) or internal mock (`MOCK_CUT`) in reconstructed backbone emits a blocking finding.
- `classify_probe_fault` MUST pass `fault_origin == "environment_error"` through unmasked (never reclassified as `blind_test_bug` or `unit_under_test`).
- Separates `blind_test_bug` (route to `architect`) from `unit_under_test` failures (route to `code_builder` or `architect` bounce) and `environment_error` (halt/escalate).
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def seal_chain_lock(spot_table: SpotTable, traces: tuple[ProbeTrace, ...]) -> ChainLock:
def verify_zero_dark_and_mocks(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]:
def classify_probe_fault(trace: ProbeTrace, unit_file: str, test_file: str) -> str:
def build_unit_diagnosis(unit_id: str, roundtrip: int, fault_origin: str, map_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str) -> UnitDiagnosisPackage:
def impacted_units_from_breaks(units: tuple[UnitContract, ...], data_graph: DataGraph, broken_files: tuple[str, ...]) -> tuple[str, ...]:
```
