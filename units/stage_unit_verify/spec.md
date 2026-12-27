# Unit Spec: `stage_unit_verify`

- **unit_id**: `stage_unit_verify`
- **order**: `20`
- **file**: `reharn/units/stage_unit_verify.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `[]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-03`, `SPEC-REHARN-04`, `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility

Orchestrate the automated 3-role `.py` unit loop (KP2a `architect` -> KP2b `Map-to-Env` + `cold_auditor` -> KP3 blind whole-unit `code_builder` -> automated System Diagnosis bounce-back to `architect`), KP4 (apply sealed overlay patch -> `target_root`, run Surface Tests + Zone + `Map-to-Env` + Cold Overall Auditor diff/security audit + seam roundtrips), and read-only `status`.

## Invariants

1. KP2a passes the full `UnitSlice` (contract, upstream signatures, IR definitions, target surfaces) to `architect` and extracts validated `submit_unit_design` payloads (never raw `last_text`).
2. KP3 requires sealed upstream units, verified KP2b receipt, `Map-to-Env` pass, AND passing `run_unit_probe` (`0` failed blind tests, `0 DARK`, `0 MOCK_CUT`) before sealing into staged overlay; on failure or `blind_test_bug`, bounces a `UnitDiagnosisPackage` back to `architect` -> `cold_auditor` -> fresh blind `code_builder` up to `max_unit_roundtrips`.
3. KP4 requires BOTH System Gate (Surface Tests + Zone + `Map-to-Env` + `preserve` hashes) AND Cold Overall Auditor (`KP4_patch_security`) PASS.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:
def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:
```
