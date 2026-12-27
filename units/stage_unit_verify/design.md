# Design: `stage_unit_verify` (`reharn/units/stage_unit_verify.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- `allowed_meta_imports = []` (zero direct `os`, `subprocess`, `open`, etc.—delegate all I/O to `repo_io`, `trust_store_io`, `adapter_registry`, and `room_runner`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `verify_core`, `room_core`, `pipeline_core`, `adapter_registry`, `repo_io`, `trust_store_io`, `room_runner`.

## Internal Helpers

1. `_extract_submitted(results: tuple[SystemFnResult, ...], fn_name: str) -> str | None`:
   - Scan `results` in reverse for latest `res.fn_name == fn_name` and `res.ok is True`.
   - Return `res.payload_json` or `None` (NEVER fall back to `last_text`).
2. `_fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope`:
   - Return `seal_envelope(source, "system", (source,), (), (Finding(...),))`.
3. `_check_upstream_sealed(contract: UnitContract, state: PipelineState) -> tuple[str, ...]`:
   - Return tuple of any `dep` in `contract.depends_on` missing from `dict(state.sealed_units)`.
4. `_slice_to_json(unit_slice: UnitSlice) -> str`:
   - Serialize full `UnitSlice` (`unit_contract`, `upstream_signatures`, `ir_definitions`, `target_surfaces`, `slice_fp`) as JSON for KP2a `architect`.
5. `_diagnosis_to_json(pkg: UnitDiagnosisPackage) -> str`:
   - Serialize `UnitDiagnosisPackage` (`unit_id`, `roundtrip`, `fault_origin`, `map_to_env_findings`, `chain_lock`, `raw_test_summary`) for KP3 -> `architect` bounce-back.
6. `_seal_unit_overlay(trust_root: str, repo_id: str, contract: UnitContract, source: str, state: PipelineState) -> PipelineState`:
   - Compute `unit_fp = compute_fingerprint(source.encode("utf-8"))`.
   - Atomically write `<trust_root>/<repo_id>/overlay/<contract.file>` via `write_atomic_text` (outside `legacy_root`).
   - Update `.build_manifest.json` via `write_build_manifest`.
   - Return updated `PipelineState` with `(contract.unit_id, unit_fp)` recorded in `sealed_units`.

## Function Specifications

### `run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id)`, load `HarnessConfig`, `PipelineState`, and promoted `structure_map.md` from staging.
- Parse `structure_map.md` (`parse_structure_map`, `parse_ir_definitions`).
- Build full `unit_slice = slice_unit_order(units, unit_id, ir_defs, surfaces)`.
- **KP2a (`architect`)**: Pass `unit_slice.json` (`_slice_to_json(unit_slice)`) in `room_artifacts` to `run_clean_room_session`. Extract `design_payload = _extract_submitted(results, "submit_unit_design")` (never `last_text`).
- Parse `design_spec, blind_suite = parse_design_and_blind_suite(...)` and validate via `validate_unit_design_spec`.
- **KP2b (`cold_auditor`)**: Build blind room (denied `decisions.json`) with `design.md` and `test_blind.py`. Extract `audit_json = _extract_submitted(results, "submit_audit_report")`.
- Verify via `verify_auditor_report` (enforcing `builder_family != auditor_family`).
- Route via `route_cold_audit_outcome`; retry KP2a up to `config.max_audit_attempts`. On PASS, save KP2b receipt and update `state.kp2b_receipts`.

### `run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id)`, load `HarnessConfig`, `PipelineState`, and `structure_map.md`.
- Fail closed if upstream units in `contract.depends_on` are not in `state.sealed_units`.
- Fail closed if KP2b receipt is missing or fails `verify_kp3_audit_seal`.
- Build blind `BuilderProjection` via `project_builder_orders` (`test_blind.py` strictly stripped by `filter_role_artifacts`).
- Loop `roundtrip` from `0` to `config.max_unit_roundtrips`:
  - Run KP3 `code_builder` via `run_clean_room_session`.
  - Extract `unit_source = _extract_submitted(results, "submit_unit_source")` (never `last_text`).
  - Verify `trace is not None` and `trace.exit_code == 0` and `trace.cases_failed == 0` and `trace.fault_origin == "none"` and `0 DARK` and `0 MOCK_CUT`.
  - On full pass: seal into staged overlay via `_seal_unit_overlay(...)` and return `(pass_env, "unit sealed")`.
  - On failure or `blind_test_bug`: determine `fault_origin = classify_probe_fault(...)`, call `route_unit_loop_outcome(...)`. If bounce-to-architect, build `UnitDiagnosisPackage` via `build_unit_diagnosis(...)`, pass to `architect` -> re-audit with `cold_auditor` -> rebuild fresh blind `BuilderProjection` and continue loop.
- If roundtrips exhausted, emit `HumanCard` and return fail-closed envelope.

### `run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id)`, load `HarnessConfig`, `PipelineState`, `SurfaceBaseline`, and `structure_map.md`.
- Apply sealed overlay onto fresh copy of `legacy_root` -> `target_root` via `apply_overlay_as_patch(legacy_root, overlay_root, target_root, cut_plan)`.
- Fail closed if `not patch_result.preserve_verified`.
- **System Gate**: Run `Map-to-Env` (`verify_preserve_hashes`, `verify_build_manifest`, `verify_public_surface_diff`, `check_cross_unit_handoffs`), replay unmodified `surface_tests/` under Zone (`0 DARK`, `0 MOCK_CUT`), and run clean-install publish gate (`adapter.build_publish_steps` + `run_room_publish`).
- On seam break, compute `impacted_units_from_breaks` and `plan_seam_roundtrip`.
- **Cold Overall Auditor (`KP4_patch_security`)**: Run `overall_auditor` (`stage="KP4"`, blind to `decisions.json`) on `patch_result.diff_text` + System Gate facts. Extract `submit_audit_report` (never `last_text`) and verify via `verify_auditor_report`.
- Require BOTH System Gate AND Cold Overall Auditor PASS before sealing `state.kp4_receipt_fp` and returning exit-0 envelope.

### `run_status(legacy_root: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id)` and read `PipelineState` (strictly read-only; never mutates `legacy_root` or trust store).
- Return `seal_envelope("status", "system", ("pipeline_state",), (), ())` and formatted summary of `baseline_fp`, `active_map_fp`, `kp1c_receipt_fp`, sealed units count, and pending `HumanCard`s.
