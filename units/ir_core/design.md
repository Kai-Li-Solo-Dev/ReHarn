# Unit Design: `ir_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import dataclasses
import hashlib
import json
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

## Shared Constants
- `ALLOWED_API_KEY_ENVS: tuple[str, ...] = ("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY")`
  - Hoisted here so `room_core`, `room_driver`, and `model_gateway` share one single source of truth.
- Domain tuple constants:
  - `REPO_CUT_SCOPES = ("preserve", "adapt", "reconstruct")`
  - `REPO_CUT_COMPAT = ("KEEP_COMPAT", "INTENTIONAL_BREAK")`
  - `SURFACE_ENTRY_KINDS = ("cli", "public_api", "http_ipc", "file_format")`
  - `FAULT_ORIGINS = ("none", "unit_under_test", "blind_test_bug", "environment_error")`
  - `SUPPLY_MOUNT_KINDS = ("slice", "runtime", "wheelhouse", "legacy_ro", "overlay_ro", "work_dir")`
  - `NETWORK_MODES = ("offline", "online", "allowlist")`
  - `ROOM_DRIVERS = ("bwrap", "seatbelt", "clean_dir")`
  - `SYSTEM_FN_KINDS = ("read", "submit", "effect")`
  - `ROOM_EFFECT_KINDS = ("list_repo_tree", "read_repo_file", "run_unit_probe")`
  - `AUDIT_REPORT_SCOPES = ("KP1c_map", "KP2b_unit", "KP4_patch_security")`
- `BLOCKING_SEVERITIES = ("BLOCKING", "ERROR", "CRITICAL")`

## Frozen IR Dataclasses (`@dataclass(frozen=True)`)
Define all 46 records verbatim with the exact field names and types from `structure_map.md`:
1. `UncheckedItem(item: str, reason: str)`
2. `Finding(code: str, severity: str, unit_id: str, pointer: str, message: str, suggestion: str)`
3. `FactEnvelope(source: str, trust_tier: str, checked_scope: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...], findings: tuple[Finding, ...], fingerprint: str)`
4. `DecisionRecord(decision_id: str, target_unit: str, verdict: str, why_text: str)`
5. `HumanCard(card_id: str, pointer: str, options: tuple[str, str], blast_radius: str, stop_reason: str)`
6. `TargetPolicy(lang: str, stdlib_only: bool, forbid_inline_branch: bool, default_max_cc: int, default_max_nesting: int, default_max_lines: int, allowed_third_party: tuple[str, ...], require_load_purity: bool)`
7. `TierPolicy(tiers: tuple[str, ...], allowed_deps: tuple[tuple[str, tuple[str, ...]], ...], unit_exceptions: tuple[tuple[str, tuple[str, ...]], ...])`
8. `RepoCutEntry(path: str, cut_scope: str, subsystem: str, compat_verdict: str, rationale: str)`
9. `RepoCutPlan(entries: tuple[RepoCutEntry, ...], preserve_hashes: tuple[tuple[str, str], ...])`
10. `SurfaceEntry(surface_id: str, kind: str, entrypoint: str, description: str, keep_verdict: str)`
11. `PublicSurfaceInventory(exports: tuple[str, ...], signatures: tuple[tuple[str, str], ...], cli_scripts: tuple[tuple[str, str], ...], env_keys: tuple[str, ...])`
12. `PublicSurfaceDiff(removed_exports: tuple[str, ...], changed_signatures: tuple[tuple[str, str, str], ...], removed_cli_scripts: tuple[str, ...], removed_env_keys: tuple[str, ...])`
13. `SurfaceBaseline(legacy_fp: str, surfaces: tuple[SurfaceEntry, ...], surface_tests_fp: str, public_inventory: PublicSurfaceInventory, live_files: tuple[str, ...], baseline_fp: str, unchecked_scope: tuple[UncheckedItem, ...] = ())`
    - `unchecked_scope` defaults to `()` for backward compatibility with 6-argument callers and stores immutable `UncheckedItem` entries (repo-relative path in `item`, reason in `reason`).
14. `UnitContract(unit_id: str, order: int, file: str, zone: str, cut_scope: str, depends_on: tuple[str, ...], allowed_env: tuple[str, ...], allowed_meta_imports: tuple[str, ...], responsibility: str, invariants: tuple[str, ...], max_cc: int, max_nesting: int, max_lines: int, public_signatures: tuple[str, ...])`
15. `SignatureIR(unit_id: str, symbol: str, param_types: tuple[str, ...], return_type: str)`
16. `UnitSlice(unit_contract: UnitContract, upstream_signatures: tuple[str, ...], ir_definitions: tuple[str, ...], target_surfaces: tuple[SurfaceEntry, ...], slice_fp: str)`
17. `DesignSpec(unit_id: str, slice_fp: str, unit_preamble: str, symbols: tuple[tuple[str, str, str, str], ...])`
18. `BlindTestSuite(unit_id: str, slice_fp: str, test_file: str, test_source: str, test_fp: str)`
19. `SpotTable(spots: tuple[tuple[str, str, int, str], ...])`
20. `ComplexityMetric(file: str, symbol: str, cc: int, nesting: int, lines: int)`
21. `LoadEvent(file: str, line: int, kind: str)`
22. `LinkGraph(files: tuple[str, ...], import_edges: tuple[tuple[str, str], ...], call_edges: tuple[tuple[str, str], ...], signatures: tuple[tuple[str, str], ...])`
23. `EnvSignal(file: str, key: str, has_default: bool, is_dynamic: bool)`
24. `ExecutionChain(chain_id: str, entrypoint: str, ordered_spots: tuple[str, ...])`
25. `ProbeTrace(nonce: str, exit_code: int, cases_passed: int, cases_failed: int, failure_categories: tuple[str, ...], fault_origin: str, chains: tuple[ExecutionChain, ...], hit_spots: tuple[str, ...], internal_mock: bool)`
26. `ChainLock(chains: tuple[ExecutionChain, ...], dark_spots: tuple[str, ...], mock_cut: bool, lock_fp: str)`
27. `DataGraph(nodes: tuple[tuple[str, tuple[str, ...]], ...])`
28. `RawSystemScan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inventory: PublicSurfaceInventory, chain_lock: ChainLock, unchecked_scope: tuple[UncheckedItem, ...], raw_scan_fp: str)`
29. `UnitDiagnosisPackage(unit_id: str, roundtrip: int, fault_origin: str, map_to_env_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str)`
30. `ModelEndpoint(role: str, family: str, endpoint: str, model: str, api_key_env: str)`
31. `HarnessConfig(max_audit_attempts: int, max_unit_roundtrips: int, max_seam_roundtrips: int, wheelhouse_dir: str | None, endpoints: tuple[ModelEndpoint, ...], network_mode: str, network_allowlist: tuple[str, ...], room_driver: str, target_venv: str | None, max_room_steps: int, max_repo_read_bytes: int, http_timeout_sec: int)`
32. `SupplyMount(kind: str, source_path: str, target_path: str, read_only: bool)`
33. `RoomManifest(stage: str, role: str, unit_id: str | None, work_dir: str, network_mode: str, network_allowlist: tuple[str, ...], driver_name: str, allowed_env: tuple[str, ...], mounts: tuple[SupplyMount, ...], allowed_system_fns: tuple[str, ...], max_steps: int, max_read_bytes: int, child_trace_fd: int | None)`
34. `SystemFnSpec(fn_name: str, kind: str, description: str, artifact_keys: tuple[str, ...], params_schema_json: str)`
35. `RoleSpec(role: str, stage: str, unit_scoped: bool, unit_id: str | None, system_prompt: str, allowed_read_artifacts: tuple[str, ...], denied_artifacts: tuple[str, ...], allowed_fns: tuple[str, ...])`
36. `SystemFnCall(call_id: str, fn_name: str, stage: str, role: str, unit_id: str | None, args_json: str)`
37. `RoomEffect(call_id: str, fn_name: str, effect_kind: str, args_json: str)`
38. `SystemFnResult(call_id: str, fn_name: str, ok: bool, payload_json: str, findings: tuple[Finding, ...])`
39. `DispatchContext(unit_contract: UnitContract | None, target_policy: TargetPolicy | None, candidate_source: str, probe_passed: bool, bytes_read_so_far: int)`
40. `ProbeContext(unit_id: str, unit_file: str, unit_module: str, overlay_root: str, blind_suite: BlindTestSuite, ro_mounts: tuple[SupplyMount, ...], allowed_env: tuple[str, ...], target_venv: str | None, timeout_sec: int)`
41. `BuilderProjection(unit_id: str, unit_preamble: str, design_md: str, upstream_signatures: tuple[str, ...])`
42. `AuditReport(scope: str, verdict: str, auditor_family: str, target_fingerprints: tuple[tuple[str, str], ...], findings: tuple[Finding, ...], citations: tuple[tuple[str, str], ...])`
43. `RepoSnapshot(repo_root: str, map_fp: str, files: tuple[tuple[str, str], ...], file_hashes: tuple[tuple[str, str], ...])`
44. `PatchApplyResult(target_root: str, applied_files: tuple[str, ...], preserve_verified: bool, diff_text: str)`
45. `PublishResult(passed: bool, steps_run: int, exit_code: int, summary: str)`
46. `PipelineState(repo_id: str, legacy_root: str, target_root: str | None, baseline_fp: str | None, active_map_fp: str | None, kp1c_receipt_fp: str | None, kp2b_receipts: tuple[tuple[str, str], ...], sealed_units: tuple[tuple[str, str], ...], unit_roundtrips: tuple[tuple[str, int], ...], seam_roundtrip_count: int, kp4_receipt_fp: str | None, pending_cards: tuple[HumanCard, ...], reviewed_decisions: tuple[tuple[str, bool], ...])`

Register all 46 classes in `IR_RECORD_TYPES: tuple[type, ...]`.

## Function Specifications

### 1. `compute_fingerprint(payload: bytes) -> str`
- Compute SHA-256 hex digest of `payload` using `hashlib.sha256(payload).hexdigest()`.
- Raise `TypeError` if `not isinstance(payload, bytes)`.
- Always returns a 64-character lowercase hexadecimal string.

### 2. `seal_envelope(source: str, trust_tier: str, checked_scope: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...], findings: tuple[Finding, ...]) -> FactEnvelope`
- Canonicalize `{source, trust_tier, checked_scope, unchecked_scope, findings}` with `json.dumps(..., sort_keys=True, separators=(",", ":"))` UTF-8 encoded.
- Compute `fingerprint = compute_fingerprint(canonical_bytes)`.
- Return `FactEnvelope(source=source, trust_tier=trust_tier, checked_scope=checked_scope, unchecked_scope=unchecked_scope, findings=findings, fingerprint=fingerprint)`.
- Note: use helper `_serialize_ir_value(value: object) -> object` to avoid nesting > 3.

### 3. `resolve_exit_code(envelopes: tuple[FactEnvelope, ...]) -> int`
- Fail-closed rule:
  - If `not envelopes`: return `1` (empty envelope tuple cannot prove pass).
  - For each `env` in `envelopes`:
    - If `env.unchecked_scope` is non-empty: return `1`.
    - If any `finding` in `env.findings` has `finding.severity.upper() in BLOCKING_SEVERITIES`: return `1`.
    - If `env.fingerprint` is empty: return `1`.
  - Otherwise return `0`.
- Helper `_envelope_has_blocking(env: FactEnvelope) -> bool` keeps `max_cc <= 6`, `max_nesting <= 3`.

### 4. `validate_ir_record(record: object) -> tuple[str, ...]`
- Returns a tuple of error messages (`()` means valid).
- Checks:
  - `type(record) in IR_RECORD_TYPES`; if not, return `("unregistered_ir_type:" + type(record).__name__,)`.
  - Recursively inspect every field value via `_check_immutable_value(path: str, value: object) -> tuple[str, ...]`.
  - Reject `list`, `dict`, `set`, `bytearray` with `"mutable_container:<path>:<type>"`.
  - Reject `callable(value)` with `"callable_value:<path>"`.
  - For `tuple`, recurse into each element via `_check_tuple_items(path, value)` with `<path>[<i>]`.
  - For nested dataclass instances, verify `dataclasses.is_dataclass(value)`, `not isinstance(value, type)`, and `_is_frozen_dataclass(value)` (emitting `"unfrozen_dataclass:<path>:<type>"` if unfrozen), then recurse into fields.
  - Also verify top-level dataclass params have `frozen=True` via `_is_frozen_dataclass(record)`.
  - When `isinstance(record, SurfaceBaseline)`, also call `_check_surface_baseline_unchecked(record)`:
    - Verify `isinstance(record.unchecked_scope, tuple)`; if not, emit `"invalid_field_type:SurfaceBaseline.unchecked_scope:expected_tuple"`.
    - For each element at index `i`, verify `isinstance(item, UncheckedItem)`; if not, emit `"invalid_item_type:SurfaceBaseline.unchecked_scope[<i>]:expected_UncheckedItem"`.
    - Each `UncheckedItem` element's fields (`item`, `reason`) are deeply validated for immutability and non-callability by `_check_dataclass_fields` -> `_check_immutable_value`.
- Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Helper Decomposition
- `_is_frozen_dataclass(obj: object) -> bool`
- `_check_immutable_value(path: str, value: object) -> tuple[str, ...]`
- `_check_tuple_items(path: str, items: tuple[object, ...]) -> tuple[str, ...]`
- `_check_dataclass_fields(path: str, obj: object) -> tuple[str, ...]`
- `_check_surface_baseline_unchecked(record: SurfaceBaseline) -> tuple[str, ...]`
- `_serialize_ir_value(value: object) -> object`
- `_envelope_has_blocking(env: FactEnvelope) -> bool`
- `_has_blocking_finding(findings: tuple[Finding, ...]) -> bool`
