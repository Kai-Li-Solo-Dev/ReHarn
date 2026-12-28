# Unit Design: `ir_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import dataclasses
import hashlib
import json
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`. Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, and `max_lines <= 25`.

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

## Frozen IR Dataclasses (`@dataclasses.dataclass(frozen=True)`)
Define all 47 records verbatim with the exact field names, defaults, and types from `reharn_self_050_structure_map.md`:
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
13. `SurfaceBaseline(legacy_fp: str, surfaces: tuple[SurfaceEntry, ...], surface_tests_fp: str, public_inventory: PublicSurfaceInventory, live_files: tuple[str, ...], baseline_fp: str, unchecked_scope: tuple[UncheckedItem, ...] = (), baseline_test_count: int = 0)`
    - `unchecked_scope` defaults to `()` for backward compatibility with 6-argument callers and stores immutable `UncheckedItem` entries.
    - `baseline_test_count` defaults to `0` for backward compatibility with 6- and 7-argument callers and records the non-negative KP0 baseline passed test count.
14. `TestDiscoveryPlan(test_paths: tuple[str, ...], doctest_paths: tuple[str, ...], runner_hint: str, config_files: tuple[str, ...], extra_args: tuple[str, ...] = ())`
    - Frozen language-neutral test discovery plan produced by `TestSupply.discover_test_plan` and consumed by `TestSupply.build_zone_probe_invocation`.
    - `extra_args` defaults to `()`.
15. `UnitContract(unit_id: str, order: int, file: str, zone: str, cut_scope: str, depends_on: tuple[str, ...], allowed_env: tuple[str, ...], allowed_meta_imports: tuple[str, ...], responsibility: str, invariants: tuple[str, ...], max_cc: int, max_nesting: int, max_lines: int, public_signatures: tuple[str, ...])`
16. `SignatureIR(unit_id: str, symbol: str, param_types: tuple[str, ...], return_type: str)`
17. `UnitSlice(unit_contract: UnitContract, upstream_signatures: tuple[str, ...], ir_definitions: tuple[str, ...], target_surfaces: tuple[SurfaceEntry, ...], slice_fp: str)`
18. `DesignSpec(unit_id: str, slice_fp: str, unit_preamble: str, symbols: tuple[tuple[str, str, str, str], ...])`
19. `BlindTestSuite(unit_id: str, slice_fp: str, test_file: str, test_source: str, test_fp: str)`
20. `SpotTable(spots: tuple[tuple[str, str, int, str], ...])`
21. `ComplexityMetric(file: str, symbol: str, cc: int, nesting: int, lines: int)`
22. `LoadEvent(file: str, line: int, kind: str)`
23. `LinkGraph(files: tuple[str, ...], import_edges: tuple[tuple[str, str], ...], call_edges: tuple[tuple[str, str], ...], signatures: tuple[tuple[str, str], ...])`
24. `EnvSignal(file: str, key: str, has_default: bool, is_dynamic: bool)`
25. `ExecutionChain(chain_id: str, entrypoint: str, ordered_spots: tuple[str, ...])`
26. `ProbeTrace(nonce: str, exit_code: int, cases_passed: int, cases_failed: int, failure_categories: tuple[str, ...], fault_origin: str, chains: tuple[ExecutionChain, ...], hit_spots: tuple[str, ...], internal_mock: bool)`
27. `ChainLock(chains: tuple[ExecutionChain, ...], dark_spots: tuple[str, ...], mock_cut: bool, lock_fp: str)`
28. `DataGraph(nodes: tuple[tuple[str, tuple[str, ...]], ...])`
29. `RawSystemScan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inventory: PublicSurfaceInventory, chain_lock: ChainLock, unchecked_scope: tuple[UncheckedItem, ...], raw_scan_fp: str)`
30. `UnitDiagnosisPackage(unit_id: str, roundtrip: int, fault_origin: str, map_to_env_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str)`
31. `ModelEndpoint(role: str, family: str, endpoint: str, model: str, api_key_env: str)`
32. `HarnessConfig(max_audit_attempts: int, max_unit_roundtrips: int, max_seam_roundtrips: int, wheelhouse_dir: str | None, endpoints: tuple[ModelEndpoint, ...], network_mode: str, network_allowlist: tuple[str, ...], room_driver: str, target_venv: str | None, max_room_steps: int, max_repo_read_bytes: int, http_timeout_sec: int)`
33. `SupplyMount(kind: str, source_path: str, target_path: str, read_only: bool)`
34. `RoomManifest(stage: str, role: str, unit_id: str | None, work_dir: str, network_mode: str, network_allowlist: tuple[str, ...], driver_name: str, allowed_env: tuple[str, ...], mounts: tuple[SupplyMount, ...], allowed_system_fns: tuple[str, ...], max_steps: int, max_read_bytes: int, child_trace_fd: int | None)`
35. `SystemFnSpec(fn_name: str, kind: str, description: str, artifact_keys: tuple[str, ...], params_schema_json: str)`
36. `RoleSpec(role: str, stage: str, unit_scoped: bool, unit_id: str | None, system_prompt: str, allowed_read_artifacts: tuple[str, ...], denied_artifacts: tuple[str, ...], allowed_fns: tuple[str, ...])`
37. `SystemFnCall(call_id: str, fn_name: str, stage: str, role: str, unit_id: str | None, args_json: str)`
38. `RoomEffect(call_id: str, fn_name: str, effect_kind: str, args_json: str)`
39. `SystemFnResult(call_id: str, fn_name: str, ok: bool, payload_json: str, findings: tuple[Finding, ...])`
40. `DispatchContext(unit_contract: UnitContract | None, target_policy: TargetPolicy | None, candidate_source: str, probe_passed: bool, bytes_read_so_far: int)`
41. `ProbeContext(unit_id: str, unit_file: str, unit_module: str, overlay_root: str, blind_suite: BlindTestSuite, ro_mounts: tuple[SupplyMount, ...], allowed_env: tuple[str, ...], target_venv: str | None, timeout_sec: int)`
42. `BuilderProjection(unit_id: str, unit_preamble: str, design_md: str, upstream_signatures: tuple[str, ...])`
43. `AuditReport(scope: str, verdict: str, auditor_family: str, target_fingerprints: tuple[tuple[str, str], ...], findings: tuple[Finding, ...], citations: tuple[tuple[str, str], ...])`
44. `RepoSnapshot(repo_root: str, map_fp: str, files: tuple[tuple[str, str], ...], file_hashes: tuple[tuple[str, str], ...])`
45. `PatchApplyResult(target_root: str, applied_files: tuple[str, ...], preserve_verified: bool, diff_text: str)`
46. `PublishResult(passed: bool, steps_run: int, exit_code: int, summary: str)`
47. `PipelineState(repo_id: str, legacy_root: str, target_root: str | None, baseline_fp: str | None, active_map_fp: str | None, kp1c_receipt_fp: str | None, kp2b_receipts: tuple[tuple[str, str], ...], sealed_units: tuple[tuple[str, str], ...], unit_roundtrips: tuple[tuple[str, int], ...], seam_roundtrip_count: int, kp4_receipt_fp: str | None, pending_cards: tuple[HumanCard, ...], reviewed_decisions: tuple[tuple[str, bool], ...])`

Register all 47 unique frozen dataclasses in `IR_RECORD_TYPES: tuple[type, ...]`.

## Function Specifications

### 1. `compute_fingerprint`
```python
def compute_fingerprint(payload: bytes) -> str:
```
- Compute SHA-256 hex digest of `payload` using `hashlib.sha256(payload).hexdigest()`.
- Raise `TypeError` if `not isinstance(payload, bytes)`.
- Always returns a 64-character lowercase hexadecimal string.

### 2. `seal_envelope`
```python
def seal_envelope(source: str, trust_tier: str, checked_scope: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...], findings: tuple[Finding, ...]) -> FactEnvelope:
```
- Canonicalize `{source, trust_tier, checked_scope, unchecked_scope, findings}` with `json.dumps(..., sort_keys=True, separators=(",", ":"))` UTF-8 encoded.
- Compute `fingerprint = compute_fingerprint(canonical_bytes)`.
- Return `FactEnvelope(source=source, trust_tier=trust_tier, checked_scope=checked_scope, unchecked_scope=unchecked_scope, findings=findings, fingerprint=fingerprint)`.
- Use helper `_serialize_ir_value(value: object) -> object` to keep nesting `<= 3`.

### 3. `resolve_exit_code`
```python
def resolve_exit_code(envelopes: tuple[FactEnvelope, ...]) -> int:
```
- Fail-closed rule:
  - If `not envelopes`: return `1` (empty envelope tuple cannot prove pass).
  - For each `env` in `envelopes`:
    - If `env.unchecked_scope` is non-empty: return `1`.
    - If any `finding` in `env.findings` has `finding.severity.upper() in BLOCKING_SEVERITIES`: return `1`.
    - If `env.fingerprint` is empty: return `1`.
  - Otherwise return `0`.
- Helper `_envelope_has_blocking(env: FactEnvelope) -> bool` keeps `max_cc <= 6`, `max_nesting <= 3`.

### 4. `validate_ir_record`
```python
def validate_ir_record(record: object) -> tuple[str, ...]:
```
- Returns a tuple of error messages (`()` means valid).
- Checks:
  - `type(record) in IR_RECORD_TYPES`; if not, return `("unregistered_ir_type:" + type(record).__name__,)`.
  - Recursively inspect every field value via `_check_dataclass_fields` -> `_check_immutable_value(path: str, value: object) -> tuple[str, ...]`.
  - Reject `list`, `dict`, `set`, `bytearray` with `"mutable_container:<path>:<type>"`.
  - Reject `callable(value)` with `"callable_value:<path>"`.
  - For `tuple`, recurse into each element via `_check_tuple_items(path, value)` with `<path>[<i>]`.
  - For nested dataclass instances, verify `dataclasses.is_dataclass(value)`, `not isinstance(value, type)`, and `_is_frozen_dataclass(value)` (emitting `"unfrozen_dataclass:<path>:<type>"` if unfrozen), then recurse into fields.
  - Also verify top-level dataclass params have `frozen=True` via `_is_frozen_dataclass(record)`.
  - When `isinstance(record, SurfaceBaseline)`, also call `_check_surface_baseline(record)`:
    - `_check_surface_baseline_unchecked(record)`:
      - Verify `isinstance(record.unchecked_scope, tuple)`; if not, emit `"invalid_field_type:SurfaceBaseline.unchecked_scope:expected_tuple"`.
      - For each element at index `i`, verify `isinstance(item, UncheckedItem)`; if not, emit `"invalid_item_type:SurfaceBaseline.unchecked_scope[<i>]:expected_UncheckedItem"`.
    - `_check_surface_baseline_test_count(record)`:
      - Reject `bool` or non-`int` (`isinstance(record.baseline_test_count, bool) or not isinstance(record.baseline_test_count, int)`) with `"invalid_field_type:SurfaceBaseline.baseline_test_count:expected_int"`.
      - Reject negative integer (`record.baseline_test_count < 0`) with `"invalid_field_value:SurfaceBaseline.baseline_test_count:expected_non_negative"`.
  - When `isinstance(record, TestDiscoveryPlan)`, also call `_check_test_discovery_plan(record)`:
    - Verify `isinstance(record.runner_hint, str)`; if not, emit `"invalid_field_type:TestDiscoveryPlan.runner_hint:expected_str"`.
    - Verify each of `test_paths`, `doctest_paths`, `config_files`, and `extra_args` is a `tuple` of `str` via `_check_str_tuple_field(field_path, value)`.
- Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, 0 `ast.IfExp`.

## Helper Decomposition
- `_is_frozen_dataclass(obj: object) -> bool`
- `_check_immutable_value(path: str, value: object) -> tuple[str, ...]`
- `_check_tuple_items(path: str, items: tuple[object, ...]) -> tuple[str, ...]`
- `_check_dataclass_fields(path: str, obj: object) -> tuple[str, ...]`
- `_check_surface_baseline_unchecked(record: SurfaceBaseline) -> tuple[str, ...]`
- `_check_surface_baseline_test_count(record: SurfaceBaseline) -> tuple[str, ...]`
- `_check_surface_baseline(record: SurfaceBaseline) -> tuple[str, ...]`
- `_check_str_tuple_field(field_path: str, value: object) -> tuple[str, ...]`
- `_check_test_discovery_plan(record: TestDiscoveryPlan) -> tuple[str, ...]`
- `_serialize_ir_value(value: object) -> object`
- `_envelope_has_blocking(env: FactEnvelope) -> bool`
- `_has_blocking_finding(findings: tuple[Finding, ...]) -> bool`
