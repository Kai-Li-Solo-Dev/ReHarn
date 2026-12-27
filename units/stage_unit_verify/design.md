# Design: `stage_unit_verify` (`reharn/units/stage_unit_verify.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only (`dataclasses`, `json`, `secrets`). Zero third-party imports.
- Zero `ast.IfExp` anywhere in the module.
- Every function and helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- `allowed_meta_imports = []` (zero direct `os`, `sys`, `pathlib`, `shutil`, `subprocess`, `tempfile`, or `open` calls—delegate all file/dir/sandbox/trust I/O strictly to `repo_io`, `trust_store_io`, `adapter_registry`, and `room_runner`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports (prefer module-level imports so seams stay explicit and clean):
  - `reharn.core`: `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `verify_core`, `room_core`, `pipeline_core`
  - `reharn.adapters`: `registry as adapter_registry`
  - `reharn.units`: `repo_io`, `trust_store_io`, `room_runner`

## Workspace Layout Contract (Mandatory Everywhere)

Every stage (`run_prepare_and_audit_unit`, `run_build_unit`, `run_verify_system`, `run_status`) MUST compute all workspace paths exclusively via:
```python
layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id))
```
- Repo-level paths (`unit_id=None` or set):
  - `layout["repo_dir"]`: `<trust_root>/<repo_id>`
  - `layout["structure_map"]`: `<trust_root>/<repo_id>/structure_map.md`
  - `layout["overlay_dir"]`: `<trust_root>/<repo_id>/overlay`
  - `layout["build_manifest"]`: `<trust_root>/<repo_id>/metadata/.build_manifest.json` (STRICTLY outside `layout["overlay_dir"]`)
  - `layout["events_log"]`: `<trust_root>/<repo_id>/events.jsonl`
- Unit-level paths (when `unit_id` is set):
  - `layout["unit_dir"]`: `<trust_root>/<repo_id>/units/<unit_id>`
  - `layout["design_md"]`: `<trust_root>/<repo_id>/units/<unit_id>/design.md`
  - `layout["test_blind_py"]`: `<trust_root>/<repo_id>/units/<unit_id>/test_blind.py`
  - `layout["probe_scratch"]`: `<trust_root>/<repo_id>/units/<unit_id>/probe_scratch`
- Creating `probe_scratch` without `os`/`pathlib`: call `repo_io.write_atomic_text(layout["probe_scratch"] + "/.ready", "")` before passing `work_dir=layout["probe_scratch"]`.
- Reading unit artifacts without `open` or hitting `read_repo_file_bounded`'s `**/test_blind.py` AI denylist: read via `repo_io.read_repo_snapshot(layout["unit_dir"], None)` and extract `"design.md"` and `"test_blind.py"` from `dict(snap.files)`.

## Internal Helpers (All `CC <= 6`, `nesting <= 3`, `<= 25` lines, zero `ast.IfExp`)

1. `_extract_submitted(results: tuple[SystemFnResult, ...], fn_name: str) -> str | None`:
   - Scan `reversed(results)` for latest `res.fn_name == fn_name` with `res.ok is True`.
   - Return `res.payload_json` or `None` (NEVER fall back to raw `last_text`).
2. `_fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope`:
   - Return `ir_core.seal_envelope(source, "system", (source,), (), (ir_core.Finding(code, "blocking", "system", pointer, msg, ""),))`.
3. `_find_endpoint(endpoints: tuple[ModelEndpoint, ...], role: str) -> ModelEndpoint | None`:
   - Return the first `ModelEndpoint` with `ep.role == role`, else `None`.
4. `_find_unit(units: tuple[UnitContract, ...], unit_id: str) -> UnitContract | None`:
   - Return the `UnitContract` matching `unit_id`, else `None`.
5. `_module_from_file(rel_path: str) -> str`:
   - Convert repo-relative `.py` path (e.g., `"pkg/mod.py"` or `"src/pkg/mod.py"`) into dotted module name by stripping `".py"` and replacing `"/"` with `"."`.
6. `_check_upstream_sealed(contract: UnitContract, state: PipelineState) -> tuple[str, ...]`:
   - Return tuple of any `dep` in `contract.depends_on` missing from `dict(state.sealed_units)`.
7. `_slice_to_json(unit_slice: UnitSlice) -> str`:
   - Serialize full `UnitSlice` (`unit_contract`, `upstream_signatures`, `ir_definitions`, `target_surfaces`, `slice_fp`) using `dataclasses.asdict` + `json.dumps(..., sort_keys=True)`.
8. `_projection_to_json(proj: BuilderProjection) -> str`:
   - Serialize `BuilderProjection` (`unit_id`, `unit_preamble`, `design_md`, `upstream_signatures`) using `dataclasses.asdict` + `json.dumps(..., sort_keys=True)`.
9. `_diagnosis_to_json(pkg: UnitDiagnosisPackage) -> str`:
   - Serialize `UnitDiagnosisPackage` (`unit_id`, `roundtrip`, `fault_origin`, `map_to_env_findings`, `chain_lock`, `raw_test_summary`) using `dataclasses.asdict` + `json.dumps(..., sort_keys=True)`.
10. `_parse_design_payload(payload_json: str) -> tuple[str, str]`:
    - Parse JSON dict from `submit_unit_design` `payload_json`.
    - Extract `design_md = str(data.get("design_md", ""))`.
    - Extract `test_source` from `"test_blind_py"` if non-empty, else `"test_source"` if non-empty, else `""`.
    - Return `(design_md, test_source)`.
11. `_parse_source_payload(payload_json: str) -> str`:
    - Parse JSON dict from `submit_unit_source` `payload_json`.
    - Extract `"source"` if present and non-empty, else `"unit_source"`, else `""`.
12. `_parse_manifest_entries(raw_json: str) -> tuple[tuple[str, str], ...] | None`:
    - Parse `.build_manifest.json` JSON; read `"file_hashes"` (or fallback `"files"`).
    - Accept either `dict[str, str]` or list of 2-item `[path, sha]` pairs, returning sorted `tuple[tuple[str, str], ...]`, or `None` on malformed input.
13. `_parse_baseline_inventory(baseline_json: str | None) -> PublicSurfaceInventory | None`:
    - Parse `public_inventory` from KP0 `surface_baseline.json` into `PublicSurfaceInventory(exports, signatures, cli_scripts, env_keys)`, accepting dict or list-of-pairs for `signatures`/`cli_scripts`. Return `None` on missing/malformed JSON.
14. `_load_stage_context(legacy_root: str, unit_id: str | None) -> tuple[str, str, dict[str, str], HarnessConfig | None, PipelineState | None, str, tuple[Finding, ...]]`:
    - Resolve `(trust_root, repo_id) = trust_store_io.resolve_trust_root(legacy_root)` and `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id))`.
    - Load `reharn.toml` via `repo_io.load_config_text(legacy_root)` and parse via `room_core.parse_harness_config`.
    - Read `PipelineState` via `trust_store_io.read_pipeline_state(trust_root, repo_id)`.
    - Read `structure_map.md` from `layout["repo_dir"]` via `repo_io.read_repo_file_bounded(layout["repo_dir"], "structure_map.md", config.max_repo_read_bytes)` (catching `FileNotFoundError`/`OSError`/`ValueError` into a blocking `Finding`).
15. `_run_kp2a_step(legacy_root: str, layout: dict[str, str], config: HarnessConfig, contract: UnitContract, target_policy: TargetPolicy, unit_slice: UnitSlice, map_text: str, adapter: LanguageAdapter, arch_ep: ModelEndpoint, extra_artifacts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str, str]`:
    - Ensure `layout["unit_dir"]` exists via `repo_io.write_atomic_text(layout["unit_dir"] + "/.ready", "")`.
    - Pass `("unit_slice.json", _slice_to_json(unit_slice))`, `("structure_map.md", map_text)`, plus `extra_artifacts` (e.g., `diagnosis.json` on KP3 bounce-back or `audit_feedback.json` on KP2b retry) into `room_runner.run_clean_room_session` with manifest `(stage="KP2a", role="architect", unit_id=contract.unit_id, work_dir=layout["unit_dir"], enable_trace_fd=False)`.
    - Extract `payload_json = _extract_submitted(results, "submit_unit_design")` (never `last_text`).
    - Parse `(design_md, test_source) = _parse_design_payload(payload_json)`.
    - Fail closed if `design_md.strip() == ""` or `test_source.strip() == ""` (`KP2A_EMPTY_DESIGN` / `KP2A_EMPTY_TEST_BLIND`).
    - Run `map_core.parse_design_and_blind_suite(contract.unit_id, unit_slice.slice_fp, design_md, test_source)`, `map_core.validate_unit_design_spec(contract, design_spec, blind_suite)`, and `adapter.validate_blind_test_ast(test_source, (contract.file, _module_from_file(contract.file)), contract.allowed_env)`.
    - Seal `kp2a_gate = ir_core.seal_envelope("unit_design", "system", (contract.unit_id, layout["design_md"], layout["test_blind_py"]), (), findings)` and evaluate `kp2a_trans = pipeline_core.evaluate_kp_transition("KP2a", (kp2a_gate,))`.
    - Only when `ir_core.resolve_exit_code((kp2a_trans,)) == 0`, persist `design_md` to `layout["design_md"]` and `test_source` to `layout["test_blind_py"]` via `repo_io.write_atomic_text`.
    - Return `(kp2a_trans, design_md, test_source)`.
16. `_run_kp2b_step(legacy_root: str, layout: dict[str, str], config: HarnessConfig, contract: UnitContract, target_policy: TargetPolicy, unit_slice: UnitSlice, design_md: str, test_source: str, adapter: LanguageAdapter, arch_ep: ModelEndpoint, aud_ep: ModelEndpoint) -> tuple[FactEnvelope, AuditReport | None, str | None]`:
    - Build blind `audit_artifacts` (`("unit_slice.json", slice_json)`, `("design.md", design_md)`, `("test_blind.py", test_source)` — strictly NO `decisions.json`).
    - Run `cold_auditor` via `room_runner.run_clean_room_session` with `peer_family=arch_ep.family` and manifest `(stage="KP2b", role="cold_auditor", unit_id=contract.unit_id, work_dir=layout["unit_dir"], enable_trace_fd=False)`.
    - Extract `audit_json = _extract_submitted(results, "submit_audit_report")` (never `last_text`).
    - Parse `report = verify_core.parse_audit_report(audit_json)` and compute `expected_fps = (("slice_fp", unit_slice.slice_fp), ("design_fp", design_fp), ("test_fp", test_fp))`.
    - Verify via `verify_core.verify_auditor_report(report, source_texts, expected_fps, arch_ep.family, aud_ep.family, ())`.
    - If `report.verdict != "PASS"`, append a blocking `KP2B_AUDIT_REJECTED` finding.
    - Seal `kp2b_gate = ir_core.seal_envelope("cold_unit_audit", "system", (contract.unit_id, "KP2b"), audit_env.unchecked_scope, findings)` and evaluate `kp2b_trans = pipeline_core.evaluate_kp_transition("KP2b", (kp2b_gate,))`.
    - Return `(kp2b_trans, report, audit_json)`.
17. `_run_kp2_cycle(legacy_root: str, trust_root: str, repo_id: str, layout: dict[str, str], config: HarnessConfig, state: PipelineState, contract: UnitContract, target_policy: TargetPolicy, unit_slice: UnitSlice, map_text: str, adapter: LanguageAdapter, diagnosis_json: str | None) -> tuple[FactEnvelope, PipelineState, str]`:
    - Resolve `architect` and `cold_auditor` endpoints and verify `role_contract_core.verify_cross_model_diversity(arch_ep.family, aud_ep.family)`.
    - Loop `attempt` from `1` to `config.max_audit_attempts`:
      - Run `_run_kp2a_step(...)` (including `("diagnosis.json", diagnosis_json)` when provided and `("audit_feedback.json", feedback)` on retry).
      - If KP2a fails (`resolve_exit_code != 0`), return failure immediately.
      - Run `_run_kp2b_step(...)`.
      - If `report is None`, return failure immediately.
      - Call `action, reason = pipeline_core.route_cold_audit_outcome(report, attempt, config.max_audit_attempts)`.
      - If `ir_core.resolve_exit_code((kp2b_trans,)) == 0` and `action in ("accept", "pass", "proceed")`:
        - Write receipt `receipt_fp = trust_store_io.write_audit_receipt(trust_root, repo_id, "KP2b", contract.unit_id, audit_json)`.
        - Update `state.kp2b_receipts`, persist `PipelineState`, append event to `layout["events_log"]`, and return `(kp2b_trans, new_state, ...)`.
      - If `action == "retry"`: set `feedback = audit_json` and continue loop.
      - Otherwise: append `HumanCard` via `verify_core.build_human_cards(...)`, persist `PipelineState`, and return `(kp2b_trans, new_state, ...)`.
18. `_seal_unit_overlay(trust_root: str, repo_id: str, layout: dict[str, str], contract: UnitContract, source: str, state: PipelineState) -> PipelineState`:
    - Compute `unit_fp = ir_core.compute_fingerprint(source.encode("utf-8"))`.
    - Write sealed unit file atomically to `layout["overlay_dir"] + "/" + contract.file.lstrip("/")` via `repo_io.write_atomic_text`.
    - Snapshot `layout["overlay_dir"]` via `repo_io.read_repo_snapshot(layout["overlay_dir"], None)` to collect all sealed overlay file hashes.
    - Write `layout["build_manifest"]` (OUTSIDE `layout["overlay_dir"]`) via `repo_io.write_build_manifest(layout["build_manifest"], overlay_snap.file_hashes, baseline_fp)`.
    - Update `state.sealed_units` with `(contract.unit_id, unit_fp)`, persist via `trust_store_io.write_pipeline_state`, append event to `layout["events_log"]`, and return updated `PipelineState`.
19. `_evaluate_kp3_submission(unit_source: str, contract: UnitContract, target_policy: TargetPolicy, adapter: LanguageAdapter, trace: ProbeTrace | None, test_file: str) -> tuple[bool, str, ChainLock, tuple[Finding, ...]]`:
    - If `unit_source.strip() == ""`: return `(False, "unit_under_test", zone_chain_core.seal_chain_lock(SpotTable(()), ()), (Finding("KP3_NO_SOURCE", ...),))`.
    - Compute real `SpotTable`, complexity metrics, load events, and AST findings via `adapter.parse_and_map(((contract.file, unit_source),), ((contract.file, contract.allowed_meta_imports),), target_policy)`.
    - Run `map_to_env_core.check_complexity_and_purity(metrics, load_events, contract, target_policy)` and `map_to_env_core.verify_static_env((contract,), adapter.extract_static_env(((contract.file, unit_source),), env_decls))`.
    - Compute `chain_lock = zone_chain_core.seal_chain_lock(spot_table, traces)` and `dark_mock_findings = zone_chain_core.verify_zero_dark_and_mocks(chain_lock, spot_table)`.
    - Compute `origin`: if `trace is not None`, call `zone_chain_core.classify_probe_fault(trace, contract.file, test_file)`, else `"environment_error"`.
    - `probe_passed` is `True` ONLY when `trace is not None`, `trace.exit_code == 0`, `trace.cases_failed == 0`, `trace.fault_origin == "none"`, `len(map_findings) == 0`, and `len(dark_mock_findings) == 0`.
    - Return `(probe_passed, origin, chain_lock, all_findings)`.
20. `_run_kp3_builder_turn(legacy_root: str, layout: dict[str, str], config: HarnessConfig, contract: UnitContract, target_policy: TargetPolicy, unit_slice: UnitSlice, design_md: str, test_source: str, adapter: LanguageAdapter, driver: SandboxDriver, builder_ep: ModelEndpoint) -> tuple[bool, str, ChainLock, tuple[Finding, ...], str, str]`:
    - Parse `(design_spec, blind_suite) = map_core.parse_design_and_blind_suite(contract.unit_id, unit_slice.slice_fp, design_md, test_source)`.
    - Build blind `projection = map_core.project_builder_orders(design_spec, design_md, unit_slice.upstream_signatures)` (`test_blind.py` NEVER included in `room_artifacts`).
    - Ensure `layout["probe_scratch"]` exists via `repo_io.write_atomic_text(layout["probe_scratch"] + "/.ready", "")`.
    - Resolve `ro_mounts = driver.resolve_runtime_mounts(legacy_root, config.target_venv, config.wheelhouse_dir)`.
    - Construct `ProbeContext(unit_id, contract.file, _module_from_file(contract.file), layout["overlay_dir"], blind_suite, ro_mounts, contract.allowed_env, config.target_venv, config.http_timeout_sec)`.
    - Build `RoomManifest` with `stage="KP3"`, `role="code_builder"`, `work_dir=layout["probe_scratch"]`, `allowed_env=contract.allowed_env`, `mounts=ro_mounts`, `enable_trace_fd=True`.
    - Run `room_runner.run_clean_room_session(...)`, extract `unit_source = _parse_source_payload(_extract_submitted(results, "submit_unit_source"))`, and delegate evaluation to `_evaluate_kp3_submission(...)`.
21. `_gate_preserve(patch_res: PatchApplyResult, cut_plan: RepoCutPlan, target_snap: RepoSnapshot) -> FactEnvelope`:
    - Check `patch_res.preserve_verified` (emit blocking `KP4_PRESERVE_MISMATCH` if False) AND `map_to_env_core.verify_preserve_hashes(cut_plan, target_snap.file_hashes)`.
    - Return `ir_core.seal_envelope("preserve", "system", ("preserve_hashes", patch_res.target_root), (), findings)`.
22. `_check_unchecked_cut_paths(unchecked: tuple[UncheckedItem, ...], cut_plan: RepoCutPlan, units: tuple[UnitContract, ...]) -> tuple[Finding, ...]`:
    - Collect `cut_paths` = `{e.path for e in cut_plan.entries if e.cut_scope in ("reconstruct", "adapt")} | {u.file for u in units}`.
    - For each `item` in `unchecked` whose `item.item` is in `cut_paths`, emit blocking `Finding(code="KP4_UNCHECKED_CUT_PATH", severity="blocking", unit_id="system", pointer=item.item, message=item.reason, suggestion="Fix syntax/unanalyzable cut file.")`.
23. `_gate_manifest_policy(layout: dict[str, str], units: tuple[UnitContract, ...], cut_plan: RepoCutPlan, target_policy: TargetPolicy, target_snap: RepoSnapshot, adapter: LanguageAdapter, max_bytes: int) -> tuple[FactEnvelope, SpotTable, LinkGraph]`:
    - Read `.build_manifest.json` from `layout["repo_dir"]` (`"metadata/.build_manifest.json"`), parse entries, verify via `map_to_env_core.verify_build_manifest(units, target_snap.file_hashes, manifest_entries)` (emit blocking `KP4_MANIFEST_INVALID` if missing/malformed).
    - Run `adapter.observe_legacy(target_py_files)` and check `_check_unchecked_cut_paths(unchecked, cut_plan, units)` (emits `KP4_UNCHECKED_CUT_PATH` on any unanalyzable `reconstruct`/`adapt` file).
    - Filter `cut_py_files` to unit files, run `adapter.parse_and_map`, `map_to_env_core.check_complexity_and_purity` per unit, `adapter.extract_links`, `map_to_env_core.verify_registered_files_and_signatures`, `adapter.extract_static_env`, and `map_to_env_core.verify_static_env`.
    - Return `(ir_core.seal_envelope("manifest_policy", "system", ("build_manifest", "static_env", "target_policy"), (), findings), spot_table, link_graph)`.
24. `_gate_zone(target_root: str, target_snap: RepoSnapshot, units: tuple[UnitContract, ...], spot_table: SpotTable, config: HarnessConfig, adapter: LanguageAdapter, driver: SandboxDriver) -> tuple[FactEnvelope, ChainLock, ProbeTrace | None]`:
    - Discover tests via `adapter.discover_legacy_tests(tuple(p for p, _ in target_snap.files))` (fail closed with `KP4_NO_TESTS` if empty).
    - Generate CSPRNG `probe_nonce = secrets.token_hex(16)` and build invocation via `adapter.build_zone_pytest_invocation(target_root, test_paths, spot_table, cut_modules, probe_nonce, config.target_venv)`.
    - Mount runtime + `target_venv` via `driver.resolve_runtime_mounts(target_root, config.target_venv, config.wheelhouse_dir)`.
    - Build `RoomManifest` (`stage="KP4"`, `role="overall_auditor"`, `work_dir=target_root`, `mounts=ro_mounts`, `enable_trace_fd=True`), execute `room_runner.run_room_probe`, parse `trace = adapter.parse_fd_trace(fd_bytes, probe_nonce, exit_code)`.
    - Seal `chain_lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))` and run `zone_chain_core.verify_zero_dark_and_mocks(chain_lock, spot_table)`.
    - Emit blocking `KP4_ZONE_TEST_FAILURE` if `trace.exit_code != 0`, `trace.cases_failed > 0`, or `trace.fault_origin != "none"`.
    - Return `(ir_core.seal_envelope("zone", "system", ("zone_tests", target_root), (), findings), chain_lock, trace)`.
25. `_gate_public_surface(baseline_json: str | None, target_snap: RepoSnapshot, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...], adapter: LanguageAdapter) -> tuple[FactEnvelope, PublicSurfaceDiff | None]`:
    - Parse KP0 `legacy_inv = _parse_baseline_inventory(baseline_json)` (emit blocking `KP4_MISSING_BASELINE` if `None`).
    - Extract `target_inv = adapter.extract_public_surface(target_py_files, pyproject_text)`.
    - Compute `diff = map_to_env_core.compute_public_surface_diff(legacy_inv, target_inv)` and verify via `map_to_env_core.verify_public_surface_diff(diff, cut_plan, surfaces)`.
    - Return `(ir_core.seal_envelope("public_surface", "system", ("public_surface_diff",), (), findings), diff)`.
26. `_gate_handoff(units: tuple[UnitContract, ...], link_graph: LinkGraph, adapter: LanguageAdapter) -> FactEnvelope`:
    - For each `unit` in `units`, gather signatures from `link_graph.signatures` for `unit.file` and call `adapter.extract_signature_ir(unit.unit_id, file_sigs)`.
    - Call `map_core.check_cross_unit_handoffs(units, all_sig_irs)`.
    - Return `ir_core.seal_envelope("handoff", "system", ("cross_unit_handoffs",), (), findings)`.
27. `_gate_publish(target_root: str, target_snap: RepoSnapshot, target_policy: TargetPolicy, config: HarnessConfig, adapter: LanguageAdapter, driver: SandboxDriver) -> tuple[FactEnvelope, PublishResult | None]`:
    - Determine `tests_dir` (`"surface_tests"` if any file starts with `"surface_tests/"`, else `"tests"`).
    - Build `steps = adapter.build_publish_steps(target_root, tests_dir, config.wheelhouse_dir, config.target_venv, target_policy)`.
    - Resolve mounts via `driver.resolve_runtime_mounts(target_root, config.target_venv, config.wheelhouse_dir)`, build `RoomManifest`, run `pub_res = room_runner.run_room_publish(manifest, steps, config.http_timeout_sec)`.
    - Emit blocking `KP4_PUBLISH_FAILED` if `not pub_res.passed` or `pub_res.exit_code != 0`.
    - Return `(ir_core.seal_envelope("publish", "system", ("publish_gate", target_root), (), findings), pub_res)`.
28. `_gate_cold_audit(legacy_root: str, patch_res: PatchApplyResult, summary_json: str, config: HarnessConfig, layout: dict[str, str], adapter: LanguageAdapter, driver: SandboxDriver) -> tuple[FactEnvelope, str | None]`:
    - Resolve `overall_auditor` endpoint and builder family (`code_builder` or `architect` endpoint family); fail closed if missing.
    - Build blind `room_artifacts = (("patch_diff.txt", patch_res.diff_text), ("system_gate_summary.json", summary_json))` (NO `decisions.json`).
    - Run `overall_auditor` via `room_runner.run_clean_room_session`, extract `audit_json = _extract_submitted(results, "submit_audit_report")` (never `last_text`).
    - Parse via `verify_core.parse_audit_report` and verify via `verify_core.verify_auditor_report` against `expected_fps = (("patch_diff", diff_fp), ("system_gate_summary", summary_fp))`.
    - Append blocking `KP4_COLD_AUDIT_REJECTED` if `report.verdict != "PASS"`.
    - Return `(ir_core.seal_envelope("cold_audit", "system", ("kp4_overall_auditor",), audit_env.unchecked_scope, findings), audit_json)`.
29. `_record_kp4_seam_plan(trust_root: str, repo_id: str, state: PipelineState, config: HarnessConfig, units: tuple[UnitContract, ...], link_graph: LinkGraph, gate_envelopes: tuple[FactEnvelope, ...]) -> str`:
    - Build `data_graph = map_to_env_core.build_data_graph(units, link_graph)`, collect broken unit files from findings, call `zone_chain_core.impacted_units_from_breaks` and `pipeline_core.plan_seam_roundtrip(impacted, state.seam_roundtrip_count, config.max_seam_roundtrips)`.
    - Update `state.seam_roundtrip_count` (+ `pending_cards` if needed), persist `PipelineState`, return formatted seam status summary.

## Public Function Specifications

### `run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]`
- Load context via `_load_stage_context(legacy_root, unit_id)`. Fail closed on missing/invalid config or `structure_map.md`.
- Parse `structure_map.md` (`parse_structure_map`, `parse_ir_definitions`), locate `contract`, resolve `adapter`, and build full `unit_slice = map_core.slice_unit_order(units, unit_id, ir_defs, surfaces)`.
- Run `_run_kp2_cycle(..., diagnosis_json=None)` which executes KP2a (`architect` -> validate -> persist `layout["design_md"]` and non-empty `layout["test_blind_py"]` -> `evaluate_kp_transition("KP2a", ...)`) and KP2b (`cold_auditor` -> verify -> `evaluate_kp_transition("KP2b", ...)` -> `route_cold_audit_outcome`), sealing KP2b receipt on PASS.

### `run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]`
- Load context via `_load_stage_context(legacy_root, unit_id)`. Fail closed on missing/invalid config, map, unit, unsealed upstream `contract.depends_on`, or missing/invalid KP2b receipt (`verify_kp3_audit_seal`).
- Read `design.md` and `test_blind.py` from `layout["unit_dir"]` via `repo_io.read_repo_snapshot(layout["unit_dir"], None)`.
- Loop `rt` in `range(config.max_unit_roundtrips + 1)`:
  - Run `_run_kp3_builder_turn(...)` using `work_dir=layout["probe_scratch"]` (created via `write_atomic_text`), computing real `SpotTable` + `ChainLock` (`zone_chain_core.seal_chain_lock`).
  - Route via `action, reason = pipeline_core.route_unit_loop_outcome(probe_passed, origin, rt, config.max_unit_roundtrips)`.
  - If `probe_passed` and `action in ("seal", "pass", "accept")`: evaluate `kp3_trans = pipeline_core.evaluate_kp_transition("KP3", (seal_envelope("unit_build", ...),))`, seal via `_seal_unit_overlay(...)` (writing `layout["overlay_dir"]/<file>` and `layout["build_manifest"]` outside `overlay/`), and return `(kp3_trans, ...)`.
  - If `action == "bounce_architect"`: build `pkg = zone_chain_core.build_unit_diagnosis(unit_id, rt, origin, findings, chain_lock, raw_test_summary)`, run `_run_kp2_cycle(..., diagnosis_json=_diagnosis_to_json(pkg))` (re-running `architect` with `diagnosis.json` -> `cold_auditor`), fail closed if KP2 cycle fails, reload refreshed `design.md`/`test_blind.py` + `state`, and continue loop to fresh blind `code_builder`.
  - If `action == "retry_builder"`: continue loop.
  - Otherwise (`"escalate"` / exhausted): record `HumanCard` in `state.pending_cards`, evaluate failing `evaluate_kp_transition("KP3", ...)`, and return fail-closed envelope.

### `run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]`
- Load context via `_load_stage_context(legacy_root, None)`. Fail closed on missing/invalid config, map, or baseline.
- Apply sealed overlay via `patch_res = repo_io.apply_overlay_as_patch(legacy_root, layout["overlay_dir"], target_root, cut_plan)` (rejecting `legacy_root == target_root`) and snapshot `target_root` via `repo_io.read_repo_snapshot(target_root, state.active_map_fp)`.
- Run ALL 7 required gates:
  1. `env_preserve = _gate_preserve(...)` (`source="preserve"`)
  2. `env_manifest, spot_table, link_graph = _gate_manifest_policy(...)` (`source="manifest_policy"`)
  3. `env_zone, chain_lock, trace = _gate_zone(...)` (`source="zone"`)
  4. `env_surface, diff = _gate_public_surface(...)` (`source="public_surface"`)
  5. `env_handoff = _gate_handoff(...)` (`source="handoff"`)
  6. `env_publish, pub_res = _gate_publish(...)` (`source="publish"`)
  7. `env_cold_audit, audit_json = _gate_cold_audit(...)` (`source="cold_audit"`)
- Evaluate `kp4_trans = pipeline_core.evaluate_kp_transition("KP4", (env_preserve, env_manifest, env_zone, env_surface, env_handoff, env_publish, env_cold_audit))`.
- On `resolve_exit_code((kp4_trans,)) == 0`: save KP4 receipt (`trust_store_io.write_audit_receipt`), update `state.target_root` and `state.kp4_receipt_fp`, persist `PipelineState`, append audit event to `layout["events_log"]`, return `(kp4_trans, ...)`.
- On failure: run `_record_kp4_seam_plan(...)` and return `(kp4_trans, ...)`.

### `run_status(legacy_root: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id)` and `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))`.
- Read `PipelineState` strictly read-only (never mutating `legacy_root` or trust store).
- Return `(ir_core.seal_envelope("status", "system", ("pipeline_state",), (), ()), summary_text)`.
