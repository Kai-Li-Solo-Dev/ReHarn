# Design: `stage_baseline_map` (`reharn/units/stage_baseline_map.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only (`dataclasses`, `json`, `secrets`). Zero third-party imports.
- Zero `ast.IfExp` (no inline `x if cond else y`).
- Every function and helper MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25` (all functions below target `CC <= 5`, `nesting <= 2`, `lines <= 22`).
- `allowed_meta_imports = []` — ZERO `os`, `sys`, `subprocess`, `shutil`, `pathlib`, `tempfile`, `open`, etc. Delegate all file/directory/trust-store/sandbox/room I/O to `repo_io`, `trust_store_io`, `adapter_registry`, and `room_runner`.
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports (use module-qualified calls so seams stay clean and testable):
  `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `verify_core`, `room_core`, `pipeline_core`, `adapter_registry` (`from reharn.adapters import registry as adapter_registry`), `repo_io`, `trust_store_io`, `room_runner`.
- All stage/scratch/map paths MUST come exclusively from `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))` (`kp0_scratch`, `reconstruction_map`, `structure_map`, `repo_dir`, `events_log`). Never mutate `legacy_root`.

## Internal Helpers

1. `_fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope` (`<= 10` lines, `CC = 1`, `nesting = 0`):
   - Build a single blocking `Finding(code=code, severity="blocking", unit_id="", pointer=pointer, message=msg, suggestion="Resolve blocking condition and retry.")`.
   - Return `ir_core.seal_envelope(source, "system", (source,), (), (finding,))`.

1b. `_seal_manifest_error(stage: str, source: str, code: str, findings: tuple[Finding, ...]) -> FactEnvelope` (`<= 7` lines, `CC = 2`, `nesting = 1`):
   - If `findings`: `raw = ir_core.seal_envelope(source, "system", (source,), (), findings)`; else: `raw = _fail_envelope(source, code, "reharn.toml", "Failed to build RoomManifest")`.
   - Return `pipeline_core.evaluate_kp_transition(stage, (raw,))`.

2. `_extract_submitted_payload(results: tuple[SystemFnResult, ...], fn_name: str) -> str | None` (`<= 8` lines, `CC = 4`, `nesting = 2`):
   - Scan `reversed(results)` for the latest entry with `res.fn_name == fn_name and res.ok is True`.
   - Return `res.payload_json` if found; otherwise `None`. NEVER fall back to raw `last_text`.

3. `_find_endpoint(config: HarnessConfig, role: str) -> ModelEndpoint | None` (`<= 7` lines, `CC = 3`, `nesting = 2`):
   - Return the first `ep` in `config.endpoints` with `ep.role == role`, else `None`.

4. `_find_file_text(files: tuple[tuple[str, str], ...], rel_path: str) -> str` (`<= 7` lines, `CC = 3`, `nesting = 2`):
   - Return the text for `rel_path` in `files`, else `""`.

5. `_parse_json_dict(raw_text: str | None) -> dict[str, object] | None` (`<= 11` lines, `CC = 4`, `nesting = 1`):
   - If `raw_text is None`: return `None`.
   - Parse `json.loads(raw_text)` inside `try/except ValueError`; if not `isinstance(data, dict)`: return `None`.
   - Return `data`.

6. `_extract_live_files(spot_table: SpotTable, hit_spots: tuple[str, ...]) -> tuple[str, ...]` (`<= 10` lines, `CC = 3`, `nesting = 2`):
   - Collect unique file paths from `spot_table.spots` (`(spot_id, file_path, line, symbol)`) where `spot_id` is in `set(hit_spots)`.
   - Return `tuple(sorted(live))`.

7. `_compute_surface_tests_fp(snapshot: RepoSnapshot, test_paths: tuple[str, ...]) -> str` (`<= 8` lines, `CC = 2`, `nesting = 1`):
   - Collect sorted `(path, _find_file_text(snapshot.files, path))` pairs for `test_paths` and return `ir_core.compute_fingerprint(json.dumps(pairs, sort_keys=True).encode("utf-8"))`.

8. `_build_surface_baseline(snapshot: RepoSnapshot, inv: PublicSurfaceInventory, test_paths: tuple[str, ...], live_files: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...]) -> tuple[SurfaceBaseline, str, str]` (`<= 22` lines, `CC = 2`, `nesting = 1`):
   - Compute `legacy_fp` from `snapshot.file_hashes` and `surface_tests_fp` via `_compute_surface_tests_fp`.
   - Serialize `inv_dict` (`exports`, `signatures`, `cli_scripts`, `env_keys`) to `inv_json`.
   - Serialize `unchecked_list = [{"item": u.item, "reason": u.reason} for u in unchecked_scope]`.
   - Build canonical `base_dict` containing `legacy_fp`, `surfaces` (`[]`), `surface_tests_fp`, `public_inventory`, `live_files`, and `unchecked_scope`.
   - Compute `baseline_fp = ir_core.compute_fingerprint(json.dumps(base_dict, sort_keys=True).encode("utf-8"))` so `unchecked_scope` is deterministically hashed into `baseline_fp`.
   - Attach `"baseline_fp": baseline_fp`, serialize `baseline_json`, construct `SurfaceBaseline(..., baseline_fp=baseline_fp, unchecked_scope=unchecked_scope)`, and return `(baseline, baseline_json, inv_json)`.

9. `_build_kp0_manifest(kp0_scratch: str, config: HarnessConfig, mounts: tuple[SupplyMount, ...]) -> RoomManifest` (`<= 16` lines, `CC = 1`, `nesting = 0`):
   - Construct `RoomManifest(stage="KP0", role="system", unit_id=None, work_dir=kp0_scratch, network_mode=config.network_mode, network_allowlist=config.network_allowlist, driver_name=config.room_driver, allowed_env=(), mounts=mounts, allowed_system_fns=(), max_steps=1, max_read_bytes=config.max_repo_read_bytes, child_trace_fd=3)`.

10. `_execute_kp0_probe(legacy_root: str, kp0_scratch: str, adapter: LanguageAdapter, config: HarnessConfig, spot_table: SpotTable, test_paths: tuple[str, ...]) -> ProbeTrace` (`<= 16` lines, `CC = 1`, `nesting = 0`):
    - Ensure `kp0_scratch` exists BEFORE probing via `repo_io.write_atomic_text(f"{kp0_scratch}/.keep", "")` (no `os` import).
    - Resolve runtime mounts via `adapter_registry.get_sandbox_driver(config.room_driver).resolve_runtime_mounts(legacy_root, config.target_venv, config.wheelhouse_dir)`.
    - Generate CSPRNG nonce via `secrets.token_hex(16)` and build invocation via `adapter.build_zone_pytest_invocation(legacy_root, test_paths, spot_table, (), nonce, config.target_venv)`.
    - Build KP0 `RoomManifest` via `_build_kp0_manifest(kp0_scratch, config, mounts)` and execute `room_runner.run_room_probe(kp0_manifest, argv, stdin_bytes, config.http_timeout_sec)`.
    - Return `adapter.parse_fd_trace(fd_bytes, nonce, exit_code)`.

11. `_evaluate_kp0_trace(trace: ProbeTrace, test_paths: tuple[str, ...]) -> FactEnvelope` (`<= 16` lines, `CC = 4`, `nesting = 1`):
    - Fail closed if `trace.exit_code != 0 or trace.cases_failed > 0 or trace.fault_origin != "none"` with blocking `Finding(code="KP0_SURFACE_TEST_FAILED", ...)`.
    - Seal `zone_env = ir_core.seal_envelope("zone_legacy", "system", test_paths, (), findings)` — `zone_legacy` MUST keep `unchecked_scope=()` (legacy `observe_legacy` unchecked items go into `SurfaceBaseline.unchecked_scope`, NEVER into `zone_legacy` `FactEnvelope.unchecked_scope`).
    - Return `pipeline_core.evaluate_kp_transition("KP0", (zone_env,))`.

12. `_run_kp0_zone(legacy_root: str, kp0_scratch: str, adapter: LanguageAdapter, config: HarnessConfig, snapshot: RepoSnapshot) -> tuple[FactEnvelope, tuple[str, str, str] | None]` (`<= 22` lines, `CC = 4`, `nesting = 1`):
    - Call `spot_table, _metrics, _loads, unchecked_items = adapter.observe_legacy(snapshot.files)`.
    - Call `inv = adapter.extract_public_surface(snapshot.files, _find_file_text(snapshot.files, "pyproject.toml"))`.
    - Call `test_paths = adapter.discover_legacy_tests(tuple(p for p, _ in snapshot.files))`. If empty: return `(pipeline_core.evaluate_kp_transition("KP0", (_fail_envelope("zone_legacy", "KP0_NO_TESTS", legacy_root, "No legacy tests discovered"),)), None)`.
    - Execute `trace = _execute_kp0_probe(legacy_root, kp0_scratch, adapter, config, spot_table, test_paths)` and evaluate `kp0_env = _evaluate_kp0_trace(trace, test_paths)`.
    - If `ir_core.resolve_exit_code((kp0_env,)) != 0`: return `(kp0_env, None)`.
    - Build `baseline, baseline_json, inv_json = _build_surface_baseline(snapshot, inv, test_paths, _extract_live_files(spot_table, trace.hit_spots), unchecked_items)`.
    - Return `(kp0_env, (baseline_json, inv_json, baseline.baseline_fp))`.

13. `_load_config_safe(legacy_root: str, source: str) -> tuple[HarnessConfig | None, FactEnvelope | None]` (`<= 14` lines, `CC = 3`, `nesting = 1`):
    - Call `repo_io.load_config_text(legacy_root)` inside `try/except (FileNotFoundError, OSError, ValueError)`; on exception return `(None, _fail_envelope(source, "CONFIG_LOAD_ERROR", legacy_root, str(exc)))`.
    - Call `room_core.parse_harness_config(raw_text)`; if findings exist return `(None, ir_core.seal_envelope(source, "system", ("reharn.toml",), (), findings))`.
    - Return `(config, None)`.

14. `_resolve_adapter(lang: str) -> tuple[LanguageAdapter | None, FactEnvelope | None]` (`<= 10` lines, `CC = 2`, `nesting = 1`):
    - Call `adapter_registry.get_language_adapter(lang)` inside `try/except (KeyError, ValueError)`.
    - On exception return `(None, pipeline_core.evaluate_kp_transition("KP0", (_fail_envelope("zone_legacy", "KP0_UNKNOWN_LANG", lang, str(exc)),)))`.
    - Otherwise return `(adapter, None)`.

15. `_prepare_kp0_inputs(legacy_root: str, lang: str) -> tuple[tuple[HarnessConfig, LanguageAdapter] | None, FactEnvelope | None, str]` (`<= 14` lines, `CC = 3`, `nesting = 1`):
    - Call `config, cfg_err = _load_config_safe(legacy_root, "zone_legacy")`. If `config is None`: return `(None, pipeline_core.evaluate_kp_transition("KP0", (cfg_err,)), "KP0 config error")`.
    - Call `adapter, ad_err = _resolve_adapter(lang)`. If `adapter is None`: return `(None, ad_err, "KP0 unknown language")`.
    - Return `((config, adapter), None, "")`.

16. `_extract_map_markdown(payload_json: str | None) -> str | None` (`<= 11` lines, `CC = 5`, `nesting = 2`):
    - Call `data = _parse_json_dict(payload_json)`. If `data is None`: return `None`.
    - For `key` in `("markdown", "reconstruction_map_md", "map_markdown")`: `val = data.get(key)`; if `isinstance(val, str) and val.strip()`: return `val`.
    - Return `None`.

17. `_finalize_kp1a(results: tuple[SystemFnResult, ...], room_env: FactEnvelope, recon_map_path: str) -> tuple[FactEnvelope, str | None]` (`<= 18` lines, `CC = 3`, `nesting = 1`):
    - Extract `submitted = _extract_submitted_payload(results, "submit_reconstruction_map")` and `map_md = _extract_map_markdown(submitted)`.
    - If `map_md is None`: seal failing `"kp1a_map"` envelope (`KP1A_MISSING_MAP_SUBMISSION`) and return `(pipeline_core.evaluate_kp_transition("KP1a", (gate_env,)), None)`.
    - If `room_env.findings`: seal failing `"kp1a_map"` envelope carrying `room_env.findings` and return `(pipeline_core.evaluate_kp_transition("KP1a", (gate_env,)), None)`.
    - Write `repo_io.write_atomic_text(recon_map_path, map_md)`.
    - Seal `raw = ir_core.seal_envelope("kp1a_map", "system", (recon_map_path,), room_env.unchecked_scope, ())` and return `(pipeline_core.evaluate_kp_transition("KP1a", (raw,)), map_md)`.

18. `_run_kp1a_session(legacy_root: str, layout: dict[str, str], config: HarnessConfig, adapter: LanguageAdapter, baseline_json: str, inv_json: str) -> tuple[FactEnvelope, str | None]` (`<= 20` lines, `CC = 4`, `nesting = 1`):
    - Resolve `ep = _find_endpoint(config, "restructure_agent")`; if `ep is None`: return `(pipeline_core.evaluate_kp_transition("KP1a", (_fail_envelope("kp1a_map", "KP1A_NO_ENDPOINT", "reharn.toml", "Missing restructure_agent endpoint"),)), None)`.
    - Build `manifest, m_findings = room_core.build_room_manifest("KP1a", "restructure_agent", None, layout["repo_dir"], config, (), (), False)`; if `manifest is None or m_findings`: return `(_seal_manifest_error("KP1a", "kp1a_map", "KP1A_MANIFEST_ERROR", m_findings), None)`.
    - Run `room_env, results, _trace, _text = room_runner.run_clean_room_session(manifest, ep, None, (("public_inventory.json", inv_json), ("surface_baseline.json", baseline_json)), legacy_root, adapter, None, None, None, config.http_timeout_sec)`.
    - Return `_finalize_kp1a(results, room_env, layout["reconstruction_map"])`.

19. `_load_kp1a_map_gate(layout: dict[str, str], max_bytes: int) -> tuple[FactEnvelope, str | None]` (`<= 14` lines, `CC = 3`, `nesting = 1`):
    - Read `reconstruction_map.md` via `repo_io.read_repo_file_bounded(layout["repo_dir"], "reconstruction_map.md", max_bytes)` inside `try/except (FileNotFoundError, OSError, ValueError)`.
    - If exception or `not map_text.strip()`: return `(pipeline_core.evaluate_kp_transition("KP1a", (_fail_envelope("kp1a_map", "KP1A_MAP_MISSING", layout["reconstruction_map"], "Missing KP1a reconstruction_map.md"),)), None)`.
    - Return `(pipeline_core.evaluate_kp_transition("KP1a", (ir_core.seal_envelope("kp1a_map", "system", (layout["reconstruction_map"],), (), ()),)), map_text)`.

20. `_render_unchecked_items(items: object) -> str` (`<= 12` lines, `CC = 5`, `nesting = 2`):
    - If `not isinstance(items, list)`: return `""`.
    - Collect `parts`: for each `entry` in `items`, if `isinstance(entry, dict)`, append `f"{entry.get('item', '')} ({entry.get('reason', '')})"`.
    - If `parts`: return `"unchecked_scope: " + "; ".join(parts)`.
    - Return `""`.

21. `_format_unchecked_disclosure(baseline_json: str | None) -> tuple[str, tuple[Finding, ...]]` (`<= 14` lines, `CC = 3`, `nesting = 1`):
    - If `baseline_json is None`: return `("", (Finding(code="KP1B_MISSING_BASELINE", severity="blocking", unit_id="", pointer="surface_baseline.json", message="Missing KP0 surface_baseline.json", suggestion="Run scan-reconstruct first"),))`.
    - Call `data = _parse_json_dict(baseline_json)`. If `data is None`: return `("", (Finding(code="KP1B_INVALID_BASELINE", severity="blocking", unit_id="", pointer="surface_baseline.json", message="Malformed KP0 surface_baseline.json", suggestion="Re-run scan-reconstruct"),))`.
    - Return `(_render_unchecked_items(data.get("unchecked_scope", [])), ())`.

22. `_prepare_kp1b_context(trust_root: str, repo_id: str, layout: dict[str, str], legacy_root: str) -> tuple[tuple[HarnessConfig, str, str, str] | None, FactEnvelope | None, str]` (`<= 20` lines, `CC = 4`, `nesting = 1`):
    - Call `config, cfg_err = _load_config_safe(legacy_root, "kp1a_map")`. If `config is None`: return `(None, pipeline_core.evaluate_kp_transition("KP1a", (cfg_err,)), "KP1b config error")`.
    - Validate KP1a prerequisite via `kp1a_env, map_text = _load_kp1a_map_gate(layout, config.max_repo_read_bytes)`. If `map_text is None`: return `(None, kp1a_env, "KP1a map missing")`.
    - BEFORE calling `verify_human_attestation`: read `baseline_json = trust_store_io.read_surface_baseline(trust_root, repo_id)` and call `disclosure, base_findings = _format_unchecked_disclosure(baseline_json)`.
    - If `base_findings`: return `(None, pipeline_core.evaluate_kp_transition("KP1b", (ir_core.seal_envelope("human_attestation", "system", ("surface_baseline.json",), (), base_findings),)), "KP1b baseline missing")`.
    - Return `((config, map_text, baseline_json, disclosure), None, "")`. (When `base_findings` is empty, `baseline_json` is guaranteed non-None.)

23. `_append_disclosure(summary: str, disclosure: str) -> str` (`<= 5` lines, `CC = 2`, `nesting = 1`):
    - If `disclosure`: return `f"{summary} | {disclosure}"`.
    - Return `summary`.

24. `_promote_map(trust_root: str, repo_id: str, structure_map_path: str, map_text: str) -> str` (`<= 7` lines, `CC = 1`, `nesting = 0`):
    - Compute `map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))`.
    - Write `structure_map.md` atomically to `structure_map_path` (`layout["structure_map"]`, never inside `legacy_root`) via `repo_io.write_atomic_text`.
    - Record approval via `trust_store_io.write_approved_map_root(trust_root, repo_id, map_fp, "APPROVED")`.
    - Return `map_fp`.

25. `_run_kp1b_attestation(trust_root: str, layout: dict[str, str], map_text: str, disclosure: str) -> tuple[FactEnvelope, str]` (`<= 18` lines, `CC = 2`, `nesting = 1`):
    - Compute `map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))`.
    - Record pre-attestation context (including `unchecked_disclosure`) via `trust_store_io.append_audit_event(layout["events_log"], json.dumps({"event": "kp1b_attestation_context", "map_fp": map_fp, "unchecked_disclosure": disclosure}, sort_keys=True))`.
    - Call `approved, reason = trust_store_io.verify_human_attestation(trust_root)`.
    - If `approved`: `raw_env = ir_core.seal_envelope("human_attestation", "human", (layout["structure_map"],), (), ())`; else: `raw_env = _fail_envelope("human_attestation", "KP1B_ATTESTATION_DENIED", layout["reconstruction_map"], reason)`.
    - Return `(pipeline_core.evaluate_kp_transition("KP1b", (raw_env,)), reason)`.

26. `_verify_kp1c_report(audit_json: str, map_text: str, map_fp: str, baseline_json: str, builder_family: str, auditor_family: str) -> FactEnvelope` (`<= 22` lines, `CC = 4`, `nesting = 1`):
    - Parse `report = verify_core.parse_audit_report(audit_json)` inside `try/except ValueError` (on error return failing `"cold_map_audit"` via `pipeline_core.evaluate_kp_transition("KP1c", ...)`).
    - Compute `baseline_fp = ir_core.compute_fingerprint(baseline_json.encode("utf-8"))`.
    - Call `v_env, _decided = verify_core.verify_auditor_report(report, (("structure_map.md", map_text), ("surface_baseline.json", baseline_json)), (("structure_map.md", map_fp), ("surface_baseline.json", baseline_fp)), builder_family, auditor_family, ())`.
    - Collect `findings = list(v_env.findings)`; if `report.verdict != "PASS" and not findings`: append blocking `Finding(code="KP1C_AUDIT_REJECTED", ...)`.
    - Seal `raw = ir_core.seal_envelope("cold_map_audit", v_env.trust_tier, v_env.checked_scope, v_env.unchecked_scope, tuple(findings))` and return `pipeline_core.evaluate_kp_transition("KP1c", (raw,))`.

27. `_prepare_kp1c_manifest(layout: dict[str, str], config: HarnessConfig) -> tuple[tuple[RoomManifest, ModelEndpoint, str] | None, FactEnvelope | None]` (`<= 16` lines, `CC = 5`, `nesting = 1`):
    - Resolve `auditor_ep = _find_endpoint(config, "overall_auditor")` and `builder_ep = _find_endpoint(config, "restructure_agent")`.
    - If `auditor_ep is None or builder_ep is None`: return `(None, pipeline_core.evaluate_kp_transition("KP1c", (_fail_envelope("cold_map_audit", "KP1C_NO_ENDPOINT", "reharn.toml", "Missing auditor/builder endpoint"),)))`.
    - Call `manifest, m_findings = room_core.build_room_manifest("KP1c", "overall_auditor", None, layout["repo_dir"], config, (), (), False)`.
    - If `manifest is None or m_findings`: return `(None, _seal_manifest_error("KP1c", "cold_map_audit", "KP1C_MANIFEST_ERROR", m_findings))`.
    - Return `((manifest, auditor_ep, builder_ep.family), None)`.

28. `_finalize_kp1c(results: tuple[SystemFnResult, ...], room_env: FactEnvelope, map_text: str, map_fp: str, baseline_json: str, builder_family: str, auditor_family: str) -> tuple[FactEnvelope, str | None]` (`<= 16` lines, `CC = 3`, `nesting = 1`):
    - Extract `audit_json = _extract_submitted_payload(results, "submit_audit_report")`.
    - If `audit_json is None`: return `(pipeline_core.evaluate_kp_transition("KP1c", (_fail_envelope("cold_map_audit", "KP1C_MISSING_AUDIT", "structure_map.md", "Missing submit_audit_report payload"),)), None)` (never use `last_text`).
    - If `room_env.findings`: return `(pipeline_core.evaluate_kp_transition("KP1c", (ir_core.seal_envelope("cold_map_audit", "system", ("structure_map.md",), room_env.unchecked_scope, room_env.findings),)), None)`.
    - Return `(_verify_kp1c_report(audit_json, map_text, map_fp, baseline_json, builder_family, auditor_family), audit_json)`.

29. `_run_kp1c_audit(legacy_root: str, layout: dict[str, str], config: HarnessConfig, map_text: str, map_fp: str, baseline_json: str) -> tuple[FactEnvelope, str | None]` (`<= 16` lines, `CC = 2`, `nesting = 1`):
    - Call `prepared, err_env = _prepare_kp1c_manifest(layout, config)`.
    - If `prepared is None`: return `(err_env, None)`.
    - Unpack `manifest, auditor_ep, builder_family = prepared`.
    - Run `room_env, results, _trace, _text = room_runner.run_clean_room_session(manifest, auditor_ep, builder_family, (("structure_map.md", map_text), ("surface_baseline.json", baseline_json)), legacy_root, None, None, None, None, config.http_timeout_sec)`.
    - Return `_finalize_kp1c(results, room_env, map_text, map_fp, baseline_json, builder_family, auditor_ep.family)`.

30. `_persist_kp1c_state(trust_root: str, repo_id: str, map_fp: str, audit_json: str | None, kp1c_env: FactEnvelope) -> None` (`<= 12` lines, `CC = 3`, `nesting = 1`):
    - Read `state = trust_store_io.read_pipeline_state(trust_root, repo_id)`.
    - If `ir_core.resolve_exit_code((kp1c_env,)) == 0 and audit_json is not None`:
      write `receipt_fp = trust_store_io.write_audit_receipt(trust_root, repo_id, "KP1c", "map", audit_json)` and persist `dataclasses.replace(state, active_map_fp=map_fp, kp1c_receipt_fp=receipt_fp)`.
    - Else: persist `dataclasses.replace(state, active_map_fp=map_fp)`.

## Public Function Specifications

### `run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]` (`<= 18` lines, `CC = 4`, `nesting = 1`)
- Resolve `(trust_root, repo_id) = trust_store_io.resolve_trust_root(legacy_root)` and `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))`.
- Call `kp0_inputs, prep_err, prep_msg = _prepare_kp0_inputs(legacy_root, lang)`. If `kp0_inputs is None`: return `(prep_err, prep_msg)`.
- Unpack `config, adapter = kp0_inputs` and read `snapshot = repo_io.read_repo_snapshot(legacy_root, None)`.
- Run `kp0_env, kp0_out = _run_kp0_zone(legacy_root, layout["kp0_scratch"], adapter, config, snapshot)`. If `kp0_out is None`: return `(kp0_env, "KP0 failed")`.
- Unpack `baseline_json, inv_json, baseline_fp = kp0_out` and persist `trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)`.
- Run `kp1a_env, _map_md = _run_kp1a_session(legacy_root, layout, config, adapter, baseline_json, inv_json)`. If `ir_core.resolve_exit_code((kp1a_env,)) != 0`: return `(kp1a_env, "KP1a failed")`.
- Persist `PipelineState` with `baseline_fp=baseline_fp` via `dataclasses.replace` + `trust_store_io.write_pipeline_state` and return `(kp1a_env, "KP0+KP1a complete")`.

### `run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]` (`<= 19` lines, `CC = 4`, `nesting = 1`)
- Resolve `(trust_root, repo_id) = trust_store_io.resolve_trust_root(legacy_root)` and `layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))`.
- Call `ctx, prep_err, prep_msg = _prepare_kp1b_context(trust_root, repo_id, layout, legacy_root)`. If `ctx is None`: return `(prep_err, prep_msg)`.
- Unpack `config, map_text, baseline_json, disclosure = ctx`.
- Run KP1b via `kp1b_env, reason = _run_kp1b_attestation(trust_root, layout, map_text, disclosure)`. If `ir_core.resolve_exit_code((kp1b_env,)) != 0`: return `(kp1b_env, _append_disclosure(f"KP1b rejected: {reason}", disclosure))` (without promoting `structure_map.md`).
- Promote `map_fp = _promote_map(trust_root, repo_id, layout["structure_map"], map_text)`.
- Run KP1c via `kp1c_env, audit_json = _run_kp1c_audit(legacy_root, layout, config, map_text, map_fp, baseline_json)` and persist state via `_persist_kp1c_state(trust_root, repo_id, map_fp, audit_json, kp1c_env)`.
- If `ir_core.resolve_exit_code((kp1c_env,)) != 0`: return `(kp1c_env, _append_disclosure("KP1c audit failed", disclosure))`.
- Return `(kp1c_env, _append_disclosure("KP1b+KP1c complete", disclosure))`.
