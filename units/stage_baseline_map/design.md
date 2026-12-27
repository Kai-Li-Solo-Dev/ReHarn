# Design: `stage_baseline_map` (`reharn/units/stage_baseline_map.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- `allowed_meta_imports = []` (zero direct `os`, `subprocess`, `open`, etc.—delegate all I/O to `repo_io`, `trust_store_io`, `adapter_registry`, and `room_runner`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `zone_chain_core`, `verify_core`, `room_core`, `pipeline_core`, `adapter_registry`, `repo_io`, `trust_store_io`, `room_runner`.

## Internal Helpers

1. `_extract_submitted_payload(results: tuple[SystemFnResult, ...], fn_name: str) -> str | None`:
   - Scan `results` in reverse order for the latest entry with `res.fn_name == fn_name` and `res.ok is True`.
   - Return `res.payload_json` if found; otherwise return `None`.
   - NEVER fall back to raw `last_text`.
2. `_find_endpoint(config: HarnessConfig, role: str) -> ModelEndpoint | None`:
   - Return the first `ModelEndpoint` whose `ep.role == role`, else `None`.
3. `_fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope`:
   - Construct a blocking `Finding` and return `seal_envelope(source, "system", (source,), (), (finding,))`.
4. `_build_surface_baseline(legacy_fp: str, inv: PublicSurfaceInventory, test_paths: tuple[str, ...], live_files: tuple[str, ...]) -> tuple[SurfaceBaseline, str]`:
   - Compute deterministic `surface_tests_fp` and `baseline_fp` via `compute_fingerprint`.
   - Return `(SurfaceBaseline(...), json_string)`.
5. `_run_kp0_zone(legacy_root: str, adapter: LanguageAdapter, config: HarnessConfig, snapshot: RepoSnapshot) -> tuple[FactEnvelope, str | None]`:
   - Call `adapter.observe_legacy(snapshot.files)` and `adapter.extract_public_surface(snapshot.files, pyproject_text)`.
   - Discover legacy tests via `adapter.discover_legacy_tests(paths)`. If empty, return fail-closed envelope.
   - Build Zone invocation (`adapter.build_zone_pytest_invocation`) with CSPRNG nonce (`secrets.token_hex(16)`), run via `run_room_probe`, and parse FD-3 via `adapter.parse_fd_trace`.
   - Fail closed if `trace.exit_code != 0` or `trace.cases_failed > 0` or `trace.fault_origin != "none"`.
   - Seal and return `SurfaceBaseline` JSON.
6. `_promote_map(trust_root: str, repo_id: str, map_text: str) -> str`:
   - Compute `map_fp = compute_fingerprint(map_text.encode("utf-8"))`.
   - Write `structure_map.md` into the trust-store staging area via `write_atomic_text` (never inside `legacy_root`).
   - Record approval via `write_approved_map_root(trust_root, repo_id, map_fp, "APPROVED")`.
   - Return `map_fp`.

## Function Specifications

### `run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id) = resolve_trust_root(legacy_root)`.
- Load and parse `reharn.toml` via `repo_io.load_config_text(legacy_root)` + `parse_harness_config`. Fail closed on findings.
- Resolve `adapter = get_language_adapter(lang)` and snapshot `legacy_root` via `read_repo_snapshot(legacy_root, None)`.
- Execute KP0 (`_run_kp0_zone`). If KP0 fails, return `(kp0_env, "KP0 failed")`.
- Persist baseline via `write_surface_baseline(trust_root, repo_id, baseline_json)`.
- Build KP1a `RoomManifest` for `role="restructure_agent"`, `stage="KP1a"`, passing `public_inventory.json` and `surface_baseline.json` in `room_artifacts`.
- Run `run_clean_room_session(...)`.
- Extract `submitted = _extract_submitted_payload(results, "submit_reconstruction_map")`.
- If `submitted is None`, return fail-closed envelope (never use `last_text`).
- Parse `reconstruction_map.md` markdown from `submitted`, write to staging area via `write_atomic_text` (outside `legacy_root`), update `PipelineState.baseline_fp`, and return `(kp1a_env, "KP0+KP1a complete")`.

### `run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]`
- Resolve `(trust_root, repo_id) = resolve_trust_root(legacy_root)` and read `PipelineState`.
- Load `reconstruction_map.md` from staging area. Fail closed if missing.
- **KP1b**: Call `approved, reason = verify_human_attestation(trust_root)`. If not `approved`, return fail-closed envelope with `reason`.
- On approval, promote `reconstruction_map.md` -> `structure_map.md` via `_promote_map(...)` and update `state.active_map_fp = map_fp`.
- **KP1c**: Build `RoomManifest` for `role="overall_auditor"`, `stage="KP1c"` (blind to `decisions.json`).
- Run `run_clean_room_session(...)` with `overall_auditor` endpoint and `peer_family` set to `restructure_agent`'s family.
- Extract `audit_json = _extract_submitted_payload(results, "submit_audit_report")`.
- If `audit_json is None`, return fail-closed envelope (never use `last_text`).
- Parse `report = parse_audit_report(audit_json)` and verify via `verify_auditor_report(...)`.
- Persist receipt via `write_audit_receipt(...)`, update `state.kp1c_receipt_fp`, write `PipelineState`, and return `(env, summary)`.
