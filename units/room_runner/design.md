# Design: `room_runner` (`reharn/units/room_runner.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- `allowed_meta_imports = []` (no direct `os`, `subprocess`, `open`, etc.—use `repo_io`, `adapter_registry`, and `model_gateway`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `ir_core`, `ports_core`, `role_contract_core`, `room_core`, `map_to_env_core`, `zone_chain_core`, `adapter_registry`, `repo_io`, `model_gateway`.

## Internal Helpers

1. `_filter_artifacts(role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]`:
   - Extract `keys = tuple(k for k, _ in room_artifacts)`.
   - Call `allowed = set(filter_role_artifacts(role_spec, keys))`.
   - Return tuple of `(k, v)` where `k in allowed`.
2. `_opaque_probe_payload(trace: ProbeTrace, lock_data: ChainLock) -> str`:
   - Return JSON containing ONLY opaque counts and lock signals: `{"exit_code", "cases_passed", "cases_failed", "failure_categories", "fault_origin", "dark_spots", "mock_cut"}`.
   - NEVER include raw stdout, raw stderr, assertion text, or `test_blind.py` source.
3. `_assistant_tool_msg(text: str, calls: tuple[SystemFnCall, ...]) -> dict[str, object]`:
   - Construct OpenAI-compatible assistant message preserving `tool_calls`:
     ```python
     {
         "role": "assistant",
         "content": text,
         "tool_calls": [
             {
                 "id": c.call_id,
                 "type": "function",
                 "function": {"name": c.fn_name, "arguments": c.args_json},
             }
             for c in calls
         ],
     }
     ```
4. `_tool_result_msg(res: SystemFnResult) -> dict[str, object]`:
   - Construct per-call tool message preserving `tool_call_id`:
     `{"role": "tool", "tool_call_id": res.call_id, "content": res.payload_json}`.
5. `_execute_effect(effect: RoomEffect, manifest: RoomManifest, legacy_root: str, adapter: LanguageAdapter | None, probe_ctx: ProbeContext | None, timeout_sec: int) -> tuple[SystemFnResult, ProbeTrace | None]`:
   - `list_repo_tree`: parse `rel_dir` from `effect.args_json`, call `repo_io.list_repo_tree_bounded(legacy_root, rel_dir, 200)`.
   - `read_repo_file`: parse `rel_path` from `effect.args_json`, call `repo_io.read_repo_file_bounded(legacy_root, rel_path, manifest.max_read_bytes)`.
   - `run_unit_probe`: require `adapter` and `probe_ctx`; build Zone invocation using `adapter.build_zone_pytest_invocation`, run via `run_room_probe`, parse FD-3 via `adapter.parse_fd_trace`, compute `dark_spots` and `mock_cut`, and return opaque `SystemFnResult` + full internal `ProbeTrace`.

## Function Specifications

### `run_room_probe(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]`
- Fetch `driver = get_sandbox_driver(manifest.driver_name)`.
- Call and return `driver.run_in_room(manifest, argv, stdin_bytes, timeout_sec)`.

### `run_room_publish(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult`
- Fetch `driver = get_sandbox_driver(manifest.driver_name)`.
- Call `driver.run_publish_steps(manifest, steps, timeout_sec)`; catch `ValueError` as `exc` and return `PublishResult(passed=False, steps_run=0, exit_code=1, summary=str(exc))`.

### `run_clean_room_session(manifest: RoomManifest, endpoint: ModelEndpoint, peer_family: str | None, room_artifacts: tuple[tuple[str, str], ...], legacy_root: str, adapter: LanguageAdapter | None, unit_contract: UnitContract | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, timeout_sec: int) -> tuple[FactEnvelope, tuple[SystemFnResult, ...], ProbeTrace | None, str]`
- Resolve `role_spec = get_role_spec(manifest.role, manifest.stage, manifest.unit_id)`.
- Validate admission via `validate_room_admission(manifest, role_spec)`. If findings exist, return fail-closed `(seal_envelope(...), (), None, "")`.
- Filter `filtered_artifacts = _filter_artifacts(role_spec, room_artifacts)`.
- Build `fn_schemas = render_role_fn_schemas(role_spec)`.
- Initialize `messages` with system prompt + user summary of allowed artifact keys.
- Loop up to `manifest.max_steps`:
  - Call `status, text, calls = dispatch_room_turn(endpoint, peer_family, json.dumps(messages), fn_schemas, timeout_sec)`.
  - If `status != 200` or no `calls`: break.
  - Append `_assistant_tool_msg(text, calls)` to `messages`.
  - For each `call` in `calls`:
    - Call `dispatch_system_fn(call, manifest, role_spec, filtered_artifacts, adapter, ctx)`.
    - If `RoomEffect` emitted, execute via `_execute_effect(...)` and update `last_trace` and `probe_passed`.
    - Append `result` to `results` and `_tool_result_msg(result)` to `messages`.
- Return `(envelope, tuple(results), last_trace, last_text)`.
