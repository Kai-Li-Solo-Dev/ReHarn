# Design: `room_runner` (`reharn/units/room_runner.py`)

## unit_preamble

```python
from __future__ import annotations

import dataclasses
import json
import secrets

from reharn.adapters import registry as adapter_registry
from reharn.core.ir_core import (
    ChainLock,
    DispatchContext,
    FactEnvelope,
    Finding,
    ModelEndpoint,
    ProbeContext,
    ProbeTrace,
    PublishResult,
    RoleSpec,
    RoomEffect,
    RoomManifest,
    SupplyMount,
    SystemFnCall,
    SystemFnResult,
    TargetPolicy,
    TestDiscoveryPlan,
    UnitContract,
    seal_envelope,
)
from reharn.core.ports_core import LanguageAdapter
from reharn.core.role_contract_core import (
    filter_role_artifacts,
    get_role_spec,
    render_role_fn_schemas,
)
from reharn.core.room_core import dispatch_system_fn, validate_room_admission
from reharn.core.zone_chain_core import seal_chain_lock
from reharn.units.model_gateway import dispatch_room_turn
from reharn.units.repo_io import (
    list_repo_tree_bounded,
    read_repo_file_bounded,
    write_atomic_text,
)
```

## Public Signatures

```python
def run_room_probe(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]:
def run_room_publish(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult:
def run_clean_room_session(manifest: RoomManifest, endpoint: ModelEndpoint, peer_family: str | None, room_artifacts: tuple[tuple[str, str], ...], legacy_root: str, adapter: LanguageAdapter | None, unit_contract: UnitContract | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, timeout_sec: int) -> tuple[FactEnvelope, tuple[SystemFnResult, ...], ProbeTrace | None, str]:
```

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp` (no inline conditional expressions `a if cond else b`).
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- `allowed_env = []` and `allowed_meta_imports = []` (no direct `os`, `pathlib`, `subprocess`, `open`, etc.—use pure string path joining, `dataclasses.replace`, `json`, `secrets`, `repo_io`, `adapter_registry`, and `model_gateway`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `ir_core`, `ports_core`, `role_contract_core`, `room_core`, `map_to_env_core`, `zone_chain_core`, `adapter_registry`, `repo_io`, `model_gateway`.
- **4-Port Registry Import Rule**: Import `from reharn.adapters import registry as adapter_registry` and invoke `adapter_registry.get_sandbox_driver(...)`, `adapter_registry.get_test_supply(...)`, and `adapter_registry.get_toolchain_supply(...)` dynamically via the module attribute (do NOT bind `get_test_supply` / `get_toolchain_supply` / `get_sandbox_driver` by value at module import time).
- **Zero Retired Adapter Calls**: Never call `adapter.build_zone_pytest_invocation` or `adapter.parse_fd_trace` on `LanguageAdapter`; route Zone probe staging, invocation, and FD-3 trace parsing through `TestSupply` (`adapter_registry.get_test_supply(policy.lang)`) and supply mounts through `ToolchainSupply` (`adapter_registry.get_toolchain_supply(policy.lang)`).
- **KP1c F5 Compatibility Invariant**: Explicitly preserve private helper `_next_probe_state(call, res, trace, raw_summary, last_trace, last_raw_summary) -> tuple[ProbeTrace | None, str]` with its exact name, parameter list, and semantics (imported and called directly by `tests/test_e2e_open_repo.py`).

## Internal Helpers

1. `_join_path(base: str, rel: str) -> str`:
   - Pure string join: `f"{base.rstrip('/')}/{rel.lstrip('/')}"` (avoids `os`/`pathlib`).
2. `_parse_json_dict(raw_json: str) -> dict[str, object]`:
   - Parse `raw_json` via `json.loads`; return `{}` on `ValueError` or non-dict result.
3. `_first_str_value(data: dict[str, object], keys: tuple[str, ...]) -> str`:
   - Return the first non-empty `str` found in `data` for `key in keys`, else `""`.
4. `_extract_submitted_source(args_json: str, payload_json: str) -> str`:
   - Search keys `("source", "candidate_source", "source_code", "unit_source", "content")` in `_parse_json_dict(args_json)` first, then `_parse_json_dict(payload_json)`.
5. `_filter_artifacts(role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]`:
   - Extract `keys = tuple(k for k, _ in room_artifacts)`.
   - Call `allowed = set(filter_role_artifacts(role_spec, keys))`.
   - Return tuple of `(k, v)` for `(k, v)` in `room_artifacts` where `k in allowed`.
6. `_effective_target_policy(target_policy: TargetPolicy | None) -> TargetPolicy`:
   - Return `target_policy` if not `None`; otherwise return default `TargetPolicy(lang="python", stdlib_only=False, forbid_inline_branch=False, default_max_cc=6, default_max_nesting=3, default_max_lines=25, allowed_third_party=(), require_load_purity=False)`.
7. `_dedupe_mounts(mounts: tuple[SupplyMount, ...]) -> tuple[SupplyMount, ...]`:
   - Preserve order and deduplicate `SupplyMount` items by `(item.source_path, item.target_path, item.read_only)`.
8. `_build_probe_manifest(manifest: RoomManifest, probe_ctx: ProbeContext, runtime_mounts: tuple[SupplyMount, ...]) -> RoomManifest`:
   - Combine and deduplicate `manifest.mounts + probe_ctx.ro_mounts + runtime_mounts`.
   - Default `child_trace_fd` to `3` when `manifest.child_trace_fd is None`.
   - Use `probe_ctx.allowed_env` when non-empty, else `manifest.allowed_env`.
   - Return `dataclasses.replace(manifest, mounts=mounts, child_trace_fd=trace_fd, allowed_env=allowed_env)`.
9. `_resolve_probe_manifest(manifest: RoomManifest, legacy_root: str, policy: TargetPolicy, probe_ctx: ProbeContext) -> RoomManifest`:
   - Fetch `driver = adapter_registry.get_sandbox_driver(manifest.driver_name)` and `toolchain = adapter_registry.get_toolchain_supply(policy.lang)`.
   - Compute `runtime_mounts = driver.resolve_runtime_mounts(legacy_root, probe_ctx.target_venv, None)`.
   - Compute `supply_mounts = toolchain.resolve_supply_mounts(legacy_root, probe_ctx.target_venv, None)`.
   - Return `_build_probe_manifest(manifest, probe_ctx, runtime_mounts + supply_mounts)`.
10. `_format_raw_test_summary(out_bytes: bytes, err_bytes: bytes, fallback: str = "probe completed") -> str`:
    - Decode `out_bytes` and `err_bytes` as UTF-8 (`errors="replace"`), strip whitespace, and join non-empty parts with `"\n"`.
    - Return `fallback` if both are empty.
11. `_probe_succeeded(trace: ProbeTrace, lock_data: ChainLock) -> bool`:
    - Return `True` iff `trace.exit_code == 0`, `trace.cases_failed == 0`, `trace.fault_origin == "none"`, `not trace.internal_mock`, `not lock_data.dark_spots`, and `not lock_data.mock_cut` (use `any(...)` over tuple checks so `cc <= 2`).
12. `_opaque_probe_payload(trace: ProbeTrace, lock_data: ChainLock) -> str`:
    - Return JSON (`sort_keys=True`) containing ONLY opaque counts and lock signals: `{"exit_code", "cases_passed", "cases_failed", "failure_categories", "fault_origin", "dark_spots", "mock_cut"}`.
    - NEVER include raw stdout, raw stderr, assertion text, or `test_blind.py` source.
13. `_stage_candidate_source(call: SystemFnCall, res: SystemFnResult, ctx: DispatchContext, probe_ctx: ProbeContext | None) -> DispatchContext`:
    - If `call.fn_name != "submit_unit_source"` or `not res.ok`: return `ctx` unchanged (never write rejected candidate source).
    - Extract `source = _extract_submitted_source(call.args_json, res.payload_json)`.
    - If `probe_ctx is not None` and `source != ""`: atomically write `source` to `_join_path(probe_ctx.overlay_root, probe_ctx.unit_file)` via `repo_io.write_atomic_text`.
    - Return `dataclasses.replace(ctx, candidate_source=source, probe_passed=False)`.
14. `_assistant_tool_msg(text: str, calls: tuple[SystemFnCall, ...]) -> dict[str, object]`:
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
15. `_tool_result_msg(res: SystemFnResult) -> dict[str, object]`:
    - Construct per-call tool message preserving `tool_call_id`:
      `{"role": "tool", "tool_call_id": res.call_id, "content": res.payload_json}`.
16. `_initial_messages(manifest: RoomManifest, role_spec: RoleSpec, filtered_artifacts: tuple[tuple[str, str], ...]) -> list[dict[str, object]]`:
    - Return `[system_msg, user_msg]` where `system_msg` carries `role_spec.system_prompt` and `user_msg` lists ONLY the allowed artifact keys from `filtered_artifacts` (never denied artifact keys/contents or `test_blind.py`).
17. `_effect_fail(effect: RoomEffect, msg: str) -> SystemFnResult`:
    - Build a blocking `EFFECT_FAILED` `Finding` and return `SystemFnResult(effect.call_id, effect.fn_name, False, "", (finding,))`.
18. `_run_repo_read_effect(effect: RoomEffect, manifest: RoomManifest, legacy_root: str) -> SystemFnResult`:
    - `list_repo_tree`: parse `rel_dir` (default `""`) from `effect.args_json`, call `repo_io.list_repo_tree_bounded(legacy_root, rel_dir, 200)`, return JSON entries.
    - `read_repo_file`: parse `rel_path` from `effect.args_json`, call `repo_io.read_repo_file_bounded(legacy_root, rel_path, manifest.max_read_bytes)`, return JSON `{"path": rel_path, "content": text}`.
    - Catch `(ValueError, OSError)` and return `_effect_fail(effect, str(exc))`.
19. `_exec_zone_probe(manifest: RoomManifest, legacy_root: str, adapter: LanguageAdapter, target_policy: TargetPolicy | None, probe_ctx: ProbeContext, candidate_source: str, timeout_sec: int) -> tuple[ProbeTrace, ChainLock, str]`:
    - Resolve `policy = _effective_target_policy(target_policy)` and `test_supply = adapter_registry.get_test_supply(policy.lang)`.
    - Compute traversal-safe staged blind test path via `test_dest = test_supply.stage_blind_test_path(manifest.work_dir, probe_ctx.unit_id, probe_ctx.blind_suite.test_file)` and atomically write `probe_ctx.blind_suite.test_source` via `repo_io.write_atomic_text(test_dest, probe_ctx.blind_suite.test_source)` (never placed in `code_builder` artifacts or `messages`).
    - Build a real `SpotTable` (never hardcoded empty `SpotTable(spots=())`):
      `spot_table, _, _, _ = adapter.parse_and_map(((probe_ctx.unit_file, candidate_source),), (), policy)`.
    - Generate CSPRNG `nonce = secrets.token_hex(16)`.
    - Construct `test_plan = TestDiscoveryPlan(test_paths=(test_dest,), doctest_paths=(), runner_hint="auto", config_files=(), extra_args=())`.
    - Build Zone invocation via `TestSupply`:
      `argv, stdin_bytes = test_supply.build_zone_probe_invocation(probe_ctx.overlay_root, test_plan, spot_table, (probe_ctx.unit_module,), nonce, probe_ctx.target_venv)`.
    - Build `probe_manifest = _resolve_probe_manifest(manifest, legacy_root, policy, probe_ctx)` (attaching deduplicated `manifest.mounts` + `probe_ctx.ro_mounts` + `runtime_mounts` + `supply_mounts`).
    - Pick `probe_timeout = timeout_sec`; if `probe_ctx.timeout_sec > 0`: `probe_timeout = probe_ctx.timeout_sec`.
    - Run `rc, out_b, err_b, fd_b = run_room_probe(probe_manifest, argv, stdin_bytes, probe_timeout)`.
    - Parse `trace = test_supply.parse_fd_trace(fd_b, nonce, rc)` and seal `lock_data = seal_chain_lock(spot_table, (trace,))`.
    - Format orchestrator-only `raw_summary = _format_raw_test_summary(out_b, err_b, fallback)` where `fallback = f"exit_code={trace.exit_code} passed={trace.cases_passed} failed={trace.cases_failed}"`.
    - Return `(trace, lock_data, raw_summary)`.
20. `_run_probe_effect(effect: RoomEffect, manifest: RoomManifest, legacy_root: str, adapter: LanguageAdapter | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int) -> tuple[SystemFnResult, ProbeTrace | None, str, bool]`:
    - Fail closed if `adapter is None or probe_ctx is None or not ctx.candidate_source`, returning `(SystemFnResult(effect.call_id, effect.fn_name, False, '{"error": "missing_probe_context"}', ()), None, "", False)`.
    - Call `trace, lock_data, raw_summary = _exec_zone_probe(...)`.
    - Compute `passed = _probe_succeeded(trace, lock_data)` and `payload = _opaque_probe_payload(trace, lock_data)`.
    - Return `(SystemFnResult(effect.call_id, effect.fn_name, passed, payload, ()), trace, raw_summary, passed)` — `raw_summary` is returned separately and NEVER inserted into `SystemFnResult` or `messages`.
21. `_execute_effect(effect: RoomEffect, manifest: RoomManifest, legacy_root: str, adapter: LanguageAdapter | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int) -> tuple[SystemFnResult, ProbeTrace | None, str, DispatchContext]`:
    - If `effect.effect_kind == "run_unit_probe"`: call `_run_probe_effect(...)` and return `(res, trace, raw_summary, dataclasses.replace(ctx, probe_passed=passed))`.
    - Otherwise call `_run_repo_read_effect(...)`; if `effect.effect_kind == "read_repo_file"` and `res.ok`, increment `ctx.bytes_read_so_far` by UTF-8 byte length of `res.payload_json`; return `(res, None, "", new_ctx)`.
22. `_bind_call(call: SystemFnCall, manifest: RoomManifest) -> SystemFnCall`:
    - Bind `stage=manifest.stage`, `role=manifest.role`, `unit_id=manifest.unit_id` onto `call`.
23. `_next_probe_state(call: SystemFnCall, res: SystemFnResult, trace: ProbeTrace | None, raw_summary: str, last_trace: ProbeTrace | None, last_raw_summary: str) -> tuple[ProbeTrace | None, str]` (**MUST BE PRESERVED — KP1c F5**):
    - If `call.fn_name == "submit_unit_source"` and `res.ok`: return `(None, "")` (clears stale trace/summary after a new accepted source submission).
    - If `trace is not None`: return `(trace, raw_summary)`.
    - Return `(last_trace, last_raw_summary)`.
24. `_handle_single_call(...)` and `_run_turn_calls(...)`:
    - For each `call` in `calls`: bind `bound = _bind_call(call, manifest)` and invoke `dispatch_system_fn(bound, manifest, role_spec, filtered, adapter, ctx)`.
    - If `effect is not None`: run `_execute_effect(...)`.
    - Else if `res is not None`: stage candidate source via `_stage_candidate_source(bound, res, ctx, probe_ctx)`.
    - Else return fail-closed `DISPATCH_EMPTY`.
    - Update `last_trace, last_raw_summary = _next_probe_state(call, res, trace, raw_summary, last_trace, last_raw_summary)`.
    - Append `res` to `results` and `_tool_result_msg(res)` to `messages`.
25. `_select_final_text(probe_ctx: ProbeContext | None, last_trace: ProbeTrace | None, last_raw_summary: str, last_text: str) -> str`:
    - If `probe_ctx is not None and last_trace is not None`: return `last_raw_summary`.
    - Otherwise return `last_text`.
26. `_run_session_loop(...)`:
    - Render `fn_schemas = render_role_fn_schemas(role_spec)` and `messages = _initial_messages(manifest, role_spec, filtered)`.
    - Loop up to `manifest.max_steps`, calling `dispatch_room_turn(...)`, appending blocking `MODEL_TURN_ERROR` and breaking on `status != 200`, breaking when `not calls`, appending `_assistant_tool_msg(last_text, calls)`, and delegating tool execution to `_run_turn_calls(...)`.

## Function Specifications

### `run_room_probe(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]`
- Fetch `driver = adapter_registry.get_sandbox_driver(manifest.driver_name)`.
- Call and return `driver.run_in_room(manifest, argv, stdin_bytes, timeout_sec)`.

### `run_room_publish(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult`
- Fetch `driver = adapter_registry.get_sandbox_driver(manifest.driver_name)`.
- Call `driver.run_publish_steps(manifest, steps, timeout_sec)`; catch `ValueError` as `exc` and return `PublishResult(passed=False, steps_run=0, exit_code=1, summary=str(exc))`.

### `run_clean_room_session(manifest: RoomManifest, endpoint: ModelEndpoint, peer_family: str | None, room_artifacts: tuple[tuple[str, str], ...], legacy_root: str, adapter: LanguageAdapter | None, unit_contract: UnitContract | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, timeout_sec: int) -> tuple[FactEnvelope, tuple[SystemFnResult, ...], ProbeTrace | None, str]`
- Resolve `role_spec = get_role_spec(manifest.role, manifest.stage, manifest.unit_id)`.
- Validate admission via `validate_room_admission(manifest, role_spec)`. If findings exist, return fail-closed `(seal_envelope("room_runner", "clean_room", (manifest.stage,), (), adm_findings), (), None, "")`.
- Filter `filtered = _filter_artifacts(role_spec, room_artifacts)`.
- Initialize `ctx = DispatchContext(unit_contract, target_policy, "", False, 0)`.
- Execute `_run_session_loop(...)` to obtain `(results, trace, raw_summary, last_text, findings)`.
- Seal `env = seal_envelope("room_runner", "clean_room", (manifest.stage, manifest.role), (), findings)`.
- Select `final_text = _select_final_text(probe_ctx, trace, raw_summary, last_text)`.
- Return `(env, results, trace, final_text)`.
