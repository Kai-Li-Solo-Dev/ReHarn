from __future__ import annotations

import json
import secrets

from reharn.adapters.registry import get_sandbox_driver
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
    SpotTable,
    SystemFnCall,
    SystemFnResult,
    TargetPolicy,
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
from reharn.units.repo_io import list_repo_tree_bounded, read_repo_file_bounded


def _filter_artifacts(
    role_spec: RoleSpec,
    room_artifacts: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    keys = tuple(k for k, _ in room_artifacts)
    allowed = set(filter_role_artifacts(role_spec, keys))
    return tuple((k, v) for k, v in room_artifacts if k in allowed)


def _opaque_probe_payload(trace: ProbeTrace, lock_data: ChainLock) -> str:
    payload = {
        "exit_code": trace.exit_code,
        "cases_passed": trace.cases_passed,
        "cases_failed": trace.cases_failed,
        "failure_categories": list(trace.failure_categories),
        "fault_origin": trace.fault_origin,
        "dark_spots": list(lock_data.dark_spots),
        "mock_cut": lock_data.mock_cut,
    }
    return json.dumps(payload, sort_keys=True)


def _assistant_tool_msg(text: str, calls: tuple[SystemFnCall, ...]) -> dict[str, object]:
    raw_calls: list[dict[str, object]] = []
    for c in calls:
        raw_calls.append(
            {
                "id": c.call_id,
                "type": "function",
                "function": {"name": c.fn_name, "arguments": c.args_json},
            }
        )
    return {"role": "assistant", "content": text, "tool_calls": raw_calls}


def _tool_result_msg(res: SystemFnResult) -> dict[str, object]:
    return {"role": "tool", "tool_call_id": res.call_id, "content": res.payload_json}


def _effect_fail(effect: RoomEffect, msg: str) -> SystemFnResult:
    finding = Finding("EFFECT_FAILED", "BLOCKING", "room_runner", effect.fn_name, msg, "Retry cleanly.")
    return SystemFnResult(effect.call_id, effect.fn_name, False, "", (finding,))


def _run_probe_effect(
    effect: RoomEffect,
    manifest: RoomManifest,
    adapter: LanguageAdapter | None,
    probe_ctx: ProbeContext | None,
    timeout_sec: int,
) -> tuple[SystemFnResult, ProbeTrace | None]:
    if adapter is None or probe_ctx is None:
        return (_effect_fail(effect, "missing adapter or probe_ctx"), None)
    spot_table = SpotTable(spots=())
    nonce = secrets.token_hex(16)
    argv, stdin_b = adapter.build_zone_pytest_invocation(
        probe_ctx.overlay_root,
        (probe_ctx.blind_suite.test_file,),
        spot_table,
        (probe_ctx.unit_module,),
        nonce,
        probe_ctx.target_venv,
    )
    code, _out, _err, fd_b = run_room_probe(manifest, argv, stdin_b, timeout_sec)
    trace = adapter.parse_fd_trace(fd_b, nonce, code)
    lock_data = seal_chain_lock(spot_table, (trace,))
    ok = trace.exit_code == 0 and trace.cases_failed == 0 and trace.fault_origin == "none" and not lock_data.mock_cut
    payload = _opaque_probe_payload(trace, lock_data)
    return (SystemFnResult(effect.call_id, effect.fn_name, ok, payload, ()), trace)


def _execute_effect(
    effect: RoomEffect,
    manifest: RoomManifest,
    legacy_root: str,
    adapter: LanguageAdapter | None,
    probe_ctx: ProbeContext | None,
    timeout_sec: int,
) -> tuple[SystemFnResult, ProbeTrace | None]:
    args = json.loads(effect.args_json)
    if effect.effect_kind == "list_repo_tree":
        entries = list_repo_tree_bounded(legacy_root, str(args.get("rel_dir", "")), 200)
        return (SystemFnResult(effect.call_id, effect.fn_name, True, json.dumps(list(entries)), ()), None)
    if effect.effect_kind == "read_repo_file":
        text = read_repo_file_bounded(legacy_root, str(args.get("rel_path", "")), manifest.max_read_bytes)
        return (SystemFnResult(effect.call_id, effect.fn_name, True, text, ()), None)
    if effect.effect_kind == "run_unit_probe":
        return _run_probe_effect(effect, manifest, adapter, probe_ctx, timeout_sec)
    return (_effect_fail(effect, f"unknown effect: {effect.effect_kind}"), None)


def _bind_call(call: SystemFnCall, manifest: RoomManifest) -> SystemFnCall:
    return SystemFnCall(
        call_id=call.call_id,
        fn_name=call.fn_name,
        stage=manifest.stage,
        role=manifest.role,
        unit_id=manifest.unit_id,
        args_json=call.args_json,
    )


def _initial_messages(
    role_spec: RoleSpec,
    filtered_artifacts: tuple[tuple[str, str], ...],
) -> list[dict[str, object]]:
    keys = ", ".join(k for k, _ in filtered_artifacts)
    return [
        {"role": "system", "content": role_spec.system_prompt},
        {"role": "user", "content": f"Allowed artifacts: {keys}"},
    ]


def _step_call(
    call: SystemFnCall,
    manifest: RoomManifest,
    role_spec: RoleSpec,
    filtered: tuple[tuple[str, str], ...],
    legacy_root: str,
    adapter: LanguageAdapter | None,
    ctx: DispatchContext,
    probe_ctx: ProbeContext | None,
    timeout_sec: int,
) -> tuple[SystemFnResult, ProbeTrace | None]:
    bound = _bind_call(call, manifest)
    res, effect = dispatch_system_fn(bound, manifest, role_spec, filtered, adapter, ctx)
    if effect is not None:
        return _execute_effect(effect, manifest, legacy_root, adapter, probe_ctx, timeout_sec)
    if res is not None:
        return (res, None)
    fail_f = Finding("DISPATCH_EMPTY", "BLOCKING", "room_runner", call.fn_name, "Empty result", "")
    return (SystemFnResult(call.call_id, call.fn_name, False, "", (fail_f,)), None)


def run_room_probe(
    manifest: RoomManifest,
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout_sec: int,
) -> tuple[int, bytes, bytes, bytes]:
    driver = get_sandbox_driver(manifest.driver_name)
    return driver.run_in_room(manifest, argv, stdin_bytes, timeout_sec)


def run_room_publish(
    manifest: RoomManifest,
    steps: tuple[tuple[str, ...], ...],
    timeout_sec: int,
) -> PublishResult:
    driver = get_sandbox_driver(manifest.driver_name)
    try:
        return driver.run_publish_steps(manifest, steps, timeout_sec)
    except ValueError as exc:
        return PublishResult(passed=False, steps_run=0, exit_code=1, summary=str(exc))


def _update_ctx(ctx: DispatchContext, res: SystemFnResult, trace: ProbeTrace | None) -> DispatchContext:
    candidate = ctx.candidate_source
    passed = ctx.probe_passed
    if res.fn_name == "submit_unit_source" and res.ok:
        candidate = res.payload_json
    if trace is not None:
        passed = res.ok
    return DispatchContext(ctx.unit_contract, ctx.target_policy, candidate, passed, ctx.bytes_read_so_far)


def _session_loop(
    manifest: RoomManifest, role_spec: RoleSpec, endpoint: ModelEndpoint,
    peer_family: str | None, filtered: tuple[tuple[str, str], ...],
    legacy_root: str, adapter: LanguageAdapter | None, ctx: DispatchContext,
    probe_ctx: ProbeContext | None, timeout_sec: int,
) -> tuple[tuple[SystemFnResult, ...], ProbeTrace | None, str]:
    fn_schemas = render_role_fn_schemas(role_spec)
    messages = _initial_messages(role_spec, filtered)
    results: list[SystemFnResult] = []
    last_trace: ProbeTrace | None = None
    last_text = ""
    for _step in range(manifest.max_steps):
        status, last_text, calls = dispatch_room_turn(endpoint, peer_family, json.dumps(messages), fn_schemas, timeout_sec)
        if status != 200 or not calls:
            break
        messages.append(_assistant_tool_msg(last_text, calls))
        for call in calls:
            res, trace = _step_call(call, manifest, role_spec, filtered, legacy_root, adapter, ctx, probe_ctx, timeout_sec)
            if trace is not None:
                last_trace = trace
            ctx = _update_ctx(ctx, res, trace)
            results.append(res)
            messages.append(_tool_result_msg(res))
    return (tuple(results), last_trace, last_text)


def run_clean_room_session(
    manifest: RoomManifest,
    endpoint: ModelEndpoint,
    peer_family: str | None,
    room_artifacts: tuple[tuple[str, str], ...],
    legacy_root: str,
    adapter: LanguageAdapter | None,
    unit_contract: UnitContract | None,
    target_policy: TargetPolicy | None,
    probe_ctx: ProbeContext | None,
    timeout_sec: int,
) -> tuple[FactEnvelope, tuple[SystemFnResult, ...], ProbeTrace | None, str]:
    role_spec = get_role_spec(manifest.role, manifest.stage, manifest.unit_id)
    adm_findings = validate_room_admission(manifest, role_spec)
    if adm_findings:
        return (seal_envelope("room_runner", "system", (manifest.stage,), (), adm_findings), (), None, "")
    filtered = _filter_artifacts(role_spec, room_artifacts)
    ctx = DispatchContext(unit_contract, target_policy, "", False, 0)
    results, trace, text = _session_loop(
        manifest, role_spec, endpoint, peer_family, filtered, legacy_root, adapter, ctx, probe_ctx, timeout_sec
    )
    env = seal_envelope("room_runner", "system", (manifest.stage, manifest.role), (), ())
    return (env, results, trace, text)
