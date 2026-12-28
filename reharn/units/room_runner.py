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


def _join_path(base: str, rel: str) -> str:
    return f"{base.rstrip('/')}/{rel.lstrip('/')}"


def _parse_json_dict(raw_json: str) -> dict[str, object]:
    try:
        parsed = json.loads(raw_json)
    except ValueError:
        return {}
    if isinstance(parsed, dict):
        return parsed
    return {}


def _first_str_value(data: dict[str, object], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = data.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


def _extract_submitted_source(args_json: str, payload_json: str) -> str:
    keys = ("source", "candidate_source", "source_code", "unit_source", "content")
    from_args = _first_str_value(_parse_json_dict(args_json), keys)
    if from_args:
        return from_args
    return _first_str_value(_parse_json_dict(payload_json), keys)


def _filter_artifacts(
    role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...]
) -> tuple[tuple[str, str], ...]:
    keys = tuple(k for k, _ in room_artifacts)
    allowed = set(filter_role_artifacts(role_spec, keys))
    return tuple((k, v) for k, v in room_artifacts if k in allowed)


def _effective_target_policy(target_policy: TargetPolicy | None) -> TargetPolicy:
    if target_policy is not None:
        return target_policy
    return TargetPolicy(
        lang="python",
        stdlib_only=False,
        forbid_inline_branch=False,
        default_max_cc=6,
        default_max_nesting=3,
        default_max_lines=25,
        allowed_third_party=(),
        require_load_purity=False,
    )


def _dedupe_mounts(mounts: tuple[SupplyMount, ...]) -> tuple[SupplyMount, ...]:
    seen: set[tuple[str, str, bool]] = set()
    unique: list[SupplyMount] = []
    for item in mounts:
        key = (item.source_path, item.target_path, item.read_only)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return tuple(unique)


def _build_probe_manifest(
    manifest: RoomManifest, probe_ctx: ProbeContext, runtime_mounts: tuple[SupplyMount, ...]
) -> RoomManifest:
    mounts = _dedupe_mounts(manifest.mounts + probe_ctx.ro_mounts + runtime_mounts)
    trace_fd = manifest.child_trace_fd
    if trace_fd is None:
        trace_fd = 3
    allowed_env = manifest.allowed_env
    if probe_ctx.allowed_env:
        allowed_env = probe_ctx.allowed_env
    return dataclasses.replace(
        manifest, mounts=mounts, child_trace_fd=trace_fd, allowed_env=allowed_env
    )


def _resolve_probe_manifest(
    manifest: RoomManifest, legacy_root: str, policy: TargetPolicy, probe_ctx: ProbeContext
) -> RoomManifest:
    driver = adapter_registry.get_sandbox_driver(manifest.driver_name)
    toolchain = adapter_registry.get_toolchain_supply(policy.lang)
    runtime_mounts = driver.resolve_runtime_mounts(legacy_root, probe_ctx.target_venv, None)
    supply_mounts = toolchain.resolve_supply_mounts(legacy_root, probe_ctx.target_venv, None)
    return _build_probe_manifest(manifest, probe_ctx, runtime_mounts + supply_mounts)


def _format_raw_test_summary(
    out_bytes: bytes, err_bytes: bytes, fallback: str = "probe completed"
) -> str:
    parts: list[str] = []
    for raw in (out_bytes, err_bytes):
        text = raw.decode("utf-8", errors="replace").strip()
        if text:
            parts.append(text)
    if parts:
        return "\n".join(parts)
    return fallback


def _probe_succeeded(trace: ProbeTrace, lock_data: ChainLock) -> bool:
    failures = (
        trace.exit_code != 0,
        trace.cases_failed != 0,
        trace.fault_origin != "none",
        trace.internal_mock,
        bool(lock_data.dark_spots),
        lock_data.mock_cut,
    )
    return not any(failures)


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


def _stage_candidate_source(
    call: SystemFnCall, res: SystemFnResult, ctx: DispatchContext, probe_ctx: ProbeContext | None
) -> DispatchContext:
    if call.fn_name != "submit_unit_source" or not res.ok:
        return ctx
    source = _extract_submitted_source(call.args_json, res.payload_json)
    if probe_ctx is not None and source != "":
        dest = _join_path(probe_ctx.overlay_root, probe_ctx.unit_file)
        write_atomic_text(dest, source)
    return dataclasses.replace(ctx, candidate_source=source, probe_passed=False)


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


def _initial_messages(
    manifest: RoomManifest,
    role_spec: RoleSpec,
    filtered_artifacts: tuple[tuple[str, str], ...],
) -> list[dict[str, object]]:
    keys = ", ".join(k for k, _ in filtered_artifacts)
    user_text = f"Stage: {manifest.stage}\nRole: {manifest.role}\nAllowed artifacts: {keys}"
    return [
        {"role": "system", "content": role_spec.system_prompt},
        {"role": "user", "content": user_text},
    ]


def _effect_fail(effect: RoomEffect, msg: str) -> SystemFnResult:
    finding = Finding("EFFECT_FAILED", "BLOCKING", "room_runner", effect.fn_name, msg, "Retry cleanly.")
    return SystemFnResult(effect.call_id, effect.fn_name, False, "", (finding,))


def _run_repo_read_effect(
    effect: RoomEffect, manifest: RoomManifest, legacy_root: str
) -> SystemFnResult:
    args = _parse_json_dict(effect.args_json)
    try:
        if effect.effect_kind == "list_repo_tree":
            rel_dir = str(args.get("rel_dir", ""))
            entries = list_repo_tree_bounded(legacy_root, rel_dir, 200)
            return SystemFnResult(effect.call_id, effect.fn_name, True, json.dumps(list(entries)), ())
        if effect.effect_kind == "read_repo_file":
            rel_path = str(args.get("rel_path", ""))
            text = read_repo_file_bounded(legacy_root, rel_path, manifest.max_read_bytes)
            payload = json.dumps({"path": rel_path, "content": text})
            return SystemFnResult(effect.call_id, effect.fn_name, True, payload, ())
    except (ValueError, OSError) as exc:
        return _effect_fail(effect, str(exc))
    return _effect_fail(effect, f"unknown effect: {effect.effect_kind}")


def _exec_zone_probe(
    manifest: RoomManifest, legacy_root: str, adapter: LanguageAdapter,
    target_policy: TargetPolicy | None, probe_ctx: ProbeContext,
    candidate_source: str, timeout_sec: int,
) -> tuple[ProbeTrace, ChainLock, str]:
    policy = _effective_target_policy(target_policy)
    test_supply = adapter_registry.get_test_supply(policy.lang)
    test_dest = test_supply.stage_blind_test_path(manifest.work_dir, probe_ctx.unit_id, probe_ctx.blind_suite.test_file)
    write_atomic_text(test_dest, probe_ctx.blind_suite.test_source)
    spot_table, _, _, _ = adapter.parse_and_map(((probe_ctx.unit_file, candidate_source),), (), policy)
    nonce = secrets.token_hex(16)
    test_plan = TestDiscoveryPlan(test_paths=(test_dest,), doctest_paths=(), runner_hint="auto", config_files=(), extra_args=())
    argv, stdin_bytes = test_supply.build_zone_probe_invocation(
        probe_ctx.overlay_root, test_plan, spot_table, (probe_ctx.unit_module,), nonce, probe_ctx.target_venv
    )
    probe_manifest = _resolve_probe_manifest(manifest, legacy_root, policy, probe_ctx)
    probe_timeout = timeout_sec
    if probe_ctx.timeout_sec > 0:
        probe_timeout = probe_ctx.timeout_sec
    rc, out_b, err_b, fd_b = run_room_probe(probe_manifest, argv, stdin_bytes, probe_timeout)
    trace = test_supply.parse_fd_trace(fd_b, nonce, rc)
    lock_data = seal_chain_lock(spot_table, (trace,))
    fb = f"exit_code={trace.exit_code} passed={trace.cases_passed} failed={trace.cases_failed}"
    return (trace, lock_data, _format_raw_test_summary(out_b, err_b, fb))


def _run_probe_effect(
    effect: RoomEffect, manifest: RoomManifest, legacy_root: str,
    adapter: LanguageAdapter | None, target_policy: TargetPolicy | None,
    probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int,
) -> tuple[SystemFnResult, ProbeTrace | None, str, bool]:
    if adapter is None or probe_ctx is None or not ctx.candidate_source:
        res = SystemFnResult(effect.call_id, effect.fn_name, False, '{"error": "missing_probe_context"}', ())
        return (res, None, "", False)
    trace, lock_data, raw_summary = _exec_zone_probe(
        manifest, legacy_root, adapter, target_policy, probe_ctx, ctx.candidate_source, timeout_sec
    )
    passed = _probe_succeeded(trace, lock_data)
    payload = _opaque_probe_payload(trace, lock_data)
    res = SystemFnResult(effect.call_id, effect.fn_name, passed, payload, ())
    return (res, trace, raw_summary, passed)


def _execute_effect(
    effect: RoomEffect, manifest: RoomManifest, legacy_root: str,
    adapter: LanguageAdapter | None, target_policy: TargetPolicy | None,
    probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int,
) -> tuple[SystemFnResult, ProbeTrace | None, str, DispatchContext]:
    if effect.effect_kind == "run_unit_probe":
        res, trace, raw_summary, passed = _run_probe_effect(
            effect, manifest, legacy_root, adapter, target_policy, probe_ctx, ctx, timeout_sec
        )
        return (res, trace, raw_summary, dataclasses.replace(ctx, probe_passed=passed))
    res = _run_repo_read_effect(effect, manifest, legacy_root)
    new_ctx = ctx
    if effect.effect_kind == "read_repo_file" and res.ok:
        added = len(res.payload_json.encode("utf-8"))
        new_ctx = dataclasses.replace(ctx, bytes_read_so_far=ctx.bytes_read_so_far + added)
    return (res, None, "", new_ctx)


def _bind_call(call: SystemFnCall, manifest: RoomManifest) -> SystemFnCall:
    return SystemFnCall(
        call_id=call.call_id,
        fn_name=call.fn_name,
        stage=manifest.stage,
        role=manifest.role,
        unit_id=manifest.unit_id,
        args_json=call.args_json,
    )


def _handle_single_call(
    call: SystemFnCall, manifest: RoomManifest, role_spec: RoleSpec,
    filtered: tuple[tuple[str, str], ...], legacy_root: str,
    adapter: LanguageAdapter | None, target_policy: TargetPolicy | None,
    probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int,
) -> tuple[SystemFnResult, ProbeTrace | None, str, DispatchContext]:
    bound = _bind_call(call, manifest)
    res, effect = dispatch_system_fn(bound, manifest, role_spec, filtered, adapter, ctx)
    if effect is not None:
        return _execute_effect(
            effect, manifest, legacy_root, adapter, target_policy, probe_ctx, ctx, timeout_sec
        )
    if res is not None:
        return (res, None, "", _stage_candidate_source(bound, res, ctx, probe_ctx))
    fail_f = Finding("DISPATCH_EMPTY", "BLOCKING", "room_runner", call.fn_name, "Empty result", "")
    return (SystemFnResult(call.call_id, call.fn_name, False, "", (fail_f,)), None, "", ctx)


def _next_probe_state(
    call: SystemFnCall,
    res: SystemFnResult,
    trace: ProbeTrace | None,
    raw_summary: str,
    last_trace: ProbeTrace | None,
    last_raw_summary: str,
) -> tuple[ProbeTrace | None, str]:
    if call.fn_name == "submit_unit_source" and res.ok:
        return (None, "")
    if trace is not None:
        return (trace, raw_summary)
    return (last_trace, last_raw_summary)


def _run_turn_calls(
    calls: tuple[SystemFnCall, ...], manifest: RoomManifest, role_spec: RoleSpec,
    filtered: tuple[tuple[str, str], ...], legacy_root: str,
    adapter: LanguageAdapter | None, target_policy: TargetPolicy | None,
    probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int,
    results: list[SystemFnResult], messages: list[dict[str, object]],
    last_trace: ProbeTrace | None, last_raw_summary: str,
) -> tuple[DispatchContext, ProbeTrace | None, str]:
    for call in calls:
        res, trace, raw_summary, ctx = _handle_single_call(
            call, manifest, role_spec, filtered, legacy_root, adapter, target_policy, probe_ctx, ctx, timeout_sec
        )
        last_trace, last_raw_summary = _next_probe_state(call, res, trace, raw_summary, last_trace, last_raw_summary)
        results.append(res)
        messages.append(_tool_result_msg(res))
    return (ctx, last_trace, last_raw_summary)


def _select_final_text(
    probe_ctx: ProbeContext | None, last_trace: ProbeTrace | None,
    last_raw_summary: str, last_text: str,
) -> str:
    if probe_ctx is not None and last_trace is not None:
        return last_raw_summary
    return last_text


def _run_session_loop(
    manifest: RoomManifest, role_spec: RoleSpec, endpoint: ModelEndpoint, peer_family: str | None,
    filtered: tuple[tuple[str, str], ...], legacy_root: str, adapter: LanguageAdapter | None,
    target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, ctx: DispatchContext, timeout_sec: int,
) -> tuple[tuple[SystemFnResult, ...], ProbeTrace | None, str, str, tuple[Finding, ...]]:
    fn_schemas = render_role_fn_schemas(role_spec)
    messages = _initial_messages(manifest, role_spec, filtered)
    results: list[SystemFnResult] = []
    findings: list[Finding] = []
    last_trace: ProbeTrace | None = None
    last_raw_summary, last_text = "", ""
    for _step in range(manifest.max_steps):
        status, last_text, calls = dispatch_room_turn(endpoint, peer_family, json.dumps(messages), fn_schemas, timeout_sec)
        if status != 200:
            findings.append(Finding("MODEL_TURN_ERROR", "BLOCKING", "room_runner", manifest.role, f"HTTP {status}", "Retry."))
            break
        if not calls:
            break
        messages.append(_assistant_tool_msg(last_text, calls))
        ctx, last_trace, last_raw_summary = _run_turn_calls(
            calls, manifest, role_spec, filtered, legacy_root, adapter, target_policy, probe_ctx, ctx, timeout_sec,
            results, messages, last_trace, last_raw_summary,
        )
    return (tuple(results), last_trace, last_raw_summary, last_text, tuple(findings))


def run_room_probe(
    manifest: RoomManifest,
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout_sec: int,
) -> tuple[int, bytes, bytes, bytes]:
    driver = adapter_registry.get_sandbox_driver(manifest.driver_name)
    return driver.run_in_room(manifest, argv, stdin_bytes, timeout_sec)


def run_room_publish(
    manifest: RoomManifest,
    steps: tuple[tuple[str, ...], ...],
    timeout_sec: int,
) -> PublishResult:
    driver = adapter_registry.get_sandbox_driver(manifest.driver_name)
    try:
        return driver.run_publish_steps(manifest, steps, timeout_sec)
    except ValueError as exc:
        return PublishResult(passed=False, steps_run=0, exit_code=1, summary=str(exc))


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
        return (seal_envelope("room_runner", "clean_room", (manifest.stage,), (), adm_findings), (), None, "")
    filtered = _filter_artifacts(role_spec, room_artifacts)
    ctx = DispatchContext(unit_contract, target_policy, "", False, 0)
    results, trace, raw_summary, last_text, findings = _run_session_loop(
        manifest, role_spec, endpoint, peer_family, filtered, legacy_root, adapter, target_policy, probe_ctx, ctx, timeout_sec
    )
    env = seal_envelope("room_runner", "clean_room", (manifest.stage, manifest.role), (), findings)
    return (env, results, trace, _select_final_text(probe_ctx, trace, raw_summary, last_text))
