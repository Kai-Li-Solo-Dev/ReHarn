from __future__ import annotations

import json
import tomllib

from reharn.core import map_core, map_to_env_core, role_contract_core, verify_core
from reharn.core.ir_core import (
    ALLOWED_API_KEY_ENVS,
    NETWORK_MODES,
    ROOM_DRIVERS,
    DispatchContext,
    Finding,
    HarnessConfig,
    ModelEndpoint,
    RoleSpec,
    RoomEffect,
    RoomManifest,
    SupplyMount,
    SystemFnCall,
    SystemFnResult,
)
from reharn.core.ports_core import LanguageAdapter

FORBIDDEN_TARGET_POLICY_KEYS: tuple[str, ...] = (
    "lang",
    "stdlib_only",
    "forbid_inline_branch",
    "default_max_cc",
    "default_max_nesting",
    "default_max_lines",
    "allowed_third_party",
    "require_load_purity",
    "target_policy",
    "repo_cut",
)


def _make_finding(code: str, pointer: str, message: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="room_core",
        pointer=pointer,
        message=message,
        suggestion="Fix harness config, room manifest, or system fn call.",
    )


def _empty_config() -> HarnessConfig:
    return HarnessConfig(
        max_audit_attempts=0,
        max_unit_roundtrips=0,
        max_seam_roundtrips=0,
        wheelhouse_dir=None,
        endpoints=(),
        network_mode="offline",
        network_allowlist=(),
        room_driver="bwrap",
        target_venv=None,
        max_room_steps=0,
        max_repo_read_bytes=0,
        http_timeout_sec=0,
    )


def _reject_result(
    call: SystemFnCall,
    code: str,
    message: str,
) -> tuple[SystemFnResult, None]:
    finding = _make_finding(code, call.fn_name, message)
    return (
        SystemFnResult(
            call_id=call.call_id,
            fn_name=call.fn_name,
            ok=False,
            payload_json="",
            findings=(finding,),
        ),
        None,
    )


def _check_api_key_leak(
    allowed_env: tuple[str, ...],
    code: str,
    pointer: str,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for key in allowed_env:
        if key in ALLOWED_API_KEY_ENVS:
            findings.append(_make_finding(code, pointer, f"API key env leak forbidden: {key}"))
    return tuple(findings)


def _parse_endpoint(raw: dict[str, object]) -> tuple[ModelEndpoint | None, tuple[Finding, ...]]:
    api_key_env = str(raw.get("api_key_env", ""))
    if api_key_env not in ALLOWED_API_KEY_ENVS:
        msg = f"Disallowed api_key_env: {api_key_env}"
        return (None, (_make_finding("CONFIG_DISALLOWED_API_KEY_ENV", api_key_env, msg),))
    ep = ModelEndpoint(
        role=str(raw.get("role", "")),
        family=str(raw.get("family", "")),
        endpoint=str(raw.get("endpoint", "")),
        model=str(raw.get("model", "")),
        api_key_env=api_key_env,
    )
    return (ep, ())


def _check_forbidden_value(val: object, ptr: str) -> tuple[Finding, ...]:
    if isinstance(val, dict):
        return _check_forbidden_policy_keys(val, ptr)
    if isinstance(val, list):
        findings: list[Finding] = []
        for idx, item in enumerate(val):
            findings.extend(_check_forbidden_value(item, f"{ptr}[{idx}]"))
        return tuple(findings)
    return ()


def _check_forbidden_policy_keys(data: dict[str, object], prefix: str = "") -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for key, val in data.items():
        ptr = key
        if prefix:
            ptr = f"{prefix}.{key}"
        if key in FORBIDDEN_TARGET_POLICY_KEYS:
            findings.append(_make_finding("CONFIG_FORBIDDEN_POLICY_KEY", ptr, f"Forbidden key: {ptr}"))
        findings.extend(_check_forbidden_value(val, ptr))
    return tuple(findings)


def _gather_raw_endpoints(data: dict[str, object], base: dict[str, object]) -> list[object]:
    raw: list[object] = []
    top_eps = data.get("endpoints")
    if isinstance(top_eps, list):
        raw.extend(top_eps)
    if base is not data:
        nested_eps = base.get("endpoints")
        if isinstance(nested_eps, list):
            raw.extend(nested_eps)
    return raw


def _parse_endpoints_list(
    data: dict[str, object],
    base: dict[str, object],
) -> tuple[tuple[ModelEndpoint, ...], tuple[Finding, ...]]:
    endpoints: list[ModelEndpoint] = []
    findings: list[Finding] = []
    for item in _gather_raw_endpoints(data, base):
        if not isinstance(item, dict):
            continue
        ep, ep_findings = _parse_endpoint(item)
        findings.extend(ep_findings)
        if ep is not None:
            endpoints.append(ep)
    return (tuple(endpoints), tuple(findings))


def _opt_str(val: object) -> str | None:
    if val is None or str(val) == "":
        return None
    return str(val)


def _handle_read_artifact(
    call: SystemFnCall,
    role_spec: RoleSpec,
    artifacts: tuple[tuple[str, str], ...],
    args: dict[str, object],
) -> tuple[SystemFnResult, None]:
    key = str(args.get("key", ""))
    if not key:
        return _reject_result(call, "DISPATCH_MISSING_ARG", "read_artifact requires key")
    kept = role_contract_core.filter_role_artifacts(role_spec, (key,))
    if not kept:
        return _reject_result(call, "DISPATCH_ARTIFACT_DENIED", f"Denied artifact: {key}")
    art_map = dict(artifacts)
    if key not in art_map:
        return _reject_result(call, "DISPATCH_ARTIFACT_MISSING", f"Missing artifact: {key}")
    res = SystemFnResult(call.call_id, call.fn_name, True, art_map[key], ())
    return (res, None)


def _handle_submit_map(
    call: SystemFnCall,
    args: dict[str, object],
    artifacts: tuple[tuple[str, str], ...],
) -> tuple[SystemFnResult, None]:
    md = str(args.get("reconstruction_map_md", ""))
    try:
        _tp, tier_policy, _cut, _surf, units = map_core.parse_structure_map(md)
    except ValueError as exc:
        return _reject_result(call, "DISPATCH_MAP_INVALID", str(exc))
    findings = map_core.validate_unit_dag(tier_policy, units)
    if findings:
        res = SystemFnResult(call.call_id, call.fn_name, False, "", findings)
        return (res, None)
    _ = artifacts
    res = SystemFnResult(call.call_id, call.fn_name, True, md, ())
    return (res, None)


def _handle_submit_design(
    call: SystemFnCall,
    args: dict[str, object],
    adapter: LanguageAdapter | None,
    ctx: DispatchContext,
) -> tuple[SystemFnResult, None]:
    design_md = str(args.get("design_md", ""))
    test_py = str(args.get("test_blind_py", ""))
    uid = ""
    if ctx.unit_contract is not None:
        uid = ctx.unit_contract.unit_id
    design, suite = map_core.parse_design_and_blind_suite(uid, "submitted", design_md, test_py)
    findings: list[Finding] = []
    if ctx.unit_contract is not None:
        findings.extend(map_core.validate_unit_design_spec(ctx.unit_contract, design, suite))
    if adapter is not None:
        ast_findings = adapter.validate_blind_test_ast(test_py, ())
        if isinstance(ast_findings, tuple):
            findings.extend(ast_findings)
    if findings:
        return (SystemFnResult(call.call_id, call.fn_name, False, "", tuple(findings)), None)
    payload = json.dumps({"design_md": design_md, "test_fp": suite.test_fp}, sort_keys=True)
    return (SystemFnResult(call.call_id, call.fn_name, True, payload, ()), None)


def _handle_submit_source(
    call: SystemFnCall,
    args: dict[str, object],
    adapter: LanguageAdapter | None,
    ctx: DispatchContext,
) -> tuple[SystemFnResult, None]:
    source = str(args.get("source", ""))
    findings: list[Finding] = []
    unit = ctx.unit_contract
    if unit is not None:
        findings.extend(_check_api_key_leak(unit.allowed_env, "DISPATCH_API_KEY_LEAK", unit.unit_id))
    if adapter is not None and unit is not None and ctx.target_policy is not None:
        code_files = ((unit.file, source),)
        _st, metrics, loads, map_f = adapter.parse_and_map(code_files, (), ctx.target_policy)
        findings.extend(map_f)
        findings.extend(map_to_env_core.check_complexity_and_purity(metrics, loads, unit, ctx.target_policy))
        env_sigs = adapter.extract_static_env(code_files, ())
        findings.extend(map_to_env_core.verify_static_env((unit,), env_sigs))
    if findings:
        return (SystemFnResult(call.call_id, call.fn_name, False, "", tuple(findings)), None)
    return (SystemFnResult(call.call_id, call.fn_name, True, source, ()), None)


def _handle_submit_audit(
    call: SystemFnCall,
    args: dict[str, object],
) -> tuple[SystemFnResult, None]:
    raw_json = str(args.get("report_json", ""))
    try:
        verify_core.parse_audit_report(raw_json)
    except ValueError as exc:
        return _reject_result(call, "DISPATCH_AUDIT_INVALID", str(exc))
    return (SystemFnResult(call.call_id, call.fn_name, True, raw_json, ()), None)


def _check_manifest_mounts(mounts: tuple[SupplyMount, ...]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for mount in mounts:
        if mount.kind != "work_dir" and not mount.read_only:
            msg = f"Mount must be read_only: {mount.kind} -> {mount.target_path}"
            findings.append(_make_finding("ADMISSION_WRITABLE_MOUNT", mount.target_path, msg))
    return tuple(findings)


def _check_manifest_fns(manifest: RoomManifest, role_spec: RoleSpec) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for fn in manifest.allowed_system_fns:
        if fn in role_contract_core.FORBIDDEN_AGENT_TOOLS:
            findings.append(_make_finding("ADMISSION_FORBIDDEN_TOOL", fn, f"Forbidden tool: {fn}"))
        elif fn not in role_spec.allowed_fns:
            findings.append(_make_finding("ADMISSION_UNAUTHORIZED_FN", fn, f"Unauthorized fn: {fn}"))
    return tuple(findings)


def _build_harness_config_obj(
    base: dict[str, object],
    net_mode: str,
    driver: str,
    eps: tuple[ModelEndpoint, ...],
) -> HarnessConfig:
    return HarnessConfig(
        max_audit_attempts=int(base.get("max_audit_attempts", 3)),
        max_unit_roundtrips=int(base.get("max_unit_roundtrips", 3)),
        max_seam_roundtrips=int(base.get("max_seam_roundtrips", 2)),
        wheelhouse_dir=_opt_str(base.get("wheelhouse_dir")),
        endpoints=eps,
        network_mode=net_mode,
        network_allowlist=tuple(str(x) for x in base.get("network_allowlist", [])),
        room_driver=driver,
        target_venv=_opt_str(base.get("target_venv")),
        max_room_steps=int(base.get("max_room_steps", 20)),
        max_repo_read_bytes=int(base.get("max_repo_read_bytes", 262144)),
        http_timeout_sec=int(base.get("http_timeout_sec", 60)),
    )


def _resolve_config_base(data: dict[str, object]) -> dict[str, object]:
    for section in ("harness", "reharn"):
        sub = data.get(section)
        if isinstance(sub, dict):
            return sub
    return data


def parse_harness_config(toml_text: str) -> tuple[HarnessConfig, tuple[Finding, ...]]:
    try:
        data = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        return (_empty_config(), (_make_finding("CONFIG_TOML_INVALID", "reharn.toml", str(exc)),))
    findings: list[Finding] = list(_check_forbidden_policy_keys(data))
    base = _resolve_config_base(data)
    net_mode = str(base.get("network_mode", "offline"))
    if net_mode not in NETWORK_MODES:
        findings.append(_make_finding("CONFIG_INVALID_NETWORK_MODE", net_mode, f"Invalid mode: {net_mode}"))
    driver = str(base.get("room_driver", "bwrap"))
    if driver not in ROOM_DRIVERS:
        findings.append(_make_finding("CONFIG_INVALID_DRIVER", driver, f"Invalid driver: {driver}"))
    eps, ep_findings = _parse_endpoints_list(data, base)
    findings.extend(ep_findings)
    return (_build_harness_config_obj(base, net_mode, driver, eps), tuple(findings))


def _assemble_manifest(
    stage: str,
    role_spec: RoleSpec,
    work_dir: str,
    config: HarnessConfig,
    allowed_env: tuple[str, ...],
    mounts: tuple[SupplyMount, ...],
    enable_trace_fd: bool,
) -> RoomManifest:
    trace_fd: int | None = None
    if enable_trace_fd:
        trace_fd = 3
    return RoomManifest(
        stage, role_spec.role, role_spec.unit_id, work_dir,
        config.network_mode, config.network_allowlist, config.room_driver,
        allowed_env, mounts, role_spec.allowed_fns,
        config.max_room_steps, config.max_repo_read_bytes, trace_fd,
    )


def build_room_manifest(
    stage: str,
    role: str,
    unit_id: str | None,
    work_dir: str,
    config: HarnessConfig,
    allowed_env: tuple[str, ...],
    mounts: tuple[SupplyMount, ...],
    enable_trace_fd: bool,
) -> tuple[RoomManifest | None, tuple[Finding, ...]]:
    try:
        role_spec = role_contract_core.get_role_spec(role, stage, unit_id)
    except ValueError as exc:
        return (None, (_make_finding("MANIFEST_INVALID_ROLE", f"{role}/{stage}", str(exc)),))
    leak_findings = _check_api_key_leak(allowed_env, "MANIFEST_FORBIDDEN_API_KEY_ENV", "allowed_env")
    if leak_findings:
        return (None, leak_findings)
    manifest = _assemble_manifest(stage, role_spec, work_dir, config, allowed_env, mounts, enable_trace_fd)
    adm_findings = validate_room_admission(manifest, role_spec)
    if adm_findings:
        return (None, adm_findings)
    return (manifest, ())


def validate_room_admission(
    manifest: RoomManifest,
    role_spec: RoleSpec,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    if manifest.role != role_spec.role or manifest.stage != role_spec.stage or manifest.unit_id != role_spec.unit_id:
        findings.append(_make_finding("ADMISSION_ROLE_MISMATCH", manifest.role, "Manifest/RoleSpec mismatch"))
    findings.extend(_check_api_key_leak(manifest.allowed_env, "ADMISSION_API_KEY_LEAK", "allowed_env"))
    findings.extend(_check_manifest_fns(manifest, role_spec))
    if manifest.driver_name not in ROOM_DRIVERS:
        findings.append(_make_finding("ADMISSION_INVALID_DRIVER", manifest.driver_name, "Invalid driver"))
    if manifest.network_mode not in NETWORK_MODES:
        findings.append(_make_finding("ADMISSION_INVALID_NETWORK", manifest.network_mode, "Invalid network_mode"))
    findings.extend(_check_manifest_mounts(manifest.mounts))
    return tuple(findings)


def _identity_matches(call: SystemFnCall, manifest: RoomManifest) -> bool:
    return (call.role, call.stage, call.unit_id) == (manifest.role, manifest.stage, manifest.unit_id)


def _check_dispatch_auth(
    call: SystemFnCall,
    manifest: RoomManifest,
    role_spec: RoleSpec,
) -> tuple[SystemFnResult, None] | None:
    if not _identity_matches(call, manifest):
        return _reject_result(call, "DISPATCH_ROLE_MISMATCH", "Call identity does not match manifest")
    forbidden = role_contract_core.FORBIDDEN_AGENT_TOOLS
    if call.fn_name in forbidden or call.fn_name not in manifest.allowed_system_fns or call.fn_name not in role_spec.allowed_fns:
        return _reject_result(call, "DISPATCH_FORBIDDEN_FN", f"Forbidden or unauthorized fn: {call.fn_name}")
    return None


def _route_submit_handler(
    call: SystemFnCall,
    args: dict[str, object],
    room_artifacts: tuple[tuple[str, str], ...],
    adapter: LanguageAdapter | None,
    dispatch_ctx: DispatchContext,
) -> tuple[SystemFnResult | None, RoomEffect | None]:
    if call.fn_name == "submit_reconstruction_map":
        return _handle_submit_map(call, args, room_artifacts)
    if call.fn_name == "submit_unit_design":
        return _handle_submit_design(call, args, adapter, dispatch_ctx)
    if call.fn_name == "submit_unit_source":
        return _handle_submit_source(call, args, adapter, dispatch_ctx)
    if call.fn_name == "submit_audit_report":
        return _handle_submit_audit(call, args)
    return _reject_result(call, "DISPATCH_UNKNOWN_FN", f"Unknown fn: {call.fn_name}")


def _route_dispatch_handler(
    call: SystemFnCall,
    role_spec: RoleSpec,
    args: dict[str, object],
    room_artifacts: tuple[tuple[str, str], ...],
    adapter: LanguageAdapter | None,
    dispatch_ctx: DispatchContext,
) -> tuple[SystemFnResult | None, RoomEffect | None]:
    if call.fn_name in ("list_repo_tree", "read_repo_file", "run_unit_probe"):
        return (None, RoomEffect(call.call_id, call.fn_name, call.fn_name, call.args_json))
    if call.fn_name == "read_artifact":
        return _handle_read_artifact(call, role_spec, room_artifacts, args)
    return _route_submit_handler(call, args, room_artifacts, adapter, dispatch_ctx)


def dispatch_system_fn(
    call: SystemFnCall,
    manifest: RoomManifest,
    role_spec: RoleSpec,
    room_artifacts: tuple[tuple[str, str], ...],
    adapter: LanguageAdapter | None,
    dispatch_ctx: DispatchContext,
) -> tuple[SystemFnResult | None, RoomEffect | None]:
    denied = _check_dispatch_auth(call, manifest, role_spec)
    if denied is not None:
        return denied
    try:
        args = json.loads(call.args_json)
    except json.JSONDecodeError as exc:
        return _reject_result(call, "DISPATCH_INVALID_JSON", str(exc))
    return _route_dispatch_handler(call, role_spec, args, room_artifacts, adapter, dispatch_ctx)
