from __future__ import annotations

import json

from reharn.adapters.registry import get_language_adapter
from reharn.core.ir_core import (
    ChainLock,
    FactEnvelope,
    Finding,
    HarnessConfig,
    HumanCard,
    ModelEndpoint,
    PipelineState,
    ProbeContext,
    ProbeTrace,
    SpotTable,
    SupplyMount,
    SystemFnResult,
    TargetPolicy,
    UnitContract,
    UnitDiagnosisPackage,
    UnitSlice,
    compute_fingerprint,
    resolve_exit_code,
    seal_envelope,
)
from reharn.core.map_core import (
    parse_design_and_blind_suite,
    parse_ir_definitions,
    parse_structure_map,
    project_builder_orders,
    slice_unit_order,
    validate_unit_design_spec,
)
from reharn.core.map_to_env_core import verify_preserve_hashes
from reharn.core.pipeline_core import (
    plan_seam_roundtrip,
    route_cold_audit_outcome,
    route_unit_loop_outcome,
    verify_kp3_audit_seal,
)
from reharn.core.ports_core import LanguageAdapter
from reharn.core.room_core import build_room_manifest, parse_harness_config
from reharn.core.verify_core import parse_audit_report, verify_auditor_report
from reharn.core.zone_chain_core import (
    build_unit_diagnosis,
    classify_probe_fault,
    seal_chain_lock,
)
from reharn.units.repo_io import (
    apply_overlay_as_patch,
    load_config_text,
    read_repo_file_bounded,
    write_atomic_text,
    write_build_manifest,
)
from reharn.units.room_runner import run_clean_room_session, run_room_publish
from reharn.units.trust_store_io import (
    read_pipeline_state,
    read_surface_baseline,
    read_trust_file,
    read_verified_audit_receipt,
    resolve_trust_root,
    write_audit_receipt,
    write_pipeline_state,
)


def _extract_submitted(results: tuple[SystemFnResult, ...], fn_name: str) -> str | None:
    for res in reversed(results):
        if res.fn_name == fn_name and res.ok:
            return res.payload_json
    return None


def _fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope:
    finding = Finding(code, "BLOCKING", source, pointer, msg, "Resolve failure.")
    return seal_envelope(source, "system", (source,), (), (finding,))


def _find_endpoint(config: HarnessConfig, role: str) -> ModelEndpoint | None:
    for ep in config.endpoints:
        if ep.role == role:
            return ep
    return None


def _find_unit(units: tuple[UnitContract, ...], unit_id: str) -> UnitContract | None:
    for u in units:
        if u.unit_id == unit_id:
            return u
    return None


def _check_upstream_sealed(contract: UnitContract, state: PipelineState) -> tuple[str, ...]:
    sealed = dict(state.sealed_units)
    return tuple(dep for dep in contract.depends_on if dep not in sealed)


def _slice_to_json(unit_slice: UnitSlice) -> str:
    payload = {
        "unit_id": unit_slice.unit_contract.unit_id,
        "upstream_signatures": list(unit_slice.upstream_signatures),
        "ir_definitions": list(unit_slice.ir_definitions),
        "target_surfaces": [s.surface_id for s in unit_slice.target_surfaces],
        "slice_fp": unit_slice.slice_fp,
    }
    return json.dumps(payload, sort_keys=True)


def _diagnosis_to_json(pkg: UnitDiagnosisPackage) -> str:
    payload = {
        "unit_id": pkg.unit_id,
        "roundtrip": pkg.roundtrip,
        "fault_origin": pkg.fault_origin,
        "map_to_env_findings": [f.code for f in pkg.map_to_env_findings],
        "dark_spots": list(pkg.chain_lock.dark_spots),
        "raw_test_summary": pkg.raw_test_summary,
    }
    return json.dumps(payload, sort_keys=True)


def _replace_pair(
    pairs: tuple[tuple[str, str], ...],
    key: str,
    value: str,
) -> tuple[tuple[str, str], ...]:
    mapping = dict(pairs)
    mapping[key] = value
    return tuple(sorted(mapping.items()))


def _seal_unit_overlay(
    trust_root: str, repo_id: str, contract: UnitContract,
    source: str, state: PipelineState,
) -> PipelineState:
    unit_fp = compute_fingerprint(source.encode("utf-8"))
    write_atomic_text(f"{trust_root}/{repo_id}/overlay/{contract.file}", source)
    new_sealed = _replace_pair(state.sealed_units, contract.unit_id, unit_fp)
    manifest_path = f"{trust_root}/{repo_id}/overlay/.build_manifest.json"
    write_build_manifest(manifest_path, new_sealed, state.baseline_fp or "")
    return PipelineState(
        state.repo_id, state.legacy_root, state.target_root, state.baseline_fp,
        state.active_map_fp, state.kp1c_receipt_fp, state.kp2b_receipts,
        new_sealed, state.unit_roundtrips, state.seam_roundtrip_count,
        state.kp4_receipt_fp, state.pending_cards, state.reviewed_decisions,
    )


def _load_stage_inputs(
    legacy_root: str,
) -> tuple[str, str, HarnessConfig, PipelineState, str, tuple[Finding, ...]]:
    trust_root, repo_id = resolve_trust_root(legacy_root)
    config, cfg_f = parse_harness_config(load_config_text(legacy_root))
    state = read_pipeline_state(trust_root, repo_id)
    if cfg_f:
        return (trust_root, repo_id, config, state, "", cfg_f)
    map_text = read_repo_file_bounded(f"{trust_root}/{repo_id}", "structure_map.md", config.max_repo_read_bytes)
    return (trust_root, repo_id, config, state, map_text, ())


def _run_kp2_attempt(
    legacy_root: str,
    trust_root: str,
    repo_id: str,
    config: HarnessConfig,
    adapter: LanguageAdapter,
    contract: UnitContract,
    policy: TargetPolicy,
    unit_slice: UnitSlice,
    attempt: int,
) -> tuple[str, FactEnvelope, str]:
    arch_ep = _find_endpoint(config, "architect")
    aud_ep = _find_endpoint(config, "cold_auditor")
    if arch_ep is None or aud_ep is None:
        return ("human_card", _fail_envelope("KP2a", "KP2_NO_ENDPOINT", contract.unit_id, "Missing endpoints"), "")
    m2a, mf = build_room_manifest("KP2a", "architect", contract.unit_id, f"{trust_root}/{repo_id}", config, (), (), False)
    if m2a is None:
        return ("human_card", seal_envelope("KP2a", "system", ("KP2a",), (), mf), "")
    arts = (("unit_slice.json", _slice_to_json(unit_slice)),)
    _e, res_a, _t, _x = run_clean_room_session(m2a, arch_ep, None, arts, legacy_root, adapter, contract, policy, None, config.http_timeout_sec)
    design_payload = _extract_submitted(res_a, "submit_unit_design")
    if design_payload is None:
        return ("retry_architect", _fail_envelope("KP2a", "KP2A_NO_DESIGN", contract.unit_id, "No design"), "")
    return _audit_kp2_design(legacy_root, trust_root, repo_id, config, arch_ep, aud_ep, contract, unit_slice, design_payload, attempt)


def _persist_unit_design(
    trust_root: str, repo_id: str, unit_id: str,
    design_md: str, test_source: str,
) -> str:
    unit_dir = f"{trust_root}/repos/{repo_id}/units/{unit_id}"
    write_atomic_text(f"{unit_dir}/design.md", design_md)
    write_atomic_text(f"{unit_dir}/test_blind.py", test_source)
    return unit_dir


def _extract_test_source(parsed: dict[str, object]) -> str:
    if "test_source" in parsed:
        return str(parsed.get("test_source", ""))
    return str(parsed.get("test_blind_py", ""))


def _audit_kp2_design(
    legacy_root: str, trust_root: str, repo_id: str, config: HarnessConfig,
    arch_ep: ModelEndpoint, aud_ep: ModelEndpoint, contract: UnitContract,
    unit_slice: UnitSlice, design_payload: str, attempt: int,
) -> tuple[str, FactEnvelope, str]:
    parsed = json.loads(design_payload)
    design_md, test_source = str(parsed.get("design_md", "")), _extract_test_source(parsed)
    test_fp = str(parsed.get("test_fp", compute_fingerprint(test_source.encode("utf-8"))))
    _spec, suite = parse_design_and_blind_suite(contract.unit_id, unit_slice.slice_fp, design_md, test_source)
    _persist_unit_design(trust_root, repo_id, contract.unit_id, design_md, suite.test_source)
    m2b, mf = build_room_manifest("KP2b", "cold_auditor", contract.unit_id, f"{trust_root}/{repo_id}", config, (), (), False)
    if m2b is None:
        return ("human_card", seal_envelope("KP2b", "system", ("KP2b",), (), mf), "")
    arts = (("design.md", design_md), ("test_blind.py", suite.test_source))
    _e, res_b, _t, _x = run_clean_room_session(m2b, aud_ep, arch_ep.family, arts, legacy_root, None, contract, None, None, config.http_timeout_sec)
    audit_json = _extract_submitted(res_b, "submit_audit_report")
    if audit_json is None:
        return ("retry_architect", _fail_envelope("KP2b", "KP2B_NO_AUDIT", contract.unit_id, "No audit"), "")
    report = parse_audit_report(audit_json)
    fps = (("slice_fp", unit_slice.slice_fp), ("design_fp", compute_fingerprint(design_md.encode("utf-8"))), ("test_fp", test_fp))
    env, _dec = verify_auditor_report(report, arts, fps, arch_ep.family, aud_ep.family, ())
    verdict, _msg = route_cold_audit_outcome(report, attempt, config.max_audit_attempts)
    if verdict == "seal":
        return ("seal", env, audit_json)
    return (verdict, env, "")


def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id, config, state, map_text, errs = _load_stage_inputs(legacy_root)
    if errs:
        return (seal_envelope("KP2a", "system", ("config",), (), errs), "Invalid config")
    policy, _tier, _cut, surfaces, units = parse_structure_map(map_text)
    contract = _find_unit(units, unit_id)
    if contract is None:
        return (_fail_envelope("KP2a", "KP2A_UNKNOWN_UNIT", unit_id, "Unknown unit"), "Unknown unit")
    unit_slice = slice_unit_order(units, unit_id, parse_ir_definitions(map_text), surfaces)
    adapter = get_language_adapter(policy.lang)
    last_env = _fail_envelope("KP2a", "KP2_EXHAUSTED", unit_id, "Audit attempts exhausted")
    for attempt in range(1, config.max_audit_attempts + 1):
        verdict, last_env, audit_json = _run_kp2_attempt(
            legacy_root, trust_root, repo_id, config, adapter, contract, policy, unit_slice, attempt
        )
        if verdict == "seal":
            rfp = write_audit_receipt(trust_root, repo_id, "KP2b", unit_id, audit_json)
            new_state = _with_kp2b_receipt(state, unit_id, rfp)
            write_pipeline_state(trust_root, repo_id, new_state)
            return (last_env, f"KP2b sealed for {unit_id}")
        if verdict == "human_card":
            return (last_env, "Escalated to HumanCard")
    return (last_env, "KP2b exhausted")


def _with_kp2b_receipt(state: PipelineState, unit_id: str, rfp: str) -> PipelineState:
    return PipelineState(
        state.repo_id,
        state.legacy_root,
        state.target_root,
        state.baseline_fp,
        state.active_map_fp,
        state.kp1c_receipt_fp,
        _replace_pair(state.kp2b_receipts, unit_id, rfp),
        state.sealed_units,
        state.unit_roundtrips,
        state.seam_roundtrip_count,
        state.kp4_receipt_fp,
        state.pending_cards,
        state.reviewed_decisions,
    )


def _check_probe_pass(trace: ProbeTrace | None, contract: UnitContract) -> tuple[bool, str]:
    if trace is None:
        return (False, "environment_error")
    origin = classify_probe_fault(trace, contract.file, f"units/{contract.unit_id}/test_blind.py")
    passed = trace.exit_code == 0 and trace.cases_failed == 0 and origin == "none" and not trace.internal_mock
    return (passed, origin)


def _build_blind_projection_art(contract: UnitContract, design_md: str) -> tuple[tuple[str, str], ...]:
    spec, _suite = parse_design_and_blind_suite(contract.unit_id, "kp3", design_md, "")
    proj = project_builder_orders(spec, design_md, contract.public_signatures)
    payload = json.dumps({"unit_id": proj.unit_id, "design_md": proj.design_md, "upstream_signatures": list(proj.upstream_signatures)})
    return (("builder_projection.json", payload),)


def _module_from_file(rel_file: str) -> str:
    norm = rel_file.replace("\\", "/")
    if norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _build_kp3_probe_ctx(
    trust_root: str, repo_id: str, config: HarnessConfig,
    contract: UnitContract, design_md: str, test_source: str,
) -> ProbeContext:
    _spec, suite = parse_design_and_blind_suite(contract.unit_id, "kp3", design_md, test_source)
    overlay_root = f"{trust_root}/{repo_id}/overlay"
    mounts = (SupplyMount(kind="overlay_ro", source_path=overlay_root, target_path=overlay_root, read_only=True),)
    return ProbeContext(
        unit_id=contract.unit_id,
        unit_file=contract.file,
        unit_module=_module_from_file(contract.file),
        overlay_root=overlay_root,
        blind_suite=suite,
        ro_mounts=mounts,
        allowed_env=contract.allowed_env,
        target_venv=config.target_venv,
        timeout_sec=config.http_timeout_sec,
    )


def _run_kp3_round(
    legacy_root: str, trust_root: str, repo_id: str, config: HarnessConfig,
    adapter: LanguageAdapter, contract: UnitContract, policy: TargetPolicy,
    state: PipelineState, roundtrip: int,
) -> tuple[str, FactEnvelope, str]:
    b_ep = _find_endpoint(config, "code_builder")
    if b_ep is None:
        return ("halt_environment_error", _fail_envelope("KP3", "KP3_NO_ENDPOINT", contract.unit_id, "Missing endpoint"), "")
    manifest, mf = build_room_manifest("KP3", "code_builder", contract.unit_id, f"{trust_root}/{repo_id}", config, contract.allowed_env, (), True)
    if manifest is None:
        return ("halt_environment_error", seal_envelope("KP3", "system", ("KP3",), (), mf), "")
    unit_rel = f"repos/{repo_id}/units/{contract.unit_id}"
    design_md = read_trust_file(trust_root, f"{unit_rel}/design.md")
    test_source = read_trust_file(trust_root, f"{unit_rel}/test_blind.py")
    arts = _build_blind_projection_art(contract, design_md)
    probe_ctx = _build_kp3_probe_ctx(trust_root, repo_id, config, contract, design_md, test_source)
    _e, results, trace, _x = run_clean_room_session(manifest, b_ep, None, arts, legacy_root, adapter, contract, policy, probe_ctx, config.http_timeout_sec)
    source = _extract_submitted(results, "submit_unit_source")
    passed, origin = _check_probe_pass(trace, contract)
    action, _msg = route_unit_loop_outcome(passed and source is not None, origin, roundtrip, config.max_unit_roundtrips)
    if action == "seal" and source is not None:
        write_pipeline_state(trust_root, repo_id, _seal_unit_overlay(trust_root, repo_id, contract, source, state))
        return ("seal", seal_envelope("KP3", "system", ("KP3", contract.unit_id), (), ()), source)
    return (action, _fail_envelope("KP3", f"KP3_{action.upper()}", contract.unit_id, origin), "")


def _verify_kp2b_present(trust_root: str, repo_id: str, unit_id: str, state: PipelineState) -> tuple[bool, str]:
    rfp = dict(state.kp2b_receipts).get(unit_id)
    if not rfp:
        return (False, "missing KP2b receipt")
    try:
        raw = read_verified_audit_receipt(trust_root, repo_id, "KP2b", unit_id, rfp)
        report = parse_audit_report(raw)
        fps = dict(report.target_fingerprints)
        return verify_kp3_audit_seal(fps.get("slice_fp", ""), fps.get("design_fp", ""), fps.get("test_fp", ""), report)
    except (OSError, ValueError) as exc:
        return (False, str(exc))


def _check_kp3_ready(
    trust_root: str, repo_id: str, unit_id: str,
    units: tuple[UnitContract, ...], state: PipelineState,
) -> tuple[UnitContract | None, FactEnvelope | None, str]:
    contract = _find_unit(units, unit_id)
    if contract is None:
        return (None, _fail_envelope("KP3", "KP3_UNKNOWN_UNIT", unit_id, "Unknown unit"), "Unknown unit")
    missing = _check_upstream_sealed(contract, state)
    if missing:
        return (None, _fail_envelope("KP3", "KP3_UNSEALED_DEPS", unit_id, f"Missing deps: {missing}"), "Unsealed deps")
    ok_seal, seal_msg = _verify_kp2b_present(trust_root, repo_id, unit_id, state)
    if not ok_seal:
        return (None, _fail_envelope("KP3", "KP3_BAD_SEAL", unit_id, seal_msg), seal_msg)
    return (contract, None, "")


def _run_kp3_loop(
    legacy_root: str, trust_root: str, repo_id: str, config: HarnessConfig,
    adapter: LanguageAdapter, contract: UnitContract, policy: TargetPolicy,
    state: PipelineState,
) -> tuple[FactEnvelope, str]:
    last_env = _fail_envelope("KP3", "KP3_EXHAUSTED", contract.unit_id, "Roundtrips exhausted")
    for rt in range(config.max_unit_roundtrips + 1):
        action, last_env, _src = _run_kp3_round(legacy_root, trust_root, repo_id, config, adapter, contract, policy, state, rt)
        if action == "seal":
            return (last_env, f"unit {contract.unit_id} sealed")
        if action in ("human_card", "halt_environment_error"):
            return (last_env, f"KP3 stopped: {action}")
    return (last_env, "KP3 roundtrips exhausted")


def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id, config, state, map_text, errs = _load_stage_inputs(legacy_root)
    if errs:
        return (seal_envelope("KP3", "system", ("config",), (), errs), "Invalid config")
    policy, _tier, _cut, _surf, units = parse_structure_map(map_text)
    contract, err_env, err_msg = _check_kp3_ready(trust_root, repo_id, unit_id, units, state)
    if err_env is not None:
        return (err_env, err_msg)
    if contract is None:
        return (_fail_envelope("KP3", "KP3_UNKNOWN_UNIT", unit_id, "Unknown unit"), "Unknown unit")
    adapter = get_language_adapter(policy.lang)
    return _run_kp3_loop(legacy_root, trust_root, repo_id, config, adapter, contract, policy, state)


def _run_kp4_audit(
    legacy_root: str,
    trust_root: str,
    repo_id: str,
    config: HarnessConfig,
    diff_text: str,
) -> tuple[FactEnvelope, str]:
    aud_ep = _find_endpoint(config, "overall_auditor")
    b_ep = _find_endpoint(config, "code_builder")
    if aud_ep is None or b_ep is None:
        return (_fail_envelope("KP4", "KP4_NO_ENDPOINT", "overall_auditor", "Missing endpoints"), "")
    manifest, mf = build_room_manifest("KP4", "overall_auditor", None, f"{trust_root}/{repo_id}", config, (), (), False)
    if manifest is None:
        return (seal_envelope("KP4", "system", ("KP4",), (), mf), "")
    arts = (("patch.diff", diff_text),)
    _e, results, _t, _x = run_clean_room_session(manifest, aud_ep, b_ep.family, arts, legacy_root, None, None, None, None, config.http_timeout_sec)
    audit_json = _extract_submitted(results, "submit_audit_report")
    if audit_json is None:
        return (_fail_envelope("KP4", "KP4_NO_AUDIT", "submit_audit_report", "No KP4 audit"), "")
    report = parse_audit_report(audit_json)
    diff_fp = compute_fingerprint(diff_text.encode("utf-8"))
    env, _dec = verify_auditor_report(report, arts, (("diff_fp", diff_fp),), b_ep.family, aud_ep.family, ())
    return (env, audit_json)


def _save_kp4_state(
    trust_root: str, repo_id: str, state: PipelineState,
    target_root: str, audit_json: str,
) -> None:
    rfp = write_audit_receipt(trust_root, repo_id, "KP4", "system", audit_json)
    new_state = PipelineState(
        state.repo_id, state.legacy_root, target_root, state.baseline_fp, state.active_map_fp,
        state.kp1c_receipt_fp, state.kp2b_receipts, state.sealed_units, state.unit_roundtrips,
        state.seam_roundtrip_count, rfp, state.pending_cards, state.reviewed_decisions,
    )
    write_pipeline_state(trust_root, repo_id, new_state)


def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id, config, state, map_text, errs = _load_stage_inputs(legacy_root)
    if errs:
        return (seal_envelope("KP4", "system", ("config",), (), errs), "Invalid config")
    policy, _tier, cut_plan, _surf, _units = parse_structure_map(map_text)
    patch_res = apply_overlay_as_patch(legacy_root, f"{trust_root}/{repo_id}/overlay", target_root, cut_plan)
    if not patch_res.preserve_verified:
        return (_fail_envelope("KP4", "KP4_PRESERVE_FAIL", target_root, "Preserve hash mismatch"), "Preserve failed")
    adapter = get_language_adapter(policy.lang)
    steps = adapter.build_publish_steps(target_root, "surface_tests", config.wheelhouse_dir, config.target_venv, policy)
    manifest, mf = build_room_manifest("KP4", "overall_auditor", None, target_root, config, ("PATH",), (), False)
    if manifest is None:
        return (seal_envelope("KP4", "system", ("KP4",), (), mf), "Manifest rejected")
    pub = run_room_publish(manifest, steps, config.http_timeout_sec)
    if not pub.passed:
        return (_fail_envelope("KP4", "KP4_PUBLISH_FAIL", target_root, pub.summary), "Publish gate failed")
    audit_env, audit_json = _run_kp4_audit(legacy_root, trust_root, repo_id, config, patch_res.diff_text)
    if resolve_exit_code((audit_env,)) != 0:
        return (audit_env, "KP4 cold audit failed")
    _save_kp4_state(trust_root, repo_id, state, target_root, audit_json)
    return (seal_envelope("KP4", "system", ("KP4", "publish", "audit"), (), ()), "KP4 PASS")


def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id = resolve_trust_root(legacy_root)
    state = read_pipeline_state(trust_root, repo_id)
    summary = (
        f"repo_id={state.repo_id} baseline_fp={state.baseline_fp} "
        f"active_map_fp={state.active_map_fp} kp1c={state.kp1c_receipt_fp} "
        f"sealed_units={len(state.sealed_units)} pending_cards={len(state.pending_cards)}"
    )
    return (seal_envelope("status", "system", ("pipeline_state",), (), ()), summary)
