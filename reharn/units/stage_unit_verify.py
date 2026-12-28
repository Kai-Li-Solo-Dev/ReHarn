from __future__ import annotations

import dataclasses
import json
import secrets

from reharn.adapters import registry as adapter_registry
from reharn.core import (
    ir_core,
    map_core,
    map_to_env_core,
    pipeline_core,
    role_contract_core,
    room_core,
    verify_core,
    zone_chain_core,
)
from reharn.core.ir_core import (
    AuditReport,
    BuilderProjection,
    ChainLock,
    FactEnvelope,
    Finding,
    HarnessConfig,
    HumanCard,
    LinkGraph,
    ModelEndpoint,
    PatchApplyResult,
    PipelineState,
    ProbeContext,
    ProbeTrace,
    PublicSurfaceDiff,
    PublicSurfaceInventory,
    PublishResult,
    RepoCutPlan,
    RepoSnapshot,
    SpotTable,
    SupplyMount,
    SurfaceEntry,
    SystemFnResult,
    TargetPolicy,
    TestDiscoveryPlan,
    UncheckedItem,
    UnitContract,
    UnitDiagnosisPackage,
    UnitSlice,
)
from reharn.core.ports_core import (
    LanguageAdapter,
    SandboxDriver,
    TestSupply,
    ToolchainSupply,
)
from reharn.units import repo_io, room_runner, trust_store_io


@dataclasses.dataclass(frozen=True)
class _Kp2Ctx:
    legacy_root: str
    trust_root: str
    repo_id: str
    layout: dict[str, str]
    config: HarnessConfig
    contract: UnitContract
    policy: TargetPolicy
    unit_slice: UnitSlice
    map_text: str
    adapter: LanguageAdapter
    arch_ep: ModelEndpoint
    aud_ep: ModelEndpoint


@dataclasses.dataclass(frozen=True)
class _Kp3Eval:
    passed: bool
    origin: str
    chain_lock: ChainLock
    findings: tuple[Finding, ...]
    source: str
    raw_summary: str


@dataclasses.dataclass(frozen=True)
class _Kp4Ctx:
    legacy_root: str
    trust_root: str
    repo_id: str
    layout: dict[str, str]
    target_root: str
    config: HarnessConfig
    state: PipelineState
    policy: TargetPolicy
    cut_plan: RepoCutPlan
    surfaces: tuple[SurfaceEntry, ...]
    units: tuple[UnitContract, ...]
    adapter: LanguageAdapter
    driver: SandboxDriver
    patch_res: PatchApplyResult
    target_snap: RepoSnapshot
    baseline_json: str | None


def _extract_submitted(results: tuple[SystemFnResult, ...], fn_name: str) -> str | None:
    for res in reversed(results):
        if res.fn_name == fn_name and res.ok is True:
            return res.payload_json
    return None


def _fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope:
    finding = Finding(code, "BLOCKING", "system", pointer, msg, "")
    return ir_core.seal_envelope(source, "system", (source,), (), (finding,))


def _find_endpoint(endpoints: tuple[ModelEndpoint, ...], role: str) -> ModelEndpoint | None:
    for ep in endpoints:
        if ep.role == role:
            return ep
    return None


def _find_unit(units: tuple[UnitContract, ...], unit_id: str) -> UnitContract | None:
    for unit in units:
        if unit.unit_id == unit_id:
            return unit
    return None


def _module_from_file(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _check_upstream_sealed(contract: UnitContract, state: PipelineState) -> tuple[str, ...]:
    sealed = dict(state.sealed_units)
    return tuple(dep for dep in contract.depends_on if dep not in sealed)


def _slice_to_json(unit_slice: UnitSlice) -> str:
    return json.dumps(dataclasses.asdict(unit_slice), sort_keys=True)


def _projection_to_json(proj: BuilderProjection) -> str:
    return json.dumps(dataclasses.asdict(proj), sort_keys=True)


def _diagnosis_to_json(pkg: UnitDiagnosisPackage) -> str:
    return json.dumps(dataclasses.asdict(pkg), sort_keys=True)


def _parse_json_obj(raw_json: str | None) -> dict[str, object] | None:
    if raw_json is None or raw_json.strip() == "":
        return None
    try:
        data = json.loads(raw_json)
    except ValueError:
        return None
    if isinstance(data, dict):
        return data
    return None


def _parse_design_payload(payload_json: str) -> tuple[str, str]:
    data = _parse_json_obj(payload_json)
    if data is None:
        return ("", "")
    design_md = str(data.get("design_md", ""))
    test_source = str(data.get("test_blind_py", ""))
    if not test_source:
        test_source = str(data.get("test_source", ""))
    return (design_md, test_source)


def _parse_source_payload(payload_json: str) -> str:
    data = _parse_json_obj(payload_json)
    if data is None:
        return ""
    src = str(data.get("source", ""))
    if src:
        return src
    return str(data.get("unit_source", ""))


def _pairs_from_raw(raw: object) -> tuple[tuple[str, str], ...] | None:
    if isinstance(raw, dict):
        return tuple(sorted((str(k), str(v)) for k, v in raw.items()))
    if not isinstance(raw, list):
        return None
    out: list[tuple[str, str]] = []
    for item in raw:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            return None
        out.append((str(item[0]), str(item[1])))
    return tuple(sorted(out))


def _parse_manifest_entries(raw_json: str) -> tuple[tuple[str, str], ...] | None:
    data = _parse_json_obj(raw_json)
    if data is None:
        return None
    raw = data.get("file_hashes")
    if raw is None:
        raw = data.get("files")
    if raw is None:
        return None
    return _pairs_from_raw(raw)


def _parse_baseline_inventory(baseline_json: str | None) -> PublicSurfaceInventory | None:
    data = _parse_json_obj(baseline_json)
    if data is None:
        return None
    inv = data.get("public_inventory")
    if not isinstance(inv, dict):
        return None
    sigs = _pairs_from_raw(inv.get("signatures", ()))
    clis = _pairs_from_raw(inv.get("cli_scripts", ()))
    if sigs is None or clis is None:
        return None
    exports = tuple(str(x) for x in inv.get("exports", ()))
    env_keys = tuple(str(x) for x in inv.get("env_keys", ()))
    return PublicSurfaceInventory(exports, sigs, clis, env_keys)


def _parse_baseline_test_count(baseline_json: str | None) -> int:
    data = _parse_json_obj(baseline_json)
    if data is None:
        return 0
    raw = data.get("baseline_test_count", 0)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return 0
    return raw


def _collect_test_config_texts(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    names = ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini")
    out: list[tuple[str, str]] = []
    for rel_path, content in files:
        base = rel_path.replace("\\", "/").rsplit("/", 1)[-1]
        if base in names:
            out.append((rel_path, content))
    return tuple(out)


def _merge_mounts(*groups: tuple[SupplyMount, ...]) -> tuple[SupplyMount, ...]:
    seen: set[tuple[str, str, str, bool]] = set()
    merged: list[SupplyMount] = []
    for group in groups:
        for mount in group:
            key = (mount.kind, mount.source_path, mount.target_path, mount.read_only)
            if key not in seen:
                seen.add(key)
                merged.append(mount)
    return tuple(merged)


def _replace_pair(pairs: tuple[tuple[str, str], ...], key: str, value: str) -> tuple[tuple[str, str], ...]:
    mapping = dict(pairs)
    mapping[key] = value
    return tuple(sorted(mapping.items()))


def _append_event(layout: dict[str, str], stage: str, detail: str) -> None:
    payload = json.dumps({"stage": stage, "detail": detail}, sort_keys=True)
    trust_store_io.append_audit_event(layout["events_log"], payload)


def _load_map_text(layout: dict[str, str], max_bytes: int) -> tuple[str, tuple[Finding, ...]]:
    try:
        text = repo_io.read_repo_file_bounded(layout["repo_dir"], "structure_map.md", max_bytes)
        return (text, ())
    except (FileNotFoundError, OSError, ValueError) as exc:
        return ("", (Finding("STAGE_MAP_READ_ERROR", "BLOCKING", "system", layout["structure_map"], str(exc), ""),))


def _load_stage_context(
    legacy_root: str, unit_id: str | None,
) -> tuple[str, str, dict[str, str], HarnessConfig | None, PipelineState | None, str, tuple[Finding, ...]]:
    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id))
    try:
        cfg_text = repo_io.load_config_text(legacy_root)
    except (OSError, ValueError) as exc:
        return (trust_root, repo_id, layout, None, None, "", (Finding("STAGE_CONFIG_ERROR", "BLOCKING", "system", "reharn.toml", str(exc), ""),))
    config, cfg_f = room_core.parse_harness_config(cfg_text)
    if cfg_f:
        return (trust_root, repo_id, layout, None, None, "", cfg_f)
    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
    map_text, map_f = _load_map_text(layout, config.max_repo_read_bytes)
    return (trust_root, repo_id, layout, config, state, map_text, map_f)


def _kp2a_findings(
    ctx: _Kp2Ctx, design_md: str, test_source: str,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    if not design_md.strip():
        findings.append(Finding("KP2A_EMPTY_DESIGN", "BLOCKING", ctx.contract.unit_id, ctx.layout["design_md"], "Empty design_md", ""))
    if not test_source.strip():
        findings.append(Finding("KP2A_EMPTY_TEST_BLIND", "BLOCKING", ctx.contract.unit_id, ctx.layout["test_blind_py"], "Empty test_blind.py", ""))
    if findings:
        return tuple(findings)
    spec, suite = map_core.parse_design_and_blind_suite(ctx.contract.unit_id, ctx.unit_slice.slice_fp, design_md, test_source)
    findings.extend(map_core.validate_unit_design_spec(ctx.contract, spec, suite))
    mods = (ctx.contract.file, _module_from_file(ctx.contract.file))
    ast_f = ctx.adapter.validate_blind_test_ast(test_source, mods, ctx.contract.allowed_env)
    findings.extend(ast_f)
    return tuple(findings)


def _seal_kp2a_result(ctx: _Kp2Ctx, design_md: str, test_source: str, findings: tuple[Finding, ...]) -> FactEnvelope:
    scope = (ctx.contract.unit_id, ctx.layout["design_md"], ctx.layout["test_blind_py"])
    gate = ir_core.seal_envelope("unit_design", "system", scope, (), findings)
    trans = pipeline_core.evaluate_kp_transition("KP2a", (gate,))
    if ir_core.resolve_exit_code((trans,)) == 0:
        repo_io.write_atomic_text(ctx.layout["design_md"], design_md)
        repo_io.write_atomic_text(ctx.layout["test_blind_py"], test_source)
    return trans


def _run_kp2a_step(ctx: _Kp2Ctx, extra_artifacts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str, str]:
    repo_io.write_atomic_text(ctx.layout["unit_dir"] + "/.ready", "")
    manifest, mf = room_core.build_room_manifest("KP2a", "architect", ctx.contract.unit_id, ctx.layout["unit_dir"], ctx.config, (), (), False)
    if manifest is None:
        return (pipeline_core.evaluate_kp_transition("KP2a", (ir_core.seal_envelope("unit_design", "system", (ctx.contract.unit_id,), (), mf),)), "", "")
    arts = (("unit_slice.json", _slice_to_json(ctx.unit_slice)), ("structure_map.md", ctx.map_text)) + extra_artifacts
    _e, results, _t, _x = room_runner.run_clean_room_session(manifest, ctx.arch_ep, None, arts, ctx.legacy_root, ctx.adapter, ctx.contract, ctx.policy, None, ctx.config.http_timeout_sec)
    payload_json = _extract_submitted(results, "submit_unit_design")
    if payload_json is None:
        return (pipeline_core.evaluate_kp_transition("KP2a", (_fail_envelope("unit_design", "KP2A_NO_DESIGN", ctx.contract.unit_id, "No design submitted"),)), "", "")
    design_md, test_source = _parse_design_payload(payload_json)
    return (_seal_kp2a_result(ctx, design_md, test_source, _kp2a_findings(ctx, design_md, test_source)), design_md, test_source)


def _eval_kp2b_report(
    ctx: _Kp2Ctx, arts: tuple[tuple[str, str], ...], design_md: str, test_source: str, audit_json: str,
) -> tuple[FactEnvelope, AuditReport | None]:
    try:
        report = verify_core.parse_audit_report(audit_json)
    except ValueError as exc:
        return (pipeline_core.evaluate_kp_transition("KP2b", (_fail_envelope("cold_unit_audit", "KP2B_BAD_AUDIT", ctx.contract.unit_id, str(exc)),)), None)
    d_fp = ir_core.compute_fingerprint(design_md.encode("utf-8"))
    t_fp = ir_core.compute_fingerprint(test_source.encode("utf-8"))
    fps = (("slice_fp", ctx.unit_slice.slice_fp), ("design_fp", d_fp), ("test_fp", t_fp))
    audit_env, _dec = verify_core.verify_auditor_report(report, arts, fps, ctx.arch_ep.family, ctx.aud_ep.family, ())
    findings = list(audit_env.findings)
    if report.verdict.upper() != "PASS":
        findings.append(Finding("KP2B_AUDIT_REJECTED", "BLOCKING", ctx.contract.unit_id, "KP2b", f"Verdict: {report.verdict}", ""))
    gate = ir_core.seal_envelope("cold_unit_audit", "system", (ctx.contract.unit_id, "KP2b"), audit_env.unchecked_scope, tuple(findings))
    return (pipeline_core.evaluate_kp_transition("KP2b", (gate,)), report)


def _run_kp2b_step(ctx: _Kp2Ctx, design_md: str, test_source: str) -> tuple[FactEnvelope, AuditReport | None, str | None]:
    manifest, mf = room_core.build_room_manifest("KP2b", "cold_auditor", ctx.contract.unit_id, ctx.layout["unit_dir"], ctx.config, (), (), False)
    if manifest is None:
        return (pipeline_core.evaluate_kp_transition("KP2b", (ir_core.seal_envelope("cold_unit_audit", "system", (ctx.contract.unit_id,), (), mf),)), None, None)
    arts = (("unit_slice.json", _slice_to_json(ctx.unit_slice)), ("design.md", design_md), ("test_blind.py", test_source))
    _e, results, _t, _x = room_runner.run_clean_room_session(manifest, ctx.aud_ep, ctx.arch_ep.family, arts, ctx.legacy_root, None, ctx.contract, None, None, ctx.config.http_timeout_sec)
    audit_json = _extract_submitted(results, "submit_audit_report")
    if audit_json is None:
        return (pipeline_core.evaluate_kp_transition("KP2b", (_fail_envelope("cold_unit_audit", "KP2B_NO_AUDIT", ctx.contract.unit_id, "No audit submitted"),)), None, None)
    trans, report = _eval_kp2b_report(ctx, arts, design_md, test_source, audit_json)
    return (trans, report, audit_json)


def _with_card(state: PipelineState, card: HumanCard) -> PipelineState:
    cards = verify_core.build_human_cards(state.pending_cards + (card,))
    return dataclasses.replace(state, pending_cards=cards)


def _accept_kp2b(ctx: _Kp2Ctx, state: PipelineState, audit_json: str) -> PipelineState:
    rfp = trust_store_io.write_audit_receipt(ctx.trust_root, ctx.repo_id, "KP2b", ctx.contract.unit_id, audit_json)
    new_state = dataclasses.replace(state, kp2b_receipts=_replace_pair(state.kp2b_receipts, ctx.contract.unit_id, rfp))
    trust_store_io.write_pipeline_state(ctx.trust_root, ctx.repo_id, new_state)
    _append_event(ctx.layout, "KP2b", f"sealed {ctx.contract.unit_id}")
    return new_state


def _make_kp2_ctx(
    legacy_root: str, trust_root: str, repo_id: str, layout: dict[str, str],
    config: HarnessConfig, contract: UnitContract, policy: TargetPolicy,
    unit_slice: UnitSlice, map_text: str, adapter: LanguageAdapter,
) -> tuple[_Kp2Ctx | None, FactEnvelope | None]:
    arch_ep = _find_endpoint(config.endpoints, "architect")
    aud_ep = _find_endpoint(config.endpoints, "cold_auditor")
    if arch_ep is None or aud_ep is None:
        return (None, _fail_envelope("KP2a", "KP2_NO_ENDPOINT", contract.unit_id, "Missing architect or cold_auditor endpoint"))
    ok_div, div_msg = role_contract_core.verify_cross_model_diversity(arch_ep.family, aud_ep.family)
    if not ok_div:
        return (None, _fail_envelope("KP2b", "KP2_DIVERSITY_FAIL", contract.unit_id, div_msg))
    return (_Kp2Ctx(legacy_root, trust_root, repo_id, layout, config, contract, policy, unit_slice, map_text, adapter, arch_ep, aud_ep), None)


def _kp2_extras(diagnosis_json: str | None, feedback: str | None) -> tuple[tuple[str, str], ...]:
    items: list[tuple[str, str]] = []
    if diagnosis_json is not None:
        items.append(("diagnosis.json", diagnosis_json))
    if feedback is not None:
        items.append(("audit_feedback.json", feedback))
    return tuple(items)


def _check_kp2_endpoints(
    ctx: _Kp2Ctx,
) -> tuple[ModelEndpoint | None, ModelEndpoint | None, FactEnvelope | None]:
    arch_ep = ctx.arch_ep
    aud_ep = ctx.aud_ep
    if arch_ep is None or aud_ep is None:
        return (None, None, _fail_envelope("KP2a", "KP2_NO_ENDPOINT", ctx.contract.unit_id, "Missing architect or cold_auditor endpoint"))
    ok_div, div_msg = role_contract_core.verify_cross_model_diversity(arch_ep.family, aud_ep.family)
    if not ok_div:
        return (None, None, _fail_envelope("KP2b", "KP2_DIVERSITY_FAIL", ctx.contract.unit_id, div_msg))
    return (arch_ep, aud_ep, None)


def _kp2_handle_outcome(
    ctx: _Kp2Ctx, state: PipelineState, last_env: FactEnvelope,
    report: AuditReport, audit_json: str, attempt: int,
) -> tuple[bool, FactEnvelope, PipelineState, str]:
    action, reason = pipeline_core.route_cold_audit_outcome(report, attempt, ctx.config.max_audit_attempts)
    if ir_core.resolve_exit_code((last_env,)) == 0 and action in ("seal", "accept", "pass", "proceed"):
        return (True, last_env, _accept_kp2b(ctx, state, audit_json), f"KP2b sealed for {ctx.contract.unit_id}")
    if action in ("retry", "retry_architect"):
        return (False, last_env, state, audit_json)
    card = HumanCard(f"kp2b:{ctx.contract.unit_id}", ctx.contract.unit_id, ("Fix design", "Abort"), ctx.contract.file, reason)
    new_state = _with_card(state, card)
    trust_store_io.write_pipeline_state(ctx.trust_root, ctx.repo_id, new_state)
    return (True, last_env, new_state, reason)


def _kp2_run_one_attempt(
    ctx: _Kp2Ctx, state: PipelineState, diagnosis_json: str | None,
    feedback: str | None, attempt: int,
) -> tuple[bool, FactEnvelope, PipelineState, str]:
    kp2a_env, d_md, t_src = _run_kp2a_step(ctx, _kp2_extras(diagnosis_json, feedback))
    if ir_core.resolve_exit_code((kp2a_env,)) != 0:
        return (True, kp2a_env, state, "KP2a failed")
    last_env, report, audit_json = _run_kp2b_step(ctx, d_md, t_src)
    if report is None or audit_json is None:
        return (True, last_env, state, "KP2b failed")
    return _kp2_handle_outcome(ctx, state, last_env, report, audit_json, attempt)


def _run_kp2_cycle(ctx: _Kp2Ctx, state: PipelineState, diagnosis_json: str | None) -> tuple[FactEnvelope, PipelineState, str]:
    _arch, _aud, ep_err = _check_kp2_endpoints(ctx)
    if ep_err is not None:
        return (ep_err, state, "KP2 endpoint check failed")
    feedback: str | None = None
    last_env = _fail_envelope("KP2a", "KP2_EXHAUSTED", ctx.contract.unit_id, "Audit attempts exhausted")
    for attempt in range(1, ctx.config.max_audit_attempts + 1):
        done, last_env, state, msg = _kp2_run_one_attempt(ctx, state, diagnosis_json, feedback, attempt)
        if done:
            return (last_env, state, msg)
        feedback = msg
    return (last_env, state, "KP2b exhausted")


def _seal_unit_overlay(
    trust_root: str, repo_id: str, layout: dict[str, str],
    contract: UnitContract, source: str, state: PipelineState,
) -> PipelineState:
    unit_fp = ir_core.compute_fingerprint(source.encode("utf-8"))
    dest = layout["overlay_dir"] + "/" + contract.file.lstrip("/")
    repo_io.write_atomic_text(dest, source)
    overlay_snap = repo_io.read_repo_snapshot(layout["overlay_dir"], None)
    baseline_fp = state.baseline_fp
    if baseline_fp is None:
        baseline_fp = ""
    repo_io.write_build_manifest(layout["build_manifest"], overlay_snap.file_hashes, baseline_fp)
    new_sealed = _replace_pair(state.sealed_units, contract.unit_id, unit_fp)
    new_state = dataclasses.replace(state, sealed_units=new_sealed)
    trust_store_io.write_pipeline_state(trust_root, repo_id, new_state)
    _append_event(layout, "KP3", f"sealed {contract.unit_id}")
    return new_state


def _trace_summary_ok(trace: ProbeTrace | None) -> bool:
    if trace is None:
        return False
    return trace.exit_code == 0 and trace.cases_failed == 0 and trace.fault_origin == "none"


def _classify_trace_pair(
    trace: ProbeTrace | None, unit_file: str, test_file: str,
) -> tuple[tuple[ProbeTrace, ...], str]:
    if trace is None:
        return ((), "environment_error")
    origin = zone_chain_core.classify_probe_fault(trace, unit_file, test_file)
    return ((trace,), origin)


def _evaluate_kp3_submission(
    unit_source: str, contract: UnitContract, policy: TargetPolicy,
    adapter: LanguageAdapter, trace: ProbeTrace | None, test_file: str,
) -> tuple[bool, str, ChainLock, tuple[Finding, ...]]:
    if not unit_source.strip():
        return (False, "unit_under_test", zone_chain_core.seal_chain_lock(SpotTable(()), ()), (Finding("KP3_NO_SOURCE", "BLOCKING", contract.unit_id, contract.file, "Empty unit source", ""),))
    files = ((contract.file, unit_source),)
    spots, metrics, loads, map_f = adapter.parse_and_map(files, ((contract.file, contract.allowed_meta_imports),), policy)
    cmp_f = map_to_env_core.check_complexity_and_purity(metrics, loads, contract, policy)
    env_f = map_to_env_core.verify_static_env((contract,), adapter.extract_static_env(files, tuple((contract.file, k) for k in contract.allowed_env)))
    traces, origin = _classify_trace_pair(trace, contract.file, test_file)
    lock = zone_chain_core.seal_chain_lock(spots, traces)
    all_f = map_f + cmp_f + env_f + zone_chain_core.verify_zero_dark_and_mocks(lock, spots)
    passed = _trace_summary_ok(trace) and not all_f
    if not passed and origin == "none":
        origin = "unit_under_test"
    return (passed, origin, lock, all_f)


def _check_kp1c_report(report: AuditReport, actual_map_fp: str) -> FactEnvelope | None:
    if report.verdict.upper() != "PASS":
        return _fail_envelope("KP1c", "KP1C_RECEIPT_MISSING_OR_INVALID", "KP1c", f"KP1c verdict: {report.verdict}")
    if dict(report.target_fingerprints).get("structure_map.md") != actual_map_fp:
        return _fail_envelope("KP1c", "KP1C_RECEIPT_MISSING_OR_INVALID", "KP1c", "KP1c structure_map.md fingerprint mismatch")
    return None


def _verify_kp1c_gate(
    trust_root: str, repo_id: str, state: PipelineState, actual_map_fp: str,
) -> FactEnvelope | None:
    if not state.kp1c_receipt_fp or state.active_map_fp != actual_map_fp:
        return _fail_envelope("KP1c", "KP1C_RECEIPT_MISSING_OR_INVALID", "KP1c", "Missing KP1c receipt or active_map_fp mismatch")
    try:
        raw = trust_store_io.read_verified_audit_receipt(trust_root, repo_id, "KP1c", "map", state.kp1c_receipt_fp)
        report = verify_core.parse_audit_report(raw)
    except (OSError, ValueError) as exc:
        return _fail_envelope("KP1c", "KP1C_RECEIPT_MISSING_OR_INVALID", "KP1c", str(exc))
    return _check_kp1c_report(report, actual_map_fp)


def _copy_snapshot_files(dest_dir: str, files: tuple[tuple[str, str], ...], py_only: bool) -> None:
    for rel, content in files:
        if py_only and not rel.endswith(".py"):
            continue
        repo_io.write_atomic_text(dest_dir + "/" + rel.lstrip("/"), content)


def _seed_probe_overlay(legacy_root: str, overlay_dir: str, probe_overlay: str) -> None:
    legacy_snap = repo_io.read_repo_snapshot(legacy_root, None)
    _copy_snapshot_files(probe_overlay, legacy_snap.files, True)
    try:
        overlay_snap = repo_io.read_repo_snapshot(overlay_dir, None)
    except OSError:
        return
    _copy_snapshot_files(probe_overlay, overlay_snap.files, False)


def _run_kp3_builder_turn(
    ctx: _Kp2Ctx, design_md: str, test_source: str, driver: SandboxDriver, builder_ep: ModelEndpoint,
) -> _Kp3Eval:
    spec, suite = map_core.parse_design_and_blind_suite(ctx.contract.unit_id, ctx.unit_slice.slice_fp, design_md, test_source)
    proj = map_core.project_builder_orders(spec, design_md, ctx.unit_slice.upstream_signatures)
    repo_io.write_atomic_text(ctx.layout["probe_scratch"] + "/.ready", "")
    probe_overlay = ctx.layout["probe_scratch"] + "/overlay"
    mounts = driver.resolve_runtime_mounts(ctx.legacy_root, ctx.config.target_venv, ctx.config.wheelhouse_dir)
    probe_ctx = ProbeContext(ctx.contract.unit_id, ctx.contract.file, _module_from_file(ctx.contract.file), probe_overlay, suite, mounts, ctx.contract.allowed_env, ctx.config.target_venv, ctx.config.http_timeout_sec)
    manifest, mf = room_core.build_room_manifest("KP3", "code_builder", ctx.contract.unit_id, ctx.layout["probe_scratch"], ctx.config, ctx.contract.allowed_env, mounts, True)
    if manifest is None:
        return _Kp3Eval(False, "environment_error", zone_chain_core.seal_chain_lock(SpotTable(()), ()), mf, "", "")
    _seed_probe_overlay(ctx.legacy_root, ctx.layout["overlay_dir"], probe_overlay)
    arts = (("builder_projection.json", _projection_to_json(proj)),)
    _e, results, trace, raw_sum = room_runner.run_clean_room_session(manifest, builder_ep, None, arts, ctx.legacy_root, ctx.adapter, ctx.contract, ctx.policy, probe_ctx, ctx.config.http_timeout_sec)
    source = _parse_source_payload(_extract_submitted(results, "submit_unit_source") or "")
    passed, origin, lock, findings = _evaluate_kp3_submission(source, ctx.contract, ctx.policy, ctx.adapter, trace, suite.test_file)
    return _Kp3Eval(passed, origin, lock, findings, source, raw_sum)


def _read_unit_pair(layout: dict[str, str]) -> tuple[str, str]:
    snap = repo_io.read_repo_snapshot(layout["unit_dir"], None)
    files = dict(snap.files)
    return (files.get("design.md", ""), files.get("test_blind.py", ""))


def _verify_kp2b_receipt(
    trust_root: str, repo_id: str, layout: dict[str, str],
    unit_slice: UnitSlice, state: PipelineState,
) -> tuple[bool, str, str, str]:
    uid = unit_slice.unit_contract.unit_id
    rfp = dict(state.kp2b_receipts).get(uid)
    if not rfp:
        return (False, "missing KP2b receipt", "", "")
    design_md, test_source = _read_unit_pair(layout)
    d_fp = ir_core.compute_fingerprint(design_md.encode("utf-8"))
    t_fp = ir_core.compute_fingerprint(test_source.encode("utf-8"))
    try:
        raw = trust_store_io.read_verified_audit_receipt(trust_root, repo_id, "KP2b", uid, rfp)
        report = verify_core.parse_audit_report(raw)
        ok, msg = pipeline_core.verify_kp3_audit_seal(unit_slice.slice_fp, d_fp, t_fp, report)
        return (ok, msg, design_md, test_source)
    except (OSError, ValueError) as exc:
        return (False, str(exc), "", "")


def _kp3_seal_transition(contract: UnitContract, findings: tuple[Finding, ...]) -> FactEnvelope:
    gate = ir_core.seal_envelope("unit_build", "system", (contract.unit_id, contract.file), (), findings)
    return pipeline_core.evaluate_kp_transition("KP3", (gate,))


def _kp3_escalate(ctx: _Kp2Ctx, state: PipelineState, reason: str, findings: tuple[Finding, ...]) -> tuple[FactEnvelope, str]:
    card = HumanCard(f"kp3:{ctx.contract.unit_id}", ctx.contract.unit_id, ("Fix unit/map", "Abort"), ctx.contract.file, reason)
    trust_store_io.write_pipeline_state(ctx.trust_root, ctx.repo_id, _with_card(state, card))
    gate = ir_core.seal_envelope("unit_build", "system", (ctx.contract.unit_id,), (), findings)
    return (pipeline_core.evaluate_kp_transition("KP3", (gate,)), reason)


def _kp3_bounce(
    ctx: _Kp2Ctx, state: PipelineState, rt: int, ev: _Kp3Eval,
) -> tuple[bool, FactEnvelope | None, PipelineState, str, str, str]:
    pkg = zone_chain_core.build_unit_diagnosis(ctx.contract.unit_id, rt, ev.origin, ev.findings, ev.chain_lock, ev.raw_summary)
    kp2_env, new_state, kp2_msg = _run_kp2_cycle(ctx, state, _diagnosis_to_json(pkg))
    if ir_core.resolve_exit_code((kp2_env,)) != 0:
        return (True, kp2_env, new_state, kp2_msg, "", "")
    design_md, test_source = _read_unit_pair(ctx.layout)
    return (False, None, new_state, "", design_md, test_source)


def _kp3_route_step(
    ctx: _Kp2Ctx, state: PipelineState, rt: int, ev: _Kp3Eval,
) -> tuple[bool, FactEnvelope | None, PipelineState, str, str, str]:
    action, reason = pipeline_core.route_unit_loop_outcome(ev.passed, ev.origin, rt, ctx.config.max_unit_roundtrips)
    if ev.passed and action in ("seal", "pass", "accept"):
        new_state = _seal_unit_overlay(ctx.trust_root, ctx.repo_id, ctx.layout, ctx.contract, ev.source, state)
        return (True, _kp3_seal_transition(ctx.contract, ev.findings), new_state, f"unit {ctx.contract.unit_id} sealed", "", "")
    if action == "bounce_architect":
        return _kp3_bounce(ctx, state, rt, ev)
    if action == "retry_builder":
        return (False, None, state, "", "", "")
    env, msg = _kp3_escalate(ctx, state, reason, ev.findings)
    return (True, env, state, msg, "", "")


def _run_kp3_roundtrips(
    ctx: _Kp2Ctx, state: PipelineState, design_md: str, test_source: str,
    driver: SandboxDriver, builder_ep: ModelEndpoint,
) -> tuple[FactEnvelope, str]:
    for rt in range(ctx.config.max_unit_roundtrips + 1):
        ev = _run_kp3_builder_turn(ctx, design_md, test_source, driver, builder_ep)
        done, env, state, msg, next_d, next_t = _kp3_route_step(ctx, state, rt, ev)
        if done and env is not None:
            return (env, msg)
        if next_d or next_t:
            design_md, test_source = next_d, next_t
    return _kp3_escalate(ctx, state, "roundtrips exhausted", ())


def _gate_preserve(patch_res: PatchApplyResult, cut_plan: RepoCutPlan, target_snap: RepoSnapshot) -> FactEnvelope:
    findings: list[Finding] = []
    if not patch_res.preserve_verified:
        findings.append(Finding("KP4_PRESERVE_MISMATCH", "BLOCKING", "system", patch_res.target_root, "Preserve hash mismatch", ""))
    findings.extend(map_to_env_core.verify_preserve_hashes(cut_plan, target_snap.file_hashes))
    return ir_core.seal_envelope("preserve", "system", ("preserve_hashes", patch_res.target_root), (), tuple(findings))


def _check_unchecked_cut_paths(
    unchecked: tuple[UncheckedItem, ...], cut_plan: RepoCutPlan, units: tuple[UnitContract, ...],
) -> tuple[Finding, ...]:
    cut_paths = {e.path for e in cut_plan.entries if e.cut_scope in ("reconstruct", "adapt")}
    cut_paths.update(u.file for u in units)
    findings: list[Finding] = []
    for item in unchecked:
        if item.item in cut_paths:
            findings.append(Finding("KP4_UNCHECKED_CUT_PATH", "BLOCKING", "system", item.item, item.reason, "Fix syntax/unanalyzable cut file."))
    return tuple(findings)


def _check_unsealed_units(
    units: tuple[UnitContract, ...], state: PipelineState,
) -> tuple[Finding, ...]:
    sealed = dict(state.sealed_units)
    findings: list[Finding] = []
    for unit in units:
        if unit.unit_id not in sealed:
            findings.append(Finding("KP4_UNSEALED_UNIT", "BLOCKING", unit.unit_id, unit.file, f"Unit not sealed: {unit.unit_id}", "Seal unit in KP3."))
    return tuple(findings)


def _check_kp4_manifest_file(
    layout: dict[str, str], units: tuple[UnitContract, ...],
    target_snap: RepoSnapshot, max_bytes: int, state: PipelineState,
) -> tuple[Finding, ...]:
    findings = list(_check_unsealed_units(units, state))
    try:
        raw = repo_io.read_repo_file_bounded(layout["repo_dir"], "metadata/.build_manifest.json", max_bytes)
    except (OSError, ValueError) as exc:
        findings.append(Finding("KP4_MANIFEST_INVALID", "BLOCKING", "system", layout["build_manifest"], str(exc), ""))
        return tuple(findings)
    entries = _parse_manifest_entries(raw)
    if entries is None:
        findings.append(Finding("KP4_MANIFEST_INVALID", "BLOCKING", "system", layout["build_manifest"], "Malformed build manifest", ""))
        return tuple(findings)
    findings.extend(map_to_env_core.verify_build_manifest(units, target_snap.file_hashes, entries))
    return tuple(findings)


def _gate_manifest_policy(ctx: _Kp4Ctx) -> tuple[FactEnvelope, SpotTable, LinkGraph]:
    findings = list(_check_kp4_manifest_file(ctx.layout, ctx.units, ctx.target_snap, ctx.config.max_repo_read_bytes, ctx.state))
    all_py = tuple((p, t) for p, t in ctx.target_snap.files if p.endswith(".py"))
    _st, _m, _e, unchecked = ctx.adapter.observe_legacy(all_py)
    findings.extend(_check_unchecked_cut_paths(unchecked, ctx.cut_plan, ctx.units))
    unit_files = {u.file for u in ctx.units}
    cut_py = tuple((p, t) for p, t in all_py if p in unit_files)
    meta = tuple((u.file, u.allowed_meta_imports) for u in ctx.units)
    spots, metrics, loads, parse_f = ctx.adapter.parse_and_map(cut_py, meta, ctx.policy)
    findings.extend(parse_f)
    for unit in ctx.units:
        findings.extend(map_to_env_core.check_complexity_and_purity(metrics, loads, unit, ctx.policy))
    link_graph = ctx.adapter.extract_links(cut_py)
    findings.extend(map_to_env_core.verify_registered_files_and_signatures(ctx.units, link_graph))
    env_decls = tuple((u.file, k) for u in ctx.units for k in u.allowed_env)
    findings.extend(map_to_env_core.verify_static_env(ctx.units, ctx.adapter.extract_static_env(cut_py, env_decls)))
    env = ir_core.seal_envelope("manifest_policy", "system", ("build_manifest", "static_env", "target_policy"), (), tuple(findings))
    return (env, spots, link_graph)


def _kp4_scratch_mounts(ctx: _Kp4Ctx) -> tuple[str, tuple[SupplyMount, ...]]:
    kp4_scratch = ctx.layout["repo_dir"] + "/kp4_scratch"
    repo_io.write_atomic_text(kp4_scratch + "/.ready", "")
    toolchain: ToolchainSupply = adapter_registry.get_toolchain_supply(ctx.policy.lang)
    rt_mounts = ctx.driver.resolve_runtime_mounts(ctx.target_root, ctx.config.target_venv, ctx.config.wheelhouse_dir)
    sup_mounts = toolchain.resolve_supply_mounts(ctx.target_root, ctx.config.target_venv, ctx.config.wheelhouse_dir)
    target_ro = (SupplyMount(kind="legacy_ro", source_path=ctx.target_root, target_path=ctx.target_root, read_only=True),)
    return (kp4_scratch, _merge_mounts(rt_mounts, sup_mounts, target_ro))


def _evaluate_zone_findings(
    ctx: _Kp4Ctx, spot_table: SpotTable, lock: ChainLock, trace: ProbeTrace,
) -> tuple[Finding, ...]:
    findings = list(zone_chain_core.verify_zero_dark_and_mocks(lock, spot_table))
    baseline_test_count = _parse_baseline_test_count(ctx.baseline_json)
    findings.extend(zone_chain_core.verify_test_count_preserved(baseline_test_count, trace.cases_passed, ctx.target_root))
    if trace.exit_code != 0 or trace.cases_failed > 0 or trace.fault_origin != "none":
        findings.append(Finding("KP4_ZONE_TEST_FAILURE", "BLOCKING", "system", ctx.target_root, trace.fault_origin, ""))
    return tuple(findings)


def _gate_zone(ctx: _Kp4Ctx, spot_table: SpotTable) -> tuple[FactEnvelope, ChainLock, ProbeTrace | None]:
    test_supply: TestSupply = adapter_registry.get_test_supply(ctx.policy.lang)
    plan: TestDiscoveryPlan = test_supply.discover_test_plan(
        tuple(p for p, _ in ctx.target_snap.files), _collect_test_config_texts(ctx.target_snap.files),
    )
    if not plan.test_paths and not plan.doctest_paths:
        return (_fail_envelope("zone", "KP4_NO_TESTS", ctx.target_root, "No zone tests discovered"), zone_chain_core.seal_chain_lock(spot_table, ()), None)
    nonce = secrets.token_hex(16)
    cut_mods = tuple(_module_from_file(u.file) for u in ctx.units)
    argv, stdin_b = test_supply.build_zone_probe_invocation(ctx.target_root, plan, spot_table, cut_mods, nonce, ctx.config.target_venv)
    kp4_scratch, mounts = _kp4_scratch_mounts(ctx)
    manifest, mf = room_core.build_room_manifest("KP4", "overall_auditor", None, kp4_scratch, ctx.config, (), mounts, True)
    if manifest is None:
        return (ir_core.seal_envelope("zone", "system", ("zone_tests",), (), mf), zone_chain_core.seal_chain_lock(spot_table, ()), None)
    rc, _out, _err, fd_b = room_runner.run_room_probe(manifest, argv, stdin_b, ctx.config.http_timeout_sec)
    trace = test_supply.parse_fd_trace(fd_b, nonce, rc)
    lock = zone_chain_core.seal_chain_lock(spot_table, (trace,))
    findings = _evaluate_zone_findings(ctx, spot_table, lock, trace)
    return (ir_core.seal_envelope("zone", "system", ("zone_tests", ctx.target_root), (), findings), lock, trace)


def _gate_public_surface(ctx: _Kp4Ctx) -> tuple[FactEnvelope, PublicSurfaceDiff | None]:
    legacy_inv = _parse_baseline_inventory(ctx.baseline_json)
    if legacy_inv is None:
        return (_fail_envelope("public_surface", "KP4_MISSING_BASELINE", "surface_baseline.json", "Missing or invalid baseline"), None)
    all_py = tuple((p, t) for p, t in ctx.target_snap.files if p.endswith(".py"))
    pyproject = dict(ctx.target_snap.files).get("pyproject.toml", "")
    target_inv = ctx.adapter.extract_public_surface(all_py, pyproject)
    diff = map_to_env_core.compute_public_surface_diff(legacy_inv, target_inv)
    findings = map_to_env_core.verify_public_surface_diff(diff, ctx.cut_plan, ctx.surfaces)
    return (ir_core.seal_envelope("public_surface", "system", ("public_surface_diff",), (), findings), diff)


def _gate_handoff(ctx: _Kp4Ctx, link_graph: LinkGraph) -> FactEnvelope:
    all_irs: list[object] = []
    for unit in ctx.units:
        file_sigs = tuple(sig for fp, sig in link_graph.signatures if fp == unit.file)
        all_irs.extend(ctx.adapter.extract_signature_ir(unit.unit_id, file_sigs))
    findings = map_core.check_cross_unit_handoffs(ctx.units, tuple(all_irs))
    return ir_core.seal_envelope("handoff", "system", ("cross_unit_handoffs",), (), findings)


def _select_publish_tests_dir(target_snap: RepoSnapshot) -> str:
    for path, _ in target_snap.files:
        if path.startswith("surface_tests/"):
            return "surface_tests"
    return "tests"


def _gate_publish(ctx: _Kp4Ctx) -> tuple[FactEnvelope, PublishResult | None]:
    abs_tests_dir = ctx.target_root.rstrip("/") + "/" + _select_publish_tests_dir(ctx.target_snap)
    toolchain: ToolchainSupply = adapter_registry.get_toolchain_supply(ctx.policy.lang)
    steps = toolchain.build_publish_steps(ctx.target_root, abs_tests_dir, ctx.config.wheelhouse_dir, ctx.config.target_venv, ctx.policy)
    kp4_scratch, mounts = _kp4_scratch_mounts(ctx)
    manifest, mf = room_core.build_room_manifest("KP4", "overall_auditor", None, kp4_scratch, ctx.config, ("PATH",), mounts, False)
    if manifest is None:
        return (ir_core.seal_envelope("publish", "system", ("publish_gate",), (), mf), None)
    pub = room_runner.run_room_publish(manifest, steps, ctx.config.http_timeout_sec)
    findings: list[Finding] = []
    if not pub.passed or pub.exit_code != 0:
        findings.append(Finding("KP4_PUBLISH_FAILED", "BLOCKING", "system", ctx.target_root, pub.summary, ""))
    return (ir_core.seal_envelope("publish", "system", ("publish_gate", ctx.target_root), (), tuple(findings)), pub)


def _eval_kp4_audit(
    arts: tuple[tuple[str, str], ...], summary_json: str, diff_text: str,
    b_family: str, aud_family: str, audit_json: str,
) -> FactEnvelope:
    try:
        report = verify_core.parse_audit_report(audit_json)
    except ValueError as exc:
        return _fail_envelope("cold_audit", "KP4_BAD_AUDIT", "kp4_overall_auditor", str(exc))
    fps = (("patch_diff", ir_core.compute_fingerprint(diff_text.encode("utf-8"))), ("system_gate_summary", ir_core.compute_fingerprint(summary_json.encode("utf-8"))))
    audit_env, _dec = verify_core.verify_auditor_report(report, arts, fps, b_family, aud_family, ())
    findings = list(audit_env.findings)
    if report.verdict.upper() != "PASS":
        findings.append(Finding("KP4_COLD_AUDIT_REJECTED", "BLOCKING", "system", "kp4_overall_auditor", f"Verdict: {report.verdict}", ""))
    return ir_core.seal_envelope("cold_audit", "system", ("kp4_overall_auditor",), audit_env.unchecked_scope, tuple(findings))


def _gate_cold_audit(ctx: _Kp4Ctx, summary_json: str) -> tuple[FactEnvelope, str | None]:
    aud_ep = _find_endpoint(ctx.config.endpoints, "overall_auditor")
    b_ep = _find_endpoint(ctx.config.endpoints, "code_builder")
    if b_ep is None:
        b_ep = _find_endpoint(ctx.config.endpoints, "architect")
    if aud_ep is None or b_ep is None:
        return (_fail_envelope("cold_audit", "KP4_NO_ENDPOINT", "kp4_overall_auditor", "Missing endpoints"), None)
    manifest, mf = room_core.build_room_manifest("KP4", "overall_auditor", None, ctx.layout["repo_dir"], ctx.config, (), (), False)
    if manifest is None:
        return (ir_core.seal_envelope("cold_audit", "system", ("kp4_overall_auditor",), (), mf), None)
    arts = (("patch_diff.txt", ctx.patch_res.diff_text), ("system_gate_summary.json", summary_json))
    _e, results, _t, _x = room_runner.run_clean_room_session(manifest, aud_ep, b_ep.family, arts, ctx.legacy_root, None, None, None, None, ctx.config.http_timeout_sec)
    audit_json = _extract_submitted(results, "submit_audit_report")
    if audit_json is None:
        return (_fail_envelope("cold_audit", "KP4_NO_AUDIT", "submit_audit_report", "No KP4 audit submitted"), None)
    return (_eval_kp4_audit(arts, summary_json, ctx.patch_res.diff_text, b_ep.family, aud_ep.family, audit_json), audit_json)


def _record_kp4_seam_plan(ctx: _Kp4Ctx, link_graph: LinkGraph, gate_envs: tuple[FactEnvelope, ...]) -> str:
    data_graph = map_to_env_core.build_data_graph(ctx.units, link_graph)
    unit_files = {u.file for u in ctx.units}
    broken = tuple(sorted({f.pointer for env in gate_envs for f in env.findings if f.pointer in unit_files}))
    impacted = zone_chain_core.impacted_units_from_breaks(ctx.units, data_graph, broken)
    action, targets, escalate = pipeline_core.plan_seam_roundtrip(impacted, ctx.state.seam_roundtrip_count, ctx.config.max_seam_roundtrips)
    new_state = dataclasses.replace(ctx.state, seam_roundtrip_count=ctx.state.seam_roundtrip_count + 1)
    if escalate:
        card = HumanCard("kp4:seam", "seam_roundtrip", ("Fix seams", "Abort"), ",".join(targets), f"KP4 {action}")
        new_state = _with_card(new_state, card)
    trust_store_io.write_pipeline_state(ctx.trust_root, ctx.repo_id, new_state)
    return f"KP4 FAIL action={action} impacted={targets}"


def _build_kp4_summary(envs: tuple[FactEnvelope, ...]) -> str:
    items = [{"source": e.source, "exit": ir_core.resolve_exit_code((e,)), "findings": len(e.findings)} for e in envs]
    return json.dumps({"gates": items}, sort_keys=True)


def _reverify_preserve_after_kp4(ctx: _Kp4Ctx, e_pres: FactEnvelope) -> FactEnvelope:
    post_snap = repo_io.read_repo_snapshot(ctx.target_root, None)
    post_f = map_to_env_core.verify_preserve_hashes(ctx.cut_plan, post_snap.file_hashes)
    return ir_core.seal_envelope("preserve", "system", e_pres.checked_scope, e_pres.unchecked_scope, e_pres.findings + post_f)


def _run_kp4_gates(ctx: _Kp4Ctx) -> tuple[FactEnvelope, str]:
    e_pres = _gate_preserve(ctx.patch_res, ctx.cut_plan, ctx.target_snap)
    e_man, spots, link_graph = _gate_manifest_policy(ctx)
    e_zone, _lock, _trace = _gate_zone(ctx, spots)
    e_surf, _diff = _gate_public_surface(ctx)
    e_hand = _gate_handoff(ctx, link_graph)
    e_pub, _pub = _gate_publish(ctx)
    e_pres = _reverify_preserve_after_kp4(ctx, e_pres)
    summary_json = _build_kp4_summary((e_pres, e_man, e_zone, e_surf, e_hand, e_pub))
    e_aud, audit_json = _gate_cold_audit(ctx, summary_json)
    all_envs = (e_pres, e_man, e_zone, e_surf, e_hand, e_pub, e_aud)
    kp4_trans = pipeline_core.evaluate_kp_transition("KP4", all_envs)
    if ir_core.resolve_exit_code((kp4_trans,)) == 0:
        rfp = trust_store_io.write_audit_receipt(ctx.trust_root, ctx.repo_id, "KP4", "system", audit_json or "{}")
        trust_store_io.write_pipeline_state(ctx.trust_root, ctx.repo_id, dataclasses.replace(ctx.state, target_root=ctx.target_root, kp4_receipt_fp=rfp))
        _append_event(ctx.layout, "KP4", f"PASS target={ctx.target_root}")
        return (kp4_trans, "KP4 PASS")
    return (kp4_trans, _record_kp4_seam_plan(ctx, link_graph, all_envs))


def _build_kp2_unit_ctx(
    legacy_root: str, trust_root: str, repo_id: str, layout: dict[str, str],
    config: HarnessConfig, state: PipelineState, map_text: str, unit_id: str,
) -> tuple[_Kp2Ctx | None, PipelineState | None, FactEnvelope | None, str]:
    policy, _tier, _cut, surfaces, units = map_core.parse_structure_map(map_text)
    contract = _find_unit(units, unit_id)
    if contract is None:
        return (None, None, _fail_envelope("KP2a", "KP2A_UNKNOWN_UNIT", unit_id, "Unknown unit"), "Unknown unit")
    unit_slice = map_core.slice_unit_order(units, unit_id, map_core.parse_ir_definitions(map_text), surfaces)
    adapter = adapter_registry.get_language_adapter(policy.lang)
    ctx, err_env = _make_kp2_ctx(legacy_root, trust_root, repo_id, layout, config, contract, policy, unit_slice, map_text, adapter)
    if err_env is not None:
        return (None, None, err_env, "KP2 setup failed")
    return (ctx, state, None, "")


def _prepare_kp2_ctx(legacy_root: str, unit_id: str) -> tuple[_Kp2Ctx | None, PipelineState | None, FactEnvelope | None, str]:
    trust_root, repo_id, layout, config, state, map_text, errs = _load_stage_context(legacy_root, unit_id)
    if errs or config is None or state is None:
        return (None, None, ir_core.seal_envelope("KP2a", "system", ("config",), (), errs), "Invalid config or map")
    actual_map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    kp1c_err = _verify_kp1c_gate(trust_root, repo_id, state, actual_map_fp)
    if kp1c_err is not None:
        return (None, None, kp1c_err, "KP1c receipt missing or invalid")
    return _build_kp2_unit_ctx(legacy_root, trust_root, repo_id, layout, config, state, map_text, unit_id)


def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
    ctx, state, err_env, err_msg = _prepare_kp2_ctx(legacy_root, unit_id)
    if err_env is not None or ctx is None or state is None:
        return (err_env or _fail_envelope("KP2a", "KP2_INIT_ERROR", unit_id, err_msg), err_msg)
    env, _new_state, msg = _run_kp2_cycle(ctx, state, None)
    return (env, msg)


def _check_kp3_preconditions(
    ctx: _Kp2Ctx, state: PipelineState, unit_id: str,
) -> tuple[FactEnvelope | None, str, str, str, ModelEndpoint | None]:
    missing = _check_upstream_sealed(ctx.contract, state)
    if missing:
        return (_fail_envelope("KP3", "KP3_UNSEALED_DEPS", unit_id, f"Missing deps: {missing}"), "Unsealed deps", "", "", None)
    ok_seal, seal_msg, d_md, t_src = _verify_kp2b_receipt(ctx.trust_root, ctx.repo_id, ctx.layout, ctx.unit_slice, state)
    if not ok_seal:
        return (_fail_envelope("KP3", "KP3_BAD_SEAL", unit_id, seal_msg), seal_msg, "", "", None)
    builder_ep = _find_endpoint(ctx.config.endpoints, "code_builder")
    if builder_ep is None:
        return (_fail_envelope("KP3", "KP3_NO_ENDPOINT", unit_id, "Missing code_builder endpoint"), "Missing endpoint", "", "", None)
    return (None, "", d_md, t_src, builder_ep)


def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:
    ctx, state, err_env, err_msg = _prepare_kp2_ctx(legacy_root, unit_id)
    if err_env is not None:
        return (err_env, err_msg)
    if ctx is None or state is None:
        return (_fail_envelope("KP3", "KP3_INIT_ERROR", unit_id, err_msg), err_msg)
    return _start_kp3_build(ctx, state, unit_id)


def _start_kp3_build(ctx: _Kp2Ctx, state: PipelineState, unit_id: str) -> tuple[FactEnvelope, str]:
    pre_err, pre_msg, d_md, t_src, builder_ep = _check_kp3_preconditions(ctx, state, unit_id)
    if pre_err is not None:
        return (pre_err, pre_msg)
    if builder_ep is None:
        return (_fail_envelope("KP3", "KP3_NO_ENDPOINT", unit_id, "Missing code_builder endpoint"), "Missing endpoint")
    driver = adapter_registry.get_sandbox_driver(ctx.config.room_driver)
    return _run_kp3_roundtrips(ctx, state, d_md, t_src, driver, builder_ep)


def _prepare_kp4_ctx(legacy_root: str, target_root: str) -> tuple[_Kp4Ctx | None, FactEnvelope | None, str]:
    trust_root, repo_id, layout, config, state, map_text, errs = _load_stage_context(legacy_root, None)
    if errs or config is None or state is None:
        return (None, ir_core.seal_envelope("KP4", "system", ("config",), (), errs), "Invalid config or map")
    actual_map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    kp1c_err = _verify_kp1c_gate(trust_root, repo_id, state, actual_map_fp)
    if kp1c_err is not None:
        return (None, kp1c_err, "KP1c receipt missing or invalid")
    policy, _tier, cut_plan, surfaces, units = map_core.parse_structure_map(map_text)
    baseline_json = trust_store_io.read_surface_baseline(trust_root, repo_id)
    try:
        patch_res = repo_io.apply_overlay_as_patch(legacy_root, layout["overlay_dir"], target_root, cut_plan)
        target_snap = repo_io.read_repo_snapshot(target_root, None)
    except (ValueError, OSError) as exc:
        return (None, _fail_envelope("KP4", "KP4_PATCH_ERROR", target_root, str(exc)), str(exc))
    adapter = adapter_registry.get_language_adapter(policy.lang)
    driver = adapter_registry.get_sandbox_driver(config.room_driver)
    return (_Kp4Ctx(legacy_root, trust_root, repo_id, layout, target_root, config, state, policy, cut_plan, surfaces, units, adapter, driver, patch_res, target_snap, baseline_json), None, "")


def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:
    ctx, err_env, err_msg = _prepare_kp4_ctx(legacy_root, target_root)
    if err_env is not None or ctx is None:
        return (err_env or _fail_envelope("KP4", "KP4_INIT_ERROR", target_root, err_msg), err_msg)
    return _run_kp4_gates(ctx)


def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
    summary = (
        f"repo_id={state.repo_id} baseline_fp={state.baseline_fp} "
        f"active_map_fp={state.active_map_fp} kp1c={state.kp1c_receipt_fp} "
        f"sealed_units={len(state.sealed_units)} pending_cards={len(state.pending_cards)} "
        f"manifest={layout['build_manifest']}"
    )
    return (ir_core.seal_envelope("status", "system", ("pipeline_state",), (), ()), summary)
