from __future__ import annotations

import dataclasses
import json
import secrets

from reharn.adapters import registry as adapter_registry
from reharn.core import ir_core, pipeline_core, room_core, verify_core
from reharn.core.ir_core import (
    FactEnvelope,
    Finding,
    HarnessConfig,
    ModelEndpoint,
    ProbeTrace,
    PublicSurfaceInventory,
    RepoSnapshot,
    RoomManifest,
    SpotTable,
    SupplyMount,
    SurfaceBaseline,
    SystemFnResult,
    TestDiscoveryPlan,
    UncheckedItem,
)
from reharn.core.ports_core import LanguageAdapter, TestSupply, ToolchainSupply
from reharn.units import repo_io, room_runner, trust_store_io


def _fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope:
    finding = Finding(
        code=code,
        severity="blocking",
        unit_id="",
        pointer=pointer,
        message=msg,
        suggestion="Resolve blocking condition and retry.",
    )
    return ir_core.seal_envelope(source, "system", (source,), (), (finding,))


def _seal_manifest_error(
    stage: str, source: str, code: str, findings: tuple[Finding, ...],
) -> FactEnvelope:
    if findings:
        raw = ir_core.seal_envelope(source, "system", (source,), (), findings)
    else:
        raw = _fail_envelope(source, code, "reharn.toml", "Failed to build RoomManifest")
    return pipeline_core.evaluate_kp_transition(stage, (raw,))


def _extract_submitted_payload(
    results: tuple[SystemFnResult, ...], fn_name: str,
) -> str | None:
    for res in reversed(results):
        if res.fn_name == fn_name and res.ok is True:
            return res.payload_json
    return None


def _find_endpoint(config: HarnessConfig, role: str) -> ModelEndpoint | None:
    for ep in config.endpoints:
        if ep.role == role:
            return ep
    return None


def _find_file_text(files: tuple[tuple[str, str], ...], rel_path: str) -> str:
    for path, text in files:
        if path == rel_path:
            return text
    return ""


def _parse_json_dict(raw_text: str | None) -> dict[str, object] | None:
    if raw_text is None:
        return None
    try:
        data = json.loads(raw_text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return data


def _extract_live_files(
    spot_table: SpotTable, hit_spots: tuple[str, ...],
) -> tuple[str, ...]:
    hit_set = set(hit_spots)
    live: set[str] = set()
    for spot_id, file_path, _line, _symbol in spot_table.spots:
        if spot_id in hit_set:
            live.add(file_path)
    return tuple(sorted(live))


def _compute_surface_tests_fp(
    snapshot: RepoSnapshot, test_paths: tuple[str, ...],
) -> str:
    pairs = sorted((path, _find_file_text(snapshot.files, path)) for path in test_paths)
    return ir_core.compute_fingerprint(json.dumps(pairs, sort_keys=True).encode("utf-8"))


def _serialize_inventory(inv: PublicSurfaceInventory) -> dict[str, object]:
    return {
        "exports": list(inv.exports),
        "signatures": [[k, v] for k, v in inv.signatures],
        "cli_scripts": [[k, v] for k, v in inv.cli_scripts],
        "env_keys": list(inv.env_keys),
    }


def _build_surface_baseline(
    snapshot: RepoSnapshot, inv: PublicSurfaceInventory, test_paths: tuple[str, ...],
    live_files: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...],
    baseline_test_count: int,
) -> tuple[SurfaceBaseline, str, str]:
    legacy_fp = ir_core.compute_fingerprint(
        json.dumps(list(snapshot.file_hashes), sort_keys=True).encode("utf-8")
    )
    surface_tests_fp = _compute_surface_tests_fp(snapshot, test_paths)
    inv_dict = _serialize_inventory(inv)
    inv_json = json.dumps(inv_dict, sort_keys=True)
    unchecked_list = [{"item": u.item, "reason": u.reason} for u in unchecked_scope]
    base_dict: dict[str, object] = {
        "legacy_fp": legacy_fp, "surfaces": [], "surface_tests_fp": surface_tests_fp,
        "public_inventory": inv_dict, "live_files": list(live_files),
        "unchecked_scope": unchecked_list, "baseline_test_count": baseline_test_count,
    }
    baseline_fp = ir_core.compute_fingerprint(json.dumps(base_dict, sort_keys=True).encode("utf-8"))
    base_dict["baseline_fp"] = baseline_fp
    baseline = SurfaceBaseline(
        legacy_fp, (), surface_tests_fp, inv, live_files,
        baseline_fp, unchecked_scope, baseline_test_count,
    )
    return (baseline, json.dumps(base_dict, sort_keys=True), inv_json)


def _build_kp0_manifest(
    kp0_scratch: str, config: HarnessConfig, mounts: tuple[SupplyMount, ...],
) -> RoomManifest:
    return RoomManifest(
        stage="KP0",
        role="system",
        unit_id=None,
        work_dir=kp0_scratch,
        network_mode=config.network_mode,
        network_allowlist=config.network_allowlist,
        driver_name=config.room_driver,
        allowed_env=(),
        mounts=mounts,
        allowed_system_fns=(),
        max_steps=1,
        max_read_bytes=config.max_repo_read_bytes,
        child_trace_fd=3,
    )


def _resolve_probe_root(
    legacy_root: str, room_driver: str, mounts: tuple[SupplyMount, ...],
) -> str:
    if room_driver != "bwrap":
        return legacy_root
    for mount in mounts:
        if mount.kind == "legacy_ro" and mount.target_path:
            return mount.target_path
    return legacy_root


def _merge_mounts(
    base: tuple[SupplyMount, ...], extra: tuple[SupplyMount, ...],
) -> tuple[SupplyMount, ...]:
    merged = list(base)
    seen = set(base)
    for mount in extra:
        if mount not in seen:
            merged.append(mount)
            seen.add(mount)
    return tuple(merged)


def _execute_kp0_probe(
    legacy_root: str, kp0_scratch: str, test_supply: TestSupply,
    toolchain_supply: ToolchainSupply, config: HarnessConfig,
    spot_table: SpotTable, test_plan: TestDiscoveryPlan,
) -> ProbeTrace:
    repo_io.write_atomic_text(f"{kp0_scratch}/.keep", "")
    driver = adapter_registry.get_sandbox_driver(config.room_driver)
    base_mounts = driver.resolve_runtime_mounts(
        legacy_root, config.target_venv, config.wheelhouse_dir
    )
    supply_mounts = toolchain_supply.resolve_supply_mounts(
        legacy_root, config.target_venv, config.wheelhouse_dir
    )
    mounts = _merge_mounts(base_mounts, supply_mounts)
    probe_root = _resolve_probe_root(legacy_root, config.room_driver, mounts)
    nonce = secrets.token_hex(16)
    argv, stdin_bytes = test_supply.build_zone_probe_invocation(
        probe_root, test_plan, spot_table, (), nonce, config.target_venv
    )
    kp0_manifest = _build_kp0_manifest(kp0_scratch, config, mounts)
    exit_code, _out, _err, fd_bytes = room_runner.run_room_probe(
        kp0_manifest, argv, stdin_bytes, config.http_timeout_sec
    )
    return test_supply.parse_fd_trace(fd_bytes, nonce, exit_code)


def _evaluate_kp0_trace(trace: ProbeTrace, test_paths: tuple[str, ...]) -> FactEnvelope:
    findings: list[Finding] = []
    if trace.exit_code != 0 or trace.cases_failed > 0 or trace.fault_origin != "none":
        msg = (
            f"Legacy surface tests failed: exit={trace.exit_code}, "
            f"failed={trace.cases_failed}, fault={trace.fault_origin}"
        )
        findings.append(Finding(
            code="KP0_SURFACE_TEST_FAILED", severity="blocking", unit_id="", pointer="zone_legacy",
            message=msg, suggestion="Ensure legacy tests pass on legacy_root before reconstructing.",
        ))
    if trace.cases_passed <= 0:
        findings.append(Finding(
            code="KP0_NO_TESTS_PASSED", severity="blocking", unit_id="", pointer="zone_legacy",
            message="Legacy surface test run passed 0 test cases.",
            suggestion="Ensure legacy tests execute and pass at least one case.",
        ))
    zone_env = ir_core.seal_envelope("zone_legacy", "system", test_paths, (), tuple(findings))
    return pipeline_core.evaluate_kp_transition("KP0", (zone_env,))


def _filter_python_files(
    files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    return tuple((p, t) for p, t in files if p.endswith(".py"))


def _filter_non_test_python(
    files: tuple[tuple[str, str], ...], test_paths: tuple[str, ...],
) -> tuple[tuple[str, str], ...]:
    test_path_set = set(test_paths)
    return tuple((p, t) for p, t in files if p.endswith(".py") and p not in test_path_set)


def _run_kp0_zone(
    legacy_root: str, kp0_scratch: str,
    ports: tuple[LanguageAdapter, TestSupply, ToolchainSupply],
    config: HarnessConfig, snapshot: RepoSnapshot,
) -> tuple[FactEnvelope, tuple[str, str, str] | None]:
    adapter, test_supply, toolchain_supply = ports
    py_files = _filter_python_files(snapshot.files)
    spot_table, _metrics, _loads, unchecked_items = adapter.observe_legacy(py_files)
    plan = test_supply.discover_test_plan(tuple(p for p, _ in snapshot.files), snapshot.files)
    all_test_paths = tuple(dict.fromkeys(plan.test_paths + plan.doctest_paths))
    if not all_test_paths:
        raw = _fail_envelope("zone_legacy", "KP0_NO_TESTS", legacy_root, "No legacy tests discovered")
        return (pipeline_core.evaluate_kp_transition("KP0", (raw,)), None)
    source_files = _filter_non_test_python(py_files, plan.test_paths)
    inv = adapter.extract_public_surface(source_files, _find_file_text(snapshot.files, "pyproject.toml"))
    trace = _execute_kp0_probe(legacy_root, kp0_scratch, test_supply, toolchain_supply, config, spot_table, plan)
    kp0_env = _evaluate_kp0_trace(trace, all_test_paths)
    if ir_core.resolve_exit_code((kp0_env,)) != 0:
        return (kp0_env, None)
    live_files = _extract_live_files(spot_table, trace.hit_spots)
    baseline, baseline_json, inv_json = _build_surface_baseline(
        snapshot, inv, all_test_paths, live_files, unchecked_items, trace.cases_passed
    )
    return (kp0_env, (baseline_json, inv_json, baseline.baseline_fp))


def _load_config_safe(
    legacy_root: str, source: str,
) -> tuple[HarnessConfig | None, FactEnvelope | None]:
    try:
        raw_text = repo_io.load_config_text(legacy_root)
    except (FileNotFoundError, OSError, ValueError) as exc:
        return (None, _fail_envelope(source, "CONFIG_LOAD_ERROR", legacy_root, str(exc)))
    config, findings = room_core.parse_harness_config(raw_text)
    if findings:
        return (None, ir_core.seal_envelope(source, "system", ("reharn.toml",), (), findings))
    return (config, None)


def _resolve_ports(
    lang: str,
) -> tuple[tuple[LanguageAdapter, TestSupply, ToolchainSupply] | None, FactEnvelope | None]:
    try:
        adapter = adapter_registry.get_language_adapter(lang)
        test_supply = adapter_registry.get_test_supply(lang)
        toolchain_supply = adapter_registry.get_toolchain_supply(lang)
    except (KeyError, ValueError) as exc:
        raw = _fail_envelope("zone_legacy", "KP0_UNKNOWN_LANG", lang, str(exc))
        return (None, pipeline_core.evaluate_kp_transition("KP0", (raw,)))
    return ((adapter, test_supply, toolchain_supply), None)


def _prepare_kp0_inputs(
    legacy_root: str, lang: str,
) -> tuple[tuple[HarnessConfig, tuple[LanguageAdapter, TestSupply, ToolchainSupply]] | None, FactEnvelope | None, str]:
    config, cfg_err = _load_config_safe(legacy_root, "zone_legacy")
    if cfg_err is not None:
        return (None, pipeline_core.evaluate_kp_transition("KP0", (cfg_err,)), "KP0 config error")
    if config is None:
        raw = _fail_envelope("zone_legacy", "CONFIG_LOAD_ERROR", legacy_root, "Missing config")
        return (None, pipeline_core.evaluate_kp_transition("KP0", (raw,)), "KP0 config error")
    ports, ad_err = _resolve_ports(lang)
    if ports is None:
        return (None, ad_err, "KP0 unknown language")
    return ((config, ports), None, "")


def _extract_map_markdown(payload_json: str | None) -> str | None:
    data = _parse_json_dict(payload_json)
    if data is None:
        return None
    for key in ("markdown", "reconstruction_map_md", "map_markdown"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return None


def _finalize_kp1a(
    results: tuple[SystemFnResult, ...], room_env: FactEnvelope, recon_map_path: str,
) -> tuple[FactEnvelope, str | None]:
    submitted = _extract_submitted_payload(results, "submit_reconstruction_map")
    map_md = _extract_map_markdown(submitted)
    if map_md is None:
        gate_env = _fail_envelope(
            "kp1a_map", "KP1A_MISSING_MAP_SUBMISSION", recon_map_path,
            "Missing valid submit_reconstruction_map payload",
        )
        return (pipeline_core.evaluate_kp_transition("KP1a", (gate_env,)), None)
    if room_env.findings:
        gate_env = ir_core.seal_envelope(
            "kp1a_map", "system", (recon_map_path,), room_env.unchecked_scope, room_env.findings
        )
        return (pipeline_core.evaluate_kp_transition("KP1a", (gate_env,)), None)
    repo_io.write_atomic_text(recon_map_path, map_md)
    raw = ir_core.seal_envelope("kp1a_map", "system", (recon_map_path,), room_env.unchecked_scope, ())
    return (pipeline_core.evaluate_kp_transition("KP1a", (raw,)), map_md)


def _run_kp1a_session(
    legacy_root: str, layout: dict[str, str], config: HarnessConfig,
    adapter: LanguageAdapter, baseline_json: str, inv_json: str,
) -> tuple[FactEnvelope, str | None]:
    ep = _find_endpoint(config, "restructure_agent")
    if ep is None:
        raw = _fail_envelope("kp1a_map", "KP1A_NO_ENDPOINT", "reharn.toml", "Missing restructure_agent endpoint")
        return (pipeline_core.evaluate_kp_transition("KP1a", (raw,)), None)
    manifest, m_findings = room_core.build_room_manifest(
        "KP1a", "restructure_agent", None, layout["repo_dir"], config, (), (), False
    )
    if manifest is None or m_findings:
        return (_seal_manifest_error("KP1a", "kp1a_map", "KP1A_MANIFEST_ERROR", m_findings), None)
    artifacts = (("public_inventory.json", inv_json), ("surface_baseline.json", baseline_json))
    room_env, results, _trace, _text = room_runner.run_clean_room_session(
        manifest, ep, None, artifacts, legacy_root, adapter, None, None, None, config.http_timeout_sec
    )
    return _finalize_kp1a(results, room_env, layout["reconstruction_map"])


def _load_kp1a_map_gate(
    layout: dict[str, str], max_bytes: int,
) -> tuple[FactEnvelope, str | None]:
    recon_path = layout["reconstruction_map"]
    try:
        map_text = repo_io.read_repo_file_bounded(layout["repo_dir"], "reconstruction_map.md", max_bytes)
    except (FileNotFoundError, OSError, ValueError):
        raw = _fail_envelope("kp1a_map", "KP1A_MAP_MISSING", recon_path, "Missing KP1a reconstruction_map.md")
        return (pipeline_core.evaluate_kp_transition("KP1a", (raw,)), None)
    if not map_text.strip():
        raw = _fail_envelope("kp1a_map", "KP1A_MAP_MISSING", recon_path, "Missing KP1a reconstruction_map.md")
        return (pipeline_core.evaluate_kp_transition("KP1a", (raw,)), None)
    raw = ir_core.seal_envelope("kp1a_map", "system", (recon_path,), (), ())
    return (pipeline_core.evaluate_kp_transition("KP1a", (raw,)), map_text)


def _render_unchecked_items(items: object) -> str:
    if not isinstance(items, list):
        return ""
    parts: list[str] = []
    for entry in items:
        if isinstance(entry, dict):
            parts.append(f"{entry.get('item', '')} ({entry.get('reason', '')})")
    if parts:
        return "unchecked_scope: " + "; ".join(parts)
    return ""


def _format_unchecked_disclosure(
    baseline_json: str | None,
) -> tuple[str, tuple[Finding, ...]]:
    if baseline_json is None:
        return ("", (Finding(
            code="KP1B_MISSING_BASELINE", severity="blocking", unit_id="",
            pointer="surface_baseline.json", message="Missing KP0 surface_baseline.json",
            suggestion="Run scan-reconstruct first",
        ),))
    data = _parse_json_dict(baseline_json)
    if data is None:
        return ("", (Finding(
            code="KP1B_INVALID_BASELINE", severity="blocking", unit_id="",
            pointer="surface_baseline.json", message="Malformed KP0 surface_baseline.json",
            suggestion="Re-run scan-reconstruct",
        ),))
    return (_render_unchecked_items(data.get("unchecked_scope", [])), ())


def _prepare_kp1b_context(
    trust_root: str, repo_id: str, layout: dict[str, str], legacy_root: str,
) -> tuple[tuple[HarnessConfig, str, str, str] | None, FactEnvelope | None, str]:
    config, cfg_err = _load_config_safe(legacy_root, "kp1a_map")
    if config is None:
        return (None, pipeline_core.evaluate_kp_transition("KP1a", (cfg_err,)), "KP1b config error")
    kp1a_env, map_text = _load_kp1a_map_gate(layout, config.max_repo_read_bytes)
    if map_text is None:
        return (None, kp1a_env, "KP1a map missing")
    baseline_json = trust_store_io.read_surface_baseline(trust_root, repo_id)
    disclosure, base_findings = _format_unchecked_disclosure(baseline_json)
    if base_findings:
        raw = ir_core.seal_envelope("human_attestation", "system", ("surface_baseline.json",), (), base_findings)
        return (None, pipeline_core.evaluate_kp_transition("KP1b", (raw,)), "KP1b baseline missing")
    return ((config, map_text, baseline_json, disclosure), None, "")


def _append_disclosure(summary: str, disclosure: str) -> str:
    if disclosure:
        return f"{summary} | {disclosure}"
    return summary


def _promote_map(
    trust_root: str, repo_id: str, structure_map_path: str, map_text: str,
) -> str:
    map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    repo_io.write_atomic_text(structure_map_path, map_text)
    trust_store_io.write_approved_map_root(trust_root, repo_id, map_fp, "APPROVED")
    return map_fp


def _run_kp1b_attestation(
    trust_root: str, layout: dict[str, str], map_text: str, disclosure: str,
) -> tuple[FactEnvelope, str]:
    map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
    event = json.dumps(
        {"event": "kp1b_attestation_context", "map_fp": map_fp, "unchecked_disclosure": disclosure},
        sort_keys=True,
    )
    trust_store_io.append_audit_event(layout["events_log"], event)
    if disclosure:
        print(disclosure)
    approved, reason = trust_store_io.verify_human_attestation(trust_root)
    if approved:
        raw_env = ir_core.seal_envelope("human_attestation", "human", (layout["structure_map"],), (), ())
    else:
        raw_env = _fail_envelope("human_attestation", "KP1B_ATTESTATION_DENIED", layout["reconstruction_map"], reason)
    return (pipeline_core.evaluate_kp_transition("KP1b", (raw_env,)), reason)


def _verify_kp1c_report(
    audit_json: str, map_text: str, map_fp: str,
    baseline_json: str, builder_family: str, auditor_family: str,
) -> FactEnvelope:
    try:
        report = verify_core.parse_audit_report(audit_json)
    except ValueError as exc:
        raw = _fail_envelope("cold_map_audit", "KP1C_INVALID_AUDIT", "structure_map.md", str(exc))
        return pipeline_core.evaluate_kp_transition("KP1c", (raw,))
    baseline_fp = ir_core.compute_fingerprint(baseline_json.encode("utf-8"))
    sources = (("structure_map.md", map_text), ("surface_baseline.json", baseline_json))
    fps = (("structure_map.md", map_fp), ("surface_baseline.json", baseline_fp))
    v_env, _decided = verify_core.verify_auditor_report(report, sources, fps, builder_family, auditor_family, ())
    findings = list(v_env.findings)
    if report.verdict != "PASS" and not findings:
        findings.append(Finding(
            code="KP1C_AUDIT_REJECTED", severity="blocking", unit_id="",
            pointer="structure_map.md", message=f"Audit verdict: {report.verdict}",
            suggestion="Resolve audit issues and re-run.",
        ))
    raw = ir_core.seal_envelope("cold_map_audit", v_env.trust_tier, v_env.checked_scope, v_env.unchecked_scope, tuple(findings))
    return pipeline_core.evaluate_kp_transition("KP1c", (raw,))


def _prepare_kp1c_manifest(
    layout: dict[str, str], config: HarnessConfig,
) -> tuple[tuple[RoomManifest, ModelEndpoint, str] | None, FactEnvelope | None]:
    auditor_ep = _find_endpoint(config, "overall_auditor")
    builder_ep = _find_endpoint(config, "restructure_agent")
    if auditor_ep is None or builder_ep is None:
        raw = _fail_envelope("cold_map_audit", "KP1C_NO_ENDPOINT", "reharn.toml", "Missing auditor/builder endpoint")
        return (None, pipeline_core.evaluate_kp_transition("KP1c", (raw,)))
    manifest, m_findings = room_core.build_room_manifest(
        "KP1c", "overall_auditor", None, layout["repo_dir"], config, (), (), False
    )
    if manifest is None or m_findings:
        return (None, _seal_manifest_error("KP1c", "cold_map_audit", "KP1C_MANIFEST_ERROR", m_findings))
    return ((manifest, auditor_ep, builder_ep.family), None)


def _finalize_kp1c(
    results: tuple[SystemFnResult, ...], room_env: FactEnvelope,
    map_text: str, map_fp: str, baseline_json: str,
    builder_family: str, auditor_family: str,
) -> tuple[FactEnvelope, str | None]:
    audit_json = _extract_submitted_payload(results, "submit_audit_report")
    if audit_json is None:
        raw = _fail_envelope(
            "cold_map_audit", "KP1C_MISSING_AUDIT", "structure_map.md",
            "Missing submit_audit_report payload",
        )
        return (pipeline_core.evaluate_kp_transition("KP1c", (raw,)), None)
    if room_env.findings:
        raw = ir_core.seal_envelope(
            "cold_map_audit", "system", ("structure_map.md",),
            room_env.unchecked_scope, room_env.findings,
        )
        return (pipeline_core.evaluate_kp_transition("KP1c", (raw,)), None)
    kp1c_env = _verify_kp1c_report(
        audit_json, map_text, map_fp, baseline_json, builder_family, auditor_family
    )
    return (kp1c_env, audit_json)


def _run_kp1c_audit(
    legacy_root: str, layout: dict[str, str], config: HarnessConfig,
    map_text: str, map_fp: str, baseline_json: str,
) -> tuple[FactEnvelope, str | None]:
    prepared, err_env = _prepare_kp1c_manifest(layout, config)
    if prepared is None:
        return (err_env, None)
    manifest, auditor_ep, builder_family = prepared
    artifacts = (("structure_map.md", map_text), ("surface_baseline.json", baseline_json))
    room_env, results, _trace, _text = room_runner.run_clean_room_session(
        manifest, auditor_ep, builder_family, artifacts, legacy_root,
        None, None, None, None, config.http_timeout_sec,
    )
    return _finalize_kp1c(
        results, room_env, map_text, map_fp, baseline_json, builder_family, auditor_ep.family
    )


def _persist_kp1c_state(
    trust_root: str, repo_id: str, map_fp: str,
    audit_json: str | None, kp1c_env: FactEnvelope,
) -> None:
    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
    if ir_core.resolve_exit_code((kp1c_env,)) == 0 and audit_json is not None:
        receipt_fp = trust_store_io.write_audit_receipt(trust_root, repo_id, "KP1c", "map", audit_json)
        updated = dataclasses.replace(state, active_map_fp=map_fp, kp1c_receipt_fp=receipt_fp)
    else:
        updated = dataclasses.replace(state, active_map_fp=map_fp, kp1c_receipt_fp=None)
    trust_store_io.write_pipeline_state(trust_root, repo_id, updated)


def run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
    kp0_inputs, prep_err, prep_msg = _prepare_kp0_inputs(legacy_root, lang)
    if kp0_inputs is None:
        return (prep_err, prep_msg)
    config, ports = kp0_inputs
    adapter = ports[0]
    snapshot = repo_io.read_repo_snapshot(legacy_root, None)
    kp0_env, kp0_out = _run_kp0_zone(legacy_root, layout["kp0_scratch"], ports, config, snapshot)
    if kp0_out is None:
        return (kp0_env, "KP0 failed")
    baseline_json, inv_json, baseline_fp = kp0_out
    trust_store_io.write_surface_baseline(trust_root, repo_id, baseline_json)
    kp1a_env, _map_md = _run_kp1a_session(legacy_root, layout, config, adapter, baseline_json, inv_json)
    if ir_core.resolve_exit_code((kp1a_env,)) != 0:
        return (kp1a_env, "KP1a failed")
    state = trust_store_io.read_pipeline_state(trust_root, repo_id)
    trust_store_io.write_pipeline_state(trust_root, repo_id, dataclasses.replace(state, baseline_fp=baseline_fp))
    return (kp1a_env, "KP0+KP1a complete")


def run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, None))
    ctx, prep_err, prep_msg = _prepare_kp1b_context(trust_root, repo_id, layout, legacy_root)
    if ctx is None:
        return (prep_err, prep_msg)
    config, map_text, baseline_json, disclosure = ctx
    kp1b_env, reason = _run_kp1b_attestation(trust_root, layout, map_text, disclosure)
    if ir_core.resolve_exit_code((kp1b_env,)) != 0:
        return (kp1b_env, _append_disclosure(f"KP1b rejected: {reason}", disclosure))
    map_fp = _promote_map(trust_root, repo_id, layout["structure_map"], map_text)
    kp1c_env, audit_json = _run_kp1c_audit(legacy_root, layout, config, map_text, map_fp, baseline_json)
    _persist_kp1c_state(trust_root, repo_id, map_fp, audit_json, kp1c_env)
    if ir_core.resolve_exit_code((kp1c_env,)) != 0:
        return (kp1c_env, _append_disclosure("KP1c audit failed", disclosure))
    return (kp1c_env, _append_disclosure("KP1b+KP1c complete", disclosure))
