from __future__ import annotations

import json
import secrets

from reharn.adapters.registry import get_language_adapter
from reharn.core.ir_core import (
    FactEnvelope,
    Finding,
    HarnessConfig,
    ModelEndpoint,
    PipelineState,
    PublicSurfaceInventory,
    RepoSnapshot,
    SupplyMount,
    SurfaceBaseline,
    SystemFnResult,
    compute_fingerprint,
    seal_envelope,
)
from reharn.core.ports_core import LanguageAdapter
from reharn.core.room_core import build_room_manifest, parse_harness_config
from reharn.core.verify_core import parse_audit_report, verify_auditor_report
from reharn.units.repo_io import (
    load_config_text,
    read_repo_file_bounded,
    read_repo_snapshot,
    write_atomic_text,
)
from reharn.units.room_runner import run_clean_room_session, run_room_probe
from reharn.units.trust_store_io import (
    read_pipeline_state,
    read_surface_baseline,
    resolve_trust_root,
    verify_human_attestation,
    write_approved_map_root,
    write_audit_receipt,
    write_pipeline_state,
    write_surface_baseline,
)


def _extract_submitted_payload(
    results: tuple[SystemFnResult, ...],
    fn_name: str,
) -> str | None:
    for res in reversed(results):
        if res.fn_name == fn_name and res.ok:
            return res.payload_json
    return None


def _find_endpoint(config: HarnessConfig, role: str) -> ModelEndpoint | None:
    for ep in config.endpoints:
        if ep.role == role:
            return ep
    return None


def _fail_envelope(source: str, code: str, pointer: str, msg: str) -> FactEnvelope:
    finding = Finding(code, "BLOCKING", source, pointer, msg, "Resolve gate failure.")
    return seal_envelope(source, "system", (source,), (), (finding,))


def _inv_to_dict(inv: PublicSurfaceInventory) -> dict[str, object]:
    return {
        "exports": list(inv.exports),
        "signatures": [[k, v] for k, v in inv.signatures],
        "cli_scripts": [[k, v] for k, v in inv.cli_scripts],
        "env_keys": list(inv.env_keys),
    }


def _build_surface_baseline(
    legacy_fp: str,
    inv: PublicSurfaceInventory,
    test_paths: tuple[str, ...],
    live_files: tuple[str, ...],
) -> tuple[SurfaceBaseline, str]:
    tests_fp = compute_fingerprint(json.dumps(list(test_paths)).encode("utf-8"))
    payload = {
        "legacy_fp": legacy_fp,
        "surface_tests_fp": tests_fp,
        "public_inventory": _inv_to_dict(inv),
        "live_files": list(live_files),
    }
    raw = json.dumps(payload, sort_keys=True)
    base_fp = compute_fingerprint(raw.encode("utf-8"))
    baseline = SurfaceBaseline(legacy_fp, (), tests_fp, inv, live_files, base_fp)
    return (baseline, raw)


def _snapshot_pyproject(snapshot: RepoSnapshot) -> str:
    for rel, text in snapshot.files:
        if rel == "pyproject.toml":
            return text
    return ""


def _run_kp0_zone(
    legacy_root: str, trust_root: str, repo_id: str,
    adapter: LanguageAdapter, config: HarnessConfig, snapshot: RepoSnapshot,
) -> tuple[FactEnvelope, str | None, str]:
    spot_table, _m, _l, _u = adapter.observe_legacy(snapshot.files)
    inv = adapter.extract_public_surface(snapshot.files, _snapshot_pyproject(snapshot))
    paths = tuple(rel for rel, _ in snapshot.files)
    test_paths = adapter.discover_legacy_tests(paths)
    if not test_paths:
        return (_fail_envelope("KP0", "KP0_NO_TESTS", legacy_root, "No legacy tests"), None, "")
    nonce = secrets.token_hex(16)
    argv, stdin_b = adapter.build_zone_pytest_invocation(legacy_root, test_paths, spot_table, (), nonce, config.target_venv)
    scratch = f"{trust_root}/repos/{repo_id}/kp0_scratch"
    mounts = (SupplyMount(kind="legacy_ro", source_path=legacy_root, target_path=legacy_root, read_only=True),)
    manifest, mf = build_room_manifest("KP1a", "restructure_agent", None, scratch, config, ("PATH",), mounts, True)
    if manifest is None:
        return (seal_envelope("KP0", "system", ("KP0",), (), mf), None, "")
    code, _o, _e, fd_b = run_room_probe(manifest, argv, stdin_b, config.http_timeout_sec)
    trace = adapter.parse_fd_trace(fd_b, nonce, code)
    if trace.exit_code != 0 or trace.cases_failed > 0 or trace.fault_origin != "none":
        return (_fail_envelope("KP0", "KP0_ZONE_FAIL", legacy_root, "Legacy tests failed"), None, "")
    legacy_fp = compute_fingerprint(json.dumps(list(snapshot.file_hashes)).encode("utf-8"))
    _base, base_json = _build_surface_baseline(legacy_fp, inv, test_paths, paths)
    return (seal_envelope("KP0", "system", ("KP0",), (), ()), base_json, json.dumps(_inv_to_dict(inv), sort_keys=True))


def _promote_map(trust_root: str, repo_id: str, map_text: str) -> str:
    map_fp = compute_fingerprint(map_text.encode("utf-8"))
    target = f"{trust_root}/{repo_id}/structure_map.md"
    write_atomic_text(target, map_text)
    write_approved_map_root(trust_root, repo_id, map_fp, "APPROVED")
    return map_fp


def _update_state_baseline(state: PipelineState, legacy_root: str, base_fp: str) -> PipelineState:
    return PipelineState(
        state.repo_id,
        legacy_root,
        state.target_root,
        base_fp,
        state.active_map_fp,
        state.kp1c_receipt_fp,
        state.kp2b_receipts,
        state.sealed_units,
        state.unit_roundtrips,
        state.seam_roundtrip_count,
        state.kp4_receipt_fp,
        state.pending_cards,
        state.reviewed_decisions,
    )


def _update_state_audit(state: PipelineState, map_fp: str, receipt_fp: str) -> PipelineState:
    return PipelineState(
        state.repo_id,
        state.legacy_root,
        state.target_root,
        state.baseline_fp,
        map_fp,
        receipt_fp,
        state.kp2b_receipts,
        state.sealed_units,
        state.unit_roundtrips,
        state.seam_roundtrip_count,
        state.kp4_receipt_fp,
        state.pending_cards,
        state.reviewed_decisions,
    )


def _run_kp1a(
    legacy_root: str,
    trust_root: str,
    repo_id: str,
    config: HarnessConfig,
    adapter: LanguageAdapter,
    base_json: str,
    inv_json: str,
) -> tuple[FactEnvelope, str]:
    ep = _find_endpoint(config, "restructure_agent")
    if ep is None:
        return (_fail_envelope("KP1a", "KP1A_NO_ENDPOINT", "restructure_agent", "Missing endpoint"), "Missing endpoint")
    manifest, mf = build_room_manifest("KP1a", "restructure_agent", None, f"{trust_root}/{repo_id}", config, (), (), False)
    if manifest is None:
        return (seal_envelope("KP1a", "system", ("KP1a",), (), mf), "Manifest rejected")
    arts = (("surface_baseline.json", base_json), ("public_inventory.json", inv_json))
    _env, results, _tr, _txt = run_clean_room_session(manifest, ep, None, arts, legacy_root, adapter, None, None, None, config.http_timeout_sec)
    submitted = _extract_submitted_payload(results, "submit_reconstruction_map")
    if submitted is None:
        return (_fail_envelope("KP1a", "KP1A_NO_SUBMIT", "submit_reconstruction_map", "Missing map submission"), "No map submitted")
    write_atomic_text(f"{trust_root}/{repo_id}/reconstruction_map.md", submitted)
    return (seal_envelope("KP1a", "system", ("KP0", "KP1a"), (), ()), "KP0+KP1a complete")


def run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id = resolve_trust_root(legacy_root)
    config, cfg_f = parse_harness_config(load_config_text(legacy_root))
    if cfg_f:
        return (seal_envelope("KP0", "system", ("config",), (), cfg_f), "Invalid harness config")
    adapter = get_language_adapter(lang)
    snapshot = read_repo_snapshot(legacy_root, None)
    kp0_env, base_json, inv_json = _run_kp0_zone(legacy_root, trust_root, repo_id, adapter, config, snapshot)
    if base_json is None:
        return (kp0_env, "KP0 failed")
    base_fp = write_surface_baseline(trust_root, repo_id, base_json)
    state = _update_state_baseline(read_pipeline_state(trust_root, repo_id), legacy_root, base_fp)
    write_pipeline_state(trust_root, repo_id, state)
    return _run_kp1a(legacy_root, trust_root, repo_id, config, adapter, base_json, inv_json)


def _run_kp1c_audit(
    legacy_root: str, trust_root: str, repo_id: str,
    config: HarnessConfig, map_text: str, map_fp: str,
) -> tuple[FactEnvelope, str]:
    aud_ep = _find_endpoint(config, "overall_auditor")
    b_ep = _find_endpoint(config, "restructure_agent")
    if aud_ep is None or b_ep is None:
        return (_fail_envelope("KP1c", "KP1C_NO_ENDPOINT", "overall_auditor", "Missing endpoints"), "Missing endpoints")
    manifest, mf = build_room_manifest("KP1c", "overall_auditor", None, f"{trust_root}/{repo_id}", config, (), (), False)
    if manifest is None:
        return (seal_envelope("KP1c", "system", ("KP1c",), (), mf), "Manifest rejected")
    base_json = read_surface_baseline(trust_root, repo_id) or "{}"
    arts = (("structure_map.md", map_text), ("surface_baseline.json", base_json))
    _e, results, _t, _x = run_clean_room_session(manifest, aud_ep, b_ep.family, arts, legacy_root, None, None, None, None, config.http_timeout_sec)
    audit_json = _extract_submitted_payload(results, "submit_audit_report")
    if audit_json is None:
        return (_fail_envelope("KP1c", "KP1C_NO_AUDIT", "submit_audit_report", "Missing audit"), "No audit submitted")
    report = parse_audit_report(audit_json)
    env, _dec = verify_auditor_report(report, arts, (("map_fp", map_fp),), b_ep.family, aud_ep.family, ())
    receipt_fp = write_audit_receipt(trust_root, repo_id, "KP1c", "map", audit_json)
    state = _update_state_audit(read_pipeline_state(trust_root, repo_id), map_fp, receipt_fp)
    write_pipeline_state(trust_root, repo_id, state)
    return (env, "KP1b+KP1c complete")


def run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]:
    trust_root, repo_id = resolve_trust_root(legacy_root)
    config, cfg_f = parse_harness_config(load_config_text(legacy_root))
    if cfg_f:
        return (seal_envelope("KP1b", "system", ("config",), (), cfg_f), "Invalid config")
    try:
        map_text = read_repo_file_bounded(f"{trust_root}/{repo_id}", "reconstruction_map.md", config.max_repo_read_bytes)
    except (OSError, ValueError, PermissionError) as exc:
        return (_fail_envelope("KP1b", "KP1B_NO_MAP", "reconstruction_map.md", str(exc)), "Missing map")
    approved, reason = verify_human_attestation(trust_root)
    if not approved:
        return (_fail_envelope("KP1b", "KP1B_DECLINED", "human", reason), reason)
    map_fp = _promote_map(trust_root, repo_id, map_text)
    return _run_kp1c_audit(legacy_root, trust_root, repo_id, config, map_text, map_fp)
