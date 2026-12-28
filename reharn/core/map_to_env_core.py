from __future__ import annotations

from collections import Counter
import json
import re

from reharn.core.ir_core import (
    ChainLock,
    ComplexityMetric,
    DataGraph,
    EnvSignal,
    Finding,
    LinkGraph,
    LoadEvent,
    PublicSurfaceDiff,
    PublicSurfaceInventory,
    RawSystemScan,
    RepoCutPlan,
    SpotTable,
    SurfaceEntry,
    TargetPolicy,
    UncheckedItem,
    UnitContract,
    compute_fingerprint,
)

_SYM_NAME_RE = re.compile(r"def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _make_finding(code: str, unit_id: str, pointer: str, message: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id=unit_id,
        pointer=pointer,
        message=message,
        suggestion="Resolve the Map-to-Env structural or security violation.",
    )


def _extract_symbol_name(signature: str) -> str:
    match = _SYM_NAME_RE.search(signature)
    if match is None:
        return ""
    return match.group(1)


def _effective_ceilings(unit: UnitContract, policy: TargetPolicy) -> tuple[int, int, int]:
    max_cc = policy.default_max_cc
    if unit.max_cc > 0:
        max_cc = unit.max_cc
    max_nesting = policy.default_max_nesting
    if unit.max_nesting > 0:
        max_nesting = unit.max_nesting
    max_lines = policy.default_max_lines
    if unit.max_lines > 0:
        max_lines = unit.max_lines
    return (max_cc, max_nesting, max_lines)


def _check_single_metric(
    metric: ComplexityMetric,
    ceilings: tuple[int, int, int],
    unit_id: str,
) -> tuple[Finding, ...]:
    max_cc, max_nesting, max_lines = ceilings
    findings: list[Finding] = []
    ptr = f"{metric.file}:{metric.symbol}"
    if metric.cc > max_cc:
        msg = f"cc {metric.cc} exceeds max {max_cc}"
        findings.append(_make_finding("COMPLEXITY_CC_EXCEEDED", unit_id, ptr, msg))
    if metric.nesting > max_nesting:
        msg = f"nesting {metric.nesting} exceeds max {max_nesting}"
        findings.append(_make_finding("COMPLEXITY_NESTING_EXCEEDED", unit_id, ptr, msg))
    if metric.lines > max_lines:
        msg = f"lines {metric.lines} exceeds max {max_lines}"
        findings.append(_make_finding("COMPLEXITY_LINES_EXCEEDED", unit_id, ptr, msg))
    return tuple(findings)


def _extract_entrypoint_symbols(entrypoint: str) -> tuple[str, ...]:
    if not entrypoint:
        return ()
    out: list[str] = []
    tail = entrypoint
    if ":" in entrypoint:
        tail = entrypoint.rsplit(":", 1)[-1]
        if tail:
            out.append(tail)
    if "." in tail:
        sym = tail.rsplit(".", 1)[-1]
        if sym:
            out.append(sym)
    return tuple(out)


def _intentional_break_tokens(
    cut_plan: RepoCutPlan,
    surfaces: tuple[SurfaceEntry, ...],
) -> set[str]:
    del cut_plan
    tokens: set[str] = set()
    for surface in surfaces:
        if surface.keep_verdict != "INTENTIONAL_BREAK":
            continue
        if surface.surface_id:
            tokens.add(surface.surface_id)
        if surface.entrypoint:
            tokens.add(surface.entrypoint)
        tokens.update(_extract_entrypoint_symbols(surface.entrypoint))
    return tokens


def _is_covered_by_break(item: str, tokens: set[str]) -> bool:
    return bool(item) and item in tokens


def _group_signatures_by_name(
    signatures: tuple[tuple[str, str], ...],
) -> dict[str, Counter[str]]:
    grouped: dict[str, Counter[str]] = {}
    for name, sig in signatures:
        grouped.setdefault(name, Counter())[sig] += 1
    return grouped


def _diff_name_signatures(
    name: str,
    leg_counts: Counter[str],
    tgt_counts: Counter[str],
) -> list[tuple[str, str, str]]:
    removed = sorted((leg_counts - tgt_counts).elements())
    added = sorted((tgt_counts - leg_counts).elements())
    changed: list[tuple[str, str, str]] = []
    for idx, leg_sig in enumerate(removed):
        tgt_sig = "<REMOVED>"
        if idx < len(added):
            tgt_sig = added[idx]
        changed.append((name, leg_sig, tgt_sig))
    return changed


def _diff_signature_multisets(
    legacy_sigs: tuple[tuple[str, str], ...],
    target_sigs: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str, str], ...]:
    legacy_by_name = _group_signatures_by_name(legacy_sigs)
    target_by_name = _group_signatures_by_name(target_sigs)
    empty: Counter[str] = Counter()
    changed: list[tuple[str, str, str]] = []
    for name in sorted(legacy_by_name.keys()):
        changed.extend(
            _diff_name_signatures(
                name,
                legacy_by_name[name],
                target_by_name.get(name, empty),
            )
        )
    return tuple(changed)


def build_spot_table(unit_spots: tuple[SpotTable, ...]) -> SpotTable:
    merged: set[tuple[str, str, int, str]] = set()
    for table in unit_spots:
        for spot in table.spots:
            merged.add(spot)
    return SpotTable(spots=tuple(sorted(merged)))


def check_complexity_and_purity(
    metrics: tuple[ComplexityMetric, ...],
    load_events: tuple[LoadEvent, ...],
    unit: UnitContract,
    target_policy: TargetPolicy,
) -> tuple[Finding, ...]:
    ceilings = _effective_ceilings(unit, target_policy)
    findings: list[Finding] = []
    for metric in metrics:
        if metric.file == unit.file:
            findings.extend(_check_single_metric(metric, ceilings, unit.unit_id))
    if target_policy.require_load_purity:
        for event in load_events:
            if event.file == unit.file:
                ptr = f"{event.file}:{event.line}"
                msg = f"Load-time impurity detected: {event.kind}"
                findings.append(_make_finding("LOAD_PURITY_VIOLATION", unit.unit_id, ptr, msg))
    return tuple(findings)


def _index_symbols_by_file(link_graph: LinkGraph) -> dict[str, set[str]]:
    syms_by_file: dict[str, set[str]] = {}
    for file_path, sig_name in link_graph.signatures:
        sym = _extract_symbol_name(sig_name)
        if not sym:
            sym = sig_name
        syms_by_file.setdefault(file_path, set()).add(sym)
    return syms_by_file


def _check_unit_signatures(unit: UnitContract, present: set[str]) -> tuple[Finding, ...]:
    out: list[Finding] = []
    for sig in unit.public_signatures:
        sym = _extract_symbol_name(sig)
        if sym and sym not in present:
            out.append(_make_finding("MISSING_PUBLIC_SIGNATURE", unit.unit_id, sym, f"Missing {sym}"))
    return tuple(out)


def verify_registered_files_and_signatures(
    units: tuple[UnitContract, ...],
    link_graph: LinkGraph,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    file_set = set(link_graph.files)
    syms_by_file = _index_symbols_by_file(link_graph)
    for unit in units:
        if unit.file not in file_set:
            findings.append(_make_finding("MISSING_UNIT_FILE", unit.unit_id, unit.file, "Unit file missing"))
            continue
        findings.extend(_check_unit_signatures(unit, syms_by_file.get(unit.file, set())))
    return tuple(findings)


def _check_single_env_signal(unit: UnitContract, sig: EnvSignal) -> Finding | None:
    if unit.cut_scope == "preserve":
        return None
    if sig.is_dynamic:
        return _make_finding("ENV_DYNAMIC_KEY", unit.unit_id, sig.file, "Dynamic env key read")
    if sig.key not in unit.allowed_env:
        return _make_finding("ENV_UNDECLARED_KEY", unit.unit_id, sig.key, f"Undeclared env key: {sig.key}")
    return None


def verify_static_env(
    units: tuple[UnitContract, ...],
    static_env: tuple[EnvSignal, ...],
) -> tuple[Finding, ...]:
    by_file = {u.file: u for u in units}
    findings: list[Finding] = []
    for sig in static_env:
        unit = by_file.get(sig.file)
        if unit is None:
            continue
        f = _check_single_env_signal(unit, sig)
        if f is not None:
            findings.append(f)
    return tuple(findings)


def _check_preserve_completeness(
    cut_plan: RepoCutPlan,
    hash_map: dict[str, str],
) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    missing: set[str] = set()
    for entry in cut_plan.entries:
        if entry.cut_scope != "preserve":
            continue
        expected = hash_map.get(entry.path, "")
        if not expected.strip():
            missing.add(entry.path)
            findings.append(
                _make_finding("PRESERVE_HASH_MISSING", "repo", entry.path, "Preserved file missing hash")
            )
    return (findings, missing)


def verify_preserve_hashes(
    cut_plan: RepoCutPlan,
    target_hashes: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    hash_map = dict(cut_plan.preserve_hashes)
    target_map = dict(target_hashes)
    findings, missing = _check_preserve_completeness(cut_plan, hash_map)
    for path, expected in cut_plan.preserve_hashes:
        if path in missing:
            continue
        actual = target_map.get(path)
        if actual is None:
            findings.append(_make_finding("PRESERVE_FILE_MISSING", "repo", path, "Preserved file missing"))
            continue
        if actual != expected:
            findings.append(_make_finding("PRESERVE_HASH_MISMATCH", "repo", path, "Preserved file hash mismatch"))
    return tuple(findings)


def _check_unit_manifest(
    unit: UnitContract,
    file_map: dict[str, str],
    manifest_map: dict[str, str],
) -> Finding | None:
    recorded = manifest_map.get(unit.file)
    if recorded is None:
        return _make_finding("MANIFEST_MISSING_ENTRY", unit.unit_id, unit.file, "Missing manifest entry")
    if file_map.get(unit.file) != recorded:
        return _make_finding("MANIFEST_HASH_MISMATCH", unit.unit_id, unit.file, "Manifest hash mismatch")
    return None


def verify_build_manifest(
    units: tuple[UnitContract, ...],
    file_hashes: tuple[tuple[str, str], ...],
    manifest: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    file_map = dict(file_hashes)
    manifest_map = dict(manifest)
    findings: list[Finding] = []
    for unit in units:
        if unit.cut_scope in ("reconstruct", "adapt"):
            f = _check_unit_manifest(unit, file_map, manifest_map)
            if f is not None:
                findings.append(f)
    for path in sorted(manifest_map.keys()):
        if path not in file_map:
            findings.append(_make_finding("MANIFEST_EXTRA_ENTRY", "repo", path, "Extra manifest entry"))
    return tuple(findings)


def compute_public_surface_diff(
    legacy_inv: PublicSurfaceInventory,
    target_inv: PublicSurfaceInventory,
) -> PublicSurfaceDiff:
    removed_exports = tuple(sorted(set(legacy_inv.exports) - set(target_inv.exports)))
    changed = _diff_signature_multisets(legacy_inv.signatures, target_inv.signatures)
    legacy_cli = dict(legacy_inv.cli_scripts)
    target_cli = dict(target_inv.cli_scripts)
    removed_cli = tuple(sorted(set(legacy_cli.keys()) - set(target_cli.keys())))
    removed_env = tuple(sorted(set(legacy_inv.env_keys) - set(target_inv.env_keys)))
    return PublicSurfaceDiff(
        removed_exports=removed_exports,
        changed_signatures=changed,
        removed_cli_scripts=removed_cli,
        removed_env_keys=removed_env,
    )


def _check_surface_items(
    items: tuple[str, ...],
    tokens: set[str],
    code: str,
    prefix: str,
) -> tuple[Finding, ...]:
    out: list[Finding] = []
    for item in items:
        if not _is_covered_by_break(item, tokens):
            out.append(_make_finding(code, "repo", item, f"{prefix}: {item}"))
    return tuple(out)


def verify_public_surface_diff(
    diff: PublicSurfaceDiff,
    cut_plan: RepoCutPlan,
    surfaces: tuple[SurfaceEntry, ...] = (),
) -> tuple[Finding, ...]:
    tokens = _intentional_break_tokens(cut_plan, surfaces)
    sig_names = tuple(entry[0] for entry in diff.changed_signatures)
    findings: list[Finding] = []
    findings.extend(_check_surface_items(diff.removed_exports, tokens, "SURFACE_EXPORT_REMOVED", "Export removed"))
    findings.extend(_check_surface_items(sig_names, tokens, "SURFACE_SIGNATURE_CHANGED", "Signature changed"))
    findings.extend(_check_surface_items(diff.removed_cli_scripts, tokens, "SURFACE_CLI_REMOVED", "CLI script removed"))
    findings.extend(_check_surface_items(diff.removed_env_keys, tokens, "SURFACE_ENV_REMOVED", "Env key removed"))
    return tuple(findings)


def build_data_graph(
    units: tuple[UnitContract, ...],
    link_graph: LinkGraph,
) -> DataGraph:
    edges_by_src: dict[str, set[str]] = {}
    for src, dst in link_graph.import_edges + link_graph.call_edges:
        edges_by_src.setdefault(src, set()).add(dst)
    nodes: list[tuple[str, tuple[str, ...]]] = []
    for unit in sorted(units, key=lambda u: u.file):
        deps = tuple(sorted(edges_by_src.get(unit.file, set())))
        nodes.append((unit.file, deps))
    return DataGraph(nodes=tuple(nodes))


def _scan_fingerprint(
    spot_table: SpotTable,
    complexity_metrics: tuple[ComplexityMetric, ...],
    load_events: tuple[LoadEvent, ...],
    link_graph: LinkGraph,
    env_signals: tuple[EnvSignal, ...],
    data_graph: DataGraph,
    public_inv: PublicSurfaceInventory,
    chain_lock: ChainLock,
    unchecked: tuple[UncheckedItem, ...],
) -> str:
    payload = {
        "spots": len(spot_table.spots),
        "metrics": len(complexity_metrics),
        "loads": len(load_events),
        "files": list(link_graph.files),
        "env_keys": [e.key for e in env_signals],
        "nodes": len(data_graph.nodes),
        "exports": list(public_inv.exports),
        "lock_fp": chain_lock.lock_fp,
        "unchecked": [u.item for u in unchecked],
    }
    return compute_fingerprint(json.dumps(payload, sort_keys=True).encode("utf-8"))


def bundle_raw_system_scan(
    spot_table: SpotTable,
    complexity_metrics: tuple[ComplexityMetric, ...],
    load_events: tuple[LoadEvent, ...],
    link_graph: LinkGraph,
    env_signals: tuple[EnvSignal, ...],
    data_graph: DataGraph,
    public_inv: PublicSurfaceInventory,
    chain_lock: ChainLock,
    unchecked: tuple[UncheckedItem, ...],
) -> RawSystemScan:
    fp = _scan_fingerprint(
        spot_table, complexity_metrics, load_events, link_graph,
        env_signals, data_graph, public_inv, chain_lock, unchecked,
    )
    return RawSystemScan(
        spot_table, complexity_metrics, load_events, link_graph,
        env_signals, data_graph, public_inv, chain_lock, unchecked, fp,
    )
