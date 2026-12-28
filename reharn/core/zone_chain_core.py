from __future__ import annotations

import json

from reharn.core.ir_core import (
    FAULT_ORIGINS,
    ChainLock,
    DataGraph,
    ExecutionChain,
    Finding,
    ProbeTrace,
    SpotTable,
    UnitContract,
    UnitDiagnosisPackage,
    compute_fingerprint,
)


def _make_finding(
    code: str,
    pointer: str,
    message: str,
    suggestion: str = "Ensure 0 DARK spots and 0 MOCK_CUT on reconstructed backbone.",
) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="zone_chain_core",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _collect_unique_chains(traces: tuple[ProbeTrace, ...]) -> tuple[ExecutionChain, ...]:
    unique: dict[tuple[str, str, tuple[str, ...]], ExecutionChain] = {}
    for trace in traces:
        for chain in trace.chains:
            key = (chain.chain_id, chain.entrypoint, chain.ordered_spots)
            unique[key] = chain
    ordered = sorted(unique.values(), key=lambda c: (c.chain_id, c.entrypoint))
    return tuple(ordered)


def _collect_hit_spots(traces: tuple[ProbeTrace, ...]) -> set[str]:
    hits: set[str] = set()
    for trace in traces:
        hits.update(trace.hit_spots)
    return hits


def _build_reverse_graph(data_graph: DataGraph) -> dict[str, set[str]]:
    reverse: dict[str, set[str]] = {}
    for src, targets in data_graph.nodes:
        for dst in targets:
            reverse.setdefault(dst, set()).add(src)
    return reverse


def _bfs_impacted_files(
    reverse_graph: dict[str, set[str]],
    seeds: tuple[str, ...],
) -> set[str]:
    visited: set[str] = set(seeds)
    queue: list[str] = list(seeds)
    while queue:
        current = queue.pop(0)
        for caller in reverse_graph.get(current, set()):
            if caller not in visited:
                visited.add(caller)
                queue.append(caller)
    return visited


def _is_env_category(lower: str) -> bool:
    env_tokens = (
        "env",
        "nonce_mismatch",
        "missing_trace",
        "sandbox",
        "home_dir",
        "timeout",
        "oversized",
        "no_tests_collected",
    )
    for token in env_tokens:
        if token in lower:
            return True
    return False


def _is_test_bug_category(lower: str, test_file: str) -> bool:
    if test_file and test_file.lower() in lower:
        return True
    return lower.startswith(("test_bug", "blind_test"))


def _classify_single_cat(cat: str, unit_file: str, test_file: str) -> str:
    lower = cat.lower()
    if _is_test_bug_category(lower, test_file):
        return "blind_test_bug"
    if _is_env_category(lower):
        return "environment_error"
    if unit_file and unit_file.lower() in lower:
        return "unit_under_test"
    return ""


def _classify_from_categories(
    categories: tuple[str, ...],
    unit_file: str,
    test_file: str,
) -> str:
    for cat in categories:
        result = _classify_single_cat(cat, unit_file, test_file)
        if result:
            return result
    return ""


def _uncovered_spot_findings(
    lock_data: ChainLock,
    current_spots: SpotTable,
) -> tuple[Finding, ...]:
    if not lock_data.chains:
        return ()
    covered: set[str] = set()
    for chain in lock_data.chains:
        covered.update(chain.ordered_spots)
    dark_set = set(lock_data.dark_spots)
    out: list[Finding] = []
    for spot in current_spots.spots:
        if spot[0] not in dark_set and spot[0] not in covered:
            out.append(_make_finding("ZONE_UNCOVERED_SPOT", spot[0], f"Uncovered: {spot[0]}"))
    return tuple(out)


def seal_chain_lock(
    spot_table: SpotTable,
    traces: tuple[ProbeTrace, ...],
) -> ChainLock:
    chains = _collect_unique_chains(traces)
    hit_set = _collect_hit_spots(traces)
    all_spots = {spot[0] for spot in spot_table.spots}
    dark_spots = tuple(sorted(all_spots - hit_set))
    mock_cut = any(trace.internal_mock for trace in traces)
    payload = {
        "chains": [[c.chain_id, c.entrypoint, list(c.ordered_spots)] for c in chains],
        "dark_spots": list(dark_spots),
        "mock_cut": mock_cut,
    }
    lock_fp = compute_fingerprint(json.dumps(payload, sort_keys=True).encode("utf-8"))
    return ChainLock(
        chains=chains,
        dark_spots=dark_spots,
        mock_cut=mock_cut,
        lock_fp=lock_fp,
    )


def verify_zero_dark_and_mocks(
    lock_data: ChainLock,
    current_spots: SpotTable,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    if lock_data.mock_cut:
        findings.append(_make_finding("ZONE_MOCK_CUT", "chain_lock", "Internal mock cut detected"))
    for spot_id in lock_data.dark_spots:
        findings.append(_make_finding("ZONE_DARK_SPOT", spot_id, f"Dark spot: {spot_id}"))
    findings.extend(_uncovered_spot_findings(lock_data, current_spots))
    return tuple(findings)


def verify_test_count_preserved(
    baseline_passed: int,
    post_passed: int,
    pointer: str,
) -> tuple[Finding, ...]:
    if baseline_passed <= 0:
        return ()
    if post_passed >= baseline_passed:
        return ()
    finding = _make_finding(
        "TEST_COUNT_REGRESSION",
        pointer,
        f"Passed test count regressed from {baseline_passed} to {post_passed}.",
        "Restore missing or failing tests so post_passed >= baseline_passed.",
    )
    return (finding,)


def _is_clean_trace(trace: ProbeTrace) -> bool:
    return trace.exit_code == 0 and trace.cases_failed == 0 and not trace.internal_mock


def _is_unit_failure_trace(trace: ProbeTrace) -> bool:
    return trace.cases_failed > 0 or trace.internal_mock


def classify_probe_fault(
    trace: ProbeTrace,
    unit_file: str,
    test_file: str,
) -> str:
    if trace.fault_origin == "environment_error":
        return "environment_error"
    if _is_clean_trace(trace):
        return "none"
    if trace.fault_origin in ("blind_test_bug", "unit_under_test"):
        return trace.fault_origin
    cat_result = _classify_from_categories(trace.failure_categories, unit_file, test_file)
    if cat_result:
        return cat_result
    if _is_unit_failure_trace(trace):
        return "unit_under_test"
    return "environment_error"


def build_unit_diagnosis(
    unit_id: str,
    roundtrip: int,
    fault_origin: str,
    map_findings: tuple[Finding, ...],
    chain_lock: ChainLock,
    raw_test_summary: str,
) -> UnitDiagnosisPackage:
    if fault_origin not in FAULT_ORIGINS:
        raise ValueError(f"invalid fault_origin: {fault_origin}")
    return UnitDiagnosisPackage(
        unit_id=unit_id,
        roundtrip=roundtrip,
        fault_origin=fault_origin,
        map_to_env_findings=map_findings,
        chain_lock=chain_lock,
        raw_test_summary=raw_test_summary,
    )


def impacted_units_from_breaks(
    units: tuple[UnitContract, ...],
    data_graph: DataGraph,
    broken_files: tuple[str, ...],
) -> tuple[str, ...]:
    reverse_graph = _build_reverse_graph(data_graph)
    impacted_files = _bfs_impacted_files(reverse_graph, broken_files)
    impacted_ids = sorted({u.unit_id for u in units if u.file in impacted_files})
    return tuple(impacted_ids)
