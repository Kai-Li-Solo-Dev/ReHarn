from __future__ import annotations

import ast
import dataclasses

from reharn.core.ir_core import (
    ChainLock,
    ProbeTrace,
    SpotTable,
    TestDiscoveryPlan,
)
from reharn.core.zone_chain_core import seal_chain_lock

_PTY_MODULES: frozenset[str] = frozenset({"pexpect", "pty", "termios"})
_NETWORK_MODULES: frozenset[str] = frozenset(
    {"socket", "urllib", "requests", "http.client", "httpx"}
)
_SMALL_MAX_FILES: int = 20
_SMALL_MAX_SPOTS: int = 500


@dataclasses.dataclass(frozen=True)
class ScanBatch:
    batch_id: str
    test_paths: tuple[str, ...]
    doctest_paths: tuple[str, ...]
    extra_args: tuple[str, ...]
    risk_tags: tuple[str, ...]
    timeout_sec: int


@dataclasses.dataclass(frozen=True)
class ScanExecutionPlan:
    strategy: str
    trace_mode: str
    batches: tuple[ScanBatch, ...]
    total_test_files: int


@dataclasses.dataclass(frozen=True)
class BatchTraceResult:
    batch_id: str
    test_paths: tuple[str, ...]
    exit_code: int
    trace: ProbeTrace
    stderr_tail: str
    risk_tags: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class MergedScanResult:
    chain_lock: ChainLock
    cases_passed: int
    cases_failed: int
    failed_batches: tuple[tuple[str, int, str, tuple[str, ...], str], ...]
    all_passed: bool
    partial_batches: bool


def _matches_module(name: str, modules: frozenset[str]) -> bool:
    if not name:
        return False
    for mod in modules:
        if name == mod:
            return True
        if name.startswith(f"{mod}."):
            return True
    return False


def _record_module_risks(name: str, tags: set[str]) -> None:
    if _matches_module(name, _PTY_MODULES):
        tags.add("pty_risk")
    if _matches_module(name, _NETWORK_MODULES):
        tags.add("network_risk")


def _extract_dotted_name(expr: ast.AST) -> str:
    parts: list[str] = []
    current: ast.AST = expr
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        parts.reverse()
        return ".".join(parts)
    return ""


def _scan_import_from(node: ast.ImportFrom, tags: set[str]) -> None:
    if node.level > 0:
        return
    if node.module is None:
        return
    _record_module_risks(node.module, tags)
    for alias in node.names:
        _record_module_risks(f"{node.module}.{alias.name}", tags)


def _scan_import_node(node: ast.AST, tags: set[str]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            _record_module_risks(alias.name, tags)
        return
    if isinstance(node, ast.ImportFrom):
        _scan_import_from(node, tags)
        return
    if isinstance(node, ast.Call):
        _record_module_risks(_extract_dotted_name(node.func), tags)


def _scan_source_risks(rel_path: str, source: str) -> tuple[str, ...]:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return ()
    tags: set[str] = set()
    for node in ast.walk(tree):
        _scan_import_node(node, tags)
    return tuple(sorted(tags))


def classify_test_risks(
    test_files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    by_path: dict[str, set[str]] = {}
    for rel_path, source in test_files:
        tags = by_path.setdefault(rel_path, set())
        tags.update(_scan_source_risks(rel_path, source))
    result: list[tuple[str, tuple[str, ...]]] = []
    for rel_path in sorted(by_path):
        result.append((rel_path, tuple(sorted(by_path[rel_path]))))
    return tuple(result)


def _build_risk_map(
    test_risks: tuple[tuple[str, tuple[str, ...]], ...],
) -> dict[str, tuple[str, ...]]:
    risk_map: dict[str, tuple[str, ...]] = {}
    for path, tags in test_risks:
        cleaned = tuple(sorted(set(tags)))
        if cleaned:
            existing = risk_map.get(path, ())
            risk_map[path] = tuple(sorted(set(existing) | set(cleaned)))
    return risk_map


def _partition_tests(
    test_paths: tuple[str, ...],
    risk_map: dict[str, tuple[str, ...]],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    normal: list[str] = []
    risky: list[str] = []
    for path in test_paths:
        if path in risk_map:
            risky.append(path)
        else:
            normal.append(path)
    return (tuple(normal), tuple(risky))


def _chunk_paths(
    paths: tuple[str, ...],
    batch_size: int,
) -> tuple[tuple[str, ...], ...]:
    chunks: list[tuple[str, ...]] = []
    for start in range(0, len(paths), batch_size):
        chunks.append(paths[start : start + batch_size])
    return tuple(chunks)


def _make_normal_batches(
    normal_tests: tuple[str, ...],
    extra_args: tuple[str, ...],
    timeout_sec: int,
    batch_size: int,
) -> list[ScanBatch]:
    batches: list[ScanBatch] = []
    for idx, chunk in enumerate(_chunk_paths(normal_tests, batch_size)):
        batches.append(
            ScanBatch(
                batch_id=f"batch_{idx:03d}",
                test_paths=chunk,
                doctest_paths=(),
                extra_args=extra_args,
                risk_tags=(),
                timeout_sec=timeout_sec,
            )
        )
    return batches


def _make_doctest_batches(
    doctest_paths: tuple[str, ...],
    extra_args: tuple[str, ...],
    timeout_sec: int,
    batch_size: int,
) -> list[ScanBatch]:
    batches: list[ScanBatch] = []
    for idx, chunk in enumerate(_chunk_paths(doctest_paths, batch_size)):
        batches.append(
            ScanBatch(
                batch_id=f"doctest_{idx:03d}",
                test_paths=(),
                doctest_paths=chunk,
                extra_args=extra_args,
                risk_tags=(),
                timeout_sec=timeout_sec,
            )
        )
    return batches


def _make_risky_batches(
    risky_tests: tuple[str, ...],
    risk_map: dict[str, tuple[str, ...]],
    extra_args: tuple[str, ...],
    timeout_sec: int,
) -> list[ScanBatch]:
    batches: list[ScanBatch] = []
    for idx, path in enumerate(risky_tests):
        batches.append(
            ScanBatch(
                batch_id=f"risky_{idx:03d}",
                test_paths=(path,),
                doctest_paths=(),
                extra_args=extra_args,
                risk_tags=risk_map[path],
                timeout_sec=timeout_sec,
            )
        )
    return batches


def _resolve_trace_mode(is_small_size: bool) -> str:
    if is_small_size:
        return "full_chains"
    return "compact_hits"


def _build_batched_plan(
    normal_tests: tuple[str, ...],
    doctest_paths: tuple[str, ...],
    risky_tests: tuple[str, ...],
    risk_map: dict[str, tuple[str, ...]],
    extra_args: tuple[str, ...],
    timeout_sec: int,
    batch_size: int,
    is_small: bool,
    total_files: int,
) -> ScanExecutionPlan:
    batches = _make_normal_batches(normal_tests, extra_args, timeout_sec, batch_size)
    batches.extend(_make_doctest_batches(doctest_paths, extra_args, timeout_sec, batch_size))
    batches.extend(_make_risky_batches(risky_tests, risk_map, extra_args, timeout_sec))
    return ScanExecutionPlan("batched", _resolve_trace_mode(is_small), tuple(batches), total_files)


def plan_repo_scan(
    spot_count: int,
    test_plan: TestDiscoveryPlan,
    test_risks: tuple[tuple[str, tuple[str, ...]], ...],
    timeout_sec: int = 60,
    max_batch_size: int = 8,
) -> ScanExecutionPlan:
    test_paths = tuple(sorted(set(test_plan.test_paths)))
    doctest_paths = tuple(sorted(set(test_plan.doctest_paths)))
    total_files = len(test_paths) + len(doctest_paths)
    if total_files == 0:
        return ScanExecutionPlan("single_shot", "full_chains", (), 0)
    eff_timeout = max(1, timeout_sec)
    batch_size = max(1, max_batch_size)
    risk_map = _build_risk_map(test_risks)
    normal_tests, risky_tests = _partition_tests(test_paths, risk_map)
    is_small = total_files <= _SMALL_MAX_FILES and spot_count <= _SMALL_MAX_SPOTS
    if is_small and not risky_tests:
        single = ScanBatch("batch_000", test_paths, doctest_paths, test_plan.extra_args, (), eff_timeout)
        return ScanExecutionPlan("single_shot", "full_chains", (single,), total_files)
    return _build_batched_plan(
        normal_tests, doctest_paths, risky_tests, risk_map,
        test_plan.extra_args, eff_timeout, batch_size, is_small, total_files,
    )


def _is_failed_batch(result: BatchTraceResult) -> bool:
    if result.exit_code != 0:
        return True
    if result.trace.exit_code != 0:
        return True
    if result.trace.fault_origin != "none":
        return True
    return result.trace.cases_failed > 0


def _effective_exit_code(result: BatchTraceResult) -> int:
    if result.exit_code != 0:
        return result.exit_code
    return result.trace.exit_code


def _collect_failed_batches(
    batch_results: tuple[BatchTraceResult, ...],
) -> tuple[tuple[str, int, str, tuple[str, ...], str], ...]:
    failed: list[tuple[str, int, str, tuple[str, ...], str]] = []
    for result in batch_results:
        if _is_failed_batch(result):
            failed.append(
                (
                    result.batch_id,
                    _effective_exit_code(result),
                    result.trace.fault_origin,
                    result.trace.failure_categories,
                    result.stderr_tail,
                )
            )
    return tuple(failed)


def merge_batch_traces(
    spot_table: SpotTable,
    batch_results: tuple[BatchTraceResult, ...],
) -> MergedScanResult:
    traces = tuple(r.trace for r in batch_results)
    chain_lock = seal_chain_lock(spot_table, traces)
    cases_passed = sum(r.trace.cases_passed for r in batch_results)
    cases_failed = sum(r.trace.cases_failed for r in batch_results)
    failed_batches = _collect_failed_batches(batch_results)
    all_passed = len(failed_batches) == 0
    partial_batches = 0 < len(failed_batches) < len(batch_results)
    return MergedScanResult(
        chain_lock=chain_lock,
        cases_passed=cases_passed,
        cases_failed=cases_failed,
        failed_batches=failed_batches,
        all_passed=all_passed,
        partial_batches=partial_batches,
    )
