# Unit Design: `scan_plan_core`

## Exact Imports (`unit_preamble`)
```python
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
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`, zero load events, `allowed_env = []`, `allowed_meta_imports = []`.

## Frozen Dataclasses (Exact `[ir_schema]` Contract)
```python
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
```

## Public Signatures
```python
def classify_test_risks(test_files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, tuple[str, ...]], ...]:
def plan_repo_scan(spot_count: int, test_plan: TestDiscoveryPlan, test_risks: tuple[tuple[str, tuple[str, ...]], ...], timeout_sec: int = 60, max_batch_size: int = 8) -> ScanExecutionPlan:
def merge_batch_traces(spot_table: SpotTable, batch_results: tuple[BatchTraceResult, ...]) -> MergedScanResult:
```

## Module Constants
- `_PTY_MODULES: frozenset[str] = frozenset({"pexpect", "pty", "termios"})`
- `_NETWORK_MODULES: frozenset[str] = frozenset({"socket", "urllib", "requests", "http.client", "httpx"})`
- `_SMALL_MAX_FILES: int = 20`
- `_SMALL_MAX_SPOTS: int = 500`

## Function Specifications

### 1. `classify_test_risks(test_files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, tuple[str, ...]], ...]`
- Statically analyzes each `(rel_path, source_text)` pair using `ast.parse(source_text, filename=rel_path)`.
- On `SyntaxError`, falls back safely without raising and records empty risk tags `()` for that file.
- Walks the AST to detect imports and call targets referencing:
  - PTY risk (`"pty_risk"`): `pexpect`, `pty`, `termios` (exact name or dotted prefix such as `pexpect.popen_spawn`, `pty.openpty`, `termios.tcgetattr`).
  - Network risk (`"network_risk"`): `socket`, `urllib`, `requests`, `http.client`, `httpx` (exact name or dotted prefix such as `urllib.request`, `http.client.HTTPConnection`, `socket.create_connection`, `requests.get`, `httpx.Client`).
  - Handles `ast.Import` (`alias.name`), `ast.ImportFrom` (`node.module` and `f"{node.module}.{alias.name}"` so `from http import client` matches `http.client`), and `ast.Call` (resolving dotted attribute chain or bare name on `node.func`).
- Aggregates tags per `rel_path` (unioning if duplicate paths are provided), sorts tags within each entry, and returns a deterministic tuple sorted by `rel_path`. Clean files map to `(rel_path, ())`.

### 2. `plan_repo_scan(spot_count: int, test_plan: TestDiscoveryPlan, test_risks: tuple[tuple[str, tuple[str, ...]], ...], timeout_sec: int = 60, max_batch_size: int = 8) -> ScanExecutionPlan`
- Normalizes `test_paths = tuple(sorted(set(test_plan.test_paths)))` and `doctest_paths = tuple(sorted(set(test_plan.doctest_paths)))`.
- Computes `total_files = len(test_paths) + len(doctest_paths)`.
- Clamps `effective_timeout = max(1, timeout_sec)` and `batch_size = max(1, max_batch_size)`.
- **Empty plan (`total_files == 0`)**:
  - Returns `ScanExecutionPlan(strategy="single_shot", trace_mode="full_chains", batches=(), total_test_files=0)`.
- Builds `risk_map` from `test_risks`, keeping only entries with non-empty sorted unique risk tags. Any path absent from `test_risks` or mapped to `()` is treated as normal.
- Partitions `test_paths` into `normal_tests` (no risk tags) and `risky_tests` (non-empty risk tags).
- Determines `is_small_size = (total_files <= 20) and (spot_count <= 500)`:
  - `trace_mode = "full_chains"` if `is_small_size`, else `"compact_hits"`.
- **Single-shot mode (`is_small_size and not risky_tests`)**:
  - Returns `ScanExecutionPlan(strategy="single_shot", trace_mode="full_chains", batches=(ScanBatch(batch_id="batch_000", test_paths=test_paths, doctest_paths=doctest_paths, extra_args=test_plan.extra_args, risk_tags=(), timeout_sec=effective_timeout),), total_test_files=total_files)`.
- **Batched mode (`not is_small_size or bool(risky_tests)`)**:
  - `strategy = "batched"`.
  - Normal `test_paths`: chunked deterministically into batches of size `batch_size` with `batch_id = f"batch_{idx:03d}"`, `doctest_paths=()`, `extra_args=test_plan.extra_args`, `risk_tags=()`, `timeout_sec=effective_timeout`.
  - `doctest_paths` (if any): chunked deterministically into batches of size `batch_size` with `batch_id = f"doctest_{idx:03d}"`, `test_paths=()`, `extra_args=test_plan.extra_args`, `risk_tags=()`, `timeout_sec=effective_timeout`.
  - Risky `test_paths`: each isolated into its own single-file `ScanBatch` with `batch_id = f"risky_{idx:03d}"`, `test_paths=(path,)`, `doctest_paths=()`, `extra_args=test_plan.extra_args`, `risk_tags=risk_map[path]`, `timeout_sec=effective_timeout`.
  - Returns `ScanExecutionPlan(strategy="batched", trace_mode=trace_mode, batches=tuple(batches), total_test_files=total_files)`.

### 3. `merge_batch_traces(spot_table: SpotTable, batch_results: tuple[BatchTraceResult, ...]) -> MergedScanResult`
- Seals unified `ChainLock` via `seal_chain_lock(spot_table, tuple(r.trace for r in batch_results))`, preserving `hit_spots` and `chains` from all batches even when one or more batches fail or time out.
- Sums `cases_passed = sum(r.trace.cases_passed for r in batch_results)` and `cases_failed = sum(r.trace.cases_failed for r in batch_results)`.
- Records every failed batch where `r.exit_code != 0 or r.trace.exit_code != 0 or r.trace.cases_failed > 0` as a 5-tuple `(r.batch_id, effective_rc, r.trace.fault_origin, r.trace.failure_categories, r.stderr_tail)` in `failed_batches`, where `effective_rc` is `r.exit_code` if non-zero else `r.trace.exit_code`.
- Sets `all_passed = (len(failed_batches) == 0)` and `partial_batches = (len(failed_batches) > 0 and len(failed_batches) < len(batch_results))`.
- Returns `MergedScanResult(chain_lock=chain_lock, cases_passed=cases_passed, cases_failed=cases_failed, failed_batches=failed_batches, all_passed=all_passed, partial_batches=partial_batches)`.

## Helper Decomposition
- `_matches_module(name: str, modules: frozenset[str]) -> bool`
- `_record_module_risks(name: str, tags: set[str]) -> None`
- `_extract_dotted_name(expr: ast.AST) -> str`
- `_scan_import_node(node: ast.AST, tags: set[str]) -> None`
- `_scan_source_risks(rel_path: str, source: str) -> tuple[str, ...]`
- `_build_risk_map(test_risks: tuple[tuple[str, tuple[str, ...]], ...]) -> dict[str, tuple[str, ...]]`
- `_partition_tests(test_paths: tuple[str, ...], risk_map: dict[str, tuple[str, ...]]) -> tuple[tuple[str, ...], tuple[str, ...]]`
- `_chunk_paths(paths: tuple[str, ...], batch_size: int) -> tuple[tuple[str, ...], ...]`
- `_make_normal_batches(normal_tests: tuple[str, ...], extra_args: tuple[str, ...], timeout_sec: int, batch_size: int) -> list[ScanBatch]`
- `_make_doctest_batches(doctest_paths: tuple[str, ...], extra_args: tuple[str, ...], timeout_sec: int, batch_size: int) -> list[ScanBatch]`
- `_make_risky_batches(risky_tests: tuple[str, ...], risk_map: dict[str, tuple[str, ...]], extra_args: tuple[str, ...], timeout_sec: int) -> list[ScanBatch]`
- `_is_failed_batch(result: BatchTraceResult) -> bool`
- `_effective_exit_code(result: BatchTraceResult) -> int`
- `_collect_failed_batches(batch_results: tuple[BatchTraceResult, ...]) -> tuple[tuple[str, int, str, tuple[str, ...], str], ...]`

## Constraints
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Zero `ast.IfExp` (no inline ternary expressions).
- Pure stdlib only; zero I/O, zero load events, no filesystem/network/environment access.
