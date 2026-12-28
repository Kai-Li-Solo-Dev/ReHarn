# Unit Design: `zone_chain_core`

## Exact Imports (`unit_preamble`)
```python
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
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`, zero load events, `allowed_env = []`, `allowed_meta_imports = []`.

## Public Signatures
```python
def seal_chain_lock(spot_table: SpotTable, traces: tuple[ProbeTrace, ...]) -> ChainLock:
def verify_zero_dark_and_mocks(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]:
def verify_test_count_preserved(baseline_passed: int, post_passed: int, pointer: str) -> tuple[Finding, ...]:
def classify_probe_fault(trace: ProbeTrace, unit_file: str, test_file: str) -> str:
def build_unit_diagnosis(unit_id: str, roundtrip: int, fault_origin: str, map_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str) -> UnitDiagnosisPackage:
def impacted_units_from_breaks(units: tuple[UnitContract, ...], data_graph: DataGraph, broken_files: tuple[str, ...]) -> tuple[str, ...]:
```

## Function Specifications

### 1. `seal_chain_lock(spot_table: SpotTable, traces: tuple[ProbeTrace, ...]) -> ChainLock`
- Merge all `ExecutionChain` records from `traces`, deduplicating by `(chain.chain_id, chain.entrypoint, chain.ordered_spots)` and sorting deterministically by `(chain.chain_id, chain.entrypoint)`.
- Compute `hit_set` as the union of all `trace.hit_spots` across `traces`.
- Compute `all_spots` as the set of `spot[0]` (`spot_id`) from `spot_table.spots`.
- `dark_spots = tuple(sorted(all_spots - hit_set))`.
- `mock_cut = any(trace.internal_mock for trace in traces)`.
- Build exact JSON payload:
  `payload = {"chains": [[c.chain_id, c.entrypoint, list(c.ordered_spots)] for c in chains], "dark_spots": list(dark_spots), "mock_cut": mock_cut}`.
- Compute `lock_fp = compute_fingerprint(json.dumps(payload, sort_keys=True).encode("utf-8"))` using `json.dumps` with `sort_keys=True` and default separators (`(", ", ": ")`).
- Return `ChainLock(chains=chains, dark_spots=dark_spots, mock_cut=mock_cut, lock_fp=lock_fp)`.

### 2. `verify_zero_dark_and_mocks(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]`
- Check `lock_data.mock_cut`: if `True`, emit blocking finding `ZONE_MOCK_CUT` (`unit_id="zone_chain_core"`, `pointer="chain_lock"`).
- Check every `spot_id` in `lock_data.dark_spots`: emit blocking finding `ZONE_DARK_SPOT` (`unit_id="zone_chain_core"`, `pointer=spot_id`).
- Check for any `spot_id` in `current_spots.spots` missing from all `lock_data.chains` `ordered_spots` (when not already in `dark_spots` and `lock_data.chains` is non-empty): emit blocking finding `ZONE_UNCOVERED_SPOT` (`unit_id="zone_chain_core"`, `pointer=spot_id`).
- Return tuple of `Finding` objects (`()` if `0 DARK`, `0 MOCK_CUT`, and `0 UNCOVERED`).

### 3. `verify_test_count_preserved(baseline_passed: int, post_passed: int, pointer: str) -> tuple[Finding, ...]`
- Guard against missing or non-positive baseline: if `baseline_passed <= 0`, return `()`.
- If `post_passed >= baseline_passed`, return `()`.
- Otherwise (`baseline_passed > 0` and `post_passed < baseline_passed`), return a 1-element tuple containing a blocking `Finding`:
  - `code = "TEST_COUNT_REGRESSION"`
  - `severity = "BLOCKING"`
  - `unit_id = "zone_chain_core"`
  - `pointer = pointer`
  - `message = f"Passed test count regressed from {baseline_passed} to {post_passed}."`
  - `suggestion = "Restore missing or failing tests so post_passed >= baseline_passed."`

### 4. `classify_probe_fault(trace: ProbeTrace, unit_file: str, test_file: str) -> str`
**CRITICAL INVARIANT — `environment_error` passthrough & P8 environment fault classification**:
1. **FIRST CHECK (highest priority, unmasked)**:
   - If `trace.fault_origin == "environment_error"`: return `"environment_error"` immediately without inspecting `exit_code`, `failure_categories`, `unit_file`, or `test_file`.
   - Never mask or downgrade `environment_error` into `blind_test_bug` or `unit_under_test`.
2. If `trace.exit_code == 0 and trace.cases_failed == 0 and not trace.internal_mock`: return `"none"`.
3. If `trace.fault_origin in ("blind_test_bug", "unit_under_test")`: return `trace.fault_origin`.
4. Otherwise iterate `trace.failure_categories` in order with **per-category first-match-wins** evaluation (for each single category `cat`, compute `lower = cat.lower()` for case-insensitive matching and test rules in strict order `test_bug -> env -> unit_file`, returning immediately on the first matching category — NOT scanning all categories for `test_bug` before checking `env`):
   - `test_bug`: if `(bool(test_file) and test_file.lower() in lower)` (empty-string guard on `test_file`) or `lower.startswith(("test_bug", "blind_test"))`: return `"blind_test_bug"`.
   - `env` (extended in `0.6.0` for P8): if any token in `("env", "nonce_mismatch", "missing_trace", "sandbox", "home_dir", "timeout", "oversized", "no_tests_collected")` is a substring of `lower`: return `"environment_error"`.
   - `unit_file`: if `bool(unit_file) and unit_file.lower() in lower` (empty-string guard on `unit_file`): return `"unit_under_test"`.
5. If no category matched and `(trace.cases_failed > 0 or trace.internal_mock)`: return `"unit_under_test"`.
6. Fallback (fail-closed): return `"environment_error"`.

### 5. `build_unit_diagnosis(unit_id: str, roundtrip: int, fault_origin: str, map_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str) -> UnitDiagnosisPackage`
- Validate `fault_origin in FAULT_ORIGINS` (`("none", "unit_under_test", "blind_test_bug", "environment_error")`); raise `ValueError` otherwise.
- Return `UnitDiagnosisPackage(unit_id=unit_id, roundtrip=roundtrip, fault_origin=fault_origin, map_to_env_findings=map_findings, chain_lock=chain_lock, raw_test_summary=raw_test_summary)`.

### 6. `impacted_units_from_breaks(units: tuple[UnitContract, ...], data_graph: DataGraph, broken_files: tuple[str, ...]) -> tuple[str, ...]`
- Build reverse dependency adjacency map from `data_graph.nodes` (`downstream -> upstream_callers`).
- Run BFS starting from `set(broken_files)` to collect all transitively impacted files (the broken files plus every file that imports/calls them).
- Map impacted files to `unit.unit_id` for all `units` whose `unit.file` is in the impacted file set.
- Return sorted unique tuple of impacted `unit_id`s.

## Helper Decomposition
- `_make_finding(code: str, pointer: str, message: str, suggestion: str = "Ensure 0 DARK spots and 0 MOCK_CUT on reconstructed backbone.") -> Finding`
- `_collect_unique_chains(traces: tuple[ProbeTrace, ...]) -> tuple[ExecutionChain, ...]`
- `_collect_hit_spots(traces: tuple[ProbeTrace, ...]) -> set[str]`
- `_build_reverse_graph(data_graph: DataGraph) -> dict[str, set[str]]`
- `_bfs_impacted_files(reverse_graph: dict[str, set[str]], seeds: tuple[str, ...]) -> set[str]`
- `_is_env_category(lower: str) -> bool`
- `_is_test_bug_category(lower: str, test_file: str) -> bool`
- `_classify_single_cat(cat: str, unit_file: str, test_file: str) -> str`
- `_classify_from_categories(categories: tuple[str, ...], unit_file: str, test_file: str) -> str`
- `_uncovered_spot_findings(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]`
- `_is_clean_trace(trace: ProbeTrace) -> bool`
- `_is_unit_failure_trace(trace: ProbeTrace) -> bool`

## Constraints
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Zero `ast.IfExp` (no inline ternary expressions).
- Pure stdlib only; no filesystem, network, or environment access; zero load events.
