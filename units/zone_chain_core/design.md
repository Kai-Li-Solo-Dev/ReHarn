# Unit Design: `zone_chain_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json

from reharn.core.ir_core import (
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
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

## Function Specifications

### 1. `seal_chain_lock(spot_table: SpotTable, traces: tuple[ProbeTrace, ...]) -> ChainLock`
- Merge all `ExecutionChain` records from `traces`, deduplicating by `(chain.chain_id, chain.entrypoint, chain.ordered_spots)` and sorting deterministically by `(chain.chain_id, chain.entrypoint)`.
- Compute `hit_set` as the union of all `trace.hit_spots` across `traces`.
- Compute `all_spots` as the set of `spot[0]` (spot_id) from `spot_table.spots`.
- `dark_spots = tuple(sorted(all_spots - hit_set))`.
- `mock_cut = any(trace.internal_mock for trace in traces)`.
- Compute canonical `lock_fp = compute_fingerprint(canonical_json_bytes)` over `(chains, dark_spots, mock_cut)`.
- Return `ChainLock(chains=chains, dark_spots=dark_spots, mock_cut=mock_cut, lock_fp=lock_fp)`.

### 2. `verify_zero_dark_and_mocks(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]`
- Check `lock_data.mock_cut`: if `True`, emit blocking finding `ZONE_MOCK_CUT`.
- Check every `spot_id` in `lock_data.dark_spots`: emit blocking finding `ZONE_DARK_SPOT`.
- Check for any `spot_id` in `current_spots.spots` missing from all `lock_data.chains` `ordered_spots` (when not already in `dark_spots` and `lock_data.chains` is non-empty): emit blocking finding `ZONE_UNCOVERED_SPOT`.
- Return tuple of `Finding` objects (`()` if `0 DARK` and `0 MOCK_CUT`).

### 3. `classify_probe_fault(trace: ProbeTrace, unit_file: str, test_file: str) -> str`
**CRITICAL INVARIANT — `environment_error` passthrough**:
1. **FIRST CHECK (highest priority, unmasked)**:
   - If `trace.fault_origin == "environment_error"`: return `"environment_error"` immediately without inspecting `exit_code`, `failure_categories`, `unit_file`, or `test_file`.
   - Never mask or downgrade `environment_error` into `blind_test_bug` or `unit_under_test`.
2. If `trace.exit_code == 0 and trace.cases_failed == 0 and not trace.internal_mock`: return `"none"`.
3. If `trace.fault_origin in ("blind_test_bug", "unit_under_test")`: return `trace.fault_origin`.
4. Otherwise inspect `trace.failure_categories`:
   - If any category mentions `test_file` or starts with `"test_bug"` / `"blind_test"`: return `"blind_test_bug"`.
   - If any category mentions `env` / `"nonce_mismatch"` / `"missing_trace"`: return `"environment_error"`.
   - If any category mentions `unit_file` or `trace.cases_failed > 0` or `trace.internal_mock`: return `"unit_under_test"`.
   - Fallback (fail-closed): return `"environment_error"`.

### 4. `build_unit_diagnosis(unit_id: str, roundtrip: int, fault_origin: str, map_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str) -> UnitDiagnosisPackage`
- Validate `fault_origin` is one of `("none", "unit_under_test", "blind_test_bug", "environment_error")`; raise `ValueError` otherwise.
- Return `UnitDiagnosisPackage(unit_id=unit_id, roundtrip=roundtrip, fault_origin=fault_origin, map_to_env_findings=map_findings, chain_lock=chain_lock, raw_test_summary=raw_test_summary)`.

### 5. `impacted_units_from_breaks(units: tuple[UnitContract, ...], data_graph: DataGraph, broken_files: tuple[str, ...]) -> tuple[str, ...]`
- Build reverse dependency adjacency map from `data_graph.nodes` (`downstream -> upstream_callers`).
- Run BFS starting from `set(broken_files)` to collect all transitively impacted files (the broken files plus every file that imports/calls them).
- Map impacted files to `unit.unit_id` for all `units` whose `unit.file` is in the impacted file set.
- Return sorted unique tuple of impacted `unit_id`s.

## Helper Decomposition
- `_collect_unique_chains(traces: tuple[ProbeTrace, ...]) -> tuple[ExecutionChain, ...]`
- `_collect_hit_spots(traces: tuple[ProbeTrace, ...]) -> set[str]`
- `_build_reverse_graph(data_graph: DataGraph) -> dict[str, set[str]]`
- `_bfs_impacted_files(reverse_graph: dict[str, set[str]], seeds: tuple[str, ...]) -> set[str]`
- `_classify_from_categories(categories: tuple[str, ...], unit_file: str, test_file: str) -> str`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
