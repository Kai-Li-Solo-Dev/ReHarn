# Unit Design: `map_to_env_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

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
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

## Function Specifications

### 1. `build_spot_table(unit_spots: tuple[SpotTable, ...]) -> SpotTable`
- Merge all `spots` tuples from `unit_spots`, deduplicate by exact tuple `(spot_id, file, line, symbol)`, and sort deterministically.
- Return `SpotTable(spots=tuple(sorted_unique))`.

### 2. `check_complexity_and_purity(metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], unit: UnitContract, target_policy: TargetPolicy) -> tuple[Finding, ...]`
- Compute effective ceilings: `max_cc = unit.max_cc if unit.max_cc > 0 else target_policy.default_max_cc` (using `if/else`, no `IfExp`), and similarly for `max_nesting` and `max_lines`.
- For each metric where `metric.file == unit.file`:
  - `metric.cc > max_cc` -> blocking `COMPLEXITY_CC_EXCEEDED`.
  - `metric.nesting > max_nesting` -> blocking `COMPLEXITY_NESTING_EXCEEDED`.
  - `metric.lines > max_lines` -> blocking `COMPLEXITY_LINES_EXCEEDED`.
- If `target_policy.require_load_purity`:
  - For each `event` in `load_events` where `event.file == unit.file`: emit blocking `LOAD_PURITY_VIOLATION`.

### 3. `verify_registered_files_and_signatures(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> tuple[Finding, ...]`
- Registered files = `{u.file for u in units}`.
- For each `unit` in `units`:
  - If `unit.file not in link_graph.files`: emit blocking `MISSING_UNIT_FILE`.
  - Build set of symbol names present in `link_graph.signatures` for `unit.file`.
  - For each declared `sig` in `unit.public_signatures`, extract symbol name (`def <name>(`); if missing, emit blocking `MISSING_PUBLIC_SIGNATURE`.

### 4. `verify_static_env(units: tuple[UnitContract, ...], static_env: tuple[EnvSignal, ...]) -> tuple[Finding, ...]`
- Map `file -> UnitContract`.
- For each `signal` in `static_env`:
  - Skip if file is not in units or `unit.cut_scope == "preserve"`.
  - If `signal.is_dynamic`: emit blocking `ENV_DYNAMIC_KEY`.
  - Else if `signal.key not in unit.allowed_env`: emit blocking `ENV_UNDECLARED_KEY`.

### 5. `verify_preserve_hashes(cut_plan: RepoCutPlan, target_hashes: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- Convert `target_hashes` to dict `path -> sha256`.
- For each `(path, expected_hash)` in `cut_plan.preserve_hashes`:
  - If `path not in target_map`: emit blocking `PRESERVE_FILE_MISSING`.
  - Else if `target_map[path] != expected_hash`: emit blocking `PRESERVE_HASH_MISMATCH`.

### 6. `verify_build_manifest(units: tuple[UnitContract, ...], file_hashes: tuple[tuple[str, str], ...], manifest: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- Compare `file_hashes` against `manifest` for every `unit.file` (for `reconstruct` and `adapt` units):
  - Missing in `manifest` -> blocking `MANIFEST_MISSING_ENTRY`.
  - Hash mismatch -> blocking `MANIFEST_HASH_MISMATCH`.
  - Extra entry in `manifest` not matching `file_hashes` -> blocking `MANIFEST_EXTRA_ENTRY`.

### 7. `compute_public_surface_diff(legacy_inv: PublicSurfaceInventory, target_inv: PublicSurfaceInventory) -> PublicSurfaceDiff`
- `removed_exports`: sorted tuple of exports in `legacy_inv.exports` absent from `target_inv.exports`.
- `changed_signatures`: sorted tuple of `(name, legacy_sig, target_sig)` where `name` exists in both with different signature string, or `(name, legacy_sig, "<REMOVED>")` if removed.
- `removed_cli_scripts`: sorted tuple of script names in `legacy_inv.cli_scripts` absent from `target_inv.cli_scripts`.
- `removed_env_keys`: sorted tuple of keys in `legacy_inv.env_keys` absent from `target_inv.env_keys`.

### 8. `verify_public_surface_diff(diff: PublicSurfaceDiff, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]) -> tuple[Finding, ...]`
- Build set of `INTENTIONAL_BREAK` rationales/paths/entry points from `cut_plan.entries` (`compat_verdict == "INTENTIONAL_BREAK"`) and `surfaces` (`keep_verdict == "INTENTIONAL_BREAK"`).
- Any entry in `removed_exports`, `changed_signatures`, `removed_cli_scripts`, or `removed_env_keys` not covered by an `INTENTIONAL_BREAK` emits a blocking finding (`SURFACE_EXPORT_REMOVED`, `SURFACE_SIGNATURE_CHANGED`, `SURFACE_CLI_REMOVED`, `SURFACE_ENV_REMOVED`).

### 9. `build_data_graph(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> DataGraph`
- Map each `unit.file` to sorted tuple of downstream files from `link_graph.import_edges` and `link_graph.call_edges` where `edge[0] == unit.file`.
- Return `DataGraph(nodes=tuple(sorted_nodes))`.

### 10. `bundle_raw_system_scan(...) -> RawSystemScan`
- Compute canonical `raw_scan_fp = compute_fingerprint(canonical_json_bytes)` over all fields (excluding `raw_scan_fp` itself).
- Return `RawSystemScan(...)`.

## Helper Decomposition
- `_extract_symbol_name(signature: str) -> str`
- `_effective_ceilings(unit: UnitContract, policy: TargetPolicy) -> tuple[int, int, int]`
- `_check_single_metric(metric: ComplexityMetric, ceilings: tuple[int, int, int], unit_id: str) -> tuple[Finding, ...]`
- `_intentional_break_tokens(cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]) -> set[str]`
- `_make_finding(code: str, unit_id: str, pointer: str, message: str) -> Finding`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
