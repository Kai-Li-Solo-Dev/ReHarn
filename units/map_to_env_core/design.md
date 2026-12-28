# Unit Design: `map_to_env_core`

## Exact Imports (`unit_preamble`)
```python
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
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`, `allowed_env = []`, `allowed_meta_imports = []`, strict load purity.

## Public Signatures
```python
def build_spot_table(unit_spots: tuple[SpotTable, ...]) -> SpotTable:
def check_complexity_and_purity(metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], unit: UnitContract, target_policy: TargetPolicy) -> tuple[Finding, ...]:
def verify_registered_files_and_signatures(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> tuple[Finding, ...]:
def verify_static_env(units: tuple[UnitContract, ...], static_env: tuple[EnvSignal, ...]) -> tuple[Finding, ...]:
def verify_preserve_hashes(cut_plan: RepoCutPlan, target_hashes: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]:
def verify_build_manifest(units: tuple[UnitContract, ...], file_hashes: tuple[tuple[str, str], ...], manifest: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]:
def compute_public_surface_diff(legacy_inv: PublicSurfaceInventory, target_inv: PublicSurfaceInventory) -> PublicSurfaceDiff:
def verify_public_surface_diff(diff: PublicSurfaceDiff, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]=()) -> tuple[Finding, ...]:
def build_data_graph(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> DataGraph:
def bundle_raw_system_scan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inv: PublicSurfaceInventory, chain_lock: ChainLock, unchecked: tuple[UncheckedItem, ...]) -> RawSystemScan:
```

## Function Specifications

### 1. `build_spot_table(unit_spots: tuple[SpotTable, ...]) -> SpotTable`
- Merge all `spots` tuples from `unit_spots`, deduplicate by exact tuple `(spot_id, file, line, symbol)`, and sort deterministically.
- Return `SpotTable(spots=tuple(sorted_unique))`.

### 2. `check_complexity_and_purity(metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], unit: UnitContract, target_policy: TargetPolicy) -> tuple[Finding, ...]`
- Compute effective ceilings using `if/else` (no `ast.IfExp`): use `unit.max_cc` when `> 0`, else `target_policy.default_max_cc`, and similarly for `max_nesting` and `max_lines`.
- For each metric where `metric.file == unit.file`:
  - `metric.cc > max_cc` -> blocking `COMPLEXITY_CC_EXCEEDED`.
  - `metric.nesting > max_nesting` -> blocking `COMPLEXITY_NESTING_EXCEEDED`.
  - `metric.lines > max_lines` -> blocking `COMPLEXITY_LINES_EXCEEDED`.
- If `target_policy.require_load_purity`:
  - For each `event` in `load_events` where `event.file == unit.file`: emit blocking `LOAD_PURITY_VIOLATION`.

### 3. `verify_registered_files_and_signatures(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> tuple[Finding, ...]`
- Build `file_set = set(link_graph.files)` and index symbol names per file from `link_graph.signatures`:
  - For each `(file_path, sig_name)` in `link_graph.signatures`, extract `sym = _extract_symbol_name(sig_name)` (matching `def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`); if `sym` is empty (bare symbol name without `def` prefix, e.g. `"run"`), fall back to `sym = sig_name`, then add `sym` to `syms_by_file[file_path]`.
- For each `unit` in `units`:
  - If `unit.file not in file_set`: emit blocking `MISSING_UNIT_FILE` and `continue`.
  - Otherwise, for each declared `sig` in `unit.public_signatures`, extract `sym = _extract_symbol_name(sig)`; if `sym` is non-empty and `sym not in syms_by_file.get(unit.file, set())`, emit blocking `MISSING_PUBLIC_SIGNATURE`.

### 4. `verify_static_env(units: tuple[UnitContract, ...], static_env: tuple[EnvSignal, ...]) -> tuple[Finding, ...]`
- Map `file -> UnitContract`.
- Strictly fail-closed with zero `"*"` wildcard waivers:
  - For each `signal` in `static_env`:
    - Skip if `signal.file` is not in `units` or `unit.cut_scope == "preserve"`.
    - If `signal.is_dynamic`: emit blocking `ENV_DYNAMIC_KEY` (never waived by `allowed_env`).
    - Else if `signal.key not in unit.allowed_env`: emit blocking `ENV_UNDECLARED_KEY` (exact membership only; `"*"` in `allowed_env` never waives undeclared keys).

### 5. `verify_preserve_hashes(cut_plan: RepoCutPlan, target_hashes: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- Fail-closed preserve-hash completeness check (H5):
  - Build `hash_map = dict(cut_plan.preserve_hashes)` and `target_map = dict(target_hashes)`.
  - Run `_check_preserve_completeness(cut_plan, hash_map)`:
    - For every `entry` in `cut_plan.entries` with `entry.cut_scope == "preserve"`:
      - Look up `expected = hash_map.get(entry.path, "")`.
      - If `not expected.strip()` (missing key, empty string, or whitespace-only): record `entry.path` in `missing` set and emit blocking `PRESERVE_HASH_MISSING` (`unit_id="repo"`, `pointer=entry.path`, `message="Preserved file missing hash"`).
    - Non-`preserve` entries (`"adapt"`, `"reconstruct"`) do not require entries in `preserve_hashes`.
- Continue verifying every `(path, expected_hash)` in `cut_plan.preserve_hashes` against `target_map`:
  - If `path in missing`: skip (already reported as `PRESERVE_HASH_MISSING`).
  - Else if `path not in target_map`: emit blocking `PRESERVE_FILE_MISSING`.
  - Else if `target_map[path] != expected_hash`: emit blocking `PRESERVE_HASH_MISMATCH`.

### 6. `verify_build_manifest(units: tuple[UnitContract, ...], file_hashes: tuple[tuple[str, str], ...], manifest: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- Compare `file_hashes` against `manifest` for every `unit.file` where `unit.cut_scope in ("reconstruct", "adapt")`:
  - Missing in `manifest` -> blocking `MANIFEST_MISSING_ENTRY`.
  - Hash mismatch -> blocking `MANIFEST_HASH_MISMATCH`.
- For every `path` in `sorted(manifest_map.keys())` absent from `file_hashes` -> blocking `MANIFEST_EXTRA_ENTRY`.

### 7. `compute_public_surface_diff(legacy_inv: PublicSurfaceInventory, target_inv: PublicSurfaceInventory) -> PublicSurfaceDiff`
- `removed_exports`: sorted tuple of exports in `legacy_inv.exports` absent from `target_inv.exports`.
- `changed_signatures` (B2/M2 multiset diff preserving `0.4.2` bare-name baseline compatibility):
  - Group `legacy_inv.signatures` and `target_inv.signatures` into `dict[str, Counter[str]]` mapping each bare or qualified `name` to a multiset (`Counter`) of its signature strings (NEVER collapse duplicate names with `dict(...)`).
  - For each `name` in `sorted(legacy_by_name.keys())`:
    - Compute unmatched legacy signatures `removed = sorted((leg_counts - tgt_counts).elements())` and unmatched target signatures `added = sorted((tgt_counts - leg_counts).elements())`.
    - For each `(idx, leg_sig)` in `enumerate(removed)`: pair with `added[idx]` if `idx < len(added)` else `"<REMOVED>"`, emitting `(name, leg_sig, tgt_sig)`.
  - Additive overloads or new modules adding signatures without removing/changing any legacy `(name, signature)` emit zero diffs; duplicate-name breaks or removals across modules are always detected.
- `removed_cli_scripts`: sorted tuple of script names in `legacy_inv.cli_scripts` absent from `target_inv.cli_scripts`.
- `removed_env_keys`: sorted tuple of keys in `legacy_inv.env_keys` absent from `target_inv.env_keys`.

### 8. `verify_public_surface_diff(diff: PublicSurfaceDiff, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]=()) -> tuple[Finding, ...]`
- Build exact `INTENTIONAL_BREAK` token set strictly from `surfaces` where `surface.keep_verdict == "INTENTIONAL_BREAK"` (B2/M3):
  - Include exact `surface.surface_id` (if non-empty).
  - Include exact `surface.entrypoint` (if non-empty).
  - Include exact `entrypoint` symbol part(s) derived by splitting on `:` (`rsplit(":", 1)[-1]`) and on `.` (`rsplit(".", 1)[-1]`).
  - NEVER include `cut_plan` entry `rationale`, `path`, or `subsystem`, and NEVER perform substring matching (`item in token` or `token in item`).
- `_is_covered_by_break(item: str, tokens: set[str]) -> bool` returns `bool(item) and item in tokens` (exact set membership only).
- Any entry in `removed_exports`, `changed_signatures` (checked by signature name `entry[0]`), `removed_cli_scripts`, or `removed_env_keys` not covered by an exact `INTENTIONAL_BREAK` token emits a blocking finding (`SURFACE_EXPORT_REMOVED`, `SURFACE_SIGNATURE_CHANGED`, `SURFACE_CLI_REMOVED`, `SURFACE_ENV_REMOVED`).

### 9. `build_data_graph(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> DataGraph`
- Accumulate downstream destination files per source file into `edges_by_src: dict[str, set[str]]` across `link_graph.import_edges + link_graph.call_edges` (deduplicating via `set`).
- Sort `units` by `u.file`, map each `unit.file` to `(unit.file, tuple(sorted(edges_by_src.get(unit.file, set()))))`, and return `DataGraph(nodes=tuple(nodes))`.

### 10. `bundle_raw_system_scan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inv: PublicSurfaceInventory, chain_lock: ChainLock, unchecked: tuple[UncheckedItem, ...]) -> RawSystemScan`
- Compute canonical `raw_scan_fp = compute_fingerprint(json.dumps(payload, sort_keys=True).encode("utf-8"))` using the exact legacy payload structure:
  - `"spots": len(spot_table.spots)`
  - `"metrics": len(complexity_metrics)`
  - `"loads": len(load_events)`
  - `"files": list(link_graph.files)`
  - `"env_keys": [e.key for e in env_signals]`
  - `"nodes": len(data_graph.nodes)`
  - `"exports": list(public_inv.exports)`
  - `"lock_fp": chain_lock.lock_fp`
  - `"unchecked": [u.item for u in unchecked]`
- Return `RawSystemScan(spot_table, complexity_metrics, load_events, link_graph, env_signals, data_graph, public_inv, chain_lock, unchecked, fp)`.

## Finding Contract
All findings are constructed via `_make_finding` with `severity="BLOCKING"` and `suggestion="Resolve the Map-to-Env structural or security violation."`:

| Code | `unit_id` | `pointer` | `message` |
|---|---|---|---|
| `COMPLEXITY_CC_EXCEEDED` | `unit.unit_id` | `f"{metric.file}:{metric.symbol}"` | `f"cc {metric.cc} exceeds max {max_cc}"` |
| `COMPLEXITY_NESTING_EXCEEDED` | `unit.unit_id` | `f"{metric.file}:{metric.symbol}"` | `f"nesting {metric.nesting} exceeds max {max_nesting}"` |
| `COMPLEXITY_LINES_EXCEEDED` | `unit.unit_id` | `f"{metric.file}:{metric.symbol}"` | `f"lines {metric.lines} exceeds max {max_lines}"` |
| `LOAD_PURITY_VIOLATION` | `unit.unit_id` | `f"{event.file}:{event.line}"` | `f"Load-time impurity detected: {event.kind}"` |
| `MISSING_UNIT_FILE` | `unit.unit_id` | `unit.file` | `"Unit file missing"` |
| `MISSING_PUBLIC_SIGNATURE` | `unit.unit_id` | `sym` | `f"Missing {sym}"` |
| `ENV_DYNAMIC_KEY` | `unit.unit_id` | `sig.file` | `"Dynamic env key read"` |
| `ENV_UNDECLARED_KEY` | `unit.unit_id` | `sig.key` | `f"Undeclared env key: {sig.key}"` |
| `PRESERVE_HASH_MISSING` | `"repo"` | `entry.path` | `"Preserved file missing hash"` |
| `PRESERVE_FILE_MISSING` | `"repo"` | `path` | `"Preserved file missing"` |
| `PRESERVE_HASH_MISMATCH` | `"repo"` | `path` | `"Preserved file hash mismatch"` |
| `MANIFEST_MISSING_ENTRY` | `unit.unit_id` | `unit.file` | `"Missing manifest entry"` |
| `MANIFEST_HASH_MISMATCH` | `unit.unit_id` | `unit.file` | `"Manifest hash mismatch"` |
| `MANIFEST_EXTRA_ENTRY` | `"repo"` | `path` | `"Extra manifest entry"` |
| `SURFACE_EXPORT_REMOVED` | `"repo"` | `item` | `f"Export removed: {item}"` |
| `SURFACE_SIGNATURE_CHANGED` | `"repo"` | `item` | `f"Signature changed: {item}"` |
| `SURFACE_CLI_REMOVED` | `"repo"` | `item` | `f"CLI script removed: {item}"` |
| `SURFACE_ENV_REMOVED` | `"repo"` | `item` | `f"Env key removed: {item}"` |

## Helper Decomposition
- `_make_finding(code: str, unit_id: str, pointer: str, message: str) -> Finding`
- `_extract_symbol_name(signature: str) -> str`
- `_effective_ceilings(unit: UnitContract, policy: TargetPolicy) -> tuple[int, int, int]`
- `_check_single_metric(metric: ComplexityMetric, ceilings: tuple[int, int, int], unit_id: str) -> tuple[Finding, ...]`
- `_extract_entrypoint_symbols(entrypoint: str) -> tuple[str, ...]`
- `_intentional_break_tokens(cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]) -> set[str]`
- `_is_covered_by_break(item: str, tokens: set[str]) -> bool`
- `_group_signatures_by_name(signatures: tuple[tuple[str, str], ...]) -> dict[str, Counter[str]]`
- `_diff_name_signatures(name: str, leg_counts: Counter[str], tgt_counts: Counter[str]) -> list[tuple[str, str, str]]`
- `_diff_signature_multisets(legacy_sigs: tuple[tuple[str, str], ...], target_sigs: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str, str], ...]`
- `_index_symbols_by_file(link_graph: LinkGraph) -> dict[str, set[str]]`
- `_check_unit_signatures(unit: UnitContract, present: set[str]) -> tuple[Finding, ...]`
- `_check_single_env_signal(unit: UnitContract, sig: EnvSignal) -> Finding | None`
- `_check_preserve_completeness(cut_plan: RepoCutPlan, hash_map: dict[str, str]) -> tuple[list[Finding], set[str]]`
- `_check_unit_manifest(unit: UnitContract, file_map: dict[str, str], manifest_map: dict[str, str]) -> Finding | None`
- `_check_surface_items(items: tuple[str, ...], tokens: set[str], code: str, prefix: str) -> tuple[Finding, ...]`
- `_scan_fingerprint(...) -> str`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, with `0 ast.IfExp`.
