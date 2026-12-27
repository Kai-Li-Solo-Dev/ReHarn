# Unit Spec: `map_to_env_core`

- **Layer / Tier**: Layer 1 / `core` (Order `5`)
- **Target File**: `reharn/core/map_to_env_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-01`, `SPEC-REHARN-02`, `SPEC-REHARN-03`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility
Engine 1 (`Map-to-Env`): Language-neutral structural and security verification across all roles—merge `SpotTable`s, check `TargetPolicy`-scoped complexity/purity, verify registered files/signatures/static-env/`.build_manifest.json`/preserve-hashes, compute `PublicSurfaceDiff` against KP0 baseline, build `DataGraph`, and bundle `RawSystemScan`.

## Invariants
- Respects `TargetPolicy` rather than forcing pure-stdlib rules onto target repos.
- Any undeclared static env read or dynamic env key in `reconstruct` or `adapt` units emits a blocking finding.
- Any unapproved `PublicSurfaceDiff` removal or signature break emits a blocking finding.
- Any missing, deleted, or hash-mismatched `preserve`-scoped file emits a blocking finding.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def build_spot_table(unit_spots: tuple[SpotTable, ...]) -> SpotTable:
def check_complexity_and_purity(metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], unit: UnitContract, target_policy: TargetPolicy) -> tuple[Finding, ...]:
def verify_registered_files_and_signatures(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> tuple[Finding, ...]:
def verify_static_env(units: tuple[UnitContract, ...], static_env: tuple[EnvSignal, ...]) -> tuple[Finding, ...]:
def verify_preserve_hashes(cut_plan: RepoCutPlan, target_hashes: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]:
def verify_build_manifest(units: tuple[UnitContract, ...], file_hashes: tuple[tuple[str, str], ...], manifest: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]:
def compute_public_surface_diff(legacy_inv: PublicSurfaceInventory, target_inv: PublicSurfaceInventory) -> PublicSurfaceDiff:
def verify_public_surface_diff(diff: PublicSurfaceDiff, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]) -> tuple[Finding, ...]:
def build_data_graph(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> DataGraph:
def bundle_raw_system_scan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inv: PublicSurfaceInventory, chain_lock: ChainLock, unchecked: tuple[UncheckedItem, ...]) -> RawSystemScan:
```
