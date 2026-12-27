# Unit Spec: `map_core`

- **Layer / Tier**: Layer 1 / `core` (Order `4`)
- **Target File**: `reharn/core/map_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-01`, `SPEC-REHARN-02`, `SPEC-REHARN-03`, `SPEC-REHARN-06`, `SPEC-REHARN-09`

## Responsibility
Parse `structure_map.md` TOML contracts (sole owner of `TargetPolicy`, `TierPolicy`, `RepoCutPlan`, `SurfaceEntry` list, `UnitContract`s, and IR definitions), validate acyclic unit DAG and cross-unit `SignatureIR` handoffs, build full `UnitSlice` and blind `BuilderProjection` orders, and parse/validate `DesignSpec` and `BlindTestSuite`.

## Invariants
- Strictly acyclic topological order across unit `depends_on`.
- Every repo file in `RepoCutPlan` is classified cleanly as `preserve`, `adapt`, or `reconstruct` with zero overlap.
- `BuilderProjection` never contains `BlindTestSuite` source.
- 1-to-1 `public_signatures` retention between `UnitContract` and `DesignSpec`.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def parse_structure_map(markdown_text: str) -> tuple[TargetPolicy, TierPolicy, RepoCutPlan, tuple[SurfaceEntry, ...], tuple[UnitContract, ...]]:
def parse_ir_definitions(markdown_text: str) -> tuple[str, ...]:
def validate_unit_dag(tier_policy: TierPolicy, units: tuple[UnitContract, ...]) -> tuple[Finding, ...]:
def check_cross_unit_handoffs(units: tuple[UnitContract, ...], sig_irs: tuple[SignatureIR, ...]) -> tuple[Finding, ...]:
def slice_unit_order(units: tuple[UnitContract, ...], unit_id: str, ir_definitions: tuple[str, ...], surfaces: tuple[SurfaceEntry, ...]) -> UnitSlice:
def project_builder_orders(design_spec: DesignSpec, design_md: str, upstream_sigs: tuple[str, ...]) -> BuilderProjection:
def parse_design_and_blind_suite(unit_id: str, slice_fp: str, design_md: str, test_source: str) -> tuple[DesignSpec, BlindTestSuite]:
def validate_unit_design_spec(unit_contract: UnitContract, design_spec: DesignSpec, blind_suite: BlindTestSuite) -> tuple[Finding, ...]:
```
