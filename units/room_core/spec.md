# Unit Spec: `room_core`

- **Layer / Tier**: Layer 1 / `core` (Order `8`)
- **Target File**: `reharn/core/room_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "verify_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-03`, `SPEC-REHARN-05`, `SPEC-REHARN-06`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility
Parse `reharn.toml` into host-only `HarnessConfig` (rejecting `TargetPolicy` keys), mint and validate `RoomManifest` admission contracts (carrying `unit.allowed_env` for OS scrubbing), and run zero-I/O `SystemFnCall` dispatch with synchronous `Map-to-Env` validation on `submit_*` and `RoomEffect` emission for I/O.

## Invariants
- Rejects any `TargetPolicy` key in `reharn.toml`.
- Imports and uses `ALLOWED_API_KEY_ENVS` from `reharn.core.ir_core` (single shared constant).
- Validates `ModelEndpoint.api_key_env` against `ALLOWED_API_KEY_ENVS`.
- Rejects any key from `ALLOWED_API_KEY_ENVS` (`REHARN_*_API_KEY`) inside `RoomManifest.allowed_env` or `UnitContract.allowed_env` (fail-closed).
- `submit_reconstruction_map` requires BOTH KP0 `public_inventory.json` and `surface_baseline.json` in `room_artifacts` (missing or invalid JSON emits blocking `MAP_MISSING_PUBLIC_INVENTORY` or `MAP_MISSING_SURFACE_BASELINE`), verifies every legacy export/CLI script is either covered by `preserve`, mapped in `UnitContract.public_signatures`, or explicitly marked `INTENTIONAL_BREAK`, and cross-checks `surface_baseline.json` `unchecked_scope` against `RepoCutPlan` (emitting blocking `MAP_UNCHECKED_CUT_PATH` if any `reconstruct`/`adapt` path is unchecked).
- `submit_unit_source` runs synchronous `Map-to-Env` AST, complexity, purity, and static env checks before accepting.
- `submit_unit_design` runs synchronous `Map-to-Env` signature checks and blind test AST safety checks (passing `internal_modules` and `allowed_env` from `ctx.unit_contract`) and preserves `test_blind_py` in `payload_json`.
- `list_repo_tree`, `read_repo_file`, and `run_unit_probe` emit `RoomEffect` descriptors.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def parse_harness_config(toml_text: str) -> tuple[HarnessConfig, tuple[Finding, ...]]:
def build_room_manifest(stage: str, role: str, unit_id: str | None, work_dir: str, config: HarnessConfig, allowed_env: tuple[str, ...], mounts: tuple[SupplyMount, ...], enable_trace_fd: bool) -> tuple[RoomManifest | None, tuple[Finding, ...]]:
def validate_room_admission(manifest: RoomManifest, role_spec: RoleSpec) -> tuple[Finding, ...]:
def dispatch_system_fn(call: SystemFnCall, manifest: RoomManifest, role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...], adapter: LanguageAdapter | None, dispatch_ctx: DispatchContext) -> tuple[SystemFnResult | None, RoomEffect | None]:
```
