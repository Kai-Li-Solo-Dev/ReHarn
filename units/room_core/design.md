# Unit Design: `room_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json
import tomllib

from reharn.core import map_core, map_to_env_core, role_contract_core, verify_core
from reharn.core.ir_core import (
    ALLOWED_API_KEY_ENVS,
    NETWORK_MODES,
    ROOM_DRIVERS,
    DispatchContext,
    Finding,
    HarnessConfig,
    ModelEndpoint,
    PublicSurfaceInventory,
    RoleSpec,
    RoomEffect,
    RoomManifest,
    SupplyMount,
    SystemFnCall,
    SystemFnResult,
)
from reharn.core.ports_core import LanguageAdapter
```
Pure stdlib only (`tomllib` is stdlib in Python >= 3.11). Zero I/O, zero `ast.IfExp`.

## Constants
- `FORBIDDEN_TARGET_POLICY_KEYS: tuple[str, ...] = ("lang", "stdlib_only", "forbid_inline_branch", "default_max_cc", "default_max_nesting", "default_max_lines", "allowed_third_party", "require_load_purity", "target_policy", "repo_cut")`

## Function Specifications

### 1. `parse_harness_config(toml_text: str) -> tuple[HarnessConfig, tuple[Finding, ...]]`
- Parse `toml_text` with `tomllib.loads`; on parse error return empty default `HarnessConfig` + blocking `CONFIG_TOML_INVALID`.
- Reject any top-level key or `[harness]` key in `FORBIDDEN_TARGET_POLICY_KEYS` with blocking `CONFIG_FORBIDDEN_POLICY_KEY`.
- Validate `network_mode in NETWORK_MODES` (else blocking `CONFIG_INVALID_NETWORK_MODE`).
- Validate `room_driver in ROOM_DRIVERS` (else blocking `CONFIG_INVALID_DRIVER`).
- For each endpoint in `endpoints` / `[[endpoints]]`:
  - Check `ep.api_key_env in ALLOWED_API_KEY_ENVS`; if not, emit blocking `CONFIG_DISALLOWED_API_KEY_ENV`.
- Return `(HarnessConfig(...), findings)`.

### 2. `build_room_manifest(stage: str, role: str, unit_id: str | None, work_dir: str, config: HarnessConfig, allowed_env: tuple[str, ...], mounts: tuple[SupplyMount, ...], enable_trace_fd: bool) -> tuple[RoomManifest | None, tuple[Finding, ...]]`
- Validate `role_spec = role_contract_core.get_role_spec(role, stage, unit_id)` (on `ValueError`, return `(None, (blocking_finding,))`).
- Reject any key in `allowed_env` that is in `ALLOWED_API_KEY_ENVS` with blocking `MANIFEST_FORBIDDEN_API_KEY_ENV` (fail-closed: return `(None, findings)`).
- Validate `config.room_driver in ROOM_DRIVERS` and `config.network_mode in NETWORK_MODES`.
- Determine `child_trace_fd = 3 if enable_trace_fd else None` (via `if/else`, no `IfExp`).
- Construct `RoomManifest(...)` and run `validate_room_admission(manifest, role_spec)`.
- If any blocking finding exists, return `(None, findings)`; otherwise `(manifest, ())`.

### 3. `validate_room_admission(manifest: RoomManifest, role_spec: RoleSpec) -> tuple[Finding, ...]`
- Verify `manifest.role == role_spec.role`, `manifest.stage == role_spec.stage`, `manifest.unit_id == role_spec.unit_id` -> else blocking `ADMISSION_ROLE_MISMATCH`.
- Verify no key in `manifest.allowed_env` is in `ALLOWED_API_KEY_ENVS` -> else blocking `ADMISSION_API_KEY_LEAK`.
- Verify no fn in `manifest.allowed_system_fns` is in `role_contract_core.FORBIDDEN_AGENT_TOOLS` -> else blocking `ADMISSION_FORBIDDEN_TOOL`.
- Verify every fn in `manifest.allowed_system_fns` is in `role_spec.allowed_fns` -> else blocking `ADMISSION_UNAUTHORIZED_FN`.
- Verify `manifest.driver_name in ROOM_DRIVERS` and `manifest.network_mode in NETWORK_MODES`.
- Verify every mount except `kind == "work_dir"` has `read_only == True` -> else blocking `ADMISSION_WRITABLE_MOUNT`.
- Return tuple of `Finding`s.

### 4. `dispatch_system_fn(call: SystemFnCall, manifest: RoomManifest, role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...], adapter: LanguageAdapter | None, dispatch_ctx: DispatchContext) -> tuple[SystemFnResult | None, RoomEffect | None]`
- Fail-closed gate checks:
  1. Verify `call.role == manifest.role`, `call.stage == manifest.stage`, `call.unit_id == manifest.unit_id` -> else return rejected `SystemFnResult`.
  2. Verify `call.fn_name not in FORBIDDEN_AGENT_TOOLS` and `call.fn_name in manifest.allowed_system_fns` and `call.fn_name in role_spec.allowed_fns` -> else return rejected `SystemFnResult` (`DISPATCH_FORBIDDEN_FN`).
  3. Parse `args = json.loads(call.args_json)` (on error return rejected `SystemFnResult`).
- Dispatch by `call.fn_name`:
  - `read_artifact`: filter `key` through `role_contract_core.filter_role_artifacts(role_spec, (key,))`; if stripped, return rejected `DISPATCH_ARTIFACT_DENIED`; else return payload from `room_artifacts`.
  - `list_repo_tree` / `read_repo_file` / `run_unit_probe`: return `(None, RoomEffect(call.call_id, call.fn_name, call.fn_name, call.args_json))`.
  - `submit_reconstruction_map`: parse via `map_core.parse_structure_map`, validate DAG via `map_core.validate_unit_dag`, check `public_inventory.json` from `room_artifacts` if present.
  - `submit_unit_design`: parse via `map_core.parse_design_and_blind_suite`, validate via `map_core.validate_unit_design_spec`, and if `adapter` is provided, run `adapter.validate_blind_test_ast` on `test_blind_py`.
  - `submit_unit_source`: reject if `dispatch_ctx.unit_contract` has any key from `ALLOWED_API_KEY_ENVS` in `allowed_env`; if `adapter` and `unit_contract` and `target_policy` are present, run `adapter.parse_and_map`, `map_to_env_core.check_complexity_and_purity`, and `map_to_env_core.verify_static_env`; fail closed on any blocking finding.
  - `submit_audit_report`: parse via `verify_core.parse_audit_report` (reject on `ValueError`).
  - Any other fn: return rejected `SystemFnResult` (`DISPATCH_UNKNOWN_FN`).

## Helper Decomposition
- `_reject_result(call: SystemFnCall, code: str, message: str) -> tuple[SystemFnResult, None]`
- `_check_api_key_leak(allowed_env: tuple[str, ...], code: str, pointer: str) -> tuple[Finding, ...]`
- `_parse_endpoint(raw: dict[str, object]) -> tuple[ModelEndpoint | None, tuple[Finding, ...]]`
- `_handle_read_artifact(call: SystemFnCall, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], args: dict[str, object]) -> tuple[SystemFnResult, None]`
- `_handle_submit_source(call: SystemFnCall, args: dict[str, object], adapter: LanguageAdapter | None, ctx: DispatchContext) -> tuple[SystemFnResult, None]`
- `_handle_submit_design(call: SystemFnCall, args: dict[str, object], adapter: LanguageAdapter | None, ctx: DispatchContext) -> tuple[SystemFnResult, None]`
- `_handle_submit_map(call: SystemFnCall, args: dict[str, object], artifacts: tuple[tuple[str, str], ...]) -> tuple[SystemFnResult, None]`
- `_handle_submit_audit(call: SystemFnCall, args: dict[str, object]) -> tuple[SystemFnResult, None]`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
