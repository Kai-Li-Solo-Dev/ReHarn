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
    BlindTestSuite,
    DesignSpec,
    DispatchContext,
    Finding,
    HarnessConfig,
    ModelEndpoint,
    RepoCutPlan,
    RoleSpec,
    RoomEffect,
    RoomManifest,
    SupplyMount,
    SurfaceEntry,
    SystemFnCall,
    SystemFnResult,
    TargetPolicy,
    UnitContract,
)
from reharn.core.ports_core import LanguageAdapter
```
Pure stdlib only (`tomllib` is stdlib in Python >= 3.11). Zero I/O, zero `ast.IfExp`.

## Constants
- `FORBIDDEN_TARGET_POLICY_KEYS: tuple[str, ...] = ("lang", "stdlib_only", "forbid_inline_branch", "default_max_cc", "default_max_nesting", "default_max_lines", "allowed_third_party", "require_load_purity", "target_policy", "repo_cut")`

## Function Specifications

### 1. `parse_harness_config(toml_text: str) -> tuple[HarnessConfig, tuple[Finding, ...]]`
- Parse `toml_text` with `tomllib.loads`; on parse error return empty default `HarnessConfig` + blocking `CONFIG_TOML_INVALID`.
- Recursively scan all nested TOML `dict`s and `list`s (top-level keys, `[harness]`, `[[endpoints]]`, and any nested tables/arrays) via `_check_forbidden_policy_keys` / `_scan_dict_policy_keys`, emitting blocking `CONFIG_FORBIDDEN_POLICY_KEY` for every key in `FORBIDDEN_TARGET_POLICY_KEYS`.
- Validate `network_mode in NETWORK_MODES` (else blocking `CONFIG_INVALID_NETWORK_MODE`).
- Validate `room_driver in ROOM_DRIVERS` (else blocking `CONFIG_INVALID_DRIVER`).
- For each endpoint in `endpoints` / `[[endpoints]]`:
  - Check `ep.api_key_env in ALLOWED_API_KEY_ENVS`; if not, emit blocking `CONFIG_DISALLOWED_API_KEY_ENV`.
- Return `(HarnessConfig(...), findings)`.

### 2. `build_room_manifest(stage: str, role: str, unit_id: str | None, work_dir: str, config: HarnessConfig, allowed_env: tuple[str, ...], mounts: tuple[SupplyMount, ...], enable_trace_fd: bool) -> tuple[RoomManifest | None, tuple[Finding, ...]]`
- Validate `role_spec = role_contract_core.get_role_spec(role, stage, unit_id)` (on `ValueError`, return `(None, (blocking_finding,))`).
- Reject any key in `allowed_env` that is in `ALLOWED_API_KEY_ENVS` with blocking `MANIFEST_FORBIDDEN_API_KEY_ENV` (fail-closed: return `(None, findings)`).
- Validate `config.room_driver in ROOM_DRIVERS` and `config.network_mode in NETWORK_MODES`.
- Determine `child_trace_fd` (`3` when `enable_trace_fd` is `True`, else `None`, using `if/else`, zero `ast.IfExp`).
- Construct `RoomManifest(...)` with `allowed_system_fns=role_spec.allowed_fns` and run `validate_room_admission(manifest, role_spec)`.
- If any blocking finding exists, return `(None, findings)`; otherwise `(manifest, ())`.

### 3. `validate_room_admission(manifest: RoomManifest, role_spec: RoleSpec) -> tuple[Finding, ...]`
- Verify `manifest.role == role_spec.role`, `manifest.stage == role_spec.stage`, `manifest.unit_id == role_spec.unit_id` -> else blocking `ADMISSION_ROLE_MISMATCH`.
- Verify no key in `manifest.allowed_env` is in `ALLOWED_API_KEY_ENVS` -> else blocking `ADMISSION_API_KEY_LEAK`.
- Verify no fn in `manifest.allowed_system_fns` is in `role_contract_core.FORBIDDEN_AGENT_TOOLS` -> else blocking `ADMISSION_FORBIDDEN_TOOL`.
- Verify every fn in `manifest.allowed_system_fns` is in `role_spec.allowed_fns` -> else blocking `ADMISSION_UNAUTHORIZED_FN`.
- Verify `manifest.driver_name in ROOM_DRIVERS` (`ADMISSION_INVALID_DRIVER`) and `manifest.network_mode in NETWORK_MODES` (`ADMISSION_INVALID_NETWORK_MODE`).
- Verify every mount except `kind == "work_dir"` has `read_only == True` -> else blocking `ADMISSION_WRITABLE_MOUNT`.
- Return tuple of `Finding`s.

### 4. `dispatch_system_fn(call: SystemFnCall, manifest: RoomManifest, role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...], adapter: LanguageAdapter | None, dispatch_ctx: DispatchContext) -> tuple[SystemFnResult | None, RoomEffect | None]`
- Fail-closed gate checks:
  1. Verify `call.role == manifest.role`, `call.stage == manifest.stage`, `call.unit_id == manifest.unit_id` -> else return rejected `SystemFnResult` (`DISPATCH_ROLE_MISMATCH`).
  2. Verify `call.fn_name not in FORBIDDEN_AGENT_TOOLS` and `call.fn_name in manifest.allowed_system_fns` and `call.fn_name in role_spec.allowed_fns` -> else return rejected `SystemFnResult` (`DISPATCH_FORBIDDEN_FN`).
  3. Parse `args = json.loads(call.args_json)` and verify `isinstance(args, dict)` -> else return rejected `SystemFnResult` (`DISPATCH_INVALID_ARGS`).
- Dispatch by `call.fn_name`:
  - `read_artifact`: filter `key` through `role_contract_core.filter_role_artifacts(role_spec, (key,))`; if stripped, return rejected `DISPATCH_ARTIFACT_DENIED`; else return payload from `room_artifacts` (or `DISPATCH_ARTIFACT_NOT_FOUND`).
  - `list_repo_tree` / `read_repo_file` / `run_unit_probe`: return `(None, RoomEffect(call.call_id, call.fn_name, call.fn_name, call.args_json))`.
  - `submit_reconstruction_map`:
    1. Extract non-empty markdown text from `args` (checking keys `("reconstruction_map_md", "map_md", "markdown", "structure_map_md", "content")`); on missing or `map_core.parse_structure_map` `ValueError`, reject with blocking `MAP_PARSE_ERROR`.
    2. Validate DAG via `map_core.validate_unit_dag(tier_policy, units)` and verify no `UnitContract.allowed_env` leaks any key from `ALLOWED_API_KEY_ENVS` (`MAP_FORBIDDEN_API_KEY_ENV`).
    3. Require **both** KP0 artifacts in `room_artifacts` (matched by exact key or `"/" + filename` suffix), validating both independently without short-circuiting:
       - `public_inventory.json`: must exist and parse as a JSON `dict` with `"exports"` (`list[str]`) and optional `"cli_scripts"` (`list` of `[name, target]` pairs or `str`, or `dict[str, str]`). Missing or malformed JSON emits blocking `MAP_MISSING_PUBLIC_INVENTORY`.
       - `surface_baseline.json`: must exist and parse as a JSON `dict` with `"unchecked_scope"` (`list` of `{"item": str, ...}` or `[item, reason]` entries). Missing or malformed JSON emits blocking `MAP_MISSING_SURFACE_BASELINE`.
    4. When `public_inventory.json` is valid, verify every legacy export and CLI script is covered by at least one of:
       - `preserve` entry in `RepoCutPlan` (exact module match for preserved `.py` files, package-exact for preserved `__init__.py` so sibling `reconstruct`/`adapt` submodules are not covered, or prefix match for preserved directory entries),
       - `UnitContract.public_signatures` (matching bare symbol or `(unit_module, symbol)` derived from `UnitContract.file`), or
       - explicit `INTENTIONAL_BREAK` (`SurfaceEntry.keep_verdict == "INTENTIONAL_BREAK"` matching `entrypoint`/`surface_id`, or `RepoCutEntry.compat_verdict == "INTENTIONAL_BREAK"` matching path/module).
       Any uncovered export or CLI script emits blocking `MAP_UNCOVERED_SURFACE`.
    5. When `surface_baseline.json` is valid, normalize each `unchecked_scope` repo-relative `item` and cross-check against every `RepoCutEntry` with `cut_scope in ("reconstruct", "adapt")` (exact path match or directory containment in either direction). Any match emits blocking `MAP_UNCHECKED_CUT_PATH`. (`preserve`-scoped paths are exempt.)
    6. If any blocking finding exists, return `(SystemFnResult(..., ok=False, payload_json="{}", findings=...), None)`. Otherwise return `ok=True` with `payload_json = json.dumps({"reconstruction_map_md": map_md, "unit_count": len(units)})`.
  - `submit_unit_design`:
    1. **Fail-closed required context check**: if `dispatch_ctx.unit_contract is None` or `adapter is None`, return rejected `SystemFnResult` with blocking `DISPATCH_MISSING_CONTEXT`.
    2. Require `design_md` (`str`) and `test_blind_py` (`str`) in `args` (else reject `DESIGN_INVALID_ARGS`).
    3. Parse via `map_core.parse_design_and_blind_suite(unit_id, slice_fp, design_md, test_py)` (on `ValueError`, reject `DESIGN_PARSE_ERROR`).
    4. Reject any key in `unit_contract.allowed_env` matching `ALLOWED_API_KEY_ENVS` (`DESIGN_FORBIDDEN_API_KEY_ENV`).
    5. Run `map_core.validate_unit_design_spec(unit_contract, design_spec, blind_suite)`.
    6. Derive `internal_modules` from `unit_contract.file` via `_derive_internal_modules` (normalizing path, stripping `.py` and `/__init__`, converting `/` to `.`, and stripping leading `src.` while retaining `(stripped, full)` for `src/` layouts), and set `allowed_env = unit_contract.allowed_env`.
    7. Run `_run_blind_ast_check(adapter, test_py, internal_modules, allowed_env)`, calling `adapter.validate_blind_test_ast(test_py, internal_modules, allowed_env)` and falling back cleanly on `TypeError` to 2-arg `adapter.validate_blind_test_ast(test_py, internal_modules)`.
    8. Fail closed (`ok=False`) on any blocking finding.
    9. On pass (`ok=True`), preserve `"test_blind_py": test_py` alongside `"design_md": design_md` and `"test_fp": blind_suite.test_fp` in `payload_json`.
  - `submit_unit_source`:
    1. **Fail-closed required context check**: if `dispatch_ctx.unit_contract is None` or `dispatch_ctx.target_policy is None` or `adapter is None`, return rejected `SystemFnResult` with blocking `DISPATCH_MISSING_CONTEXT`.
    2. Reject if `dispatch_ctx.unit_contract.allowed_env` contains any key from `ALLOWED_API_KEY_ENVS` (`SOURCE_FORBIDDEN_API_KEY_ENV`).
    3. Extract non-empty source string from `args` (checking `("source", "source_code", "unit_source", "code", "content")`; else reject `SOURCE_INVALID_ARGS`).
    4. Run synchronous `Map-to-Env` checks via `_run_source_map_to_env`:
       - `adapter.parse_and_map(((unit_contract.file, source),), ((unit_contract.file, unit_contract.allowed_meta_imports),), target_policy)`
       - `map_to_env_core.check_complexity_and_purity(metrics, load_events, unit_contract, target_policy)`
       - `adapter.extract_static_env(((unit_contract.file, source),), tuple((unit_contract.file, k) for k in unit_contract.allowed_env))`
       - `map_to_env_core.verify_static_env((unit_contract,), env_signals)`
    5. Fail closed (`ok=False`) on any blocking finding. On pass (`ok=True`), return `payload_json = json.dumps({"unit_id": unit_contract.unit_id, "file": unit_contract.file, "source": source})`.
  - `submit_audit_report`: parse via `verify_core.parse_audit_report` (reject on `ValueError`).
  - Any other fn: return rejected `SystemFnResult` (`DISPATCH_UNKNOWN_FN`).

## Helper Decomposition
Every helper stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, zero `ast.IfExp`:

- `_reject_result(call: SystemFnCall, code: str, message: str) -> tuple[SystemFnResult, None]`
- `_check_api_key_leak(allowed_env: tuple[str, ...], code: str, pointer: str) -> tuple[Finding, ...]`
- `_scan_dict_policy_keys(data: dict[str, object], prefix: str) -> tuple[Finding, ...]`
- `_check_forbidden_policy_keys(obj: object, prefix: str = "") -> tuple[Finding, ...]`
- `_parse_endpoint(raw: dict[str, object]) -> tuple[ModelEndpoint | None, tuple[Finding, ...]]`
- `_find_artifact_text(artifacts: tuple[tuple[str, str], ...], filename: str) -> str | None`
- `_extract_str_arg(args: dict[str, object], keys: tuple[str, ...]) -> str`
- `_norm_repo_path(path: str) -> str`
- `_derive_internal_modules(unit_file: str) -> tuple[str, ...]`
- `_run_blind_ast_check(adapter: LanguageAdapter, test_py: str, internal_modules: tuple[str, ...], allowed_env: tuple[str, ...]) -> tuple[Finding, ...]`
- `_parse_cli_scripts(raw: object) -> tuple[tuple[str, str], ...] | None`
- `_parse_public_inventory_artifact(artifacts: tuple[tuple[str, str], ...]) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...], tuple[Finding, ...]]`
- `_extract_unchecked_paths(raw_items: list[object]) -> tuple[str, ...] | None`
- `_parse_surface_baseline_artifact(artifacts: tuple[tuple[str, str], ...]) -> tuple[tuple[str, ...], tuple[Finding, ...]]`
- `_extract_sig_symbol(signature: str) -> str`
- `_split_surface_ref(ref: str) -> tuple[str, str]`
- `_collect_unit_symbols(units: tuple[UnitContract, ...]) -> tuple[set[str], set[tuple[str, str]]]`
- `_collect_preserve_and_break(cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]) -> tuple[set[str], set[str], set[str], set[str]]`
- `_matches_module_set(mod: str, full_mod: str, exact_mods: set[str], prefix_mods: set[str]) -> bool`
- `_is_ref_covered(ref: str, preserve_exact: set[str], preserve_prefix: set[str], break_refs: set[str], break_mods: set[str], unit_bare: set[str], unit_qual: set[tuple[str, str]]) -> bool`
- `_check_surface_coverage(exports: tuple[str, ...], cli_scripts: tuple[tuple[str, str], ...], cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...], units: tuple[UnitContract, ...]) -> tuple[Finding, ...]`
- `_is_path_unchecked(cut_path: str, unchecked_paths: tuple[str, ...]) -> bool`
- `_check_unchecked_cut_paths(cut_plan: RepoCutPlan, unchecked_paths: tuple[str, ...]) -> tuple[Finding, ...]`
- `_check_map_units_env(units: tuple[UnitContract, ...]) -> tuple[Finding, ...]`
- `_validate_map_against_kp0(cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...], units: tuple[UnitContract, ...], artifacts: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]`
- `_validate_design_artifacts(design_spec: DesignSpec, blind_suite: BlindTestSuite, test_py: str, adapter: LanguageAdapter, unit_contract: UnitContract) -> tuple[Finding, ...]`
- `_has_source_context(ctx: DispatchContext, adapter: LanguageAdapter | None) -> bool`
- `_run_source_map_to_env(source: str, unit_contract: UnitContract, target_policy: TargetPolicy, adapter: LanguageAdapter) -> tuple[Finding, ...]`
- `_handle_read_artifact(call: SystemFnCall, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], args: dict[str, object]) -> tuple[SystemFnResult, None]`
- `_handle_submit_source(call: SystemFnCall, args: dict[str, object], adapter: LanguageAdapter | None, ctx: DispatchContext) -> tuple[SystemFnResult, None]`
- `_handle_submit_design(call: SystemFnCall, args: dict[str, object], adapter: LanguageAdapter | None, ctx: DispatchContext) -> tuple[SystemFnResult, None]`
- `_handle_submit_map(call: SystemFnCall, args: dict[str, object], artifacts: tuple[tuple[str, str], ...]) -> tuple[SystemFnResult, None]`
- `_handle_submit_audit(call: SystemFnCall, args: dict[str, object]) -> tuple[SystemFnResult, None]`
