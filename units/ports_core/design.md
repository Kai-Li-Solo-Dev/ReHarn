# Unit Design: `ports_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from reharn.core.ir_core import Finding
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`, zero `pytest`/`pip` in port names or operations.

## Public Signatures
```python
def validate_language_adapter(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:
def validate_test_supply(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:
def validate_toolchain_supply(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:
def validate_sandbox_driver(driver_name: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:
def resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]:
```

## Constants
```python
LANGUAGE_ADAPTER_REQUIRED_OPS: tuple[str, ...] = (
    "observe_legacy",
    "extract_public_surface",
    "parse_and_map",
    "extract_links",
    "extract_signature_ir",
    "validate_signatures",
    "extract_static_env",
    "validate_blind_test_ast",
)

TEST_SUPPLY_REQUIRED_OPS: tuple[str, ...] = (
    "discover_test_plan",
    "stage_blind_test_path",
    "build_zone_probe_invocation",
    "parse_fd_trace",
)

TOOLCHAIN_SUPPLY_REQUIRED_OPS: tuple[str, ...] = (
    "check_toolchain",
    "resolve_supply_mounts",
    "build_check_steps",
    "build_publish_steps",
)

SANDBOX_DRIVER_REQUIRED_OPS: tuple[str, ...] = (
    "stage_slice",
    "resolve_runtime_mounts",
    "probe_driver",
    "run_in_room",
    "run_publish_steps",
)
```

## Port Dataclasses
- `@dataclass(frozen=True) class LanguageAdapter`: 8 static callable fields matching `LANGUAGE_ADAPTER_REQUIRED_OPS` exactly (`observe_legacy: Callable[..., object]`, `extract_public_surface: Callable[..., object]`, `parse_and_map: Callable[..., object]`, `extract_links: Callable[..., object]`, `extract_signature_ir: Callable[..., object]`, `validate_signatures: Callable[..., object]`, `extract_static_env: Callable[..., object]`, `validate_blind_test_ast: Callable[..., object]`). Narrowing from 12 ops to 8 static ops is declared `INTENTIONAL_BREAK`.
- `@dataclass(frozen=True) class TestSupply`: 4 language-neutral callable fields matching `TEST_SUPPLY_REQUIRED_OPS` exactly (`discover_test_plan: Callable[..., object]`, `stage_blind_test_path: Callable[..., object]`, `build_zone_probe_invocation: Callable[..., object]`, `parse_fd_trace: Callable[..., object]`).
- `@dataclass(frozen=True) class ToolchainSupply`: 4 language-neutral callable fields matching `TOOLCHAIN_SUPPLY_REQUIRED_OPS` exactly (`check_toolchain: Callable[..., object]`, `resolve_supply_mounts: Callable[..., object]`, `build_check_steps: Callable[..., object]`, `build_publish_steps: Callable[..., object]`).
- `@dataclass(frozen=True) class SandboxDriver`: unchanged 5 callable fields matching `SANDBOX_DRIVER_REQUIRED_OPS` exactly (`stage_slice: Callable[..., object]`, `resolve_runtime_mounts: Callable[..., object]`, `probe_driver: Callable[..., object]`, `run_in_room: Callable[..., object]`, `run_publish_steps: Callable[..., object]`).

## Function Specifications

### 1. `validate_language_adapter(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- Delegates to `_validate_port_ops(kind="language_adapter", plugin_id=lang, required_ops=LANGUAGE_ADAPTER_REQUIRED_OPS, exported_ops=exported_ops)`.
- Rejects empty/blank `lang` with blocking finding `PORT_INVALID_ID`.
- Any op in `LANGUAGE_ADAPTER_REQUIRED_OPS` missing from `exported_ops` emits blocking finding `PORT_MISSING_OP`.
- Any op in `exported_ops` not in `LANGUAGE_ADAPTER_REQUIRED_OPS` (including retired `0.4.4` ops such as `discover_legacy_tests`, `build_zone_pytest_invocation`, `parse_fd_trace`, `build_publish_steps`) emits blocking finding `PORT_UNKNOWN_OP`.
- Any duplicate op in `exported_ops` emits blocking finding `PORT_DUPLICATE_OP`.

### 2. `validate_test_supply(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- Delegates to `_validate_port_ops(kind="test_supply", plugin_id=lang, required_ops=TEST_SUPPLY_REQUIRED_OPS, exported_ops=exported_ops)`.
- Same exact blocking finding codes (`PORT_INVALID_ID`, `PORT_MISSING_OP`, `PORT_UNKNOWN_OP`, `PORT_DUPLICATE_OP`).

### 3. `validate_toolchain_supply(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- Delegates to `_validate_port_ops(kind="toolchain_supply", plugin_id=lang, required_ops=TOOLCHAIN_SUPPLY_REQUIRED_OPS, exported_ops=exported_ops)`.
- Same exact blocking finding codes (`PORT_INVALID_ID`, `PORT_MISSING_OP`, `PORT_UNKNOWN_OP`, `PORT_DUPLICATE_OP`).

### 4. `validate_sandbox_driver(driver_name: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- Delegates to `_validate_port_ops(kind="sandbox_driver", plugin_id=driver_name, required_ops=SANDBOX_DRIVER_REQUIRED_OPS, exported_ops=exported_ops)`.
- Same exact blocking finding codes (`PORT_INVALID_ID`, `PORT_MISSING_OP`, `PORT_UNKNOWN_OP`, `PORT_DUPLICATE_OP`).

### 5. `resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]`
- Strip whitespace on `requested_id`.
- If `not cleaned`: return `(False, f"empty {kind} plugin id")`.
- If `cleaned in registered_ids`: return `(True, cleaned)`.
- Otherwise return `(False, f"unknown {kind} plugin id: {cleaned}")`.

## Helper Decomposition
- `_validate_port_ops(kind: str, plugin_id: str, required_ops: tuple[str, ...], exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`:
  - If `not plugin_id.strip()`, appends `_make_port_finding("PORT_INVALID_ID", kind, "", f"Empty {kind} id")` and continues checking `exported_ops` (does not return early, so `PORT_INVALID_ID` and `PORT_DUPLICATE_OP` / `PORT_MISSING_OP` / `PORT_UNKNOWN_OP` can all be emitted together).
  - For each duplicate op from `_find_duplicate_ops(exported_ops)`, appends `_make_port_finding("PORT_DUPLICATE_OP", plugin_id, op, f"Duplicate {kind} op: {op}")`.
  - For each op in `required_ops` not in `set(exported_ops)`, appends `_make_port_finding("PORT_MISSING_OP", plugin_id, op, f"Missing required {kind} op: {op}")`.
  - For each op in `sorted(set(exported_ops) - set(required_ops))`, appends `_make_port_finding("PORT_UNKNOWN_OP", plugin_id, op, f"Unknown {kind} op: {op}")`.
- `_find_duplicate_ops(exported_ops: tuple[str, ...]) -> tuple[str, ...]`
- `_make_port_finding(code: str, plugin_id: str, op_name: str, message: str) -> Finding`:
  - Returns `Finding(code=code, severity="BLOCKING", unit_id="ports_core", pointer=f"{plugin_id}:{op_name}", message=message, suggestion="Match the declared port required_ops exactly.")` (for `PORT_INVALID_ID`, caller passes `plugin_id=kind` and `op_name=""`, yielding `pointer=f"{kind}:"`).

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, with 0 `ast.IfExp`.
