# Unit Design: `ports_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from reharn.core.ir_core import Finding
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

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
    "discover_legacy_tests",
    "build_zone_pytest_invocation",
    "parse_fd_trace",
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
- `@dataclass(frozen=True) class LanguageAdapter`: 12 callable fields matching `LANGUAGE_ADAPTER_REQUIRED_OPS` exactly (`observe_legacy: Callable[..., object]`, etc.).
- `@dataclass(frozen=True) class SandboxDriver`: 5 callable fields matching `SANDBOX_DRIVER_REQUIRED_OPS` exactly (`stage_slice: Callable[..., object]`, etc.).

## Function Specifications

### 1. `validate_language_adapter(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- Delegates to `_validate_port_ops(kind="language_adapter", plugin_id=lang, required_ops=LANGUAGE_ADAPTER_REQUIRED_OPS, exported_ops=exported_ops)`.
- Rejects empty/blank `lang` with blocking finding `PORT_INVALID_ID`.
- Any op in `LANGUAGE_ADAPTER_REQUIRED_OPS` missing from `exported_ops` emits blocking finding `PORT_MISSING_OP`.
- Any op in `exported_ops` not in `LANGUAGE_ADAPTER_REQUIRED_OPS` emits blocking finding `PORT_UNKNOWN_OP`.
- Any duplicate op in `exported_ops` emits blocking finding `PORT_DUPLICATE_OP`.

### 2. `validate_sandbox_driver(driver_name: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- Delegates to `_validate_port_ops(kind="sandbox_driver", plugin_id=driver_name, required_ops=SANDBOX_DRIVER_REQUIRED_OPS, exported_ops=exported_ops)`.
- Same exact blocking finding codes (`PORT_INVALID_ID`, `PORT_MISSING_OP`, `PORT_UNKNOWN_OP`, `PORT_DUPLICATE_OP`).

### 3. `resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]`
- Strip whitespace on `requested_id`.
- If `not cleaned`: return `(False, f"empty {kind} plugin id")`.
- If `cleaned in registered_ids`: return `(True, cleaned)`.
- Otherwise return `(False, f"unknown {kind} plugin id: {cleaned}")`.

## Helper Decomposition
- `_validate_port_ops(kind: str, plugin_id: str, required_ops: tuple[str, ...], exported_ops: tuple[str, ...]) -> tuple[Finding, ...]`
- `_find_duplicate_ops(exported_ops: tuple[str, ...]) -> tuple[str, ...]`
- `_make_port_finding(code: str, plugin_id: str, op_name: str, message: str) -> Finding`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
