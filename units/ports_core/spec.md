# Unit Spec: `ports_core`

- **Layer / Tier**: Layer 1 / `core` (Order `2`)
- **Target File**: `reharn/core/ports_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-03`, `SPEC-REHARN-04`, `SPEC-REHARN-05`, `SPEC-REHARN-09`

## Responsibility
Define neutral `LanguageAdapter` and `SandboxDriver` frozen port dataclasses, validate exported plugin operation sets against the required port contracts, and resolve registered plugin IDs.

## Invariants
- Missing or unknown port operations emit blocking `Finding` records (`severity="BLOCKING"`).
- Pure stdlib, zero I/O, zero concrete plugin imports, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def validate_language_adapter(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:
def validate_sandbox_driver(driver_name: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:
def resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]:
```

## Exported Port Dataclasses & Constants
- `LANGUAGE_ADAPTER_REQUIRED_OPS` (12 ops from `structure_map.md`)
- `SANDBOX_DRIVER_REQUIRED_OPS` (5 ops from `structure_map.md`)
- `LanguageAdapter` frozen dataclass holding the 12 callable slots.
- `SandboxDriver` frozen dataclass holding the 5 callable slots.
