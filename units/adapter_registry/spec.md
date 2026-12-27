# Unit Contract: `adapter_registry`

- **unit_id**: `adapter_registry`
- **order**: `14`
- **file**: `reharn/adapters/registry.py`
- **zone**: `adapter_registry`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ports_core", "py_static", "py_zone_probe", "mount_builder", "room_driver"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `[]`
- **complexity ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec links**: `SPEC-REHARN-01`, `SPEC-REHARN-05`, `SPEC-REHARN-09`

## Responsibility
Register, contract-validate, and resolve `LanguageAdapter` and `SandboxDriver` plugins so Layer 3 `units` never import concrete language or sandbox implementations.

## Invariants
1. Validates plugin operation sets via `ports_core.validate_language_adapter` / `ports_core.validate_sandbox_driver` before returning ports.
2. Resolves plugin IDs via `ports_core.resolve_plugin_id`; unknown language or driver names fail closed by raising `ValueError`.
3. Pure stdlib Python `>=3.11`, zero I/O, zero `ast.IfExp`, every function `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def list_installed_languages() -> tuple[str, ...]:
def get_language_adapter(lang: str) -> LanguageAdapter:
def list_installed_room_drivers() -> tuple[str, ...]:
def get_sandbox_driver(driver_name: str) -> SandboxDriver:
```
