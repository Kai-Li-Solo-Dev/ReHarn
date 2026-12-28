# Design Spec: `adapter_registry`

## `unit_preamble`
```python
from __future__ import annotations

from reharn.adapters.lang.python import py_static, py_toolchain, py_zone_probe
from reharn.adapters.sandbox import mount_builder, room_driver
from reharn.core.ports_core import (
    LanguageAdapter,
    SandboxDriver,
    TestSupply,
    ToolchainSupply,
    resolve_plugin_id,
    validate_language_adapter,
    validate_sandbox_driver,
    validate_test_supply,
    validate_toolchain_supply,
)
```

## Policy & Coding Constraints
- Pure stdlib only; zero I/O, zero third-party packages, zero env reads, zero meta imports.
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Every public getter must validate its exported operation names through the corresponding `ports_core` validator before returning the port instance.

## Public Signatures
```python
def list_installed_languages() -> tuple[str, ...]:
def get_language_adapter(lang: str) -> LanguageAdapter:
def get_test_supply(lang: str) -> TestSupply:
def get_toolchain_supply(lang: str) -> ToolchainSupply:
def list_installed_room_drivers() -> tuple[str, ...]:
def get_sandbox_driver(driver_name: str) -> SandboxDriver:
```

## Port Operation Mappings

### Python `LanguageAdapter` (8 static ops from `structure_map.md` `[language_adapter_port]`)
- `observe_legacy`: `py_static.observe_legacy_python`
- `extract_public_surface`: `py_static.extract_python_public_surface`
- `parse_and_map`: `py_static.parse_and_map_python`
- `extract_links`: `py_static.extract_links_and_typed_signatures`
- `extract_signature_ir`: `py_static.extract_python_signature_ir`
- `validate_signatures`: `py_static.validate_python_signatures`
- `extract_static_env`: `py_static.extract_static_env_signals`
- `validate_blind_test_ast`: `py_static.validate_blind_test_ast`

### Python `TestSupply` (4 ops from `structure_map.md` `[test_supply_port]`)
- `discover_test_plan`: `py_zone_probe.discover_test_plan`
- `stage_blind_test_path`: `py_zone_probe.stage_blind_test_path`
- `build_zone_probe_invocation`: `py_zone_probe.build_zone_probe_invocation`
- `parse_fd_trace`: `py_zone_probe.parse_verified_fd_trace`

### Python `ToolchainSupply` (4 ops from `structure_map.md` `[toolchain_supply_port]`)
- `check_toolchain`: `py_toolchain.check_python_toolchain`
- `resolve_supply_mounts`: `py_toolchain.resolve_python_supply_mounts`
- `build_check_steps`: `py_toolchain.build_python_check_steps`
- `build_publish_steps`: `py_toolchain.build_publish_gate_steps`

### `SandboxDriver` (5 ops from `structure_map.md` `[sandbox_driver_port]`)
- `stage_slice`: `mount_builder.stage_room_slice`
- `resolve_runtime_mounts`: `mount_builder.resolve_runtime_mounts`
- `probe_driver`: `room_driver.probe_room_driver`
- `run_in_room`: `room_driver.run_room_process`
- `run_publish_steps`: `room_driver.run_publish_steps`

## Module Constants & Internal Builders
- `_LANG_OPS: tuple[str, ...]`: the 8 required `LanguageAdapter` op names.
- `_TEST_SUPPLY_OPS: tuple[str, ...]`: the 4 required `TestSupply` op names.
- `_TOOLCHAIN_SUPPLY_OPS: tuple[str, ...]`: the 4 required `ToolchainSupply` op names.
- `_SANDBOX_OPS: tuple[str, ...]`: the 5 required `SandboxDriver` op names.
- Private builder helpers (`_build_python_adapter`, `_build_python_test_supply`, `_build_python_toolchain_supply`, `_build_sandbox_driver`) construct each frozen port dataclass cleanly within `max_lines <= 25`, `max_cc <= 6`, `max_nesting <= 3`.

## Function Specifications

### `list_installed_languages() -> tuple[str, ...]`
- Return `("python",)`.

### `get_language_adapter(lang: str) -> LanguageAdapter`
- Resolve via `ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")`.
- If not `ok`: raise `ValueError(f"unsupported language adapter: {lang}")`.
- Validate exported op names via `validate_language_adapter(resolved, _LANG_OPS)`; if findings non-empty, raise `ValueError(f"invalid language adapter {resolved}: {findings[0].message}")`.
- Return `_build_python_adapter()`.

### `get_test_supply(lang: str) -> TestSupply`
- Resolve via `ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")`.
- If not `ok`: raise `ValueError(f"unsupported test supply: {lang}")`.
- Validate exported op names via `validate_test_supply(resolved, _TEST_SUPPLY_OPS)`; if findings non-empty, raise `ValueError(f"invalid test supply {resolved}: {findings[0].message}")`.
- Return `_build_python_test_supply()`.

### `get_toolchain_supply(lang: str) -> ToolchainSupply`
- Resolve via `ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")`.
- If not `ok`: raise `ValueError(f"unsupported toolchain supply: {lang}")`.
- Validate exported op names via `validate_toolchain_supply(resolved, _TOOLCHAIN_SUPPLY_OPS)`; if findings non-empty, raise `ValueError(f"invalid toolchain supply {resolved}: {findings[0].message}")`.
- Return `_build_python_toolchain_supply()`.

### `list_installed_room_drivers() -> tuple[str, ...]`
- Return `("bwrap", "seatbelt", "clean_dir")`.

### `get_sandbox_driver(driver_name: str) -> SandboxDriver`
- Resolve via `ok, resolved = resolve_plugin_id(driver_name, list_installed_room_drivers(), "sandbox_driver")`.
- If not `ok`: raise `ValueError(f"unsupported sandbox driver: {driver_name}")`.
- Validate exported op names via `validate_sandbox_driver(resolved, _SANDBOX_OPS)`; if findings non-empty, raise `ValueError(f"invalid sandbox driver {resolved}: {findings[0].message}")`.
- Return `_build_sandbox_driver()`.
