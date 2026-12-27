# Design Spec: `adapter_registry`

## `unit_preamble`
```python
from reharn.adapters.lang.python import py_static, py_zone_probe
from reharn.adapters.sandbox import mount_builder, room_driver
from reharn.core.ports_core import (
    LanguageAdapter,
    SandboxDriver,
    resolve_plugin_id,
    validate_language_adapter,
    validate_sandbox_driver,
)
```

## Policy & Coding Constraints
- Pure stdlib only; zero I/O, zero third-party packages.
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Port Operation Mappings
### Python `LanguageAdapter` (12 ops from `structure_map.md` `[language_adapter_port]`)
- `observe_legacy`: `py_static.observe_legacy_python`
- `extract_public_surface`: `py_static.extract_python_public_surface`
- `parse_and_map`: `py_static.parse_and_map_python`
- `extract_links`: `py_static.extract_links_and_typed_signatures`
- `extract_signature_ir`: `py_static.extract_python_signature_ir`
- `validate_signatures`: `py_static.validate_python_signatures`
- `extract_static_env`: `py_static.extract_static_env_signals`
- `validate_blind_test_ast`: `py_static.validate_blind_test_ast`
- `discover_legacy_tests`: `py_zone_probe.discover_legacy_tests`
- `build_zone_pytest_invocation`: `py_zone_probe.build_zone_pytest_invocation`
- `parse_fd_trace`: `py_zone_probe.parse_verified_fd_trace`
- `build_publish_steps`: `py_zone_probe.build_publish_gate_steps`

### `SandboxDriver` (5 ops from `structure_map.md` `[sandbox_driver_port]`)
- `stage_slice`: `mount_builder.stage_room_slice`
- `resolve_runtime_mounts`: `mount_builder.resolve_runtime_mounts`
- `probe_driver`: `room_driver.probe_room_driver`
- `run_in_room`: `room_driver.run_room_process`
- `run_publish_steps`: `room_driver.run_publish_steps`

## Function Specifications

### `list_installed_languages()`
- Return `("python",)`.

### `get_language_adapter(lang)`
- Resolve via `ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")`.
- If not `ok`: raise `ValueError(f"unsupported language adapter: {lang}")`.
- Build the `LanguageAdapter` instance for `"python"` using the 12 callables above.
- Validate exported op names via `validate_language_adapter(resolved, _LANG_OPS)`; if findings non-empty, raise `ValueError(...)`.
- Return the validated `LanguageAdapter`.

### `list_installed_room_drivers()`
- Return `("bwrap", "seatbelt", "clean_dir")`.

### `get_sandbox_driver(driver_name)`
- Resolve via `ok, resolved = resolve_plugin_id(driver_name, list_installed_room_drivers(), "sandbox_driver")`.
- If not `ok`: raise `ValueError(f"unsupported sandbox driver: {driver_name}")`.
- Build the `SandboxDriver` instance using the 5 callables above.
- Validate exported op names via `validate_sandbox_driver(resolved, _SANDBOX_OPS)`; if findings non-empty, raise `ValueError(...)`.
- Return the validated `SandboxDriver`.
