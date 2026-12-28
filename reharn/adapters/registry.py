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

_LANG_OPS: tuple[str, ...] = (
    "observe_legacy",
    "extract_public_surface",
    "parse_and_map",
    "extract_links",
    "extract_signature_ir",
    "validate_signatures",
    "extract_static_env",
    "validate_blind_test_ast",
)

_TEST_SUPPLY_OPS: tuple[str, ...] = (
    "discover_test_plan",
    "stage_blind_test_path",
    "build_zone_probe_invocation",
    "parse_fd_trace",
)

_TOOLCHAIN_SUPPLY_OPS: tuple[str, ...] = (
    "check_toolchain",
    "resolve_supply_mounts",
    "build_check_steps",
    "build_publish_steps",
)

_SANDBOX_OPS: tuple[str, ...] = (
    "stage_slice",
    "resolve_runtime_mounts",
    "probe_driver",
    "run_in_room",
    "run_publish_steps",
)


def list_installed_languages() -> tuple[str, ...]:
    """Return installed language adapter identifiers."""
    return ("python",)


def _build_python_adapter() -> LanguageAdapter:
    return LanguageAdapter(
        observe_legacy=py_static.observe_legacy_python,
        extract_public_surface=py_static.extract_python_public_surface,
        parse_and_map=py_static.parse_and_map_python,
        extract_links=py_static.extract_links_and_typed_signatures,
        extract_signature_ir=py_static.extract_python_signature_ir,
        validate_signatures=py_static.validate_python_signatures,
        extract_static_env=py_static.extract_static_env_signals,
        validate_blind_test_ast=py_static.validate_blind_test_ast,
    )


def get_language_adapter(lang: str) -> LanguageAdapter:
    """Resolve and validate the language adapter for the given language."""
    ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")
    if not ok:
        raise ValueError(f"unsupported language adapter: {lang}")
    findings = validate_language_adapter(resolved, _LANG_OPS)
    if findings:
        raise ValueError(f"invalid language adapter {resolved}: {findings[0].message}")
    return _build_python_adapter()


def _build_python_test_supply() -> TestSupply:
    return TestSupply(
        discover_test_plan=py_zone_probe.discover_test_plan,
        stage_blind_test_path=py_zone_probe.stage_blind_test_path,
        build_zone_probe_invocation=py_zone_probe.build_zone_probe_invocation,
        parse_fd_trace=py_zone_probe.parse_verified_fd_trace,
    )


def get_test_supply(lang: str) -> TestSupply:
    """Resolve and validate the test supply port for the given language."""
    ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")
    if not ok:
        raise ValueError(f"unsupported test supply: {lang}")
    findings = validate_test_supply(resolved, _TEST_SUPPLY_OPS)
    if findings:
        raise ValueError(f"invalid test supply {resolved}: {findings[0].message}")
    return _build_python_test_supply()


def _build_python_toolchain_supply() -> ToolchainSupply:
    return ToolchainSupply(
        check_toolchain=py_toolchain.check_python_toolchain,
        resolve_supply_mounts=py_toolchain.resolve_python_supply_mounts,
        build_check_steps=py_toolchain.build_python_check_steps,
        build_publish_steps=py_toolchain.build_publish_gate_steps,
    )


def get_toolchain_supply(lang: str) -> ToolchainSupply:
    """Resolve and validate the toolchain supply port for the given language."""
    ok, resolved = resolve_plugin_id(lang, list_installed_languages(), "language")
    if not ok:
        raise ValueError(f"unsupported toolchain supply: {lang}")
    findings = validate_toolchain_supply(resolved, _TOOLCHAIN_SUPPLY_OPS)
    if findings:
        raise ValueError(
            f"invalid toolchain supply {resolved}: {findings[0].message}"
        )
    return _build_python_toolchain_supply()


def list_installed_room_drivers() -> tuple[str, ...]:
    """Return installed sandbox room driver identifiers."""
    return ("bwrap", "seatbelt", "clean_dir")


def _build_sandbox_driver() -> SandboxDriver:
    return SandboxDriver(
        stage_slice=mount_builder.stage_room_slice,
        resolve_runtime_mounts=mount_builder.resolve_runtime_mounts,
        probe_driver=room_driver.probe_room_driver,
        run_in_room=room_driver.run_room_process,
        run_publish_steps=room_driver.run_publish_steps,
    )


def get_sandbox_driver(driver_name: str) -> SandboxDriver:
    """Resolve and validate the sandbox driver for the given driver name."""
    ok, resolved = resolve_plugin_id(
        driver_name,
        list_installed_room_drivers(),
        "sandbox_driver",
    )
    if not ok:
        raise ValueError(f"unsupported sandbox driver: {driver_name}")
    findings = validate_sandbox_driver(resolved, _SANDBOX_OPS)
    if findings:
        raise ValueError(f"invalid sandbox driver {resolved}: {findings[0].message}")
    return _build_sandbox_driver()
