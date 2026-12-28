from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from reharn.core.ir_core import Finding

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


@dataclass(frozen=True)
class LanguageAdapter:
    observe_legacy: Callable[..., object]
    extract_public_surface: Callable[..., object]
    parse_and_map: Callable[..., object]
    extract_links: Callable[..., object]
    extract_signature_ir: Callable[..., object]
    validate_signatures: Callable[..., object]
    extract_static_env: Callable[..., object]
    validate_blind_test_ast: Callable[..., object]


@dataclass(frozen=True)
class TestSupply:
    discover_test_plan: Callable[..., object]
    stage_blind_test_path: Callable[..., object]
    build_zone_probe_invocation: Callable[..., object]
    parse_fd_trace: Callable[..., object]


@dataclass(frozen=True)
class ToolchainSupply:
    check_toolchain: Callable[..., object]
    resolve_supply_mounts: Callable[..., object]
    build_check_steps: Callable[..., object]
    build_publish_steps: Callable[..., object]


@dataclass(frozen=True)
class SandboxDriver:
    stage_slice: Callable[..., object]
    resolve_runtime_mounts: Callable[..., object]
    probe_driver: Callable[..., object]
    run_in_room: Callable[..., object]
    run_publish_steps: Callable[..., object]


def _make_port_finding(
    code: str,
    plugin_id: str,
    op_name: str,
    message: str,
) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="ports_core",
        pointer=f"{plugin_id}:{op_name}",
        message=message,
        suggestion="Match the declared port required_ops exactly.",
    )


def _find_duplicate_ops(exported_ops: tuple[str, ...]) -> tuple[str, ...]:
    seen: set[str] = set()
    dups: list[str] = []
    for op in exported_ops:
        if op in seen:
            dups.append(op)
        else:
            seen.add(op)
    return tuple(sorted(set(dups)))


def _validate_port_ops(
    kind: str,
    plugin_id: str,
    required_ops: tuple[str, ...],
    exported_ops: tuple[str, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    if not plugin_id.strip():
        findings.append(
            _make_port_finding("PORT_INVALID_ID", kind, "", f"Empty {kind} id")
        )
    for op in _find_duplicate_ops(exported_ops):
        msg = f"Duplicate {kind} op: {op}"
        findings.append(_make_port_finding("PORT_DUPLICATE_OP", plugin_id, op, msg))
    exported_set = set(exported_ops)
    for op in required_ops:
        if op not in exported_set:
            msg = f"Missing required {kind} op: {op}"
            findings.append(_make_port_finding("PORT_MISSING_OP", plugin_id, op, msg))
    required_set = set(required_ops)
    for op in sorted(exported_set - required_set):
        msg = f"Unknown {kind} op: {op}"
        findings.append(_make_port_finding("PORT_UNKNOWN_OP", plugin_id, op, msg))
    return tuple(findings)


def validate_language_adapter(
    lang: str,
    exported_ops: tuple[str, ...],
) -> tuple[Finding, ...]:
    return _validate_port_ops(
        kind="language_adapter",
        plugin_id=lang,
        required_ops=LANGUAGE_ADAPTER_REQUIRED_OPS,
        exported_ops=exported_ops,
    )


def validate_test_supply(
    lang: str,
    exported_ops: tuple[str, ...],
) -> tuple[Finding, ...]:
    return _validate_port_ops(
        kind="test_supply",
        plugin_id=lang,
        required_ops=TEST_SUPPLY_REQUIRED_OPS,
        exported_ops=exported_ops,
    )


def validate_toolchain_supply(
    lang: str,
    exported_ops: tuple[str, ...],
) -> tuple[Finding, ...]:
    return _validate_port_ops(
        kind="toolchain_supply",
        plugin_id=lang,
        required_ops=TOOLCHAIN_SUPPLY_REQUIRED_OPS,
        exported_ops=exported_ops,
    )


def validate_sandbox_driver(
    driver_name: str,
    exported_ops: tuple[str, ...],
) -> tuple[Finding, ...]:
    return _validate_port_ops(
        kind="sandbox_driver",
        plugin_id=driver_name,
        required_ops=SANDBOX_DRIVER_REQUIRED_OPS,
        exported_ops=exported_ops,
    )


def resolve_plugin_id(
    requested_id: str,
    registered_ids: tuple[str, ...],
    kind: str,
) -> tuple[bool, str]:
    cleaned = requested_id.strip()
    if not cleaned:
        return (False, f"empty {kind} plugin id")
    if cleaned in registered_ids:
        return (True, cleaned)
    return (False, f"unknown {kind} plugin id: {cleaned}")
