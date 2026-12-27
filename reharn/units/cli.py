from __future__ import annotations

import sys

from reharn.core.ir_core import FactEnvelope, Finding, resolve_exit_code
from reharn.core.pipeline_core import parse_cli_args
from reharn.core.role_contract_core import sanitize_display_output
from reharn.units.stage_baseline_map import (
    run_approve_and_audit_map,
    run_scan_and_reconstruct,
)
from reharn.units.stage_unit_verify import (
    run_build_unit,
    run_prepare_and_audit_unit,
    run_status,
    run_verify_system,
)


def _opt(opts: dict[str, str], key: str, default: str) -> str:
    return opts.get(key, default)


def _dispatch_verb(verb: str, opts: dict[str, str]) -> tuple[FactEnvelope, str]:
    legacy = _opt(opts, "--legacy-repo", "")
    if verb == "scan-reconstruct":
        return run_scan_and_reconstruct(legacy, _opt(opts, "--lang", "python"))
    if verb == "approve-audit-map":
        return run_approve_and_audit_map(legacy)
    if verb == "prepare-unit":
        return run_prepare_and_audit_unit(legacy, _opt(opts, "--unit", ""))
    if verb == "build-unit":
        return run_build_unit(legacy, _opt(opts, "--unit", ""))
    if verb == "verify":
        return run_verify_system(legacy, _opt(opts, "--target-repo", ""))
    return run_status(legacy)


def _format_findings(findings: tuple[Finding, ...]) -> str:
    lines: list[str] = []
    for item in findings:
        lines.append(f"{item.code}: {item.pointer} - {item.message}")
    return "\n".join(lines)


def _redact(text: str) -> str:
    redacted, _labels = sanitize_display_output(text)
    return redacted


def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:
    verb, raw_opts, findings = parse_cli_args(argv)
    if findings:
        return (1, _redact(_format_findings(findings)))
    envelope, summary = _dispatch_verb(verb, dict(raw_opts))
    exit_code = resolve_exit_code((envelope,))
    parts: list[str] = []
    if summary:
        parts.append(summary)
    if envelope.findings:
        parts.append(_format_findings(envelope.findings))
    return (exit_code, _redact("\n".join(parts)))


def main() -> int:
    code, text = run_cli(tuple(sys.argv[1:]))
    if text:
        sys.stdout.write(text + "\n")
    return code
