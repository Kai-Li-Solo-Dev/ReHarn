from __future__ import annotations

import json
import sys

from reharn.core.ir_core import (
    FactEnvelope,
    Finding,
    resolve_exit_code,
    seal_envelope,
)
from reharn.core.pipeline_core import (
    format_cli_receipt,
    list_registered_commands,
    parse_cli_args,
)
from reharn.core.role_contract_core import sanitize_display_output
from reharn.units import (
    host_ops,
    local_gates,
    stage_baseline_map,
    stage_unit_verify,
)


def _opt(opts: dict[str, str], key: str, default: str) -> str:
    return opts.get(key, default)


def _opt_either(opts: dict[str, str], primary: str, fallback: str) -> str:
    if primary in opts:
        return opts[primary]
    return opts.get(fallback, "")


def _is_json_mode(argv: tuple[str, ...], raw_opts: tuple[tuple[str, str], ...]) -> bool:
    if "--json" in argv or dict(raw_opts).get("--json", "") == "true":
        return True
    return False


def _format_command_entry(name: str, description: str, requires_llm: bool) -> str:
    del requires_llm
    return f"  {name} - {description}"


def _find_command_entry(
    commands: tuple[tuple[str, str, bool], ...],
    topic: str,
) -> tuple[str, str, bool] | None:
    for entry in commands:
        if entry[0] == topic:
            return entry
    return None


def _render_help_text(
    commands: tuple[tuple[str, str, bool], ...],
    topic: str,
) -> str:
    entry = _find_command_entry(commands, topic)
    if entry is not None:
        detail = _format_command_entry(entry[0], entry[1], entry[2])
        return f"Usage: reharn {entry[0]} [options]\n{detail}"
    lines = ["Usage: reharn <command> [options]", "Commands:"]
    for name, description, requires_llm in commands:
        lines.append(_format_command_entry(name, description, requires_llm))
    lines.append("Run 'reharn <command> --help' for command details.")
    return "\n".join(lines)


def _build_help_details(
    commands: tuple[tuple[str, str, bool], ...],
    topic: str,
) -> tuple[tuple[str, str], ...]:
    names = [entry[0] for entry in commands]
    details: list[tuple[str, str]] = [("commands", ",".join(names))]
    if topic:
        details.append(("topic", topic))
    return tuple(details)


def _dispatch_help(opts: dict[str, str], as_json: bool) -> tuple[FactEnvelope, str]:
    commands = list_registered_commands()
    topic = _opt_either(opts, "--topic", "topic")
    text = _render_help_text(commands, topic)
    envelope = seal_envelope("cli", "deterministic", ("help",), (), ())
    if as_json:
        details = _build_help_details(commands, topic)
        return (envelope, format_cli_receipt("help", True, text, details, (), True))
    return (envelope, text)


def _dispatch_porcelain_map(
    verb: str,
    legacy: str,
    opts: dict[str, str],
) -> tuple[FactEnvelope, str] | None:
    if verb == "scan-reconstruct":
        return stage_baseline_map.run_scan_and_reconstruct(legacy, _opt(opts, "--lang", "python"))
    if verb == "approve-audit-map":
        return stage_baseline_map.run_approve_and_audit_map(legacy)
    return None


def _dispatch_porcelain_unit(
    verb: str,
    legacy: str,
    opts: dict[str, str],
) -> tuple[FactEnvelope, str] | None:
    if verb == "prepare-unit":
        return stage_unit_verify.run_prepare_and_audit_unit(legacy, _opt(opts, "--unit", ""))
    if verb == "build-unit":
        return stage_unit_verify.run_build_unit(legacy, _opt(opts, "--unit", ""))
    if verb == "verify":
        return stage_unit_verify.run_verify_system(legacy, _opt(opts, "--target-repo", ""))
    if verb == "status":
        return stage_unit_verify.run_status(legacy)
    return None


def _dispatch_porcelain(
    verb: str,
    legacy: str,
    opts: dict[str, str],
) -> tuple[FactEnvelope, str] | None:
    result = _dispatch_porcelain_map(verb, legacy, opts)
    if result is not None:
        return result
    return _dispatch_porcelain_unit(verb, legacy, opts)


def _dispatch_local_gates(
    verb: str,
    legacy: str,
    opts: dict[str, str],
    raw_opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str] | None:
    if verb == "scan":
        return local_gates.run_local_scan(legacy, _opt(opts, "--lang", "python"), raw_opts)
    if verb == "gate":
        return local_gates.run_local_gate(_opt_either(opts, "--stage", "stage"), legacy, raw_opts)
    if verb == "export-patch":
        return local_gates.run_export_patch(legacy, raw_opts)
    if verb == "report":
        return local_gates.run_local_report(legacy, raw_opts)
    return None


def _dispatch_host_ops(
    verb: str,
    legacy: str,
    opts: dict[str, str],
    raw_opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str] | None:
    if verb == "packet":
        return host_ops.run_role_packet(_opt_either(opts, "--role", "role"), legacy, raw_opts)
    if verb == "doctor":
        return host_ops.run_host_doctor(raw_opts)
    if verb == "init":
        return host_ops.run_host_init(raw_opts)
    if verb == "record-audit":
        return host_ops.run_record_audit(_opt_either(opts, "--stage", "stage"), legacy, raw_opts)
    return None


def _dispatch_plumbing(
    verb: str,
    legacy: str,
    opts: dict[str, str],
    raw_opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str] | None:
    result = _dispatch_local_gates(verb, legacy, opts, raw_opts)
    if result is not None:
        return result
    return _dispatch_host_ops(verb, legacy, opts, raw_opts)


def _dispatch_verb(verb: str, raw_opts: tuple[tuple[str, str], ...], as_json: bool) -> tuple[FactEnvelope, str]:
    opts = dict(raw_opts)
    if verb == "help":
        return _dispatch_help(opts, as_json)
    legacy = _opt(opts, "--legacy-repo", "")
    result = _dispatch_porcelain(verb, legacy, opts)
    if result is not None:
        return result
    result = _dispatch_plumbing(verb, legacy, opts, raw_opts)
    if result is not None:
        return result
    finding = Finding(
        code="CLI_UNKNOWN_VERB",
        severity="BLOCKING",
        unit_id="cli",
        pointer=verb,
        message=f"Unknown command: {verb}",
        suggestion="Run with a registered command.",
    )
    envelope = seal_envelope("cli", "deterministic", (), (), (finding,))
    return (envelope, "")


def _redact(text: str) -> str:
    redacted, _labels = sanitize_display_output(text)
    return redacted


def _redact_finding(item: Finding) -> Finding:
    return Finding(
        code=item.code,
        severity=item.severity,
        unit_id=item.unit_id,
        pointer=_redact(item.pointer),
        message=_redact(item.message),
        suggestion=_redact(item.suggestion),
    )


def _redact_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    return tuple(_redact_finding(item) for item in findings)


def _redact_json_list(items: list[object]) -> list[object]:
    cleaned: list[object] = []
    for item in items:
        cleaned.append(_redact_json_value(item))
    return cleaned


def _redact_json_dict(mapping: dict[object, object]) -> dict[str, object]:
    cleaned: dict[str, object] = {}
    for key, val in mapping.items():
        cleaned[_redact(str(key))] = _redact_json_value(val)
    return cleaned


def _redact_json_value(value: object) -> object:
    if isinstance(value, str):
        return _redact(value)
    if isinstance(value, list):
        return _redact_json_list(value)
    if isinstance(value, dict):
        return _redact_json_dict(value)
    return value


def _redact_json_text(text: str) -> str:
    try:
        parsed = json.loads(text)
    except ValueError:
        return _redact(text)
    cleaned = _redact_json_value(parsed)
    return json.dumps(cleaned, sort_keys=True)


def _format_findings(findings: tuple[Finding, ...]) -> str:
    lines: list[str] = []
    for item in findings:
        lines.append(f"{item.code}: {item.pointer} - {item.message}")
    return "\n".join(lines)


def _missing_findings(summary: str, findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    missing: list[Finding] = []
    for item in findings:
        if item.code not in summary:
            missing.append(item)
    return tuple(missing)


def _format_parse_error(
    verb: str,
    findings: tuple[Finding, ...],
    as_json: bool,
) -> str:
    safe_findings = _redact_findings(findings)
    if as_json:
        cmd = _redact(verb)
        if not cmd:
            cmd = "cli"
        return format_cli_receipt(cmd, False, "cli_parse_error", (), safe_findings, True)
    return _redact(_format_findings(safe_findings))


def _format_json_output(
    verb: str,
    exit_code: int,
    envelope: FactEnvelope,
    summary: str,
) -> str:
    if summary.lstrip().startswith("{"):
        return _redact_json_text(summary)
    cmd = _redact(verb)
    if not cmd:
        cmd = "cli"
    safe_summary = _redact(summary)
    safe_findings = _redact_findings(envelope.findings)
    return format_cli_receipt(cmd, exit_code == 0, safe_summary, (), safe_findings, True)


def _format_text_output(envelope: FactEnvelope, summary: str) -> str:
    parts: list[str] = []
    if summary:
        parts.append(summary)
    missing = _missing_findings(summary, envelope.findings)
    if missing:
        parts.append(_format_findings(missing))
    return _redact("\n".join(parts))


def _format_dispatch_output(
    verb: str,
    exit_code: int,
    envelope: FactEnvelope,
    summary: str,
    as_json: bool,
) -> str:
    if as_json or summary.lstrip().startswith("{"):
        return _format_json_output(verb, exit_code, envelope, summary)
    return _format_text_output(envelope, summary)


def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:
    verb, raw_opts, findings = parse_cli_args(argv)
    as_json = _is_json_mode(argv, raw_opts)
    if findings:
        return (1, _format_parse_error(verb, findings, as_json))
    envelope, summary = _dispatch_verb(verb, raw_opts, as_json)
    exit_code = resolve_exit_code((envelope,))
    output = _format_dispatch_output(verb, exit_code, envelope, summary, as_json)
    return (exit_code, output)


def main() -> int:
    code, text = run_cli(tuple(sys.argv[1:]))
    if text:
        sys.stdout.write(text + "\n")
    return code
