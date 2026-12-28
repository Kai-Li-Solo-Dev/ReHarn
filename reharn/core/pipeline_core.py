from __future__ import annotations

import json

from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    AuditReport,
    FactEnvelope,
    Finding,
    UncheckedItem,
    resolve_exit_code,
    seal_envelope,
)

REGISTERED_COMMANDS: tuple[tuple[str, str, bool], ...] = (
    ("scan-reconstruct", "Run KP0 baseline + KP1a cut map reconstruction", True),
    ("approve-audit-map", "Run KP1b TTY attestation + KP1c cold map audit", True),
    ("prepare-unit", "Run KP2a architect + KP2b cold unit audit", True),
    ("build-unit", "Run KP3 blind whole-unit builder + Zone probe", True),
    ("verify", "Run KP4 patch apply + System Gate + Cold Diff Audit", True),
    ("status", "Show read-only pipeline state and sealed units", False),
    ("gate", "Run deterministic Host-Agent KP1/KP3/KP4 gate", False),
    ("packet", "Emit read-only role file list and blindness contract", False),
    ("scan", "Run standalone zero-LLM KP0 Map-to-Env and optional test scan", False),
    ("export-patch", "Export clean kp4.diff and build manifest outside overlay", False),
    ("report", "Render Markdown or JSON summary of KP0-KP4 receipts", False),
    ("doctor", "Run pre-flight host, sandbox, venv, and git checks", False),
    ("init", "Generate host-only reharn.toml template", False),
    ("record-audit", "Verify and register a Host-Agent KP1c/KP2b/KP4 audit receipt", False),
)

_HELP_TOKENS: tuple[str, ...] = ("--help", "-h", "help")
_MIN_TIMEOUT_SEC: int = 5
_MAX_TIMEOUT_DIGITS: int = 9
BOOLEAN_FLAGS: tuple[str, ...] = ("--json",)
_SCAN_GATE_COMMANDS: tuple[str, ...] = ("scan", "gate")
_SCAN_GATE_BOOLEAN_FLAGS: tuple[str, ...] = ("--allow-unsandboxed",)
_SCAN_ONLY_BOOLEAN_FLAGS: tuple[str, ...] = ("--run-tests",)
_GATE_ONLY_BOOLEAN_FLAGS: tuple[str, ...] = (
    "--allow-unverified-receipts",
    "--require-kp4-receipt",
)
_SCAN_GATE_VALUE_FLAGS: tuple[str, ...] = ("--test-runner", "--timeout")
_GATE_ONLY_VALUE_FLAGS: tuple[str, ...] = ("--audit-key",)
_PORCELAIN_COMMANDS: tuple[str, ...] = (
    "scan-reconstruct",
    "approve-audit-map",
    "prepare-unit",
    "build-unit",
    "verify",
    "status",
)
_PORCELAIN_VALUE_FLAGS: tuple[str, ...] = (
    "--legacy-repo",
    "--target-repo",
    "--unit",
    "--lang",
)
_PLUMBING_VALUE_FLAGS: tuple[str, ...] = (
    "--stage",
    "--role",
    "--run-dir",
    "--map",
    "--overlay",
    "--venv",
    "--test-cmd",
    "--test-paths",
    "--exclude-tests",
    "--output",
    "--mode",
)
VALID_FLAGS: tuple[str, ...] = _PORCELAIN_VALUE_FLAGS + _PLUMBING_VALUE_FLAGS
_RECORD_AUDIT_VALUE_FLAGS: tuple[str, ...] = (
    "--stage",
    "--report",
    "--legacy-repo",
    "--unit",
    "--run-dir",
    "--map",
    "--builder-family",
    "--auditor-family",
    "--audit-key",
)
_REQUIRED_FLAGS_BY_CMD: dict[str, tuple[str, ...]] = {
    "scan-reconstruct": ("--legacy-repo",),
    "approve-audit-map": ("--legacy-repo",),
    "prepare-unit": ("--legacy-repo", "--unit"),
    "build-unit": ("--legacy-repo", "--unit"),
    "verify": ("--legacy-repo", "--target-repo"),
    "status": ("--legacy-repo",),
    "gate": ("--legacy-repo", "--stage"),
    "packet": ("--legacy-repo", "--role"),
    "scan": ("--legacy-repo",),
    "export-patch": ("--legacy-repo",),
    "report": ("--legacy-repo",),
    "doctor": (),
    "init": (),
    "record-audit": ("--stage", "--report", "--legacy-repo"),
}
_PACKET_UNIT_ROLES: tuple[str, ...] = ("kp2a", "kp2b", "kp3")
_ALLOWED_FLAG_VALUES: dict[tuple[str, str], tuple[str, ...]] = {
    ("gate", "--stage"): ("kp1", "kp3", "kp4"),
    ("gate", "--test-runner"): ("auto", "pytest", "unittest"),
    ("scan", "--test-runner"): ("auto", "pytest", "unittest"),
    ("packet", "--role"): ("kp1a", "kp1c", "kp2a", "kp2b", "kp3", "kp4"),
    ("init", "--mode"): ("api", "host_agent"),
    ("record-audit", "--stage"): ("kp1c", "kp2b", "kp4"),
}
REQUIRED_STAGE_GATES: dict[str, tuple[str, ...]] = {
    "KP0": ("zone_legacy",),
    "KP1a": ("kp1a_map",),
    "KP1b": ("human_attestation",),
    "KP1c": ("cold_map_audit",),
    "KP2a": ("unit_design",),
    "KP2b": ("cold_unit_audit",),
    "KP3": ("unit_build",),
    "KP4": (
        "preserve",
        "manifest_policy",
        "zone",
        "public_surface",
        "handoff",
        "publish",
        "cold_audit",
    ),
}
_FORBIDDEN_SEGMENT_TOKENS: tuple[str, ...] = ("/", "\\", "..", "\x00")


def _make_finding(code: str, pointer: str, message: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="pipeline_core",
        pointer=pointer,
        message=message,
        suggestion="Check CLI arguments or pipeline gate requirements.",
    )


def _has_blocking_finding(findings: tuple[Finding, ...]) -> bool:
    for finding in findings:
        if finding.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _is_help_request(argv: tuple[str, ...], valid_cmds: set[str]) -> bool:
    if argv[0] in _HELP_TOKENS:
        return True
    if argv[0] in valid_cmds:
        return "--help" in argv[1:] or "-h" in argv[1:]
    return False


def _parse_help_args(
    argv: tuple[str, ...],
    valid_cmds: set[str],
) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]:
    flags: dict[str, str] = {}
    if argv[0] in valid_cmds:
        flags["--topic"] = argv[0]
    elif len(argv) > 1 and argv[1] in valid_cmds:
        flags["--topic"] = argv[1]
    if "--json" in argv[1:]:
        flags["--json"] = "true"
    return ("help", tuple(sorted(flags.items())), ())


def _extract_gate_positional(
    cmd: str,
    rest: tuple[str, ...],
) -> tuple[dict[str, str], tuple[str, ...]]:
    if cmd == "gate" and rest and not rest[0].startswith("-"):
        return ({"--stage": rest[0]}, rest[1:])
    return ({}, rest)


def _check_gate_stage_conflict(
    initial_flags: dict[str, str],
    tokens: tuple[str, ...],
) -> tuple[Finding, ...]:
    if "--stage" in initial_flags and "--stage" in tokens:
        finding = _make_finding(
            "CLI_CONFLICTING_FLAG",
            "--stage",
            "Conflicting positional stage and --stage flag",
        )
        return (finding,)
    return ()


def _allowed_boolean_flags(cmd: str) -> tuple[str, ...]:
    if cmd == "gate":
        return BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS + _GATE_ONLY_BOOLEAN_FLAGS
    if cmd == "scan":
        return BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS + _SCAN_ONLY_BOOLEAN_FLAGS
    return BOOLEAN_FLAGS


def _allowed_value_flags(cmd: str) -> tuple[str, ...]:
    if cmd in _PORCELAIN_COMMANDS:
        return _PORCELAIN_VALUE_FLAGS
    if cmd == "record-audit":
        return _RECORD_AUDIT_VALUE_FLAGS
    if cmd == "gate":
        return VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS + _GATE_ONLY_VALUE_FLAGS
    if cmd in _SCAN_GATE_COMMANDS:
        return VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS
    return VALID_FLAGS


def _consume_flag_token(
    tokens: tuple[str, ...],
    idx: int,
    flags: dict[str, str],
    allowed_flags: tuple[str, ...],
    allowed_bool_flags: tuple[str, ...],
) -> tuple[int, Finding | None]:
    flag = tokens[idx]
    if flag in allowed_bool_flags:
        flags[flag] = "true"
        return (idx + 1, None)
    if flag not in allowed_flags:
        return (idx + 1, _make_finding("CLI_INVALID_FLAG", flag, f"Unknown flag: {flag}"))
    if idx + 1 >= len(tokens):
        return (
            len(tokens),
            _make_finding("CLI_MISSING_FLAG_VALUE", flag, f"Missing value for {flag}"),
        )
    flags[flag] = tokens[idx + 1]
    return (idx + 2, None)


def _parse_flag_pairs(
    tokens: tuple[str, ...],
    initial_flags: dict[str, str],
    allowed_flags: tuple[str, ...],
    allowed_bool_flags: tuple[str, ...],
) -> tuple[dict[str, str], tuple[Finding, ...]]:
    flags = dict(initial_flags)
    findings: list[Finding] = []
    idx = 0
    while idx < len(tokens):
        idx, finding = _consume_flag_token(
            tokens,
            idx,
            flags,
            allowed_flags,
            allowed_bool_flags,
        )
        if finding is not None:
            findings.append(finding)
    return (flags, tuple(findings))


def _needs_conditional_unit(cmd: str, flags: dict[str, str]) -> bool:
    if cmd == "packet" and flags.get("--role") in _PACKET_UNIT_ROLES:
        return True
    if cmd == "record-audit" and flags.get("--stage") == "kp2b":
        return True
    return False


def _check_required_flags(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for flag in _REQUIRED_FLAGS_BY_CMD.get(cmd, ()):
        if flag not in flags:
            findings.append(_make_finding("CLI_MISSING_REQUIRED_FLAG", flag, f"{flag} required"))
    if _needs_conditional_unit(cmd, flags) and "--unit" not in flags:
        findings.append(_make_finding("CLI_MISSING_REQUIRED_FLAG", "--unit", "--unit required"))
    return tuple(findings)


def _is_valid_timeout_value(raw_value: str) -> bool:
    if len(raw_value) > _MAX_TIMEOUT_DIGITS:
        return False
    if not raw_value.isascii() or not raw_value.isdigit():
        return False
    return int(raw_value) >= _MIN_TIMEOUT_SEC


def _check_timeout_flag(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]:
    if cmd not in _SCAN_GATE_COMMANDS or "--timeout" not in flags:
        return ()
    raw_value = flags["--timeout"]
    if _is_valid_timeout_value(raw_value):
        return ()
    msg = f"Invalid value for --timeout: {raw_value} (must be integer >= {_MIN_TIMEOUT_SEC})"
    return (_make_finding("CLI_INVALID_FLAG_VALUE", "--timeout", msg),)


def _check_flag_values(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for (rule_cmd, flag), allowed in _ALLOWED_FLAG_VALUES.items():
        if rule_cmd != cmd or flag not in flags:
            continue
        value = flags[flag]
        if value not in allowed:
            msg = f"Invalid value for {flag}: {value}"
            findings.append(_make_finding("CLI_INVALID_FLAG_VALUE", flag, msg))
    findings.extend(_check_timeout_flag(cmd, flags))
    return tuple(findings)


def list_registered_commands() -> tuple[tuple[str, str, bool], ...]:
    return REGISTERED_COMMANDS


def parse_cli_args(
    argv: tuple[str, ...],
) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]:
    if not argv:
        return ("", (), (_make_finding("CLI_MISSING_COMMAND", "argv", "No command provided"),))
    valid_cmds = {entry[0] for entry in REGISTERED_COMMANDS}
    if _is_help_request(argv, valid_cmds):
        return _parse_help_args(argv, valid_cmds)
    cmd = argv[0]
    if cmd not in valid_cmds:
        return (cmd, (), (_make_finding("CLI_UNKNOWN_COMMAND", cmd, f"Unknown command: {cmd}"),))
    initial_flags, tokens = _extract_gate_positional(cmd, argv[1:])
    conflict_findings = _check_gate_stage_conflict(initial_flags, tokens)
    flags, flag_findings = _parse_flag_pairs(
        tokens,
        initial_flags,
        _allowed_value_flags(cmd),
        _allowed_boolean_flags(cmd),
    )
    req_findings = _check_required_flags(cmd, flags)
    val_findings = _check_flag_values(cmd, flags)
    all_findings = conflict_findings + flag_findings + req_findings + val_findings
    return (cmd, tuple(sorted(flags.items())), all_findings)


def _normalize_trust_root(trust_root: str) -> str:
    if not trust_root or not trust_root.strip():
        raise ValueError("trust_root must be non-empty")
    if trust_root != trust_root.strip():
        raise ValueError("trust_root must not have leading or trailing whitespace")
    if "\x00" in trust_root:
        raise ValueError("trust_root must not contain null bytes")
    return trust_root.rstrip("/")


def _validate_path_segment(value: str, label: str) -> str:
    if not value or value != value.strip():
        raise ValueError(f"{label} must be a non-empty trimmed path segment")
    if value == ".":
        raise ValueError(f"{label} must not be '.'")
    for token in _FORBIDDEN_SEGMENT_TOKENS:
        if token in value:
            raise ValueError(f"{label} contains forbidden token: {token!r}")
    return value


def _base_workspace_entries(repo_dir: str) -> dict[str, str]:
    return {
        "build_manifest": f"{repo_dir}/metadata/.build_manifest.json",
        "events_log": f"{repo_dir}/events.jsonl",
        "kp0_scratch": f"{repo_dir}/kp0_scratch",
        "overlay_dir": f"{repo_dir}/overlay",
        "reconstruction_map": f"{repo_dir}/reconstruction_map.md",
        "repo_dir": repo_dir,
        "structure_map": f"{repo_dir}/structure_map.md",
    }


def _unit_workspace_entries(repo_dir: str, unit_id: str) -> dict[str, str]:
    unit_dir = f"{repo_dir}/units/{unit_id}"
    return {
        "design_md": f"{unit_dir}/design.md",
        "probe_scratch": f"{unit_dir}/probe_scratch",
        "test_blind_py": f"{unit_dir}/test_blind.py",
        "unit_dir": unit_dir,
    }


def resolve_workspace_layout(
    trust_root: str,
    repo_id: str,
    unit_id: str | None,
) -> tuple[tuple[str, str], ...]:
    root = _normalize_trust_root(trust_root)
    clean_repo = _validate_path_segment(repo_id, "repo_id")
    repo_dir = f"{root}/{clean_repo}"
    entries = _base_workspace_entries(repo_dir)
    if unit_id is not None:
        clean_unit = _validate_path_segment(unit_id, "unit_id")
        entries.update(_unit_workspace_entries(repo_dir, clean_unit))
    return tuple(sorted(entries.items()))


def _collect_envelope_facts(
    gate_envelopes: tuple[FactEnvelope, ...],
) -> tuple[list[UncheckedItem], list[Finding]]:
    unchecked: list[UncheckedItem] = []
    findings: list[Finding] = []
    for env in gate_envelopes:
        unchecked.extend(env.unchecked_scope)
        findings.extend(env.findings)
    return (unchecked, findings)


def _missing_stage_gate_findings(
    stage: str,
    gate_envelopes: tuple[FactEnvelope, ...],
) -> tuple[Finding, ...]:
    required = REQUIRED_STAGE_GATES.get(stage, ())
    present = {env.source for env in gate_envelopes}
    findings: list[Finding] = []
    for gate_source in required:
        if gate_source not in present:
            findings.append(
                _make_finding(
                    "KP_MISSING_REQUIRED_GATE",
                    f"{stage}:{gate_source}",
                    f"Missing required gate {gate_source} for stage {stage}",
                )
            )
    return tuple(findings)


def evaluate_kp_transition(
    stage: str,
    gate_envelopes: tuple[FactEnvelope, ...],
) -> FactEnvelope:
    if not gate_envelopes:
        empty_f = (_make_finding("KP_EMPTY_GATES", stage, "No gate envelopes provided"),)
        return seal_envelope("pipeline_core", "system", (stage,), (), empty_f)
    unchecked, findings = _collect_envelope_facts(gate_envelopes)
    findings.extend(_missing_stage_gate_findings(stage, gate_envelopes))
    if resolve_exit_code(gate_envelopes) != 0 and not _has_blocking_finding(tuple(findings)):
        findings.append(_make_finding("KP_GATE_FAILED", stage, f"Gate failed for {stage}"))
    return seal_envelope("pipeline_core", "system", (stage,), tuple(unchecked), tuple(findings))


def route_cold_audit_outcome(
    report: AuditReport,
    attempt: int,
    max_attempts: int,
) -> tuple[str, str]:
    if report.verdict.upper() == "PASS" and not _has_blocking_finding(report.findings):
        return ("seal", f"{report.scope} audit passed")
    if attempt < max_attempts:
        return ("retry_architect", f"{report.scope} audit failed; attempt {attempt}/{max_attempts}")
    return ("human_card", f"{report.scope} audit exhausted {max_attempts} attempts")


def route_unit_loop_outcome(
    probe_passed: bool,
    fault_origin: str,
    roundtrip: int,
    max_roundtrips: int,
) -> tuple[str, str]:
    if fault_origin == "environment_error":
        return (
            "halt_environment_error",
            "environment error halted unit loop; never route to architect or code_builder",
        )
    if probe_passed and fault_origin == "none":
        return ("seal", "unit passed Map-to-Env and Zone probe")
    if fault_origin in ("blind_test_bug", "unit_under_test"):
        if roundtrip < max_roundtrips:
            return ("bounce_architect", f"{fault_origin} on roundtrip {roundtrip}/{max_roundtrips}")
        return ("human_card", f"{fault_origin} exhausted {max_roundtrips} roundtrips")
    return ("halt_environment_error", f"unknown fault_origin: {fault_origin}")


def _check_fp_pairs(
    fp_map: dict[str, str],
    expected: tuple[tuple[str, str], ...],
) -> tuple[bool, str]:
    for key, val in expected:
        if not val:
            return (False, "empty fingerprint provided")
        if fp_map.get(key) != val:
            return (False, f"{key} mismatch")
    return (True, "KP3 audit seal verified")


def verify_kp3_audit_seal(
    slice_fp: str,
    design_fp: str,
    test_fp: str,
    audit_receipt: AuditReport,
) -> tuple[bool, str]:
    if audit_receipt.scope != "KP2b_unit":
        return (False, f"invalid receipt scope: {audit_receipt.scope}")
    if audit_receipt.verdict.upper() != "PASS":
        return (False, f"receipt verdict is not PASS: {audit_receipt.verdict}")
    expected = (("slice_fp", slice_fp), ("design_fp", design_fp), ("test_fp", test_fp))
    return _check_fp_pairs(dict(audit_receipt.target_fingerprints), expected)


def plan_seam_roundtrip(
    impacted_units: tuple[str, ...],
    roundtrip_count: int,
    max_roundtrips: int,
) -> tuple[str, tuple[str, ...], bool]:
    if not impacted_units:
        return ("seal", (), False)
    sorted_units = tuple(sorted(set(impacted_units)))
    if roundtrip_count < max_roundtrips:
        return ("rebuild_units", sorted_units, False)
    return ("human_card", sorted_units, True)


def _finding_to_dict(finding: Finding) -> dict[str, str]:
    return {
        "code": finding.code,
        "severity": finding.severity,
        "pointer": finding.pointer,
        "message": finding.message,
    }


def _escape_text_line(value: str) -> str:
    return value.replace("\r", "\\r").replace("\n", "\\n")


def _format_receipt_text(
    command: str,
    ok: bool,
    summary: str,
    details: tuple[tuple[str, str], ...],
    findings: tuple[Finding, ...],
) -> str:
    status = "PASS"
    if not ok:
        status = "FAIL"
    lines = [
        f"command={_escape_text_line(command)}",
        f"status={status}",
        f"summary={_escape_text_line(summary)}",
    ]
    for key, value in details:
        lines.append(f"{_escape_text_line(key)}={_escape_text_line(value)}")
    for item in findings:
        sev = _escape_text_line(item.severity)
        code = _escape_text_line(item.code)
        ptr = _escape_text_line(item.pointer)
        msg = _escape_text_line(item.message)
        lines.append(f"[{sev}] {code} ({ptr}): {msg}")
    return "\n".join(lines)


def format_cli_receipt(
    command: str,
    ok: bool,
    summary: str,
    details: tuple[tuple[str, str], ...],
    findings: tuple[Finding, ...],
    as_json: bool,
) -> str:
    if as_json:
        payload = {
            "command": command,
            "ok": bool(ok),
            "summary": summary,
            "details": dict(details),
            "findings": [_finding_to_dict(item) for item in findings],
        }
        return json.dumps(payload, sort_keys=True)
    return _format_receipt_text(command, ok, summary, details, findings)
