from __future__ import annotations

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
)

VALID_FLAGS: tuple[str, ...] = ("--legacy-repo", "--target-repo", "--unit", "--lang")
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


def _parse_flag_pairs(tokens: tuple[str, ...]) -> tuple[dict[str, str], tuple[Finding, ...]]:
    flags: dict[str, str] = {}
    findings: list[Finding] = []
    idx = 0
    while idx < len(tokens):
        flag = tokens[idx]
        if flag not in VALID_FLAGS:
            findings.append(_make_finding("CLI_INVALID_FLAG", flag, f"Unknown flag: {flag}"))
            idx += 1
            continue
        if idx + 1 >= len(tokens):
            findings.append(_make_finding("CLI_MISSING_FLAG_VALUE", flag, f"Missing value for {flag}"))
            break
        flags[flag] = tokens[idx + 1]
        idx += 2
    return (flags, tuple(findings))


def _check_required_flags(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    if "--legacy-repo" not in flags:
        findings.append(_make_finding("CLI_MISSING_REQUIRED_FLAG", "--legacy-repo", "--legacy-repo required"))
    if cmd in ("prepare-unit", "build-unit") and "--unit" not in flags:
        findings.append(_make_finding("CLI_MISSING_REQUIRED_FLAG", "--unit", "--unit required"))
    if cmd == "verify" and "--target-repo" not in flags:
        findings.append(_make_finding("CLI_MISSING_REQUIRED_FLAG", "--target-repo", "--target-repo required"))
    return tuple(findings)


def list_registered_commands() -> tuple[tuple[str, str, bool], ...]:
    return REGISTERED_COMMANDS


def parse_cli_args(
    argv: tuple[str, ...],
) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]:
    if not argv:
        return ("", (), (_make_finding("CLI_MISSING_COMMAND", "argv", "No command provided"),))
    cmd = argv[0]
    valid_cmds = {entry[0] for entry in REGISTERED_COMMANDS}
    if cmd not in valid_cmds:
        return (cmd, (), (_make_finding("CLI_UNKNOWN_COMMAND", cmd, f"Unknown command: {cmd}"),))
    flags, flag_findings = _parse_flag_pairs(argv[1:])
    req_findings = _check_required_flags(cmd, flags)
    return (cmd, tuple(sorted(flags.items())), flag_findings + req_findings)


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
