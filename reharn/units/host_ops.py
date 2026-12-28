from __future__ import annotations

import json
import os
import pathlib
import subprocess

from reharn.adapters.registry import get_sandbox_driver, get_toolchain_supply
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    AuditReport,
    FactEnvelope,
    Finding,
    compute_fingerprint,
    seal_envelope,
)
from reharn.core.map_core import (
    parse_ir_definitions,
    parse_structure_map,
    slice_unit_order,
)
from reharn.core.pipeline_core import (
    format_cli_receipt,
    resolve_workspace_layout,
    verify_kp3_audit_seal,
)
from reharn.core.role_contract_core import build_role_packet_contract
from reharn.core.verify_core import (
    compute_receipt_hmac,
    parse_audit_report,
    verify_auditor_report,
)
from reharn.units.repo_io import read_repo_file_bounded, write_atomic_text
from reharn.units.trust_store_io import load_audit_signing_key, resolve_trust_root

_UNIT_ID = "host_ops"
_TRUST_TIER = "HOST_PLUMBING"
_CUSTODY_SCHEME = "hmac-sha256-v1"
_VALID_INIT_MODES = ("host_agent", "api")
_VALID_AUDIT_STAGES = ("kp1c", "kp2b", "kp4")
_STAGE_TO_SCOPE = {
    "kp1c": "KP1c_map",
    "kp2b": "KP2b_unit",
    "kp4": "KP4_patch_security",
}
_FORBIDDEN_UNIT_TOKENS = ("/", "\\", "..", "\x00")
_MAX_MAP_READ_BYTES = 4 * 1024 * 1024
_MAX_LEGACY_READ_BYTES = 4 * 1024 * 1024
_MAX_AUDIT_READ_BYTES = 4 * 1024 * 1024
_KP3_DENIED_TOKENS = ("test_blind", "kp4.diff", "surface_baseline.json")
_DECISIONS_DENIED_ROLES = ("code_builder", "cold_auditor", "overall_auditor")
_REPO_ARTIFACT_KEYS = (
    ("structure_map.md", "structure_map"),
    ("surface_baseline.json", "surface_baseline"),
    ("decisions.json", "decisions"),
    ("metadata/kp4.diff", "kp4_diff"),
)

_HOST_AGENT_TEMPLATE = """[harness]
mode = "host_agent"
room_driver = "bwrap"
network_mode = "offline"
max_audit_attempts = 3
max_unit_roundtrips = 3
max_seam_roundtrips = 2
max_room_steps = 20
http_timeout_sec = 60

[host_agent]
zero_history = true
cross_model_audit = true
"""

_API_TEMPLATE = """[harness]
mode = "api"
room_driver = "bwrap"
network_mode = "offline"
max_audit_attempts = 3
max_unit_roundtrips = 3
max_seam_roundtrips = 2
max_room_steps = 20
http_timeout_sec = 60

[[harness.endpoints]]
role = "restructure_agent"
family = "openai"
endpoint = "https://api.openai.com/v1/chat/completions"
model = "gpt-4.1"
api_key_env = "REHARN_BUILDER_API_KEY"

[[harness.endpoints]]
role = "architect"
family = "openai"
endpoint = "https://api.openai.com/v1/chat/completions"
model = "gpt-4.1"
api_key_env = "REHARN_BUILDER_API_KEY"

[[harness.endpoints]]
role = "code_builder"
family = "openai"
endpoint = "https://api.openai.com/v1/chat/completions"
model = "gpt-4.1"
api_key_env = "REHARN_BUILDER_API_KEY"

[[harness.endpoints]]
role = "overall_auditor"
family = "anthropic"
endpoint = "https://api.anthropic.com/v1/messages"
model = "claude-sonnet-4-20250514"
api_key_env = "REHARN_AUDITOR_API_KEY"

[[harness.endpoints]]
role = "cold_auditor"
family = "anthropic"
endpoint = "https://api.anthropic.com/v1/messages"
model = "claude-sonnet-4-20250514"
api_key_env = "REHARN_AUDITOR_API_KEY"
"""


def _make_finding(
    code: str,
    severity: str,
    pointer: str,
    message: str,
    suggestion: str,
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        unit_id=_UNIT_ID,
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _opt_get(opts: tuple[tuple[str, str], ...], name: str) -> str | None:
    target = name.lstrip("-")
    for key, value in opts:
        if key.lstrip("-") == target:
            return value
    return None


def _opt_str(opts: tuple[tuple[str, str], ...], name: str) -> str:
    val = _opt_get(opts, name)
    if val is None:
        return ""
    return val.strip()


def _opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    raw = _opt_get(opts, name)
    if raw is None:
        return False
    low = raw.strip().lower()
    if low in ("true", "1", "yes", ""):
        return True
    return False


def _is_blocking(findings: list[Finding] | tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _validate_unit_id(unit_id: str) -> Finding | None:
    if not unit_id or not unit_id.strip() or unit_id.startswith("."):
        return _make_finding(
            "PACKET_INVALID_UNIT_ID",
            "BLOCKING",
            unit_id,
            "invalid unit_id path component",
            "pass a plain unit identifier without path separators or '..'",
        )
    for token in _FORBIDDEN_UNIT_TOKENS:
        if token in unit_id:
            return _make_finding(
                "PACKET_INVALID_UNIT_ID",
                "BLOCKING",
                unit_id,
                "invalid unit_id path component",
                "pass a plain unit identifier without path separators or '..'",
            )
    return None


def _derive_repo_artifacts(repo_dir: str) -> dict[str, str]:
    meta_base = os.path.join(repo_dir, "metadata", "surface_baseline.json")
    baseline_path = os.path.join(repo_dir, "surface_baseline.json")
    if os.path.isfile(meta_base):
        baseline_path = meta_base
    return {
        "surface_baseline": baseline_path,
        "decisions": os.path.join(repo_dir, "decisions.json"),
        "kp4_diff": os.path.join(repo_dir, "metadata", "kp4.diff"),
    }


def _resolve_packet_paths(
    legacy_root: str,
    unit_id: str | None,
    opts: tuple[tuple[str, str], ...],
) -> dict[str, str]:
    run_dir = _opt_get(opts, "run-dir")
    if run_dir is not None:
        paths = {"structure_map": os.path.join(run_dir, "structure_map.md")}
        paths.update(_derive_repo_artifacts(run_dir))
        if unit_id is not None:
            paths["unit_dir"] = os.path.join(run_dir, "units", unit_id)
    else:
        trust_root, repo_id = resolve_trust_root(legacy_root)
        paths = dict(resolve_workspace_layout(trust_root, repo_id, unit_id))
        paths.update(_derive_repo_artifacts(paths["repo_dir"]))
    map_override = _opt_get(opts, "map")
    if map_override is not None:
        paths["structure_map"] = map_override
    return paths


def _is_safe_rel_file(rel_file: str) -> str:
    norm = rel_file.replace("\\", "/")
    bad = (not norm, "\x00" in norm, norm.startswith("/"), os.path.isabs(rel_file), ".." in norm.split("/"))
    if any(bad):
        return ""
    return norm


def _resolve_safe_legacy_file(legacy_root: str, rel_file: str) -> str:
    norm = _is_safe_rel_file(rel_file)
    if not norm:
        return ""
    root_real = os.path.realpath(legacy_root)
    candidate = os.path.realpath(os.path.join(root_real, norm))
    if os.path.commonpath([root_real, candidate]) != root_real or candidate == root_real:
        return ""
    if not os.path.isfile(candidate):
        return ""
    try:
        read_repo_file_bounded(legacy_root, norm, _MAX_LEGACY_READ_BYTES)
    except (ValueError, PermissionError, OSError, UnicodeDecodeError):
        return ""
    return candidate


def _read_map_bounded(map_path: str) -> str:
    if not os.path.isfile(map_path):
        return ""
    map_real = os.path.realpath(map_path)
    map_dir = os.path.dirname(map_real)
    map_name = os.path.basename(map_real)
    try:
        return read_repo_file_bounded(map_dir, map_name, _MAX_MAP_READ_BYTES)
    except (ValueError, PermissionError, OSError, UnicodeDecodeError):
        return ""


def _find_unit_legacy_file(
    legacy_root: str,
    map_path: str,
    unit_id: str,
) -> tuple[str, str] | None:
    map_text = _read_map_bounded(map_path)
    if not map_text:
        return None
    try:
        _tp, _tier, _cut, _surf, units = parse_structure_map(map_text)
    except Exception:
        return None
    for unit in units:
        if unit.unit_id != unit_id:
            continue
        safe_real = _resolve_safe_legacy_file(legacy_root, unit.file)
        if safe_real:
            return (unit.file, safe_real)
        return None
    return None


def _collect_unit_candidates(
    role_alias: str,
    unit_dir: str,
) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    names: tuple[str, ...] = ("design.md", "test_blind.py")
    if role_alias.strip().lower() == "kp3":
        names = ("design.md",)
    for fname in names:
        candidate = os.path.join(unit_dir, fname)
        if os.path.isfile(candidate):
            found.append((fname, os.path.realpath(candidate)))
    return found


def _collect_repo_candidates(
    role_alias: str,
    paths: dict[str, str],
) -> list[tuple[str, str]]:
    keys: tuple[tuple[str, str], ...] = _REPO_ARTIFACT_KEYS
    if role_alias.strip().lower() == "kp3":
        keys = (("structure_map.md", "structure_map"),)
    candidates: list[tuple[str, str]] = []
    for art_key, path_key in keys:
        path = paths.get(path_key, "")
        if path and os.path.isfile(path):
            candidates.append((art_key, os.path.realpath(path)))
    return candidates


def _collect_packet_candidates(
    role_alias: str,
    legacy_root: str,
    unit_id: str | None,
    paths: dict[str, str],
) -> tuple[tuple[str, str], ...]:
    candidates = _collect_repo_candidates(role_alias, paths)
    if unit_id is None:
        return tuple(candidates)
    legacy_pair = _find_unit_legacy_file(legacy_root, paths["structure_map"], unit_id)
    if legacy_pair is not None:
        candidates.append(legacy_pair)
    unit_dir = paths.get("unit_dir", "")
    if unit_dir:
        candidates.extend(_collect_unit_candidates(role_alias, unit_dir))
    return tuple(candidates)


def _base_has_token(key: str, path: str, token: str) -> bool:
    key_base = os.path.basename(key.replace("\\", "/")).lower()
    real_base = os.path.basename(os.path.realpath(path)).lower()
    return token in key_base or token in real_base


def _has_any_token(key: str, path: str, tokens: tuple[str, ...]) -> bool:
    for token in tokens:
        if _base_has_token(key, path, token):
            return True
    return False


def _is_physically_denied(role: str, key: str, path: str) -> bool:
    if role == "code_builder" and _has_any_token(key, path, _KP3_DENIED_TOKENS):
        return True
    if role in _DECISIONS_DENIED_ROLES and _base_has_token(key, path, "decisions.json"):
        return True
    return False


def _filter_physical_files(
    role: str,
    files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    kept: list[tuple[str, str]] = []
    for key, path in files:
        if not _is_physically_denied(role, key, path):
            kept.append((key, path))
    return tuple(kept)


def _fail_packet(
    as_json: bool,
    finding: Finding,
    summary: str,
) -> tuple[FactEnvelope, str]:
    findings = (finding,)
    env = seal_envelope("host_ops.packet", _TRUST_TIER, ("host_ops.packet",), (), findings)
    receipt = format_cli_receipt("packet", False, summary, (), findings, as_json)
    return (env, receipt)


def _build_packet_ok(
    role_alias: str,
    role_spec: object,
    filtered: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    details = (
        ("role", role_spec.role),
        ("stage", role_spec.stage),
        ("read_only_files", json.dumps([p for _k, p in filtered])),
        ("denied_artifacts", ",".join(role_spec.denied_artifacts)),
        ("blindness_contract", f"{role_spec.role}@{role_spec.stage}: read-only allowlist enforced"),
    )
    env = seal_envelope("host_ops.packet", _TRUST_TIER, (f"packet:{role_alias}",), (), ())
    receipt = format_cli_receipt("packet", True, "role packet assembled", details, (), as_json)
    return (env, receipt)


def run_role_packet(
    role_alias: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    unit_id = _opt_get(opts, "unit")
    if unit_id is not None:
        bad = _validate_unit_id(unit_id)
        if bad is not None:
            return _fail_packet(as_json, bad, "invalid unit_id")
    try:
        paths = _resolve_packet_paths(legacy_root, unit_id, opts)
    except ValueError as exc:
        err = _make_finding("PACKET_LAYOUT_ERROR", "BLOCKING", legacy_root, str(exc), "verify legacy_root and --unit paths are valid")
        return _fail_packet(as_json, err, "workspace layout error")
    candidates = _collect_packet_candidates(role_alias, legacy_root, unit_id, paths)
    try:
        role_spec, allowed, _stripped = build_role_packet_contract(role_alias, unit_id, candidates)
    except ValueError as exc:
        err = _make_finding("PACKET_CONTRACT_ERROR", "BLOCKING", role_alias, str(exc), "verify role alias (kp1a/kp1c/kp2a/kp2b/kp3/kp4) and --unit requirement")
        return _fail_packet(as_json, err, "role contract error")
    return _build_packet_ok(role_alias, role_spec, _filter_physical_files(role_spec.role, allowed), as_json)


def _classify_bwrap_status(findings: list[Finding]) -> str:
    if not findings:
        return "ok"
    for item in findings:
        if item.code == "DRIVER_SMOKE_FAILED":
            return "failed"
    return "missing"


def _check_bwrap_driver() -> tuple[str, list[Finding]]:
    try:
        driver = get_sandbox_driver("bwrap")
        probe_env = driver.probe_driver("bwrap")
    except Exception as exc:
        finding = _make_finding(
            "DOCTOR_BWRAP_UNAVAILABLE",
            "BLOCKING",
            "bwrap",
            str(exc),
            "install bubblewrap (bwrap) and ensure it is on PATH",
        )
        return ("missing", [finding])
    findings = [f for f in probe_env.findings if f.severity.upper() in BLOCKING_SEVERITIES]
    return (_classify_bwrap_status(findings), findings)


def _check_dev_pts() -> tuple[str, list[Finding]]:
    if os.path.isdir("/dev/pts"):
        return ("ok", [])
    finding = _make_finding(
        "DOCTOR_DEVPTS_MISSING",
        "WARNING",
        "/dev/pts",
        "/dev/pts directory not found; PTY tests may skip inside sandbox",
        "mount devpts on /dev/pts if PTY test coverage is required",
    )
    return ("missing", [finding])


def _check_python_toolchain(venv_path: str | None) -> tuple[str, list[Finding]]:
    try:
        tc = get_toolchain_supply("python")
        py_status, tc_findings = tc.check_toolchain(venv_path)
    except Exception as exc:
        pointer = "python3"
        if venv_path is not None:
            pointer = venv_path
        finding = _make_finding(
            "DOCTOR_TOOLCHAIN_UNAVAILABLE",
            "BLOCKING",
            pointer,
            str(exc),
            "ensure python ToolchainSupply is available and python3/venv path is valid",
        )
        return ("missing", [finding])
    return (py_status, list(tc_findings))


def _nearest_existing_dir(path: str) -> str:
    current = os.path.abspath(path)
    while not os.path.exists(current):
        parent = os.path.dirname(current)
        if parent == current:
            return current
        current = parent
    return current


def _check_trust_root_writable(legacy_root: str | None) -> tuple[str, list[Finding]]:
    target = os.path.expanduser("~/.local/state")
    if legacy_root is not None and os.path.isdir(legacy_root):
        try:
            target, _repo_id = resolve_trust_root(legacy_root)
        except ValueError as exc:
            err = _make_finding(
                "DOCTOR_TRUST_ROOT_INVALID",
                "BLOCKING",
                legacy_root,
                str(exc),
                "pass a valid legacy_root path and writable XDG_STATE_HOME",
            )
            return ("false", [err])
    checked_dir = _nearest_existing_dir(target)
    if os.access(checked_dir, os.W_OK):
        return ("true", [])
    err = _make_finding(
        "DOCTOR_TRUST_ROOT_UNWRITABLE",
        "BLOCKING",
        checked_dir,
        "trust root directory is not writable",
        "set XDG_STATE_HOME to a writable directory or fix permissions",
    )
    return ("false", [err])


def _run_git_status(legacy_root: str) -> tuple[str, list[Finding]]:
    cmd = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", legacy_root, "status", "--porcelain"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=15)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        err = _make_finding("DOCTOR_GIT_STATUS_FAILED", "BLOCKING", legacy_root, f"git status failed: {exc}", "ensure git is installed on PATH and repository is accessible")
        return ("false", [err])
    if proc.returncode != 0:
        err = _make_finding("DOCTOR_GIT_STATUS_FAILED", "BLOCKING", legacy_root, "git status exited non-zero", "inspect git repository health in legacy_root")
        return ("false", [err])
    if proc.stdout.strip():
        err = _make_finding("DOCTOR_LEGACY_DIRTY", "BLOCKING", legacy_root, "legacy_root has uncommitted changes", "commit or stash changes in legacy_root before running ReHarn")
        return ("false", [err])
    return ("true", [])


def _check_legacy_git_clean(legacy_root: str) -> tuple[str, list[Finding]]:
    if not os.path.isdir(legacy_root):
        err = _make_finding(
            "DOCTOR_LEGACY_MISSING",
            "BLOCKING",
            legacy_root,
            "legacy_root directory does not exist",
            "pass an existing repository path to --legacy-repo",
        )
        return ("false", [err])
    if not os.path.exists(os.path.join(legacy_root, ".git")):
        return ("true", [])
    return _run_git_status(legacy_root)


def _finalize_doctor(
    details: list[tuple[str, str]],
    findings: list[Finding],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    ok = not _is_blocking(findings)
    summary = "doctor checks passed"
    if not ok:
        summary = "doctor checks failed"
    env = seal_envelope("host_ops.doctor", _TRUST_TIER, ("host_ops.doctor",), (), tuple(findings))
    receipt = format_cli_receipt("doctor", ok, summary, tuple(details), tuple(findings), as_json)
    return (env, receipt)


def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    legacy_root = _opt_get(opts, "legacy-repo")
    venv_path = _opt_get(opts, "venv")
    bwrap_status, bwrap_f = _check_bwrap_driver()
    pts_status, pts_f = _check_dev_pts()
    trust_status, trust_f = _check_trust_root_writable(legacy_root)
    py_status, py_f = _check_python_toolchain(venv_path)
    findings = bwrap_f + pts_f + trust_f + py_f
    py_key = "default_python"
    if venv_path is not None:
        py_key = "venv_python"
    details: list[tuple[str, str]] = [
        ("bwrap", bwrap_status),
        ("dev_pts", pts_status),
        ("trust_root_writable", trust_status),
        (py_key, py_status),
    ]
    if legacy_root is not None:
        git_status, git_f = _check_legacy_git_clean(legacy_root)
        findings.extend(git_f)
        details.append(("legacy_git_clean", git_status))
    return _finalize_doctor(details, findings, as_json)


def _render_init_template(mode: str) -> str:
    if mode == "api":
        return _API_TEMPLATE
    return _HOST_AGENT_TEMPLATE


def _handle_init_output(
    mode: str,
    output: str | None,
    template: str,
) -> tuple[bool, tuple[tuple[str, str], ...], tuple[Finding, ...], str]:
    if output is None:
        return (True, (("mode", mode), ("written", "false"), ("template", template)), (), "init template rendered")
    if os.path.exists(output):
        err = _make_finding(
            "INIT_TARGET_EXISTS",
            "BLOCKING",
            output,
            "target file already exists; refusing to overwrite",
            "remove the existing file or pass a new --output path",
        )
        return (False, (("mode", mode), ("output", output), ("written", "false")), (err,), "init target already exists")
    write_atomic_text(output, template)
    return (True, (("mode", mode), ("output", output), ("written", "true")), (), "init template written")


def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    mode = _opt_get(opts, "mode")
    if mode is None:
        mode = "host_agent"
    if mode not in _VALID_INIT_MODES:
        err = _make_finding(
            "INIT_INVALID_MODE",
            "BLOCKING",
            mode,
            f"unsupported init mode: {mode}",
            "use --mode host_agent or --mode api",
        )
        env = seal_envelope("host_ops.init", _TRUST_TIER, ("host_ops.init",), (), (err,))
        receipt = format_cli_receipt("init", False, "invalid init mode", (), (err,), as_json)
        return (env, receipt)
    template = _render_init_template(mode)
    output = _opt_get(opts, "output")
    ok, details, findings, summary = _handle_init_output(mode, output, template)
    env = seal_envelope("host_ops.init", _TRUST_TIER, ("host_ops.init",), (), findings)
    receipt = format_cli_receipt("init", ok, summary, details, findings, as_json)
    return (env, receipt)


def _read_utf8_bounded(path: str, max_bytes: int) -> str | None:
    if not path:
        return None
    target = pathlib.Path(path)
    try:
        if not target.is_file() or target.stat().st_size > max_bytes:
            return None
        return target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _fail_record_audit(
    as_json: bool,
    findings: tuple[Finding, ...],
    summary: str,
) -> tuple[FactEnvelope, str]:
    env = seal_envelope("host_ops.record-audit", _TRUST_TIER, ("host_ops.record-audit",), (), findings)
    receipt = format_cli_receipt("record-audit", False, summary, (), findings, as_json)
    return (env, receipt)


def _resolve_audit_base_dir(
    legacy_root: str,
    unit_id: str | None,
    opts: tuple[tuple[str, str], ...],
) -> tuple[str, str]:
    run_dir = _opt_get(opts, "run-dir")
    if run_dir is not None:
        base_dir = run_dir
    else:
        trust_root, repo_id = resolve_trust_root(legacy_root)
        layout = dict(resolve_workspace_layout(trust_root, repo_id, unit_id))
        base_dir = layout["repo_dir"]
    map_path = _opt_get(opts, "map")
    if map_path is None:
        map_path = os.path.join(base_dir, "structure_map.md")
    return (base_dir, map_path)


def _find_baseline_text(base_dir: str) -> str | None:
    meta_base = os.path.join(base_dir, "metadata", "surface_baseline.json")
    if os.path.isfile(meta_base):
        return _read_utf8_bounded(meta_base, _MAX_AUDIT_READ_BYTES)
    return _read_utf8_bounded(os.path.join(base_dir, "surface_baseline.json"), _MAX_AUDIT_READ_BYTES)


def _load_kp1c_targets(
    base_dir: str,
    map_path: str,
    report: AuditReport,
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    map_text = _read_utf8_bounded(map_path, _MAX_AUDIT_READ_BYTES)
    if map_text is None:
        err = _make_finding("RECORD_AUDIT_TARGET_MISSING", "BLOCKING", map_path, "structure_map.md missing or unreadable", "ensure structure_map.md exists before recording KP1c audit")
        return ((), (), err)
    sources: list[tuple[str, str]] = [("structure_map.md", map_text)]
    expected: list[tuple[str, str]] = [("structure_map.md", compute_fingerprint(map_text.encode("utf-8")))]
    baseline_text = _find_baseline_text(base_dir)
    if baseline_text is not None:
        sources.append(("surface_baseline.json", baseline_text))
        if "surface_baseline.json" in dict(report.target_fingerprints):
            expected.append(("surface_baseline.json", compute_fingerprint(baseline_text.encode("utf-8"))))
    return (tuple(sources), tuple(expected), None)


def _read_kp2b_files(
    base_dir: str,
    map_path: str,
    unit_id: str,
) -> tuple[tuple[str, str, str] | None, Finding | None]:
    design_path = os.path.join(base_dir, "units", unit_id, "design.md")
    test_path = os.path.join(base_dir, "units", unit_id, "test_blind.py")
    targets = ((map_path, "structure_map.md"), (design_path, "design.md"), (test_path, "test_blind.py"))
    texts: list[str] = []
    for path, label in targets:
        content = _read_utf8_bounded(path, _MAX_AUDIT_READ_BYTES)
        if content is None:
            err = _make_finding("RECORD_AUDIT_TARGET_MISSING", "BLOCKING", path, f"{label} missing or unreadable", f"ensure {label} exists before recording KP2b audit")
            return (None, err)
        texts.append(content)
    return ((texts[0], texts[1], texts[2]), None)


def _load_kp2b_targets(
    base_dir: str,
    map_path: str,
    unit_id: str,
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    loaded, err = _read_kp2b_files(base_dir, map_path, unit_id)
    if err is not None:
        return ((), (), err)
    map_text, design_md, test_src = loaded
    try:
        _tp, _tier, _cut, surfaces, units = parse_structure_map(map_text)
        unit_slice = slice_unit_order(units, unit_id, parse_ir_definitions(map_text), surfaces)
    except ValueError as exc:
        map_err = _make_finding("RECORD_AUDIT_MAP_ERROR", "BLOCKING", map_path, str(exc), "fix structure_map.md or --unit before recording KP2b audit")
        return ((), (), map_err)
    sources = (("structure_map.md", map_text), ("design.md", design_md), ("test_blind.py", test_src))
    expected = (
        ("slice_fp", unit_slice.slice_fp),
        ("design_fp", compute_fingerprint(design_md.encode("utf-8"))),
        ("test_fp", compute_fingerprint(test_src.encode("utf-8"))),
    )
    return (sources, expected, None)


def _load_kp4_targets(
    base_dir: str,
    map_path: str,
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    map_text = _read_utf8_bounded(map_path, _MAX_AUDIT_READ_BYTES)
    if map_text is None:
        err = _make_finding("RECORD_AUDIT_TARGET_MISSING", "BLOCKING", map_path, "structure_map.md missing or unreadable", "ensure structure_map.md exists before recording KP4 audit")
        return ((), (), err)
    diff_path = os.path.join(base_dir, "metadata", "kp4.diff")
    diff_text = _read_utf8_bounded(diff_path, _MAX_AUDIT_READ_BYTES)
    if diff_text is None:
        err = _make_finding("RECORD_AUDIT_TARGET_MISSING", "BLOCKING", diff_path, "metadata/kp4.diff missing or unreadable", "run export-patch before recording KP4 audit")
        return ((), (), err)
    sources = (("structure_map.md", map_text), ("kp4.diff", diff_text))
    expected = (
        ("structure_map.md", compute_fingerprint(map_text.encode("utf-8"))),
        ("kp4.diff", compute_fingerprint(diff_text.encode("utf-8"))),
    )
    return (sources, expected, None)


def _load_stage_targets(
    stage: str,
    base_dir: str,
    map_path: str,
    unit_id: str | None,
    report: AuditReport,
) -> tuple[str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    if stage == "kp1c":
        sources, expected, err = _load_kp1c_targets(base_dir, map_path, report)
        return ("map", sources, expected, err)
    if stage == "kp4":
        sources, expected, err = _load_kp4_targets(base_dir, map_path)
        return ("kp4", sources, expected, err)
    if unit_id is None:
        err = _make_finding("RECORD_AUDIT_MISSING_UNIT", "BLOCKING", "kp2b", "--unit is required for kp2b", "pass --unit <unit_id> when recording KP2b audit")
        return ("", (), (), err)
    sources, expected, err = _load_kp2b_targets(base_dir, map_path, unit_id)
    return (unit_id, sources, expected, err)


def _verify_audit_stage(
    stage: str,
    report: AuditReport,
    sources: tuple[tuple[str, str], ...],
    expected_fps: tuple[tuple[str, str], ...],
    builder_family: str,
    auditor_family: str,
) -> tuple[Finding, ...]:
    env, _decided = verify_auditor_report(report, sources, expected_fps, builder_family, auditor_family, ())
    findings = list(env.findings)
    if stage == "kp2b":
        fp_map = dict(expected_fps)
        ok_seal, seal_msg = verify_kp3_audit_seal(fp_map.get("slice_fp", ""), fp_map.get("design_fp", ""), fp_map.get("test_fp", ""), report)
        if not ok_seal:
            findings.append(_make_finding("RECORD_AUDIT_SEAL_INVALID", "BLOCKING", "kp2b", seal_msg, "ensure KP2b audit receipt seals slice_fp, design_fp, and test_fp with PASS"))
    if report.verdict.upper() != "PASS" and not _is_blocking(findings):
        findings.append(_make_finding("RECORD_AUDIT_VERDICT_FAIL", "BLOCKING", report.scope, f"audit verdict is {report.verdict}", "fix audit findings and re-run cold audit"))
    return tuple(findings)


def _load_receipt_index(index_path: str) -> dict[str, object]:
    raw = _read_utf8_bounded(index_path, _MAX_AUDIT_READ_BYTES)
    if raw is None or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return dict(data)


def _build_receipt_index_entry(
    stage: str,
    scope_id: str,
    receipt_file: str,
    expected_fp: str,
    report: AuditReport,
    builder_family: str,
    auditor_family: str,
    sig_hex: str,
) -> dict[str, object]:
    return {
        "auditor_family": auditor_family,
        "builder_family": builder_family,
        "custody_scheme": _CUSTODY_SCHEME,
        "expected_fp": expected_fp,
        "hmac_sha256": sig_hex,
        "receipt_file": receipt_file,
        "scope": report.scope,
        "scope_id": scope_id,
        "stage": stage,
        "target_fingerprints": [[k, v] for k, v in report.target_fingerprints],
    }


def _write_verified_receipt(
    base_dir: str,
    stage: str,
    scope_id: str,
    raw_report: str,
    report: AuditReport,
    builder_family: str,
    auditor_family: str,
    expected_fp: str,
    sig_hex: str,
) -> tuple[str, str]:
    receipts_dir = os.path.join(base_dir, "metadata", "receipts")
    receipt_file = f"{stage}_{scope_id}.json"
    receipt_path = os.path.join(receipts_dir, receipt_file)
    index_path = os.path.join(receipts_dir, "index.json")
    write_atomic_text(receipt_path, raw_report)
    index = _load_receipt_index(index_path)
    index[f"{stage}:{scope_id}"] = _build_receipt_index_entry(
        stage, scope_id, receipt_file, expected_fp, report, builder_family, auditor_family, sig_hex
    )
    write_atomic_text(index_path, json.dumps(index, indent=2, sort_keys=True) + "\n")
    return (receipt_path, index_path)


def _normalize_audit_stage(stage: str, opts: tuple[tuple[str, str], ...]) -> tuple[str, Finding | None]:
    norm = stage.strip().lower()
    if not norm:
        norm = _opt_str(opts, "stage").lower()
    if norm not in _VALID_AUDIT_STAGES:
        err = _make_finding("RECORD_AUDIT_INVALID_STAGE", "BLOCKING", norm, f"unsupported record-audit stage: {norm}", "use --stage kp1c, kp2b, or kp4")
        return ("", err)
    return (norm, None)


def _load_and_parse_report(
    norm_stage: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[str, AuditReport | None, Finding | None]:
    report_path = _opt_str(opts, "report")
    raw_report = _read_utf8_bounded(report_path, _MAX_AUDIT_READ_BYTES)
    if raw_report is None:
        err = _make_finding("RECORD_AUDIT_REPORT_MISSING", "BLOCKING", report_path, "audit report missing or unreadable", "pass a valid UTF-8 JSON file to --report")
        return ("", None, err)
    try:
        report = parse_audit_report(raw_report)
    except ValueError as exc:
        err = _make_finding("RECORD_AUDIT_PARSE_ERROR", "BLOCKING", report_path, str(exc), "ensure --report contains a valid AuditReport JSON object")
        return ("", None, err)
    if report.scope != _STAGE_TO_SCOPE[norm_stage]:
        err = _make_finding("RECORD_AUDIT_SCOPE_MISMATCH", "BLOCKING", report.scope, f"report scope {report.scope} does not match stage {norm_stage}", "align --stage and AuditReport.scope")
        return ("", None, err)
    return (raw_report, report, None)


def _resolve_audit_targets(
    norm_stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    report: AuditReport,
) -> tuple[str, str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]:
    unit_id = _opt_get(opts, "unit")
    if unit_id is not None:
        bad = _validate_unit_id(unit_id)
        if bad is not None:
            return ("", "", (), (), bad)
    try:
        base_dir, map_path = _resolve_audit_base_dir(legacy_root, unit_id, opts)
    except ValueError as exc:
        err = _make_finding("RECORD_AUDIT_LAYOUT_ERROR", "BLOCKING", legacy_root, str(exc), "verify legacy_root, --run-dir, and --unit paths are valid")
        return ("", "", (), (), err)
    scope_id, sources, expected_fps, err = _load_stage_targets(norm_stage, base_dir, map_path, unit_id, report)
    return (base_dir, scope_id, sources, expected_fps, err)


def _resolve_families(opts: tuple[tuple[str, str], ...]) -> tuple[str, str, Finding | None]:
    builder_family = _opt_str(opts, "builder-family")
    auditor_family = _opt_str(opts, "auditor-family")
    if not auditor_family:
        err = _make_finding(
            "RECORD_AUDIT_MISSING_AUDITOR_FAMILY",
            "BLOCKING",
            "auditor-family",
            "--auditor-family is required and cannot fall back to report.auditor_family",
            "pass explicit --auditor-family <family> for the external cross-family auditor",
        )
        return ("", "", err)
    return (builder_family, auditor_family, None)


def _load_signing_key(
    opts: tuple[tuple[str, str], ...],
    legacy_root: str,
    base_dir: str,
) -> tuple[bytes | None, Finding | None]:
    key_path = _opt_get(opts, "audit-key")
    key_bytes, reason = load_audit_signing_key(key_path, (legacy_root, base_dir))
    if key_bytes is not None:
        return (key_bytes, None)
    code = "AUDIT_KEY_INSECURE"
    if reason == "audit_key_missing":
        code = "AUDIT_KEY_UNAVAILABLE"
    pointer = "audit-key"
    if key_path:
        pointer = key_path
    err = _make_finding(
        code,
        "BLOCKING",
        pointer,
        f"audit signing key rejected: {reason}",
        "provide a host-only 0o600 signing key (>= 32 bytes) outside legacy_root and run_dir via --audit-key or REHARN_AUDIT_KEY_FILE",
    )
    return (None, err)


def _sign_and_store_audit(
    base_dir: str,
    stage: str,
    scope_id: str,
    raw_report: str,
    report: AuditReport,
    builder_family: str,
    auditor_family: str,
    key_bytes: bytes,
) -> tuple[tuple[str, str, str, str] | None, Finding | None]:
    expected_fp = compute_fingerprint(raw_report.encode("utf-8"))
    try:
        sig_hex = compute_receipt_hmac(key_bytes, stage, scope_id, expected_fp, builder_family, auditor_family)
    except ValueError as exc:
        err = _make_finding("AUDIT_SIGNING_FAILED", "BLOCKING", f"{stage}:{scope_id}", f"failed to compute audit receipt HMAC: {exc}", "verify signing key length (>= 32 bytes) and non-empty stage/scope/family fields")
        return (None, err)
    receipt_path, index_path = _write_verified_receipt(base_dir, stage, scope_id, raw_report, report, builder_family, auditor_family, expected_fp, sig_hex)
    return ((receipt_path, index_path, expected_fp, sig_hex), None)


def _prepare_audit_inputs(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str, AuditReport, str, str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]] | None, Finding | None, str]:
    norm_stage, stage_err = _normalize_audit_stage(stage, opts)
    if stage_err is not None:
        return (None, stage_err, "invalid audit stage")
    raw_report, report, rep_err = _load_and_parse_report(norm_stage, opts)
    if rep_err is not None or report is None:
        return (None, rep_err, "invalid audit report")
    base_dir, scope_id, sources, expected_fps, tgt_err = _resolve_audit_targets(norm_stage, legacy_root, opts, report)
    if tgt_err is not None:
        return (None, tgt_err, "audit target missing or invalid")
    return ((norm_stage, raw_report, report, base_dir, scope_id, sources, expected_fps), None, "")


def _format_signed_audit_ok(
    norm_stage: str,
    scope_id: str,
    stored: tuple[str, str, str, str],
    builder_fam: str,
    auditor_fam: str,
    findings: tuple[Finding, ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    receipt_path, index_path, expected_fp, sig_hex = stored
    details = (
        ("stage", norm_stage),
        ("scope_id", scope_id),
        ("receipt_path", receipt_path),
        ("index_path", index_path),
        ("expected_fp", expected_fp),
        ("builder_family", builder_fam),
        ("auditor_family", auditor_fam),
        ("custody_scheme", _CUSTODY_SCHEME),
        ("hmac_sha256", sig_hex),
    )
    env = seal_envelope("host_ops.record-audit", _TRUST_TIER, (f"record-audit:{norm_stage}:{scope_id}",), (), findings)
    return (env, format_cli_receipt("record-audit", True, "audit receipt recorded", details, findings, as_json))


def _finalize_signed_audit(
    norm_stage: str,
    scope_id: str,
    raw_report: str,
    report: AuditReport,
    legacy_root: str,
    base_dir: str,
    builder_fam: str,
    auditor_fam: str,
    findings: tuple[Finding, ...],
    opts: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    key_bytes, key_err = _load_signing_key(opts, legacy_root, base_dir)
    if key_err is not None or key_bytes is None:
        return _fail_record_audit(as_json, (key_err,), "audit signing key unavailable or insecure")
    stored, sign_err = _sign_and_store_audit(base_dir, norm_stage, scope_id, raw_report, report, builder_fam, auditor_fam, key_bytes)
    if sign_err is not None or stored is None:
        return _fail_record_audit(as_json, (sign_err,), "audit receipt signing failed")
    return _format_signed_audit_ok(norm_stage, scope_id, stored, builder_fam, auditor_fam, findings, as_json)


def run_record_audit(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    prepared, prep_err, prep_msg = _prepare_audit_inputs(stage, legacy_root, opts)
    if prep_err is not None or prepared is None:
        return _fail_record_audit(as_json, (prep_err,), prep_msg)
    norm_stage, raw_report, report, base_dir, scope_id, sources, expected_fps = prepared
    builder_fam, auditor_fam, fam_err = _resolve_families(opts)
    if fam_err is not None:
        return _fail_record_audit(as_json, (fam_err,), "missing auditor family")
    findings = _verify_audit_stage(norm_stage, report, sources, expected_fps, builder_fam, auditor_fam)
    if _is_blocking(findings):
        return _fail_record_audit(as_json, findings, "audit verification failed")
    return _finalize_signed_audit(
        norm_stage, scope_id, raw_report, report, legacy_root, base_dir, builder_fam, auditor_fam, findings, opts, as_json
    )
