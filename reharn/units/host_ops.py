from __future__ import annotations

import json
import os
import subprocess

from reharn.adapters.registry import get_sandbox_driver
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    FactEnvelope,
    Finding,
    seal_envelope,
)
from reharn.core.map_core import parse_structure_map
from reharn.core.pipeline_core import format_cli_receipt, resolve_workspace_layout
from reharn.core.role_contract_core import build_role_packet_contract
from reharn.units.repo_io import read_repo_file_bounded, write_atomic_text
from reharn.units.trust_store_io import resolve_trust_root

_UNIT_ID = "host_ops"
_TRUST_TIER = "HOST_PLUMBING"
_VALID_INIT_MODES = ("host_agent", "api")
_FORBIDDEN_UNIT_TOKENS = ("/", "\\", "..", "\x00")
_MAX_MAP_READ_BYTES = 4 * 1024 * 1024
_MAX_LEGACY_READ_BYTES = 4 * 1024 * 1024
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


def _locate_venv_python(venv_path: str) -> str | None:
    primary = os.path.join(venv_path, "bin", "python")
    if os.path.exists(primary):
        return primary
    fallback = os.path.join(venv_path, "bin", "python3")
    if os.path.exists(fallback):
        return fallback
    return None


def _check_target_venv(venv_path: str) -> tuple[str, list[Finding]]:
    py_path = _locate_venv_python(venv_path)
    if py_path is None:
        finding = _make_finding(
            "DOCTOR_VENV_MISSING",
            "BLOCKING",
            venv_path,
            "target venv python executable not found",
            "create a virtualenv with uv venv --python /usr/bin/python3",
        )
        return ("missing", [finding])
    real_py = os.path.realpath(py_path)
    findings: list[Finding] = []
    if ".local/share/uv/" in real_py.replace("\\", "/"):
        findings.append(
            _make_finding(
                "DOCTOR_UV_STANDALONE_PYTHON",
                "WARNING",
                real_py,
                "standalone uv CPython fails execvp inside bwrap",
                "recreate target venv with: uv venv --python /usr/bin/python3",
            )
        )
    return (real_py, findings)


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


def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    legacy_root = _opt_get(opts, "legacy-repo")
    venv_path = _opt_get(opts, "venv")
    findings: list[Finding] = []
    bwrap_status, bwrap_f = _check_bwrap_driver()
    pts_status, pts_f = _check_dev_pts()
    trust_status, trust_f = _check_trust_root_writable(legacy_root)
    findings.extend(bwrap_f + pts_f + trust_f)
    details: list[tuple[str, str]] = [("bwrap", bwrap_status), ("dev_pts", pts_status), ("trust_root_writable", trust_status)]
    if venv_path is not None:
        venv_status, venv_f = _check_target_venv(venv_path)
        findings.extend(venv_f)
        details.append(("venv_python", venv_status))
    if legacy_root is not None:
        git_status, git_f = _check_legacy_git_clean(legacy_root)
        findings.extend(git_f)
        details.append(("legacy_git_clean", git_status))
    ok = not _is_blocking(findings)
    summary = "doctor checks passed"
    if not ok:
        summary = "doctor checks failed"
    env = seal_envelope("host_ops.doctor", _TRUST_TIER, ("host_ops.doctor",), (), tuple(findings))
    receipt = format_cli_receipt("doctor", ok, summary, tuple(details), tuple(findings), as_json)
    return (env, receipt)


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
