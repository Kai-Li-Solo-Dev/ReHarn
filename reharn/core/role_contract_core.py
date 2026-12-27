from __future__ import annotations

import json
import re

from reharn.core.ir_core import RoleSpec, SystemFnSpec

FORBIDDEN_AGENT_TOOLS: tuple[str, ...] = ("bash", "shell", "write_file", "edit_file")
VALID_ROLES: tuple[str, ...] = (
    "restructure_agent",
    "overall_auditor",
    "architect",
    "cold_auditor",
    "code_builder",
    "human",
)

_SYSTEM_FN_DEFS: tuple[tuple[str, str, str, tuple[str, ...], str], ...] = (
    (
        "read_artifact",
        "read",
        "Read an allowed room artifact by key.",
        (),
        '{"additionalProperties": false, "properties": {"key": {"type": "string"}}, "required": ["key"], "type": "object"}',
    ),
    (
        "list_repo_tree",
        "effect",
        "List bounded denylist-filtered legacy repository entries.",
        (),
        '{"additionalProperties": false, "properties": {"rel_dir": {"type": "string"}}, "required": ["rel_dir"], "type": "object"}',
    ),
    (
        "read_repo_file",
        "effect",
        "Read a bounded denylist-filtered legacy repository file.",
        (),
        '{"additionalProperties": false, "properties": {"rel_path": {"type": "string"}}, "required": ["rel_path"], "type": "object"}',
    ),
    (
        "run_unit_probe",
        "effect",
        "Execute the hidden unit probe inside the scrubbed sandbox.",
        (),
        '{"additionalProperties": false, "properties": {}, "required": [], "type": "object"}',
    ),
    (
        "submit_reconstruction_map",
        "submit",
        "Submit the drafted reconstruction_map.md content.",
        ("reconstruction_map.md",),
        '{"additionalProperties": false, "properties": {"reconstruction_map_md": {"type": "string"}}, "required": ["reconstruction_map_md"], "type": "object"}',
    ),
    (
        "submit_unit_design",
        "submit",
        "Submit unit design.md and blind test_blind.py.",
        ("design.md", "test_blind.py"),
        '{"additionalProperties": false, "properties": {"design_md": {"type": "string"}, "test_blind_py": {"type": "string"}}, "required": ["design_md", "test_blind_py"], "type": "object"}',
    ),
    (
        "submit_unit_source",
        "submit",
        "Submit whole unit source code for synchronous Map-to-Env gating.",
        (),
        '{"additionalProperties": false, "properties": {"source": {"type": "string"}}, "required": ["source"], "type": "object"}',
    ),
    (
        "submit_audit_report",
        "submit",
        "Submit a structured JSON AuditReport with verbatim citations.",
        ("audit_report.json",),
        '{"additionalProperties": false, "properties": {"report_json": {"type": "string"}}, "required": ["report_json"], "type": "object"}',
    ),
)

_ROLE_DEFS: dict[tuple[str, str], tuple[bool, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    ("restructure_agent", "KP1a"): (
        False,
        "Map the legacy repository and submit reconstruction_map.md.",
        ("*",),
        ("test_blind.py", "decisions.json"),
        ("read_artifact", "list_repo_tree", "read_repo_file", "submit_reconstruction_map"),
    ),
    ("overall_auditor", "KP1c"): (
        False,
        "Cold-audit structure_map.md against SurfaceBaseline.",
        ("*",),
        ("decisions.json",),
        ("read_artifact", "submit_audit_report"),
    ),
    ("overall_auditor", "KP4"): (
        False,
        "Cold-audit the KP4 patch diff and security gates.",
        ("*",),
        ("decisions.json",),
        ("read_artifact", "submit_audit_report"),
    ),
    ("architect", "KP2a"): (
        True,
        "Design the unit contract and write blind tests in test_blind.py.",
        ("*",),
        ("decisions.json",),
        ("read_artifact", "submit_unit_design"),
    ),
    ("cold_auditor", "KP2b"): (
        True,
        "Cold-audit unit design.md and test_blind.py.",
        ("*",),
        ("decisions.json",),
        ("read_artifact", "submit_audit_report"),
    ),
    ("code_builder", "KP3"): (
        True,
        "Implement the whole unit blindly via submit_unit_source.",
        ("*",),
        ("test_blind.py", "decisions.json"),
        ("read_artifact", "submit_unit_source", "run_unit_probe"),
    ),
    ("human", "KP1b"): (
        False,
        "Human interactive TTY attestation gate.",
        ("*",),
        (),
        (),
    ),
}

_ROLE_ALIAS_MAP: dict[str, tuple[str, str]] = {
    "kp1a": ("restructure_agent", "KP1a"),
    "kp1c": ("overall_auditor", "KP1c"),
    "kp2a": ("architect", "KP2a"),
    "kp2b": ("cold_auditor", "KP2b"),
    "kp3": ("code_builder", "KP3"),
    "kp4": ("overall_auditor", "KP4"),
}

_SECRET_PATTERN_DEFS: tuple[tuple[str, str], ...] = (
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{16,}"),
    ("openai_key", r"sk-[A-Za-z0-9_-]{16,}"),
    ("bearer_token", r"Bearer\s+[A-Za-z0-9._-]{12,}"),
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("api_key_kv", r"(?i)(?:api_key|token)\s*=\s*['\"]?[A-Za-z0-9._-]{12,}['\"]?"),
)


def _build_fn_specs() -> tuple[SystemFnSpec, ...]:
    specs: list[SystemFnSpec] = []
    for name, kind, desc, art_keys, schema in _SYSTEM_FN_DEFS:
        specs.append(SystemFnSpec(name, kind, desc, art_keys, schema))
    return tuple(specs)


def _build_role_spec(role: str, stage: str, unit_id: str | None) -> RoleSpec:
    entry = _ROLE_DEFS.get((role, stage))
    if entry is None:
        raise ValueError(f"unknown role/stage pair: ({role}, {stage})")
    unit_scoped, prompt, allowed_read, denied, allowed_fns = entry
    return RoleSpec(role, stage, unit_scoped, unit_id, prompt, allowed_read, denied, allowed_fns)


def _basename(key: str) -> str:
    normalized = key.replace("\\", "/")
    if "/" in normalized:
        return normalized.rsplit("/", 1)[1]
    return normalized


def _effective_denied_names(role_spec: RoleSpec) -> tuple[str, ...]:
    names: list[str] = list(role_spec.denied_artifacts)
    if role_spec.role == "code_builder" and "test_blind.py" not in names:
        names.append("test_blind.py")
    if role_spec.role in ("code_builder", "cold_auditor", "overall_auditor"):
        if "decisions.json" not in names:
            names.append("decisions.json")
    return tuple(names)


def _is_compiled_py_variant(candidate: str, low_den: str) -> bool:
    if not low_den.endswith(".py"):
        return False
    prefix = low_den[:-3] + "."
    return candidate.startswith(prefix) and candidate.endswith((".pyc", ".pyo"))


def _matches_denied_name(raw_seg: str, low_den: str) -> bool:
    candidate = raw_seg.strip().lower().lstrip(".#")
    if not candidate or not low_den:
        return False
    if candidate.startswith(low_den):
        return True
    return _is_compiled_py_variant(candidate, low_den)


def _seg_denied_match(seg: str, denied_names: tuple[str, ...]) -> bool:
    for denied in denied_names:
        if _matches_denied_name(seg, denied.strip().lower()):
            return True
    return False


def _find_denied_segment(raw_ref: str, denied_names: tuple[str, ...]) -> str | None:
    normalized = raw_ref.replace("\\", "/")
    for seg in normalized.split("/"):
        if seg and _seg_denied_match(seg, denied_names):
            return seg
    return None


def _resolve_denied_label(
    role_spec: RoleSpec,
    artifact_key: str,
    file_path: str,
) -> str | None:
    if artifact_key in role_spec.denied_artifacts:
        return artifact_key
    if file_path in role_spec.denied_artifacts:
        return file_path
    denied_names = _effective_denied_names(role_spec)
    key_hit = _find_denied_segment(artifact_key, denied_names)
    if key_hit is not None:
        return key_hit
    return _find_denied_segment(file_path, denied_names)


def _is_denied_artifact(role_spec: RoleSpec, key: str) -> bool:
    if key in role_spec.denied_artifacts:
        return True
    denied_names = _effective_denied_names(role_spec)
    return _find_denied_segment(key, denied_names) is not None


def _is_allowed_artifact(role_spec: RoleSpec, key: str) -> bool:
    allowed = role_spec.allowed_read_artifacts
    if not allowed or "*" in allowed:
        return True
    base = _basename(key)
    return key in allowed or base in allowed


def _apply_redaction(
    text: str,
    label: str,
    pattern_str: str,
) -> tuple[str, bool]:
    replacement = f"[REDACTED:{label}]"
    redacted, count = re.subn(pattern_str, replacement, text)
    return (redacted, count > 0)


def get_role_spec(role: str, stage: str, unit_id: str | None) -> RoleSpec:
    template = _build_role_spec(role, stage, None)
    if template.unit_scoped:
        if unit_id is None or not unit_id.strip():
            raise ValueError(f"role {role}/{stage} requires non-empty unit_id")
        return _build_role_spec(role, stage, unit_id.strip())
    if unit_id is not None:
        raise ValueError(f"role {role}/{stage} must not specify unit_id")
    return template


def get_fn_spec(fn_name: str) -> SystemFnSpec:
    if fn_name in FORBIDDEN_AGENT_TOOLS:
        raise ValueError(f"forbidden agent tool: {fn_name}")
    for spec in _build_fn_specs():
        if spec.fn_name == fn_name:
            return spec
    raise ValueError(f"unknown system fn: {fn_name}")


def render_role_fn_schemas(role_spec: RoleSpec) -> tuple[tuple[str, str], ...]:
    rendered: list[tuple[str, str]] = []
    for fn_name in role_spec.allowed_fns:
        spec = get_fn_spec(fn_name)
        schema_obj = {
            "name": spec.fn_name,
            "description": spec.description,
            "parameters": json.loads(spec.params_schema_json),
        }
        rendered.append((spec.fn_name, json.dumps(schema_obj, sort_keys=True)))
    return tuple(rendered)


def filter_role_artifacts(
    role_spec: RoleSpec,
    artifact_keys: tuple[str, ...],
) -> tuple[str, ...]:
    kept: list[str] = []
    for key in artifact_keys:
        if _is_denied_artifact(role_spec, key):
            continue
        if _is_allowed_artifact(role_spec, key):
            kept.append(key)
    return tuple(kept)


def verify_cross_model_diversity(
    builder_family: str,
    auditor_family: str,
) -> tuple[bool, str]:
    b_norm = builder_family.strip().lower()
    a_norm = auditor_family.strip().lower()
    if not b_norm or not a_norm:
        return (False, "empty model family")
    if b_norm == a_norm:
        return (False, f"cross-model diversity violated: both use {b_norm}")
    return (True, f"distinct families: {b_norm} != {a_norm}")


def sanitize_display_output(raw_text: str) -> tuple[str, tuple[str, ...]]:
    current = raw_text
    labels: list[str] = []
    for label, pattern_str in _SECRET_PATTERN_DEFS:
        current, hit = _apply_redaction(current, label, pattern_str)
        if hit and label not in labels:
            labels.append(label)
    return (current, tuple(labels))


def build_role_packet_contract(
    role_alias: str,
    unit_id: str | None,
    candidate_files: tuple[tuple[str, str], ...],
) -> tuple[RoleSpec, tuple[tuple[str, str], ...], tuple[str, ...]]:
    entry = _ROLE_ALIAS_MAP.get(role_alias.strip().lower())
    if entry is None:
        raise ValueError(f"unknown role alias: {role_alias}")
    role, stage = entry
    role_spec = get_role_spec(role, stage, unit_id)
    allowed: list[tuple[str, str]] = []
    denied_set: set[str] = set()
    for artifact_key, file_path in candidate_files:
        hit = _resolve_denied_label(role_spec, artifact_key, file_path)
        if hit is not None:
            denied_set.add(hit)
            continue
        if _is_allowed_artifact(role_spec, artifact_key):
            allowed.append((artifact_key, file_path))
    return (role_spec, tuple(allowed), tuple(sorted(denied_set)))
