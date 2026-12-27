from __future__ import annotations

import json
import tomllib

from reharn.core import map_core, map_to_env_core, role_contract_core, verify_core
from reharn.core.ir_core import (
    ALLOWED_API_KEY_ENVS,
    NETWORK_MODES,
    ROOM_DRIVERS,
    BlindTestSuite,
    DesignSpec,
    DispatchContext,
    Finding,
    HarnessConfig,
    ModelEndpoint,
    RepoCutPlan,
    RoleSpec,
    RoomEffect,
    RoomManifest,
    SupplyMount,
    SurfaceEntry,
    SystemFnCall,
    SystemFnResult,
    TargetPolicy,
    UnitContract,
)
from reharn.core.ports_core import LanguageAdapter

FORBIDDEN_TARGET_POLICY_KEYS: tuple[str, ...] = (
    "lang",
    "stdlib_only",
    "forbid_inline_branch",
    "default_max_cc",
    "default_max_nesting",
    "default_max_lines",
    "allowed_third_party",
    "require_load_purity",
    "target_policy",
    "repo_cut",
)


def _make_finding(code: str, pointer: str, message: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="room_core",
        pointer=pointer,
        message=message,
        suggestion="Fix harness config, room manifest, or system fn call.",
    )


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for finding in findings:
        if finding.severity.upper() in ("BLOCKING", "ERROR", "CRITICAL"):
            return True
    return False


def _empty_config() -> HarnessConfig:
    return HarnessConfig(
        max_audit_attempts=0,
        max_unit_roundtrips=0,
        max_seam_roundtrips=0,
        wheelhouse_dir=None,
        endpoints=(),
        network_mode="offline",
        network_allowlist=(),
        room_driver="bwrap",
        target_venv=None,
        max_room_steps=0,
        max_repo_read_bytes=0,
        http_timeout_sec=0,
    )


def _reject_result(
    call: SystemFnCall,
    code: str,
    message: str,
) -> tuple[SystemFnResult, None]:
    finding = _make_finding(code, call.fn_name, message)
    return (
        SystemFnResult(
            call_id=call.call_id,
            fn_name=call.fn_name,
            ok=False,
            payload_json="{}",
            findings=(finding,),
        ),
        None,
    )


def _check_api_key_leak(
    allowed_env: tuple[str, ...],
    code: str,
    pointer: str,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for key in allowed_env:
        if key in ALLOWED_API_KEY_ENVS:
            findings.append(_make_finding(code, pointer, f"API key env leak forbidden: {key}"))
    return tuple(findings)


def _scan_dict_policy_keys(data: dict[str, object], prefix: str) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for key, val in data.items():
        ptr = key
        if prefix:
            ptr = f"{prefix}.{key}"
        if key in FORBIDDEN_TARGET_POLICY_KEYS:
            findings.append(_make_finding("CONFIG_FORBIDDEN_POLICY_KEY", ptr, f"Forbidden key: {ptr}"))
        findings.extend(_check_forbidden_policy_keys(val, ptr))
    return tuple(findings)


def _check_forbidden_policy_keys(obj: object, prefix: str = "") -> tuple[Finding, ...]:
    if isinstance(obj, dict):
        return _scan_dict_policy_keys(obj, prefix)
    if isinstance(obj, list):
        findings: list[Finding] = []
        for idx, item in enumerate(obj):
            findings.extend(_check_forbidden_policy_keys(item, f"{prefix}[{idx}]"))
        return tuple(findings)
    return ()


def _parse_endpoint(raw: dict[str, object]) -> tuple[ModelEndpoint | None, tuple[Finding, ...]]:
    api_key_env = str(raw.get("api_key_env", ""))
    if api_key_env not in ALLOWED_API_KEY_ENVS:
        msg = f"Disallowed api_key_env: {api_key_env}"
        return (None, (_make_finding("CONFIG_DISALLOWED_API_KEY_ENV", api_key_env, msg),))
    ep = ModelEndpoint(
        role=str(raw.get("role", "")),
        family=str(raw.get("family", "")),
        endpoint=str(raw.get("endpoint", "")),
        model=str(raw.get("model", "")),
        api_key_env=api_key_env,
    )
    return (ep, ())


def _gather_raw_endpoints(data: dict[str, object], base: dict[str, object]) -> list[object]:
    raw: list[object] = []
    top_eps = data.get("endpoints")
    if isinstance(top_eps, list):
        raw.extend(top_eps)
    if base is not data:
        nested_eps = base.get("endpoints")
        if isinstance(nested_eps, list):
            raw.extend(nested_eps)
    return raw


def _parse_endpoints_list(
    data: dict[str, object],
    base: dict[str, object],
) -> tuple[tuple[ModelEndpoint, ...], tuple[Finding, ...]]:
    endpoints: list[ModelEndpoint] = []
    findings: list[Finding] = []
    for item in _gather_raw_endpoints(data, base):
        if not isinstance(item, dict):
            continue
        ep, ep_findings = _parse_endpoint(item)
        findings.extend(ep_findings)
        if ep is not None:
            endpoints.append(ep)
    return (tuple(endpoints), tuple(findings))


def _opt_str(val: object) -> str | None:
    if val is None or str(val) == "":
        return None
    return str(val)


def _find_artifact_text(artifacts: tuple[tuple[str, str], ...], filename: str) -> str | None:
    suffix = f"/{filename}"
    for key, content in artifacts:
        if key == filename or key.endswith(suffix):
            return content
    return None


def _extract_str_arg(args: dict[str, object], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _norm_repo_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _strip_py_suffix(path: str) -> str:
    if path.endswith(".py"):
        path = path[:-3]
    if path.endswith("/__init__"):
        return path[:-9]
    if path == "__init__":
        return ""
    return path


def _derive_internal_modules(unit_file: str) -> tuple[str, ...]:
    cleaned = _strip_py_suffix(_norm_repo_path(unit_file))
    if not cleaned:
        return ()
    full_mod = cleaned.replace("/", ".")
    if full_mod.startswith("src.") and len(full_mod) > 4:
        return (full_mod[4:], full_mod)
    return (full_mod,)


def _run_blind_ast_check(
    adapter: LanguageAdapter,
    test_py: str,
    internal_modules: tuple[str, ...],
    allowed_env: tuple[str, ...],
) -> tuple[Finding, ...]:
    try:
        res = adapter.validate_blind_test_ast(test_py, internal_modules, allowed_env)
    except TypeError:
        res = adapter.validate_blind_test_ast(test_py, internal_modules)
    if isinstance(res, tuple):
        return res
    return ()


def _parse_cli_script_item(item: object) -> tuple[str, str] | None:
    if isinstance(item, str):
        return (item, "")
    if isinstance(item, (list, tuple)) and len(item) == 2:
        if isinstance(item[0], str) and isinstance(item[1], str):
            return (item[0], item[1])
    return None


def _parse_cli_scripts_dict(raw: dict[object, object]) -> tuple[tuple[str, str], ...] | None:
    pairs: list[tuple[str, str]] = []
    for key, val in raw.items():
        if not isinstance(key, str) or not isinstance(val, str):
            return None
        pairs.append((key, val))
    return tuple(pairs)


def _parse_cli_scripts(raw: object) -> tuple[tuple[str, str], ...] | None:
    if raw is None:
        return ()
    if isinstance(raw, dict):
        return _parse_cli_scripts_dict(raw)
    if not isinstance(raw, list):
        return None
    out: list[tuple[str, str]] = []
    for item in raw:
        parsed = _parse_cli_script_item(item)
        if parsed is None:
            return None
        out.append(parsed)
    return tuple(out)


def _parse_exports_list(raw: object) -> tuple[str, ...] | None:
    if not isinstance(raw, list):
        return None
    exports: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            return None
        exports.append(item)
    return tuple(exports)


def _load_json_dict_artifact(
    artifacts: tuple[tuple[str, str], ...],
    filename: str,
    error_code: str,
) -> tuple[dict[str, object] | None, tuple[Finding, ...]]:
    text = _find_artifact_text(artifacts, filename)
    if text is None:
        msg = f"Missing required KP0 artifact: {filename}"
        return (None, (_make_finding(error_code, filename, msg),))
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return (None, (_make_finding(error_code, filename, str(exc)),))
    if not isinstance(data, dict):
        msg = f"{filename} must be a JSON object"
        return (None, (_make_finding(error_code, filename, msg),))
    return (data, ())


def _parse_public_inventory_artifact(
    artifacts: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...], tuple[Finding, ...]]:
    data, findings = _load_json_dict_artifact(
        artifacts, "public_inventory.json", "MAP_MISSING_PUBLIC_INVENTORY",
    )
    if data is None:
        return ((), (), findings)
    if "exports" not in data:
        msg = "public_inventory.json must be a JSON object with exports list"
        return ((), (), (_make_finding("MAP_MISSING_PUBLIC_INVENTORY", "public_inventory.json", msg),))
    exports = _parse_exports_list(data.get("exports"))
    cli_scripts = _parse_cli_scripts(data.get("cli_scripts"))
    if exports is None or cli_scripts is None:
        msg = "public_inventory.json has malformed exports or cli_scripts"
        return ((), (), (_make_finding("MAP_MISSING_PUBLIC_INVENTORY", "public_inventory.json", msg),))
    return (exports, cli_scripts, ())


def _extract_unchecked_item(entry: object) -> str | None:
    if isinstance(entry, dict):
        item = entry.get("item")
        if isinstance(item, str):
            return item
        return None
    if isinstance(entry, (list, tuple)) and len(entry) == 2 and isinstance(entry[0], str):
        return entry[0]
    return None


def _extract_unchecked_paths(raw_items: list[object]) -> tuple[str, ...] | None:
    paths: list[str] = []
    for entry in raw_items:
        item = _extract_unchecked_item(entry)
        if item is None:
            return None
        paths.append(_norm_repo_path(item))
    return tuple(paths)


def _parse_surface_baseline_artifact(
    artifacts: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, ...], tuple[Finding, ...]]:
    data, findings = _load_json_dict_artifact(
        artifacts, "surface_baseline.json", "MAP_MISSING_SURFACE_BASELINE",
    )
    if data is None:
        return ((), findings)
    raw_unchecked = data.get("unchecked_scope")
    if not isinstance(raw_unchecked, list):
        msg = "surface_baseline.json must be a JSON object with unchecked_scope list"
        return ((), (_make_finding("MAP_MISSING_SURFACE_BASELINE", "surface_baseline.json", msg),))
    paths = _extract_unchecked_paths(raw_unchecked)
    if paths is None:
        msg = "surface_baseline.json has malformed unchecked_scope entries"
        return ((), (_make_finding("MAP_MISSING_SURFACE_BASELINE", "surface_baseline.json", msg),))
    return (paths, ())


def _cut_ident_head(text: str) -> str:
    for sep in ("(", ":", " ", "["):
        if sep in text:
            text = text.split(sep, 1)[0].strip()
    return text


def _extract_sig_symbol(signature: str) -> str:
    text = signature.strip()
    for prefix in ("async def ", "def ", "class "):
        if text.startswith(prefix):
            return _cut_ident_head(text[len(prefix):].strip())
    if ":" in text and " " not in text:
        text = text.rsplit(":", 1)[1].strip()
    return _cut_ident_head(text)


def _split_surface_ref(ref: str) -> tuple[str, str]:
    cleaned = ref.strip()
    if ":" in cleaned:
        mod, sym = cleaned.split(":", 1)
        return (mod.strip(), sym.strip())
    if "." in cleaned:
        mod, sym = cleaned.rsplit(".", 1)
        return (mod.strip(), sym.strip())
    return ("", cleaned)


def _collect_unit_symbols(
    units: tuple[UnitContract, ...],
) -> tuple[set[str], set[tuple[str, str]]]:
    bare: set[str] = set()
    qual: set[tuple[str, str]] = set()
    for unit in units:
        mods = _derive_internal_modules(unit.file)
        for sig in unit.public_signatures:
            sym = _extract_sig_symbol(sig)
            if not sym:
                continue
            bare.add(sym)
            for mod in mods:
                qual.add((mod, sym))
    return (bare, qual)


def _record_cut_entry_coverage(
    entry_path: str,
    cut_scope: str,
    compat_verdict: str,
    preserve_exact: set[str],
    preserve_prefix: set[str],
    break_refs: set[str],
    break_mods: set[str],
) -> None:
    norm = _norm_repo_path(entry_path)
    mods = _derive_internal_modules(norm)
    if cut_scope == "preserve":
        target = preserve_prefix
        if norm.endswith(".py"):
            target = preserve_exact
        target.update(mods)
    if compat_verdict == "INTENTIONAL_BREAK":
        if norm:
            break_refs.add(norm)
        break_mods.update(mods)


def _record_surface_coverage(
    surf: SurfaceEntry,
    preserve_exact: set[str],
    break_refs: set[str],
) -> None:
    target: set[str] | None = None
    if surf.keep_verdict == "INTENTIONAL_BREAK":
        target = break_refs
    elif surf.keep_verdict == "KEEP_COMPAT":
        target = preserve_exact
    if target is None:
        return
    if surf.entrypoint.strip():
        target.add(surf.entrypoint.strip())
    if surf.surface_id.strip():
        target.add(surf.surface_id.strip())


def _collect_preserve_and_break(
    cut_plan: RepoCutPlan,
    surfaces: tuple[SurfaceEntry, ...],
) -> tuple[set[str], set[str], set[str], set[str]]:
    preserve_exact: set[str] = set()
    preserve_prefix: set[str] = set()
    break_refs: set[str] = set()
    break_mods: set[str] = set()
    for entry in cut_plan.entries:
        _record_cut_entry_coverage(
            entry.path, entry.cut_scope, entry.compat_verdict,
            preserve_exact, preserve_prefix, break_refs, break_mods,
        )
    for surf in surfaces:
        _record_surface_coverage(surf, preserve_exact, break_refs)
    return (preserve_exact, preserve_prefix, break_refs, break_mods)


def _matches_prefix(candidate: str, prefix_mods: set[str]) -> bool:
    if not candidate:
        return False
    for pfx in prefix_mods:
        if candidate == pfx or candidate.startswith(f"{pfx}."):
            return True
    return False


def _matches_module_set(
    mod: str,
    full_mod: str,
    exact_mods: set[str],
    prefix_mods: set[str],
) -> bool:
    if mod in exact_mods or full_mod in exact_mods:
        return True
    if _matches_prefix(mod, prefix_mods):
        return True
    return _matches_prefix(full_mod, prefix_mods)


def _matches_break(
    cleaned: str,
    mod: str,
    full_mod: str,
    break_refs: set[str],
    break_mods: set[str],
) -> bool:
    if cleaned in break_refs or full_mod in break_refs:
        return True
    if mod and mod in break_refs:
        return True
    return _matches_module_set(mod, full_mod, break_mods, set())


def _is_ref_covered(
    ref: str,
    preserve_exact: set[str],
    preserve_prefix: set[str],
    break_refs: set[str],
    break_mods: set[str],
    unit_bare: set[str],
    unit_qual: set[tuple[str, str]],
) -> bool:
    cleaned = ref.strip()
    if cleaned in preserve_exact:
        return True
    mod, sym = _split_surface_ref(cleaned)
    full_mod = cleaned
    if ":" in cleaned:
        full_mod = mod
    if _matches_module_set(mod, full_mod, preserve_exact, preserve_prefix):
        return True
    if _matches_break(cleaned, mod, full_mod, break_refs, break_mods):
        return True
    if not mod:
        return sym in unit_bare
    return (mod, sym) in unit_qual


def _is_cli_covered(
    name: str,
    target: str,
    cov: tuple[set[str], set[str], set[str], set[str], set[str], set[tuple[str, str]]],
) -> bool:
    p_exact, p_pfx, b_refs, b_mods, u_bare, u_qual = cov
    if _is_ref_covered(name, p_exact, p_pfx, b_refs, b_mods, u_bare, u_qual):
        return True
    if target:
        return _is_ref_covered(target, p_exact, p_pfx, b_refs, b_mods, u_bare, u_qual)
    return False


def _check_surface_coverage(
    exports: tuple[str, ...],
    cli_scripts: tuple[tuple[str, str], ...],
    cut_plan: RepoCutPlan,
    surfaces: tuple[SurfaceEntry, ...],
    units: tuple[UnitContract, ...],
) -> tuple[Finding, ...]:
    p_exact, p_pfx, b_refs, b_mods = _collect_preserve_and_break(cut_plan, surfaces)
    u_bare, u_qual = _collect_unit_symbols(units)
    cov = (p_exact, p_pfx, b_refs, b_mods, u_bare, u_qual)
    findings: list[Finding] = []
    for exp in exports:
        if not _is_ref_covered(exp, p_exact, p_pfx, b_refs, b_mods, u_bare, u_qual):
            findings.append(_make_finding("MAP_UNCOVERED_SURFACE", exp, f"Uncovered export: {exp}"))
    for name, target in cli_scripts:
        if not _is_cli_covered(name, target, cov):
            findings.append(_make_finding("MAP_UNCOVERED_SURFACE", name, f"Uncovered CLI script: {name}"))
    return tuple(findings)


def _paths_overlap(norm_a: str, norm_b: str) -> bool:
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b:
        return True
    return norm_a.startswith(f"{norm_b}/") or norm_b.startswith(f"{norm_a}/")


def _is_path_unchecked(cut_path: str, unchecked_paths: tuple[str, ...]) -> bool:
    norm_cut = _norm_repo_path(cut_path)
    for item in unchecked_paths:
        if _paths_overlap(norm_cut, _norm_repo_path(item)):
            return True
    return False


def _check_unchecked_cut_paths(
    cut_plan: RepoCutPlan,
    unchecked_paths: tuple[str, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for entry in cut_plan.entries:
        if entry.cut_scope not in ("reconstruct", "adapt"):
            continue
        if _is_path_unchecked(entry.path, unchecked_paths):
            msg = f"Cut path overlaps unchecked_scope: {entry.path}"
            findings.append(_make_finding("MAP_UNCHECKED_CUT_PATH", entry.path, msg))
    return tuple(findings)


def _check_map_units_env(units: tuple[UnitContract, ...]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for unit in units:
        findings.extend(_check_api_key_leak(unit.allowed_env, "MAP_FORBIDDEN_API_KEY_ENV", unit.unit_id))
    return tuple(findings)


def _validate_map_against_kp0(
    cut_plan: RepoCutPlan,
    surfaces: tuple[SurfaceEntry, ...],
    units: tuple[UnitContract, ...],
    artifacts: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    exports, cli_scripts, inv_findings = _parse_public_inventory_artifact(artifacts)
    findings.extend(inv_findings)
    if not inv_findings:
        findings.extend(_check_surface_coverage(exports, cli_scripts, cut_plan, surfaces, units))
    unchecked_paths, base_findings = _parse_surface_baseline_artifact(artifacts)
    findings.extend(base_findings)
    if not base_findings:
        findings.extend(_check_unchecked_cut_paths(cut_plan, unchecked_paths))
    return tuple(findings)


def _validate_design_artifacts(
    design_spec: DesignSpec,
    blind_suite: BlindTestSuite,
    test_py: str,
    adapter: LanguageAdapter,
    unit_contract: UnitContract,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    findings.extend(
        _check_api_key_leak(unit_contract.allowed_env, "DESIGN_FORBIDDEN_API_KEY_ENV", unit_contract.unit_id)
    )
    findings.extend(map_core.validate_unit_design_spec(unit_contract, design_spec, blind_suite))
    internal_modules = _derive_internal_modules(unit_contract.file)
    findings.extend(_run_blind_ast_check(adapter, test_py, internal_modules, unit_contract.allowed_env))
    return tuple(findings)


def _has_source_context(ctx: DispatchContext, adapter: LanguageAdapter | None) -> bool:
    if ctx.unit_contract is None:
        return False
    if ctx.target_policy is None:
        return False
    return adapter is not None


def _run_source_map_to_env(
    source: str,
    unit_contract: UnitContract,
    target_policy: TargetPolicy,
    adapter: LanguageAdapter,
) -> tuple[Finding, ...]:
    code_files = ((unit_contract.file, source),)
    meta_rules = ((unit_contract.file, unit_contract.allowed_meta_imports),)
    _st, metrics, load_events, map_findings = adapter.parse_and_map(code_files, meta_rules, target_policy)
    findings: list[Finding] = list(map_findings)
    findings.extend(map_to_env_core.check_complexity_and_purity(metrics, load_events, unit_contract, target_policy))
    allowed_env_pairs = tuple((unit_contract.file, key) for key in unit_contract.allowed_env)
    env_signals = adapter.extract_static_env(code_files, allowed_env_pairs)
    findings.extend(map_to_env_core.verify_static_env((unit_contract,), env_signals))
    return tuple(findings)


def _handle_read_artifact(
    call: SystemFnCall,
    role_spec: RoleSpec,
    artifacts: tuple[tuple[str, str], ...],
    args: dict[str, object],
) -> tuple[SystemFnResult, None]:
    key = str(args.get("key", ""))
    if not key:
        return _reject_result(call, "DISPATCH_MISSING_ARG", "read_artifact requires key")
    kept = role_contract_core.filter_role_artifacts(role_spec, (key,))
    if not kept:
        return _reject_result(call, "DISPATCH_ARTIFACT_DENIED", f"Denied artifact: {key}")
    art_map = dict(artifacts)
    if key not in art_map:
        return _reject_result(call, "DISPATCH_ARTIFACT_NOT_FOUND", f"Missing artifact: {key}")
    return (SystemFnResult(call.call_id, call.fn_name, True, art_map[key], ()), None)


def _handle_submit_map(
    call: SystemFnCall,
    args: dict[str, object],
    artifacts: tuple[tuple[str, str], ...],
) -> tuple[SystemFnResult, None]:
    keys = ("reconstruction_map_md", "map_md", "markdown", "structure_map_md", "content")
    map_md = _extract_str_arg(args, keys)
    if not map_md:
        return _reject_result(call, "MAP_PARSE_ERROR", "Missing reconstruction map markdown")
    try:
        _tp, tier_policy, cut_plan, surfaces, units = map_core.parse_structure_map(map_md)
    except ValueError as exc:
        return _reject_result(call, "MAP_PARSE_ERROR", str(exc))
    findings: list[Finding] = list(map_core.validate_unit_dag(tier_policy, units))
    findings.extend(_check_map_units_env(units))
    findings.extend(_validate_map_against_kp0(cut_plan, surfaces, units, artifacts))
    finding_tuple = tuple(findings)
    if _has_blocking(finding_tuple):
        return (SystemFnResult(call.call_id, call.fn_name, False, "{}", finding_tuple), None)
    payload = json.dumps({"reconstruction_map_md": map_md, "unit_count": len(units)}, sort_keys=True)
    return (SystemFnResult(call.call_id, call.fn_name, True, payload, finding_tuple), None)


def _execute_submit_design(
    call: SystemFnCall,
    design_md: str,
    test_py: str,
    adapter: LanguageAdapter,
    unit_contract: UnitContract,
) -> tuple[SystemFnResult, None]:
    try:
        design_spec, blind_suite = map_core.parse_design_and_blind_suite(
            unit_contract.unit_id, "submitted", design_md, test_py,
        )
    except ValueError as exc:
        return _reject_result(call, "DESIGN_PARSE_ERROR", str(exc))
    findings = _validate_design_artifacts(design_spec, blind_suite, test_py, adapter, unit_contract)
    if _has_blocking(findings):
        return (SystemFnResult(call.call_id, call.fn_name, False, "{}", findings), None)
    payload = json.dumps(
        {"design_md": design_md, "test_blind_py": test_py, "test_fp": blind_suite.test_fp},
        sort_keys=True,
    )
    return (SystemFnResult(call.call_id, call.fn_name, True, payload, findings), None)


def _handle_submit_design(
    call: SystemFnCall,
    args: dict[str, object],
    adapter: LanguageAdapter | None,
    ctx: DispatchContext,
) -> tuple[SystemFnResult, None]:
    if ctx.unit_contract is None or adapter is None:
        return _reject_result(call, "DISPATCH_MISSING_CONTEXT", "unit_contract and adapter required")
    design_md = args.get("design_md")
    test_py = args.get("test_blind_py")
    if not isinstance(design_md, str) or not isinstance(test_py, str):
        return _reject_result(call, "DESIGN_INVALID_ARGS", "design_md and test_blind_py must be strings")
    return _execute_submit_design(call, design_md, test_py, adapter, ctx.unit_contract)


def _execute_submit_source(
    call: SystemFnCall,
    args: dict[str, object],
    unit: UnitContract,
    policy: TargetPolicy,
    adapter: LanguageAdapter,
) -> tuple[SystemFnResult, None]:
    leak_findings = _check_api_key_leak(unit.allowed_env, "SOURCE_FORBIDDEN_API_KEY_ENV", unit.unit_id)
    if leak_findings:
        return (SystemFnResult(call.call_id, call.fn_name, False, "{}", leak_findings), None)
    source = _extract_str_arg(args, ("source", "source_code", "unit_source", "code", "content"))
    if not source:
        return _reject_result(call, "SOURCE_INVALID_ARGS", "Missing non-empty unit source string")
    findings = _run_source_map_to_env(source, unit, policy, adapter)
    if _has_blocking(findings):
        return (SystemFnResult(call.call_id, call.fn_name, False, "{}", findings), None)
    payload = json.dumps({"unit_id": unit.unit_id, "file": unit.file, "source": source}, sort_keys=True)
    return (SystemFnResult(call.call_id, call.fn_name, True, payload, findings), None)


def _handle_submit_source(
    call: SystemFnCall,
    args: dict[str, object],
    adapter: LanguageAdapter | None,
    ctx: DispatchContext,
) -> tuple[SystemFnResult, None]:
    if not _has_source_context(ctx, adapter):
        return _reject_result(call, "DISPATCH_MISSING_CONTEXT", "unit_contract, target_policy, adapter required")
    unit = ctx.unit_contract
    policy = ctx.target_policy
    if unit is None or policy is None or adapter is None:
        return _reject_result(call, "DISPATCH_MISSING_CONTEXT", "unit_contract, target_policy, adapter required")
    return _execute_submit_source(call, args, unit, policy, adapter)


def _handle_submit_audit(
    call: SystemFnCall,
    args: dict[str, object],
) -> tuple[SystemFnResult, None]:
    raw_json = str(args.get("report_json", ""))
    try:
        verify_core.parse_audit_report(raw_json)
    except ValueError as exc:
        return _reject_result(call, "DISPATCH_AUDIT_INVALID", str(exc))
    return (SystemFnResult(call.call_id, call.fn_name, True, raw_json, ()), None)


def _check_manifest_mounts(mounts: tuple[SupplyMount, ...]) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for mount in mounts:
        if mount.kind != "work_dir" and not mount.read_only:
            msg = f"Mount must be read_only: {mount.kind} -> {mount.target_path}"
            findings.append(_make_finding("ADMISSION_WRITABLE_MOUNT", mount.target_path, msg))
    return tuple(findings)


def _check_manifest_fns(manifest: RoomManifest, role_spec: RoleSpec) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for fn in manifest.allowed_system_fns:
        if fn in role_contract_core.FORBIDDEN_AGENT_TOOLS:
            findings.append(_make_finding("ADMISSION_FORBIDDEN_TOOL", fn, f"Forbidden tool: {fn}"))
        elif fn not in role_spec.allowed_fns:
            findings.append(_make_finding("ADMISSION_UNAUTHORIZED_FN", fn, f"Unauthorized fn: {fn}"))
    return tuple(findings)


def _build_harness_config_obj(
    base: dict[str, object],
    net_mode: str,
    driver: str,
    eps: tuple[ModelEndpoint, ...],
) -> HarnessConfig:
    return HarnessConfig(
        max_audit_attempts=int(base.get("max_audit_attempts", 3)),
        max_unit_roundtrips=int(base.get("max_unit_roundtrips", 3)),
        max_seam_roundtrips=int(base.get("max_seam_roundtrips", 2)),
        wheelhouse_dir=_opt_str(base.get("wheelhouse_dir")),
        endpoints=eps,
        network_mode=net_mode,
        network_allowlist=tuple(str(x) for x in base.get("network_allowlist", [])),
        room_driver=driver,
        target_venv=_opt_str(base.get("target_venv")),
        max_room_steps=int(base.get("max_room_steps", 20)),
        max_repo_read_bytes=int(base.get("max_repo_read_bytes", 262144)),
        http_timeout_sec=int(base.get("http_timeout_sec", 60)),
    )


def _resolve_config_base(data: dict[str, object]) -> dict[str, object]:
    for section in ("harness", "reharn"):
        sub = data.get(section)
        if isinstance(sub, dict):
            return sub
    return data


def parse_harness_config(toml_text: str) -> tuple[HarnessConfig, tuple[Finding, ...]]:
    try:
        data = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        return (_empty_config(), (_make_finding("CONFIG_TOML_INVALID", "reharn.toml", str(exc)),))
    findings: list[Finding] = list(_check_forbidden_policy_keys(data))
    base = _resolve_config_base(data)
    net_mode = str(base.get("network_mode", "offline"))
    if net_mode not in NETWORK_MODES:
        findings.append(_make_finding("CONFIG_INVALID_NETWORK_MODE", net_mode, f"Invalid mode: {net_mode}"))
    driver = str(base.get("room_driver", "bwrap"))
    if driver not in ROOM_DRIVERS:
        findings.append(_make_finding("CONFIG_INVALID_DRIVER", driver, f"Invalid driver: {driver}"))
    eps, ep_findings = _parse_endpoints_list(data, base)
    findings.extend(ep_findings)
    return (_build_harness_config_obj(base, net_mode, driver, eps), tuple(findings))


def _assemble_manifest(
    stage: str,
    role_spec: RoleSpec,
    work_dir: str,
    config: HarnessConfig,
    allowed_env: tuple[str, ...],
    mounts: tuple[SupplyMount, ...],
    enable_trace_fd: bool,
) -> RoomManifest:
    trace_fd: int | None = None
    if enable_trace_fd:
        trace_fd = 3
    return RoomManifest(
        stage, role_spec.role, role_spec.unit_id, work_dir,
        config.network_mode, config.network_allowlist, config.room_driver,
        allowed_env, mounts, role_spec.allowed_fns,
        config.max_room_steps, config.max_repo_read_bytes, trace_fd,
    )


def build_room_manifest(
    stage: str,
    role: str,
    unit_id: str | None,
    work_dir: str,
    config: HarnessConfig,
    allowed_env: tuple[str, ...],
    mounts: tuple[SupplyMount, ...],
    enable_trace_fd: bool,
) -> tuple[RoomManifest | None, tuple[Finding, ...]]:
    try:
        role_spec = role_contract_core.get_role_spec(role, stage, unit_id)
    except ValueError as exc:
        return (None, (_make_finding("MANIFEST_INVALID_ROLE", f"{role}/{stage}", str(exc)),))
    leak_findings = _check_api_key_leak(allowed_env, "MANIFEST_FORBIDDEN_API_KEY_ENV", "allowed_env")
    if leak_findings:
        return (None, leak_findings)
    manifest = _assemble_manifest(stage, role_spec, work_dir, config, allowed_env, mounts, enable_trace_fd)
    adm_findings = validate_room_admission(manifest, role_spec)
    if _has_blocking(adm_findings):
        return (None, adm_findings)
    return (manifest, ())


def validate_room_admission(
    manifest: RoomManifest,
    role_spec: RoleSpec,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    if manifest.role != role_spec.role or manifest.stage != role_spec.stage or manifest.unit_id != role_spec.unit_id:
        findings.append(_make_finding("ADMISSION_ROLE_MISMATCH", manifest.role, "Manifest/RoleSpec mismatch"))
    findings.extend(_check_api_key_leak(manifest.allowed_env, "ADMISSION_API_KEY_LEAK", "allowed_env"))
    findings.extend(_check_manifest_fns(manifest, role_spec))
    if manifest.driver_name not in ROOM_DRIVERS:
        findings.append(_make_finding("ADMISSION_INVALID_DRIVER", manifest.driver_name, "Invalid driver"))
    if manifest.network_mode not in NETWORK_MODES:
        findings.append(_make_finding("ADMISSION_INVALID_NETWORK_MODE", manifest.network_mode, "Invalid network_mode"))
    findings.extend(_check_manifest_mounts(manifest.mounts))
    return tuple(findings)


def _identity_matches(call: SystemFnCall, manifest: RoomManifest) -> bool:
    return (call.role, call.stage, call.unit_id) == (manifest.role, manifest.stage, manifest.unit_id)


def _check_dispatch_auth(
    call: SystemFnCall,
    manifest: RoomManifest,
    role_spec: RoleSpec,
) -> tuple[SystemFnResult, None] | None:
    if not _identity_matches(call, manifest):
        return _reject_result(call, "DISPATCH_ROLE_MISMATCH", "Call identity does not match manifest")
    forbidden = role_contract_core.FORBIDDEN_AGENT_TOOLS
    if call.fn_name in forbidden or call.fn_name not in manifest.allowed_system_fns or call.fn_name not in role_spec.allowed_fns:
        return _reject_result(call, "DISPATCH_FORBIDDEN_FN", f"Forbidden or unauthorized fn: {call.fn_name}")
    return None


def _route_submit_handler(
    call: SystemFnCall,
    args: dict[str, object],
    room_artifacts: tuple[tuple[str, str], ...],
    adapter: LanguageAdapter | None,
    dispatch_ctx: DispatchContext,
) -> tuple[SystemFnResult | None, RoomEffect | None]:
    if call.fn_name == "submit_reconstruction_map":
        return _handle_submit_map(call, args, room_artifacts)
    if call.fn_name == "submit_unit_design":
        return _handle_submit_design(call, args, adapter, dispatch_ctx)
    if call.fn_name == "submit_unit_source":
        return _handle_submit_source(call, args, adapter, dispatch_ctx)
    if call.fn_name == "submit_audit_report":
        return _handle_submit_audit(call, args)
    return _reject_result(call, "DISPATCH_UNKNOWN_FN", f"Unknown fn: {call.fn_name}")


def _route_dispatch_handler(
    call: SystemFnCall,
    role_spec: RoleSpec,
    args: dict[str, object],
    room_artifacts: tuple[tuple[str, str], ...],
    adapter: LanguageAdapter | None,
    dispatch_ctx: DispatchContext,
) -> tuple[SystemFnResult | None, RoomEffect | None]:
    if call.fn_name in ("list_repo_tree", "read_repo_file", "run_unit_probe"):
        return (None, RoomEffect(call.call_id, call.fn_name, call.fn_name, call.args_json))
    if call.fn_name == "read_artifact":
        return _handle_read_artifact(call, role_spec, room_artifacts, args)
    return _route_submit_handler(call, args, room_artifacts, adapter, dispatch_ctx)


def dispatch_system_fn(
    call: SystemFnCall,
    manifest: RoomManifest,
    role_spec: RoleSpec,
    room_artifacts: tuple[tuple[str, str], ...],
    adapter: LanguageAdapter | None,
    dispatch_ctx: DispatchContext,
) -> tuple[SystemFnResult | None, RoomEffect | None]:
    denied = _check_dispatch_auth(call, manifest, role_spec)
    if denied is not None:
        return denied
    try:
        args = json.loads(call.args_json)
    except json.JSONDecodeError as exc:
        return _reject_result(call, "DISPATCH_INVALID_ARGS", str(exc))
    if not isinstance(args, dict):
        return _reject_result(call, "DISPATCH_INVALID_ARGS", "args_json must decode to an object")
    return _route_dispatch_handler(call, role_spec, args, room_artifacts, adapter, dispatch_ctx)
