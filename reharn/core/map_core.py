from __future__ import annotations

import json
import re
import tomllib

from reharn.core.ir_core import (
    REPO_CUT_SCOPES,
    BlindTestSuite,
    BuilderProjection,
    DesignSpec,
    Finding,
    RepoCutEntry,
    RepoCutPlan,
    SignatureIR,
    SurfaceEntry,
    TargetPolicy,
    TierPolicy,
    UnitContract,
    UnitSlice,
    compute_fingerprint,
)

_TOML_BLOCK_RE = re.compile(r"```toml\s*\n(.*?)```", re.DOTALL)
_PY_BLOCK_RE = re.compile(r"```python\s*\n(.*?)```", re.DOTALL)
_DEF_HEAD_RE = re.compile(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE)
_ARROW_RE = re.compile(r"\s*->\s*")
_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|#[^\n]*|.', re.DOTALL)
_SYM_NAME_RE = re.compile(r"(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _make_finding(code: str, unit_id: str, pointer: str, msg: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id=unit_id,
        pointer=pointer,
        message=msg,
        suggestion="Fix the structure map or design specification to match contract invariants.",
    )


def _extract_symbol_name(signature: str) -> str:
    match = _SYM_NAME_RE.search(signature)
    if match is None:
        return ""
    return match.group(1)


def _extract_toml_blocks(markdown_text: str) -> tuple[dict[str, object], ...]:
    blocks: list[dict[str, object]] = []
    for raw in _TOML_BLOCK_RE.findall(markdown_text):
        try:
            parsed = tomllib.loads(raw)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"malformed TOML block: {exc}") from exc
        blocks.append(parsed)
    return tuple(blocks)


def _merge_single_key(merged: dict[str, object], key: str, value: object) -> None:
    if key in ("unit", "surface", "repo_cut") and isinstance(value, dict):
        existing = merged.setdefault(key, {})
        if isinstance(existing, dict):
            existing.update(value)
        return
    merged[key] = value


def _merge_toml_sections(blocks: tuple[dict[str, object], ...]) -> dict[str, object]:
    merged: dict[str, object] = {}
    for block in blocks:
        for key, value in block.items():
            _merge_single_key(merged, key, value)
    return merged


def _build_target_policy(data: dict[str, object]) -> TargetPolicy:
    raw = data.get("target_policy")
    if not isinstance(raw, dict):
        raise ValueError("missing [target_policy] section")
    return TargetPolicy(
        lang=str(raw["lang"]),
        stdlib_only=bool(raw["stdlib_only"]),
        forbid_inline_branch=bool(raw["forbid_inline_branch"]),
        default_max_cc=int(raw["default_max_cc"]),
        default_max_nesting=int(raw["default_max_nesting"]),
        default_max_lines=int(raw["default_max_lines"]),
        allowed_third_party=tuple(str(x) for x in raw.get("allowed_third_party", [])),
        require_load_purity=bool(raw["require_load_purity"]),
    )


def _build_tier_pairs(raw: object) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not isinstance(raw, dict):
        return ()
    pairs: list[tuple[str, tuple[str, ...]]] = []
    for key in sorted(raw.keys()):
        vals = raw[key]
        pairs.append((str(key), tuple(str(v) for v in vals)))
    return tuple(pairs)


def _build_tier_policy(data: dict[str, object]) -> TierPolicy:
    raw = data.get("tier_policy")
    if not isinstance(raw, dict):
        raise ValueError("missing [tier_policy] section")
    return TierPolicy(
        tiers=tuple(str(t) for t in raw["tiers"]),
        allowed_deps=_build_tier_pairs(raw.get("allowed_deps")),
        unit_exceptions=_build_tier_pairs(raw.get("unit_exceptions")),
    )


def _build_cut_entry(path: str, raw: dict[str, object]) -> RepoCutEntry:
    scope = str(raw.get("cut_scope", ""))
    if scope not in REPO_CUT_SCOPES:
        raise ValueError(f"invalid cut_scope '{scope}' for {path}")
    return RepoCutEntry(
        path=path,
        cut_scope=scope,
        subsystem=str(raw.get("subsystem", "")),
        compat_verdict=str(raw.get("compat_verdict", "KEEP_COMPAT")),
        rationale=str(raw.get("rationale", "")),
    )


def _extract_preserve_hashes(raw_cut: dict[str, object]) -> tuple[tuple[str, str], ...]:
    raw_hashes = raw_cut.get("preserve_hashes")
    if not isinstance(raw_hashes, dict):
        return ()
    return tuple((str(p), str(raw_hashes[p])) for p in sorted(raw_hashes.keys()))


def _record_cut_entry(seen: dict[str, str], entry: RepoCutEntry) -> None:
    if entry.path in seen and seen[entry.path] != entry.cut_scope:
        raise ValueError(f"conflicting cut_scope for {entry.path}")
    seen[entry.path] = entry.cut_scope


def _build_repo_cut_plan(data: dict[str, object]) -> RepoCutPlan:
    raw_cut = data.get("repo_cut")
    if not isinstance(raw_cut, dict):
        return RepoCutPlan(entries=(), preserve_hashes=())
    entries: list[RepoCutEntry] = []
    seen: dict[str, str] = {}
    for key, val in raw_cut.items():
        if key == "preserve_hashes" or not isinstance(val, dict):
            continue
        entry = _build_cut_entry(str(val.get("path", key)), val)
        _record_cut_entry(seen, entry)
        entries.append(entry)
    return RepoCutPlan(entries=tuple(entries), preserve_hashes=_extract_preserve_hashes(raw_cut))


def _build_surfaces(data: dict[str, object]) -> tuple[SurfaceEntry, ...]:
    raw_surfaces = data.get("surface")
    if not isinstance(raw_surfaces, dict):
        return ()
    out: list[SurfaceEntry] = []
    for key in sorted(raw_surfaces.keys()):
        raw = raw_surfaces[key]
        if isinstance(raw, dict):
            out.append(
                SurfaceEntry(
                    surface_id=str(raw.get("surface_id", key)),
                    kind=str(raw.get("kind", "public_api")),
                    entrypoint=str(raw.get("entrypoint", "")),
                    description=str(raw.get("description", "")),
                    keep_verdict=str(raw.get("keep_verdict", "KEEP_COMPAT")),
                )
            )
    return tuple(out)


def _str_tuple(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(str(x) for x in raw)


def _build_unit_contract(unit_id: str, raw: dict[str, object]) -> UnitContract:
    for field in ("order", "file", "zone", "depends_on", "public_signatures"):
        if field not in raw:
            raise ValueError(f"unit '{unit_id}' missing required field '{field}'")
    return UnitContract(
        unit_id=str(raw.get("unit_id", unit_id)),
        order=int(raw["order"]),
        file=str(raw["file"]),
        zone=str(raw["zone"]),
        cut_scope=str(raw.get("cut_scope", "reconstruct")),
        depends_on=_str_tuple(raw["depends_on"]),
        allowed_env=_str_tuple(raw.get("allowed_env", ())),
        allowed_meta_imports=_str_tuple(raw.get("allowed_meta_imports", ())),
        responsibility=str(raw.get("responsibility", "")),
        invariants=_str_tuple(raw.get("invariants", ())),
        max_cc=int(raw.get("max_cc", 0)),
        max_nesting=int(raw.get("max_nesting", 0)),
        max_lines=int(raw.get("max_lines", 0)),
        public_signatures=_str_tuple(raw["public_signatures"]),
    )


def _build_units(data: dict[str, object]) -> tuple[UnitContract, ...]:
    raw_units = data.get("unit")
    if not isinstance(raw_units, dict):
        return ()
    units: list[UnitContract] = []
    seen_ids: set[str] = set()
    for uid, raw in raw_units.items():
        if not isinstance(raw, dict):
            raise ValueError(f"unit '{uid}' must be a TOML table")
        contract = _build_unit_contract(str(uid), raw)
        if contract.unit_id in seen_ids:
            raise ValueError(f"duplicate unit_id: {contract.unit_id}")
        seen_ids.add(contract.unit_id)
        units.append(contract)
    units.sort(key=lambda u: u.order)
    return tuple(units)


def _allowed_dep_zones(tier_policy: TierPolicy, unit: UnitContract) -> tuple[str, ...]:
    exc_map = dict(tier_policy.unit_exceptions)
    if unit.unit_id in exc_map:
        return exc_map[unit.unit_id]
    dep_map = dict(tier_policy.allowed_deps)
    return dep_map.get(unit.zone, ())


def _dfs_cycle(
    uid: str,
    units_by_id: dict[str, UnitContract],
    state: dict[str, int],
    cycles: list[str],
) -> None:
    state[uid] = 1
    for dep in units_by_id[uid].depends_on:
        if dep not in units_by_id:
            continue
        dep_state = state.get(dep, 0)
        if dep_state == 1:
            cycles.append(f"{uid}->{dep}")
        elif dep_state == 0:
            _dfs_cycle(dep, units_by_id, state, cycles)
    state[uid] = 2


def _detect_cycles(units_by_id: dict[str, UnitContract]) -> tuple[str, ...]:
    state: dict[str, int] = {}
    cycles: list[str] = []
    for uid in sorted(units_by_id.keys()):
        if state.get(uid, 0) == 0:
            _dfs_cycle(uid, units_by_id, state, cycles)
    return tuple(cycles)


def _validate_single_unit_deps(
    unit: UnitContract,
    units_by_id: dict[str, UnitContract],
    allowed_zones: tuple[str, ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for dep in unit.depends_on:
        if dep == unit.unit_id:
            findings.append(_make_finding("DAG_SELF_DEP", unit.unit_id, dep, "Self-dependency"))
            continue
        dep_unit = units_by_id.get(dep)
        if dep_unit is None:
            findings.append(_make_finding("DAG_UNKNOWN_DEP", unit.unit_id, dep, f"Unknown dep {dep}"))
            continue
        if dep_unit.order >= unit.order:
            msg = f"Order violation: {unit.unit_id} ({unit.order}) -> {dep} ({dep_unit.order})"
            findings.append(_make_finding("DAG_ORDER_VIOLATION", unit.unit_id, dep, msg))
        if dep_unit.zone not in allowed_zones:
            msg = f"Tier violation: {unit.zone} cannot depend on {dep_unit.zone}"
            findings.append(_make_finding("DAG_TIER_VIOLATION", unit.unit_id, dep, msg))
    return tuple(findings)


def _extract_preamble(design_md: str) -> str:
    marker = design_md.find("unit_preamble")
    if marker >= 0:
        match = _PY_BLOCK_RE.search(design_md[marker:])
        if match is not None:
            return match.group(1).strip()
    match = _PY_BLOCK_RE.search(design_md)
    if match is not None:
        return match.group(1).strip()
    return ""


def _paren_delta(tok: str) -> int:
    if tok == "(":
        return 1
    if tok == ")":
        return -1
    return 0


def _find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    for match in _TOKEN_RE.finditer(text, open_idx):
        depth += _paren_delta(match.group(0))
        if depth == 0:
            return match.start()
    return -1


def _bracket_delta(tok: str) -> int:
    if tok in ("(", "[", "{"):
        return 1
    if tok in (")", "]", "}"):
        return -1
    return 0


def _find_return_colon(text: str, start_idx: int) -> int:
    depth = 0
    for match in _TOKEN_RE.finditer(text, start_idx):
        tok = match.group(0)
        depth += _bracket_delta(tok)
        if depth != 0:
            continue
        if tok == ":":
            return match.start()
        if tok == "\n":
            return -1
    return -1


def _extract_one_symbol(text: str, match: re.Match[str]) -> tuple[str, str] | None:
    close_idx = _find_matching_paren(text, match.end() - 1)
    if close_idx < 0:
        return None
    arrow = _ARROW_RE.match(text, close_idx + 1)
    if arrow is None:
        return None
    colon_idx = _find_return_colon(text, arrow.end())
    if colon_idx < 0 or not text[arrow.end():colon_idx].strip():
        return None
    return (match.group(1), text[match.start():colon_idx + 1].strip())


def _extract_design_symbols(design_md: str) -> tuple[tuple[str, str, str, str], ...]:
    symbols: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    for match in _DEF_HEAD_RE.finditer(design_md):
        item = _extract_one_symbol(design_md, match)
        if item is not None and item[0] not in seen:
            seen.add(item[0])
            symbols.append((item[0], item[1], "", ""))
    return tuple(symbols)


def parse_structure_map(
    markdown_text: str,
) -> tuple[
    TargetPolicy,
    TierPolicy,
    RepoCutPlan,
    tuple[SurfaceEntry, ...],
    tuple[UnitContract, ...],
]:
    blocks = _extract_toml_blocks(markdown_text)
    data = _merge_toml_sections(blocks)
    target_policy = _build_target_policy(data)
    tier_policy = _build_tier_policy(data)
    cut_plan = _build_repo_cut_plan(data)
    surfaces = _build_surfaces(data)
    units = _build_units(data)
    return (target_policy, tier_policy, cut_plan, surfaces, units)


def parse_ir_definitions(markdown_text: str) -> tuple[str, ...]:
    blocks = _extract_toml_blocks(markdown_text)
    data = _merge_toml_sections(blocks)
    ir_schema = data.get("ir_schema")
    if not isinstance(ir_schema, dict):
        return ()
    return tuple(f"{k} = {ir_schema[k]}" for k in sorted(ir_schema.keys()))


def validate_unit_dag(
    tier_policy: TierPolicy,
    units: tuple[UnitContract, ...],
) -> tuple[Finding, ...]:
    units_by_id = {u.unit_id: u for u in units}
    findings: list[Finding] = []
    for unit in units:
        allowed = _allowed_dep_zones(tier_policy, unit)
        findings.extend(_validate_single_unit_deps(unit, units_by_id, allowed))
    for edge in _detect_cycles(units_by_id):
        uid = edge.split("->", 1)[0]
        findings.append(_make_finding("DAG_CYCLE", uid, edge, f"Dependency cycle: {edge}"))
    return tuple(findings)


def _collect_sig_pairs(sig_irs: tuple[SignatureIR, ...]) -> tuple[set[tuple[str, str]], list[Finding]]:
    findings: list[Finding] = []
    seen_pairs: set[tuple[str, str]] = set()
    for ir in sig_irs:
        pair = (ir.unit_id, ir.symbol)
        if pair in seen_pairs:
            msg = f"Duplicate SignatureIR for {ir.unit_id}.{ir.symbol}"
            findings.append(_make_finding("HANDOFF_DUPLICATE_SIG_IR", ir.unit_id, ir.symbol, msg))
        seen_pairs.add(pair)
    return (seen_pairs, findings)


def check_cross_unit_handoffs(
    units: tuple[UnitContract, ...],
    sig_irs: tuple[SignatureIR, ...],
) -> tuple[Finding, ...]:
    seen_pairs, findings = _collect_sig_pairs(sig_irs)
    for unit in units:
        for sig in unit.public_signatures:
            sym = _extract_symbol_name(sig)
            if sym and (unit.unit_id, sym) not in seen_pairs:
                msg = f"Missing SignatureIR for {unit.unit_id}.{sym}"
                findings.append(_make_finding("HANDOFF_MISSING_SIG_IR", unit.unit_id, sym, msg))
    return tuple(findings)


def _upstream_sigs(target: UnitContract, units_by_id: dict[str, UnitContract]) -> tuple[str, ...]:
    upstream: list[str] = []
    for dep in target.depends_on:
        dep_unit = units_by_id.get(dep)
        if dep_unit is not None:
            upstream.extend(dep_unit.public_signatures)
    return tuple(upstream)


def slice_unit_order(
    units: tuple[UnitContract, ...],
    unit_id: str,
    ir_definitions: tuple[str, ...],
    surfaces: tuple[SurfaceEntry, ...],
) -> UnitSlice:
    units_by_id = {u.unit_id: u for u in units}
    target = units_by_id.get(unit_id)
    if target is None:
        raise ValueError(f"unknown unit_id: {unit_id}")
    upstream = _upstream_sigs(target, units_by_id)
    payload = {
        "unit_id": target.unit_id,
        "upstream_signatures": list(upstream),
        "ir_definitions": list(ir_definitions),
        "surfaces": [s.surface_id for s in surfaces],
    }
    slice_fp = compute_fingerprint(json.dumps(payload, sort_keys=True).encode("utf-8"))
    return UnitSlice(target, upstream, ir_definitions, surfaces, slice_fp)


def project_builder_orders(
    design_spec: DesignSpec,
    design_md: str,
    upstream_sigs: tuple[str, ...],
) -> BuilderProjection:
    return BuilderProjection(
        unit_id=design_spec.unit_id,
        unit_preamble=design_spec.unit_preamble,
        design_md=design_md,
        upstream_signatures=upstream_sigs,
    )


def parse_design_and_blind_suite(
    unit_id: str,
    slice_fp: str,
    design_md: str,
    test_source: str,
) -> tuple[DesignSpec, BlindTestSuite]:
    preamble = _extract_preamble(design_md)
    symbols = _extract_design_symbols(design_md)
    test_fp = compute_fingerprint(test_source.encode("utf-8"))
    design = DesignSpec(
        unit_id=unit_id,
        slice_fp=slice_fp,
        unit_preamble=preamble,
        symbols=symbols,
    )
    suite = BlindTestSuite(
        unit_id=unit_id,
        slice_fp=slice_fp,
        test_file=f"units/{unit_id}/test_blind.py",
        test_source=test_source,
        test_fp=test_fp,
    )
    return (design, suite)


def _check_design_header(
    unit_contract: UnitContract,
    design_spec: DesignSpec,
    blind_suite: BlindTestSuite,
) -> list[Finding]:
    findings: list[Finding] = []
    uid = unit_contract.unit_id
    if design_spec.unit_id != uid or blind_suite.unit_id != uid:
        findings.append(_make_finding("DESIGN_UNIT_MISMATCH", uid, "unit_id", "unit_id mismatch"))
    if not design_spec.slice_fp or design_spec.slice_fp != blind_suite.slice_fp:
        findings.append(_make_finding("DESIGN_SLICE_FP_MISMATCH", uid, "slice_fp", "slice_fp mismatch"))
    if not blind_suite.test_source.strip():
        findings.append(_make_finding("DESIGN_EMPTY_TESTS", uid, blind_suite.test_file, "Empty blind tests"))
    return findings


def validate_unit_design_spec(
    unit_contract: UnitContract,
    design_spec: DesignSpec,
    blind_suite: BlindTestSuite,
) -> tuple[Finding, ...]:
    findings = _check_design_header(unit_contract, design_spec, blind_suite)
    design_syms = {entry[0] for entry in design_spec.symbols}
    for sig in unit_contract.public_signatures:
        sym = _extract_symbol_name(sig)
        if sym and sym not in design_syms:
            msg = f"Design missing public signature symbol: {sym}"
            findings.append(_make_finding("DESIGN_MISSING_SIGNATURE", unit_contract.unit_id, sym, msg))
    return tuple(findings)
