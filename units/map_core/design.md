# Unit Design: `map_core`

## Exact Imports (`unit_preamble`)
```python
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
```
Pure stdlib only (`tomllib` is stdlib in Python >= 3.11). Zero I/O, zero `ast.IfExp`, strict load purity (`0` load events), `allowed_env = []`, `allowed_meta_imports = []`.

## Public Signatures
```python
def parse_structure_map(markdown_text: str) -> tuple[TargetPolicy, TierPolicy, RepoCutPlan, tuple[SurfaceEntry, ...], tuple[UnitContract, ...]]:
def parse_ir_definitions(markdown_text: str) -> tuple[str, ...]:
def validate_unit_dag(tier_policy: TierPolicy, units: tuple[UnitContract, ...]) -> tuple[Finding, ...]:
def check_cross_unit_handoffs(units: tuple[UnitContract, ...], sig_irs: tuple[SignatureIR, ...]) -> tuple[Finding, ...]:
def slice_unit_order(units: tuple[UnitContract, ...], unit_id: str, ir_definitions: tuple[str, ...], surfaces: tuple[SurfaceEntry, ...]) -> UnitSlice:
def project_builder_orders(design_spec: DesignSpec, design_md: str, upstream_sigs: tuple[str, ...]) -> BuilderProjection:
def parse_design_and_blind_suite(unit_id: str, slice_fp: str, design_md: str, test_source: str) -> tuple[DesignSpec, BlindTestSuite]:
def validate_unit_design_spec(unit_contract: UnitContract, design_spec: DesignSpec, blind_suite: BlindTestSuite) -> tuple[Finding, ...]:
```

## Function Specifications

### 1. `parse_structure_map(markdown_text: str) -> tuple[TargetPolicy, TierPolicy, RepoCutPlan, tuple[SurfaceEntry, ...], tuple[UnitContract, ...]]`
- Extract all fenced ` ```toml ... ``` ` blocks via regex `r"```toml\s*\n(.*?)```"` with `re.DOTALL`.
- Parse each block with `tomllib.loads` and merge top-level tables (`target_policy`, `tier_policy`, `repo_cut`, `surface`, `unit`).
- Build `TargetPolicy` (raise `ValueError` if `[target_policy]` missing).
- Build `TierPolicy` (raise `ValueError` if `[tier_policy]` missing).
- Build `RepoCutPlan` from `[repo_cut]` entries (if present) or empty tuple; reject duplicate paths with different `cut_scope` or invalid `cut_scope` not in `REPO_CUT_SCOPES`.
- Build `tuple[SurfaceEntry, ...]` from `[surface.*]` tables (if present).
- Build `tuple[UnitContract, ...]` from `[unit.*]` tables, sorted by `order`.
- Raise `ValueError` on malformed TOML, missing required unit fields, or duplicate `unit_id`.

### 2. `parse_ir_definitions(markdown_text: str) -> tuple[str, ...]`
- Parse fenced `toml` blocks and read `[ir_schema]` table.
- Return sorted tuple of `"<Name> = <schema_str>"` strings.
- Return `()` if no `[ir_schema]` section exists.

### 3. `validate_unit_dag(tier_policy: TierPolicy, units: tuple[UnitContract, ...]) -> tuple[Finding, ...]`
- Check:
  1. Unknown dependency: `dep` in `unit.depends_on` not in unit ID set -> blocking `DAG_UNKNOWN_DEP`.
  2. Self-dependency: `dep == unit.unit_id` -> blocking `DAG_SELF_DEP`.
  3. Order violation: `dep_unit.order >= unit.order` -> blocking `DAG_ORDER_VIOLATION`.
  4. Tier policy violation: `dep_unit.zone` not in allowed deps for `unit.zone` (respecting `tier_policy.unit_exceptions`) -> blocking `DAG_TIER_VIOLATION`.
  5. Cycle detection (DFS 3-color: unvisited/visiting/visited) -> blocking `DAG_CYCLE`.
- Return tuple of `Finding` objects (`()` if valid).

### 4. `check_cross_unit_handoffs(units: tuple[UnitContract, ...], sig_irs: tuple[SignatureIR, ...]) -> tuple[Finding, ...]`
- Verify every `unit.public_signatures` symbol name (`def <name>(` or `async def <name>(`) has a corresponding `SignatureIR` entry for `(unit.unit_id, symbol)`.
- Verify no duplicate `(unit_id, symbol)` entries exist in `sig_irs`.
- Emit blocking finding `HANDOFF_MISSING_SIG_IR` or `HANDOFF_DUPLICATE_SIG_IR` on mismatch.

### 5. `slice_unit_order(units: tuple[UnitContract, ...], unit_id: str, ir_definitions: tuple[str, ...], surfaces: tuple[SurfaceEntry, ...]) -> UnitSlice`
- Find `target` unit matching `unit_id`; raise `ValueError` if not found.
- Collect `upstream_signatures` from all units listed in `target.depends_on` (preserving deterministic order).
- Compute `slice_fp = compute_fingerprint(canonical_json_bytes)`.
- Return `UnitSlice(unit_contract=target, upstream_signatures=upstream_sigs, ir_definitions=ir_definitions, target_surfaces=surfaces, slice_fp=slice_fp)`.

### 6. `project_builder_orders(design_spec: DesignSpec, design_md: str, upstream_sigs: tuple[str, ...]) -> BuilderProjection`
- Return `BuilderProjection(unit_id=design_spec.unit_id, unit_preamble=design_spec.unit_preamble, design_md=design_md, upstream_signatures=upstream_sigs)`.
- Never reads or accepts `BlindTestSuite`.

### 7. `parse_design_and_blind_suite(unit_id: str, slice_fp: str, design_md: str, test_source: str) -> tuple[DesignSpec, BlindTestSuite]`
- Extract `unit_preamble` from fenced `python` block under heading containing `unit_preamble` (or first python block if present, else `""`).
- Extract symbol signatures (`def <name>(...) -> ...:` and `async def <name>(...) -> ...:`, including multi-line parameter lists with nested parens/brackets, string literals/comments containing parens/brackets, and multi-line return annotations) appearing at line start in `design_md` as 4-tuples `(symbol_name, signature_text, "", "")`, deduplicating by first occurrence of `symbol_name`.
- **M4 Token-Aware Balanced Parenthesis Parsing Requirement**: Do NOT use a naive `re.DOTALL` regex to match parameter lists, and do NOT scan raw characters without skipping string literals and comments. Instead:
  1. Define `_DEF_HEAD_RE = re.compile(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE)`, `_ARROW_RE = re.compile(r"\s*->\s*")`, and `_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|#[^\n]*|.', re.DOTALL)`.
  2. Locate line-anchored signature headers with `_DEF_HEAD_RE.finditer(design_md)`.
  3. Scan forward from the opening `(` (`match.end() - 1`) with `_find_matching_paren(text, open_idx)` iterating `_TOKEN_RE.finditer(text, open_idx)` and updating `depth += _paren_delta(m.group(0))` (where `_paren_delta` returns `1` for `"("`, `-1` for `")"`, `0` otherwise — so string literals like `")"` and comments like `# 1) item` are single tokens with delta `0`). Return `m.start()` as soon as `depth == 0`, or `-1` if unbalanced.
  4. Match the return arrow immediately after the closing `)` with `_ARROW_RE.match(text, close_idx + 1)`. If absent, skip signature.
  5. Scan forward from `arrow.end()` with `_find_return_colon(text, start_idx)` iterating `_TOKEN_RE.finditer(text, start_idx)` and updating `depth += _bracket_delta(tok)` (where `_bracket_delta` returns `1` for `tok in ("(", "[", "{")`, `-1` for `tok in (")", "]", "}")`, `0` otherwise — so string literals like `"]"` or `"a:b"` and `# ...` comments do not affect bracket depth or trigger `:`). When `depth == 0`, return `m.start()` on `tok == ":"`, or return `-1` on `tok == "\n"` so malformed colonless signatures never bleed into subsequent signatures.
  6. Reject empty return annotations (`not text[arrow.end():colon_idx].strip()`). Extract the exact signature slice `text[match.start():colon_idx + 1].strip()`.
- Compute `test_fp = compute_fingerprint(test_source.encode("utf-8"))`.
- Return `(DesignSpec(unit_id=unit_id, slice_fp=slice_fp, unit_preamble=preamble, symbols=symbols), BlindTestSuite(unit_id=unit_id, slice_fp=slice_fp, test_file=f"units/{unit_id}/test_blind.py", test_source=test_source, test_fp=test_fp))`.

### 8. `validate_unit_design_spec(unit_contract: UnitContract, design_spec: DesignSpec, blind_suite: BlindTestSuite) -> tuple[Finding, ...]`
- Verify `design_spec.unit_id == unit_contract.unit_id` and `blind_suite.unit_id == unit_contract.unit_id` -> else blocking `DESIGN_UNIT_MISMATCH`.
- Verify `design_spec.slice_fp == blind_suite.slice_fp` and non-empty -> else blocking `DESIGN_SLICE_FP_MISMATCH`.
- Verify `blind_suite.test_source.strip()` is non-empty -> else blocking `DESIGN_EMPTY_TESTS`.
- Verify 1-to-1 public signature name retention between `unit_contract.public_signatures` (both `def` and `async def`) and `design_spec.symbols` -> missing symbol emits blocking `DESIGN_MISSING_SIGNATURE` with `unit_id=unit_contract.unit_id` and `pointer` set to the missing symbol name (e.g. `"missing_async"`, NOT the full signature string).

## Helper Decomposition
- `_make_finding(code: str, unit_id: str, pointer: str, msg: str) -> Finding`
- `_extract_symbol_name(signature: str) -> str` (uses `_SYM_NAME_RE = re.compile(r"(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")`)
- `_extract_toml_blocks(markdown_text: str) -> tuple[dict[str, object], ...]`
- `_merge_single_key(merged: dict[str, object], key: str, value: object) -> None`
- `_merge_toml_sections(blocks: tuple[dict[str, object], ...]) -> dict[str, object]`
- `_build_target_policy(data: dict[str, object]) -> TargetPolicy`
- `_build_tier_pairs(raw: object) -> tuple[tuple[str, tuple[str, ...]], ...]`
- `_build_tier_policy(data: dict[str, object]) -> TierPolicy`
- `_build_cut_entry(path: str, raw: dict[str, object]) -> RepoCutEntry`
- `_extract_preserve_hashes(raw_cut: dict[str, object]) -> tuple[tuple[str, str], ...]`
- `_record_cut_entry(seen: dict[str, str], entry: RepoCutEntry) -> None`
- `_build_repo_cut_plan(data: dict[str, object]) -> RepoCutPlan`
- `_build_surfaces(data: dict[str, object]) -> tuple[SurfaceEntry, ...]`
- `_str_tuple(raw: object) -> tuple[str, ...]`
- `_build_unit_contract(unit_id: str, raw: dict[str, object]) -> UnitContract`
- `_build_units(data: dict[str, object]) -> tuple[UnitContract, ...]`
- `_allowed_dep_zones(tier_policy: TierPolicy, unit: UnitContract) -> tuple[str, ...]`
- `_dfs_cycle(uid: str, units_by_id: dict[str, UnitContract], state: dict[str, int], cycles: list[str]) -> None`
- `_detect_cycles(units_by_id: dict[str, UnitContract]) -> tuple[str, ...]`
- `_validate_single_unit_deps(unit: UnitContract, units_by_id: dict[str, UnitContract], allowed_zones: tuple[str, ...]) -> tuple[Finding, ...]`
- `_extract_preamble(design_md: str) -> str`
- `_paren_delta(tok: str) -> int`
- `_find_matching_paren(text: str, open_idx: int) -> int`
- `_bracket_delta(tok: str) -> int`
- `_find_return_colon(text: str, start_idx: int) -> int`
- `_extract_one_symbol(text: str, match: re.Match[str]) -> tuple[str, str] | None`
- `_extract_design_symbols(design_md: str) -> tuple[tuple[str, str, str, str], ...]`
- `_collect_sig_pairs(sig_irs: tuple[SignatureIR, ...]) -> tuple[set[tuple[str, str]], list[Finding]]`
- `_upstream_sigs(target: UnitContract, units_by_id: dict[str, UnitContract]) -> tuple[str, ...]`
- `_check_design_header(unit_contract: UnitContract, design_spec: DesignSpec, blind_suite: BlindTestSuite) -> list[Finding]`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, `0 ast.IfExp`, and strict load purity.
