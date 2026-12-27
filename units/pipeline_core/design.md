# Unit Design: `pipeline_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

from reharn.core.ir_core import (
    AuditReport,
    FactEnvelope,
    Finding,
    UncheckedItem,
    resolve_exit_code,
    seal_envelope,
)
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`, zero controlled-module imports (`os`, `pathlib`, etc.).

## Constants
```python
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
```

## Function Specifications

### 1. `list_registered_commands() -> tuple[tuple[str, str, bool], ...]`
- Return `REGISTERED_COMMANDS`.

### 2. `parse_cli_args(argv: tuple[str, ...]) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]`
- If `not argv`: return `("", (), (blocking CLI_MISSING_COMMAND,))`.
- First token `cmd = argv[0]`; validate `cmd` is in `[c[0] for c in REGISTERED_COMMANDS]` (else return `(cmd, (), (blocking CLI_UNKNOWN_COMMAND,))`).
- Parse remaining tokens strictly as `--flag value` pairs where flag is in `VALID_FLAGS` (reject unknown flags or missing values with blocking `CLI_INVALID_FLAG` / `CLI_MISSING_FLAG_VALUE`).
- Check command-specific required flags:
  - Always require `--legacy-repo` (else blocking `CLI_MISSING_REQUIRED_FLAG`).
  - `prepare-unit` and `build-unit` require `--unit`.
  - `verify` requires `--target-repo`.
- Return `(cmd, tuple(sorted(flags.items())), tuple(findings))`.

### 3. `resolve_workspace_layout(trust_root: str, repo_id: str, unit_id: str | None) -> tuple[tuple[str, str], ...]`
- Pure single-root path contract under `<trust_root>/<repo_id>` (zero filesystem I/O, pure string joining without `os`/`pathlib`).
- Normalize `trust_root` via `_normalize_trust_root(trust_root)`:
  - Reject empty, whitespace-only, untrimmed, or null-byte `trust_root` with `ValueError`.
  - Strip trailing `"/"` (`trust_root.rstrip("/")`; for `"/"`, becomes `""` so `f"{root}/{repo_id}"` produces `f"/{repo_id}"`).
- Validate `repo_id` via `_validate_path_segment(repo_id, "repo_id")`:
  - Reject empty, whitespace-only, untrimmed strings, `"."`, or any string containing `"/"`, `"\\"`, `".."`, or `"\x00"` with `ValueError`.
- Build base entries under `repo_dir = f"{root}/{clean_repo}"`:
  - `build_manifest`: `f"{repo_dir}/metadata/.build_manifest.json"` (strictly outside `overlay_dir`)
  - `events_log`: `f"{repo_dir}/events.jsonl"`
  - `kp0_scratch`: `f"{repo_dir}/kp0_scratch"`
  - `overlay_dir`: `f"{repo_dir}/overlay"`
  - `reconstruction_map`: `f"{repo_dir}/reconstruction_map.md"`
  - `repo_dir`: `repo_dir`
  - `structure_map`: `f"{repo_dir}/structure_map.md"`
- If `unit_id is not None`:
  - Validate `unit_id` via `_validate_path_segment(unit_id, "unit_id")` (rejecting empty `""`, whitespace, `"."`, or traversal/separator/null-byte strings with `ValueError`).
  - Add unit entries under `unit_dir = f"{repo_dir}/units/{clean_unit}"`:
    - `design_md`: `f"{unit_dir}/design.md"`
    - `probe_scratch`: `f"{unit_dir}/probe_scratch"`
    - `test_blind_py`: `f"{unit_dir}/test_blind.py"`
    - `unit_dir`: `unit_dir`
- Return `tuple(sorted(entries.items()))` (exact deterministic sorted `(key, path)` pairs).
- Does NOT include `trust_store_io`-owned privileged state files (`surface_baseline.json`, `approved_map_root.json`, `pipeline_state.json`, `receipts/`).

### 4. `evaluate_kp_transition(stage: str, gate_envelopes: tuple[FactEnvelope, ...]) -> FactEnvelope`
- If `not gate_envelopes`: return `seal_envelope("pipeline_core", "system", (stage,), (), (blocking KP_EMPTY_GATES,))`.
- Collect all `unchecked_scope` items and `findings` across `gate_envelopes` via `_collect_envelope_facts(gate_envelopes)`.
- Enforce `REQUIRED_STAGE_GATES` via `_missing_stage_gate_findings(stage, gate_envelopes)`:
  - Look up `required = REQUIRED_STAGE_GATES.get(stage, ())`.
  - Compute `present = {env.source for env in gate_envelopes}`.
  - For each `gate_source` in `required`, if `gate_source not in present`, append a blocking `Finding` with code `"KP_MISSING_REQUIRED_GATE"`, pointer `f"{stage}:{gate_source}"`, and descriptive message/suggestion.
- If `resolve_exit_code(gate_envelopes) != 0` and no blocking finding is present in `all_findings`, append blocking `KP_GATE_FAILED`.
- Return `seal_envelope("pipeline_core", "system", (stage,), tuple(all_unchecked), tuple(all_findings))`.

### 5. `route_cold_audit_outcome(report: AuditReport, attempt: int, max_attempts: int) -> tuple[str, str]`
- If `report.verdict.upper() == "PASS"` and no blocking finding in `report.findings`: return `("seal", f"{report.scope} audit passed")`.
- If `attempt < max_attempts`: return `("retry_architect", f"{report.scope} audit failed; attempt {attempt}/{max_attempts}")`.
- Otherwise return `("human_card", f"{report.scope} audit exhausted {max_attempts} attempts")`.

### 6. `route_unit_loop_outcome(probe_passed: bool, fault_origin: str, roundtrip: int, max_roundtrips: int) -> tuple[str, str]`
**CRITICAL INVARIANT — `environment_error` passthrough**:
1. **FIRST CHECK (highest priority, unmasked)**:
   - If `fault_origin == "environment_error"`: return `("halt_environment_error", "environment error halted unit loop; never route to architect or code_builder")`.
   - This check runs **even if `probe_passed` is `True`** or `roundtrip < max_roundtrips`.
2. If `probe_passed and fault_origin == "none"`: return `("seal", "unit passed Map-to-Env and Zone probe")`.
3. If `fault_origin in ("blind_test_bug", "unit_under_test")`:
   - If `roundtrip < max_roundtrips`: return `("bounce_architect", f"{fault_origin} on roundtrip {roundtrip}/{max_roundtrips}")`.
   - Otherwise return `("human_card", f"{fault_origin} exhausted {max_roundtrips} roundtrips")`.
4. Any unknown `fault_origin` (fail-closed): return `("halt_environment_error", f"unknown fault_origin: {fault_origin}")`.

### 7. `verify_kp3_audit_seal(slice_fp: str, design_fp: str, test_fp: str, audit_receipt: AuditReport) -> tuple[bool, str]`
- Verify `audit_receipt.scope == "KP2b_unit"` and `audit_receipt.verdict.upper() == "PASS"`.
- Build map from `audit_receipt.target_fingerprints`.
- Verify `slice_fp`, `design_fp`, and `test_fp` are all non-empty and match their corresponding entries (`slice_fp`, `design_fp`, `test_fp`) in `audit_receipt.target_fingerprints`.
  - Exact matching rule: check keys `("slice_fp", slice_fp)`, `("design_fp", design_fp)`, `("test_fp", test_fp)`.
- Return `(True, "KP3 audit seal verified")` if all checks pass, else `(False, "<reason>")`.

### 8. `plan_seam_roundtrip(impacted_units: tuple[str, ...], roundtrip_count: int, max_roundtrips: int) -> tuple[str, tuple[str, ...], bool]`
- If `not impacted_units`: return `("seal", (), False)`.
- Deduplicate and sort `impacted_units`.
- If `roundtrip_count < max_roundtrips`: return `("rebuild_units", sorted_units, False)`.
- Otherwise return `("human_card", sorted_units, True)`.

## Helper Decomposition
- `_parse_flag_pairs(tokens: tuple[str, ...]) -> tuple[dict[str, str], tuple[Finding, ...]]`
- `_check_required_flags(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]`
- `_normalize_trust_root(trust_root: str) -> str`
- `_validate_path_segment(value: str, label: str) -> str`
- `_base_workspace_entries(repo_dir: str) -> dict[str, str]`
- `_unit_workspace_entries(repo_dir: str, unit_id: str) -> dict[str, str]`
- `_collect_envelope_facts(gate_envelopes: tuple[FactEnvelope, ...]) -> tuple[list[UncheckedItem], list[Finding]]`
- `_missing_stage_gate_findings(stage: str, gate_envelopes: tuple[FactEnvelope, ...]) -> tuple[Finding, ...]`
- `_make_finding(code: str, pointer: str, message: str) -> Finding`
- `_has_blocking_finding(findings: tuple[Finding, ...]) -> bool`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, zero `ast.IfExp`, and pure stdlib.
