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
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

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

### 3. `evaluate_kp_transition(stage: str, gate_envelopes: tuple[FactEnvelope, ...]) -> FactEnvelope`
- If `not gate_envelopes`: return `seal_envelope("pipeline_core", "system", (stage,), (), (blocking KP_EMPTY_GATES,))`.
- Collect all `unchecked_scope` items and `findings` across `gate_envelopes`.
- If `resolve_exit_code(gate_envelopes) != 0` and no blocking finding is present in `all_findings`, append blocking `KP_GATE_FAILED`.
- Return `seal_envelope("pipeline_core", "system", (stage,), all_unchecked, all_findings)`.

### 4. `route_cold_audit_outcome(report: AuditReport, attempt: int, max_attempts: int) -> tuple[str, str]`
- If `report.verdict.upper() == "PASS"` and no blocking finding in `report.findings`: return `("seal", f"{report.scope} audit passed")`.
- If `attempt < max_attempts`: return `("retry_architect", f"{report.scope} audit failed; attempt {attempt}/{max_attempts}")`.
- Otherwise return `("human_card", f"{report.scope} audit exhausted {max_attempts} attempts")`.

### 5. `route_unit_loop_outcome(probe_passed: bool, fault_origin: str, roundtrip: int, max_roundtrips: int) -> tuple[str, str]`
**CRITICAL INVARIANT — `environment_error` passthrough**:
1. **FIRST CHECK (highest priority, unmasked)**:
   - If `fault_origin == "environment_error"`: return `("halt_environment_error", "environment error halted unit loop; never route to architect or code_builder")`.
   - This check runs **even if `probe_passed` is `True`** or `roundtrip < max_roundtrips`.
2. If `probe_passed and fault_origin == "none"`: return `("seal", "unit passed Map-to-Env and Zone probe")`.
3. If `fault_origin in ("blind_test_bug", "unit_under_test")`:
   - If `roundtrip < max_roundtrips`: return `("bounce_architect", f"{fault_origin} on roundtrip {roundtrip}/{max_roundtrips}")`.
   - Otherwise return `("human_card", f"{fault_origin} exhausted {max_roundtrips} roundtrips")`.
4. Any unknown `fault_origin` (fail-closed): return `("halt_environment_error", f"unknown fault_origin: {fault_origin}")`.

### 6. `verify_kp3_audit_seal(slice_fp: str, design_fp: str, test_fp: str, audit_receipt: AuditReport) -> tuple[bool, str]`
- Verify `audit_receipt.scope == "KP2b_unit"` and `audit_receipt.verdict.upper() == "PASS"`.
- Build map from `audit_receipt.target_fingerprints`.
- Verify `slice_fp`, `design_fp`, and `test_fp` are all non-empty and match their corresponding entries (`slice_fp` / `design_md` or `design_fp` / `test_blind.py` or `test_fp`) in `audit_receipt.target_fingerprints`.
  - Exact matching rule: check keys `("slice_fp", slice_fp)`, `("design_fp", design_fp)`, `("test_fp", test_fp)`.
- Return `(True, "KP3 audit seal verified")` if all checks pass, else `(False, "<reason>")`.

### 7. `plan_seam_roundtrip(impacted_units: tuple[str, ...], roundtrip_count: int, max_roundtrips: int) -> tuple[str, tuple[str, ...], bool]`
- If `not impacted_units`: return `("seal", (), False)`.
- Deduplicate and sort `impacted_units`.
- If `roundtrip_count < max_roundtrips`: return `("rebuild_units", sorted_units, False)`.
- Otherwise return `("human_card", sorted_units, True)`.

## Helper Decomposition
- `_parse_flag_pairs(tokens: tuple[str, ...]) -> tuple[dict[str, str], tuple[Finding, ...]]`
- `_check_required_flags(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]`
- `_make_finding(code: str, pointer: str, message: str) -> Finding`
- `_has_blocking_finding(findings: tuple[Finding, ...]) -> bool`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
