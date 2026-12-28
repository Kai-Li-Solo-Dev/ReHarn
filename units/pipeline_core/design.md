# Design Specification: `pipeline_core` (`reharn/core/pipeline_core.py`)

## 1. Unit Contract & Scope

- **Unit ID**: `pipeline_core` (order `9`, zone `core`, `cut_scope = "adapt"`).
- **Dependencies**: `ir_core` (`reharn.core.ir_core`) + Python stdlib (`__future__`, `json`).
- **TCB Purity**:
  - Pure stdlib, zero I/O, `allowed_env = []`, `allowed_meta_imports = []`.
  - `0` load events (only immutable module-level constants and function definitions).
  - Every function satisfies `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0 ast.IfExp` (no inline conditional expressions).
- **Backward Compatibility & 0.6.0 Adaptations (`P6`, `P7`, `P9`)**:
  - Retain all 9 public function signatures unchanged and preserve 100% behavior for all 14 registered commands, `--help` / `-h` / `help`, `--allow-unsandboxed`, `--allow-unverified-receipts`, `--test-runner`, `REQUIRED_STAGE_GATES`, `resolve_workspace_layout`, `evaluate_kp_transition`, `route_cold_audit_outcome`, `route_unit_loop_outcome`, `verify_kp3_audit_seal`, `plan_seam_roundtrip`, and `format_cli_receipt`.
  - **`P6` (`--run-tests`)**: Support boolean flag `--run-tests` strictly scoped to `scan` (stored as `("--run-tests", "true")`). Rejected with `CLI_INVALID_FLAG` on `gate` and all other commands.
  - **`P7` (`--timeout`)**: Support value flag `--timeout` strictly scoped to `scan` and `gate`. Must validate as an ASCII decimal integer `>= 5` seconds (`_MIN_TIMEOUT_SEC = 5`). Any value `< 5` (e.g., `0`, `1`, `4`), negative, non-integer, or empty string MUST be rejected with blocking `CLI_INVALID_FLAG_VALUE` (`pointer="--timeout"`). Missing value is rejected with `CLI_MISSING_FLAG_VALUE` (`pointer="--timeout"`). Rejected with `CLI_INVALID_FLAG` on all commands other than `scan` and `gate`.
  - **`P9` (`--audit-key`)**: Support value flag `--audit-key` strictly scoped to `record-audit` and `gate`. Missing value is rejected with `CLI_MISSING_FLAG_VALUE` (`pointer="--audit-key"`). Rejected with `CLI_INVALID_FLAG` on `scan` and all other commands.
  - **`P9` (`--require-kp4-receipt`)**: Support boolean flag `--require-kp4-receipt` strictly scoped to `gate` (stored as `("--require-kp4-receipt", "true")`). Rejected with `CLI_INVALID_FLAG` on `scan` and all other commands.

## Unit Preamble

```python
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
```

## 2. Public Signatures (9 Functions, Unchanged)

```python
def list_registered_commands() -> tuple[tuple[str, str, bool], ...]: ...
def parse_cli_args(argv: tuple[str, ...]) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]: ...
def resolve_workspace_layout(trust_root: str, repo_id: str, unit_id: str | None) -> tuple[tuple[str, str], ...]: ...
def evaluate_kp_transition(stage: str, gate_envelopes: tuple[FactEnvelope, ...]) -> FactEnvelope: ...
def route_cold_audit_outcome(report: AuditReport, attempt: int, max_attempts: int) -> tuple[str, str]: ...
def route_unit_loop_outcome(probe_passed: bool, fault_origin: str, roundtrip: int, max_roundtrips: int) -> tuple[str, str]: ...
def verify_kp3_audit_seal(slice_fp: str, design_fp: str, test_fp: str, audit_receipt: AuditReport) -> tuple[bool, str]: ...
def plan_seam_roundtrip(impacted_units: tuple[str, ...], roundtrip_count: int, max_roundtrips: int) -> tuple[str, tuple[str, ...], bool]: ...
def format_cli_receipt(command: str, ok: bool, summary: str, details: tuple[tuple[str, str], ...], findings: tuple[Finding, ...], as_json: bool) -> str: ...
```

## 3. Declarative Tables & Constants

### 3.1 `REGISTERED_COMMANDS` (14 Commands: 6 Porcelain + 8 Plumbing)

Each entry is `(command_name, description, requires_llm_porcelain)`:

1. `("scan-reconstruct", "Run KP0 baseline + KP1a cut map reconstruction", True)`
2. `("approve-audit-map", "Run KP1b TTY attestation + KP1c cold map audit", True)`
3. `("prepare-unit", "Run KP2a architect + KP2b cold unit audit", True)`
4. `("build-unit", "Run KP3 blind whole-unit builder + Zone probe", True)`
5. `("verify", "Run KP4 patch apply + System Gate + Cold Diff Audit", True)`
6. `("status", "Show read-only pipeline state and sealed units", False)`
7. `("gate", "Run deterministic Host-Agent KP1/KP3/KP4 gate", False)`
8. `("packet", "Emit read-only role file list and blindness contract", False)`
9. `("scan", "Run standalone zero-LLM KP0 Map-to-Env and optional test scan", False)`
10. `("export-patch", "Export clean kp4.diff and build manifest outside overlay", False)`
11. `("report", "Render Markdown or JSON summary of KP0-KP4 receipts", False)`
12. `("doctor", "Run pre-flight host, sandbox, venv, and git checks", False)`
13. `("init", "Generate host-only reharn.toml template", False)`
14. `("record-audit", "Verify and register a Host-Agent KP1c/KP2b/KP4 audit receipt", False)`

### 3.2 CLI Help & Flag Registry

- `_HELP_TOKENS: tuple[str, ...] = ("--help", "-h", "help")`
- `_MIN_TIMEOUT_SEC: int = 5`
- `BOOLEAN_FLAGS: tuple[str, ...] = ("--json",)`
  - Consumes no following argument; stored as `("--json", "true")`. Allowed on all 14 commands.
- `_SCAN_GATE_COMMANDS: tuple[str, ...] = ("scan", "gate")`
- `_SCAN_GATE_BOOLEAN_FLAGS: tuple[str, ...] = ("--allow-unsandboxed",)`
  - Consumes no following argument; stored as `("--allow-unsandboxed", "true")`. Strictly allowed ONLY on `scan` and `gate`.
- `_SCAN_ONLY_BOOLEAN_FLAGS: tuple[str, ...] = ("--run-tests",)`
  - Consumes no following argument; stored as `("--run-tests", "true")`. Strictly allowed ONLY on `scan`.
- `_GATE_ONLY_BOOLEAN_FLAGS: tuple[str, ...] = ("--allow-unverified-receipts", "--require-kp4-receipt")`
  - Consumes no following argument; stored as `("<flag>", "true")`. Strictly allowed ONLY on `gate`.
- `_SCAN_GATE_VALUE_FLAGS: tuple[str, ...] = ("--test-runner", "--timeout")`
  - Strictly allowed ONLY on `scan` and `gate`.
- `_GATE_ONLY_VALUE_FLAGS: tuple[str, ...] = ("--audit-key",)`
  - Strictly allowed ONLY on `gate` (and separately on `record-audit` via `_RECORD_AUDIT_VALUE_FLAGS`).
- `_PORCELAIN_COMMANDS: tuple[str, ...] = ("scan-reconstruct", "approve-audit-map", "prepare-unit", "build-unit", "verify", "status")`
- `_PORCELAIN_VALUE_FLAGS: tuple[str, ...] = ("--legacy-repo", "--target-repo", "--unit", "--lang")`
- `_PLUMBING_VALUE_FLAGS: tuple[str, ...] = ("--stage", "--role", "--run-dir", "--map", "--overlay", "--venv", "--test-cmd", "--test-paths", "--exclude-tests", "--output", "--mode")`
- `VALID_FLAGS: tuple[str, ...] = _PORCELAIN_VALUE_FLAGS + _PLUMBING_VALUE_FLAGS`
- `_RECORD_AUDIT_VALUE_FLAGS: tuple[str, ...] = ("--stage", "--report", "--legacy-repo", "--unit", "--run-dir", "--map", "--builder-family", "--auditor-family", "--audit-key")`
  - Strictly defines the value flags accepted by `record-audit`. Flags unique to `record-audit` (`--report`, `--builder-family`, `--auditor-family`) are NOT in `_PORCELAIN_VALUE_FLAGS` or `VALID_FLAGS`, so they are rejected with `CLI_INVALID_FLAG` on all other commands. `--audit-key` is accepted on `record-audit` and `gate` only.
- **Command-Scoped Flag Rules**:
  - The 6 Porcelain verbs ONLY accept `_PORCELAIN_VALUE_FLAGS` plus `BOOLEAN_FLAGS` (`--json`).
  - `record-audit` ONLY accepts `_RECORD_AUDIT_VALUE_FLAGS` plus `BOOLEAN_FLAGS` (`--json`). Passing unrelated flags (e.g., `--allow-unsandboxed`, `--allow-unverified-receipts`, `--require-kp4-receipt`, `--run-tests`, `--test-runner`, `--timeout`, `--mode`, `--overlay`) or bare positional tokens MUST be rejected with `CLI_INVALID_FLAG`.
  - Plumbing verbs other than `scan`, `gate`, and `record-audit` (`packet`, `export-patch`, `report`, `doctor`, `init`) ONLY accept `VALID_FLAGS` plus `BOOLEAN_FLAGS` (`--json`).
  - `scan` accepts `VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS` as value flags and `BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS + _SCAN_ONLY_BOOLEAN_FLAGS` as boolean flags (rejects `--allow-unverified-receipts`, `--require-kp4-receipt`, and `--audit-key` with `CLI_INVALID_FLAG`).
  - `gate` accepts `VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS + _GATE_ONLY_VALUE_FLAGS` as value flags and `BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS + _GATE_ONLY_BOOLEAN_FLAGS` as boolean flags (rejects `--run-tests` with `CLI_INVALID_FLAG`).
- `_REQUIRED_FLAGS_BY_CMD: dict[str, tuple[str, ...]]`:
  - `"scan-reconstruct"`: `("--legacy-repo",)`
  - `"approve-audit-map"`: `("--legacy-repo",)`
  - `"prepare-unit"`: `("--legacy-repo", "--unit")`
  - `"build-unit"`: `("--legacy-repo", "--unit")`
  - `"verify"`: `("--legacy-repo", "--target-repo")`
  - `"status"`: `("--legacy-repo",)`
  - `"gate"`: `("--legacy-repo", "--stage")`
  - `"packet"`: `("--legacy-repo", "--role")`
  - `"scan"`: `("--legacy-repo",)`
  - `"export-patch"`: `("--legacy-repo",)`
  - `"report"`: `("--legacy-repo",)`
  - `"doctor"`: `()`
  - `"init"`: `()`
  - `"record-audit"`: `("--stage", "--report", "--legacy-repo")`
- `_PACKET_UNIT_ROLES: tuple[str, ...] = ("kp2a", "kp2b", "kp3")`
- `_ALLOWED_FLAG_VALUES: dict[tuple[str, str], tuple[str, ...]]`:
  - `("gate", "--stage")`: `("kp1", "kp3", "kp4")`
  - `("gate", "--test-runner")`: `("auto", "pytest", "unittest")`
  - `("scan", "--test-runner")`: `("auto", "pytest", "unittest")`
  - `("packet", "--role")`: `("kp1a", "kp1c", "kp2a", "kp2b", "kp3", "kp4")`
  - `("init", "--mode")`: `("api", "host_agent")`
  - `("record-audit", "--stage")`: `("kp1c", "kp2b", "kp4")`

### 3.3 `REQUIRED_STAGE_GATES` & `_FORBIDDEN_SEGMENT_TOKENS`

Preserved unchanged from 0.5.0:
- `KP0`: `("zone_legacy",)`
- `KP1a`: `("kp1a_map",)`
- `KP1b`: `("human_attestation",)`
- `KP1c`: `("cold_map_audit",)`
- `KP2a`: `("unit_design",)`
- `KP2b`: `("cold_unit_audit",)`
- `KP3`: `("unit_build",)`
- `KP4`: `("preserve", "manifest_policy", "zone", "public_surface", "handoff", "publish", "cold_audit")`
- `_FORBIDDEN_SEGMENT_TOKENS: tuple[str, ...] = ("/", "\\", "..", "\x00")`

## 4. Behavioral Design & Helper Decomposition

All findings emitted by `pipeline_core` use `_make_finding(code, pointer, message)` producing:
`Finding(code=code, severity="BLOCKING", unit_id="pipeline_core", pointer=pointer, message=message, suggestion="Check CLI arguments or pipeline gate requirements.")`.

Blocking severity helper `_has_blocking_finding(findings: tuple[Finding, ...]) -> bool`:
returns `True` if any finding has `finding.severity.upper() in BLOCKING_SEVERITIES`, else `False`.

### 4.1 `list_registered_commands` & `parse_cli_args`

- `list_registered_commands()` returns `REGISTERED_COMMANDS` (14 entries).
- `parse_cli_args(argv)`:
  1. Empty `argv` -> `("", (), (_make_finding("CLI_MISSING_COMMAND", "argv", "No command provided"),))`.
  2. Compute `valid_cmds = {entry[0] for entry in REGISTERED_COMMANDS}` (14 commands including `"record-audit"`).
  3. `_is_help_request(argv, valid_cmds)`:
     - Returns `True` if `argv[0] in _HELP_TOKENS`.
     - Returns `"--help" in argv[1:] or "-h" in argv[1:]` if `argv[0] in valid_cmds`.
     - Returns `False` otherwise (unregistered commands fail closed with `CLI_UNKNOWN_COMMAND`).
  4. `_parse_help_args(argv, valid_cmds)`:
     - Sets `flags["--topic"] = argv[0]` if `argv[0] in valid_cmds`, else `argv[1]` if `len(argv) > 1 and argv[1] in valid_cmds`.
     - Sets `flags["--json"] = "true"` if `"--json" in argv[1:]`.
     - Returns `("help", tuple(sorted(flags.items())), ())` with `0` findings.
  5. `argv[0]` not in `valid_cmds` -> `(cmd, (), (_make_finding("CLI_UNKNOWN_COMMAND", cmd, f"Unknown command: {cmd}"),))`.
  6. `_extract_gate_positional(cmd, rest)`:
     - If `cmd == "gate"` and `rest` and `not rest[0].startswith("-")`: returns `({"--stage": rest[0]}, rest[1:])`; else `({}, rest)`.
  7. `_check_gate_stage_conflict(initial_flags, tokens)`:
     - If `"--stage" in initial_flags and "--stage" in tokens`, returns `(_make_finding("CLI_CONFLICTING_FLAG", "--stage", "Conflicting positional stage and --stage flag"),)`; else `()`.
  8. `_allowed_boolean_flags(cmd)`:
     - If `cmd == "gate"`: `BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS + _GATE_ONLY_BOOLEAN_FLAGS`.
     - If `cmd == "scan"`: `BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS + _SCAN_ONLY_BOOLEAN_FLAGS`.
     - Otherwise: `BOOLEAN_FLAGS`.
  9. `_allowed_value_flags(cmd)`:
     - If `cmd in _PORCELAIN_COMMANDS`: `_PORCELAIN_VALUE_FLAGS`.
     - If `cmd == "record-audit"`: `_RECORD_AUDIT_VALUE_FLAGS`.
     - If `cmd == "gate"`: `VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS + _GATE_ONLY_VALUE_FLAGS`.
     - If `cmd in _SCAN_GATE_COMMANDS`: `VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS`.
     - Otherwise: `VALID_FLAGS`.
  10. `_consume_flag_token` / `_parse_flag_pairs`:
      - Parses boolean flags as `"true"` (`idx += 1`).
      - Rejects unknown flags or unexpected positional tokens with `CLI_INVALID_FLAG` (`pointer=flag`, `idx += 1`).
      - Rejects trailing value flags without a following value with `CLI_MISSING_FLAG_VALUE` (`pointer=flag`, `idx = len(tokens)`). A flag with a missing value is **NOT** stored in `flags`, so if that flag is also required, `_check_required_flags` will additionally emit `CLI_MISSING_REQUIRED_FLAG` (`pointer=flag`).
  11. `_needs_conditional_unit(cmd, flags)`:
      - Returns `True` if `cmd == "packet" and flags.get("--role") in _PACKET_UNIT_ROLES`.
      - Returns `True` if `cmd == "record-audit" and flags.get("--stage") == "kp2b"`.
      - Returns `False` otherwise.
  12. `_check_required_flags(cmd, flags)`:
      - Checks `_REQUIRED_FLAGS_BY_CMD.get(cmd, ())` and emits `CLI_MISSING_REQUIRED_FLAG` (`pointer=flag`) for any missing required flag.
      - If `_needs_conditional_unit(cmd, flags) and "--unit" not in flags`, emits `CLI_MISSING_REQUIRED_FLAG` (`pointer="--unit"`).
  13. `_is_valid_timeout_value(raw_value: str) -> bool`:
      - Returns `False` if `not raw_value.isascii() or not raw_value.isdigit()`.
      - Returns `int(raw_value) >= _MIN_TIMEOUT_SEC` (`>= 5`).
      - Rejects empty strings, whitespace-padded strings, negative numbers, floats, non-ASCII digits, non-numeric strings, and integers `< 5` (e.g., `0`, `1`, `4`).
  14. `_check_timeout_flag(cmd: str, flags: dict[str, str]) -> tuple[Finding, ...]`:
      - If `cmd not in _SCAN_GATE_COMMANDS or "--timeout" not in flags`: returns `()`.
      - If `_is_valid_timeout_value(flags["--timeout"])`: returns `()`.
      - Otherwise returns `(_make_finding("CLI_INVALID_FLAG_VALUE", "--timeout", f"Invalid value for --timeout: {flags['--timeout']} (must be integer >= {_MIN_TIMEOUT_SEC})"),)`.
  15. `_check_flag_values(cmd, flags)`:
      - Validates all `(cmd, flag)` entries in `_ALLOWED_FLAG_VALUES`, emitting `CLI_INVALID_FLAG_VALUE` (`pointer=flag`) on mismatch.
      - Extends findings with `_check_timeout_flag(cmd, flags)`.
  16. **Exact `pointer` mapping for `parse_cli_args` error codes**:
      - `CLI_MISSING_COMMAND` -> `"argv"`
      - `CLI_UNKNOWN_COMMAND` -> `cmd`
      - `CLI_CONFLICTING_FLAG` -> `"--stage"`
      - `CLI_INVALID_FLAG` -> offending flag or unexpected positional token
      - `CLI_MISSING_FLAG_VALUE` -> flag name (not added to `flags`)
      - `CLI_MISSING_REQUIRED_FLAG` -> flag name (or `"--unit"` for conditional unit)
      - `CLI_INVALID_FLAG_VALUE` -> flag name (including `"--timeout"` when `< 5` or non-integer)
  17. Returns `(cmd, tuple(sorted(flags.items())), conflict_findings + flag_findings + req_findings + val_findings)`.

### 4.2 `resolve_workspace_layout(trust_root, repo_id, unit_id)`

- `_normalize_trust_root(trust_root)`:
  - Raises `ValueError` if `not trust_root or not trust_root.strip()`.
  - Raises `ValueError` if `trust_root != trust_root.strip()`.
  - Raises `ValueError` if `"\x00" in trust_root`.
  - Returns `trust_root.rstrip("/")`.
- `_validate_path_segment(value, label)`:
  - Raises `ValueError` if `not value or value != value.strip()`.
  - Raises `ValueError` if `value == "."`.
  - Raises `ValueError` if any token in `_FORBIDDEN_SEGMENT_TOKENS` (`"/"`, `"\\"`, `".."`, `"\x00"`) appears in `value`.
  - Returns `value`.
- Computes `repo_dir = f"{root}/{clean_repo}"` and constructs base entries (always 7 keys):
  - `"build_manifest"`: `f"{repo_dir}/metadata/.build_manifest.json"`
  - `"events_log"`: `f"{repo_dir}/events.jsonl"`
  - `"kp0_scratch"`: `f"{repo_dir}/kp0_scratch"`
  - `"overlay_dir"`: `f"{repo_dir}/overlay"`
  - `"reconstruction_map"`: `f"{repo_dir}/reconstruction_map.md"`
  - `"repo_dir"`: `repo_dir`
  - `"structure_map"`: `f"{repo_dir}/structure_map.md"`
- If `unit_id is not None`: validates `clean_unit = _validate_path_segment(unit_id, "unit_id")`, computes `unit_dir = f"{repo_dir}/units/{clean_unit}"`, and adds 4 unit entries:
  - `"design_md"`: `f"{unit_dir}/design.md"`
  - `"probe_scratch"`: `f"{unit_dir}/probe_scratch"`
  - `"test_blind_py"`: `f"{unit_dir}/test_blind.py"`
  - `"unit_dir"`: `unit_dir`
- Returns `tuple(sorted(entries.items()))`.

### 4.3 `evaluate_kp_transition(stage, gate_envelopes)`

- If `not gate_envelopes`:
  - Emits `empty_f = (_make_finding("KP_EMPTY_GATES", stage, "No gate envelopes provided"),)`.
  - Returns `seal_envelope("pipeline_core", "system", (stage,), (), empty_f)`.
- Otherwise:
  - Collects `unchecked` (concatenation of `env.unchecked_scope`) and `findings` (concatenation of `env.findings`) across all `gate_envelopes`.
  - Computes `present = {env.source for env in gate_envelopes}` and for each `gate_source` in `REQUIRED_STAGE_GATES.get(stage, ())` not in `present`, appends `_make_finding("KP_MISSING_REQUIRED_GATE", f"{stage}:{gate_source}", f"Missing required gate {gate_source} for stage {stage}")`.
  - If `resolve_exit_code(gate_envelopes) != 0` and `not _has_blocking_finding(tuple(findings))`, appends `_make_finding("KP_GATE_FAILED", stage, f"Gate failed for {stage}")`.
  - Returns `seal_envelope("pipeline_core", "system", (stage,), tuple(unchecked), tuple(findings))` (exact `source="pipeline_core"`, `trust_tier="system"`, `checked_scope=(stage,)`).

### 4.4 `route_cold_audit_outcome(report, attempt, max_attempts)`

- If `report.verdict.upper() == "PASS"` and `not _has_blocking_finding(report.findings)`:
  - Returns `("seal", f"{report.scope} audit passed")`.
  - A `"PASS"` verdict carrying any blocking finding (`severity.upper() in BLOCKING_SEVERITIES`) MUST NOT seal and instead falls through to the retry / `human_card` branch.
- Else if `attempt < max_attempts`:
  - Returns `("retry_architect", f"{report.scope} audit failed; attempt {attempt}/{max_attempts}")`.
- Else (`attempt >= max_attempts`):
  - Returns `("human_card", f"{report.scope} audit exhausted {max_attempts} attempts")`.

### 4.5 `route_unit_loop_outcome(probe_passed, fault_origin, roundtrip, max_roundtrips)`

Exact decision order and exact action strings (`"halt_environment_error"`, `"seal"`, `"bounce_architect"`, `"human_card"`):
1. If `fault_origin == "environment_error"`:
   - Returns `("halt_environment_error", "environment error halted unit loop; never route to architect or code_builder")` (takes precedence even when `probe_passed` is `True`).
2. If `probe_passed and fault_origin == "none"`:
   - Returns `("seal", "unit passed Map-to-Env and Zone probe")`.
3. If `fault_origin in ("blind_test_bug", "unit_under_test")`:
   - If `roundtrip < max_roundtrips`: returns `("bounce_architect", f"{fault_origin} on roundtrip {roundtrip}/{max_roundtrips}")`.
   - Else (`roundtrip >= max_roundtrips`): returns `("human_card", f"{fault_origin} exhausted {max_roundtrips} roundtrips")`.
4. Otherwise (any unrecognized `fault_origin`, or `not probe_passed and fault_origin == "none"`):
   - Returns `("halt_environment_error", f"unknown fault_origin: {fault_origin}")`.

### 4.6 `verify_kp3_audit_seal(slice_fp, design_fp, test_fp, audit_receipt)`

- If `audit_receipt.scope != "KP2b_unit"`: returns `(False, f"invalid receipt scope: {audit_receipt.scope}")`.
- If `audit_receipt.verdict.upper() != "PASS"`: returns `(False, f"receipt verdict is not PASS: {audit_receipt.verdict}")`.
- Converts `fp_map = dict(audit_receipt.target_fingerprints)` and verifies exact keys `(("slice_fp", slice_fp), ("design_fp", design_fp), ("test_fp", test_fp))` in order:
  - If `not val` (empty expected fingerprint): returns `(False, "empty fingerprint provided")`.
  - If `fp_map.get(key) != val`: returns `(False, f"{key} mismatch")`.
- Returns `(True, "KP3 audit seal verified")`.

### 4.7 `plan_seam_roundtrip(impacted_units, roundtrip_count, max_roundtrips)`

- If `not impacted_units`: returns `("seal", (), False)`.
- Computes `sorted_units = tuple(sorted(set(impacted_units)))`.
- If `roundtrip_count < max_roundtrips`: returns `("rebuild_units", sorted_units, False)`.
- Else (`roundtrip_count >= max_roundtrips`): returns `("human_card", sorted_units, True)`.

### 4.8 `format_cli_receipt(command, ok, summary, details, findings, as_json)`

- When `as_json` is `True`:
  - Returns `json.dumps(payload, sort_keys=True)` where `payload` has exact keys:
    - `"command"`: `command`
    - `"ok"`: `bool(ok)`
    - `"summary"`: `summary`
    - `"details"`: `dict(details)`
    - `"findings"`: `[{"code": f.code, "severity": f.severity, "pointer": f.pointer, "message": f.message}, ...]`
- When `as_json` is `False`:
  - Escapes `\r` -> `\\r` and `\n` -> `\\n` on every string field via `_escape_text_line(value)`.
  - Sets `status = "PASS"`, then `if not ok: status = "FAIL"` (no `ast.IfExp`).
  - Builds lines joined by `"\n"`:
    - `f"command={_escape_text_line(command)}"`
    - `f"status={status}"`
    - `f"summary={_escape_text_line(summary)}"`
    - For each `(key, value)` in `details`: `f"{_escape_text_line(key)}={_escape_text_line(value)}"`
    - For each `item` in `findings`: `f"[{sev}] {code} ({ptr}): {msg}"` (with `severity`, `code`, `pointer`, `message` each escaped via `_escape_text_line`).

## 5. Complexity & Constraint Verification

| Function | Est. CC | Est. Nesting | Est. Lines | `ast.IfExp` |
|---|---|---|---|---|
| `_allowed_boolean_flags` | 3 | 1 | 6 | 0 |
| `_allowed_value_flags` | 5 | 1 | 10 | 0 |
| `_is_valid_timeout_value` | 3 | 1 | 4 | 0 |
| `_check_timeout_flag` | 4 | 1 | 8 | 0 |
| `_check_flag_values` | 5 | 2 | 11 | 0 |
| `parse_cli_args` | 5 | 1 | 20 | 0 |

All other functions are preserved unchanged from `0.5.0` and satisfy `CC <= 6`, `nesting <= 3`, `lines <= 25`, `0 ast.IfExp`, and pure stdlib.
