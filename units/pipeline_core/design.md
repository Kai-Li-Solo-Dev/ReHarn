# Design Specification: `pipeline_core` (`reharn/core/pipeline_core.py`)

## 1. Unit Contract & Scope

- **Unit ID**: `pipeline_core` (order `9`, zone `core`, `cut_scope = "adapt"`).
- **Dependencies**: `ir_core` (`reharn.core.ir_core`) + Python stdlib (`__future__`, `json`).
- **TCB Purity**:
  - Pure stdlib, zero I/O, `allowed_env = []`, `allowed_meta_imports = []`.
  - `0` load events (only immutable module-level constants and function definitions).
  - Every function satisfies `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0 ast.IfExp` (no inline conditional expressions).
- **Backward Compatibility**:
  - Retain all 8 existing public function signatures unchanged and preserve 100% behavior for the original 6 Porcelain verbs, `resolve_workspace_layout`, `evaluate_kp_transition`, `route_cold_audit_outcome`, `route_unit_loop_outcome`, `verify_kp3_audit_seal`, and `plan_seam_roundtrip`.
  - Add 7 Plumbing Host-Agent CLI verbs, extended CLI flag grammar (including boolean `--json` and optional positional stage for `gate`), and the pure `format_cli_receipt` function.

## 2. Public Signatures (9 Functions)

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

### 3.1 `REGISTERED_COMMANDS` (13 Commands)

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

### 3.2 CLI Flag Registry

- `BOOLEAN_FLAGS: tuple[str, ...] = ("--json",)`
  - Consumes no following argument; stored as `("--json", "true")`. Allowed on all 13 commands (both Porcelain and Plumbing).
- `_PORCELAIN_COMMANDS: tuple[str, ...] = ("scan-reconstruct", "approve-audit-map", "prepare-unit", "build-unit", "verify", "status")`
- `_PORCELAIN_VALUE_FLAGS: tuple[str, ...] = ("--legacy-repo", "--target-repo", "--unit", "--lang")`
- `_PLUMBING_VALUE_FLAGS: tuple[str, ...] = ("--stage", "--role", "--run-dir", "--map", "--overlay", "--venv", "--test-cmd", "--test-paths", "--exclude-tests", "--output", "--mode")`
- `VALID_FLAGS: tuple[str, ...] = _PORCELAIN_VALUE_FLAGS + _PLUMBING_VALUE_FLAGS`
- **Porcelain Backward Compatibility Rule**:
  - The 6 original Porcelain verbs ONLY accept `_PORCELAIN_VALUE_FLAGS` (`--legacy-repo`, `--target-repo`, `--unit`, `--lang`) plus `BOOLEAN_FLAGS` (`--json`).
  - Any Plumbing-only flag (`--stage`, `--role`, `--run-dir`, `--map`, `--overlay`, `--venv`, `--test-cmd`, `--test-paths`, `--exclude-tests`, `--output`, `--mode`) passed to a Porcelain verb MUST be rejected with `CLI_INVALID_FLAG`.
  - The 7 Plumbing verbs accept all `VALID_FLAGS` plus `BOOLEAN_FLAGS`.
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
- `_PACKET_UNIT_ROLES: tuple[str, ...] = ("kp2a", "kp2b", "kp3")`
- `_ALLOWED_FLAG_VALUES: dict[tuple[str, str], tuple[str, ...]]`:
  - `("gate", "--stage")`: `("kp1", "kp3", "kp4")`
  - `("packet", "--role")`: `("kp1a", "kp1c", "kp2a", "kp2b", "kp3", "kp4")`
  - `("init", "--mode")`: `("api", "host_agent")`

### 3.3 `REQUIRED_STAGE_GATES` & `_FORBIDDEN_SEGMENT_TOKENS`

Preserved unchanged from 0.4.1:
- `KP0`: `("zone_legacy",)`
- `KP1a`: `("kp1a_map",)`
- `KP1b`: `("human_attestation",)`
- `KP1c`: `("cold_map_audit",)`
- `KP2a`: `("unit_design",)`
- `KP2b`: `("cold_unit_audit",)`
- `KP3`: `("unit_build",)`
- `KP4`: `("preserve", "manifest_policy", "zone", "public_surface", "handoff", "publish", "cold_audit")`
- `_FORBIDDEN_SEGMENT_TOKENS = ("/", "\\", "..", "\x00")`

## 4. Behavioral Design & Helper Decomposition

All findings emitted by `pipeline_core` use `_make_finding(code, pointer, message)` with `severity="BLOCKING"` and `unit_id="pipeline_core"`.

### 4.1 CLI Parsing (`parse_cli_args`)

1. Empty `argv` -> `("", (), (Finding(code="CLI_MISSING_COMMAND", ...),))`.
2. `argv[0]` not in `REGISTERED_COMMANDS` -> `(cmd, (), (Finding(code="CLI_UNKNOWN_COMMAND", ...),))`.
3. `_extract_gate_positional(cmd, rest)`:
   - If `cmd == "gate"` and `rest` and `not rest[0].startswith("-")`:
     returns `({"--stage": rest[0]}, rest[1:])`.
   - Otherwise returns `({}, rest)`.
4. `_check_gate_stage_conflict(initial_flags, tokens)`:
   - Fail-closed guard against duplicate/conflicting stage specification: if `"--stage" in initial_flags and "--stage" in tokens`, returns `(Finding(code="CLI_CONFLICTING_FLAG", pointer="--stage", message="Conflicting positional stage and --stage flag"),)`.
   - Otherwise returns `()`.
5. `_allowed_value_flags(cmd)`:
   - Returns `_PORCELAIN_VALUE_FLAGS` if `cmd in _PORCELAIN_COMMANDS`, else `VALID_FLAGS`.
6. `_parse_flag_pairs(tokens, initial_flags, allowed_flags)`:
   - Copies `initial_flags` into `flags: dict[str, str]`.
   - Iterates with `idx`:
     - If `flag in BOOLEAN_FLAGS`: sets `flags[flag] = "true"`, `idx += 1`, `continue`.
     - If `flag not in allowed_flags`: appends `CLI_INVALID_FLAG`, `idx += 1`, `continue`.
     - If `idx + 1 >= len(tokens)`: appends `CLI_MISSING_FLAG_VALUE`, `break`.
     - Sets `flags[flag] = tokens[idx + 1]`, `idx += 2`.
7. `_check_required_flags(cmd, flags)`:
   - Iterates `_REQUIRED_FLAGS_BY_CMD.get(cmd, ())`; missing flag appends `CLI_MISSING_REQUIRED_FLAG`.
   - Uses helper `_needs_packet_unit(cmd, flags)` (`cmd == "packet"` and `flags.get("--role") in _PACKET_UNIT_ROLES`): if True and `"--unit" not in flags`, appends `CLI_MISSING_REQUIRED_FLAG` for `"--unit"`.
8. `_check_flag_values(cmd, flags)`:
   - Iterates `_ALLOWED_FLAG_VALUES.items()`; if `rule_cmd == cmd` and `flag in flags` and `flags[flag] not in allowed`, appends `CLI_INVALID_FLAG_VALUE`.
9. Returns `(cmd, tuple(sorted(flags.items())), conflict_findings + flag_findings + req_findings + val_findings)`.

### 4.2 Preserved Core Functions (Unchanged Semantics)

- `list_registered_commands()`: returns `REGISTERED_COMMANDS`.
- `resolve_workspace_layout(trust_root, repo_id, unit_id)`: validates `trust_root` via `_normalize_trust_root` and `repo_id`/`unit_id` via `_validate_path_segment`, returning sorted `(key, path)` tuples for base entries plus optional unit entries.
- `evaluate_kp_transition(stage, gate_envelopes)`: fails closed on empty envelopes (`KP_EMPTY_GATES`), collects `unchecked_scope` and `findings`, checks `REQUIRED_STAGE_GATES` (`KP_MISSING_REQUIRED_GATE`), and adds `KP_GATE_FAILED` if `resolve_exit_code(gate_envelopes) != 0` without a blocking finding.
- `route_cold_audit_outcome(report, attempt, max_attempts)`: returns `"seal"`, `"retry_architect"`, or `"human_card"`.
- `route_unit_loop_outcome(probe_passed, fault_origin, roundtrip, max_roundtrips)`: halts on `"environment_error"` or unknown `fault_origin`, seals on `probe_passed and fault_origin == "none"`, otherwise bounces architect or emits `"human_card"`.
- `verify_kp3_audit_seal(slice_fp, design_fp, test_fp, audit_receipt)`: checks `scope == "KP2b_unit"`, `verdict.upper() == "PASS"`, non-empty fingerprints, and exact match in `target_fingerprints`.
- `plan_seam_roundtrip(impacted_units, roundtrip_count, max_roundtrips)`: seals when empty; otherwise returns sorted unique `impacted_units` with `"rebuild_units"` (`False`) or `"human_card"` (`True`).

### 4.3 Receipt Formatting (`format_cli_receipt`)

- Helper `_finding_to_dict(finding: Finding) -> dict[str, str]`:
  returns `{"code": finding.code, "severity": finding.severity, "pointer": finding.pointer, "message": finding.message}`.
- Helper `_escape_text_line(value: str) -> str`:
  escapes carriage returns and newlines (`value.replace("\r", "\\r").replace("\n", "\\n")`) so untrusted values/summaries/messages cannot inject forged lines such as `status=PASS` in text mode.
- Helper `_format_receipt_text(command, ok, summary, details, findings) -> str`:
  - Sets `status = "PASS"`, and `if not ok: status = "FAIL"` (avoiding `ast.IfExp`).
  - Builds lines (escaping every interpolated string with `_escape_text_line`):
    - `f"command={_escape_text_line(command)}"`
    - `f"status={status}"`
    - `f"summary={_escape_text_line(summary)}"`
    - For each `(key, value)` in `details`: `f"{_escape_text_line(key)}={_escape_text_line(value)}"`
    - For each `item` in `findings`: `f"[{_escape_text_line(item.severity)}] {_escape_text_line(item.code)} ({_escape_text_line(item.pointer)}): {_escape_text_line(item.message)}"`
  - Returns `"\n".join(lines)`.
- `format_cli_receipt(command, ok, summary, details, findings, as_json)`:
  - When `as_json` is True: builds `payload = {"command": command, "ok": bool(ok), "summary": summary, "details": dict(details), "findings": [_finding_to_dict(item) for item in findings]}` and returns `json.dumps(payload, sort_keys=True)`.
  - When `as_json` is False: returns `_format_receipt_text(command, ok, summary, details, findings)`.

## 5. Complexity & Constraint Verification

| Function | Est. CC | Est. Nesting | Est. Lines | `ast.IfExp` |
|---|---|---|---|---|
| `_extract_gate_positional` | 3 | 1 | 5 | 0 |
| `_check_gate_stage_conflict` | 3 | 1 | 10 | 0 |
| `_allowed_value_flags` | 2 | 1 | 4 | 0 |
| `_parse_flag_pairs` | 5 | 2 | 17 | 0 |
| `_needs_packet_unit` | 2 | 1 | 4 | 0 |
| `_check_required_flags` | 5 | 2 | 10 | 0 |
| `_check_flag_values` | 5 | 3 | 11 | 0 |
| `parse_cli_args` | 4 | 1 | 16 | 0 |
| `_finding_to_dict` | 1 | 0 | 7 | 0 |
| `_escape_text_line` | 1 | 0 | 2 | 0 |
| `_format_receipt_text` | 4 | 1 | 15 | 0 |
| `format_cli_receipt` | 3 | 1 | 17 | 0 |

All preserved functions already satisfy `CC <= 6`, `nesting <= 3`, `lines <= 25`, `0 ast.IfExp`.
