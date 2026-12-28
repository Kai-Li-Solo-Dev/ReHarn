# Design Specification: `pipeline_core` (`reharn/core/pipeline_core.py`)

## 1. Unit Contract & Scope

- **Unit ID**: `pipeline_core` (order `9`, zone `core`, `cut_scope = "adapt"`).
- **Dependencies**: `ir_core` (`reharn.core.ir_core`) + Python stdlib (`__future__`, `json`).
- **TCB Purity**:
  - Pure stdlib, zero I/O, `allowed_env = []`, `allowed_meta_imports = []`.
  - `0` load events (only immutable module-level constants and function definitions).
  - Every function satisfies `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0 ast.IfExp` (no inline conditional expressions).
- **Backward Compatibility & 0.4.4 Adaptations (`M1`, `H1`, `H3`)**:
  - Retain all 9 public function signatures unchanged and preserve 100% behavior for all 13 registered commands, `resolve_workspace_layout`, `evaluate_kp_transition`, `route_cold_audit_outcome`, `route_unit_loop_outcome`, `verify_kp3_audit_seal`, `plan_seam_roundtrip`, and `format_cli_receipt`.
  - **`M1` (`--help` / `-h` / `help`)**: Recognize top-level `--help`, `-h`, and `help` (preserving `("--json", "true")` when `--json` is passed and optional `("--topic", <registered_cmd>)` when a registered command follows `help`), as well as `<registered_cmd> --help` / `<registered_cmd> -h`, returning verb `"help"` with `0` findings (never `CLI_UNKNOWN_COMMAND` or `CLI_MISSING_REQUIRED_FLAG`).
  - **`H1` (`--allow-unsandboxed`)**: Support boolean flag `--allow-unsandboxed` strictly scoped to `scan` and `gate`; reject with `CLI_INVALID_FLAG` on all other commands.
  - **`H3` (`--test-runner`)**: Support value flag `--test-runner` with allowed values `("auto", "pytest", "unittest")` strictly scoped to `scan` and `gate`; reject with `CLI_INVALID_FLAG` on all other commands and `CLI_INVALID_FLAG_VALUE` on invalid values.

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

### 3.1 `REGISTERED_COMMANDS` (13 Commands, Unchanged)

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

### 3.2 CLI Help & Flag Registry

- `_HELP_TOKENS: tuple[str, ...] = ("--help", "-h", "help")`
- `BOOLEAN_FLAGS: tuple[str, ...] = ("--json",)`
  - Consumes no following argument; stored as `("--json", "true")`. Allowed on all 13 commands.
- `_SCAN_GATE_COMMANDS: tuple[str, ...] = ("scan", "gate")`
- `_SCAN_GATE_BOOLEAN_FLAGS: tuple[str, ...] = ("--allow-unsandboxed",)`
  - Consumes no following argument; stored as `("--allow-unsandboxed", "true")`. Strictly allowed ONLY on `scan` and `gate`.
- `_SCAN_GATE_VALUE_FLAGS: tuple[str, ...] = ("--test-runner",)`
  - Strictly allowed ONLY on `scan` and `gate`.
- `_PORCELAIN_COMMANDS: tuple[str, ...] = ("scan-reconstruct", "approve-audit-map", "prepare-unit", "build-unit", "verify", "status")`
- `_PORCELAIN_VALUE_FLAGS: tuple[str, ...] = ("--legacy-repo", "--target-repo", "--unit", "--lang")`
- `_PLUMBING_VALUE_FLAGS: tuple[str, ...] = ("--stage", "--role", "--run-dir", "--map", "--overlay", "--venv", "--test-cmd", "--test-paths", "--exclude-tests", "--output", "--mode")`
- `VALID_FLAGS: tuple[str, ...] = _PORCELAIN_VALUE_FLAGS + _PLUMBING_VALUE_FLAGS`
- **Command-Scoped Flag Rules**:
  - The 6 Porcelain verbs ONLY accept `_PORCELAIN_VALUE_FLAGS` plus `BOOLEAN_FLAGS` (`--json`).
  - Plumbing verbs other than `scan` and `gate` (`packet`, `export-patch`, `report`, `doctor`, `init`) ONLY accept `VALID_FLAGS` plus `BOOLEAN_FLAGS` (`--json`). Passing `--allow-unsandboxed` or `--test-runner` to any command outside `("scan", "gate")` MUST be rejected with `CLI_INVALID_FLAG`.
  - `scan` and `gate` accept `VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS` as value flags and `BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS` as boolean flags.
- `_REQUIRED_FLAGS_BY_CMD: dict[str, tuple[str, ...]]` (unchanged):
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
  - `("gate", "--test-runner")`: `("auto", "pytest", "unittest")`
  - `("scan", "--test-runner")`: `("auto", "pytest", "unittest")`
  - `("packet", "--role")`: `("kp1a", "kp1c", "kp2a", "kp2b", "kp3", "kp4")`
  - `("init", "--mode")`: `("api", "host_agent")`

### 3.3 `REQUIRED_STAGE_GATES` & `_FORBIDDEN_SEGMENT_TOKENS`

Preserved unchanged from 0.4.3:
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
2. Compute `valid_cmds = {entry[0] for entry in REGISTERED_COMMANDS}`.
3. `_is_help_request(argv, valid_cmds)`:
   - Returns `True` if `argv[0] in _HELP_TOKENS`.
   - Returns `"--help" in argv[1:] or "-h" in argv[1:]` if `argv[0] in valid_cmds`.
   - Returns `False` otherwise (so unregistered commands like `("bogus-cmd", "--help")` fall through and fail closed with `CLI_UNKNOWN_COMMAND`).
4. `_parse_help_args(argv, valid_cmds)`:
   - Initializes `flags: dict[str, str] = {}`.
   - If `argv[0] in valid_cmds`: sets `flags["--topic"] = argv[0]`.
   - Else if `len(argv) > 1 and argv[1] in valid_cmds`: sets `flags["--topic"] = argv[1]`.
   - If `"--json" in argv[1:]`: sets `flags["--json"] = "true"`.
   - Returns `("help", tuple(sorted(flags.items())), ())` with `0` findings.
5. `argv[0]` not in `valid_cmds` -> `(cmd, (), (Finding(code="CLI_UNKNOWN_COMMAND", ...),))`.
6. `_extract_gate_positional(cmd, rest)`:
   - If `cmd == "gate"` and `rest` and `not rest[0].startswith("-")`: returns `({"--stage": rest[0]}, rest[1:])`.
   - Otherwise returns `({}, rest)`.
7. `_check_gate_stage_conflict(initial_flags, tokens)`:
   - If `"--stage" in initial_flags and "--stage" in tokens`, returns `(Finding(code="CLI_CONFLICTING_FLAG", pointer="--stage", message="Conflicting positional stage and --stage flag"),)`.
   - Otherwise returns `()`.
8. `_allowed_boolean_flags(cmd)`:
   - Returns `BOOLEAN_FLAGS + _SCAN_GATE_BOOLEAN_FLAGS` if `cmd in _SCAN_GATE_COMMANDS`, else `BOOLEAN_FLAGS`.
9. `_allowed_value_flags(cmd)`:
   - Returns `_PORCELAIN_VALUE_FLAGS` if `cmd in _PORCELAIN_COMMANDS`.
   - Returns `VALID_FLAGS + _SCAN_GATE_VALUE_FLAGS` if `cmd in _SCAN_GATE_COMMANDS`.
   - Returns `VALID_FLAGS` otherwise.
10. `_parse_flag_pairs(tokens, initial_flags, allowed_flags, allowed_bool_flags)`:
    - Copies `initial_flags` into `flags: dict[str, str]`.
    - Iterates with `idx`:
      - If `flag in allowed_bool_flags`: sets `flags[flag] = "true"`, `idx += 1`, `continue`.
      - If `flag not in allowed_flags`: appends `CLI_INVALID_FLAG`, `idx += 1`, `continue`.
      - If `idx + 1 >= len(tokens)`: appends `CLI_MISSING_FLAG_VALUE`, `break`.
      - Sets `flags[flag] = tokens[idx + 1]`, `idx += 2`.
11. `_check_required_flags(cmd, flags)`:
    - Checks `_REQUIRED_FLAGS_BY_CMD.get(cmd, ())` and `_needs_packet_unit(cmd, flags)` (`--unit` required for `packet` roles `kp2a`, `kp2b`, `kp3`).
12. `_check_flag_values(cmd, flags)`:
    - Checks `_ALLOWED_FLAG_VALUES.items()`; if `rule_cmd == cmd` and `flag in flags` and `flags[flag] not in allowed`, appends `CLI_INVALID_FLAG_VALUE`.
13. Returns `(cmd, tuple(sorted(flags.items())), conflict_findings + flag_findings + req_findings + val_findings)`.

### 4.2 Preserved Core Functions (Unchanged Semantics)

- `list_registered_commands()`: returns `REGISTERED_COMMANDS`.
- `resolve_workspace_layout(trust_root, repo_id, unit_id)`: validates `trust_root` via `_normalize_trust_root` and `repo_id`/`unit_id` via `_validate_path_segment`, returning sorted `(key, path)` tuples for base entries plus optional unit entries.
- `evaluate_kp_transition(stage, gate_envelopes)`: fails closed on empty envelopes (`KP_EMPTY_GATES`), collects `unchecked_scope` and `findings`, checks `REQUIRED_STAGE_GATES` (`KP_MISSING_REQUIRED_GATE`), and adds `KP_GATE_FAILED` if `resolve_exit_code(gate_envelopes) != 0` without a blocking finding.
- `route_cold_audit_outcome(report, attempt, max_attempts)`: returns `"seal"`, `"retry_architect"`, or `"human_card"`.
- `route_unit_loop_outcome(probe_passed, fault_origin, roundtrip, max_roundtrips)`: halts on `"environment_error"` or unknown `fault_origin`, seals on `probe_passed and fault_origin == "none"`, otherwise bounces architect or emits `"human_card"`.
- `verify_kp3_audit_seal(slice_fp, design_fp, test_fp, audit_receipt)`: checks `scope == "KP2b_unit"`, `verdict.upper() == "PASS"`, non-empty fingerprints, and exact match in `target_fingerprints`.
- `plan_seam_roundtrip(impacted_units, roundtrip_count, max_roundtrips)`: seals when empty; otherwise returns sorted unique `impacted_units` with `"rebuild_units"` (`False`) or `"human_card"` (`True`).
- `format_cli_receipt(command, ok, summary, details, findings, as_json)`: formats deterministic JSON (`sort_keys=True`) or newline-escaped text receipts.

## 5. Complexity & Constraint Verification

| Function | Est. CC | Est. Nesting | Est. Lines | `ast.IfExp` |
|---|---|---|---|---|
| `_is_help_request` | 4 | 1 | 6 | 0 |
| `_parse_help_args` | 5 | 1 | 11 | 0 |
| `_allowed_boolean_flags` | 2 | 1 | 4 | 0 |
| `_allowed_value_flags` | 3 | 1 | 6 | 0 |
| `_parse_flag_pairs` | 5 | 2 | 18 | 0 |
| `parse_cli_args` | 5 | 1 | 20 | 0 |

All other functions are preserved unchanged and satisfy `CC <= 6`, `nesting <= 3`, `lines <= 25`, `0 ast.IfExp`.
