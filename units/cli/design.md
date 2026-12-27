# Unit Design: `cli` (`reharn/units/cli.py`)

## 1. Unit Contract & Metadata

- **Unit ID**: `cli` (order 23, zone `unit`, `cut_scope = "adapt"`)
- **Target File**: `reharn/units/cli.py`
- **Responsibility**: Thin 13-verb CLI dispatcher routing 6 Porcelain All-API verbs to `stage_baseline_map` / `stage_unit_verify` and 7 Plumbing Host-Agent verbs to `local_gates` / `host_ops`, redacting all output via `role_contract_core.sanitize_display_output` (preserving JSON structural integrity), and mapping `FactEnvelope` findings and non-empty `unchecked_scope` strictly to non-zero exit codes via `ir_core.resolve_exit_code`.
- **Dependencies (`depends_on`)**:
  - Stdlib: `json`, `sys`
  - `reharn.core.ir_core`: `FactEnvelope`, `Finding`, `resolve_exit_code`, `seal_envelope`
  - `reharn.core.role_contract_core`: `sanitize_display_output`
  - `reharn.core.pipeline_core`: `format_cli_receipt`, `parse_cli_args`
  - `reharn.units.stage_baseline_map` (imported as module)
  - `reharn.units.stage_unit_verify` (imported as module)
  - `reharn.units.local_gates` (imported as module)
  - `reharn.units.host_ops` (imported as module)
- **TCB & Policy Constraints**:
  - Pure Python stdlib only (`allowed_third_party = []`)
  - `allowed_env = []`
  - `allowed_meta_imports = ["sys"]`
  - Every function: `CC <= 6`, `nesting <= 3`, `lines <= 25`
  - `forbid_inline_branch = true` (`0 ast.IfExp`)
  - `require_load_purity = true` (`0` module-load side effects or function calls)

## 2. Exact Public Signatures

```python
def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:
def main() -> int:
```

Both signatures and the CLI entrypoint `reharn.units.cli:main` are 100% backward-compatible with `0.4.1`.

## 3. Module Import & Boundary Dispatch Convention

Import downstream unit modules as module objects:

```python
from reharn.units import (
    host_ops,
    local_gates,
    stage_baseline_map,
    stage_unit_verify,
)
```

Call all 13 downstream handlers via module attributes (e.g., `stage_baseline_map.run_scan_and_reconstruct(...)`, `local_gates.run_local_gate(...)`, `host_ops.run_role_packet(...)`). This keeps `cli.py` decoupled from downstream internals and enables deterministic unit-boundary patching during testing.

## 4. 13-Verb Routing Specification

### 4.1 Porcelain Verbs (6 — 100% Backward Compatible)

| Verb | Downstream Call |
|---|---|
| `scan-reconstruct` | `stage_baseline_map.run_scan_and_reconstruct(legacy, _opt(opts, "--lang", "python"))` |
| `approve-audit-map` | `stage_baseline_map.run_approve_and_audit_map(legacy)` |
| `prepare-unit` | `stage_unit_verify.run_prepare_and_audit_unit(legacy, _opt(opts, "--unit", ""))` |
| `build-unit` | `stage_unit_verify.run_build_unit(legacy, _opt(opts, "--unit", ""))` |
| `verify` | `stage_unit_verify.run_verify_system(legacy, _opt(opts, "--target-repo", ""))` |
| `status` | `stage_unit_verify.run_status(legacy)` |

### 4.2 Plumbing Verbs (7 — Zero-LLM Host-Agent)

| Verb | Downstream Call |
|---|---|
| `scan` | `local_gates.run_local_scan(legacy, _opt(opts, "--lang", "python"), raw_opts)` |
| `gate` | `local_gates.run_local_gate(_opt_either(opts, "--stage", "stage"), legacy, raw_opts)` |
| `export-patch` | `local_gates.run_export_patch(legacy, raw_opts)` |
| `report` | `local_gates.run_local_report(legacy, raw_opts)` |
| `packet` | `host_ops.run_role_packet(_opt_either(opts, "--role", "role"), legacy, raw_opts)` |
| `doctor` | `host_ops.run_host_doctor(raw_opts)` |
| `init` | `host_ops.run_host_init(raw_opts)` |

### 4.3 Unrecognized Verb Fallback (Fail-Closed)

If `_dispatch_verb` receives a verb that matches neither Porcelain nor Plumbing (defensive guard if `parse_cli_args` were ever bypassed), return a fail-closed `FactEnvelope` using the exact 6-field `Finding` constructor:

```python
finding = Finding(
    code="CLI_UNKNOWN_VERB",
    severity="BLOCKING",
    unit_id="cli",
    pointer=verb,
    message=f"Unknown command: {verb}",
    suggestion="Run with a registered command.",
)
envelope = seal_envelope("cli", "deterministic", (), (), (finding,))
return (envelope, "")
```

## 5. JSON-Safe Secret Redaction Contract

Applying regex-based redaction directly to a serialized JSON string can corrupt closing JSON quotes (e.g., on `token=abcdefghijkl1234`) or miss JSON-escaped quotes (e.g., `token=\"abcdefghijkl1234\"`). Therefore:

1. **Parse errors with `--json`**: Redact `verb` and all string fields of each `Finding` (`pointer`, `message`, `suggestion`) via `sanitize_display_output` **before** calling `format_cli_receipt(cmd, False, "cli_parse_error", (), safe_findings, True)`.
2. **JSON receipts from downstream units (`as_json` or `summary.lstrip().startswith("{")`)**:
   - If `summary.lstrip().startswith("{")`: parse with `json.loads(summary)`, recursively apply `sanitize_display_output` to every `str` value (and dict key) in the decoded structure, and re-serialize with `json.dumps(cleaned, sort_keys=True)`. Only fall back to raw `_redact(summary)` if `json.loads` raises `ValueError`.
   - Otherwise (when `as_json` is `True` and `summary` is plain text or empty): redact `verb`, `summary`, and `envelope.findings` **before** calling `format_cli_receipt(..., as_json=True)`.
3. **Plain-text mode (`as_json` is `False` and `summary` does not start with `{`)**:
   - Join non-empty `summary` with any `envelope.findings` whose `item.code` is not already present in `summary` (avoiding duplicate finding lines when plumbing summaries already include them, while preserving 100% legacy behavior for Porcelain verbs).
   - Redact the final text via `sanitize_display_output`.

## 6. Complexity-Safe Internal Decomposition

To keep every function strictly within `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0 ast.IfExp`:

1. `_opt(opts: dict[str, str], key: str, default: str) -> str` (`CC=1`, `nesting=0`, `2 lines`)
2. `_opt_either(opts: dict[str, str], primary: str, fallback: str) -> str` (`CC=2`, `nesting=1`, `5 lines`)
3. `_is_json_mode(argv: tuple[str, ...], raw_opts: tuple[tuple[str, str], ...]) -> bool` (`CC=2`, `nesting=1`, `4 lines`)
   - Returns `True` if `"--json" in argv` or `dict(raw_opts).get("--json", "") == "true"`.
4. `_dispatch_porcelain_map(verb: str, legacy: str, opts: dict[str, str]) -> tuple[FactEnvelope, str] | None` (`CC=3`, `nesting=1`, `7 lines`)
   - Routes `scan-reconstruct` and `approve-audit-map`.
5. `_dispatch_porcelain_unit(verb: str, legacy: str, opts: dict[str, str]) -> tuple[FactEnvelope, str] | None` (`CC=5`, `nesting=1`, `11 lines`)
   - Routes `prepare-unit`, `build-unit`, `verify`, and `status`.
6. `_dispatch_porcelain(verb: str, legacy: str, opts: dict[str, str]) -> tuple[FactEnvelope, str] | None` (`CC=2`, `nesting=1`, `6 lines`)
7. `_dispatch_local_gates(verb: str, legacy: str, opts: dict[str, str], raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str] | None` (`CC=5`, `nesting=1`, `13 lines`)
   - Routes `scan`, `gate`, `export-patch`, and `report`.
8. `_dispatch_host_ops(verb: str, legacy: str, opts: dict[str, str], raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str] | None` (`CC=4`, `nesting=1`, `10 lines`)
   - Routes `packet`, `doctor`, and `init`.
9. `_dispatch_plumbing(verb: str, legacy: str, opts: dict[str, str], raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str] | None` (`CC=2`, `nesting=1`, `6 lines`)
10. `_dispatch_verb(verb: str, raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]` (`CC=3`, `nesting=1`, `20 lines`)
    - Extracts `opts = dict(raw_opts)` and `legacy = _opt(opts, "--legacy-repo", "")`.
    - Tries `_dispatch_porcelain`, then `_dispatch_plumbing`, else returns the fail-closed `CLI_UNKNOWN_VERB` `Finding` + `seal_envelope`.
11. `_redact(text: str) -> str` (`CC=1`, `nesting=0`, `3 lines`)
12. `_redact_finding(item: Finding) -> Finding` (`CC=1`, `nesting=0`, `9 lines`)
    - Returns a new 6-field `Finding` with `pointer`, `message`, and `suggestion` passed through `_redact`.
13. `_redact_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]` (`CC=2`, `nesting=0`, `2 lines`)
14. `_redact_json_list(items: list[object]) -> list[object]` (`CC=2`, `nesting=1`, `5 lines`)
15. `_redact_json_dict(mapping: dict[object, object]) -> dict[str, object]` (`CC=2`, `nesting=1`, `6 lines`)
16. `_redact_json_value(value: object) -> object` (`CC=4`, `nesting=1`, `8 lines`)
17. `_redact_json_text(text: str) -> str` (`CC=2`, `nesting=1`, `7 lines`)
    - Parses JSON with `json.loads`, recursively redacts via `_redact_json_value`, re-serializes with `json.dumps(..., sort_keys=True)`; falls back to `_redact(text)` on `ValueError`.
18. `_format_findings(findings: tuple[Finding, ...]) -> str` (`CC=2`, `nesting=1`, `5 lines`)
    - Formats each finding as `f"{item.code}: {item.pointer} - {item.message}"` joined by `"\n"`.
19. `_missing_findings(summary: str, findings: tuple[Finding, ...]) -> tuple[Finding, ...]` (`CC=3`, `nesting=2`, `6 lines`)
    - Returns findings whose `item.code` does not already appear in `summary`.
20. `_format_parse_error(verb: str, findings: tuple[Finding, ...], as_json: bool) -> str` (`CC=3`, `nesting=2`, `12 lines`)
    - Redacts `findings` via `_redact_findings` first; if `as_json`, redacts `verb` (fallback `"cli"`) and calls `format_cli_receipt(cmd, False, "cli_parse_error", (), safe_findings, True)`; else returns `_redact(_format_findings(safe_findings))`.
21. `_format_json_output(verb: str, exit_code: int, envelope: FactEnvelope, summary: str) -> str` (`CC=2`, `nesting=1`, `13 lines`)
    - If `summary.lstrip().startswith("{")`, returns `_redact_json_text(summary)`.
    - Otherwise redacts `verb`, `summary`, and `envelope.findings` and calls `format_cli_receipt(..., as_json=True)`.
22. `_format_text_output(envelope: FactEnvelope, summary: str) -> str` (`CC=3`, `nesting=1`, `8 lines`)
23. `_format_dispatch_output(verb: str, exit_code: int, envelope: FactEnvelope, summary: str, as_json: bool) -> str` (`CC=3`, `nesting=1`, `10 lines`)
    - Routes to `_format_json_output` if `as_json` or `summary.lstrip().startswith("{")`, else `_format_text_output`.
24. `run_cli(argv: tuple[str, ...]) -> tuple[int, str]` (`CC=2`, `nesting=1`, `9 lines`)
25. `main() -> int` (`CC=2`, `nesting=1`, `5 lines`)

## 7. Invariants Verified by Blind Tests

1. **Exact Public Surface**: `run_cli` and `main` signatures unchanged; `main` reads `sys.argv[1:]`, writes redacted output + `"\n"` to `sys.stdout` only when non-empty, and returns `int` exit code.
2. **All 13 Verbs Routed Accurately**:
   - All 6 Porcelain verbs forward exact arguments to `stage_baseline_map` and `stage_unit_verify`.
   - All 7 Plumbing verbs forward exact arguments (`legacy`, `lang`, `stage`, `role`, `raw_opts`) to `local_gates` and `host_ops`.
3. **JSON-Safe Secret Redaction**:
   - Redacts `sk-...`, `Bearer ...`, `token=abcdefghijkl1234`, and `token="abcdefghijkl1234"` in both text and JSON outputs while keeping JSON strictly parseable via `json.loads`.
   - Non-vacuously redacts secrets embedded in `CLI_INVALID_FLAG` parse errors in both text and `--json` modes.
4. **Fail-Closed Exit Codes**:
   - Empty `findings` and empty `unchecked_scope` -> `0`.
   - Any blocking `Finding` -> non-zero via `resolve_exit_code`.
   - Non-empty `unchecked_scope` (even with zero `findings`) -> non-zero via `resolve_exit_code`.
   - `parse_cli_args` errors -> `1`.
5. **No Duplicate Findings in Text Mode**: Plumbing summaries that already contain finding codes are not duplicated when formatting text output.
