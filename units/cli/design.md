# Unit Design: `cli` (`reharn/units/cli.py`)

## 1. Unit Contract & Metadata

- **Unit ID**: `cli` (order 24, zone `unit`, `cut_scope = "adapt"`, `0.5.0`)
- **Target File**: `reharn/units/cli.py`
- **Responsibility**: Thin 14-verb CLI dispatcher routing 6 Porcelain All-API verbs to `stage_baseline_map` / `stage_unit_verify`, 8 Plumbing Host-Agent verbs (including the new 14th verb `record-audit`) to `local_gates` / `host_ops`, and the `help` verb (`--help`, `-h`, `help`, `<cmd> --help` / `<cmd> -h`) to clean registered-command usage rendering (or JSON receipt when `--json` is set) with exit code `0`. Redacts all output via `role_contract_core.sanitize_display_output` (preserving JSON structural integrity) and maps `FactEnvelope` findings and non-empty `unchecked_scope` strictly to non-zero exit codes via `ir_core.resolve_exit_code`.
- **Dependencies (`depends_on`)**:
  - Stdlib: `json`, `sys`
  - `reharn.core.ir_core`: `FactEnvelope`, `Finding`, `resolve_exit_code`, `seal_envelope`
  - `reharn.core.role_contract_core`: `sanitize_display_output`
  - `reharn.core.pipeline_core`: `format_cli_receipt`, `list_registered_commands`, `parse_cli_args`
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

## unit_preamble

```python
from __future__ import annotations

import json
import sys

from reharn.core.ir_core import (
    FactEnvelope,
    Finding,
    resolve_exit_code,
    seal_envelope,
)
from reharn.core.pipeline_core import (
    format_cli_receipt,
    list_registered_commands,
    parse_cli_args,
)
from reharn.core.role_contract_core import sanitize_display_output
from reharn.units import (
    host_ops,
    local_gates,
    stage_baseline_map,
    stage_unit_verify,
)
```

## 2. Exact Public Signatures

```python
def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:
def main() -> int:
```

Both signatures and the CLI entrypoint `reharn.units.cli:main` are 100% backward-compatible (`KEEP_COMPAT`).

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

Call all 14 downstream handlers via module attributes (e.g., `stage_baseline_map.run_scan_and_reconstruct(...)`, `local_gates.run_local_gate(...)`, `host_ops.run_role_packet(...)`, `host_ops.run_record_audit(...)`). This keeps `cli.py` decoupled from downstream internals and enables deterministic unit-boundary patching during testing.

## 4. Command Routing Specification

### 4.1 Help Verb (Exit Code `0`)

When `pipeline_core.parse_cli_args(argv)` returns verb `"help"` (for `--help`, `-h`, `help`, `help <cmd>`, or `<cmd> --help` / `<cmd> -h`):

- Read registered commands dynamically from `pipeline_core.list_registered_commands()` (`tuple[tuple[str, str, bool], ...]`, where each entry is `(command_name, description, requires_llm_porcelain)`).
- Read optional topic via `_opt_either(opts, "--topic", "topic")`.
- **Text mode (`as_json == False`)**:
  - If `topic` matches a registered command `(name, description, requires_llm)`, render specific usage:
    - `Usage: reharn <name> [options]`
    - `  <name> - <description>`
  - Otherwise render the full usage summary:
    - `Usage: reharn <command> [options]`
    - `Commands:` followed by one formatted line `  <name> - <description>` per registered command from `list_registered_commands()`
    - `Run 'reharn <command> --help' for command details.`
- **JSON mode (`as_json == True`)**:
  - Emit a valid JSON receipt via `format_cli_receipt("help", True, text, details, (), True)` where `details` contains `("commands", ",".join(names))` (all 14 registered command names, including `record-audit`) and, when `topic` is non-empty, `("topic", topic)`.
- Seal a clean deterministic `FactEnvelope`: `seal_envelope("cli", "deterministic", ("help",), (), ())` so `resolve_exit_code((envelope,))` returns `0` (`0` blocking findings, `0` unchecked items).

### 4.2 Porcelain Verbs (6 — 100% Backward Compatible)

| Verb | Downstream Call |
|---|---|
| `scan-reconstruct` | `stage_baseline_map.run_scan_and_reconstruct(legacy, _opt(opts, "--lang", "python"))` |
| `approve-audit-map` | `stage_baseline_map.run_approve_and_audit_map(legacy)` |
| `prepare-unit` | `stage_unit_verify.run_prepare_and_audit_unit(legacy, _opt(opts, "--unit", ""))` |
| `build-unit` | `stage_unit_verify.run_build_unit(legacy, _opt(opts, "--unit", ""))` |
| `verify` | `stage_unit_verify.run_verify_system(legacy, _opt(opts, "--target-repo", ""))` |
| `status` | `stage_unit_verify.run_status(legacy)` |

### 4.3 Plumbing Verbs (8 — Zero-LLM Host-Agent)

| Verb | Downstream Call |
|---|---|
| `scan` | `local_gates.run_local_scan(legacy, _opt(opts, "--lang", "python"), raw_opts)` |
| `gate` | `local_gates.run_local_gate(_opt_either(opts, "--stage", "stage"), legacy, raw_opts)` |
| `export-patch` | `local_gates.run_export_patch(legacy, raw_opts)` |
| `report` | `local_gates.run_local_report(legacy, raw_opts)` |
| `packet` | `host_ops.run_role_packet(_opt_either(opts, "--role", "role"), legacy, raw_opts)` |
| `doctor` | `host_ops.run_host_doctor(raw_opts)` |
| `init` | `host_ops.run_host_init(raw_opts)` |
| `record-audit` | `host_ops.run_record_audit(_opt_either(opts, "--stage", "stage"), legacy, raw_opts)` |

Note on `record-audit` handoff: Per `[unit.host_ops]` in `reharn_self_050_structure_map.md`, `host_ops.run_record_audit` has public signature `def run_record_audit(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:`. `cli` extracts `stage` via `_opt_either(opts, "--stage", "stage")` (mirroring `gate` and `packet`) and forwards `(stage, legacy, raw_opts)`.

### 4.4 Unrecognized Verb Fallback (Fail-Closed)

If `_dispatch_verb` receives a verb that matches neither `help`, Porcelain, nor Plumbing (defensive guard if `parse_cli_args` were ever bypassed), return a fail-closed `FactEnvelope` using the exact 6-field `Finding` constructor:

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
2. **JSON receipts from downstream units or `help` (`as_json` or `summary.lstrip().startswith("{")`)**:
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
4. `_format_command_entry(name: str, description: str, requires_llm: bool) -> str` (`CC=1`, `nesting=0`, `3 lines`)
   - Formats a single registered command entry `(name, description, requires_llm)` as `f"  {name} - {description}"`.
5. `_find_command_entry(commands: tuple[tuple[str, str, bool], ...], topic: str) -> tuple[str, str, bool] | None` (`CC=3`, `nesting=2`, `7 lines`)
   - Finds the registered command tuple matching `topic`, or returns `None`.
6. `_render_help_text(commands: tuple[tuple[str, str, bool], ...], topic: str) -> str` (`CC=4`, `nesting=2`, `14 lines`)
   - Renders topic-specific usage (`Usage: reharn <name> [options]\n  <name> - <description>`) when `topic` matches a registered command, otherwise full registered-command usage summary.
7. `_build_help_details(commands: tuple[tuple[str, str, bool], ...], topic: str) -> tuple[tuple[str, str], ...]` (`CC=3`, `nesting=1`, `10 lines`)
   - Builds deterministic `details` tuples (`commands` CSV plus optional `topic`) for JSON help receipts.
8. `_dispatch_help(opts: dict[str, str], as_json: bool) -> tuple[FactEnvelope, str]` (`CC=2`, `nesting=1`, `10 lines`)
   - Loads `list_registered_commands()`, renders usage, seals clean `"help"` `FactEnvelope`, and emits `format_cli_receipt("help", True, ...)` when `as_json` is `True`.
9. `_dispatch_porcelain_map(verb: str, legacy: str, opts: dict[str, str]) -> tuple[FactEnvelope, str] | None` (`CC=3`, `nesting=1`, `7 lines`)
   - Routes `scan-reconstruct` and `approve-audit-map`.
10. `_dispatch_porcelain_unit(verb: str, legacy: str, opts: dict[str, str]) -> tuple[FactEnvelope, str] | None` (`CC=5`, `nesting=1`, `11 lines`)
    - Routes `prepare-unit`, `build-unit`, `verify`, and `status`.
11. `_dispatch_porcelain(verb: str, legacy: str, opts: dict[str, str]) -> tuple[FactEnvelope, str] | None` (`CC=2`, `nesting=1`, `6 lines`)
12. `_dispatch_local_gates(verb: str, legacy: str, opts: dict[str, str], raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str] | None` (`CC=5`, `nesting=1`, `13 lines`)
    - Routes `scan`, `gate`, `export-patch`, and `report`.
13. `_dispatch_host_ops(verb: str, legacy: str, opts: dict[str, str], raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str] | None` (`CC=5`, `nesting=1`, `12 lines`)
    - Routes `packet`, `doctor`, `init`, and `record-audit` (`host_ops.run_record_audit(_opt_either(opts, "--stage", "stage"), legacy, raw_opts)`).
14. `_dispatch_plumbing(verb: str, legacy: str, opts: dict[str, str], raw_opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str] | None` (`CC=2`, `nesting=1`, `6 lines`)
15. `_dispatch_verb(verb: str, raw_opts: tuple[tuple[str, str], ...], as_json: bool) -> tuple[FactEnvelope, str]` (`CC=4`, `nesting=1`, `22 lines`)
    - Extracts `opts = dict(raw_opts)` and `legacy = _opt(opts, "--legacy-repo", "")`.
    - Handles `verb == "help"` via `_dispatch_help`, then `_dispatch_porcelain`, then `_dispatch_plumbing`, else returns the fail-closed `CLI_UNKNOWN_VERB` `Finding` + `seal_envelope`.
16. `_redact(text: str) -> str` (`CC=1`, `nesting=0`, `3 lines`)
17. `_redact_finding(item: Finding) -> Finding` (`CC=1`, `nesting=0`, `9 lines`)
18. `_redact_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]` (`CC=2`, `nesting=0`, `2 lines`)
19. `_redact_json_list(items: list[object]) -> list[object]` (`CC=2`, `nesting=1`, `5 lines`)
20. `_redact_json_dict(mapping: dict[object, object]) -> dict[str, object]` (`CC=2`, `nesting=1`, `6 lines`)
21. `_redact_json_value(value: object) -> object` (`CC=4`, `nesting=1`, `8 lines`)
22. `_redact_json_text(text: str) -> str` (`CC=2`, `nesting=1`, `7 lines`)
23. `_format_findings(findings: tuple[Finding, ...]) -> str` (`CC=2`, `nesting=1`, `5 lines`)
24. `_missing_findings(summary: str, findings: tuple[Finding, ...]) -> tuple[Finding, ...]` (`CC=3`, `nesting=2`, `6 lines`)
25. `_format_parse_error(verb: str, findings: tuple[Finding, ...], as_json: bool) -> str` (`CC=3`, `nesting=2`, `12 lines`)
26. `_format_json_output(verb: str, exit_code: int, envelope: FactEnvelope, summary: str) -> str` (`CC=2`, `nesting=1`, `13 lines`)
27. `_format_text_output(envelope: FactEnvelope, summary: str) -> str` (`CC=3`, `nesting=1`, `8 lines`)
28. `_format_dispatch_output(verb: str, exit_code: int, envelope: FactEnvelope, summary: str, as_json: bool) -> str` (`CC=3`, `nesting=1`, `10 lines`)
29. `run_cli(argv: tuple[str, ...]) -> tuple[int, str]` (`CC=2`, `nesting=1`, `9 lines`)
30. `main() -> int` (`CC=2`, `nesting=1`, `5 lines`)

## 7. Invariants Verified by Blind Tests

1. **Exact Public Surface**: `run_cli` and `main` signatures unchanged; `main` reads `sys.argv[1:]`, writes redacted output + `"\n"` to `sys.stdout` only when non-empty, and returns `int` exit code.
2. **Help Handling**:
   - `run_cli(("--help",))`, `run_cli(("-h",))`, `run_cli(("help",))` return exit code `0` and list all 14 registered commands (including `record-audit`) as `  <name> - <description>`.
   - `run_cli(("scan", "--help"))`, `run_cli(("gate", "-h"))`, `run_cli(("help", "scan"))`, `run_cli(("status", "--help"))`, and `run_cli(("record-audit", "--help"))` return exit code `0`, render topic-specific `Usage: reharn <cmd>` without unrelated commands, and never emit bogus flag-requirement text.
   - `run_cli(("--help", "--json"))` returns exit code `0` with valid JSON (`"ok": true`, `"command": "help"`) whose `details["commands"].split(",")` matches the exact set of all 14 registered commands (including `record-audit`); topic-specific `--help --json` additionally sets `details["topic"]`.
3. **All 14 Verbs Routed Accurately**:
   - All 6 Porcelain verbs forward exact arguments to `stage_baseline_map` and `stage_unit_verify`.
   - All 8 Plumbing verbs forward exact arguments (`legacy`, `lang`, `stage`, `role`, `raw_opts`) to `local_gates` and `host_ops`, including `record-audit` forwarding `(stage, legacy, raw_opts)` to `host_ops.run_record_audit`.
4. **JSON-Safe Secret Redaction**:
   - Redacts `sk-...`, `Bearer ...`, `token=abcdefghijkl1234`, and `token="abcdefghijkl1234"` in both text and JSON outputs (including `record-audit` outputs and findings) while keeping JSON strictly parseable via `json.loads`.
   - Non-vacuously redacts secrets embedded in `CLI_INVALID_FLAG` parse errors in both text and `--json` modes (including for `record-audit`).
5. **Fail-Closed Exit Codes**:
   - Empty `findings` and empty `unchecked_scope` -> `0`.
   - Any blocking `Finding` -> non-zero via `resolve_exit_code`.
   - Non-empty `unchecked_scope` (even with zero `findings`) -> non-zero via `resolve_exit_code`.
   - `parse_cli_args` errors (including invalid/missing `record-audit` options) -> `1`.
6. **No Duplicate Findings in Text Mode**: Plumbing summaries that already contain finding codes are not duplicated when formatting text output.
