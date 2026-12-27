# Design: `cli` (`reharn/units/cli.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Allowed meta imports: `sys` only.
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `ir_core`, `role_contract_core`, `pipeline_core`, `stage_baseline_map`, `stage_unit_verify`.

## Internal Helpers

1. `_opt(opts: dict[str, str], key: str, default: str) -> str`:
   - Return `opts.get(key, default)`.
2. `_dispatch_verb(verb: str, opts: dict[str, str]) -> tuple[FactEnvelope, str]`:
   - `scan-reconstruct`: `run_scan_and_reconstruct(_opt(opts, "--legacy-repo", ""), _opt(opts, "--lang", "python"))`
   - `approve-audit-map`: `run_approve_and_audit_map(_opt(opts, "--legacy-repo", ""))`
   - `prepare-unit`: `run_prepare_and_audit_unit(_opt(opts, "--legacy-repo", ""), _opt(opts, "--unit", ""))`
   - `build-unit`: `run_build_unit(_opt(opts, "--legacy-repo", ""), _opt(opts, "--unit", ""))`
   - `verify`: `run_verify_system(_opt(opts, "--legacy-repo", ""), _opt(opts, "--target-repo", ""))`
   - `status`: `run_status(_opt(opts, "--legacy-repo", ""))`
3. `_format_findings(findings: tuple[Finding, ...]) -> str`:
   - Format one line per finding (`code: pointer - message`).
4. `_redact(text: str) -> str`:
   - Return `sanitize_display_output(text)[0]`.

## Function Specifications

### `run_cli(argv: tuple[str, ...]) -> tuple[int, str]`
- Call `verb, raw_opts, findings = parse_cli_args(argv)`.
- If `findings` is non-empty:
  - Return `(1, _redact(_format_findings(findings)))`.
- Dispatch via `_dispatch_verb(verb, dict(raw_opts))`.
- Compute `exit_code = resolve_exit_code((envelope,))`.
- Combine `summary` with `_format_findings(envelope.findings)` when findings exist.
- Pass final string through `sanitize_display_output` and return `(exit_code, redacted_text)`.

### `main() -> int`
- Call `code, text = run_cli(tuple(sys.argv[1:]))`.
- Write `text` (with trailing newline if non-empty) to `sys.stdout`.
- Return `code`.
