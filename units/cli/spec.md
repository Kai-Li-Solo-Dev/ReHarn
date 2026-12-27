# Unit Spec: `cli`

- **unit_id**: `cli`
- **order**: `23`
- **file**: `reharn/units/cli.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "role_contract_core", "pipeline_core", "stage_baseline_map", "stage_unit_verify", "local_gates", "host_ops"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `["sys"]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-01`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility

Provide the 13-verb CLI entry point (6 Porcelain All-API verbs + 7 Plumbing Host-Agent verbs: `scan`, `gate`, `export-patch`, `report`, `packet`, `doctor`, `init`) with JSON-safe output secret redaction and fail-closed exit codes.

## Invariants

1. Redacts all output through `sanitize_display_output` before writing to stdout.
2. Maps `FactEnvelope` findings and non-empty `unchecked_scope` strictly to non-zero exit codes via `resolve_exit_code`.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:
def main() -> int:
```
