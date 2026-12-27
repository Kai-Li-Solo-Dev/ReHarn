# Unit Spec: `role_contract_core`

- **Layer / Tier**: Layer 1 / `core` (Order `3`)
- **Target File**: `reharn/core/role_contract_core.py`
- **Cut Scope**: `reconstruct`
- **Dependencies**: `["ir_core"]`
- **Allowed Env**: `[]`
- **Allowed Meta Imports**: `[]`
- **Complexity Ceilings**: `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`
- **Spec Links**: `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility
Own the single declarative source of truth for all 5 AI roles (`restructure_agent`, `overall_auditor`, `architect`, `cold_auditor`, `code_builder`) + `human`: stage bindings (including KP4 `overall_auditor`), `unit_id` validation, non-empty system prompts, allowed/denied artifact blindness walls, typed `SystemFnSpec` parameter schemas (`submit_unit_source` replacing `submit_symbol_block`), cross-model diversity checks, and display secret redaction.

## Invariants
- `code_builder` `denied_artifacts` always includes `test_blind.py` and `decisions.json`.
- `overall_auditor` (`KP1c` and `KP4`) and `cold_auditor` (`KP2b`) `denied_artifacts` always include `decisions.json`.
- Never admits `forbidden_agent_tools` (`bash`, `shell`, `write_file`, `edit_file`).
- Rendered tool schemas and dispatch argument specs derive from the exact same `SYSTEM_FN_SPECS` table.
- Pure stdlib, zero I/O, zero `ast.IfExp`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def get_role_spec(role: str, stage: str, unit_id: str | None) -> RoleSpec:
def get_fn_spec(fn_name: str) -> SystemFnSpec:
def render_role_fn_schemas(role_spec: RoleSpec) -> tuple[tuple[str, str], ...]:
def filter_role_artifacts(role_spec: RoleSpec, artifact_keys: tuple[str, ...]) -> tuple[str, ...]:
def verify_cross_model_diversity(builder_family: str, auditor_family: str) -> tuple[bool, str]:
def sanitize_display_output(raw_text: str) -> tuple[str, tuple[str, ...]]:
```
