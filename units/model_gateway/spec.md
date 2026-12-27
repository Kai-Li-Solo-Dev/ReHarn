# Unit Spec: `model_gateway`

- **unit_id**: `model_gateway`
- **order**: `17`
- **file**: `reharn/units/model_gateway.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "role_contract_core"]`
- **allowed_env**: `["REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"]`
- **allowed_meta_imports**: `["os", "urllib"]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility

Dispatch bounded tool-calling Clean-Room turns over HTTPS/localhost without redirects using provider-compliant tool schemas and `tool_call_id` round-trips, static 3-key API env lookup, and cross-model diversity enforcement.

## Invariants

1. Resolves `endpoint.api_key_env` strictly via static branch against `REHARN_BUILDER_API_KEY`, `REHARN_AUDITOR_API_KEY`, or `REHARN_API_KEY`.
2. Emits standard non-nested function-tool schemas (`{"type": "function", "function": {"name", "description", "parameters"}}` where `parameters` is unwrapped if `schema_json` already wraps `name`/`description`/`parameters`, so `parameters.type == "object"`) and preserves `assistant.tool_calls` + `tool_call_id` across turns.
3. Disallows HTTP redirects and enforces `builder_family != auditor_family` whenever `peer_family` is provided.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]:
```
