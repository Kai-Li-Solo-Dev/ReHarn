# Design: `model_gateway` (`reharn/units/model_gateway.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Allowed meta imports: `os`, `urllib` (plus `json`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `reharn.core.ir_core` (`ModelEndpoint`, `SystemFnCall`), `reharn.core.role_contract_core` (`get_fn_spec`, `verify_cross_model_diversity`).
- Allowed env reads: strictly static literal branches for `"REHARN_BUILDER_API_KEY"`, `"REHARN_AUDITOR_API_KEY"`, `"REHARN_API_KEY"` (never dynamic `os.environ.get(endpoint.api_key_env)`).

## Internal Helpers

1. `_NoRedirectHandler(urllib.request.HTTPRedirectHandler)`:
   - Override `redirect_request(self, req, fp, code, msg, headers, newurl)` to always raise `urllib.error.HTTPError(req.full_url, code, "redirects disallowed", headers, fp)`.
2. `_validate_endpoint_url(url: str) -> None`:
   - Parse with `urllib.parse.urlparse(url)`.
   - Allow `scheme == "https"` for any non-empty hostname.
   - Allow `scheme == "http"` ONLY when `hostname` is in `("127.0.0.1", "localhost", "::1")`.
   - Reject all other schemes/hosts with `ValueError`.
3. `_lookup_api_key(api_key_env: str) -> str`:
   - Static `if/elif/else`:
     - `"REHARN_BUILDER_API_KEY"` -> `os.environ.get("REHARN_BUILDER_API_KEY", "")`
     - `"REHARN_AUDITOR_API_KEY"` -> `os.environ.get("REHARN_AUDITOR_API_KEY", "")`
     - `"REHARN_API_KEY"` -> `os.environ.get("REHARN_API_KEY", "")`
     - else -> raise `ValueError("api_key_env not in static allowlist")`
4. `_build_tool_def(fn_name: str, schema_json: str) -> dict[str, object]`:
   - Parse `params = json.loads(schema_json)`.
   - Fetch description from `get_fn_spec(fn_name).description` (call `get_fn_spec(fn_name)` directly; if it raises `ValueError`, use `fn_name`).
   - Return:
     ```python
     {
         "type": "function",
         "function": {
             "name": fn_name,
             "description": description,
             "parameters": params,
         },
     }
     ```
5. `_build_payload(endpoint: ModelEndpoint, messages_json: str, fn_schemas: tuple[tuple[str, str], ...]) -> bytes`:
   - Parse `messages = json.loads(messages_json)` (preserves existing `assistant.tool_calls` and per-call `{"role": "tool", "tool_call_id": ..., "content": ...}` entries verbatim).
   - Build `tools = [_build_tool_def(name, schema) for name, schema in fn_schemas]`.
   - Construct `{"model": endpoint.model, "messages": messages}` and add `"tools": tools` when non-empty.
   - Return UTF-8 encoded JSON bytes.
6. `_parse_tool_calls(raw_calls: list[object]) -> tuple[SystemFnCall, ...]`:
   - For each call dict:
     - Extract `call_id = str(entry.get("id", ""))`.
     - Extract `fn = entry.get("function", {})`.
     - Extract `fn_name = str(fn.get("name", ""))`.
     - Extract `args = fn.get("arguments", "{}")`. If `args` is already a dict, serialize with `json.dumps(args)`; otherwise `str(args)`.
     - Emit `SystemFnCall(call_id=call_id, fn_name=fn_name, stage="", role="", unit_id=None, args_json=args_str)`.

## Function Specification

### `dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]`
- If `peer_family is not None` and `peer_family != ""`:
  - Call `ok, msg = verify_cross_model_diversity(endpoint.family, peer_family)`.
  - If not `ok`, raise `ValueError(msg)`.
- Call `_validate_endpoint_url(endpoint.endpoint)`.
- Resolve `api_key = _lookup_api_key(endpoint.api_key_env)`.
- Build request body via `_build_payload(endpoint, messages_json, fn_schemas)`.
- Build `urllib.request.Request(endpoint.endpoint, data=body, method="POST", headers={"Content-Type": "application/json", ...})` adding `Authorization: Bearer <api_key>` if `api_key` is non-empty.
- Open strictly with `urllib.request.build_opener(_NoRedirectHandler())` and `timeout=timeout_sec`.
- On `urllib.error.HTTPError` return `(err.code, err.read().decode("utf-8", errors="replace"), ())`.
- On HTTP 200 JSON response:
  - Read `choices[0].message`.
  - Extract `content = str(msg.get("content") or "")`.
  - Parse `tool_calls = _parse_tool_calls(msg.get("tool_calls") or [])`.
  - Return `(status, content, tool_calls)`.
