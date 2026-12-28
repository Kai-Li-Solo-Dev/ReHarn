# Design: `model_gateway` (`reharn/units/model_gateway.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Strict load purity: zero module-level I/O, never cache API keys in module globals, never log secrets, never include key text in exception messages.
- Allowed meta imports: `os`, `urllib`, `open` (plus non-meta stdlib modules `json`, `stat`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `reharn.core.ir_core` (`ModelEndpoint`, `SystemFnCall`), `reharn.core.role_contract_core` (`get_fn_spec`, `verify_cross_model_diversity`).
- Allowed env reads: strictly static literal keys only (`"XDG_STATE_HOME"`, `"HOME"`, `"REHARN_BUILDER_API_KEY"`, `"REHARN_AUDITOR_API_KEY"`, `"REHARN_API_KEY"`). Never perform dynamic `os.environ.get(var)` or `os.environ[var]`.

## Module Constants

- `_LOCAL_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")`
- `_ALLOWED_API_KEY_ENVS: tuple[str, ...] = ("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY")`
- `_ANTHROPIC_VERSION: str = "2023-06-01"`
- `_ANTHROPIC_MAX_TOKENS: int = 4096`
- `_ANTHROPIC_IGNORED_BLOCK_TYPES: tuple[str, ...] = ("thinking", "redacted_thinking")`

## Protocol Routing Rule (B1 — Critical)

- `_is_anthropic_messages_endpoint(url: str) -> bool`:
  - Return `urllib.parse.urlparse(url).path.rstrip("/").endswith("/v1/messages")`.
  - **NEVER** route based on `endpoint.family == "anthropic"` alone. An endpoint with `family="anthropic"` and path `/v1/chat/completions` MUST use the OpenAI Chat Completions wire format (`Authorization: Bearer`, `messages`, `tools[].function`, `choices` response parser) to preserve 100% `KEEP_COMPAT` with OpenAI-compatible gateways and `tests/test_e2e_open_repo.py`.

## Internal Helpers

### Security, URL & Host Key Custody (Preserved from `0.4.3`)

1. `_NoRedirectHandler(urllib.request.HTTPRedirectHandler)`:
   - Override `redirect_request(self, req, fp, code, msg, headers, newurl)` to always raise `urllib.error.HTTPError(req.full_url, code, "redirects disallowed", headers, fp)`.
2. `_validate_endpoint_url(url: str) -> None`:
   - Parse with `urllib.parse.urlparse(url)`.
   - Allow `scheme == "https"` for any non-empty hostname.
   - Allow `scheme == "http"` ONLY when `hostname` is in `_LOCAL_HOSTS`.
   - Reject all other schemes/hosts with `ValueError`.
3. `_resolve_keys_dir() -> str | None`:
   - Read `xdg = os.environ.get("XDG_STATE_HOME", "")`.
   - Accept ONLY absolute base paths: if `xdg` and `os.path.isabs(xdg)`, return `os.path.join(xdg, "reharn", "keys")`.
   - Ignore relative `XDG_STATE_HOME` and check `home = os.environ.get("HOME", "")`: if `home` and `os.path.isabs(home)`, return `os.path.join(home, ".local", "state", "reharn", "keys")`.
   - If neither yields an absolute base path, return `None`.
4. `_validate_key_value(raw_text: str) -> str`:
   - `value = raw_text.strip()`.
   - Reject any character with `ord(ch) < 32 or ord(ch) == 127` with `ValueError("key file contains invalid control characters")` (never include key text in error messages).
   - Return `value`.
5. `_verify_keys_dir(keys_dir: str) -> None`:
   - Call `os.lstat(keys_dir)` inside `try`/`except OSError as exc`, raising `ValueError("key store directory inaccessible") from exc`.
   - Reject symlink (`stat.S_ISLNK`), non-directory (`not stat.S_ISDIR`), and any group/other permissions (`(stat.S_IMODE(dir_st.st_mode) & 0o077) != 0`) with `ValueError`.
6. `_read_custody_key(keys_dir: str, key_path: str, file_st: os.stat_result) -> str`:
   - Call `_verify_keys_dir(keys_dir)`.
   - Reject symlink (`stat.S_ISLNK`), non-regular file (`not stat.S_ISREG`), and any execute/group/other permissions (`(stat.S_IMODE(file_st.st_mode) & 0o177) != 0`) with `ValueError`.
   - Open `key_path` just-in-time with `open(key_path, "r", encoding="utf-8")`; on `OSError`, raise `ValueError("key file unreadable") from exc`.
   - Return `_validate_key_value(raw_text)`.
7. `_lookup_static_env(api_key_env: str) -> str`:
   - Static `if` branches only for `"REHARN_BUILDER_API_KEY"`, `"REHARN_AUDITOR_API_KEY"`, `"REHARN_API_KEY"`; otherwise raise `ValueError("api_key_env not in static allowlist")`.
8. `_lookup_api_key(api_key_env: str) -> str`:
   - Validate `api_key_env in _ALLOWED_API_KEY_ENVS` BEFORE any path construction.
   - Resolve `keys_dir = _resolve_keys_dir()`; if `None`, return `_lookup_static_env(api_key_env)`.
   - If `os.path.islink(keys_dir)`, raise `ValueError("key store dir symlink disallowed")`.
   - Probe `os.path.join(keys_dir, api_key_env)` via `os.lstat`:
     - On `FileNotFoundError`: return `_lookup_static_env(api_key_env)`.
     - On any other `OSError`: raise `ValueError("key store inaccessible") from exc`.
   - Return `_read_custody_key(keys_dir, key_path, file_st)`.

### Tool Schema & OpenAI Request/Response Helpers

9. `_extract_text_str(value: object) -> str` (`CC=2`, `nesting=1`):
   - Return `""` if `value is None`, else `str(value)`.
10. `_resolve_fn_description(fn_name: str) -> str`:
    - Return `get_fn_spec(fn_name).description`, falling back to `fn_name` on `ValueError`.
11. `_extract_tool_schema(fn_name: str, schema_json: str) -> tuple[str, object]`:
    - Parse `parsed = json.loads(schema_json)`.
    - Initialize `description = ""` and `params = parsed`.
    - If `isinstance(parsed, dict)` and `isinstance(parsed.get("parameters"), dict)`:
      - Unwrap `params = parsed["parameters"]`.
      - If `isinstance(parsed.get("description"), str)`, set `description = parsed["description"]`.
    - If `not description`, set `description = _resolve_fn_description(fn_name)`.
    - Return `(description, params)`.
12. `_build_openai_tool_def(fn_name: str, schema_json: str) -> dict[str, object]`:
    - `description, params = _extract_tool_schema(fn_name, schema_json)`.
    - Return `{"type": "function", "function": {"name": fn_name, "description": description, "parameters": params}}`.
13. `_build_openai_payload(endpoint: ModelEndpoint, messages: list[object], fn_schemas: tuple[tuple[str, str], ...]) -> bytes`:
    - Construct `{"model": endpoint.model, "messages": messages}` and add `"tools"` using `_build_openai_tool_def` when `fn_schemas` is non-empty.
    - Return UTF-8 encoded JSON bytes.
14. `_parse_single_tool_call(entry: object) -> SystemFnCall` (`CC=4`, `nesting=1`):
    - Fail closed: if `not isinstance(entry, dict)`, raise `ValueError("malformed OpenAI response payload")`.
    - Extract `fn = entry.get("function")`; if `not isinstance(fn, dict)`, raise `ValueError("malformed OpenAI response payload")`.
    - Extract `raw_args = fn.get("arguments", "{}")`; serialize with `json.dumps(raw_args)` if `isinstance(raw_args, dict)`, else `str(raw_args)`.
    - Return `SystemFnCall(call_id=str(entry.get("id", "")), fn_name=str(fn.get("name", "")), stage="", role="", unit_id=None, args_json=args_str)`.
15. `_parse_tool_calls(raw_calls: list[object]) -> tuple[SystemFnCall, ...]` (`CC=2`, `nesting=1`):
    - Return `tuple(_parse_single_tool_call(entry) for entry in raw_calls)` (fail closed on any malformed entry; never silently drop entries).
16. `_extract_openai_message_dict(data: object) -> dict[str, object]` (`CC=6`, `nesting=1`):
    - Require `isinstance(data, dict)`, `choices = data.get("choices")` to be a non-empty `list`, `choices[0]` to be a `dict`, and `choices[0].get("message")` to be a `dict`.
    - Otherwise raise `ValueError("malformed OpenAI response payload")`.
    - Return `choices[0]["message"]`.
17. `_extract_openai_response(raw_body: bytes) -> tuple[str, tuple[SystemFnCall, ...]]` (`CC=3`, `nesting=1`):
    - Parse `data = json.loads(raw_body.decode("utf-8"))`.
    - `msg = _extract_openai_message_dict(data)`.
    - `content = _extract_text_str(msg.get("content"))`.
    - `raw_calls = msg.get("tool_calls")`; if `raw_calls is None`, set `raw_calls = []`.
    - If `not isinstance(raw_calls, list)`, raise `ValueError("malformed OpenAI response payload")`.
    - Return `(content, _parse_tool_calls(raw_calls))`.

### Anthropic Messages API Request/Response Helpers (H7 + B1)

18. `_is_anthropic_messages_endpoint(url: str) -> bool` (`CC=1`, `nesting=0`):
    - Return `urllib.parse.urlparse(url).path.rstrip("/").endswith("/v1/messages")`.
19. `_build_anthropic_tool_def(fn_name: str, schema_json: str) -> dict[str, object]` (`CC=1`, `nesting=0`):
    - `description, params = _extract_tool_schema(fn_name, schema_json)`.
    - Return `{"name": fn_name, "description": description, "input_schema": params}`.
20. `_parse_tool_call_input(raw_args: object) -> dict[str, object]` (`CC=6`, `nesting=1`):
    - If `isinstance(raw_args, dict)`: return `raw_args`.
    - If `raw_args is None`: return `{}`.
    - If `not isinstance(raw_args, str)`: raise `ValueError("tool call arguments must be a JSON object")`.
    - If `not raw_args.strip()`: return `{}`.
    - `parsed = json.loads(raw_args)`.
    - If `not isinstance(parsed, dict)`: raise `ValueError("tool call arguments must be a JSON object")`.
    - Return `parsed`.
21. `_build_single_tool_use(tc: object) -> dict[str, object]` (`CC=3`, `nesting=1`):
    - If `not isinstance(tc, dict)`: raise `ValueError("malformed assistant tool_call entry")`.
    - `fn = tc.get("function")`; if `not isinstance(fn, dict)`: raise `ValueError("malformed assistant tool_call entry")`.
    - Return `{"type": "tool_use", "id": str(tc.get("id", "")), "name": str(fn.get("name", "")), "input": _parse_tool_call_input(fn.get("arguments", "{}"))}`.
22. `_translate_assistant_turn(msg: dict[str, object]) -> dict[str, object]` (`CC=5`, `nesting=1`):
    - `raw_calls = msg.get("tool_calls")` and `text = _extract_text_str(msg.get("content"))`.
    - If `not isinstance(raw_calls, list) or not raw_calls`: return `{"role": "assistant", "content": text}`.
    - Initialize `blocks: list[dict[str, object]] = []`.
    - If `text.strip()` (omit blank/whitespace-only text blocks): append `{"type": "text", "text": text}`.
    - For each `tc` in `raw_calls`: append `_build_single_tool_use(tc)`.
    - Return `{"role": "assistant", "content": blocks}`.
23. `_is_tool_result_turn(entry: dict[str, object]) -> bool` (`CC=5`, `nesting=1`):
    - Return `True` iff `entry.get("role") == "user"`, `entry.get("content")` is a non-empty `list`, and `entry["content"][0]` is a `dict` with `type == "tool_result"`.
24. `_append_anthropic_tool_result(out: list[dict[str, object]], msg: dict[str, object]) -> None` (`CC=4`, `nesting=2`):
    - Build `block = {"type": "tool_result", "tool_use_id": str(msg.get("tool_call_id", "")), "content": _extract_text_str(msg.get("content"))}`.
    - If `out` and `_is_tool_result_turn(out[-1])`:
      - Append `block` into `out[-1]["content"]` (merging consecutive `role == "tool"` messages into one `role == "user"` turn) and return.
    - Otherwise append `{"role": "user", "content": [block]}` to `out`.
25. `_append_system_part(system_parts: list[str], msg: dict[str, object]) -> None` (`CC=2`, `nesting=1`):
    - `text = _extract_text_str(msg.get("content"))`; if `text`: append to `system_parts`.
26. `_route_anthropic_message(msg: object, system_parts: list[str], out: list[dict[str, object]]) -> None` (`CC=5`, `nesting=1`):
    - If `not isinstance(msg, dict)`: raise `ValueError("message entry must be a dict")`.
    - `role = str(msg.get("role", ""))`.
    - Flat `if ... return` dispatch (no `elif` chains):
      - `if role == "system"`: `_append_system_part(system_parts, msg); return`
      - `if role == "assistant"`: `out.append(_translate_assistant_turn(msg)); return`
      - `if role == "tool"`: `_append_anthropic_tool_result(out, msg); return`
      - Default: `out.append({"role": role, "content": msg.get("content", "")})`.
27. `_translate_anthropic_messages(messages: list[object]) -> tuple[str, list[dict[str, object]]]` (`CC=2`, `nesting=1`):
    - Iterate `for msg in messages: _route_anthropic_message(msg, system_parts, out)`.
    - Return `("\n\n".join(system_parts), out)`.
28. `_build_anthropic_payload(endpoint: ModelEndpoint, messages: list[object], fn_schemas: tuple[tuple[str, str], ...]) -> bytes` (`CC=3`, `nesting=1`):
    - `system_text, translated = _translate_anthropic_messages(messages)`.
    - Build `payload: dict[str, object] = {"model": endpoint.model, "max_tokens": _ANTHROPIC_MAX_TOKENS, "messages": translated}`.
    - If `system_text`: set `payload["system"] = system_text`.
    - If `fn_schemas`: set `payload["tools"] = [_build_anthropic_tool_def(name, schema) for name, schema in fn_schemas]`.
    - Return UTF-8 encoded JSON bytes.
29. `_parse_anthropic_tool_block(block: dict[str, object]) -> SystemFnCall` (`CC=4`, `nesting=1`):
    - Extract `call_id = block.get("id")`, `fn_name = block.get("name")`, `tool_input = block.get("input")`.
    - Require `isinstance(call_id, str)` and `isinstance(fn_name, str)` and `isinstance(tool_input, dict)` (if `"input"` is missing or not a `dict`, raise `ValueError("malformed Anthropic response payload")`).
    - Return `SystemFnCall(call_id=call_id, fn_name=fn_name, stage="", role="", unit_id=None, args_json=json.dumps(tool_input))`.
30. `_handle_anthropic_block(block: object, texts: list[str], calls: list[SystemFnCall]) -> None` (`CC=5`, `nesting=1`):
    - If `not isinstance(block, dict)`: raise `ValueError("malformed Anthropic response payload")`.
    - `btype = block.get("type")`.
    - Flat `if ... return` dispatch:
      - `if btype == "text"`: `texts.append(_extract_text_str(block.get("text"))); return`
      - `if btype == "tool_use"`: `calls.append(_parse_anthropic_tool_block(block)); return`
      - `if btype in _ANTHROPIC_IGNORED_BLOCK_TYPES`: `return`
      - Otherwise (missing or unrecognized `"type"`): raise `ValueError("malformed Anthropic response payload")`.
31. `_parse_anthropic_blocks(blocks: list[object]) -> tuple[str, tuple[SystemFnCall, ...]]` (`CC=2`, `nesting=1`):
    - Initialize `texts: list[str] = []` and `calls: list[SystemFnCall] = []`.
    - Iterate `for block in blocks: _handle_anthropic_block(block, texts, calls)`.
    - Return `("\n".join(texts), tuple(calls))`.
32. `_extract_anthropic_response(raw_body: bytes) -> tuple[str, tuple[SystemFnCall, ...]]` (`CC=4`, `nesting=1`):
    - Parse `data = json.loads(raw_body.decode("utf-8"))`.
    - If `not isinstance(data, dict)` or `not isinstance(data.get("content"), list)`:
      - Raise `ValueError("malformed Anthropic response payload")`.
    - If `data.get("stop_reason") == "max_tokens"` (unconditional — even if `tool_use` blocks are present, since truncated tool arguments may be incomplete):
      - Raise `ValueError("Anthropic response truncated at max_tokens")`.
    - Return `_parse_anthropic_blocks(data["content"])`.

### Shared Dispatch Helpers

33. `_build_payload(endpoint: ModelEndpoint, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], is_anthropic: bool) -> bytes` (`CC=3`, `nesting=1`):
    - `messages = json.loads(messages_json)`.
    - If `not isinstance(messages, list)`: raise `ValueError("messages_json must decode to a list")`.
    - If `is_anthropic`: return `_build_anthropic_payload(endpoint, messages, fn_schemas)`.
    - Return `_build_openai_payload(endpoint, messages, fn_schemas)`.
34. `_build_request(endpoint: ModelEndpoint, api_key: str, body: bytes, is_anthropic: bool) -> urllib.request.Request` (`CC=4`, `nesting=2`):
    - Initialize `headers = {"Content-Type": "application/json"}`.
    - If `is_anthropic`:
      - Set `headers["anthropic-version"] = _ANTHROPIC_VERSION`.
      - If `api_key`: set `headers["x-api-key"] = api_key` (never set `Authorization`).
    - Else:
      - If `api_key`: set `headers["Authorization"] = f"Bearer {api_key}"`.
    - Return `urllib.request.Request(endpoint.endpoint, data=body, method="POST", headers=headers)`.
35. `_extract_response_message(raw_body: bytes, is_anthropic: bool) -> tuple[str, tuple[SystemFnCall, ...]]` (`CC=2`, `nesting=1`):
    - If `is_anthropic`: return `_extract_anthropic_response(raw_body)`.
    - Return `_extract_openai_response(raw_body)`.

## Function Specification

### `dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]`
- If `peer_family is not None and peer_family != ""`:
  - Call `ok, msg = verify_cross_model_diversity(endpoint.family, peer_family)`.
  - If not `ok`, raise `ValueError(msg)`.
- Call `_validate_endpoint_url(endpoint.endpoint)`.
- Determine `is_anthropic = _is_anthropic_messages_endpoint(endpoint.endpoint)` strictly by URL path suffix `/v1/messages`.
- Resolve `api_key = _lookup_api_key(endpoint.api_key_env)` just-in-time (preserving `0.4.3` `0o700`/`0o600` non-symlink host key store custody and static `REHARN_*_API_KEY` env fallback).
- Build request via `_build_request(endpoint, api_key, _build_payload(endpoint, messages_json, fn_schemas, is_anthropic), is_anthropic)`.
- Open strictly with `urllib.request.build_opener(_NoRedirectHandler())` and `timeout=timeout_sec`.
- On `urllib.error.HTTPError` return `(int(err.code), err.read().decode("utf-8", errors="replace"), ())`.
- On HTTP response return `(int(resp.status), content, calls)` from `_extract_response_message(resp.read(), is_anthropic)` (failing closed with `ValueError` on malformed/mismatched payloads or ANY Anthropic `stop_reason == "max_tokens"` truncation).
