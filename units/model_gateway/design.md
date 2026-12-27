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

## Internal Helpers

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
   - If neither yields an absolute base path, return `None` (never construct a relative CWD path; caller skips file lookup and falls back to static env).
4. `_validate_key_value(raw_text: str) -> str`:
   - `value = raw_text.strip()`.
   - Scan characters in `value`: if any character satisfies `ord(ch) < 32 or ord(ch) == 127` (rejecting embedded newlines `\n`/`\r`, NUL, tabs, and all ASCII control characters), raise `ValueError("key file contains invalid control characters")` without including key text in the error message.
   - Return `value`.
5. `_verify_keys_dir(keys_dir: str) -> None`:
   - Call `os.lstat(keys_dir)` inside `try`/`except OSError as exc`, raising `ValueError("key store directory inaccessible") from exc`.
   - If `stat.S_ISLNK(dir_st.st_mode)`: raise `ValueError("key store dir symlink disallowed")`.
   - If `not stat.S_ISDIR(dir_st.st_mode)`: raise `ValueError("key store path is not a directory")`.
   - If `(stat.S_IMODE(dir_st.st_mode) & 0o077) != 0`: raise `ValueError("key store dir permissions must be 0o700 or stricter")`.
6. `_read_custody_key(keys_dir: str, key_path: str, file_st: os.stat_result) -> str`:
   - Call `_verify_keys_dir(keys_dir)`.
   - If `stat.S_ISLNK(file_st.st_mode)`: raise `ValueError("key file symlink disallowed")`.
   - If `not stat.S_ISREG(file_st.st_mode)`: raise `ValueError("key file must be a regular file")`.
   - If `(stat.S_IMODE(file_st.st_mode) & 0o177) != 0`: raise `ValueError("key file permissions must be 0o600 or stricter")`.
   - Open `key_path` just-in-time with `open(key_path, "r", encoding="utf-8")`; on `OSError`, raise `ValueError("key file unreadable") from exc`.
   - Return `_validate_key_value(raw_text)` (never cache in globals, never log).
7. `_lookup_static_env(api_key_env: str) -> str`:
   - Static `if` branches only:
     - `"REHARN_BUILDER_API_KEY"` -> `return os.environ.get("REHARN_BUILDER_API_KEY", "")`
     - `"REHARN_AUDITOR_API_KEY"` -> `return os.environ.get("REHARN_AUDITOR_API_KEY", "")`
     - `"REHARN_API_KEY"` -> `return os.environ.get("REHARN_API_KEY", "")`
     - Otherwise -> raise `ValueError("api_key_env not in static allowlist")`.
8. `_lookup_api_key(api_key_env: str) -> str`:
   - Step 1 (validate BEFORE any path construction): if `api_key_env not in _ALLOWED_API_KEY_ENVS`, raise `ValueError("api_key_env not in static allowlist")`.
   - Step 2: `keys_dir = _resolve_keys_dir()`. If `keys_dir is None`, return `_lookup_static_env(api_key_env)`.
   - Step 3: If `os.path.islink(keys_dir)`, raise `ValueError("key store dir symlink disallowed")`. Construct `key_path = os.path.join(keys_dir, api_key_env)`.
   - Step 4: Probe `key_path` with `os.lstat(key_path)` (never `os.path.lexists`, which swallows `PermissionError` and `NotADirectoryError`):
     - On `FileNotFoundError`: return `_lookup_static_env(api_key_env)`.
     - On any other `OSError` (such as `PermissionError` when `keys/` is `0o600`/`0o000`, or `NotADirectoryError` when `keys` is a regular file): fail closed with `ValueError("key store inaccessible") from exc`.
   - Step 5: Return `_read_custody_key(keys_dir, key_path, file_st)`.
9. `_resolve_fn_description(fn_name: str) -> str`:
   - Try `return get_fn_spec(fn_name).description`.
   - On `ValueError`, return `fn_name`.
10. `_build_tool_def(fn_name: str, schema_json: str) -> dict[str, object]`:
    - Parse `parsed = json.loads(schema_json)`.
    - Initialize `description = ""` and `params = parsed`.
    - If `isinstance(parsed, dict)` and `isinstance(parsed.get("parameters"), dict)` (wrapped schema such as `{"name", "description", "parameters"}` produced by `role_contract_core.render_role_fn_schemas`):
      - Unwrap `params = parsed["parameters"]`.
      - Extract `raw_desc = parsed.get("description")`; if `isinstance(raw_desc, str)`, set `description = raw_desc`.
    - If `not description`:
      - Set `description = _resolve_fn_description(fn_name)`.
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
11. `_build_payload(endpoint: ModelEndpoint, messages_json: str, fn_schemas: tuple[tuple[str, str], ...]) -> bytes`:
    - Parse `messages = json.loads(messages_json)` (preserves existing `assistant.tool_calls` and per-call `{"role": "tool", "tool_call_id": ..., "content": ...}` entries verbatim).
    - Build `tools = [_build_tool_def(name, schema) for name, schema in fn_schemas]`.
    - Construct `{"model": endpoint.model, "messages": messages}` and add `"tools": tools` when non-empty.
    - Return UTF-8 encoded JSON bytes.
12. `_parse_single_tool_call(entry: object) -> SystemFnCall | None`:
    - Return `None` if `entry` is not a `dict` or `entry.get("function", {})` is not a `dict`.
    - Extract `raw_args = fn.get("arguments", "{}")`; serialize with `json.dumps(raw_args)` if `isinstance(raw_args, dict)`, else `str(raw_args)`.
    - Return `SystemFnCall(call_id=str(entry.get("id", "")), fn_name=str(fn.get("name", "")), stage="", role="", unit_id=None, args_json=args_str)`.
13. `_parse_tool_calls(raw_calls: list[object]) -> tuple[SystemFnCall, ...]`:
    - Collect all non-`None` results of `_parse_single_tool_call(entry)` into a tuple.
14. `_build_request(endpoint: ModelEndpoint, api_key: str, body: bytes) -> urllib.request.Request`:
    - Build headers `{"Content-Type": "application/json"}`; add `"Authorization": f"Bearer {api_key}"` only when `api_key` is non-empty.
    - Return `urllib.request.Request(endpoint.endpoint, data=body, method="POST", headers=headers)`.
15. `_extract_response_message(raw_body: bytes) -> tuple[str, tuple[SystemFnCall, ...]]`:
    - Parse `data = json.loads(raw_body.decode("utf-8"))`.
    - Read `choices = data.get("choices", [])`; if empty, return `("", ())`.
    - Read `msg = choices[0].get("message", {})`.
    - Extract `content = str(msg.get("content") or "")`.
    - Parse `tool_calls = _parse_tool_calls(msg.get("tool_calls") or [])`.
    - Return `(content, tool_calls)`.

## Function Specification

### `dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]`
- If `peer_family is not None and peer_family != ""`:
  - Call `ok, msg = verify_cross_model_diversity(endpoint.family, peer_family)`.
  - If not `ok`, raise `ValueError(msg)`.
- Call `_validate_endpoint_url(endpoint.endpoint)`.
- Resolve `api_key = _lookup_api_key(endpoint.api_key_env)` just-in-time (host key store gate-on-use with absolute-base enforcement, `os.lstat` fail-closed `OSError` handling, `0o700`/`0o600` non-symlink enforcement, and control-character rejection, falling back to the 3 static `REHARN_*_API_KEY` env vars only on `FileNotFoundError` or when no absolute base path is configured).
- Build request via `_build_request(endpoint, api_key, _build_payload(endpoint, messages_json, fn_schemas))`.
- Open strictly with `urllib.request.build_opener(_NoRedirectHandler())` and `timeout=timeout_sec`.
- On `urllib.error.HTTPError` return `(int(err.code), err.read().decode("utf-8", errors="replace"), ())`.
- On HTTP response return `(int(resp.status), content, calls)` from `_extract_response_message(resp.read())`.
