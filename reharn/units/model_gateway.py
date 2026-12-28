from __future__ import annotations

import json
import os
import stat
import urllib.error
import urllib.parse
import urllib.request

from reharn.core.ir_core import ModelEndpoint, SystemFnCall
from reharn.core.role_contract_core import (
    get_fn_spec,
    verify_cross_model_diversity,
)

_LOCAL_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
_ALLOWED_API_KEY_ENVS: tuple[str, ...] = (
    "REHARN_BUILDER_API_KEY",
    "REHARN_AUDITOR_API_KEY",
    "REHARN_API_KEY",
)
_ANTHROPIC_VERSION: str = "2023-06-01"
_ANTHROPIC_MAX_TOKENS: int = 4096
_ANTHROPIC_IGNORED_BLOCK_TYPES: tuple[str, ...] = ("thinking", "redacted_thinking")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _ = (msg, newurl)
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "redirects disallowed",
            headers,
            fp,
        )


def _validate_endpoint_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        raise ValueError("endpoint missing hostname")
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and host in _LOCAL_HOSTS:
        return
    raise ValueError(f"disallowed endpoint url: {url}")


def _resolve_keys_dir() -> str | None:
    xdg = os.environ.get("XDG_STATE_HOME", "")
    if xdg and os.path.isabs(xdg):
        return os.path.join(xdg, "reharn", "keys")
    home = os.environ.get("HOME", "")
    if home and os.path.isabs(home):
        return os.path.join(home, ".local", "state", "reharn", "keys")
    return None


def _validate_key_value(raw_text: str) -> str:
    value = raw_text.strip()
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127:
            raise ValueError("key file contains invalid control characters")
    return value


def _verify_keys_dir(keys_dir: str) -> None:
    try:
        dir_st = os.lstat(keys_dir)
    except OSError as exc:
        raise ValueError("key store directory inaccessible") from exc
    if stat.S_ISLNK(dir_st.st_mode):
        raise ValueError("key store dir symlink disallowed")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise ValueError("key store path is not a directory")
    if (stat.S_IMODE(dir_st.st_mode) & 0o077) != 0:
        raise ValueError("key store dir permissions must be 0o700 or stricter")


def _read_custody_key(keys_dir: str, key_path: str, file_st: os.stat_result) -> str:
    _verify_keys_dir(keys_dir)
    if stat.S_ISLNK(file_st.st_mode):
        raise ValueError("key file symlink disallowed")
    if not stat.S_ISREG(file_st.st_mode):
        raise ValueError("key file must be a regular file")
    if (stat.S_IMODE(file_st.st_mode) & 0o177) != 0:
        raise ValueError("key file permissions must be 0o600 or stricter")
    try:
        with open(key_path, "r", encoding="utf-8") as fh:
            raw_text = fh.read()
    except OSError as exc:
        raise ValueError("key file unreadable") from exc
    return _validate_key_value(raw_text)


def _lookup_static_env(api_key_env: str) -> str:
    if api_key_env == "REHARN_BUILDER_API_KEY":
        return os.environ.get("REHARN_BUILDER_API_KEY", "")
    if api_key_env == "REHARN_AUDITOR_API_KEY":
        return os.environ.get("REHARN_AUDITOR_API_KEY", "")
    if api_key_env == "REHARN_API_KEY":
        return os.environ.get("REHARN_API_KEY", "")
    raise ValueError("api_key_env not in static allowlist")


def _lookup_api_key(api_key_env: str) -> str:
    if api_key_env not in _ALLOWED_API_KEY_ENVS:
        raise ValueError("api_key_env not in static allowlist")
    keys_dir = _resolve_keys_dir()
    if keys_dir is None:
        return _lookup_static_env(api_key_env)
    if os.path.islink(keys_dir):
        raise ValueError("key store dir symlink disallowed")
    key_path = os.path.join(keys_dir, api_key_env)
    try:
        file_st = os.lstat(key_path)
    except FileNotFoundError:
        return _lookup_static_env(api_key_env)
    except OSError as exc:
        raise ValueError("key store inaccessible") from exc
    return _read_custody_key(keys_dir, key_path, file_st)


def _extract_text_str(value: object) -> str:
    if value is None:
        return ""
    return str(value)


def _resolve_fn_description(fn_name: str) -> str:
    try:
        return get_fn_spec(fn_name).description
    except ValueError:
        return fn_name


def _extract_tool_schema(fn_name: str, schema_json: str) -> tuple[str, object]:
    parsed = json.loads(schema_json)
    description = ""
    params = parsed
    if isinstance(parsed, dict) and isinstance(parsed.get("parameters"), dict):
        params = parsed["parameters"]
        raw_desc = parsed.get("description")
        if isinstance(raw_desc, str):
            description = raw_desc
    if not description:
        description = _resolve_fn_description(fn_name)
    return (description, params)


def _build_openai_tool_def(fn_name: str, schema_json: str) -> dict[str, object]:
    description, params = _extract_tool_schema(fn_name, schema_json)
    return {
        "type": "function",
        "function": {
            "name": fn_name,
            "description": description,
            "parameters": params,
        },
    }


def _build_openai_payload(
    endpoint: ModelEndpoint,
    messages: list[object],
    fn_schemas: tuple[tuple[str, str], ...],
) -> bytes:
    payload: dict[str, object] = {
        "model": endpoint.model,
        "messages": messages,
    }
    if fn_schemas:
        payload["tools"] = [
            _build_openai_tool_def(name, schema) for name, schema in fn_schemas
        ]
    return json.dumps(payload).encode("utf-8")


def _parse_single_tool_call(entry: object) -> SystemFnCall:
    if not isinstance(entry, dict):
        raise ValueError("malformed OpenAI response payload")
    fn = entry.get("function")
    if not isinstance(fn, dict):
        raise ValueError("malformed OpenAI response payload")
    raw_args = fn.get("arguments", "{}")
    if isinstance(raw_args, dict):
        args_str = json.dumps(raw_args)
    else:
        args_str = str(raw_args)
    return SystemFnCall(
        call_id=str(entry.get("id", "")),
        fn_name=str(fn.get("name", "")),
        stage="",
        role="",
        unit_id=None,
        args_json=args_str,
    )


def _parse_tool_calls(raw_calls: list[object]) -> tuple[SystemFnCall, ...]:
    return tuple(_parse_single_tool_call(entry) for entry in raw_calls)


def _extract_openai_message_dict(data: object) -> dict[str, object]:
    if not isinstance(data, dict):
        raise ValueError("malformed OpenAI response payload")
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ValueError("malformed OpenAI response payload")
    first = choices[0]
    if not isinstance(first, dict):
        raise ValueError("malformed OpenAI response payload")
    msg = first.get("message")
    if not isinstance(msg, dict):
        raise ValueError("malformed OpenAI response payload")
    return msg


def _extract_openai_response(
    raw_body: bytes,
) -> tuple[str, tuple[SystemFnCall, ...]]:
    data = json.loads(raw_body.decode("utf-8"))
    msg = _extract_openai_message_dict(data)
    content = _extract_text_str(msg.get("content"))
    raw_calls = msg.get("tool_calls")
    if raw_calls is None:
        raw_calls = []
    if not isinstance(raw_calls, list):
        raise ValueError("malformed OpenAI response payload")
    return (content, _parse_tool_calls(raw_calls))


def _is_anthropic_messages_endpoint(url: str) -> bool:
    return urllib.parse.urlparse(url).path.rstrip("/").endswith("/v1/messages")


def _build_anthropic_tool_def(fn_name: str, schema_json: str) -> dict[str, object]:
    description, params = _extract_tool_schema(fn_name, schema_json)
    return {
        "name": fn_name,
        "description": description,
        "input_schema": params,
    }


def _parse_tool_call_input(raw_args: object) -> dict[str, object]:
    if isinstance(raw_args, dict):
        return raw_args
    if raw_args is None:
        return {}
    if not isinstance(raw_args, str):
        raise ValueError("tool call arguments must be a JSON object")
    if not raw_args.strip():
        return {}
    parsed = json.loads(raw_args)
    if not isinstance(parsed, dict):
        raise ValueError("tool call arguments must be a JSON object")
    return parsed


def _build_single_tool_use(tc: object) -> dict[str, object]:
    if not isinstance(tc, dict):
        raise ValueError("malformed assistant tool_call entry")
    fn = tc.get("function")
    if not isinstance(fn, dict):
        raise ValueError("malformed assistant tool_call entry")
    return {
        "type": "tool_use",
        "id": str(tc.get("id", "")),
        "name": str(fn.get("name", "")),
        "input": _parse_tool_call_input(fn.get("arguments", "{}")),
    }


def _translate_assistant_turn(msg: dict[str, object]) -> dict[str, object]:
    raw_calls = msg.get("tool_calls")
    text = _extract_text_str(msg.get("content"))
    if not isinstance(raw_calls, list) or not raw_calls:
        return {"role": "assistant", "content": text}
    blocks: list[dict[str, object]] = []
    if text.strip():
        blocks.append({"type": "text", "text": text})
    for tc in raw_calls:
        blocks.append(_build_single_tool_use(tc))
    return {"role": "assistant", "content": blocks}


def _is_tool_result_turn(entry: dict[str, object]) -> bool:
    if entry.get("role") != "user":
        return False
    content = entry.get("content")
    if not isinstance(content, list) or not content:
        return False
    first = content[0]
    return isinstance(first, dict) and first.get("type") == "tool_result"


def _append_anthropic_tool_result(
    out: list[dict[str, object]],
    msg: dict[str, object],
) -> None:
    block: dict[str, object] = {
        "type": "tool_result",
        "tool_use_id": str(msg.get("tool_call_id", "")),
        "content": _extract_text_str(msg.get("content")),
    }
    if out and _is_tool_result_turn(out[-1]):
        prev_content = out[-1]["content"]
        if isinstance(prev_content, list):
            prev_content.append(block)
            return
    out.append({"role": "user", "content": [block]})


def _append_system_part(system_parts: list[str], msg: dict[str, object]) -> None:
    text = _extract_text_str(msg.get("content"))
    if text:
        system_parts.append(text)


def _route_anthropic_message(
    msg: object,
    system_parts: list[str],
    out: list[dict[str, object]],
) -> None:
    if not isinstance(msg, dict):
        raise ValueError("message entry must be a dict")
    role = str(msg.get("role", ""))
    if role == "system":
        _append_system_part(system_parts, msg)
        return
    if role == "assistant":
        out.append(_translate_assistant_turn(msg))
        return
    if role == "tool":
        _append_anthropic_tool_result(out, msg)
        return
    out.append({"role": role, "content": msg.get("content", "")})


def _translate_anthropic_messages(
    messages: list[object],
) -> tuple[str, list[dict[str, object]]]:
    system_parts: list[str] = []
    out: list[dict[str, object]] = []
    for msg in messages:
        _route_anthropic_message(msg, system_parts, out)
    return ("\n\n".join(system_parts), out)


def _build_anthropic_payload(
    endpoint: ModelEndpoint,
    messages: list[object],
    fn_schemas: tuple[tuple[str, str], ...],
) -> bytes:
    system_text, translated = _translate_anthropic_messages(messages)
    payload: dict[str, object] = {
        "model": endpoint.model,
        "max_tokens": _ANTHROPIC_MAX_TOKENS,
        "messages": translated,
    }
    if system_text:
        payload["system"] = system_text
    if fn_schemas:
        payload["tools"] = [
            _build_anthropic_tool_def(name, schema) for name, schema in fn_schemas
        ]
    return json.dumps(payload).encode("utf-8")


def _parse_anthropic_tool_block(block: dict[str, object]) -> SystemFnCall:
    call_id = block.get("id")
    fn_name = block.get("name")
    tool_input = block.get("input")
    if not isinstance(call_id, str) or not isinstance(fn_name, str):
        raise ValueError("malformed Anthropic response payload")
    if not isinstance(tool_input, dict):
        raise ValueError("malformed Anthropic response payload")
    return SystemFnCall(
        call_id=call_id,
        fn_name=fn_name,
        stage="",
        role="",
        unit_id=None,
        args_json=json.dumps(tool_input),
    )


def _handle_anthropic_block(
    block: object,
    texts: list[str],
    calls: list[SystemFnCall],
) -> None:
    if not isinstance(block, dict):
        raise ValueError("malformed Anthropic response payload")
    btype = block.get("type")
    if btype == "text":
        texts.append(_extract_text_str(block.get("text")))
        return
    if btype == "tool_use":
        calls.append(_parse_anthropic_tool_block(block))
        return
    if btype in _ANTHROPIC_IGNORED_BLOCK_TYPES:
        return
    raise ValueError("malformed Anthropic response payload")


def _parse_anthropic_blocks(
    blocks: list[object],
) -> tuple[str, tuple[SystemFnCall, ...]]:
    texts: list[str] = []
    calls: list[SystemFnCall] = []
    for block in blocks:
        _handle_anthropic_block(block, texts, calls)
    return ("\n".join(texts), tuple(calls))


def _extract_anthropic_response(
    raw_body: bytes,
) -> tuple[str, tuple[SystemFnCall, ...]]:
    data = json.loads(raw_body.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("content"), list):
        raise ValueError("malformed Anthropic response payload")
    if data.get("stop_reason") == "max_tokens":
        raise ValueError("Anthropic response truncated at max_tokens")
    return _parse_anthropic_blocks(data["content"])


def _build_payload(
    endpoint: ModelEndpoint,
    messages_json: str,
    fn_schemas: tuple[tuple[str, str], ...],
    is_anthropic: bool,
) -> bytes:
    messages = json.loads(messages_json)
    if not isinstance(messages, list):
        raise ValueError("messages_json must decode to a list")
    if is_anthropic:
        return _build_anthropic_payload(endpoint, messages, fn_schemas)
    return _build_openai_payload(endpoint, messages, fn_schemas)


def _build_request(
    endpoint: ModelEndpoint,
    api_key: str,
    body: bytes,
    is_anthropic: bool,
) -> urllib.request.Request:
    headers = {"Content-Type": "application/json"}
    if is_anthropic:
        headers["anthropic-version"] = _ANTHROPIC_VERSION
        if api_key:
            headers["x-api-key"] = api_key
    else:
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    return urllib.request.Request(
        endpoint.endpoint,
        data=body,
        method="POST",
        headers=headers,
    )


def _extract_response_message(
    raw_body: bytes,
    is_anthropic: bool,
) -> tuple[str, tuple[SystemFnCall, ...]]:
    if is_anthropic:
        return _extract_anthropic_response(raw_body)
    return _extract_openai_response(raw_body)


def dispatch_room_turn(
    endpoint: ModelEndpoint,
    peer_family: str | None,
    messages_json: str,
    fn_schemas: tuple[tuple[str, str], ...],
    timeout_sec: int,
) -> tuple[int, str, tuple[SystemFnCall, ...]]:
    if peer_family is not None and peer_family != "":
        ok, msg = verify_cross_model_diversity(endpoint.family, peer_family)
        if not ok:
            raise ValueError(msg)
    _validate_endpoint_url(endpoint.endpoint)
    is_anthropic = _is_anthropic_messages_endpoint(endpoint.endpoint)
    api_key = _lookup_api_key(endpoint.api_key_env)
    body = _build_payload(endpoint, messages_json, fn_schemas, is_anthropic)
    req = _build_request(endpoint, api_key, body, is_anthropic)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(resp.status)
            content, calls = _extract_response_message(resp.read(), is_anthropic)
            return (status, content, calls)
    except urllib.error.HTTPError as err:
        return (int(err.code), err.read().decode("utf-8", errors="replace"), ())
