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


def _resolve_fn_description(fn_name: str) -> str:
    try:
        return get_fn_spec(fn_name).description
    except ValueError:
        return fn_name


def _build_tool_def(fn_name: str, schema_json: str) -> dict[str, object]:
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
    return {
        "type": "function",
        "function": {
            "name": fn_name,
            "description": description,
            "parameters": params,
        },
    }


def _build_payload(
    endpoint: ModelEndpoint,
    messages_json: str,
    fn_schemas: tuple[tuple[str, str], ...],
) -> bytes:
    messages = json.loads(messages_json)
    payload: dict[str, object] = {
        "model": endpoint.model,
        "messages": messages,
    }
    if fn_schemas:
        payload["tools"] = [_build_tool_def(name, schema) for name, schema in fn_schemas]
    return json.dumps(payload).encode("utf-8")


def _parse_single_tool_call(entry: object) -> SystemFnCall | None:
    if not isinstance(entry, dict):
        return None
    fn = entry.get("function", {})
    if not isinstance(fn, dict):
        return None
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
    parsed: list[SystemFnCall] = []
    for entry in raw_calls:
        call = _parse_single_tool_call(entry)
        if call is not None:
            parsed.append(call)
    return tuple(parsed)


def _build_request(
    endpoint: ModelEndpoint,
    api_key: str,
    body: bytes,
) -> urllib.request.Request:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return urllib.request.Request(
        endpoint.endpoint,
        data=body,
        method="POST",
        headers=headers,
    )


def _extract_response_message(raw_body: bytes) -> tuple[str, tuple[SystemFnCall, ...]]:
    data = json.loads(raw_body.decode("utf-8"))
    choices = data.get("choices", [])
    if not choices:
        return ("", ())
    msg = choices[0].get("message", {})
    content = str(msg.get("content") or "")
    tool_calls = _parse_tool_calls(msg.get("tool_calls") or [])
    return (content, tool_calls)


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
    api_key = _lookup_api_key(endpoint.api_key_env)
    req = _build_request(endpoint, api_key, _build_payload(endpoint, messages_json, fn_schemas))
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(resp.status)
            content, calls = _extract_response_message(resp.read())
            return (status, content, calls)
    except urllib.error.HTTPError as err:
        return (int(err.code), err.read().decode("utf-8", errors="replace"), ())
