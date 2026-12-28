from __future__ import annotations

import errno
import json
import os
import pathlib
import stat
import sys
import tempfile

from reharn.core.ir_core import (
    HumanCard,
    PipelineState,
    compute_fingerprint,
)


def _safe_segment(value: str) -> str:
    if not value or "\x00" in value:
        raise ValueError("invalid segment")
    if "/" in value or "\\" in value or ".." in value:
        raise ValueError("path traversal in segment")
    return value


def _atomic_write(target_path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(target_path))
    os.makedirs(parent, exist_ok=True)
    tmp_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            delete=False,
        ) as handle:
            tmp_name = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target_path)
    except Exception:
        if tmp_name and os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _repo_dir(trust_root_dir: str, repo_id: str) -> str:
    trust_real = os.path.realpath(trust_root_dir)
    safe_id = _safe_segment(repo_id)
    candidate = os.path.realpath(os.path.join(trust_real, safe_id))
    if os.path.commonpath([trust_real, candidate]) != trust_real:
        raise ValueError("trust path escape")
    return candidate


def _receipt_path(
    trust_root_dir: str,
    repo_id: str,
    stage: str,
    scope_id: str,
) -> str:
    base = _repo_dir(trust_root_dir, repo_id)
    name = f"{_safe_segment(stage)}__{_safe_segment(scope_id)}.json"
    return os.path.join(base, "receipts", name)


def _card_to_dict(card: HumanCard) -> dict[str, object]:
    return {
        "card_id": card.card_id,
        "pointer": card.pointer,
        "options": [card.options[0], card.options[1]],
        "blast_radius": card.blast_radius,
        "stop_reason": card.stop_reason,
    }


def _dict_to_card(raw: dict[str, object]) -> HumanCard:
    opts = raw.get("options", ["", ""])
    opt_pair = (str(opts[0]), str(opts[1]))
    return HumanCard(
        card_id=str(raw["card_id"]),
        pointer=str(raw["pointer"]),
        options=opt_pair,
        blast_radius=str(raw["blast_radius"]),
        stop_reason=str(raw["stop_reason"]),
    )


def _state_to_dict(state: PipelineState) -> dict[str, object]:
    return {
        "repo_id": state.repo_id,
        "legacy_root": state.legacy_root,
        "target_root": state.target_root,
        "baseline_fp": state.baseline_fp,
        "active_map_fp": state.active_map_fp,
        "kp1c_receipt_fp": state.kp1c_receipt_fp,
        "kp2b_receipts": [[k, v] for k, v in state.kp2b_receipts],
        "sealed_units": [[k, v] for k, v in state.sealed_units],
        "unit_roundtrips": [[k, v] for k, v in state.unit_roundtrips],
        "seam_roundtrip_count": state.seam_roundtrip_count,
        "kp4_receipt_fp": state.kp4_receipt_fp,
        "pending_cards": [_card_to_dict(c) for c in state.pending_cards],
        "reviewed_decisions": [[k, v] for k, v in state.reviewed_decisions],
    }


def _opt_str(val: object) -> str | None:
    if val is None:
        return None
    return str(val)


def _dict_to_state(data: dict[str, object]) -> PipelineState:
    kp2b = tuple((str(k), str(v)) for k, v in data.get("kp2b_receipts", []))
    sealed = tuple((str(k), str(v)) for k, v in data.get("sealed_units", []))
    rts = tuple((str(k), int(v)) for k, v in data.get("unit_roundtrips", []))
    cards = tuple(_dict_to_card(c) for c in data.get("pending_cards", []))
    decs = tuple((str(k), bool(v)) for k, v in data.get("reviewed_decisions", []))
    return PipelineState(
        repo_id=str(data.get("repo_id", "")),
        legacy_root=str(data.get("legacy_root", "")),
        target_root=_opt_str(data.get("target_root")),
        baseline_fp=_opt_str(data.get("baseline_fp")),
        active_map_fp=_opt_str(data.get("active_map_fp")),
        kp1c_receipt_fp=_opt_str(data.get("kp1c_receipt_fp")),
        kp2b_receipts=kp2b,
        sealed_units=sealed,
        unit_roundtrips=rts,
        seam_roundtrip_count=int(data.get("seam_roundtrip_count", 0)),
        kp4_receipt_fp=_opt_str(data.get("kp4_receipt_fp")),
        pending_cards=cards,
        reviewed_decisions=decs,
    )


def _empty_state(repo_id: str) -> PipelineState:
    return PipelineState(
        repo_id=repo_id,
        legacy_root="",
        target_root=None,
        baseline_fp=None,
        active_map_fp=None,
        kp1c_receipt_fp=None,
        kp2b_receipts=(),
        sealed_units=(),
        unit_roundtrips=(),
        seam_roundtrip_count=0,
        kp4_receipt_fp=None,
        pending_cards=(),
        reviewed_decisions=(),
    )


def _resolve_key_path(key_path: str | None) -> str | None:
    if key_path is not None:
        stripped = key_path.strip()
        if not stripped:
            return None
        return stripped
    env_path = os.environ.get("REHARN_AUDIT_KEY_FILE")
    if not env_path:
        return None
    stripped = env_path.strip()
    if not stripped:
        return None
    return stripped


def _is_inside_forbidden_roots(
    resolved_path: str,
    forbidden_roots: tuple[str, ...],
) -> bool:
    for root in forbidden_roots:
        if not root:
            continue
        try:
            root_real = os.path.realpath(root)
            common = os.path.commonpath([root_real, resolved_path])
        except ValueError:
            continue
        if common == root_real:
            return True
    return False


def _open_key_fd(raw_path: str) -> tuple[int | None, str]:
    if "\x00" in raw_path:
        return (None, "audit_key_unreadable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return (None, "audit_key_symlink_forbidden")
        return (None, "audit_key_unreadable")
    return (fd, "ok")


def _validate_key_stat(st: os.stat_result) -> str | None:
    if not stat.S_ISREG(st.st_mode):
        return "audit_key_not_regular_file"
    if st.st_uid != os.geteuid():
        return "audit_key_wrong_owner"
    if (st.st_mode & 0o077) != 0:
        return "audit_key_insecure_permissions"
    return None


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = max_bytes
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_validated_key(fd: int) -> tuple[bytes | None, str]:
    try:
        stat_err = _validate_key_stat(os.fstat(fd))
        if stat_err is not None:
            return (None, stat_err)
        raw_bytes = _read_fd_bounded(fd, 4096)
    except OSError:
        return (None, "audit_key_unreadable")
    finally:
        os.close(fd)
    key_bytes = raw_bytes.rstrip(b"\r\n")
    if len(key_bytes) < 32:
        return (None, "audit_key_too_short")
    return (key_bytes, "ok")


def resolve_trust_root(legacy_root: str) -> tuple[str, str]:
    legacy_real = os.path.realpath(legacy_root)
    repo_id = compute_fingerprint(legacy_real.encode("utf-8"))[:16]
    xdg = os.environ.get("XDG_STATE_HOME")
    if not xdg:
        xdg = os.path.expanduser("~/.local/state")
    trust_root = os.path.realpath(os.path.join(xdg, "reharn", "trust"))
    if os.path.commonpath([legacy_real, trust_root]) == legacy_real:
        raise ValueError("trust root must be outside legacy_root")
    return (trust_root, repo_id)


def verify_human_attestation(trust_root_dir: str) -> tuple[bool, str]:
    _ = trust_root_dir
    if not sys.stdin.isatty():
        return (False, "non-interactive stdin")
    response = input("Type APPROVE to lock reconstruction_map.md: ")
    if response.strip() == "APPROVE":
        return (True, "approved")
    return (False, "approval declined")


def write_surface_baseline(
    trust_root_dir: str,
    repo_id: str,
    baseline_json: str,
) -> str:
    json.loads(baseline_json)
    fp = compute_fingerprint(baseline_json.encode("utf-8"))
    path = os.path.join(_repo_dir(trust_root_dir, repo_id), "surface_baseline.json")
    _atomic_write(path, baseline_json)
    return fp


def read_surface_baseline(trust_root_dir: str, repo_id: str) -> str | None:
    path = os.path.join(_repo_dir(trust_root_dir, repo_id), "surface_baseline.json")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def write_approved_map_root(
    trust_root_dir: str,
    repo_id: str,
    map_fp: str,
    status: str,
) -> None:
    payload = json.dumps({"map_fp": map_fp, "status": status}, sort_keys=True)
    path = os.path.join(_repo_dir(trust_root_dir, repo_id), "approved_map_root.json")
    _atomic_write(path, payload)


def read_pipeline_state(trust_root_dir: str, repo_id: str) -> PipelineState:
    path = os.path.join(_repo_dir(trust_root_dir, repo_id), "pipeline_state.json")
    if not os.path.exists(path):
        return _empty_state(repo_id)
    with open(path, "r", encoding="utf-8") as handle:
        data = json.loads(handle.read())
    return _dict_to_state(data)


def write_pipeline_state(
    trust_root_dir: str,
    repo_id: str,
    state: PipelineState,
) -> None:
    text = json.dumps(_state_to_dict(state), indent=2, sort_keys=True) + "\n"
    path = os.path.join(_repo_dir(trust_root_dir, repo_id), "pipeline_state.json")
    _atomic_write(path, text)


def write_audit_receipt(
    trust_root_dir: str,
    repo_id: str,
    stage: str,
    scope_id: str,
    raw_json: str,
) -> str:
    json.loads(raw_json)
    fp = compute_fingerprint(raw_json.encode("utf-8"))
    path = _receipt_path(trust_root_dir, repo_id, stage, scope_id)
    _atomic_write(path, raw_json)
    return fp


def read_verified_audit_receipt(
    trust_root_dir: str,
    repo_id: str,
    stage: str,
    scope_id: str,
    expected_fp: str,
) -> str:
    path = _receipt_path(trust_root_dir, repo_id, stage, scope_id)
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    actual_fp = compute_fingerprint(text.encode("utf-8"))
    if actual_fp != expected_fp:
        raise ValueError("receipt fingerprint mismatch")
    return text


def append_audit_event(events_path: str, event_json: str) -> None:
    line = json.dumps(json.loads(event_json), sort_keys=True) + "\n"
    parent = os.path.dirname(str(pathlib.Path(events_path).resolve()))
    os.makedirs(parent, exist_ok=True)
    with open(events_path, "a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def read_trust_file(trust_root_dir: str, rel_path: str) -> str:
    trust_real = os.path.realpath(trust_root_dir)
    if not rel_path or "\x00" in rel_path or ".." in rel_path.replace("\\", "/").split("/"):
        raise ValueError("invalid trust path")
    candidate = os.path.realpath(os.path.join(trust_real, rel_path))
    if os.path.commonpath([trust_real, candidate]) != trust_real:
        raise ValueError("trust path escape")
    with open(candidate, "r", encoding="utf-8") as handle:
        return handle.read()


def load_audit_signing_key(
    key_path: str | None,
    forbidden_roots: tuple[str, ...],
) -> tuple[bytes | None, str]:
    raw_path = _resolve_key_path(key_path)
    if raw_path is None:
        return (None, "audit_key_missing")
    if "\x00" in raw_path:
        return (None, "audit_key_unreadable")
    resolved = os.path.realpath(raw_path)
    if _is_inside_forbidden_roots(resolved, forbidden_roots):
        return (None, "audit_key_inside_forbidden_root")
    fd, open_reason = _open_key_fd(raw_path)
    if fd is None:
        return (None, open_reason)
    return _read_validated_key(fd)
