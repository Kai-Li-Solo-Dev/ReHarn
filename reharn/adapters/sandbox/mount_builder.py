from __future__ import annotations

import os
import pathlib
import tempfile

from reharn.core.ir_core import RoleSpec, SupplyMount
from reharn.core.role_contract_core import filter_role_artifacts


def _has_forbidden_parts(path_str: str) -> bool:
    if not path_str.strip():
        return True
    if "\x00" in path_str:
        return True
    if path_str.startswith("~"):
        return True
    raw_parts = pathlib.PurePosixPath(path_str.replace("\\", "/")).parts
    return ".." in raw_parts


def _validate_rel_artifact_key(key: str) -> str:
    if _has_forbidden_parts(key):
        raise ValueError(f"invalid artifact key: {key}")
    if key.startswith("/") or key.startswith("\\"):
        raise ValueError(f"invalid artifact key: {key}")
    return key


def _is_host_home_path(resolved: str) -> bool:
    if resolved == "/root" or resolved.startswith("/root/"):
        return True
    home_str = os.path.realpath(str(pathlib.Path.home()))
    if resolved == home_str:
        return True
    return False


def _validate_mount_source(path_str: str) -> str:
    if _has_forbidden_parts(path_str):
        raise ValueError(f"invalid mount source: {path_str}")
    resolved = os.path.realpath(path_str)
    if _is_host_home_path(resolved):
        raise ValueError(f"host home path rejected: {path_str}")
    return resolved


def _write_atomic_file(target: pathlib.Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = ""
    with tempfile.NamedTemporaryFile(
        dir=target.parent,
        delete=False,
        mode="w",
        encoding="utf-8",
    ) as handle:
        tmp_name = handle.name
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_name, target)


def _stage_artifact_entry(
    slice_root: pathlib.Path,
    key: str,
    content: str,
) -> None:
    clean_key = _validate_rel_artifact_key(key)
    root_resolved = slice_root.resolve()
    dest = (slice_root / clean_key).resolve()
    if not dest.is_relative_to(root_resolved):
        raise ValueError(f"artifact escapes slice root: {key}")
    _write_atomic_file(dest, content)


def stage_room_slice(
    room_dir: str,
    role_spec: RoleSpec,
    artifacts: tuple[tuple[str, str], ...],
    data_nodes: tuple[str, ...],
) -> tuple[SupplyMount, ...]:
    slice_root = pathlib.Path(room_dir) / "slice"
    slice_root.mkdir(parents=True, exist_ok=True)
    keys = tuple(key for key, _ in artifacts)
    allowed = set(filter_role_artifacts(role_spec, keys))
    for key, content in artifacts:
        if key in allowed:
            _stage_artifact_entry(slice_root, key, content)
    if data_nodes:
        clean_nodes = tuple(_validate_rel_artifact_key(node) for node in data_nodes)
        _write_atomic_file(slice_root / "data_nodes.txt", "\n".join(clean_nodes))
    mount = SupplyMount(
        kind="slice",
        source_path=str(slice_root.resolve()),
        target_path="/room/slice",
        read_only=True,
    )
    return (mount,)


def _append_optional_mount(
    mounts: list[SupplyMount],
    kind: str,
    source_path: str | None,
    target_path: str,
) -> None:
    if source_path is None:
        return
    if not source_path.strip():
        return
    resolved = _validate_mount_source(source_path)
    mounts.append(
        SupplyMount(
            kind=kind,
            source_path=resolved,
            target_path=target_path,
            read_only=True,
        )
    )


def resolve_runtime_mounts(
    legacy_root: str,
    target_venv: str | None,
    wheelhouse_dir: str | None,
) -> tuple[SupplyMount, ...]:
    resolved_legacy = _validate_mount_source(legacy_root)
    mounts: list[SupplyMount] = [
        SupplyMount(
            kind="legacy_ro",
            source_path=resolved_legacy,
            target_path="/room/legacy",
            read_only=True,
        )
    ]
    _append_optional_mount(mounts, "runtime", target_venv, "/room/venv")
    _append_optional_mount(mounts, "wheelhouse", wheelhouse_dir, "/room/wheelhouse")
    return tuple(mounts)
