import os
import pathlib
import tempfile

from reharn.core.ir_core import RoleSpec, SupplyMount
from reharn.core.role_contract_core import filter_role_artifacts

_SYSTEM_PREFIXES = ("/usr", "/lib", "/lib64", "/bin")


def _host_home_real() -> str | None:
    try:
        return os.path.realpath(str(pathlib.Path.home()))
    except RuntimeError:
        return None


def _exposes_protected_home(resolved: str) -> bool:
    candidate = pathlib.Path(resolved)
    if pathlib.Path("/root").is_relative_to(candidate):
        return True
    home_real = _host_home_real()
    if home_real is not None and pathlib.Path(home_real).is_relative_to(candidate):
        return True
    return False


def _has_bad_raw_path(path_str: str) -> bool:
    if not path_str.strip() or "\x00" in path_str:
        return True
    if path_str.startswith("~"):
        return True
    if path_str.rstrip("/") in ("$HOME", "${HOME}"):
        return True
    return ".." in pathlib.Path(path_str).parts


def _validate_mount_source(path_str: str) -> str:
    if _has_bad_raw_path(path_str):
        raise ValueError(f"invalid mount source: {path_str}")
    resolved = os.path.realpath(path_str)
    if _exposes_protected_home(resolved):
        raise ValueError(f"host home root or ancestor forbidden: {path_str}")
    return resolved


def _is_system_path(path: pathlib.Path) -> bool:
    for prefix in _SYSTEM_PREFIXES:
        if path.is_relative_to(pathlib.Path(prefix)):
            return True
    return False


def _find_venv_python_symlink(venv_root: pathlib.Path) -> pathlib.Path | None:
    for name in ("python", "python3"):
        candidate = venv_root / "bin" / name
        if candidate.is_symlink():
            return candidate
    return None


def _build_prefix_mount(
    prefix: pathlib.Path,
    resolved_venv: str,
) -> SupplyMount | None:
    if _is_system_path(prefix):
        return None
    validated = _validate_mount_source(str(prefix))
    if pathlib.Path(validated).is_relative_to(pathlib.Path(resolved_venv)):
        return None
    return SupplyMount(
        kind="runtime",
        source_path=validated,
        target_path=validated,
        read_only=True,
    )


def _resolve_venv_base_prefix_mount(resolved_venv: str) -> SupplyMount | None:
    link = _find_venv_python_symlink(pathlib.Path(resolved_venv))
    if link is None:
        return None
    real_py = pathlib.Path(os.path.realpath(str(link)))
    if _is_system_path(real_py):
        return None
    if real_py.parent.name == "bin":
        prefix = real_py.parent.parent
    else:
        prefix = real_py.parent
    return _build_prefix_mount(prefix, resolved_venv)


def _append_venv_mounts(mounts: list[SupplyMount], target_venv: str) -> None:
    resolved_venv = _validate_mount_source(target_venv)
    mounts.append(
        SupplyMount(
            kind="runtime",
            source_path=resolved_venv,
            target_path=resolved_venv,
            read_only=True,
        )
    )
    base_mount = _resolve_venv_base_prefix_mount(resolved_venv)
    if base_mount is not None:
        mounts.append(base_mount)


def _validate_rel_artifact_key(key: str) -> str:
    if not key.strip() or "\x00" in key:
        raise ValueError(f"invalid artifact key: {key}")
    if key.startswith(("/", "~")):
        raise ValueError(f"invalid artifact key: {key}")
    parts = pathlib.Path(key).parts
    if not parts or ".." in parts:
        raise ValueError(f"invalid artifact key: {key}")
    return key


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


def _prepare_slice_root(room_real: str) -> tuple[pathlib.Path, pathlib.Path]:
    room_path = pathlib.Path(room_real)
    slice_root = room_path / "slice"
    if slice_root.is_symlink():
        raise ValueError(f"slice root must not be a symlink: {slice_root}")
    slice_root.mkdir(parents=True, exist_ok=True)
    slice_real = slice_root.resolve()
    if slice_real == room_path or not slice_real.is_relative_to(room_path):
        raise ValueError(f"slice root escapes room_dir: {slice_root}")
    return (slice_root, slice_real)


def _stage_single_artifact(
    slice_root: pathlib.Path,
    slice_real: pathlib.Path,
    key: str,
    content: str,
) -> None:
    _validate_rel_artifact_key(key)
    dest = slice_root / key
    dest_real = dest.resolve()
    if dest_real == slice_real or not dest_real.is_relative_to(slice_real):
        raise ValueError(f"artifact escapes slice root: {key}")
    _write_atomic_file(dest, content)


def _write_data_nodes(
    slice_root: pathlib.Path,
    slice_real: pathlib.Path,
    data_nodes: tuple[str, ...],
) -> None:
    if not data_nodes:
        return
    for node in data_nodes:
        _validate_rel_artifact_key(node)
        if "\n" in node or "\r" in node:
            raise ValueError(f"invalid data node: {node}")
    _stage_single_artifact(
        slice_root,
        slice_real,
        "data_nodes.txt",
        "\n".join(data_nodes) + "\n",
    )


def stage_room_slice(
    room_dir: str,
    role_spec: RoleSpec,
    artifacts: tuple[tuple[str, str], ...],
    data_nodes: tuple[str, ...],
) -> tuple[SupplyMount, ...]:
    room_real = _validate_mount_source(room_dir)
    slice_root, slice_real = _prepare_slice_root(room_real)
    artifact_keys = tuple(k for k, _ in artifacts)
    allowed_keys = set(filter_role_artifacts(role_spec, artifact_keys))
    for key, content in artifacts:
        if key in allowed_keys:
            _stage_single_artifact(slice_root, slice_real, key, content)
    _write_data_nodes(slice_root, slice_real, data_nodes)
    return (
        SupplyMount(
            kind="slice",
            source_path=str(slice_real),
            target_path="/room/slice",
            read_only=True,
        ),
    )


def resolve_runtime_mounts(
    legacy_root: str,
    target_venv: str | None,
    wheelhouse_dir: str | None,
) -> tuple[SupplyMount, ...]:
    resolved_legacy = _validate_mount_source(legacy_root)
    mounts: list[SupplyMount] = [
        SupplyMount(kind="legacy_ro", source_path=resolved_legacy, target_path="/room/legacy", read_only=True)
    ]
    if target_venv:
        _append_venv_mounts(mounts, target_venv)
    if wheelhouse_dir:
        resolved_wh = _validate_mount_source(wheelhouse_dir)
        mounts.append(
            SupplyMount(kind="wheelhouse", source_path=resolved_wh, target_path="/room/wheelhouse", read_only=True)
        )
    return tuple(mounts)
