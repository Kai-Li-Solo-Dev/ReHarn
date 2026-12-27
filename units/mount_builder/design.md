# Design Spec: `mount_builder`

## `unit_preamble`
```python
import os
import pathlib
import tempfile

from reharn.core.ir_core import RoleSpec, SupplyMount
from reharn.core.role_contract_core import filter_role_artifacts

_SYSTEM_PREFIXES = ("/usr", "/lib", "/lib64", "/bin")
```

## Policy & Coding Constraints
- Pure stdlib only; `allowed_meta_imports = ["os", "pathlib", "tempfile", "open"]`.
- `allowed_env = []`: NEVER read `os.environ` / `os.getenv` directly; use `pathlib.Path.home()` for resolving the host home root.
- Zero `ast.IfExp` anywhere in the module (use explicit `if` / `else` blocks).
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Every returned `SupplyMount` MUST have `read_only=True`.

## Helper Functions
- `_host_home_real() -> str | None`:
  - Return `os.path.realpath(str(pathlib.Path.home()))`, catching `RuntimeError` and returning `None` if no home directory can be determined.
- `_exposes_protected_home(resolved: str) -> bool`:
  - Compute `candidate = pathlib.Path(resolved)`.
  - Return `True` if `pathlib.Path("/root").is_relative_to(candidate)` (rejects `/root` and its ancestor `/`).
  - Compute `home_real = _host_home_real()`; return `True` if `home_real is not None` and `pathlib.Path(home_real).is_relative_to(candidate)` (rejects `$HOME` and every ancestor of `$HOME`, such as `/home` or `/`).
  - Otherwise return `False`.
- `_has_bad_raw_path(path_str: str) -> bool`:
  - Return `True` if `not path_str`, `"\x00" in path_str`, `path_str.startswith("~")`, `path_str.rstrip("/") in ("$HOME", "${HOME}")`, or `".." in pathlib.Path(path_str).parts`.
  - Otherwise return `False`.
- `_validate_mount_source(path_str: str) -> str`:
  - If `_has_bad_raw_path(path_str)` is `True`: raise `ValueError(f"invalid mount source: {path_str}")`.
  - Compute `resolved = os.path.realpath(path_str)`.
  - If `_exposes_protected_home(resolved)` is `True`: raise `ValueError(f"host home root or ancestor forbidden: {path_str}")`.
  - Explicit repo/venv subdirectories strictly beneath `$HOME` (e.g. `$HOME/repos/demo`, `$HOME/repos/demo/.venv`) are ALLOWED because neither `$HOME` nor `/root` is equal to or under them.
  - Return `resolved`.
- `_is_system_path(path: pathlib.Path) -> bool`:
  - Return `True` if `path.is_relative_to(pathlib.Path(prefix))` for any `prefix` in `_SYSTEM_PREFIXES` (`"/usr"`, `"/lib"`, `"/lib64"`, `"/bin"`).
  - Otherwise return `False`.
- `_find_venv_python_symlink(venv_root: pathlib.Path) -> pathlib.Path | None`:
  - Inspect `(venv_root / "bin" / "python", venv_root / "bin" / "python3")` in order.
  - Return the first candidate where `candidate.is_symlink()` is `True`; otherwise return `None`.
- `_build_prefix_mount(prefix: pathlib.Path, resolved_venv: str) -> SupplyMount | None`:
  - If `_is_system_path(prefix)` is `True`: return `None`.
  - Validate `validated = _validate_mount_source(str(prefix))` (fail-closed if prefix equals or is an ancestor of `$HOME` or `/root`, including `/`, `/home`, `/root`, `$HOME`).
  - If `pathlib.Path(validated).is_relative_to(pathlib.Path(resolved_venv))`: return `None` (already covered by the `target_venv` mount; avoid duplicates).
  - Return `SupplyMount(kind="runtime", source_path=validated, target_path=validated, read_only=True)`.
- `_resolve_venv_base_prefix_mount(resolved_venv: str) -> SupplyMount | None`:
  - Call `link = _find_venv_python_symlink(pathlib.Path(resolved_venv))`; if `link is None`, return `None`.
  - Resolve `real_py = pathlib.Path(os.path.realpath(str(link)))`.
  - If `_is_system_path(real_py)` is `True`: return `None`.
  - Compute base Python prefix without `ast.IfExp`: if `real_py.parent.name == "bin"`, `prefix = real_py.parent.parent`; else `prefix = real_py.parent`.
  - Return `_build_prefix_mount(prefix, resolved_venv)`.
- `_append_venv_mounts(mounts: list[SupplyMount], target_venv: str) -> None`:
  - Validate `resolved_venv = _validate_mount_source(target_venv)`.
  - Append `SupplyMount(kind="runtime", source_path=resolved_venv, target_path=resolved_venv, read_only=True)` so virtualenv `pyvenv.cfg` and `bin/python` paths resolve identically inside `bwrap`.
  - Call `base_mount = _resolve_venv_base_prefix_mount(resolved_venv)`.
  - If `base_mount is not None`: append `base_mount`.
- `_validate_rel_artifact_key(key: str) -> str`:
  - Reject empty string or `"\x00" in key` with `ValueError`.
  - Reject leading `"/"` or `"~"` with `ValueError`.
  - Compute `parts = pathlib.Path(key).parts`; reject `not parts` (e.g. `"."`) or `".." in parts` with `ValueError`.
  - Return `key`.
- `_write_atomic_file(target: pathlib.Path, content: str) -> None`:
  - Ensure `target.parent.mkdir(parents=True, exist_ok=True)`.
  - Write via `tempfile.NamedTemporaryFile(dir=target.parent, delete=False, mode="w", encoding="utf-8")`, `write(content)`, `flush()`, `os.fsync(f.fileno())`, then `os.replace(tmp_name, target)`.
- `_prepare_slice_root(room_real: str) -> tuple[pathlib.Path, pathlib.Path]`:
  - Compute `room_path = pathlib.Path(room_real)` and `slice_root = room_path / "slice"`.
  - If `slice_root.is_symlink()`: raise `ValueError(f"slice root must not be a symlink: {slice_root}")`.
  - Create directory via `slice_root.mkdir(parents=True, exist_ok=True)` and resolve `slice_real = slice_root.resolve()`.
  - If `slice_real == room_path` or `not slice_real.is_relative_to(room_path)`: raise `ValueError(f"slice root escapes room_dir: {slice_root}")`.
  - Return `(slice_root, slice_real)`.
- `_stage_single_artifact(slice_root: pathlib.Path, slice_real: pathlib.Path, key: str, content: str) -> None`:
  - Validate `key` via `_validate_rel_artifact_key(key)`.
  - Compute `dest = slice_root / key` and `dest_real = dest.resolve()`.
  - If `dest_real == slice_real` or `not dest_real.is_relative_to(slice_real)`: raise `ValueError(f"artifact escapes slice root: {key}")`.
  - Call `_write_atomic_file(dest, content)`.
- `_write_data_nodes(slice_root: pathlib.Path, slice_real: pathlib.Path, data_nodes: tuple[str, ...]) -> None`:
  - If `not data_nodes`: return.
  - For each `node` in `data_nodes`: validate via `_validate_rel_artifact_key(node)` and reject `"\n" in node` or `"\r" in node` with `ValueError`.
  - Stage `"data_nodes.txt"` with `"\n".join(data_nodes) + "\n"` via `_stage_single_artifact`.

## Function Specifications

### `stage_room_slice(room_dir: str, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], data_nodes: tuple[str, ...]) -> tuple[SupplyMount, ...]`
- Validate `room_real = _validate_mount_source(room_dir)`.
- Call `slice_root, slice_real = _prepare_slice_root(room_real)` (rejects pre-existing `room_dir/slice` symlinks and guarantees `slice_real` is strictly inside `room_real`).
- Extract `artifact_keys = tuple(k for k, _ in artifacts)` and `allowed_keys = set(filter_role_artifacts(role_spec, artifact_keys))`.
- For each `(key, content)` in `artifacts`:
  - If `key in allowed_keys`: call `_stage_single_artifact(slice_root, slice_real, key, content)`.
  - Denied artifacts (such as `test_blind.py` or `decisions.json`) are skipped and NEVER written.
- Call `_write_data_nodes(slice_root, slice_real, data_nodes)`.
- Return `(SupplyMount(kind="slice", source_path=str(slice_real), target_path="/room/slice", read_only=True),)`.

### `resolve_runtime_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]`
- Validate `resolved_legacy = _validate_mount_source(legacy_root)`.
- Initialize `mounts: list[SupplyMount] = [SupplyMount(kind="legacy_ro", source_path=resolved_legacy, target_path="/room/legacy", read_only=True)]`.
- If `target_venv`:
  - Call `_append_venv_mounts(mounts, target_venv)` (emits read-only `runtime` mount binding `resolved_venv -> resolved_venv`, plus read-only `runtime` mount binding `base_prefix -> base_prefix` whenever `target_venv/bin/python` or `python3` is a symlink resolving outside `/usr`, `/lib`, `/lib64`, `/bin` and outside `resolved_venv`).
- If `wheelhouse_dir`:
  - Validate `resolved_wh = _validate_mount_source(wheelhouse_dir)`.
  - Append `SupplyMount(kind="wheelhouse", source_path=resolved_wh, target_path="/room/wheelhouse", read_only=True)`.
- Return `tuple(mounts)`. Every returned `SupplyMount` has `read_only=True`.
