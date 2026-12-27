# Design Spec: `mount_builder`

## `unit_preamble`
```python
import os
import pathlib
import tempfile

from reharn.core.ir_core import RoleSpec, SupplyMount
from reharn.core.role_contract_core import filter_role_artifacts
```

## Policy & Coding Constraints
- Pure stdlib only; allowed meta imports: `["os", "pathlib", "tempfile", "open"]`.
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Note: Do NOT read environment variables directly (since `allowed_env = []`). Use `pathlib.Path.expanduser()` or path-prefix checks (`..` parts, leading `~`, `/home/`, `/root/`) to guard against host home / traversal paths.

## Helper Functions
- `_validate_rel_artifact_key(key: str) -> str`:
  - Reject empty string, null bytes, leading `/`, leading `~`, or any `..` path component.
  - Raise `ValueError(f"invalid artifact key: {key}")` on violation.
- `_validate_mount_source(path_str: str) -> str`:
  - Reject empty string, null bytes, `..` traversal parts, or raw `~` prefix.
  - Reject resolved path matching `/root` or inside `/home/<user>`? Wait: note that unit tests may run under `tempfile.TemporaryDirectory()` which is under `/tmp/...` or `/working_dir/...`. Reject literal `~` expansion, `..` segments in input, and reject `/root` or `/root/...` or `str(pathlib.Path.home())` only when input equals `Path.home()`. Never reject `/tmp/...` or `/working_dir/...`.
  - Return normalized `os.path.realpath(path_str)`.
- `_write_atomic_file(target: pathlib.Path, content: str) -> None`:
  - Ensure `target.parent.mkdir(parents=True, exist_ok=True)`.
  - Write via `tempfile.NamedTemporaryFile(dir=target.parent, delete=False, mode="w", encoding="utf-8")`, `flush()`, `os.fsync(f.fileno())`, then `os.replace(tmp_name, target)`.

## Function Specifications

### `stage_room_slice(room_dir, role_spec, artifacts, data_nodes)`
- Resolve `slice_root = pathlib.Path(room_dir) / "slice"` and create it (`mkdir(parents=True, exist_ok=True)`).
- Extract `artifact_keys = tuple(k for k, _ in artifacts)`.
- Call `allowed_keys = set(filter_role_artifacts(role_spec, artifact_keys))`.
- For each `(key, content)` in `artifacts`:
  - If `key not in allowed_keys`: skip (NEVER stage denied artifacts such as `test_blind.py` or `decisions.json`).
  - Validate `key` via `_validate_rel_artifact_key(key)`.
  - Target path `dest = slice_root / key`; verify `dest.resolve()` stays strictly inside `slice_root.resolve()` (else raise `ValueError`).
  - Write `content` atomically via `_write_atomic_file(dest, content)`.
- If `data_nodes` is non-empty, validate each node name against traversal and record a `data_nodes.txt` inside `slice_root` (newline-joined).
- Return `(SupplyMount(kind="slice", source_path=str(slice_root.resolve()), target_path="/room/slice", read_only=True),)`.

### `resolve_runtime_mounts(legacy_root, target_venv, wheelhouse_dir)`
- Validate `legacy_root` via `_validate_mount_source(legacy_root)`.
- Append `SupplyMount(kind="legacy_ro", source_path=resolved_legacy, target_path="/room/legacy", read_only=True)`.
- If `target_venv` is not `None` and non-empty:
  - Validate via `_validate_mount_source(target_venv)`.
  - Append `SupplyMount(kind="runtime", source_path=resolved_venv, target_path="/room/venv", read_only=True)`.
- If `wheelhouse_dir` is not `None` and non-empty:
  - Validate via `_validate_mount_source(wheelhouse_dir)`.
  - Append `SupplyMount(kind="wheelhouse", source_path=resolved_wh, target_path="/room/wheelhouse", read_only=True)`.
- Return `tuple(mounts)`. Every returned `SupplyMount` has `read_only=True`.
