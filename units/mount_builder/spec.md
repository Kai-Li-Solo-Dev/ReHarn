# Unit Contract: `mount_builder`

- **unit_id**: `mount_builder`
- **order**: `12`
- **file**: `reharn/adapters/sandbox/mount_builder.py`
- **zone**: `adapter_sandbox`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "role_contract_core"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `["os", "pathlib", "tempfile", "open"]`
- **complexity ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec links**: `SPEC-REHARN-01`, `SPEC-REHARN-05`, `SPEC-REHARN-09`

## Responsibility
Stage read-only room slice artifacts (calling `role_contract_core.filter_role_artifacts`) and resolve read-only `legacy_root`, `target_venv` (plus its resolved base Python prefix when symlinked outside system dirs), and `wheelhouse` `SupplyMount`s.

## Invariants
1. Every staged slice, `legacy_root`, and runtime mount is strictly `read_only=True`.
2. Never stages any key in `role_spec.denied_artifacts` (always filters via `role_contract_core.filter_role_artifacts`).
3. Rejects host home root (`~`, `$HOME`, `/root`) or path traversal (`..`, absolute artifact keys, escaping symlinks) by raising `ValueError`, while allowing explicit repo/venv subdirectories; when `target_venv` is set, also resolves the realpath base Python prefix of `target_venv/bin/python` as a read-only `runtime` mount when outside `/usr`, `/lib`, `/lib64`, `/bin`.
4. Pure stdlib Python `>=3.11`, zero `ast.IfExp`, every function `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def stage_room_slice(room_dir: str, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], data_nodes: tuple[str, ...]) -> tuple[SupplyMount, ...]:
def resolve_runtime_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]:
```
