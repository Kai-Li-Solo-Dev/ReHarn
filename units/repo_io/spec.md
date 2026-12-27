# Unit Spec: `repo_io`

- **unit_id**: `repo_io`
- **order**: `15`
- **file**: `reharn/units/repo_io.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core"]`
- **allowed_env**: `["REHARN_CONFIG"]`
- **allowed_meta_imports**: `["os", "pathlib", "shutil", "tempfile", "open"]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-01`, `SPEC-REHARN-03`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility

Manage dual-tree file I/O: read-only `legacy_root` snapshots and bounded denylist-filtered AI reads, atomic writes to staged overlay and `units/`, applying sealed overlay as a clean patch onto a fresh copy of `legacy_root` -> `target_root` with unified diff generation, and writing `.build_manifest.json`.

## Invariants

1. Never mutates `legacy_root` under any code path; `apply_overlay_as_patch` verifies `realpath` disjointness of `legacy_root`, `overlay_root`, and `target_root`, rejects symlink escapes in `overlay_root` (and out-of-tree symlinks in `legacy_root`), and writes only paths classified as `adapt` or `reconstruct` in `cut_plan`.
2. `read_repo_snapshot` skips `.git`, `.venv`, `venv`, `__pycache__`, `build`, `dist`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.reharn`, and `node_modules`.
3. All writes use atomic temp-file + `fsync` + `os.replace`.
4. `list_repo_tree_bounded` and `read_repo_file_bounded` enforce denylist (`.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `.git/**`, `.reharn/**`, `**/test_blind.py`, `**/decisions.json`), symlink-escape rejection, and hard entry/byte caps.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def load_config_text(repo_root: str) -> str:
def read_repo_snapshot(repo_root: str, expected_map_fp: str | None) -> RepoSnapshot:
def list_repo_tree_bounded(repo_root: str, rel_dir: str, max_entries: int) -> tuple[str, ...]:
def read_repo_file_bounded(repo_root: str, rel_path: str, max_bytes: int) -> str:
def write_atomic_text(target_path: str, content: str) -> None:
def apply_overlay_as_patch(legacy_root: str, overlay_root: str, target_root: str, cut_plan: RepoCutPlan) -> PatchApplyResult:
def write_build_manifest(manifest_path: str, file_hashes: tuple[tuple[str, str], ...], baseline_fp: str) -> None:
```
