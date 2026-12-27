# Design: `repo_io` (`reharn/units/repo_io.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp` (no ternary `a if cond else b` expressions anywhere).
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Allowed meta imports: `os`, `pathlib`, `shutil`, `tempfile`, `open` (plus non-controlled stdlib such as `difflib`, `fnmatch`, `json`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `reharn.core.ir_core` (`PatchApplyResult`, `RepoCutPlan`, `RepoSnapshot`, `compute_fingerprint`).
- Allowed env read: `os.environ.get("REHARN_CONFIG")` only (static literal key).

## Internal Constants

- `_DENY_PATTERNS`: `(".env", ".env.*", "*.pem", "*.key", "*.p12", ".git/**", ".reharn/**", "**/test_blind.py", "**/decisions.json")`
- `_CONFIG_FILENAME = "reharn.toml"`
- `_ALLOWED_PATCH_SCOPES = frozenset({"adapt", "reconstruct"})`
- `_SNAPSHOT_SKIP_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "build", "dist", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".reharn", "node_modules"})`

## Helper Decomposition Plan

Keep each helper small (`<= 25` lines, `cc <= 6`, `nesting <= 3`):

1. `_is_denied(rel_posix: str) -> bool`:
   - Normalize backslashes to `/`, strip leading `./`.
   - Check each segment and full relative path via `fnmatch.fnmatch` against `_DENY_PATTERNS`.
   - Also reject exact basename matches for `.env`, `test_blind.py`, `decisions.json`, and top-level `.git` / `.reharn` path components.
2. `_resolve_within(root_real: str, rel_path: str) -> str`:
   - Reject empty strings, NUL bytes, absolute paths, and `..` path components with `ValueError`.
   - Join `root_real` + `rel_path`, resolve with `os.path.realpath`.
   - Assert `os.path.commonpath([root_real, candidate]) == root_real` (else raise `ValueError("path escape")`).
   - Return `candidate`.
3. `_check_disjoint(paths: tuple[str, str, str]) -> tuple[str, str, str]`:
   - Compute `real = tuple(os.path.realpath(p) for p in paths)`.
   - For every distinct pair `(a, b)`, raise `ValueError("roots must be disjoint")` if `os.path.commonpath([a, b]) in (a, b)`.
   - Return `real`.
4. `_assert_safe_legacy_entry(legacy_real: str, full_path: str) -> None`:
   - If `not os.path.islink(full_path)`, return immediately.
   - Resolve `target = os.path.realpath(full_path)`.
   - If `os.path.commonpath([legacy_real, target]) != legacy_real`, raise `ValueError("out-of-tree symlink in legacy_root")`.
5. `_filter_legacy_dirs(legacy_real: str, dirpath: str, dirnames: list[str]) -> list[str]`:
   - Iterate `sorted(dirnames)`.
   - Skip any `name` in `_SNAPSHOT_SKIP_DIRS` (exact directory-name match; do not descend into or symlink-check skipped dirs so e.g. `.venv/bin/python` symlinks do not break scanning).
   - For every remaining directory name, call `_assert_safe_legacy_entry(legacy_real, os.path.join(dirpath, name))` and append to `kept`.
   - Return `kept`.
6. `_walk_legacy_files(legacy_real: str) -> tuple[str, ...]`:
   - Walk `legacy_real` with `os.walk(legacy_real, followlinks=False)`.
   - At each directory level, prune in-place via `dirnames[:] = _filter_legacy_dirs(legacy_real, dirpath, dirnames)` so top-level and nested `.git`, `.venv`, `venv`, `__pycache__`, `build`, `dist`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.reharn`, and `node_modules` directories are never traversed.
   - For every file in `sorted(filenames)`, call `_assert_safe_legacy_entry(legacy_real, full_path)` (rejecting out-of-tree symlinks in scanned directories) and append POSIX relative path `os.path.relpath(full_path, legacy_real).replace(os.sep, "/")`.
   - Return `tuple(sorted(collected))`.
7. `_write_atomic_bytes(target_path: str, data: bytes, mode_src: str | None = None) -> None`:
   - Resolve `parent = os.path.dirname(os.path.abspath(target_path))` and call `os.makedirs(parent, exist_ok=True)`.
   - Open a temp file in `parent` via `tempfile.NamedTemporaryFile(mode="wb", dir=parent, delete=False)`, write `data`, `flush()`, `os.fsync(tmp.fileno())`, and close.
   - If `mode_src is not None`, copy permission bits via `shutil.copymode(mode_src, tmp_name)`.
   - Atomically commit with `os.replace(tmp_name, target_path)`.
   - On exception, unlink `tmp_name` if it exists and re-raise.
8. `_copy_legacy_tree(legacy_real: str, target_real: str, rel_files: tuple[str, ...]) -> None`:
   - Ensure `target_real` exists via `os.makedirs(target_real, exist_ok=True)`.
   - For each `rel` in `rel_files`, read raw bytes from `legacy_real/<rel>` and write to `target_real/<rel>` via `_write_atomic_bytes(dst, data, mode_src=src)` (all writes use atomic temp-file + `fsync` + `os.replace`, preserving mode via `shutil.copymode`).
   - Never modify `legacy_real`.
9. `_cut_scope_map(cut_plan: RepoCutPlan) -> dict[str, str]`:
   - Map normalized POSIX `entry.path` -> `entry.cut_scope`.
10. `_validate_overlay_entries(overlay_real: str, scope_map: dict[str, str]) -> tuple[str, ...]`:
   - Walk `overlay_real` with `followlinks=False`.
   - For every symlink (file or dir), resolve `os.path.realpath` and raise `ValueError("symlink escape in overlay_root")` if outside `overlay_real` or if it is a symlink at all (reject symlink escapes strictly).
   - Collect relative POSIX file paths; for every file check `scope_map.get(rel)` is in `_ALLOWED_PATCH_SCOPES` (`"adapt"` or `"reconstruct"`), otherwise raise `ValueError`.
   - Return sorted tuple of relative paths.
11. `_unified_diff_for_file(legacy_real: str, target_real: str, rel: str) -> str`:
   - Read old text from `legacy_real/<rel>` if present (else `""`), new text from `target_real/<rel>`.
   - Use `difflib.unified_diff` with `fromfile=f"a/{rel}"`, `tofile=f"b/{rel}"`.
12. `_apply_overlay_files(legacy_real: str, overlay_real: str, target_real: str, overlay_files: tuple[str, ...]) -> str`:
   - For each `rel` in `overlay_files`, read raw bytes from `overlay_real/<rel>`, atomically write into `target_real/<rel>` via `_write_atomic_bytes(dst, data, mode_src=src)`, and append `_unified_diff_for_file(legacy_real, target_real, rel)` to `diff_parts`.
   - Return `"".join(diff_parts)`.

## Function Specifications

### `load_config_text(repo_root: str) -> str`
- Check `os.environ.get("REHARN_CONFIG")`. If set and non-empty, read UTF-8 text from that exact path (raise `FileNotFoundError` if missing).
- Otherwise resolve `<repo_root>/reharn.toml` via `_resolve_within(os.path.realpath(repo_root), _CONFIG_FILENAME)` and read UTF-8 text.

### `read_repo_snapshot(repo_root: str, expected_map_fp: str | None) -> RepoSnapshot`
- Resolve `root_real = os.path.realpath(repo_root)`.
- Collect all safe relative files via `_walk_legacy_files(root_real)`, which excludes all directories in `_SNAPSHOT_SKIP_DIRS` (`.git`, `.venv`, `venv`, `__pycache__`, `build`, `dist`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.reharn`, `node_modules`) at top level and nested depths while still rejecting out-of-tree symlinks in scanned directories.
- Read UTF-8 text for each file (skip or replace invalid UTF-8 cleanly only for non-text files; compute SHA-256 fingerprint via `compute_fingerprint(raw_bytes)`).
- Compute `map_fp` from `structure_map.md` bytes if present (else `""`). If `expected_map_fp is not None` and `map_fp != expected_map_fp`, raise `ValueError("map_fp mismatch")`.
- Return `RepoSnapshot(repo_root=root_real, map_fp=map_fp, files=tuple(files), file_hashes=tuple(hashes))`.

### `list_repo_tree_bounded(repo_root: str, rel_dir: str, max_entries: int) -> tuple[str, ...]`
- Validate `max_entries > 0` (raise `ValueError` otherwise).
- Resolve `root_real = os.path.realpath(repo_root)`. If `rel_dir` is `""` or `"."`, use `root_real`, else `_resolve_within(root_real, rel_dir)`.
- Reject if `rel_dir` matches `_is_denied`.
- Walk without following symlinks; skip any entry matching `_is_denied` or any symlink whose `realpath` escapes `root_real`.
- Sort entries deterministically and return at most `max_entries` POSIX relative paths.

### `read_repo_file_bounded(repo_root: str, rel_path: str, max_bytes: int) -> str`
- Validate `max_bytes > 0` (raise `ValueError` otherwise).
- Check `_is_denied(rel_path)` -> raise `PermissionError` or `ValueError("denied path")`.
- Resolve via `_resolve_within(os.path.realpath(repo_root), rel_path)`.
- Re-check `_is_denied` on the relative path from `root_real` to the resolved `realpath` (blocks symlink-to-`.env` escapes).
- Open binary, read `max_bytes + 1` bytes; if length exceeds `max_bytes`, raise `ValueError("file exceeds max_bytes")`.
- Decode UTF-8 and return string.

### `write_atomic_text(target_path: str, content: str) -> None`
- Encode `content` as UTF-8 bytes and delegate to `_write_atomic_bytes(target_path, content.encode("utf-8"))` (atomic temp-file + `fsync` + `os.replace`, unlinking temp file safely on exception).

### `apply_overlay_as_patch(legacy_root: str, overlay_root: str, target_root: str, cut_plan: RepoCutPlan) -> PatchApplyResult`
- Validate disjointness via `_check_disjoint((legacy_root, overlay_root, target_root))`.
- Walk `legacy_real` via `_walk_legacy_files` (excludes `_SNAPSHOT_SKIP_DIRS` so `.git`, `.venv`, `venv`, `__pycache__`, `build`, `dist`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.reharn`, and `node_modules` are never copied to `target_root`, while still rejecting out-of-tree symlinks in scanned directories of `legacy_root`).
- Validate `overlay_real` entries via `_validate_overlay_entries` (rejects symlink escapes and any path not classified `adapt`/`reconstruct` in `cut_plan`).
- If `target_real` already exists and is non-empty, fail closed by raising `FileExistsError` (never mutate `legacy_real`).
- Copy `legacy_real` files into `target_real` via `_copy_legacy_tree` (using `_write_atomic_bytes` for every file).
- Apply overlay files and collect unified diffs via `diff_text = _apply_overlay_files(legacy_real, overlay_real, target_real, overlay_files)` (using `_write_atomic_bytes` for every file).
- Verify every `(path, expected_hash)` in `cut_plan.preserve_hashes` matches SHA-256 of `target_real/<path>`. Set `preserve_verified = True` iff all match (raise or return `preserve_verified=False` on mismatch).
- Return `PatchApplyResult(target_root=target_real, applied_files=overlay_files, preserve_verified=preserve_verified, diff_text=diff_text)`.

### `write_build_manifest(manifest_path: str, file_hashes: tuple[tuple[str, str], ...], baseline_fp: str) -> None`
- Build canonical dict `{"baseline_fp": baseline_fp, "files": dict(sorted(file_hashes))}`.
- Serialize with `json.dumps(payload, indent=2, sort_keys=True) + "\n"`.
- Write via `write_atomic_text(manifest_path, text)`.
