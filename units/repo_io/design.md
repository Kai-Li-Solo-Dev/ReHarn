# Design: `repo_io` (`reharn/units/repo_io.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp` (no ternary `a if cond else b` expressions anywhere).
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Strict load purity (no module-level I/O, env reads, or side effects).
- Allowed meta imports: `os`, `pathlib`, `shutil`, `tempfile`, `open` (plus non-controlled stdlib such as `difflib`, `fnmatch`, `io`, `json`, `tokenize`, `warnings`; use `io.BytesIO` only, never `io.open`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `reharn.core.ir_core` (`PatchApplyResult`, `RepoCutPlan`, `RepoSnapshot`, `compute_fingerprint`).
- Allowed env read: `os.environ.get("REHARN_CONFIG")` only (static literal key).
- Preserve `RepoSnapshot` dataclass fields untouched (owned by preserved `ir_core`).

## Public Signatures

```python
def load_config_text(repo_root: str) -> str: ...
def read_repo_snapshot(repo_root: str, expected_map_fp: str | None) -> RepoSnapshot: ...
def list_repo_tree_bounded(repo_root: str, rel_dir: str, max_entries: int) -> tuple[str, ...]: ...
def read_repo_file_bounded(repo_root: str, rel_path: str, max_bytes: int) -> str: ...
def write_atomic_text(target_path: str, content: str) -> None: ...
def apply_overlay_as_patch(legacy_root: str, overlay_root: str, target_root: str, cut_plan: RepoCutPlan) -> PatchApplyResult: ...
def write_build_manifest(manifest_path: str, file_hashes: tuple[tuple[str, str], ...], baseline_fp: str) -> None: ...
```

## Internal Constants

- `_DENY_PATTERNS`: `(".env", ".env.*", "*.pem", "*.key", "*.p12", ".git/**", ".reharn/**", "**/test_blind.py", "**/decisions.json")`
- `_DENY_DIR_NAMES = frozenset({".git", ".reharn", ".env", "test_blind.py", "decisions.json"})`
- `_CONFIG_FILENAME = "reharn.toml"`
- `_ALLOWED_PATCH_SCOPES = frozenset({"adapt", "reconstruct"})`
- `_SNAPSHOT_SKIP_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "build", "dist", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".reharn", "node_modules", ".tox", ".nox", ".eggs", "htmlcov", ".hg", ".svn"})`

## Helper Decomposition Plan

Keep each helper small (`<= 25` lines, `cc <= 6`, `nesting <= 3`, `0 ast.IfExp`):

1. `_is_denied_dir(dirname: str) -> bool`:
   - Return `True` if `dirname in _DENY_DIR_NAMES` (`.git`, `.reharn`, `.env`, `test_blind.py`, `decisions.json`) or `dirname.startswith(".env.")`; otherwise return `False`.
   - File-extension patterns (`*.pem`, `*.key`, `*.p12`) apply ONLY to files, NOT directory names, so directories like `certs.key/` are allowed (`certs.key/readme.txt` is listed and readable) while `.git`, `.reharn`, `.env`, `.env.*`, `test_blind.py`, and `decisions.json` are blocked at any depth (e.g., `sub/.git` and `sub/.git/config`).
2. `_is_denied_parts(parts: list[str]) -> bool` & `_is_denied(rel_posix: str) -> bool`:
   - Normalize backslashes to `/`, strip leading `./`.
   - Check full normalized relative path via `_matches_any_pattern(norm)` (`fnmatch.fnmatch` against `_DENY_PATTERNS`).
   - Split into non-empty path components `parts = [p for p in norm.split("/") if p]`; if empty, return `False`.
   - In `_is_denied_parts(parts)`: return `True` if `any(_is_denied_dir(p) for p in parts)`, otherwise return `_matches_any_pattern(parts[-1])` (file patterns such as `*.key`/`*.pem`/`*.p12` apply only to `parts[-1]`).
   - Guarantees consistent enforcement across `list_repo_tree_bounded` (both directory pruning and direct `rel_dir="sub/.git"` calls) and `read_repo_file_bounded` (direct `rel_path="sub/.git/config"` calls), while still allowing `certs.key/readme.txt`.
3. `_resolve_within(root_real: str, rel_path: str) -> str`:
   - Reject empty strings, NUL bytes, absolute paths, and `..` path components with `ValueError`.
   - Join `root_real` + `rel_path`, resolve with `os.path.realpath`.
   - Assert `os.path.commonpath([root_real, candidate]) == root_real` (else raise `ValueError("path escape")`).
   - Return `candidate`.
4. `_check_disjoint(paths: tuple[str, str, str]) -> tuple[str, str, str]`:
   - Compute `real = (os.path.realpath(paths[0]), os.path.realpath(paths[1]), os.path.realpath(paths[2]))`.
   - For every distinct pair `(a, b)`, raise `ValueError("roots must be disjoint")` if `os.path.commonpath([a, b]) in (a, b)`.
   - Return `real`.
5. `_is_safe_legacy_entry(legacy_real: str, full_path: str) -> bool`:
   - If `not os.path.islink(full_path)`, return `True`.
   - If `not os.path.exists(full_path)` (dangling/broken symlink): compute `rel = os.path.relpath(full_path, legacy_real).replace(os.sep, "/")`, record it via `warnings.warn(f"Skipping dangling symlink: {rel}", UserWarning, stacklevel=2)`, and return `False` so the caller skips it gracefully without raising `FileNotFoundError` or `ValueError`.
   - Otherwise (valid symlink), resolve `target = os.path.realpath(full_path)`.
   - If `os.path.commonpath([legacy_real, target]) != legacy_real`, raise `ValueError("out-of-tree symlink in legacy_root")`.
   - Return `True`.
6. `_filter_legacy_dirs(legacy_real: str, dirpath: str, dirnames: list[str]) -> list[str]`:
   - Iterate `sorted(dirnames)`.
   - Skip any `name` in `_SNAPSHOT_SKIP_DIRS` (exact directory-name match; do not descend into or symlink-check skipped dirs so e.g. `.venv/bin/python` or `.tox/py311/bin/python` symlinks do not break scanning).
   - For every remaining directory name, call `_is_safe_legacy_entry(legacy_real, os.path.join(dirpath, name))`; if `False` (dangling symlink, already recorded via `warnings.warn`), skip it; if valid out-of-tree symlink, `ValueError` propagates; otherwise append `name` to `kept`.
   - Return `kept`.
7. `_collect_dir_files(legacy_real: str, dirpath: str, filenames: list[str]) -> list[str]`:
   - Iterate `sorted(filenames)`.
   - For each `fname`, build `full_path = os.path.join(dirpath, fname)` and call `_is_safe_legacy_entry(legacy_real, full_path)`.
   - Skip entries where `_is_safe_legacy_entry` returns `False` (dangling symlinks, already recorded via `warnings.warn`); let `ValueError` propagate for valid out-of-tree symlinks.
   - Append POSIX relative path `os.path.relpath(full_path, legacy_real).replace(os.sep, "/")`.
   - Return collected list for this directory.
8. `_walk_legacy_files(legacy_real: str) -> tuple[str, ...]`:
   - Walk `legacy_real` with `os.walk(legacy_real, followlinks=False)`.
   - At each directory level, prune in-place via `dirnames[:] = _filter_legacy_dirs(legacy_real, dirpath, dirnames)` so top-level and nested directories in `_SNAPSHOT_SKIP_DIRS` (`.git`, `.venv`, `venv`, `__pycache__`, `build`, `dist`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.reharn`, `node_modules`, `.tox`, `.nox`, `.eggs`, `htmlcov`, `.hg`, `.svn`) are never traversed.
   - Extend `collected` with `_collect_dir_files(legacy_real, dirpath, filenames)`.
   - Return `tuple(sorted(collected))`.
9. `_decode_python_text(rel: str, raw: bytes) -> str`:
   - If `b"\x00" in raw`, raise `ValueError(f"binary NUL byte in Python file: {rel}")`.
   - Honor PEP 263 encoding cookies via stdlib `encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)` and decode via `raw.decode(encoding)`.
   - Catch `(SyntaxError, LookupError, UnicodeDecodeError) as exc` and raise `ValueError(f"invalid encoding in Python file: {rel}") from exc`.
   - Ensures valid PEP 263 `.py` files (e.g. `# -*- coding: latin-1 -*-`) decode cleanly, while undeclared invalid UTF-8 bytes or corrupted `.py` files still fail closed with `ValueError` and are never silently treated as empty strings.
10. `_decode_snapshot_text(rel: str, raw: bytes) -> str`:
   - If `rel.endswith(".py")`, delegate to `_decode_python_text(rel, raw)`.
   - If `b"\x00" in raw`, return `""` immediately without attempting UTF-8 decoding.
   - Otherwise try `return raw.decode("utf-8")`; on `UnicodeDecodeError`, return `""` (no wasteful `errors="replace"` decoding for binary/non-UTF-8 assets).
11. `_read_file_hash_and_text(full_path: str, rel: str) -> tuple[str, str]`:
   - Read raw bytes from `full_path`.
   - Compute exact SHA-256 digest via `compute_fingerprint(raw)`.
   - Decode text via `_decode_snapshot_text(rel, raw)`.
   - Return `(digest, text)`.
12. `_is_safe_listed_entry(root_real: str, full_path: str) -> tuple[bool, str]`:
   - If `os.path.islink(full_path)`:
     - Resolve `resolved = os.path.realpath(full_path)`.
     - If `os.path.commonpath([root_real, resolved]) != root_real`, return `(False, "")`.
     - Compute `rel_resolved = _normalize_rel(os.path.relpath(resolved, root_real))`; if `_is_denied(rel_resolved)`, return `(False, "")` (blocks symlinks pointing to in-repo denied files such as `env_alias.txt -> .env`).
   - Compute `rel = _normalize_rel(os.path.relpath(full_path, root_real))`; if `_is_denied(rel)`, return `(False, "")`.
   - Return `(True, rel)`.
13. `_collect_bounded_entries(root_real: str, start_dir: str, max_entries: int) -> tuple[str, ...]`:
   - Walk `start_dir` with `os.walk(start_dir, followlinks=False)`.
   - Prune directories in-place via `dirnames[:] = _filter_listed_dirs(dirnames)` (excluding any `_is_denied_dir(d)`).
   - Filter every file via `_is_safe_listed_entry(root_real, os.path.join(cur_root, fname))`.
   - Sort collected POSIX relative paths and return `tuple(found[:max_entries])`.
14. `_write_atomic_bytes(target_path: str, data: bytes, mode_src: str | None = None) -> None`:
   - Resolve `parent = os.path.dirname(os.path.abspath(target_path))` and call `os.makedirs(parent, exist_ok=True)`.
   - Open a temp file in `parent` via `tempfile.NamedTemporaryFile(mode="wb", dir=parent, delete=False)`, write `data`, `flush()`, `os.fsync(tmp.fileno())`, and close.
   - If `mode_src is not None`, copy permission bits via `shutil.copymode(mode_src, tmp_name)`.
   - Atomically commit with `os.replace(tmp_name, target_path)`.
   - On exception, unlink `tmp_name` if it exists and re-raise.
15. `_copy_legacy_tree(legacy_real: str, target_real: str, rel_files: tuple[str, ...]) -> None`:
   - Ensure `target_real` exists via `os.makedirs(target_real, exist_ok=True)`.
   - For each `rel` in `rel_files`, read raw bytes from `legacy_real/<rel>` and write to `target_real/<rel>` via `_write_atomic_bytes(dst, data, mode_src=src)` (all writes use atomic temp-file + `fsync` + `os.replace`, preserving mode via `shutil.copymode`).
   - Never modify `legacy_real`.
16. `_cut_scope_map(cut_plan: RepoCutPlan) -> dict[str, str]`:
   - Map normalized POSIX `entry.path` -> `entry.cut_scope`.
17. `_validate_overlay_entries(overlay_real: str, scope_map: dict[str, str]) -> tuple[str, ...]`:
   - Walk `overlay_real` with `followlinks=False`.
   - Reject ANY symlink (file or dir, valid or dangling) in `overlay_root` with `ValueError("symlink escape in overlay_root")`.
   - Collect relative POSIX file paths; for every file check `scope_map.get(rel)` is in `_ALLOWED_PATCH_SCOPES` (`"adapt"` or `"reconstruct"`), otherwise raise `ValueError`.
   - Return sorted tuple of relative paths.
18. `_unified_diff_for_file(legacy_real: str, target_real: str, rel: str) -> str`:
   - Read old text from `legacy_real/<rel>` if present (else `""`), new text from `target_real/<rel>`.
   - Use `difflib.unified_diff` with `fromfile=f"a/{rel}"`, `tofile=f"b/{rel}"`.
19. `_apply_overlay_files(legacy_real: str, overlay_real: str, target_real: str, overlay_files: tuple[str, ...]) -> str`:
   - For each `rel` in `overlay_files`, read raw bytes from `overlay_real/<rel>`, atomically write into `target_real/<rel>` via `_write_atomic_bytes(dst, data, mode_src=src)`, and append `_unified_diff_for_file(legacy_real, target_real, rel)` to `diff_parts`.
   - Return `"".join(diff_parts)`.
20. `_build_preserve_hash_map(cut_plan: RepoCutPlan) -> dict[str, str]` (H5):
   - Build a normalized `dict[str, str]` mapping `_normalize_rel(rel_path)` -> `expected_hash` from `cut_plan.preserve_hashes`.
21. `_all_preserve_entries_hashed(cut_plan: RepoCutPlan, hash_map: dict[str, str]) -> bool` (H5):
   - Iterate over `entry` in `cut_plan.entries`; skip entries whose `entry.cut_scope != "preserve"`.
   - Look up `expected = hash_map.get(_normalize_rel(entry.path), "")`.
   - If `not expected.strip()` (missing from `preserve_hashes`, empty string, or whitespace-only), fail closed and return `False`.
   - Return `True` if every `preserve` entry has a non-empty expected hash.
22. `_verify_single_preserve_hash(target_real: str, rel_path: str, expected_hash: str) -> bool` (H5):
   - If `not expected_hash.strip()`, return `False`.
   - Build `full = os.path.join(target_real, _normalize_rel(rel_path))`.
   - If `not os.path.isfile(full)`, return `False`.
   - Read raw bytes from `full`, compute `actual = compute_fingerprint(raw)`, and return `actual == expected_hash`.
23. `_verify_preserve_entries(target_real: str, cut_plan: RepoCutPlan) -> bool` (H5):
   - Build `hash_map = _build_preserve_hash_map(cut_plan)`.
   - If `not _all_preserve_entries_hashed(cut_plan, hash_map)`, return `False` (fail-closed completeness check).
   - For every `(rel_path, expected_hash)` in `cut_plan.preserve_hashes`, call `_verify_single_preserve_hash(target_real, rel_path, expected_hash)`; if any returns `False`, return `False`.
   - Return `True` iff all `preserve` entries have non-empty hashes AND all `preserve_hashes` match the files on disk under `target_real`.

## Function Specifications

### `load_config_text(repo_root: str) -> str`
- Check `os.environ.get("REHARN_CONFIG")`. If set and non-empty, read UTF-8 text from that exact path (raise `FileNotFoundError` if missing).
- Otherwise resolve `<repo_root>/reharn.toml` via `_resolve_within(os.path.realpath(repo_root), _CONFIG_FILENAME)` and read UTF-8 text.

### `read_repo_snapshot(repo_root: str, expected_map_fp: str | None) -> RepoSnapshot`
- Resolve `root_real = os.path.realpath(repo_root)`.
- Collect all safe relative files via `_walk_legacy_files(root_real)`:
  - Excludes all directories in `_SNAPSHOT_SKIP_DIRS` (`.git`, `.venv`, `venv`, `__pycache__`, `build`, `dist`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.reharn`, `node_modules`, `.tox`, `.nox`, `.eggs`, `htmlcov`, `.hg`, `.svn`) at top level and nested depths.
  - Skips dangling (broken) symlinks (`os.path.islink(p) and not os.path.exists(p)`) gracefully without aborting, recording each skipped dangling symlink via `warnings.warn(f"Skipping dangling symlink: {rel}", UserWarning, stacklevel=2)`.
  - Still raises `ValueError` for any valid out-of-tree symlink in scanned directories.
- For each collected `rel`, call `_read_file_hash_and_text(os.path.join(root_real, rel), rel)`:
  - Binary files (containing NUL bytes or non-UTF-8 non-`.py` files) retain `(rel, "")` in `files` and exact SHA-256 hash in `file_hashes` without wasteful `errors="replace"` decoding.
  - `.py` files honor PEP 263 encoding declarations via `tokenize.detect_encoding(io.BytesIO(raw).readline)`, while `.py` files with NUL bytes, undeclared invalid UTF-8 bytes, or invalid encoding cookies fail closed by raising `ValueError`.
- Compute `map_fp` from `structure_map.md` digest if present (else `""`). If `expected_map_fp is not None` and `map_fp != expected_map_fp`, raise `ValueError("map_fp mismatch")`.
- Return `RepoSnapshot(repo_root=root_real, map_fp=map_fp, files=tuple(files), file_hashes=tuple(hashes))`.

### `list_repo_tree_bounded(repo_root: str, rel_dir: str, max_entries: int) -> tuple[str, ...]`
- Validate `max_entries > 0` (raise `ValueError` otherwise).
- Resolve `root_real = os.path.realpath(repo_root)`. If `rel_dir` is `""` or `"."`, use `root_real`, else reject with `ValueError("denied path")` if `_is_denied(rel_dir)` (blocking nested denied dirs such as `sub/.git`) and resolve via `_resolve_within(root_real, rel_dir)`.
- Delegate to `_collect_bounded_entries(root_real, start_dir, max_entries)`:
  - Prune directories at any depth using `_is_denied_dir(d)` (prunes `.git`, `.reharn`, `.env`, `test_blind.py`, `decisions.json`, and `.env.*` directories so nested `sub/.git/config` is excluded, while `*.pem`/`*.key`/`*.p12` apply only to files so `certs.key/readme.txt` is listed).
  - Filter every file via `_is_safe_listed_entry(root_real, full_path)`, excluding any entry matching `_is_denied`, any symlink whose `realpath` escapes `root_real`, and any symlink whose resolved in-repo target matches `_is_denied` (e.g. `env_alias.txt -> .env`).
- Sort entries deterministically and return at most `max_entries` POSIX relative paths.

### `read_repo_file_bounded(repo_root: str, rel_path: str, max_bytes: int) -> str`
- Validate `max_bytes > 0` (raise `ValueError` otherwise).
- Check `_is_denied(rel_path)` -> raise `PermissionError("denied path")` (blocks nested denied dirs such as `sub/.git/config` as well as denied file patterns).
- Resolve via `_resolve_within(os.path.realpath(repo_root), rel_path)`.
- Re-check `_is_denied` on the relative path from `root_real` to the resolved `realpath` (blocks symlink-to-`.env` escapes).
- Open binary, read `max_bytes + 1` bytes; if length exceeds `max_bytes`, raise `ValueError("file exceeds max_bytes")`.
- Decode UTF-8 and return string.

### `write_atomic_text(target_path: str, content: str) -> None`
- Encode `content` as UTF-8 bytes and delegate to `_write_atomic_bytes(target_path, content.encode("utf-8"))` (atomic temp-file + `fsync` + `os.replace`, unlinking temp file safely on exception).

### `apply_overlay_as_patch(legacy_root: str, overlay_root: str, target_root: str, cut_plan: RepoCutPlan) -> PatchApplyResult`
- Validate disjointness via `_check_disjoint((legacy_root, overlay_root, target_root))`.
- Walk `legacy_real` via `_walk_legacy_files`:
  - Excludes all directories in `_SNAPSHOT_SKIP_DIRS` so none of them are copied to `target_root`.
  - Skips dangling (broken) symlinks in `legacy_root` gracefully during copy (recording via `warnings.warn`, never crashing with `FileNotFoundError`, and never copying broken links to `target_root`).
  - Strictly raises `ValueError` on any valid out-of-tree symlink in scanned directories of `legacy_root`.
- Validate `overlay_real` entries via `_validate_overlay_entries` (strictly rejects any symlink escape — valid or dangling — in `overlay_root`, and rejects any path not classified `adapt`/`reconstruct` in `cut_plan`).
- If `target_real` already exists and is non-empty, fail closed by raising `FileExistsError` (never mutate `legacy_real`).
- Copy `legacy_real` files into `target_real` via `_copy_legacy_tree` (using `_write_atomic_bytes` for every file).
- Apply overlay files and collect unified diffs via `diff_text = _apply_overlay_files(legacy_real, overlay_real, target_real, overlay_files)` (using `_write_atomic_bytes` for every file).
- Verify preserve integrity via `preserve_ok = _verify_preserve_entries(target_real, cut_plan)`:
  - Fail closed (`preserve_verified = False`) if any `entry` in `cut_plan.entries` with `entry.cut_scope == "preserve"` has its normalized `entry.path` absent from `cut_plan.preserve_hashes` or mapped to an empty/whitespace hash string.
  - Also verify every `(rel_path, expected_hash)` in `cut_plan.preserve_hashes` has a non-empty `expected_hash`, exists as a file on disk under `target_real`, and matches its SHA-256 digest (else `preserve_verified = False`).
  - Set `preserve_verified = True` iff all completeness and hash checks pass.
- Return `PatchApplyResult(target_root=target_real, applied_files=overlay_files, preserve_verified=preserve_ok, diff_text=diff_text)`.

### `write_build_manifest(manifest_path: str, file_hashes: tuple[tuple[str, str], ...], baseline_fp: str) -> None`
- Build canonical dict `{"baseline_fp": baseline_fp, "files": dict(sorted(file_hashes))}`.
- Serialize with `json.dumps(payload, indent=2, sort_keys=True) + "\n"`.
- Write via `write_atomic_text(manifest_path, text)`.
