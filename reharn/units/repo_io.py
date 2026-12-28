from __future__ import annotations

import difflib
import fnmatch
import io
import json
import os
import pathlib
import shutil
import tempfile
import tokenize
import warnings

from reharn.core.ir_core import (
    PatchApplyResult,
    RepoCutPlan,
    RepoSnapshot,
    compute_fingerprint,
)

_DENY_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    ".git/**",
    ".reharn/**",
    "**/test_blind.py",
    "**/decisions.json",
)
_DENY_DIR_NAMES = frozenset({
    ".git",
    ".reharn",
    ".env",
    "test_blind.py",
    "decisions.json",
})
_CONFIG_FILENAME = "reharn.toml"
_ALLOWED_PATCH_SCOPES = frozenset({"adapt", "reconstruct"})
_SNAPSHOT_SKIP_DIRS = frozenset({
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".reharn",
    "node_modules",
    ".tox",
    ".nox",
    ".eggs",
    "htmlcov",
    ".hg",
    ".svn",
})


def _normalize_rel(rel_posix: str) -> str:
    norm = rel_posix.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _matches_any_pattern(value: str) -> bool:
    for pattern in _DENY_PATTERNS:
        if fnmatch.fnmatch(value, pattern):
            return True
    return False


def _is_denied_dir(dirname: str) -> bool:
    if dirname in _DENY_DIR_NAMES:
        return True
    return dirname.startswith(".env.")


def _is_denied_parts(parts: list[str]) -> bool:
    if any(_is_denied_dir(p) for p in parts):
        return True
    return _matches_any_pattern(parts[-1])


def _is_denied(rel_posix: str) -> bool:
    norm = _normalize_rel(rel_posix)
    if _matches_any_pattern(norm):
        return True
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    return _is_denied_parts(parts)


def _validate_rel_path(rel_path: str) -> str:
    if not rel_path or "\x00" in rel_path:
        raise ValueError("invalid relative path")
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or pathlib.PurePosixPath(norm).is_absolute():
        raise ValueError("absolute path disallowed")
    if ".." in norm.split("/"):
        raise ValueError("path traversal disallowed")
    return norm


def _resolve_within(root_real: str, rel_path: str) -> str:
    norm = _validate_rel_path(rel_path)
    candidate = os.path.realpath(os.path.join(root_real, norm))
    if os.path.commonpath([root_real, candidate]) != root_real:
        raise ValueError("path escape")
    return candidate


def _assert_pair_disjoint(a: str, b: str) -> None:
    if os.path.commonpath([a, b]) in (a, b):
        raise ValueError("roots must be disjoint")


def _check_disjoint(paths: tuple[str, str, str]) -> tuple[str, str, str]:
    r0 = os.path.realpath(paths[0])
    r1 = os.path.realpath(paths[1])
    r2 = os.path.realpath(paths[2])
    _assert_pair_disjoint(r0, r1)
    _assert_pair_disjoint(r0, r2)
    _assert_pair_disjoint(r1, r2)
    return (r0, r1, r2)


def _is_safe_legacy_entry(legacy_real: str, full_path: str) -> bool:
    if not os.path.islink(full_path):
        return True
    if not os.path.exists(full_path):
        rel = os.path.relpath(full_path, legacy_real).replace(os.sep, "/")
        warnings.warn(f"Skipping dangling symlink: {rel}", UserWarning, stacklevel=2)
        return False
    target = os.path.realpath(full_path)
    if os.path.commonpath([legacy_real, target]) != legacy_real:
        raise ValueError("out-of-tree symlink in legacy_root")
    return True


def _filter_legacy_dirs(legacy_real: str, dirpath: str, dirnames: list[str]) -> list[str]:
    kept: list[str] = []
    for name in sorted(dirnames):
        if name in _SNAPSHOT_SKIP_DIRS:
            continue
        if _is_safe_legacy_entry(legacy_real, os.path.join(dirpath, name)):
            kept.append(name)
    return kept


def _collect_dir_files(legacy_real: str, dirpath: str, filenames: list[str]) -> list[str]:
    found: list[str] = []
    for fname in sorted(filenames):
        full_path = os.path.join(dirpath, fname)
        if _is_safe_legacy_entry(legacy_real, full_path):
            rel = os.path.relpath(full_path, legacy_real).replace(os.sep, "/")
            found.append(rel)
    return found


def _walk_legacy_files(legacy_real: str) -> tuple[str, ...]:
    collected: list[str] = []
    for dirpath, dirnames, filenames in os.walk(legacy_real, followlinks=False):
        dirnames[:] = _filter_legacy_dirs(legacy_real, dirpath, dirnames)
        collected.extend(_collect_dir_files(legacy_real, dirpath, filenames))
    return tuple(sorted(collected))


def _write_atomic_bytes(
    target_path: str,
    data: bytes,
    mode_src: str | None = None,
) -> None:
    parent = os.path.dirname(os.path.abspath(target_path))
    os.makedirs(parent, exist_ok=True)
    tmp_name = ""
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=parent, delete=False) as tmp:
            tmp_name = tmp.name
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        if mode_src is not None:
            shutil.copymode(mode_src, tmp_name)
        os.replace(tmp_name, target_path)
    except Exception:
        if tmp_name and os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _copy_legacy_tree(
    legacy_real: str,
    target_real: str,
    rel_files: tuple[str, ...],
) -> None:
    os.makedirs(target_real, exist_ok=True)
    for rel in rel_files:
        src = os.path.join(legacy_real, rel)
        dst = os.path.join(target_real, rel)
        with open(src, "rb") as handle:
            data = handle.read()
        _write_atomic_bytes(dst, data, mode_src=src)


def _cut_scope_map(cut_plan: RepoCutPlan) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for entry in cut_plan.entries:
        mapping[_normalize_rel(entry.path)] = entry.cut_scope
    return mapping


def _reject_overlay_symlink(full_path: str) -> None:
    if os.path.islink(full_path):
        raise ValueError("symlink escape in overlay_root")


def _validate_overlay_entries(
    overlay_real: str,
    scope_map: dict[str, str],
) -> tuple[str, ...]:
    collected: list[str] = []
    for cur_root, dirnames, filenames in os.walk(overlay_real, followlinks=False):
        for dname in sorted(dirnames):
            _reject_overlay_symlink(os.path.join(cur_root, dname))
        for fname in sorted(filenames):
            full = os.path.join(cur_root, fname)
            _reject_overlay_symlink(full)
            rel = _normalize_rel(os.path.relpath(full, overlay_real))
            if scope_map.get(rel) not in _ALLOWED_PATCH_SCOPES:
                raise ValueError(f"overlay path not in adapt/reconstruct: {rel}")
            collected.append(rel)
    return tuple(sorted(collected))


def _read_text_or_empty(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _unified_diff_for_file(legacy_real: str, target_real: str, rel: str) -> str:
    old_lines = _read_text_or_empty(os.path.join(legacy_real, rel)).splitlines(keepends=True)
    new_lines = _read_text_or_empty(os.path.join(target_real, rel)).splitlines(keepends=True)
    diff = difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}")
    return "".join(diff)


def _decode_python_text(rel: str, raw: bytes) -> str:
    if b"\x00" in raw:
        raise ValueError(f"binary NUL byte in Python file: {rel}")
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        return raw.decode(encoding)
    except (SyntaxError, LookupError, UnicodeDecodeError) as exc:
        raise ValueError(f"invalid encoding in Python file: {rel}") from exc


def _decode_snapshot_text(rel: str, raw: bytes) -> str:
    if rel.endswith(".py"):
        return _decode_python_text(rel, raw)
    if b"\x00" in raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _read_file_hash_and_text(full_path: str, rel: str) -> tuple[str, str]:
    with open(full_path, "rb") as handle:
        raw = handle.read()
    digest = compute_fingerprint(raw)
    text = _decode_snapshot_text(rel, raw)
    return (digest, text)


def _build_preserve_hash_map(cut_plan: RepoCutPlan) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for rel_path, expected_hash in cut_plan.preserve_hashes:
        mapping[_normalize_rel(rel_path)] = expected_hash
    return mapping


def _all_preserve_entries_hashed(
    cut_plan: RepoCutPlan,
    hash_map: dict[str, str],
) -> bool:
    for entry in cut_plan.entries:
        if entry.cut_scope != "preserve":
            continue
        expected = hash_map.get(_normalize_rel(entry.path), "")
        if not expected.strip():
            return False
    return True


def _verify_single_preserve_hash(
    target_real: str,
    rel_path: str,
    expected_hash: str,
) -> bool:
    if not expected_hash.strip():
        return False
    full = os.path.join(target_real, _normalize_rel(rel_path))
    if not os.path.isfile(full):
        return False
    with open(full, "rb") as handle:
        actual = compute_fingerprint(handle.read())
    return actual == expected_hash


def _verify_preserve_entries(target_real: str, cut_plan: RepoCutPlan) -> bool:
    hash_map = _build_preserve_hash_map(cut_plan)
    if not _all_preserve_entries_hashed(cut_plan, hash_map):
        return False
    for rel_path, expected_hash in cut_plan.preserve_hashes:
        if not _verify_single_preserve_hash(target_real, rel_path, expected_hash):
            return False
    return True


def _apply_overlay_files(
    legacy_real: str,
    overlay_real: str,
    target_real: str,
    overlay_files: tuple[str, ...],
) -> str:
    diff_parts: list[str] = []
    for rel in overlay_files:
        src = os.path.join(overlay_real, rel)
        dst = os.path.join(target_real, rel)
        with open(src, "rb") as handle:
            data = handle.read()
        _write_atomic_bytes(dst, data, mode_src=src)
        diff_parts.append(_unified_diff_for_file(legacy_real, target_real, rel))
    return "".join(diff_parts)


def _is_safe_listed_entry(root_real: str, full_path: str) -> tuple[bool, str]:
    if os.path.islink(full_path):
        resolved = os.path.realpath(full_path)
        if os.path.commonpath([root_real, resolved]) != root_real:
            return (False, "")
        rel_resolved = _normalize_rel(os.path.relpath(resolved, root_real))
        if _is_denied(rel_resolved):
            return (False, "")
    rel = _normalize_rel(os.path.relpath(full_path, root_real))
    if _is_denied(rel):
        return (False, "")
    return (True, rel)


def load_config_text(repo_root: str) -> str:
    env_cfg = os.environ.get("REHARN_CONFIG")
    if env_cfg:
        with open(env_cfg, "r", encoding="utf-8") as handle:
            return handle.read()
    cfg_path = _resolve_within(os.path.realpath(repo_root), _CONFIG_FILENAME)
    with open(cfg_path, "r", encoding="utf-8") as handle:
        return handle.read()


def read_repo_snapshot(repo_root: str, expected_map_fp: str | None) -> RepoSnapshot:
    root_real = os.path.realpath(repo_root)
    rel_files = _walk_legacy_files(root_real)
    files: list[tuple[str, str]] = []
    hashes: list[tuple[str, str]] = []
    map_fp = ""
    for rel in rel_files:
        digest, text = _read_file_hash_and_text(os.path.join(root_real, rel), rel)
        files.append((rel, text))
        hashes.append((rel, digest))
        if rel == "structure_map.md":
            map_fp = digest
    if expected_map_fp is not None and map_fp != expected_map_fp:
        raise ValueError("map_fp mismatch")
    return RepoSnapshot(
        repo_root=root_real,
        map_fp=map_fp,
        files=tuple(files),
        file_hashes=tuple(hashes),
    )


def _filter_listed_dirs(dirnames: list[str]) -> list[str]:
    kept: list[str] = []
    for name in sorted(dirnames):
        if not _is_denied_dir(name):
            kept.append(name)
    return kept


def _collect_bounded_entries(root_real: str, start_dir: str, max_entries: int) -> tuple[str, ...]:
    found: list[str] = []
    for cur_root, dirnames, filenames in os.walk(start_dir, followlinks=False):
        dirnames[:] = _filter_listed_dirs(dirnames)
        for fname in sorted(filenames):
            ok, rel = _is_safe_listed_entry(root_real, os.path.join(cur_root, fname))
            if ok:
                found.append(rel)
    found.sort()
    return tuple(found[:max_entries])


def list_repo_tree_bounded(repo_root: str, rel_dir: str, max_entries: int) -> tuple[str, ...]:
    if max_entries <= 0:
        raise ValueError("max_entries must be positive")
    root_real = os.path.realpath(repo_root)
    start_dir = root_real
    if rel_dir not in ("", "."):
        if _is_denied(rel_dir):
            raise ValueError("denied path")
        start_dir = _resolve_within(root_real, rel_dir)
    return _collect_bounded_entries(root_real, start_dir, max_entries)


def read_repo_file_bounded(repo_root: str, rel_path: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if _is_denied(rel_path):
        raise PermissionError("denied path")
    root_real = os.path.realpath(repo_root)
    resolved = _resolve_within(root_real, rel_path)
    resolved_rel = _normalize_rel(os.path.relpath(resolved, root_real))
    if _is_denied(resolved_rel):
        raise PermissionError("denied path")
    with open(resolved, "rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("file exceeds max_bytes")
    return raw.decode("utf-8")


def write_atomic_text(target_path: str, content: str) -> None:
    _write_atomic_bytes(target_path, content.encode("utf-8"))


def apply_overlay_as_patch(
    legacy_root: str,
    overlay_root: str,
    target_root: str,
    cut_plan: RepoCutPlan,
) -> PatchApplyResult:
    legacy_real, overlay_real, target_real = _check_disjoint(
        (legacy_root, overlay_root, target_root)
    )
    legacy_files = _walk_legacy_files(legacy_real)
    overlay_files = _validate_overlay_entries(overlay_real, _cut_scope_map(cut_plan))
    if os.path.exists(target_real) and os.listdir(target_real):
        raise FileExistsError("target_root already exists and is non-empty")
    _copy_legacy_tree(legacy_real, target_real, legacy_files)
    diff_text = _apply_overlay_files(legacy_real, overlay_real, target_real, overlay_files)
    preserve_ok = _verify_preserve_entries(target_real, cut_plan)
    return PatchApplyResult(
        target_root=target_real,
        applied_files=overlay_files,
        preserve_verified=preserve_ok,
        diff_text=diff_text,
    )


def write_build_manifest(
    manifest_path: str,
    file_hashes: tuple[tuple[str, str], ...],
    baseline_fp: str,
) -> None:
    payload = {
        "baseline_fp": baseline_fp,
        "files": dict(sorted(file_hashes)),
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    write_atomic_text(manifest_path, text)
