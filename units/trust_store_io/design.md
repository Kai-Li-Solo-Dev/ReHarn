# Design: `trust_store_io` (`reharn/units/trust_store_io.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp` (no inline ternary expressions).
- Zero load events (no impure top-level calls).
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Allowed meta imports: `os`, `pathlib`, `sys`, `tempfile`, `open` (plus non-controlled stdlib `errno`, `json`, `stat`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `reharn.core.ir_core` (`HumanCard`, `PipelineState`, `compute_fingerprint`).
- Allowed env reads (static literals only):
  - `os.environ.get("XDG_STATE_HOME")`
  - `os.environ.get("REHARN_AUDIT_KEY_FILE")`
- Retain all 11 existing `0.5.0` public signatures unchanged and add `load_audit_signing_key`.

## Internal Helpers

1. `_safe_segment(value: str) -> str`:
   - Reject empty strings, `/`, `\`, `..`, and NUL bytes with `ValueError`.
2. `_atomic_write(target_path: str, content: str) -> None`:
   - Ensure parent dir exists (`os.makedirs(parent, exist_ok=True)`).
   - Write UTF-8 to `tempfile.NamedTemporaryFile` in `parent`, `flush()`, `os.fsync()`, close, `os.replace()`.
   - On exception, unlink temporary file if present and re-raise.
3. `_repo_dir(trust_root_dir: str, repo_id: str) -> str`:
   - Join `os.path.realpath(trust_root_dir)` + `_safe_segment(repo_id)`.
   - Verify `os.path.commonpath([trust_real, candidate]) == trust_real`.
4. `_receipt_path(trust_root_dir: str, repo_id: str, stage: str, scope_id: str) -> str`:
   - Return `<repo_dir>/receipts/<stage>__<scope_id>.json` with safe segment validation.
5. `_card_to_dict`, `_dict_to_card`, `_opt_str`, `_state_to_dict`, `_dict_to_state`, `_empty_state`:
   - Lossless JSON conversion of all `PipelineState` fields including `pending_cards` (`HumanCard` tuples) and tuple-of-pair maps (`kp2b_receipts`, `sealed_units`, `unit_roundtrips`, `reviewed_decisions`), plus empty initial state construction.
6. `_resolve_key_path(key_path: str | None) -> str | None`:
   - If `key_path is not None`: strip whitespace; return `None` if empty (never fall back to env when an explicit `key_path` argument was supplied), else return stripped path.
   - If `key_path is None`: read `os.environ.get("REHARN_AUDIT_KEY_FILE")`; return `None` if missing or blank, else return stripped path.
7. `_is_inside_forbidden_roots(resolved_path: str, forbidden_roots: tuple[str, ...]) -> bool`:
   - For each non-empty root in `forbidden_roots`, compute `root_real = os.path.realpath(root)` and check `os.path.commonpath([root_real, resolved_path]) == root_real` (catching `ValueError` for cross-drive paths). Return `True` if matched, else `False`.
8. `_open_key_fd(raw_path: str) -> tuple[int | None, str]`:
   - Reject paths containing `"\x00"` with `(None, "audit_key_unreadable")`.
   - Open with `os.open(raw_path, os.O_RDONLY | os.O_NOFOLLOW)`.
   - Catch `OSError`: return `(None, "audit_key_symlink_forbidden")` when `exc.errno == errno.ELOOP`, else `(None, "audit_key_unreadable")`.
   - Return `(fd, "ok")` on success.
9. `_validate_key_stat(st: os.stat_result) -> str | None`:
   - If `not stat.S_ISREG(st.st_mode)`: return `"audit_key_not_regular_file"`.
   - If `st.st_uid != os.geteuid()`: return `"audit_key_wrong_owner"`.
   - If `(st.st_mode & 0o077) != 0`: return `"audit_key_insecure_permissions"`.
   - Return `None` when all stat invariants hold.
10. `_read_fd_bounded(fd: int, max_bytes: int) -> bytes`:
    - Loop `os.read(fd, remaining)` until EOF or `max_bytes` (4096) bytes are read, returning concatenated bytes.

## Function Specifications

### `resolve_trust_root(legacy_root: str) -> tuple[str, str]`
- Compute `legacy_real = os.path.realpath(legacy_root)`.
- Compute `repo_id = compute_fingerprint(legacy_real.encode("utf-8"))[:16]`.
- Read `xdg = os.environ.get("XDG_STATE_HOME")`. If empty or unset, use `os.path.expanduser("~/.local/state")`.
- Build `trust_root = os.path.realpath(os.path.join(xdg, "reharn", "trust"))`.
- If `os.path.commonpath([legacy_real, trust_root]) == legacy_real`, raise `ValueError("trust root must be outside legacy_root")`.
- Return `(trust_root, repo_id)`.

### `verify_human_attestation(trust_root_dir: str) -> tuple[bool, str]`
- If not `sys.stdin.isatty()`, return `(False, "non-interactive stdin")`.
- Prompt via `input("Type APPROVE to lock reconstruction_map.md: ")`.
- If stripped response equals `"APPROVE"`, return `(True, "approved")`.
- Otherwise return `(False, "approval declined")`.

### `write_surface_baseline(trust_root_dir: str, repo_id: str, baseline_json: str) -> str`
- Validate `baseline_json` parses as JSON (`json.loads`).
- Compute `fp = compute_fingerprint(baseline_json.encode("utf-8"))`.
- Write `baseline_json` atomically to `<repo_dir>/surface_baseline.json`.
- Return `fp`.

### `read_surface_baseline(trust_root_dir: str, repo_id: str) -> str | None`
- Read `<repo_dir>/surface_baseline.json` if it exists; otherwise return `None`.

### `write_approved_map_root(trust_root_dir: str, repo_id: str, map_fp: str, status: str) -> None`
- Serialize `{"map_fp": map_fp, "status": status}` (`sort_keys=True`) and write atomically to `<repo_dir>/approved_map_root.json`.

### `read_pipeline_state(trust_root_dir: str, repo_id: str) -> PipelineState`
- Read `<repo_dir>/pipeline_state.json`. If missing, return `_empty_state(repo_id)`.
- Otherwise parse JSON via `_dict_to_state`.

### `write_pipeline_state(trust_root_dir: str, repo_id: str, state: PipelineState) -> None`
- Serialize via `_state_to_dict` and write atomically to `<repo_dir>/pipeline_state.json`.

### `write_audit_receipt(trust_root_dir: str, repo_id: str, stage: str, scope_id: str, raw_json: str) -> str`
- Validate `raw_json` is valid JSON.
- Compute `fp = compute_fingerprint(raw_json.encode("utf-8"))`.
- Write atomically to `_receipt_path(trust_root_dir, repo_id, stage, scope_id)`.
- Return `fp`.

### `read_verified_audit_receipt(trust_root_dir: str, repo_id: str, stage: str, scope_id: str, expected_fp: str) -> str`
- Read text from `_receipt_path(...)` (raise `FileNotFoundError` if missing).
- Compute `actual_fp = compute_fingerprint(text.encode("utf-8"))`.
- If `actual_fp != expected_fp`, raise `ValueError("receipt fingerprint mismatch")`.
- Return `text`.

### `append_audit_event(events_path: str, event_json: str) -> None`
- Validate `event_json` parses as JSON and serialize canonically (`line = json.dumps(json.loads(event_json), sort_keys=True) + "\n"`).
- Ensure parent directory exists.
- Open `events_path` in append mode (`"a"`, UTF-8), write `line`, `flush()`, `os.fsync()`.

### `read_trust_file(trust_root_dir: str, rel_path: str) -> str`
- Compute `trust_real = os.path.realpath(trust_root_dir)`.
- Reject empty `rel_path`, NUL bytes, or `".."` path segments with `ValueError("invalid trust path")`.
- Compute `candidate = os.path.realpath(os.path.join(trust_real, rel_path))`.
- If `os.path.commonpath([trust_real, candidate]) != trust_real`, raise `ValueError("trust path escape")`.
- Read and return UTF-8 text from `candidate`.

### `load_audit_signing_key(key_path: str | None, forbidden_roots: tuple[str, ...]) -> tuple[bytes | None, str]`
- Resolve raw path via `_resolve_key_path(key_path)`. If `None`, return `(None, "audit_key_missing")`.
- Resolve `os.path.realpath(raw_path)` and check `_is_inside_forbidden_roots(...)`. If inside any non-empty forbidden root, return `(None, "audit_key_inside_forbidden_root")`.
- Open `raw_path` (preserving final symlink detection) via `_open_key_fd(raw_path)` using `os.O_RDONLY | os.O_NOFOLLOW`. If `fd is None`, return `(None, open_reason)` (`"audit_key_symlink_forbidden"` or `"audit_key_unreadable"`).
- Inside `try ... finally: os.close(fd)`:
  1. Inspect `os.fstat(fd)` via `_validate_key_stat` (no TOCTOU race):
     - Non-regular file -> `(None, "audit_key_not_regular_file")`.
     - Owner mismatch (`st.st_uid != os.geteuid()`) -> `(None, "audit_key_wrong_owner")`.
     - Insecure permissions (`(st.st_mode & 0o077) != 0`) -> `(None, "audit_key_insecure_permissions")`.
  2. Read at most `4096` bytes via `_read_fd_bounded(fd, 4096)` and strip trailing line endings with `.rstrip(b"\r\n")`.
- If `len(key_bytes) < 32`, return `(None, "audit_key_too_short")`.
- Return `(key_bytes, "ok")`.
