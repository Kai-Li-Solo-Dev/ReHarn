# Design: `trust_store_io` (`reharn/units/trust_store_io.py`)

## Constraints for `code_builder`

- Pure Python `>=3.11` stdlib only. Zero third-party imports.
- Zero `ast.IfExp`.
- Every function/helper must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Allowed meta imports: `os`, `pathlib`, `sys`, `tempfile`, `open` (plus `json`).
- Zero direct imports of `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*`.
- Allowed internal imports: `reharn.core.ir_core` (`HumanCard`, `PipelineState`, `compute_fingerprint`).
- Allowed env read: `os.environ.get("XDG_STATE_HOME")` only.

## Internal Helpers

1. `_safe_segment(value: str) -> str`:
   - Reject empty strings, `/`, `\`, `..`, and NUL bytes with `ValueError`.
2. `_atomic_write(target_path: str, content: str) -> None`:
   - Ensure parent dir exists (`os.makedirs(parent, exist_ok=True)`).
   - Write UTF-8 to `tempfile.NamedTemporaryFile` in `parent`, `flush()`, `os.fsync()`, close, `os.replace()`.
3. `_repo_dir(trust_root_dir: str, repo_id: str) -> str`:
   - Join `os.path.realpath(trust_root_dir)` + `_safe_segment(repo_id)`.
   - Verify `os.path.commonpath([trust_real, candidate]) == trust_real`.
4. `_receipt_path(trust_root_dir: str, repo_id: str, stage: str, scope_id: str) -> str`:
   - Return `<repo_dir>/receipts/<stage>__<scope_id>.json` with safe segment validation.
5. `_state_to_dict(state: PipelineState) -> dict[str, object]` and `_dict_to_state(data: dict[str, object]) -> PipelineState`:
   - Lossless JSON conversion of all `PipelineState` fields including `pending_cards` (`HumanCard` tuples) and tuple-of-pair maps (`kp2b_receipts`, `sealed_units`, `unit_roundtrips`, `reviewed_decisions`).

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
- Prompt on `sys.stderr` or via `input("Type APPROVE to lock reconstruction_map.md: ")`.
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
- Serialize `{"map_fp": map_fp, "status": status}` and write atomically to `<repo_dir>/approved_map_root.json`.

### `read_pipeline_state(trust_root_dir: str, repo_id: str) -> PipelineState`
- Read `<repo_dir>/pipeline_state.json`. If missing, return an empty initial `PipelineState(repo_id=repo_id, legacy_root="", target_root=None, baseline_fp=None, active_map_fp=None, kp1c_receipt_fp=None, kp2b_receipts=(), sealed_units=(), unit_roundtrips=(), seam_roundtrip_count=0, kp4_receipt_fp=None, pending_cards=(), reviewed_decisions=())`.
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
- Validate `event_json` parses as JSON and contains no raw newlines after canonical dump (`line = json.dumps(json.loads(event_json), sort_keys=True) + "\n"`).
- Ensure parent directory exists.
- Open `events_path` in append mode (`"a"`, UTF-8), write `line`, `flush()`, `os.fsync()`.
