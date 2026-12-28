# Design Specification: `local_receipts` (`reharn/units/local_receipts.py`)

## 1. Unit Contract & Scope

- **Unit ID**: `local_receipts` (order `24`, zone `unit`, `cut_scope = "reconstruct"`).
- **Dependencies**: `ir_core`, `map_core`, `verify_core`, `pipeline_core`, `trust_store_io`, `local_sandbox` (upper bound from `[unit.local_receipts].depends_on`) + Python stdlib (`__future__`, `dataclasses`, `json`, `os`).
- **Purity & Complexity Policy**:
  - Pure Python stdlib only (`stdlib_only = true`, `allowed_third_party = []`).
  - `allowed_env = []` (MUST NEVER read `os.environ` directly; delegates `REHARN_AUDIT_KEY_FILE` lookup strictly to `trust_store_io.load_audit_signing_key`).
  - `allowed_meta_imports = ["os", "open"]`.
  - `0` module-level load events (`require_load_purity = true`).
  - Every function strictly satisfies `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0 ast.IfExp` (`forbid_inline_branch = true`).

## 2. Exact Imports (`unit_preamble`)

```python
from __future__ import annotations

import dataclasses
import json
import os

from reharn.core import ir_core, map_core, pipeline_core, verify_core
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    Finding,
    SurfaceEntry,
    UncheckedItem,
    UnitContract,
)
from reharn.units import trust_store_io
```

## 3. Public Signature (1 Function)

```python
def verify_stage_audit_receipts(
    legacy_root: str,
    metadata_dir: str,
    map_path: str,
    units_dir: str,
    opts: tuple[tuple[str, str], ...],
    units: tuple[UnitContract, ...],
    surfaces: tuple[SurfaceEntry, ...],
    required_units: tuple[UnitContract, ...],
    require_kp4: bool = False,
    live_diff_fp: str | None = None,
) -> tuple[tuple[UncheckedItem, ...], tuple[Finding, ...]]:
```

## 4. Module Constants & Internal Dataclass

- `_CUSTODY_SCHEME: str = "hmac-sha256-v1"`
- `_AUDIT_KEY_MISSING_ERR: str = "audit_key_missing"`
- `_UNAVAILABLE_KEY_TOKENS: tuple[str, ...] = ("missing", "not_found", "unreadable", "open_failed", "enoent")`
- `_RECEIPT_STAGE_SCOPES: dict[str, str] = {"kp1c": "KP1c_map", "kp2b": "KP2b_unit", "kp4": "KP4_patch_security"}`
- Frozen internal dataclass `_ReceiptContext`:
  - `metadata_dir: str`
  - `base_dir: str`
  - `map_path: str`
  - `units_dir: str`
  - `units: tuple[UnitContract, ...]`
  - `surfaces: tuple[SurfaceEntry, ...]`
  - `key_bytes: bytes`
  - `live_diff_fp: str | None`

## 5. Security & Verification Flow (0.6.0 P9 Operator Separation)

`verify_stage_audit_receipts` executes the following fail-closed sequence:

1. **Collect `forbidden_roots`**:
   - Compute `base_dir = os.path.dirname(os.path.abspath(metadata_dir))`.
   - Build deduplicated tuple of non-empty roots from `(legacy_root, base_dir, _get_opt(opts, "overlay"), _get_opt(opts, "target_repo"), _get_opt(opts, "venv"))`.

2. **Unsandboxed Key Conflict Guard (MUST run BEFORE `--allow-unverified-receipts` bypass)**:
   - If `_opt_bool(opts, "allow_unsandboxed")` is `True`:
     - If `_get_opt(opts, "audit_key").strip()` is non-empty -> immediately return `((), (BLOCKING AUDIT_KEY_UNSANDBOXED_FORBIDDEN,))`.
     - Otherwise call `key_bytes, key_err = trust_store_io.load_audit_signing_key(None, forbidden_roots)`:
       - If `key_bytes is not None` OR `key_err != "audit_key_missing"` (indicating `REHARN_AUDIT_KEY_FILE` is configured in the environment) -> immediately return `((), (BLOCKING AUDIT_KEY_UNSANDBOXED_FORBIDDEN,))`.

3. **Explicit Unverified-Receipts Bypass (Maintainer Dev Mode)**:
   - If `_opt_bool(opts, "allow_unverified_receipts")` is `True` (and step 2 passed):
     - Return `((UncheckedItem(item="audit_receipt_custody", reason="explicitly bypassed via --allow-unverified-receipts"),), ())`.

4. **Host-Only `0o600` Signing Key Load**:
   - Extract `key_opt = _get_opt(opts, "audit_key").strip()`. Pass `key_opt` (or `None` if empty) and `forbidden_roots` to `trust_store_io.load_audit_signing_key(key_arg, forbidden_roots)`.
   - If `key_bytes is None`:
     - Classify `key_err`: if any token in `_UNAVAILABLE_KEY_TOKENS` appears in `key_err.lower()`, emit `BLOCKING` `AUDIT_KEY_UNAVAILABLE`; otherwise emit `BLOCKING` `AUDIT_KEY_INSECURE`.
     - Return `((), (finding,))`.

5. **Strict Receipt Index Load**:
   - Read `<metadata_dir>/receipts/index.json`.
   - If missing -> return `((), (BLOCKING AUDIT_RECEIPT_MISSING,))`.
   - If unreadable, invalid JSON, or non-dict -> return `((), (BLOCKING AUDIT_RECEIPT_INVALID,))`.

6. **Per-Receipt Verification (`kp1c:map` and each `kp2b:<unit.unit_id>` for `unit in required_units`)**:
   - Lookup index entry under keys `(f"{stage}_{scope_id}", f"{stage}:{scope_id}")` (top-level or nested under `"receipts"` dict). Missing -> `BLOCKING` `AUDIT_RECEIPT_MISSING`.
   - Check cryptographic custody fields: require `entry.get("custody_scheme") == "hmac-sha256-v1"` AND non-empty string `entry.get("hmac_sha256")`. Otherwise -> `BLOCKING` `AUDIT_RECEIPT_UNSIGNED`.
   - Read receipt file `<metadata_dir>/receipts/{stage}_{scope_id}.json`:
     - Missing file -> `BLOCKING` `AUDIT_RECEIPT_MISSING`.
     - Missing/empty `expected_fp` or `ir_core.compute_fingerprint(raw_bytes) != expected_fp` or UTF-8 decode / OS error -> `BLOCKING` `AUDIT_RECEIPT_INVALID`.
   - Verify constant-time HMAC-SHA256 via `verify_core.verify_receipt_hmac(key_bytes, stage, scope_id, expected_fp, builder_family, auditor_family, hmac_sha256)` using `builder_family` and `auditor_family` from the index entry (never falling back to untrusted report fields). Failure -> `BLOCKING` `AUDIT_RECEIPT_SIGNATURE_INVALID`.
   - Parse `AuditReport` via `verify_core.parse_audit_report(raw_text)`, verify `report.scope == _RECEIPT_STAGE_SCOPES[stage]` and `report.verdict.upper() == "PASS"`. Failure -> `BLOCKING` `AUDIT_RECEIPT_INVALID`.
   - Load live targets and re-run `verify_core.verify_auditor_report(report, sources, expected_fps, builder_fam, auditor_fam, ())`:
     - `kp1c`: live `map_path` (`structure_map.md`) plus optional `surface_baseline.json` (from `metadata_dir` or `base_dir`, checked in `expected_fps` if present in `report.target_fingerprints`).
     - `kp2b`: live `map_path`, `<units_dir>/<unit_id>/design.md`, `<units_dir>/<unit_id>/test_blind.py`, plus `map_core.slice_unit_order` (`slice_fp`, `design_fp`, `test_fp`); also verify `pipeline_core.verify_kp3_audit_seal(slice_fp, design_fp, test_fp, report)`.
     - Any blocking finding or seal failure -> `BLOCKING` `AUDIT_RECEIPT_INVALID`.

7. **KP4 Diff-Bound Receipt Verification (`require_kp4=True`)**:
   - If `live_diff_fp is None` or `not live_diff_fp.strip()`:
     - Emit `BLOCKING` `AUDIT_RECEIPT_STALE_DIFF` immediately (fail closed).
   - Otherwise verify `("kp4", "kp4")` through the same missing -> unsigned -> SHA-256 -> HMAC -> parse/header (`scope == "KP4_patch_security"`, `verdict == "PASS"`) pipeline, AND in `_kp4_live_targets`:
     - Check `dict(report.target_fingerprints).get("kp4.diff") == live_diff_fp` BEFORE `verify_auditor_report` so post-audit overlay tampering always emits `BLOCKING` `AUDIT_RECEIPT_STALE_DIFF`.
     - Verify live `map_path` (`structure_map.md`) fingerprint and include `<metadata_dir>/kp4.diff` in `sources` when present so verbatim citations against `kp4.diff` are verified by `verify_core.verify_auditor_report`.

## 6. Helper Decomposition & Complexity Budget

| Function | Responsibility | Est. CC | Est. Nesting | Est. Lines | `ast.IfExp` |
|---|---|---|---|---|---|
| `_blocking_finding` | Build `BLOCKING` `Finding` with `unit_id="local_receipts"` | 1 | 0 | 9 | 0 |
| `_has_blocking` | Check whether any finding has blocking severity | 3 | 2 | 5 | 0 |
| `_normalize_opt_key` | Normalize CLI flag key (`--audit-key` -> `audit_key`) | 1 | 0 | 2 | 0 |
| `_get_opt` | Lookup last matching option value from `opts` | 3 | 2 | 7 | 0 |
| `_opt_bool` | Parse boolean option value (`true`/`1`/`yes`) | 1 | 0 | 2 | 0 |
| `_read_text_file` | Read UTF-8 file text | 1 | 1 | 3 | 0 |
| `_read_bytes_file` | Read raw file bytes | 1 | 1 | 3 | 0 |
| `_collect_forbidden_roots` | Gather deduplicated forbidden key roots from args + `opts` | 3 | 2 | 14 | 0 |
| `_check_unsandboxed_key_conflict` | Enforce `AUDIT_KEY_UNSANDBOXED_FORBIDDEN` before bypass | 5 | 1 | 16 | 0 |
| `_classify_key_load_code` | Map `trust_store_io` key error to `UNAVAILABLE` vs `INSECURE` | 3 | 2 | 6 | 0 |
| `_load_signing_key` | Load host `0o600` signing key via `trust_store_io` | 4 | 1 | 16 | 0 |
| `_load_receipt_index_strict` | Load and validate `metadata/receipts/index.json` | 4 | 1 | 18 | 0 |
| `_lookup_receipt_entry` | Resolve `stage:scope_id` / `stage_scope_id` index entry | 6 | 3 | 15 | 0 |
| `_check_custody_fields` | Require `hmac-sha256-v1` + non-empty `hmac_sha256` | 4 | 1 | 12 | 0 |
| `_verify_receipt_bytes` | Verify receipt file exists and SHA-256 == `expected_fp` | 5 | 1 | 18 | 0 |
| `_read_verified_receipt_text` | Catch `UnicodeDecodeError`/`OSError` on receipt read | 2 | 1 | 7 | 0 |
| `_verify_entry_hmac` | Verify constant-time HMAC via `verify_core.verify_receipt_hmac` | 2 | 1 | 11 | 0 |
| `_verify_signed_receipt_envelope` | Run lookup -> custody -> bytes -> HMAC pipeline | 5 | 1 | 18 | 0 |
| `_parse_and_check_receipt_header` | Parse `AuditReport` and validate stage scope + `PASS` | 4 | 1 | 15 | 0 |
| `_find_baseline_for_receipt` | Locate `surface_baseline.json` in `metadata_dir` or `base_dir` | 3 | 1 | 8 | 0 |
| `_kp1c_live_targets` | Load live `structure_map.md` (+ optional baseline) | 4 | 2 | 16 | 0 |
| `_read_kp2b_live_files` | Read live `structure_map.md`, `design.md`, `test_blind.py` | 3 | 2 | 12 | 0 |
| `_kp2b_live_targets` | Build live KP2b sources and `slice_fp`/`design_fp`/`test_fp` | 3 | 1 | 19 | 0 |
| `_kp4_live_targets` | Enforce `kp4.diff == live_diff_fp` and load live KP4 targets | 5 | 1 | 21 | 0 |
| `_load_receipt_targets` | Dispatch live target loader by stage (`kp1c`/`kp2b`/`kp4`) | 3 | 1 | 6 | 0 |
| `_verify_receipt_report_body` | Re-run `verify_auditor_report` (+ `verify_kp3_audit_seal`) | 4 | 2 | 16 | 0 |
| `_verify_single_receipt` | Verify one signed receipt against live targets | 4 | 1 | 13 | 0 |
| `_verify_required_receipts` | Verify `kp1c:map`, all `kp2b:<unit>`, and optional `kp4:kp4` | 5 | 2 | 18 | 0 |
| `verify_stage_audit_receipts` | Public entrypoint orchestrating P9 custody verification | 5 | 1 | 21 | 0 |
