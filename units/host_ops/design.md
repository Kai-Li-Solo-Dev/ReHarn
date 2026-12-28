# Unit Design: `host_ops`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json
import os
import pathlib
import subprocess

from reharn.adapters.registry import get_sandbox_driver, get_toolchain_supply
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    AuditReport,
    FactEnvelope,
    Finding,
    compute_fingerprint,
    seal_envelope,
)
from reharn.core.map_core import (
    parse_ir_definitions,
    parse_structure_map,
    slice_unit_order,
)
from reharn.core.pipeline_core import (
    format_cli_receipt,
    resolve_workspace_layout,
    verify_kp3_audit_seal,
)
from reharn.core.role_contract_core import build_role_packet_contract
from reharn.core.verify_core import parse_audit_report, verify_auditor_report
from reharn.units.repo_io import read_repo_file_bounded, write_atomic_text
from reharn.units.trust_store_io import resolve_trust_root
```
Pure stdlib only. `allowed_env = ["PATH"]`, `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys"]` (NO builtin `open()`, NO `tempfile`, NO `ast.IfExp`, NO direct imports from `reharn.adapters.sandbox.*` or `reharn.adapters.lang.*`).

## Public Signatures (from `structure_map.md`)
```python
def run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_record_audit(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

## Constants
- `_UNIT_ID = "host_ops"`, `_TRUST_TIER = "HOST_PLUMBING"`
- `_VALID_INIT_MODES = ("host_agent", "api")`
- `_VALID_AUDIT_STAGES = ("kp1c", "kp2b", "kp4")`
- `_STAGE_TO_SCOPE = {"kp1c": "KP1c_map", "kp2b": "KP2b_unit", "kp4": "KP4_patch_security"}`
- `_FORBIDDEN_UNIT_TOKENS = ("/", "\\", "..", "\x00")`
- `_MAX_MAP_READ_BYTES = 4 * 1024 * 1024`
- `_MAX_LEGACY_READ_BYTES = 4 * 1024 * 1024`
- `_MAX_AUDIT_READ_BYTES = 4 * 1024 * 1024`
- `_KP3_DENIED_TOKENS = ("test_blind", "kp4.diff", "surface_baseline.json")`
- `_DECISIONS_DENIED_ROLES = ("code_builder", "cold_auditor", "overall_auditor")`
- `_REPO_ARTIFACT_KEYS`, `_HOST_AGENT_TEMPLATE`, `_API_TEMPLATE` preserved verbatim from `0.4.4`.

## Function Specifications

### 1. `run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]`
- Preserves exact `0.4.4` behavior:
  - Validates `--unit` when provided (`_validate_unit_id` rejects empty, leading `.`, `/`, `\`, `..`, `\x00`).
  - Resolves paths via `--run-dir` or canonical `resolve_trust_root` + `resolve_workspace_layout`, applying `--map` override.
  - Collects repo artifacts, unit artifacts (`design.md`, and `test_blind.py` only for non-`kp3` roles), and safe in-tree legacy unit file (`_resolve_safe_legacy_file` using `os.path.realpath` + `commonpath` + `read_repo_file_bounded` denylist enforcement).
  - Applies `build_role_packet_contract` and physical filename/symlink denylist filtering (`_filter_physical_files`) so `code_builder` never sees `test_blind*`, `kp4.diff`, `surface_baseline.json`, or `decisions.json*`, and `cold_auditor`/`overall_auditor` never see `decisions.json*`.
  - Returns `(FactEnvelope, format_cli_receipt("packet", ...))`.

### 2. `run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]`
- Preserves all `0.4.4` checks (`_check_bwrap_driver`, `_check_dev_pts`, `_check_trust_root_writable`, `_check_legacy_git_clean`).
- **Toolchain Delegation (`--venv`)**:
  - Replaces legacy `_locate_venv_python` / inline venv logic with `_check_target_venv(venv_path: str) -> tuple[str, list[Finding]]` delegating directly to `get_toolchain_supply("python").check_toolchain(venv_path)`.
  - If `get_toolchain_supply("python")` or `check_toolchain` raises an exception, fails closed with `("missing", [_make_finding("DOCTOR_TOOLCHAIN_UNAVAILABLE", "BLOCKING", venv_path, str(exc), ...)])`.
  - Otherwise returns `(venv_status, list(tc_findings))`, appends `("venv_python", venv_status)` to `details`, and extends `findings`.
- Never mutates `legacy_root`. Returns `(FactEnvelope, format_cli_receipt("doctor", ...))`.

### 3. `run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]`
- Preserves exact `0.4.4` behavior:
  - Supports `--mode host_agent` (default) and `--mode api` (5 role endpoints with cross-family diversity, zero `[target_policy]` keys).
  - Rejects unknown modes with `INIT_INVALID_MODE`.
  - When `--output` is provided, refuses to overwrite existing files (`INIT_TARGET_EXISTS`) and writes atomically via `write_atomic_text`.

### 4. `run_record_audit(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]`
- **KP1c F4 File Reading Rule**: All reads of the report JSON, `structure_map.md`, `surface_baseline.json`, `design.md`, `test_blind.py`, `kp4.diff`, and `index.json` MUST use `pathlib.Path(path).read_text(encoding="utf-8")` via `_read_utf8_bounded(path, _MAX_AUDIT_READ_BYTES)` — NEVER builtin `open()` and NEVER `read_repo_file_bounded` (which denies `test_blind.py`).
- **Stage & Option Resolution**:
  - Resolves `norm_stage = stage.strip().lower()`; if empty, falls back to `(_opt_get(opts, "stage") or "").strip().lower()`.
  - Rejects stages not in `("kp1c", "kp2b", "kp4")` with blocking `RECORD_AUDIT_INVALID_STAGE`.
  - Requires `--report` pointing to a readable UTF-8 file (`RECORD_AUDIT_REPORT_MISSING` if absent/unreadable).
  - Parses report via `parse_audit_report(raw_json)` (`RECORD_AUDIT_PARSE_ERROR` on `ValueError`).
  - Checks `report.scope == _STAGE_TO_SCOPE[norm_stage]` (`RECORD_AUDIT_SCOPE_MISMATCH` if mismatched).
  - Resolves `base_dir` from `--run-dir` if provided, else `resolve_trust_root(legacy_root)` + `resolve_workspace_layout(trust_root, repo_id, unit_id)["repo_dir"]` (`RECORD_AUDIT_LAYOUT_ERROR` on `ValueError`).
  - Resolves `map_path` from `--map` if provided, else `os.path.join(base_dir, "structure_map.md")`.
  - Resolves `builder_family = (_opt_get(opts, "builder-family") or "").strip()` and `auditor_family = (_opt_get(opts, "auditor-family") or "").strip()`; if `auditor_family` is empty, defaults to `report.auditor_family.strip()`.
- **Per-Stage Target Loading & Expected Fingerprints**:
  - `kp1c` (`scope_id = "map"`):
    - Reads `structure_map.md` (missing -> `RECORD_AUDIT_TARGET_MISSING`).
    - `source_texts`: `(("structure_map.md", map_text),)` plus `("surface_baseline.json", baseline_text)` if `<base_dir>/metadata/surface_baseline.json` or `<base_dir>/surface_baseline.json` exists.
    - `expected_fps`: `(("structure_map.md", compute_fingerprint(map_text.encode("utf-8"))),)` plus `("surface_baseline.json", compute_fingerprint(baseline_text.encode("utf-8")))` if `surface_baseline.json` exists and is present in `report.target_fingerprints`.
  - `kp2b` (`scope_id = unit_id`):
    - Requires `--unit` (`RECORD_AUDIT_MISSING_UNIT` if missing) validated by `_validate_unit_id` (`PACKET_INVALID_UNIT_ID` / blocking if invalid).
    - Reads `structure_map.md`, `<base_dir>/units/<unit_id>/design.md`, and `<base_dir>/units/<unit_id>/test_blind.py` via `_read_utf8_bounded` (`RECORD_AUDIT_TARGET_MISSING` if any missing).
    - Computes `unit_slice = slice_unit_order(units, unit_id, parse_ir_definitions(map_text), surfaces)` from `parse_structure_map(map_text)` (`RECORD_AUDIT_MAP_ERROR` on `ValueError`).
    - Computes `design_fp = compute_fingerprint(design_md.encode("utf-8"))`, `test_fp = compute_fingerprint(test_src.encode("utf-8"))`.
    - `source_texts`: `(("structure_map.md", map_text), ("design.md", design_md), ("test_blind.py", test_src))`.
    - `expected_fps`: `(("slice_fp", unit_slice.slice_fp), ("design_fp", design_fp), ("test_fp", test_fp))`.
  - `kp4` (`scope_id = "kp4"`):
    - Reads `structure_map.md` and `<base_dir>/metadata/kp4.diff` via `_read_utf8_bounded` (`RECORD_AUDIT_TARGET_MISSING` if either missing).
    - `source_texts`: `(("structure_map.md", map_text), ("kp4.diff", diff_text))`.
    - `expected_fps`: `(("structure_map.md", map_fp), ("kp4.diff", diff_fp))`.
- **Verification**:
  - Calls `verify_auditor_report(report, source_texts, expected_fps, builder_family, auditor_family, ())`.
  - For `kp2b`, additionally calls `verify_kp3_audit_seal(slice_fp, design_fp, test_fp, report)`; if `not ok_seal`, appends blocking `RECORD_AUDIT_SEAL_INVALID`.
  - If `report.verdict.upper() != "PASS"` and no blocking finding exists yet, appends blocking `RECORD_AUDIT_VERDICT_FAIL`.
  - If any blocking finding is present: **fails closed without writing any receipt or modifying `index.json`**.
- **Atomic Persistence (on PASS with zero blocking findings)**:
  - Computes `expected_fp = compute_fingerprint(raw_report.encode("utf-8"))`.
  - Atomically writes `raw_report` to `<base_dir>/metadata/receipts/<stage>_<scope_id>.json` via `write_atomic_text`.
  - Loads existing `<base_dir>/metadata/receipts/index.json` via `_read_utf8_bounded` (defaulting to `{}` if absent or malformed), sets `index[f"{stage}:{scope_id}"]` to:
    ```json
    {
      "auditor_family": "<auditor_family>",
      "builder_family": "<builder_family>",
      "expected_fp": "<expected_fp>",
      "receipt_file": "<stage>_<scope_id>.json",
      "scope": "<report.scope>",
      "scope_id": "<scope_id>",
      "stage": "<stage>",
      "target_fingerprints": [["<k>", "<v>"], ...]
    }
    ```
  - Atomically writes `json.dumps(index, indent=2, sort_keys=True) + "\n"` to `<base_dir>/metadata/receipts/index.json` via `write_atomic_text`.
  - Returns `(FactEnvelope, format_cli_receipt("record-audit", True, ...))` with details `(stage, scope_id, receipt_path, index_path, expected_fp, builder_family, auditor_family)`.

## Helper Decomposition (`max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, 0 `ast.IfExp`)
- `_read_utf8_bounded(path: str, max_bytes: int) -> str | None`
- `_fail_record_audit(as_json: bool, findings: tuple[Finding, ...], summary: str) -> tuple[FactEnvelope, str]`
- `_resolve_audit_base_dir(legacy_root: str, unit_id: str | None, opts: tuple[tuple[str, str], ...]) -> tuple[str, str]`
- `_load_kp1c_targets(base_dir: str, map_path: str, report: AuditReport) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]`
- `_load_kp2b_targets(base_dir: str, map_path: str, unit_id: str) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]`
- `_load_kp4_targets(base_dir: str, map_path: str) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]`
- `_load_stage_targets(stage: str, base_dir: str, map_path: str, unit_id: str | None, report: AuditReport) -> tuple[str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], Finding | None]`
- `_verify_audit_stage(stage: str, report: AuditReport, sources: tuple[tuple[str, str], ...], expected_fps: tuple[tuple[str, str], ...], builder_family: str, auditor_family: str) -> tuple[Finding, ...]`
- `_load_receipt_index(index_path: str) -> dict[str, object]`
- `_write_verified_receipt(base_dir: str, stage: str, scope_id: str, raw_report: str, report: AuditReport, builder_family: str, auditor_family: str) -> tuple[str, str, str]`
