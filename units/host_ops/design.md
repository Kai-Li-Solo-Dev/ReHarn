# Unit Design: `host_ops` (`reharn/units/host_ops.py`)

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
from reharn.core.verify_core import (
    compute_receipt_hmac,
    parse_audit_report,
    verify_auditor_report,
)
from reharn.units.repo_io import read_repo_file_bounded, write_atomic_text
from reharn.units.trust_store_io import load_audit_signing_key, resolve_trust_root
```

## Policy & Coding Constraints
- Pure Python `>=3.11` stdlib only (`stdlib_only = true`).
- `depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "verify_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]`.
- `allowed_env = ["PATH"]` (do not read any other env var; do not touch bare `os.environ`).
- `allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys"]`.
- NEVER use builtin `open()` (not in `allowed_meta_imports`); use `pathlib.Path.read_text` / `read_repo_file_bounded` / `write_atomic_text`.
- NEVER import `tempfile`, `model_gateway`, `room_runner`, `local_gates`, `stage_baseline_map`, `stage_unit_verify`, `cli`, or direct `reharn.adapters.lang.*` / `reharn.adapters.sandbox.*` modules.
- Zero `ast.IfExp` (no inline ternary expressions).
- Zero load events (no impure top-level calls).
- Every function and helper MUST strictly satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Module Constants
- `_UNIT_ID = "host_ops"`
- `_TRUST_TIER = "HOST_PLUMBING"`
- `_CUSTODY_SCHEME = "hmac-sha256-v1"`
- `_VALID_INIT_MODES = ("host_agent", "api")`
- `_VALID_AUDIT_STAGES = ("kp1c", "kp2b", "kp4")`
- `_STAGE_TO_SCOPE = {"kp1c": "KP1c_map", "kp2b": "KP2b_unit", "kp4": "KP4_patch_security"}`
- `_FORBIDDEN_UNIT_TOKENS = ("/", "\\", "..", "\x00")`
- `_MAX_MAP_READ_BYTES = 4 * 1024 * 1024`
- `_MAX_LEGACY_READ_BYTES = 4 * 1024 * 1024`
- `_MAX_AUDIT_READ_BYTES = 4 * 1024 * 1024`
- `_KP3_DENIED_TOKENS = ("test_blind", "kp4.diff", "surface_baseline.json")`
- `_DECISIONS_DENIED_ROLES = ("code_builder", "cold_auditor", "overall_auditor")`
- `_REPO_ARTIFACT_KEYS = (("structure_map.md", "structure_map"), ("surface_baseline.json", "surface_baseline"), ("decisions.json", "decisions"), ("metadata/kp4.diff", "kp4_diff"))`
- `_HOST_AGENT_TEMPLATE` and `_API_TEMPLATE`: unchanged from `0.5.0` (must NOT contain `[target_policy]` keys; `_API_TEMPLATE` defines all 5 roles with cross-family diversity: `openai` for `restructure_agent`/`architect`/`code_builder` at `/v1/chat/completions`, `anthropic` for `overall_auditor`/`cold_auditor` at `/v1/messages`).

## Public Signatures (Unchanged from `0.5.0`)
```python
def run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]: ...
def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]: ...
def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]: ...
def run_record_audit(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]: ...
```

## Public Function Specifications

### 1. `run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]`
Preserved `0.5.0` behavior:
- Validate `--unit` if provided via `_validate_unit_id` (reject empty, leading `.`, `/`, `\`, `..`, `\x00` with `BLOCKING` `PACKET_INVALID_UNIT_ID`).
- Resolve paths via `_resolve_packet_paths(legacy_root, unit_id, opts)` (`--run-dir` or `resolve_trust_root` + `resolve_workspace_layout`, plus optional `--map` override). Fail closed with `PACKET_LAYOUT_ERROR` on `ValueError`.
- Collect candidate files via `_collect_packet_candidates(role_alias, legacy_root, unit_id, paths)`, safely resolving the unit's legacy file within `legacy_root` via `read_repo_file_bounded` (rejecting traversal, symlink escapes, and denylisted secret files).
- Delegate to `build_role_packet_contract(role_alias, unit_id, candidates)`; fail closed with `PACKET_CONTRACT_ERROR` on `ValueError`.
- Apply physical blindness filtering via `_filter_physical_files(role_spec.role, allowed)`: strip any file whose key or resolved basename contains `test_blind`, `kp4.diff`, or `surface_baseline.json` for `code_builder`, and strip `decisions.json` for `code_builder`, `cold_auditor`, and `overall_auditor`.
- Return sealed `FactEnvelope` and formatted `"packet"` CLI receipt with `role`, `stage`, `read_only_files`, `denied_artifacts`, and `blindness_contract`.

### 2. `run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]` (P10)
- Parse `as_json = _opt_bool(opts, "json")`, `legacy_root = _opt_get(opts, "legacy-repo")`, `venv_path = _opt_get(opts, "venv")`.
- Run core environment checks:
  1. `bwrap_status, bwrap_f = _check_bwrap_driver()` (via `get_sandbox_driver("bwrap").probe_driver("bwrap")`).
  2. `pts_status, pts_f = _check_dev_pts()` (`WARNING` `DOCTOR_DEVPTS_MISSING` if `/dev/pts` absent).
  3. `trust_status, trust_f = _check_trust_root_writable(legacy_root)`.
  4. **P10 unconditional Python toolchain check**: ALWAYS call `py_status, py_f = _check_python_toolchain(venv_path)`, which calls `get_toolchain_supply("python").check_toolchain(venv_path)` even when `venv_path is None`.
     - If `get_toolchain_supply("python").check_toolchain(venv_path)` raises an exception, return `("missing", [Finding("DOCTOR_TOOLCHAIN_UNAVAILABLE", "BLOCKING", ...)])`.
     - Append all returned toolchain findings (`py_f`, including `BLOCKING` `DOCTOR_VENV_PIP_MISSING`, `BLOCKING` `DOCTOR_PYTHON_MISSING`, `BLOCKING` `DOCTOR_VENV_MISSING`, and `WARNING` `DOCTOR_UV_STANDALONE_PYTHON`) to `findings`.
     - Record `("venv_python", py_status)` in `details` when `venv_path is not None`, and `("default_python", py_status)` in `details` when `venv_path is None`.
- If `legacy_root is not None`, run `git_status, git_f = _check_legacy_git_clean(legacy_root)` (read-only `git status --porcelain`; never mutates `legacy_root`) and append `("legacy_git_clean", git_status)`.
- Compute `ok = not _is_blocking(findings)` (so missing `pip` or missing `/usr/bin/python3` fails closed with `ok: false`).
- Return `(seal_envelope("host_ops.doctor", _TRUST_TIER, ("host_ops.doctor",), (), tuple(findings)), format_cli_receipt("doctor", ok, summary, tuple(details), tuple(findings), as_json))`.

### 3. `run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]`
Preserved `0.5.0` behavior:
- Default `--mode` to `"host_agent"`; reject unsupported modes with `BLOCKING` `INIT_INVALID_MODE`.
- Render `_HOST_AGENT_TEMPLATE` or `_API_TEMPLATE` (no `[target_policy]` keys).
- If `--output` is omitted, return template in `details` with `written = "false"`.
- If `--output` already exists, fail closed with `BLOCKING` `INIT_TARGET_EXISTS` without overwriting.
- Otherwise write atomically via `write_atomic_text(output, template)` and return `written = "true"`.

### 4. `run_record_audit(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]` (P9)
1. **Normalize stage**: `_normalize_audit_stage(stage, opts)` (`kp1c`, `kp2b`, `kp4`, falling back to `--stage` if `stage` is empty). Fail closed with `RECORD_AUDIT_INVALID_STAGE` otherwise.
2. **Load and parse report**: `_load_and_parse_report(norm_stage, opts)` reads `--report` (bounded UTF-8), parses via `parse_audit_report`, and verifies `report.scope == _STAGE_TO_SCOPE[norm_stage]`. Fail closed with `RECORD_AUDIT_REPORT_MISSING`, `RECORD_AUDIT_PARSE_ERROR`, or `RECORD_AUDIT_SCOPE_MISMATCH`.
3. **Resolve targets**: `_resolve_audit_targets(norm_stage, legacy_root, opts, report)` validates `--unit` (required for `kp2b` -> `RECORD_AUDIT_MISSING_UNIT`, path-checked -> `PACKET_INVALID_UNIT_ID`), resolves `(base_dir, map_path)`, and loads stage source texts and expected fingerprints (`kp1c`: `structure_map.md` + optional `surface_baseline.json`; `kp2b`: `structure_map.md`, `design.md`, `test_blind.py` with `slice_fp`/`design_fp`/`test_fp`; `kp4`: `structure_map.md` + `metadata/kp4.diff`).
4. **Require explicit `--auditor-family` (P9)**:
   - `_resolve_families(opts)` reads `builder_fam = _opt_str(opts, "builder-family")` and `auditor_fam = _opt_str(opts, "auditor-family")`.
   - If `not auditor_fam`, **NEVER** fall back to `report.auditor_family`; fail closed with `BLOCKING` `RECORD_AUDIT_MISSING_AUDITOR_FAMILY`.
5. **Verify auditor report**:
   - `_verify_audit_stage(norm_stage, report, sources, expected_fps, builder_fam, auditor_fam)` runs `verify_auditor_report(report, sources, expected_fps, builder_fam, auditor_fam, ())`, plus `verify_kp3_audit_seal(...)` when `norm_stage == "kp2b"`, and checks `report.verdict.upper() == "PASS"`.
   - If `_is_blocking(findings)`, fail closed without writing any receipt or index entry.
6. **Load host-only `0o600` signing key (P9)**:
   - `_load_signing_key(opts, legacy_root, base_dir)` calls `load_audit_signing_key(_opt_get(opts, "audit-key"), (legacy_root, base_dir))`.
   - If `key_bytes is None`:
     - Emit `BLOCKING` `AUDIT_KEY_UNAVAILABLE` when `reason == "audit_key_missing"`.
     - Emit `BLOCKING` `AUDIT_KEY_INSECURE` for all other reasons (`audit_key_inside_forbidden_root`, `audit_key_symlink_forbidden`, `audit_key_not_regular_file`, `audit_key_wrong_owner`, `audit_key_insecure_permissions`, `audit_key_too_short`, `audit_key_unreadable`).
     - Fail closed immediately without writing any receipt or `index.json`.
7. **Sign and write verified receipt (P9)**:
   - Compute `expected_fp = compute_fingerprint(raw_report.encode("utf-8"))`.
   - Compute `sig_hex = compute_receipt_hmac(key_bytes, norm_stage, scope_id, expected_fp, builder_fam, auditor_fam)`.
   - Atomically write `metadata/receipts/{stage}_{scope_id}.json` and update `metadata/receipts/index.json` preserving existing entries, storing `"custody_scheme": "hmac-sha256-v1"` and `"hmac_sha256": sig_hex` alongside `auditor_family`, `builder_family`, `expected_fp`, `receipt_file`, `scope`, `scope_id`, `stage`, and `target_fingerprints`.
   - Return sealed `FactEnvelope` and formatted `"record-audit"` CLI receipt with `stage`, `scope_id`, `receipt_path`, `index_path`, `expected_fp`, `builder_family`, `auditor_family`, `custody_scheme`, and `hmac_sha256` in `details`.

## Helper Decomposition (All `CC <= 6`, `nesting <= 3`, `lines <= 25`)
- Shared: `_make_finding`, `_opt_get`, `_opt_str`, `_opt_bool`, `_is_blocking`, `_validate_unit_id`, `_read_utf8_bounded`.
- Packet: `_derive_repo_artifacts`, `_resolve_packet_paths`, `_is_safe_rel_file`, `_resolve_safe_legacy_file`, `_read_map_bounded`, `_find_unit_legacy_file`, `_collect_unit_candidates`, `_collect_repo_candidates`, `_collect_packet_candidates`, `_base_has_token`, `_has_any_token`, `_is_physically_denied`, `_filter_physical_files`, `_fail_packet`, `_build_packet_ok`.
- Doctor: `_classify_bwrap_status`, `_check_bwrap_driver`, `_check_dev_pts`, `_check_python_toolchain`, `_nearest_existing_dir`, `_check_trust_root_writable`, `_run_git_status`, `_check_legacy_git_clean`, `_finalize_doctor`.
- Init: `_render_init_template`, `_handle_init_output`.
- Record-Audit: `_fail_record_audit`, `_resolve_audit_base_dir`, `_find_baseline_text`, `_load_kp1c_targets`, `_read_kp2b_files`, `_load_kp2b_targets`, `_load_kp4_targets`, `_load_stage_targets`, `_verify_audit_stage`, `_load_receipt_index`, `_build_receipt_index_entry`, `_write_verified_receipt`, `_normalize_audit_stage`, `_load_and_parse_report`, `_resolve_audit_targets`, `_resolve_families`, `_load_signing_key`, `_sign_and_store_audit`.
