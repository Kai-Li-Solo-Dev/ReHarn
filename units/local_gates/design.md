# Unit Design: `local_gates`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json
import os
import tempfile

from reharn.core import (
    ir_core,
    map_core,
    pipeline_core,
)
from reharn.core.ir_core import (
    FactEnvelope,
    Finding,
    RepoCutPlan,
    UnitContract,
)
from reharn.units import (
    local_gate_stages,
    local_sandbox,
    local_scan,
    repo_io,
)
```
- Pure stdlib only (`json`, `os`, `tempfile`); `allowed_env = []` (never access `os.environ`, `os.getenv`, or `os.environb`); `allowed_meta_imports = ["os", "tempfile", "open"]` (do NOT import `shutil`, `subprocess`, `pathlib`, or `sys`).
- Dependencies strictly limited to `[unit.local_gates].depends_on`: `ir_core`, `map_core`, `map_to_env_core`, `pipeline_core`, `repo_io`, `local_sandbox`, `local_scan`, `local_gate_stages`. (Do NOT import `trust_store_io`, `adapter_registry`, `model_gateway`, or `room_runner`.)
- Every function MUST satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`, `0` `ast.IfExp` (no inline ternary expressions), and `0` load events (no module-level I/O or impure calls).
- Total module size: thin facade (~220–260 lines).

## Exact Public Signatures
```python
def run_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_export_patch(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_report(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

## Module Constants
- `_ACTIVE_SCOPES = ("adapt", "reconstruct")`

## Behavioral Specifications

### 1. Direct Delegation (`run_local_scan` & `run_local_gate`)
- `run_local_scan(legacy_root, lang, opts)` delegates directly to `local_scan.execute_local_scan(legacy_root, lang, opts)` and returns its `(FactEnvelope, str)` unchanged.
- `run_local_gate(stage, legacy_root, opts)` delegates directly to `local_gate_stages.execute_local_gate(stage, legacy_root, opts)` and returns its `(FactEnvelope, str)` unchanged.
- Neither function mutates `legacy_root` or modifies `opts`.

### 2. Patch & Manifest Export (`run_export_patch`)
- Resolves `as_json = _opt_bool(opts, "json")` and `paths = dict(local_sandbox.resolve_local_paths(legacy_root, opts))`.
- Strips `__pycache__` directories and `.pyc` files from `paths["overlay_dir"]` using pure `os` (`os.walk(..., followlinks=False)` and `topdown=False` `os.unlink`/`os.rmdir` — no `shutil`):
  - First verifies `overlay_dir` and `legacy_root` are strictly disjoint (`_are_disjoint`). If not disjoint, fails closed with `BLOCKING` finding `OVERLAY_DISJOINT_VIOLATION` via `local_sandbox.seal_and_format_receipt("export-patch", "local_gates.export_patch", (), (), (finding,), as_json)`.
  - If `overlay_dir` does not exist yet, treats strip count as `0` without error.
- Loads and parses `paths["map_path"]` via `map_core.parse_structure_map`:
  - If `map_path` is not an existing file -> `BLOCKING` `MAP_NOT_FOUND`.
  - On `(ValueError, OSError)` during read/parse -> `BLOCKING` `MAP_PARSE_ERROR`.
- Resolves export output paths:
  - `diff_path`: `os.path.realpath(output_opt)` when `--output` is provided, else `os.path.join(paths["metadata_dir"], "kp4.diff")`.
  - `manifest_path`: `os.path.join(paths["metadata_dir"], ".build_manifest.json")`.
  - Validates both `diff_path` and `manifest_path` are strictly outside `paths["overlay_dir"]` and `legacy_root`. On violation -> `BLOCKING` `INVALID_EXPORT_PATH`.
- Verifies overlay completeness: for every unit in `parsed[4]` with `unit.cut_scope in ("adapt", "reconstruct")`, `os.path.join(paths["overlay_dir"], unit.file)` must exist as a file. Missing units emit `BLOCKING` `MISSING_OVERLAY_UNIT` findings and return early via `local_sandbox.seal_and_format_receipt`.
- Resolves `baseline_fp`:
  - If `os.path.join(paths["metadata_dir"], "surface_baseline.json")` exists and contains a JSON dict with a non-empty string `"baseline_fp"`, uses that value.
  - Otherwise computes `ir_core.compute_fingerprint(map_text.encode("utf-8"))`.
- Applies overlay into target directory:
  - Uses `paths["target_repo"]` when non-empty; otherwise uses a `tempfile.TemporaryDirectory()`.
  - Calls `repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_dir, cut_plan)`:
    - On `(ValueError, FileExistsError, OSError)` -> `BLOCKING` `PATCH_APPLY_FAILED` (`applied_count = 0`, `preserve_verified = False`).
    - If `not patch_res.preserve_verified` -> `BLOCKING` `PRESERVE_HASH_MISMATCH` (`applied_count = len(patch_res.applied_files)`, `preserve_verified = False`).
    - On success: writes `diff_path` atomically via `repo_io.write_atomic_text(diff_path, patch_res.diff_text)`, computes sorted `(rel_path, sha256)` pairs for `patch_res.applied_files` under `target_dir`, and writes `manifest_path` via `repo_io.write_build_manifest(manifest_path, file_hashes, baseline_fp)`.
- Returns `local_sandbox.seal_and_format_receipt("export-patch", "local_gates.export_patch", details, (), findings, as_json)` where `details` is:
  - `("diff_path", diff_path)`
  - `("manifest_path", manifest_path)`
  - `("applied_count", str(count))`
  - `("preserve_verified", "true" | "false")`

### 3. Local Status Report (`run_local_report`)
- Resolves `as_json = _opt_bool(opts, "json")` and `paths = dict(local_sandbox.resolve_local_paths(legacy_root, opts))`.
- Collects 5 deterministic summary details:
  1. `("map_units", unit_count)` and `("active_units", active_count)`: from parsing `paths["map_path"]` (counting total units and units with `cut_scope in ("adapt", "reconstruct")`), or `("missing", "0")` when map is missing or unparseable.
  2. `("baseline", status)`: `"present"` if `os.path.join(paths["metadata_dir"], "surface_baseline.json")` is a file OR `os.path.join(paths["trust_root"], paths["repo_id"], "surface_baseline.json")` is a non-empty file; else `"missing"`. (Uses `paths["trust_root"]` and `paths["repo_id"]` directly without importing `trust_store_io`.)
  3. `("manifest", manifest_summary)`:
     - `"missing"` (no finding) if `os.path.join(paths["metadata_dir"], ".build_manifest.json")` is absent.
     - `("corrupt", BLOCKING MANIFEST_CORRUPT)` if JSON parsing fails, root is not a `dict`, or `data.get("files", {})` is not a `dict`.
     - Otherwise `f"files={len(files)},fp={str(data.get('baseline_fp', ''))[:12]}"` (no finding).
  4. `("diff", diff_summary)`:
     - `"missing"` if `os.path.join(paths["metadata_dir"], "kp4.diff")` is absent.
     - Otherwise `f"lines={len(text.splitlines())},bytes={len(text.encode('utf-8'))}"`.
- Seals `env = ir_core.seal_envelope("local_gates.report", "deterministic", ("report",), (), findings)` and computes `ok = ir_core.resolve_exit_code((env,)) == 0`.
- Formatting:
  - When `as_json` is `False`: renders Markdown `# ReHarn Report\n\n` followed by `- **{key}**: {val}` lines and a trailing newline.
  - When `as_json` is `True`: calls `pipeline_core.format_cli_receipt("report", ok, summary, details, findings, True)` where `summary` is `"report generated"` if `ok`, else `"report failed"`.
- Returns `(env, rendered_text)`.

## Helper Decomposition
- Option & string helpers: `_normalize_opt_key`, `_get_opt`, `_opt_bool`, `_optional_realpath`, `_bool_str`.
- Findings & path helpers: `_blocking_finding`, `_fail_receipt`, `_is_inside`, `_are_disjoint`, `_read_text_file`, `_read_bytes_file`.
- Overlay & map helpers: `_remove_pycache_tree`, `_strip_pycache_safe`, `_load_parsed_map`, `_check_overlay_completeness`.
- Export helpers: `_validate_export_paths`, `_read_baseline_fp`, `_resolve_export_baseline_fp`, `_hash_applied_files`, `_export_details`, `_export_into_target`, `_run_export_with_target`, `_execute_export_patch`.
- Report helpers: `_read_map_summary`, `_read_baseline_summary`, `_read_manifest_summary`, `_read_diff_summary`, `_format_markdown_report`, `_format_report_output`.
- Every helper is single-purpose, pure-stdlib, and satisfies `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0` `ast.IfExp`.
