# Unit Design: `host_ops` (`reharn/units/host_ops.py`)

## 1. Unit Contract & Identity

- **Unit ID**: `host_ops`
- **Order**: `22`
- **File**: `reharn/units/host_ops.py`
- **Zone**: `unit` (Zero-LLM Host-Agent Plumbing)
- **Cut Scope**: `adapt`
- **Depends On**:
  - `reharn.core.ir_core` (`BLOCKING_SEVERITIES`, `FactEnvelope`, `Finding`, `RoleSpec`, `UncheckedItem`, `seal_envelope`)
  - `reharn.core.ports_core` (`SandboxDriver`)
  - `reharn.core.role_contract_core` (`build_role_packet_contract`)
  - `reharn.core.map_core` (`parse_structure_map`)
  - `reharn.core.pipeline_core` (`resolve_workspace_layout`, `format_cli_receipt`)
  - `reharn.adapters.registry` (`get_sandbox_driver`)
  - `reharn.units.repo_io` (`read_repo_file_bounded`, `write_atomic_text`)
  - `reharn.units.trust_store_io` (`resolve_trust_root`)
- **Forbidden Imports (Hard Isolation)**:
  - MUST NEVER import `model_gateway`, `room_runner`, `local_gates`, `stage_baseline_map`, `stage_unit_verify`, `cli`, or any adapter module directly (`reharn.adapters.sandbox.*`, `reharn.adapters.lang.*`). All sandbox access MUST go through `reharn.adapters.registry.get_sandbox_driver`.
- **Allowed Env**: `["PATH"]`
  - **Static Env Discipline**: NEVER reference bare `os.environ`, `os.environ[...]`, or `if "PATH" in os.environ:`. If `PATH` is read, use ONLY `os.environ.get("PATH", "")`.
- **Allowed Meta Imports**: `["os", "pathlib", "shutil", "subprocess", "sys"]`
  - **No `open` / No `tempfile`**: Builtin `open(...)` and `tempfile` are NOT in `allowed_meta_imports`. Use `repo_io.read_repo_file_bounded(...)` for bounded repo/map text reads, `repo_io.write_atomic_text(path, content)` for atomic writes, and `os.access(..., os.W_OK)` for writability checks.
- **Target Policy / TCB Limits**:
  - Pure Python stdlib (`stdlib_only = true`, `allowed_third_party = []`)
  - `max_cc = 6` per function
  - `max_nesting = 3` per function
  - `max_lines = 25` per function
  - `forbid_inline_branch = true` (`0` `ast.IfExp` ternary expressions)
  - `require_load_purity = true` (`0` module-level load events; only literals/constants at top level)

---

## 2. Exact Public Signatures & IR `Finding` Schema

```python
def run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```

All `Finding` instances MUST use the exact 6-field `ir_core.Finding` dataclass:

```python
Finding(
    code="<CODE>",
    severity="BLOCKING" | "WARNING",
    unit_id="host_ops",
    pointer="<specific path, flag, or role>",
    message="<concise diagnostic message>",
    suggestion="<actionable remediation step>",
)
```

All three functions accept `opts: tuple[tuple[str, str], ...]` and MUST normalize option keys via `key.lstrip("-")` so callers passing either `("--unit", "foo")` or `("unit", "foo")` behave identically. Boolean flags (`--json`) treat `"true"`, `"1"`, `"yes"`, `""` (when flag present) as `True` and `"false"`, `"0"`, `"no"` as `False`.

---

## 3. Detailed Function Specifications

### 3.1 C2: `run_role_packet(role_alias, legacy_root, opts)`

**Purpose**: Deterministically assemble the read-only artifact packet for a zero-history Host-Agent role (`kp1a`, `kp1c`, `kp2a`, `kp2b`, `kp3`, `kp4`) while strictly enforcing the blindness wall and legacy-root path confinement.

**Bounded-Read Constants (Module-Level Literals)**:
- `_MAX_MAP_READ_BYTES = 4 * 1024 * 1024` (4 MiB) — upper bound for reading `structure_map.md` via `repo_io.read_repo_file_bounded`.
- `_MAX_LEGACY_READ_BYTES = 4 * 1024 * 1024` (4 MiB) — upper bound for bounded denylist/readability verification of legacy unit files via `repo_io.read_repo_file_bounded`.

**Supported Options**:
- `run-dir`: Optional explicit run directory override (containing `structure_map.md`, `surface_baseline.json`, `decisions.json`, `metadata/kp4.diff`, and `units/<unit_id>/`).
- `map`: Optional explicit path to `structure_map.md` (overrides layout/run-dir map path).
- `unit`: Required for unit-scoped roles (`kp2a`, `kp2b`, `kp3`); forbidden for repo-level roles (`kp1a`, `kp1c`, `kp4`).
- `json`: Boolean flag (`"true"` / `"false"`).

**Behavior**:
1. **`unit_id` Validation (Both `--run-dir` and Canonical Modes)**:
   - If `unit` option is provided, validate that it is non-empty, contains no `"/"`, `"\\"`, `".."`, or `"\x00"`, and does not start with `"."`.
   - On invalid `unit_id`, fail closed with:
     `Finding(code="PACKET_INVALID_UNIT_ID", severity="BLOCKING", unit_id="host_ops", pointer=raw_unit_id, message="invalid unit_id path component", suggestion="pass a plain unit identifier without path separators or '..'")`
2. **Workspace Resolution**:
   - **Explicit `--run-dir` mode**: resolve paths relative to `run_dir`:
     - `structure_map`: `<run_dir>/structure_map.md` (overridden by `--map` if given)
     - `surface_baseline`: `<run_dir>/metadata/surface_baseline.json` if present, else `<run_dir>/surface_baseline.json`
     - `decisions`: `<run_dir>/decisions.json`
     - `kp4_diff`: `<run_dir>/metadata/kp4.diff`
     - `unit_dir`: `<run_dir>/units/<unit_id>` (when `unit_id` is set)
   - **Canonical mode (no `--run-dir`)**:
     - Call `trust_store_io.resolve_trust_root(legacy_root)` -> `(trust_root, repo_id)` and `pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_id)` -> `dict(layout)` containing ONLY the canonical keys:
       `build_manifest`, `events_log`, `kp0_scratch`, `overlay_dir`, `reconstruction_map`, `repo_dir`, `structure_map` (and `design_md`, `probe_scratch`, `test_blind_py`, `unit_dir` when `unit_id` is provided).
     - Catch `ValueError` from `resolve_trust_root` or `resolve_workspace_layout` and fail closed with:
       `Finding(code="PACKET_LAYOUT_ERROR", severity="BLOCKING", unit_id="host_ops", pointer=legacy_root, message=str(exc), suggestion="verify legacy_root and --unit paths are valid")`
     - Derive additional artifact paths explicitly from `repo_dir = layout["repo_dir"]`:
       - `surface_baseline`: `<repo_dir>/metadata/surface_baseline.json` if present, else `<repo_dir>/surface_baseline.json`
       - `decisions`: `<repo_dir>/decisions.json`
       - `kp4_diff`: `<repo_dir>/metadata/kp4.diff`
     - Apply `--map` override to `structure_map` if provided.
3. **Candidate File Discovery, Bounded Reads & Path Confinement**:
   - **Repo-level artifact selection**:
     - For `kp3` (`code_builder`, `role_alias.strip().lower() == "kp3"`): ONLY include `("structure_map.md", os.path.realpath(paths["structure_map"]))` if present on disk. Explicitly OMIT `metadata/kp4.diff`, `surface_baseline.json`, and `decisions.json` from `kp3` candidate read-only files.
     - For all other roles (`kp1a`, `kp1c`, `kp2a`, `kp2b`, `kp4`): collect existing files from the explicit allowlist `structure_map.md`, `surface_baseline.json`, `decisions.json`, `metadata/kp4.diff` as `(artifact_key, os.path.realpath(path))` tuples (so backup files like `decisions.json.bak` are never added).
   - **Unit legacy file confinement (`_find_unit_legacy_file`)**:
     - When `unit_id` is set and `structure_map.md` exists:
       - Read `structure_map.md` via `repo_io.read_repo_file_bounded(map_dir, map_name, _MAX_MAP_READ_BYTES)` (where `map_real = os.path.realpath(map_path)`, `map_dir = os.path.dirname(map_real)`, `map_name = os.path.basename(map_real)`), catching read/parse errors gracefully and returning `None`.
       - Parse with `map_core.parse_structure_map(map_text)` and locate the `UnitContract` matching `unit_id`.
       - Validate `unit.file` via `_resolve_safe_legacy_file(legacy_root, unit.file) -> str`:
         1. Reject empty strings, `"\x00"`, leading `"/"`, `os.path.isabs(...)`, or any `".."` component in `unit.file.replace("\\", "/").split("/")` (return `""`).
         2. Resolve `root_real = os.path.realpath(legacy_root)` and `candidate = os.path.realpath(os.path.join(root_real, norm))`.
         3. Verify `os.path.commonpath([root_real, candidate]) == root_real`, `candidate != root_real`, and `os.path.isfile(candidate)` (rejecting any `..` traversal or symlink escape outside `legacy_root`; return `""` on violation).
         4. Call `repo_io.read_repo_file_bounded(legacy_root, norm, _MAX_LEGACY_READ_BYTES)` inside `try ... except (ValueError, PermissionError, OSError, UnicodeDecodeError): return ""` to enforce repo denylist checks (`.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `.git/**`, `.reharn/**`, `**/test_blind.py`, `**/decisions.json`) on both the relative path and resolved symlink target and ensure bounded UTF-8 readability.
         5. On success return `candidate`; if `_resolve_safe_legacy_file` returns `""`, `_find_unit_legacy_file` fails closed by returning `None` (the violating file is never added to `candidates`).
   - **Strict `kp3` unit-dir allowlist**:
     - When `role_alias.strip().lower() == "kp3"`, ONLY inspect `<unit_dir>/design.md` (NEVER scan arbitrary files, hidden swap files like `.test_blind.py.swp`, backup files, symlinks like `notes.txt -> test_blind.py`, or `__pycache__` in `unit_dir`).
     - For non-`kp3` unit-scoped roles (`kp2a`, `kp2b`), inspect ONLY the explicit unit artifacts `<unit_dir>/design.md` and `<unit_dir>/test_blind.py` (when present on disk).
   - **Mandatory `os.path.realpath` Resolution**:
     - Every candidate file path MUST be resolved via `real_path = os.path.realpath(candidate_path)` BEFORE passing `(artifact_key, real_path)` into `role_contract_core.build_role_packet_contract`.
4. **Contract Delegation & Physical Blindness Wall**:
   - Delegate strictly to `role_contract_core.build_role_packet_contract(role_alias, unit_id, candidate_files)` returning `(role_spec, allowed_files, stripped_keys)`.
   - If `build_role_packet_contract` raises `ValueError`, fail closed with:
     `Finding(code="PACKET_CONTRACT_ERROR", severity="BLOCKING", unit_id="host_ops", pointer=role_alias, message=str(exc), suggestion="verify role alias (kp1a/kp1c/kp2a/kp2b/kp3/kp4) and --unit requirement")`
   - Apply defense-in-depth physical filtering on `allowed_files` checking BOTH `key` basename and `os.path.basename(os.path.realpath(path))` using a loop/helper over denied token tuples (so `_is_physically_denied` stays well within `CC <= 6`):
     - `_KP3_DENIED_TOKENS = ("test_blind", "kp4.diff", "surface_baseline.json")`: when `role_spec.role == "code_builder"` (`kp3`), physically strip any entry matching any token in `_KP3_DENIED_TOKENS` (covering `test_blind.py`, `.test_blind.py.swp`, `test_blind.py.bak`, `test_blind.py~`, `test_blind.pyc`, `test_blind.cpython-*.pyc`, `kp4.diff`, `surface_baseline.json`, and symlinks targeting any of them).
     - When `role_spec.role in ("code_builder", "cold_auditor", "overall_auditor")` (`kp1c`, `kp2b`, `kp3`, `kp4`): physically strip any entry whose key basename or realpath basename contains `"decisions.json"` (covering `decisions.json`, `decisions.json.bak`, `.decisions.json.swp`, and symlinks targeting any of them).
   - The filesystem path of any stripped file MUST NEVER appear in `read_only_files` or anywhere in the emitted receipt.
5. **Receipt & Envelope**:
   - `details` tuple MUST include:
     - `("role", role_spec.role)`
     - `("stage", role_spec.stage)`
     - `("read_only_files", json.dumps([p for _, p in filtered_files]))`
     - `("denied_artifacts", ",".join(role_spec.denied_artifacts))`
     - `("blindness_contract", blindness_summary)` (concise non-leaking contract statement)
   - Seal envelope with `seal_envelope("host_ops.packet", "HOST_PLUMBING", checked_scope, (), findings)`.
   - Format receipt via `pipeline_core.format_cli_receipt("packet", ok, summary, details, findings, as_json)`.

---

### 3.2 C5: `run_host_doctor(opts)` (H6 Update)

**Purpose**: Read-only pre-flight environment diagnostics for Host-Agent execution. MUST NEVER mutate `legacy_root` or any repository files.

**Supported Options**:
- `legacy-repo`: Optional path to legacy repository root.
- `venv`: Optional path to target Python virtual environment directory.
- `json`: Boolean flag (`"true"` / `"false"`).

**Checks Performed**:
1. **`bwrap` Availability & Smoke-Test Diagnostics (H6)**:
   - Call `adapter_registry.get_sandbox_driver("bwrap").probe_driver("bwrap")`.
   - If `get_sandbox_driver` or `probe_driver` raises an exception, emit:
     `Finding(code="DOCTOR_BWRAP_UNAVAILABLE", severity="BLOCKING", unit_id="host_ops", pointer="bwrap", message=str(exc), suggestion="install bubblewrap (bwrap) and ensure it is on PATH")`
     and return `("missing", [finding])`.
   - Collect all `BLOCKING` findings (`f.severity.upper() in BLOCKING_SEVERITIES`) from the returned `FactEnvelope`:
     - If no blocking findings exist, return `("ok", [])`.
     - If any blocking finding has `code == "DRIVER_SMOKE_FAILED"`, return `("failed", findings)` (distinguishing an installed-but-blocked/failing `bwrap` smoke test from a missing binary).
     - Otherwise (including `code == "DRIVER_UNAVAILABLE"` or any other blocking driver finding), return `("missing", findings)`.
   - Record detail `("bwrap", bwrap_status)` (`"ok"`, `"failed"`, or `"missing"`).
2. **`/dev/pts` Existence**:
   - Check `os.path.isdir("/dev/pts")`.
   - If missing, emit:
     `Finding(code="DOCTOR_DEVPTS_MISSING", severity="WARNING", unit_id="host_ops", pointer="/dev/pts", message="/dev/pts directory not found; PTY tests may skip inside sandbox", suggestion="mount devpts on /dev/pts if PTY test coverage is required")`
   - Record detail `("dev_pts", "ok" or "missing")`.
3. **Target Venv Check (when `--venv` provided)**:
   - Look for `<venv>/bin/python` (fallback `<venv>/bin/python3`).
   - If missing, emit:
     `Finding(code="DOCTOR_VENV_MISSING", severity="BLOCKING", unit_id="host_ops", pointer=venv_path, message="target venv python executable not found", suggestion="create a virtualenv with uv venv --python /usr/bin/python3")`
   - Otherwise resolve `real_py = os.path.realpath(py_path)`.
   - If `".local/share/uv/"` in `real_py.replace("\\", "/")`:
     - Emit:
       `Finding(code="DOCTOR_UV_STANDALONE_PYTHON", severity="WARNING", unit_id="host_ops", pointer=real_py, message="standalone uv CPython fails execvp inside bwrap", suggestion="recreate target venv with: uv venv --python /usr/bin/python3")`
   - Record detail `("venv_python", real_py)`.
4. **Trust-Root Writable Check**:
   - If `--legacy-repo` is provided and `os.path.isdir(legacy_root)`: resolve `(trust_root, _repo_id) = trust_store_io.resolve_trust_root(legacy_root)` (catching `ValueError` and emitting `Finding(code="DOCTOR_TRUST_ROOT_INVALID", severity="BLOCKING", unit_id="host_ops", pointer=legacy_root, message=str(exc), suggestion="pass a valid legacy_root path and writable XDG_STATE_HOME")`) and check writability of the nearest existing ancestor directory via `os.access(ancestor, os.W_OK)`.
   - If `--legacy-repo` is omitted: check writability of nearest existing ancestor of `os.path.expanduser("~/.local/state")`.
   - If not writable, emit:
     `Finding(code="DOCTOR_TRUST_ROOT_UNWRITABLE", severity="BLOCKING", unit_id="host_ops", pointer=checked_dir, message="trust root directory is not writable", suggestion="set XDG_STATE_HOME to a writable directory or fix permissions")`
   - Record detail `("trust_root_writable", "true" or "false")`.
5. **Clean `legacy_root` Git Status Check (when `--legacy-repo` provided)**:
   - If not `os.path.isdir(legacy_root)`: emit:
     `Finding(code="DOCTOR_LEGACY_MISSING", severity="BLOCKING", unit_id="host_ops", pointer=legacy_root, message="legacy_root directory does not exist", suggestion="pass an existing repository path to --legacy-repo")`
   - Else if `os.path.exists(os.path.join(legacy_root, ".git"))`:
     - Run `subprocess.run(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", legacy_root, "status", "--porcelain"], capture_output=True, text=True, check=False, timeout=15)` (using `--no-optional-locks` and `-c core.fsmonitor=false` so doctor never mutates `.git/index` or executes untrusted fsmonitor hooks).
     - Catch `(subprocess.TimeoutExpired, FileNotFoundError, OSError)` and emit:
       `Finding(code="DOCTOR_GIT_STATUS_FAILED", severity="BLOCKING", unit_id="host_ops", pointer=legacy_root, message=f"git status failed: {exc}", suggestion="ensure git is installed on PATH and repository is accessible")`
     - If `returncode != 0`: emit:
       `Finding(code="DOCTOR_GIT_STATUS_FAILED", severity="BLOCKING", unit_id="host_ops", pointer=legacy_root, message="git status exited non-zero", suggestion="inspect git repository health in legacy_root")`
     - Else if `stdout.strip()`: emit:
       `Finding(code="DOCTOR_LEGACY_DIRTY", severity="BLOCKING", unit_id="host_ops", pointer=legacy_root, message="legacy_root has uncommitted changes", suggestion="commit or stash changes in legacy_root before running ReHarn")`
     - Record detail `("legacy_git_clean", "true" or "false")`.

**Envelope & Receipt**:
- `ok` is `True` iff zero `BLOCKING` findings exist (`WARNING` findings do not fail `ok`).
- Seal via `seal_envelope("host_ops.doctor", "HOST_PLUMBING", checked_scope, (), tuple(findings))`.
- Format via `pipeline_core.format_cli_receipt("doctor", ok, summary, details, tuple(findings), as_json)`.

---

### 3.3 C6: `run_host_init(opts)` (H7 Alignment)

**Purpose**: Emit or atomically write a clean host-only `reharn.toml` configuration template without duplicating any `TargetPolicy` keys, with complete 5-role cross-family API endpoints aligned with `model_gateway` OpenAI and Anthropic wire formats.

**Supported Options**:
- `mode`: `"host_agent"` (default) or `"api"`.
- `output`: Optional target file path.
- `json`: Boolean flag (`"true"` / `"false"`).

**Behavior**:
1. Validate `mode` in `("host_agent", "api")`. If invalid, emit:
   `Finding(code="INIT_INVALID_MODE", severity="BLOCKING", unit_id="host_ops", pointer=mode, message=f"unsupported init mode: {mode}", suggestion="use --mode host_agent or --mode api")`
   and return failed `(FactEnvelope, receipt)`.
2. Build host-only TOML template (MUST parse cleanly with `room_core.parse_harness_config` with zero findings):
   - MUST NOT contain `[target_policy]` or any `TargetPolicy` key or substring (`lang`, `stdlib_only`, `forbid_inline_branch`, `default_max_cc`, `default_max_nesting`, `default_max_lines`, `allowed_third_party`, `require_load_purity` — avoid even words containing `"lang"` in comments).
   - `host_agent` template includes:
     - `[harness]` with `mode = "host_agent"`, `room_driver = "bwrap"`, `network_mode = "offline"`, `max_audit_attempts = 3`, `max_unit_roundtrips = 3`, `max_seam_roundtrips = 2`, `max_room_steps = 20`, `http_timeout_sec = 60`
     - `[host_agent]` with `zero_history = true`, `cross_model_audit = true`
   - `api` template (`_API_TEMPLATE`, H7-aligned with `model_gateway`) includes:
     - `[harness]` with `mode = "api"`, `room_driver = "bwrap"`, `network_mode = "offline"`, `max_audit_attempts = 3`, `max_unit_roundtrips = 3`, `max_seam_roundtrips = 2`, `max_room_steps = 20`, `http_timeout_sec = 60`
     - All 5 AI role `[[harness.endpoints]]` entries with cross-family diversity, OpenAI `/v1/chat/completions` endpoints for builders, Anthropic `/v1/messages` endpoints for auditors, and allowed env names (`REHARN_BUILDER_API_KEY` / `REHARN_AUDITOR_API_KEY`):
       1. `role = "restructure_agent"`, `family = "openai"`, `endpoint = "https://api.openai.com/v1/chat/completions"`, `model = "gpt-4.1"`, `api_key_env = "REHARN_BUILDER_API_KEY"`
       2. `role = "architect"`, `family = "openai"`, `endpoint = "https://api.openai.com/v1/chat/completions"`, `model = "gpt-4.1"`, `api_key_env = "REHARN_BUILDER_API_KEY"`
       3. `role = "code_builder"`, `family = "openai"`, `endpoint = "https://api.openai.com/v1/chat/completions"`, `model = "gpt-4.1"`, `api_key_env = "REHARN_BUILDER_API_KEY"`
       4. `role = "overall_auditor"`, `family = "anthropic"`, `endpoint = "https://api.anthropic.com/v1/messages"`, `model = "claude-sonnet-4-20250514"`, `api_key_env = "REHARN_AUDITOR_API_KEY"`
       5. `role = "cold_auditor"`, `family = "anthropic"`, `endpoint = "https://api.anthropic.com/v1/messages"`, `model = "claude-sonnet-4-20250514"`, `api_key_env = "REHARN_AUDITOR_API_KEY"`
3. Output handling:
   - If `output` is provided:
     - If `os.path.exists(output)`: fail closed with:
       `Finding(code="INIT_TARGET_EXISTS", severity="BLOCKING", unit_id="host_ops", pointer=output, message="target file already exists; refusing to overwrite", suggestion="remove the existing file or pass a new --output path")`
       and return `(envelope, receipt)` with `ok=False`.
     - Otherwise call `repo_io.write_atomic_text(output, template)`.
     - Set `details = (("mode", mode), ("output", output), ("written", "true"))`.
   - If `output` is omitted:
     - Do not write to disk.
     - Set `details = (("mode", mode), ("written", "false"), ("template", template))`.
4. Seal via `seal_envelope("host_ops.init", "HOST_PLUMBING", ("host_ops.init",), (), tuple(findings))`.
5. Format via `pipeline_core.format_cli_receipt("init", ok, summary, details, tuple(findings), as_json)`.

---

## 4. Decomposition Plan (Keeping Every Function `CC <= 6`, `nesting <= 3`, `lines <= 25`)

- Constants: `_MAX_MAP_READ_BYTES = 4 * 1024 * 1024`, `_MAX_LEGACY_READ_BYTES = 4 * 1024 * 1024`, `_KP3_DENIED_TOKENS = ("test_blind", "kp4.diff", "surface_baseline.json")`, `_DECISIONS_DENIED_ROLES = ("code_builder", "cold_auditor", "overall_auditor")`.
- `_make_finding(code, severity, pointer, message, suggestion) -> Finding`: build standard `host_ops` `Finding`.
- `_opt_get(opts, name) -> str | None`: normalize `k.lstrip("-")`, return value or `None`.
- `_opt_bool(opts, name) -> bool`: parse boolean option value.
- `_is_blocking(findings) -> bool`: check if any finding has severity in `BLOCKING_SEVERITIES`.
- `_validate_unit_id(unit_id) -> Finding | None`: reject `/`, `\`, `..`, `\x00`, leading `.`, or blank strings.
- `_derive_repo_artifacts(repo_dir) -> dict[str, str]`: derive `surface_baseline` (`metadata/surface_baseline.json` fallback `surface_baseline.json`), `decisions` (`decisions.json`), and `kp4_diff` (`metadata/kp4.diff`) from `repo_dir`.
- `_resolve_packet_paths(legacy_root, unit_id, opts) -> dict[str, str]`: resolve `--run-dir` vs canonical `trust_store_io.resolve_trust_root` + `pipeline_core.resolve_workspace_layout` + `--map`.
- `_is_safe_rel_file(rel_file) -> str`: normalize separators and reject empty, `\x00`, absolute paths, or `..` segments; return normalized relative path or `""`.
- `_resolve_safe_legacy_file(legacy_root, rel_file) -> str`: enforce `os.path.realpath(legacy_root)` containment (`commonpath`), `isfile`, and `repo_io.read_repo_file_bounded(legacy_root, norm, _MAX_LEGACY_READ_BYTES)` denylist/bounded-read validation; return resolved realpath or `""`.
- `_read_map_bounded(map_path) -> str`: read `structure_map.md` via `repo_io.read_repo_file_bounded(map_dir, map_name, _MAX_MAP_READ_BYTES)`; return `""` on missing/error.
- `_find_unit_legacy_file(legacy_root, map_path, unit_id) -> tuple[str, str] | None`: read map via `_read_map_bounded`, parse via `map_core.parse_structure_map`, validate `unit.file` via `_resolve_safe_legacy_file`, and return `(unit.file, safe_real)` or `None`.
- `_collect_unit_candidates(role_alias, unit_dir) -> list[tuple[str, str]]`: strict allowlist — ONLY `design.md` for `kp3`; `design.md` + `test_blind.py` for `kp2a`/`kp2b` — always resolved via `os.path.realpath`.
- `_collect_repo_candidates(role_alias, paths) -> list[tuple[str, str]]`: for `kp3`, collect only `structure_map.md` (omitting `kp4.diff`, `surface_baseline.json`, and `decisions.json`); for other roles, collect existing `_REPO_ARTIFACT_KEYS`.
- `_collect_packet_candidates(role_alias, legacy_root, unit_id, paths) -> tuple[tuple[str, str], ...]`: assemble existing `(key, real_path)` pairs.
- `_base_has_token(key, path, token) -> bool`: check basename of `key` and `os.path.realpath(path)` for `token`.
- `_has_any_token(key, path, tokens) -> bool`: iterate over `tokens` calling `_base_has_token` (keeps `_is_physically_denied` at `CC <= 6`).
- `_is_physically_denied(role, key, path) -> bool`: defense-in-depth check delegating to `_has_any_token(key, path, _KP3_DENIED_TOKENS)` for `code_builder` and `_base_has_token(key, path, "decisions.json")` for `_DECISIONS_DENIED_ROLES`.
- `_filter_physical_files(role, files) -> tuple[tuple[str, str], ...]`: strip physically denied files.
- `_classify_bwrap_status(findings) -> str`: return `"ok"` if empty, `"failed"` if any finding has `code == "DRIVER_SMOKE_FAILED"`, else `"missing"`.
- `_check_bwrap_driver() -> tuple[str, list[Finding]]`: probe `bwrap` via `adapter_registry.get_sandbox_driver` and delegate status classification to `_classify_bwrap_status`.
- `_check_dev_pts() -> tuple[str, list[Finding]]`: check `/dev/pts`.
- `_locate_venv_python(venv_path) -> str | None`: locate `<venv>/bin/python` or `<venv>/bin/python3`.
- `_check_target_venv(venv_path) -> tuple[str, list[Finding]]`: check `<venv>/bin/python`, `realpath`, and `.local/share/uv/`.
- `_nearest_existing_dir(path) -> str`: walk up parent dirs until existing.
- `_check_trust_root_writable(legacy_root) -> tuple[str, list[Finding]]`: resolve trust root and check `os.access(..., os.W_OK)`.
- `_run_git_status(legacy_root) -> tuple[str, list[Finding]]`: run read-only `git --no-optional-locks -c core.fsmonitor=false -C <legacy_root> status --porcelain`.
- `_check_legacy_git_clean(legacy_root) -> tuple[str, list[Finding]]`: check legacy directory and delegate to `_run_git_status`.
- `_render_init_template(mode) -> str`: return static host-only TOML template for `host_agent` or `api`.
- `_handle_init_output(mode, output, template) -> tuple[bool, tuple[tuple[str, str], ...], tuple[Finding, ...], str]`: handle dry-run vs fail-closed atomic write.
- Public entrypoints: `run_role_packet`, `run_host_doctor`, `run_host_init`.
