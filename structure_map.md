# ReHarn `0.6.0` Locked Structure Map — Pre-Scan Planner (`scan_plan_core`), Compact Zone Tracing, Anti-Forgery Audit Custody, Sandbox Hygiene & `local_gates` Decomposition (29 Units)

## KP0 Baseline Summary

- **Legacy Repo**: `/home/kai/repos/ReHarn/benchmarks/.runs/reharn_self_060/_legacy_base` (`0.5.0`, commit `4b28b69`, read-only)
- **KP0 Surface Baseline (`metadata/surface_baseline.json`)**:
  - `baseline_fp`: `e085d76c09f383549876ddade58c1e7dd2e456b7b4ad55e35eff28bcb16a6177`
  - `lang`: `python`
  - `reharn/` package files: `31` (`24` units + `7` `__init__.py` markers)
  - `env_signal_count`: `82` (`dynamic_env_count`: `2`)
  - `CLI entrypoint`: `reharn = reharn.units.cli:main` (14 registered verbs: 6 Porcelain All-API + 8 Plumbing Host-Agent including `record-audit`, plus `--help`/`-h`/`help`)
  - `public_inventory.json`: `166` exports, `115` function signatures, `1` CLI script, `15` env keys

## Architectural Upgrade Summary (`0.5.0` -> `0.6.0`)

### 1. Co-Designed Zone Trace Format & Qualified Spot IDs (P1 + P2)
- **`py_static` (`adapt`, `adapter_lang`)**:
  - Replace flat `ast.walk(tree)` function collection in `_collect_defs_in_file` with a recursive scope-tracking walker tracking enclosing `ClassDef` (`Cls.method`) and enclosing `FunctionDef`/`AsyncFunctionDef` (`outer.<locals>.inner`), matching Python 3.11+ `co_qualname`.
  - Skip `@overload` / `@typing.overload` / `@typing_extensions.overload` stub definitions (non-executable type-checker stubs).
  - Compute `first_lineno = min([node.lineno] + [d.lineno for d in node.decorator_list])` (matching CPython's `code.co_firstlineno` on decorated functions and `@property` accessors) for BOTH the `SpotTable` line field AND `:L<first_lineno>` disambiguation.
  - Emit qualified spot IDs `<relpath>:<qualname>` when `(relpath, qualname)` is unique in the file; when 2 or more definitions share `(relpath, qualname)` (including `@property` getter/setter/deleter AND conditional `if`/`else` definitions), append `:L<first_lineno>` to **ALL** of them (`<relpath>:<qualname>:L<first_lineno>`).
  - Emit `ComplexityMetric.symbol` using the qualified symbol name.
- **`py_zone_probe` (`adapt`, `adapter_lang`)**:
  - **Qualified Runtime Matching (P2)**: `_build_spot_index` indexes spots by `(relpath, qualname)` (and for `:L<first_lineno>` disambiguated definitions, by `(relpath, qualname, first_lineno)`) plus `src/`-stripped aliases; `_make_tracer` matches using `frame.f_code.co_qualname` (Python 3.11+, falling back to `co_name`) and `frame.f_code.co_firstlineno` for disambiguated definitions (covering both `@property` accessors and conditional definitions).
  - **Deduplicated Compact Trace Format & O(1) Fast Hit Tracking (P1)**: `_make_tracer` maps `spot_id -> int` indices on the child pipe, tracks `hit_spots` separately as an O(unique spots) deduplicated list, and deduplicates `chain_map[ep]` per entrypoint. When running large repos in `compact_hits` mode (signaled by `scan_plan_core`), uses a `seen_codes` O(1) skip set keyed by `(co_filename, co_qualname, co_firstlineno)` (NOT raw `CodeType` objects, which ignore `co_filename` in `__eq__`) so alternating call loops incur near-zero overhead and integer-indexed payloads stay tiny (< 5 KB for 1,000+ spots). The **Parent Supervisor** decodes integer spot indices back into string spot IDs using `cfg["spots"]` (failing with `malformed_child_trace` on any out-of-range index) before writing FD-3, so FD-3 remains string spot IDs compatible with `parse_verified_fd_trace`.
  - **Graceful Chain Compaction & Supervisor-Owned Deadline Flush (P1, P7)**: Before framing on the child pipe, if the serialized JSON payload with full `chains` would exceed `_MAX_FRAME_BYTES` (4 MiB), `_child_main` compacts `chains` into a single O(unique spots) summary chain `[{"chain_id": "c0", "entrypoint": "<truncated_summary>", "ordered_spots": hit_spots}]` and appends `"chains_truncated"` to `failure_categories` (non-fatal when tests pass). For P7 timeout hit preservation, the probe stdin JSON carries optional `trace_mode` (`"full_chains"` | `"compact_hits"`, default `"full_chains"`) and `deadline_sec` (`int`, default `0` = disabled; `--timeout` requires `>= 5` seconds, and `local_sandbox` sets `deadline_sec = max(1, timeout_sec - 2)` with `grace_sec = min(1.5, max(0.2, (timeout_sec - deadline_sec) * 0.5))`). When `deadline_sec > 0` expires inside the **Parent Supervisor**, the supervisor sends `SIGTERM` ONLY to the child process and waits up to `grace_sec` for the child's lock-free `SIGTERM` handler (which MUST NOT acquire `trace_lock`, guards against double-flush, writes partial `hit_spots` with `exit_code = 124`, and exits `124`). If the child does not exit within `grace_sec`, the supervisor `SIGKILL`s the child and still writes a nonce-signed `exit_code = 124`, `fault_origin = "environment_error"`, `failure_categories = ("timeout",)` frame with empty hits to FD-3. `_validate_child_trace` accepts `child_rc == 124` matching `exit_code == 124`. `room_driver`'s outer timeout remains the hard last-resort kill switch (`SIGKILL`) while returning any FD-3 bytes already drained.
  - **Environment Fault Classification (P8)**: Detect sandbox/environment failures (such as `"Could not determine home directory"` or sandbox path permission errors) inside `_run_with_pytest` / `_run_with_unittest` and classify them as `fault_origin = "environment_error"` with category `"sandbox_env_error"`.
- **`scan_plan_core` (`reconstruct`, NEW `core`, zero-I/O)**:
  - Pure deterministic pre-scan planner (`classify_test_risks`, `plan_repo_scan`, `merge_batch_traces`) that runs BEFORE invoking any sandbox: inspects spot count, discovered `test_paths` / `doctest_paths`, and static AST risk tags (`pty_risk` for `pexpect`/`pty`/`termios`, `network_risk` for `socket`/`urllib`/`requests`/`http.client`) to choose `single_shot` + `full_chains` (small repos) vs `batched` + `compact_hits` (medium/large repos, isolating risky files into dedicated batches).
  - Deterministically merges multi-batch `ProbeTrace`s into a unified `ChainLock` + per-batch diagnostics so one failing/timed-out/PTY test file never wipes out hits from other batches.
- **`zone_chain_core` (`adapt`, `core`)**:
  - Extend `_is_env_category` to classify `"sandbox"`, `"home_dir"`, `"timeout"`, `"oversized"`, and `"no_tests_collected"` categories as `"environment_error"` rather than `"unit_under_test"`.

### 2. Full Failure & Diagnostic Propagation (P3, P4, P5)
- **P3 (Rich Scan Failure Diagnostics in `local_sandbox` + `local_scan`)**:
  - `local_sandbox.run_zone_in_sandbox` and `run_cmd_in_sandbox` capture and return a bounded, secret-redacted stderr tail (`sanitize_display_output`) alongside `(rc, trace, chain_lock)`.
  - `local_scan` propagates `trace.failure_categories`, `trace.fault_origin`, and the redacted stderr tail directly into `SCAN_TESTS_FAILED` / `SCAN_TESTS_TIMEOUT` finding messages and details rather than reporting only the exit code.
- **P4 (Dark Spot Visibility in `local_scan`)**:
  - `scan` includes dark spot names (bounded list in `details["dark_spots"]` and full sorted list in `surface_baseline.json`) and emits a non-blocking `WARNING` finding (`SCAN_DARK_SPOTS_PRESENT`) whenever `dark_count > 0`, while keeping `ok: true` (exit `0`) for reconnaissance scans.
- **P5 (Explicit `UncheckedItem` Output in `local_sandbox` + `local_gate_stages`)**:
  - `local_sandbox.seal_and_format_receipt` explicitly includes all `UncheckedItem` entries in receipt `details` (`unchecked_count`, `unchecked_scope` formatted as deterministic JSON list of `{"item": ..., "reason": ...}` in JSON mode or semicolon-separated `item: reason` entries in text mode) whenever `unchecked` is non-empty, guaranteeing `gate` never returns `ok: false` without an explicit explanation.

### 3. Configurable Scan Modes, Batched Execution & Sandbox Hygiene (P6, P7, P8)
- **P6 (Explicit Scan Modes & Doctest-Aware Auto-Discovery in `pipeline_core` + `scan_plan_core` + `local_scan`)**:
  - Register `--run-tests` boolean flag on `scan` in `pipeline_core`.
  - `local_scan` ALWAYS calls `test_supply.discover_test_plan(repo_files, config_texts)` (reading `pytest.ini`, `pyproject.toml`, `setup.cfg`, `tox.ini`) and explicitly reports `scan_mode` (`static_only | zone_auto | zone_paths | cmd`):
    - `static_only` (no `--run-tests`, `--test-paths`, or `--test-cmd`): skips sandbox tests, reports `discovered_test_count` / `discovered_doctest_count`, and does NOT emit a misleading `SCAN_DARK_SPOTS_PRESENT` warning.
    - `zone_auto` (`--run-tests` or `--test-paths auto`): plans and executes full discovered `test_paths` + `doctest_paths` + `extra_args` (minus `--exclude-tests`) via `scan_plan_core` (batched for medium/large repos).
    - `zone_paths` (`--test-paths <csv>`): executes specified paths (preserving discovered `extra_args` and matching doctests, minus `--exclude-tests`) via `scan_plan_core`.
- **P7 (Configurable `--timeout` & Supervisor-Owned Deadline Flush in `pipeline_core`, `room_driver`, `py_zone_probe`, `local_sandbox`, `local_scan`, `local_gate_stages`)**:
  - Register `--timeout <seconds>` (validated positive integer, default `60`, applied **per batch** in batched scans/replays) on `scan` and `gate` in `pipeline_core`.
  - `local_sandbox.run_zone_in_sandbox` injects `deadline_sec = max(1, timeout_sec - 2)` and `trace_mode` (`"full_chains"` | `"compact_hits"`) into the probe stdin JSON payload before invoking `room_driver.run_room_process(..., timeout_sec)`.
  - Inside the sandbox, the Parent Supervisor enforces `deadline_sec`, sends `SIGTERM` only to the child, receives the child's flushed partial frame, signs it with `nonce`, and writes it to FD-3 (`exit_code = 124`, `fault_origin = "environment_error"`, `failure_categories = ("timeout",)`). `room_driver._finish_proc` retains outer `SIGKILL` as the last-resort safety net and preserves any FD-3 bytes drained before timeout cleanup.
- **P8 (Isolated Sandbox `HOME` in `room_driver`)**:
  - `room_driver` NEVER forwards host `HOME`. For `bwrap`, `_wrap_bwrap` creates `/home/sandbox` inside `--tmpfs /home` (`--dir /home/sandbox`) and sets `child_env["HOME"] = "/home/sandbox"`. For `seatbelt` / `clean_dir`, `room_driver` creates a dedicated empty temporary directory `<work_dir>/.reharn_home` and sets `child_env["HOME"]` to it.

### 4. Strict Anti-Forgery Audit Receipt Custody with Operator Separation (P9)
- **Threat Model (Operator Separation — Locked at H2)**:
  - Because HMAC-SHA256 is symmetric, the host-only `0o600` signing key MUST be held exclusively by the **Human / CI operator** under a **separate OS UID, separate host, or CI secret store** (never placed in the repo, run-dir, overlay, target-repo, venv, or readable by the Maintainer AI agent; `0o600` + `st_uid == geteuid()` does NOT protect against same-UID processes). HMAC proves operator sign-off on a verified report, not live model execution; the operator must obtain or confirm the cross-family auditor report before signing and run gates from a trusted ReHarn installation.
  - During development, the Maintainer agent runs `gate kp3`/`kp4 --allow-unverified-receipts` to receive deterministic diagnostics (which emits `UncheckedItem("audit_receipt_custody", ...)` -> exit `1`, never green).
  - Combining `--audit-key` (or `REHARN_AUDIT_KEY_FILE`) with `--allow-unsandboxed` (`clean_dir`) MUST fail closed (`AUDIT_KEY_UNSANDBOXED_FORBIDDEN`) before executing any tests, preventing untrusted code from reading the key path or file under the operator's UID.
  - Only the Human / CI operator holding the external key executes signed `reharn record-audit --audit-key <path> --auditor-family <fam>` and green `reharn gate kp3|kp4 --audit-key <path>`.
- **`verify_core` (`adapt`, `core`, zero I/O, pure stdlib `hmac` + `hashlib` + `json`)**:
  - Add `compute_receipt_hmac(key_bytes, stage, scope_id, receipt_fp, builder_family, auditor_family) -> str` and constant-time `verify_receipt_hmac(key_bytes, stage, scope_id, receipt_fp, builder_family, auditor_family, signature_hex) -> tuple[bool, str]` over canonical compact JSON `json.dumps(["reharn-audit-v1", stage, scope_id, receipt_fp, builder_family, auditor_family], separators=(",", ":"), ensure_ascii=True)` (eliminating delimiter-injection ambiguity), failing closed if `len(key_bytes) < 32` or any field is empty.
- **`trust_store_io` (`adapt`, `unit`)**:
  - Single privileged owner of host-only signing key loading via `load_audit_signing_key(key_path: str | None, forbidden_roots: tuple[str, ...]) -> tuple[bytes | None, str]`.
  - Reads explicit `--audit-key <path>` or `REHARN_AUDIT_KEY_FILE` (declared in `trust_store_io.allowed_env`), opening with `os.open(..., os.O_RDONLY | os.O_NOFOLLOW)` and validating via `os.fstat(fd)` (no TOCTOU race): regular file (`S_ISREG`), owner matches `os.geteuid()`, strict `0o600` permissions (`(st_mode & 0o077) == 0`), resolved path strictly outside ALL `forbidden_roots`, and `>= 32` bytes of key material.
- **`pipeline_core` (`adapt`, `core`)**:
  - Add `--audit-key` value flag to `record-audit` and `gate`.
  - Add `--require-kp4-receipt` boolean flag strictly scoped to `gate`.
- **`host_ops.run_record_audit` (`adapt`, `unit`)**:
  - **Requires explicit `--auditor-family`** (fails closed with `RECORD_AUDIT_MISSING_AUDITOR_FAMILY` if omitted; never falls back to `report.auditor_family`).
  - After validating `AuditReport` via `verify_core.verify_auditor_report` (+ `verify_kp3_audit_seal` for `kp2b`), loads the host-only key via `trust_store_io.load_audit_signing_key` (passing all roots known to `record-audit`: `legacy_root` and `base_dir`; `gate` enforces full `forbidden_roots` including `overlay`, `target_repo`, and `venv`) and **fails closed** (`AUDIT_KEY_UNAVAILABLE` / `AUDIT_KEY_INSECURE`) if no valid external key is provided — rejecting unsigned/self-filled receipts.
  - Signs the receipt with `verify_core.compute_receipt_hmac` and writes `custody_scheme = "hmac-sha256-v1"` and `hmac_sha256` into `metadata/receipts/index.json`.
- **`local_receipts` (`reconstruct`, `unit`, called by `local_gate_stages`)**:
  - Unless explicitly bypassed with `--allow-unverified-receipts` (which emits `UncheckedItem("audit_receipt_custody", ...)` -> exit `1`), loads the host-only key via `trust_store_io.load_audit_signing_key` (with full `forbidden_roots`: `legacy_root`, `base_dir`, `overlay_dir`, `target_repo`, `venv_path`) and verifies every required receipt (`kp1c:map` + selected `kp2b:<unit>` in `gate kp3`; `kp1c:map` + all active `kp2b:<unit>` in `gate kp4`, plus `kp4:kp4` when `--require-kp4-receipt` is set):
    1. Rejects missing or unsigned receipts (`AUDIT_RECEIPT_MISSING` / `AUDIT_RECEIPT_UNSIGNED`),
    2. Verifies receipt SHA-256 against `expected_fp`,
    3. Verifies constant-time HMAC-SHA256 via `verify_core.verify_receipt_hmac` (`AUDIT_RECEIPT_SIGNATURE_INVALID`),
    4. Re-runs `verify_core.verify_auditor_report` (+ `verify_kp3_audit_seal` for `kp2b`) against live artifacts,
    5. When `require_kp4=True`, compares `live_diff_fp` (SHA-256 of the live `diff_text` returned by `repo_io.apply_overlay_as_patch` in the current `gate kp4` run) against the `kp4.diff` fingerprint in the signed KP4 receipt, emitting `BLOCKING` `AUDIT_RECEIPT_STALE_DIFF` on mismatch (blocking post-audit overlay tampering).
  - Staged KP4 workflow (Human/CI operator holds key): run `gate kp4` (verifies signed `kp1c` + all `kp2b` receipts + full system/batched-replay/publish-wheel gates) -> `export-patch` -> `record-audit --stage kp4 --auditor-family <fam> --audit-key <key>` -> `gate kp4 --require-kp4-receipt --audit-key <key>` (verifies signed `kp4` receipt bound to live `diff_text` SHA-256).

### 5. `doctor` Default `python3` Check (P10)
- **`py_toolchain` (`adapt`, `adapter_lang`)**:
  - When `check_python_toolchain(None)` is called (no `--venv`), resolve `python3` strictly using the sandbox room's effective PATH (`shutil.which("python3", path="/usr/bin:/bin")`) with **no fallback to host `sys.executable`** (if missing from `/usr/bin:/bin`, emit **`BLOCKING`** `DOCTOR_PYTHON_MISSING`).
  - For BOTH `--venv` and default `python3`, inspect the resolved interpreter's prefix for exact `pip` binaries (`bin/pip`, `bin/pip3`, `bin/pip3.<minor>` — NEVER matching `pipx`/`pipenv`) or `site-packages/pip` / `dist-packages/pip`, emitting **`BLOCKING`** `DOCTOR_VENV_PIP_MISSING` whenever `pip` is unavailable.
- **`host_ops.run_host_doctor` (`adapt`, `unit`)**:
  - Always invoke `adapter_registry.get_toolchain_supply("python").check_toolchain(venv_path)` even when `--venv` is omitted, reporting the inspected Python binary and propagating any `DOCTOR_VENV_PIP_MISSING` / `DOCTOR_UV_STANDALONE_PYTHON` findings.

### 6. Decomposition of `local_gates.py` (2,725 Lines -> 5 Cohesive `unit`-Tier Modules)
- **`local_sandbox`** (`reconstruct`, NEW `reharn/units/local_sandbox.py`): Shared Host-Agent sandbox execution (`run_zone_in_sandbox`, `run_cmd_in_sandbox`), isolated tree copy, `resolve_local_paths`, `resolve_timeout_sec`, `verify_legacy_integrity` (`LEGACY_ROOT_MUTATED` + auxiliary `LEGACY_ROOT_DIRTY`), redacted stderr tail capture (P3), and `seal_and_format_receipt` with explicit `UncheckedItem` rendering (P5).
- **`local_receipts`** (`reconstruct`, NEW `reharn/units/local_receipts.py`): Cryptographic HMAC-SHA256 audit receipt verification (`verify_stage_audit_receipts`) for `kp1c`, `kp2b`, and `kp4` (P9).
- **`local_scan`** (`reconstruct`, NEW `reharn/units/local_scan.py`): Standalone repo & `--unit` scan (`execute_local_scan`) implementing P3, P4, P6, and P7.
- **`local_gate_stages`** (`reconstruct`, NEW `reharn/units/local_gate_stages.py`): Deterministic `gate kp1`, `gate kp3`, and `gate kp4` evaluation (`execute_local_gate`) delegating to `local_sandbox` and `local_receipts`.
- **`local_gates`** (`adapt`, `reharn/units/local_gates.py`): Thin public facade (~250 lines) preserving ALL 4 existing public entrypoints (`run_local_scan`, `run_local_gate`, `run_export_patch`, `run_local_report`) with zero breaking changes to `cli` or external callers.

### 7. Post-KP4 Repository Sync Plan (P11 + P12)
Outside the `reharn/` package overlay, after KP4 passes:
1. **P11 (CI `real_bwrap` E2E)**: Update `.github/workflows/ci.yml` on Linux to install `bubblewrap` (`sudo apt-get install -y bubblewrap`) and run the full KP0->KP4 `real_bwrap` E2E test suite (removing `-k "not real_bwrap"`).
2. **P12 (Self Zero-Dark + `repo_io` Blind Test Compatibility)**:
   - Update `units/repo_io/test_blind.py` so `REHARN_CONFIG` tests comply with `py_static.validate_blind_test_ast` (`DYNAMIC_ENV_READ`) and pass `reharn scan --unit repo_io`.
   - Re-scan all 29 units under the new P2 qualified spot IDs and add blind tests across all units with dark spots (including `map_core`, `room_core`, `room_driver`, `trust_store_io`, `verify_core`, `py_static`, `room_runner`, `stage_baseline_map`, `scan_plan_core`, and the 4 new `local_*` units) until ReHarn achieves `0` dark spots across its entire self-codebase.
3. **Version & Doc Sync**: Bump `pyproject.toml` to `0.6.0` and synchronize `spec.md`, `acceptance.md`, `structure_map.md`, `README.md`, `README.zh-TW.md`, `docs/agent-playbook.md`, and `docs/maintainer.md` (including Operator Separation rules for P9) to `0.6.0` (29 units).

## Architecture Synthesis & Surgical Cut Plan (`0.5.0` -> `0.6.0`)

- **Topology**: 3-Layer / 5-Tier Strict DAG (`29` units: `core` 1–10 -> `adapter_lang` 11–13 | `adapter_sandbox` 14–15 -> `adapter_registry` 16 -> `unit` 17–29). Zero tier exceptions, zero circular dependencies.
- **Cut Ratio (`36` `reharn/` package files)**:
  - **`preserve` (21 of 36 package files = 58.3%; 14 of 29 units)**: Byte-for-byte SHA-256 locked to KP0 `surface_baseline.json` (`7` `__init__.py` markers + `ir_core`, `ports_core`, `role_contract_core`, `map_core`, `map_to_env_core`, `room_core`, `mount_builder`, `adapter_registry`, `repo_io`, `model_gateway`, `room_runner`, `stage_baseline_map`, `stage_unit_verify`, `cli`).
  - **`adapt` (10 of 29 units)**: `zone_chain_core`, `verify_core`, `pipeline_core`, `py_static`, `py_zone_probe`, `py_toolchain`, `room_driver`, `trust_store_io`, `local_gates`, `host_ops`.
  - **`reconstruct` (5 NEW units)**: `scan_plan_core`, `local_sandbox`, `local_receipts`, `local_scan`, `local_gate_stages`.
- **Public Surface Compatibility**: `0` `INTENTIONAL_BREAK`s; all 166 exports and 115 public signatures from `0.5.0` remain `KEEP_COMPAT`.

## Map Metadata, Target Policy, Tier Policy, Repo Cut & Public Surface

```toml
[map_meta]
version = "0.6.0"
baseline_commit = "4b28b69"
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = true
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = []
require_load_purity = true

[tier_policy]
tiers = [
  "core",
  "adapter_lang",
  "adapter_sandbox",
  "adapter_registry",
  "unit",
]

[tier_policy.allowed_deps]
core = ["core"]
adapter_lang = ["core", "adapter_lang"]
adapter_sandbox = ["core", "adapter_sandbox"]
adapter_registry = ["core", "adapter_lang", "adapter_sandbox"]
unit = ["core", "adapter_registry", "unit"]

[tier_policy.unit_exceptions]

[ir_schema]
TestDiscoveryPlan = "test_paths:tuple[str,...], doctest_paths:tuple[str,...], runner_hint:str, config_files:tuple[str,...], extra_args:tuple[str,...]=()"
SurfaceBaseline = "legacy_fp:str, surfaces:tuple[SurfaceEntry,...], surface_tests_fp:str, public_inventory:PublicSurfaceInventory, live_files:tuple[str,...], baseline_fp:str, unchecked_scope:tuple[UncheckedItem,...]=(), baseline_test_count:int=0"
SpotTable = "spots:tuple[tuple[str,str,int,str],...] where line is first_lineno=min([node.lineno]+[d.lineno for d in node.decorator_list]); spot_id is '<relpath>:<qualname>' when unique, or '<relpath>:<qualname>:L<first_lineno>' on ALL definitions sharing (relpath, qualname) (including @property accessors and conditional defs)"
ProbeTrace = "nonce:str, exit_code:int, cases_passed:int, cases_failed:int, failure_categories:tuple[str,...], fault_origin:str, chains:tuple[ExecutionChain,...], hit_spots:tuple[str,...], internal_mock:bool"
ScanBatch = "defined in scan_plan_core (ir_core preserved): batch_id:str, test_paths:tuple[str,...], doctest_paths:tuple[str,...], extra_args:tuple[str,...], risk_tags:tuple[str,...], timeout_sec:int"
ScanExecutionPlan = "defined in scan_plan_core (ir_core preserved): strategy:str ('single_shot'|'batched'), trace_mode:str ('full_chains'|'compact_hits'), batches:tuple[ScanBatch,...], total_test_files:int"
BatchTraceResult = "defined in scan_plan_core (ir_core preserved): batch_id:str, test_paths:tuple[str,...], exit_code:int, trace:ProbeTrace, stderr_tail:str, risk_tags:tuple[str,...]"
MergedScanResult = "defined in scan_plan_core (ir_core preserved): chain_lock:ChainLock, cases_passed:int, cases_failed:int, failed_batches:tuple[tuple[str,int,str,tuple[str,...],str],...], all_passed:bool, partial_batches:bool"

[port_schema]
LanguageAdapter = "frozen port dataclass defined in ports_core holding the 8 static language_adapter_port callables"
TestSupply = "frozen port dataclass defined in ports_core holding the 4 language-neutral test_supply_port callables"
ToolchainSupply = "frozen port dataclass defined in ports_core holding the 4 language-neutral toolchain_supply_port callables"
SandboxDriver = "frozen port dataclass defined in ports_core holding the 5 sandbox_driver_port callables"

[language_adapter_port]
required_ops = [
  "observe_legacy",
  "extract_public_surface",
  "parse_and_map",
  "extract_links",
  "extract_signature_ir",
  "validate_signatures",
  "extract_static_env",
  "validate_blind_test_ast",
]

[test_supply_port]
required_ops = [
  "discover_test_plan",
  "stage_blind_test_path",
  "build_zone_probe_invocation",
  "parse_fd_trace",
]

[toolchain_supply_port]
required_ops = [
  "check_toolchain",
  "resolve_supply_mounts",
  "build_check_steps",
  "build_publish_steps",
]

[sandbox_driver_port]
required_ops = [
  "stage_slice",
  "resolve_runtime_mounts",
  "probe_driver",
  "run_in_room",
  "run_publish_steps",
]

# --- Repo Cut Plan (21 preserve + 10 adapt + 5 reconstruct = 36 package files) ---

[repo_cut.pkg_init]
path = "reharn/__init__.py"
cut_scope = "preserve"
subsystem = "package"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.core_init]
path = "reharn/core/__init__.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.adapters_init]
path = "reharn/adapters/__init__.py"
cut_scope = "preserve"
subsystem = "adapters"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.adapters_lang_init]
path = "reharn/adapters/lang/__init__.py"
cut_scope = "preserve"
subsystem = "adapters"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.adapters_lang_py_init]
path = "reharn/adapters/lang/python/__init__.py"
cut_scope = "preserve"
subsystem = "adapters"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.adapters_sandbox_init]
path = "reharn/adapters/sandbox/__init__.py"
cut_scope = "preserve"
subsystem = "adapters"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.units_init]
path = "reharn/units/__init__.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.ir_core]
path = "reharn/core/ir_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Frozen IR dataclasses already carry failure_categories, fault_origin, hit_spots, chains, UncheckedItem, and TestDiscoveryPlan; untouched in 0.6.0."

[repo_cut.ports_core]
path = "reharn/core/ports_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "4-port contracts already clean and stable from 0.5.0; untouched in 0.6.0."

[repo_cut.role_contract_core]
path = "reharn/core/role_contract_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Role contracts, blindness wall, and display redaction; untouched in 0.6.0."

[repo_cut.map_core]
path = "reharn/core/map_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Structure map parser and DAG validator; untouched in 0.6.0 (dark spots closed via blind tests in post-KP4 sync)."

[repo_cut.map_to_env_core]
path = "reharn/core/map_to_env_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Map-to-Env structural and security engine; untouched in 0.6.0."

[repo_cut.zone_chain_core]
path = "reharn/core/zone_chain_core.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "P8: classify sandbox/home_dir/timeout/oversized/no_tests_collected categories as environment_error rather than unit_under_test."

[repo_cut.verify_core]
path = "reharn/core/verify_core.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "P9: add pure stdlib HMAC-SHA256 receipt signing and constant-time verification (compute_receipt_hmac, verify_receipt_hmac)."

[repo_cut.room_core]
path = "reharn/core/room_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "HarnessConfig, RoomManifest, and SystemFnCall dispatch; untouched in 0.6.0."

[repo_cut.pipeline_core]
path = "reharn/core/pipeline_core.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "P6/P7/P9: add --run-tests on scan, --timeout (positive int, default 60) on scan/gate, --audit-key on record-audit/gate, and --require-kp4-receipt boolean flag on gate."

[repo_cut.scan_plan_core]
path = "reharn/core/scan_plan_core.py"
cut_scope = "reconstruct"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "NEW pure-stdlib core pre-scan planner and multi-batch trace merger enabling scalable scanning of medium and large repositories with risky-file batch isolation."

[repo_cut.py_static]
path = "reharn/adapters/lang/python/py_static.py"
cut_scope = "adapt"
subsystem = "adapter_lang"
compat_verdict = "KEEP_COMPAT"
rationale = "P2: emit qualified spot IDs (<relpath>:<qualname>) tracking class and enclosing function scopes, skip @overload stubs, and disambiguate duplicate conditional defs with :L<lineno>."

[repo_cut.py_zone_probe]
path = "reharn/adapters/lang/python/py_zone_probe.py"
cut_scope = "adapt"
subsystem = "adapter_lang"
compat_verdict = "KEEP_COMPAT"
rationale = "P1/P2/P8: match runtime frames via co_qualname + line fallback, deduplicate per-entrypoint chains separately from hit_spots with graceful 4MB summary compaction, and classify sandbox errors as environment_error."

[repo_cut.py_toolchain]
path = "reharn/adapters/lang/python/py_toolchain.py"
cut_scope = "adapt"
subsystem = "adapter_lang"
compat_verdict = "KEEP_COMPAT"
rationale = "P10: when venv_path is omitted, inspect the actual python3 binary KP4 publish gate will execute (including pip availability across site-packages and dist-packages)."

[repo_cut.mount_builder]
path = "reharn/adapters/sandbox/mount_builder.py"
cut_scope = "preserve"
subsystem = "adapter_sandbox"
compat_verdict = "KEEP_COMPAT"
rationale = "Generic OS sandbox mount staging/validation helper; untouched in 0.6.0."

[repo_cut.room_driver]
path = "reharn/adapters/sandbox/room_driver.py"
cut_scope = "adapt"
subsystem = "adapter_sandbox"
compat_verdict = "KEEP_COMPAT"
rationale = "P7/P8: provision dedicated empty temporary HOME inside sandbox (never host HOME) and preserve partial FD-3 bytes drained before timeout cleanup."

[repo_cut.adapter_registry]
path = "reharn/adapters/registry.py"
cut_scope = "preserve"
subsystem = "adapter_registry"
compat_verdict = "KEEP_COMPAT"
rationale = "4-port plugin registry unchanged in 0.6.0."

[repo_cut.repo_io]
path = "reharn/units/repo_io.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Dual-tree file I/O and overlay patch applier; untouched in 0.6.0."

[repo_cut.trust_store_io]
path = "reharn/units/trust_store_io.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "P9: add load_audit_signing_key reading --audit-key or REHARN_AUDIT_KEY_FILE with strict 0o600 permissions outside repo and run-dir."

[repo_cut.model_gateway]
path = "reharn/units/model_gateway.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "OpenAI/Anthropic HTTP model gateway; untouched in 0.6.0."

[repo_cut.room_runner]
path = "reharn/units/room_runner.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "All-API clean-room runner; untouched in 0.6.0."

[repo_cut.stage_baseline_map]
path = "reharn/units/stage_baseline_map.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Porcelain All-API KP0-KP1c orchestrator; untouched in 0.6.0."

[repo_cut.stage_unit_verify]
path = "reharn/units/stage_unit_verify.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Porcelain All-API KP2a-KP4 orchestrator; untouched in 0.6.0."

[repo_cut.local_sandbox]
path = "reharn/units/local_sandbox.py"
cut_scope = "reconstruct"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "NEW unit split from local_gates.py: shared sandbox execution, --timeout wiring (P7), redacted stderr tail capture (P3), legacy integrity guards, and explicit UncheckedItem receipt formatting (P5)."

[repo_cut.local_receipts]
path = "reharn/units/local_receipts.py"
cut_scope = "reconstruct"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "NEW unit split from local_gates.py: P9 cryptographic HMAC-SHA256 audit receipt verification for kp1c, kp2b, and kp4 (--require-kp4-receipt)."

[repo_cut.local_scan]
path = "reharn/units/local_scan.py"
cut_scope = "reconstruct"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "NEW unit split from local_gates.py: standalone repo and --unit scan with P3 diagnostics, P4 dark-spot listing + warning, P6 doctest discovery, and P7 timeout + partial hits."

[repo_cut.local_gate_stages]
path = "reharn/units/local_gate_stages.py"
cut_scope = "reconstruct"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "NEW unit split from local_gates.py: deterministic gate kp1, kp3, and kp4 evaluators with P5 explicit unchecked reporting, P7 timeout, P8 environment_error handling, and P9 signed receipt checks."

[repo_cut.local_gates]
path = "reharn/units/local_gates.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Thin facade preserving run_local_scan, run_local_gate, run_export_patch, and run_local_report while delegating scan/gate/sandbox/receipts to cohesive sibling units."

[repo_cut.host_ops]
path = "reharn/units/host_ops.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "P9/P10: enforce HMAC-SHA256 host-key signing in record-audit (rejecting unsigned receipts) and always check default python3 toolchain in doctor when --venv is omitted."

[repo_cut.cli]
path = "reharn/units/cli.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "14-verb CLI dispatcher already forwards raw_opts and preserves JSON/text receipts; untouched in 0.6.0."

[repo_cut.preserve_hashes]
"reharn/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/lang/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/lang/python/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/registry.py" = "71b93f270eb37e97e1595b78c22a8403e09f0378d80866d7d068d1d93e381140"
"reharn/adapters/sandbox/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/sandbox/mount_builder.py" = "bdc4775a757fd46e3b8e53f9789f40207ae287dab11b2b5d5d4201d221264211"
"reharn/core/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/core/ir_core.py" = "329c52a9144046000ffb5ecd5aa87176ec38819cfb7427bf7d34bf1295d9b251"
"reharn/core/map_core.py" = "630a8d3257b406cb271969717ab2523eb6bee6ab27ecb3135bb71fc2d19377dc"
"reharn/core/map_to_env_core.py" = "cb3396443e9e3e97538e26034c9bbf8f22beb88073eb38845f8742d09d66cd71"
"reharn/core/ports_core.py" = "ea327ad61ec8c7382b6e955b86793fe2c2ca0cf30a5ac52969afc5402a204051"
"reharn/core/role_contract_core.py" = "6e315c5079c52271098ee70b8ec6ba538a27fea211cdbcd337dbfba81c52c97c"
"reharn/core/room_core.py" = "666e5c052b5f079f7725bdbdc78ab298bc9e28aa5863c3305171daea73e02ecd"
"reharn/units/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/units/cli.py" = "59353edb24c971eb9bfb1e9e72a6d5d581d7739781cf11fe7e73ac47d9b4a28b"
"reharn/units/model_gateway.py" = "f97cd565f24a851167ad745a216cca6809ca6e0df72e337edba1f7a8890019de"
"reharn/units/repo_io.py" = "bdd289368831c880189186a7fc98426d93826edafd7e2863491dd4b7940cf2a1"
"reharn/units/room_runner.py" = "06795e64f7763e58abdb790b6a36955f5354bcd308784316239f93c4bba07e8f"
"reharn/units/stage_baseline_map.py" = "008dfed4e20bbeae0c71f1c225b6610396f71c0ca81080dc1181a33e58543f8d"
"reharn/units/stage_unit_verify.py" = "e08ab69a6f426a247b03b00a8c14c6fef5db618068aa0f2b584e20b4b65d6a54"

[surface.cli_reharn]
surface_id = "reharn"
kind = "cli"
entrypoint = "reharn.units.cli:main"
description = "Primary ReHarn CLI supporting 6 Porcelain All-API verbs, 8 Plumbing Host-Agent verbs (with --timeout, --audit-key, --require-kp4-receipt), and --help/-h usage."
keep_verdict = "KEEP_COMPAT"

[surface.local_gates_api]
surface_id = "local_gates"
kind = "public_api"
entrypoint = "reharn.units.local_gates"
description = "Preserves run_local_scan, run_local_gate, run_export_patch, and run_local_report as a thin facade over local_sandbox, local_receipts, local_scan, and local_gate_stages."
keep_verdict = "KEEP_COMPAT"
```

## Units

### Layer 1: `core` (Orders 1–10)

```toml
[unit.ir_core]
unit_id = "ir_core"
order = 1
file = "reharn/core/ir_core.py"
zone = "core"
cut_scope = "preserve"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Define all frozen immutable IR dataclasses, validate deep immutability, compute SHA-256 fingerprints, seal FactEnvelope records, and resolve fail-closed exit codes."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def compute_fingerprint(payload: bytes) -> str:",
  "def seal_envelope(source: str, trust_tier: str, checked_scope: tuple[str, ...], unchecked_scope: tuple[UncheckedItem, ...], findings: tuple[Finding, ...]) -> FactEnvelope:",
  "def resolve_exit_code(envelopes: tuple[FactEnvelope, ...]) -> int:",
  "def validate_ir_record(record: object) -> tuple[str, ...]:",
]

[unit.ports_core]
unit_id = "ports_core"
order = 2
file = "reharn/core/ports_core.py"
zone = "core"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Define 4 orthogonal language-neutral port dataclasses (8-op LanguageAdapter, 4-op TestSupply, 4-op ToolchainSupply, 5-op SandboxDriver) and validate plugin operation sets."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def validate_language_adapter(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def validate_test_supply(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def validate_toolchain_supply(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def validate_sandbox_driver(driver_name: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]:",
]

[unit.role_contract_core]
unit_id = "role_contract_core"
order = 3
file = "reharn/core/role_contract_core.py"
zone = "core"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Own the single declarative source of truth for all 5 AI roles + human, typed SystemFnSpec schemas, blindness walls, cross-model diversity checks, display redaction, and deterministic role packet contracts."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def get_role_spec(role: str, stage: str, unit_id: str | None) -> RoleSpec:",
  "def get_fn_spec(fn_name: str) -> SystemFnSpec:",
  "def render_role_fn_schemas(role_spec: RoleSpec) -> tuple[tuple[str, str], ...]:",
  "def filter_role_artifacts(role_spec: RoleSpec, artifact_keys: tuple[str, ...]) -> tuple[str, ...]:",
  "def verify_cross_model_diversity(builder_family: str, auditor_family: str) -> tuple[bool, str]:",
  "def sanitize_display_output(raw_text: str) -> tuple[str, tuple[str, ...]]:",
  "def build_role_packet_contract(role_alias: str, unit_id: str | None, candidate_files: tuple[tuple[str, str], ...]) -> tuple[RoleSpec, tuple[tuple[str, str], ...], tuple[str, ...]]:",
]

[unit.map_core]
unit_id = "map_core"
order = 4
file = "reharn/core/map_core.py"
zone = "core"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse structure_map.md TOML contracts, validate acyclic unit DAG and cross-unit handoffs, slice unit orders, and parse/validate DesignSpec and BlindTestSuite."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def parse_structure_map(markdown_text: str) -> tuple[TargetPolicy, TierPolicy, RepoCutPlan, tuple[SurfaceEntry, ...], tuple[UnitContract, ...]]:",
  "def parse_ir_definitions(markdown_text: str) -> tuple[str, ...]:",
  "def validate_unit_dag(tier_policy: TierPolicy, units: tuple[UnitContract, ...]) -> tuple[Finding, ...]:",
  "def check_cross_unit_handoffs(units: tuple[UnitContract, ...], sig_irs: tuple[SignatureIR, ...]) -> tuple[Finding, ...]:",
  "def slice_unit_order(units: tuple[UnitContract, ...], unit_id: str, ir_definitions: tuple[str, ...], surfaces: tuple[SurfaceEntry, ...]) -> UnitSlice:",
  "def project_builder_orders(design_spec: DesignSpec, design_md: str, upstream_sigs: tuple[str, ...]) -> BuilderProjection:",
  "def parse_design_and_blind_suite(unit_id: str, slice_fp: str, design_md: str, test_source: str) -> tuple[DesignSpec, BlindTestSuite]:",
  "def validate_unit_design_spec(unit_contract: UnitContract, design_spec: DesignSpec, blind_suite: BlindTestSuite) -> tuple[Finding, ...]:",
]

[unit.map_to_env_core]
unit_id = "map_to_env_core"
order = 5
file = "reharn/core/map_to_env_core.py"
zone = "core"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Map-to-Env structural and security verification engine with fail-closed preserve-hash completeness checks, exact INTENTIONAL_BREAK matching, and multi-module signature diff support."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def build_spot_table(unit_spots: tuple[SpotTable, ...]) -> SpotTable:",
  "def check_complexity_and_purity(metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], unit: UnitContract, target_policy: TargetPolicy) -> tuple[Finding, ...]:",
  "def verify_registered_files_and_signatures(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> tuple[Finding, ...]:",
  "def verify_static_env(units: tuple[UnitContract, ...], static_env: tuple[EnvSignal, ...]) -> tuple[Finding, ...]:",
  "def verify_preserve_hashes(cut_plan: RepoCutPlan, target_hashes: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]:",
  "def verify_build_manifest(units: tuple[UnitContract, ...], file_hashes: tuple[tuple[str, str], ...], manifest: tuple[tuple[str, str], ...]) -> tuple[Finding, ...]:",
  "def compute_public_surface_diff(legacy_inv: PublicSurfaceInventory, target_inv: PublicSurfaceInventory) -> PublicSurfaceDiff:",
  "def verify_public_surface_diff(diff: PublicSurfaceDiff, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]=()) -> tuple[Finding, ...]:",
  "def build_data_graph(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> DataGraph:",
  "def bundle_raw_system_scan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inv: PublicSurfaceInventory, chain_lock: ChainLock, unchecked: tuple[UncheckedItem, ...]) -> RawSystemScan:",
]

[unit.zone_chain_core]
unit_id = "zone_chain_core"
order = 6
file = "reharn/core/zone_chain_core.py"
zone = "core"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Zone execution chain locking, fault origin classification (including sandbox/environment failure categories), and baseline test-count preservation verification."
invariants = [
  "Retains all 6 existing public signatures unchanged",
  "classify_probe_fault classifies sandbox, home_dir, timeout, oversized, and no_tests_collected failure categories as environment_error rather than unit_under_test",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def seal_chain_lock(spot_table: SpotTable, traces: tuple[ProbeTrace, ...]) -> ChainLock:",
  "def verify_zero_dark_and_mocks(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]:",
  "def verify_test_count_preserved(baseline_passed: int, post_passed: int, pointer: str) -> tuple[Finding, ...]:",
  "def classify_probe_fault(trace: ProbeTrace, unit_file: str, test_file: str) -> str:",
  "def build_unit_diagnosis(unit_id: str, roundtrip: int, fault_origin: str, map_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str) -> UnitDiagnosisPackage:",
  "def impacted_units_from_breaks(units: tuple[UnitContract, ...], data_graph: DataGraph, broken_files: tuple[str, ...]) -> tuple[str, ...]:",
]

[unit.verify_core]
unit_id = "verify_core"
order = 7
file = "reharn/core/verify_core.py"
zone = "core"
cut_scope = "adapt"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Cold audit report parsing, verification, and pure-stdlib HMAC-SHA256 audit receipt signing/verification."
invariants = [
  "Retains all 5 existing public signatures unchanged",
  "compute_receipt_hmac computes canonical HMAC-SHA256 over compact JSON ['reharn-audit-v1', stage, scope_id, receipt_fp, builder_family, auditor_family] using stdlib hmac+hashlib+json and rejects keys < 32 bytes or empty fields",
  "verify_receipt_hmac validates receipt signatures using constant-time hmac.compare_digest and fails closed on empty/malformed inputs",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]:",
  "def partition_already_decided_findings(findings: tuple[Finding, ...], history: tuple[DecisionRecord, ...]) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]:",
  "def build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]:",
  "def parse_audit_report(raw_json: str) -> AuditReport:",
  "def verify_auditor_report(report: AuditReport, source_texts: tuple[tuple[str, str], ...], expected_fingerprints: tuple[tuple[str, str], ...], builder_family: str, dispatched_auditor_family: str, optional_history: tuple[DecisionRecord, ...]) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]:",
  "def compute_receipt_hmac(key_bytes: bytes, stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str) -> str:",
  "def verify_receipt_hmac(key_bytes: bytes, stage: str, scope_id: str, receipt_fp: str, builder_family: str, auditor_family: str, signature_hex: str) -> tuple[bool, str]:",
]

[unit.room_core]
unit_id = "room_core"
order = 8
file = "reharn/core/room_core.py"
zone = "core"
cut_scope = "preserve"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "verify_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "HarnessConfig parsing, RoomManifest admission, and zero-I/O SystemFnCall dispatch."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def parse_harness_config(toml_text: str) -> tuple[HarnessConfig, tuple[Finding, ...]]:",
  "def build_room_manifest(stage: str, role: str, unit_id: str | None, work_dir: str, config: HarnessConfig, allowed_env: tuple[str, ...], mounts: tuple[SupplyMount, ...], enable_trace_fd: bool) -> tuple[RoomManifest | None, tuple[Finding, ...]]:",
  "def validate_room_admission(manifest: RoomManifest, role_spec: RoleSpec) -> tuple[Finding, ...]:",
  "def dispatch_system_fn(call: SystemFnCall, manifest: RoomManifest, role_spec: RoleSpec, room_artifacts: tuple[tuple[str, str], ...], adapter: LanguageAdapter | None, dispatch_ctx: DispatchContext) -> tuple[SystemFnResult | None, RoomEffect | None]:",
]

[unit.pipeline_core]
unit_id = "pipeline_core"
order = 9
file = "reharn/core/pipeline_core.py"
zone = "core"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse/validate all 14 CLI commands (adding --run-tests on scan, --timeout on scan/gate, --audit-key on record-audit/gate, and --require-kp4-receipt on gate), compute canonical WorkspaceLayout paths, enforce REQUIRED_STAGE_GATES, route KP2b/KP3/KP4 outcomes, and format deterministic JSON/text CLI receipts."
invariants = [
  "Retains all 9 public signatures unchanged",
  "Adds --run-tests boolean flag on scan, --timeout value flag on scan and gate (validated integer >= 5 seconds, rejecting < 5 or non-integer values with CLI_INVALID_FLAG_VALUE)",
  "Adds --audit-key value flag on record-audit and gate, and --require-kp4-receipt boolean flag strictly scoped to gate",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def list_registered_commands() -> tuple[tuple[str, str, bool], ...]:",
  "def parse_cli_args(argv: tuple[str, ...]) -> tuple[str, tuple[tuple[str, str], ...], tuple[Finding, ...]]:",
  "def resolve_workspace_layout(trust_root: str, repo_id: str, unit_id: str | None) -> tuple[tuple[str, str], ...]:",
  "def evaluate_kp_transition(stage: str, gate_envelopes: tuple[FactEnvelope, ...]) -> FactEnvelope:",
  "def route_cold_audit_outcome(report: AuditReport, attempt: int, max_attempts: int) -> tuple[str, str]:",
  "def route_unit_loop_outcome(probe_passed: bool, fault_origin: str, roundtrip: int, max_roundtrips: int) -> tuple[str, str]:",
  "def verify_kp3_audit_seal(slice_fp: str, design_fp: str, test_fp: str, audit_receipt: AuditReport) -> tuple[bool, str]:",
  "def plan_seam_roundtrip(impacted_units: tuple[str, ...], roundtrip_count: int, max_roundtrips: int) -> tuple[str, tuple[str, ...], bool]:",
  "def format_cli_receipt(command: str, ok: bool, summary: str, details: tuple[tuple[str, str], ...], findings: tuple[Finding, ...], as_json: bool) -> str:",
]

[unit.scan_plan_core]
unit_id = "scan_plan_core"
order = 10
file = "reharn/core/scan_plan_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["ir_core", "zone_chain_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Zero-I/O pre-scan strategy planner and multi-batch trace merger enabling scalable repo scanning with risky-file isolation."
invariants = [
  "Pure stdlib, zero I/O, frozen dataclasses (ScanBatch, ScanExecutionPlan, BatchTraceResult, MergedScanResult)",
  "classify_test_risks statically scans test file texts for PTY risk (pexpect, pty, termios) and network risk (socket, urllib, requests, http.client, httpx)",
  "plan_repo_scan selects single_shot + full_chains for small repos (<= 20 test files and <= 500 spots with no isolated risky files) and batched + compact_hits for medium/large repos, isolating risky files into dedicated batches and chunking normal files into deterministic bounded batches",
  "merge_batch_traces unions hit_spots, merges chains, aggregates cases_passed/cases_failed, isolates failed/timed-out batches with exact fault_origin and failure_categories, and seals the unified ChainLock via zone_chain_core.seal_chain_lock",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def classify_test_risks(test_files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, tuple[str, ...]], ...]:",
  "def plan_repo_scan(spot_count: int, test_plan: TestDiscoveryPlan, test_risks: tuple[tuple[str, tuple[str, ...]], ...], timeout_sec: int = 60, max_batch_size: int = 8) -> ScanExecutionPlan:",
  "def merge_batch_traces(spot_table: SpotTable, batch_results: tuple[BatchTraceResult, ...]) -> MergedScanResult:",
]
```

### Layer 2: `adapters` (Orders 11–16)

```toml
[unit.py_static]
unit_id = "py_static"
order = 11
file = "reharn/adapters/lang/python/py_static.py"
zone = "adapter_lang"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Python Map-to-Env static adapter emitting qualified spot IDs (<relpath>:<qualname>, skipping @overload stubs, disambiguating duplicate conditional defs with :L<lineno>) with docstring-excluded line counting and static probe-tamper blocking."
invariants = [
  "Retains all 8 public signatures unchanged",
  "_collect_defs_in_file tracks enclosing ClassDef and FunctionDef/AsyncFunctionDef scopes to emit qualified spot IDs (<relpath>:<qualname>, matching Python 3.11+ co_qualname), skips @overload/@typing.overload/@typing_extensions.overload stubs, computes first_lineno = min([node.lineno] + [d.lineno for d in node.decorator_list]) for both SpotTable line and ID suffix, and appends :L<first_lineno> to ALL definitions sharing (relpath, qualname) including @property getter/setter/deleter and conditional defs",
  "Preserves docstring-excluded _compute_lines() and unconditional FORBIDDEN_PROBE_TAMPER blocking",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def observe_legacy_python(code_files: tuple[tuple[str, str], ...]) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[UncheckedItem, ...]]:",
  "def extract_python_public_surface(code_files: tuple[tuple[str, str], ...], pyproject_text: str) -> PublicSurfaceInventory:",
  "def parse_and_map_python(code_files: tuple[tuple[str, str], ...], meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...], target_policy: TargetPolicy) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[Finding, ...]]:",
  "def extract_links_and_typed_signatures(code_files: tuple[tuple[str, str], ...]) -> LinkGraph:",
  "def extract_python_signature_ir(unit_id: str, signatures: tuple[str, ...]) -> tuple[SignatureIR, ...]:",
  "def validate_python_signatures(signatures: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def extract_static_env_signals(code_files: tuple[tuple[str, str], ...], env_declarations: tuple[tuple[str, str], ...]) -> tuple[EnvSignal, ...]:",
  "def validate_blind_test_ast(test_source: str, internal_modules: tuple[str, ...], allowed_env: tuple[str, ...]=()) -> tuple[Finding, ...]:",
]

[unit.py_zone_probe]
unit_id = "py_zone_probe"
order = 12
file = "reharn/adapters/lang/python/py_zone_probe.py"
zone = "adapter_lang"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Python TestSupply adapter with qualified co_qualname+lineno matching, compact integer-indexed tracing with O(1) hit-skip mode, 4MB hit-preserving compaction, SIGTERM partial-hit flush, sandbox environment_error classification, and hardened two-process Parent Supervisor."
invariants = [
  "Retains all 4 TestSupply public signatures unchanged",
  "Runtime tracer matches via frame.f_code.co_qualname (Python 3.11+) plus frame.f_code.co_firstlineno for ALL :L<first_lineno> disambiguated definitions (including @property accessors and conditional definitions)",
  "Probe stdin JSON accepts optional trace_mode ('full_chains'|'compact_hits', default 'full_chains') and deadline_sec (int, default 0); child pipe sends compact integer spot indices which the Parent Supervisor decodes back to string spot IDs via cfg['spots'] (rejecting out-of-range indices as malformed_child_trace); compact_hits keys seen_codes by (co_filename, co_qualname, co_firstlineno) and compacts chains to an O(unique spots) summary if > 4 MiB",
  "When deadline_sec > 0 expires, the Parent Supervisor sends SIGTERM only to the child, waits up to grace_sec for child's lock-free SIGTERM handler (no trace_lock, single-flush guard, exits 124) to flush partial hit_spots, SIGKILLs child if grace expires, and writes a nonce-signed frame to FD-3 with exit_code=124, fault_origin='environment_error', and failure_categories including 'timeout' (_validate_child_trace accepts child_rc == 124 matching exit_code == 124)",
  "Detects sandbox/environment errors (such as missing HOME directory errors) and classifies them as fault_origin='environment_error' with category 'sandbox_env_error'",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def discover_test_plan(repo_files: tuple[str, ...], config_texts: tuple[tuple[str, str], ...]=()) -> TestDiscoveryPlan:",
  "def stage_blind_test_path(work_dir: str, unit_id: str, test_file: str) -> str:",
  "def build_zone_probe_invocation(repo_root: str, test_plan: TestDiscoveryPlan, spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]:",
  "def parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace:",
]

[unit.py_toolchain]
unit_id = "py_toolchain"
order = 13
file = "reharn/adapters/lang/python/py_toolchain.py"
zone = "adapter_lang"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys"]
responsibility = "Python ToolchainSupply adapter: single owner for doctor python3/venv/uv/pip preflight checks, Python-specific read-only supply path declarations, compile/verify check steps, and KP4 clean-install wheel smoke + publish steps."
invariants = [
  "Retains all 4 ToolchainSupply public signatures unchanged",
  "When venv_path is None/empty, check_python_toolchain resolves python3 strictly via sandbox room PATH (shutil.which('python3', path='/usr/bin:/bin'), emitting BLOCKING DOCTOR_PYTHON_MISSING if absent with no fallback to host sys.executable)",
  "For both --venv and default python3, checks exact pip executables (pip, pip3, pip3.<minor>; never pipx/pipenv) and site-packages/pip or dist-packages/pip, emitting BLOCKING DOCTOR_VENV_PIP_MISSING if missing",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def check_python_toolchain(venv_path: str | None) -> tuple[str, tuple[Finding, ...]]:",
  "def resolve_python_supply_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]:",
  "def build_python_check_steps(target_root: str, target_files: tuple[str, ...], target_venv: str | None) -> tuple[tuple[str, ...], ...]:",
  "def build_publish_gate_steps(target_root: str, surface_tests_dir: str, wheelhouse_dir: str | None, target_venv: str | None, target_policy: TargetPolicy) -> tuple[tuple[str, ...], ...]:",
]

[unit.mount_builder]
unit_id = "mount_builder"
order = 14
file = "reharn/adapters/sandbox/mount_builder.py"
zone = "adapter_sandbox"
cut_scope = "preserve"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "tempfile", "open"]
responsibility = "Generic OS sandbox read-only slice and runtime mount staging/validation helper."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def stage_room_slice(room_dir: str, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], data_nodes: tuple[str, ...]) -> tuple[SupplyMount, ...]:",
  "def resolve_runtime_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]:",
]

[unit.room_driver]
unit_id = "room_driver"
order = 15
file = "reharn/adapters/sandbox/room_driver.py"
zone = "adapter_sandbox"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = ["PATH", "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", "TERM"]
allowed_meta_imports = ["os", "shutil", "signal", "subprocess"]
responsibility = "OS isolation sandbox driver provisioning an isolated empty temporary HOME inside the sandbox (never host HOME), concurrent FD-3 pipe draining with SIGTERM grace flush on timeout, and fail-closed allowlist handling."
invariants = [
  "Retains all 3 public signatures unchanged",
  "Never passes host HOME into the sandbox; sets HOME=/home/sandbox (created via --dir /home/sandbox under --tmpfs /home) for bwrap and <work_dir>/.reharn_home for seatbelt/clean_dir",
  "On subprocess.TimeoutExpired, kills the outer sandbox process group as the last-resort safety net and joins the FD-3 reader briefly to return any partial FD-3 bytes already written by the supervisor alongside exit code 124",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def probe_room_driver(driver_name: str) -> FactEnvelope:",
  "def run_room_process(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]:",
  "def run_publish_steps(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult:",
]

[unit.adapter_registry]
unit_id = "adapter_registry"
order = 16
file = "reharn/adapters/registry.py"
zone = "adapter_registry"
cut_scope = "preserve"
depends_on = ["ports_core", "py_static", "py_zone_probe", "py_toolchain", "mount_builder", "room_driver"]
allowed_env = []
allowed_meta_imports = []
responsibility = "4-port adapter plugin registry resolving and validating LanguageAdapter, TestSupply, ToolchainSupply, and SandboxDriver plugins."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def list_installed_languages() -> tuple[str, ...]:",
  "def get_language_adapter(lang: str) -> LanguageAdapter:",
  "def get_test_supply(lang: str) -> TestSupply:",
  "def get_toolchain_supply(lang: str) -> ToolchainSupply:",
  "def list_installed_room_drivers() -> tuple[str, ...]:",
  "def get_sandbox_driver(driver_name: str) -> SandboxDriver:",
]
```

### Layer 3: `units` (Orders 17–29)

```toml
[unit.repo_io]
unit_id = "repo_io"
order = 17
file = "reharn/units/repo_io.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = ["REHARN_CONFIG"]
allowed_meta_imports = ["os", "pathlib", "shutil", "tempfile", "open"]
responsibility = "Dual-tree file I/O and overlay patch applier with fail-closed preserve_hashes completeness verification."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def load_config_text(repo_root: str) -> str:",
  "def read_repo_snapshot(repo_root: str, expected_map_fp: str | None) -> RepoSnapshot:",
  "def list_repo_tree_bounded(repo_root: str, rel_dir: str, max_entries: int) -> tuple[str, ...]:",
  "def read_repo_file_bounded(repo_root: str, rel_path: str, max_bytes: int) -> str:",
  "def write_atomic_text(target_path: str, content: str) -> None:",
  "def apply_overlay_as_patch(legacy_root: str, overlay_root: str, target_root: str, cut_plan: RepoCutPlan) -> PatchApplyResult:",
  "def write_build_manifest(manifest_path: str, file_hashes: tuple[tuple[str, str], ...], baseline_fp: str) -> None:",
]

[unit.trust_store_io]
unit_id = "trust_store_io"
order = 18
file = "reharn/units/trust_store_io.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = ["XDG_STATE_HOME", "REHARN_AUDIT_KEY_FILE"]
allowed_meta_imports = ["os", "pathlib", "sys", "tempfile", "open"]
responsibility = "Privileged out-of-repo trust-root state I/O and host-only 0o600 external audit signing key loader."
invariants = [
  "Retains all 11 existing public signatures unchanged",
  "load_audit_signing_key reads key_path or REHARN_AUDIT_KEY_FILE via os.open(O_RDONLY|O_NOFOLLOW) + os.fstat(fd), enforces regular file, st_uid == os.geteuid(), strict 0o600 permissions, >= 32 bytes, and resolved path strictly outside all forbidden_roots (legacy_root, run-dir, overlay, target_repo, venv), failing closed otherwise",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def resolve_trust_root(legacy_root: str) -> tuple[str, str]:",
  "def verify_human_attestation(trust_root_dir: str) -> tuple[bool, str]:",
  "def write_surface_baseline(trust_root_dir: str, repo_id: str, baseline_json: str) -> str:",
  "def read_surface_baseline(trust_root_dir: str, repo_id: str) -> str | None:",
  "def write_approved_map_root(trust_root_dir: str, repo_id: str, map_fp: str, status: str) -> None:",
  "def read_pipeline_state(trust_root_dir: str, repo_id: str) -> PipelineState:",
  "def write_pipeline_state(trust_root_dir: str, repo_id: str, state: PipelineState) -> None:",
  "def write_audit_receipt(trust_root_dir: str, repo_id: str, stage: str, scope_id: str, raw_json: str) -> str:",
  "def read_verified_audit_receipt(trust_root_dir: str, repo_id: str, stage: str, scope_id: str, expected_fp: str) -> str:",
  "def append_audit_event(events_path: str, event_json: str) -> None:",
  "def read_trust_file(trust_root_dir: str, rel_path: str) -> str:",
  "def load_audit_signing_key(key_path: str | None, forbidden_roots: tuple[str, ...]) -> tuple[bytes | None, str]:",
]

[unit.model_gateway]
unit_id = "model_gateway"
order = 19
file = "reharn/units/model_gateway.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = ["XDG_STATE_HOME", "HOME", "REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"]
allowed_meta_imports = ["os", "urllib", "open"]
responsibility = "HTTP model gateway supporting both OpenAI Chat Completions and Anthropic Messages wire formats with 0o700/0o600 host key custody."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]:",
]

[unit.room_runner]
unit_id = "room_runner"
order = 20
file = "reharn/units/room_runner.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core", "ports_core", "role_contract_core", "room_core", "map_to_env_core", "zone_chain_core", "adapter_registry", "repo_io", "model_gateway"]
allowed_env = []
allowed_meta_imports = []
responsibility = "All-API clean-room runner wired to 4-port TestSupply and ToolchainSupply via adapter_registry."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_room_probe(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]:",
  "def run_room_publish(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult:",
  "def run_clean_room_session(manifest: RoomManifest, endpoint: ModelEndpoint, peer_family: str | None, room_artifacts: tuple[tuple[str, str], ...], legacy_root: str, adapter: LanguageAdapter | None, unit_contract: UnitContract | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, timeout_sec: int) -> tuple[FactEnvelope, tuple[SystemFnResult, ...], ProbeTrace | None, str]:",
]

[unit.stage_baseline_map]
unit_id = "stage_baseline_map"
order = 21
file = "reharn/units/stage_baseline_map.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Porcelain All-API KP0-KP1c orchestrator wired to TestSupply and ToolchainSupply, recording baseline_test_count in KP0 SurfaceBaseline."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]:",
  "def run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]:",
]

[unit.stage_unit_verify]
unit_id = "stage_unit_verify"
order = 22
file = "reharn/units/stage_unit_verify.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Porcelain All-API KP2a-KP4 orchestrator wired to TestSupply and ToolchainSupply, enforcing baseline test-count preservation in KP4."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:",
  "def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:",
  "def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:",
  "def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:",
]

[unit.local_sandbox]
unit_id = "local_sandbox"
order = 23
file = "reharn/units/local_sandbox.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "zone_chain_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]
responsibility = "Shared Host-Agent sandbox execution, workspace path/timeout resolution, KP0 legacy integrity guards, redacted stderr tail capture, and explicit UncheckedItem receipt formatting."
invariants = [
  "resolve_timeout_sec parses --timeout (default 60) and wires it into run_zone_in_sandbox (injecting trace_mode and deadline_sec=max(1, timeout_sec-2) into the probe stdin JSON payload) and run_cmd_in_sandbox (P7)",
  "run_zone_in_sandbox and run_cmd_in_sandbox return bounded, secret-redacted stderr tail via role_contract_core.sanitize_display_output (P3)",
  "seal_and_format_receipt explicitly serializes all UncheckedItem entries into receipt details whenever unchecked_scope is non-empty so ok: false always has an explicit explanation (P5)",
  "verify_legacy_integrity checks live legacy_root file_hashes against KP0 surface_baseline.json (LEGACY_ROOT_MUTATED) plus auxiliary git status --porcelain (LEGACY_ROOT_DIRTY)",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def resolve_local_paths(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:",
  "def resolve_timeout_sec(opts: tuple[tuple[str, str], ...], default_sec: int = 60) -> int:",
  "def seal_and_format_receipt(command: str, source: str, details: tuple[tuple[str, str], ...], unchecked: tuple[UncheckedItem, ...], findings: tuple[Finding, ...], as_json: bool) -> tuple[FactEnvelope, str]:",
  "def verify_legacy_integrity(legacy_root: str, metadata_dir: str) -> tuple[Finding, ...]:",
  "def run_zone_in_sandbox(legacy_root: str, work_dir: str, lang_id: str, stage: str, unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...], test_plan: TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...], opts: tuple[tuple[str, str], ...], trace_mode: str = 'full_chains') -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:",
  "def run_cmd_in_sandbox(legacy_root: str, work_dir: str, lang_id: str, test_cmd: str, opts: tuple[tuple[str, str], ...]) -> tuple[int, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:",
]

[unit.local_receipts]
unit_id = "local_receipts"
order = 24
file = "reharn/units/local_receipts.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "map_core", "verify_core", "pipeline_core", "trust_store_io", "local_sandbox"]
allowed_env = []
allowed_meta_imports = ["os", "open"]
responsibility = "Fail-closed Host-Agent audit receipt custody verifier enforcing external host-key HMAC-SHA256 signatures and live artifact verification across kp1c, kp2b, and kp4."
invariants = [
  "Operator Separation (H2): HMAC key is held exclusively by Human/CI operator under a separate UID/host/CI secret; Maintainer uses --allow-unverified-receipts (emitting UncheckedItem('audit_receipt_custody', ...) -> exit 1); combining --audit-key with --allow-unsandboxed (clean_dir) fails closed with AUDIT_KEY_UNSANDBOXED_FORBIDDEN before running any tests",
  "Loads host-only 0o600 signing key via trust_store_io.load_audit_signing_key(--audit-key, forbidden_roots=(legacy_root, base_dir, overlay_dir, target_repo, venv_path)) and verifies constant-time HMAC-SHA256 via verify_core.verify_receipt_hmac (AUDIT_RECEIPT_SIGNATURE_INVALID)",
  "Verifies kp1c:map and required kp2b:<unit> receipts in gate kp3/kp4; when require_kp4=True (--require-kp4-receipt), also verifies kp4:kp4 receipt AND requires its kp4.diff fingerprint to equal live_diff_fp (SHA-256 of current apply_overlay_as_patch diff_text), emitting BLOCKING AUDIT_RECEIPT_STALE_DIFF on mismatch",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def verify_stage_audit_receipts(legacy_root: str, metadata_dir: str, map_path: str, units_dir: str, opts: tuple[tuple[str, str], ...], units: tuple[UnitContract, ...], surfaces: tuple[SurfaceEntry, ...], required_units: tuple[UnitContract, ...], require_kp4: bool = False, live_diff_fp: str | None = None) -> tuple[tuple[UncheckedItem, ...], tuple[Finding, ...]]:",
]

[unit.local_scan]
unit_id = "local_scan"
order = 25
file = "reharn/units/local_scan.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "pipeline_core", "scan_plan_core", "adapter_registry", "repo_io", "local_sandbox"]
allowed_env = []
allowed_meta_imports = ["os", "tempfile", "open"]
responsibility = "Zero-LLM standalone KP0 repo scan and --unit scan with explicit scan modes, pre-scan batch planning via scan_plan_core, doctest-aware discovery, configurable timeout, dark-spot listing, and rich failure diagnostics."
invariants = [
  "Explicitly distinguishes scan_mode (static_only | zone_auto | zone_paths | cmd), always running discover_test_plan and reporting discovered_test_count / discovered_doctest_count",
  "Uses scan_plan_core.classify_test_risks, plan_repo_scan, and merge_batch_traces to execute medium/large repos in isolated batches with compact tracing so one failing/timed-out batch never discards hits from other batches",
  "P3: propagates trace.failure_categories, trace.fault_origin, and redacted stderr tail into SCAN_TESTS_FAILED / SCAN_TESTS_TIMEOUT findings",
  "P4: when dynamic Zone tests run, lists dark spot names in details and surface_baseline.json and emits non-blocking WARNING finding SCAN_DARK_SPOTS_PRESENT when dark spots exist while keeping ok: true for reconnaissance",
  "P6/P7: wires --run-tests, --test-paths, --exclude-tests, and --timeout through scan_plan_core and local_sandbox, preserving partial hit_spots on timeout",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def execute_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
]

[unit.local_gate_stages]
unit_id = "local_gate_stages"
order = 26
file = "reharn/units/local_gate_stages.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "map_core", "map_to_env_core", "zone_chain_core", "pipeline_core", "scan_plan_core", "adapter_registry", "repo_io", "local_sandbox", "local_receipts"]
allowed_env = []
allowed_meta_imports = ["os", "shutil", "tempfile", "open"]
responsibility = "Deterministic Host-Agent KP1, KP3, and KP4 gate evaluator enforcing blind-test AST gating, zero-dark Zone locks, signed audit receipt custody, batched baseline replay, publish wheel gate, and explicit unchecked-scope output."
invariants = [
  "Delegates sandbox execution to local_sandbox (honoring per-batch --timeout) and signed receipt custody to local_receipts (honoring --audit-key, --require-kp4-receipt, and passing live_diff_fp = compute_fingerprint(applied.diff_text.encode('utf-8')) from apply_overlay_as_patch so post-audit overlay tampering triggers AUDIT_RECEIPT_STALE_DIFF)",
  "Pre-execution blind test AST gating, verify_zero_dark_and_mocks, KP0 file_hashes LEGACY_ROOT_MUTATED guard, and KP4 batched baseline_test_plan replay via scan_plan_core + verify_test_count_preserved (recording UncheckedItem if KP0 baseline had partial batch failures)",
  "Executes toolchain_supply.build_publish_steps via sandbox_driver.run_publish_steps during gate kp4 when a surface_tests_dir (<base_dir>/surface_tests or <target_root>/tests) exists and toolchain is ready, or emits explicit UncheckedItem('kp4_publish_gate', ...) otherwise",
  "P5: formats all gate receipts via local_sandbox.seal_and_format_receipt so every UncheckedItem is explicitly listed whenever present",
  "P8: preserves environment_error fault origin without misattributing sandbox failures to unit_under_test",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def execute_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
]

[unit.local_gates]
unit_id = "local_gates"
order = 27
file = "reharn/units/local_gates.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "map_core", "map_to_env_core", "pipeline_core", "repo_io", "local_sandbox", "local_scan", "local_gate_stages"]
allowed_env = []
allowed_meta_imports = ["os", "tempfile", "open"]
responsibility = "Thin public facade preserving run_local_scan, run_local_gate, run_export_patch, and run_local_report while delegating scan and gate execution to cohesive sibling units."
invariants = [
  "Retains all 4 public signatures unchanged and never modifies legacy_root",
  "Delegates run_local_scan to local_scan.execute_local_scan and run_local_gate to local_gate_stages.execute_local_gate",
  "Retains run_export_patch and run_local_report using local_sandbox helpers",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_export_patch(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_local_report(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
]

[unit.host_ops]
unit_id = "host_ops"
order = 28
file = "reharn/units/host_ops.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "verify_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]
allowed_env = ["PATH"]
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys"]
responsibility = "Zero-LLM Host-Agent plumbing unit for packet, doctor (always checking target or default python3 toolchain), init, and cryptographically signed record-audit receipt registration."
invariants = [
  "Retains all 4 public signatures unchanged",
  "P10: run_host_doctor always invokes adapter_registry.get_toolchain_supply('python').check_toolchain(venv_path) even when --venv is omitted, checking the sandbox PATH python3 binary KP4 publish gate uses",
  "P9: run_record_audit requires explicit --auditor-family (fails closed with RECORD_AUDIT_MISSING_AUDITOR_FAMILY if omitted; never falls back to report.auditor_family), loads host-only 0o600 signing key via trust_store_io.load_audit_signing_key(--audit-key, (legacy_root, base_dir)) (full overlay/target_repo/venv forbidden_roots are enforced by gate), fails closed if missing/insecure (rejecting unsigned receipts), computes canonical-JSON HMAC-SHA256 via verify_core.compute_receipt_hmac, and stores custody_scheme='hmac-sha256-v1' + hmac_sha256 in metadata/receipts/index.json",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_record_audit(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
]

[unit.cli]
unit_id = "cli"
order = 29
file = "reharn/units/cli.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core", "role_contract_core", "pipeline_core", "stage_baseline_map", "stage_unit_verify", "local_gates", "host_ops"]
allowed_env = []
allowed_meta_imports = ["sys"]
responsibility = "Thin 14-verb CLI dispatcher with clean --help/-h/help usage rendering and display secret redaction."
invariants = ["Preserved byte-for-byte from 0.5.0."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:",
  "def main() -> int:",
]
```
