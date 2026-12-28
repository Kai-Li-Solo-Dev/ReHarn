# ReHarn `0.5.0` KP1a Reconstruction Map — Core vs. Supply 4-Port Architecture, Two-Process Zone Supervisor & Role-Custody Hardening (24 Units)

## KP0 Baseline Summary

- **Legacy Repo**: `/home/kai/repos/ReHarn/benchmarks/.runs/reharn_self_050/_legacy_base` (`0.4.4`, read-only)
- **KP0 Surface Baseline (`metadata/surface_baseline.json`)**:
  - `baseline_fp`: `a710caee6c9a3886381cf2562954d8d3aeb973553692642d6ee6f105d2ee0de4`
  - `lang`: `python`
  - `reharn/` package files: `30` (`23` units + `7` `__init__.py` markers)
  - `env_signal_count`: `93` (`dynamic_env_count`: `3`)
  - `CLI entrypoint`: `reharn = reharn.units.cli:main` (expanding from 13 to 14 registered verbs: 6 Porcelain All-API + 8 Plumbing Host-Agent including `record-audit`, plus `--help`/`-h`/`help`)

## Architectural Upgrade Summary (`0.4.4` -> `0.5.0`)

### 1. Core vs. Supply 4-Port Split (Multi-Language Ready: Python, Go, Rust, C, Blood)
- **`ir_core` (`adapt`)**:
  - Add frozen `TestDiscoveryPlan(test_paths: tuple[str, ...], doctest_paths: tuple[str, ...], runner_hint: str, config_files: tuple[str, ...], extra_args: tuple[str, ...] = ())` registered in `IR_RECORD_TYPES`.
  - Add optional `baseline_test_count: int = 0` on `SurfaceBaseline` (preserving backward compatibility with existing callers).
- **`ports_core` (`adapt`, `INTENTIONAL_BREAK` on `LanguageAdapter` field narrowing)**:
  - Split the overloaded 12-op `LanguageAdapter` into 3 orthogonal, language-neutral Supply ports (+ unchanged 5-op `SandboxDriver`), removing `pytest`/`pip` from port names and ops (while `pipeline_core` CLI `--test-runner` choices and `HarnessConfig.target_venv` remain for backward compatibility until a future multi-language config schema update):
    1. `LanguageAdapter` (8 static ops): `observe_legacy`, `extract_public_surface`, `parse_and_map`, `extract_links`, `extract_signature_ir`, `validate_signatures`, `extract_static_env`, `validate_blind_test_ast`.
    2. `TestSupply` (4 ops): `discover_test_plan`, `stage_blind_test_path`, `build_zone_probe_invocation`, `parse_fd_trace`.
    3. `ToolchainSupply` (4 ops): `check_toolchain`, `resolve_supply_mounts`, `build_check_steps`, `build_publish_steps` — single owner for `doctor` preflight, language-specific read-only supply path declarations (`venv`, `~/.blood`, `CARGO_HOME`, `GOMODCACHE`), compile/verify checks, and KP4 publish smoke.
    4. `SandboxDriver` (unchanged 5 ops): `stage_slice`, `resolve_runtime_mounts`, `probe_driver`, `run_in_room`, `run_publish_steps`.
  - Add `validate_test_supply` and `validate_toolchain_supply` validators alongside `validate_language_adapter`, `validate_sandbox_driver`, and `resolve_plugin_id`.
- **`zone_chain_core` (`adapt`)**:
  - Add `verify_test_count_preserved(baseline_passed: int, post_passed: int, pointer: str) -> tuple[Finding, ...]` emitting blocking `TEST_COUNT_REGRESSION` whenever `baseline_passed > 0 and post_passed < baseline_passed`.

### 2. Python Supply Layer & Two-Process Zone Security
- **`py_static` (`adapt`)**:
  - Exclude leading function docstring lines from `_compute_lines()` so `max_lines <= 25` never forces deleting doctests.
  - Statically block probe-tampering primitives (`FORBIDDEN_PROBE_TAMPER`) in BOTH `parse_and_map_python` and `validate_blind_test_ast` even when `os`/`sys`/`threading` are whitelisted in `allowed_meta_imports`: `sys._getframe`, `sys.settrace`, `sys.setprofile`, `sys.monitoring`, `sys._current_frames`, `threading.settrace`, `os._exit`, AND dynamic `getattr(<os|sys|threading>, <forbidden_attr>)` (including aliased and `from ... import ...` forms).
- **`py_zone_probe` (`adapt`, implements Python `TestSupply`)**:
  - `discover_test_plan(repo_files, config_texts=())` detects `pytest.ini`, `pyproject.toml`, `setup.cfg`, and `tox.ini` `--doctest-modules` in addition to `test_*.py`/`*_test.py`.
  - `stage_blind_test_path(work_dir, unit_id, test_file)` computes a traversal-safe staged path inside `work_dir`.
  - `build_zone_probe_invocation(...)` runs a **Two-Process Parent Supervisor** inside the sandbox:
    - Parent process owns `probe_nonce` and FD 3, calls Linux `PR_SET_DUMPABLE=0` (via `ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)` best-effort in the supervisor script) to block `/proc/<ppid>/mem` and `/proc/<ppid>/fd` inspection, strips `probe_nonce` from child stdin/env, and spawns the untrusted test child with `close_fds=True`.
    - Communicates over a dedicated one-shot framed internal pipe (rejecting empty, malformed, oversized, or multiple JSON frames), verifies consistency between child `returncode` and reported `exit_code`/`cases_passed`, fails closed on `os._exit(0)` or missing/truncated child trace, and preserves `test_plan.extra_args` (e.g. `--doctest-modules`) and `test_plan.doctest_paths`.
    - **Residual Risk**: When a unit whitelists `os`/`sys`, in-process tampering inside the untrusted child cannot be 100% eliminated by OS process separation alone; this is mitigated in depth by static `FORBIDDEN_PROBE_TAMPER` + KP4 cross-family diff audit, and verified by negative forgery tests.
  - `build_publish_gate_steps` moves out of `py_zone_probe` into `py_toolchain`; retired `0.4.4` functions `discover_legacy_tests` and `build_zone_pytest_invocation` (along with `ports_core.LanguageAdapter` 12->8 field narrowing) are explicitly declared as `INTENTIONAL_BREAK` in `[surface.*]` for H1 human review.
- **`py_toolchain` (`reconstruct`, NEW `reharn/adapters/lang/python/py_toolchain.py`, implements Python `ToolchainSupply`)**:
  - Single owner for `check_python_toolchain` (checks `bin/python`/`bin/python3`, standalone uv CPython warning, AND `pip` availability warning suggesting `uv venv --seed --python /usr/bin/python3`), `resolve_python_supply_mounts`, `build_python_check_steps`, and `build_publish_gate_steps`.
  - **Mount Boundary Division (`mount_builder` vs. `py_toolchain`)**: `mount_builder` (`preserve`) remains the generic OS sandbox mount staging/validation helper (`stage_room_slice`, `resolve_runtime_mounts`), while `py_toolchain.resolve_python_supply_mounts` owns Python-specific read-only supply path declarations (`target_venv`, resolved base Python prefix, `wheelhouse_dir`) so future Go/Rust/C/Blood toolchains plug in cleanly without touching `mount_builder`.
- **`adapter_registry` (`adapt`)**:
  - Expose `get_language_adapter`, `get_test_supply`, `get_toolchain_supply`, and `get_sandbox_driver` (validating each port via `ports_core`).

### 3. Orchestration, `record-audit` & Host-Agent Role-Custody Hardening
- **`room_runner`, `stage_baseline_map`, `stage_unit_verify` (`adapt`)**:
  - Wire `TestSupply` and `ToolchainSupply` via `adapter_registry` (zero `build_zone_pytest_invocation` calls).
  - Record `baseline_test_count` in KP0 `SurfaceBaseline` / `surface_baseline.json` and enforce `zone_chain_core.verify_test_count_preserved` in KP4.
- **`pipeline_core` (`adapt`) + `cli` (`adapt`) + `host_ops` (`adapt`) — Host-Agent Audit Receipt Registration (`record-audit`)**:
  - Register 14th CLI verb `record-audit` in `pipeline_core` (`reharn record-audit --stage kp1c|kp2b|kp4 --report <path> --legacy-repo <path> [--unit <id>] [--run-dir <path>] [--map <path>] [--builder-family <fam>] [--auditor-family <fam>] [--json]`), dispatched in `cli` -> `host_ops.run_record_audit(...)`.
  - Add `--allow-unverified-receipts` boolean flag strictly scoped to `gate` in `pipeline_core`.
  - `host_ops.run_record_audit` (adding `verify_core` to `host_ops` `depends_on`, clean `unit -> core`):
    - Validates the JSON `AuditReport` via `verify_core.parse_audit_report` + `verify_core.verify_auditor_report` (enforcing `builder_family != auditor_family`, verbatim citations in source texts, exact file SHA-256 fingerprints, and zero blocking findings on `PASS`), and for `kp2b` also verifies `pipeline_core.verify_kp3_audit_seal` (`slice_fp`, `design_fp`, `test_fp`).
    - Atomically writes the verified receipt to `<base_dir>/metadata/receipts/<stage>_<scope_id>.json` AND updates `<base_dir>/metadata/receipts/index.json` storing `expected_fp` (SHA-256 of receipt), `stage`, `scope_id`, `builder_family`, `auditor_family`, and target fingerprints.
  - `host_ops.run_host_doctor` delegates `--venv` checks to `adapter_registry.get_toolchain_supply("python").check_toolchain(venv_path)`.
- **`local_gates` (`adapt`)**:
  - Wire `TestSupply` and `ToolchainSupply` (zero `build_zone_pytest_invocation` calls).
  - **Pre-Execution Blind Test AST Gating**: Call `adapter.validate_blind_test_ast(test_source, internal_modules, unit.allowed_env)` on `test_blind.py` BEFORE executing any blind test in `scan --unit`, `gate kp3`, and `gate kp4`.
  - **Zero-Dark Enforcement**: Enforce `zone_chain_core.verify_zero_dark_and_mocks` in BOTH `gate kp3` and `gate kp4`, blocking when `dark_spots > 0` or `zone_hit_count == 0` on non-empty spot tables.
  - **Baseline Integrity & Test-Count Regression**:
    - `run_local_scan`: include `baseline_test_count` AND `baseline_test_plan` (`test_paths`, `doctest_paths`, `extra_args`) **inside** the hashed core object BEFORE computing `baseline_fp` (so any tampering invalidates `baseline_fp`).
    - `_gate_kp4`: when `surface_baseline.json` has `baseline_test_count > 0` and `baseline_test_plan`, replay that exact repo test plan on `target_root` inside the sandbox via `TestSupply` to measure `post_passed`, then enforce `zone_chain_core.verify_test_count_preserved(baseline_passed, post_passed, target_root)`. When `baseline_test_count == 0` (e.g. static-only scan or `--test-cmd` without structured trace), emit `UncheckedItem("test_count_regression", "No structured KP0 baseline_test_count available")` rather than silently skipping.
  - **Role-Custody / Anti-Maintainer-Self-Edit Guards**:
    1. **KP0 Hash-Based `LEGACY_ROOT_MUTATED` + Auxiliary `LEGACY_ROOT_DIRTY`**: Whenever `metadata/surface_baseline.json` exists, `gate kp3` and `gate kp4` compare live `legacy_root` `file_hashes` directly against KP0 `surface_baseline.json` `file_hashes` — any mismatch emits blocking `LEGACY_ROOT_MUTATED` (catching both `git commit` bypass and non-git `_legacy_base`). Retain `git status --porcelain` (`LEGACY_ROOT_DIRTY`) as an auxiliary check when `.git` exists.
    2. **Fail-Closed Host-Agent Audit Receipt Verification**:
       - Default-on in `gate kp3` (requires verified `kp1c` map + selected `kp2b` unit receipts) and `gate kp4` (requires verified `kp1c` + all active `kp2b` unit receipts): reads `<base_dir>/metadata/receipts/index.json` + receipt files, verifies receipt SHA-256 against `expected_fp`, re-runs `verify_core.verify_auditor_report` (checking current `structure_map.md` / `design.md` / `test_blind.py` SHA-256, cross-family diversity, verbatim citations, zero blocking findings) and `verify_kp3_audit_seal` for `kp2b`. Missing/invalid receipts emit blocking `AUDIT_RECEIPT_MISSING` / `AUDIT_RECEIPT_INVALID`.
       - Explicit opt-out `--allow-unverified-receipts` (boolean flag on `gate`): skips receipt blocking for local dev / deterministic unit tests and emits `UncheckedItem("audit_receipt_custody", "explicitly bypassed via --allow-unverified-receipts")` (resolving to exit `1` via `resolve_exit_code`).
       - **Residual Risk**: Under a single local OS user, `record-audit` + `gate` prevents accidental or drifting Maintainer bypasses, while intentional local forging by a compromised host user remains a residual risk mitigated by external cross-family CLI execution and human KP1b/KP4 review.

### 4. Migration & Post-KP4 Sync Scope
- **`tests/test_e2e_open_repo.py` (`adapt`)**: Update BOTH line 561 (`adapter.build_zone_pytest_invocation`) AND line 592 (`adapter.parse_fd_trace`) to use `adapter_registry.get_test_supply("python")` (`build_zone_probe_invocation` with `TestDiscoveryPlan`, and `parse_fd_trace`).
- **Post-KP4 Repository Sync (outside `reharn/` overlay)**: After KP4 passes, synchronize `units/*/test_blind.py` (including new `units/py_toolchain/test_blind.py`), bump `pyproject.toml` to `0.5.0`, and update docs (`README.md`, `docs/agent-playbook.md`, `structure_map.md`) and archived benchmark patches.

## Architecture Synthesis & Surgical Cut Plan (`0.4.4` -> `0.5.0`)

- **Topology**: 3-Layer / 5-Tier Strict DAG (`24` units: `core` 1–9 -> `adapter_lang` 10–12 | `adapter_sandbox` 13–14 -> `adapter_registry` 15 -> `unit` 16–24). Zero tier exceptions, zero circular dependencies.
- **Cut Ratio (`31` `reharn/` package files + `1` e2e test file)**:
  - **`preserve` (17 of 31 package files = 54.8%; 10 of 24 units)**: Byte-for-byte SHA-256 locked to KP0 `surface_baseline.json` (`7` `__init__.py` markers + `role_contract_core`, `map_core`, `map_to_env_core`, `verify_core`, `room_core`, `mount_builder`, `room_driver`, `repo_io`, `trust_store_io`, `model_gateway`).
  - **`adapt` (13 of 24 units + `tests/test_e2e_open_repo.py`)**: `ir_core`, `ports_core`, `zone_chain_core`, `pipeline_core`, `py_static`, `py_zone_probe`, `adapter_registry`, `room_runner`, `stage_baseline_map`, `stage_unit_verify`, `local_gates`, `host_ops`, `cli`, plus `tests/test_e2e_open_repo.py`.
  - **`reconstruct` (1 NEW unit)**: `py_toolchain` (`reharn/adapters/lang/python/py_toolchain.py`).

## Map Metadata, Target Policy, Tier Policy, Repo Cut & Public Surface

```toml
[map_meta]
version = "0.5.0"
baseline_commit = "0.4.4"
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

# --- Repo Cut Plan (17 preserve + 13 adapt + 1 reconstruct = 31 package files, plus 1 adapt test file) ---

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
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Add frozen TestDiscoveryPlan registered in IR_RECORD_TYPES and optional baseline_test_count: int = 0 on SurfaceBaseline."

[repo_cut.ports_core]
path = "reharn/core/ports_core.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "INTENTIONAL_BREAK"
rationale = "Split 12-op LanguageAdapter into 8-op LanguageAdapter + 4-op TestSupply + 4-op ToolchainSupply (+ unchanged 5-op SandboxDriver) with validators; LanguageAdapter field reduction (12->8) is declared INTENTIONAL_BREAK."

[repo_cut.role_contract_core]
path = "reharn/core/role_contract_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Single role source of truth and blindness wall; untouched in 0.5.0."

[repo_cut.map_core]
path = "reharn/core/map_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Structure map parser and DAG validator; untouched in 0.5.0."

[repo_cut.map_to_env_core]
path = "reharn/core/map_to_env_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Map-to-Env structural and security engine hardened in 0.4.4; untouched in 0.5.0."

[repo_cut.zone_chain_core]
path = "reharn/core/zone_chain_core.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Add verify_test_count_preserved emitting blocking TEST_COUNT_REGRESSION when baseline_passed > 0 and post_passed < baseline_passed."

[repo_cut.verify_core]
path = "reharn/core/verify_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Cold audit report parser and verifier; untouched in 0.5.0."

[repo_cut.room_core]
path = "reharn/core/room_core.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Uses only the 8 static LanguageAdapter ops; untouched in 0.5.0."

[repo_cut.pipeline_core]
path = "reharn/core/pipeline_core.py"
cut_scope = "adapt"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Register 14th CLI verb record-audit (--stage kp1c|kp2b|kp4, --report, --legacy-repo, optional --unit/--run-dir/--map/--builder-family/--auditor-family/--json) and add --allow-unverified-receipts boolean flag strictly scoped to 'gate'."

[repo_cut.py_static]
path = "reharn/adapters/lang/python/py_static.py"
cut_scope = "adapt"
subsystem = "adapter_lang"
compat_verdict = "KEEP_COMPAT"
rationale = "Exclude leading function docstrings from _compute_lines() and statically block sys._getframe, sys.settrace, sys.setprofile, sys.monitoring, sys._current_frames, threading.settrace, os._exit, and dynamic getattr(<os|sys|threading>, <forbidden_attr>) (FORBIDDEN_PROBE_TAMPER) even when os/sys/threading are whitelisted."

[repo_cut.py_zone_probe]
path = "reharn/adapters/lang/python/py_zone_probe.py"
cut_scope = "adapt"
subsystem = "adapter_lang"
compat_verdict = "INTENTIONAL_BREAK"
rationale = "Implement Python TestSupply (discover_test_plan with doctest config detection, stage_blind_test_path, hardened two-process Parent Supervisor with PR_SET_DUMPABLE=0 and one-shot framed pipe, parse_verified_fd_trace); move build_publish_gate_steps to py_toolchain and retire discover_legacy_tests / build_zone_pytest_invocation."

[repo_cut.py_toolchain]
path = "reharn/adapters/lang/python/py_toolchain.py"
cut_scope = "reconstruct"
subsystem = "adapter_lang"
compat_verdict = "KEEP_COMPAT"
rationale = "NEW Python ToolchainSupply unit owning check_python_toolchain (venv/uv/pip), resolve_python_supply_mounts, build_python_check_steps, and build_publish_gate_steps."

[repo_cut.mount_builder]
path = "reharn/adapters/sandbox/mount_builder.py"
cut_scope = "preserve"
subsystem = "adapter_sandbox"
compat_verdict = "KEEP_COMPAT"
rationale = "Generic OS sandbox mount staging/validation helper; language-specific supply path declarations live in ToolchainSupply."

[repo_cut.room_driver]
path = "reharn/adapters/sandbox/room_driver.py"
cut_scope = "preserve"
subsystem = "adapter_sandbox"
compat_verdict = "KEEP_COMPAT"
rationale = "OS isolation sandbox driver hardened in 0.4.4; untouched in 0.5.0."

[repo_cut.adapter_registry]
path = "reharn/adapters/registry.py"
cut_scope = "adapt"
subsystem = "adapter_registry"
compat_verdict = "KEEP_COMPAT"
rationale = "Expose get_language_adapter (8 static ops), get_test_supply (4 ops), get_toolchain_supply (4 ops), and get_sandbox_driver (5 ops)."

[repo_cut.repo_io]
path = "reharn/units/repo_io.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Dual-tree file I/O and overlay patch applier hardened in 0.4.4; untouched in 0.5.0."

[repo_cut.trust_store_io]
path = "reharn/units/trust_store_io.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Privileged out-of-repo trust-root state I/O; untouched in 0.5.0."

[repo_cut.model_gateway]
path = "reharn/units/model_gateway.py"
cut_scope = "preserve"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "OpenAI/Anthropic HTTP model gateway hardened in 0.4.4; untouched in 0.5.0."

[repo_cut.room_runner]
path = "reharn/units/room_runner.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Wire TestSupply and ToolchainSupply via adapter_registry in _exec_zone_probe (zero build_zone_pytest_invocation calls)."

[repo_cut.stage_baseline_map]
path = "reharn/units/stage_baseline_map.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Wire TestSupply and ToolchainSupply via adapter_registry; pass config_texts to discover_test_plan and record baseline_test_count on SurfaceBaseline."

[repo_cut.stage_unit_verify]
path = "reharn/units/stage_unit_verify.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Wire TestSupply and ToolchainSupply via adapter_registry; enforce zone_chain_core.verify_test_count_preserved in KP4."

[repo_cut.local_gates]
path = "reharn/units/local_gates.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Wire TestSupply/ToolchainSupply, gate blind test AST pre-execution, enforce verify_zero_dark_and_mocks, KP0 file_hashes LEGACY_ROOT_MUTATED + auxiliary git LEGACY_ROOT_DIRTY, index.json-backed verify_auditor_report receipt custody, baseline_test_plan/count hashed into baseline_fp and replayed in gate kp4."

[repo_cut.host_ops]
path = "reharn/units/host_ops.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Add run_record_audit (verifying and indexing KP1c/KP2b/KP4 receipts via verify_core) and delegate doctor --venv checks to ToolchainSupply.check_toolchain."

[repo_cut.cli]
path = "reharn/units/cli.py"
cut_scope = "adapt"
subsystem = "units"
compat_verdict = "KEEP_COMPAT"
rationale = "Dispatch new record-audit plumbing verb (14 total CLI verbs) to host_ops.run_record_audit."

[repo_cut.e2e_open_repo_test]
path = "tests/test_e2e_open_repo.py"
cut_scope = "adapt"
subsystem = "tests"
compat_verdict = "KEEP_COMPAT"
rationale = "Update direct adapter calls at BOTH line 561 (build_zone_pytest_invocation) and line 592 (parse_fd_trace) to use adapter_registry.get_test_supply('python') with TestDiscoveryPlan."

[repo_cut.preserve_hashes]
"reharn/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/lang/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/lang/python/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/sandbox/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/adapters/sandbox/mount_builder.py" = "bdc4775a757fd46e3b8e53f9789f40207ae287dab11b2b5d5d4201d221264211"
"reharn/adapters/sandbox/room_driver.py" = "e89a69962f3871f336a452d0acc306de206a38725b81acace9b2c90404b66b80"
"reharn/core/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/core/map_core.py" = "630a8d3257b406cb271969717ab2523eb6bee6ab27ecb3135bb71fc2d19377dc"
"reharn/core/map_to_env_core.py" = "cb3396443e9e3e97538e26034c9bbf8f22beb88073eb38845f8742d09d66cd71"
"reharn/core/role_contract_core.py" = "6e315c5079c52271098ee70b8ec6ba538a27fea211cdbcd337dbfba81c52c97c"
"reharn/core/room_core.py" = "666e5c052b5f079f7725bdbdc78ab298bc9e28aa5863c3305171daea73e02ecd"
"reharn/core/verify_core.py" = "8dfecca99e009a0d975f9f7eb450624d31921c21d1f23813b364f229be31c312"
"reharn/units/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"reharn/units/model_gateway.py" = "f97cd565f24a851167ad745a216cca6809ca6e0df72e337edba1f7a8890019de"
"reharn/units/repo_io.py" = "bdd289368831c880189186a7fc98426d93826edafd7e2863491dd4b7940cf2a1"
"reharn/units/trust_store_io.py" = "7d3cd06de151356ce63cd992b22d6bcb5864793ec093b0bed53f2d4b1ad46c3f"

[surface.cli_reharn]
surface_id = "reharn"
kind = "cli"
entrypoint = "reharn.units.cli:main"
description = "Primary ReHarn CLI supporting 6 Porcelain All-API verbs, 8 Plumbing Host-Agent verbs (adding record-audit), and --help/-h usage."
keep_verdict = "KEEP_COMPAT"

[surface.narrowed_language_adapter]
surface_id = "LanguageAdapter"
kind = "public_api"
entrypoint = "reharn.core.ports_core:LanguageAdapter"
description = "Narrowed in 0.5.0 4-port split from 12 ops to 8 static ops; 4 runtime/supply ops moved to TestSupply and ToolchainSupply."
keep_verdict = "INTENTIONAL_BREAK"

[surface.retired_discover_legacy_tests]
surface_id = "discover_legacy_tests"
kind = "public_api"
entrypoint = "reharn.adapters.lang.python.py_zone_probe:discover_legacy_tests"
description = "Retired in 0.5.0 4-port split; replaced by TestSupply.discover_test_plan returning TestDiscoveryPlan."
keep_verdict = "INTENTIONAL_BREAK"

[surface.retired_build_zone_pytest_invocation]
surface_id = "build_zone_pytest_invocation"
kind = "public_api"
entrypoint = "reharn.adapters.lang.python.py_zone_probe:build_zone_pytest_invocation"
description = "Retired in 0.5.0 4-port split; replaced by language-neutral TestSupply.build_zone_probe_invocation with two-process Parent Supervisor."
keep_verdict = "INTENTIONAL_BREAK"
```

## Units

### Layer 1: `core` (Orders 1–9)

```toml
[unit.ir_core]
unit_id = "ir_core"
order = 1
file = "reharn/core/ir_core.py"
zone = "core"
cut_scope = "adapt"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Define all frozen immutable IR dataclasses (adding TestDiscoveryPlan and SurfaceBaseline.baseline_test_count), validate deep immutability, compute SHA-256 fingerprints, seal FactEnvelope records, and resolve fail-closed exit codes."
invariants = [
  "Retains all 4 public signatures and all existing IR dataclasses unchanged",
  "Adds frozen TestDiscoveryPlan(test_paths: tuple[str, ...], doctest_paths: tuple[str, ...], runner_hint: str, config_files: tuple[str, ...], extra_args: tuple[str, ...] = ()) registered in IR_RECORD_TYPES",
  "Adds optional baseline_test_count: int = 0 on SurfaceBaseline (default 0 preserves backward compatibility; validate_ir_record rejects negative or bool baseline_test_count)",
]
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
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Define 4 orthogonal language-neutral port dataclasses (8-op LanguageAdapter, 4-op TestSupply, 4-op ToolchainSupply, 5-op SandboxDriver) and validate plugin operation sets."
invariants = [
  "Splits LanguageAdapter to 8 static ops (observe_legacy, extract_public_surface, parse_and_map, extract_links, extract_signature_ir, validate_signatures, extract_static_env, validate_blind_test_ast); 12->8 narrowing declared INTENTIONAL_BREAK",
  "Defines TestSupply (4 ops: discover_test_plan, stage_blind_test_path, build_zone_probe_invocation, parse_fd_trace) and ToolchainSupply (4 ops: check_toolchain, resolve_supply_mounts, build_check_steps, build_publish_steps) with zero pytest/pip in port names or ops",
  "SandboxDriver remains unchanged (5 ops); retains validate_language_adapter, validate_sandbox_driver, resolve_plugin_id and adds validate_test_supply, validate_toolchain_supply",
]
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
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
responsibility = "Zone execution chain locking, fault origin classification, and baseline test-count preservation verification."
invariants = [
  "Retains all 5 existing public signatures unchanged",
  "Adds verify_test_count_preserved(baseline_passed: int, post_passed: int, pointer: str) -> tuple[Finding, ...] emitting blocking TEST_COUNT_REGRESSION when baseline_passed > 0 and post_passed < baseline_passed (returns () when baseline_passed <= 0 or post_passed >= baseline_passed)",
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
cut_scope = "preserve"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Cold audit report parsing and verification."
invariants = ["Preserved byte-for-byte from 0.4.4."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def parse_optional_decisions(raw_json: str | None) -> tuple[DecisionRecord, ...]:",
  "def partition_already_decided_findings(findings: tuple[Finding, ...], history: tuple[DecisionRecord, ...]) -> tuple[tuple[Finding, ...], tuple[tuple[str, Finding], ...]]:",
  "def build_human_cards(items: tuple[HumanCard, ...]) -> tuple[HumanCard, ...]:",
  "def parse_audit_report(raw_json: str) -> AuditReport:",
  "def verify_auditor_report(report: AuditReport, source_texts: tuple[tuple[str, str], ...], expected_fingerprints: tuple[tuple[str, str], ...], builder_family: str, dispatched_auditor_family: str, optional_history: tuple[DecisionRecord, ...]) -> tuple[FactEnvelope, tuple[tuple[str, Finding], ...]]:",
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
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
responsibility = "Parse/validate all 14 CLI commands (adding record-audit) plus --help/-h/help, compute canonical WorkspaceLayout paths, enforce REQUIRED_STAGE_GATES, route KP2b/KP3/KP4 outcomes, and format deterministic JSON/text CLI receipts."
invariants = [
  "Retains all 9 public signatures unchanged",
  "Registers 14th CLI verb 'record-audit' (requires --stage kp1c|kp2b|kp4, --report, --legacy-repo; requires --unit when --stage kp2b; accepts optional --run-dir, --map, --builder-family, --auditor-family, --json)",
  "Adds --allow-unverified-receipts boolean flag strictly scoped to 'gate' (rejected on unrelated commands), preserving existing --allow-unsandboxed and --test-runner scoping on 'scan' and 'gate'",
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
```

### Layer 2: `adapters` (Orders 10–15)

```toml
[unit.py_static]
unit_id = "py_static"
order = 10
file = "reharn/adapters/lang/python/py_static.py"
zone = "adapter_lang"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Python Map-to-Env static adapter with docstring-excluded line counting and unconditional static blocking of probe-tampering primitives."
invariants = [
  "Retains all 8 public signatures unchanged",
  "_compute_lines() excludes leading function docstring lines (ast.Expr of string ast.Constant as first body statement) so max_lines <= 25 never forces deleting doctests",
  "Statically blocks sys._getframe, sys.settrace, sys.setprofile, sys.monitoring, sys._current_frames, threading.settrace, os._exit, AND dynamic getattr(<os|sys|threading>, <forbidden_attr>) with blocking FORBIDDEN_PROBE_TAMPER in both parse_and_map_python and validate_blind_test_ast even when os/sys/threading are in allowed_meta_imports (including aliased and from-import forms)",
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
order = 11
file = "reharn/adapters/lang/python/py_zone_probe.py"
zone = "adapter_lang"
cut_scope = "adapt"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Python TestSupply adapter implementing config-aware doctest discovery, traversal-safe blind test path staging, hardened two-process Parent Supervisor Zone execution, and nonce-verified FD-3 trace parsing."
invariants = [
  "Implements all 4 TestSupply ops: discover_test_plan, stage_blind_test_path, build_zone_probe_invocation, parse_verified_fd_trace",
  "discover_test_plan(repo_files, config_texts=()) discovers test_*.py/*_test.py and detects --doctest-modules in pytest.ini, pyproject.toml, setup.cfg, and tox.ini (populating doctest_paths, config_files, and extra_args)",
  "build_zone_probe_invocation runs a hardened Two-Process Parent Supervisor inside the sandbox: parent sets PR_SET_DUMPABLE=0 on Linux (best-effort via ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)), owns probe_nonce and FD 3, strips probe_nonce before spawning untrusted child with close_fds=True over a dedicated one-shot framed internal pipe (rejecting empty, malformed, oversized, or multiple JSON frames), verifies consistency between child returncode and trace exit_code/cases_passed, fails closed on os._exit(0) or missing/corrupt child trace, and preserves extra_args (e.g. --doctest-modules) and doctest_paths",
  "Preserves threading.settrace + sys.settrace multi-thread tracing, conditional --import-mode=importlib for duplicate test basenames, explicit test_runner ('auto'|'pytest'|'unittest'), Python 3.12 setUpClass exit-code-5 safety, and CSPRNG FD-3 nonce verification",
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
order = 12
file = "reharn/adapters/lang/python/py_toolchain.py"
zone = "adapter_lang"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "subprocess", "sys"]
responsibility = "Python ToolchainSupply adapter: single owner for doctor venv/uv/pip preflight checks, Python-specific read-only supply path declarations, compile/verify check steps, and KP4 clean-install wheel smoke + publish steps."
invariants = [
  "Implements all 4 ToolchainSupply ops: check_python_toolchain, resolve_python_supply_mounts, build_python_check_steps, build_publish_gate_steps",
  "check_python_toolchain checks bin/python (or bin/python3) existence (BLOCKING DOCTOR_VENV_MISSING), warns on standalone uv CPython (WARNING DOCTOR_UV_STANDALONE_PYTHON), AND checks pip availability (WARNING DOCTOR_VENV_PIP_MISSING suggesting 'uv venv --seed --python /usr/bin/python3')",
  "resolve_python_supply_mounts declares Python-specific read-only supply paths (target_venv, base Python prefix rejecting home-root/root escapes, wheelhouse_dir), cleanly separated from preserved generic OS mount_builder",
  "build_publish_gate_steps preserves the exact 0.4.4 signature and wheel build + isolated smoke import + surface test verification behavior",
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
order = 13
file = "reharn/adapters/sandbox/mount_builder.py"
zone = "adapter_sandbox"
cut_scope = "preserve"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "tempfile", "open"]
responsibility = "Generic OS sandbox read-only slice and runtime mount staging/validation helper."
invariants = ["Preserved byte-for-byte from 0.4.4."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def stage_room_slice(room_dir: str, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], data_nodes: tuple[str, ...]) -> tuple[SupplyMount, ...]:",
  "def resolve_runtime_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]:",
]

[unit.room_driver]
unit_id = "room_driver"
order = 14
file = "reharn/adapters/sandbox/room_driver.py"
zone = "adapter_sandbox"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = ["PATH", "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", "TERM"]
allowed_meta_imports = ["os", "shutil", "signal", "subprocess"]
responsibility = "OS isolation sandbox driver with real bwrap smoke probing, static non-secret host-env custody, concurrent FD-3 pipe draining, and fail-closed allowlist handling."
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
order = 15
file = "reharn/adapters/registry.py"
zone = "adapter_registry"
cut_scope = "adapt"
depends_on = ["ports_core", "py_static", "py_zone_probe", "py_toolchain", "mount_builder", "room_driver"]
allowed_env = []
allowed_meta_imports = []
responsibility = "4-port adapter plugin registry resolving and validating LanguageAdapter, TestSupply, ToolchainSupply, and SandboxDriver plugins."
invariants = [
  "Retains list_installed_languages, get_language_adapter, list_installed_room_drivers, get_sandbox_driver and adds get_test_supply, get_toolchain_supply",
  "Validates each returned port against ports_core validators before returning and raises ValueError on unknown lang/driver",
]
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

### Layer 3: `units` (Orders 16–24)

```toml
[unit.repo_io]
unit_id = "repo_io"
order = 16
file = "reharn/units/repo_io.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = ["REHARN_CONFIG"]
allowed_meta_imports = ["os", "pathlib", "shutil", "tempfile", "open"]
responsibility = "Dual-tree file I/O and overlay patch applier with fail-closed preserve_hashes completeness verification."
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
order = 17
file = "reharn/units/trust_store_io.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core"]
allowed_env = ["XDG_STATE_HOME"]
allowed_meta_imports = ["os", "pathlib", "sys", "tempfile", "open"]
responsibility = "Privileged out-of-repo trust-root state I/O."
invariants = ["Preserved byte-for-byte from 0.4.4."]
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
]

[unit.model_gateway]
unit_id = "model_gateway"
order = 18
file = "reharn/units/model_gateway.py"
zone = "unit"
cut_scope = "preserve"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = ["XDG_STATE_HOME", "HOME", "REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"]
allowed_meta_imports = ["os", "urllib", "open"]
responsibility = "HTTP model gateway supporting both OpenAI Chat Completions and Anthropic Messages wire formats with 0o700/0o600 host key custody."
invariants = ["Preserved byte-for-byte from 0.4.4."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]:",
]

[unit.room_runner]
unit_id = "room_runner"
order = 19
file = "reharn/units/room_runner.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "ports_core", "role_contract_core", "room_core", "map_to_env_core", "zone_chain_core", "adapter_registry", "repo_io", "model_gateway"]
allowed_env = []
allowed_meta_imports = []
responsibility = "All-API clean-room runner wired to 4-port TestSupply and ToolchainSupply via adapter_registry."
invariants = [
  "Retains all 3 public signatures unchanged",
  "_exec_zone_probe resolves TestSupply and ToolchainSupply via adapter_registry (using stage_blind_test_path, build_zone_probe_invocation, parse_fd_trace, and resolve_supply_mounts) with zero build_zone_pytest_invocation calls",
]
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
order = 20
file = "reharn/units/stage_baseline_map.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Porcelain All-API KP0-KP1c orchestrator wired to TestSupply and ToolchainSupply, recording baseline_test_count in KP0 SurfaceBaseline."
invariants = [
  "Retains both public signatures unchanged",
  "Uses adapter_registry.get_test_supply(lang) and adapter_registry.get_toolchain_supply(lang) for KP0 test plan discovery (passing pytest.ini/pyproject.toml/setup.cfg/tox.ini config_texts), supply mounts, Zone probe invocation, and FD-3 trace parsing",
  "Records baseline_test_count = trace.cases_passed in SurfaceBaseline and surface_baseline.json",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]:",
  "def run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]:",
]

[unit.stage_unit_verify]
unit_id = "stage_unit_verify"
order = 21
file = "reharn/units/stage_unit_verify.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Porcelain All-API KP2a-KP4 orchestrator wired to TestSupply and ToolchainSupply, enforcing baseline test-count preservation in KP4."
invariants = [
  "Retains all 4 public signatures unchanged",
  "Uses adapter_registry.get_test_supply and adapter_registry.get_toolchain_supply for KP4 zone probing, supply mounts, and publish smoke steps (zero build_zone_pytest_invocation or adapter.build_publish_steps calls)",
  "Reads baseline_test_count from KP0 surface_baseline.json and enforces zone_chain_core.verify_test_count_preserved in KP4 _gate_zone",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_prepare_and_audit_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:",
  "def run_build_unit(legacy_root: str, unit_id: str) -> tuple[FactEnvelope, str]:",
  "def run_verify_system(legacy_root: str, target_root: str) -> tuple[FactEnvelope, str]:",
  "def run_status(legacy_root: str) -> tuple[FactEnvelope, str]:",
]

[unit.local_gates]
unit_id = "local_gates"
order = 22
file = "reharn/units/local_gates.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "ports_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]
responsibility = "Zero-LLM Host-Agent plumbing unit wired to TestSupply/ToolchainSupply, gating blind test AST pre-execution, enforcing zero-dark Zone locks, KP0 file_hashes legacy integrity, index.json-backed verify_auditor_report receipt custody, and baseline test-count replay."
invariants = [
  "Retains all 4 public signatures unchanged and never modifies legacy_root",
  "Wires TestSupply (get_test_supply) and ToolchainSupply (get_toolchain_supply) via adapter_registry with zero build_zone_pytest_invocation calls",
  "Calls adapter.validate_blind_test_ast(test_source, internal_modules, unit.allowed_env) on test_blind.py BEFORE executing any blind test in scan --unit, gate kp3, and gate kp4",
  "Enforces zone_chain_core.verify_zero_dark_and_mocks in gate kp3 and gate kp4 so dark_spots > 0 or zone_hit_count == 0 (on non-empty spot tables) is BLOCKING",
  "Legacy integrity guard: whenever metadata/surface_baseline.json exists, gate kp3 and gate kp4 compare live legacy_root file_hashes against KP0 surface_baseline.json file_hashes (emitting blocking LEGACY_ROOT_MUTATED on any mismatch); keeps git status --porcelain (LEGACY_ROOT_DIRTY) as an auxiliary check when .git exists",
  "Fail-closed Host-Agent audit receipt custody: by default gate kp3 (kp1c + selected kp2b) and gate kp4 (kp1c + all active kp2b) read <base_dir>/metadata/receipts/index.json + receipt files, verify receipt SHA-256 against expected_fp, re-run verify_core.verify_auditor_report (current file SHA-256s, builder_family != auditor_family, verbatim citations, zero blocking findings) and verify_kp3_audit_seal for kp2b (blocking AUDIT_RECEIPT_MISSING / AUDIT_RECEIPT_INVALID); passing --allow-unverified-receipts bypasses receipt blocking and emits UncheckedItem('audit_receipt_custody', ...) resolving to exit 1",
  "run_local_scan includes baseline_test_count AND baseline_test_plan (test_paths, doctest_paths, extra_args) INSIDE the hashed core object before computing baseline_fp; _gate_kp4 replays baseline_test_plan on target_root inside sandbox via TestSupply and enforces verify_test_count_preserved (or emits UncheckedItem('test_count_regression', ...) when baseline_test_count == 0)",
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
order = 23
file = "reharn/units/host_ops.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "verify_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]
allowed_env = ["PATH"]
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys"]
responsibility = "Zero-LLM Host-Agent plumbing unit for packet, doctor (delegating --venv checks to ToolchainSupply.check_toolchain), init, and record-audit receipt verification/indexing."
invariants = [
  "Retains run_role_packet, run_host_doctor, run_host_init unchanged and adds run_record_audit",
  "Delegates doctor --venv checks to adapter_registry.get_toolchain_supply('python').check_toolchain(venv_path) instead of duplicating venv/uv/pip logic",
  "run_record_audit validates JSON AuditReport via verify_core.parse_audit_report + verify_core.verify_auditor_report (builder_family != auditor_family, verbatim citations, exact file SHA-256s, zero blocking findings on PASS) and verify_kp3_audit_seal for kp2b, then atomically writes <base_dir>/metadata/receipts/<stage>_<scope_id>.json and updates <base_dir>/metadata/receipts/index.json with expected_fp, stage, scope_id, builder_family, auditor_family, and target fingerprints",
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
order = 24
file = "reharn/units/cli.py"
zone = "unit"
cut_scope = "adapt"
depends_on = ["ir_core", "role_contract_core", "pipeline_core", "stage_baseline_map", "stage_unit_verify", "local_gates", "host_ops"]
allowed_env = []
allowed_meta_imports = ["sys"]
responsibility = "Thin 14-verb CLI dispatcher (adding record-audit -> host_ops.run_record_audit) with clean --help/-h/help usage rendering (exit 0)."
invariants = [
  "Retains run_cli and main public signatures unchanged",
  "Dispatches record-audit verb to host_ops.run_record_audit while preserving all 13 existing verbs and --help/-h/help behavior",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:",
  "def main() -> int:",
]
```
