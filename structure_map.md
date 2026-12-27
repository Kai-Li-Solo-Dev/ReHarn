# ReHarn `0.4.2` Structure Map — Surgical Reconstruction Architecture (23 Units)

## Architecture Synthesis (FCIS + Sans-I/O Gate Contracts + Single Layout)

- **Primary Pattern**: Functional Core, Imperative Shell (FCIS) + Ports & Adapters (3-Layer / 5-Tier Strict DAG, 21 units).
- **Borrowed Minor Patterns**:
  1. **Sans-I/O Required Gate Set (`pipeline_core`)**: Core owns `REQUIRED_STAGE_GATES` (matched against `FactEnvelope.source`) for every canonical KP stage:
     - `KP0`: `("zone_legacy",)`
     - `KP1a`: `("kp1a_map",)`
     - `KP1b`: `("human_attestation",)`
     - `KP1c`: `("cold_map_audit",)`
     - `KP2a`: `("unit_design",)`
     - `KP2b`: `("cold_unit_audit",)`
     - `KP3`: `("unit_build",)`
     - `KP4`: `("preserve", "manifest_policy", "zone", "public_surface", "handoff", "publish", "cold_audit")`
     `evaluate_kp_transition(stage, gate_envelopes)` fails closed if any envelope has blocking findings, non-empty `unchecked_scope`, or omits any required `source` for `stage`.
  2. **Single `WorkspaceLayout` Contract (`pipeline_core`)**: Core computes all stage/orchestrator paths under `<trust_root>/<repo_id>` (single canonical root; no separate `overlays/` tree; `trust_store_io` exclusively owns privileged state files `surface_baseline.json`, `approved_map_root.json`, `pipeline_state.json`, and `receipts/`):
     - Always returned (sorted key-value pairs): `build_manifest` (`<trust_root>/<repo_id>/metadata/.build_manifest.json`, outside `overlay/`), `events_log` (`<trust_root>/<repo_id>/events.jsonl`), `kp0_scratch` (`<trust_root>/<repo_id>/kp0_scratch`), `overlay_dir` (`<trust_root>/<repo_id>/overlay`), `reconstruction_map` (`<trust_root>/<repo_id>/reconstruction_map.md`), `repo_dir` (`<trust_root>/<repo_id>`), `structure_map` (`<trust_root>/<repo_id>/structure_map.md`).
     - When `unit_id` is provided, also returns: `design_md` (`<trust_root>/<repo_id>/units/<unit_id>/design.md`), `probe_scratch` (`<trust_root>/<repo_id>/units/<unit_id>/probe_scratch`), `test_blind_py` (`<trust_root>/<repo_id>/units/<unit_id>/test_blind.py`), `unit_dir` (`<trust_root>/<repo_id>/units/<unit_id>`).
  3. **Explicit Handoff Chain (Agent -> Agent -> Human)**:
     - `KP0 (System)` -> `restructure_agent (KP1a)`: `SurfaceBaseline` (carrying `unchecked_scope: tuple[UncheckedItem, ...]` where each `UncheckedItem.item` is a repo-relative path, hashed into `baseline_fp` and NOT placed into KP0's `zone_legacy` `FactEnvelope.unchecked_scope`, disclosed to KP1b human and KP1c auditor) + read-only `legacy_root` -> `reconstruction_map.md` (`room_core` requires BOTH `public_inventory.json` and `surface_baseline.json` in `room_artifacts`—missing/malformed fails closed with `MAP_MISSING_PUBLIC_INVENTORY` / `MAP_MISSING_SURFACE_BASELINE`—verifies every legacy export/CLI script is `preserve`-covered, mapped to `UnitContract.public_signatures`, or marked `INTENTIONAL_BREAK`, and cross-checks `surface_baseline.json` `unchecked_scope` against `RepoCutPlan`, failing closed with `MAP_UNCHECKED_CUT_PATH` if any `reconstruct`/`adapt` path is unchecked).
     - `restructure_agent (KP1a)` -> `Human (KP1b)` -> `overall_auditor (KP1c)`: TTY `APPROVE` -> `structure_map.md` -> cold `AuditReport`.
     - `System (UnitSlice)` -> `architect (KP2a)` -> `cold_auditor (KP2b)`: `design.md` + `test_blind.py` (preserved in `submit_unit_design` payload_json) -> cold `AuditReport`.
     - `architect + cold_auditor` -> blind `code_builder (KP3)`: `builder_projection.json` only -> whole-unit `.py` staged to `probe_scratch` (merged with read-only legacy/overlay) + probed with real `SpotTable` & `bwrap` mounts (`target_venv` + resolved base Python prefix); `run_clean_room_session` returns `(FactEnvelope, results, ProbeTrace | None, raw_test_summary_or_last_text)` and `stage_unit_verify` computes `ChainLock` via `zone_chain_core.seal_chain_lock` and bounces `UnitDiagnosisPackage` back to `architect` -> `cold_auditor` -> fresh `code_builder`.
     - `Sealed Overlay (KP4)` -> `overall_auditor (KP4)` -> `Human (target_root)`: apply clean overlay patch (with `.build_manifest.json` outside `overlay/`) + all 7 required KP4 gates (`preserve`, `manifest_policy`, `zone`, `public_surface`, `handoff`, `publish`, `cold_audit`) -> clean `target_root` + receipts.
- **Bug-Localization Rule**: Missing gate / transition / layout / schema mismatch -> `core/`; `pytest`/`bwrap`/wheel execution -> `adapters/`; file/HTTP/subprocess execution -> `units/`.

## Usage & Scope (`0.3.0` -> `0.4.1` Architectural Reset)

- **Job**: Reconstruct arbitrary open-source repositories or your own software systems **surgically and fail-closed**—preserving what the original repo performs for community users (`PRESERVE_UPFRONT` + minimal `ADAPT_UPFRONT`) while cutting out and rebuilding only the necessary internal cores and **total security backbones** (`RECONSTRUCT_BACKBONE`), powered by **Map-to-Env** and **Zone + `pytest`/`unittest`**.
- **Core Architectural Shift (`0.3.0` -> `0.4.0`)**:
  - **Surgical Patch / Overlay Model (Dual-Tree)**: `legacy_root` stays strictly **read-only** throughout the lifecycle. `structure_map.md` maps the repo's full real structure and declares the exact **cut** (`preserve` hash-locked, `adapt` minimal seam wiring, `reconstruct` cut cores/backbones across any number of subsystems). KP3 builds replacement units cleanly in a staged overlay directory; KP4 applies the sealed overlay like a patch onto a fresh copy of `legacy_root` -> `target_root`.
  - **Surface Spec + User-Experience Surface Tests (KP0 -> KP4)**: KP0 extracts the original repo's public surface (`SurfaceEntry` / `SurfaceBaseline`) and **user-experience Surface Tests** (`surface_tests/` in `pytest`/`unittest`, reusing existing legacy black-box tests first or capturing real observed legacy behavior), proving they pass 100% on `legacy_root` before sealing KP0. KP4 replays the exact same unmodified `surface_tests/` on `target_root`.
  - **Dual System Truth Engines**:
    - **Map-to-Env (`map_to_env_core`)**: Universal structural & security judge across *all* roles—AST policy, imports, signatures, cross-unit `SignatureIR` handoffs, static env/IO boundaries, `PublicSurfaceDiff` (catching unexecuted community-surface breaks), `test_blind.py` AST safety gating, and `.build_manifest.json` / `preserve` hash locks.
    - **Zone + `pytest`/`unittest` (`zone_chain_core`)**: Acts as a **live-path discovery sensor** on `legacy_root` (KP0) and an **ordered `caller -> callee` execution-chain lock** (`0 DARK`, `0 MOCK_CUT`) on the reconstructed backbone (KP3/KP4), plus deterministic separation of test-side bugs vs. code-under-test failures.
  - **Automated 3-Role `.py` Unit Loop (`architect` -> `cold_auditor` -> blind `code_builder`)**: `code_builder` edits whole unit files (`submit_unit_source`, replacing `submit_symbol_block`) while staying **100% blind** to `test_blind.py`. If `code_builder` fails at the end of its run, System automatically pops a full **System Diagnosis Package** (`Map-to-Env` + `Zone` chain + full `pytest`/`unittest` output) up to `architect`; `architect`'s fix must re-pass `Map-to-Env` + `cold_auditor` before returning to a fresh blind `code_builder` (bounded by `max_unit_roundtrips`).
  - **KP4 Dual Gate (System Gate + Cold Overall Auditor)**: KP4 runs both deterministic verification (`Surface Tests` + `Zone` + `Map-to-Env` + clean-install wheel smoke check) **and** a **Cold Overall Auditor** (cross-family, zero history, blind to `decisions.json`) auditing the actual patch diff to verify original behavior preservation and backbone security.
  - **OS-Level Env Security**: `room_driver` scrubs the child sandbox OS environment strictly to `unit.allowed_env` + minimal `PATH` (stopping C-extensions and subprocesses from reading undeclared host secrets). `Map-to-Env` enforces static env declarations; `Zone` stays focused strictly on execution-chain locking (`0 DARK` / `0 MOCK_CUT`).
- **Single-Owner Policy Split**:
  - **Harness Floor (Always-On, Non-Overridable)**: fail-closed `FactEnvelope`, read-only `legacy_root`, OS env scrubbing + `deny_home`, no raw `bash`/`shell`/`write_file`/`edit_file` for AI, 100% blind `test_blind.py` for `code_builder`, blind `decisions.json` for cold auditors, cross-model diversity (`builder_family != auditor_family`), `0 DARK` / `0 MOCK_CUT` on reconstructed backbone.
  - **Target Repo Profile (`[target_policy]` + `[repo_cut]` — Single Owner: `structure_map.md`)**: `lang`, `stdlib_only`, `forbid_inline_branch`, complexity ceilings, `allowed_third_party`, `require_load_purity`, and the explicit `preserve`/`adapt`/`reconstruct` cut. Never duplicated in `reharn.toml`.
  - **Host/Runtime Config (`HarnessConfig` — Single Owner: `reharn.toml`)**: model endpoints (static allowlist `REHARN_BUILDER_API_KEY` / `REHARN_AUDITOR_API_KEY` / `REHARN_API_KEY`), `room_driver`, `target_venv`, `wheelhouse_dir`, `network_mode`/`network_allowlist`, `max_audit_attempts`, `max_unit_roundtrips`, `max_seam_roundtrips`, `max_room_steps`, `max_repo_read_bytes`, `http_timeout_sec`.
- **Scope Note (`0.4.1`)**: Ships the `python` `LanguageAdapter` first (supporting real open-source repos with `target_venv` and `pytest`/`unittest`); `core/` and `units/` remain language-neutral so `rust`/`typescript`/`go` adapters plug into `adapter_registry`.

## Target Structure

### Topology & Invariants

- **3-Layer / 5-Tier Strict DAG (21 Units)**: `core` -> (`adapter_lang` | `adapter_sandbox`) -> `adapter_registry` -> `unit`.
- **Zero Direct Plugin Leakage**: `unit` imports only `core`, `adapter_registry`, and lower-order `unit` modules; never imports `reharn.adapters.lang.*` or `reharn.adapters.sandbox.*` directly.
- **Single Role Source of Truth**: `role_contract_core` defines all 5 AI roles (`restructure_agent`, `overall_auditor`, `architect`, `cold_auditor`, `code_builder`) + `human` and all `SystemFnSpec` schemas once. Both `room_runner` and `mount_builder` call `filter_role_artifacts` to enforce `denied_artifacts`.
- **Provider-Compliant Tool Wire Format**: `model_gateway` and `room_runner` serialize standard tool-calling schemas and round-trip `tool_call_id` + `assistant.tool_calls` cleanly for live OpenAI/Anthropic/Gemini-compatible endpoints; orchestrators extract validated `submit_*` payloads (never raw `last_text`).
- **Whole-Unit Scratch Build + Mandatory Probe Seal**: `code_builder` submits whole unit files (`submit_unit_source`) into isolated scratch storage; KP3 requires `Map-to-Env` pass **and** a passing `run_unit_probe` (`0` failed blind tests, `0 DARK`, `0 MOCK_CUT`) before sealing any unit into the staged overlay.
- **ReHarn TCB Purity**: Zero third-party dependencies in `reharn/`; zero `ast.IfExp` in ReHarn's own code; ReHarn's own functions stay within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

### Concrete Seam Dry-Runs

#### Dry-Run A: `KP0 + KP1a + KP1b + KP1c` (Legacy Baseline -> Cut Map -> Human Approval -> Cold Map Audit)
1. **KP0 (`stage_baseline_map.run_scan_and_reconstruct`)**: Mounts `legacy_root` strictly read-only. Runs tolerant legacy `Map-to-Env` scan (`observe_legacy` + `extract_public_surface`) to capture `PublicSurfaceInventory` (top-level exports, public signatures/parameter names/defaults, CLI entrypoints, env/config keys). Discovers existing user-facing black-box tests (`discover_legacy_tests`) and executes `surface_tests/` against `legacy_root` under **Zone** (`py_zone_probe` in `room_driver`), proving 100% pass on the original repo and recording live user-serving paths (`SurfaceBaseline`).
2. **KP1a (`restructure_agent`)**: Enters Clean Room with full `SurfaceBaseline`, `PublicSurfaceInventory`, and denylist-filtered read access to `legacy_root`. Maps the repo's real structure and declares the cut (`preserve`, `adapt`, `reconstruct`) in `reconstruction_map.md` via `submit_reconstruction_map`. `room_core` synchronously validates TOML schema, acyclic DAG, and `PublicSurfaceDiff` coverage before accepting.
3. **KP1b (Human TTY Attestation)**: Human reviews `reconstruction_map.md` (cut scopes + behavior keep-list + any `INTENTIONAL_BREAK` entries) and types `APPROVE` on an interactive TTY (`trust_store_io.verify_human_attestation`). System locks `approved_map_root.json` in the out-of-repo Trust Store and promotes `reconstruction_map.md` -> `structure_map.md` in the staging metadata.
4. **KP1c (`overall_auditor`)**: Cold, cross-family auditor inspects `structure_map.md` + `SurfaceBaseline` (blind to `decisions.json`) and submits `AuditReport` via `submit_audit_report`. System verifies verbatim citations, fingerprints, and model diversity, then seals `kp1c_receipt_fp` in Trust Store.

#### Dry-Run B: `KP2a + KP2b + KP3` (Automated 3-Role `.py` Unit Loop)
1. **KP2a (`architect`)**: Receives the **full `UnitSlice`** (`UnitContract`, upstream `SignatureIR`s, IR definitions, and relevant `SurfaceEntry` behaviors). Submits `design.md` + `test_blind.py` (`pytest`/`unittest`) via `submit_unit_design`. `room_core` synchronously runs **Map-to-Env** gates (`validate_unit_design_spec`, `check_cross_unit_handoffs`, and `validate_blind_test_ast` banning FD-3/tracer tampering and internal mocks).
2. **KP2b (`cold_auditor`)**: Cold, cross-family auditor reviews `design.md` + `test_blind.py` for semantic and adversarial edge-case quality and submits `AuditReport` via `submit_audit_report`. System verifies citations/fingerprints and seals the KP2b receipt in Trust Store (retrying KP2a up to `max_audit_attempts` or emitting a `HumanCard`).
3. **KP3 (`code_builder` — 100% Blind)**: Receives only `builder_projection.json` (`design.md` + upstream signatures; `test_blind.py` is stripped by `filter_role_artifacts`). Submits whole unit source via `submit_unit_source` (synchronously gated by `Map-to-Env`) and runs `run_unit_probe`. `room_runner` executes `test_blind.py` inside `SandboxDriver` with OS env scrubbed strictly to `unit.allowed_env` + minimal `PATH`, capturing ordered `Zone` chains over FD-3 and returning **only opaque counts + `dark_spots` + `mock_cut`**.
4. **Automated Bounce to `architect` on Failure**: If `code_builder` exhausts its room steps without passing (or if `Zone` detects a test-code crash inside `test_blind.py`), System packages a `UnitDiagnosisPackage` (`Map-to-Env` findings + `Zone` chains + full `pytest`/`unittest` output) and routes it back to `architect` -> `Map-to-Env` + `cold_auditor` -> fresh blind `code_builder` (`cold_auditor` explicitly checks that `design.md` does not leak verbatim failing assertions or raw probe output; up to `max_unit_roundtrips`, else `HumanCard`).
5. **Overlay Seal**: On passing `Map-to-Env` + `run_unit_probe`, System atomically writes the unit into the **staged overlay** at `layout["overlay_dir"]/<unit.file>` (`<trust_root>/<repo_id>/overlay/<unit.file>`, verified outside `legacy_root`), updates `layout["build_manifest"]` (`<trust_root>/<repo_id>/metadata/.build_manifest.json`, outside `overlay/`), and seals the unit in Trust Store.

#### Dry-Run C: `KP4` (Apply Overlay Patch -> System Gate -> Cold Overall Auditor)
1. **Apply Patch**: `stage_unit_verify.run_verify_system` creates a fresh copy of read-only `legacy_root` -> `target_root`, applies the sealed replacement overlay (`reconstruct` + `adapt` units), and hash-verifies every `preserve` file against `legacy_root`.
2. **System Gate**: Runs `Map-to-Env` (`verify_build_manifest`, `verify_public_surface_diff`, `check_cross_unit_handoffs`, static env/policy checks), replays the exact unmodified `surface_tests/` + blind unit suites under **Zone** (`0 DARK`, `0 MOCK_CUT` on reconstructed backbone), and runs the clean-install wheel smoke check inside `SandboxDriver`. On seam break, `impacted_units_from_breaks` + `plan_seam_roundtrip` identifies exact units to rebuild.
3. **Cold Overall Auditor (Diff & Security Audit)**: Cold, cross-family `overall_auditor` inspects the actual `legacy_root -> target_root` patch diff + System Gate facts (`ProbeTrace`, `PublishResult`, `ChainLock`, `PublicSurfaceDiff`) and submits `AuditReport` via `submit_audit_report` confirming (a) original user-facing behavior is preserved and (b) the new backbone has no security vulnerabilities. Only when both System Gate and Cold Overall Auditor pass does KP4 exit `0` and seal `target_root`.

## Map Metadata, Target Policy, Tier Policy & IR Schema

```toml
[map_meta]
version = "0.4.2"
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
UncheckedItem = "item:str, reason:str"
Finding = "code:str, severity:str, unit_id:str, pointer:str, message:str, suggestion:str"
FactEnvelope = "source:str, trust_tier:str, checked_scope:tuple[str,...], unchecked_scope:tuple[UncheckedItem,...], findings:tuple[Finding,...], fingerprint:str"
DecisionRecord = "decision_id:str, target_unit:str, verdict:str, why_text:str"
HumanCard = "card_id:str, pointer:str, options:tuple[str,str], blast_radius:str, stop_reason:str"
TargetPolicy = "lang:str, stdlib_only:bool, forbid_inline_branch:bool, default_max_cc:int, default_max_nesting:int, default_max_lines:int, allowed_third_party:tuple[str,...], require_load_purity:bool"
TierPolicy = "tiers:tuple[str,...], allowed_deps:tuple[tuple[str,tuple[str,...]],...], unit_exceptions:tuple[tuple[str,tuple[str,...]],...]"
RepoCutEntry = "path:str, cut_scope:str, subsystem:str, compat_verdict:str, rationale:str"
RepoCutPlan = "entries:tuple[RepoCutEntry,...], preserve_hashes:tuple[tuple[str,str],...]"
SurfaceEntry = "surface_id:str, kind:str, entrypoint:str, description:str, keep_verdict:str"
PublicSurfaceInventory = "exports:tuple[str,...], signatures:tuple[tuple[str,str],...], cli_scripts:tuple[tuple[str,str],...], env_keys:tuple[str,...]"
PublicSurfaceDiff = "removed_exports:tuple[str,...], changed_signatures:tuple[tuple[str,str,str],...], removed_cli_scripts:tuple[str,...], removed_env_keys:tuple[str,...]"
SurfaceBaseline = "legacy_fp:str, surfaces:tuple[SurfaceEntry,...], surface_tests_fp:str, public_inventory:PublicSurfaceInventory, live_files:tuple[str,...], baseline_fp:str, unchecked_scope:tuple[UncheckedItem,...]"
UnitContract = "unit_id:str, order:int, file:str, zone:str, cut_scope:str, depends_on:tuple[str,...], allowed_env:tuple[str,...], allowed_meta_imports:tuple[str,...], responsibility:str, invariants:tuple[str,...], max_cc:int, max_nesting:int, max_lines:int, public_signatures:tuple[str,...]"
SignatureIR = "unit_id:str, symbol:str, param_types:tuple[str,...], return_type:str"
UnitSlice = "unit_contract:UnitContract, upstream_signatures:tuple[str,...], ir_definitions:tuple[str,...], target_surfaces:tuple[SurfaceEntry,...], slice_fp:str"
DesignSpec = "unit_id:str, slice_fp:str, unit_preamble:str, symbols:tuple[tuple[str,str,str,str],...]"
BlindTestSuite = "unit_id:str, slice_fp:str, test_file:str, test_source:str, test_fp:str"
SpotTable = "spots:tuple[tuple[str,str,int,str],...]"
ComplexityMetric = "file:str, symbol:str, cc:int, nesting:int, lines:int"
LoadEvent = "file:str, line:int, kind:str"
LinkGraph = "files:tuple[str,...], import_edges:tuple[tuple[str,str],...], call_edges:tuple[tuple[str,str],...], signatures:tuple[tuple[str,str],...]"
EnvSignal = "file:str, key:str, has_default:bool, is_dynamic:bool"
ExecutionChain = "chain_id:str, entrypoint:str, ordered_spots:tuple[str,...]"
ProbeTrace = "nonce:str, exit_code:int, cases_passed:int, cases_failed:int, failure_categories:tuple[str,...], fault_origin:str, chains:tuple[ExecutionChain,...], hit_spots:tuple[str,...], internal_mock:bool"
ChainLock = "chains:tuple[ExecutionChain,...], dark_spots:tuple[str,...], mock_cut:bool, lock_fp:str"
DataGraph = "nodes:tuple[tuple[str,tuple[str,...]],...]"
RawSystemScan = "spot_table:SpotTable, complexity_metrics:tuple[ComplexityMetric,...], load_events:tuple[LoadEvent,...], link_graph:LinkGraph, env_signals:tuple[EnvSignal,...], data_graph:DataGraph, public_inventory:PublicSurfaceInventory, chain_lock:ChainLock, unchecked_scope:tuple[UncheckedItem,...], raw_scan_fp:str"
UnitDiagnosisPackage = "unit_id:str, roundtrip:int, fault_origin:str, map_to_env_findings:tuple[Finding,...], chain_lock:ChainLock, raw_test_summary:str"
ModelEndpoint = "role:str, family:str, endpoint:str, model:str, api_key_env:str"
HarnessConfig = "max_audit_attempts:int, max_unit_roundtrips:int, max_seam_roundtrips:int, wheelhouse_dir:str|None, endpoints:tuple[ModelEndpoint,...], network_mode:str, network_allowlist:tuple[str,...], room_driver:str, target_venv:str|None, max_room_steps:int, max_repo_read_bytes:int, http_timeout_sec:int"
SupplyMount = "kind:str, source_path:str, target_path:str, read_only:bool"
RoomManifest = "stage:str, role:str, unit_id:str|None, work_dir:str, network_mode:str, network_allowlist:tuple[str,...], driver_name:str, allowed_env:tuple[str,...], mounts:tuple[SupplyMount,...], allowed_system_fns:tuple[str,...], max_steps:int, max_read_bytes:int, child_trace_fd:int|None"
SystemFnSpec = "fn_name:str, kind:str, description:str, artifact_keys:tuple[str,...], params_schema_json:str"
RoleSpec = "role:str, stage:str, unit_scoped:bool, unit_id:str|None, system_prompt:str, allowed_read_artifacts:tuple[str,...], denied_artifacts:tuple[str,...], allowed_fns:tuple[str,...]"
SystemFnCall = "call_id:str, fn_name:str, stage:str, role:str, unit_id:str|None, args_json:str"
RoomEffect = "call_id:str, fn_name:str, effect_kind:str, args_json:str"
SystemFnResult = "call_id:str, fn_name:str, ok:bool, payload_json:str, findings:tuple[Finding,...]"
DispatchContext = "unit_contract:UnitContract|None, target_policy:TargetPolicy|None, candidate_source:str, probe_passed:bool, bytes_read_so_far:int"
ProbeContext = "unit_id:str, unit_file:str, unit_module:str, overlay_root:str, blind_suite:BlindTestSuite, ro_mounts:tuple[SupplyMount,...], allowed_env:tuple[str,...], target_venv:str|None, timeout_sec:int"
BuilderProjection = "unit_id:str, unit_preamble:str, design_md:str, upstream_signatures:tuple[str,...]"
AuditReport = "scope:str, verdict:str, auditor_family:str, target_fingerprints:tuple[tuple[str,str],...], findings:tuple[Finding,...], citations:tuple[tuple[str,str],...]"
RepoSnapshot = "repo_root:str, map_fp:str, files:tuple[tuple[str,str],...], file_hashes:tuple[tuple[str,str],...]"
PatchApplyResult = "target_root:str, applied_files:tuple[str,...], preserve_verified:bool, diff_text:str"
PublishResult = "passed:bool, steps_run:int, exit_code:int, summary:str"
PipelineState = "repo_id:str, legacy_root:str, target_root:str|None, baseline_fp:str|None, active_map_fp:str|None, kp1c_receipt_fp:str|None, kp2b_receipts:tuple[tuple[str,str],...], sealed_units:tuple[tuple[str,str],...], unit_roundtrips:tuple[tuple[str,int],...], seam_roundtrip_count:int, kp4_receipt_fp:str|None, pending_cards:tuple[HumanCard,...], reviewed_decisions:tuple[tuple[str,bool],...]"

[port_schema]
LanguageAdapter = "frozen port dataclass defined in ports_core holding the 12 language_adapter_port callables"
SandboxDriver = "frozen port dataclass defined in ports_core holding the 5 sandbox_driver_port callables"

[ir_tuple_fields]
RepoCutEntry_scopes = "preserve, adapt, reconstruct"
RepoCutEntry_compat = "KEEP_COMPAT, INTENTIONAL_BREAK"
SurfaceEntry_kinds = "cli, public_api, http_ipc, file_format"
ProbeTrace_fault_origins = "none, unit_under_test, blind_test_bug, environment_error"
SupplyMount_kinds = "slice, runtime, wheelhouse, legacy_ro, overlay_ro, work_dir"
RoomManifest_network_modes = "offline, online, allowlist"
RoomManifest_drivers = "bwrap, seatbelt, clean_dir"
SystemFnSpec_kinds = "read, submit, effect"
RoomEffect_kinds = "list_repo_tree, read_repo_file, run_unit_probe"
AuditReport_scopes = "KP1c_map, KP2b_unit, KP4_patch_security"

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
  "discover_legacy_tests",
  "build_zone_pytest_invocation",
  "parse_fd_trace",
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

[reharn_tcb_policy]
forbidden_inline_branch = "ast.IfExp"
controlled_modules = ["os", "sys", "subprocess", "shutil", "signal", "pathlib", "tempfile", "urllib", "socket", "ctypes", "importlib", "eval", "exec"]
controlled_builtins = ["open", "eval", "exec", "compile", "__import__"]
forbidden_agent_tools = ["bash", "shell", "write_file", "edit_file"]
allowed_api_key_envs = ["REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"]
repo_read_denylist = [".env", ".env.*", "*.pem", "*.key", "*.p12", ".git/**", ".reharn/**", "**/test_blind.py", "**/decisions.json"]
```

## Units

### Layer 1: `core` (Orders 1–9 — Pure Stdlib, Zero I/O)

```toml
[unit.ir_core]
unit_id = "ir_core"
order = 1
file = "reharn/core/ir_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Define all frozen immutable IR dataclasses (including SurfaceBaseline, RepoCutPlan, ExecutionChain, UnitDiagnosisPackage, PatchApplyResult), validate deep immutability, compute deterministic SHA-256 fingerprints, seal FactEnvelope records, and resolve fail-closed exit codes."
invariants = [
  "All IR records are frozen dataclasses registered in IR_RECORD_TYPES",
  "No mutable list/dict/set or callable values inside validated IR records",
  "Any blocking finding or non-empty unchecked_scope yields non-zero exit code",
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
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Define neutral LanguageAdapter and SandboxDriver port dataclasses, validate exported plugin operation sets, and resolve registered plugin IDs."
invariants = [
  "Missing or unknown port operations emit blocking findings",
  "Pure stdlib, zero I/O, zero concrete plugin imports",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def validate_language_adapter(lang: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def validate_sandbox_driver(driver_name: str, exported_ops: tuple[str, ...]) -> tuple[Finding, ...]:",
  "def resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]:",
]

[unit.role_contract_core]
unit_id = "role_contract_core"
order = 3
file = "reharn/core/role_contract_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Own the single declarative source of truth for all 5 AI roles + human: stage bindings (including KP4 overall_auditor), unit_id validation, non-empty system prompts, allowed/denied artifact blindness walls, typed SystemFnSpec parameter schemas (submit_unit_source replacing submit_symbol_block), cross-model diversity checks, and display redaction."
invariants = [
  "code_builder denied_artifacts always includes test_blind.py and decisions.json",
  "overall_auditor (KP1c and KP4) and cold_auditor (KP2b) denied_artifacts always include decisions.json",
  "Never admits forbidden_agent_tools (bash, shell, write_file, edit_file)",
  "Rendered tool schemas and dispatch argument specs derive from the exact same SystemFnSpec table",
]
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
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse structure_map.md TOML contracts (sole owner of TargetPolicy, TierPolicy, RepoCutPlan, SurfaceEntry list, UnitContracts, and IR definitions), validate acyclic unit DAG and cross-unit SignatureIR handoffs, build full UnitSlice and blind BuilderProjection orders, and parse/validate DesignSpec and BlindTestSuite."
invariants = [
  "Strictly acyclic topological order across unit depends_on",
  "Every repo file in RepoCutPlan is classified cleanly as preserve, adapt, or reconstruct with zero overlap",
  "BuilderProjection never contains BlindTestSuite source",
  "1-to-1 public_signatures retention between UnitContract and DesignSpec",
]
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
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Engine 1 (Map-to-Env): Language-neutral structural and security verification across all roles—merge SpotTables, check TargetPolicy-scoped complexity/purity, verify registered files/signatures/static-env/.build_manifest.json/preserve-hashes, compute PublicSurfaceDiff against KP0 baseline, build DataGraph, and bundle RawSystemScan."
invariants = [
  "Respects TargetPolicy rather than forcing pure-stdlib rules onto target repos",
  "Any undeclared static env read or dynamic env key in reconstruct or adapt units emits a blocking finding",
  "Any unapproved PublicSurfaceDiff removal or signature break emits a blocking finding",
  "Any missing, deleted, or hash-mismatched preserve-scoped file emits a blocking finding",
]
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
  "def verify_public_surface_diff(diff: PublicSurfaceDiff, cut_plan: RepoCutPlan, surfaces: tuple[SurfaceEntry, ...]) -> tuple[Finding, ...]:",
  "def build_data_graph(units: tuple[UnitContract, ...], link_graph: LinkGraph) -> DataGraph:",
  "def bundle_raw_system_scan(spot_table: SpotTable, complexity_metrics: tuple[ComplexityMetric, ...], load_events: tuple[LoadEvent, ...], link_graph: LinkGraph, env_signals: tuple[EnvSignal, ...], data_graph: DataGraph, public_inv: PublicSurfaceInventory, chain_lock: ChainLock, unchecked: tuple[UncheckedItem, ...]) -> RawSystemScan:",
]

[unit.zone_chain_core]
unit_id = "zone_chain_core"
order = 6
file = "reharn/core/zone_chain_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Engine 2 (Zone + pytest/unittest): Lock ordered caller->callee ExecutionChains, enforce 0 DARK and 0 MOCK_CUT on reconstructed backbone modules, classify test-bug vs. unit-under-test fault origins, build UnitDiagnosisPackage for architect bounce-back, and compute impacted units from seam breaks."
invariants = [
  "Records ordered caller->callee ExecutionChains rather than flat hit-sets alone",
  "Any unhit spot (DARK) or internal mock (MOCK_CUT) in reconstructed backbone emits a blocking finding",
  "Separates blind_test_bug (route to architect) from unit_under_test failures (route to code_builder or architect bounce)",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def seal_chain_lock(spot_table: SpotTable, traces: tuple[ProbeTrace, ...]) -> ChainLock:",
  "def verify_zero_dark_and_mocks(lock_data: ChainLock, current_spots: SpotTable) -> tuple[Finding, ...]:",
  "def classify_probe_fault(trace: ProbeTrace, unit_file: str, test_file: str) -> str:",
  "def build_unit_diagnosis(unit_id: str, roundtrip: int, fault_origin: str, map_findings: tuple[Finding, ...], chain_lock: ChainLock, raw_test_summary: str) -> UnitDiagnosisPackage:",
  "def impacted_units_from_breaks(units: tuple[UnitContract, ...], data_graph: DataGraph, broken_files: tuple[str, ...]) -> tuple[str, ...]:",
]

[unit.verify_core]
unit_id = "verify_core"
order = 7
file = "reharn/core/verify_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse AuditReport JSON (for KP1c, KP2b, and KP4), verify fingerprints/verbatim citations/cross-model diversity, parse optional decisions.json, partition already-decided findings, and deduplicate HumanCard queues."
invariants = [
  "Every citation must match verbatim in source_texts",
  "Builder and auditor model families must be strictly distinct",
  "decisions.json is optional and applied only after cold audit verification",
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
]

[unit.room_core]
unit_id = "room_core"
order = 8
file = "reharn/core/room_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "verify_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse reharn.toml into host-only HarnessConfig (rejecting TargetPolicy keys), mint and validate RoomManifest admission contracts (carrying unit.allowed_env for OS scrubbing), and run zero-I/O SystemFnCall dispatch with synchronous Map-to-Env validation on submit_* (preserving test_blind_py in submit_unit_design payload and validating PublicSurfaceDiff on submit_reconstruction_map) and RoomEffect emission for I/O."
invariants = [
  "Rejects any TargetPolicy key in reharn.toml",
  "Validates ModelEndpoint.api_key_env against allowed_api_key_envs",
  "Rejects any key from allowed_api_key_envs (REHARN_*_API_KEY) inside RoomManifest.allowed_env or UnitContract.allowed_env (fail-closed)",
  "submit_reconstruction_map requires BOTH KP0 public_inventory.json and surface_baseline.json in room_artifacts (missing or invalid JSON emits blocking MAP_MISSING_PUBLIC_INVENTORY or MAP_MISSING_SURFACE_BASELINE), verifies every legacy export/CLI script is either covered by preserve, mapped in UnitContract.public_signatures, or explicitly marked INTENTIONAL_BREAK, and cross-checks surface_baseline.json unchecked_scope (repo-relative item paths) against RepoCutPlan, emitting blocking MAP_UNCHECKED_CUT_PATH if any reconstruct/adapt path is unchecked",
  "submit_unit_source runs synchronous Map-to-Env AST, complexity, purity, and static env checks before accepting",
  "submit_unit_design runs synchronous Map-to-Env signature checks and blind test AST safety checks (passing unit internal_modules and allowed_env) and preserves test_blind_py in payload_json",
  "list_repo_tree, read_repo_file, and run_unit_probe emit RoomEffect descriptors",
]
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
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse/validate CLI commands (--legacy-repo, --target-repo, --unit, --lang), compute canonical WorkspaceLayout paths (keeping .build_manifest.json outside overlay/), enforce REQUIRED_STAGE_GATES in fail-closed KP transitions, route KP2b cold-audit outcomes, route KP3 -> architect 3-role unit bounce-backs, verify KP3 audit seals, and plan bounded KP4 seam roundtrips."
invariants = [
  "Fail-closed transition if any upstream FactEnvelope contains findings, unchecked_scope, or omits any gate required by REQUIRED_STAGE_GATES for canonical stages (KP0..KP4)",
  "resolve_workspace_layout is the single pure path contract for trust_root/repo_id directories and keeps build_manifest outside overlay_dir",
  "Routes blind_test_bug or exhausted KP3 builder failures back to architect up to max_unit_roundtrips before HumanCard escalation",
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

### Layer 2: `adapters` (Orders 10–14 — Language & Sandbox Translators + Registry)

```toml
[unit.py_static]
unit_id = "py_static"
order = 10
file = "reharn/adapters/lang/python/py_static.py"
zone = "adapter_lang"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Python Map-to-Env static adapter: tolerant legacy AST observation, PublicSurfaceInventory extraction (exports, signatures/defaults, CLI scripts, env keys), TargetPolicy-gated AST checks, LinkGraph/SignatureIR/static EnvSignal extraction, and blind test AST safety validation."
invariants = [
  "observe_legacy tolerates dynamic/untyped legacy Python and reports unanalyzable files as UncheckedItem(item=<repo_rel_path>, reason=...) for SurfaceBaseline disclosure (enforced fail-closed on reconstruct/adapt paths by room_core at KP1a and stage_unit_verify manifest_policy at KP4)",
  "validate_blind_test_ast rejects FD-3/sys.settrace tampering, eval/exec, undeclared env reads, and internal mocks",
  "Flags os.getenv, os.environ, os.environ.get, os.environb, os.getenvb, os.environ.copy, and from-os imports, marking computed keys is_dynamic=True",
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
  "def validate_blind_test_ast(test_source: str, internal_modules: tuple[str, ...], allowed_env: tuple[str, ...]) -> tuple[Finding, ...]:",
]

[unit.py_zone_probe]
unit_id = "py_zone_probe"
order = 11
file = "reharn/adapters/lang/python/py_zone_probe.py"
zone = "adapter_lang"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Python Zone + pytest/unittest adapter: discover real legacy tests (test_*.py / *_test.py), build FD-3 nonce-verified Zone pytest (with src/ layout and unittest fallback) invocations recording ordered caller->callee ExecutionChains and internal-module MOCK_CUT only, parse FD-3 traces + fault_origin, and build KP4 clean-install wheel smoke + publish steps."
invariants = [
  "Zone supports real pytest suites (with src/ layout on sys.path) and falls back cleanly to unittest when pytest is unavailable",
  "Zone records ordered caller->callee ExecutionChains and checks MOCK_CUT strictly on code-under-test modules",
  "probe_nonce is CSPRNG-generated per run; missing, empty, or nonce-mismatched FD-3 traces always yield fault_origin=environment_error (never falling back to exit_code==0)",
  "FD-3 trace carries only opaque pass/fail counts, categories, fault_origin, chains, hit_spots, and internal_mock (never raw hidden test source)",
  "Selects target_venv/bin/python when target_venv is configured and KP4 publish steps perform a real wheel build + isolated smoke import check",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def discover_legacy_tests(repo_files: tuple[str, ...]) -> tuple[str, ...]:",
  "def build_zone_pytest_invocation(repo_root: str, test_paths: tuple[str, ...], spot_table: SpotTable, cut_modules: tuple[str, ...], probe_nonce: str, target_venv: str | None) -> tuple[tuple[str, ...], bytes]:",
  "def parse_verified_fd_trace(fd_bytes: bytes, expected_nonce: str, exit_code: int) -> ProbeTrace:",
  "def build_publish_gate_steps(target_root: str, surface_tests_dir: str, wheelhouse_dir: str | None, target_venv: str | None, target_policy: TargetPolicy) -> tuple[tuple[str, ...], ...]:",
]

[unit.mount_builder]
unit_id = "mount_builder"
order = 12
file = "reharn/adapters/sandbox/mount_builder.py"
zone = "adapter_sandbox"
cut_scope = "reconstruct"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "tempfile", "open"]
responsibility = "Stage read-only room slice artifacts (calling role_contract_core.filter_role_artifacts) and resolve read-only legacy_root, target_venv (plus its resolved base Python prefix when symlinked outside system dirs), and wheelhouse SupplyMounts."
invariants = [
  "Every staged slice, legacy_root, and runtime mount is strictly read_only=True",
  "Never stages any key in role_spec.denied_artifacts",
  "Rejects host home root (/root, $HOME) and traversal paths while allowing explicit repo/venv subdirectories; resolves target_venv/bin/python symlink base prefix as a read-only runtime mount for bwrap",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def stage_room_slice(room_dir: str, role_spec: RoleSpec, artifacts: tuple[tuple[str, str], ...], data_nodes: tuple[str, ...]) -> tuple[SupplyMount, ...]:",
  "def resolve_runtime_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]:",
]

[unit.room_driver]
unit_id = "room_driver"
order = 13
file = "reharn/adapters/sandbox/room_driver.py"
zone = "adapter_sandbox"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = ["PATH"]
allowed_meta_imports = ["os", "shutil", "signal", "subprocess"]
responsibility = "Implement pluggable OS isolation backends (bwrap, seatbelt, clean_dir) driven strictly by RoomManifest, enforcing OS-level env scrubbing to strictly manifest.allowed_env + minimal PATH, FD-3 trace capture, and clean-install publish gates."
invariants = [
  "Child OS env contains ONLY manifest.allowed_env keys + minimal PATH and fails closed if any key in allowed_api_key_envs appears in manifest.allowed_env (zero host secret leakage to Python, C-extensions, or subprocesses)",
  "bwrap and seatbelt enforce OS-level deny_home and network_mode; clean_dir fails closed if network_mode != online and emits UncheckedItem",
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
order = 14
file = "reharn/adapters/registry.py"
zone = "adapter_registry"
cut_scope = "reconstruct"
depends_on = ["ports_core", "py_static", "py_zone_probe", "mount_builder", "room_driver"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Register, contract-validate, and resolve LanguageAdapter and SandboxDriver plugins so units never import concrete language or sandbox implementations."
invariants = [
  "Validates plugin operation sets via ports_core before returning ports",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def list_installed_languages() -> tuple[str, ...]:",
  "def get_language_adapter(lang: str) -> LanguageAdapter:",
  "def list_installed_room_drivers() -> tuple[str, ...]:",
  "def get_sandbox_driver(driver_name: str) -> SandboxDriver:",
]
```

### Layer 3: `units` (Orders 15–23 — Porcelain + Zero-LLM Plumbing + Thin CLI)

```toml
[unit.repo_io]
unit_id = "repo_io"
order = 15
file = "reharn/units/repo_io.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = ["REHARN_CONFIG"]
allowed_meta_imports = ["os", "pathlib", "shutil", "tempfile", "open"]
responsibility = "Manage dual-tree file I/O: read-only legacy_root snapshots (excluding .git, .venv, venv, __pycache__, build, dist, caches, node_modules) and bounded denylist-filtered AI reads, atomic writes to staged overlay and units/, applying sealed overlay as a clean patch onto a fresh copy of legacy_root -> target_root with unified diff generation, and writing .build_manifest.json."
invariants = [
  "Never mutates legacy_root under any code path; apply_overlay_as_patch verifies realpath disjointness of legacy_root, overlay_root, and target_root, rejects symlink escapes in overlay_root, and writes only paths classified as adapt or reconstruct in cut_plan",
  "read_repo_snapshot skips .git, .venv, venv, __pycache__, build, dist, .pytest_cache, .mypy_cache, .ruff_cache, .reharn, and node_modules",
  "All writes use atomic temp-file + fsync + replace",
  "list_repo_tree_bounded and read_repo_file_bounded enforce denylist, symlink-escape rejection, and hard entry/byte caps",
]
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
order = 16
file = "reharn/units/trust_store_io.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = ["XDG_STATE_HOME"]
allowed_meta_imports = ["os", "pathlib", "sys", "tempfile", "open"]
responsibility = "Own privileged out-of-repo trust-root state ($XDG_STATE_HOME/reharn/trust): interactive TTY human attestation, locked KP0 SurfaceBaseline, approved map roots, PipelineState, verified KP1c/KP2b/KP4 receipts, and append-only audit event logs."
invariants = [
  "Physically isolated from untrusted-AI repo_io read surface",
  "Human attestation requires interactive TTY confirmation",
  "All state file writes are atomic temp-file + fsync + replace; append_audit_event uses fsync-flushed append to the WorkspaceLayout events_log path",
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
]

[unit.model_gateway]
unit_id = "model_gateway"
order = 17
file = "reharn/units/model_gateway.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "role_contract_core"]
allowed_env = ["REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"]
allowed_meta_imports = ["os", "urllib"]
responsibility = "Dispatch bounded tool-calling Clean-Room turns over HTTPS/localhost without redirects using provider-compliant tool schemas and tool_call_id round-trips, static 3-key API env lookup, and cross-model diversity enforcement."
invariants = [
  "Resolves endpoint.api_key_env strictly via static branch against REHARN_BUILDER_API_KEY, REHARN_AUDITOR_API_KEY, or REHARN_API_KEY",
  "Emits standard non-nested function-tool schemas (unwrapping parameters when schema_json already wraps name/description/parameters so parameters.type == 'object') and preserves assistant.tool_calls + tool_call_id across turns",
  "Disallows HTTP redirects and enforces builder_family != auditor_family whenever peer_family is provided",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def dispatch_room_turn(endpoint: ModelEndpoint, peer_family: str | None, messages_json: str, fn_schemas: tuple[tuple[str, str], ...], timeout_sec: int) -> tuple[int, str, tuple[SystemFnCall, ...]]:",
]

[unit.room_runner]
unit_id = "room_runner"
order = 18
file = "reharn/units/room_runner.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "room_core", "map_to_env_core", "zone_chain_core", "adapter_registry", "repo_io", "model_gateway"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Single Clean-Room execution engine for all 5 AI roles and sandbox probes/publish gates: admit RoomManifest, filter/stage slices + mounts, run bounded tool-calling loops with RoleSpec prompts/schemas, execute RoomEffects (staging candidate source + blind test into probe scratch and running whole-unit run_unit_probe with real SpotTable under Zone + OS-scrubbed env), and retain full internal probe trace for architect diagnosis without leaking to code_builder."
invariants = [
  "Calls filter_role_artifacts before staging or dispatching room_artifacts",
  "Stages submitted candidate unit source and hidden test_blind.py into probe scratch before run_unit_probe and builds a real SpotTable via adapter.parse_and_map (never empty)",
  "Never forwards raw probe stdout/stderr or test_blind.py into code_builder SystemFnResult or messages_json",
  "Returns ProbeTrace and orchestrator-only raw_test_summary (in the 4th str return when probe_ctx is set, else last_text) separately so stage_unit_verify can seal ChainLock and build UnitDiagnosisPackage for architect bounce-back",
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
order = 19
file = "reharn/units/stage_baseline_map.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Orchestrate KP0 (legacy Map-to-Env + PublicSurfaceInventory + Zone Surface Test verification on read-only legacy_root), KP1a (restructure_agent drafting cut map from full baseline), KP1b (TTY human attestation + promoting reconstruction_map.md -> structure_map.md), and KP1c (cold overall_auditor map review)."
invariants = [
  "Uses pipeline_core.resolve_workspace_layout for all stage/scratch/map paths, creates kp0_scratch before probing, and attaches resolve_runtime_mounts (including target_venv) for bwrap",
  "KP0 populates SurfaceBaseline.unchecked_scope from observe_legacy (excluding legacy unchecked items from KP0 zone_legacy envelope and disclosing them to KP1b human), fails closed if legacy tests do not pass on legacy_root, and evaluates KP transitions via pipeline_core.evaluate_kp_transition",
  "KP1a and KP1c extract validated submit_* payloads from SystemFnResult (never raw last_text)",
  "KP1b requires interactive TTY attestation and promotes structure_map.md only after approval",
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
order = 20
file = "reharn/units/stage_unit_verify.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Orchestrate the automated 3-role .py unit loop (KP2a architect -> KP2b Map-to-Env + cold_auditor -> KP3 blind whole-unit code_builder -> automated System Diagnosis bounce-back to architect), KP4 (apply sealed overlay patch -> target_root, run Surface Tests + Zone + Map-to-Env + Cold Overall Auditor diff/security audit + seam roundtrips), and read-only status."
invariants = [
  "Uses pipeline_core.resolve_workspace_layout for all unit/overlay/manifest paths (keeping .build_manifest.json outside overlay/)",
  "KP2a passes the full UnitSlice (contract, upstream signatures, IR definitions, target surfaces) to architect and persists non-empty test_blind.py from submit_unit_design payload",
  "KP3 requires sealed upstream units, verified KP2b receipt, Map-to-Env pass, AND passing run_unit_probe before sealing into staged overlay; on bounce_architect, builds UnitDiagnosisPackage and re-runs architect -> cold_auditor -> fresh blind code_builder up to max_unit_roundtrips",
  "KP4 requires ALL 7 required gates (preserve, manifest_policy, zone, public_surface, handoff, publish, cold_audit) verified via pipeline_core.evaluate_kp_transition('KP4', ...); manifest_policy verifies .build_manifest.json, static env/policy, and emits blocking KP4_UNCHECKED_CUT_PATH if any reconstruct/adapt file in target_root is unanalyzable/unchecked",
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
order = 21
file = "reharn/units/local_gates.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "map_core", "map_to_env_core", "zone_chain_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]
responsibility = "Zero-LLM Host-Agent plumbing unit for C1 gate (kp1/kp3/kp4), C3 standalone scan (Map-to-Env + optional test runner with PTY_SKIPPED), and C4 export-patch & phone-ready report. Never imports model_gateway or room_runner."
invariants = [
  "Never modifies legacy_root under any code path",
  "Strips __pycache__ under overlay_dir only after verifying overlay_dir and legacy_root are disjoint, and always invokes Python test runners with -B and pytest --import-mode=importlib",
  "Supports both canonical WorkspaceLayout (trust_root) and explicit --run-dir / --map / --overlay overrides",
  "Writes metadata/surface_baseline.json, kp4.diff, and .build_manifest.json strictly outside overlay_dir and never overwrites Porcelain trust_store_io surface_baseline.json",
  "Formats compact receipt JSON (--json) or text via pipeline_core.format_cli_receipt",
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
order = 22
file = "reharn/units/host_ops.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "ports_core", "role_contract_core", "map_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]
allowed_env = ["PATH"]
allowed_meta_imports = ["os", "pathlib", "shutil", "subprocess", "sys"]
responsibility = "Zero-LLM Host-Agent plumbing unit for C2 packet (deterministic role file lists with physical KP3 test_blind.py omission), C5 doctor (bwrap, /dev/pts, system Python venv check, trust-root permissions, clean legacy_root git status), and C6 init (host-only reharn.toml template). Physically isolated from local_gates, model_gateway, and room_runner."
invariants = [
  "run_role_packet delegates strictly to role_contract_core.build_role_packet_contract and physically omits test_blind.py (.pyc/bak/swp/symlinks) for kp3 and decisions.json for kp1c/kp2b/kp3/kp4",
  "run_host_doctor checks bwrap availability, /dev/pts presence, target venv Python symlink, and legacy_root git cleanliness (--no-optional-locks -c core.fsmonitor=false) without mutating legacy_root",
  "run_host_init writes host-only reharn.toml (never duplicating TargetPolicy keys) atomically via repo_io.write_atomic_text",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
  "def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:",
]

[unit.cli]
unit_id = "cli"
order = 23
file = "reharn/units/cli.py"
zone = "unit"
cut_scope = "reconstruct"
depends_on = ["ir_core", "role_contract_core", "pipeline_core", "stage_baseline_map", "stage_unit_verify", "local_gates", "host_ops"]
allowed_env = []
allowed_meta_imports = ["sys"]
responsibility = "Provide the 13-verb CLI entry point (6 Porcelain All-API verbs + 7 Plumbing Host-Agent verbs: scan, gate, export-patch, report, packet, doctor, init) with JSON-safe secret redaction and fail-closed exit codes."
invariants = [
  "Redacts all output through sanitize_display_output (recursively before JSON serialization for JSON receipts) before writing to stdout",
  "Maps FactEnvelope findings and non-empty unchecked_scope strictly to non-zero exit codes",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def run_cli(argv: tuple[str, ...]) -> tuple[int, str]:",
  "def main() -> int:",
]
```
