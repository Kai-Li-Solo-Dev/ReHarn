from __future__ import annotations

import dataclasses
import hashlib
import json

ALLOWED_API_KEY_ENVS: tuple[str, ...] = (
    "REHARN_BUILDER_API_KEY",
    "REHARN_AUDITOR_API_KEY",
    "REHARN_API_KEY",
)

REPO_CUT_SCOPES: tuple[str, ...] = ("preserve", "adapt", "reconstruct")
REPO_CUT_COMPAT: tuple[str, ...] = ("KEEP_COMPAT", "INTENTIONAL_BREAK")
SURFACE_ENTRY_KINDS: tuple[str, ...] = ("cli", "public_api", "http_ipc", "file_format")
FAULT_ORIGINS: tuple[str, ...] = (
    "none",
    "unit_under_test",
    "blind_test_bug",
    "environment_error",
)
SUPPLY_MOUNT_KINDS: tuple[str, ...] = (
    "slice",
    "runtime",
    "wheelhouse",
    "legacy_ro",
    "overlay_ro",
    "work_dir",
)
NETWORK_MODES: tuple[str, ...] = ("offline", "online", "allowlist")
ROOM_DRIVERS: tuple[str, ...] = ("bwrap", "seatbelt", "clean_dir")
SYSTEM_FN_KINDS: tuple[str, ...] = ("read", "submit", "effect")
ROOM_EFFECT_KINDS: tuple[str, ...] = (
    "list_repo_tree",
    "read_repo_file",
    "run_unit_probe",
)
AUDIT_REPORT_SCOPES: tuple[str, ...] = (
    "KP1c_map",
    "KP2b_unit",
    "KP4_patch_security",
)
BLOCKING_SEVERITIES: tuple[str, ...] = ("BLOCKING", "ERROR", "CRITICAL")


@dataclasses.dataclass(frozen=True)
class UncheckedItem:
    item: str
    reason: str


@dataclasses.dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    unit_id: str
    pointer: str
    message: str
    suggestion: str


@dataclasses.dataclass(frozen=True)
class FactEnvelope:
    source: str
    trust_tier: str
    checked_scope: tuple[str, ...]
    unchecked_scope: tuple[UncheckedItem, ...]
    findings: tuple[Finding, ...]
    fingerprint: str


@dataclasses.dataclass(frozen=True)
class DecisionRecord:
    decision_id: str
    target_unit: str
    verdict: str
    why_text: str


@dataclasses.dataclass(frozen=True)
class HumanCard:
    card_id: str
    pointer: str
    options: tuple[str, str]
    blast_radius: str
    stop_reason: str


@dataclasses.dataclass(frozen=True)
class TargetPolicy:
    lang: str
    stdlib_only: bool
    forbid_inline_branch: bool
    default_max_cc: int
    default_max_nesting: int
    default_max_lines: int
    allowed_third_party: tuple[str, ...]
    require_load_purity: bool


@dataclasses.dataclass(frozen=True)
class TierPolicy:
    tiers: tuple[str, ...]
    allowed_deps: tuple[tuple[str, tuple[str, ...]], ...]
    unit_exceptions: tuple[tuple[str, tuple[str, ...]], ...]


@dataclasses.dataclass(frozen=True)
class RepoCutEntry:
    path: str
    cut_scope: str
    subsystem: str
    compat_verdict: str
    rationale: str


@dataclasses.dataclass(frozen=True)
class RepoCutPlan:
    entries: tuple[RepoCutEntry, ...]
    preserve_hashes: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class SurfaceEntry:
    surface_id: str
    kind: str
    entrypoint: str
    description: str
    keep_verdict: str


@dataclasses.dataclass(frozen=True)
class PublicSurfaceInventory:
    exports: tuple[str, ...]
    signatures: tuple[tuple[str, str], ...]
    cli_scripts: tuple[tuple[str, str], ...]
    env_keys: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class PublicSurfaceDiff:
    removed_exports: tuple[str, ...]
    changed_signatures: tuple[tuple[str, str, str], ...]
    removed_cli_scripts: tuple[str, ...]
    removed_env_keys: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class SurfaceBaseline:
    legacy_fp: str
    surfaces: tuple[SurfaceEntry, ...]
    surface_tests_fp: str
    public_inventory: PublicSurfaceInventory
    live_files: tuple[str, ...]
    baseline_fp: str
    unchecked_scope: tuple[UncheckedItem, ...] = ()
    baseline_test_count: int = 0


@dataclasses.dataclass(frozen=True)
class TestDiscoveryPlan:
    test_paths: tuple[str, ...]
    doctest_paths: tuple[str, ...]
    runner_hint: str
    config_files: tuple[str, ...]
    extra_args: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class UnitContract:
    unit_id: str
    order: int
    file: str
    zone: str
    cut_scope: str
    depends_on: tuple[str, ...]
    allowed_env: tuple[str, ...]
    allowed_meta_imports: tuple[str, ...]
    responsibility: str
    invariants: tuple[str, ...]
    max_cc: int
    max_nesting: int
    max_lines: int
    public_signatures: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class SignatureIR:
    unit_id: str
    symbol: str
    param_types: tuple[str, ...]
    return_type: str


@dataclasses.dataclass(frozen=True)
class UnitSlice:
    unit_contract: UnitContract
    upstream_signatures: tuple[str, ...]
    ir_definitions: tuple[str, ...]
    target_surfaces: tuple[SurfaceEntry, ...]
    slice_fp: str


@dataclasses.dataclass(frozen=True)
class DesignSpec:
    unit_id: str
    slice_fp: str
    unit_preamble: str
    symbols: tuple[tuple[str, str, str, str], ...]


@dataclasses.dataclass(frozen=True)
class BlindTestSuite:
    unit_id: str
    slice_fp: str
    test_file: str
    test_source: str
    test_fp: str


@dataclasses.dataclass(frozen=True)
class SpotTable:
    spots: tuple[tuple[str, str, int, str], ...]


@dataclasses.dataclass(frozen=True)
class ComplexityMetric:
    file: str
    symbol: str
    cc: int
    nesting: int
    lines: int


@dataclasses.dataclass(frozen=True)
class LoadEvent:
    file: str
    line: int
    kind: str


@dataclasses.dataclass(frozen=True)
class LinkGraph:
    files: tuple[str, ...]
    import_edges: tuple[tuple[str, str], ...]
    call_edges: tuple[tuple[str, str], ...]
    signatures: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class EnvSignal:
    file: str
    key: str
    has_default: bool
    is_dynamic: bool


@dataclasses.dataclass(frozen=True)
class ExecutionChain:
    chain_id: str
    entrypoint: str
    ordered_spots: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class ProbeTrace:
    nonce: str
    exit_code: int
    cases_passed: int
    cases_failed: int
    failure_categories: tuple[str, ...]
    fault_origin: str
    chains: tuple[ExecutionChain, ...]
    hit_spots: tuple[str, ...]
    internal_mock: bool


@dataclasses.dataclass(frozen=True)
class ChainLock:
    chains: tuple[ExecutionChain, ...]
    dark_spots: tuple[str, ...]
    mock_cut: bool
    lock_fp: str


@dataclasses.dataclass(frozen=True)
class DataGraph:
    nodes: tuple[tuple[str, tuple[str, ...]], ...]


@dataclasses.dataclass(frozen=True)
class RawSystemScan:
    spot_table: SpotTable
    complexity_metrics: tuple[ComplexityMetric, ...]
    load_events: tuple[LoadEvent, ...]
    link_graph: LinkGraph
    env_signals: tuple[EnvSignal, ...]
    data_graph: DataGraph
    public_inventory: PublicSurfaceInventory
    chain_lock: ChainLock
    unchecked_scope: tuple[UncheckedItem, ...]
    raw_scan_fp: str


@dataclasses.dataclass(frozen=True)
class UnitDiagnosisPackage:
    unit_id: str
    roundtrip: int
    fault_origin: str
    map_to_env_findings: tuple[Finding, ...]
    chain_lock: ChainLock
    raw_test_summary: str


@dataclasses.dataclass(frozen=True)
class ModelEndpoint:
    role: str
    family: str
    endpoint: str
    model: str
    api_key_env: str


@dataclasses.dataclass(frozen=True)
class HarnessConfig:
    max_audit_attempts: int
    max_unit_roundtrips: int
    max_seam_roundtrips: int
    wheelhouse_dir: str | None
    endpoints: tuple[ModelEndpoint, ...]
    network_mode: str
    network_allowlist: tuple[str, ...]
    room_driver: str
    target_venv: str | None
    max_room_steps: int
    max_repo_read_bytes: int
    http_timeout_sec: int


@dataclasses.dataclass(frozen=True)
class SupplyMount:
    kind: str
    source_path: str
    target_path: str
    read_only: bool


@dataclasses.dataclass(frozen=True)
class RoomManifest:
    stage: str
    role: str
    unit_id: str | None
    work_dir: str
    network_mode: str
    network_allowlist: tuple[str, ...]
    driver_name: str
    allowed_env: tuple[str, ...]
    mounts: tuple[SupplyMount, ...]
    allowed_system_fns: tuple[str, ...]
    max_steps: int
    max_read_bytes: int
    child_trace_fd: int | None


@dataclasses.dataclass(frozen=True)
class SystemFnSpec:
    fn_name: str
    kind: str
    description: str
    artifact_keys: tuple[str, ...]
    params_schema_json: str


@dataclasses.dataclass(frozen=True)
class RoleSpec:
    role: str
    stage: str
    unit_scoped: bool
    unit_id: str | None
    system_prompt: str
    allowed_read_artifacts: tuple[str, ...]
    denied_artifacts: tuple[str, ...]
    allowed_fns: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class SystemFnCall:
    call_id: str
    fn_name: str
    stage: str
    role: str
    unit_id: str | None
    args_json: str


@dataclasses.dataclass(frozen=True)
class RoomEffect:
    call_id: str
    fn_name: str
    effect_kind: str
    args_json: str


@dataclasses.dataclass(frozen=True)
class SystemFnResult:
    call_id: str
    fn_name: str
    ok: bool
    payload_json: str
    findings: tuple[Finding, ...]


@dataclasses.dataclass(frozen=True)
class DispatchContext:
    unit_contract: UnitContract | None
    target_policy: TargetPolicy | None
    candidate_source: str
    probe_passed: bool
    bytes_read_so_far: int


@dataclasses.dataclass(frozen=True)
class ProbeContext:
    unit_id: str
    unit_file: str
    unit_module: str
    overlay_root: str
    blind_suite: BlindTestSuite
    ro_mounts: tuple[SupplyMount, ...]
    allowed_env: tuple[str, ...]
    target_venv: str | None
    timeout_sec: int


@dataclasses.dataclass(frozen=True)
class BuilderProjection:
    unit_id: str
    unit_preamble: str
    design_md: str
    upstream_signatures: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class AuditReport:
    scope: str
    verdict: str
    auditor_family: str
    target_fingerprints: tuple[tuple[str, str], ...]
    findings: tuple[Finding, ...]
    citations: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class RepoSnapshot:
    repo_root: str
    map_fp: str
    files: tuple[tuple[str, str], ...]
    file_hashes: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class PatchApplyResult:
    target_root: str
    applied_files: tuple[str, ...]
    preserve_verified: bool
    diff_text: str


@dataclasses.dataclass(frozen=True)
class PublishResult:
    passed: bool
    steps_run: int
    exit_code: int
    summary: str


@dataclasses.dataclass(frozen=True)
class PipelineState:
    repo_id: str
    legacy_root: str
    target_root: str | None
    baseline_fp: str | None
    active_map_fp: str | None
    kp1c_receipt_fp: str | None
    kp2b_receipts: tuple[tuple[str, str], ...]
    sealed_units: tuple[tuple[str, str], ...]
    unit_roundtrips: tuple[tuple[str, int], ...]
    seam_roundtrip_count: int
    kp4_receipt_fp: str | None
    pending_cards: tuple[HumanCard, ...]
    reviewed_decisions: tuple[tuple[str, bool], ...]


IR_RECORD_TYPES: tuple[type, ...] = (
    UncheckedItem,
    Finding,
    FactEnvelope,
    DecisionRecord,
    HumanCard,
    TargetPolicy,
    TierPolicy,
    RepoCutEntry,
    RepoCutPlan,
    SurfaceEntry,
    PublicSurfaceInventory,
    PublicSurfaceDiff,
    SurfaceBaseline,
    TestDiscoveryPlan,
    UnitContract,
    SignatureIR,
    UnitSlice,
    DesignSpec,
    BlindTestSuite,
    SpotTable,
    ComplexityMetric,
    LoadEvent,
    LinkGraph,
    EnvSignal,
    ExecutionChain,
    ProbeTrace,
    ChainLock,
    DataGraph,
    RawSystemScan,
    UnitDiagnosisPackage,
    ModelEndpoint,
    HarnessConfig,
    SupplyMount,
    RoomManifest,
    SystemFnSpec,
    RoleSpec,
    SystemFnCall,
    RoomEffect,
    SystemFnResult,
    DispatchContext,
    ProbeContext,
    BuilderProjection,
    AuditReport,
    RepoSnapshot,
    PatchApplyResult,
    PublishResult,
    PipelineState,
)


def _is_frozen_dataclass(obj: object) -> bool:
    if isinstance(obj, type):
        return False
    if not dataclasses.is_dataclass(obj):
        return False
    params = getattr(type(obj), "__dataclass_params__", None)
    if params is None:
        return False
    return bool(params.frozen)


def _serialize_ir_value(value: object) -> object:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        result: dict[str, object] = {}
        for field in dataclasses.fields(value):
            result[field.name] = _serialize_ir_value(getattr(value, field.name))
        return result
    if isinstance(value, tuple):
        return [_serialize_ir_value(item) for item in value]
    return value


def _has_blocking_finding(findings: tuple[Finding, ...]) -> bool:
    for finding in findings:
        if finding.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _envelope_has_blocking(env: FactEnvelope) -> bool:
    if env.unchecked_scope:
        return True
    if not env.fingerprint:
        return True
    return _has_blocking_finding(env.findings)


def _check_dataclass_fields(path: str, obj: object) -> tuple[str, ...]:
    errors: list[str] = []
    if not _is_frozen_dataclass(obj):
        errors.append(f"unfrozen_dataclass:{path}:{type(obj).__name__}")
    for field in dataclasses.fields(obj):
        field_path = f"{path}.{field.name}"
        errors.extend(_check_immutable_value(field_path, getattr(obj, field.name)))
    return tuple(errors)


def _check_surface_baseline_unchecked(record: SurfaceBaseline) -> tuple[str, ...]:
    if not isinstance(record.unchecked_scope, tuple):
        return ("invalid_field_type:SurfaceBaseline.unchecked_scope:expected_tuple",)
    errors: list[str] = []
    for idx, item in enumerate(record.unchecked_scope):
        if not isinstance(item, UncheckedItem):
            errors.append(
                f"invalid_item_type:SurfaceBaseline.unchecked_scope[{idx}]:expected_UncheckedItem"
            )
    return tuple(errors)


def _check_surface_baseline_test_count(record: SurfaceBaseline) -> tuple[str, ...]:
    val = record.baseline_test_count
    if isinstance(val, bool) or not isinstance(val, int):
        return ("invalid_field_type:SurfaceBaseline.baseline_test_count:expected_int",)
    if val < 0:
        return ("invalid_field_value:SurfaceBaseline.baseline_test_count:expected_non_negative",)
    return ()


def _check_surface_baseline(record: SurfaceBaseline) -> tuple[str, ...]:
    errors = list(_check_surface_baseline_unchecked(record))
    errors.extend(_check_surface_baseline_test_count(record))
    return tuple(errors)


def _check_str_tuple_field(field_path: str, value: object) -> tuple[str, ...]:
    if not isinstance(value, tuple):
        return (f"invalid_field_type:{field_path}:expected_tuple",)
    errors: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str):
            errors.append(f"invalid_item_type:{field_path}[{idx}]:expected_str")
    return tuple(errors)


def _check_test_discovery_plan(record: TestDiscoveryPlan) -> tuple[str, ...]:
    errors: list[str] = []
    if not isinstance(record.runner_hint, str):
        errors.append("invalid_field_type:TestDiscoveryPlan.runner_hint:expected_str")
    fields = (
        ("TestDiscoveryPlan.test_paths", record.test_paths),
        ("TestDiscoveryPlan.doctest_paths", record.doctest_paths),
        ("TestDiscoveryPlan.config_files", record.config_files),
        ("TestDiscoveryPlan.extra_args", record.extra_args),
    )
    for field_path, value in fields:
        errors.extend(_check_str_tuple_field(field_path, value))
    return tuple(errors)


def _check_tuple_items(path: str, items: tuple[object, ...]) -> tuple[str, ...]:
    errors: list[str] = []
    for idx, item in enumerate(items):
        errors.extend(_check_immutable_value(f"{path}[{idx}]", item))
    return tuple(errors)


def _check_immutable_value(path: str, value: object) -> tuple[str, ...]:
    if isinstance(value, (list, dict, set, bytearray)):
        return (f"mutable_container:{path}:{type(value).__name__}",)
    if callable(value):
        return (f"callable_value:{path}",)
    if isinstance(value, tuple):
        return _check_tuple_items(path, value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _check_dataclass_fields(path, value)
    return ()


def compute_fingerprint(payload: bytes) -> str:
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    return hashlib.sha256(payload).hexdigest()


def seal_envelope(
    source: str,
    trust_tier: str,
    checked_scope: tuple[str, ...],
    unchecked_scope: tuple[UncheckedItem, ...],
    findings: tuple[Finding, ...],
) -> FactEnvelope:
    payload_obj = {
        "source": source,
        "trust_tier": trust_tier,
        "checked_scope": _serialize_ir_value(checked_scope),
        "unchecked_scope": _serialize_ir_value(unchecked_scope),
        "findings": _serialize_ir_value(findings),
    }
    canonical = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"))
    fp = compute_fingerprint(canonical.encode("utf-8"))
    return FactEnvelope(
        source=source,
        trust_tier=trust_tier,
        checked_scope=checked_scope,
        unchecked_scope=unchecked_scope,
        findings=findings,
        fingerprint=fp,
    )


def resolve_exit_code(envelopes: tuple[FactEnvelope, ...]) -> int:
    if not envelopes:
        return 1
    for env in envelopes:
        if _envelope_has_blocking(env):
            return 1
    return 0


def validate_ir_record(record: object) -> tuple[str, ...]:
    if type(record) not in IR_RECORD_TYPES:
        return (f"unregistered_ir_type:{type(record).__name__}",)
    errors = list(_check_dataclass_fields(type(record).__name__, record))
    if isinstance(record, SurfaceBaseline):
        errors.extend(_check_surface_baseline(record))
    if isinstance(record, TestDiscoveryPlan):
        errors.extend(_check_test_discovery_plan(record))
    return tuple(errors)
