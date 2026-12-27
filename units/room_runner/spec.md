# Unit Spec: `room_runner`

- **unit_id**: `room_runner`
- **order**: `18`
- **file**: `reharn/units/room_runner.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "ports_core", "role_contract_core", "room_core", "map_to_env_core", "zone_chain_core", "adapter_registry", "repo_io", "model_gateway"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `[]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-04`, `SPEC-REHARN-05`, `SPEC-REHARN-06`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility

Single Clean-Room execution engine for all 5 AI roles and sandbox probes/publish gates: admit `RoomManifest`, filter/stage slices + mounts, run bounded tool-calling loops with `RoleSpec` prompts/schemas, execute `RoomEffect`s (including whole-unit `run_unit_probe` under Zone + OS-scrubbed env), and retain full internal probe trace for architect diagnosis without leaking to `code_builder`.

## Invariants

1. Calls `filter_role_artifacts` before staging or dispatching `room_artifacts`.
2. Stages submitted candidate unit source and hidden `test_blind.py` into probe scratch before `run_unit_probe`, builds a real `SpotTable` via `adapter.parse_and_map`, and mounts `probe_ctx.ro_mounts` + `target_venv` for `bwrap`.
3. Never forwards raw probe stdout/stderr or `test_blind.py` into `code_builder` `SystemFnResult` or `messages_json`; preserves `assistant.tool_calls` and per-call `{"role": "tool", "tool_call_id": ..., "content": ...}` messages in the conversation transcript.
4. Returns `ProbeTrace` and orchestrator-only `raw_test_summary` (in the 4th `str` return when `probe_ctx` is set, else `last_text`) separately so `stage_unit_verify` can compute `ChainLock` via `zone_chain_core.seal_chain_lock` and build `UnitDiagnosisPackage` for `architect` bounce-back.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def run_room_probe(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]:
def run_room_publish(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult:
def run_clean_room_session(manifest: RoomManifest, endpoint: ModelEndpoint, peer_family: str | None, room_artifacts: tuple[tuple[str, str], ...], legacy_root: str, adapter: LanguageAdapter | None, unit_contract: UnitContract | None, target_policy: TargetPolicy | None, probe_ctx: ProbeContext | None, timeout_sec: int) -> tuple[FactEnvelope, tuple[SystemFnResult, ...], ProbeTrace | None, str]:
```
