# Unit Spec: `stage_baseline_map`

- **unit_id**: `stage_baseline_map`
- **order**: `19`
- **file**: `reharn/units/stage_baseline_map.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "ports_core", "role_contract_core", "map_core", "map_to_env_core", "zone_chain_core", "verify_core", "room_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io", "room_runner"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `[]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-01`, `SPEC-REHARN-02`, `SPEC-REHARN-03`, `SPEC-REHARN-04`, `SPEC-REHARN-08`, `SPEC-REHARN-09`

## Responsibility

Orchestrate KP0 (legacy Map-to-Env + `PublicSurfaceInventory` + Zone Surface Test verification on read-only `legacy_root`), KP1a (`restructure_agent` drafting cut map from full baseline), KP1b (TTY human attestation + promoting `reconstruction_map.md` -> `structure_map.md`), and KP1c (cold `overall_auditor` map review).

## Invariants

1. Uses `pipeline_core.resolve_workspace_layout` for all trust/scratch/map paths, ensures `kp0_scratch` exists before probing, and attaches `resolve_runtime_mounts` (including `target_venv`) for `bwrap`.
2. KP0 fails closed if legacy tests do not pass on `legacy_root` under Zone discovery tracing and evaluates KP transitions via `pipeline_core.evaluate_kp_transition`.
3. KP1a and KP1c extract validated `submit_*` payloads from `SystemFnResult` (never raw `last_text`).
4. KP1b requires interactive TTY attestation and promotes `reconstruction_map.md` -> `structure_map.md` only after approval.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def run_scan_and_reconstruct(legacy_root: str, lang: str) -> tuple[FactEnvelope, str]:
def run_approve_and_audit_map(legacy_root: str) -> tuple[FactEnvelope, str]:
```
