# Unit Spec: `trust_store_io`

- **unit_id**: `trust_store_io`
- **order**: `16`
- **file**: `reharn/units/trust_store_io.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core"]`
- **allowed_env**: `["XDG_STATE_HOME"]`
- **allowed_meta_imports**: `["os", "pathlib", "sys", "tempfile", "open"]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec_links**: `SPEC-REHARN-02`, `SPEC-REHARN-06`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility

Own privileged out-of-repo trust-root state (`$XDG_STATE_HOME/reharn/trust`): interactive TTY human attestation, locked KP0 `SurfaceBaseline`, approved map roots, `PipelineState`, verified KP1c/KP2b/KP4 receipts, and append-only audit event logs.

## Invariants

1. Physically isolated from untrusted-AI `repo_io` read surface (always resolves outside `legacy_root`).
2. Human attestation requires interactive TTY confirmation (`sys.stdin.isatty()` and exact `APPROVE`).
3. All state writes are atomic temp-file + `fsync` + `os.replace`.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def resolve_trust_root(legacy_root: str) -> tuple[str, str]:
def verify_human_attestation(trust_root_dir: str) -> tuple[bool, str]:
def write_surface_baseline(trust_root_dir: str, repo_id: str, baseline_json: str) -> str:
def read_surface_baseline(trust_root_dir: str, repo_id: str) -> str | None:
def write_approved_map_root(trust_root_dir: str, repo_id: str, map_fp: str, status: str) -> None:
def read_pipeline_state(trust_root_dir: str, repo_id: str) -> PipelineState:
def write_pipeline_state(trust_root_dir: str, repo_id: str, state: PipelineState) -> None:
def write_audit_receipt(trust_root_dir: str, repo_id: str, stage: str, scope_id: str, raw_json: str) -> str:
def read_verified_audit_receipt(trust_root_dir: str, repo_id: str, stage: str, scope_id: str, expected_fp: str) -> str:
def append_audit_event(events_path: str, event_json: str) -> None:
```
