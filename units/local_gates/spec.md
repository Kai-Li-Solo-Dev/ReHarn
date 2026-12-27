# Unit Spec: `local_gates`

- **unit_id**: `local_gates`
- **order**: `21`
- **file**: `reharn/units/local_gates.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "ports_core", "map_core", "map_to_env_core", "zone_chain_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `["os", "pathlib", "shutil", "subprocess", "sys", "tempfile", "open"]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`

## Responsibility

Zero-LLM Host-Agent plumbing unit for C1 `gate` (`kp1`/`kp3`/`kp4`), C3 standalone `scan` (Map-to-Env + optional test runner with `PTY_SKIPPED`), and C4 `export-patch` & phone-ready `report`. Never imports `model_gateway` or `room_runner`.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def run_local_scan(legacy_root: str, lang: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_gate(stage: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_export_patch(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_local_report(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```
