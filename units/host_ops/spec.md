# Unit Spec: `host_ops`

- **unit_id**: `host_ops`
- **order**: `22`
- **file**: `reharn/units/host_ops.py`
- **zone**: `unit`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core", "ports_core", "role_contract_core", "map_core", "pipeline_core", "adapter_registry", "repo_io", "trust_store_io"]`
- **allowed_env**: `["PATH"]`
- **allowed_meta_imports**: `["os", "pathlib", "shutil", "subprocess", "sys"]`
- **complexity_ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`

## Responsibility

Zero-LLM Host-Agent plumbing unit for C2 `packet` (deterministic role file lists with physical KP3 `test_blind.py` omission), C5 `doctor` (`bwrap`, `/dev/pts`, venv system Python check, trust-root writability, clean `legacy_root` git status), and C6 `init` (host-only `reharn.toml` template). Physically isolated from `local_gates`, `model_gateway`, and `room_runner`.

## `public_signatures` (verbatim from `structure_map.md`)

```python
def run_role_packet(role_alias: str, legacy_root: str, opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_host_doctor(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
def run_host_init(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
```
