# Unit Contract: `room_driver`

- **unit_id**: `room_driver`
- **order**: `13`
- **file**: `reharn/adapters/sandbox/room_driver.py`
- **zone**: `adapter_sandbox`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core"]`
- **allowed_env**: `["PATH"]`
- **allowed_meta_imports**: `["os", "shutil", "signal", "subprocess"]`
- **complexity ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec links**: `SPEC-REHARN-05`, `SPEC-REHARN-07`, `SPEC-REHARN-09`

## Responsibility
Implement pluggable OS isolation backends (`bwrap`, `seatbelt`, `clean_dir`) driven strictly by `RoomManifest`, enforcing OS-level env scrubbing to strictly `manifest.allowed_env` + minimal `PATH`, FD-3 trace capture, and clean-install publish gates.

## Invariants
1. Child OS env contains ONLY `manifest.allowed_env` keys + minimal `PATH` (`"/usr/bin:/bin"` or scrubbed system `PATH`), and fails closed (`ValueError` / blocking finding) if any key in `ALLOWED_API_KEY_ENVS` (`REHARN_BUILDER_API_KEY`, `REHARN_AUDITOR_API_KEY`, `REHARN_API_KEY`) appears in `manifest.allowed_env`.
2. `bwrap` and `seatbelt` enforce OS-level `deny_home` and `network_mode`.
3. `clean_dir` is honest: `probe_room_driver("clean_dir")` emits `UncheckedItem("os_sandbox_isolation", ...)`, and `run_room_process` / `run_publish_steps` fail closed if `manifest.network_mode != "online"`.
4. Pure stdlib Python `>=3.11`, zero `ast.IfExp`, every function `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def probe_room_driver(driver_name: str) -> FactEnvelope:
def run_room_process(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]:
def run_publish_steps(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult:
```
