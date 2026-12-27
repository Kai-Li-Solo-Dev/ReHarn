# Design Spec: `room_driver`

## `unit_preamble`
```python
import os
import shutil
import signal
import subprocess

from reharn.core.ir_core import (
    ALLOWED_API_KEY_ENVS,
    FactEnvelope,
    Finding,
    PublishResult,
    RoomManifest,
    UncheckedItem,
    seal_envelope,
)

MINIMAL_PATH = "/usr/bin:/bin"
```

## Policy & Coding Constraints
- Pure stdlib only; allowed meta imports: `["os", "shutil", "signal", "subprocess"]`.
- `allowed_env = ["PATH"]` (reads host `os.environ` only when passing through keys explicitly listed in `manifest.allowed_env`, never reading `REHARN_*_API_KEY` or arbitrary host secrets into its own logic).
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Helper Functions
- `_build_scrubbed_env(manifest: RoomManifest) -> dict[str, str]`:
  - First check every `key` in `manifest.allowed_env`: if `key in ALLOWED_API_KEY_ENVS` or (`key.startswith("REHARN_")` and `key.endswith("_API_KEY")`), raise `ValueError(f"forbidden API key env in RoomManifest.allowed_env: {key}")`.
  - Initialize `child_env = {"PATH": MINIMAL_PATH}`.
  - For each `key` in `manifest.allowed_env`:
    - If `key == "PATH"`: set `child_env["PATH"] = os.environ.get("PATH", MINIMAL_PATH)` or keep minimal path if unset.
    - Else if `key in os.environ`: copy `child_env[key] = os.environ[key]`.
  - Return `child_env`.
- `_wrap_driver_argv(manifest: RoomManifest, argv: tuple[str, ...]) -> tuple[str, ...]`:
  - If `manifest.driver_name == "bwrap"`: build `("bwrap", "--unshare-all", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", ...)` adding `--share-net` only when `manifest.network_mode == "online"`, mounting each `SupplyMount` as `--ro-bind` (when `read_only=True`) or `--bind`, binding `manifest.work_dir`, then `"--"`, then `argv`.
  - If `manifest.driver_name == "seatbelt"`: wrap with `sandbox-exec -p <profile>` enforcing `(deny default)` + network policy + read-only/work_dir grants, then `argv`.
  - If `manifest.driver_name == "clean_dir"`:
    - If `manifest.network_mode != "online"`: raise `ValueError("clean_dir driver cannot enforce network isolation; network_mode must be 'online'")`.
    - Return `argv` directly.
  - Else: raise `ValueError(f"unknown room driver: {manifest.driver_name}")`.
- `_run_with_fd3(wrapped_argv: tuple[str, ...], stdin_bytes: bytes, cwd: str, env: dict[str, str], timeout_sec: int, capture_fd3: bool) -> tuple[int, bytes, bytes, bytes]`:
  - If `capture_fd3`: create pipe `r_fd, w_fd = os.pipe()`; use `pass_fds=(w_fd,)` (or `preexec_fn` / `dup2(w_fd, 3)` in child if `w_fd != 3`); close `w_fd` in parent immediately after `Popen`; read stdout/stderr via `communicate(input=stdin_bytes, timeout=timeout_sec)`; drain `r_fd` in bounded loop and close `r_fd`.
  - On `subprocess.TimeoutExpired`: kill process group via `signal.SIGKILL` if applicable, wait, return `(124, b"", b"timeout", b"")`.
  - Return `(proc.returncode, stdout_bytes, stderr_bytes, fd3_bytes)`.

## Function Specifications

### `probe_room_driver(driver_name)`
- For `"bwrap"`: check `shutil.which("bwrap")`. If found, return `seal_envelope("room_driver", "os_sandbox", ("bwrap",), (), ())`. Else return blocking finding `DRIVER_UNAVAILABLE`.
- For `"seatbelt"`: check `shutil.which("sandbox-exec")`. If found, return `seal_envelope("room_driver", "os_sandbox", ("seatbelt",), (), ())`. Else return blocking finding `DRIVER_UNAVAILABLE`.
- For `"clean_dir"`: return `seal_envelope("room_driver", "host_fallback", ("clean_dir",), (UncheckedItem(item="os_sandbox_isolation", reason="clean_dir provides directory scoping only, no OS network/filesystem isolation"),), ())`.
- For any other name: return blocking finding `UNKNOWN_DRIVER`.

### `run_room_process(manifest, argv, stdin_bytes, timeout_sec)`
- Call `child_env = _build_scrubbed_env(manifest)` (fails closed on forbidden `REHARN_*_API_KEY`).
- Call `wrapped = _wrap_driver_argv(manifest, argv)` (fails closed on `clean_dir` when `network_mode != "online"`).
- Call `_run_with_fd3(wrapped, stdin_bytes, manifest.work_dir, child_env, timeout_sec, manifest.child_trace_fd is not None)`.
- Return `(exit_code, stdout_bytes, stderr_bytes, fd3_bytes)`.

### `run_publish_steps(manifest, steps, timeout_sec)`
- Validate env scrubbing via `_build_scrubbed_env(manifest)` and driver policy upfront (so forbidden API keys or invalid `clean_dir` network_mode fail closed immediately).
- Execute each `step` sequentially via `run_room_process(manifest, step, b"", timeout_sec)`.
- Stop on first non-zero exit code and return `PublishResult(passed=False, steps_run=idx, exit_code=rc, summary=...)`.
- If all steps exit `0`, return `PublishResult(passed=True, steps_run=len(steps), exit_code=0, summary="all publish steps passed")`.
