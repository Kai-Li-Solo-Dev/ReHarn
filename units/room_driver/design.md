# Design Spec: `room_driver`

## `unit_preamble`
```python
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading

from reharn.core.ir_core import (
    ALLOWED_API_KEY_ENVS,
    FactEnvelope,
    Finding,
    PublishResult,
    RoomManifest,
    SupplyMount,
    UncheckedItem,
    seal_envelope,
)

MINIMAL_PATH = "/usr/bin:/bin"

_BWRAP_SMOKE_TIMEOUT_SEC = 5

_BWRAP_SANDBOX_HOME = "/home/sandbox"

_LOCAL_SANDBOX_HOME_NAME = ".reharn_home"

_BWRAP_SYS_DIRS: tuple[str, ...] = (
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/etc/alternatives",
)

_BWRAP_ONLINE_PATHS: tuple[str, ...] = (
    "/etc/resolv.conf",
    "/etc/ssl",
    "/etc/ca-certificates",
)
```

## Public Signatures (100% KEEP_COMPAT)
```python
def probe_room_driver(driver_name: str) -> FactEnvelope:
def run_room_process(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]:
def run_publish_steps(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult:
```

## Policy & Coding Constraints
- Pure stdlib only; `allowed_meta_imports = ["os", "shutil", "signal", "subprocess"]`.
- `allowed_env = ["PATH", "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE", "PYTHONPATH", "TERM"]`.
- **P8 (Isolated Empty Sandbox `HOME` — Never Host `HOME`)**:
  - NEVER copy host `os.environ.get("HOME")` into `child_env` (`"HOME"` is NOT in `allowed_env` or `_snapshot_non_secret_host_env()`).
  - For `bwrap`: `_wrap_bwrap` places `"--dir", "/home/sandbox"` immediately after `"--tmpfs", "/home"` (before system binds, online binds, and `manifest.mounts`), and `run_room_process` sets `child_env["HOME"] = "/home/sandbox"`.
  - For `seatbelt` and `clean_dir`: `_resolve_sandbox_home` delegates to `_reset_local_home_dir(<work_dir>/.reharn_home)` which unlinks any pre-existing symlink or file (`os.path.islink(home_dir) or os.path.isfile(home_dir)` -> `os.unlink(home_dir)`, never following symlinks), removes any pre-existing directory (`os.path.isdir(home_dir)` -> `shutil.rmtree(home_dir)`), and creates a fresh empty directory via `os.mkdir(home_dir, 0o700)`. Each `run_room_process` call (including each `run_publish_steps` step) therefore gets a freshly reset, empty, non-symlink `.reharn_home`, and `run_room_process` sets `child_env["HOME"] = home_dir`.
  - `_resolve_sandbox_home` is invoked only AFTER `_build_scrubbed_env` and `_wrap_driver_argv` succeed so invalid manifests fail closed before creating directories.
- **P7 (Preserve Partial FD-3 Bytes on Timeout)**:
  - On `subprocess.TimeoutExpired` inside `_finish_proc`, `_run_timeout_cleanup(proc, reader, fd3_chunks)` kills the outer sandbox process group with `SIGKILL` (falling back to `proc.kill()` on `OSError`) as the last-resort safety net, waits for `proc.wait()`, briefly joins the FD-3 reader thread (`reader.join(timeout=2.0)` if `reader is not None`), and returns `(124, b"", b"timeout", b"".join(list(fd3_chunks)))` instead of discarding already-drained FD-3 bytes.
- **H6 (Real `bwrap` smoke probe in `probe_room_driver("bwrap")`)**:
  - Do NOT treat `shutil.which("bwrap") is not None` alone as sufficient for a passing `bwrap` probe.
  - After confirming `bwrap_bin = shutil.which("bwrap")` is not `None`, execute a real minimal `bwrap` smoke test using `bwrap_bin` and the core namespace/mount flags:
    `[bwrap_bin, "--unshare-all", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home", *_bwrap_sys_binds(), "--", "/bin/true"]`
    with `capture_output=True`, `timeout=_BWRAP_SMOKE_TIMEOUT_SEC` (`5` seconds), and scrubbed minimal env `{"PATH": MINIMAL_PATH}`.
  - Fail closed with blocking finding `DRIVER_SMOKE_FAILED` (`unit_id="room_driver"`, `pointer="bwrap"`) on non-zero exit code, `subprocess.TimeoutExpired`, or `OSError`.
  - Return `seal_envelope("room_driver", "os_sandbox", ("bwrap",), (), ())` ONLY when `returncode == 0`.
- **B1 (Zero-waiver static non-secret host-env custody)**:
  - Eliminate ALL dynamic `os.environ[key]` / `key in os.environ` reads.
  - Every host env read MUST be a static literal `os.environ.get("<LITERAL>")` for one of the 9 declared non-secret runtime vars.
  - Zero `ENV_DYNAMIC_KEY` or `ENV_UNDECLARED_READ` findings under `verify_static_env`.
  - Never leak host `PYTHONPATH` (or any other host var) unless explicitly listed in `manifest.allowed_env`.
- **H9 (Concurrent FD-3 draining & network fail-closed hardening)**:
  - Drain FD-3 concurrently in a daemon `threading.Thread` started BEFORE `proc.communicate(...)`, joined with a bounded timeout, so >64KB traces never deadlock.
  - Fail closed with `ValueError` on `network_mode == "allowlist"` (and any unsupported mode) for BOTH `bwrap` and `seatbelt` (as well as `clean_dir`).
  - For `bwrap` with `network_mode == "online"`, bind `/etc/resolv.conf`, `/etc/ssl`, and `/etc/ca-certificates` read-only ONLY if `os.path.exists(...)`.
- Strict load purity (no I/O or `os.environ` reads at module import time).
- Zero `ast.IfExp` anywhere in the module.
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Helper Functions

### Env Custody & Isolated Sandbox `HOME` (B1, P8)
- `_is_forbidden_api_key(key: str) -> bool`:
  - Returns `True` if `key in ALLOWED_API_KEY_ENVS` or (`key.startswith("REHARN_")` and `key.endswith("_API_KEY")`), else `False`.
- `_snapshot_non_secret_host_env() -> dict[str, str | None]`:
  - Called at runtime (not import time) to read ONLY the 9 statically declared non-secret runtime variables using explicit static string literals:
    - `"PATH": os.environ.get("PATH")`
    - `"LANG": os.environ.get("LANG")`
    - `"LC_ALL": os.environ.get("LC_ALL")`
    - `"TZ": os.environ.get("TZ")`
    - `"SOURCE_DATE_EPOCH": os.environ.get("SOURCE_DATE_EPOCH")`
    - `"PYTHONUTF8": os.environ.get("PYTHONUTF8")`
    - `"PYTHONDONTWRITEBYTECODE": os.environ.get("PYTHONDONTWRITEBYTECODE")`
    - `"PYTHONPATH": os.environ.get("PYTHONPATH")`
    - `"TERM": os.environ.get("TERM")`
- `_build_scrubbed_env(manifest: RoomManifest) -> dict[str, str]`:
  - Start with `child_env: dict[str, str] = {"PATH": MINIMAL_PATH}`.
  - Call `host_env = _snapshot_non_secret_host_env()`.
  - For each `key` in `manifest.allowed_env`:
    - If `_is_forbidden_api_key(key)`: raise `ValueError(f"forbidden API key env in RoomManifest.allowed_env: {key}")`.
    - Look up `val = host_env.get(key)`.
    - If `val is not None`: set `child_env[key] = val`.
  - Return `child_env`.
  - Guarantees: only the intersection of `manifest.allowed_env` with the 9 statically declared non-secret vars is passed through; host `HOME` is never read or copied; `"PATH"` falls back to `MINIMAL_PATH` when unset; `"PYTHONPATH"` is never leaked unless present in `manifest.allowed_env`.
- `_reset_local_home_dir(home_dir: str) -> str`:
  - If `os.path.islink(home_dir) or os.path.isfile(home_dir)`: call `os.unlink(home_dir)` (never following symlinks).
  - Elif `os.path.isdir(home_dir)`: call `shutil.rmtree(home_dir)`.
  - Call `os.mkdir(home_dir, 0o700)` and return `home_dir`.
  - Guarantees every `run_room_process` invocation (and every `run_publish_steps` step) starts with a freshly reset, empty, non-symlink `.reharn_home` directory.
- `_resolve_sandbox_home(manifest: RoomManifest) -> str`:
  - If `manifest.driver_name == "bwrap"`: return `_BWRAP_SANDBOX_HOME` (`"/home/sandbox"`).
  - Otherwise (`seatbelt` or `clean_dir`): compute `home_dir = os.path.join(manifest.work_dir, _LOCAL_SANDBOX_HOME_NAME)` and return `_reset_local_home_dir(home_dir)`.

### Sandbox Wrapping (H9, P8)
- `_bwrap_mount_args(mount: SupplyMount) -> tuple[str, ...]`:
  - Returns `("--ro-bind", mount.source_path, mount.target_path)` if `mount.read_only`, else `("--bind", mount.source_path, mount.target_path)`.
- `_bwrap_sys_binds() -> list[str]`:
  - For each `sys_dir` in `_BWRAP_SYS_DIRS`: if `os.path.exists(sys_dir)`, append `("--ro-bind", sys_dir, sys_dir)`.
- `_bwrap_online_binds() -> list[str]`:
  - Start with `args: list[str] = ["--share-net"]`.
  - For each `net_path` in `_BWRAP_ONLINE_PATHS` (`"/etc/resolv.conf"`, `"/etc/ssl"`, `"/etc/ca-certificates"`):
    - If `os.path.exists(net_path)`: append `("--ro-bind", net_path, net_path)`.
  - Return `args`.
- `_wrap_bwrap(manifest: RoomManifest, argv: tuple[str, ...]) -> tuple[str, ...]`:
  - If `manifest.network_mode not in ("offline", "online")`: raise `ValueError(f"bwrap driver does not support network_mode={manifest.network_mode!r}; use 'offline' or 'online'")`.
  - Build base command: `["bwrap", "--unshare-all", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home", "--dir", _BWRAP_SANDBOX_HOME]`.
  - Extend with `_bwrap_sys_binds()`.
  - If `manifest.network_mode == "online"`: extend with `_bwrap_online_binds()`.
  - For each `mount` in `manifest.mounts`: extend with `_bwrap_mount_args(mount)`.
  - Extend with `("--bind", manifest.work_dir, manifest.work_dir, "--chdir", manifest.work_dir, "--")` and `argv`.
  - Return `tuple(cmd)`.
- `_seatbelt_profile(manifest: RoomManifest) -> str`:
  - If `manifest.network_mode not in ("offline", "online")`: raise `ValueError(f"seatbelt driver does not support network_mode={manifest.network_mode!r}; use 'offline' or 'online'")`.
  - Build Seatbelt profile rules: `(version 1)`, `(deny default)`, `(allow process*)`, `(allow file-read-metadata)`, `(allow file-read* file-write* (subpath "<work_dir>"))`.
  - If `manifest.network_mode == "online"`: append `"(allow network*)"`.
  - For each `mount` in `manifest.mounts`: append read-only or read-write subpath rule.
  - Return `" ".join(rules)`.
- `_wrap_driver_argv(manifest: RoomManifest, argv: tuple[str, ...]) -> tuple[str, ...]`:
  - `"bwrap"` -> `_wrap_bwrap(manifest, argv)`.
  - `"seatbelt"` -> `("sandbox-exec", "-p", _seatbelt_profile(manifest), *argv)`.
  - `"clean_dir"` -> if `manifest.network_mode != "online"`, raise `ValueError("clean_dir driver cannot enforce network isolation; network_mode must be 'online'")`; return `argv`.
  - Any other driver -> raise `ValueError(f"unknown room driver: {manifest.driver_name}")`.

### Concurrent FD-3 Pipe Draining & Timeout Preservation (H9, P7)
- `_drain_fd_into(read_fd: int, chunks: list[bytes]) -> None`:
  - Reads `os.read(read_fd, 65536)` in a loop until empty bytes (`EOF`), appending each chunk to `chunks`.
  - Always closes `read_fd` in a `finally:` block (single owner of `read_fd` once started).
- `_start_fd3_reader(read_fd: int) -> tuple[threading.Thread, list[bytes]]`:
  - Initializes `chunks: list[bytes] = []`.
  - Starts a daemon `threading.Thread(target=_drain_fd_into, args=(read_fd, chunks), daemon=True)` and calls `thread.start()`.
  - Returns `(thread, chunks)`.
- `_dup_fd_quiet(fd_num: int) -> int | None`, `_restore_fd3(write_fd: int, saved_3: int | None) -> None`, `_prepare_fd3_pipe() -> tuple[int, int, int | None]`:
  - Preserve existing pipe setup so child inherits write-end on FD 3 via `pass_fds=(3,)` and parent restores FD 3 immediately after `Popen`.
- `_run_timeout_cleanup(proc: subprocess.Popen[bytes], reader: threading.Thread | None, fd3_chunks: list[bytes]) -> tuple[int, bytes, bytes, bytes]`:
  - Kills child process group via `os.killpg(os.getpgid(proc.pid), signal.SIGKILL)` (falling back to `proc.kill()` on `OSError`), waits for exit via `proc.wait()`.
  - If `reader is not None`: joins `reader.join(timeout=2.0)` to finish draining any buffered FD-3 bytes once the child closes its write-end.
  - Returns `(124, b"", b"timeout", b"".join(list(fd3_chunks)))` preserving any partial FD-3 bytes already drained.
- `_popen_proc(wrapped_argv: tuple[str, ...], cwd: str, env: dict[str, str], pass_fd3: bool) -> subprocess.Popen[bytes]`:
  - Launches `subprocess.Popen` with `stdin/stdout/stderr=subprocess.PIPE`, `cwd=cwd`, `env=env`, `start_new_session=True`, and `pass_fds=(3,)` when `pass_fd3` is `True`.
- `_run_with_fd3(wrapped_argv: tuple[str, ...], stdin_bytes: bytes, cwd: str, env: dict[str, str], timeout_sec: int, capture_fd3: bool) -> tuple[int, bytes, bytes, bytes]`:
  - If not `capture_fd3`: spawn without FD 3 and call `_finish_proc(proc, stdin_bytes, timeout_sec, None)`.
  - If `capture_fd3`: call `_prepare_fd3_pipe()`, spawn with `pass_fd3=True` inside `try ... finally: _restore_fd3(w_fd, saved_3)`, then call `_finish_proc(proc, stdin_bytes, timeout_sec, r_fd)`.
- `_finish_proc(proc: subprocess.Popen[bytes], stdin_bytes: bytes, timeout_sec: int, read_fd: int | None) -> tuple[int, bytes, bytes, bytes]`:
  - If `read_fd is not None`: start concurrent reader BEFORE `proc.communicate` via `reader, fd3_chunks = _start_fd3_reader(read_fd)`.
  - Call `out_bytes, err_bytes = proc.communicate(input=stdin_bytes, timeout=timeout_sec)`.
  - On `subprocess.TimeoutExpired`:
    - Return `_run_timeout_cleanup(proc, reader, fd3_chunks)` (which kills the process group, joins `reader`, and returns `(124, b"", b"timeout", partial_fd3_bytes)`).
  - On normal exit:
    - If `reader is not None`: `reader.join(timeout=5.0)`.
    - Return `(proc.returncode, out_bytes, err_bytes, b"".join(fd3_chunks))`.

### Sandbox Driver Probing (H6)
- `_missing_driver_envelope(driver_name: str, binary: str) -> FactEnvelope`:
  - Returns `seal_envelope("room_driver", "os_sandbox", (driver_name,), (), (finding,))` with `Finding(code="DRIVER_UNAVAILABLE", severity="BLOCKING", unit_id="room_driver", pointer=driver_name, ...)`.
- `_smoke_failed_envelope(driver_name: str, detail: str) -> FactEnvelope`:
  - Builds `Finding(code="DRIVER_SMOKE_FAILED", severity="BLOCKING", unit_id="room_driver", pointer=driver_name, message=f"Sandbox smoke probe failed for {driver_name}: {detail}", suggestion=f"Check OS user namespace or AppArmor permissions for {driver_name}, or choose an available room_driver.")`.
  - Returns `seal_envelope("room_driver", "os_sandbox", (driver_name,), (), (finding,))`.
- `_bwrap_smoke_argv(bwrap_bin: str) -> list[str]`:
  - Returns `[bwrap_bin, "--unshare-all", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home", *_bwrap_sys_binds(), "--", "/bin/true"]`.
- `_format_smoke_error(proc: subprocess.CompletedProcess[bytes]) -> str`:
  - Extracts `proc.stderr` (decoding UTF-8 with `errors="replace"` if `bytes`, else `str(raw)`), strips whitespace, and returns it if non-empty; otherwise returns `f"exit code {proc.returncode}"`.
- `_probe_bwrap_driver() -> FactEnvelope`:
  - Calls `bwrap_bin = shutil.which("bwrap")`. If `bwrap_bin is None`, returns `_missing_driver_envelope("bwrap", "bwrap")`.
  - Builds `argv = _bwrap_smoke_argv(bwrap_bin)`.
  - Runs `subprocess.run(argv, capture_output=True, timeout=_BWRAP_SMOKE_TIMEOUT_SEC, env={"PATH": MINIMAL_PATH})`.
  - On `subprocess.TimeoutExpired`: returns `_smoke_failed_envelope("bwrap", f"timed out after {_BWRAP_SMOKE_TIMEOUT_SEC}s")`.
  - On `OSError as exc`: returns `_smoke_failed_envelope("bwrap", str(exc))`.
  - If `proc.returncode != 0`: returns `_smoke_failed_envelope("bwrap", _format_smoke_error(proc))`.
  - Otherwise (`returncode == 0`): returns `seal_envelope("room_driver", "os_sandbox", ("bwrap",), (), ())`.

## Public Function Specifications

### `probe_room_driver(driver_name: str) -> FactEnvelope`
- `"bwrap"`: delegate to `_probe_bwrap_driver()` (checks `shutil.which("bwrap")` -> `DRIVER_UNAVAILABLE` if missing; then runs minimal `bwrap` smoke test -> `DRIVER_SMOKE_FAILED` on non-zero exit, timeout, or `OSError`; returns `0`-finding `os_sandbox` envelope only when `returncode == 0`).
- `"seatbelt"`: check `shutil.which("sandbox-exec")`. If found, return `seal_envelope("room_driver", "os_sandbox", ("seatbelt",), (), ())`. Else return blocking finding `DRIVER_UNAVAILABLE`.
- `"clean_dir"`: return `seal_envelope("room_driver", "host_fallback", ("clean_dir",), (UncheckedItem(item="os_sandbox_isolation", reason="clean_dir provides directory scoping only, no OS network/filesystem isolation"),), ())`.
- Any other name: return blocking finding `UNKNOWN_DRIVER`.

### `run_room_process(manifest: RoomManifest, argv: tuple[str, ...], stdin_bytes: bytes, timeout_sec: int) -> tuple[int, bytes, bytes, bytes]`
- Compute `child_env = _build_scrubbed_env(manifest)` (fails closed on forbidden API keys; static non-secret env intersection only; never copies host `HOME`).
- Compute `wrapped = _wrap_driver_argv(manifest, argv)` (fails closed on `allowlist` for `bwrap`/`seatbelt`, non-online for `clean_dir`, or unknown driver; adds `--dir /home/sandbox` right after `--tmpfs /home` for `bwrap`).
- Set `child_env["HOME"] = _resolve_sandbox_home(manifest)` (`"/home/sandbox"` for `bwrap`; freshly reset empty non-symlink `<work_dir>/.reharn_home` via `_reset_local_home_dir` for `seatbelt`/`clean_dir`).
- Run `_run_with_fd3(wrapped, stdin_bytes, manifest.work_dir, child_env, timeout_sec, manifest.child_trace_fd is not None)` with concurrent FD-3 draining and partial FD-3 byte preservation on timeout.
- Return `(exit_code, stdout_bytes, stderr_bytes, fd3_bytes)`.

### `run_publish_steps(manifest: RoomManifest, steps: tuple[tuple[str, ...], ...], timeout_sec: int) -> PublishResult`
- Validate `_build_scrubbed_env(manifest)` and `_wrap_driver_argv(manifest, ("true",))` upfront so forbidden API keys or unsupported driver/network policies fail closed before running any step.
- Execute each `step` sequentially via `run_room_process(manifest, step, b"", timeout_sec)`.
- Stop on first non-zero exit code and return `PublishResult(passed=False, steps_run=idx, exit_code=rc, summary=f"step {idx} failed with exit code {rc}: {detail}")`.
- If all steps exit `0`, return `PublishResult(passed=True, steps_run=len(steps), exit_code=0, summary="all publish steps passed")`.
