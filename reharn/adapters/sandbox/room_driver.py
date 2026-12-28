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


def _is_forbidden_api_key(key: str) -> bool:
    if key in ALLOWED_API_KEY_ENVS:
        return True
    if key.startswith("REHARN_") and key.endswith("_API_KEY"):
        return True
    return False


def _snapshot_non_secret_host_env() -> dict[str, str | None]:
    return {
        "PATH": os.environ.get("PATH"),
        "LANG": os.environ.get("LANG"),
        "LC_ALL": os.environ.get("LC_ALL"),
        "TZ": os.environ.get("TZ"),
        "SOURCE_DATE_EPOCH": os.environ.get("SOURCE_DATE_EPOCH"),
        "PYTHONUTF8": os.environ.get("PYTHONUTF8"),
        "PYTHONDONTWRITEBYTECODE": os.environ.get("PYTHONDONTWRITEBYTECODE"),
        "PYTHONPATH": os.environ.get("PYTHONPATH"),
        "TERM": os.environ.get("TERM"),
    }


def _build_scrubbed_env(manifest: RoomManifest) -> dict[str, str]:
    child_env: dict[str, str] = {"PATH": MINIMAL_PATH}
    host_env = _snapshot_non_secret_host_env()
    for key in manifest.allowed_env:
        if _is_forbidden_api_key(key):
            raise ValueError(f"forbidden API key env in RoomManifest.allowed_env: {key}")
        val = host_env.get(key)
        if val is not None:
            child_env[key] = val
    return child_env


def _reset_local_home_dir(home_dir: str) -> str:
    if os.path.islink(home_dir) or os.path.isfile(home_dir):
        os.unlink(home_dir)
    elif os.path.isdir(home_dir):
        shutil.rmtree(home_dir)
    os.mkdir(home_dir, 0o700)
    return home_dir


def _resolve_sandbox_home(manifest: RoomManifest) -> str:
    if manifest.driver_name == "bwrap":
        return _BWRAP_SANDBOX_HOME
    home_dir = os.path.join(manifest.work_dir, _LOCAL_SANDBOX_HOME_NAME)
    return _reset_local_home_dir(home_dir)


def _bwrap_mount_args(mount: SupplyMount) -> tuple[str, ...]:
    if mount.read_only:
        return ("--ro-bind", mount.source_path, mount.target_path)
    return ("--bind", mount.source_path, mount.target_path)


def _bwrap_sys_binds() -> list[str]:
    args: list[str] = []
    for sys_dir in _BWRAP_SYS_DIRS:
        if os.path.exists(sys_dir):
            args.extend(("--ro-bind", sys_dir, sys_dir))
    return args


def _bwrap_online_binds() -> list[str]:
    args: list[str] = ["--share-net"]
    for net_path in _BWRAP_ONLINE_PATHS:
        if os.path.exists(net_path):
            args.extend(("--ro-bind", net_path, net_path))
    return args


def _wrap_bwrap(manifest: RoomManifest, argv: tuple[str, ...]) -> tuple[str, ...]:
    if manifest.network_mode not in ("offline", "online"):
        raise ValueError(
            f"bwrap driver does not support network_mode={manifest.network_mode!r}; use 'offline' or 'online'"
        )
    cmd: list[str] = [
        "bwrap", "--unshare-all", "--die-with-parent",
        "--proc", "/proc", "--dev", "/dev",
        "--tmpfs", "/tmp", "--tmpfs", "/home",
        "--dir", _BWRAP_SANDBOX_HOME,
    ]
    cmd.extend(_bwrap_sys_binds())
    if manifest.network_mode == "online":
        cmd.extend(_bwrap_online_binds())
    for mount in manifest.mounts:
        cmd.extend(_bwrap_mount_args(mount))
    cmd.extend(("--bind", manifest.work_dir, manifest.work_dir, "--chdir", manifest.work_dir))
    cmd.append("--")
    cmd.extend(argv)
    return tuple(cmd)


def _seatbelt_profile(manifest: RoomManifest) -> str:
    if manifest.network_mode not in ("offline", "online"):
        raise ValueError(
            f"seatbelt driver does not support network_mode={manifest.network_mode!r}; use 'offline' or 'online'"
        )
    rules: list[str] = [
        "(version 1)",
        "(deny default)",
        "(allow process*)",
        "(allow file-read-metadata)",
        f'(allow file-read* file-write* (subpath "{manifest.work_dir}"))',
    ]
    if manifest.network_mode == "online":
        rules.append("(allow network*)")
    for mount in manifest.mounts:
        if mount.read_only:
            rules.append(f'(allow file-read* (subpath "{mount.source_path}"))')
        else:
            rules.append(f'(allow file-read* file-write* (subpath "{mount.source_path}"))')
    return " ".join(rules)


def _wrap_driver_argv(
    manifest: RoomManifest,
    argv: tuple[str, ...],
) -> tuple[str, ...]:
    if manifest.driver_name == "bwrap":
        return _wrap_bwrap(manifest, argv)
    if manifest.driver_name == "seatbelt":
        profile = _seatbelt_profile(manifest)
        return ("sandbox-exec", "-p", profile, *argv)
    if manifest.driver_name == "clean_dir":
        if manifest.network_mode != "online":
            raise ValueError(
                "clean_dir driver cannot enforce network isolation; network_mode must be 'online'"
            )
        return argv
    raise ValueError(f"unknown room driver: {manifest.driver_name}")


def _drain_fd_into(read_fd: int, chunks: list[bytes]) -> None:
    try:
        while True:
            data = os.read(read_fd, 65536)
            if not data:
                break
            chunks.append(data)
    finally:
        os.close(read_fd)


def _start_fd3_reader(read_fd: int) -> tuple[threading.Thread, list[bytes]]:
    chunks: list[bytes] = []
    thread = threading.Thread(
        target=_drain_fd_into,
        args=(read_fd, chunks),
        daemon=True,
    )
    thread.start()
    return (thread, chunks)


def _dup_fd_quiet(fd_num: int) -> int | None:
    try:
        return os.dup(fd_num)
    except OSError:
        return None


def _restore_fd3(write_fd: int, saved_3: int | None) -> None:
    os.close(write_fd)
    if saved_3 is not None:
        os.dup2(saved_3, 3)
        os.close(saved_3)


def _prepare_fd3_pipe() -> tuple[int, int, int | None]:
    r_fd, w_fd = os.pipe()
    saved_3: int | None = None
    if r_fd == 3:
        new_r = os.dup(r_fd)
        os.close(r_fd)
        r_fd = new_r
    if w_fd != 3:
        saved_3 = _dup_fd_quiet(3)
        os.dup2(w_fd, 3)
        os.close(w_fd)
        w_fd = 3
    os.set_inheritable(3, True)
    return (r_fd, w_fd, saved_3)


def _run_timeout_cleanup(
    proc: subprocess.Popen[bytes],
    reader: threading.Thread | None,
    fd3_chunks: list[bytes],
) -> tuple[int, bytes, bytes, bytes]:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except OSError:
        proc.kill()
    proc.wait()
    if reader is not None:
        reader.join(timeout=2.0)
    return (124, b"", b"timeout", b"".join(list(fd3_chunks)))


def _popen_proc(
    wrapped_argv: tuple[str, ...],
    cwd: str,
    env: dict[str, str],
    pass_fd3: bool,
) -> subprocess.Popen[bytes]:
    if not pass_fd3:
        return subprocess.Popen(
            list(wrapped_argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=cwd, env=env, start_new_session=True,
        )
    return subprocess.Popen(
        list(wrapped_argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, cwd=cwd, env=env, pass_fds=(3,),
        start_new_session=True,
    )


def _run_with_fd3(
    wrapped_argv: tuple[str, ...],
    stdin_bytes: bytes,
    cwd: str,
    env: dict[str, str],
    timeout_sec: int,
    capture_fd3: bool,
) -> tuple[int, bytes, bytes, bytes]:
    if not capture_fd3:
        proc = _popen_proc(wrapped_argv, cwd, env, False)
        return _finish_proc(proc, stdin_bytes, timeout_sec, None)
    r_fd, w_fd, saved_3 = _prepare_fd3_pipe()
    try:
        proc = _popen_proc(wrapped_argv, cwd, env, True)
    finally:
        _restore_fd3(w_fd, saved_3)
    return _finish_proc(proc, stdin_bytes, timeout_sec, r_fd)


def _finish_proc(
    proc: subprocess.Popen[bytes],
    stdin_bytes: bytes,
    timeout_sec: int,
    read_fd: int | None,
) -> tuple[int, bytes, bytes, bytes]:
    reader: threading.Thread | None = None
    fd3_chunks: list[bytes] = []
    if read_fd is not None:
        reader, fd3_chunks = _start_fd3_reader(read_fd)
    try:
        out_bytes, err_bytes = proc.communicate(input=stdin_bytes, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        return _run_timeout_cleanup(proc, reader, fd3_chunks)
    if reader is not None:
        reader.join(timeout=5.0)
    return (proc.returncode, out_bytes, err_bytes, b"".join(fd3_chunks))


def _missing_driver_envelope(driver_name: str, binary: str) -> FactEnvelope:
    finding = Finding(
        code="DRIVER_UNAVAILABLE",
        severity="BLOCKING",
        unit_id="room_driver",
        pointer=driver_name,
        message=f"Required sandbox binary not found: {binary}",
        suggestion=f"Install {binary} or choose an available room_driver.",
    )
    return seal_envelope("room_driver", "os_sandbox", (driver_name,), (), (finding,))


def _smoke_failed_envelope(driver_name: str, detail: str) -> FactEnvelope:
    finding = Finding(
        code="DRIVER_SMOKE_FAILED",
        severity="BLOCKING",
        unit_id="room_driver",
        pointer=driver_name,
        message=f"Sandbox smoke probe failed for {driver_name}: {detail}",
        suggestion=(
            f"Check OS user namespace or AppArmor permissions for {driver_name}, "
            "or choose an available room_driver."
        ),
    )
    return seal_envelope("room_driver", "os_sandbox", (driver_name,), (), (finding,))


def _bwrap_smoke_argv(bwrap_bin: str) -> list[str]:
    return [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/home",
        *_bwrap_sys_binds(),
        "--",
        "/bin/true",
    ]


def _format_smoke_error(proc: subprocess.CompletedProcess[bytes]) -> str:
    raw = proc.stderr
    if isinstance(raw, bytes):
        detail = raw.decode("utf-8", errors="replace").strip()
    elif raw is None:
        detail = ""
    else:
        detail = str(raw).strip()
    if detail:
        return detail
    return f"exit code {proc.returncode}"


def _probe_bwrap_driver() -> FactEnvelope:
    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin is None:
        return _missing_driver_envelope("bwrap", "bwrap")
    argv = _bwrap_smoke_argv(bwrap_bin)
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=_BWRAP_SMOKE_TIMEOUT_SEC,
            env={"PATH": MINIMAL_PATH},
        )
    except subprocess.TimeoutExpired:
        return _smoke_failed_envelope(
            "bwrap",
            f"timed out after {_BWRAP_SMOKE_TIMEOUT_SEC}s",
        )
    except OSError as exc:
        return _smoke_failed_envelope("bwrap", str(exc))
    if proc.returncode != 0:
        return _smoke_failed_envelope("bwrap", _format_smoke_error(proc))
    return seal_envelope("room_driver", "os_sandbox", ("bwrap",), (), ())


def probe_room_driver(driver_name: str) -> FactEnvelope:
    if driver_name == "bwrap":
        return _probe_bwrap_driver()
    if driver_name == "seatbelt":
        if shutil.which("sandbox-exec") is not None:
            return seal_envelope("room_driver", "os_sandbox", ("seatbelt",), (), ())
        return _missing_driver_envelope("seatbelt", "sandbox-exec")
    if driver_name == "clean_dir":
        unchecked = UncheckedItem(
            item="os_sandbox_isolation",
            reason="clean_dir provides directory scoping only, no OS network/filesystem isolation",
        )
        return seal_envelope("room_driver", "host_fallback", ("clean_dir",), (unchecked,), ())
    unknown = Finding(
        code="UNKNOWN_DRIVER",
        severity="BLOCKING",
        unit_id="room_driver",
        pointer=driver_name,
        message=f"Unknown room driver: {driver_name}",
        suggestion="Use one of: bwrap, seatbelt, clean_dir.",
    )
    return seal_envelope("room_driver", "os_sandbox", (driver_name,), (), (unknown,))


def run_room_process(
    manifest: RoomManifest,
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout_sec: int,
) -> tuple[int, bytes, bytes, bytes]:
    child_env = _build_scrubbed_env(manifest)
    wrapped = _wrap_driver_argv(manifest, argv)
    child_env["HOME"] = _resolve_sandbox_home(manifest)
    capture_fd3 = manifest.child_trace_fd is not None
    return _run_with_fd3(
        wrapped,
        stdin_bytes,
        manifest.work_dir,
        child_env,
        timeout_sec,
        capture_fd3,
    )


def run_publish_steps(
    manifest: RoomManifest,
    steps: tuple[tuple[str, ...], ...],
    timeout_sec: int,
) -> PublishResult:
    _build_scrubbed_env(manifest)
    _wrap_driver_argv(manifest, ("true",))
    for idx, step in enumerate(steps, start=1):
        rc, _, stderr_bytes, _ = run_room_process(manifest, step, b"", timeout_sec)
        if rc != 0:
            detail = stderr_bytes.decode("utf-8", errors="replace").strip()
            return PublishResult(
                passed=False,
                steps_run=idx,
                exit_code=rc,
                summary=f"step {idx} failed with exit code {rc}: {detail}",
            )
    return PublishResult(
        passed=True,
        steps_run=len(steps),
        exit_code=0,
        summary="all publish steps passed",
    )
