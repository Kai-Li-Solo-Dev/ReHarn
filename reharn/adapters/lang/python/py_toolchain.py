from __future__ import annotations

import os
import pathlib
import sys

from reharn.core.ir_core import Finding, SupplyMount, TargetPolicy

_SYSTEM_PREFIXES: tuple[str, ...] = ("/usr", "/lib", "/lib64", "/bin")

_SURFACE_TEST_STEP_SCRIPT = """
import os
import sys
import unittest

target_root = os.path.abspath(sys.argv[1])
tests_dir = sys.argv[2]
if target_root not in sys.path:
    sys.path.insert(0, target_root)
src_dir = os.path.join(target_root, "src")
if os.path.isdir(src_dir):
    if src_dir in sys.path:
        sys.path.remove(src_dir)
    sys.path.insert(0, src_dir)
try:
    import pytest as _pytest_mod
except ImportError:
    _pytest_mod = None
if _pytest_mod is not None:
    sys.exit(int(_pytest_mod.main(["-q", "-p", "no:cacheprovider", tests_dir])))
if not os.path.isdir(tests_dir):
    sys.stderr.write(f"surface tests directory not found: {tests_dir}\\n")
    sys.exit(1)
try:
    suite = unittest.defaultTestLoader.discover(start_dir=tests_dir)
except Exception as exc:
    sys.stderr.write(f"surface test discovery failed: {exc}\\n")
    sys.exit(1)
result = unittest.TextTestRunner(verbosity=1).run(suite)
if result.testsRun == 0:
    sys.stderr.write(f"no surface tests discovered in: {tests_dir}\\n")
    sys.exit(1)
if result.wasSuccessful() and result.testsRun > 0 and not result.errors and not result.failures:
    sys.exit(0)
sys.exit(1)
"""

_WHEEL_SMOKE_STEP_SCRIPT = """
import importlib
import os
import sys
import tempfile
import zipfile

wheel_dir = sys.argv[1]
if not os.path.isdir(wheel_dir):
    sys.stderr.write(f"wheelhouse directory not found: {wheel_dir}\\n")
    sys.exit(1)
wheels = []
for name in os.listdir(wheel_dir):
    full = os.path.join(wheel_dir, name)
    if name.endswith(".whl") and os.path.isfile(full):
        wheels.append(full)
if not wheels:
    sys.stderr.write(f"no wheel artifacts found in: {wheel_dir}\\n")
    sys.exit(1)
wheel_path = max(wheels, key=os.path.getmtime)
with tempfile.TemporaryDirectory() as tmp_dir:
    dest_root = os.path.realpath(tmp_dir)
    with zipfile.ZipFile(wheel_path, "r") as zf:
        for info in zf.infolist():
            entry_name = info.filename
            norm_parts = entry_name.replace("\\\\", "/").split("/")
            if entry_name.startswith(("/", "\\\\")) or ".." in norm_parts:
                sys.stderr.write(f"unsafe wheel entry: {entry_name}\\n")
                sys.exit(1)
            target_path = os.path.realpath(os.path.join(dest_root, entry_name))
            if target_path != dest_root and not target_path.startswith(dest_root + os.sep):
                sys.stderr.write(f"wheel path traversal: {entry_name}\\n")
                sys.exit(1)
        zf.extractall(dest_root)
    modules = []
    for entry in sorted(os.listdir(dest_root)):
        if entry.endswith(".dist-info"):
            tl_path = os.path.join(dest_root, entry, "top_level.txt")
            if os.path.isfile(tl_path):
                with open(tl_path, "r", encoding="utf-8") as fh:
                    for line in fh:
                        mod = line.strip().replace("/", ".").replace("\\\\", ".")
                        if mod and not mod.startswith("#") and mod not in modules:
                            modules.append(mod)
    if not modules:
        for entry in sorted(os.listdir(dest_root)):
            if entry.endswith((".dist-info", ".data")) or entry == "__pycache__":
                continue
            full = os.path.join(dest_root, entry)
            if os.path.isdir(full) and os.path.isfile(os.path.join(full, "__init__.py")):
                modules.append(entry)
            elif os.path.isfile(full) and entry.endswith(".py"):
                modules.append(entry[:-3])
    if not modules:
        sys.stderr.write(f"no importable modules found in wheel: {wheel_path}\\n")
        sys.exit(1)
    sys.path.insert(0, dest_root)
    importlib.invalidate_caches()
    for mod in modules:
        try:
            importlib.import_module(mod)
        except Exception as exc:
            sys.stderr.write(f"smoke import failed for {mod}: {exc}\\n")
            sys.exit(1)
sys.exit(0)
"""


def _make_finding(
    code: str,
    severity: str,
    pointer: str,
    message: str,
    suggestion: str,
) -> Finding:
    """Build a Finding attributed to the py_toolchain unit."""
    return Finding(
        code=code,
        severity=severity,
        unit_id="py_toolchain",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _locate_venv_python(venv_path: str) -> str | None:
    """Locate python or python3 inside a virtualenv bin directory."""
    py_bin = os.path.join(venv_path, "bin", "python")
    if os.path.exists(py_bin):
        return py_bin
    py3_bin = os.path.join(venv_path, "bin", "python3")
    if os.path.exists(py3_bin):
        return py3_bin
    return None


def _has_pip_binary(env_root: pathlib.Path) -> bool:
    """Return True if bin/pip or bin/pip3 exists as a file in env_root."""
    if (env_root / "bin" / "pip").is_file():
        return True
    if (env_root / "bin" / "pip3").is_file():
        return True
    return False


def _has_pip_package(env_root: pathlib.Path) -> bool:
    """Return True if a pip package is installed under env_root site-packages."""
    patterns = (
        "lib/python*/site-packages/pip/__init__.py",
        "lib64/python*/site-packages/pip/__init__.py",
    )
    for pattern in patterns:
        for matched in env_root.glob(pattern):
            if matched.is_file():
                return True
    return False


def _check_pip_available(env_root: pathlib.Path, pointer: str) -> Finding | None:
    """Check via read-only filesystem inspection whether pip exists in env_root."""
    if _has_pip_binary(env_root) or _has_pip_package(env_root):
        return None
    return _make_finding(
        "DOCTOR_VENV_PIP_MISSING",
        "WARNING",
        pointer,
        "pip is not available in target Python environment; KP4 wheel build will fail",
        "recreate target venv with: uv venv --seed --python /usr/bin/python3",
    )


def _check_python_binary(py_path: str, env_root: pathlib.Path) -> tuple[str, tuple[Finding, ...]]:
    """Inspect a Python executable for uv standalone paths and pip availability."""
    real_py = os.path.realpath(py_path)
    findings: list[Finding] = []
    if ".local/share/uv/" in real_py.replace("\\", "/"):
        findings.append(
            _make_finding(
                "DOCTOR_UV_STANDALONE_PYTHON",
                "WARNING",
                real_py,
                "standalone uv CPython fails execvp inside bwrap",
                "recreate target venv with: uv venv --seed --python /usr/bin/python3",
            )
        )
    pip_finding = _check_pip_available(env_root, py_path)
    if pip_finding is not None:
        findings.append(pip_finding)
    return (real_py, tuple(findings))


def _host_home_real() -> str | None:
    """Return the resolved host home directory, or None if unavailable."""
    try:
        return os.path.realpath(str(pathlib.Path.home()))
    except RuntimeError:
        return None


def _exposes_protected_home(resolved: str) -> bool:
    """Return True when resolved equals or is an ancestor of host home or /root."""
    candidate = pathlib.Path(resolved)
    if pathlib.Path("/root").is_relative_to(candidate):
        return True
    home_real = _host_home_real()
    if home_real is not None and pathlib.Path(home_real).is_relative_to(candidate):
        return True
    return False


def _has_bad_raw_path(path_str: str) -> bool:
    """Return True when raw mount path is empty, unexpanded, or contains traversal."""
    if not path_str.strip() or "\x00" in path_str:
        return True
    if path_str.startswith("~"):
        return True
    if path_str.rstrip("/") in ("$HOME", "${HOME}"):
        return True
    return ".." in pathlib.Path(path_str).parts


def _validate_mount_source(path_str: str) -> str:
    """Validate and resolve a read-only mount source path."""
    if _has_bad_raw_path(path_str):
        raise ValueError(f"invalid mount source: {path_str}")
    resolved = os.path.realpath(path_str)
    if _exposes_protected_home(resolved):
        raise ValueError(f"host home root or ancestor forbidden: {path_str}")
    return resolved


def _is_system_path(path: pathlib.Path) -> bool:
    """Return True if path resides under a standard system prefix."""
    for prefix in _SYSTEM_PREFIXES:
        if path.is_relative_to(pathlib.Path(prefix)):
            return True
    return False


def _find_venv_python_symlink(venv_root: pathlib.Path) -> pathlib.Path | None:
    """Return the first symlinked python or python3 binary in venv_root/bin."""
    for name in ("python", "python3"):
        candidate = venv_root / "bin" / name
        if candidate.is_symlink():
            return candidate
    return None


def _build_prefix_mount(prefix: pathlib.Path, resolved_venv: str) -> SupplyMount | None:
    """Build a read-only runtime mount for a non-system base Python prefix."""
    if _is_system_path(prefix):
        return None
    validated = _validate_mount_source(str(prefix))
    if pathlib.Path(validated).is_relative_to(pathlib.Path(resolved_venv)):
        return None
    return SupplyMount(
        kind="runtime",
        source_path=validated,
        target_path=validated,
        read_only=True,
    )


def _resolve_venv_base_prefix_mount(resolved_venv: str) -> SupplyMount | None:
    """Resolve a read-only runtime mount for a venv's non-system base Python."""
    link = _find_venv_python_symlink(pathlib.Path(resolved_venv))
    if link is None:
        return None
    real_py = pathlib.Path(os.path.realpath(str(link)))
    if _is_system_path(real_py):
        return None
    if real_py.parent.name == "bin":
        prefix = real_py.parent.parent
    else:
        prefix = real_py.parent
    return _build_prefix_mount(prefix, resolved_venv)


def _append_venv_mounts(mounts: list[SupplyMount], target_venv: str) -> None:
    """Validate target_venv and append its read-only runtime mounts."""
    resolved_venv = _validate_mount_source(target_venv)
    mounts.append(
        SupplyMount(
            kind="runtime",
            source_path=resolved_venv,
            target_path=resolved_venv,
            read_only=True,
        )
    )
    base_mount = _resolve_venv_base_prefix_mount(resolved_venv)
    if base_mount is not None:
        mounts.append(base_mount)


def _select_python_bin(target_venv: str | None) -> str:
    """Select the Python executable path from target_venv or fallback to python3."""
    if target_venv is not None and target_venv.strip():
        return f"{target_venv.strip().rstrip('/')}/bin/python"
    return "python3"


def _resolve_wheel_out(target_root: str, wheelhouse_dir: str | None) -> str:
    """Resolve the wheel output directory for publish gate steps."""
    _ = target_root
    if wheelhouse_dir is not None and wheelhouse_dir.strip():
        return wheelhouse_dir.strip()
    return ".reharn_wheels"


def _build_wheel_step(
    python_bin: str,
    target_root: str,
    wheelhouse_dir: str | None,
) -> tuple[str, ...]:
    """Construct the pip wheel build step argv."""
    wheel_out = _resolve_wheel_out(target_root, wheelhouse_dir)
    env_prefix = ("/usr/bin/env", "HOME=/tmp", "XDG_CACHE_HOME=/tmp", "XDG_CONFIG_HOME=/tmp")
    pip_args = (python_bin, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation")
    base = env_prefix + pip_args
    if wheelhouse_dir is not None and wheelhouse_dir.strip():
        return base + ("--no-index", "--find-links", wheel_out, "--wheel-dir", wheel_out, target_root)
    return base + ("--wheel-dir", wheel_out, target_root)


def check_python_toolchain(venv_path: str | None) -> tuple[str, tuple[Finding, ...]]:
    """Verify the target Python interpreter, standalone uv path, and pip availability."""
    if venv_path is None or not venv_path.strip():
        return _check_python_binary(sys.executable, pathlib.Path(sys.prefix))
    py_path = _locate_venv_python(venv_path)
    if py_path is None:
        finding = _make_finding(
            "DOCTOR_VENV_MISSING",
            "BLOCKING",
            venv_path,
            "target venv python executable not found",
            "create a virtualenv with uv venv --seed --python /usr/bin/python3",
        )
        return ("missing", (finding,))
    return _check_python_binary(py_path, pathlib.Path(venv_path))


def resolve_python_supply_mounts(
    legacy_root: str,
    target_venv: str | None,
    wheelhouse_dir: str | None,
) -> tuple[SupplyMount, ...]:
    """Declare read-only Python toolchain supply mounts for sandboxed execution."""
    _validate_mount_source(legacy_root)
    mounts: list[SupplyMount] = []
    if target_venv is not None and target_venv.strip():
        _append_venv_mounts(mounts, target_venv)
    if wheelhouse_dir is not None and wheelhouse_dir.strip():
        resolved_wh = _validate_mount_source(wheelhouse_dir)
        mounts.append(
            SupplyMount(
                kind="wheelhouse",
                source_path=resolved_wh,
                target_path="/room/wheelhouse",
                read_only=True,
            )
        )
    return tuple(mounts)


def build_python_check_steps(
    target_root: str,
    target_files: tuple[str, ...],
    target_venv: str | None,
) -> tuple[tuple[str, ...], ...]:
    """Return compile/verify check commands for Python targets (empty; handled by py_static)."""
    _ = (target_root, target_files, target_venv)
    return ()


def build_publish_gate_steps(
    target_root: str,
    surface_tests_dir: str,
    wheelhouse_dir: str | None,
    target_venv: str | None,
    target_policy: TargetPolicy,
) -> tuple[tuple[str, ...], ...]:
    """Build the 3-step KP4 publish verification pipeline for Python packages."""
    python_bin = _select_python_bin(target_venv)
    wheel_out = _resolve_wheel_out(target_root, wheelhouse_dir)
    surface_cmd = (python_bin, "-c", _SURFACE_TEST_STEP_SCRIPT, target_root, surface_tests_dir)
    wheel_cmd = _build_wheel_step(python_bin, target_root, wheelhouse_dir)
    smoke_cmd = (python_bin, "-I", "-c", _WHEEL_SMOKE_STEP_SCRIPT, wheel_out, target_policy.lang)
    return (surface_cmd, wheel_cmd, smoke_cmd)
