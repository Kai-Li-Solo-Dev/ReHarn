# Design Spec: `py_toolchain`

## `unit_preamble`
```python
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
```

## Policy & Coding Constraints
- Pure stdlib only (`stdlib_only = true`); `depends_on = ["ir_core"]`.
- `allowed_meta_imports = ["os", "pathlib", "subprocess", "sys"]` (unit itself does NOT import or call `subprocess` — `check_python_toolchain` uses read-only filesystem inspection only so it never executes untrusted venv binaries, `.pth` files, or `cwd` `pip.py`, and never exposes host env vars).
- Do not use controlled builtins (`open`, `eval`, `exec`, `compile`, `__import__`) at module AST level.
- `allowed_env = []`: NEVER read `os.environ` or `os.getenv`; use `pathlib.Path.home()` for resolving the host home root.
- Zero `ast.IfExp` anywhere in the module (use explicit `if` / `else` statements).
- Every function must satisfy `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
- Load purity (`require_load_purity = true`): no I/O or function calls at module import time.
- Every returned `SupplyMount` MUST have `read_only=True`.

## Helper Functions
- `_make_finding(code: str, severity: str, pointer: str, message: str, suggestion: str) -> Finding`:
  - Construct and return `Finding(code=code, severity=severity, unit_id="py_toolchain", pointer=pointer, message=message, suggestion=suggestion)`.
- `_locate_venv_python(venv_path: str) -> str | None`:
  - Check `os.path.join(venv_path, "bin", "python")` first; if it exists, return it.
  - Otherwise check `os.path.join(venv_path, "bin", "python3")`; if it exists, return it.
  - Otherwise return `None`.
- `_has_pip_binary(env_root: pathlib.Path) -> bool`:
  - Return `True` if `(env_root / "bin" / "pip").is_file()` or `(env_root / "bin" / "pip3").is_file()`.
  - Otherwise return `False`.
- `_has_pip_package(env_root: pathlib.Path) -> bool`:
  - For each pattern in `("lib/python*/site-packages/pip/__init__.py", "lib64/python*/site-packages/pip/__init__.py")`:
    - If any matched path satisfies `p.is_file()`: return `True`.
  - Return `False`.
- `_check_pip_available(env_root: pathlib.Path, pointer: str) -> Finding | None`:
  - Purely read-only filesystem inspection (ZERO subprocess execution):
  - If `_has_pip_binary(env_root)` or `_has_pip_package(env_root)`: return `None`.
  - Otherwise return `_make_finding("DOCTOR_VENV_PIP_MISSING", "WARNING", pointer, "pip is not available in target Python environment; KP4 wheel build will fail", "recreate target venv with: uv venv --seed --python /usr/bin/python3")`.
- `_check_python_binary(py_path: str, env_root: pathlib.Path) -> tuple[str, tuple[Finding, ...]]`:
  - Compute `real_py = os.path.realpath(py_path)`.
  - Initialize `findings: list[Finding] = []`.
  - If `".local/share/uv/" in real_py.replace("\\", "/")`:
    - Append `_make_finding("DOCTOR_UV_STANDALONE_PYTHON", "WARNING", real_py, "standalone uv CPython fails execvp inside bwrap", "recreate target venv with: uv venv --seed --python /usr/bin/python3")`.
  - Call `pip_finding = _check_pip_available(env_root, py_path)`.
  - If `pip_finding is not None`: append `pip_finding`.
  - Return `(real_py, tuple(findings))`.
- `_host_home_real() -> str | None`:
  - Return `os.path.realpath(str(pathlib.Path.home()))`, catching `RuntimeError` and returning `None`.
- `_exposes_protected_home(resolved: str) -> bool`:
  - Compute `candidate = pathlib.Path(resolved)`.
  - Return `True` if `pathlib.Path("/root").is_relative_to(candidate)`.
  - Compute `home_real = _host_home_real()`; return `True` if `home_real is not None` and `pathlib.Path(home_real).is_relative_to(candidate)`.
  - Otherwise return `False`.
- `_has_bad_raw_path(path_str: str) -> bool`:
  - Return `True` if `not path_str.strip()` or `"\x00" in path_str`.
  - Return `True` if `path_str.startswith("~")`.
  - Return `True` if `path_str.rstrip("/") in ("$HOME", "${HOME}")`.
  - Return `".." in pathlib.Path(path_str).parts`.
- `_validate_mount_source(path_str: str) -> str`:
  - If `_has_bad_raw_path(path_str)` is `True`: raise `ValueError(f"invalid mount source: {path_str}")`.
  - Compute `resolved = os.path.realpath(path_str)`.
  - If `_exposes_protected_home(resolved)` is `True`: raise `ValueError(f"host home root or ancestor forbidden: {path_str}")`.
  - Return `resolved`.
- `_is_system_path(path: pathlib.Path) -> bool`:
  - Return `True` if `path.is_relative_to(pathlib.Path(prefix))` for any `prefix` in `_SYSTEM_PREFIXES`; otherwise `False`.
- `_find_venv_python_symlink(venv_root: pathlib.Path) -> pathlib.Path | None`:
  - Inspect `venv_root / "bin" / "python"` and `venv_root / "bin" / "python3"` in order; return the first candidate where `candidate.is_symlink()` is `True`, else `None`.
- `_build_prefix_mount(prefix: pathlib.Path, resolved_venv: str) -> SupplyMount | None`:
  - If `_is_system_path(prefix)` is `True`: return `None`.
  - Validate `validated = _validate_mount_source(str(prefix))` (fail-closed if prefix equals or is an ancestor of `$HOME` or `/root`).
  - If `pathlib.Path(validated).is_relative_to(pathlib.Path(resolved_venv))`: return `None`.
  - Return `SupplyMount(kind="runtime", source_path=validated, target_path=validated, read_only=True)`.
- `_resolve_venv_base_prefix_mount(resolved_venv: str) -> SupplyMount | None`:
  - Call `link = _find_venv_python_symlink(pathlib.Path(resolved_venv))`; if `link is None`, return `None`.
  - Compute `real_py = pathlib.Path(os.path.realpath(str(link)))`.
  - If `_is_system_path(real_py)` is `True`: return `None`.
  - If `real_py.parent.name == "bin"`, set `prefix = real_py.parent.parent`; else set `prefix = real_py.parent`.
  - Return `_build_prefix_mount(prefix, resolved_venv)`.
- `_append_venv_mounts(mounts: list[SupplyMount], target_venv: str) -> None`:
  - Validate `resolved_venv = _validate_mount_source(target_venv)`.
  - Append `SupplyMount(kind="runtime", source_path=resolved_venv, target_path=resolved_venv, read_only=True)`.
  - Call `base_mount = _resolve_venv_base_prefix_mount(resolved_venv)`; if `base_mount is not None`, append `base_mount`.
- `_select_python_bin(target_venv: str | None) -> str`:
  - If `target_venv is not None and target_venv.strip()`: return `f"{target_venv.strip().rstrip('/')}/bin/python"`.
  - Return `"python3"`.
- `_resolve_wheel_out(target_root: str, wheelhouse_dir: str | None) -> str`:
  - `_ = target_root`
  - If `wheelhouse_dir is not None and wheelhouse_dir.strip()`: return `wheelhouse_dir.strip()`.
  - Return `".reharn_wheels"`.
- `_build_wheel_step(python_bin: str, target_root: str, wheelhouse_dir: str | None) -> tuple[str, ...]`:
  - Compute `wheel_out = _resolve_wheel_out(target_root, wheelhouse_dir)`.
  - Prefix with `("/usr/bin/env", "HOME=/tmp", "XDG_CACHE_HOME=/tmp", "XDG_CONFIG_HOME=/tmp", ...)` so `pip 26.3.1+` (`platformdirs` `user_cache_dir` and `user_config_dir`) succeeds under `bwrap --clearenv` using the ephemeral `--tmpfs /tmp` while keeping host `$HOME` 100% hidden.
  - If `wheelhouse_dir is not None and wheelhouse_dir.strip()`:
    - Return `("/usr/bin/env", "HOME=/tmp", "XDG_CACHE_HOME=/tmp", "XDG_CONFIG_HOME=/tmp", python_bin, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--no-index", "--find-links", wheel_out, "--wheel-dir", wheel_out, target_root)`.
  - Return `("/usr/bin/env", "HOME=/tmp", "XDG_CACHE_HOME=/tmp", "XDG_CONFIG_HOME=/tmp", python_bin, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--wheel-dir", wheel_out, target_root)`.

## Public Function Specifications

### `check_python_toolchain`
```python
def check_python_toolchain(venv_path: str | None) -> tuple[str, tuple[Finding, ...]]:
```
- Never spawns a host subprocess (read-only filesystem inspection only).
- If `venv_path is None or not venv_path.strip()`:
  - Inspect `sys.executable` with `pathlib.Path(sys.prefix)` via `_check_python_binary(sys.executable, pathlib.Path(sys.prefix))` and return `(real_py, findings)`.
- Locate `py_path = _locate_venv_python(venv_path)` (checking `bin/python` then `bin/python3`).
- If `py_path is None`:
  - Return `("missing", (_make_finding("DOCTOR_VENV_MISSING", "BLOCKING", venv_path, "target venv python executable not found", "create a virtualenv with uv venv --seed --python /usr/bin/python3"),))`.
- Otherwise return `_check_python_binary(py_path, pathlib.Path(venv_path))` (which resolves `os.path.realpath(py_path)`, emits `WARNING DOCTOR_UV_STANDALONE_PYTHON` if `".local/share/uv/"` is in the normalized resolved path, and emits `WARNING DOCTOR_VENV_PIP_MISSING` suggesting `uv venv --seed --python /usr/bin/python3` if neither `bin/pip`/`bin/pip3` nor `lib*/python*/site-packages/pip/__init__.py` exists).

### `resolve_python_supply_mounts`
```python
def resolve_python_supply_mounts(legacy_root: str, target_venv: str | None, wheelhouse_dir: str | None) -> tuple[SupplyMount, ...]:
```
- Validate `legacy_root` via `_validate_mount_source(legacy_root)` (fails closed on bad/escaping paths without duplicating `mount_builder`'s `legacy_ro` `/room/legacy` mount).
- Initialize `mounts: list[SupplyMount] = []`.
- If `target_venv is not None and target_venv.strip()`:
  - Call `_append_venv_mounts(mounts, target_venv)` (adds read-only `runtime` mount for `resolved_venv -> resolved_venv`, plus read-only `runtime` mount for resolved non-system base Python prefix outside `resolved_venv`, rejecting any home-root/root escape).
- If `wheelhouse_dir is not None and wheelhouse_dir.strip()`:
  - Validate `resolved_wh = _validate_mount_source(wheelhouse_dir)`.
  - Append `SupplyMount(kind="wheelhouse", source_path=resolved_wh, target_path="/room/wheelhouse", read_only=True)`.
- Return `tuple(mounts)`. Every returned `SupplyMount` has `read_only=True`.

### `build_python_check_steps`
```python
def build_python_check_steps(target_root: str, target_files: tuple[str, ...], target_venv: str | None) -> tuple[tuple[str, ...], ...]:
```
- Python static/AST/complexity verification is performed by `py_static`; no separate compiler check command is required.
- Ignore `(target_root, target_files, target_venv)` and return `()`.

### `build_publish_gate_steps`
```python
def build_publish_gate_steps(target_root: str, surface_tests_dir: str, wheelhouse_dir: str | None, target_venv: str | None, target_policy: TargetPolicy) -> tuple[tuple[str, ...], ...]:
```
- Preserves the exact 0.4.4 signature and 3-step publish gate behavior moved from `py_zone_probe`:
  1. `python_bin = _select_python_bin(target_venv)`
  2. `wheel_out = _resolve_wheel_out(target_root, wheelhouse_dir)`
  3. `surface_cmd = (python_bin, "-c", _SURFACE_TEST_STEP_SCRIPT, target_root, surface_tests_dir)`
  4. `wheel_cmd = _build_wheel_step(python_bin, target_root, wheelhouse_dir)`
  5. `smoke_cmd = (python_bin, "-I", "-c", _WHEEL_SMOKE_STEP_SCRIPT, wheel_out, target_policy.lang)`
- Return `(surface_cmd, wheel_cmd, smoke_cmd)`.
