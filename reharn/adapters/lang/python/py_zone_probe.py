from __future__ import annotations

import hmac
import json
import secrets

from reharn.core.ir_core import (
    ExecutionChain,
    ProbeTrace,
    SpotTable,
    TargetPolicy,
)

_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "dist",
        ".reharn",
        ".tox",
        ".nox",
        ".pytest_cache",
        "node_modules",
    }
)
_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "__init__.py"})
_VALID_FAULT_ORIGINS: frozenset[str] = frozenset(
    {"none", "unit_under_test", "blind_test_bug", "environment_error"}
)

_ZONE_RUNNER_SCRIPT = """
import importlib.util
import io
import json
import os
import sys
import threading
import traceback
import types
import unittest
import unittest.mock


def _norm_rel(path):
    p = path.replace("\\\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _strip_src(rel):
    if rel.startswith("src/"):
        return rel[4:]
    return rel


def _is_cut(target, cut_modules):
    if not isinstance(target, str) or not target:
        return False
    for mod in cut_modules:
        if target == mod or target.startswith(mod + "."):
            return True
    return False


def _obj_module(obj):
    if isinstance(obj, types.ModuleType):
        return getattr(obj, "__name__", "")
    mod = getattr(obj, "__module__", "")
    if isinstance(mod, str) and mod:
        return mod
    cls = getattr(obj, "__class__", None)
    return getattr(cls, "__module__", "")


def _write_fd3(payload):
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    sent = 0
    while sent < len(raw):
        written = os.write(3, raw[sent:])
        if written <= 0:
            break
        sent += written


def _setup_sys_path(abs_root):
    if abs_root not in sys.path:
        sys.path.insert(0, abs_root)
    src_dir = os.path.join(abs_root, "src")
    if os.path.isdir(src_dir):
        if src_dir in sys.path:
            sys.path.remove(src_dir)
        sys.path.insert(0, src_dir)


def _has_duplicate_basenames(resolved_paths):
    seen = set()
    for path in resolved_paths:
        norm = path.replace("\\\\", "/").rstrip("/")
        name = os.path.basename(norm)
        if name in seen:
            return True
        seen.add(name)
    return False


def _append_test_dirs(resolved_paths, abs_root):
    seen = set()
    for path in resolved_paths:
        if os.path.isdir(path):
            parent = os.path.abspath(path)
        else:
            parent = os.path.abspath(os.path.dirname(path) or abs_root)
        if parent not in seen:
            seen.add(parent)
            if parent not in sys.path:
                sys.path.append(parent)


def _build_spot_index(spots, abs_root):
    index = {}
    for entry in spots:
        sid, fpath, _line, sym = entry[0], entry[1], entry[2], entry[3]
        if not isinstance(fpath, str) or not isinstance(sym, str):
            continue
        if os.path.isabs(fpath):
            try:
                rel = _norm_rel(os.path.relpath(os.path.abspath(fpath), abs_root))
            except ValueError:
                rel = _norm_rel(fpath)
        else:
            rel = _norm_rel(fpath)
        index[(rel, sym)] = sid
        stripped = _strip_src(rel)
        if stripped != rel:
            index[(stripped, sym)] = sid
    return index


def _install_mock_guard(cut_modules, mock_flag):
    orig_patch = unittest.mock.patch
    orig_obj = orig_patch.object

    def _wrapped_patch(target, *args, **kwargs):
        if _is_cut(target, cut_modules):
            mock_flag[0] = True
        return orig_patch(target, *args, **kwargs)

    def _wrapped_obj(target, attribute, *args, **kwargs):
        if _is_cut(_obj_module(target), cut_modules):
            mock_flag[0] = True
        return orig_obj(target, attribute, *args, **kwargs)

    _wrapped_patch.object = _wrapped_obj
    for attr in ("dict", "multiple", "stopall", "TEST_PREFIX"):
        if hasattr(orig_patch, attr):
            setattr(_wrapped_patch, attr, getattr(orig_patch, attr))
    unittest.mock.patch = _wrapped_patch
    return orig_patch, orig_obj


def _make_tracer(spot_index, abs_root, current_ep, hit_spots, hit_seen, chain_map, chain_order, trace_lock):
    sep_root = abs_root if abs_root.endswith(os.sep) else abs_root + os.sep

    def _trace(frame, event, _arg):
        if event != "call":
            return None
        filename = frame.f_code.co_filename
        if not filename or filename.startswith("<"):
            return None
        if not os.path.isabs(filename):
            filename = os.path.abspath(filename)
        if not filename.startswith(sep_root):
            return None
        rel = filename[len(sep_root):].replace("\\\\", "/")
        fn = frame.f_code.co_name
        sid = spot_index.get((rel, fn))
        if sid is None and rel.startswith("src/"):
            sid = spot_index.get((rel[4:], fn))
        if sid is None:
            return None
        with trace_lock:
            if sid not in hit_seen:
                hit_seen.add(sid)
                hit_spots.append(sid)
            ep = current_ep[0]
            if ep not in chain_map:
                chain_map[ep] = []
                chain_order.append(ep)
            ep_spots = chain_map[ep]
            if not ep_spots or ep_spots[-1] != sid:
                ep_spots.append(sid)
        return None

    return _trace


def _run_with_pytest(pytest_mod, resolved_paths, current_ep, use_importlib):
    class _ReharnPlugin:
        def __init__(self):
            self.passed = 0
            self.failed = 0
            self.errors = 0
            self.collect_errors = 0
            self.cats = []

        def _add_cat(self, cat):
            if cat not in self.cats:
                self.cats.append(cat)

        def pytest_runtest_logstart(self, nodeid, location):
            current_ep[0] = str(nodeid)

        def pytest_runtest_logreport(self, report):
            if report.when == "call":
                if report.passed:
                    self.passed += 1
                elif report.failed:
                    self.failed += 1
                    self._add_cat("assertion_failure")
            elif report.when in ("setup", "teardown") and report.failed:
                self.errors += 1
                self._add_cat(f"{report.when}_error")

        def pytest_collectreport(self, report):
            if report.failed:
                self.collect_errors += 1
                self._add_cat("collection_error")

    plugin = _ReharnPlugin()
    args = ["-q", "--tb=short", "-p", "no:cacheprovider", "-o", "addopts="]
    if use_importlib:
        args.append("--import-mode=importlib")
    args = args + resolved_paths
    rc = int(pytest_mod.main(args, plugins=[plugin]))
    passed = plugin.passed
    failed = plugin.failed + plugin.errors + plugin.collect_errors
    cats = list(plugin.cats)
    if rc == 0 and failed == 0:
        origin = "none"
    elif rc in (3, 4):
        origin = "environment_error"
        if "pytest_internal_error" not in cats:
            cats.append("pytest_internal_error")
    elif plugin.collect_errors > 0:
        origin = "blind_test_bug"
    elif plugin.failed > 0 or plugin.errors > 0:
        origin = "unit_under_test"
    elif rc == 5:
        origin = "environment_error"
        if "no_tests_collected" not in cats:
            cats.append("no_tests_collected")
    else:
        origin = "environment_error"
    return rc, passed, failed, cats, origin


def _safe_module_stem(path):
    stem = os.path.splitext(os.path.basename(path))[0]
    chars = []
    for ch in stem:
        if ch.isalnum() or ch == "_":
            chars.append(ch)
        else:
            chars.append("_")
    return "".join(chars) or "mod"


def _run_with_unittest(resolved_paths, abs_root, current_ep):
    class _ReharnResult(unittest.TestResult):
        def startTest(self, test):
            current_ep[0] = test.id()
            super().startTest(test)

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    load_errors = 0
    cats = []
    for idx, path in enumerate(resolved_paths):
        if not os.path.exists(path):
            load_errors += 1
            sys.stderr.write(f"ERROR: test path not found: {path}\\n")
            if "collection_error" not in cats:
                cats.append("collection_error")
            continue
        if os.path.isdir(path):
            try:
                suite.addTests(loader.discover(start_dir=path))
            except unittest.SkipTest as exc:
                sys.stderr.write(f"SKIPPED: {path}: {exc}\\n")
            except Exception:
                load_errors += 1
                sys.stderr.write(f"ERROR: failed to discover {path}\\n{traceback.format_exc()}\\n")
                if "collection_error" not in cats:
                    cats.append("collection_error")
            continue
        parent_dir = os.path.abspath(os.path.dirname(path) or abs_root)
        if parent_dir not in sys.path:
            sys.path.append(parent_dir)
        mod_name = f"_reharn_ut_{idx}_{_safe_module_stem(path)}"
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            load_errors += 1
            sys.stderr.write(f"ERROR: cannot load test module spec: {path}\\n")
            if "collection_error" not in cats:
                cats.append("collection_error")
            continue
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        try:
            spec.loader.exec_module(mod)
            suite.addTests(loader.loadTestsFromModule(mod))
        except unittest.SkipTest as exc:
            sys.modules.pop(mod_name, None)
            sys.stderr.write(f"SKIPPED: {path}: {exc}\\n")
        except Exception:
            sys.modules.pop(mod_name, None)
            load_errors += 1
            sys.stderr.write(f"ERROR: failed to load {path}\\n{traceback.format_exc()}\\n")
            if "collection_error" not in cats:
                cats.append("collection_error")
    runner = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0, resultclass=_ReharnResult)
    result = runner.run(suite)
    has_failed_test = False
    for test, _tb in result.errors:
        if "_FailedTest" in test.__class__.__name__:
            has_failed_test = True
    for test, tb in result.failures:
        sys.stderr.write(f"FAIL: {test.id()}\\n{tb}\\n")
    for test, tb in result.errors:
        sys.stderr.write(f"ERROR: {test.id()}\\n{tb}\\n")
    for test in result.unexpectedSuccesses:
        sys.stderr.write(f"UNEXPECTED SUCCESS: {test.id()}\\n")
    if result.failures and "failure" not in cats:
        cats.append("failure")
    if result.errors and "error" not in cats:
        cats.append("error")
    if result.unexpectedSuccesses and "unexpected_success" not in cats:
        cats.append("unexpected_success")
    if has_failed_test and "collection_error" not in cats:
        cats.append("collection_error")
    failed = (
        len(result.failures)
        + len(result.errors)
        + len(result.unexpectedSuccesses)
        + load_errors
    )
    passed = max(
        0,
        result.testsRun
        - len(result.failures)
        - len(result.errors)
        - len(result.skipped)
        - len(result.unexpectedSuccesses),
    )
    if failed == 0 and result.testsRun == 0:
        origin = "environment_error"
        rc = 1
        if "no_tests_collected" not in cats:
            cats.append("no_tests_collected")
    elif failed == 0 and result.wasSuccessful():
        origin = "none"
        rc = 0
    elif load_errors > 0 or has_failed_test:
        origin = "blind_test_bug"
        rc = 1
    else:
        origin = "unit_under_test"
        rc = 1
    return rc, passed, failed, cats, origin


def _main():
    payload = {
        "nonce": "",
        "exit_code": 1,
        "cases_passed": 0,
        "cases_failed": 0,
        "failure_categories": ["environment_error"],
        "fault_origin": "environment_error",
        "chains": [],
        "hit_spots": [],
        "internal_mock": False,
    }
    mock_flag = [False]
    hit_spots = []
    hit_seen = set()
    chain_map = {}
    chain_order = []
    current_ep = ["<suite>"]
    trace_lock = threading.Lock()
    orig_patch = None
    orig_obj = None
    exit_code = 1
    try:
        cfg = json.loads(sys.stdin.read())
        nonce = cfg.get("probe_nonce", "")
        payload["nonce"] = nonce
        test_runner = cfg.get("test_runner", "auto")
        if not isinstance(test_runner, str) or test_runner not in ("auto", "pytest", "unittest"):
            sys.stderr.write(f"invalid test_runner: {test_runner!r}\\n")
            rc, passed, failed, cats, origin = (
                2,
                0,
                0,
                ["invalid_test_runner"],
                "environment_error",
            )
        else:
            abs_root = os.path.abspath(cfg["repo_root"])
            _setup_sys_path(abs_root)
            cut_modules = tuple(cfg.get("cut_modules", ()))
            spot_index = _build_spot_index(cfg.get("spots", ()), abs_root)
            orig_patch, orig_obj = _install_mock_guard(cut_modules, mock_flag)
            resolved_paths = []
            for tp in cfg.get("test_paths", ()):
                if os.path.isabs(tp):
                    resolved_paths.append(tp)
                else:
                    resolved_paths.append(os.path.join(abs_root, tp))
            if not resolved_paths:
                rc, passed, failed, cats, origin = 0, 0, 0, [], "none"
            else:
                use_importlib = _has_duplicate_basenames(resolved_paths)
                if use_importlib:
                    _append_test_dirs(resolved_paths, abs_root)
                _pytest_mod = None
                if test_runner in ("auto", "pytest"):
                    try:
                        import pytest as _pytest_mod
                    except ImportError:
                        _pytest_mod = None
                if test_runner == "pytest" and _pytest_mod is None:
                    sys.stderr.write("pytest is not installed in target environment\\n")
                    rc, passed, failed, cats, origin = (
                        2,
                        0,
                        0,
                        ["pytest_unavailable"],
                        "environment_error",
                    )
                else:
                    tracer = _make_tracer(
                        spot_index,
                        abs_root,
                        current_ep,
                        hit_spots,
                        hit_seen,
                        chain_map,
                        chain_order,
                        trace_lock,
                    )
                    sys.settrace(tracer)
                    threading.settrace(tracer)
                    try:
                        if test_runner == "unittest" or _pytest_mod is None:
                            rc, passed, failed, cats, origin = _run_with_unittest(
                                resolved_paths, abs_root, current_ep
                            )
                        else:
                            rc, passed, failed, cats, origin = _run_with_pytest(
                                _pytest_mod, resolved_paths, current_ep, use_importlib
                            )
                    finally:
                        threading.settrace(None)
                        sys.settrace(None)
        exit_code = rc
        payload["exit_code"] = rc
        payload["cases_passed"] = passed
        payload["cases_failed"] = failed
        payload["failure_categories"] = cats
        payload["fault_origin"] = origin
    except Exception:
        exit_code = 1
        payload["exit_code"] = 1
        payload["failure_categories"] = ["environment_error"]
        payload["fault_origin"] = "environment_error"
    finally:
        if orig_patch is not None:
            orig_patch.object = orig_obj
            unittest.mock.patch = orig_patch
        chains = []
        for ep in chain_order:
            if chain_map[ep]:
                chains.append({
                    "chain_id": f"c{len(chains)}",
                    "entrypoint": ep,
                    "ordered_spots": chain_map[ep],
                })
        payload["chains"] = chains
        payload["hit_spots"] = hit_spots
        payload["internal_mock"] = mock_flag[0]
        try:
            _write_fd3(payload)
        except OSError:
            exit_code = 1
    sys.exit(exit_code)


_main()
"""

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


def _has_excluded_dir(parts: list[str]) -> bool:
    for segment in parts[:-1]:
        if segment in _EXCLUDED_DIRS:
            return True
    return False


def _is_test_filename(name: str) -> bool:
    if not name.endswith(".py"):
        return False
    if name in _EXCLUDED_NAMES:
        return False
    return name.startswith("test_") or name.endswith("_test.py")


def discover_legacy_tests(repo_files: tuple[str, ...]) -> tuple[str, ...]:
    matched: set[str] = set()
    for path in repo_files:
        parts = path.replace("\\", "/").split("/")
        if _has_excluded_dir(parts):
            continue
        if _is_test_filename(parts[-1]):
            matched.add(path)
    return tuple(sorted(matched))


def _select_python_bin(target_venv: str | None) -> str:
    if target_venv is not None and target_venv.strip():
        return f"{target_venv.strip().rstrip('/')}/bin/python"
    return "python3"


def _resolve_nonce(probe_nonce: str) -> str:
    if not probe_nonce.strip():
        return secrets.token_hex(16)
    return probe_nonce


def build_zone_pytest_invocation(
    repo_root: str,
    test_paths: tuple[str, ...],
    spot_table: SpotTable,
    cut_modules: tuple[str, ...],
    probe_nonce: str,
    target_venv: str | None,
) -> tuple[tuple[str, ...], bytes]:
    python_bin = _select_python_bin(target_venv)
    nonce = _resolve_nonce(probe_nonce)
    spots = [[sid, fpath, line, sym] for sid, fpath, line, sym in spot_table.spots]
    payload = {
        "repo_root": repo_root,
        "test_paths": list(test_paths),
        "spots": spots,
        "cut_modules": list(cut_modules),
        "probe_nonce": nonce,
    }
    stdin_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    argv = (python_bin, "-I", "-B", "-c", _ZONE_RUNNER_SCRIPT)
    return (argv, stdin_bytes)


def _env_error_trace(expected_nonce: str, exit_code: int, category: str) -> ProbeTrace:
    return ProbeTrace(
        nonce=expected_nonce,
        exit_code=exit_code,
        cases_passed=0,
        cases_failed=0,
        failure_categories=(category,),
        fault_origin="environment_error",
        chains=(),
        hit_spots=(),
        internal_mock=False,
    )


def _decode_fd_json(fd_bytes: bytes) -> dict[str, object] | None:
    try:
        data = json.loads(fd_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def _parse_non_neg_int(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int) and value >= 0:
        return value
    return 0


def _parse_exit_code(value: object, fallback: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return fallback


def _parse_str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    items: list[str] = []
    for entry in value:
        if isinstance(entry, str):
            items.append(entry)
    return tuple(items)


def _parse_chain_entry(item: object) -> ExecutionChain | None:
    if not isinstance(item, dict):
        return None
    chain_id = item.get("chain_id")
    entrypoint = item.get("entrypoint")
    spots = _parse_str_tuple(item.get("ordered_spots"))
    if not isinstance(chain_id, str) or not isinstance(entrypoint, str):
        return None
    return ExecutionChain(chain_id=chain_id, entrypoint=entrypoint, ordered_spots=spots)


def _parse_chains(value: object) -> tuple[ExecutionChain, ...]:
    if not isinstance(value, list):
        return ()
    chains: list[ExecutionChain] = []
    for entry in value:
        parsed = _parse_chain_entry(entry)
        if parsed is not None:
            chains.append(parsed)
    return tuple(chains)


def _parse_fault_origin(value: object) -> str:
    if isinstance(value, str) and value in _VALID_FAULT_ORIGINS:
        return value
    return "environment_error"


def _build_verified_trace(
    actual_nonce: str,
    data: dict[str, object],
    exit_code: int,
) -> ProbeTrace:
    return ProbeTrace(
        nonce=actual_nonce,
        exit_code=_parse_exit_code(data.get("exit_code"), exit_code),
        cases_passed=_parse_non_neg_int(data.get("cases_passed")),
        cases_failed=_parse_non_neg_int(data.get("cases_failed")),
        failure_categories=_parse_str_tuple(data.get("failure_categories")),
        fault_origin=_parse_fault_origin(data.get("fault_origin")),
        chains=_parse_chains(data.get("chains")),
        hit_spots=_parse_str_tuple(data.get("hit_spots")),
        internal_mock=data.get("internal_mock") is True,
    )


def _has_valid_nonce(expected_nonce: str) -> bool:
    if not expected_nonce or not expected_nonce.strip():
        return False
    return True


def _verify_nonce(actual_nonce: object, expected_nonce: str) -> str | None:
    if not isinstance(actual_nonce, str):
        return None
    actual_bytes = actual_nonce.encode("utf-8", "surrogatepass")
    expected_bytes = expected_nonce.encode("utf-8", "surrogatepass")
    if not hmac.compare_digest(actual_bytes, expected_bytes):
        return None
    return actual_nonce


def parse_verified_fd_trace(
    fd_bytes: bytes,
    expected_nonce: str,
    exit_code: int,
) -> ProbeTrace:
    if not fd_bytes:
        return _env_error_trace(expected_nonce, exit_code, "missing_fd_trace")
    if not _has_valid_nonce(expected_nonce):
        return _env_error_trace(expected_nonce, exit_code, "missing_nonce")
    data = _decode_fd_json(fd_bytes)
    if data is None:
        return _env_error_trace(expected_nonce, exit_code, "malformed_fd_trace")
    verified_nonce = _verify_nonce(data.get("nonce"), expected_nonce)
    if verified_nonce is None:
        return _env_error_trace(expected_nonce, exit_code, "nonce_mismatch")
    return _build_verified_trace(verified_nonce, data, exit_code)


def _resolve_wheel_out(target_root: str, wheelhouse_dir: str | None) -> str:
    if wheelhouse_dir is not None and wheelhouse_dir.strip():
        return wheelhouse_dir.strip()
    return ".reharn_wheels"


def _build_wheel_step(
    python_bin: str,
    target_root: str,
    wheelhouse_dir: str | None,
) -> tuple[str, ...]:
    wheel_out = _resolve_wheel_out(target_root, wheelhouse_dir)
    if wheelhouse_dir is not None and wheelhouse_dir.strip():
        return (
            python_bin, "-m", "pip", "wheel", "--no-deps",
            "--no-build-isolation", "--no-index", "--find-links", wheel_out,
            "--wheel-dir", wheel_out, target_root,
        )
    return (
        python_bin, "-m", "pip", "wheel", "--no-deps",
        "--no-build-isolation", "--wheel-dir", wheel_out, target_root,
    )


def build_publish_gate_steps(
    target_root: str,
    surface_tests_dir: str,
    wheelhouse_dir: str | None,
    target_venv: str | None,
    target_policy: TargetPolicy,
) -> tuple[tuple[str, ...], ...]:
    python_bin = _select_python_bin(target_venv)
    wheel_out = _resolve_wheel_out(target_root, wheelhouse_dir)
    surface_cmd = (python_bin, "-c", _SURFACE_TEST_STEP_SCRIPT, target_root, surface_tests_dir)
    wheel_cmd = _build_wheel_step(python_bin, target_root, wheelhouse_dir)
    smoke_cmd = (python_bin, "-I", "-c", _WHEEL_SMOKE_STEP_SCRIPT, wheel_out, target_policy.lang)
    return (surface_cmd, wheel_cmd, smoke_cmd)
