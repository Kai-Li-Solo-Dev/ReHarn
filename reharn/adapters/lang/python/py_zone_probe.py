from __future__ import annotations

import configparser
import hmac
import json
import secrets
import tomllib

from reharn.core.ir_core import (
    ExecutionChain,
    ProbeTrace,
    SpotTable,
    TestDiscoveryPlan,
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
_DOCTEST_EXCLUDED_NAMES: frozenset[str] = frozenset({"conftest.py", "setup.py"})
_PYTEST_CONFIG_NAMES: frozenset[str] = frozenset(
    {"pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"}
)
_VALID_FAULT_ORIGINS: frozenset[str] = frozenset(
    {"none", "unit_under_test", "blind_test_bug", "environment_error"}
)

_ZONE_CHILD_SCRIPT = """
import doctest
import importlib
import importlib.util
import io
import json
import os
import signal
import struct
import sys
import threading
import traceback
import types
import unittest
import unittest.mock

_MAX_FRAME_BYTES = 4 * 1024 * 1024
_SANDBOX_ENV_PATTERNS = (
    "could not determine home directory",
    "can't determine home directory",
    "cannot determine home directory",
    "home directory is not set",
    "read-only file system",
    "errno 30",
    "sandbox permission",
    "permission denied: '/home",
    "permission denied: '/root",
    "permission denied: '/etc",
    "permission denied: '/usr",
)


def _norm_rel(path):
    p = path.replace("\\\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _strip_src(rel):
    if rel.startswith("src/"):
        return rel[4:]
    return rel


def _is_sandbox_env_error(text):
    if not text:
        return False
    low = str(text).lower()
    for pat in _SANDBOX_ENV_PATTERNS:
        if pat in low:
            return True
    return False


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


def _write_framed_raw(pipe_fd, raw):
    frame = struct.pack(">I", len(raw)) + raw
    sent = 0
    while sent < len(frame):
        written = os.write(pipe_fd, frame[sent:])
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
    parsed = []
    counts = {}
    for spot_idx, entry in enumerate(spots):
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        sid, fpath, line, sym = entry[0], entry[1], entry[2], entry[3]
        if not isinstance(fpath, str) or not isinstance(sym, str):
            continue
        if os.path.isabs(fpath):
            try:
                rel = _norm_rel(os.path.relpath(os.path.abspath(fpath), abs_root))
            except ValueError:
                rel = _norm_rel(fpath)
        else:
            rel = _norm_rel(fpath)
        stripped = _strip_src(rel)
        key = (rel, sym)
        counts[key] = counts.get(key, 0) + 1
        parsed.append((spot_idx, sid, rel, stripped, line, sym))
    unique_index = {}
    line_index = {}
    for spot_idx, sid, rel, stripped, line, sym in parsed:
        valid_line = isinstance(line, int) and not isinstance(line, bool)
        has_line_tag = (
            isinstance(sid, str) and valid_line and sid.endswith(f":L{line}")
        )
        is_disambig = counts.get((rel, sym), 0) > 1 or has_line_tag
        if is_disambig and valid_line:
            line_index[(rel, sym, line)] = spot_idx
            if stripped != rel:
                line_index[(stripped, sym, line)] = spot_idx
        elif not is_disambig:
            unique_index[(rel, sym)] = spot_idx
            if stripped != rel:
                unique_index[(stripped, sym)] = spot_idx
    return unique_index, line_index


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


def _make_tracer(
    unique_index,
    line_index,
    abs_root,
    trace_mode,
    current_ep,
    hit_spots,
    hit_seen,
    chain_map,
    chain_seen,
    chain_order,
    trace_lock,
):
    sep_root = abs_root
    if not sep_root.endswith(os.sep):
        sep_root = sep_root + os.sep
    compact = trace_mode == "compact_hits"
    seen_codes = set()

    def _trace(frame, event, _arg):
        if event != "call":
            return None
        code = frame.f_code
        qual = getattr(code, "co_qualname", None) or code.co_name
        lineno = code.co_firstlineno
        filename = code.co_filename
        if compact:
            code_key = (filename, qual, lineno)
            if code_key in seen_codes:
                return None
            seen_codes.add(code_key)
        if not filename or filename.startswith("<"):
            return None
        if not os.path.isabs(filename):
            filename = os.path.abspath(filename)
        if not filename.startswith(sep_root):
            return None
        rel = filename[len(sep_root):].replace("\\\\", "/")
        spot_idx = line_index.get((rel, qual, lineno))
        if spot_idx is None and rel.startswith("src/"):
            spot_idx = line_index.get((rel[4:], qual, lineno))
        if spot_idx is None:
            spot_idx = unique_index.get((rel, qual))
        if spot_idx is None and rel.startswith("src/"):
            spot_idx = unique_index.get((rel[4:], qual))
        if spot_idx is None:
            return None
        with trace_lock:
            if spot_idx not in hit_seen:
                hit_seen.add(spot_idx)
                hit_spots.append(spot_idx)
            if not compact:
                ep = current_ep[0]
                ep_seen = chain_seen.get(ep)
                if ep_seen is None:
                    ep_seen = set()
                    chain_seen[ep] = ep_seen
                    chain_map[ep] = []
                    chain_order.append(ep)
                if spot_idx not in ep_seen:
                    ep_seen.add(spot_idx)
                    chain_map[ep].append(spot_idx)
        return None

    return _trace


def _run_with_pytest(pytest_mod, combined_targets, extra_args, current_ep, use_importlib):
    class _ReharnPlugin:
        def __init__(self):
            self.passed = 0
            self.failed = 0
            self.errors = 0
            self.collect_errors = 0
            self.sandbox_env_error = False
            self.cats = []

        def _add_cat(self, cat):
            if cat not in self.cats:
                self.cats.append(cat)

        def _check_sandbox_err(self, report):
            text = getattr(report, "longreprtext", None)
            if not text:
                text = getattr(report, "longrepr", None)
            if _is_sandbox_env_error(text):
                self.sandbox_env_error = True
                self._add_cat("sandbox_env_error")

        def pytest_runtest_logstart(self, nodeid, location):
            current_ep[0] = str(nodeid)

        def pytest_runtest_logreport(self, report):
            if report.when == "call":
                if report.passed:
                    self.passed += 1
                elif report.failed:
                    self.failed += 1
                    self._add_cat("assertion_failure")
                    self._check_sandbox_err(report)
            elif report.when in ("setup", "teardown") and report.failed:
                self.errors += 1
                self._add_cat(f"{report.when}_error")
                self._check_sandbox_err(report)

        def pytest_collectreport(self, report):
            if report.failed:
                self.collect_errors += 1
                self._add_cat("collection_error")
                self._check_sandbox_err(report)

    plugin = _ReharnPlugin()
    args = ["-q", "--tb=short", "-p", "no:cacheprovider", "-o", "addopts="]
    for ea in extra_args:
        if ea not in args:
            args.append(ea)
    if use_importlib and "--import-mode=importlib" not in args:
        args.append("--import-mode=importlib")
    args = args + combined_targets
    rc = int(pytest_mod.main(args, plugins=[plugin]))
    passed = plugin.passed
    failed = plugin.failed + plugin.errors + plugin.collect_errors
    cats = list(plugin.cats)
    if rc == 0 and failed == 0:
        origin = "none"
    elif plugin.sandbox_env_error:
        origin = "environment_error"
        if "sandbox_env_error" not in cats:
            cats.append("sandbox_env_error")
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


def _module_name_for_path(path, abs_root):
    try:
        rel = os.path.relpath(os.path.abspath(path), abs_root).replace("\\\\", "/")
    except ValueError:
        return None
    if rel.startswith(".."):
        return None
    if rel.startswith("src/"):
        rel = rel[4:]
    if not rel.endswith(".py"):
        return None
    stem = rel[:-3]
    if stem.endswith("/__init__"):
        stem = stem[:-9]
    parts = [p for p in stem.split("/") if p]
    if not parts:
        return None
    for part in parts:
        if not part.isidentifier():
            return None
    return ".".join(parts)


def _load_doctest_suites(suite, resolved_doctest_paths, abs_root):
    for idx, dpath in enumerate(resolved_doctest_paths):
        if not os.path.isfile(dpath):
            continue
        mod = None
        mod_name = _module_name_for_path(dpath, abs_root)
        if mod_name:
            try:
                mod = importlib.import_module(mod_name)
            except Exception:
                mod = None
        if mod is None:
            fallback_name = f"_reharn_dt_{idx}_{_safe_module_stem(dpath)}"
            spec = importlib.util.spec_from_file_location(fallback_name, dpath)
            if spec is not None and spec.loader is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules[fallback_name] = mod
                try:
                    spec.loader.exec_module(mod)
                except Exception:
                    sys.modules.pop(fallback_name, None)
                    mod = None
        if mod is not None:
            try:
                suite.addTests(doctest.DocTestSuite(mod))
            except ValueError:
                pass


def _run_with_unittest(resolved_paths, resolved_doctest_paths, extra_args, abs_root, current_ep):
    class _ReharnResult(unittest.TestResult):
        def startTest(self, test):
            current_ep[0] = test.id()
            super().startTest(test)

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    load_errors = 0
    sandbox_env_error = False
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
                tb = traceback.format_exc()
                if _is_sandbox_env_error(tb):
                    sandbox_env_error = True
                load_errors += 1
                sys.stderr.write(f"ERROR: failed to discover {path}\\n{tb}\\n")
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
            tb = traceback.format_exc()
            if _is_sandbox_env_error(tb):
                sandbox_env_error = True
            load_errors += 1
            sys.stderr.write(f"ERROR: failed to load {path}\\n{tb}\\n")
            if "collection_error" not in cats:
                cats.append("collection_error")
    if "--doctest-modules" in extra_args and resolved_doctest_paths:
        _load_doctest_suites(suite, resolved_doctest_paths, abs_root)
    runner = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0, resultclass=_ReharnResult)
    result = runner.run(suite)
    has_failed_test = False
    for test, _tb in result.errors:
        if "_FailedTest" in test.__class__.__name__:
            has_failed_test = True
    for test, tb in result.failures:
        if _is_sandbox_env_error(tb):
            sandbox_env_error = True
        sys.stderr.write(f"FAIL: {test.id()}\\n{tb}\\n")
    for test, tb in result.errors:
        if _is_sandbox_env_error(tb):
            sandbox_env_error = True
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
    if sandbox_env_error and "sandbox_env_error" not in cats:
        cats.append("sandbox_env_error")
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
    elif sandbox_env_error:
        origin = "environment_error"
        rc = 1
    elif load_errors > 0 or has_failed_test:
        origin = "blind_test_bug"
        rc = 1
    else:
        origin = "unit_under_test"
        rc = 1
    return rc, passed, failed, cats, origin


def _child_main():
    payload = {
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
    chain_seen = {}
    chain_order = []
    current_ep = ["<suite>"]
    trace_lock = threading.Lock()
    flushed = [False]
    owner_pid = os.getpid()
    orig_patch = None
    orig_obj = None
    pipe_fd = None
    trace_mode = "full_chains"
    exit_code = 1

    def _on_sigterm(_signum, _frame):
        if os.getpid() != owner_pid:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            try:
                os.kill(os.getpid(), signal.SIGTERM)
            except OSError:
                pass
            os._exit(143)
        if flushed[0]:
            return
        flushed[0] = True
        partial_hits = list(hit_spots)
        partial_chains = []
        if partial_hits:
            partial_chains = [{
                "chain_id": "c0",
                "entrypoint": "<timeout_partial>",
                "ordered_spots": partial_hits,
            }]
        timeout_payload = {
            "exit_code": 124,
            "cases_passed": 0,
            "cases_failed": 0,
            "failure_categories": ["timeout"],
            "fault_origin": "environment_error",
            "chains": partial_chains,
            "hit_spots": partial_hits,
            "internal_mock": mock_flag[0],
        }
        try:
            raw = json.dumps(timeout_payload, sort_keys=True).encode("utf-8")
            _write_framed_raw(pipe_fd, raw)
        except Exception:
            pass
        try:
            os.close(pipe_fd)
        except OSError:
            pass
        os._exit(124)

    try:
        cfg = json.loads(sys.stdin.read())
        pipe_fd = int(cfg["pipe_fd"])
        owner_pid = os.getpid()
        signal.signal(signal.SIGTERM, _on_sigterm)
        test_runner = cfg.get("test_runner", "auto")
        trace_mode = cfg.get("trace_mode", "full_chains")
        abs_root = os.path.abspath(cfg["repo_root"])
        _setup_sys_path(abs_root)
        cut_modules = tuple(cfg.get("cut_modules", ()))
        unique_index, line_index = _build_spot_index(cfg.get("spots", ()), abs_root)
        orig_patch, orig_obj = _install_mock_guard(cut_modules, mock_flag)
        resolved_test_paths = []
        for tp in cfg.get("test_paths", ()):
            if os.path.isabs(tp):
                resolved_test_paths.append(tp)
            else:
                resolved_test_paths.append(os.path.join(abs_root, tp))
        resolved_doctest_paths = []
        for dp in cfg.get("doctest_paths", ()):
            if os.path.isabs(dp):
                resolved_doctest_paths.append(dp)
            else:
                resolved_doctest_paths.append(os.path.join(abs_root, dp))
        extra_args = [
            a for a in cfg.get("extra_args", ()) if isinstance(a, str) and a
        ]
        combined_targets = []
        seen_targets = set()
        for path in resolved_test_paths + resolved_doctest_paths:
            if path not in seen_targets:
                seen_targets.add(path)
                combined_targets.append(path)
        if not combined_targets:
            rc, passed, failed, cats, origin = 0, 0, 0, [], "none"
        else:
            use_importlib = _has_duplicate_basenames(resolved_test_paths)
            if use_importlib:
                _append_test_dirs(resolved_test_paths, abs_root)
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
                    unique_index,
                    line_index,
                    abs_root,
                    trace_mode,
                    current_ep,
                    hit_spots,
                    hit_seen,
                    chain_map,
                    chain_seen,
                    chain_order,
                    trace_lock,
                )
                sys.settrace(tracer)
                threading.settrace(tracer)
                try:
                    if test_runner == "unittest" or _pytest_mod is None:
                        rc, passed, failed, cats, origin = _run_with_unittest(
                            resolved_test_paths,
                            resolved_doctest_paths,
                            extra_args,
                            abs_root,
                            current_ep,
                        )
                    else:
                        rc, passed, failed, cats, origin = _run_with_pytest(
                            _pytest_mod,
                            combined_targets,
                            extra_args,
                            current_ep,
                            use_importlib,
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
        if pipe_fd is not None and os.getpid() == owner_pid and not flushed[0]:
            flushed[0] = True
            if trace_mode == "compact_hits":
                if hit_spots:
                    chains = [{
                        "chain_id": "c0",
                        "entrypoint": "<compact_hits>",
                        "ordered_spots": hit_spots,
                    }]
                else:
                    chains = []
            else:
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
            raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            if len(raw) > _MAX_FRAME_BYTES:
                if hit_spots:
                    payload["chains"] = [{
                        "chain_id": "c0",
                        "entrypoint": "<truncated_summary>",
                        "ordered_spots": hit_spots,
                    }]
                else:
                    payload["chains"] = []
                cats = list(payload.get("failure_categories", []))
                if "chains_truncated" not in cats:
                    cats.append("chains_truncated")
                payload["failure_categories"] = cats
                raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            try:
                _write_framed_raw(pipe_fd, raw)
            except OSError:
                exit_code = 1
            finally:
                try:
                    os.close(pipe_fd)
                except OSError:
                    pass
    sys.exit(exit_code)


_child_main()
"""

_ZONE_SUPERVISOR_SCRIPT = """
import json
import os
import select
import struct
import subprocess
import sys
import threading
import time

_MAX_FRAME_BYTES = 4 * 1024 * 1024
_MAX_READ_BYTES = _MAX_FRAME_BYTES + 5
_VALID_ORIGINS = frozenset(
    {"none", "unit_under_test", "blind_test_bug", "environment_error"}
)


def _harden_process():
    try:
        import ctypes
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)
    except Exception:
        pass


def _write_fd3(payload):
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    sent = 0
    while sent < len(raw):
        written = os.write(3, raw[sent:])
        if written <= 0:
            break
        sent += written


def _open_internal_pipe():
    temps = []
    r_fd, w_fd = os.pipe()
    while r_fd == 3 or w_fd == 3:
        temps.append((r_fd, w_fd))
        r_fd, w_fd = os.pipe()
    for tr, tw in temps:
        os.close(tr)
        os.close(tw)
    return r_fd, w_fd


def _feed_stdin(stream, data):
    try:
        stream.write(data)
        stream.flush()
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _drain_until(r_fd, proc, buf, state, end_time):
    while len(buf) < _MAX_READ_BYTES:
        complete = (
            state[0]
            and state[1] <= _MAX_FRAME_BYTES
            and len(buf) >= 4 + state[1]
        )
        if complete and proc.poll() is not None:
            break
        remaining = end_time - time.monotonic()
        if remaining <= 0:
            break
        wait_slice = remaining
        if complete and wait_slice > 0.05:
            wait_slice = 0.05
        ready, _, _ = select.select([r_fd], [], [], wait_slice)
        if not ready:
            continue
        to_read = min(65536, _MAX_READ_BYTES - len(buf))
        chunk = os.read(r_fd, to_read)
        if not chunk:
            state[3] = True
            break
        buf.extend(chunk)
        if not state[0] and len(buf) >= 4:
            state[0] = True
            state[1] = struct.unpack(">I", bytes(buf[:4]))[0]
            if state[1] > _MAX_FRAME_BYTES:
                state[2] = True
                break
        if len(buf) > _MAX_FRAME_BYTES + 4:
            state[2] = True
            break


def _read_child_frame_blocking(r_fd, proc):
    buf = bytearray()
    oversized = False
    header_checked = False
    try:
        while len(buf) < _MAX_READ_BYTES:
            to_read = min(65536, _MAX_READ_BYTES - len(buf))
            chunk = os.read(r_fd, to_read)
            if not chunk:
                break
            buf.extend(chunk)
            if not header_checked and len(buf) >= 4:
                header_checked = True
                declared_len = struct.unpack(">I", bytes(buf[:4]))[0]
                if declared_len > _MAX_FRAME_BYTES:
                    oversized = True
                    break
            if len(buf) > _MAX_FRAME_BYTES + 4:
                oversized = True
                break
    finally:
        os.close(r_fd)
    if oversized:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
        return None, None, "oversized_child_trace"
    child_rc = proc.wait()
    return bytes(buf), child_rc, None


def _read_child_frame(r_fd, proc, deadline_sec, grace_sec):
    if deadline_sec <= 0:
        return _read_child_frame_blocking(r_fd, proc)
    buf = bytearray()
    state = [False, 0, False, False]
    deadline = time.monotonic() + deadline_sec
    _drain_until(r_fd, proc, buf, state, deadline)
    if state[2]:
        os.close(r_fd)
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
        return None, None, "oversized_child_trace"
    complete = state[0] and state[1] <= _MAX_FRAME_BYTES and len(buf) >= 4 + state[1]
    if complete and proc.poll() is not None:
        os.close(r_fd)
        return bytes(buf), proc.returncode, None
    if state[3]:
        os.close(r_fd)
        rem_wait = max(0.05, deadline - time.monotonic())
        try:
            child_rc = proc.wait(timeout=rem_wait)
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                child_rc = proc.wait(timeout=float(grace_sec))
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                child_rc = proc.wait()
        return bytes(buf), child_rc, None
    try:
        proc.terminate()
    except OSError:
        pass
    grace_deadline = time.monotonic() + float(grace_sec)
    _drain_until(r_fd, proc, buf, state, grace_deadline)
    os.close(r_fd)
    if state[2]:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
        return None, None, "oversized_child_trace"
    rem_grace = max(0.0, grace_deadline - time.monotonic())
    try:
        child_rc = proc.wait(timeout=rem_grace)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        child_rc = proc.wait()
    complete_after = (
        state[0]
        and state[1] <= _MAX_FRAME_BYTES
        and len(buf) >= 4 + state[1]
    )
    if complete_after and child_rc is not None:
        return bytes(buf), child_rc, None
    return None, 124, "timeout"


def _parse_child_frame(raw_buf):
    if len(raw_buf) == 0:
        return None, "missing_child_trace"
    if len(raw_buf) < 4:
        return None, "malformed_child_trace"
    frame_len = struct.unpack(">I", raw_buf[:4])[0]
    if frame_len == 0:
        return None, "missing_child_trace"
    if frame_len > _MAX_FRAME_BYTES:
        return None, "oversized_child_trace"
    if len(raw_buf) < 4 + frame_len:
        return None, "truncated_child_trace"
    if len(raw_buf) > 4 + frame_len:
        return None, "multiple_child_frames"
    try:
        data = json.loads(raw_buf[4:].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "malformed_child_trace"
    if not isinstance(data, dict):
        return None, "malformed_child_trace"
    return data, None


def _is_non_bool_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def _is_valid_grace_sec(val):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    if val != val or val <= 0 or val > 3600.0:
        return False
    return True


def _validate_child_trace(data, child_rc):
    ec = data.get("exit_code")
    passed = data.get("cases_passed")
    failed = data.get("cases_failed")
    origin = data.get("fault_origin")
    chains = data.get("chains")
    hit_spots = data.get("hit_spots")
    cats = data.get("failure_categories")
    internal_mock = data.get("internal_mock")
    if not _is_non_bool_int(ec):
        return "malformed_child_trace"
    if not _is_non_bool_int(passed) or passed < 0:
        return "malformed_child_trace"
    if not _is_non_bool_int(failed) or failed < 0:
        return "malformed_child_trace"
    if not isinstance(origin, str) or origin not in _VALID_ORIGINS:
        return "malformed_child_trace"
    if not isinstance(chains, list) or not isinstance(hit_spots, list) or not isinstance(cats, list):
        return "malformed_child_trace"
    if not isinstance(internal_mock, bool):
        return "malformed_child_trace"
    if child_rc != ec:
        return "child_exit_code_mismatch"
    if child_rc == 0 and (failed > 0 or origin != "none"):
        return "child_trace_inconsistent"
    if child_rc != 0 and origin == "none":
        return "child_trace_inconsistent"
    return None


def _decode_spot_indices(data, spots_cfg):
    spot_ids = []
    for entry in spots_cfg:
        if isinstance(entry, list) and len(entry) >= 1 and isinstance(entry[0], str):
            spot_ids.append(entry[0])
        else:
            spot_ids.append("")
    n_spots = len(spot_ids)
    decoded_hits = []
    for idx in data["hit_spots"]:
        if not _is_non_bool_int(idx) or idx < 0 or idx >= n_spots:
            return None, None, "malformed_child_trace"
        decoded_hits.append(spot_ids[idx])
    decoded_chains = []
    for item in data["chains"]:
        if not isinstance(item, dict):
            return None, None, "malformed_child_trace"
        cid = item.get("chain_id")
        ep = item.get("entrypoint")
        ordered = item.get("ordered_spots")
        if not isinstance(cid, str) or not isinstance(ep, str) or not isinstance(ordered, list):
            return None, None, "malformed_child_trace"
        decoded_ordered = []
        for idx in ordered:
            if not _is_non_bool_int(idx) or idx < 0 or idx >= n_spots:
                return None, None, "malformed_child_trace"
            decoded_ordered.append(spot_ids[idx])
        decoded_chains.append({
            "chain_id": cid,
            "entrypoint": ep,
            "ordered_spots": decoded_ordered,
        })
    return decoded_hits, decoded_chains, None


def _make_error_payload(nonce, exit_code, category):
    return {
        "nonce": nonce,
        "exit_code": exit_code,
        "cases_passed": 0,
        "cases_failed": 0,
        "failure_categories": [category],
        "fault_origin": "environment_error",
        "chains": [],
        "hit_spots": [],
        "internal_mock": False,
    }


def _validate_supervisor_cfg(cfg):
    test_runner = cfg.get("test_runner", "auto")
    if not isinstance(test_runner, str) or test_runner not in ("auto", "pytest", "unittest"):
        return "invalid_test_runner", f"invalid test_runner: {test_runner!r}\\n"
    trace_mode = cfg.get("trace_mode", "full_chains")
    if not isinstance(trace_mode, str) or trace_mode not in ("full_chains", "compact_hits"):
        return "invalid_trace_mode", f"invalid trace_mode: {trace_mode!r}\\n"
    deadline_sec = cfg.get("deadline_sec", 0)
    if not _is_non_bool_int(deadline_sec) or deadline_sec < 0:
        return "invalid_deadline_sec", f"invalid deadline_sec: {deadline_sec!r}\\n"
    grace_sec = cfg.get("grace_sec", 1.0)
    if not _is_valid_grace_sec(grace_sec):
        return "invalid_grace_sec", f"invalid grace_sec: {grace_sec!r}\\n"
    return None, None


def _supervisor_main():
    _harden_process()
    nonce = ""
    exit_code = 1
    payload = _make_error_payload("", 1, "environment_error")
    try:
        cfg = json.loads(sys.stdin.read())
        nonce = cfg.get("probe_nonce", "")
        payload = _make_error_payload(nonce, 1, "environment_error")
        cfg_err, cfg_msg = _validate_supervisor_cfg(cfg)
        if cfg_err is not None:
            sys.stderr.write(cfg_msg)
            exit_code = 2
            payload = _make_error_payload(nonce, 2, cfg_err)
        else:
            test_runner = cfg.get("test_runner", "auto")
            trace_mode = cfg.get("trace_mode", "full_chains")
            deadline_sec = cfg.get("deadline_sec", 0)
            grace_sec = cfg.get("grace_sec", 1.0)
            spots_cfg = cfg.get("spots", [])
            r_fd, w_fd = _open_internal_pipe()
            child_cfg = {
                "repo_root": cfg["repo_root"],
                "test_paths": cfg.get("test_paths", []),
                "doctest_paths": cfg.get("doctest_paths", []),
                "extra_args": cfg.get("extra_args", []),
                "test_runner": test_runner,
                "trace_mode": trace_mode,
                "spots": spots_cfg,
                "cut_modules": cfg.get("cut_modules", []),
                "pipe_fd": w_fd,
            }
            child_stdin = json.dumps(child_cfg, sort_keys=True).encode("utf-8")
            child_env = {}
            for k, v in os.environ.items():
                if nonce and (nonce in v or nonce in k):
                    continue
                if k in ("PROBE_NONCE", "REHARN_PROBE_NONCE"):
                    continue
                child_env[k] = v
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-B", "-c", _CHILD_SCRIPT],
                    stdin=subprocess.PIPE,
                    env=child_env,
                    close_fds=True,
                    pass_fds=(w_fd,),
                )
            except Exception:
                os.close(r_fd)
                os.close(w_fd)
                raise
            os.close(w_fd)
            writer = threading.Thread(
                target=_feed_stdin, args=(proc.stdin, child_stdin), daemon=True
            )
            writer.start()
            raw_buf, child_rc, read_err = _read_child_frame(
                r_fd, proc, deadline_sec, grace_sec
            )
            writer.join(timeout=2.0)
            if read_err is not None:
                if read_err == "timeout":
                    exit_code = 124
                    payload = _make_error_payload(nonce, 124, "timeout")
                else:
                    exit_code = 1
                    payload = _make_error_payload(nonce, 1, read_err)
            else:
                data, parse_err = _parse_child_frame(raw_buf)
                if parse_err is not None:
                    exit_code = 1
                    payload = _make_error_payload(nonce, 1, parse_err)
                else:
                    val_err = _validate_child_trace(data, child_rc)
                    if val_err is not None:
                        exit_code = 1
                        payload = _make_error_payload(nonce, 1, val_err)
                    else:
                        dec_hits, dec_chains, dec_err = _decode_spot_indices(
                            data, spots_cfg
                        )
                        if dec_err is not None:
                            exit_code = 1
                            payload = _make_error_payload(nonce, 1, dec_err)
                        else:
                            exit_code = data["exit_code"]
                            payload = {
                                "nonce": nonce,
                                "exit_code": data["exit_code"],
                                "cases_passed": data["cases_passed"],
                                "cases_failed": data["cases_failed"],
                                "failure_categories": data["failure_categories"],
                                "fault_origin": data["fault_origin"],
                                "chains": dec_chains,
                                "hit_spots": dec_hits,
                                "internal_mock": data["internal_mock"],
                            }
    except Exception:
        exit_code = 1
        payload = _make_error_payload(nonce, 1, "environment_error")
    finally:
        try:
            _write_fd3(payload)
        except OSError:
            exit_code = 1
    sys.exit(exit_code)


_supervisor_main()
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


def _collect_test_paths(repo_files: tuple[str, ...]) -> tuple[str, ...]:
    matched: set[str] = set()
    for path in repo_files:
        parts = path.replace("\\", "/").split("/")
        if _has_excluded_dir(parts):
            continue
        if _is_test_filename(parts[-1]):
            matched.add(path)
    return tuple(sorted(matched))


def _is_pytest_config_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    if _has_excluded_dir(parts):
        return False
    return parts[-1] in _PYTEST_CONFIG_NAMES


def _collect_config_files(
    repo_files: tuple[str, ...],
    config_texts: tuple[tuple[str, str], ...],
) -> tuple[str, ...]:
    matched: set[str] = set()
    for path in repo_files:
        if _is_pytest_config_path(path):
            matched.add(path)
    for cfg_path, _cfg_text in config_texts:
        if _is_pytest_config_path(cfg_path):
            matched.add(cfg_path)
    return tuple(sorted(matched))


def _tokens_have_doctest(raw_value: object) -> bool:
    if isinstance(raw_value, str):
        return "--doctest-modules" in raw_value.split()
    if isinstance(raw_value, list):
        for item in raw_value:
            if isinstance(item, str) and "--doctest-modules" in item.split():
                return True
    return False


def _pyproject_has_doctest(cfg_text: str) -> bool:
    try:
        data = tomllib.loads(cfg_text)
    except tomllib.TOMLDecodeError:
        return False
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return False
    pytest_cfg = tool.get("pytest")
    if not isinstance(pytest_cfg, dict):
        return False
    ini_opts = pytest_cfg.get("ini_options")
    if not isinstance(ini_opts, dict):
        return False
    return _tokens_have_doctest(ini_opts.get("addopts"))


def _ini_has_doctest(cfg_text: str, sections: tuple[str, ...]) -> bool:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(cfg_text)
    except configparser.Error:
        return False
    for section in sections:
        if parser.has_option(section, "addopts"):
            if _tokens_have_doctest(parser.get(section, "addopts")):
                return True
    return False


def _config_has_doctest(cfg_path: str, cfg_text: str) -> bool:
    parts = cfg_path.replace("\\", "/").split("/")
    if _has_excluded_dir(parts):
        return False
    name = parts[-1]
    if name == "pyproject.toml":
        return _pyproject_has_doctest(cfg_text)
    if name == "pytest.ini":
        return _ini_has_doctest(cfg_text, ("pytest",))
    if name in ("setup.cfg", "tox.ini"):
        return _ini_has_doctest(cfg_text, ("tool:pytest", "pytest"))
    return False


def _has_doctest_modules(config_texts: tuple[tuple[str, str], ...]) -> bool:
    for cfg_path, cfg_text in config_texts:
        if _config_has_doctest(cfg_path, cfg_text):
            return True
    return False


def _is_doctest_candidate(path: str, test_set: set[str]) -> bool:
    if path in test_set:
        return False
    parts = path.replace("\\", "/").split("/")
    if _has_excluded_dir(parts):
        return False
    name = parts[-1]
    if not name.endswith(".py") or name in _DOCTEST_EXCLUDED_NAMES:
        return False
    return True


def _collect_doctest_paths(
    repo_files: tuple[str, ...],
    test_paths: tuple[str, ...],
) -> tuple[str, ...]:
    test_set = set(test_paths)
    matched: set[str] = set()
    for path in repo_files:
        if _is_doctest_candidate(path, test_set):
            matched.add(path)
    return tuple(sorted(matched))


def discover_test_plan(
    repo_files: tuple[str, ...],
    config_texts: tuple[tuple[str, str], ...] = (),
) -> TestDiscoveryPlan:
    test_paths = _collect_test_paths(repo_files)
    config_files = _collect_config_files(repo_files, config_texts)
    if _has_doctest_modules(config_texts):
        extra_args: tuple[str, ...] = ("--doctest-modules",)
        doctest_paths = _collect_doctest_paths(repo_files, test_paths)
    else:
        extra_args = ()
        doctest_paths = ()
    return TestDiscoveryPlan(
        test_paths=test_paths,
        doctest_paths=doctest_paths,
        runner_hint="auto",
        config_files=config_files,
        extra_args=extra_args,
    )


def _validate_work_dir(work_dir: str) -> str:
    if not work_dir or not work_dir.strip() or "\x00" in work_dir:
        raise ValueError("work_dir must be a non-empty path without NUL")
    norm = work_dir.replace("\\", "/")
    stripped = norm.rstrip("/")
    if not stripped:
        return "/"
    return stripped


def _is_unit_id_char(ch: str) -> bool:
    if "a" <= ch <= "z" or "A" <= ch <= "Z" or "0" <= ch <= "9":
        return True
    return ch in "_.-"


def _has_invalid_unit_chars(unit_id: str) -> bool:
    for ch in unit_id:
        if not _is_unit_id_char(ch):
            return True
    return False


def _validate_unit_id(unit_id: str) -> str:
    if not unit_id or unit_id == "." or ".." in unit_id:
        raise ValueError(f"invalid unit_id: {unit_id!r}")
    if _has_invalid_unit_chars(unit_id):
        raise ValueError(f"invalid unit_id: {unit_id!r}")
    return unit_id


def _validate_test_basename(base: str, test_file: str) -> str:
    if not base or base in (".", "..") or not base.endswith(".py"):
        raise ValueError(f"invalid test_file basename: {test_file!r}")
    return base


def _extract_safe_test_basename(test_file: str) -> str:
    if not test_file or not test_file.strip() or "\x00" in test_file:
        raise ValueError("test_file must be a non-empty path without NUL")
    parts = test_file.replace("\\", "/").split("/")
    if ".." in parts:
        raise ValueError(f"path traversal in test_file: {test_file!r}")
    return _validate_test_basename(parts[-1], test_file)


def stage_blind_test_path(work_dir: str, unit_id: str, test_file: str) -> str:
    clean_work = _validate_work_dir(work_dir)
    clean_unit = _validate_unit_id(unit_id)
    base = _extract_safe_test_basename(test_file)
    if clean_work == "/":
        return f"/.reharn_blind/{clean_unit}/{base}"
    return f"{clean_work}/.reharn_blind/{clean_unit}/{base}"


def _select_python_bin(target_venv: str | None) -> str:
    if target_venv is not None and target_venv.strip():
        return f"{target_venv.strip().rstrip('/')}/bin/python"
    return "python3"


def _resolve_nonce(probe_nonce: str) -> str:
    if not probe_nonce.strip():
        return secrets.token_hex(16)
    return probe_nonce


def _render_supervisor_script() -> str:
    child_lit = json.dumps(_ZONE_CHILD_SCRIPT)
    return f"_CHILD_SCRIPT = {child_lit}\n{_ZONE_SUPERVISOR_SCRIPT}"


def _build_probe_payload(
    repo_root: str,
    test_plan: TestDiscoveryPlan,
    spot_table: SpotTable,
    cut_modules: tuple[str, ...],
    nonce: str,
) -> dict[str, object]:
    spots = [[sid, fpath, line, sym] for sid, fpath, line, sym in spot_table.spots]
    return {
        "repo_root": repo_root,
        "test_paths": list(test_plan.test_paths),
        "doctest_paths": list(test_plan.doctest_paths),
        "extra_args": list(test_plan.extra_args),
        "test_runner": test_plan.runner_hint,
        "spots": spots,
        "cut_modules": list(cut_modules),
        "probe_nonce": nonce,
        "trace_mode": "full_chains",
        "deadline_sec": 0,
        "grace_sec": 1.0,
    }


def build_zone_probe_invocation(
    repo_root: str,
    test_plan: TestDiscoveryPlan,
    spot_table: SpotTable,
    cut_modules: tuple[str, ...],
    probe_nonce: str,
    target_venv: str | None,
) -> tuple[tuple[str, ...], bytes]:
    python_bin = _select_python_bin(target_venv)
    nonce = _resolve_nonce(probe_nonce)
    payload = _build_probe_payload(
        repo_root, test_plan, spot_table, cut_modules, nonce
    )
    stdin_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    argv = (python_bin, "-I", "-B", "-c", _render_supervisor_script())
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
