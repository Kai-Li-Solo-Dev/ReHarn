from __future__ import annotations

import hmac
import json
import secrets

from reharn.core.ir_core import (
    FAULT_ORIGINS,
    ExecutionChain,
    ProbeTrace,
    SpotTable,
    TargetPolicy,
)

_EXCLUDED_SEGMENTS: tuple[str, ...] = (
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    ".reharn",
)

_RUNNER_SOURCE = """
import json, os, sys, unittest, unittest.mock
cfg = json.loads(sys.stdin.read())
repo_root = cfg["repo_root"]
sys.path.insert(0, repo_root)
cut_modules = tuple(cfg["cut_modules"])
spots = cfg["spots"]
nonce = cfg["probe_nonce"]
spot_by_line = {(s[1], s[2]): s[0] for s in spots}
hit_spots = []
chains = []
internal_mock = [False]
_orig_patch = unittest.mock.patch
def _is_cut(target):
    if not isinstance(target, str):
        return False
    for mod in cut_modules:
        if target == mod or target.startswith(mod + "."):
            return True
    return False
def _wrapped_patch(target, *a, **kw):
    if _is_cut(target):
        internal_mock[0] = True
    return _orig_patch(target, *a, **kw)
unittest.mock.patch = _wrapped_patch
_orig_obj = _orig_patch.object
def _wrapped_obj(target, attr, *a, **kw):
    mod = getattr(target, "__module__", "")
    if _is_cut(mod):
        internal_mock[0] = True
    return _orig_obj(target, attr, *a, **kw)
_wrapped_patch.object = _wrapped_obj
def _trace(frame, event, arg):
    if event == "call":
        key = (frame.f_code.co_filename, frame.f_lineno)
        sid = spot_by_line.get(key)
        if sid is not None:
            if sid not in hit_spots:
                hit_spots.append(sid)
            chains.append({"chain_id": f"c{len(chains)}", "entrypoint": frame.f_code.co_name, "ordered_spots": [sid]})
    return _trace
sys.settrace(_trace)
loader = unittest.TestLoader()
suite = unittest.TestSuite()
load_errors = 0
for tp in cfg["test_paths"]:
    name = tp.replace("/", ".").removesuffix(".py")
    try:
        suite.addTests(loader.loadTestsFromName(name))
    except Exception:
        load_errors += 1
result = unittest.TestResult()
try:
    suite.run(result)
finally:
    sys.settrace(None)
failed = len(result.failures) + len(result.errors) + load_errors
passed = max(0, result.testsRun - len(result.failures) - len(result.errors))
origin = "none"
cats = []
if result.failures:
    cats.append("failure")
    origin = "unit_under_test"
if result.errors:
    cats.append("error")
    origin = "blind_test_bug"
if load_errors > 0:
    cats.append("load_error")
    origin = "blind_test_bug"
if not cats and failed > 0:
    origin = "unit_under_test"
payload = {
    "nonce": nonce,
    "exit_code": 0 if failed == 0 else 1,
    "cases_passed": passed,
    "cases_failed": failed,
    "failure_categories": cats,
    "fault_origin": origin,
    "chains": chains,
    "hit_spots": hit_spots,
    "internal_mock": internal_mock[0],
}
raw = json.dumps(payload, sort_keys=True).encode("utf-8")
os.write(3, raw)
sys.exit(0 if failed == 0 else 1)
"""


def _has_excluded_segment(parts: tuple[str, ...]) -> bool:
    for part in parts:
        if part in _EXCLUDED_SEGMENTS:
            return True
    return False


def _is_test_python_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("/")
    if not norm.endswith(".py"):
        return False
    parts = tuple(norm.split("/"))
    if _has_excluded_segment(parts):
        return False
    base = parts[-1]
    if base in ("conftest.py", "__init__.py"):
        return False
    if base.startswith("test_") or base.endswith("_test.py"):
        return True
    return "tests" in parts[:-1]


def discover_legacy_tests(repo_files: tuple[str, ...]) -> tuple[str, ...]:
    matched: set[str] = set()
    for path_str in repo_files:
        if _is_test_python_path(path_str):
            matched.add(path_str.replace("\\", "/"))
    return tuple(sorted(matched))


def _select_python_bin(target_venv: str | None) -> str:
    if target_venv is not None and target_venv.strip():
        return f"{target_venv.rstrip('/')}/bin/python"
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
    spots_list = [list(item) for item in spot_table.spots]
    payload = {
        "repo_root": repo_root,
        "test_paths": list(test_paths),
        "spots": spots_list,
        "cut_modules": list(cut_modules),
        "probe_nonce": nonce,
    }
    stdin_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    argv = (python_bin, "-c", _RUNNER_SOURCE)
    return (argv, stdin_bytes)


def _env_error_trace(expected_nonce: str, exit_code: int) -> ProbeTrace:
    return ProbeTrace(
        nonce=expected_nonce,
        exit_code=exit_code,
        cases_passed=0,
        cases_failed=0,
        failure_categories=("environment_error",),
        fault_origin="environment_error",
        chains=(),
        hit_spots=(),
        internal_mock=False,
    )


def _decode_trace_json(fd_bytes: bytes) -> dict[str, object] | None:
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


def _parse_str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    items: list[str] = []
    for entry in value:
        if isinstance(entry, str):
            items.append(entry)
    return tuple(items)


def _parse_single_chain(raw_chain: object) -> ExecutionChain | None:
    if not isinstance(raw_chain, dict):
        return None
    chain_id = raw_chain.get("chain_id")
    entrypoint = raw_chain.get("entrypoint")
    spots = _parse_str_tuple(raw_chain.get("ordered_spots"))
    if not isinstance(chain_id, str) or not isinstance(entrypoint, str):
        return None
    return ExecutionChain(chain_id=chain_id, entrypoint=entrypoint, ordered_spots=spots)


def _parse_chains(value: object) -> tuple[ExecutionChain, ...]:
    if not isinstance(value, list):
        return ()
    chains: list[ExecutionChain] = []
    for entry in value:
        parsed = _parse_single_chain(entry)
        if parsed is not None:
            chains.append(parsed)
    return tuple(chains)


def _parse_fault_origin(value: object) -> str:
    if isinstance(value, str) and value in FAULT_ORIGINS:
        return value
    return "environment_error"


def _build_verified_trace(
    actual_nonce: str,
    data: dict[str, object],
    exit_code: int,
) -> ProbeTrace:
    return ProbeTrace(
        nonce=actual_nonce,
        exit_code=exit_code,
        cases_passed=_parse_non_neg_int(data.get("cases_passed")),
        cases_failed=_parse_non_neg_int(data.get("cases_failed")),
        failure_categories=_parse_str_tuple(data.get("failure_categories")),
        fault_origin=_parse_fault_origin(data.get("fault_origin")),
        chains=_parse_chains(data.get("chains")),
        hit_spots=_parse_str_tuple(data.get("hit_spots")),
        internal_mock=bool(data.get("internal_mock")),
    )


def parse_verified_fd_trace(
    fd_bytes: bytes,
    expected_nonce: str,
    exit_code: int,
) -> ProbeTrace:
    if not fd_bytes or not expected_nonce:
        return _env_error_trace(expected_nonce, exit_code)
    data = _decode_trace_json(fd_bytes)
    if data is None:
        return _env_error_trace(expected_nonce, exit_code)
    actual_nonce = data.get("nonce")
    if not isinstance(actual_nonce, str):
        return _env_error_trace(expected_nonce, exit_code)
    if not hmac.compare_digest(actual_nonce, expected_nonce):
        return _env_error_trace(expected_nonce, exit_code)
    return _build_verified_trace(actual_nonce, data, exit_code)


def _build_wheel_cmd(
    python_bin: str,
    target_root: str,
    wheelhouse_dir: str | None,
) -> tuple[str, ...]:
    if wheelhouse_dir is not None and wheelhouse_dir.strip():
        return (
            python_bin, "-m", "pip", "wheel", "--no-deps",
            "--no-index", "--find-links", wheelhouse_dir,
            "--wheel-dir", wheelhouse_dir, target_root,
        )
    return (
        python_bin, "-m", "pip", "wheel", "--no-deps",
        "--wheel-dir", "/tmp/reharn_wheels", target_root,
    )


def build_publish_gate_steps(
    target_root: str,
    surface_tests_dir: str,
    wheelhouse_dir: str | None,
    target_venv: str | None,
    target_policy: TargetPolicy,
) -> tuple[tuple[str, ...], ...]:
    python_bin = _select_python_bin(target_venv)
    surface_cmd = (python_bin, "-m", "unittest", "discover", "-s", surface_tests_dir)
    wheel_cmd = _build_wheel_cmd(python_bin, target_root, wheelhouse_dir)
    lang_tag = target_policy.lang
    smoke_cmd = (
        python_bin,
        "-c",
        f"import sys; print({lang_tag!r}, sys.version_info[:2])",
    )
    return (surface_cmd, wheel_cmd, smoke_cmd)
