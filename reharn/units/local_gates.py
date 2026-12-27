from __future__ import annotations

import ast
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

from reharn.adapters import registry as adapter_registry
from reharn.core import ir_core, map_core, map_to_env_core, pipeline_core
from reharn.core.ir_core import (
    BLOCKING_SEVERITIES,
    FactEnvelope,
    Finding,
    RepoCutPlan,
    TargetPolicy,
    UnitContract,
)
from reharn.units import repo_io, trust_store_io

_SUBPROCESS_TIMEOUT_SEC = 60
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_SKIP_COPY_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", ".pytest_cache"})
_ACTIVE_SCOPES = ("adapt", "reconstruct")


def _blocking_finding(code: str, pointer: str, message: str, suggestion: str) -> Finding:
    return Finding(
        code=code,
        severity="BLOCKING",
        unit_id="local_gates",
        pointer=pointer,
        message=message,
        suggestion=suggestion,
    )


def _has_blocking(findings: tuple[Finding, ...]) -> bool:
    for item in findings:
        if item.severity.upper() in BLOCKING_SEVERITIES:
            return True
    return False


def _fail_receipt(
    command: str,
    source: str,
    finding: Finding,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    env = ir_core.seal_envelope(source, "deterministic", (), (), (finding,))
    text = pipeline_core.format_cli_receipt(command, False, finding.message, (), (finding,), as_json)
    return (env, text)


def _normalize_opt_key(key: str) -> str:
    return key.lstrip("-").replace("-", "_").lower()


def _get_opt(opts: tuple[tuple[str, str], ...], name: str, default: str = "") -> str:
    target = _normalize_opt_key(name)
    value = default
    for key, val in opts:
        if _normalize_opt_key(key) == target:
            value = val
    return value


def _opt_bool(opts: tuple[tuple[str, str], ...], name: str) -> bool:
    return _get_opt(opts, name).strip().lower() in ("true", "1", "yes")


def _split_csv(value: str) -> tuple[str, ...]:
    items: list[str] = []
    for part in value.split(","):
        cleaned = part.strip()
        if cleaned:
            items.append(cleaned)
    return tuple(items)


def _resolve_python_exe(venv_dir: str) -> str:
    if not venv_dir:
        return sys.executable
    cand_py = os.path.join(venv_dir, "bin", "python")
    if os.path.isfile(cand_py):
        return cand_py
    cand_py3 = os.path.join(venv_dir, "bin", "python3")
    if os.path.isfile(cand_py3):
        return cand_py3
    return sys.executable


def _resolve_map_path(
    base_dir: str,
    layout: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    use_run_dir: bool,
) -> str:
    map_opt = _get_opt(opts, "map")
    if map_opt:
        return os.path.realpath(map_opt)
    default_map = os.path.join(base_dir, "structure_map.md")
    if use_run_dir:
        return default_map
    return layout.get("structure_map", default_map)


def _resolve_paths(legacy_root: str, opts: tuple[tuple[str, str], ...]) -> dict[str, str]:
    trust_root, repo_id = trust_store_io.resolve_trust_root(legacy_root)
    unit_opt = _get_opt(opts, "unit") or None
    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, unit_opt))
    run_dir_opt = _get_opt(opts, "run_dir")
    use_run_dir = bool(run_dir_opt)
    base_dir = layout["repo_dir"]
    if use_run_dir:
        base_dir = os.path.realpath(run_dir_opt)
    overlay_opt = _get_opt(opts, "overlay")
    overlay_dir = os.path.join(base_dir, "overlay")
    if overlay_opt:
        overlay_dir = os.path.realpath(overlay_opt)
    return _build_paths_dict(trust_root, repo_id, base_dir, overlay_dir, layout, opts, use_run_dir)


def _optional_realpath(path_str: str) -> str:
    if path_str:
        return os.path.realpath(path_str)
    return ""


def _build_paths_dict(
    trust_root: str,
    repo_id: str,
    base_dir: str,
    overlay_dir: str,
    layout: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    use_run_dir: bool,
) -> dict[str, str]:
    run_dir_flag = "false"
    if use_run_dir:
        run_dir_flag = "true"
    return {
        "trust_root": trust_root,
        "repo_id": repo_id,
        "use_run_dir": run_dir_flag,
        "base_dir": base_dir,
        "metadata_dir": os.path.join(base_dir, "metadata"),
        "units_dir": os.path.join(base_dir, "units"),
        "map_path": _resolve_map_path(base_dir, layout, opts, use_run_dir),
        "overlay_dir": overlay_dir,
        "target_repo": _optional_realpath(_get_opt(opts, "target_repo")),
        "python_exe": _resolve_python_exe(_get_opt(opts, "venv")),
    }


def _safe_snapshot(root_dir: str) -> tuple[ir_core.RepoSnapshot | None, Finding | None]:
    try:
        return (repo_io.read_repo_snapshot(root_dir, None), None)
    except (ValueError, OSError) as exc:
        err = _blocking_finding(
            "SNAPSHOT_READ_FAILED",
            root_dir,
            str(exc),
            "Fix unreadable or invalid source files in repository",
        )
        return (None, err)


def _is_inside(parent: str, child: str) -> bool:
    try:
        p_real = os.path.realpath(parent)
        c_real = os.path.realpath(child)
        return os.path.commonpath([p_real, c_real]) == p_real
    except ValueError:
        return False


def _are_disjoint(path_a: str, path_b: str) -> bool:
    return not _is_inside(path_a, path_b) and not _is_inside(path_b, path_a)


def _unlink_pyc_files(dirpath: str, filenames: list[str]) -> int:
    removed = 0
    for fname in filenames:
        if fname.endswith(".pyc"):
            os.unlink(os.path.join(dirpath, fname))
            removed += 1
    return removed


def _remove_pycache_dirs(dirpath: str, dirnames: list[str]) -> int:
    removed = 0
    kept: list[str] = []
    for dname in dirnames:
        if dname == "__pycache__":
            shutil.rmtree(os.path.join(dirpath, dname))
            removed += 1
        else:
            kept.append(dname)
    dirnames[:] = kept
    return removed


def _strip_pycache_safe(overlay_dir: str, legacy_root: str) -> tuple[int, Finding | None]:
    if not _are_disjoint(overlay_dir, legacy_root):
        finding = _blocking_finding(
            "OVERLAY_DISJOINT_VIOLATION",
            overlay_dir,
            "overlay_dir must be disjoint from legacy_root",
            "Pass an --overlay directory outside legacy_root",
        )
        return (0, finding)
    if not os.path.isdir(overlay_dir):
        return (0, None)
    removed = 0
    for dirpath, dirnames, filenames in os.walk(overlay_dir, followlinks=False):
        removed += _remove_pycache_dirs(dirpath, dirnames)
        removed += _unlink_pyc_files(dirpath, filenames)
    return (removed, None)


def _check_overlay_completeness(
    units: tuple[UnitContract, ...],
    overlay_dir: str,
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for unit in units:
        if unit.cut_scope not in _ACTIVE_SCOPES:
            continue
        if not os.path.isfile(os.path.join(overlay_dir, unit.file)):
            findings.append(
                _blocking_finding(
                    "MISSING_OVERLAY_UNIT",
                    unit.file,
                    f"Active cut unit '{unit.unit_id}' missing from overlay: {unit.file}",
                    "Build and place all adapt/reconstruct unit files in overlay_dir",
                )
            )
    return tuple(findings)


def _read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _filter_py_files(files: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple((rel, text) for rel, text in files if rel.endswith(".py"))


def _is_test_py_path(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    if "tests" in parts[:-1] or "test" in parts[:-1]:
        return True
    name = parts[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def _filter_non_test_py_files(
    files: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    return tuple(
        (rel, text) for rel, text in files if rel.endswith(".py") and not _is_test_py_path(rel)
    )


def _format_top_fn_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = ""
    if isinstance(node, ast.AsyncFunctionDef):
        prefix = "async "
    ret = ""
    if node.returns is not None:
        ret = f" -> {ast.unparse(node.returns)}"
    return f"{prefix}def {node.name}({ast.unparse(node.args)}){ret}:"


def _extract_top_level_sigs(source: str) -> tuple[str, ...]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ()
    sigs_by_name: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sigs_by_name[node.name] = _format_top_fn_sig(node)
    return tuple(sigs_by_name.values())


def _find_pyproject_text(files: tuple[tuple[str, str], ...]) -> str:
    for rel, text in files:
        if rel == "pyproject.toml":
            return text
    return ""


def _is_dangling_symlink(dirpath: str, name: str) -> bool:
    full = os.path.join(dirpath, name)
    return os.path.islink(full) and not os.path.exists(full)


def _copy_ignore(dirpath: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        if name in _SKIP_COPY_DIRS or _is_dangling_symlink(dirpath, name):
            ignored.add(name)
    return ignored


def _copy_tree_isolated(src_root: str, dst_root: str) -> None:
    shutil.copytree(
        src_root,
        dst_root,
        symlinks=False,
        ignore=_copy_ignore,
        ignore_dangling_symlinks=True,
        dirs_exist_ok=True,
    )


def _hash_applied_files(target_dir: str, rel_files: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for rel in rel_files:
        full_path = os.path.join(target_dir, rel)
        with open(full_path, "rb") as handle:
            pairs.append((rel, ir_core.compute_fingerprint(handle.read())))
    return tuple(sorted(pairs))


def _append_unique(entries: list[str], item: str) -> None:
    if item and item not in entries:
        entries.append(item)


def _build_path_value(python_exe: str) -> str:
    entries: list[str] = []
    if python_exe:
        _append_unique(entries, os.path.dirname(os.path.abspath(python_exe)))
        _append_unique(entries, os.path.dirname(os.path.realpath(python_exe)))
    for part in _DEFAULT_PATH.split(os.pathsep):
        _append_unique(entries, part)
    return os.pathsep.join(entries)


def _build_py_env(pythonpath: str, python_exe: str = "") -> dict[str, str]:
    root = os.path.realpath(pythonpath)
    src_dir = os.path.join(root, "src")
    py_path = root
    if os.path.isdir(src_dir):
        py_path = f"{src_dir}{os.pathsep}{root}"
    return {
        "PYTHONPATH": py_path,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PATH": _build_path_value(python_exe),
    }


def _exec_subprocess(cmd: list[str], cwd: str, env: dict[str, str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=_SUBPROCESS_TIMEOUT_SEC,
        )
        return (proc.returncode, proc.stdout, proc.stderr)
    except subprocess.TimeoutExpired:
        return (124, "", "timeout")


def _normalize_test_rc(rc: int, stdout: str, stderr: str) -> int:
    if rc == 5:
        return 5
    if rc == 0 and ("Ran 0 tests" in stderr or "Ran 0 tests" in stdout):
        return 5
    return rc


def _run_unittest_file(
    python_exe: str,
    work_dir: str,
    test_file: str,
    env: dict[str, str],
) -> int:
    test_dir = os.path.dirname(os.path.realpath(test_file))
    pattern = os.path.basename(test_file)
    cmd = [python_exe, "-B", "-m", "unittest", "discover", "-s", test_dir, "-p", pattern]
    rc, out, err = _exec_subprocess(cmd, work_dir, env)
    return _normalize_test_rc(rc, out, err)


def _run_blind_test_file(python_exe: str, work_dir: str, test_file: str) -> tuple[int, int, int]:
    env = _build_py_env(work_dir, python_exe)
    cmd = [
        python_exe,
        "-B",
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "--import-mode=importlib",
        test_file,
    ]
    rc, out, err = _exec_subprocess(cmd, work_dir, env)
    if "No module named pytest" in err:
        rc = _run_unittest_file(python_exe, work_dir, test_file, env)
    else:
        rc = _normalize_test_rc(rc, out, err)
    if rc == 0:
        return (0, 1, 0)
    return (rc, 0, 1)


def _build_baseline_json(
    lang_id: str,
    py_file_count: int,
    symbols: tuple[str, ...],
    env_signal_count: int,
    file_hashes: tuple[tuple[str, str], ...] = (),
) -> str:
    core_obj = {
        "lang": lang_id,
        "py_file_count": py_file_count,
        "symbols": list(symbols),
        "env_signal_count": env_signal_count,
        "file_hashes": dict(sorted(file_hashes)),
    }
    raw = json.dumps(core_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    core_obj["baseline_fp"] = ir_core.compute_fingerprint(raw)
    return json.dumps(core_obj, indent=2, sort_keys=True) + "\n"


def _write_baseline_artifact(
    paths: dict[str, str],
    legacy_root: str,
    baseline_json: str,
) -> Finding | None:
    meta_dir = paths["metadata_dir"]
    if _is_inside(legacy_root, meta_dir):
        return _blocking_finding(
            "INVALID_METADATA_PATH",
            meta_dir,
            "metadata_dir must be outside legacy_root",
            "Choose a --run-dir outside legacy_root",
        )
    repo_io.write_atomic_text(os.path.join(meta_dir, "surface_baseline.json"), baseline_json)
    return None


def _rewrite_test_cmd(test_cmd: str, python_exe: str) -> list[str]:
    tokens = shlex.split(test_cmd)
    if not tokens:
        return []
    head = tokens[0]
    if head == "pytest":
        return [
            python_exe,
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "--import-mode=importlib",
            *tokens[1:],
        ]
    if head in ("python", "python3"):
        return [python_exe, "-B", *tokens[1:]]
    return tokens


def _build_unittest_cmd(python_exe: str, work_dir: str, rel_path: str) -> list[str]:
    full_path = os.path.join(work_dir, rel_path)
    if os.path.isdir(full_path):
        return [python_exe, "-B", "-m", "unittest", "discover", "-s", full_path]
    test_dir = os.path.dirname(os.path.realpath(full_path))
    pattern = os.path.basename(full_path)
    return [python_exe, "-B", "-m", "unittest", "discover", "-s", test_dir, "-p", pattern]


def _run_scan_unittest_paths(
    python_exe: str,
    work_dir: str,
    selected: tuple[str, ...],
    env: dict[str, str],
) -> int:
    any_ran = False
    for path in selected:
        cmd = _build_unittest_cmd(python_exe, work_dir, path)
        rc, out, err = _exec_subprocess(cmd, work_dir, env)
        rc = _normalize_test_rc(rc, out, err)
        if rc not in (0, 5):
            return rc
        if rc == 0:
            any_ran = True
    if any_ran:
        return 0
    return 5


def _run_scan_test_paths(
    python_exe: str,
    work_dir: str,
    selected: tuple[str, ...],
) -> int:
    if not selected:
        return 0
    env = _build_py_env(work_dir, python_exe)
    cmd = [
        python_exe,
        "-B",
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "--import-mode=importlib",
        *selected,
    ]
    rc, out, err = _exec_subprocess(cmd, work_dir, env)
    if "No module named pytest" in err:
        return _run_scan_unittest_paths(python_exe, work_dir, selected, env)
    return _normalize_test_rc(rc, out, err)


def _scan_rc_to_finding(rc: int) -> Finding | None:
    if rc == 0:
        return None
    if rc == 124:
        return _blocking_finding(
            "SCAN_TESTS_TIMEOUT",
            "scan",
            "Scan tests timed out",
            "Check slow or hanging tests in isolated run",
        )
    return _blocking_finding(
        "SCAN_TESTS_FAILED",
        "scan",
        f"Scan tests failed with exit code {rc}",
        "Inspect failing tests locally before proceeding",
    )


def _run_scan_tests(
    legacy_root: str,
    python_exe: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[Finding | None, str]:
    test_cmd = _get_opt(opts, "test_cmd")
    test_paths_raw = _get_opt(opts, "test_paths")
    exclude_raw = _get_opt(opts, "exclude_tests")
    if not test_cmd and not test_paths_raw:
        return (None, exclude_raw)
    excluded = set(_split_csv(exclude_raw))
    with tempfile.TemporaryDirectory() as tmp_dir:
        _copy_tree_isolated(legacy_root, tmp_dir)
        rc = _dispatch_scan_exec(python_exe, tmp_dir, test_cmd, test_paths_raw, excluded)
    return (_scan_rc_to_finding(rc), exclude_raw)


def _dispatch_scan_exec(
    python_exe: str,
    tmp_dir: str,
    test_cmd: str,
    test_paths_raw: str,
    excluded: set[str],
) -> int:
    if test_cmd:
        cmd = _rewrite_test_cmd(test_cmd, python_exe)
        rc, out, err = _exec_subprocess(cmd, tmp_dir, _build_py_env(tmp_dir, python_exe))
        return _normalize_test_rc(rc, out, err)
    selected = tuple(p for p in _split_csv(test_paths_raw) if p not in excluded)
    return _run_scan_test_paths(python_exe, tmp_dir, selected)


def run_local_scan(
    legacy_root: str,
    lang: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    if not os.path.isdir(legacy_root):
        missing = _blocking_finding(
            "LEGACY_ROOT_NOT_FOUND", legacy_root, "legacy_root not found", "Pass an existing repo"
        )
        return _fail_receipt("scan", "local_gates.scan", missing, as_json)
    return _execute_local_scan(legacy_root, lang or "python", opts, as_json)


def _scan_details(
    lang_id: str,
    code_count: int,
    env_count: int,
    opts: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    return (
        ("lang", lang_id),
        ("py_file_count", str(code_count)),
        ("env_signal_count", str(env_count)),
        ("pty_skipped", _get_opt(opts, "exclude_tests")),
    )


def _execute_local_scan(
    legacy_root: str,
    lang_id: str,
    opts: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    paths = _resolve_paths(legacy_root, opts)
    snapshot, snap_err = _safe_snapshot(legacy_root)
    if snap_err is not None:
        return _fail_receipt("scan", "local_gates.scan", snap_err, as_json)
    adapter = adapter_registry.get_language_adapter(lang_id)
    code_files = _filter_py_files(snapshot.files)
    _, _, _, unchecked = adapter.observe_legacy(code_files)
    inv = adapter.extract_public_surface(code_files, _find_pyproject_text(snapshot.files))
    env_signals = adapter.extract_static_env(code_files, ())
    baseline_json = _build_baseline_json(
        lang_id, len(code_files), inv.exports, len(env_signals), snapshot.file_hashes
    )
    findings = _collect_scan_findings(paths, legacy_root, baseline_json, opts)
    details = _scan_details(lang_id, len(code_files), len(env_signals), opts)
    return _seal_and_format("scan", "local_gates.scan", details, unchecked, findings, as_json)


def _collect_scan_findings(
    paths: dict[str, str],
    legacy_root: str,
    baseline_json: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    write_err = _write_baseline_artifact(paths, legacy_root, baseline_json)
    if write_err is not None:
        findings.append(write_err)
    test_err, _ = _run_scan_tests(legacy_root, paths["python_exe"], opts)
    if test_err is not None:
        findings.append(test_err)
    return tuple(findings)


def _seal_and_format(
    command: str,
    source: str,
    details: tuple[tuple[str, str], ...],
    unchecked: tuple[ir_core.UncheckedItem, ...],
    findings: tuple[Finding, ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    env = ir_core.seal_envelope(source, "deterministic", (command,), unchecked, findings)
    ok = ir_core.resolve_exit_code((env,)) == 0
    summary = f"{command} passed"
    if not ok:
        summary = f"{command} failed"
    text = pipeline_core.format_cli_receipt(command, ok, summary, details, findings, as_json)
    return (env, text)


def _load_parsed_map(
    map_path: str,
) -> tuple[tuple[TargetPolicy, object, RepoCutPlan, tuple[object, ...], tuple[UnitContract, ...]] | None, Finding | None]:
    if not os.path.isfile(map_path):
        finding = _blocking_finding(
            "MAP_NOT_FOUND", map_path, "structure_map.md not found", "Provide valid --map path"
        )
        return (None, finding)
    try:
        parsed = map_core.parse_structure_map(_read_text_file(map_path))
        return (parsed, None)
    except Exception as exc:
        finding = _blocking_finding(
            "MAP_PARSE_ERROR", map_path, str(exc), "Fix structure_map.md syntax"
        )
        return (None, finding)


def _check_unit_static(
    adapter: object,
    unit: UnitContract,
    policy: TargetPolicy,
    src_root: str,
) -> tuple[Finding, ...]:
    src_path = os.path.join(src_root, unit.file)
    if not os.path.isfile(src_path):
        return (_blocking_finding("UNIT_FILE_MISSING", unit.file, "unit file missing", "Build unit"),)
    code_files = ((unit.file, _read_text_file(src_path)),)
    whitelists = ((unit.file, unit.allowed_meta_imports),)
    _, metrics, load_events, parse_findings = adapter.parse_and_map(code_files, whitelists, policy)
    comp_findings = map_to_env_core.check_complexity_and_purity(metrics, load_events, unit, policy)
    env_signals = adapter.extract_static_env(code_files, ())
    env_findings = map_to_env_core.verify_static_env((unit,), env_signals)
    return parse_findings + comp_findings + env_findings


def _is_cut_unit_in_overlay(unit: UnitContract, overlay_dir: str) -> bool:
    if unit.cut_scope not in _ACTIVE_SCOPES:
        return False
    return os.path.isfile(os.path.join(overlay_dir, unit.file))


def _find_unit_by_id(units: tuple[UnitContract, ...], unit_id: str) -> tuple[UnitContract, ...]:
    for unit in units:
        if unit.unit_id == unit_id:
            return (unit,)
    return ()


def _select_kp3_units(
    units: tuple[UnitContract, ...],
    unit_opt: str,
    overlay_dir: str,
) -> tuple[tuple[UnitContract, ...], Finding | None]:
    if unit_opt:
        matched = _find_unit_by_id(units, unit_opt)
        if matched:
            return (matched, None)
        return ((), _blocking_finding("UNKNOWN_UNIT", unit_opt, "unit not in map", "Check --unit"))
    present = tuple(u for u in units if _is_cut_unit_in_overlay(u, overlay_dir))
    if present:
        return (present, None)
    err = _blocking_finding("NO_OVERLAY_UNITS", overlay_dir, "no cut units in overlay", "Check --overlay")
    return ((), err)


def _run_blind_check_in_dir(
    python_exe: str,
    work_dir: str,
    unit_id: str,
    units_dir: str,
) -> tuple[tuple[Finding, ...], int, int]:
    blind_path = os.path.join(units_dir, unit_id, "test_blind.py")
    if not os.path.isfile(blind_path):
        finding = _blocking_finding(
            "MISSING_BLIND_SUITE",
            unit_id,
            "blind test suite missing",
            f"Create units/{unit_id}/test_blind.py",
        )
        return ((finding,), 0, 0)
    rc, passed, failed = _run_blind_test_file(python_exe, work_dir, blind_path)
    if rc == 0:
        return ((), passed, failed)
    finding = _blocking_finding(
        "BLIND_TEST_FAILED",
        unit_id,
        f"blind suite failed with exit code {rc}",
        "Inspect unit implementation against design.md",
    )
    return ((finding,), passed, failed)


def _run_kp3_unit_check(
    adapter: object,
    unit: UnitContract,
    policy: TargetPolicy,
    legacy_root: str,
    paths: dict[str, str],
) -> tuple[tuple[Finding, ...], int, int]:
    static_f = _check_unit_static(adapter, unit, policy, paths["overlay_dir"])
    with tempfile.TemporaryDirectory() as merged_dir:
        _copy_tree_isolated(legacy_root, merged_dir)
        _copy_tree_isolated(paths["overlay_dir"], merged_dir)
        blind_f, passed, failed = _run_blind_check_in_dir(
            paths["python_exe"], merged_dir, unit.unit_id, paths["units_dir"]
        )
    return (static_f + blind_f, passed, failed)


def _gate_kp1(
    _legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    paths: dict[str, str],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    parsed, err = _load_parsed_map(paths["map_path"])
    if err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp1", err, as_json)
    _, tier_policy, _, _, units = parsed
    dag_findings = map_core.validate_unit_dag(tier_policy, units)
    active_ids = [u.unit_id for u in units if u.cut_scope in _ACTIVE_SCOPES]
    details = (
        ("stage", "kp1"),
        ("unit_count", str(len(units))),
        ("active_units", ",".join(active_ids)),
    )
    return _seal_and_format("gate", "local_gates.gate.kp1", details, (), dag_findings, as_json)


def _gate_kp3(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    paths: dict[str, str],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    stripped, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", map_err, as_json)
    policy, _, _, _, units = parsed
    selected, sel_err = _select_kp3_units(units, _get_opt(opts, "unit"), paths["overlay_dir"])
    if sel_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp3", sel_err, as_json)
    return _execute_kp3_units(legacy_root, policy, selected, paths, stripped, as_json)


def _execute_kp3_units(
    legacy_root: str,
    policy: TargetPolicy,
    selected: tuple[UnitContract, ...],
    paths: dict[str, str],
    stripped: int,
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    adapter = adapter_registry.get_language_adapter(policy.lang or "python")
    findings: list[Finding] = []
    passed = 0
    failed = 0
    for unit in selected:
        u_findings, u_pass, u_fail = _run_kp3_unit_check(adapter, unit, policy, legacy_root, paths)
        findings.extend(u_findings)
        passed += u_pass
        failed += u_fail
    details = (
        ("stage", "kp3"),
        ("checked_units", ",".join(u.unit_id for u in selected)),
        ("blind_passed", str(passed)),
        ("blind_failed", str(failed)),
        ("pycache_stripped", str(stripped)),
    )
    return _seal_and_format("gate", "local_gates.gate.kp3", details, (), tuple(findings), as_json)


def _check_kp4_surface_snaps(
    adapter: object,
    leg_snap: ir_core.RepoSnapshot,
    tgt_snap: ir_core.RepoSnapshot,
    cut_plan: RepoCutPlan,
    surfaces: tuple[object, ...],
) -> tuple[Finding, ...]:
    leg_inv = adapter.extract_public_surface(
        _filter_non_test_py_files(leg_snap.files), _find_pyproject_text(leg_snap.files)
    )
    tgt_inv = adapter.extract_public_surface(
        _filter_non_test_py_files(tgt_snap.files), _find_pyproject_text(tgt_snap.files)
    )
    diff = map_to_env_core.compute_public_surface_diff(leg_inv, tgt_inv)
    return map_to_env_core.verify_public_surface_diff(diff, cut_plan, surfaces)


def _check_kp4_handoffs(
    adapter: object,
    units: tuple[UnitContract, ...],
    target_files: tuple[tuple[str, str], ...],
) -> tuple[Finding, ...]:
    file_map = dict(target_files)
    all_irs: list[object] = []
    for unit in units:
        src = file_map.get(unit.file)
        if src is None:
            continue
        top_sigs = _extract_top_level_sigs(src)
        all_irs.extend(adapter.extract_signature_ir(unit.unit_id, top_sigs))
    return map_core.check_cross_unit_handoffs(units, tuple(all_irs))


def _check_kp4_structural(
    adapter: object,
    leg_snap: ir_core.RepoSnapshot,
    tgt_snap: ir_core.RepoSnapshot,
    parsed: tuple,
) -> tuple[Finding, ...]:
    _, tier_policy, cut_plan, surfaces, units = parsed
    findings: list[Finding] = []
    findings.extend(map_core.validate_unit_dag(tier_policy, units))
    link_graph = adapter.extract_links(_filter_py_files(tgt_snap.files))
    findings.extend(map_to_env_core.verify_registered_files_and_signatures(units, link_graph))
    findings.extend(_check_kp4_handoffs(adapter, units, tgt_snap.files))
    findings.extend(_check_kp4_surface_snaps(adapter, leg_snap, tgt_snap, cut_plan, surfaces))
    return tuple(findings)


def _kp4_snapshot_pair(
    legacy_root: str,
    target_root: str,
) -> tuple[ir_core.RepoSnapshot | None, ir_core.RepoSnapshot | None, tuple[Finding, ...]]:
    leg_snap, leg_err = _safe_snapshot(legacy_root)
    if leg_err is not None:
        return (None, None, (leg_err,))
    tgt_snap, tgt_err = _safe_snapshot(target_root)
    if tgt_err is not None:
        return (leg_snap, None, (tgt_err,))
    return (leg_snap, tgt_snap, ())


def _run_kp4_unit_checks(
    adapter: object,
    units: tuple[UnitContract, ...],
    policy: TargetPolicy,
    target_root: str,
    paths: dict[str, str],
) -> tuple[tuple[Finding, ...], int, int]:
    findings: list[Finding] = []
    passed = 0
    failed = 0
    for unit in units:
        if unit.cut_scope not in _ACTIVE_SCOPES:
            continue
        findings.extend(_check_unit_static(adapter, unit, policy, target_root))
        b_findings, b_pass, b_fail = _run_blind_check_in_dir(
            paths["python_exe"], target_root, unit.unit_id, paths["units_dir"]
        )
        findings.extend(b_findings)
        passed += b_pass
        failed += b_fail
    return (tuple(findings), passed, failed)


def _execute_kp4_in_target(
    legacy_root: str,
    target_root: str,
    parsed: tuple,
    paths: dict[str, str],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    _, _, cut_plan, _, _ = parsed
    try:
        patch_res = repo_io.apply_overlay_as_patch(
            legacy_root, paths["overlay_dir"], target_root, cut_plan
        )
    except (ValueError, FileExistsError, OSError) as exc:
        err = _blocking_finding("PATCH_APPLY_FAILED", target_root, str(exc), "Fix overlay/target")
        return _fail_receipt("gate", "local_gates.gate.kp4", err, as_json)
    return _evaluate_kp4_target(legacy_root, target_root, patch_res, parsed, paths, as_json)


def _bool_str(flag: bool) -> str:
    if flag:
        return "true"
    return "false"


def _kp4_details(preserve_ok: bool, passed: int, failed: int) -> tuple[tuple[str, str], ...]:
    return (
        ("stage", "kp4"),
        ("preserve_verified", _bool_str(preserve_ok)),
        ("deterministic_gates_only", "true"),
        ("cold_audit_required", "true"),
        ("blind_passed", str(passed)),
        ("blind_failed", str(failed)),
    )


def _evaluate_kp4_target(
    legacy_root: str,
    target_root: str,
    patch_res: ir_core.PatchApplyResult,
    parsed: tuple,
    paths: dict[str, str],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    policy, _, _, _, units = parsed
    findings: list[Finding] = []
    if not patch_res.preserve_verified:
        findings.append(_blocking_finding("PRESERVE_HASH_MISMATCH", target_root, "preserve hash mismatch", "Restore preserved files"))
    leg_snap, tgt_snap, snap_findings = _kp4_snapshot_pair(legacy_root, target_root)
    if snap_findings:
        findings.extend(snap_findings)
        details = _kp4_details(patch_res.preserve_verified, 0, 0)
        return _seal_and_format("gate", "local_gates.gate.kp4", details, (), tuple(findings), as_json)
    adapter = adapter_registry.get_language_adapter(policy.lang or "python")
    findings.extend(_check_kp4_structural(adapter, leg_snap, tgt_snap, parsed))
    u_findings, passed, failed = _run_kp4_unit_checks(adapter, units, policy, target_root, paths)
    findings.extend(u_findings)
    details = _kp4_details(patch_res.preserve_verified, passed, failed)
    return _seal_and_format("gate", "local_gates.gate.kp4", details, (), tuple(findings), as_json)


def _run_kp4_with_target(
    legacy_root: str,
    target_opt: str,
    parsed: tuple,
    paths: dict[str, str],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    if not target_opt:
        with tempfile.TemporaryDirectory() as tmp_target:
            return _execute_kp4_in_target(legacy_root, tmp_target, parsed, paths, as_json)
    disjoint = _are_disjoint(target_opt, legacy_root) and _are_disjoint(target_opt, paths["overlay_dir"])
    if not disjoint:
        err = _blocking_finding(
            "TARGET_DISJOINT_VIOLATION", target_opt, "target must be disjoint", "Use clean target"
        )
        return _fail_receipt("gate", "local_gates.gate.kp4", err, as_json)
    return _execute_kp4_in_target(legacy_root, target_opt, parsed, paths, as_json)


def _gate_kp4(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
    paths: dict[str, str],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    _, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp4", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt("gate", "local_gates.gate.kp4", map_err, as_json)
    missing = _check_overlay_completeness(parsed[4], paths["overlay_dir"])
    if missing:
        return _seal_and_format("gate", "local_gates.gate.kp4", (("stage", "kp4"),), (), missing, as_json)
    return _run_kp4_with_target(legacy_root, paths["target_repo"], parsed, paths, as_json)


_GATE_HANDLERS = {
    "kp1": _gate_kp1,
    "kp3": _gate_kp3,
    "kp4": _gate_kp4,
}


def run_local_gate(
    stage: str,
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    handler = _GATE_HANDLERS.get(stage)
    if handler is None:
        err = _blocking_finding(
            "UNKNOWN_GATE_STAGE", stage, f"Unknown gate stage: {stage}", "Use kp1, kp3, or kp4"
        )
        return _fail_receipt("gate", "local_gates.gate", err, as_json)
    if not os.path.isdir(legacy_root):
        err = _blocking_finding(
            "LEGACY_ROOT_NOT_FOUND", legacy_root, "legacy_root not found", "Pass an existing repo"
        )
        return _fail_receipt("gate", "local_gates.gate", err, as_json)
    paths = _resolve_paths(legacy_root, opts)
    return handler(legacy_root, opts, paths)


def _validate_export_paths(
    diff_path: str,
    manifest_path: str,
    overlay_dir: str,
    legacy_root: str,
) -> Finding | None:
    for label, path in (("diff_path", diff_path), ("manifest_path", manifest_path)):
        if _is_inside(overlay_dir, path) or _is_inside(legacy_root, path):
            return _blocking_finding(
                "INVALID_EXPORT_PATH",
                path,
                f"{label} must be outside overlay_dir and legacy_root",
                "Pass --output or --run-dir outside overlay_dir and legacy_root",
            )
    return None


def _read_baseline_fp(bpath: str) -> str:
    try:
        data = json.loads(_read_text_file(bpath))
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    fp = data.get("baseline_fp", "")
    if isinstance(fp, str) and fp:
        return fp
    return ""


def _resolve_export_baseline_fp(paths: dict[str, str]) -> str:
    bpath = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if os.path.isfile(bpath):
        fp = _read_baseline_fp(bpath)
        if fp:
            return fp
    return ir_core.compute_fingerprint(_read_text_file(paths["map_path"]).encode("utf-8"))


def _export_details(
    diff_path: str,
    manifest_path: str,
    count: int,
    preserve_ok: bool,
) -> tuple[tuple[str, str], ...]:
    return (
        ("diff_path", diff_path),
        ("manifest_path", manifest_path),
        ("applied_count", str(count)),
        ("preserve_verified", _bool_str(preserve_ok)),
    )


def _export_into_target(
    legacy_root: str,
    target_dir: str,
    cut_plan: RepoCutPlan,
    baseline_fp: str,
    diff_path: str,
    manifest_path: str,
    overlay_dir: str,
) -> tuple[tuple[Finding, ...], int, bool]:
    try:
        patch_res = repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_dir, cut_plan)
    except (ValueError, FileExistsError, OSError) as exc:
        err = _blocking_finding("PATCH_APPLY_FAILED", target_dir, str(exc), "Fix overlay/target")
        return ((err,), 0, False)
    if not patch_res.preserve_verified:
        err = _blocking_finding(
            "PRESERVE_HASH_MISMATCH", target_dir, "preserve hash mismatch", "Restore preserved files"
        )
        return ((err,), len(patch_res.applied_files), False)
    repo_io.write_atomic_text(diff_path, patch_res.diff_text)
    file_hashes = _hash_applied_files(target_dir, patch_res.applied_files)
    repo_io.write_build_manifest(manifest_path, file_hashes, baseline_fp)
    return ((), len(patch_res.applied_files), True)


def run_export_patch(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    paths = _resolve_paths(legacy_root, opts)
    _, strip_err = _strip_pycache_safe(paths["overlay_dir"], legacy_root)
    if strip_err is not None:
        return _fail_receipt("export-patch", "local_gates.export_patch", strip_err, as_json)
    parsed, map_err = _load_parsed_map(paths["map_path"])
    if map_err is not None:
        return _fail_receipt("export-patch", "local_gates.export_patch", map_err, as_json)
    return _execute_export_patch(legacy_root, parsed[2], parsed[4], paths, opts, as_json)


def _run_export_with_target(
    legacy_root: str,
    cut_plan: RepoCutPlan,
    baseline_fp: str,
    diff_path: str,
    manifest_path: str,
    paths: dict[str, str],
) -> tuple[tuple[Finding, ...], int, bool]:
    overlay_dir = paths["overlay_dir"]
    target_opt = paths["target_repo"]
    if target_opt:
        return _export_into_target(
            legacy_root, target_opt, cut_plan, baseline_fp, diff_path, manifest_path, overlay_dir
        )
    with tempfile.TemporaryDirectory() as tmp_target:
        return _export_into_target(
            legacy_root, tmp_target, cut_plan, baseline_fp, diff_path, manifest_path, overlay_dir
        )


def _execute_export_patch(
    legacy_root: str,
    cut_plan: RepoCutPlan,
    units: tuple[UnitContract, ...],
    paths: dict[str, str],
    opts: tuple[tuple[str, str], ...],
    as_json: bool,
) -> tuple[FactEnvelope, str]:
    diff_path = _optional_realpath(_get_opt(opts, "output"))
    if not diff_path:
        diff_path = os.path.join(paths["metadata_dir"], "kp4.diff")
    manifest_path = os.path.join(paths["metadata_dir"], ".build_manifest.json")
    path_err = _validate_export_paths(diff_path, manifest_path, paths["overlay_dir"], legacy_root)
    if path_err is not None:
        return _fail_receipt("export-patch", "local_gates.export_patch", path_err, as_json)
    missing = _check_overlay_completeness(units, paths["overlay_dir"])
    if missing:
        return _seal_and_format("export-patch", "local_gates.export_patch", (), (), missing, as_json)
    baseline_fp = _resolve_export_baseline_fp(paths)
    findings, count, preserve_ok = _run_export_with_target(
        legacy_root, cut_plan, baseline_fp, diff_path, manifest_path, paths
    )
    details = _export_details(diff_path, manifest_path, count, preserve_ok)
    return _seal_and_format("export-patch", "local_gates.export_patch", details, (), findings, as_json)


def _read_map_summary(map_path: str) -> tuple[str, str]:
    parsed, err = _load_parsed_map(map_path)
    if err is not None:
        return ("missing", "0")
    units = parsed[4]
    active = sum(1 for u in units if u.cut_scope in _ACTIVE_SCOPES)
    return (str(len(units)), str(active))


def _read_baseline_summary(paths: dict[str, str]) -> str:
    bpath = os.path.join(paths["metadata_dir"], "surface_baseline.json")
    if os.path.isfile(bpath):
        return "present"
    raw = trust_store_io.read_surface_baseline(paths["trust_root"], paths["repo_id"])
    if raw:
        return "present"
    return "missing"


def _read_manifest_summary(metadata_dir: str) -> str:
    mpath = os.path.join(metadata_dir, ".build_manifest.json")
    if not os.path.isfile(mpath):
        return "missing"
    data = json.loads(_read_text_file(mpath))
    files = data.get("files", {})
    fp = str(data.get("baseline_fp", ""))[:12]
    return f"files={len(files)},fp={fp}"


def _read_diff_summary(metadata_dir: str) -> str:
    dpath = os.path.join(metadata_dir, "kp4.diff")
    if not os.path.isfile(dpath):
        return "missing"
    text = _read_text_file(dpath)
    lines = len(text.splitlines())
    return f"lines={lines},bytes={len(text.encode('utf-8'))}"


def _format_markdown_report(details: tuple[tuple[str, str], ...]) -> str:
    lines = ["# ReHarn Report", ""]
    for key, val in details:
        lines.append(f"- **{key}**: {val}")
    return "\n".join(lines) + "\n"


def run_local_report(
    legacy_root: str,
    opts: tuple[tuple[str, str], ...],
) -> tuple[FactEnvelope, str]:
    as_json = _opt_bool(opts, "json")
    paths = _resolve_paths(legacy_root, opts)
    unit_count, active_count = _read_map_summary(paths["map_path"])
    details = (
        ("map_units", unit_count),
        ("active_units", active_count),
        ("baseline", _read_baseline_summary(paths)),
        ("manifest", _read_manifest_summary(paths["metadata_dir"])),
        ("diff", _read_diff_summary(paths["metadata_dir"])),
    )
    env = ir_core.seal_envelope("local_gates.report", "deterministic", ("report",), (), ())
    if as_json:
        text = pipeline_core.format_cli_receipt("report", True, "report generated", details, (), True)
        return (env, text)
    return (env, _format_markdown_report(details))
