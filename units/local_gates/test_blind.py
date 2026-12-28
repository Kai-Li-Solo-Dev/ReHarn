from __future__ import annotations

import json
import os

from reharn.core import ir_core
from reharn.units import local_gates


def _write_file(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def _make_sample_map(preserve_hash: str) -> str:
    return (
        "# Sample Map\n\n"
        "```toml\n"
        "[map_meta]\n"
        'version = "0.6.0"\n'
        'baseline_commit = "abc1234"\n'
        'scenarios_sha256 = ""\n\n'
        "[target_policy]\n"
        'lang = "python"\n'
        "stdlib_only = true\n"
        "forbid_inline_branch = true\n"
        "default_max_cc = 6\n"
        "default_max_nesting = 3\n"
        "default_max_lines = 25\n"
        "allowed_third_party = []\n"
        "require_load_purity = true\n\n"
        "[tier_policy]\n"
        'tiers = ["core"]\n\n'
        "[tier_policy.allowed_deps]\n"
        'core = ["core"]\n\n'
        "[repo_cut.keep_mod]\n"
        'path = "pkg/keep.py"\n'
        'cut_scope = "preserve"\n'
        'subsystem = "core"\n'
        'compat_verdict = "KEEP_COMPAT"\n'
        'rationale = "preserved"\n\n'
        "[repo_cut.adapt_mod]\n"
        'path = "pkg/adapt.py"\n'
        'cut_scope = "adapt"\n'
        'subsystem = "core"\n'
        'compat_verdict = "KEEP_COMPAT"\n'
        'rationale = "adapted"\n\n'
        "[repo_cut.preserve_hashes]\n"
        f'"pkg/keep.py" = "{preserve_hash}"\n\n'
        "[surface.pkg_api]\n"
        'surface_id = "pkg"\n'
        'kind = "public_api"\n'
        'entrypoint = "pkg.adapt"\n'
        'description = "sample surface"\n'
        'keep_verdict = "KEEP_COMPAT"\n\n'
        "[unit.keep_mod]\n"
        'unit_id = "keep_mod"\n'
        "order = 1\n"
        'file = "pkg/keep.py"\n'
        'zone = "core"\n'
        'cut_scope = "preserve"\n'
        "depends_on = []\n"
        "allowed_env = []\n"
        "allowed_meta_imports = []\n"
        'responsibility = "keep"\n'
        'invariants = ["keep"]\n'
        "max_cc = 6\n"
        "max_nesting = 3\n"
        "max_lines = 25\n"
        'public_signatures = ["def keep_val() -> int:"]\n\n'
        "[unit.adapt_mod]\n"
        'unit_id = "adapt_mod"\n'
        "order = 2\n"
        'file = "pkg/adapt.py"\n'
        'zone = "core"\n'
        'cut_scope = "adapt"\n'
        'depends_on = ["keep_mod"]\n'
        "allowed_env = []\n"
        "allowed_meta_imports = []\n"
        'responsibility = "adapt"\n'
        'invariants = ["adapt"]\n'
        "max_cc = 6\n"
        "max_nesting = 3\n"
        "max_lines = 25\n"
        'public_signatures = ["def adapt_val(x: int) -> int:"]\n'
        "```\n"
    )


def _setup_mini_repo(tmp_path):
    legacy = tmp_path / "legacy"
    run_dir = tmp_path / "run_dir"
    overlay = run_dir / "overlay"
    keep_src = "def keep_val() -> int:\n    return 1\n"
    adapt_old = "def adapt_val(x: int) -> int:\n    return x + 1\n"
    adapt_new = "def adapt_val(x: int) -> int:\n    return x + 2\n"
    _write_file(str(legacy / "pkg" / "keep.py"), keep_src)
    _write_file(str(legacy / "pkg" / "adapt.py"), adapt_old)
    _write_file(str(overlay / "pkg" / "adapt.py"), adapt_new)
    keep_hash = ir_core.compute_fingerprint(keep_src.encode("utf-8"))
    map_path = run_dir / "structure_map.md"
    _write_file(str(map_path), _make_sample_map(keep_hash))
    return legacy, run_dir, overlay, map_path, keep_hash


# --- 1. run_local_scan delegation ---


def test_run_local_scan_delegates_static_only_end_to_end(tmp_path):
    legacy, run_dir, _, _, _ = _setup_mini_repo(tmp_path)
    env, text = local_gates.run_local_scan(
        str(legacy),
        "python",
        (("--run-dir", str(run_dir)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env,)) == 0
    payload = json.loads(text)
    assert payload["command"] == "scan"
    assert payload["ok"] is True
    assert os.path.isfile(str(run_dir / "metadata" / "surface_baseline.json"))


# --- 2. run_local_gate delegation ---


def test_run_local_gate_delegates_kp1_and_unknown_stage(tmp_path):
    legacy, run_dir, _, map_path, _ = _setup_mini_repo(tmp_path)
    env_ok, text_ok = local_gates.run_local_gate(
        "kp1",
        str(legacy),
        (
            ("--run-dir", str(run_dir)),
            ("--map", str(map_path)),
            ("--json", "true"),
        ),
    )
    assert ir_core.resolve_exit_code((env_ok,)) == 0
    payload_ok = json.loads(text_ok)
    assert payload_ok["command"] == "gate"
    assert payload_ok["ok"] is True

    env_bad, text_bad = local_gates.run_local_gate(
        "kp99",
        str(legacy),
        (("--run-dir", str(run_dir)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env_bad,)) == 1
    payload_bad = json.loads(text_bad)
    assert payload_bad["ok"] is False
    assert any(f["code"] == "UNKNOWN_GATE_STAGE" for f in payload_bad["findings"])


# --- 3. run_export_patch ---


def test_run_export_patch_success_default_temp_target_and_pycache_strip(tmp_path):
    legacy, run_dir, overlay, map_path, _ = _setup_mini_repo(tmp_path)
    # Plant __pycache__ and loose .pyc inside overlay to exercise pure-os stripping
    _write_file(str(overlay / "pkg" / "__pycache__" / "adapt.cpython-311.pyc"), "pyc")
    _write_file(str(overlay / "pkg" / "stale.pyc"), "pyc")
    # Plant surface_baseline.json with baseline_fp
    baseline_fp = "b" * 64
    _write_file(
        str(run_dir / "metadata" / "surface_baseline.json"),
        json.dumps({"baseline_fp": baseline_fp}),
    )

    env, text = local_gates.run_export_patch(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(map_path)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env,)) == 0
    payload = json.loads(text)
    assert payload["ok"] is True
    assert payload["details"]["applied_count"] == "1"
    assert payload["details"]["preserve_verified"] == "true"
    assert not os.path.exists(str(overlay / "pkg" / "__pycache__"))
    assert not os.path.exists(str(overlay / "pkg" / "stale.pyc"))

    diff_path = payload["details"]["diff_path"]
    manifest_path = payload["details"]["manifest_path"]
    assert os.path.isfile(diff_path)
    assert "return x + 2" in open(diff_path, encoding="utf-8").read()
    manifest_data = json.loads(open(manifest_path, encoding="utf-8").read())
    assert manifest_data["baseline_fp"] == baseline_fp
    assert "pkg/adapt.py" in manifest_data["files"]


def test_run_export_patch_explicit_target_output_and_baseline_fallbacks(tmp_path):
    legacy, run_dir, _, map_path, _ = _setup_mini_repo(tmp_path)
    target_repo = tmp_path / "target_out"
    custom_diff = tmp_path / "out.diff"
    # Corrupt surface_baseline.json -> falls back to map fingerprint
    _write_file(str(run_dir / "metadata" / "surface_baseline.json"), "{invalid-json")

    env, text = local_gates.run_export_patch(
        str(legacy),
        (
            ("--run-dir", str(run_dir)),
            ("--map", str(map_path)),
            ("--target-repo", str(target_repo)),
            ("--output", str(custom_diff)),
        ),
    )
    assert ir_core.resolve_exit_code((env,)) == 0
    assert "status=PASS" in text
    assert os.path.isfile(str(custom_diff))
    assert os.path.isfile(str(target_repo / "pkg" / "adapt.py"))
    expected_fp = ir_core.compute_fingerprint(
        open(str(map_path), encoding="utf-8").read().encode("utf-8")
    )
    manifest = json.loads(
        open(str(run_dir / "metadata" / ".build_manifest.json"), encoding="utf-8").read()
    )
    assert manifest["baseline_fp"] == expected_fp

    # Non-dict JSON baseline -> also falls back cleanly
    _write_file(str(run_dir / "metadata" / "surface_baseline.json"), "[]")
    target_repo_2 = tmp_path / "target_out_2"
    env2, _ = local_gates.run_export_patch(
        str(legacy),
        (
            ("--run-dir", str(run_dir)),
            ("--map", str(map_path)),
            ("--target-repo", str(target_repo_2)),
            ("--json", "true"),
        ),
    )
    assert ir_core.resolve_exit_code((env2,)) == 0


def test_run_export_patch_error_paths(tmp_path):
    legacy, run_dir, overlay, map_path, _ = _setup_mini_repo(tmp_path)

    # 1. OVERLAY_DISJOINT_VIOLATION (overlay inside legacy_root)
    env_disj, text_disj = local_gates.run_export_patch(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--overlay", str(legacy / "sub")), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env_disj,)) == 1
    assert any(f["code"] == "OVERLAY_DISJOINT_VIOLATION" for f in json.loads(text_disj)["findings"])

    # 2. MAP_NOT_FOUND
    env_no_map, text_no_map = local_gates.run_export_patch(
        str(legacy),
        (
            ("--run-dir", str(run_dir)),
            ("--map", str(tmp_path / "missing_map.md")),
            ("--json", "true"),
        ),
    )
    assert ir_core.resolve_exit_code((env_no_map,)) == 1
    assert any(f["code"] == "MAP_NOT_FOUND" for f in json.loads(text_no_map)["findings"])

    # 3. MAP_PARSE_ERROR
    bad_map = tmp_path / "bad_map.md"
    _write_file(str(bad_map), "no toml fence here\n")
    env_bad_map, text_bad_map = local_gates.run_export_patch(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(bad_map)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env_bad_map,)) == 1
    assert any(f["code"] == "MAP_PARSE_ERROR" for f in json.loads(text_bad_map)["findings"])

    # 4. INVALID_EXPORT_PATH (--output inside legacy_root)
    env_bad_out, text_bad_out = local_gates.run_export_patch(
        str(legacy),
        (
            ("--run-dir", str(run_dir)),
            ("--map", str(map_path)),
            ("--output", str(legacy / "bad.diff")),
            ("--json", "true"),
        ),
    )
    assert ir_core.resolve_exit_code((env_bad_out,)) == 1
    assert any(f["code"] == "INVALID_EXPORT_PATH" for f in json.loads(text_bad_out)["findings"])

    # 5. MISSING_OVERLAY_UNIT (empty overlay dir)
    empty_overlay = tmp_path / "empty_overlay"
    env_miss, text_miss = local_gates.run_export_patch(
        str(legacy),
        (
            ("--run-dir", str(run_dir)),
            ("--map", str(map_path)),
            ("--overlay", str(empty_overlay)),
            ("--json", "true"),
        ),
    )
    assert ir_core.resolve_exit_code((env_miss,)) == 1
    assert any(f["code"] == "MISSING_OVERLAY_UNIT" for f in json.loads(text_miss)["findings"])

    # 6. PRESERVE_HASH_MISMATCH
    bad_hash_map = tmp_path / "bad_hash_map.md"
    _write_file(str(bad_hash_map), _make_sample_map("0" * 64))
    env_hash, text_hash = local_gates.run_export_patch(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(bad_hash_map)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env_hash,)) == 1
    payload_hash = json.loads(text_hash)
    assert payload_hash["details"]["preserve_verified"] == "false"
    assert any(f["code"] == "PRESERVE_HASH_MISMATCH" for f in payload_hash["findings"])

    # 7. PATCH_APPLY_FAILED (overlay contains unallowed preserve file)
    _write_file(str(overlay / "pkg" / "keep.py"), "def keep_val() -> int:\n    return 99\n")
    env_patch, text_patch = local_gates.run_export_patch(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(map_path)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env_patch,)) == 1
    assert any(f["code"] == "PATCH_APPLY_FAILED" for f in json.loads(text_patch)["findings"])


def test_run_export_patch_rejects_pycache_symlink_and_preserves_target(tmp_path):
    legacy, run_dir, overlay, map_path, _ = _setup_mini_repo(tmp_path)
    keep_path = legacy / "pkg" / "keep.py"
    adapt_path = legacy / "pkg" / "adapt.py"
    keep_before = keep_path.read_text(encoding="utf-8")
    adapt_before = adapt_path.read_text(encoding="utf-8")

    os.symlink(str(legacy), str(overlay / "__pycache__"))

    env, text = local_gates.run_export_patch(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(map_path)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env,)) == 1
    payload = json.loads(text)
    assert payload["ok"] is False
    assert any(f["code"] == "OVERLAY_SYMLINK_FORBIDDEN" for f in payload["findings"])
    assert keep_path.read_text(encoding="utf-8") == keep_before
    assert adapt_path.read_text(encoding="utf-8") == adapt_before


# --- 4. run_local_report ---


def test_run_local_report_missing_and_present_markdown_and_json(tmp_path):
    legacy = tmp_path / "legacy_empty"
    legacy.mkdir()
    empty_run = tmp_path / "empty_run"
    empty_run.mkdir()

    # Missing everything (Markdown)
    env_md, md_text = local_gates.run_local_report(
        str(legacy), (("--run-dir", str(empty_run)),)
    )
    assert ir_core.resolve_exit_code((env_md,)) == 0
    assert "# ReHarn Report" in md_text
    assert "- **map_units**: missing" in md_text
    assert "- **active_units**: 0" in md_text
    assert "- **baseline**: missing" in md_text
    assert "- **manifest**: missing" in md_text
    assert "- **diff**: missing" in md_text

    # Present everything (after export-patch) in JSON mode
    legacy2, run_dir2, _, map_path2, _ = _setup_mini_repo(tmp_path / "full")
    _write_file(
        str(run_dir2 / "metadata" / "surface_baseline.json"),
        json.dumps({"baseline_fp": "abcdef1234567890"}),
    )
    exp_env, _ = local_gates.run_export_patch(
        str(legacy2),
        (("--run-dir", str(run_dir2)), ("--map", str(map_path2)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((exp_env,)) == 0

    env_j, json_text = local_gates.run_local_report(
        str(legacy2),
        (("--run-dir", str(run_dir2)), ("--map", str(map_path2)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env_j,)) == 0
    payload = json.loads(json_text)
    assert payload["ok"] is True
    assert payload["summary"] == "report generated"
    assert payload["details"]["map_units"] == "2"
    assert payload["details"]["active_units"] == "1"
    assert payload["details"]["baseline"] == "present"
    assert payload["details"]["manifest"] == "files=1,fp=abcdef123456"
    assert payload["details"]["diff"].startswith("lines=")


def test_run_local_report_corrupt_manifest(tmp_path):
    legacy, run_dir, _, map_path, _ = _setup_mini_repo(tmp_path)

    # Invalid JSON manifest -> MANIFEST_CORRUPT
    _write_file(str(run_dir / "metadata" / ".build_manifest.json"), "{bad-json")
    env1, text1 = local_gates.run_local_report(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(map_path)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env1,)) == 1
    p1 = json.loads(text1)
    assert p1["ok"] is False
    assert p1["summary"] == "report failed"
    assert p1["details"]["manifest"] == "corrupt"
    assert any(f["code"] == "MANIFEST_CORRUPT" for f in p1["findings"])

    # Invalid manifest schema (files is not a dict) -> MANIFEST_CORRUPT
    _write_file(
        str(run_dir / "metadata" / ".build_manifest.json"),
        json.dumps({"files": ["not-a-dict"], "baseline_fp": "abc"}),
    )
    env2, text2 = local_gates.run_local_report(
        str(legacy),
        (("--run-dir", str(run_dir)), ("--map", str(map_path)), ("--json", "true")),
    )
    assert ir_core.resolve_exit_code((env2,)) == 1
    p2 = json.loads(text2)
    assert p2["details"]["manifest"] == "corrupt"
    assert any(f["code"] == "MANIFEST_CORRUPT" for f in p2["findings"])
