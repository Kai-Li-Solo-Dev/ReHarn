from __future__ import annotations

import json
import os
import subprocess
import sys
from unittest.mock import patch

import pytest

from reharn.adapters import registry as adapter_registry
from reharn.core import ir_core
from reharn.core.ir_core import (
    Finding,
    RoomManifest,
    SpotTable,
    SupplyMount,
    TestDiscoveryPlan,
    UncheckedItem,
)
from reharn.core.ports_core import SandboxDriver
from reharn.units import local_sandbox


def _ok_envelope() -> ir_core.FactEnvelope:
    return ir_core.seal_envelope("test.driver", "deterministic", ("probe",), (), ())


def _fail_envelope() -> ir_core.FactEnvelope:
    err = Finding(
        code="PROBE_FAIL",
        severity="BLOCKING",
        unit_id="test",
        pointer="driver",
        message="probe failed",
        suggestion="install driver",
    )
    return ir_core.seal_envelope("test.driver", "deterministic", ("probe",), (), (err,))


def _make_fake_driver(
    *,
    probe_ok: bool = True,
    mount_err: str | None = None,
    run_result: tuple[int, bytes, bytes, bytes] = (0, b"", b"", b""),
    captured: dict[str, object] | None = None,
    on_run=None,
) -> SandboxDriver:
    def _stage_slice(room_dir, role_spec, artifacts, data_nodes):
        return ()

    def _resolve_mounts(legacy_root, target_venv, wheelhouse_dir):
        if mount_err is not None:
            raise ValueError(mount_err)
        return ()

    def _probe(driver_name):
        if probe_ok:
            return _ok_envelope()
        return _fail_envelope()

    def _run_in_room(manifest, argv, stdin_bytes, timeout_sec):
        if captured is not None:
            captured["manifest"] = manifest
            captured["argv"] = argv
            captured["stdin_bytes"] = stdin_bytes
            captured["timeout_sec"] = timeout_sec
        if on_run is not None:
            on_run(manifest, argv, stdin_bytes, timeout_sec)
        return run_result

    def _run_publish(manifest, steps, timeout_sec):
        raise NotImplementedError

    return SandboxDriver(
        stage_slice=_stage_slice,
        resolve_runtime_mounts=_resolve_mounts,
        probe_driver=_probe,
        run_in_room=_run_in_room,
        run_publish_steps=_run_publish,
    )


def _write_file(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


# --- 1. resolve_local_paths ---


def test_resolve_local_paths_defaults_and_overrides(tmp_path):
    legacy = tmp_path / "legacy"
    legacy.mkdir()

    default_pairs = local_sandbox.resolve_local_paths(str(legacy), ())
    assert isinstance(default_pairs, tuple)
    default_map = dict(default_pairs)
    expected_keys = {
        "trust_root",
        "repo_id",
        "use_run_dir",
        "base_dir",
        "metadata_dir",
        "units_dir",
        "map_path",
        "overlay_dir",
        "target_repo",
        "python_exe",
    }
    assert set(default_map.keys()) == expected_keys
    assert default_map["use_run_dir"] == "false"
    assert default_map["target_repo"] == ""
    assert default_map["python_exe"] == sys.executable
    assert default_map["metadata_dir"] == os.path.join(default_map["base_dir"], "metadata")
    assert default_map["units_dir"] == os.path.join(default_map["base_dir"], "units")

    run_dir = tmp_path / "run_out"
    run_dir.mkdir()
    overlay_dir = tmp_path / "custom_overlay"
    overlay_dir.mkdir()
    map_file = tmp_path / "custom_map.md"
    map_file.write_text("# map\n", encoding="utf-8")
    target_repo = tmp_path / "target"
    target_repo.mkdir()
    venv_py = tmp_path / "venv_a" / "bin" / "python"
    _write_file(str(venv_py), "#!/bin/sh\n")

    opts = (
        ("--run-dir", str(run_dir)),
        ("--overlay", str(overlay_dir)),
        ("--map", str(map_file)),
        ("--target-repo", str(target_repo)),
        ("--venv", str(tmp_path / "venv_a")),
        ("--unit", "sample_unit"),
    )
    overridden = dict(local_sandbox.resolve_local_paths(str(legacy), opts))
    assert overridden["use_run_dir"] == "true"
    assert overridden["base_dir"] == os.path.realpath(str(run_dir))
    assert overridden["overlay_dir"] == os.path.realpath(str(overlay_dir))
    assert overridden["map_path"] == os.path.realpath(str(map_file))
    assert overridden["target_repo"] == os.path.realpath(str(target_repo))
    assert overridden["python_exe"] == os.path.abspath(str(venv_py))


def test_resolve_local_paths_venv_python3_and_fallback(tmp_path):
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    venv_py3 = tmp_path / "venv_b" / "bin" / "python3"
    _write_file(str(venv_py3), "#!/bin/sh\n")
    paths_b = dict(
        local_sandbox.resolve_local_paths(
            str(legacy),
            (("run_dir", str(run_dir)), ("venv", str(tmp_path / "venv_b"))),
        )
    )
    assert paths_b["python_exe"] == os.path.abspath(str(venv_py3))
    assert paths_b["map_path"] == os.path.join(os.path.realpath(str(run_dir)), "structure_map.md")

    empty_venv = tmp_path / "venv_empty"
    empty_venv.mkdir()
    paths_c = dict(
        local_sandbox.resolve_local_paths(str(legacy), (("--venv", str(empty_venv)),))
    )
    assert paths_c["python_exe"] == sys.executable


# --- 2. resolve_timeout_sec (P7) ---


def test_resolve_timeout_sec_defaults_parsing_and_clamping():
    assert local_sandbox.resolve_timeout_sec(()) == 60
    assert local_sandbox.resolve_timeout_sec((), default_sec=45) == 45
    assert local_sandbox.resolve_timeout_sec((), default_sec=2) == 5
    assert local_sandbox.resolve_timeout_sec((("--timeout", "120"),)) == 120
    assert local_sandbox.resolve_timeout_sec((("timeout", " 15 "),)) == 15
    assert local_sandbox.resolve_timeout_sec((("--timeout", "3"),)) == 5
    assert local_sandbox.resolve_timeout_sec((("--timeout", "0"),)) == 5
    assert local_sandbox.resolve_timeout_sec((("--timeout", "-7"),)) == 5
    assert local_sandbox.resolve_timeout_sec((("--timeout", "not_a_num"),), default_sec=30) == 30
    assert local_sandbox.resolve_timeout_sec((("--timeout", ""),), default_sec=25) == 25


# --- 3. seal_and_format_receipt (P5) ---


def test_seal_and_format_receipt_pass_and_fail_without_unchecked():
    env_ok, text_ok = local_sandbox.seal_and_format_receipt(
        "gate", "local_sandbox.test", (("stage", "kp1"),), (), (), True
    )
    assert ir_core.resolve_exit_code((env_ok,)) == 0
    payload = json.loads(text_ok)
    assert payload["ok"] is True
    assert payload["summary"] == "gate passed"
    assert "unchecked_count" not in payload["details"]
    assert "unchecked_scope" not in payload["details"]

    blocking = Finding(
        code="TEST_FAIL",
        severity="BLOCKING",
        unit_id="local_sandbox",
        pointer="p",
        message="broken",
        suggestion="fix",
    )
    env_fail, text_fail = local_sandbox.seal_and_format_receipt(
        "gate", "local_sandbox.test", (("stage", "kp3"),), (), (blocking,), False
    )
    assert ir_core.resolve_exit_code((env_fail,)) == 1
    assert "status=FAIL" in text_fail
    assert "summary=gate failed" in text_fail
    assert "unchecked_count" not in text_fail


def test_seal_and_format_receipt_explicit_unchecked_json_and_text():
    items = (
        UncheckedItem(item="os_sandbox_isolation", reason="clean_dir fallback"),
        UncheckedItem(item="audit_receipt_custody", reason="explicit bypass"),
    )
    env_j, text_j = local_sandbox.seal_and_format_receipt(
        "gate", "local_sandbox.test", (("stage", "kp3"),), items, (), True
    )
    assert ir_core.resolve_exit_code((env_j,)) == 1
    payload = json.loads(text_j)
    assert payload["ok"] is False
    assert payload["details"]["unchecked_count"] == "2"
    decoded_scope = json.loads(payload["details"]["unchecked_scope"])
    assert decoded_scope == [
        {"item": "os_sandbox_isolation", "reason": "clean_dir fallback"},
        {"item": "audit_receipt_custody", "reason": "explicit bypass"},
    ]

    env_t, text_t = local_sandbox.seal_and_format_receipt(
        "gate", "local_sandbox.test", (("stage", "kp3"),), items, (), False
    )
    assert ir_core.resolve_exit_code((env_t,)) == 1
    assert "status=FAIL" in text_t
    assert "unchecked_count=2" in text_t
    assert (
        "unchecked_scope=os_sandbox_isolation: clean_dir fallback; "
        "audit_receipt_custody: explicit bypass"
    ) in text_t


# --- 4. verify_legacy_integrity ---


def test_verify_legacy_integrity_baseline_hashes_and_corrupt_json(tmp_path):
    legacy = tmp_path / "legacy"
    meta = tmp_path / "metadata"
    meta.mkdir()
    _write_file(str(legacy / "app.py"), "def f():\n    return 1\n")

    # Missing baseline and no .git -> clean
    assert local_sandbox.verify_legacy_integrity(str(legacy), str(meta)) == ()

    # Matching baseline file_hashes -> clean
    app_hash = ir_core.compute_fingerprint(b"def f():\n    return 1\n")
    baseline = {"file_hashes": {"app.py": app_hash}}
    _write_file(str(meta / "surface_baseline.json"), json.dumps(baseline))
    assert local_sandbox.verify_legacy_integrity(str(legacy), str(meta)) == ()

    # Mutate file -> LEGACY_ROOT_MUTATED
    _write_file(str(legacy / "app.py"), "def f():\n    return 2\n")
    mutated = local_sandbox.verify_legacy_integrity(str(legacy), str(meta))
    assert any(f.code == "LEGACY_ROOT_MUTATED" for f in mutated)

    # Corrupt baseline JSON -> BASELINE_TAMPERED
    _write_file(str(meta / "surface_baseline.json"), "{not-valid-json")
    corrupt = local_sandbox.verify_legacy_integrity(str(legacy), str(meta))
    assert any(f.code == "BASELINE_TAMPERED" for f in corrupt)

    # Missing, empty, or non-dict file_hashes in existing baseline -> BASELINE_TAMPERED (fail closed)
    for bad_payload in ({}, {"file_hashes": {}}, {"file_hashes": ["app.py"]}):
        _write_file(str(meta / "surface_baseline.json"), json.dumps(bad_payload))
        bad_findings = local_sandbox.verify_legacy_integrity(str(legacy), str(meta))
        assert any(f.code == "BASELINE_TAMPERED" for f in bad_findings)


def test_verify_legacy_integrity_git_clean_dirty_and_error(tmp_path):
    legacy = tmp_path / "git_legacy"
    meta = tmp_path / "metadata"
    legacy.mkdir()
    meta.mkdir()

    subprocess.run(["git", "init", "-q", str(legacy)], check=True)
    subprocess.run(["git", "-C", str(legacy), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(legacy), "config", "user.name", "Tester"], check=True)
    _write_file(str(legacy / "m.py"), "x = 1\n")
    subprocess.run(["git", "-C", str(legacy), "add", "m.py"], check=True)
    subprocess.run(["git", "-C", str(legacy), "commit", "-q", "-m", "init"], check=True)

    assert local_sandbox.verify_legacy_integrity(str(legacy), str(meta)) == ()

    # Untracked file -> LEGACY_ROOT_DIRTY
    _write_file(str(legacy / "dirty.txt"), "oops\n")
    dirty_findings = local_sandbox.verify_legacy_integrity(str(legacy), str(meta))
    assert any(f.code == "LEGACY_ROOT_DIRTY" for f in dirty_findings)

    # Subprocess error -> LEGACY_ROOT_DIRTY
    with patch("subprocess.run", side_effect=OSError("git missing")):
        err_findings = local_sandbox.verify_legacy_integrity(str(legacy), str(meta))
    assert any(f.code == "LEGACY_ROOT_DIRTY" for f in err_findings)


# --- 5. run_zone_in_sandbox (P3 + P7) ---


def test_run_zone_in_sandbox_error_paths(tmp_path):
    legacy = tmp_path / "legacy"
    work = tmp_path / "work"
    legacy.mkdir()
    work.mkdir()
    spots = SpotTable(spots=())
    plan = TestDiscoveryPlan(test_paths=(), doctest_paths=(), runner_hint="auto", config_files=())

    # Unknown language
    rc, _, _, err_tail, unch, findings = local_sandbox.run_zone_in_sandbox(
        str(legacy), str(work), "nonexistent_lang", "scan", None, spots, (), plan, (), ()
    )
    assert rc == 1
    assert err_tail == ""
    assert unch == ()
    assert any(f.code == "UNKNOWN_LANG_ADAPTER" for f in findings)

    # Invalid test runner
    rc, _, _, _, _, findings = local_sandbox.run_zone_in_sandbox(
        str(legacy),
        str(work),
        "python",
        "scan",
        None,
        spots,
        (),
        plan,
        (),
        (("--test-runner", "bogus"),),
    )
    assert rc == 1
    assert any(f.code == "INVALID_TEST_RUNNER" for f in findings)

    # Unavailable OS sandbox without --allow-unsandboxed
    failing_driver = _make_fake_driver(probe_ok=False)
    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=failing_driver):
        rc, _, _, _, _, findings = local_sandbox.run_zone_in_sandbox(
            str(legacy), str(work), "python", "scan", None, spots, (), plan, (), ()
        )
    assert rc == 1
    assert any(f.code == "SANDBOX_UNAVAILABLE" for f in findings)

    # Mount error
    mount_err_driver = _make_fake_driver(probe_ok=True, mount_err="bad venv mount")
    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=mount_err_driver):
        rc, _, _, _, _, findings = local_sandbox.run_zone_in_sandbox(
            str(legacy), str(work), "python", "scan", None, spots, (), plan, (), ()
        )
    assert rc == 1
    assert any(f.code == "SANDBOX_MOUNT_ERROR" for f in findings)


def test_run_zone_in_sandbox_p7_payload_p3_stderr_redaction_and_mounts(tmp_path):
    legacy = tmp_path / "legacy"
    work = tmp_path / "work"
    extra_dir = tmp_path / "extra_ro"
    legacy.mkdir()
    work.mkdir()
    (work / "src").mkdir()
    extra_dir.mkdir()

    spots = SpotTable(spots=(("mod.py:fn", "mod.py", 1, "fn"),))
    plan = TestDiscoveryPlan(
        test_paths=("tests/test_mod.py",),
        doctest_paths=(),
        runner_hint="pytest",
        config_files=(),
        extra_args=(),
    )

    secret_token = "sk-1234567890abcdef1234567890"
    long_stderr = ("A" * 1500) + f" leak={secret_token} END_MARKER"
    captured: dict[str, object] = {}
    fake_driver = _make_fake_driver(
        probe_ok=True,
        run_result=(0, b"", long_stderr.encode("utf-8"), b""),
        captured=captured,
    )

    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=fake_driver):
        rc, trace, lock, stderr_tail, unchecked, findings = local_sandbox.run_zone_in_sandbox(
            str(legacy),
            str(work),
            "python",
            "scan",
            "mod_unit",
            spots,
            ("mod",),
            plan,
            (str(extra_dir), "/tmp", "/usr", str(tmp_path / "missing_dir")),
            (("--timeout", "20"), ("--test-runner", "unittest")),
            trace_mode="compact_hits",
        )

    assert rc == 0
    assert unchecked == ()
    assert findings == ()
    assert captured["timeout_sec"] == 20
    manifest = captured["manifest"]
    assert isinstance(manifest, RoomManifest)
    assert manifest.network_mode == "offline"
    assert manifest.child_trace_fd == 3
    mount_sources = {m.source_path for m in manifest.mounts}
    assert os.path.realpath(str(extra_dir)) in mount_sources
    assert "/tmp" not in mount_sources
    assert "/usr" not in mount_sources

    stdin_payload = json.loads(captured["stdin_bytes"].decode("utf-8"))
    assert stdin_payload["trace_mode"] == "compact_hits"
    assert stdin_payload["deadline_sec"] == 18
    assert stdin_payload["test_runner"] == "unittest"

    assert secret_token not in stderr_tail
    assert "[REDACTED:openai_key]" in stderr_tail
    assert "END_MARKER" in stderr_tail
    assert len(stderr_tail) <= 1000


def test_run_zone_in_sandbox_redacts_secret_straddling_1000_char_boundary(tmp_path):
    legacy = tmp_path / "legacy"
    work = tmp_path / "work"
    legacy.mkdir()
    work.mkdir()
    spots = SpotTable(spots=())
    plan = TestDiscoveryPlan(test_paths=(), doctest_paths=(), runner_hint="auto", config_files=())

    # Place secret so its prefix is before the last 1000 chars and its suffix is inside the last 1000 chars.
    secret_prefix = "sk-proj-STRADDLE"
    secret_suffix = "1234567890SECRET"
    straddling_stderr = ("B" * 500) + secret_prefix + secret_suffix + " " + ("Z" * 983)
    fake_driver = _make_fake_driver(
        probe_ok=True,
        run_result=(1, b"", straddling_stderr.encode("utf-8"), b""),
    )

    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=fake_driver):
        _, _, _, stderr_tail, _, _ = local_sandbox.run_zone_in_sandbox(
            str(legacy), str(work), "python", "scan", None, spots, (), plan, (), ()
        )

    assert secret_suffix not in stderr_tail
    assert secret_prefix not in stderr_tail
    assert len(stderr_tail) <= 1000
    assert "Z" * 100 in stderr_tail


def test_run_zone_in_sandbox_real_clean_dir_and_legacy_mutation_guard(tmp_path):
    legacy = tmp_path / "legacy"
    work = tmp_path / "work"
    _write_file(str(legacy / "calc.py"), "def add(a, b):\n    return a + b\n")
    _write_file(str(work / "calc.py"), "def add(a, b):\n    return a + b\n")
    _write_file(
        str(work / "test_calc.py"),
        "import unittest\nimport calc\n\nclass TestCalc(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(calc.add(2, 3), 5)\n",
    )

    spots = SpotTable(spots=(("calc.py:add", "calc.py", 1, "add"),))
    plan = TestDiscoveryPlan(
        test_paths=("test_calc.py",),
        doctest_paths=(),
        runner_hint="unittest",
        config_files=(),
        extra_args=(),
    )

    # Real clean_dir run via --allow-unsandboxed (force OS probe failure so clean_dir is selected)
    real_get = adapter_registry.get_sandbox_driver

    def _select_driver(name):
        if name in ("bwrap", "seatbelt"):
            return _make_fake_driver(probe_ok=False)
        return real_get(name)

    with patch("reharn.adapters.registry.get_sandbox_driver", side_effect=_select_driver):
        rc, trace, lock, stderr_tail, unchecked, findings = local_sandbox.run_zone_in_sandbox(
            str(legacy),
            str(work),
            "python",
            "scan",
            None,
            spots,
            ("calc",),
            plan,
            (),
            (("--allow-unsandboxed", "true"), ("--timeout", "30")),
        )

    assert rc == 0
    assert findings == ()
    assert any(u.item == "os_sandbox_isolation" for u in unchecked)
    assert "calc.py:add" in trace.hit_spots
    assert lock.dark_spots == ()

    # Simulate legacy_root mutation during clean_dir execution
    def _mutate_legacy(*_args):
        _write_file(str(legacy / "calc.py"), "def add(a, b):\n    return 999\n")

    mutating_clean = _make_fake_driver(probe_ok=True, on_run=_mutate_legacy)

    def _select_mutating(name):
        if name == "clean_dir":
            return mutating_clean
        return _make_fake_driver(probe_ok=False)

    with patch("reharn.adapters.registry.get_sandbox_driver", side_effect=_select_mutating):
        _, _, _, _, unch2, findings2 = local_sandbox.run_zone_in_sandbox(
            str(legacy),
            str(work),
            "python",
            "scan",
            None,
            spots,
            ("calc",),
            plan,
            (),
            (("--allow-unsandboxed", "true"),),
        )
    assert any(u.item == "os_sandbox_isolation" for u in unch2)
    assert any(f.code == "LEGACY_ROOT_MUTATED" for f in findings2)


# --- 6. run_cmd_in_sandbox (P3 + P7) ---


def test_run_cmd_in_sandbox_errors_and_rewriting(tmp_path):
    legacy = tmp_path / "legacy"
    work = tmp_path / "work"
    legacy.mkdir()
    work.mkdir()

    # Unknown language
    rc, _, _, findings = local_sandbox.run_cmd_in_sandbox(
        str(legacy), str(work), "unknown_lang", "pytest -q", ()
    )
    assert rc == 1
    assert any(f.code == "UNKNOWN_LANG_ADAPTER" for f in findings)

    # Invalid test_cmd cases
    for bad_cmd in ("", "   ", "FOO=1 pytest", "pytest 'unclosed"):
        rc, _, _, findings = local_sandbox.run_cmd_in_sandbox(
            str(legacy), str(work), "python", bad_cmd, ()
        )
        assert rc == 1
        assert any(f.code == "INVALID_TEST_CMD" for f in findings)

    # Unavailable sandbox driver
    with patch(
        "reharn.adapters.registry.get_sandbox_driver",
        return_value=_make_fake_driver(probe_ok=False),
    ):
        rc, _, _, findings = local_sandbox.run_cmd_in_sandbox(
            str(legacy), str(work), "python", "pytest -q", ()
        )
    assert rc == 1
    assert any(f.code == "SANDBOX_UNAVAILABLE" for f in findings)

    # Mount error
    with patch(
        "reharn.adapters.registry.get_sandbox_driver",
        return_value=_make_fake_driver(probe_ok=True, mount_err="mount failed"),
    ):
        rc, _, _, findings = local_sandbox.run_cmd_in_sandbox(
            str(legacy), str(work), "python", "pytest -q", ()
        )
    assert rc == 1
    assert any(f.code == "SANDBOX_MOUNT_ERROR" for f in findings)


def test_run_cmd_in_sandbox_rewrites_timeout_redaction_and_zero_tests(tmp_path):
    legacy = tmp_path / "legacy"
    work = tmp_path / "work"
    legacy.mkdir()
    work.mkdir()

    secret = "sk-abcdef1234567890abcdef"
    captured: dict[str, object] = {}
    driver = _make_fake_driver(
        probe_ok=True,
        run_result=(0, b"ok", (f"prefix {'x' * 1200} {secret}").encode("utf-8"), b""),
        captured=captured,
    )
    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=driver):
        rc, stderr_tail, unchecked, findings = local_sandbox.run_cmd_in_sandbox(
            str(legacy), str(work), "python", "pytest -q", (("--timeout", "25"),)
        )
    assert rc == 0
    assert unchecked == ()
    assert findings == ()
    assert captured["timeout_sec"] == 25
    argv = captured["argv"]
    assert "-m" in argv and "pytest" in argv and "--import-mode=importlib" in argv
    assert secret not in stderr_tail
    assert "[REDACTED:openai_key]" in stderr_tail

    # python3 rewrite + zero-test normalization (rc=0 with Ran 0 tests -> 5; with ERROR -> 1)
    cap2: dict[str, object] = {}
    d_zero = _make_fake_driver(
        probe_ok=True,
        run_result=(0, b"", b"Ran 0 tests in 0.000s\n", b""),
        captured=cap2,
    )
    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=d_zero):
        rc_z, _, _, _ = local_sandbox.run_cmd_in_sandbox(
            str(legacy), str(work), "python", "python3 -m unittest", ()
        )
    assert rc_z == 5
    assert "-B" in cap2["argv"] and "-m" in cap2["argv"]

    d_err5 = _make_fake_driver(
        probe_ok=True,
        run_result=(5, b"Traceback (most recent call last):\nERROR", b"", b""),
    )
    with patch("reharn.adapters.registry.get_sandbox_driver", return_value=d_err5):
        rc_e5, _, _, _ = local_sandbox.run_cmd_in_sandbox(
            str(legacy), str(work), "python", "echo hello", ()
        )
    assert rc_e5 == 1
