from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock

from reharn.core import ir_core
from reharn.core.ir_core import ChainLock, Finding, ProbeTrace, SpotTable, UncheckedItem
from reharn.units import local_scan


def _write_file(root: str, rel_path: str, content: str) -> str:
    full_path = os.path.join(root, rel_path)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return full_path


def _make_sample_repo(repo_dir: str) -> None:
    _write_file(
        repo_dir,
        "pyproject.toml",
        '[project]\nname = "sample"\nversion = "0.1.0"\n'
        '[tool.pytest.ini_options]\naddopts = "--doctest-modules -q"\n',
    )
    _write_file(
        repo_dir,
        "pkg/__init__.py",
        "",
    )
    _write_file(
        repo_dir,
        "pkg/math_ops.py",
        'def add(a: int, b: int) -> int:\n'
        '    """Add two integers.\n\n'
        '    >>> add(1, 2)\n'
        '    3\n'
        '    """\n'
        '    return a + b\n\n\n'
        'def unused_helper(x: int) -> int:\n'
        '    return x * 2\n',
    )
    _write_file(
        repo_dir,
        "tests/test_math.py",
        "from pkg.math_ops import add\n\n\n"
        "def test_add() -> None:\n"
        "    assert add(2, 3) == 5\n",
    )


def _make_trace(
    exit_code: int = 0,
    cases_passed: int = 1,
    cases_failed: int = 0,
    failure_categories: tuple[str, ...] = (),
    fault_origin: str = "none",
    hit_spots: tuple[str, ...] = (),
    internal_mock: bool = False,
) -> ProbeTrace:
    return ProbeTrace(
        nonce="testnonce",
        exit_code=exit_code,
        cases_passed=cases_passed,
        cases_failed=cases_failed,
        failure_categories=failure_categories,
        fault_origin=fault_origin,
        chains=(),
        hit_spots=hit_spots,
        internal_mock=internal_mock,
    )


def _make_chain_lock(spot_table: SpotTable, hit_spots: tuple[str, ...]) -> ChainLock:
    hit_set = set(hit_spots)
    dark = tuple(s[0] for s in spot_table.spots if s[0] not in hit_set)
    return ChainLock(
        chains=(),
        dark_spots=dark,
        mock_cut=False,
        lock_fp="lockfp",
    )


class TestLocalScanStaticAndModes(unittest.TestCase):
    def test_static_only_mode_discovers_tests_and_skips_dark_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            opts = (("--run-dir", run_dir), ("--json", "true"))

            env, text = local_scan.execute_local_scan(repo_dir, "python", opts)
            payload = json.loads(text)

            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(payload["ok"])
            details = payload["details"]
            self.assertEqual(details["scan_mode"], "static_only")
            self.assertGreaterEqual(int(details["discovered_test_count"]), 1)
            self.assertIn("discovered_doctest_count", details)
            codes = [f.code for f in env.findings]
            self.assertNotIn("SCAN_DARK_SPOTS_PRESENT", codes)

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            self.assertTrue(os.path.isfile(baseline_path))
            with open(baseline_path, "r", encoding="utf-8") as fh:
                baseline = json.load(fh)
            self.assertEqual(baseline["baseline_test_count"], 0)
            self.assertIn("baseline_test_plan", baseline)
            self.assertIn("baseline_fp", baseline)

    def test_zone_auto_mode_plans_with_doctests_and_extra_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            seen_plans: list[tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], str]] = []
            succeeded_passed: list[int] = []

            def fake_zone(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                seen_plans.append(
                    (test_plan.test_paths, test_plan.doctest_paths, test_plan.extra_args, trace_mode)
                )
                all_spots = tuple(s[0] for s in spot_table.spots)
                per_batch_passed = len(test_plan.test_paths) + len(test_plan.doctest_paths)
                succeeded_passed.append(per_batch_passed)
                trace = _make_trace(exit_code=0, cases_passed=per_batch_passed, hit_spots=all_spots)
                return (0, trace, _make_chain_lock(spot_table, all_spots), "", (), ())

            opts = (("--run-dir", run_dir), ("--run-tests", "true"), ("--json", "true"))
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_zone):
                env, text = local_scan.execute_local_scan(repo_dir, "python", opts)

            payload = json.loads(text)
            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["details"]["scan_mode"], "zone_auto")
            self.assertGreaterEqual(len(seen_plans), 1)
            all_tests = [p for plan in seen_plans for p in plan[0]]
            all_doctests = [p for plan in seen_plans for p in plan[1]]
            self.assertIn("tests/test_math.py", all_tests)
            self.assertIn("pkg/math_ops.py", all_doctests)
            self.assertTrue(any("--doctest-modules" in args for _, _, args, _ in seen_plans))

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            with open(baseline_path, "r", encoding="utf-8") as fh:
                baseline = json.load(fh)
            self.assertGreaterEqual(sum(succeeded_passed), 2)
            self.assertEqual(baseline["baseline_test_count"], sum(succeeded_passed))
            self.assertIn("tests/test_math.py", baseline["baseline_test_plan"]["test_paths"])
            self.assertIn("pkg/math_ops.py", baseline["baseline_test_plan"]["doctest_paths"])

    def test_zone_paths_mode_respects_excludes_and_preserves_extra_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            _write_file(repo_dir, "tests/test_skip.py", "def test_skip() -> None:\n    assert True\n")
            seen_plans: list[ir_core.TestDiscoveryPlan] = []

            def fake_zone(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                seen_plans.append(test_plan)
                all_spots = tuple(s[0] for s in spot_table.spots)
                trace = _make_trace(exit_code=0, cases_passed=2, hit_spots=all_spots)
                return (0, trace, _make_chain_lock(spot_table, all_spots), "", (), ())

            opts = (
                ("--run-dir", run_dir),
                ("--test-paths", "tests/test_math.py,tests/test_skip.py,pkg/math_ops.py"),
                ("--exclude-tests", "tests/test_skip.py"),
                ("--json", "true"),
            )
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_zone):
                env, text = local_scan.execute_local_scan(repo_dir, "python", opts)

            payload = json.loads(text)
            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertEqual(payload["details"]["scan_mode"], "zone_paths")
            self.assertEqual(len(seen_plans), 1)
            self.assertEqual(seen_plans[0].test_paths, ("tests/test_math.py",))
            self.assertEqual(seen_plans[0].doctest_paths, ("pkg/math_ops.py",))
            self.assertIn("--doctest-modules", seen_plans[0].extra_args)

    def test_cmd_mode_pass_fail_and_timeout_propagate_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            base_opts = (("--run-dir", run_dir), ("--test-cmd", "pytest -q"), ("--json", "true"))

            with mock.patch(
                "reharn.units.local_sandbox.run_cmd_in_sandbox",
                return_value=(0, "", (), ()),
            ):
                env_ok, text_ok = local_scan.execute_local_scan(repo_dir, "python", base_opts)
            payload_ok = json.loads(text_ok)
            self.assertEqual(ir_core.resolve_exit_code((env_ok,)), 0)
            self.assertEqual(payload_ok["details"]["scan_mode"], "cmd")
            self.assertEqual(payload_ok["details"]["zone_skipped"], "true")
            self.assertNotIn("SCAN_DARK_SPOTS_PRESENT", [f.code for f in env_ok.findings])

            with mock.patch(
                "reharn.units.local_sandbox.run_cmd_in_sandbox",
                return_value=(1, "AssertionError: cmd failed", (), ()),
            ):
                env_fail, text_fail = local_scan.execute_local_scan(repo_dir, "python", base_opts)
            self.assertNotEqual(ir_core.resolve_exit_code((env_fail,)), 0)
            fail_findings = [f for f in env_fail.findings if f.code == "SCAN_TESTS_FAILED"]
            self.assertEqual(len(fail_findings), 1)
            self.assertIn("AssertionError: cmd failed", fail_findings[0].message)
            self.assertIn("AssertionError: cmd failed", json.loads(text_fail)["details"].get("stderr_tail", ""))

            with mock.patch(
                "reharn.units.local_sandbox.run_cmd_in_sandbox",
                return_value=(124, "hung waiting on subprocess", (), ()),
            ):
                env_to, _ = local_scan.execute_local_scan(repo_dir, "python", base_opts)
            to_findings = [f for f in env_to.findings if f.code == "SCAN_TESTS_TIMEOUT"]
            self.assertEqual(len(to_findings), 1)
            self.assertIn("hung waiting on subprocess", to_findings[0].message)


class TestLocalScanBatchedDiagnosticsAndDarkSpots(unittest.TestCase):
    def test_batched_partial_failure_preserves_hits_and_records_unchecked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            _write_file(
                repo_dir,
                "tests/test_pty_hang.py",
                "import pty\n\n\ndef test_hang() -> None:\n    assert pty is not None\n",
            )
            succeeded_passed: list[int] = []

            def fake_zone(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                add_spots = tuple(s[0] for s in spot_table.spots if "add" in s[0])
                if "tests/test_pty_hang.py" in test_plan.test_paths:
                    trace = _make_trace(
                        exit_code=124,
                        cases_passed=1,
                        cases_failed=1,
                        failure_categories=("timeout",),
                        fault_origin="environment_error",
                        hit_spots=(),
                    )
                    return (124, trace, _make_chain_lock(spot_table, ()), "PTY timeout stderr", (), ())
                per_batch_passed = len(test_plan.test_paths) + len(test_plan.doctest_paths)
                succeeded_passed.append(per_batch_passed)
                trace = _make_trace(exit_code=0, cases_passed=per_batch_passed, hit_spots=add_spots)
                return (0, trace, _make_chain_lock(spot_table, add_spots), "", (), ())

            opts = (("--run-dir", run_dir), ("--test-paths", "auto"), ("--json", "true"))
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_zone):
                env, text = local_scan.execute_local_scan(repo_dir, "python", opts)

            payload = json.loads(text)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertGreaterEqual(int(payload["details"]["hit_count"]), 1)

            to_findings = [f for f in env.findings if f.code == "SCAN_TESTS_TIMEOUT"]
            self.assertEqual(len(to_findings), 1)
            self.assertIn("environment_error", to_findings[0].message)
            self.assertIn("timeout", to_findings[0].message)
            self.assertIn("PTY timeout stderr", to_findings[0].message)
            self.assertIn("timeout", payload["details"]["failure_categories"])
            self.assertIn("environment_error", payload["details"]["fault_origin"])
            self.assertIn("PTY timeout stderr", payload["details"]["stderr_tail"])

            unchecked_items = [u.item for u in env.unchecked_scope]
            self.assertIn("baseline_partial_batches", unchecked_items)

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            with open(baseline_path, "r", encoding="utf-8") as fh:
                baseline = json.load(fh)
            self.assertGreaterEqual(sum(succeeded_passed), 2)
            self.assertEqual(baseline["baseline_test_count"], sum(succeeded_passed))
            baseline_unchecked = [u["item"] for u in baseline.get("unchecked_scope", [])]
            self.assertIn("baseline_partial_batches", baseline_unchecked)

    def test_p3_zone_failure_diagnostics_include_categories_origin_and_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)

            def fake_zone(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                trace = _make_trace(
                    exit_code=1,
                    cases_passed=0,
                    cases_failed=1,
                    failure_categories=("assertion_error",),
                    fault_origin="unit_under_test",
                    hit_spots=(),
                )
                return (1, trace, _make_chain_lock(spot_table, ()), "E   AssertionError: 2 != 3", (), ())

            opts = (("--run-dir", run_dir), ("--run-tests", "true"), ("--json", "true"))
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_zone):
                env, text = local_scan.execute_local_scan(repo_dir, "python", opts)

            payload = json.loads(text)
            fail_findings = [f for f in env.findings if f.code == "SCAN_TESTS_FAILED"]
            self.assertEqual(len(fail_findings), 1)
            msg = fail_findings[0].message
            self.assertIn("assertion_error", msg)
            self.assertIn("unit_under_test", msg)
            self.assertIn("AssertionError: 2 != 3", msg)
            self.assertEqual(payload["details"]["fault_origin"], "unit_under_test")
            self.assertEqual(payload["details"]["failure_categories"], "assertion_error")

    def test_p4_dark_spots_warning_keeps_ok_true_and_bounds_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            many_fns = "\n\n".join(f"def dark_fn_{i:02d}() -> int:\n    return {i}\n" for i in range(60))
            _write_file(repo_dir, "pkg/many.py", many_fns)

            def fake_zone(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                add_spots = tuple(s[0] for s in spot_table.spots if "add" in s[0])
                trace = _make_trace(exit_code=0, cases_passed=1, hit_spots=add_spots)
                return (0, trace, _make_chain_lock(spot_table, add_spots), "", (), ())

            opts = (("--run-dir", run_dir), ("--run-tests", "true"), ("--json", "true"))
            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_zone):
                env, text = local_scan.execute_local_scan(repo_dir, "python", opts)

            payload = json.loads(text)
            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertTrue(payload["ok"])

            dark_warnings = [f for f in env.findings if f.code == "SCAN_DARK_SPOTS_PRESENT"]
            self.assertEqual(len(dark_warnings), 1)
            self.assertEqual(dark_warnings[0].severity, "WARNING")

            detail_dark = payload["details"]["dark_spots"].split(",")
            self.assertEqual(len(detail_dark), 50)

            baseline_path = os.path.join(run_dir, "metadata", "surface_baseline.json")
            with open(baseline_path, "r", encoding="utf-8") as fh:
                baseline = json.load(fh)
            self.assertGreater(len(baseline["dark_spots"]), 50)
            self.assertEqual(baseline["dark_spots"], sorted(baseline["dark_spots"]))


class TestLocalScanUnitAndErrors(unittest.TestCase):
    def _setup_unit_workspace(self, tmp: str, blind_source: str) -> tuple[str, str]:
        repo_dir = os.path.join(tmp, "repo")
        run_dir = os.path.join(tmp, "run")
        _make_sample_repo(repo_dir)
        map_md = (
            "```toml\n"
            "[target_policy]\nlang = \"python\"\nstdlib_only = true\n"
            "forbid_inline_branch = true\ndefault_max_cc = 6\n"
            "default_max_nesting = 3\ndefault_max_lines = 25\n"
            "allowed_third_party = []\nrequire_load_purity = true\n\n"
            "[tier_policy]\ntiers = [\"unit\"]\n"
            "[tier_policy.allowed_deps]\nunit = [\"unit\"]\n\n"
            "[unit.math_ops]\nunit_id = \"math_ops\"\norder = 1\n"
            "file = \"pkg/math_ops.py\"\nzone = \"unit\"\ncut_scope = \"adapt\"\n"
            "depends_on = []\nallowed_env = []\nallowed_meta_imports = []\n"
            "responsibility = \"math\"\ninvariants = []\n"
            "max_cc = 6\nmax_nesting = 3\nmax_lines = 25\n"
            "public_signatures = [\"def add(a: int, b: int) -> int:\"]\n"
            "```\n"
        )
        _write_file(run_dir, "structure_map.md", map_md)
        _write_file(run_dir, "units/math_ops/test_blind.py", blind_source)
        return (repo_dir, run_dir)

    def test_unit_scan_blocks_forbidden_ast_before_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_test = "def test_bad() -> None:\n    eval('1 + 1')\n"
            repo_dir, run_dir = self._setup_unit_workspace(tmp, bad_test)
            opts = (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true"))

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox") as mock_zone:
                env, _ = local_scan.execute_local_scan(repo_dir, "python", opts)
                mock_zone.assert_not_called()

            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertIn("FORBIDDEN_EVAL_EXEC", [f.code for f in env.findings])

    def test_unit_scan_rejects_symlink_in_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_test = "from pkg.math_ops import add\n\ndef test_ok() -> None:\n    assert add(1, 2) == 3\n"
            repo_dir, run_dir = self._setup_unit_workspace(tmp, good_test)
            external_file = _write_file(tmp, "external_secret.txt", "do not read\n")
            overlay_pkg = os.path.join(run_dir, "overlay", "pkg")
            os.makedirs(overlay_pkg, exist_ok=True)
            os.symlink(external_file, os.path.join(overlay_pkg, "linked.py"))
            opts = (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true"))

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox") as mock_zone:
                env, text = local_scan.execute_local_scan(repo_dir, "python", opts)
                mock_zone.assert_not_called()

            payload = json.loads(text)
            self.assertNotEqual(ir_core.resolve_exit_code((env,)), 0)
            self.assertFalse(payload["ok"])
            self.assertIn("OVERLAY_SYMLINK_FORBIDDEN", [f.code for f in env.findings])

    def test_unit_scan_success_with_dark_spot_warning_and_p3_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_test = "from pkg.math_ops import add\n\ndef test_ok() -> None:\n    assert add(1, 2) == 3\n"
            repo_dir, run_dir = self._setup_unit_workspace(tmp, good_test)
            opts = (("--run-dir", run_dir), ("--unit", "math_ops"), ("--json", "true"))

            def fake_pass(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                add_spots = tuple(s[0] for s in spot_table.spots if "add" in s[0])
                trace = _make_trace(exit_code=0, cases_passed=1, hit_spots=add_spots)
                return (0, trace, _make_chain_lock(spot_table, add_spots), "", (), ())

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_pass):
                env_ok, text_ok = local_scan.execute_local_scan(repo_dir, "python", opts)
            payload_ok = json.loads(text_ok)
            self.assertEqual(ir_core.resolve_exit_code((env_ok,)), 0)
            self.assertTrue(payload_ok["ok"])
            self.assertIn("unused_helper", payload_ok["details"]["dark_spots"])
            self.assertIn("SCAN_DARK_SPOTS_PRESENT", [f.code for f in env_ok.findings])

            def fake_fail(
                legacy_root: str, work_dir: str, lang_id: str, stage: str,
                unit_id: str | None, spot_table: SpotTable, cut_modules: tuple[str, ...],
                test_plan: ir_core.TestDiscoveryPlan, extra_ro_dirs: tuple[str, ...],
                opts: tuple[tuple[str, str], ...], trace_mode: str = "full_chains",
            ) -> tuple[int, ProbeTrace, ChainLock, str, tuple[UncheckedItem, ...], tuple[Finding, ...]]:
                trace = _make_trace(
                    exit_code=1,
                    cases_passed=0,
                    cases_failed=1,
                    failure_categories=("assertion_error",),
                    fault_origin="unit_under_test",
                    hit_spots=(),
                    internal_mock=True,
                )
                return (1, trace, _make_chain_lock(spot_table, ()), "unit stderr detail", (), ())

            with mock.patch("reharn.units.local_sandbox.run_zone_in_sandbox", side_effect=fake_fail):
                env_fail, _ = local_scan.execute_local_scan(repo_dir, "python", opts)
            codes = [f.code for f in env_fail.findings]
            self.assertIn("MOCK_CUT", codes)
            blind_f = [f for f in env_fail.findings if f.code == "BLIND_TEST_FAILED"]
            self.assertEqual(len(blind_f), 1)
            self.assertIn("assertion_error", blind_f[0].message)
            self.assertIn("unit_under_test", blind_f[0].message)
            self.assertIn("unit stderr detail", blind_f[0].message)

    def test_fail_closed_invalid_root_runner_and_lang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_dir = os.path.join(tmp, "does_not_exist")
            env_miss, _ = local_scan.execute_local_scan(missing_dir, "python", (("--json", "true"),))
            self.assertIn("LEGACY_ROOT_NOT_FOUND", [f.code for f in env_miss.findings])

            repo_dir = os.path.join(tmp, "repo")
            _make_sample_repo(repo_dir)
            env_runner, _ = local_scan.execute_local_scan(
                repo_dir, "python", (("--test-runner", "nose"), ("--json", "true"))
            )
            self.assertIn("INVALID_TEST_RUNNER", [f.code for f in env_runner.findings])

            env_lang, _ = local_scan.execute_local_scan(repo_dir, "cobol", (("--json", "true"),))
            self.assertIn("UNKNOWN_LANG_ADAPTER", [f.code for f in env_lang.findings])

    def test_static_scan_collects_and_sorts_env_and_load_hotspots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            _make_sample_repo(repo_dir)
            _write_file(
                repo_dir,
                "pkg/env_mod.py",
                "import os\n\n"
                "BOOT = print('init')\n\n"
                "def read_cfg(key: str) -> str:\n"
                "    static_v = os.getenv('APP_MODE', 'dev')\n"
                "    dyn_v = os.getenv(key)\n"
                "    return str(static_v) + str(dyn_v)\n",
            )
            opts = (("--run-dir", run_dir), ("--json", "true"))
            env, text = local_scan.execute_local_scan(repo_dir, "python", opts)
            self.assertEqual(ir_core.resolve_exit_code((env,)), 0)
            details = json.loads(text)["details"]
            self.assertGreaterEqual(int(details["static_env_count"]), 1)
            self.assertGreaterEqual(int(details["dynamic_env_count"]), 1)
            self.assertGreaterEqual(int(details["load_event_count"]), 1)
            self.assertGreaterEqual(int(details["hotspot_count"]), 2)


if __name__ == "__main__":
    unittest.main()
