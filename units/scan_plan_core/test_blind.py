from __future__ import annotations

import dataclasses
import unittest

from reharn.core import ir_core, scan_plan_core as spc


def _make_trace(
    nonce: str,
    exit_code: int = 0,
    cases_passed: int = 1,
    cases_failed: int = 0,
    failure_categories: tuple[str, ...] = (),
    fault_origin: str = "none",
    chains: tuple[ir_core.ExecutionChain, ...] = (),
    hit_spots: tuple[str, ...] = (),
    internal_mock: bool = False,
) -> ir_core.ProbeTrace:
    return ir_core.ProbeTrace(
        nonce=nonce,
        exit_code=exit_code,
        cases_passed=cases_passed,
        cases_failed=cases_failed,
        failure_categories=failure_categories,
        fault_origin=fault_origin,
        chains=chains,
        hit_spots=hit_spots,
        internal_mock=internal_mock,
    )


class TestScanPlanCore(unittest.TestCase):
    def test_dataclasses_are_frozen_with_exact_fields(self) -> None:
        batch = spc.ScanBatch(
            batch_id="batch_000",
            test_paths=("tests/test_a.py",),
            doctest_paths=(),
            extra_args=("-q",),
            risk_tags=(),
            timeout_sec=60,
        )
        plan = spc.ScanExecutionPlan(
            strategy="single_shot",
            trace_mode="full_chains",
            batches=(batch,),
            total_test_files=1,
        )
        trace = _make_trace("n1", hit_spots=("sp1",))
        b_res = spc.BatchTraceResult(
            batch_id="batch_000",
            test_paths=("tests/test_a.py",),
            exit_code=0,
            trace=trace,
            stderr_tail="",
            risk_tags=(),
        )
        lock = ir_core.ChainLock(chains=(), dark_spots=(), mock_cut=False, lock_fp="0" * 64)
        merged = spc.MergedScanResult(
            chain_lock=lock,
            cases_passed=1,
            cases_failed=0,
            failed_batches=(),
            all_passed=True,
            partial_batches=False,
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            batch.timeout_sec = 10  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            plan.strategy = "batched"  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            b_res.exit_code = 1  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            merged.all_passed = False  # type: ignore[misc]

    def test_classify_test_risks_pty_and_network_imports_and_calls(self) -> None:
        files = (
            ("tests/test_z_clean.py", "def test_ok():\n    assert 1 + 1 == 2\n"),
            ("tests/test_pty.py", "import pexpect\nfrom termios import tcgetattr\n"),
            ("tests/test_pty_call.py", "def test_x():\n    pty.openpty()\n"),
            ("tests/test_net_import.py", "import urllib.request\nfrom http import client\n"),
            ("tests/test_net_call.py", "def test_y():\n    socket.create_connection(('a', 1))\n"),
            ("tests/test_both.py", "import httpx\nimport pty\nimport requests\n"),
            ("tests/test_direct_name.py", "def test_z():\n    pexpect('cmd')\n"),
            ("tests/test_http_call.py", "def test_h():\n    http.client.HTTPConnection('h')\n"),
        )
        risks = spc.classify_test_risks(files)
        self.assertEqual([p for p, _ in risks], sorted(p for p, _ in files))
        risk_map = dict(risks)
        self.assertEqual(risk_map["tests/test_z_clean.py"], ())
        self.assertEqual(risk_map["tests/test_pty.py"], ("pty_risk",))
        self.assertEqual(risk_map["tests/test_pty_call.py"], ("pty_risk",))
        self.assertEqual(risk_map["tests/test_net_import.py"], ("network_risk",))
        self.assertEqual(risk_map["tests/test_net_call.py"], ("network_risk",))
        self.assertEqual(risk_map["tests/test_both.py"], ("network_risk", "pty_risk"))
        self.assertEqual(risk_map["tests/test_direct_name.py"], ("pty_risk",))
        self.assertEqual(risk_map["tests/test_http_call.py"], ("network_risk",))

    def test_classify_test_risks_syntax_error_and_empty_and_duplicates(self) -> None:
        self.assertEqual(spc.classify_test_risks(()), ())
        files = (
            ("tests/test_broken.py", "def broken(:\n    import socket\n"),
            ("tests/test_dup.py", "import pty\n"),
            ("tests/test_dup.py", "import requests\n"),
            ("tests/test_non_name_call.py", "def test_f():\n    (lambda: 1)()\n"),
        )
        risk_map = dict(spc.classify_test_risks(files))
        self.assertEqual(risk_map["tests/test_broken.py"], ())
        self.assertEqual(risk_map["tests/test_dup.py"], ("network_risk", "pty_risk"))
        self.assertEqual(risk_map["tests/test_non_name_call.py"], ())

    def test_plan_repo_scan_empty_plan(self) -> None:
        empty_plan = ir_core.TestDiscoveryPlan((), (), "pytest", (), ("-q",))
        exec_plan = spc.plan_repo_scan(100, empty_plan, (), timeout_sec=30, max_batch_size=8)
        self.assertEqual(exec_plan.strategy, "single_shot")
        self.assertEqual(exec_plan.trace_mode, "full_chains")
        self.assertEqual(exec_plan.batches, ())
        self.assertEqual(exec_plan.total_test_files, 0)

    def test_plan_repo_scan_small_single_shot_and_boundary(self) -> None:
        paths = tuple(f"tests/test_{i:02d}.py" for i in range(18))
        doctests = ("src/a.py", "src/b.py")
        disc = ir_core.TestDiscoveryPlan(paths, doctests, "pytest", ("pytest.ini",), ("--doctest-modules",))
        risks = (("tests/test_00.py", ()),)
        exec_plan = spc.plan_repo_scan(500, disc, risks, timeout_sec=45, max_batch_size=8)
        self.assertEqual(exec_plan.strategy, "single_shot")
        self.assertEqual(exec_plan.trace_mode, "full_chains")
        self.assertEqual(exec_plan.total_test_files, 20)
        self.assertEqual(len(exec_plan.batches), 1)
        batch = exec_plan.batches[0]
        self.assertEqual(batch.test_paths, paths)
        self.assertEqual(batch.doctest_paths, doctests)
        self.assertEqual(batch.extra_args, ("--doctest-modules",))
        self.assertEqual(batch.risk_tags, ())
        self.assertEqual(batch.timeout_sec, 45)

    def test_plan_repo_scan_small_with_risky_file_isolates_risky(self) -> None:
        disc = ir_core.TestDiscoveryPlan(
            ("tests/test_a.py", "tests/test_b.py", "tests/test_pty.py"),
            ("pkg/mod.py",),
            "pytest",
            (),
            ("-v",),
        )
        risks = (
            ("tests/test_a.py", ()),
            ("tests/test_pty.py", ("pty_risk",)),
        )
        exec_plan = spc.plan_repo_scan(120, disc, risks, timeout_sec=60, max_batch_size=8)
        self.assertEqual(exec_plan.strategy, "batched")
        self.assertEqual(exec_plan.trace_mode, "full_chains")
        self.assertEqual(exec_plan.total_test_files, 4)
        self.assertEqual(len(exec_plan.batches), 3)
        normal_batches = [b for b in exec_plan.batches if b.test_paths and not b.risk_tags]
        doctest_batches = [b for b in exec_plan.batches if b.doctest_paths]
        risky_batches = [b for b in exec_plan.batches if b.risk_tags]
        self.assertEqual(len(normal_batches), 1)
        self.assertEqual(normal_batches[0].test_paths, ("tests/test_a.py", "tests/test_b.py"))
        self.assertEqual(len(doctest_batches), 1)
        self.assertEqual(doctest_batches[0].doctest_paths, ("pkg/mod.py",))
        self.assertEqual(doctest_batches[0].extra_args, ("-v",))
        self.assertEqual(len(risky_batches), 1)
        self.assertEqual(risky_batches[0].test_paths, ("tests/test_pty.py",))
        self.assertEqual(risky_batches[0].risk_tags, ("pty_risk",))

    def test_plan_repo_scan_large_by_files_and_by_spots_and_clamping(self) -> None:
        many_paths = tuple(f"tests/test_{i:02d}.py" for i in range(21))
        disc_files = ir_core.TestDiscoveryPlan(many_paths, (), "pytest", (), ())
        plan_files = spc.plan_repo_scan(100, disc_files, (), timeout_sec=60, max_batch_size=8)
        self.assertEqual(plan_files.strategy, "batched")
        self.assertEqual(plan_files.trace_mode, "compact_hits")
        self.assertEqual(plan_files.total_test_files, 21)
        self.assertEqual([len(b.test_paths) for b in plan_files.batches], [8, 8, 5])

        disc_spots = ir_core.TestDiscoveryPlan(
            ("tests/test_1.py", "tests/test_2.py"),
            ("src/d1.py", "src/d2.py"),
            "pytest",
            (),
            ("--strict",),
        )
        plan_spots = spc.plan_repo_scan(501, disc_spots, (), timeout_sec=0, max_batch_size=0)
        self.assertEqual(plan_spots.strategy, "batched")
        self.assertEqual(plan_spots.trace_mode, "compact_hits")
        self.assertEqual(len(plan_spots.batches), 4)
        for batch in plan_spots.batches:
            self.assertEqual(batch.timeout_sec, 1)
            self.assertEqual(batch.extra_args, ("--strict",))

    def test_merge_batch_traces_all_passed_and_empty(self) -> None:
        spots = ir_core.SpotTable(
            (("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g"))
        )
        empty_merged = spc.merge_batch_traces(spots, ())
        self.assertEqual(empty_merged.cases_passed, 0)
        self.assertEqual(empty_merged.cases_failed, 0)
        self.assertEqual(empty_merged.failed_batches, ())
        self.assertTrue(empty_merged.all_passed)
        self.assertFalse(empty_merged.partial_batches)
        self.assertEqual(empty_merged.chain_lock.dark_spots, ("sp1", "sp2"))

        c1 = ir_core.ExecutionChain("c1", "test_a", ("sp1",))
        c2 = ir_core.ExecutionChain("c2", "test_b", ("sp2",))
        r1 = spc.BatchTraceResult(
            "batch_000", ("tests/test_a.py",), 0, _make_trace("n1", 0, 3, 0, (), "none", (c1,), ("sp1",)), "", ()
        )
        r2 = spc.BatchTraceResult(
            "batch_001", ("tests/test_b.py",), 0, _make_trace("n2", 0, 4, 0, (), "none", (c2,), ("sp2",)), "", ()
        )
        merged = spc.merge_batch_traces(spots, (r1, r2))
        self.assertTrue(merged.all_passed)
        self.assertFalse(merged.partial_batches)
        self.assertEqual(merged.cases_passed, 7)
        self.assertEqual(merged.cases_failed, 0)
        self.assertEqual(merged.failed_batches, ())
        self.assertEqual(merged.chain_lock.dark_spots, ())
        self.assertEqual(len(merged.chain_lock.chains), 2)

    def test_merge_batch_traces_partial_failure_preserves_hits(self) -> None:
        spots = ir_core.SpotTable(
            (("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g"), ("sp3", "c.py", 3, "h"))
        )
        c1 = ir_core.ExecutionChain("c1", "test_ok", ("sp1", "sp2"))
        c2 = ir_core.ExecutionChain("c2", "test_timeout", ("sp3",))
        ok_batch = spc.BatchTraceResult(
            batch_id="batch_000",
            test_paths=("tests/test_ok.py",),
            exit_code=0,
            trace=_make_trace("n1", 0, 5, 0, (), "none", (c1,), ("sp1", "sp2")),
            stderr_tail="",
            risk_tags=(),
        )
        timeout_batch = spc.BatchTraceResult(
            batch_id="risky_000",
            test_paths=("tests/test_pty.py",),
            exit_code=124,
            trace=_make_trace(
                "n2",
                124,
                1,
                0,
                ("timeout",),
                "environment_error",
                (c2,),
                ("sp3",),
            ),
            stderr_tail="SIGTERM timeout flush",
            risk_tags=("pty_risk",),
        )
        merged = spc.merge_batch_traces(spots, (ok_batch, timeout_batch))
        self.assertFalse(merged.all_passed)
        self.assertTrue(merged.partial_batches)
        self.assertEqual(merged.cases_passed, 6)
        self.assertEqual(merged.cases_failed, 0)
        self.assertEqual(merged.chain_lock.dark_spots, ())
        self.assertEqual(
            merged.failed_batches,
            (("risky_000", 124, "environment_error", ("timeout",), "SIGTERM timeout flush"),),
        )

    def test_merge_batch_traces_all_failed_and_trace_level_failure(self) -> None:
        spots = ir_core.SpotTable((("sp1", "a.py", 1, "f"),))
        r1 = spc.BatchTraceResult(
            batch_id="batch_000",
            test_paths=("tests/test_1.py",),
            exit_code=0,
            trace=_make_trace("n1", 1, 0, 2, ("assertion",), "unit_under_test", (), ("sp1",)),
            stderr_tail="AssertionError",
            risk_tags=(),
        )
        r2 = spc.BatchTraceResult(
            batch_id="batch_001",
            test_paths=("tests/test_2.py",),
            exit_code=0,
            trace=_make_trace("n2", 0, 1, 1, ("test_fail",), "unit_under_test", (), ()),
            stderr_tail="1 failed",
            risk_tags=(),
        )
        merged = spc.merge_batch_traces(spots, (r1, r2))
        self.assertFalse(merged.all_passed)
        self.assertFalse(merged.partial_batches)
        self.assertEqual(merged.cases_passed, 1)
        self.assertEqual(merged.cases_failed, 3)
        self.assertEqual(len(merged.failed_batches), 2)
        self.assertEqual(merged.failed_batches[0], ("batch_000", 1, "unit_under_test", ("assertion",), "AssertionError"))
        self.assertEqual(merged.failed_batches[1], ("batch_001", 0, "unit_under_test", ("test_fail",), "1 failed"))


if __name__ == "__main__":
    unittest.main()
