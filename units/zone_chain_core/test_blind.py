from __future__ import annotations

import json
import unittest

from reharn.core import ir_core, zone_chain_core as zcc


class TestZoneChainCore(unittest.TestCase):
    def test_seal_chain_lock_and_verify_zero_dark(self) -> None:
        spots = ir_core.SpotTable((("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g")))
        chain = ir_core.ExecutionChain("c1", "main", ("sp1", "sp2"))
        trace = ir_core.ProbeTrace(
            nonce="n1",
            exit_code=0,
            cases_passed=2,
            cases_failed=0,
            failure_categories=(),
            fault_origin="none",
            chains=(chain,),
            hit_spots=("sp1", "sp2"),
            internal_mock=False,
        )
        lock = zcc.seal_chain_lock(spots, (trace,))
        self.assertEqual(lock.dark_spots, ())
        self.assertFalse(lock.mock_cut)
        self.assertEqual(len(lock.lock_fp), 64)
        self.assertEqual(zcc.verify_zero_dark_and_mocks(lock, spots), ())

    def test_verify_zero_dark_and_mocks_blocks_dark_and_mock(self) -> None:
        spots = ir_core.SpotTable((("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g")))
        trace = ir_core.ProbeTrace(
            nonce="n1",
            exit_code=0,
            cases_passed=1,
            cases_failed=0,
            failure_categories=(),
            fault_origin="none",
            chains=(),
            hit_spots=("sp1",),
            internal_mock=True,
        )
        lock = zcc.seal_chain_lock(spots, (trace,))
        codes = {f.code for f in zcc.verify_zero_dark_and_mocks(lock, spots)}
        self.assertIn("ZONE_DARK_SPOT", codes)
        self.assertIn("ZONE_MOCK_CUT", codes)

    def test_classify_probe_fault_positive_and_env_error_passthrough(self) -> None:
        ok = ir_core.ProbeTrace("n", 0, 1, 0, (), "none", (), (), False)
        self.assertEqual(zcc.classify_probe_fault(ok, "u.py", "test_u.py"), "none")
        env_err = ir_core.ProbeTrace(
            "n",
            0,
            1,
            0,
            ("test_bug:fake",),
            "environment_error",
            (),
            (),
            False,
        )
        self.assertEqual(
            zcc.classify_probe_fault(env_err, "u.py", "test_u.py"),
            "environment_error",
        )
        test_bug = ir_core.ProbeTrace("n", 1, 0, 1, (), "blind_test_bug", (), (), False)
        self.assertEqual(
            zcc.classify_probe_fault(test_bug, "u.py", "test_u.py"),
            "blind_test_bug",
        )
        unit_fault = ir_core.ProbeTrace("n", 1, 0, 1, (), "unit_under_test", (), (), False)
        self.assertEqual(
            zcc.classify_probe_fault(unit_fault, "u.py", "test_u.py"),
            "unit_under_test",
        )

    def test_build_unit_diagnosis_positive_and_invalid(self) -> None:
        lock = ir_core.ChainLock((), (), False, "0" * 64)
        pkg = zcc.build_unit_diagnosis("u1", 1, "unit_under_test", (), lock, "1 failed")
        self.assertEqual(pkg.unit_id, "u1")
        self.assertEqual(pkg.fault_origin, "unit_under_test")
        with self.assertRaises(ValueError):
            zcc.build_unit_diagnosis("u1", 1, "mystery_fault", (), lock, "boom")

    def test_impacted_units_from_breaks(self) -> None:
        u1 = ir_core.UnitContract("u1", 1, "a.py", "core", "reconstruct", (), (), (), "r", (), 6, 3, 25, ())
        u2 = ir_core.UnitContract("u2", 2, "b.py", "core", "reconstruct", ("u1",), (), (), "r", (), 6, 3, 25, ())
        u3 = ir_core.UnitContract("u3", 3, "c.py", "core", "reconstruct", (), (), (), "r", (), 6, 3, 25, ())
        dg = ir_core.DataGraph((("b.py", ("a.py",)), ("c.py", ())))
        impacted = zcc.impacted_units_from_breaks((u1, u2, u3), dg, ("a.py",))
        self.assertEqual(impacted, ("u1", "u2"))

    def test_verify_test_count_preserved_positive_equal_and_higher(self) -> None:
        self.assertEqual(zcc.verify_test_count_preserved(1, 1, "target_repo"), ())
        self.assertEqual(zcc.verify_test_count_preserved(10, 10, "target_repo"), ())
        self.assertEqual(zcc.verify_test_count_preserved(10, 15, "target_repo"), ())

    def test_verify_test_count_preserved_boundary_non_positive_baseline(self) -> None:
        self.assertEqual(zcc.verify_test_count_preserved(0, 0, "target_repo"), ())
        self.assertEqual(zcc.verify_test_count_preserved(0, 5, "target_repo"), ())
        self.assertEqual(zcc.verify_test_count_preserved(0, -1, "target_repo"), ())
        self.assertEqual(zcc.verify_test_count_preserved(-3, 0, "target_repo"), ())
        self.assertEqual(zcc.verify_test_count_preserved(-5, -10, "target_repo"), ())

    def test_verify_test_count_preserved_negative_regression(self) -> None:
        findings = zcc.verify_test_count_preserved(10, 9, "repo/root")
        self.assertIsInstance(findings, tuple)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.code, "TEST_COUNT_REGRESSION")
        self.assertEqual(finding.severity, "BLOCKING")
        self.assertEqual(finding.unit_id, "zone_chain_core")
        self.assertEqual(finding.pointer, "repo/root")
        self.assertTrue(finding.message.strip())
        self.assertTrue(finding.suggestion.strip())
        self.assertEqual(ir_core.validate_ir_record(finding), ())

    def test_verify_test_count_preserved_negative_drop_to_zero_and_negative_post(self) -> None:
        zero_drop = zcc.verify_test_count_preserved(1, 0, "kp4/target")
        self.assertEqual(len(zero_drop), 1)
        self.assertEqual(zero_drop[0].code, "TEST_COUNT_REGRESSION")
        self.assertEqual(zero_drop[0].severity, "BLOCKING")
        self.assertEqual(zero_drop[0].unit_id, "zone_chain_core")
        self.assertEqual(zero_drop[0].pointer, "kp4/target")

        neg_post = zcc.verify_test_count_preserved(5, -1, "kp4/neg")
        self.assertEqual(len(neg_post), 1)
        self.assertEqual(neg_post[0].code, "TEST_COUNT_REGRESSION")
        self.assertEqual(neg_post[0].severity, "BLOCKING")
        self.assertEqual(neg_post[0].unit_id, "zone_chain_core")
        self.assertEqual(neg_post[0].pointer, "kp4/neg")

    def test_verify_zero_dark_and_mocks_detects_uncovered_spot(self) -> None:
        spots = ir_core.SpotTable(
            (("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g"), ("sp3", "c.py", 3, "h"))
        )
        chain = ir_core.ExecutionChain("c1", "main", ("sp1",))
        lock = ir_core.ChainLock(
            chains=(chain,),
            dark_spots=("sp3",),
            mock_cut=False,
            lock_fp="0" * 64,
        )
        findings = zcc.verify_zero_dark_and_mocks(lock, spots)
        by_code = {(f.code, f.pointer) for f in findings}
        self.assertIn(("ZONE_DARK_SPOT", "sp3"), by_code)
        self.assertIn(("ZONE_UNCOVERED_SPOT", "sp2"), by_code)
        self.assertNotIn(("ZONE_UNCOVERED_SPOT", "sp3"), by_code)

    def test_seal_chain_lock_deduplicates_sorts_and_hashes_canonical_payload(self) -> None:
        spots = ir_core.SpotTable((("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g")))
        c_b = ir_core.ExecutionChain("c2", "entry_b", ("sp2",))
        c_a = ir_core.ExecutionChain("c1", "entry_a", ("sp1",))
        t1 = ir_core.ProbeTrace("n1", 0, 1, 0, (), "none", (c_b, c_a), ("sp1",), False)
        t2 = ir_core.ProbeTrace("n2", 0, 1, 0, (), "none", (c_a,), ("sp2",), False)
        lock = zcc.seal_chain_lock(spots, (t1, t2))
        self.assertEqual(lock.chains, (c_a, c_b))
        self.assertEqual(lock.dark_spots, ())
        expected_payload = {
            "chains": [
                ["c1", "entry_a", ["sp1"]],
                ["c2", "entry_b", ["sp2"]],
            ],
            "dark_spots": [],
            "mock_cut": False,
        }
        expected_fp = ir_core.compute_fingerprint(
            json.dumps(expected_payload, sort_keys=True).encode("utf-8")
        )
        self.assertEqual(lock.lock_fp, expected_fp)

    def test_classify_probe_fault_categories_order_guards_and_fallback(self) -> None:
        first_match_env = ir_core.ProbeTrace(
            "n", 1, 0, 1, ("NONCE_MISMATCH:bad", "test_bug:later"), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(first_match_env, "u.py", "test_u.py"),
            "environment_error",
        )
        case_insensitive_test = ir_core.ProbeTrace(
            "n", 1, 0, 1, ("FAILED in TEST_U.PY",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(case_insensitive_test, "u.py", "test_u.py"),
            "blind_test_bug",
        )
        prefix_blind_test = ir_core.ProbeTrace(
            "n", 1, 0, 1, ("BLIND_TEST_SYNTAX_ERROR",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(prefix_blind_test, "u.py", "test_u.py"),
            "blind_test_bug",
        )
        case_insensitive_unit = ir_core.ProbeTrace(
            "n", 1, 0, 0, ("AssertionError in U.PY",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(case_insensitive_unit, "u.py", "test_u.py"),
            "unit_under_test",
        )
        empty_guards_fallback = ir_core.ProbeTrace(
            "n", 2, 0, 0, ("unrelated_failure",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(empty_guards_fallback, "", ""),
            "environment_error",
        )
        unit_fail_fallback = ir_core.ProbeTrace(
            "n", 1, 0, 2, ("unclassified_assert",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(unit_fail_fallback, "u.py", "test_u.py"),
            "unit_under_test",
        )
        mock_only_unit_fail = ir_core.ProbeTrace(
            "n", 0, 1, 0, (), "none", (), (), True
        )
        self.assertEqual(
            zcc.classify_probe_fault(mock_only_unit_fail, "u.py", "test_u.py"),
            "unit_under_test",
        )

    def test_classify_probe_fault_new_env_categories_classified_as_environment_error(self) -> None:
        categories = (
            "sandbox_env_error",
            "SANDBOX_PERMISSION_DENIED",
            "home_dir_missing",
            "HOME_DIR_UNRESOLVABLE",
            "timeout",
            "batch_TIMEOUT_exceeded",
            "oversized_trace_frame",
            "OVERSIZED_PAYLOAD",
            "no_tests_collected",
            "pytest_NO_TESTS_COLLECTED",
            "missing_trace",
            "env_setup_failed",
        )
        for cat in categories:
            trace = ir_core.ProbeTrace(
                nonce="n",
                exit_code=1,
                cases_passed=0,
                cases_failed=2,
                failure_categories=(cat,),
                fault_origin="none",
                chains=(),
                hit_spots=(),
                internal_mock=False,
            )
            self.assertEqual(
                zcc.classify_probe_fault(trace, "u.py", "test_u.py"),
                "environment_error",
                msg=f"category {cat!r} should classify as environment_error",
            )

    def test_classify_probe_fault_new_env_category_precedence_and_first_match(self) -> None:
        env_first = ir_core.ProbeTrace(
            "n", 1, 0, 1, ("sandbox_failed", "test_bug:later"), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(env_first, "u.py", "test_u.py"),
            "environment_error",
        )
        test_bug_same_cat = ir_core.ProbeTrace(
            "n", 1, 0, 1, ("test_bug:timeout_in_fixture",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(test_bug_same_cat, "u.py", "test_u.py"),
            "blind_test_bug",
        )
        env_overrides_unit_file_same_cat = ir_core.ProbeTrace(
            "n", 1, 0, 1, ("timeout while importing u.py",), "none", (), (), False
        )
        self.assertEqual(
            zcc.classify_probe_fault(env_overrides_unit_file_same_cat, "u.py", "test_u.py"),
            "environment_error",
        )

    def test_impacted_units_from_breaks_multi_hop_transitive_bfs_with_cycle(self) -> None:
        u1 = ir_core.UnitContract("u1", 1, "a.py", "core", "reconstruct", (), (), (), "r", (), 6, 3, 25, ())
        u2 = ir_core.UnitContract("u2", 2, "b.py", "core", "reconstruct", ("u1",), (), (), "r", (), 6, 3, 25, ())
        u3 = ir_core.UnitContract("u3", 3, "c.py", "core", "reconstruct", ("u2",), (), (), "r", (), 6, 3, 25, ())
        u4 = ir_core.UnitContract("u4", 4, "d.py", "core", "reconstruct", ("u3",), (), (), "r", (), 6, 3, 25, ())
        u5 = ir_core.UnitContract("u5", 5, "e.py", "core", "reconstruct", (), (), (), "r", (), 6, 3, 25, ())
        dg = ir_core.DataGraph(
            (
                ("b.py", ("a.py", "c.py")),
                ("c.py", ("b.py",)),
                ("d.py", ("c.py",)),
                ("e.py", ()),
            )
        )
        impacted = zcc.impacted_units_from_breaks((u1, u2, u3, u4, u5), dg, ("a.py",))
        self.assertEqual(impacted, ("u1", "u2", "u3", "u4"))

    def test_impacted_units_from_breaks_empty_and_unknown_seeds(self) -> None:
        u1 = ir_core.UnitContract("u1", 1, "a.py", "core", "reconstruct", (), (), (), "r", (), 6, 3, 25, ())
        dg = ir_core.DataGraph((("a.py", ()),))
        self.assertEqual(zcc.impacted_units_from_breaks((u1,), dg, ()), ())
        self.assertEqual(zcc.impacted_units_from_breaks((u1,), dg, ("missing.py",)), ())


if __name__ == "__main__":
    unittest.main()
