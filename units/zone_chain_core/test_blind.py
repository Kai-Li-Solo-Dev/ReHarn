from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
