from __future__ import annotations

import unittest

from reharn.core import ir_core, map_to_env_core as mte


def _make_unit(unit_id: str = "u1", file_path: str = "pkg/u1.py", cut_scope: str = "reconstruct") -> ir_core.UnitContract:
    return ir_core.UnitContract(
        unit_id=unit_id,
        order=1,
        file=file_path,
        zone="core",
        cut_scope=cut_scope,
        depends_on=(),
        allowed_env=("ALLOWED_KEY",),
        allowed_meta_imports=(),
        responsibility="test",
        invariants=(),
        max_cc=6,
        max_nesting=3,
        max_lines=25,
        public_signatures=("def run(x: int) -> int:",),
    )


def _make_policy() -> ir_core.TargetPolicy:
    return ir_core.TargetPolicy("python", True, True, 6, 3, 25, (), True)


class TestMapToEnvCore(unittest.TestCase):
    def test_build_spot_table_merges_and_dedups(self) -> None:
        s1 = ir_core.SpotTable((("sp1", "a.py", 1, "f"),))
        s2 = ir_core.SpotTable((("sp1", "a.py", 1, "f"), ("sp2", "b.py", 2, "g")))
        merged = mte.build_spot_table((s1, s2))
        self.assertEqual(len(merged.spots), 2)

    def test_check_complexity_and_purity(self) -> None:
        u = _make_unit()
        p = _make_policy()
        ok_m = (ir_core.ComplexityMetric("pkg/u1.py", "run", 3, 1, 10),)
        self.assertEqual(mte.check_complexity_and_purity(ok_m, (), u, p), ())
        bad_m = (ir_core.ComplexityMetric("pkg/u1.py", "run", 9, 5, 40),)
        bad_l = (ir_core.LoadEvent("pkg/u1.py", 1, "io_call"),)
        findings = mte.check_complexity_and_purity(bad_m, bad_l, u, p)
        codes = {f.code for f in findings}
        self.assertIn("COMPLEXITY_CC_EXCEEDED", codes)
        self.assertIn("LOAD_PURITY_VIOLATION", codes)

    def test_verify_registered_files_and_signatures(self) -> None:
        u = _make_unit()
        good_lg = ir_core.LinkGraph(("pkg/u1.py",), (), (), (("pkg/u1.py", "run"),))
        self.assertEqual(mte.verify_registered_files_and_signatures((u,), good_lg), ())
        bad_lg = ir_core.LinkGraph((), (), (), ())
        self.assertTrue(len(mte.verify_registered_files_and_signatures((u,), bad_lg)) > 0)

    def test_verify_static_env_flags_undeclared_and_dynamic(self) -> None:
        u = _make_unit()
        ok_sig = (ir_core.EnvSignal("pkg/u1.py", "ALLOWED_KEY", False, False),)
        self.assertEqual(mte.verify_static_env((u,), ok_sig), ())
        bad_sigs = (
            ir_core.EnvSignal("pkg/u1.py", "SECRET_KEY", False, False),
            ir_core.EnvSignal("pkg/u1.py", "<dynamic>", False, True),
        )
        codes = {f.code for f in mte.verify_static_env((u,), bad_sigs)}
        self.assertIn("ENV_UNDECLARED_KEY", codes)
        self.assertIn("ENV_DYNAMIC_KEY", codes)

    def test_verify_preserve_hashes_and_manifest(self) -> None:
        plan = ir_core.RepoCutPlan(
            (ir_core.RepoCutEntry("keep.py", "preserve", "core", "KEEP_COMPAT", "keep"),),
            (("keep.py", "abc123"),),
        )
        self.assertEqual(mte.verify_preserve_hashes(plan, (("keep.py", "abc123"),)), ())
        self.assertTrue(len(mte.verify_preserve_hashes(plan, (("keep.py", "tampered"),))) > 0)
        u = _make_unit()
        self.assertEqual(
            mte.verify_build_manifest((u,), (("pkg/u1.py", "h1"),), (("pkg/u1.py", "h1"),)),
            (),
        )
        self.assertTrue(
            len(mte.verify_build_manifest((u,), (("pkg/u1.py", "h1"),), (("pkg/u1.py", "h2"),))) > 0
        )

    def test_public_surface_diff_and_verify(self) -> None:
        legacy = ir_core.PublicSurfaceInventory(
            exports=("foo", "bar"),
            signatures=(("foo", "(x: int) -> int"),),
            cli_scripts=(("reharn", "reharn:main"),),
            env_keys=("FOO",),
        )
        target = ir_core.PublicSurfaceInventory(
            exports=("foo",),
            signatures=(("foo", "(x: str) -> int"),),
            cli_scripts=(),
            env_keys=(),
        )
        diff = mte.compute_public_surface_diff(legacy, target)
        self.assertEqual(diff.removed_exports, ("bar",))
        self.assertEqual(len(diff.changed_signatures), 1)
        plan = ir_core.RepoCutPlan((), ())
        findings = mte.verify_public_surface_diff(diff, plan, ())
        self.assertTrue(len(findings) >= 4)

    def test_build_data_graph_and_bundle_raw_scan(self) -> None:
        u1 = _make_unit("u1", "a.py")
        u2 = _make_unit("u2", "b.py")
        lg = ir_core.LinkGraph(("a.py", "b.py"), (("a.py", "b.py"),), (), ())
        dg = mte.build_data_graph((u1, u2), lg)
        self.assertTrue(len(dg.nodes) >= 1)
        inv = ir_core.PublicSurfaceInventory((), (), (), ())
        lock = ir_core.ChainLock((), (), False, "0" * 64)
        scan = mte.bundle_raw_system_scan(
            ir_core.SpotTable(()), (), (), lg, (), dg, inv, lock, ()
        )
        self.assertEqual(len(scan.raw_scan_fp), 64)


if __name__ == "__main__":
    unittest.main()
