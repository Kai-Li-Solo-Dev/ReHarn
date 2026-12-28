from __future__ import annotations

import unittest

from reharn.core import ir_core, map_to_env_core as mte


def _make_unit(
    unit_id: str = "u1",
    file_path: str = "pkg/u1.py",
    cut_scope: str = "reconstruct",
    allowed_env: tuple[str, ...] = ("ALLOWED_KEY",),
) -> ir_core.UnitContract:
    return ir_core.UnitContract(
        unit_id=unit_id,
        order=1,
        file=file_path,
        zone="core",
        cut_scope=cut_scope,
        depends_on=(),
        allowed_env=allowed_env,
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

    def test_verify_static_env_rejects_wildcard_waiver_in_adapt_and_reconstruct(self) -> None:
        u_adapt = _make_unit("u_adapt", "pkg/adapt.py", cut_scope="adapt", allowed_env=("*",))
        u_preserve = _make_unit("u_keep", "pkg/keep.py", cut_scope="preserve", allowed_env=())
        sigs = (
            ir_core.EnvSignal("pkg/adapt.py", "UNDECLARED_SECRET", False, False),
            ir_core.EnvSignal("pkg/adapt.py", "<dynamic>", False, True),
            ir_core.EnvSignal("pkg/keep.py", "ANY_KEY", False, True),
        )
        findings = mte.verify_static_env((u_adapt, u_preserve), sigs)
        codes = {f.code for f in findings}
        self.assertEqual(codes, {"ENV_UNDECLARED_KEY", "ENV_DYNAMIC_KEY"})
        self.assertTrue(all(f.unit_id == "u_adapt" for f in findings))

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

    def test_verify_preserve_hashes_fails_closed_when_preserve_hashes_empty(self) -> None:
        plan = ir_core.RepoCutPlan(
            entries=(
                ir_core.RepoCutEntry("keep_a.py", "preserve", "core", "KEEP_COMPAT", "keep a"),
                ir_core.RepoCutEntry("keep_b.py", "preserve", "core", "KEEP_COMPAT", "keep b"),
                ir_core.RepoCutEntry("adapt_c.py", "adapt", "core", "KEEP_COMPAT", "adapt c"),
            ),
            preserve_hashes=(),
        )
        findings = mte.verify_preserve_hashes(
            plan,
            (("keep_a.py", "aaa"), ("keep_b.py", "bbb"), ("adapt_c.py", "ccc")),
        )
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.code == "PRESERVE_HASH_MISSING" for f in findings))
        self.assertTrue(all(f.severity == "BLOCKING" for f in findings))
        self.assertEqual({f.pointer for f in findings}, {"keep_a.py", "keep_b.py"})

    def test_verify_preserve_hashes_detects_single_missing_preserve_entry(self) -> None:
        plan = ir_core.RepoCutPlan(
            entries=(
                ir_core.RepoCutEntry("keep_1.py", "preserve", "core", "KEEP_COMPAT", "keep 1"),
                ir_core.RepoCutEntry("keep_2.py", "preserve", "core", "KEEP_COMPAT", "keep 2"),
            ),
            preserve_hashes=(("keep_1.py", "hash1"),),
        )
        findings = mte.verify_preserve_hashes(
            plan,
            (("keep_1.py", "hash1"), ("keep_2.py", "hash2")),
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "PRESERVE_HASH_MISSING")
        self.assertEqual(findings[0].severity, "BLOCKING")
        self.assertEqual(findings[0].pointer, "keep_2.py")

    def test_verify_preserve_hashes_rejects_empty_and_whitespace_hashes(self) -> None:
        plan = ir_core.RepoCutPlan(
            entries=(
                ir_core.RepoCutEntry("empty_hash.py", "preserve", "core", "KEEP_COMPAT", "empty"),
                ir_core.RepoCutEntry("ws_hash.py", "preserve", "core", "KEEP_COMPAT", "ws"),
                ir_core.RepoCutEntry("good.py", "preserve", "core", "KEEP_COMPAT", "good"),
            ),
            preserve_hashes=(
                ("empty_hash.py", ""),
                ("ws_hash.py", "   \t\n "),
                ("good.py", "validhash"),
            ),
        )
        findings = mte.verify_preserve_hashes(
            plan,
            (("empty_hash.py", "h1"), ("ws_hash.py", "h2"), ("good.py", "validhash")),
        )
        self.assertEqual(
            {(f.code, f.severity, f.pointer) for f in findings},
            {
                ("PRESERVE_HASH_MISSING", "BLOCKING", "empty_hash.py"),
                ("PRESERVE_HASH_MISSING", "BLOCKING", "ws_hash.py"),
            },
        )

    def test_verify_preserve_hashes_passes_when_all_preserve_entries_match(self) -> None:
        plan = ir_core.RepoCutPlan(
            entries=(
                ir_core.RepoCutEntry("keep_1.py", "preserve", "core", "KEEP_COMPAT", "keep 1"),
                ir_core.RepoCutEntry("keep_2.py", "preserve", "core", "KEEP_COMPAT", "keep 2"),
                ir_core.RepoCutEntry("mod_3.py", "adapt", "core", "KEEP_COMPAT", "adapt 3"),
                ir_core.RepoCutEntry("new_4.py", "reconstruct", "core", "KEEP_COMPAT", "new 4"),
            ),
            preserve_hashes=(
                ("keep_1.py", "sha_1"),
                ("keep_2.py", "sha_2"),
            ),
        )
        findings = mte.verify_preserve_hashes(
            plan,
            (("keep_1.py", "sha_1"), ("keep_2.py", "sha_2"), ("mod_3.py", "sha_3")),
        )
        self.assertEqual(findings, ())

    def test_verify_preserve_hashes_still_reports_missing_and_mismatched_target_files(self) -> None:
        plan = ir_core.RepoCutPlan(
            entries=(
                ir_core.RepoCutEntry("missing_in_target.py", "preserve", "core", "KEEP_COMPAT", "m"),
                ir_core.RepoCutEntry("mismatch.py", "preserve", "core", "KEEP_COMPAT", "mm"),
            ),
            preserve_hashes=(
                ("missing_in_target.py", "sha_a"),
                ("mismatch.py", "sha_b"),
            ),
        )
        findings = mte.verify_preserve_hashes(
            plan,
            (("mismatch.py", "sha_wrong"),),
        )
        self.assertEqual(
            {(f.code, f.severity, f.pointer) for f in findings},
            {
                ("PRESERVE_FILE_MISSING", "BLOCKING", "missing_in_target.py"),
                ("PRESERVE_HASH_MISMATCH", "BLOCKING", "mismatch.py"),
            },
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

    def test_compute_public_surface_diff_detects_duplicate_name_signature_break(self) -> None:
        legacy = ir_core.PublicSurfaceInventory(
            exports=("run",),
            signatures=(
                ("run", "(x: int) -> int"),
                ("run", "(text: str) -> bool"),
            ),
            cli_scripts=(),
            env_keys=(),
        )
        target = ir_core.PublicSurfaceInventory(
            exports=("run",),
            signatures=(
                ("run", "(x: float) -> int"),
                ("run", "(text: str) -> bool"),
            ),
            cli_scripts=(),
            env_keys=(),
        )
        diff = mte.compute_public_surface_diff(legacy, target)
        self.assertEqual(
            diff.changed_signatures,
            (("run", "(x: int) -> int", "(x: float) -> int"),),
        )

    def test_compute_public_surface_diff_detects_duplicate_name_removal_and_allows_addition(self) -> None:
        legacy = ir_core.PublicSurfaceInventory(
            exports=("run",),
            signatures=(
                ("run", "(x: int) -> int"),
                ("run", "(x: int) -> int"),
            ),
            cli_scripts=(),
            env_keys=(),
        )
        target_removed = ir_core.PublicSurfaceInventory(
            exports=("run",),
            signatures=(("run", "(x: int) -> int"),),
            cli_scripts=(),
            env_keys=(),
        )
        diff_removed = mte.compute_public_surface_diff(legacy, target_removed)
        self.assertEqual(
            diff_removed.changed_signatures,
            (("run", "(x: int) -> int", "<REMOVED>"),),
        )
        target_added = ir_core.PublicSurfaceInventory(
            exports=("run",),
            signatures=(
                ("run", "(x: int) -> int"),
                ("run", "(x: int) -> int"),
                ("run", "(z: str) -> None"),
            ),
            cli_scripts=(),
            env_keys=(),
        )
        diff_added = mte.compute_public_surface_diff(legacy, target_added)
        self.assertEqual(diff_added.changed_signatures, ())

    def test_compute_public_surface_diff_bare_name_baseline_compatibility(self) -> None:
        legacy_042 = ir_core.PublicSurfaceInventory(
            exports=("alpha", "beta"),
            signatures=(
                ("beta", "(y: str) -> str"),
                ("alpha", "(x: int) -> int"),
            ),
            cli_scripts=(("reharn", "reharn.units.cli:main"),),
            env_keys=("REHARN_CONFIG",),
        )
        target_same = ir_core.PublicSurfaceInventory(
            exports=("alpha", "beta"),
            signatures=(
                ("alpha", "(x: int) -> int"),
                ("beta", "(y: str) -> str"),
            ),
            cli_scripts=(("reharn", "reharn.units.cli:main"),),
            env_keys=("REHARN_CONFIG",),
        )
        diff = mte.compute_public_surface_diff(legacy_042, target_same)
        self.assertEqual(diff.removed_exports, ())
        self.assertEqual(diff.changed_signatures, ())
        self.assertEqual(diff.removed_cli_scripts, ())
        self.assertEqual(diff.removed_env_keys, ())

    def test_verify_public_surface_diff_rejects_rationale_path_subsystem_substrings(self) -> None:
        diff = ir_core.PublicSurfaceDiff(
            removed_exports=("run", "bar"),
            changed_signatures=(("load", "(x: int) -> int", "(x: str) -> int"),),
            removed_cli_scripts=("reharn",),
            removed_env_keys=("FOO",),
        )
        plan = ir_core.RepoCutPlan(
            entries=(
                ir_core.RepoCutEntry(
                    path="pkg/run.py",
                    cut_scope="reconstruct",
                    subsystem="bar",
                    compat_verdict="INTENTIONAL_BREAK",
                    rationale="Intentionally changed run, bar, load, reharn, and FOO in refactor.",
                ),
            ),
            preserve_hashes=(),
        )
        unrelated_surfaces = (
            ir_core.SurfaceEntry(
                surface_id="run_extended",
                kind="export",
                entrypoint="pkg.load_utils:bar_helper",
                description="mentions run bar load reharn FOO",
                keep_verdict="INTENTIONAL_BREAK",
            ),
            ir_core.SurfaceEntry(
                surface_id="reharn",
                kind="cli",
                entrypoint="pkg.cli:run",
                description="kept surface must not waive",
                keep_verdict="KEEP_COMPAT",
            ),
        )
        findings = mte.verify_public_surface_diff(diff, plan, unrelated_surfaces)
        pointers = {(f.code, f.pointer) for f in findings}
        self.assertEqual(
            pointers,
            {
                ("SURFACE_EXPORT_REMOVED", "run"),
                ("SURFACE_EXPORT_REMOVED", "bar"),
                ("SURFACE_SIGNATURE_CHANGED", "load"),
                ("SURFACE_CLI_REMOVED", "reharn"),
                ("SURFACE_ENV_REMOVED", "FOO"),
            },
        )

    def test_verify_public_surface_diff_accepts_exact_surface_id_entrypoint_and_symbol(self) -> None:
        diff = ir_core.PublicSurfaceDiff(
            removed_exports=("exact_id", "colon_sym", "dotted_sym", "method_sym"),
            changed_signatures=(("pkg.mod:full_ep", "(a: int) -> int", "<REMOVED>"),),
            removed_cli_scripts=("old_cli",),
            removed_env_keys=("OLD_ENV",),
        )
        plan = ir_core.RepoCutPlan((), ())
        surfaces = (
            ir_core.SurfaceEntry("exact_id", "export", "pkg.other:other", "break by id", "INTENTIONAL_BREAK"),
            ir_core.SurfaceEntry("s_colon", "export", "pkg.mod:colon_sym", "break by colon symbol", "INTENTIONAL_BREAK"),
            ir_core.SurfaceEntry("s_dot", "export", "pkg.mod.dotted_sym", "break by dotted symbol", "INTENTIONAL_BREAK"),
            ir_core.SurfaceEntry("s_method", "export", "pkg.mod:Cls.method_sym", "break by class method", "INTENTIONAL_BREAK"),
            ir_core.SurfaceEntry("s_full", "export", "pkg.mod:full_ep", "break by full entrypoint", "INTENTIONAL_BREAK"),
            ir_core.SurfaceEntry("old_cli", "cli", "pkg.cli:main", "break cli by surface_id", "INTENTIONAL_BREAK"),
            ir_core.SurfaceEntry("s_env", "env", "OLD_ENV", "break env by entrypoint", "INTENTIONAL_BREAK"),
        )
        findings = mte.verify_public_surface_diff(diff, plan, surfaces)
        self.assertEqual(findings, ())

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
