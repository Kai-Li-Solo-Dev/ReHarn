from __future__ import annotations

import dataclasses
import unittest

from reharn.core import ir_core


class TestIrCore(unittest.TestCase):
    def test_allowed_api_key_envs_constant(self) -> None:
        self.assertEqual(
            ir_core.ALLOWED_API_KEY_ENVS,
            ("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"),
        )

    def test_compute_fingerprint_positive(self) -> None:
        fp1 = ir_core.compute_fingerprint(b"reharn-0.5.0")
        fp2 = ir_core.compute_fingerprint(b"reharn-0.5.0")
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)
        self.assertNotEqual(fp1, ir_core.compute_fingerprint(b"reharn-0.5.1"))

    def test_compute_fingerprint_rejects_non_bytes(self) -> None:
        with self.assertRaises(TypeError):
            ir_core.compute_fingerprint("not-bytes")  # type: ignore[arg-type]

    def test_seal_envelope_positive(self) -> None:
        env = ir_core.seal_envelope(
            source="map_to_env_core",
            trust_tier="system",
            checked_scope=("ir_core",),
            unchecked_scope=(),
            findings=(),
        )
        self.assertIsInstance(env, ir_core.FactEnvelope)
        self.assertEqual(len(env.fingerprint), 64)
        env2 = ir_core.seal_envelope(
            source="map_to_env_core",
            trust_tier="system",
            checked_scope=("ir_core",),
            unchecked_scope=(),
            findings=(),
        )
        self.assertEqual(env.fingerprint, env2.fingerprint)

    def test_seal_envelope_changes_fp_on_finding(self) -> None:
        clean = ir_core.seal_envelope("s", "system", ("a",), (), ())
        dirty = ir_core.seal_envelope(
            "s",
            "system",
            ("a",),
            (),
            (ir_core.Finding("E1", "BLOCKING", "a", "p", "msg", "fix"),),
        )
        self.assertNotEqual(clean.fingerprint, dirty.fingerprint)

    def test_resolve_exit_code_positive(self) -> None:
        clean = ir_core.seal_envelope("s", "system", ("a",), (), ())
        self.assertEqual(ir_core.resolve_exit_code((clean,)), 0)

    def test_resolve_exit_code_fails_closed(self) -> None:
        self.assertNotEqual(ir_core.resolve_exit_code(()), 0)
        unchecked = ir_core.seal_envelope(
            "s",
            "system",
            ("a",),
            (ir_core.UncheckedItem("os_sandbox", "clean_dir"),),
            (),
        )
        self.assertNotEqual(ir_core.resolve_exit_code((unchecked,)), 0)
        blocking = ir_core.seal_envelope(
            "s",
            "system",
            ("a",),
            (),
            (ir_core.Finding("E1", "BLOCKING", "a", "p", "msg", "fix"),),
        )
        self.assertNotEqual(ir_core.resolve_exit_code((blocking,)), 0)
        tampered = ir_core.FactEnvelope("s", "system", ("a",), (), (), "")
        self.assertNotEqual(ir_core.resolve_exit_code((tampered,)), 0)

    def test_validate_ir_record_positive(self) -> None:
        finding = ir_core.Finding("C1", "INFO", "u1", "p1", "ok", "none")
        self.assertEqual(ir_core.validate_ir_record(finding), ())

    def test_validate_ir_record_rejects_mutable_and_callable(self) -> None:
        self.assertTrue(len(ir_core.validate_ir_record(object())) > 0)
        bad_finding = ir_core.Finding(
            code="C1",
            severity="INFO",
            unit_id="u1",
            pointer="p1",
            message=["mutable"],  # type: ignore[arg-type]
            suggestion="none",
        )
        self.assertTrue(len(ir_core.validate_ir_record(bad_finding)) > 0)
        bad_env = ir_core.FactEnvelope(
            source="s",
            trust_tier="system",
            checked_scope=(lambda: "x",),  # type: ignore[arg-type]
            unchecked_scope=(),
            findings=(),
            fingerprint="a" * 64,
        )
        self.assertTrue(len(ir_core.validate_ir_record(bad_env)) > 0)

    def _sample_inventory(self) -> ir_core.PublicSurfaceInventory:
        return ir_core.PublicSurfaceInventory(
            exports=("pkg.api",),
            signatures=(("pkg.api.run", "() -> int"),),
            cli_scripts=(("pkg", "pkg.cli:main"),),
            env_keys=("PKG_MODE",),
        )

    def _sample_surface(self) -> ir_core.SurfaceEntry:
        return ir_core.SurfaceEntry(
            surface_id="s1",
            kind="public_api",
            entrypoint="pkg.api:run",
            description="Primary entrypoint",
            keep_verdict="KEEP_COMPAT",
        )

    def test_surface_baseline_unchecked_scope_default_empty(self) -> None:
        inv = self._sample_inventory()
        surfaces = (self._sample_surface(),)
        pos_baseline = ir_core.SurfaceBaseline(
            "a" * 64,
            surfaces,
            "b" * 64,
            inv,
            ("pkg/api.py",),
            "c" * 64,
        )
        kw_baseline = ir_core.SurfaceBaseline(
            legacy_fp="a" * 64,
            surfaces=surfaces,
            surface_tests_fp="b" * 64,
            public_inventory=inv,
            live_files=("pkg/api.py",),
            baseline_fp="c" * 64,
        )
        self.assertIn(ir_core.SurfaceBaseline, ir_core.IR_RECORD_TYPES)
        self.assertEqual(pos_baseline.unchecked_scope, ())
        self.assertEqual(kw_baseline.unchecked_scope, ())
        self.assertEqual(pos_baseline.baseline_test_count, 0)
        self.assertEqual(kw_baseline.baseline_test_count, 0)
        self.assertEqual(ir_core.validate_ir_record(pos_baseline), ())
        self.assertEqual(ir_core.validate_ir_record(kw_baseline), ())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            pos_baseline.unchecked_scope = ()  # type: ignore[misc]

    def test_surface_baseline_unchecked_scope_valid_items(self) -> None:
        items = (
            ir_core.UncheckedItem("pkg/legacy.py", "syntax_error"),
            ir_core.UncheckedItem("pkg/gen.py", "decode_error"),
        )
        baseline = ir_core.SurfaceBaseline(
            legacy_fp="a" * 64,
            surfaces=(self._sample_surface(),),
            surface_tests_fp="b" * 64,
            public_inventory=self._sample_inventory(),
            live_files=("pkg/api.py",),
            baseline_fp="c" * 64,
            unchecked_scope=items,
        )
        self.assertEqual(baseline.unchecked_scope, items)
        self.assertEqual(baseline.baseline_test_count, 0)
        self.assertEqual(ir_core.validate_ir_record(baseline), ())

    def test_surface_baseline_unchecked_scope_rejects_non_tuple_and_mutable(
        self,
    ) -> None:
        inv = self._sample_inventory()
        surfaces = (self._sample_surface(),)
        bad_values = (
            [ir_core.UncheckedItem("pkg/a.py", "syntax_error")],
            {ir_core.UncheckedItem("pkg/a.py", "syntax_error")},
            {"pkg/a.py": "syntax_error"},
            "pkg/a.py",
            None,
        )
        for bad_scope in bad_values:
            baseline = ir_core.SurfaceBaseline(
                legacy_fp="a" * 64,
                surfaces=surfaces,
                surface_tests_fp="b" * 64,
                public_inventory=inv,
                live_files=("pkg/api.py",),
                baseline_fp="c" * 64,
                unchecked_scope=bad_scope,  # type: ignore[arg-type]
            )
            self.assertTrue(len(ir_core.validate_ir_record(baseline)) > 0)

    def test_surface_baseline_unchecked_scope_rejects_wrong_element_types(
        self,
    ) -> None:
        inv = self._sample_inventory()
        surfaces = (self._sample_surface(),)
        wrong_finding = ir_core.Finding("C1", "INFO", "u1", "p1", "ok", "none")
        bad_tuples = (
            ("pkg/a.py",),
            (wrong_finding,),
            (ir_core.UncheckedItem("pkg/a.py", "syntax_error"), "pkg/b.py"),
        )
        for bad_scope in bad_tuples:
            baseline = ir_core.SurfaceBaseline(
                legacy_fp="a" * 64,
                surfaces=surfaces,
                surface_tests_fp="b" * 64,
                public_inventory=inv,
                live_files=("pkg/api.py",),
                baseline_fp="c" * 64,
                unchecked_scope=bad_scope,  # type: ignore[arg-type]
            )
            self.assertTrue(len(ir_core.validate_ir_record(baseline)) > 0)

    def test_surface_baseline_unchecked_scope_rejects_deep_mutable_or_callable(
        self,
    ) -> None:
        inv = self._sample_inventory()
        surfaces = (self._sample_surface(),)
        bad_items = (
            (ir_core.UncheckedItem(["pkg/a.py"], "syntax_error"),),  # type: ignore[arg-type]
            (ir_core.UncheckedItem("pkg/a.py", {"r": "bad"}),),  # type: ignore[arg-type]
            (ir_core.UncheckedItem("pkg/a.py", lambda: "bad"),),  # type: ignore[arg-type]
        )
        for bad_scope in bad_items:
            baseline = ir_core.SurfaceBaseline(
                legacy_fp="a" * 64,
                surfaces=surfaces,
                surface_tests_fp="b" * 64,
                public_inventory=inv,
                live_files=("pkg/api.py",),
                baseline_fp="c" * 64,
                unchecked_scope=bad_scope,
            )
            self.assertTrue(len(ir_core.validate_ir_record(baseline)) > 0)

    def test_surface_baseline_test_count_valid_and_immutable(self) -> None:
        baseline = ir_core.SurfaceBaseline(
            legacy_fp="a" * 64,
            surfaces=(self._sample_surface(),),
            surface_tests_fp="b" * 64,
            public_inventory=self._sample_inventory(),
            live_files=("pkg/api.py",),
            baseline_fp="c" * 64,
            baseline_test_count=42,
        )
        self.assertEqual(baseline.baseline_test_count, 42)
        self.assertEqual(ir_core.validate_ir_record(baseline), ())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            baseline.baseline_test_count = 10  # type: ignore[misc]

    def test_surface_baseline_test_count_rejects_negative_bool_and_non_int(
        self,
    ) -> None:
        inv = self._sample_inventory()
        surfaces = (self._sample_surface(),)
        bad_counts = (-1, -99, True, False, "10", 3.5, None, [1])
        for bad_count in bad_counts:
            baseline = ir_core.SurfaceBaseline(
                legacy_fp="a" * 64,
                surfaces=surfaces,
                surface_tests_fp="b" * 64,
                public_inventory=inv,
                live_files=("pkg/api.py",),
                baseline_fp="c" * 64,
                baseline_test_count=bad_count,  # type: ignore[arg-type]
            )
            self.assertTrue(len(ir_core.validate_ir_record(baseline)) > 0)

    def test_test_discovery_plan_valid_defaults_and_immutable(self) -> None:
        plan = ir_core.TestDiscoveryPlan(
            test_paths=("tests/test_api.py",),
            doctest_paths=("pkg/api.py",),
            runner_hint="pytest",
            config_files=("pyproject.toml",),
        )
        self.assertIn(ir_core.TestDiscoveryPlan, ir_core.IR_RECORD_TYPES)
        self.assertEqual(plan.extra_args, ())
        self.assertEqual(ir_core.validate_ir_record(plan), ())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            plan.runner_hint = "unittest"  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            plan.extra_args = ("--doctest-modules",)  # type: ignore[misc]

        full_plan = ir_core.TestDiscoveryPlan(
            test_paths=("tests/test_api.py", "tests/test_cli.py"),
            doctest_paths=("pkg/api.py",),
            runner_hint="auto",
            config_files=("pytest.ini", "pyproject.toml"),
            extra_args=("--doctest-modules", "-q"),
        )
        self.assertEqual(full_plan.extra_args, ("--doctest-modules", "-q"))
        self.assertEqual(ir_core.validate_ir_record(full_plan), ())

    def test_test_discovery_plan_rejects_mutable_callable_and_bad_types(
        self,
    ) -> None:
        bad_plans = (
            ir_core.TestDiscoveryPlan(
                test_paths=["tests/test_a.py"],  # type: ignore[arg-type]
                doctest_paths=(),
                runner_hint="pytest",
                config_files=(),
            ),
            ir_core.TestDiscoveryPlan(
                test_paths=(),
                doctest_paths={"pkg/a.py"},  # type: ignore[arg-type]
                runner_hint="pytest",
                config_files=(),
            ),
            ir_core.TestDiscoveryPlan(
                test_paths=(),
                doctest_paths=(),
                runner_hint=lambda: "pytest",  # type: ignore[arg-type]
                config_files=(),
            ),
            ir_core.TestDiscoveryPlan(
                test_paths=(),
                doctest_paths=(),
                runner_hint=123,  # type: ignore[arg-type]
                config_files=(),
            ),
            ir_core.TestDiscoveryPlan(
                test_paths=(123,),  # type: ignore[arg-type]
                doctest_paths=(),
                runner_hint="pytest",
                config_files=(),
            ),
            ir_core.TestDiscoveryPlan(
                test_paths=(),
                doctest_paths=(),
                runner_hint="pytest",
                config_files=(),
                extra_args=["--doctest-modules"],  # type: ignore[arg-type]
            ),
        )
        for bad_plan in bad_plans:
            self.assertTrue(len(ir_core.validate_ir_record(bad_plan)) > 0)

    def test_ir_record_types_all_47_unique_frozen_dataclasses(self) -> None:
        record_types = ir_core.IR_RECORD_TYPES
        self.assertEqual(len(record_types), 47)
        self.assertEqual(len(set(record_types)), 47)
        self.assertIn(ir_core.TestDiscoveryPlan, record_types)
        for record_type in record_types:
            self.assertTrue(dataclasses.is_dataclass(record_type))
            params = getattr(record_type, "__dataclass_params__", None)
            self.assertIsNotNone(params)
            self.assertTrue(params.frozen)

    def test_resolve_exit_code_fails_closed_on_error_severity(self) -> None:
        error_env = ir_core.seal_envelope(
            "s",
            "system",
            ("a",),
            (),
            (ir_core.Finding("E2", "ERROR", "a", "p", "err", "fix"),),
        )
        self.assertNotEqual(ir_core.resolve_exit_code((error_env,)), 0)

    def test_validate_ir_record_rejects_nested_unfrozen_dataclass(
        self,
    ) -> None:
        @dataclasses.dataclass
        class MutableInner:
            value: str

        bad_finding = ir_core.Finding(
            code="C1",
            severity="INFO",
            unit_id="u1",
            pointer="p1",
            message=MutableInner("mutable"),  # type: ignore[arg-type]
            suggestion="none",
        )
        self.assertTrue(len(ir_core.validate_ir_record(bad_finding)) > 0)
        bad_env = ir_core.FactEnvelope(
            source="s",
            trust_tier="system",
            checked_scope=(MutableInner("nested"),),  # type: ignore[arg-type]
            unchecked_scope=(),
            findings=(),
            fingerprint="a" * 64,
        )
        self.assertTrue(len(ir_core.validate_ir_record(bad_env)) > 0)


if __name__ == "__main__":
    unittest.main()
