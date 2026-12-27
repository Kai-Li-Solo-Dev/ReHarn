from __future__ import annotations

import unittest

from reharn.core import ir_core


class TestIrCore(unittest.TestCase):
    def test_allowed_api_key_envs_constant(self) -> None:
        self.assertEqual(
            ir_core.ALLOWED_API_KEY_ENVS,
            ("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"),
        )

    def test_compute_fingerprint_positive(self) -> None:
        fp1 = ir_core.compute_fingerprint(b"reharn-0.4.0")
        fp2 = ir_core.compute_fingerprint(b"reharn-0.4.0")
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)
        self.assertNotEqual(fp1, ir_core.compute_fingerprint(b"reharn-0.4.1"))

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


if __name__ == "__main__":
    unittest.main()
