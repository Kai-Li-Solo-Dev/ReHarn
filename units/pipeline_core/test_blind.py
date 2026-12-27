from __future__ import annotations

import unittest

from reharn.core import ir_core, pipeline_core


class TestPipelineCore(unittest.TestCase):
    def test_list_registered_commands(self) -> None:
        cmds = pipeline_core.list_registered_commands()
        names = {c[0] for c in cmds}
        self.assertEqual(
            names,
            {"scan-reconstruct", "approve-audit-map", "prepare-unit", "build-unit", "verify", "status"},
        )

    def test_parse_cli_args_positive_and_errors(self) -> None:
        cmd, flags, findings = pipeline_core.parse_cli_args(
            ("build-unit", "--legacy-repo", "/leg", "--unit", "ir_core")
        )
        self.assertEqual(cmd, "build-unit")
        self.assertEqual(findings, ())
        self.assertIn(("--unit", "ir_core"), flags)
        _, _, bad_findings = pipeline_core.parse_cli_args(("build-unit", "--evil", "1"))
        self.assertTrue(len(bad_findings) > 0)
        _, _, empty_findings = pipeline_core.parse_cli_args(())
        self.assertTrue(len(empty_findings) > 0)

    def test_evaluate_kp_transition_positive_and_fail_closed(self) -> None:
        clean = ir_core.seal_envelope("s", "system", ("u1",), (), ())
        out = pipeline_core.evaluate_kp_transition("KP2b", (clean,))
        self.assertEqual(out.findings, ())
        empty_out = pipeline_core.evaluate_kp_transition("KP2b", ())
        self.assertTrue(len(empty_out.findings) > 0)
        unchecked = ir_core.seal_envelope(
            "s", "system", ("u1",), (ir_core.UncheckedItem("x", "y"),), ()
        )
        out2 = pipeline_core.evaluate_kp_transition("KP2b", (unchecked,))
        self.assertEqual(len(out2.unchecked_scope), 1)

    def test_route_cold_audit_outcome(self) -> None:
        ok = ir_core.AuditReport("KP2b_unit", "PASS", "anthropic", (), (), ())
        self.assertEqual(pipeline_core.route_cold_audit_outcome(ok, 1, 3)[0], "seal")
        fail = ir_core.AuditReport(
            "KP2b_unit",
            "FAIL",
            "anthropic",
            (),
            (ir_core.Finding("F1", "BLOCKING", "u1", "p", "m", "s"),),
            (),
        )
        self.assertEqual(pipeline_core.route_cold_audit_outcome(fail, 1, 3)[0], "retry_architect")
        self.assertEqual(pipeline_core.route_cold_audit_outcome(fail, 3, 3)[0], "human_card")

    def test_route_unit_loop_outcome_and_env_error_halt(self) -> None:
        self.assertEqual(pipeline_core.route_unit_loop_outcome(True, "none", 1, 3)[0], "seal")
        self.assertEqual(
            pipeline_core.route_unit_loop_outcome(False, "blind_test_bug", 1, 3)[0],
            "bounce_architect",
        )
        self.assertEqual(
            pipeline_core.route_unit_loop_outcome(False, "unit_under_test", 3, 3)[0],
            "human_card",
        )
        action, _ = pipeline_core.route_unit_loop_outcome(False, "environment_error", 1, 3)
        self.assertEqual(action, "halt_environment_error")
        action_even_if_true, _ = pipeline_core.route_unit_loop_outcome(True, "environment_error", 0, 5)
        self.assertEqual(action_even_if_true, "halt_environment_error")

    def test_verify_kp3_audit_seal(self) -> None:
        rep = ir_core.AuditReport(
            "KP2b_unit",
            "PASS",
            "anthropic",
            (("slice_fp", "s1"), ("design_fp", "d1"), ("test_fp", "t1")),
            (),
            (),
        )
        ok, _ = pipeline_core.verify_kp3_audit_seal("s1", "d1", "t1", rep)
        self.assertTrue(ok)
        bad, _ = pipeline_core.verify_kp3_audit_seal("s1", "WRONG", "t1", rep)
        self.assertFalse(bad)

    def test_plan_seam_roundtrip(self) -> None:
        self.assertEqual(pipeline_core.plan_seam_roundtrip((), 0, 2), ("seal", (), False))
        act, units, escalate = pipeline_core.plan_seam_roundtrip(("u2", "u1", "u1"), 0, 2)
        self.assertEqual((act, units, escalate), ("rebuild_units", ("u1", "u2"), False))
        act2, _, escalate2 = pipeline_core.plan_seam_roundtrip(("u1",), 2, 2)
        self.assertEqual((act2, escalate2), ("human_card", True))


if __name__ == "__main__":
    unittest.main()
