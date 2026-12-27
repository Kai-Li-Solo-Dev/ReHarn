from __future__ import annotations

import unittest

from reharn.core import ir_core, pipeline_core


class TestPipelineCore(unittest.TestCase):
    def test_list_registered_commands(self) -> None:
        cmds = pipeline_core.list_registered_commands()
        names = {c[0] for c in cmds}
        self.assertEqual(
            names,
            {
                "scan-reconstruct",
                "approve-audit-map",
                "prepare-unit",
                "build-unit",
                "verify",
                "status",
            },
        )

    def test_parse_cli_args_positive_and_errors(self) -> None:
        cmd, flags, findings = pipeline_core.parse_cli_args(
            ("build-unit", "--legacy-repo", "/leg", "--unit", "ir_core")
        )
        self.assertEqual(cmd, "build-unit")
        self.assertEqual(findings, ())
        self.assertIn(("--unit", "ir_core"), flags)

        v_cmd, v_flags, v_findings = pipeline_core.parse_cli_args(
            ("verify", "--legacy-repo", "/leg", "--target-repo", "/tgt")
        )
        self.assertEqual(v_cmd, "verify")
        self.assertEqual(v_findings, ())
        self.assertIn(("--target-repo", "/tgt"), v_flags)

        _, _, bad_findings = pipeline_core.parse_cli_args(("build-unit", "--evil", "1"))
        self.assertTrue(len(bad_findings) > 0)
        _, _, empty_findings = pipeline_core.parse_cli_args(())
        self.assertTrue(len(empty_findings) > 0)
        _, _, unknown_cmd = pipeline_core.parse_cli_args(("bogus-cmd", "--legacy-repo", "/leg"))
        self.assertTrue(any(f.code == "CLI_UNKNOWN_COMMAND" for f in unknown_cmd))
        _, _, missing_val = pipeline_core.parse_cli_args(("status", "--legacy-repo"))
        self.assertTrue(any(f.code == "CLI_MISSING_FLAG_VALUE" for f in missing_val))
        _, _, missing_unit = pipeline_core.parse_cli_args(("prepare-unit", "--legacy-repo", "/leg"))
        self.assertTrue(any(f.code == "CLI_MISSING_REQUIRED_FLAG" for f in missing_unit))
        _, _, missing_target = pipeline_core.parse_cli_args(("verify", "--legacy-repo", "/leg"))
        self.assertTrue(any(f.code == "CLI_MISSING_REQUIRED_FLAG" for f in missing_target))

    def test_resolve_workspace_layout_repo_only(self) -> None:
        layout = pipeline_core.resolve_workspace_layout("/var/trust", "repo_alpha", None)
        expected = (
            ("build_manifest", "/var/trust/repo_alpha/metadata/.build_manifest.json"),
            ("events_log", "/var/trust/repo_alpha/events.jsonl"),
            ("kp0_scratch", "/var/trust/repo_alpha/kp0_scratch"),
            ("overlay_dir", "/var/trust/repo_alpha/overlay"),
            ("reconstruction_map", "/var/trust/repo_alpha/reconstruction_map.md"),
            ("repo_dir", "/var/trust/repo_alpha"),
            ("structure_map", "/var/trust/repo_alpha/structure_map.md"),
        )
        self.assertEqual(layout, expected)
        layout_map = dict(layout)
        self.assertFalse(layout_map["build_manifest"].startswith(layout_map["overlay_dir"] + "/"))
        self.assertNotIn("surface_baseline", layout_map)
        self.assertNotIn("pipeline_state", layout_map)

    def test_resolve_workspace_layout_with_unit_and_normalization(self) -> None:
        layout = pipeline_core.resolve_workspace_layout(
            "/var/trust///",
            "org-repo_1.0",
            "pipeline_core",
        )
        expected = (
            ("build_manifest", "/var/trust/org-repo_1.0/metadata/.build_manifest.json"),
            ("design_md", "/var/trust/org-repo_1.0/units/pipeline_core/design.md"),
            ("events_log", "/var/trust/org-repo_1.0/events.jsonl"),
            ("kp0_scratch", "/var/trust/org-repo_1.0/kp0_scratch"),
            ("overlay_dir", "/var/trust/org-repo_1.0/overlay"),
            ("probe_scratch", "/var/trust/org-repo_1.0/units/pipeline_core/probe_scratch"),
            ("reconstruction_map", "/var/trust/org-repo_1.0/reconstruction_map.md"),
            ("repo_dir", "/var/trust/org-repo_1.0"),
            ("structure_map", "/var/trust/org-repo_1.0/structure_map.md"),
            ("test_blind_py", "/var/trust/org-repo_1.0/units/pipeline_core/test_blind.py"),
            ("unit_dir", "/var/trust/org-repo_1.0/units/pipeline_core"),
        )
        self.assertEqual(layout, expected)

        root_layout = dict(pipeline_core.resolve_workspace_layout("/", "repo1", None))
        self.assertEqual(root_layout["repo_dir"], "/repo1")
        self.assertEqual(root_layout["build_manifest"], "/repo1/metadata/.build_manifest.json")

    def test_resolve_workspace_layout_rejects_empty_and_traversal(self) -> None:
        bad_segments = (
            "",
            "   ",
            " repo",
            "repo ",
            ".",
            "..",
            "../escape",
            "sub/path",
            "sub\\path",
            "/abs",
            "foo..bar",
            "bad\x00seg",
        )
        for bad_repo in bad_segments:
            with self.subTest(bad_repo=bad_repo):
                with self.assertRaises(ValueError):
                    pipeline_core.resolve_workspace_layout("/var/trust", bad_repo, None)

        for bad_unit in bad_segments:
            with self.subTest(bad_unit=bad_unit):
                with self.assertRaises(ValueError):
                    pipeline_core.resolve_workspace_layout("/var/trust", "good_repo", bad_unit)

        for bad_root in ("", "   ", " /var/trust", "/var/trust\x00bad"):
            with self.subTest(bad_root=bad_root):
                with self.assertRaises(ValueError):
                    pipeline_core.resolve_workspace_layout(bad_root, "good_repo", None)

    def test_required_stage_gates_table(self) -> None:
        expected = {
            "KP0": ("zone_legacy",),
            "KP1a": ("kp1a_map",),
            "KP1b": ("human_attestation",),
            "KP1c": ("cold_map_audit",),
            "KP2a": ("unit_design",),
            "KP2b": ("cold_unit_audit",),
            "KP3": ("unit_build",),
            "KP4": (
                "preserve",
                "manifest_policy",
                "zone",
                "public_surface",
                "handoff",
                "publish",
                "cold_audit",
            ),
        }
        self.assertEqual(pipeline_core.REQUIRED_STAGE_GATES, expected)

    def test_evaluate_kp_transition_positive_and_fail_closed(self) -> None:
        clean = ir_core.seal_envelope("cold_unit_audit", "system", ("u1",), (), ())
        out = pipeline_core.evaluate_kp_transition("KP2b", (clean,))
        self.assertEqual(out.findings, ())
        self.assertEqual(ir_core.resolve_exit_code((out,)), 0)

        empty_out = pipeline_core.evaluate_kp_transition("KP2b", ())
        self.assertTrue(len(empty_out.findings) > 0)
        self.assertEqual(empty_out.findings[0].code, "KP_EMPTY_GATES")
        self.assertNotEqual(ir_core.resolve_exit_code((empty_out,)), 0)

        unchecked = ir_core.seal_envelope(
            "cold_unit_audit", "system", ("u1",), (ir_core.UncheckedItem("x", "y"),), ()
        )
        out2 = pipeline_core.evaluate_kp_transition("KP2b", (unchecked,))
        self.assertEqual(len(out2.unchecked_scope), 1)
        self.assertNotEqual(ir_core.resolve_exit_code((out2,)), 0)

    def test_evaluate_kp_transition_all_canonical_stages_pass(self) -> None:
        for stage, required_sources in pipeline_core.REQUIRED_STAGE_GATES.items():
            with self.subTest(stage=stage):
                envs = tuple(
                    ir_core.seal_envelope(src, "system", (stage,), (), ())
                    for src in required_sources
                )
                out = pipeline_core.evaluate_kp_transition(stage, envs)
                self.assertEqual(out.findings, ())
                self.assertEqual(out.unchecked_scope, ())
                self.assertEqual(ir_core.resolve_exit_code((out,)), 0)

        extra = ir_core.seal_envelope("extra_observer", "system", ("KP3",), (), ())
        req = ir_core.seal_envelope("unit_build", "system", ("KP3",), (), ())
        out_extra = pipeline_core.evaluate_kp_transition("KP3", (req, extra))
        self.assertEqual(out_extra.findings, ())
        self.assertEqual(ir_core.resolve_exit_code((out_extra,)), 0)

        custom = ir_core.seal_envelope("any_gate", "system", ("custom",), (), ())
        out_custom = pipeline_core.evaluate_kp_transition("CUSTOM_STAGE", (custom,))
        self.assertEqual(out_custom.findings, ())
        self.assertEqual(ir_core.resolve_exit_code((out_custom,)), 0)

    def test_evaluate_kp_transition_missing_required_gates_fail_closed(self) -> None:
        single_stages = ("KP0", "KP1a", "KP1b", "KP1c", "KP2a", "KP2b", "KP3")
        for stage in single_stages:
            with self.subTest(stage=stage):
                wrong = ir_core.seal_envelope("unrelated_source", "system", (stage,), (), ())
                out = pipeline_core.evaluate_kp_transition(stage, (wrong,))
                codes = tuple(f.code for f in out.findings)
                self.assertIn("KP_MISSING_REQUIRED_GATE", codes)
                self.assertTrue(any(f.severity == "BLOCKING" for f in out.findings))
                self.assertNotEqual(ir_core.resolve_exit_code((out,)), 0)

        kp4_required = pipeline_core.REQUIRED_STAGE_GATES["KP4"]
        for omitted in kp4_required:
            with self.subTest(omitted_kp4_gate=omitted):
                partial = tuple(
                    ir_core.seal_envelope(src, "system", ("KP4",), (), ())
                    for src in kp4_required
                    if src != omitted
                )
                out = pipeline_core.evaluate_kp_transition("KP4", partial)
                missing_findings = [
                    f for f in out.findings if f.code == "KP_MISSING_REQUIRED_GATE"
                ]
                self.assertEqual(len(missing_findings), 1)
                self.assertIn(omitted, missing_findings[0].pointer)
                self.assertNotEqual(ir_core.resolve_exit_code((out,)), 0)

        only_one = (ir_core.seal_envelope("preserve", "system", ("KP4",), (), ()),)
        multi_missing = pipeline_core.evaluate_kp_transition("KP4", only_one)
        missing_codes = [
            f for f in multi_missing.findings if f.code == "KP_MISSING_REQUIRED_GATE"
        ]
        self.assertEqual(len(missing_codes), 6)
        self.assertNotEqual(ir_core.resolve_exit_code((multi_missing,)), 0)

    def test_evaluate_kp_transition_propagates_blocking_finding(self) -> None:
        bad = ir_core.seal_envelope(
            "zone_legacy",
            "system",
            ("KP0",),
            (),
            (ir_core.Finding("Z_ERR", "BLOCKING", "u1", "p", "failed", "fix"),),
        )
        out = pipeline_core.evaluate_kp_transition("KP0", (bad,))
        self.assertTrue(any(f.code == "Z_ERR" for f in out.findings))
        self.assertNotEqual(ir_core.resolve_exit_code((out,)), 0)

    def test_route_cold_audit_outcome(self) -> None:
        ok = ir_core.AuditReport("KP2b_unit", "PASS", "anthropic", (), (), ())
        self.assertEqual(pipeline_core.route_cold_audit_outcome(ok, 1, 3)[0], "seal")
        pass_with_blocking = ir_core.AuditReport(
            "KP2b_unit",
            "PASS",
            "anthropic",
            (),
            (ir_core.Finding("F1", "BLOCKING", "u1", "p", "m", "s"),),
            (),
        )
        self.assertEqual(
            pipeline_core.route_cold_audit_outcome(pass_with_blocking, 1, 3)[0],
            "retry_architect",
        )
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
        action_even_if_true, _ = pipeline_core.route_unit_loop_outcome(
            True, "environment_error", 0, 5
        )
        self.assertEqual(action_even_if_true, "halt_environment_error")
        unknown_action, _ = pipeline_core.route_unit_loop_outcome(False, "unexpected_origin", 0, 3)
        self.assertEqual(unknown_action, "halt_environment_error")
        false_none_action, _ = pipeline_core.route_unit_loop_outcome(False, "none", 1, 3)
        self.assertEqual(false_none_action, "halt_environment_error")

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
        bad_test_fp, _ = pipeline_core.verify_kp3_audit_seal("s1", "d1", "WRONG", rep)
        self.assertFalse(bad_test_fp)
        bad_slice_fp, _ = pipeline_core.verify_kp3_audit_seal("WRONG", "d1", "t1", rep)
        self.assertFalse(bad_slice_fp)
        empty_fp, _ = pipeline_core.verify_kp3_audit_seal("", "d1", "t1", rep)
        self.assertFalse(empty_fp)
        wrong_scope = ir_core.AuditReport(
            "KP1c_map",
            "PASS",
            "anthropic",
            (("slice_fp", "s1"), ("design_fp", "d1"), ("test_fp", "t1")),
            (),
            (),
        )
        bad_scope, _ = pipeline_core.verify_kp3_audit_seal("s1", "d1", "t1", wrong_scope)
        self.assertFalse(bad_scope)
        fail_verdict = ir_core.AuditReport(
            "KP2b_unit",
            "FAIL",
            "anthropic",
            (("slice_fp", "s1"), ("design_fp", "d1"), ("test_fp", "t1")),
            (),
            (),
        )
        bad_verdict, _ = pipeline_core.verify_kp3_audit_seal("s1", "d1", "t1", fail_verdict)
        self.assertFalse(bad_verdict)

    def test_plan_seam_roundtrip(self) -> None:
        self.assertEqual(pipeline_core.plan_seam_roundtrip((), 0, 2), ("seal", (), False))
        act, units, escalate = pipeline_core.plan_seam_roundtrip(("u2", "u1", "u1"), 0, 2)
        self.assertEqual((act, units, escalate), ("rebuild_units", ("u1", "u2"), False))
        act2, _, escalate2 = pipeline_core.plan_seam_roundtrip(("u1",), 2, 2)
        self.assertEqual((act2, escalate2), ("human_card", True))


if __name__ == "__main__":
    unittest.main()
