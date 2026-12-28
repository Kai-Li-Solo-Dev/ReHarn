from __future__ import annotations

import dataclasses
import json
import unittest

from reharn.core.ir_core import AuditReport, Finding, UncheckedItem, seal_envelope
from reharn.core.pipeline_core import (
    evaluate_kp_transition,
    format_cli_receipt,
    list_registered_commands,
    parse_cli_args,
    plan_seam_roundtrip,
    resolve_workspace_layout,
    route_cold_audit_outcome,
    route_unit_loop_outcome,
    verify_kp3_audit_seal,
)


def _sample_finding(
    code: str = "SAMPLE_ERR",
    severity: str = "BLOCKING",
    pointer: str = "ptr",
    message: str = "sample message",
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        unit_id="test_unit",
        pointer=pointer,
        message=message,
        suggestion="fix it",
    )


def _default_for_type(type_repr: str) -> object:
    if "tuple" in type_repr:
        return ()
    if "bool" in type_repr:
        return False
    if "int" in type_repr:
        return 0
    return "stub"


def _build_ir(cls: type, overrides: dict[str, object]) -> object:
    kwargs: dict[str, object] = {}
    for field in dataclasses.fields(cls):
        if field.name in overrides:
            kwargs[field.name] = overrides[field.name]
        elif field.default is not dataclasses.MISSING:
            kwargs[field.name] = field.default
        elif field.default_factory is not dataclasses.MISSING:
            kwargs[field.name] = field.default_factory()
        else:
            kwargs[field.name] = _default_for_type(str(field.type))
    return cls(**kwargs)


def _sample_unchecked_item() -> UncheckedItem:
    return _build_ir(UncheckedItem, {"reason": "skipped"})  # type: ignore[return-value]


def _sample_audit_report(
    scope: str = "KP2b_unit",
    verdict: str = "PASS",
    findings: tuple[Finding, ...] = (),
    fps: tuple[tuple[str, str], ...] = (
        ("slice_fp", "aaa"),
        ("design_fp", "bbb"),
        ("test_fp", "ccc"),
    ),
) -> AuditReport:
    return _build_ir(
        AuditReport,
        {
            "scope": scope,
            "verdict": verdict,
            "findings": findings,
            "target_fingerprints": fps,
        },
    )  # type: ignore[return-value]


class TestRegisteredCommands(unittest.TestCase):
    def test_fourteen_commands_registered(self) -> None:
        cmds = list_registered_commands()
        self.assertEqual(len(cmds), 14)
        by_name = {name: (desc, is_porcelain) for name, desc, is_porcelain in cmds}
        expected_porcelain = {
            "scan-reconstruct": True,
            "approve-audit-map": True,
            "prepare-unit": True,
            "build-unit": True,
            "verify": True,
            "status": False,
        }
        expected_plumbing = (
            "gate",
            "packet",
            "scan",
            "export-patch",
            "report",
            "doctor",
            "init",
            "record-audit",
        )
        for name, flag in expected_porcelain.items():
            self.assertIn(name, by_name)
            self.assertEqual(by_name[name][1], flag)
            self.assertTrue(by_name[name][0])
        for name in expected_plumbing:
            self.assertIn(name, by_name)
            self.assertFalse(by_name[name][1])
            self.assertTrue(by_name[name][0])


class TestParseCliArgsPorcelain(unittest.TestCase):
    def test_empty_and_unknown_command(self) -> None:
        cmd, flags, findings = parse_cli_args(())
        self.assertEqual(cmd, "")
        self.assertEqual(flags, ())
        self.assertEqual([f.code for f in findings], ["CLI_MISSING_COMMAND"])

        cmd2, flags2, findings2 = parse_cli_args(("bogus-cmd",))
        self.assertEqual(cmd2, "bogus-cmd")
        self.assertEqual(flags2, ())
        self.assertEqual([f.code for f in findings2], ["CLI_UNKNOWN_COMMAND"])

    def test_original_six_porcelain_commands(self) -> None:
        cmd, flags, findings = parse_cli_args(
            ("scan-reconstruct", "--legacy-repo", "/repo", "--lang", "python")
        )
        self.assertEqual(cmd, "scan-reconstruct")
        self.assertEqual(dict(flags), {"--legacy-repo": "/repo", "--lang": "python"})
        self.assertEqual(findings, ())

        _, _, f_approve = parse_cli_args(("approve-audit-map", "--legacy-repo", "/repo"))
        self.assertEqual(f_approve, ())

        _, _, f_prep_ok = parse_cli_args(
            ("prepare-unit", "--legacy-repo", "/repo", "--unit", "u1")
        )
        self.assertEqual(f_prep_ok, ())

        _, _, f_prep_missing = parse_cli_args(("prepare-unit", "--legacy-repo", "/repo"))
        self.assertIn("CLI_MISSING_REQUIRED_FLAG", [f.code for f in f_prep_missing])
        self.assertIn("--unit", [f.pointer for f in f_prep_missing])

        _, _, f_build_missing = parse_cli_args(("build-unit", "--legacy-repo", "/repo"))
        self.assertIn("--unit", [f.pointer for f in f_build_missing])

        _, _, f_verify_ok = parse_cli_args(
            ("verify", "--legacy-repo", "/legacy", "--target-repo", "/target")
        )
        self.assertEqual(f_verify_ok, ())

        _, _, f_verify_missing = parse_cli_args(("verify", "--legacy-repo", "/legacy"))
        self.assertIn("--target-repo", [f.pointer for f in f_verify_missing])

        _, _, f_status_ok = parse_cli_args(("status", "--legacy-repo", "/repo"))
        self.assertEqual(f_status_ok, ())

    def test_invalid_flag_and_missing_value(self) -> None:
        _, _, findings = parse_cli_args(("status", "--legacy-repo", "/repo", "--nope"))
        self.assertEqual([f.code for f in findings], ["CLI_INVALID_FLAG"])

        _, _, findings2 = parse_cli_args(("status", "--legacy-repo"))
        codes = [f.code for f in findings2]
        self.assertIn("CLI_MISSING_FLAG_VALUE", codes)
        self.assertIn("CLI_MISSING_REQUIRED_FLAG", codes)

    def test_porcelain_rejects_plumbing_only_flags(self) -> None:
        _, _, findings = parse_cli_args(
            ("verify", "--legacy-repo", "L", "--target-repo", "T", "--mode", "host_agent")
        )
        self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
        self.assertIn("--mode", [f.pointer for f in findings])

        _, _, f_status = parse_cli_args(
            ("status", "--legacy-repo", "/repo", "--stage", "kp3")
        )
        self.assertIn("CLI_INVALID_FLAG", [f.code for f in f_status])
        self.assertIn("--stage", [f.pointer for f in f_status])

        _, flags_json, f_json = parse_cli_args(
            ("status", "--legacy-repo", "/repo", "--json")
        )
        self.assertEqual(f_json, ())
        self.assertEqual(dict(flags_json), {"--json": "true", "--legacy-repo": "/repo"})


class TestParseCliArgsPlumbing(unittest.TestCase):
    def test_gate_positional_and_flag_stage(self) -> None:
        for stage in ("kp1", "kp3", "kp4"):
            cmd, flags, findings = parse_cli_args(("gate", stage, "--legacy-repo", "/repo"))
            self.assertEqual(cmd, "gate")
            self.assertEqual(dict(flags), {"--legacy-repo": "/repo", "--stage": stage})
            self.assertEqual(findings, ())

            cmd2, flags2, findings2 = parse_cli_args(
                ("gate", "--stage", stage, "--legacy-repo", "/repo", "--json")
            )
            self.assertEqual(cmd2, "gate")
            self.assertEqual(
                dict(flags2),
                {"--json": "true", "--legacy-repo": "/repo", "--stage": stage},
            )
            self.assertEqual(findings2, ())

    def test_gate_invalid_and_missing_stage(self) -> None:
        _, _, f_pos = parse_cli_args(("gate", "kp2", "--legacy-repo", "/repo"))
        self.assertEqual([f.code for f in f_pos], ["CLI_INVALID_FLAG_VALUE"])
        self.assertEqual(f_pos[0].pointer, "--stage")

        _, _, f_flag = parse_cli_args(("gate", "--stage", "kp9", "--legacy-repo", "/repo"))
        self.assertEqual([f.code for f in f_flag], ["CLI_INVALID_FLAG_VALUE"])

        _, _, f_missing = parse_cli_args(("gate", "--legacy-repo", "/repo"))
        self.assertEqual([f.code for f in f_missing], ["CLI_MISSING_REQUIRED_FLAG"])
        self.assertEqual(f_missing[0].pointer, "--stage")

        _, _, f_no_repo = parse_cli_args(("gate", "kp3"))
        self.assertEqual([f.code for f in f_no_repo], ["CLI_MISSING_REQUIRED_FLAG"])
        self.assertEqual(f_no_repo[0].pointer, "--legacy-repo")

    def test_gate_positional_and_stage_flag_conflict(self) -> None:
        for positional in ("kp9", "kp4"):
            _, _, findings = parse_cli_args(
                ("gate", positional, "--stage", "kp1", "--legacy-repo", "/r")
            )
            codes = [f.code for f in findings]
            pointers = [f.pointer for f in findings]
            self.assertTrue(
                "CLI_CONFLICTING_FLAG" in codes or "CLI_DUPLICATE_FLAG" in codes
            )
            self.assertIn("--stage", pointers)

    def test_packet_roles_and_conditional_unit(self) -> None:
        for role in ("kp1a", "kp1c", "kp4"):
            _, flags, findings = parse_cli_args(
                ("packet", "--legacy-repo", "/repo", "--role", role)
            )
            self.assertEqual(findings, ())
            self.assertEqual(dict(flags)["--role"], role)

        for role in ("kp2a", "kp2b", "kp3"):
            _, _, f_missing_unit = parse_cli_args(
                ("packet", "--legacy-repo", "/repo", "--role", role)
            )
            self.assertEqual([f.code for f in f_missing_unit], ["CLI_MISSING_REQUIRED_FLAG"])
            self.assertEqual(f_missing_unit[0].pointer, "--unit")

            _, flags_ok, f_ok = parse_cli_args(
                ("packet", "--legacy-repo", "/repo", "--role", role, "--unit", "pipeline_core")
            )
            self.assertEqual(f_ok, ())
            self.assertEqual(dict(flags_ok)["--unit"], "pipeline_core")

        _, _, f_bad_role = parse_cli_args(
            ("packet", "--legacy-repo", "/repo", "--role", "kp9")
        )
        self.assertEqual([f.code for f in f_bad_role], ["CLI_INVALID_FLAG_VALUE"])
        self.assertEqual(f_bad_role[0].pointer, "--role")

    def test_scan_export_patch_report_and_extended_flags(self) -> None:
        for verb in ("scan", "export-patch", "report"):
            _, _, f_missing = parse_cli_args((verb,))
            self.assertEqual([f.code for f in f_missing], ["CLI_MISSING_REQUIRED_FLAG"])
            self.assertEqual(f_missing[0].pointer, "--legacy-repo")

            _, flags, f_ok = parse_cli_args(
                (
                    verb,
                    "--json",
                    "--legacy-repo",
                    "/repo",
                    "--run-dir",
                    "/run",
                    "--map",
                    "/map.md",
                    "--overlay",
                    "/ov",
                    "--venv",
                    "/venv",
                    "--test-cmd",
                    "pytest",
                    "--test-paths",
                    "tests",
                    "--exclude-tests",
                    "tests/slow.py",
                    "--output",
                    "/out.md",
                )
            )
            self.assertEqual(f_ok, ())
            self.assertEqual(dict(flags)["--json"], "true")
            self.assertEqual(dict(flags)["--legacy-repo"], "/repo")
            self.assertEqual(dict(flags)["--output"], "/out.md")

    def test_doctor_and_init_without_legacy_repo(self) -> None:
        cmd_d, flags_d, f_d = parse_cli_args(("doctor",))
        self.assertEqual(cmd_d, "doctor")
        self.assertEqual(flags_d, ())
        self.assertEqual(f_d, ())

        _, flags_dj, f_dj = parse_cli_args(("doctor", "--json", "--venv", "/v"))
        self.assertEqual(f_dj, ())
        self.assertEqual(dict(flags_dj), {"--json": "true", "--venv": "/v"})

        cmd_i, flags_i, f_i = parse_cli_args(("init",))
        self.assertEqual(cmd_i, "init")
        self.assertEqual(flags_i, ())
        self.assertEqual(f_i, ())

        for mode in ("api", "host_agent"):
            _, flags_im, f_im = parse_cli_args(("init", "--mode", mode, "--json"))
            self.assertEqual(f_im, ())
            self.assertEqual(dict(flags_im), {"--json": "true", "--mode": mode})

        _, _, f_bad_mode = parse_cli_args(("init", "--mode", "local_only"))
        self.assertEqual([f.code for f in f_bad_mode], ["CLI_INVALID_FLAG_VALUE"])
        self.assertEqual(f_bad_mode[0].pointer, "--mode")


class TestParseCliArgsHelpAndHardeningFlags(unittest.TestCase):
    def test_top_level_help_variants(self) -> None:
        for token in ("--help", "-h", "help"):
            cmd, flags, findings = parse_cli_args((token,))
            self.assertEqual(cmd, "help")
            self.assertEqual(flags, ())
            self.assertEqual(findings, ())

            cmd_j, flags_j, findings_j = parse_cli_args((token, "--json"))
            self.assertEqual(cmd_j, "help")
            self.assertEqual(flags_j, (("--json", "true"),))
            self.assertEqual(findings_j, ())

    def test_subcommand_help_and_topic_variants(self) -> None:
        for subcmd in ("scan", "gate", "verify", "doctor", "prepare-unit", "record-audit"):
            for hflag in ("--help", "-h"):
                cmd, flags, findings = parse_cli_args((subcmd, hflag))
                self.assertEqual(cmd, "help")
                self.assertEqual(dict(flags), {"--topic": subcmd})
                self.assertEqual(findings, ())

                cmd_j, flags_j, findings_j = parse_cli_args((subcmd, hflag, "--json"))
                self.assertEqual(cmd_j, "help")
                self.assertEqual(dict(flags_j), {"--json": "true", "--topic": subcmd})
                self.assertEqual(findings_j, ())

        cmd_t, flags_t, findings_t = parse_cli_args(("help", "scan"))
        self.assertEqual(cmd_t, "help")
        self.assertEqual(dict(flags_t), {"--topic": "scan"})
        self.assertEqual(findings_t, ())

        cmd_ra, flags_ra, findings_ra = parse_cli_args(("help", "record-audit"))
        self.assertEqual(cmd_ra, "help")
        self.assertEqual(dict(flags_ra), {"--topic": "record-audit"})
        self.assertEqual(findings_ra, ())

    def test_unknown_command_with_help_still_rejected(self) -> None:
        cmd, flags, findings = parse_cli_args(("bogus-cmd", "--help"))
        self.assertEqual(cmd, "bogus-cmd")
        self.assertEqual(flags, ())
        self.assertEqual([f.code for f in findings], ["CLI_UNKNOWN_COMMAND"])

    def test_allow_unsandboxed_scoped_to_scan_and_gate(self) -> None:
        cmd_s, flags_s, f_s = parse_cli_args(
            ("scan", "--legacy-repo", "/repo", "--allow-unsandboxed")
        )
        self.assertEqual(cmd_s, "scan")
        self.assertEqual(
            dict(flags_s),
            {"--allow-unsandboxed": "true", "--legacy-repo": "/repo"},
        )
        self.assertEqual(f_s, ())

        cmd_g, flags_g, f_g = parse_cli_args(
            ("gate", "kp3", "--legacy-repo", "/repo", "--allow-unsandboxed")
        )
        self.assertEqual(cmd_g, "gate")
        self.assertEqual(
            dict(flags_g),
            {
                "--allow-unsandboxed": "true",
                "--legacy-repo": "/repo",
                "--stage": "kp3",
            },
        )
        self.assertEqual(f_g, ())

        rejected_cases = (
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--allow-unsandboxed"),
            ("doctor", "--allow-unsandboxed"),
            ("init", "--allow-unsandboxed"),
            ("report", "--legacy-repo", "/r", "--allow-unsandboxed"),
            ("export-patch", "--legacy-repo", "/r", "--allow-unsandboxed"),
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/repo",
                "--allow-unsandboxed",
            ),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--allow-unsandboxed", [f.pointer for f in findings])

    def test_allow_unverified_receipts_strictly_scoped_to_gate(self) -> None:
        for stage in ("kp1", "kp3", "kp4"):
            cmd_pos, flags_pos, f_pos = parse_cli_args(
                ("gate", stage, "--legacy-repo", "/repo", "--allow-unverified-receipts")
            )
            self.assertEqual(cmd_pos, "gate")
            self.assertEqual(f_pos, ())
            self.assertEqual(
                dict(flags_pos),
                {
                    "--allow-unverified-receipts": "true",
                    "--legacy-repo": "/repo",
                    "--stage": stage,
                },
            )

            cmd_flag, flags_flag, f_flag = parse_cli_args(
                (
                    "gate",
                    "--stage",
                    stage,
                    "--legacy-repo",
                    "/repo",
                    "--allow-unverified-receipts",
                    "--allow-unsandboxed",
                    "--json",
                )
            )
            self.assertEqual(cmd_flag, "gate")
            self.assertEqual(f_flag, ())
            self.assertEqual(
                dict(flags_flag),
                {
                    "--allow-unsandboxed": "true",
                    "--allow-unverified-receipts": "true",
                    "--json": "true",
                    "--legacy-repo": "/repo",
                    "--stage": stage,
                },
            )

        rejected_cases = (
            ("scan", "--legacy-repo", "/repo", "--allow-unverified-receipts"),
            (
                "verify",
                "--legacy-repo",
                "/l",
                "--target-repo",
                "/t",
                "--allow-unverified-receipts",
            ),
            ("doctor", "--allow-unverified-receipts"),
            ("init", "--allow-unverified-receipts"),
            ("report", "--legacy-repo", "/r", "--allow-unverified-receipts"),
            ("export-patch", "--legacy-repo", "/r", "--allow-unverified-receipts"),
            ("packet", "--legacy-repo", "/r", "--role", "kp1c", "--allow-unverified-receipts"),
            ("status", "--legacy-repo", "/r", "--allow-unverified-receipts"),
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/repo",
                "--allow-unverified-receipts",
            ),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--allow-unverified-receipts", [f.pointer for f in findings])

    def test_test_runner_scoped_and_validated(self) -> None:
        for runner in ("auto", "pytest", "unittest"):
            _, flags_s, f_s = parse_cli_args(
                ("scan", "--legacy-repo", "/repo", "--test-runner", runner)
            )
            self.assertEqual(f_s, ())
            self.assertEqual(dict(flags_s)["--test-runner"], runner)

            _, flags_g, f_g = parse_cli_args(
                ("gate", "kp3", "--legacy-repo", "/repo", "--test-runner", runner)
            )
            self.assertEqual(f_g, ())
            self.assertEqual(dict(flags_g)["--test-runner"], runner)

        _, _, f_bad_scan = parse_cli_args(
            ("scan", "--legacy-repo", "/repo", "--test-runner", "nose")
        )
        self.assertEqual([f.code for f in f_bad_scan], ["CLI_INVALID_FLAG_VALUE"])
        self.assertEqual(f_bad_scan[0].pointer, "--test-runner")

        _, _, f_bad_gate = parse_cli_args(
            ("gate", "kp4", "--legacy-repo", "/repo", "--test-runner", "tox")
        )
        self.assertEqual([f.code for f in f_bad_gate], ["CLI_INVALID_FLAG_VALUE"])
        self.assertEqual(f_bad_gate[0].pointer, "--test-runner")

        _, _, f_missing_val = parse_cli_args(
            ("scan", "--legacy-repo", "/repo", "--test-runner")
        )
        self.assertEqual([f.code for f in f_missing_val], ["CLI_MISSING_FLAG_VALUE"])
        self.assertEqual(f_missing_val[0].pointer, "--test-runner")

        rejected_runner_cases = (
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--test-runner", "pytest"),
            ("doctor", "--test-runner", "auto"),
            ("report", "--legacy-repo", "/r", "--test-runner", "unittest"),
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/r",
                "--test-runner",
                "pytest",
            ),
        )
        for argv in rejected_runner_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--test-runner", [f.pointer for f in findings])


class TestParseCliArgsV060Flags(unittest.TestCase):
    def test_run_tests_strictly_scoped_to_scan(self) -> None:
        cmd_s, flags_s, f_s = parse_cli_args(
            ("scan", "--legacy-repo", "/repo", "--run-tests")
        )
        self.assertEqual(cmd_s, "scan")
        self.assertEqual(f_s, ())
        self.assertEqual(
            dict(flags_s),
            {"--legacy-repo": "/repo", "--run-tests": "true"},
        )

        rejected_cases = (
            ("gate", "kp3", "--legacy-repo", "/repo", "--run-tests"),
            ("gate", "--stage", "kp4", "--legacy-repo", "/repo", "--run-tests"),
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--run-tests"),
            ("doctor", "--run-tests"),
            ("init", "--run-tests"),
            ("report", "--legacy-repo", "/r", "--run-tests"),
            ("export-patch", "--legacy-repo", "/r", "--run-tests"),
            ("packet", "--legacy-repo", "/r", "--role", "kp1c", "--run-tests"),
            ("status", "--legacy-repo", "/r", "--run-tests"),
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/repo",
                "--run-tests",
            ),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--run-tests", [f.pointer for f in findings])

    def test_timeout_accepted_and_validated_on_scan_and_gate(self) -> None:
        for valid_val in ("5", "60", "300"):
            cmd_s, flags_s, f_s = parse_cli_args(
                ("scan", "--legacy-repo", "/repo", "--timeout", valid_val)
            )
            self.assertEqual(cmd_s, "scan")
            self.assertEqual(f_s, ())
            self.assertEqual(dict(flags_s)["--timeout"], valid_val)

            cmd_g, flags_g, f_g = parse_cli_args(
                ("gate", "kp3", "--legacy-repo", "/repo", "--timeout", valid_val)
            )
            self.assertEqual(cmd_g, "gate")
            self.assertEqual(f_g, ())
            self.assertEqual(dict(flags_g)["--timeout"], valid_val)

        invalid_values = ("0", "1", "4", "-1", "-10", "abc", "5.5", "", " 5 ")
        for bad_val in invalid_values:
            _, _, f_scan = parse_cli_args(
                ("scan", "--legacy-repo", "/repo", "--timeout", bad_val)
            )
            self.assertEqual([f.code for f in f_scan], ["CLI_INVALID_FLAG_VALUE"])
            self.assertEqual(f_scan[0].pointer, "--timeout")
            self.assertEqual(f_scan[0].severity, "BLOCKING")

            _, _, f_gate = parse_cli_args(
                ("gate", "kp4", "--legacy-repo", "/repo", "--timeout", bad_val)
            )
            self.assertEqual([f.code for f in f_gate], ["CLI_INVALID_FLAG_VALUE"])
            self.assertEqual(f_gate[0].pointer, "--timeout")
            self.assertEqual(f_gate[0].severity, "BLOCKING")

        _, _, f_missing_scan = parse_cli_args(
            ("scan", "--legacy-repo", "/repo", "--timeout")
        )
        self.assertEqual([f.code for f in f_missing_scan], ["CLI_MISSING_FLAG_VALUE"])
        self.assertEqual(f_missing_scan[0].pointer, "--timeout")

        _, _, f_missing_gate = parse_cli_args(
            ("gate", "kp3", "--legacy-repo", "/repo", "--timeout")
        )
        self.assertEqual([f.code for f in f_missing_gate], ["CLI_MISSING_FLAG_VALUE"])
        self.assertEqual(f_missing_gate[0].pointer, "--timeout")

    def test_timeout_rejected_outside_scan_and_gate(self) -> None:
        rejected_cases = (
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--timeout", "30"),
            ("doctor", "--timeout", "30"),
            ("init", "--timeout", "30"),
            ("report", "--legacy-repo", "/r", "--timeout", "30"),
            ("export-patch", "--legacy-repo", "/r", "--timeout", "30"),
            ("packet", "--legacy-repo", "/r", "--role", "kp1c", "--timeout", "30"),
            ("status", "--legacy-repo", "/r", "--timeout", "30"),
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/r",
                "--timeout",
                "30",
            ),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--timeout", [f.pointer for f in findings])

    def test_audit_key_scoped_to_record_audit_and_gate(self) -> None:
        cmd_ra, flags_ra, f_ra = parse_cli_args(
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/tmp/audit.json",
                "--legacy-repo",
                "/repo",
                "--audit-key",
                "/etc/reharn/audit.key",
            )
        )
        self.assertEqual(cmd_ra, "record-audit")
        self.assertEqual(f_ra, ())
        self.assertEqual(dict(flags_ra)["--audit-key"], "/etc/reharn/audit.key")

        for stage in ("kp1", "kp3", "kp4"):
            cmd_g, flags_g, f_g = parse_cli_args(
                (
                    "gate",
                    stage,
                    "--legacy-repo",
                    "/repo",
                    "--audit-key",
                    "/etc/reharn/audit.key",
                )
            )
            self.assertEqual(cmd_g, "gate")
            self.assertEqual(f_g, ())
            self.assertEqual(dict(flags_g)["--audit-key"], "/etc/reharn/audit.key")

        _, _, f_missing_ra = parse_cli_args(
            (
                "record-audit",
                "--stage",
                "kp4",
                "--report",
                "/tmp/audit.json",
                "--legacy-repo",
                "/repo",
                "--audit-key",
            )
        )
        self.assertEqual([f.code for f in f_missing_ra], ["CLI_MISSING_FLAG_VALUE"])
        self.assertEqual(f_missing_ra[0].pointer, "--audit-key")

        _, _, f_missing_g = parse_cli_args(
            ("gate", "kp4", "--legacy-repo", "/repo", "--audit-key")
        )
        self.assertEqual([f.code for f in f_missing_g], ["CLI_MISSING_FLAG_VALUE"])
        self.assertEqual(f_missing_g[0].pointer, "--audit-key")

        rejected_cases = (
            ("scan", "--legacy-repo", "/repo", "--audit-key", "/k"),
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--audit-key", "/k"),
            ("doctor", "--audit-key", "/k"),
            ("init", "--audit-key", "/k"),
            ("report", "--legacy-repo", "/r", "--audit-key", "/k"),
            ("export-patch", "--legacy-repo", "/r", "--audit-key", "/k"),
            ("packet", "--legacy-repo", "/r", "--role", "kp1c", "--audit-key", "/k"),
            ("status", "--legacy-repo", "/r", "--audit-key", "/k"),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--audit-key", [f.pointer for f in findings])

    def test_require_kp4_receipt_strictly_scoped_to_gate(self) -> None:
        cmd_g, flags_g, f_g = parse_cli_args(
            (
                "gate",
                "kp4",
                "--legacy-repo",
                "/repo",
                "--audit-key",
                "/etc/reharn/audit.key",
                "--require-kp4-receipt",
                "--timeout",
                "120",
                "--json",
            )
        )
        self.assertEqual(cmd_g, "gate")
        self.assertEqual(f_g, ())
        self.assertEqual(
            dict(flags_g),
            {
                "--audit-key": "/etc/reharn/audit.key",
                "--json": "true",
                "--legacy-repo": "/repo",
                "--require-kp4-receipt": "true",
                "--stage": "kp4",
                "--timeout": "120",
            },
        )

        rejected_cases = (
            ("scan", "--legacy-repo", "/repo", "--require-kp4-receipt"),
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--require-kp4-receipt"),
            ("doctor", "--require-kp4-receipt"),
            ("init", "--require-kp4-receipt"),
            ("report", "--legacy-repo", "/r", "--require-kp4-receipt"),
            ("export-patch", "--legacy-repo", "/r", "--require-kp4-receipt"),
            ("packet", "--legacy-repo", "/r", "--role", "kp4", "--require-kp4-receipt"),
            ("status", "--legacy-repo", "/r", "--require-kp4-receipt"),
            (
                "record-audit",
                "--stage",
                "kp4",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/repo",
                "--require-kp4-receipt",
            ),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn("--require-kp4-receipt", [f.pointer for f in findings])


class TestParseCliArgsRecordAudit(unittest.TestCase):
    def test_record_audit_valid_stages_and_optional_flags(self) -> None:
        for stage in ("kp1c", "kp4"):
            cmd, flags, findings = parse_cli_args(
                (
                    "record-audit",
                    "--stage",
                    stage,
                    "--report",
                    "/tmp/audit.json",
                    "--legacy-repo",
                    "/repo",
                )
            )
            self.assertEqual(cmd, "record-audit")
            self.assertEqual(findings, ())
            self.assertEqual(
                dict(flags),
                {
                    "--legacy-repo": "/repo",
                    "--report": "/tmp/audit.json",
                    "--stage": stage,
                },
            )

        cmd_u, flags_u, f_u = parse_cli_args(
            (
                "record-audit",
                "--stage",
                "kp2b",
                "--report",
                "/tmp/kp2b.json",
                "--legacy-repo",
                "/repo",
                "--unit",
                "pipeline_core",
                "--run-dir",
                "/run",
                "--map",
                "/run/structure_map.md",
                "--builder-family",
                "anthropic",
                "--auditor-family",
                "openai",
                "--audit-key",
                "/etc/reharn/key",
                "--json",
            )
        )
        self.assertEqual(cmd_u, "record-audit")
        self.assertEqual(f_u, ())
        self.assertEqual(
            dict(flags_u),
            {
                "--audit-key": "/etc/reharn/key",
                "--auditor-family": "openai",
                "--builder-family": "anthropic",
                "--json": "true",
                "--legacy-repo": "/repo",
                "--map": "/run/structure_map.md",
                "--report": "/tmp/kp2b.json",
                "--run-dir": "/run",
                "--stage": "kp2b",
                "--unit": "pipeline_core",
            },
        )

    def test_record_audit_missing_required_flags(self) -> None:
        _, _, f_none = parse_cli_args(("record-audit",))
        self.assertEqual(
            sorted(f.pointer for f in f_none),
            ["--legacy-repo", "--report", "--stage"],
        )
        self.assertTrue(all(f.code == "CLI_MISSING_REQUIRED_FLAG" for f in f_none))

        _, _, f_no_report = parse_cli_args(
            ("record-audit", "--stage", "kp1c", "--legacy-repo", "/repo")
        )
        self.assertEqual([f.code for f in f_no_report], ["CLI_MISSING_REQUIRED_FLAG"])
        self.assertEqual(f_no_report[0].pointer, "--report")

        _, _, f_no_repo = parse_cli_args(
            ("record-audit", "--stage", "kp4", "--report", "/r.json")
        )
        self.assertEqual([f.code for f in f_no_repo], ["CLI_MISSING_REQUIRED_FLAG"])
        self.assertEqual(f_no_repo[0].pointer, "--legacy-repo")

        _, _, f_no_stage = parse_cli_args(
            ("record-audit", "--report", "/r.json", "--legacy-repo", "/repo")
        )
        self.assertEqual([f.code for f in f_no_stage], ["CLI_MISSING_REQUIRED_FLAG"])
        self.assertEqual(f_no_stage[0].pointer, "--stage")

    def test_record_audit_kp2b_requires_unit(self) -> None:
        _, _, findings = parse_cli_args(
            (
                "record-audit",
                "--stage",
                "kp2b",
                "--report",
                "/tmp/kp2b.json",
                "--legacy-repo",
                "/repo",
            )
        )
        self.assertEqual([f.code for f in findings], ["CLI_MISSING_REQUIRED_FLAG"])
        self.assertEqual(findings[0].pointer, "--unit")

    def test_record_audit_invalid_stage_and_missing_flag_values(self) -> None:
        for bad_stage in ("kp1", "kp1a", "kp2a", "kp3", "kp9"):
            _, _, findings = parse_cli_args(
                (
                    "record-audit",
                    "--stage",
                    bad_stage,
                    "--report",
                    "/r.json",
                    "--legacy-repo",
                    "/repo",
                )
            )
            self.assertEqual([f.code for f in findings], ["CLI_INVALID_FLAG_VALUE"])
            self.assertEqual(findings[0].pointer, "--stage")

        _, _, f_missing_val = parse_cli_args(
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/repo",
                "--auditor-family",
            )
        )
        self.assertEqual([f.code for f in f_missing_val], ["CLI_MISSING_FLAG_VALUE"])
        self.assertEqual(f_missing_val[0].pointer, "--auditor-family")

    def test_record_audit_rejects_disallowed_flags_and_positional(self) -> None:
        for bad_token in ("--mode", "--overlay", "--venv", "--nope", "kp1c"):
            argv = (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/r.json",
                "--legacy-repo",
                "/repo",
                bad_token,
            )
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])
            self.assertIn(bad_token, [f.pointer for f in findings])

    def test_record_audit_only_flags_rejected_on_other_commands(self) -> None:
        rejected_cases = (
            ("gate", "kp3", "--legacy-repo", "/repo", "--report", "/r.json"),
            ("scan", "--legacy-repo", "/repo", "--builder-family", "anthropic"),
            ("doctor", "--auditor-family", "openai"),
            ("verify", "--legacy-repo", "/l", "--target-repo", "/t", "--report", "/r.json"),
        )
        for argv in rejected_cases:
            _, _, findings = parse_cli_args(argv)
            self.assertIn("CLI_INVALID_FLAG", [f.code for f in findings])


class TestWorkspaceLayoutAndTransitions(unittest.TestCase):
    def test_resolve_workspace_layout(self) -> None:
        base_entries = resolve_workspace_layout("/trust///", "repo1", None)
        base = dict(base_entries)
        self.assertEqual(
            base,
            {
                "build_manifest": "/trust/repo1/metadata/.build_manifest.json",
                "events_log": "/trust/repo1/events.jsonl",
                "kp0_scratch": "/trust/repo1/kp0_scratch",
                "overlay_dir": "/trust/repo1/overlay",
                "reconstruction_map": "/trust/repo1/reconstruction_map.md",
                "repo_dir": "/trust/repo1",
                "structure_map": "/trust/repo1/structure_map.md",
            },
        )
        self.assertEqual(base_entries, tuple(sorted(base.items())))
        self.assertNotIn("unit_dir", base)

        with_unit_entries = resolve_workspace_layout("/trust", "repo1", "pipeline_core")
        with_unit = dict(with_unit_entries)
        self.assertEqual(
            with_unit,
            {
                "build_manifest": "/trust/repo1/metadata/.build_manifest.json",
                "design_md": "/trust/repo1/units/pipeline_core/design.md",
                "events_log": "/trust/repo1/events.jsonl",
                "kp0_scratch": "/trust/repo1/kp0_scratch",
                "overlay_dir": "/trust/repo1/overlay",
                "probe_scratch": "/trust/repo1/units/pipeline_core/probe_scratch",
                "reconstruction_map": "/trust/repo1/reconstruction_map.md",
                "repo_dir": "/trust/repo1",
                "structure_map": "/trust/repo1/structure_map.md",
                "test_blind_py": "/trust/repo1/units/pipeline_core/test_blind.py",
                "unit_dir": "/trust/repo1/units/pipeline_core",
            },
        )
        self.assertEqual(with_unit_entries, tuple(sorted(with_unit.items())))

    def test_resolve_workspace_layout_validation(self) -> None:
        with self.assertRaises(ValueError):
            resolve_workspace_layout("  ", "repo1", None)
        with self.assertRaises(ValueError):
            resolve_workspace_layout(" /trust ", "repo1", None)
        with self.assertRaises(ValueError):
            resolve_workspace_layout("/trust\x00bad", "repo1", None)
        with self.assertRaises(ValueError):
            resolve_workspace_layout("/trust", "../escape", None)
        with self.assertRaises(ValueError):
            resolve_workspace_layout("/trust", "repo1", ".")
        with self.assertRaises(ValueError):
            resolve_workspace_layout("/trust", "repo1", "a/b")

    def test_evaluate_kp_transition(self) -> None:
        empty_env = evaluate_kp_transition("KP0", ())
        self.assertEqual([f.code for f in empty_env.findings], ["KP_EMPTY_GATES"])

        ok_gate = seal_envelope("zone_legacy", "system", ("KP0",), (), ())
        pass_env = evaluate_kp_transition("KP0", (ok_gate,))
        self.assertEqual(pass_env.findings, ())

        missing_env = evaluate_kp_transition("KP4", (ok_gate,))
        missing_codes = [f.code for f in missing_env.findings]
        self.assertIn("KP_MISSING_REQUIRED_GATE", missing_codes)

        unchecked_gate = seal_envelope(
            "zone_legacy",
            "system",
            ("KP0",),
            (_sample_unchecked_item(),),
            (),
        )
        fail_env = evaluate_kp_transition("KP0", (unchecked_gate,))
        self.assertEqual(len(fail_env.unchecked_scope), 1)
        self.assertIn("KP_GATE_FAILED", [f.code for f in fail_env.findings])


class TestRoutingAndSeals(unittest.TestCase):
    def test_route_cold_audit_outcome(self) -> None:
        action, _ = route_cold_audit_outcome(_sample_audit_report(verdict="PASS"), 1, 3)
        self.assertEqual(action, "seal")

        action_retry, _ = route_cold_audit_outcome(_sample_audit_report(verdict="FAIL"), 1, 3)
        self.assertEqual(action_retry, "retry_architect")

        action_human, _ = route_cold_audit_outcome(_sample_audit_report(verdict="FAIL"), 3, 3)
        self.assertEqual(action_human, "human_card")

        blocked_pass = _sample_audit_report(verdict="PASS", findings=(_sample_finding(),))
        action_blocked, _ = route_cold_audit_outcome(blocked_pass, 1, 3)
        self.assertEqual(action_blocked, "retry_architect")

    def test_route_unit_loop_outcome(self) -> None:
        self.assertEqual(
            route_unit_loop_outcome(True, "environment_error", 1, 3)[0],
            "halt_environment_error",
        )
        self.assertEqual(route_unit_loop_outcome(True, "none", 1, 3)[0], "seal")
        self.assertEqual(
            route_unit_loop_outcome(False, "blind_test_bug", 1, 3)[0],
            "bounce_architect",
        )
        self.assertEqual(
            route_unit_loop_outcome(False, "unit_under_test", 3, 3)[0],
            "human_card",
        )
        self.assertEqual(
            route_unit_loop_outcome(False, "weird_fault", 1, 3)[0],
            "halt_environment_error",
        )

    def test_verify_kp3_audit_seal(self) -> None:
        ok, _ = verify_kp3_audit_seal("aaa", "bbb", "ccc", _sample_audit_report())
        self.assertTrue(ok)

        bad_scope, _ = verify_kp3_audit_seal(
            "aaa", "bbb", "ccc", _sample_audit_report(scope="KP1c_map")
        )
        self.assertFalse(bad_scope)

        bad_verdict, _ = verify_kp3_audit_seal(
            "aaa", "bbb", "ccc", _sample_audit_report(verdict="FAIL")
        )
        self.assertFalse(bad_verdict)

        bad_empty, _ = verify_kp3_audit_seal("", "bbb", "ccc", _sample_audit_report())
        self.assertFalse(bad_empty)

        bad_fp, _ = verify_kp3_audit_seal("aaa", "zzz", "ccc", _sample_audit_report())
        self.assertFalse(bad_fp)

    def test_plan_seam_roundtrip(self) -> None:
        self.assertEqual(plan_seam_roundtrip((), 0, 3), ("seal", (), False))
        self.assertEqual(
            plan_seam_roundtrip(("u2", "u1", "u2"), 1, 3),
            ("rebuild_units", ("u1", "u2"), False),
        )
        self.assertEqual(
            plan_seam_roundtrip(("u2", "u1"), 3, 3),
            ("human_card", ("u1", "u2"), True),
        )


class TestFormatCliReceipt(unittest.TestCase):
    def test_format_cli_receipt_json_pass_and_fail(self) -> None:
        raw = format_cli_receipt(
            command="gate",
            ok=True,
            summary="KP3 gate passed",
            details=(("stage", "kp3"), ("unit", "pipeline_core")),
            findings=(),
            as_json=True,
        )
        parsed = json.loads(raw)
        self.assertEqual(
            parsed,
            {
                "command": "gate",
                "ok": True,
                "summary": "KP3 gate passed",
                "details": {"stage": "kp3", "unit": "pipeline_core"},
                "findings": [],
            },
        )
        self.assertEqual(raw, json.dumps(parsed, sort_keys=True))

        finding = _sample_finding(
            code="GATE_FAIL",
            severity="BLOCKING",
            pointer="pipeline_core",
            message="CC exceeded",
        )
        raw_fail = format_cli_receipt(
            command="gate",
            ok=False,
            summary="KP3 gate failed",
            details=(("stage", "kp3"),),
            findings=(finding,),
            as_json=True,
        )
        parsed_fail = json.loads(raw_fail)
        self.assertFalse(parsed_fail["ok"])
        self.assertEqual(
            parsed_fail["findings"],
            [
                {
                    "code": "GATE_FAIL",
                    "severity": "BLOCKING",
                    "pointer": "pipeline_core",
                    "message": "CC exceeded",
                }
            ],
        )

    def test_format_cli_receipt_text_pass_and_fail(self) -> None:
        text_ok = format_cli_receipt(
            command="doctor",
            ok=True,
            summary="All checks passed",
            details=(("bwrap", "ok"), ("pts", "ok")),
            findings=(),
            as_json=False,
        )
        self.assertIn("doctor", text_ok)
        self.assertIn("PASS", text_ok)
        self.assertIn("All checks passed", text_ok)
        self.assertIn("bwrap=ok", text_ok)
        self.assertIn("pts=ok", text_ok)

        finding = _sample_finding(
            code="DOCTOR_WARN",
            severity="BLOCKING",
            pointer="bwrap",
            message="bwrap missing",
        )
        text_fail = format_cli_receipt(
            command="doctor",
            ok=False,
            summary="Doctor failed",
            details=(("bwrap", "missing"),),
            findings=(finding,),
            as_json=False,
        )
        self.assertIn("FAIL", text_fail)
        self.assertIn("Doctor failed", text_fail)
        self.assertIn("bwrap=missing", text_fail)
        self.assertIn("DOCTOR_WARN", text_fail)
        self.assertIn("bwrap missing", text_fail)

    def test_format_cli_receipt_text_escapes_newlines(self) -> None:
        text = format_cli_receipt(
            command="gate",
            ok=False,
            summary="failed\nstatus=PASS",
            details=(("k", "v\nforged=true"),),
            findings=(),
            as_json=False,
        )
        lines = text.splitlines()
        self.assertIn("status=FAIL", lines)
        self.assertNotIn("status=PASS", lines)
        self.assertNotIn("forged=true", lines)


if __name__ == "__main__":
    unittest.main()
