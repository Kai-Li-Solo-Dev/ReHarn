from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from typing import Any, Iterator

from reharn.core.ir_core import FactEnvelope, Finding, UncheckedItem, seal_envelope
from reharn.core.pipeline_core import list_registered_commands
from reharn.units import (
    cli,
    host_ops,
    local_gates,
    stage_baseline_map,
    stage_unit_verify,
)


def _ok_envelope(source: str = "test") -> FactEnvelope:
    return seal_envelope(source, "deterministic", ("scope",), (), ())


def _error_envelope(
    source: str = "test",
    code: str = "TEST_ERR",
    pointer: str = "unit:cli",
    message: str = "failure",
) -> FactEnvelope:
    finding = Finding(
        code=code,
        severity="BLOCKING",
        unit_id="cli",
        pointer=pointer,
        message=message,
        suggestion="Fix reported error.",
    )
    return seal_envelope(source, "deterministic", (), (), (finding,))


def _unchecked_envelope(source: str = "test") -> FactEnvelope:
    unchecked = UncheckedItem(item="scope", reason="skipped check")
    return seal_envelope(source, "deterministic", (), (unchecked,), ())


@contextmanager
def _patch_attr(target: Any, attr: str, replacement: Any) -> Iterator[None]:
    original = getattr(target, attr)
    setattr(target, attr, replacement)
    try:
        yield
    finally:
        setattr(target, attr, original)


class TestCliHelp(unittest.TestCase):
    def test_help_long_flag_lists_registered_commands(self) -> None:
        code, out = cli.run_cli(("--help",))
        self.assertEqual(code, 0)
        self.assertIn("Usage: reharn <command> [options]", out)
        for name, _desc, _requires_llm in list_registered_commands():
            self.assertIn(f"  {name} - ", out)
        self.assertIn("  record-audit - ", out)
        self.assertNotIn("requires --legacy-repo", out)

    def test_help_short_flag(self) -> None:
        code, out = cli.run_cli(("-h",))
        self.assertEqual(code, 0)
        for cmd in ("scan", "gate", "doctor", "init", "record-audit"):
            self.assertIn(f"  {cmd} - ", out)

    def test_help_verb(self) -> None:
        code, out = cli.run_cli(("help",))
        self.assertEqual(code, 0)
        for cmd in ("scan", "gate", "doctor", "init", "record-audit"):
            self.assertIn(f"  {cmd} - ", out)

    def test_command_specific_help_long_and_short(self) -> None:
        code_long, out_long = cli.run_cli(("scan", "--help"))
        self.assertEqual(code_long, 0)
        self.assertIn("Usage: reharn scan", out_long)
        self.assertIn("  scan - ", out_long)
        self.assertNotIn("doctor", out_long)
        self.assertNotIn("scan-reconstruct", out_long)

        code_short, out_short = cli.run_cli(("gate", "-h"))
        self.assertEqual(code_short, 0)
        self.assertIn("Usage: reharn gate", out_short)
        self.assertIn("  gate - ", out_short)
        self.assertNotIn("doctor", out_short)

    def test_help_verb_with_topic_and_status_no_bogus_suffix(self) -> None:
        code_help, out_help = cli.run_cli(("help", "scan"))
        self.assertEqual(code_help, 0)
        self.assertIn("Usage: reharn scan", out_help)
        self.assertIn("  scan - ", out_help)
        self.assertNotIn("doctor", out_help)

        code_status, out_status = cli.run_cli(("status", "--help"))
        self.assertEqual(code_status, 0)
        self.assertIn("Usage: reharn status", out_status)
        self.assertIn("  status - ", out_status)
        self.assertNotIn("requires --legacy-repo", out_status)
        self.assertNotIn("doctor", out_status)

    def test_record_audit_specific_help_text_and_json(self) -> None:
        code_txt, out_txt = cli.run_cli(("record-audit", "--help"))
        self.assertEqual(code_txt, 0)
        self.assertIn("Usage: reharn record-audit", out_txt)
        self.assertIn("  record-audit - ", out_txt)
        self.assertNotIn("doctor", out_txt)

        code_json, out_json = cli.run_cli(("record-audit", "--help", "--json"))
        self.assertEqual(code_json, 0)
        parsed = json.loads(out_json)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["command"], "help")
        self.assertEqual(parsed["details"]["topic"], "record-audit")
        self.assertIn("Usage: reharn record-audit", parsed["summary"])

    def test_help_json_receipt(self) -> None:
        code, out = cli.run_cli(("--help", "--json"))
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["command"], "help")
        expected_cmds = {name for name, _desc, _llm in list_registered_commands()}
        self.assertEqual(len(expected_cmds), 14)
        self.assertIn("record-audit", expected_cmds)
        actual_cmds = set(parsed["details"]["commands"].split(","))
        self.assertEqual(actual_cmds, expected_cmds)

    def test_command_specific_help_json_receipt(self) -> None:
        code, out = cli.run_cli(("scan", "--help", "--json"))
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["command"], "help")
        self.assertEqual(parsed["details"]["topic"], "scan")
        self.assertIn("Usage: reharn scan", parsed["summary"])
        self.assertNotIn("doctor", parsed["summary"])

    def test_main_help_writes_usage_and_exits_zero(self) -> None:
        buf = io.StringIO()
        with _patch_attr(sys, "argv", ["reharn", "--help"]):
            with _patch_attr(sys, "stdout", buf):
                rc = cli.main()
        self.assertEqual(rc, 0)
        self.assertIn("Usage: reharn <command> [options]", buf.getvalue())
        self.assertIn("  scan - ", buf.getvalue())
        self.assertIn("  record-audit - ", buf.getvalue())


class TestCliPorcelainRouting(unittest.TestCase):
    def test_scan_reconstruct_routing(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake(legacy: str, lang: str) -> tuple[FactEnvelope, str]:
            calls.append((legacy, lang))
            return (_ok_envelope("scan-reconstruct"), "scan_reconstruct_ok")

        with _patch_attr(stage_baseline_map, "run_scan_and_reconstruct", fake):
            code, out = cli.run_cli(
                ("scan-reconstruct", "--legacy-repo", "/tmp/repo", "--lang", "python")
            )
        self.assertEqual(code, 0)
        self.assertEqual(out, "scan_reconstruct_ok")
        self.assertEqual(calls, [("/tmp/repo", "python")])

    def test_approve_audit_map_routing(self) -> None:
        calls: list[str] = []

        def fake(legacy: str) -> tuple[FactEnvelope, str]:
            calls.append(legacy)
            return (_ok_envelope("approve-audit-map"), "approved_ok")

        with _patch_attr(stage_baseline_map, "run_approve_and_audit_map", fake):
            code, out = cli.run_cli(("approve-audit-map", "--legacy-repo", "/tmp/repo"))
        self.assertEqual(code, 0)
        self.assertEqual(out, "approved_ok")
        self.assertEqual(calls, ["/tmp/repo"])

    def test_prepare_unit_routing(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake(legacy: str, unit_id: str) -> tuple[FactEnvelope, str]:
            calls.append((legacy, unit_id))
            return (_ok_envelope("prepare-unit"), "prepared_ok")

        with _patch_attr(stage_unit_verify, "run_prepare_and_audit_unit", fake):
            code, out = cli.run_cli(
                ("prepare-unit", "--legacy-repo", "/tmp/repo", "--unit", "u1")
            )
        self.assertEqual(code, 0)
        self.assertEqual(out, "prepared_ok")
        self.assertEqual(calls, [("/tmp/repo", "u1")])

    def test_build_unit_routing(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake(legacy: str, unit_id: str) -> tuple[FactEnvelope, str]:
            calls.append((legacy, unit_id))
            return (_ok_envelope("build-unit"), "built_ok")

        with _patch_attr(stage_unit_verify, "run_build_unit", fake):
            code, out = cli.run_cli(
                ("build-unit", "--legacy-repo", "/tmp/repo", "--unit", "u1")
            )
        self.assertEqual(code, 0)
        self.assertEqual(out, "built_ok")
        self.assertEqual(calls, [("/tmp/repo", "u1")])

    def test_verify_routing(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake(legacy: str, target: str) -> tuple[FactEnvelope, str]:
            calls.append((legacy, target))
            return (_ok_envelope("verify"), "verified_ok")

        with _patch_attr(stage_unit_verify, "run_verify_system", fake):
            code, out = cli.run_cli(
                (
                    "verify",
                    "--legacy-repo",
                    "/tmp/legacy",
                    "--target-repo",
                    "/tmp/target",
                )
            )
        self.assertEqual(code, 0)
        self.assertEqual(out, "verified_ok")
        self.assertEqual(calls, [("/tmp/legacy", "/tmp/target")])

    def test_status_routing(self) -> None:
        calls: list[str] = []

        def fake(legacy: str) -> tuple[FactEnvelope, str]:
            calls.append(legacy)
            return (_ok_envelope("status"), "status_ok")

        with _patch_attr(stage_unit_verify, "run_status", fake):
            code, out = cli.run_cli(("status", "--legacy-repo", "/tmp/repo"))
        self.assertEqual(code, 0)
        self.assertEqual(out, "status_ok")
        self.assertEqual(calls, ["/tmp/repo"])


class TestCliPlumbingRouting(unittest.TestCase):
    def test_scan_routing(self) -> None:
        calls: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []

        def fake(
            legacy: str, lang: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((legacy, lang, opts))
            return (_ok_envelope("scan"), '{"command":"scan","ok":true}')

        with _patch_attr(local_gates, "run_local_scan", fake):
            code, out = cli.run_cli(
                ("scan", "--legacy-repo", "/tmp/repo", "--lang", "python", "--json")
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["command"], "scan")
        self.assertEqual(calls[0][0], "/tmp/repo")
        self.assertEqual(calls[0][1], "python")

    def test_gate_routing(self) -> None:
        calls: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []

        def fake(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((stage, legacy, opts))
            return (_ok_envelope("gate"), '{"command":"gate","ok":true}')

        with _patch_attr(local_gates, "run_local_gate", fake):
            code, out = cli.run_cli(
                ("gate", "kp1", "--legacy-repo", "/tmp/repo", "--json")
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["command"], "gate")
        self.assertEqual(calls[0][0], "kp1")
        self.assertEqual(calls[0][1], "/tmp/repo")

    def test_export_patch_routing(self) -> None:
        calls: list[tuple[str, tuple[tuple[str, str], ...]]] = []

        def fake(
            legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((legacy, opts))
            return (_ok_envelope("export-patch"), "patch_exported")

        with _patch_attr(local_gates, "run_export_patch", fake):
            code, out = cli.run_cli(("export-patch", "--legacy-repo", "/tmp/repo"))
        self.assertEqual(code, 0)
        self.assertEqual(out, "patch_exported")
        self.assertEqual(calls[0][0], "/tmp/repo")

    def test_report_routing(self) -> None:
        calls: list[tuple[str, tuple[tuple[str, str], ...]]] = []

        def fake(
            legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((legacy, opts))
            return (_ok_envelope("report"), "report_ready")

        with _patch_attr(local_gates, "run_local_report", fake):
            code, out = cli.run_cli(("report", "--legacy-repo", "/tmp/repo"))
        self.assertEqual(code, 0)
        self.assertEqual(out, "report_ready")
        self.assertEqual(calls[0][0], "/tmp/repo")

    def test_packet_routing(self) -> None:
        calls: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []

        def fake(
            role: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((role, legacy, opts))
            return (_ok_envelope("packet"), '{"command":"packet","ok":true}')

        with _patch_attr(host_ops, "run_role_packet", fake):
            code, out = cli.run_cli(
                (
                    "packet",
                    "--role",
                    "kp3",
                    "--unit",
                    "cli",
                    "--legacy-repo",
                    "/tmp/repo",
                    "--json",
                )
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["command"], "packet")
        self.assertEqual(calls[0][0], "kp3")
        self.assertEqual(calls[0][1], "/tmp/repo")

    def test_doctor_routing(self) -> None:
        calls: list[tuple[tuple[str, str], ...]] = []

        def fake(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
            calls.append(opts)
            return (_ok_envelope("doctor"), '{"command":"doctor","ok":true}')

        with _patch_attr(host_ops, "run_host_doctor", fake):
            code, out = cli.run_cli(("doctor", "--json"))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["command"], "doctor")
        self.assertEqual(len(calls), 1)

    def test_init_routing(self) -> None:
        calls: list[tuple[tuple[str, str], ...]] = []

        def fake(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
            calls.append(opts)
            return (_ok_envelope("init"), '{"command":"init","ok":true}')

        with _patch_attr(host_ops, "run_host_init", fake):
            code, out = cli.run_cli(("init", "--json"))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["command"], "init")
        self.assertEqual(len(calls), 1)

    def test_record_audit_routing_kp1c_json(self) -> None:
        calls: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []

        def fake(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((stage, legacy, opts))
            return (_ok_envelope("record-audit"), '{"command":"record-audit","ok":true}')

        with _patch_attr(host_ops, "run_record_audit", fake):
            code, out = cli.run_cli(
                (
                    "record-audit",
                    "--stage",
                    "kp1c",
                    "--report",
                    "/tmp/audit.json",
                    "--legacy-repo",
                    "/tmp/repo",
                    "--json",
                )
            )
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["command"], "record-audit")
        self.assertTrue(parsed["ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "kp1c")
        self.assertEqual(calls[0][1], "/tmp/repo")
        opts_map = dict(calls[0][2])
        self.assertEqual(opts_map["--report"], "/tmp/audit.json")

    def test_record_audit_routing_kp2b_with_unit_text(self) -> None:
        calls: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []

        def fake(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            calls.append((stage, legacy, opts))
            return (_ok_envelope("record-audit"), "receipt_recorded")

        with _patch_attr(host_ops, "run_record_audit", fake):
            code, out = cli.run_cli(
                (
                    "record-audit",
                    "--stage",
                    "kp2b",
                    "--unit",
                    "cli",
                    "--report",
                    "/tmp/audit.json",
                    "--legacy-repo",
                    "/tmp/repo",
                    "--builder-family",
                    "anthropic",
                    "--auditor-family",
                    "google",
                )
            )
        self.assertEqual(code, 0)
        self.assertEqual(out, "receipt_recorded")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "kp2b")
        self.assertEqual(calls[0][1], "/tmp/repo")
        opts_map = dict(calls[0][2])
        self.assertEqual(opts_map["--unit"], "cli")
        self.assertEqual(opts_map["--builder-family"], "anthropic")
        self.assertEqual(opts_map["--auditor-family"], "google")

    def test_record_audit_negative_missing_or_invalid_args(self) -> None:
        code_no_report, out_no_report = cli.run_cli(
            ("record-audit", "--stage", "kp1c", "--legacy-repo", "/tmp/repo", "--json")
        )
        self.assertEqual(code_no_report, 1)
        parsed = json.loads(out_no_report)
        self.assertFalse(parsed["ok"])
        self.assertTrue(len(parsed["findings"]) >= 1)

        code_no_unit, out_no_unit = cli.run_cli(
            (
                "record-audit",
                "--stage",
                "kp2b",
                "--report",
                "/tmp/audit.json",
                "--legacy-repo",
                "/tmp/repo",
            )
        )
        self.assertEqual(code_no_unit, 1)
        self.assertTrue(len(out_no_unit) > 0)

        code_bad_stage, _out_bad_stage = cli.run_cli(
            (
                "record-audit",
                "--stage",
                "kp99",
                "--report",
                "/tmp/audit.json",
                "--legacy-repo",
                "/tmp/repo",
            )
        )
        self.assertEqual(code_bad_stage, 1)


class TestCliSecurityAndExitCodes(unittest.TestCase):
    def test_redacts_secrets_in_summary_and_findings(self) -> None:
        secret_sk = "sk-1234567890abcdefghijklmnop"
        secret_bearer = "Bearer secret_token_value_12345"

        def fake(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
            env = _error_envelope(
                "doctor", "LEAK_TEST", "cli", f"auth={secret_bearer}"
            )
            return (env, f"key={secret_sk}")

        with _patch_attr(host_ops, "run_host_doctor", fake):
            code, out = cli.run_cli(("doctor",))
        self.assertNotEqual(code, 0)
        self.assertNotIn(secret_sk, out)
        self.assertNotIn("secret_token_value_12345", out)
        self.assertIn("REDACTED", out)

    def test_record_audit_redacts_secrets_in_json_and_text(self) -> None:
        secret_sk = "sk-1234567890abcdefghijklmnop"
        secret_bearer = "Bearer secret_token_value_12345"

        def fake_json(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            del stage, legacy, opts
            env = _error_envelope(
                "record-audit",
                "AUDIT_RECEIPT_INVALID",
                "audit.json",
                f"leaked {secret_bearer}",
            )
            payload = json.dumps(
                {
                    "command": "record-audit",
                    "ok": False,
                    "summary": f"key={secret_sk}",
                }
            )
            return (env, payload)

        with _patch_attr(host_ops, "run_record_audit", fake_json):
            code_j, out_j = cli.run_cli(
                (
                    "record-audit",
                    "--stage",
                    "kp1c",
                    "--report",
                    "/tmp/audit.json",
                    "--legacy-repo",
                    "/tmp/repo",
                    "--json",
                )
            )
        self.assertNotEqual(code_j, 0)
        parsed = json.loads(out_j)
        self.assertEqual(parsed["command"], "record-audit")
        self.assertFalse(parsed["ok"])
        self.assertNotIn(secret_sk, out_j)
        self.assertNotIn("secret_token_value_12345", out_j)
        self.assertIn("REDACTED", out_j)

        def fake_text(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            del stage, legacy, opts
            env = _error_envelope(
                "record-audit",
                "AUDIT_RECEIPT_INVALID",
                "audit.json",
                f"auth={secret_bearer}",
            )
            return (env, f"failed key={secret_sk}")

        with _patch_attr(host_ops, "run_record_audit", fake_text):
            code_t, out_t = cli.run_cli(
                (
                    "record-audit",
                    "--stage",
                    "kp1c",
                    "--report",
                    "/tmp/audit.json",
                    "--legacy-repo",
                    "/tmp/repo",
                )
            )
        self.assertNotEqual(code_t, 0)
        self.assertNotIn(secret_sk, out_t)
        self.assertNotIn("secret_token_value_12345", out_t)
        self.assertIn("REDACTED", out_t)

    def test_record_audit_unchecked_scope_and_parse_error_sanitization(self) -> None:
        def fake_unchecked(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            del stage, legacy, opts
            return (_unchecked_envelope("record-audit"), "partial_audit")

        with _patch_attr(host_ops, "run_record_audit", fake_unchecked):
            code_u, out_u = cli.run_cli(
                (
                    "record-audit",
                    "--stage",
                    "kp1c",
                    "--report",
                    "/tmp/audit.json",
                    "--legacy-repo",
                    "/tmp/repo",
                )
            )
        self.assertNotEqual(code_u, 0)
        self.assertIn("partial_audit", out_u)

        secret_sk = "sk-secret1234567890abcdef"
        code_p, out_p = cli.run_cli(
            (
                "record-audit",
                "--stage",
                "kp1c",
                "--report",
                "/tmp/audit.json",
                "--legacy-repo",
                "/tmp/repo",
                secret_sk,
                "--json",
            )
        )
        self.assertEqual(code_p, 1)
        parsed = json.loads(out_p)
        self.assertFalse(parsed["ok"])
        self.assertNotIn(secret_sk, out_p)
        self.assertIn("REDACTED", out_p)

    def test_json_redaction_preserves_valid_json_for_unquoted_and_quoted_tokens(
        self,
    ) -> None:
        raw_secret = "abcdefghijkl1234"
        payload = json.dumps(
            {
                "command": "doctor",
                "ok": True,
                "summary": f'unquoted token={raw_secret} quoted token="{raw_secret}"',
                "nested": {"items": [f"token={raw_secret}", f'token="{raw_secret}"']},
            }
        )

        def fake(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
            return (_ok_envelope("doctor"), payload)

        with _patch_attr(host_ops, "run_host_doctor", fake):
            code, out = cli.run_cli(("doctor", "--json"))
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["command"], "doctor")
        self.assertNotIn(raw_secret, out)
        self.assertIn("REDACTED", parsed["summary"])

    def test_fail_closed_on_unchecked_scope(self) -> None:
        def fake(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
            return (_unchecked_envelope("doctor"), "partial_ok")

        with _patch_attr(host_ops, "run_host_doctor", fake):
            code, out = cli.run_cli(("doctor",))
        self.assertNotEqual(code, 0)
        self.assertIn("partial_ok", out)

    def test_json_output_not_corrupted_when_findings_present(self) -> None:
        def fake(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            env = _error_envelope("gate", "GATE_FAIL", "map", "missing map")
            payload = json.dumps({"command": "gate", "ok": False, "summary": "failed"})
            return (env, payload)

        with _patch_attr(local_gates, "run_local_gate", fake):
            code, out = cli.run_cli(
                ("gate", "kp1", "--legacy-repo", "/tmp/repo", "--json")
            )
        self.assertNotEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["command"], "gate")
        self.assertFalse(parsed["ok"])

    def test_text_mode_does_not_duplicate_existing_finding_codes(self) -> None:
        def fake(
            stage: str, legacy: str, opts: tuple[tuple[str, str], ...]
        ) -> tuple[FactEnvelope, str]:
            env = _error_envelope("gate", "GATE_FAIL", "map", "missing map")
            return (env, "gate FAIL\nGATE_FAIL: map - missing map")

        with _patch_attr(local_gates, "run_local_gate", fake):
            code, out = cli.run_cli(("gate", "kp1", "--legacy-repo", "/tmp/repo"))
        self.assertNotEqual(code, 0)
        self.assertEqual(out.count("GATE_FAIL"), 1)

    def test_parse_error_json_and_text_redacted(self) -> None:
        secret_sk = "sk-secret1234567890abcdef"
        code_json, out_json = cli.run_cli(
            ("status", "--legacy-repo", "/tmp/x", secret_sk, "--json")
        )
        self.assertEqual(code_json, 1)
        parsed = json.loads(out_json)
        self.assertFalse(parsed["ok"])
        self.assertNotIn(secret_sk, out_json)
        self.assertIn("REDACTED", out_json)

        secret_bearer = "Bearer secret_token_value_12345"
        code_txt, out_txt = cli.run_cli(
            ("status", "--legacy-repo", "/tmp/x", secret_bearer)
        )
        self.assertEqual(code_txt, 1)
        self.assertNotIn("secret_token_value_12345", out_txt)
        self.assertIn("REDACTED", out_txt)

    def test_main_writes_stdout_and_returns_code(self) -> None:
        def fake(opts: tuple[tuple[str, str], ...]) -> tuple[FactEnvelope, str]:
            return (_ok_envelope("doctor"), "doctor_clean")

        buf = io.StringIO()
        with _patch_attr(host_ops, "run_host_doctor", fake):
            with _patch_attr(sys, "argv", ["reharn", "doctor"]):
                with _patch_attr(sys, "stdout", buf):
                    rc = cli.main()
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue(), "doctor_clean\n")


class TestCliRealPlumbingSmoke(unittest.TestCase):
    def test_real_doctor_json_smoke(self) -> None:
        code, out = cli.run_cli(("doctor", "--json"))
        self.assertIsInstance(code, int)
        parsed = json.loads(out)
        self.assertEqual(parsed["command"], "doctor")

    def test_real_init_json_smoke(self) -> None:
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                code, out = cli.run_cli(("init", "--json"))
            finally:
                os.chdir(orig_cwd)
            self.assertEqual(code, 0)
            parsed = json.loads(out)
            self.assertEqual(parsed["command"], "init")
            self.assertTrue(parsed["ok"])

    def test_real_gate_kp1_and_packet_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as run_dir:
            code_gate, out_gate = cli.run_cli(
                ("gate", "kp1", "--legacy-repo", tmp, "--run-dir", run_dir, "--json")
            )
            self.assertNotEqual(code_gate, 0)
            parsed_gate = json.loads(out_gate)
            self.assertEqual(parsed_gate["command"], "gate")

            code_pkt, out_pkt = cli.run_cli(
                (
                    "packet",
                    "--role",
                    "kp3",
                    "--unit",
                    "cli",
                    "--legacy-repo",
                    tmp,
                    "--run-dir",
                    run_dir,
                    "--json",
                )
            )
            self.assertIsInstance(code_pkt, int)
            parsed_pkt = json.loads(out_pkt)
            self.assertEqual(parsed_pkt["command"], "packet")

    def test_real_record_audit_missing_report_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as run_dir:
            missing_report = os.path.join(tmp, "missing_audit.json")
            code, out = cli.run_cli(
                (
                    "record-audit",
                    "--stage",
                    "kp1c",
                    "--report",
                    missing_report,
                    "--legacy-repo",
                    tmp,
                    "--run-dir",
                    run_dir,
                    "--json",
                )
            )
            self.assertNotEqual(code, 0)
            parsed = json.loads(out)
            self.assertEqual(parsed["command"], "record-audit")
            self.assertFalse(parsed["ok"])


if __name__ == "__main__":
    unittest.main()
