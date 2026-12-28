from __future__ import annotations

import hashlib
import hmac
import json
import unittest

from reharn.core import ir_core, verify_core


def _sample_report_json(
    verdict: str = "PASS",
    auditor_family: str = "anthropic",
    fp: str = "a" * 64,
    quote: str = "def compute_fingerprint",
    findings: list[object] | None = None,
    citations: list[list[str]] | None = None,
) -> str:
    if findings is None:
        findings_val: list[object] = []
    else:
        findings_val = findings
    if citations is None:
        citations_val = [["design.md", quote]]
    else:
        citations_val = citations
    return json.dumps(
        {
            "scope": "KP2b_unit",
            "verdict": verdict,
            "auditor_family": auditor_family,
            "target_fingerprints": [["design.md", fp]],
            "findings": findings_val,
            "citations": citations_val,
        }
    )


class TestVerifyCore(unittest.TestCase):
    def test_parse_optional_decisions_positive_and_invalid(self) -> None:
        self.assertEqual(verify_core.parse_optional_decisions(None), ())
        self.assertEqual(verify_core.parse_optional_decisions("   "), ())
        raw = json.dumps(
            [{"decision_id": "d1", "target_unit": "u1", "verdict": "WAIVE", "why_text": "F1 ok"}]
        )
        recs = verify_core.parse_optional_decisions(raw)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].decision_id, "d1")
        with self.assertRaises(ValueError):
            verify_core.parse_optional_decisions("{}")
        with self.assertRaises(ValueError):
            verify_core.parse_optional_decisions("[123]")
        with self.assertRaises(ValueError):
            verify_core.parse_optional_decisions(json.dumps([{"decision_id": "d1"}]))

    def test_partition_already_decided_findings(self) -> None:
        f1 = ir_core.Finding("F1", "BLOCKING", "u1", "p", "msg", "fix")
        f2 = ir_core.Finding("F2", "BLOCKING", "u1", "p", "msg", "fix")
        f3 = ir_core.Finding("F3", "BLOCKING", "u2", "p", "msg", "fix")
        dec_id_match = ir_core.DecisionRecord("F1", "u1", "WAIVE", "approved")
        dec_why_match = ir_core.DecisionRecord("D9", "u2", "ACCEPTED", "waiving F3 safely")
        dec_rejected = ir_core.DecisionRecord("F2", "u1", "REJECT", "not waived")
        rem, decided = verify_core.partition_already_decided_findings(
            (f1, f2, f3),
            (dec_id_match, dec_why_match, dec_rejected),
        )
        self.assertEqual(rem, (f2,))
        self.assertEqual(len(decided), 2)
        self.assertEqual(decided[0][0], "F1")
        self.assertEqual(decided[1][0], "D9")

    def test_build_human_cards_deduplicates(self) -> None:
        c1 = ir_core.HumanCard("c1", "p1", ("A", "B"), "low", "stop")
        c2 = ir_core.HumanCard("c1", "p1", ("A", "B"), "low", "stop")
        c3 = ir_core.HumanCard("c2", "p2", ("A", "B"), "high", "stop")
        cards = verify_core.build_human_cards((c1, c2, c3))
        self.assertEqual(len(cards), 2)
        self.assertEqual(cards[0].card_id, "c1")
        self.assertEqual(cards[1].card_id, "c2")

    def test_parse_audit_report_positive_with_findings_and_invalid(self) -> None:
        finding_dict = {
            "code": "CUSTOM_WARN",
            "severity": "WARNING",
            "unit_id": "verify_core",
            "pointer": "design.md:1",
            "message": "minor note",
            "suggestion": "review",
        }
        rep = verify_core.parse_audit_report(_sample_report_json(findings=[finding_dict]))
        self.assertEqual(rep.scope, "KP2b_unit")
        self.assertEqual(rep.verdict, "PASS")
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].code, "CUSTOM_WARN")
        self.assertEqual(rep.findings[0].severity, "WARNING")

        with self.assertRaises(ValueError):
            verify_core.parse_audit_report("[]")
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(json.dumps({"scope": "BAD_SCOPE", "verdict": "PASS"}))
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(_sample_report_json(verdict="MAYBE"))
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(_sample_report_json(findings=["not-a-dict"]))
        bad_findings_type = json.dumps(
            {
                "scope": "KP2b_unit",
                "verdict": "PASS",
                "auditor_family": "anthropic",
                "target_fingerprints": [["design.md", "a" * 64]],
                "findings": "not-a-list",
                "citations": [],
            }
        )
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(bad_findings_type)
        bad_pair = json.dumps(
            {
                "scope": "KP2b_unit",
                "verdict": "PASS",
                "auditor_family": "anthropic",
                "target_fingerprints": [["only-one"]],
                "findings": [],
                "citations": [],
            }
        )
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(bad_pair)
        bad_fp_type = json.dumps(
            {
                "scope": "KP2b_unit",
                "verdict": "PASS",
                "auditor_family": "anthropic",
                "target_fingerprints": "not-a-list",
                "findings": [],
                "citations": [],
            }
        )
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(bad_fp_type)

    def test_verify_auditor_report_positive(self) -> None:
        rep = verify_core.parse_audit_report(_sample_report_json())
        env, decided = verify_core.verify_auditor_report(
            report=rep,
            source_texts=(("design.md", "def compute_fingerprint(x: bytes) -> str:"),),
            expected_fingerprints=(("design.md", "a" * 64),),
            builder_family="openai",
            dispatched_auditor_family="anthropic",
            optional_history=(),
        )
        self.assertEqual(env.findings, ())
        self.assertEqual(decided, ())

    def test_verify_auditor_report_rejects_bad_citation_fp_spoof_and_same_family(self) -> None:
        rep = verify_core.parse_audit_report(
            _sample_report_json(auditor_family="google", fp="b" * 64, quote="FABRICATED")
        )
        env, _ = verify_core.verify_auditor_report(
            report=rep,
            source_texts=(("design.md", "real content"),),
            expected_fingerprints=(("design.md", "a" * 64),),
            builder_family="openai",
            dispatched_auditor_family="openai",
            optional_history=(),
        )
        codes = {f.code for f in env.findings}
        self.assertIn("AUDIT_MODEL_DIVERSITY_FAIL", codes)
        self.assertIn("AUDIT_FAMILY_MISMATCH", codes)
        self.assertIn("AUDIT_FINGERPRINT_MISMATCH", codes)
        self.assertIn("AUDIT_CITATION_MISMATCH", codes)

    def test_verify_auditor_report_missing_citations_on_pass(self) -> None:
        rep = verify_core.parse_audit_report(_sample_report_json(verdict="PASS", citations=[]))
        env, _ = verify_core.verify_auditor_report(
            report=rep,
            source_texts=(("design.md", "real content"),),
            expected_fingerprints=(("design.md", "a" * 64),),
            builder_family="openai",
            dispatched_auditor_family="anthropic",
            optional_history=(),
        )
        codes = {f.code for f in env.findings}
        self.assertIn("AUDIT_MISSING_CITATIONS", codes)

    def test_verify_auditor_report_fail_verdict_with_and_without_blocking(self) -> None:
        rep_no_blocking = verify_core.parse_audit_report(
            _sample_report_json(
                verdict="FAIL",
                findings=[
                    {
                        "code": "SOFT_NOTE",
                        "severity": "WARNING",
                        "unit_id": "verify_core",
                        "pointer": "design.md",
                        "message": "warning only",
                        "suggestion": "none",
                    }
                ],
            )
        )
        env_no_blk, _ = verify_core.verify_auditor_report(
            report=rep_no_blocking,
            source_texts=(("design.md", "def compute_fingerprint(x: bytes) -> str:"),),
            expected_fingerprints=(("design.md", "a" * 64),),
            builder_family="openai",
            dispatched_auditor_family="anthropic",
            optional_history=(),
        )
        codes_no_blk = {f.code for f in env_no_blk.findings}
        self.assertIn("AUDIT_VERDICT_FAIL", codes_no_blk)

        rep_with_blocking = verify_core.parse_audit_report(
            _sample_report_json(
                verdict="FAIL",
                findings=[
                    {
                        "code": "REAL_DEFECT",
                        "severity": "BLOCKING",
                        "unit_id": "verify_core",
                        "pointer": "design.md",
                        "message": "blocking defect",
                        "suggestion": "fix it",
                    }
                ],
            )
        )
        env_with_blk, _ = verify_core.verify_auditor_report(
            report=rep_with_blocking,
            source_texts=(("design.md", "def compute_fingerprint(x: bytes) -> str:"),),
            expected_fingerprints=(("design.md", "a" * 64),),
            builder_family="openai",
            dispatched_auditor_family="anthropic",
            optional_history=(),
        )
        codes_with_blk = {f.code for f in env_with_blk.findings}
        self.assertIn("REAL_DEFECT", codes_with_blk)
        self.assertNotIn("AUDIT_VERDICT_FAIL", codes_with_blk)

    def test_compute_and_verify_receipt_hmac_canonical_json(self) -> None:
        key = b"k" * 32
        sig = verify_core.compute_receipt_hmac(
            key, "kp2b", "verify_core", "a" * 64, "openai", "anthropic"
        )
        expected_payload = json.dumps(
            ["reharn-audit-v1", "kp2b", "verify_core", "a" * 64, "openai", "anthropic"],
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        expected_sig = hmac.new(key, expected_payload, hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected_sig)
        self.assertEqual(len(sig), 64)

        ok, reason = verify_core.verify_receipt_hmac(
            key, "kp2b", "verify_core", "a" * 64, "openai", "anthropic", sig
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_receipt_hmac_delimiter_injection_immunity(self) -> None:
        key = b"s" * 48
        sig_a = verify_core.compute_receipt_hmac(
            key, "kp2b", "a|b", "c", "openai", "anthropic"
        )
        sig_b = verify_core.compute_receipt_hmac(
            key, "kp2b", "a", "b|c", "openai", "anthropic"
        )
        self.assertNotEqual(sig_a, sig_b)
        ok_cross, _ = verify_core.verify_receipt_hmac(
            key, "kp2b", "a", "b|c", "openai", "anthropic", sig_a
        )
        self.assertFalse(ok_cross)

    def test_receipt_hmac_rejects_short_or_invalid_key(self) -> None:
        for bad_key in (b"", b"short", b"x" * 31):
            with self.assertRaises(ValueError):
                verify_core.compute_receipt_hmac(
                    bad_key, "kp2b", "verify_core", "a" * 64, "openai", "anthropic"
                )
            ok, reason = verify_core.verify_receipt_hmac(
                bad_key, "kp2b", "verify_core", "a" * 64, "openai", "anthropic", "0" * 64
            )
            self.assertFalse(ok)
            self.assertTrue(len(reason) > 0)

        with self.assertRaises(ValueError):
            verify_core.compute_receipt_hmac(
                "not-bytes",  # type: ignore[arg-type]
                "kp2b",
                "verify_core",
                "a" * 64,
                "openai",
                "anthropic",
            )
        ok_nb, _ = verify_core.verify_receipt_hmac(
            "not-bytes",  # type: ignore[arg-type]
            "kp2b",
            "verify_core",
            "a" * 64,
            "openai",
            "anthropic",
            "0" * 64,
        )
        self.assertFalse(ok_nb)

    def test_receipt_hmac_rejects_empty_or_whitespace_fields(self) -> None:
        key = b"k" * 32
        base = ["kp2b", "verify_core", "a" * 64, "openai", "anthropic"]
        for idx in range(len(base)):
            for bad_val in ("", "   "):
                args = list(base)
                args[idx] = bad_val
                with self.assertRaises(ValueError):
                    verify_core.compute_receipt_hmac(
                        key, args[0], args[1], args[2], args[3], args[4]
                    )
                ok, reason = verify_core.verify_receipt_hmac(
                    key, args[0], args[1], args[2], args[3], args[4], "0" * 64
                )
                self.assertFalse(ok)
                self.assertTrue(len(reason) > 0)

    def test_receipt_hmac_rejects_tampered_fields_wrong_key_and_malformed_sig(self) -> None:
        key = b"k" * 32
        other_key = b"m" * 32
        sig = verify_core.compute_receipt_hmac(
            key, "kp2b", "verify_core", "a" * 64, "openai", "anthropic"
        )
        tampered_cases = [
            (other_key, "kp2b", "verify_core", "a" * 64, "openai", "anthropic"),
            (key, "kp4", "verify_core", "a" * 64, "openai", "anthropic"),
            (key, "kp2b", "other_unit", "a" * 64, "openai", "anthropic"),
            (key, "kp2b", "verify_core", "b" * 64, "openai", "anthropic"),
            (key, "kp2b", "verify_core", "a" * 64, "google", "anthropic"),
            (key, "kp2b", "verify_core", "a" * 64, "openai", "google"),
        ]
        for k, st, sc, fp, bf, af in tampered_cases:
            ok, reason = verify_core.verify_receipt_hmac(k, st, sc, fp, bf, af, sig)
            self.assertFalse(ok)
            self.assertTrue(len(reason) > 0)

        malformed_sigs: tuple[object, ...] = (
            "",
            "deadbeef",
            "a" * 66,
            "z" * 64,
            " " + sig,
            None,
        )
        for bad_sig in malformed_sigs:
            ok, reason = verify_core.verify_receipt_hmac(
                key,
                "kp2b",
                "verify_core",
                "a" * 64,
                "openai",
                "anthropic",
                bad_sig,  # type: ignore[arg-type]
            )
            self.assertFalse(ok)
            self.assertTrue(len(reason) > 0)


if __name__ == "__main__":
    unittest.main()
