from __future__ import annotations

import json
import unittest

from reharn.core import ir_core, verify_core


def _sample_report_json(
    verdict: str = "PASS",
    auditor_family: str = "anthropic",
    fp: str = "a" * 64,
    quote: str = "def compute_fingerprint",
    findings: list[dict[str, str]] | None = None,
) -> str:
    return json.dumps(
        {
            "scope": "KP2b_unit",
            "verdict": verdict,
            "auditor_family": auditor_family,
            "target_fingerprints": [["design.md", fp]],
            "findings": findings if findings is not None else [],
            "citations": [["design.md", quote]],
        }
    )


class TestVerifyCore(unittest.TestCase):
    def test_parse_optional_decisions_positive_and_invalid(self) -> None:
        self.assertEqual(verify_core.parse_optional_decisions(None), ())
        raw = json.dumps(
            [{"decision_id": "d1", "target_unit": "u1", "verdict": "WAIVE", "why_text": "F1 ok"}]
        )
        recs = verify_core.parse_optional_decisions(raw)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].decision_id, "d1")
        with self.assertRaises(ValueError):
            verify_core.parse_optional_decisions("{}")

    def test_partition_already_decided_findings(self) -> None:
        f1 = ir_core.Finding("F1", "BLOCKING", "u1", "p", "msg", "fix")
        f2 = ir_core.Finding("F2", "BLOCKING", "u1", "p", "msg", "fix")
        dec = ir_core.DecisionRecord("F1", "u1", "WAIVE", "approved")
        rem, decided = verify_core.partition_already_decided_findings((f1, f2), (dec,))
        self.assertEqual(rem, (f2,))
        self.assertEqual(len(decided), 1)

    def test_build_human_cards_deduplicates(self) -> None:
        c1 = ir_core.HumanCard("c1", "p1", ("A", "B"), "low", "stop")
        c2 = ir_core.HumanCard("c1", "p1", ("A", "B"), "low", "stop")
        c3 = ir_core.HumanCard("c2", "p2", ("A", "B"), "high", "stop")
        self.assertEqual(len(verify_core.build_human_cards((c1, c2, c3))), 2)

    def test_parse_audit_report_positive_and_invalid(self) -> None:
        rep = verify_core.parse_audit_report(_sample_report_json())
        self.assertEqual(rep.scope, "KP2b_unit")
        self.assertEqual(rep.verdict, "PASS")
        bad = json.dumps({"scope": "BAD_SCOPE", "verdict": "PASS"})
        with self.assertRaises(ValueError):
            verify_core.parse_audit_report(bad)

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

    def test_verify_auditor_report_rejects_bad_citation_fp_and_same_family(self) -> None:
        rep = verify_core.parse_audit_report(
            _sample_report_json(auditor_family="openai", fp="b" * 64, quote="FABRICATED")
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
        self.assertIn("AUDIT_FINGERPRINT_MISMATCH", codes)
        self.assertIn("AUDIT_CITATION_MISMATCH", codes)


if __name__ == "__main__":
    unittest.main()
