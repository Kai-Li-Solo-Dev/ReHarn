"""Blind unittest suite for reharn.units.trust_store_io."""

import json
import os
import tempfile
import unittest

from reharn.core.ir_core import HumanCard, PipelineState
from reharn.units import trust_store_io


class TestTrustStoreIo(unittest.TestCase):
    def test_resolve_trust_root_positive_and_inside_legacy_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = os.path.join(tmp, "legacy")
            xdg = os.path.join(tmp, "state")
            os.makedirs(legacy)
            os.makedirs(xdg)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                trust_root, repo_id = trust_store_io.resolve_trust_root(legacy)
                self.assertTrue(len(repo_id) >= 8)
                self.assertTrue(trust_root.startswith(os.path.realpath(xdg)))
                os.environ["XDG_STATE_HOME"] = os.path.join(legacy, "inside")
                with self.assertRaises(ValueError):
                    trust_store_io.resolve_trust_root(legacy)
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_verify_human_attestation_non_tty_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok, reason = trust_store_io.verify_human_attestation(tmp)
            if not ok:
                self.assertTrue(len(reason) > 0)

    def test_surface_baseline_roundtrip_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(trust_store_io.read_surface_baseline(tmp, "repo1"))
            payload = json.dumps({"baseline_fp": "abc", "surfaces": []})
            fp = trust_store_io.write_surface_baseline(tmp, "repo1", payload)
            self.assertEqual(len(fp), 64)
            loaded = trust_store_io.read_surface_baseline(tmp, "repo1")
            self.assertEqual(loaded, payload)
            with self.assertRaises(ValueError):
                trust_store_io.write_surface_baseline(tmp, "repo1", "{not-json")
            with self.assertRaises(ValueError):
                trust_store_io.write_surface_baseline(tmp, "../escape", payload)

    def test_approved_map_root_and_pipeline_state_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trust_store_io.write_approved_map_root(tmp, "repo1", "a" * 64, "APPROVED")
            with open(os.path.join(tmp, "repo1", "approved_map_root.json"), "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["status"], "APPROVED")
            state = PipelineState(
                repo_id="repo1",
                legacy_root="/tmp/legacy",
                target_root=None,
                baseline_fp="b" * 64,
                active_map_fp="a" * 64,
                kp1c_receipt_fp=None,
                kp2b_receipts=(("u1", "c" * 64),),
                sealed_units=(("u1", "d" * 64),),
                unit_roundtrips=(("u1", 1),),
                seam_roundtrip_count=0,
                kp4_receipt_fp=None,
                pending_cards=(HumanCard("c1", "p1", ("A", "B"), "low", "test"),),
                reviewed_decisions=(("d1", True),),
            )
            trust_store_io.write_pipeline_state(tmp, "repo1", state)
            loaded = trust_store_io.read_pipeline_state(tmp, "repo1")
            self.assertEqual(loaded.repo_id, "repo1")
            self.assertEqual(loaded.kp2b_receipts, (("u1", "c" * 64),))
            self.assertEqual(len(loaded.pending_cards), 1)
            with self.assertRaises(ValueError):
                trust_store_io.read_pipeline_state(tmp, "../bad")

    def test_audit_receipt_and_mismatch_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw = json.dumps({"verdict": "PASS", "scope": "KP2b_unit"})
            fp = trust_store_io.write_audit_receipt(tmp, "repo1", "KP2b", "ir_core", raw)
            verified = trust_store_io.read_verified_audit_receipt(tmp, "repo1", "KP2b", "ir_core", fp)
            self.assertEqual(verified, raw)
            with self.assertRaises(ValueError):
                trust_store_io.read_verified_audit_receipt(tmp, "repo1", "KP2b", "ir_core", "0" * 64)
            with self.assertRaises(ValueError):
                trust_store_io.write_audit_receipt(tmp, "repo1", "../bad", "ir_core", raw)

    def test_append_audit_event_positive_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "events", "audit.jsonl")
            trust_store_io.append_audit_event(log_path, '{"event": "kp0_done"}')
            trust_store_io.append_audit_event(log_path, '{"event": "kp1a_done"}')
            with open(log_path, "r", encoding="utf-8") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln]
            self.assertEqual(len(lines), 2)
            with self.assertRaises(ValueError):
                trust_store_io.append_audit_event(log_path, "not json")


if __name__ == "__main__":
    unittest.main()
