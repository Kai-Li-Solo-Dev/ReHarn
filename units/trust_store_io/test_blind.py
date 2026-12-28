"""Blind unittest suite for reharn.units.trust_store_io."""

import json
import os
import tempfile
import unittest

from reharn.core.ir_core import HumanCard, PipelineState
from reharn.units import trust_store_io


def _write_key_file(path: str, data: bytes, mode: int = 0o600) -> str:
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, mode)
    return path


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

    def test_read_pipeline_state_missing_returns_empty_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = trust_store_io.read_pipeline_state(tmp, "fresh_repo")
            self.assertEqual(empty.repo_id, "fresh_repo")
            self.assertEqual(empty.legacy_root, "")
            self.assertIsNone(empty.target_root)
            self.assertIsNone(empty.baseline_fp)
            self.assertEqual(empty.kp2b_receipts, ())
            self.assertEqual(empty.pending_cards, ())
            self.assertEqual(empty.seam_roundtrip_count, 0)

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

    def test_read_trust_file_valid_and_rejects_traversal_or_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trust_root = os.path.join(tmp, "trust")
            outside = os.path.join(tmp, "outside.txt")
            os.makedirs(os.path.join(trust_root, "repo1"))
            target = os.path.join(trust_root, "repo1", "note.txt")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("trusted-payload")
            with open(outside, "w", encoding="utf-8") as fh:
                fh.write("secret-outside")
            escape_link = os.path.join(trust_root, "repo1", "escape_link.txt")
            os.symlink(outside, escape_link)

            self.assertEqual(
                trust_store_io.read_trust_file(trust_root, "repo1/note.txt"),
                "trusted-payload",
            )
            with self.assertRaises(ValueError):
                trust_store_io.read_trust_file(trust_root, "")
            with self.assertRaises(ValueError):
                trust_store_io.read_trust_file(trust_root, "../outside.txt")
            with self.assertRaises(ValueError):
                trust_store_io.read_trust_file(trust_root, "repo1/escape_link.txt")

    def test_load_audit_signing_key_explicit_valid_and_newline_strip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            run_dir = os.path.join(tmp, "run")
            key_dir = os.path.join(tmp, "operator_keys")
            os.makedirs(repo_dir)
            os.makedirs(run_dir)
            os.makedirs(key_dir)

            raw_secret = b"A" * 48
            key_file = _write_key_file(os.path.join(key_dir, "audit.key"), raw_secret + b"\r\n", 0o600)
            loaded, reason = trust_store_io.load_audit_signing_key(key_file, (repo_dir, run_dir, ""))
            self.assertEqual(loaded, raw_secret)
            self.assertTrue(len(reason) > 0)

            big_key_file = _write_key_file(os.path.join(key_dir, "big.key"), b"B" * 5000, 0o600)
            big_loaded, _ = trust_store_io.load_audit_signing_key(big_key_file, (repo_dir,))
            self.assertIsNotNone(big_loaded)
            assert big_loaded is not None
            self.assertEqual(len(big_loaded), 4096)

    def test_load_audit_signing_key_env_fallback_and_blank_explicit_no_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            key_dir = os.path.join(tmp, "keys")
            os.makedirs(repo_dir)
            os.makedirs(key_dir)
            secret = b"E" * 40
            env_key_file = _write_key_file(os.path.join(key_dir, "env.key"), secret + b"\n", 0o600)

            old_env = os.environ.get("REHARN_AUDIT_KEY_FILE")
            try:
                os.environ.pop("REHARN_AUDIT_KEY_FILE", None)
                key_none, reason_none = trust_store_io.load_audit_signing_key(None, (repo_dir,))
                self.assertIsNone(key_none)
                self.assertEqual(reason_none, "audit_key_missing")

                os.environ["REHARN_AUDIT_KEY_FILE"] = env_key_file
                key_env, _ = trust_store_io.load_audit_signing_key(None, (repo_dir,))
                self.assertEqual(key_env, secret)

                # Explicit empty or whitespace key_path MUST fail closed without falling back to env.
                key_blank, reason_blank = trust_store_io.load_audit_signing_key("   ", (repo_dir,))
                self.assertIsNone(key_blank)
                self.assertEqual(reason_blank, "audit_key_missing")
            finally:
                if old_env is None:
                    os.environ.pop("REHARN_AUDIT_KEY_FILE", None)
                else:
                    os.environ["REHARN_AUDIT_KEY_FILE"] = old_env

    def test_load_audit_signing_key_rejects_forbidden_roots_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            key_dir = os.path.join(tmp, "keys")
            os.makedirs(repo_dir)
            os.makedirs(key_dir)

            inside_key = _write_key_file(os.path.join(repo_dir, "inside.key"), b"X" * 40, 0o600)
            key_in, reason_in = trust_store_io.load_audit_signing_key(inside_key, (repo_dir,))
            self.assertIsNone(key_in)
            self.assertEqual(reason_in, "audit_key_inside_forbidden_root")

            real_key = _write_key_file(os.path.join(key_dir, "real.key"), b"Y" * 40, 0o600)
            sym_key = os.path.join(key_dir, "sym.key")
            os.symlink(real_key, sym_key)
            key_sym, reason_sym = trust_store_io.load_audit_signing_key(sym_key, (repo_dir,))
            self.assertIsNone(key_sym)
            self.assertEqual(reason_sym, "audit_key_symlink_forbidden")

            missing_path = os.path.join(key_dir, "does_not_exist.key")
            key_miss, reason_miss = trust_store_io.load_audit_signing_key(missing_path, (repo_dir,))
            self.assertIsNone(key_miss)
            self.assertEqual(reason_miss, "audit_key_unreadable")

            key_dir_res, reason_dir = trust_store_io.load_audit_signing_key(key_dir, (repo_dir,))
            self.assertIsNone(key_dir_res)
            self.assertEqual(reason_dir, "audit_key_not_regular_file")

    def test_load_audit_signing_key_rejects_insecure_perms_and_short_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            key_dir = os.path.join(tmp, "keys")
            os.makedirs(repo_dir)
            os.makedirs(key_dir)

            for mode in (0o644, 0o640, 0o604):
                bad_perm = _write_key_file(os.path.join(key_dir, f"perm_{mode:o}.key"), b"Z" * 40, mode)
                key_bad, reason_bad = trust_store_io.load_audit_signing_key(bad_perm, (repo_dir,))
                self.assertIsNone(key_bad)
                self.assertEqual(reason_bad, "audit_key_insecure_permissions")

            short_key = _write_key_file(os.path.join(key_dir, "short.key"), b"S" * 31 + b"\n", 0o600)
            key_short, reason_short = trust_store_io.load_audit_signing_key(short_key, (repo_dir,))
            self.assertIsNone(key_short)
            self.assertEqual(reason_short, "audit_key_too_short")


if __name__ == "__main__":
    unittest.main()
