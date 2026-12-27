"""Blind unittest suite for reharn.units.stage_unit_verify."""

import os
import tempfile
import unittest

from reharn.units import stage_unit_verify


class TestStageUnitVerify(unittest.TestCase):
    def test_run_status_positive_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                env, text = stage_unit_verify.run_status(legacy)
                self.assertIsNotNone(env)
                self.assertTrue(len(text) > 0)
                self.assertEqual(os.listdir(legacy), [])
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_run_status_fails_closed_when_trust_inside_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = os.path.join(legacy, "trust")
                with self.assertRaises(ValueError):
                    stage_unit_verify.run_status(legacy)
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_run_prepare_and_audit_unit_fails_closed_without_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                env, _ = stage_unit_verify.run_prepare_and_audit_unit(legacy, "ir_core")
                self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
            except (FileNotFoundError, ValueError):
                pass
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_run_build_unit_fails_closed_without_kp2b_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                env, _ = stage_unit_verify.run_build_unit(legacy, "ir_core")
                self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
            except (FileNotFoundError, ValueError):
                pass
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_run_verify_system_rejects_same_legacy_and_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                env, _ = stage_unit_verify.run_verify_system(legacy, legacy)
                self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
            except (FileNotFoundError, ValueError):
                pass
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg


if __name__ == "__main__":
    unittest.main()
