"""Blind unittest suite for reharn.units.stage_baseline_map."""

import os
import tempfile
import unittest

from reharn.units import stage_baseline_map


class TestStageBaselineMap(unittest.TestCase):
    def test_run_scan_and_reconstruct_fails_closed_on_missing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "app.py"), "w", encoding="utf-8") as fh:
                fh.write("def hello() -> str:\n    return 'hi'\n")
            old_cfg = os.environ.pop("REHARN_CONFIG", None)
            try:
                env, msg = stage_baseline_map.run_scan_and_reconstruct(tmp, "python")
                self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
                self.assertTrue(len(msg) > 0)
            except (FileNotFoundError, ValueError):
                pass
            finally:
                if old_cfg is not None:
                    os.environ["REHARN_CONFIG"] = old_cfg

    def test_run_scan_and_reconstruct_rejects_unknown_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "reharn.toml"), "w", encoding="utf-8") as fh:
                fh.write('room_driver = "clean_dir"\nnetwork_mode = "online"\n')
            try:
                env, _ = stage_baseline_map.run_scan_and_reconstruct(tmp, "cobol")
                self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
            except (KeyError, ValueError):
                pass

    def test_run_approve_and_audit_map_fails_closed_without_kp1a_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                env, msg = stage_baseline_map.run_approve_and_audit_map(legacy)
                self.assertTrue(len(env.findings) > 0 or len(env.unchecked_scope) > 0)
                self.assertTrue(len(msg) > 0)
            except (FileNotFoundError, ValueError):
                pass
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_run_approve_and_audit_map_non_tty_never_promotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            with open(os.path.join(legacy, "reharn.toml"), "w", encoding="utf-8") as fh:
                fh.write('room_driver = "clean_dir"\nnetwork_mode = "online"\n')
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                try:
                    env, _ = stage_baseline_map.run_approve_and_audit_map(legacy)
                    self.assertTrue(len(env.findings) > 0)
                except (FileNotFoundError, ValueError):
                    pass
                self.assertFalse(os.path.exists(os.path.join(legacy, "structure_map.md")))
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg


if __name__ == "__main__":
    unittest.main()
