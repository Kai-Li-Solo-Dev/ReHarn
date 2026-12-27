"""Blind unittest suite for reharn.units.cli."""

import os
import tempfile
import unittest

from reharn.units import cli


class TestCli(unittest.TestCase):
    def test_run_cli_status_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                code, output = cli.run_cli(("status", "--legacy-repo", legacy))
                self.assertEqual(code, 0)
                self.assertTrue(len(output) > 0)
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg

    def test_run_cli_unknown_verb_and_redaction(self) -> None:
        code, output = cli.run_cli(("bogus-verb", "--legacy-repo", "sk-1234567890abcdefghijklmnop"))
        self.assertNotEqual(code, 0)
        self.assertNotIn("sk-1234567890abcdefghijklmnop", output)

    def test_main_returns_nonzero_on_invalid_args(self) -> None:
        import sys

        old_argv = sys.argv
        try:
            sys.argv = ["reharn", "nonexistent"]
            code = cli.main()
            self.assertNotEqual(code, 0)
        finally:
            sys.argv = old_argv

    def test_main_status_returns_zero(self) -> None:
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            xdg = os.path.join(tmp, "state")
            legacy = os.path.join(tmp, "legacy")
            os.makedirs(xdg)
            os.makedirs(legacy)
            old_argv = sys.argv
            old_xdg = os.environ.get("XDG_STATE_HOME")
            try:
                os.environ["XDG_STATE_HOME"] = xdg
                sys.argv = ["reharn", "status", "--legacy-repo", legacy]
                code = cli.main()
                self.assertEqual(code, 0)
            finally:
                sys.argv = old_argv
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg


if __name__ == "__main__":
    unittest.main()
