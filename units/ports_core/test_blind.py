from __future__ import annotations

import unittest

from reharn.core import ports_core


class TestPortsCore(unittest.TestCase):
    def test_validate_language_adapter_positive(self) -> None:
        findings = ports_core.validate_language_adapter(
            "python",
            ports_core.LANGUAGE_ADAPTER_REQUIRED_OPS,
        )
        self.assertEqual(findings, ())

    def test_validate_language_adapter_missing_and_unknown(self) -> None:
        partial = ports_core.LANGUAGE_ADAPTER_REQUIRED_OPS[:-1] + ("evil_op",)
        findings = ports_core.validate_language_adapter("python", partial)
        codes = {f.code for f in findings}
        self.assertIn("PORT_MISSING_OP", codes)
        self.assertIn("PORT_UNKNOWN_OP", codes)
        self.assertTrue(all(f.severity == "BLOCKING" for f in findings))

    def test_validate_language_adapter_duplicate_and_blank(self) -> None:
        dup = ports_core.LANGUAGE_ADAPTER_REQUIRED_OPS + ("observe_legacy",)
        findings = ports_core.validate_language_adapter("  ", dup)
        codes = {f.code for f in findings}
        self.assertIn("PORT_INVALID_ID", codes)
        self.assertIn("PORT_DUPLICATE_OP", codes)

    def test_validate_sandbox_driver_positive(self) -> None:
        findings = ports_core.validate_sandbox_driver(
            "bwrap",
            ports_core.SANDBOX_DRIVER_REQUIRED_OPS,
        )
        self.assertEqual(findings, ())

    def test_validate_sandbox_driver_rejects_missing_and_unknown(self) -> None:
        bad = ("stage_slice", "shell_exec")
        findings = ports_core.validate_sandbox_driver("bwrap", bad)
        codes = {f.code for f in findings}
        self.assertIn("PORT_MISSING_OP", codes)
        self.assertIn("PORT_UNKNOWN_OP", codes)

    def test_resolve_plugin_id_positive(self) -> None:
        ok, value = ports_core.resolve_plugin_id("python", ("python", "rust"), "language")
        self.assertTrue(ok)
        self.assertEqual(value, "python")

    def test_resolve_plugin_id_rejects_unknown_and_empty(self) -> None:
        ok_empty, _ = ports_core.resolve_plugin_id("   ", ("python",), "language")
        self.assertFalse(ok_empty)
        ok_unknown, msg = ports_core.resolve_plugin_id("../evil", ("python",), "language")
        self.assertFalse(ok_unknown)
        self.assertIn("unknown", msg)


if __name__ == "__main__":
    unittest.main()
