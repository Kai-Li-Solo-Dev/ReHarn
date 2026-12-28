from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
import unittest

from reharn.core import ports_core


def _noop(*args: object, **kwargs: object) -> object:
    return None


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

    def test_language_adapter_narrowed_to_8_static_ops(self) -> None:
        expected = (
            "observe_legacy",
            "extract_public_surface",
            "parse_and_map",
            "extract_links",
            "extract_signature_ir",
            "validate_signatures",
            "extract_static_env",
            "validate_blind_test_ast",
        )
        self.assertEqual(ports_core.LANGUAGE_ADAPTER_REQUIRED_OPS, expected)
        field_names = tuple(f.name for f in fields(ports_core.LanguageAdapter))
        self.assertEqual(field_names, expected)
        adapter = ports_core.LanguageAdapter(
            observe_legacy=_noop,
            extract_public_surface=_noop,
            parse_and_map=_noop,
            extract_links=_noop,
            extract_signature_ir=_noop,
            validate_signatures=_noop,
            extract_static_env=_noop,
            validate_blind_test_ast=_noop,
        )
        with self.assertRaises(FrozenInstanceError):
            adapter.observe_legacy = _noop  # type: ignore[misc]
        retired = ports_core.LANGUAGE_ADAPTER_REQUIRED_OPS + (
            "discover_legacy_tests",
            "build_zone_pytest_invocation",
            "parse_fd_trace",
            "build_publish_steps",
        )
        findings = ports_core.validate_language_adapter("python", retired)
        unknown_ptrs = {f.pointer for f in findings if f.code == "PORT_UNKNOWN_OP"}
        self.assertEqual(
            unknown_ptrs,
            {
                "python:discover_legacy_tests",
                "python:build_zone_pytest_invocation",
                "python:parse_fd_trace",
                "python:build_publish_steps",
            },
        )

    def test_validate_test_supply_positive(self) -> None:
        expected = (
            "discover_test_plan",
            "stage_blind_test_path",
            "build_zone_probe_invocation",
            "parse_fd_trace",
        )
        self.assertEqual(ports_core.TEST_SUPPLY_REQUIRED_OPS, expected)
        self.assertTrue(
            all("pytest" not in op and "pip" not in op for op in expected)
        )
        field_names = tuple(f.name for f in fields(ports_core.TestSupply))
        self.assertEqual(field_names, expected)
        supply = ports_core.TestSupply(
            discover_test_plan=_noop,
            stage_blind_test_path=_noop,
            build_zone_probe_invocation=_noop,
            parse_fd_trace=_noop,
        )
        with self.assertRaises(FrozenInstanceError):
            supply.parse_fd_trace = _noop  # type: ignore[misc]
        findings = ports_core.validate_test_supply(
            "python",
            ports_core.TEST_SUPPLY_REQUIRED_OPS,
        )
        self.assertEqual(findings, ())

    def test_validate_test_supply_missing_and_unknown(self) -> None:
        partial = ports_core.TEST_SUPPLY_REQUIRED_OPS[:-1] + (
            "build_zone_pytest_invocation",
        )
        findings = ports_core.validate_test_supply("python", partial)
        codes = {f.code for f in findings}
        self.assertIn("PORT_MISSING_OP", codes)
        self.assertIn("PORT_UNKNOWN_OP", codes)
        self.assertTrue(all(f.severity == "BLOCKING" for f in findings))

    def test_validate_test_supply_duplicate_and_blank(self) -> None:
        dup = ports_core.TEST_SUPPLY_REQUIRED_OPS + ("discover_test_plan",)
        findings = ports_core.validate_test_supply("   ", dup)
        codes = {f.code for f in findings}
        self.assertIn("PORT_INVALID_ID", codes)
        self.assertIn("PORT_DUPLICATE_OP", codes)

    def test_validate_toolchain_supply_positive(self) -> None:
        expected = (
            "check_toolchain",
            "resolve_supply_mounts",
            "build_check_steps",
            "build_publish_steps",
        )
        self.assertEqual(ports_core.TOOLCHAIN_SUPPLY_REQUIRED_OPS, expected)
        self.assertTrue(
            all("pytest" not in op and "pip" not in op for op in expected)
        )
        field_names = tuple(f.name for f in fields(ports_core.ToolchainSupply))
        self.assertEqual(field_names, expected)
        supply = ports_core.ToolchainSupply(
            check_toolchain=_noop,
            resolve_supply_mounts=_noop,
            build_check_steps=_noop,
            build_publish_steps=_noop,
        )
        with self.assertRaises(FrozenInstanceError):
            supply.check_toolchain = _noop  # type: ignore[misc]
        findings = ports_core.validate_toolchain_supply(
            "rust",
            ports_core.TOOLCHAIN_SUPPLY_REQUIRED_OPS,
        )
        self.assertEqual(findings, ())

    def test_validate_toolchain_supply_missing_and_unknown(self) -> None:
        partial = ports_core.TOOLCHAIN_SUPPLY_REQUIRED_OPS[:-1] + ("run_pip",)
        findings = ports_core.validate_toolchain_supply("python", partial)
        codes = {f.code for f in findings}
        self.assertIn("PORT_MISSING_OP", codes)
        self.assertIn("PORT_UNKNOWN_OP", codes)
        self.assertTrue(all(f.severity == "BLOCKING" for f in findings))

    def test_validate_toolchain_supply_duplicate_and_blank(self) -> None:
        dup = ports_core.TOOLCHAIN_SUPPLY_REQUIRED_OPS + ("check_toolchain",)
        findings = ports_core.validate_toolchain_supply("", dup)
        codes = {f.code for f in findings}
        self.assertIn("PORT_INVALID_ID", codes)
        self.assertIn("PORT_DUPLICATE_OP", codes)

    def test_validate_sandbox_driver_positive(self) -> None:
        expected = (
            "stage_slice",
            "resolve_runtime_mounts",
            "probe_driver",
            "run_in_room",
            "run_publish_steps",
        )
        self.assertEqual(ports_core.SANDBOX_DRIVER_REQUIRED_OPS, expected)
        field_names = tuple(f.name for f in fields(ports_core.SandboxDriver))
        self.assertEqual(field_names, expected)
        driver = ports_core.SandboxDriver(
            stage_slice=_noop,
            resolve_runtime_mounts=_noop,
            probe_driver=_noop,
            run_in_room=_noop,
            run_publish_steps=_noop,
        )
        with self.assertRaises(FrozenInstanceError):
            driver.stage_slice = _noop  # type: ignore[misc]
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
