from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError, fields

from reharn.adapters import registry
from reharn.adapters.lang.python import py_static, py_toolchain, py_zone_probe
from reharn.adapters.sandbox import mount_builder, room_driver
from reharn.core.ports_core import (
    LanguageAdapter,
    SandboxDriver,
    TestSupply,
    ToolchainSupply,
    validate_language_adapter,
    validate_sandbox_driver,
    validate_test_supply,
    validate_toolchain_supply,
)

EXPECTED_LANG_OPS = (
    "observe_legacy",
    "extract_public_surface",
    "parse_and_map",
    "extract_links",
    "extract_signature_ir",
    "validate_signatures",
    "extract_static_env",
    "validate_blind_test_ast",
)

EXPECTED_TEST_SUPPLY_OPS = (
    "discover_test_plan",
    "stage_blind_test_path",
    "build_zone_probe_invocation",
    "parse_fd_trace",
)

EXPECTED_TOOLCHAIN_SUPPLY_OPS = (
    "check_toolchain",
    "resolve_supply_mounts",
    "build_check_steps",
    "build_publish_steps",
)

EXPECTED_SANDBOX_OPS = (
    "stage_slice",
    "resolve_runtime_mounts",
    "probe_driver",
    "run_in_room",
    "run_publish_steps",
)


class TestAdapterRegistry(unittest.TestCase):
    def test_list_installed_languages_positive(self) -> None:
        langs = registry.list_installed_languages()
        self.assertIsInstance(langs, tuple)
        self.assertIn("python", langs)
        for lang in langs:
            self.assertIsInstance(lang, str)
            self.assertTrue(lang.strip())

    def test_get_language_adapter_positive_all_8_ops(self) -> None:
        adapter = registry.get_language_adapter("python")
        self.assertIsInstance(adapter, LanguageAdapter)
        field_names = tuple(f.name for f in fields(adapter))
        self.assertEqual(field_names, EXPECTED_LANG_OPS)
        for op_name in EXPECTED_LANG_OPS:
            self.assertTrue(callable(getattr(adapter, op_name)), op_name)
        for retired_op in (
            "discover_legacy_tests",
            "build_zone_pytest_invocation",
            "parse_fd_trace",
            "build_publish_steps",
        ):
            self.assertFalse(hasattr(adapter, retired_op), retired_op)
        self.assertIs(adapter.observe_legacy, py_static.observe_legacy_python)
        self.assertIs(adapter.extract_public_surface, py_static.extract_python_public_surface)
        self.assertIs(adapter.parse_and_map, py_static.parse_and_map_python)
        self.assertIs(adapter.extract_links, py_static.extract_links_and_typed_signatures)
        self.assertIs(adapter.extract_signature_ir, py_static.extract_python_signature_ir)
        self.assertIs(adapter.validate_signatures, py_static.validate_python_signatures)
        self.assertIs(adapter.extract_static_env, py_static.extract_static_env_signals)
        self.assertIs(adapter.validate_blind_test_ast, py_static.validate_blind_test_ast)

    def test_get_language_adapter_strips_whitespace(self) -> None:
        adapter = registry.get_language_adapter("  python  ")
        self.assertIsInstance(adapter, LanguageAdapter)
        self.assertTrue(callable(adapter.observe_legacy))

    def test_get_language_adapter_rejects_unknown_and_empty(self) -> None:
        for bad_lang in ("cobol_unknown", "", "   ", "PYTHON"):
            with self.subTest(lang=bad_lang):
                with self.assertRaises(ValueError):
                    registry.get_language_adapter(bad_lang)

    def test_get_test_supply_positive_all_4_ops(self) -> None:
        supply = registry.get_test_supply("python")
        self.assertIsInstance(supply, TestSupply)
        field_names = tuple(f.name for f in fields(supply))
        self.assertEqual(field_names, EXPECTED_TEST_SUPPLY_OPS)
        for op_name in EXPECTED_TEST_SUPPLY_OPS:
            self.assertTrue(callable(getattr(supply, op_name)), op_name)
        self.assertIs(supply.discover_test_plan, py_zone_probe.discover_test_plan)
        self.assertIs(supply.stage_blind_test_path, py_zone_probe.stage_blind_test_path)
        self.assertIs(supply.build_zone_probe_invocation, py_zone_probe.build_zone_probe_invocation)
        self.assertIs(supply.parse_fd_trace, py_zone_probe.parse_verified_fd_trace)

    def test_get_test_supply_strips_whitespace(self) -> None:
        supply = registry.get_test_supply("  python  ")
        self.assertIsInstance(supply, TestSupply)
        self.assertTrue(callable(supply.discover_test_plan))

    def test_get_test_supply_rejects_unknown_and_empty(self) -> None:
        for bad_lang in ("rust_unknown", "", "   ", "PYTHON"):
            with self.subTest(lang=bad_lang):
                with self.assertRaises(ValueError):
                    registry.get_test_supply(bad_lang)

    def test_get_toolchain_supply_positive_all_4_ops(self) -> None:
        supply = registry.get_toolchain_supply("python")
        self.assertIsInstance(supply, ToolchainSupply)
        field_names = tuple(f.name for f in fields(supply))
        self.assertEqual(field_names, EXPECTED_TOOLCHAIN_SUPPLY_OPS)
        for op_name in EXPECTED_TOOLCHAIN_SUPPLY_OPS:
            self.assertTrue(callable(getattr(supply, op_name)), op_name)
        self.assertIs(supply.check_toolchain, py_toolchain.check_python_toolchain)
        self.assertIs(supply.resolve_supply_mounts, py_toolchain.resolve_python_supply_mounts)
        self.assertIs(supply.build_check_steps, py_toolchain.build_python_check_steps)
        self.assertIs(supply.build_publish_steps, py_toolchain.build_publish_gate_steps)

    def test_get_toolchain_supply_strips_whitespace(self) -> None:
        supply = registry.get_toolchain_supply("  python  ")
        self.assertIsInstance(supply, ToolchainSupply)
        self.assertTrue(callable(supply.check_toolchain))

    def test_get_toolchain_supply_rejects_unknown_and_empty(self) -> None:
        for bad_lang in ("go_unknown", "", "   ", "PYTHON"):
            with self.subTest(lang=bad_lang):
                with self.assertRaises(ValueError):
                    registry.get_toolchain_supply(bad_lang)

    def test_list_installed_room_drivers_positive(self) -> None:
        drivers = registry.list_installed_room_drivers()
        self.assertIsInstance(drivers, tuple)
        self.assertEqual(set(drivers), {"bwrap", "seatbelt", "clean_dir"})

    def test_get_sandbox_driver_positive_all_drivers_and_5_ops(self) -> None:
        for driver_name in registry.list_installed_room_drivers():
            with self.subTest(driver=driver_name):
                driver = registry.get_sandbox_driver(driver_name)
                self.assertIsInstance(driver, SandboxDriver)
                field_names = tuple(f.name for f in fields(driver))
                self.assertEqual(field_names, EXPECTED_SANDBOX_OPS)
                for op_name in EXPECTED_SANDBOX_OPS:
                    self.assertTrue(callable(getattr(driver, op_name)), op_name)
                self.assertIs(driver.stage_slice, mount_builder.stage_room_slice)
                self.assertIs(driver.resolve_runtime_mounts, mount_builder.resolve_runtime_mounts)
                self.assertIs(driver.probe_driver, room_driver.probe_room_driver)
                self.assertIs(driver.run_in_room, room_driver.run_room_process)
                self.assertIs(driver.run_publish_steps, room_driver.run_publish_steps)

    def test_get_sandbox_driver_strips_whitespace(self) -> None:
        driver = registry.get_sandbox_driver("  clean_dir  ")
        self.assertIsInstance(driver, SandboxDriver)
        self.assertTrue(callable(driver.probe_driver))

    def test_get_sandbox_driver_rejects_unknown_and_empty(self) -> None:
        for bad_driver in ("docker_unknown", "", "   ", "BWRAP"):
            with self.subTest(driver=bad_driver):
                with self.assertRaises(ValueError):
                    registry.get_sandbox_driver(bad_driver)

    def test_returned_ports_are_frozen_dataclasses(self) -> None:
        adapter = registry.get_language_adapter("python")
        test_supply = registry.get_test_supply("python")
        toolchain_supply = registry.get_toolchain_supply("python")
        driver = registry.get_sandbox_driver("clean_dir")
        with self.assertRaises(FrozenInstanceError):
            adapter.observe_legacy = lambda *a, **k: None  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            test_supply.parse_fd_trace = lambda *a, **k: None  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            toolchain_supply.check_toolchain = lambda *a, **k: None  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            driver.probe_driver = lambda *a, **k: None  # type: ignore[misc]

    def test_ports_pass_ports_core_validators(self) -> None:
        adapter = registry.get_language_adapter("python")
        test_supply = registry.get_test_supply("python")
        toolchain_supply = registry.get_toolchain_supply("python")
        driver = registry.get_sandbox_driver("clean_dir")
        self.assertEqual(
            validate_language_adapter("python", tuple(f.name for f in fields(adapter))),
            (),
        )
        self.assertEqual(
            validate_test_supply("python", tuple(f.name for f in fields(test_supply))),
            (),
        )
        self.assertEqual(
            validate_toolchain_supply("python", tuple(f.name for f in fields(toolchain_supply))),
            (),
        )
        self.assertEqual(
            validate_sandbox_driver("clean_dir", tuple(f.name for f in fields(driver))),
            (),
        )


if __name__ == "__main__":
    unittest.main()
