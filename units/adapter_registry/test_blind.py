import unittest

from reharn.adapters import registry


class TestAdapterRegistry(unittest.TestCase):
    def test_list_installed_languages_positive(self) -> None:
        langs = registry.list_installed_languages()
        self.assertIn("python", langs)
        self.assertIsInstance(langs, tuple)

    def test_get_language_adapter_positive(self) -> None:
        adapter = registry.get_language_adapter("python")
        self.assertTrue(callable(adapter.observe_legacy))
        self.assertTrue(callable(adapter.parse_fd_trace))

    def test_get_language_adapter_rejects_unknown(self) -> None:
        with self.assertRaises(ValueError):
            registry.get_language_adapter("cobol_unknown")

    def test_list_installed_room_drivers_positive(self) -> None:
        drivers = registry.list_installed_room_drivers()
        self.assertEqual(set(drivers), {"bwrap", "seatbelt", "clean_dir"})
        self.assertIsInstance(drivers, tuple)

    def test_get_sandbox_driver_positive(self) -> None:
        driver = registry.get_sandbox_driver("clean_dir")
        self.assertTrue(callable(driver.probe_driver))
        self.assertTrue(callable(driver.run_in_room))

    def test_get_sandbox_driver_rejects_unknown(self) -> None:
        with self.assertRaises(ValueError):
            registry.get_sandbox_driver("docker_unknown")


if __name__ == "__main__":
    unittest.main()
