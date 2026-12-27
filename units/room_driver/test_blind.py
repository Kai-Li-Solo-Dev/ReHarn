import tempfile
import unittest

from reharn.adapters.sandbox import room_driver
from reharn.core.ir_core import RoomManifest


def _manifest(
    driver_name: str = "clean_dir",
    network_mode: str = "online",
    allowed_env: tuple[str, ...] = (),
    work_dir: str = "/tmp",
) -> RoomManifest:
    return RoomManifest(
        stage="KP3",
        role="code_builder",
        unit_id="u1",
        work_dir=work_dir,
        network_mode=network_mode,
        network_allowlist=(),
        driver_name=driver_name,
        allowed_env=allowed_env,
        mounts=(),
        allowed_system_fns=(),
        max_steps=5,
        max_read_bytes=1024,
        child_trace_fd=None,
    )


class TestRoomDriver(unittest.TestCase):
    def test_probe_room_driver_clean_dir_reports_unchecked(self) -> None:
        env = room_driver.probe_room_driver("clean_dir")
        items = {u.item for u in env.unchecked_scope}
        self.assertIn("os_sandbox_isolation", items)

    def test_probe_room_driver_unknown_fails_closed(self) -> None:
        env = room_driver.probe_room_driver("no_such_driver")
        self.assertTrue(len(env.findings) >= 1)

    def test_run_room_process_positive_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(driver_name="clean_dir", network_mode="online", work_dir=tmp)
            rc, out, _, _ = room_driver.run_room_process(
                m,
                ("python3", "-c", "print('ok')"),
                b"",
                10,
            )
            self.assertEqual(rc, 0)
            self.assertIn(b"ok", out)

    def test_run_room_process_rejects_api_key_in_allowed_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for key in ("REHARN_BUILDER_API_KEY", "REHARN_AUDITOR_API_KEY", "REHARN_API_KEY"):
                m = _manifest(
                    driver_name="clean_dir",
                    network_mode="online",
                    allowed_env=(key,),
                    work_dir=tmp,
                )
                with self.assertRaises(ValueError):
                    room_driver.run_room_process(m, ("python3", "-c", "pass"), b"", 5)

    def test_run_room_process_clean_dir_rejects_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(driver_name="clean_dir", network_mode="offline", work_dir=tmp)
            with self.assertRaises(ValueError):
                room_driver.run_room_process(m, ("python3", "-c", "pass"), b"", 5)

    def test_run_publish_steps_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(driver_name="clean_dir", network_mode="online", work_dir=tmp)
            res = room_driver.run_publish_steps(
                m,
                (
                    ("python3", "-c", "print('step1')"),
                    ("python3", "-c", "print('step2')"),
                ),
                10,
            )
            self.assertTrue(res.passed)
            self.assertEqual(res.steps_run, 2)
            self.assertEqual(res.exit_code, 0)

    def test_run_publish_steps_stops_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(driver_name="clean_dir", network_mode="online", work_dir=tmp)
            res = room_driver.run_publish_steps(
                m,
                (
                    ("python3", "-c", "import sys; sys.exit(3)"),
                    ("python3", "-c", "print('should_not_run')"),
                ),
                10,
            )
            self.assertFalse(res.passed)
            self.assertEqual(res.steps_run, 1)
            self.assertEqual(res.exit_code, 3)


if __name__ == "__main__":
    unittest.main()
