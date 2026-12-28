import json
import os
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from reharn.adapters.sandbox import room_driver
from reharn.core.ir_core import RoomManifest, SupplyMount


def _manifest(
    driver_name: str = "clean_dir",
    network_mode: str = "online",
    allowed_env: tuple[str, ...] = (),
    work_dir: str = "/tmp",
    child_trace_fd: int | None = None,
    mounts: tuple[SupplyMount, ...] = (),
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
        mounts=mounts,
        allowed_system_fns=(),
        max_steps=5,
        max_read_bytes=1024,
        child_trace_fd=child_trace_fd,
    )


def _has_ro_bind(argv: list[str], path: str) -> bool:
    for idx in range(len(argv) - 2):
        if argv[idx] == "--ro-bind" and argv[idx + 1] == path and argv[idx + 2] == path:
            return True
    return False


def _has_bind_pair(argv: list[str], flag: str, src: str, dst: str) -> bool:
    for idx in range(len(argv) - 2):
        if argv[idx] == flag and argv[idx + 1] == src and argv[idx + 2] == dst:
            return True
    return False


def _has_flag_pair(argv: list[str], flag: str, value: str) -> bool:
    for idx in range(len(argv) - 1):
        if argv[idx] == flag and argv[idx + 1] == value:
            return True
    return False


class _FakePopen:
    def __init__(
        self,
        captured: list[list[str]],
        captured_envs: list[dict[str, str]] | None = None,
    ) -> None:
        self._captured = captured
        self._captured_envs = captured_envs
        self.returncode = 0
        self.pid = 12345

    def __call__(self, args: list[str], **kwargs: object) -> "_FakePopen":
        self._captured.append(list(args))
        if self._captured_envs is not None:
            env_val = kwargs.get("env")
            if isinstance(env_val, dict):
                self._captured_envs.append(dict(env_val))
        return self

    def communicate(
        self,
        input: bytes | None = None,
        timeout: int | None = None,
    ) -> tuple[bytes, bytes]:
        _ = (input, timeout)
        return (b"ok", b"")


class TestRoomDriver(unittest.TestCase):
    def test_probe_room_driver_clean_dir_reports_unchecked(self) -> None:
        env = room_driver.probe_room_driver("clean_dir")
        items = {u.item for u in env.unchecked_scope}
        self.assertIn("os_sandbox_isolation", items)

    def test_probe_room_driver_unknown_fails_closed(self) -> None:
        env = room_driver.probe_room_driver("no_such_driver")
        self.assertTrue(len(env.findings) >= 1)

    def test_probe_room_driver_seatbelt_available_and_missing(self) -> None:
        with mock.patch("shutil.which", return_value="/usr/bin/sandbox-exec"):
            env_ok = room_driver.probe_room_driver("seatbelt")
        self.assertEqual(env_ok.findings, ())
        self.assertEqual(env_ok.trust_tier, "os_sandbox")
        self.assertEqual(env_ok.checked_scope, ("seatbelt",))

        with mock.patch("shutil.which", return_value=None):
            env_missing = room_driver.probe_room_driver("seatbelt")
        self.assertEqual(len(env_missing.findings), 1)
        self.assertEqual(env_missing.findings[0].code, "DRIVER_UNAVAILABLE")

    def test_probe_room_driver_bwrap_missing_returns_driver_unavailable(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            env = room_driver.probe_room_driver("bwrap")
        self.assertEqual(len(env.findings), 1)
        finding = env.findings[0]
        self.assertEqual(finding.code, "DRIVER_UNAVAILABLE")
        self.assertEqual(finding.severity, "BLOCKING")
        self.assertEqual(finding.unit_id, "room_driver")
        self.assertEqual(finding.pointer, "bwrap")

    def test_probe_room_driver_bwrap_fake_script_failing_returns_smoke_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bwrap = os.path.join(tmp, "bwrap")
            with open(fake_bwrap, "w", encoding="utf-8") as handle:
                handle.write(
                    "#!/bin/sh\n"
                    "echo 'Creating new namespace failed' >&2\n"
                    "exit 1\n"
                )
            os.chmod(fake_bwrap, 0o755)
            with mock.patch.dict("os.environ", {"PATH": tmp}, clear=False):
                env = room_driver.probe_room_driver("bwrap")
        self.assertEqual(len(env.findings), 1)
        finding = env.findings[0]
        self.assertEqual(finding.code, "DRIVER_SMOKE_FAILED")
        self.assertEqual(finding.severity, "BLOCKING")
        self.assertEqual(finding.unit_id, "room_driver")
        self.assertEqual(finding.pointer, "bwrap")
        self.assertIn("Creating new namespace failed", finding.message)

    def test_probe_room_driver_bwrap_timeout_returns_smoke_failed(self) -> None:
        timeout_err = subprocess.TimeoutExpired(cmd=["/usr/bin/bwrap"], timeout=5)
        with mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
            with mock.patch("subprocess.run", side_effect=timeout_err):
                env = room_driver.probe_room_driver("bwrap")
        self.assertEqual(len(env.findings), 1)
        finding = env.findings[0]
        self.assertEqual(finding.code, "DRIVER_SMOKE_FAILED")
        self.assertEqual(finding.severity, "BLOCKING")
        self.assertEqual(finding.unit_id, "room_driver")
        self.assertEqual(finding.pointer, "bwrap")

    def test_probe_room_driver_bwrap_oserror_returns_smoke_failed(self) -> None:
        with mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
            with mock.patch("subprocess.run", side_effect=OSError("permission denied")):
                env = room_driver.probe_room_driver("bwrap")
        self.assertEqual(len(env.findings), 1)
        finding = env.findings[0]
        self.assertEqual(finding.code, "DRIVER_SMOKE_FAILED")
        self.assertEqual(finding.severity, "BLOCKING")
        self.assertEqual(finding.unit_id, "room_driver")
        self.assertEqual(finding.pointer, "bwrap")
        self.assertIn("permission denied", finding.message)

    def test_probe_room_driver_bwrap_smoke_success_and_argv_contract(self) -> None:
        ok_proc = subprocess.CompletedProcess(
            args=["/usr/bin/bwrap"],
            returncode=0,
            stdout=b"",
            stderr=b"",
        )
        with mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
            with mock.patch("subprocess.run", return_value=ok_proc) as run_mock:
                env = room_driver.probe_room_driver("bwrap")
        self.assertEqual(env.findings, ())
        self.assertEqual(env.unchecked_scope, ())
        self.assertEqual(env.trust_tier, "os_sandbox")
        self.assertEqual(env.checked_scope, ("bwrap",))
        self.assertEqual(run_mock.call_count, 1)
        argv = list(run_mock.call_args.args[0])
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(argv[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-all", argv)
        self.assertIn("--die-with-parent", argv)
        self.assertTrue(_has_flag_pair(argv, "--proc", "/proc"))
        self.assertTrue(_has_flag_pair(argv, "--dev", "/dev"))
        self.assertTrue(_has_flag_pair(argv, "--tmpfs", "/tmp"))
        self.assertTrue(_has_flag_pair(argv, "--tmpfs", "/home"))
        self.assertEqual(argv[-2:], ["--", "/bin/true"])
        self.assertTrue(kwargs.get("capture_output"))
        self.assertEqual(kwargs.get("env"), {"PATH": "/usr/bin:/bin"})
        timeout = kwargs.get("timeout")
        self.assertIsNotNone(timeout)
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 15)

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
            for key in (
                "REHARN_BUILDER_API_KEY",
                "REHARN_AUDITOR_API_KEY",
                "REHARN_API_KEY",
                "REHARN_CUSTOM_API_KEY",
            ):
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

    def test_run_room_process_unknown_driver_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(driver_name="unknown_driver", network_mode="online", work_dir=tmp)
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

    def test_run_room_process_static_env_intersection_no_pythonpath_leak(self) -> None:
        dump_env_script = "import json, os; print(json.dumps(dict(os.environ)))"
        host_vars = {
            "PYTHONPATH": "/tmp/leaked_host_pythonpath",
            "LANG": "C.UTF-8",
            "SOURCE_DATE_EPOCH": "1700000000",
            "UNDECLARED_CUSTOM_HOST_VAR": "must_not_leak",
        }
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict("os.environ", host_vars, clear=False):
                m_empty = _manifest(
                    driver_name="clean_dir",
                    network_mode="online",
                    allowed_env=(),
                    work_dir=tmp,
                )
                rc, out, _, _ = room_driver.run_room_process(
                    m_empty,
                    ("python3", "-c", dump_env_script),
                    b"",
                    10,
                )
                self.assertEqual(rc, 0)
                env_empty = json.loads(out.decode("utf-8"))
                self.assertEqual(env_empty.get("PATH"), "/usr/bin:/bin")
                self.assertNotIn("PYTHONPATH", env_empty)
                self.assertNotIn("LANG", env_empty)
                self.assertNotIn("SOURCE_DATE_EPOCH", env_empty)
                self.assertNotIn("UNDECLARED_CUSTOM_HOST_VAR", env_empty)

                m_selected = _manifest(
                    driver_name="clean_dir",
                    network_mode="online",
                    allowed_env=("LANG", "SOURCE_DATE_EPOCH", "UNDECLARED_CUSTOM_HOST_VAR"),
                    work_dir=tmp,
                )
                rc2, out2, _, _ = room_driver.run_room_process(
                    m_selected,
                    ("python3", "-c", dump_env_script),
                    b"",
                    10,
                )
                self.assertEqual(rc2, 0)
                env_selected = json.loads(out2.decode("utf-8"))
                self.assertEqual(env_selected.get("LANG"), "C.UTF-8")
                self.assertEqual(env_selected.get("SOURCE_DATE_EPOCH"), "1700000000")
                self.assertNotIn("PYTHONPATH", env_selected)
                self.assertNotIn("UNDECLARED_CUSTOM_HOST_VAR", env_selected)

                m_pypath = _manifest(
                    driver_name="clean_dir",
                    network_mode="online",
                    allowed_env=("PYTHONPATH",),
                    work_dir=tmp,
                )
                rc3, out3, _, _ = room_driver.run_room_process(
                    m_pypath,
                    ("python3", "-c", dump_env_script),
                    b"",
                    10,
                )
                self.assertEqual(rc3, 0)
                env_pypath = json.loads(out3.decode("utf-8"))
                self.assertEqual(env_pypath.get("PYTHONPATH"), "/tmp/leaked_host_pythonpath")

    def test_run_room_process_fd3_large_trace_over_128kb_no_deadlock(self) -> None:
        payload_len = 140000
        fd3_script = (
            "import os\n"
            f"payload = b'T' * {payload_len}\n"
            "view = memoryview(payload)\n"
            "sent = 0\n"
            "while sent < len(payload):\n"
            "    sent += os.write(3, view[sent:])\n"
            "print('done')\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(
                driver_name="clean_dir",
                network_mode="online",
                work_dir=tmp,
                child_trace_fd=3,
            )
            rc, out, _, fd3_bytes = room_driver.run_room_process(
                m,
                ("python3", "-c", fd3_script),
                b"",
                10,
            )
            self.assertEqual(rc, 0)
            self.assertIn(b"done", out)
            self.assertEqual(len(fd3_bytes), payload_len)
            self.assertEqual(fd3_bytes, b"T" * payload_len)

    def test_run_room_process_allowlist_fails_closed_for_bwrap_and_seatbelt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for driver in ("bwrap", "seatbelt"):
                m = _manifest(
                    driver_name=driver,
                    network_mode="allowlist",
                    work_dir=tmp,
                )
                with self.assertRaises(ValueError):
                    room_driver.run_room_process(m, ("python3", "-c", "pass"), b"", 5)
                with self.assertRaises(ValueError):
                    room_driver.run_publish_steps(m, (("python3", "-c", "pass"),), 5)

    def test_run_room_process_bwrap_online_binds_dns_and_tls_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            captured: list[list[str]] = []
            fake_popen = _FakePopen(captured)
            m_online = _manifest(driver_name="bwrap", network_mode="online", work_dir=tmp)
            m_offline = _manifest(driver_name="bwrap", network_mode="offline", work_dir=tmp)

            with mock.patch("subprocess.Popen", side_effect=fake_popen):
                with mock.patch(
                    "os.path.exists",
                    side_effect=lambda p: p in ("/usr", "/etc/resolv.conf", "/etc/ssl"),
                ):
                    rc, _, _, _ = room_driver.run_room_process(
                        m_online,
                        ("python3", "-c", "pass"),
                        b"",
                        5,
                    )
                    self.assertEqual(rc, 0)
                    cmd_present = captured[-1]
                    self.assertIn("--share-net", cmd_present)
                    self.assertTrue(_has_ro_bind(cmd_present, "/etc/resolv.conf"))
                    self.assertTrue(_has_ro_bind(cmd_present, "/etc/ssl"))

                with mock.patch("os.path.exists", side_effect=lambda p: p == "/usr"):
                    rc2, _, _, _ = room_driver.run_room_process(
                        m_online,
                        ("python3", "-c", "pass"),
                        b"",
                        5,
                    )
                    self.assertEqual(rc2, 0)
                    cmd_missing = captured[-1]
                    self.assertIn("--share-net", cmd_missing)
                    self.assertNotIn("/etc/resolv.conf", cmd_missing)
                    self.assertNotIn("/etc/ssl", cmd_missing)

                with mock.patch(
                    "os.path.exists",
                    side_effect=lambda p: p in ("/usr", "/etc/resolv.conf", "/etc/ssl"),
                ):
                    rc3, _, _, _ = room_driver.run_room_process(
                        m_offline,
                        ("python3", "-c", "pass"),
                        b"",
                        5,
                    )
                    self.assertEqual(rc3, 0)
                    cmd_offline = captured[-1]
                    self.assertNotIn("--share-net", cmd_offline)
                    self.assertNotIn("/etc/resolv.conf", cmd_offline)
                    self.assertNotIn("/etc/ssl", cmd_offline)

    def test_run_room_process_bwrap_isolated_home_and_supply_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            captured: list[list[str]] = []
            captured_envs: list[dict[str, str]] = []
            fake_popen = _FakePopen(captured, captured_envs)
            mounts = (
                SupplyMount(
                    kind="ro_bind",
                    source_path="/opt/ro_src",
                    target_path="/opt/ro_dst",
                    read_only=True,
                ),
                SupplyMount(
                    kind="rw_bind",
                    source_path="/opt/rw_src",
                    target_path="/opt/rw_dst",
                    read_only=False,
                ),
            )
            m = _manifest(
                driver_name="bwrap",
                network_mode="offline",
                allowed_env=("HOME",),
                work_dir=tmp,
                mounts=mounts,
            )
            with mock.patch.dict("os.environ", {"HOME": "/fake/host/home"}, clear=False):
                with mock.patch("subprocess.Popen", side_effect=fake_popen):
                    with mock.patch("os.path.exists", side_effect=lambda p: p == "/usr"):
                        rc, _, _, _ = room_driver.run_room_process(
                            m,
                            ("python3", "-c", "pass"),
                            b"",
                            5,
                        )
            self.assertEqual(rc, 0)
            cmd = captured[-1]
            env = captured_envs[-1]
            home_idx = cmd.index("/home")
            self.assertEqual(cmd[home_idx - 1], "--tmpfs")
            self.assertEqual(cmd[home_idx + 1 : home_idx + 3], ["--dir", "/home/sandbox"])
            self.assertLess(home_idx + 2, cmd.index("/opt/ro_src"))
            self.assertTrue(_has_bind_pair(cmd, "--ro-bind", "/opt/ro_src", "/opt/ro_dst"))
            self.assertTrue(_has_bind_pair(cmd, "--bind", "/opt/rw_src", "/opt/rw_dst"))
            self.assertEqual(env.get("HOME"), "/home/sandbox")
            self.assertNotEqual(env.get("HOME"), "/fake/host/home")

    def test_run_room_process_seatbelt_isolated_home_and_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            captured: list[list[str]] = []
            captured_envs: list[dict[str, str]] = []
            fake_popen = _FakePopen(captured, captured_envs)
            mounts = (
                SupplyMount(
                    kind="ro_bind",
                    source_path="/opt/ro_src",
                    target_path="/opt/ro_src",
                    read_only=True,
                ),
                SupplyMount(
                    kind="rw_bind",
                    source_path="/opt/rw_src",
                    target_path="/opt/rw_src",
                    read_only=False,
                ),
            )
            m = _manifest(
                driver_name="seatbelt",
                network_mode="online",
                allowed_env=("HOME",),
                work_dir=tmp,
                mounts=mounts,
            )
            with mock.patch.dict("os.environ", {"HOME": "/fake/host/home"}, clear=False):
                with mock.patch("subprocess.Popen", side_effect=fake_popen):
                    rc, _, _, _ = room_driver.run_room_process(
                        m,
                        ("python3", "-c", "pass"),
                        b"",
                        5,
                    )
            self.assertEqual(rc, 0)
            cmd = captured[-1]
            env = captured_envs[-1]
            expected_home = os.path.join(tmp, ".reharn_home")
            self.assertEqual(cmd[0], "sandbox-exec")
            self.assertEqual(cmd[1], "-p")
            profile = cmd[2]
            self.assertIn("(allow network*)", profile)
            self.assertIn('(allow file-read* (subpath "/opt/ro_src"))', profile)
            self.assertIn('(allow file-read* file-write* (subpath "/opt/rw_src"))', profile)
            self.assertEqual(env.get("HOME"), expected_home)
            self.assertNotEqual(env.get("HOME"), "/fake/host/home")
            self.assertTrue(os.path.isdir(expected_home))

    def test_run_room_process_clean_dir_isolated_home_and_path_home_works(self) -> None:
        check_home_script = (
            "import json, os, pathlib; "
            "print(json.dumps({'env_home': os.environ.get('HOME'), 'path_home': str(pathlib.Path.home())}))"
        )
        with tempfile.TemporaryDirectory() as tmp:
            expected_home = os.path.join(tmp, ".reharn_home")
            m = _manifest(
                driver_name="clean_dir",
                network_mode="online",
                allowed_env=("HOME",),
                work_dir=tmp,
            )
            with mock.patch.dict("os.environ", {"HOME": "/fake/host/home"}, clear=False):
                rc, out, _, _ = room_driver.run_room_process(
                    m,
                    ("python3", "-c", check_home_script),
                    b"",
                    10,
                )
            self.assertEqual(rc, 0)
            info = json.loads(out.decode("utf-8"))
            self.assertEqual(info["env_home"], expected_home)
            self.assertEqual(info["path_home"], expected_home)
            self.assertNotEqual(info["env_home"], "/fake/host/home")
            self.assertTrue(os.path.isdir(expected_home))

    def test_run_room_process_clean_dir_resets_stale_and_symlink_home(self) -> None:
        list_home_script = "import json, os; print(json.dumps(os.listdir(os.environ['HOME'])))"
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as ext_dir:
            home_dir = os.path.join(tmp, ".reharn_home")
            os.mkdir(home_dir)
            stale_file = os.path.join(home_dir, "stale.txt")
            with open(stale_file, "w", encoding="utf-8") as handle:
                handle.write("old")
            m = _manifest(driver_name="clean_dir", network_mode="online", work_dir=tmp)
            rc, out, _, _ = room_driver.run_room_process(
                m,
                ("python3", "-c", list_home_script),
                b"",
                10,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.decode("utf-8")), [])
            self.assertFalse(os.path.exists(stale_file))

            ext_marker = os.path.join(ext_dir, "secret.txt")
            with open(ext_marker, "w", encoding="utf-8") as handle:
                handle.write("keep")
            os.rmdir(home_dir)
            os.symlink(ext_dir, home_dir)
            rc2, out2, _, _ = room_driver.run_room_process(
                m,
                ("python3", "-c", list_home_script),
                b"",
                10,
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2.decode("utf-8")), [])
            self.assertFalse(os.path.islink(home_dir))
            self.assertTrue(os.path.isdir(home_dir))
            self.assertEqual(stat.S_IMODE(os.stat(home_dir).st_mode), 0o700)
            self.assertTrue(os.path.isfile(ext_marker))

            os.rmdir(home_dir)
            with open(home_dir, "w", encoding="utf-8") as handle:
                handle.write("regular-file-blocker")
            rc3, out3, _, _ = room_driver.run_room_process(
                m,
                ("python3", "-c", list_home_script),
                b"",
                10,
            )
            self.assertEqual(rc3, 0)
            self.assertEqual(json.loads(out3.decode("utf-8")), [])
            self.assertTrue(os.path.isdir(home_dir))
            self.assertEqual(stat.S_IMODE(os.stat(home_dir).st_mode), 0o700)

    def test_run_room_process_invalid_manifest_does_not_create_local_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home_dir = os.path.join(tmp, ".reharn_home")
            invalid_manifests = (
                _manifest(driver_name="unknown_driver", network_mode="online", work_dir=tmp),
                _manifest(driver_name="clean_dir", network_mode="offline", work_dir=tmp),
                _manifest(driver_name="seatbelt", network_mode="allowlist", work_dir=tmp),
            )
            for bad in invalid_manifests:
                with self.assertRaises(ValueError):
                    room_driver.run_room_process(bad, ("python3", "-c", "pass"), b"", 5)
                self.assertFalse(os.path.exists(home_dir))

    def test_run_room_process_timeout_preserves_partial_fd3_bytes(self) -> None:
        fd3_timeout_script = (
            "import os, time\n"
            "os.write(3, b'partial-trace-before-timeout')\n"
            "time.sleep(10)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(
                driver_name="clean_dir",
                network_mode="online",
                work_dir=tmp,
                child_trace_fd=3,
            )
            start = time.monotonic()
            rc, out, err, fd3_bytes = room_driver.run_room_process(
                m,
                ("python3", "-c", fd3_timeout_script),
                b"",
                1,
            )
            elapsed = time.monotonic() - start
            self.assertEqual(rc, 124)
            self.assertEqual(out, b"")
            self.assertEqual(err, b"timeout")
            self.assertEqual(fd3_bytes, b"partial-trace-before-timeout")
            self.assertLess(elapsed, 5.0)

    def test_run_room_process_timeout_without_fd3_returns_124(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _manifest(
                driver_name="clean_dir",
                network_mode="online",
                work_dir=tmp,
                child_trace_fd=None,
            )
            start = time.monotonic()
            rc, out, err, fd3_bytes = room_driver.run_room_process(
                m,
                ("python3", "-c", "import time; time.sleep(10)"),
                b"",
                1,
            )
            elapsed = time.monotonic() - start
            self.assertEqual(rc, 124)
            self.assertEqual(out, b"")
            self.assertEqual(err, b"timeout")
            self.assertEqual(fd3_bytes, b"")
            self.assertLess(elapsed, 5.0)

    def test_run_room_process_timeout_kills_process_group_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker_path = os.path.join(tmp, "grandchild_survived.txt")
            grandchild_code = (
                "import time; time.sleep(2.0); "
                f"open({marker_path!r}, 'w', encoding='utf-8').write('alive')"
            )
            parent_script = (
                "import subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, '-c', {grandchild_code!r}])\n"
                "time.sleep(10)\n"
            )
            m = _manifest(
                driver_name="clean_dir",
                network_mode="online",
                work_dir=tmp,
                child_trace_fd=None,
            )
            start = time.monotonic()
            rc, out, err, fd3_bytes = room_driver.run_room_process(
                m,
                ("python3", "-c", parent_script),
                b"",
                1,
            )
            elapsed = time.monotonic() - start
            self.assertEqual(rc, 124)
            self.assertEqual(out, b"")
            self.assertEqual(err, b"timeout")
            self.assertEqual(fd3_bytes, b"")
            self.assertLess(elapsed, 5.0)
            time.sleep(2.5)
            self.assertFalse(os.path.exists(marker_path))


if __name__ == "__main__":
    unittest.main()
