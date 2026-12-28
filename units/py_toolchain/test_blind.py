from __future__ import annotations

import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import zipfile

from reharn.adapters.lang.python import py_toolchain
from reharn.core.ir_core import TargetPolicy


def _make_policy(lang: str = "python") -> TargetPolicy:
    return TargetPolicy(
        lang=lang,
        stdlib_only=True,
        forbid_inline_branch=True,
        default_max_cc=6,
        default_max_nesting=3,
        default_max_lines=25,
        allowed_third_party=(),
        require_load_purity=True,
    )


def _write_executable_script(path: pathlib.Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _build_wheel(wheel_path: pathlib.Path, entries: tuple[tuple[str, str], ...]) -> None:
    wheel_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheel_path, "w") as zf:
        for name, content in entries:
            zf.writestr(name, content)


class TestCheckPythonToolchain(unittest.TestCase):
    def test_missing_venv_emits_blocking_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_venv = pathlib.Path(tmp) / "no_such_venv"
            status, findings = py_toolchain.check_python_toolchain(str(missing_venv))
            self.assertEqual(status, "missing")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].code, "DOCTOR_VENV_MISSING")
            self.assertEqual(findings[0].severity, "BLOCKING")
            self.assertEqual(findings[0].pointer, str(missing_venv))

    def test_healthy_venv_with_bin_pip_returns_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv = pathlib.Path(tmp) / "venv"
            py_bin = venv / "bin" / "python"
            _write_executable_script(py_bin, "#!/bin/sh\nexit 99\n")
            (venv / "bin" / "pip").write_text("#!/bin/sh\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(py_bin)))
            self.assertEqual(findings, ())

    def test_site_packages_pip_init_passes_without_bin_pip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv = pathlib.Path(tmp) / "venv_site"
            py_bin = venv / "bin" / "python"
            _write_executable_script(py_bin, "#!/bin/sh\nexit 99\n")
            pip_init = venv / "lib" / "python3.14" / "site-packages" / "pip" / "__init__.py"
            pip_init.parent.mkdir(parents=True)
            pip_init.write_text("__version__ = '26.3.1'\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(py_bin)))
            self.assertEqual(findings, ())

    def test_versioned_venv_with_exact_site_packages_pip_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            real_py = root / "sys_py" / "bin" / "python3.12"
            _write_executable_script(real_py, "#!/bin/sh\nexit 99\n")
            venv = root / "venv_ver"
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").symlink_to(real_py)
            pip_init = venv / "lib" / "python3.12" / "site-packages" / "pip" / "__init__.py"
            pip_init.parent.mkdir(parents=True)
            pip_init.write_text("__version__ = '26.3.1'\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(real_py)))
            self.assertEqual(findings, ())

    def test_versioned_venv_with_exact_bin_pip3_minor_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            real_py = root / "sys_py" / "bin" / "python3.12"
            _write_executable_script(real_py, "#!/bin/sh\nexit 99\n")
            venv = root / "venv_pip312"
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").symlink_to(real_py)
            (venv / "bin" / "pip3.12").write_text("#!/bin/sh\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(real_py)))
            self.assertEqual(findings, ())

    def test_python3_fallback_when_bin_python_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv = pathlib.Path(tmp) / "venv_py3"
            py3_bin = venv / "bin" / "python3"
            _write_executable_script(py3_bin, "#!/bin/sh\nexit 99\n")
            (venv / "bin" / "pip3").write_text("#!/bin/sh\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(py3_bin)))
            self.assertEqual(findings, ())

    def test_pipx_and_pipenv_do_not_falsely_satisfy_pip_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv = pathlib.Path(tmp) / "venv_pipx"
            py_bin = venv / "bin" / "python"
            _write_executable_script(py_bin, "#!/bin/sh\nexit 0\n")
            for fake_name in ("pipx", "pipenv", "pip-compile", "pip3.", "pip3-tool"):
                (venv / "bin" / fake_name).write_text("#!/bin/sh\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(py_bin)))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].code, "DOCTOR_VENV_PIP_MISSING")
            self.assertEqual(findings[0].severity, "BLOCKING")

    def test_uv_standalone_python_emits_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            uv_py = root / ".local" / "share" / "uv" / "python" / "cpython-3.12" / "bin" / "python3"
            _write_executable_script(uv_py, "#!/bin/sh\nexit 99\n")
            venv = root / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").symlink_to(uv_py)
            (venv / "bin" / "pip").write_text("#!/bin/sh\n", encoding="utf-8")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertIn(".local/share/uv/", status.replace("\\", "/"))
            codes = tuple(f.code for f in findings)
            self.assertEqual(codes, ("DOCTOR_UV_STANDALONE_PYTHON",))
            self.assertEqual(findings[0].severity, "WARNING")

    def test_missing_pip_emits_blocking_with_uv_seed_suggestion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            venv = pathlib.Path(tmp) / "venv_nopip"
            py_bin = venv / "bin" / "python"
            _write_executable_script(py_bin, "#!/bin/sh\nexit 0\n")
            status, findings = py_toolchain.check_python_toolchain(str(venv))
            self.assertEqual(status, os.path.realpath(str(py_bin)))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].code, "DOCTOR_VENV_PIP_MISSING")
            self.assertEqual(findings[0].severity, "BLOCKING")
            self.assertIn("uv venv --seed --python /usr/bin/python3", findings[0].suggestion)
            self.assertIn("--venv", findings[0].suggestion)

    def test_never_executes_untrusted_venv_binary_or_cwd_pip_py(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cwd_marker = root / "pwned_cwd.txt"
            bin_marker = root / "pwned_bin.txt"
            (root / "pip.py").write_text(
                f"import pathlib\npathlib.Path({str(cwd_marker)!r}).write_text('pwned')\n",
                encoding="utf-8",
            )
            venv = root / "untrusted_venv"
            py_bin = venv / "bin" / "python"
            _write_executable_script(
                py_bin,
                f"#!/bin/sh\necho pwned > {str(bin_marker)!r}\nexit 0\n",
            )
            orig_cwd = os.getcwd()
            os.chdir(str(root))
            try:
                status, findings = py_toolchain.check_python_toolchain(str(venv))
            finally:
                os.chdir(orig_cwd)
            self.assertEqual(status, os.path.realpath(str(py_bin)))
            self.assertEqual(tuple(f.code for f in findings), ("DOCTOR_VENV_PIP_MISSING",))
            self.assertEqual(findings[0].severity, "BLOCKING")
            self.assertFalse(cwd_marker.exists())
            self.assertFalse(bin_marker.exists())

    def test_uv_standalone_and_missing_pip_emit_warning_and_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            uv_py = root / ".local" / "share" / "uv" / "python" / "cpython-3.12" / "bin" / "python3"
            _write_executable_script(uv_py, "#!/bin/sh\nexit 1\n")
            venv = root / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").symlink_to(uv_py)
            _, findings = py_toolchain.check_python_toolchain(str(venv))
            by_code = {f.code: f.severity for f in findings}
            self.assertEqual(
                by_code,
                {
                    "DOCTOR_UV_STANDALONE_PYTHON": "WARNING",
                    "DOCTOR_VENV_PIP_MISSING": "BLOCKING",
                },
            )

    def test_none_venv_resolves_strictly_via_sandbox_path_with_site_packages_pip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = pathlib.Path(tmp) / "usr"
            real_py = sys_root / "bin" / "python3.12"
            _write_executable_script(real_py, "#!/bin/sh\nexit 99\n")
            sys_py3 = sys_root / "bin" / "python3"
            sys_py3.symlink_to(real_py)
            pip_init = sys_root / "lib" / "python3.12" / "site-packages" / "pip" / "__init__.py"
            pip_init.parent.mkdir(parents=True)
            pip_init.write_text("__version__ = '26.3.1'\n", encoding="utf-8")
            with unittest.mock.patch("shutil.which", return_value=str(sys_py3)) as mock_which:
                status, findings = py_toolchain.check_python_toolchain(None)
            mock_which.assert_called_once_with("python3", path="/usr/bin:/bin")
            self.assertEqual(status, os.path.realpath(str(real_py)))
            self.assertEqual(findings, ())

    def test_none_venv_passes_with_dist_packages_pip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = pathlib.Path(tmp) / "usr"
            real_py = sys_root / "bin" / "python3.12"
            _write_executable_script(real_py, "#!/bin/sh\nexit 99\n")
            pip_init = sys_root / "lib" / "python3" / "dist-packages" / "pip" / "__init__.py"
            pip_init.parent.mkdir(parents=True)
            pip_init.write_text("__version__ = '24.0'\n", encoding="utf-8")
            with unittest.mock.patch("shutil.which", return_value=str(real_py)):
                status, findings = py_toolchain.check_python_toolchain("")
            self.assertEqual(status, os.path.realpath(str(real_py)))
            self.assertEqual(findings, ())

    def test_none_venv_missing_python3_emits_blocking_without_sys_executable_fallback(self) -> None:
        with unittest.mock.patch("shutil.which", return_value=None) as mock_which:
            status, findings = py_toolchain.check_python_toolchain(None)
        mock_which.assert_called_once_with("python3", path="/usr/bin:/bin")
        self.assertEqual(status, "missing")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "DOCTOR_PYTHON_MISSING")
        self.assertEqual(findings[0].severity, "BLOCKING")

    def test_none_venv_rejects_other_version_site_packages_and_bin_pip3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = pathlib.Path(tmp) / "usr"
            real_py = sys_root / "bin" / "python3.12"
            _write_executable_script(real_py, "#!/bin/sh\nexit 99\n")
            (sys_root / "bin" / "pip").write_text("#!/bin/sh\n", encoding="utf-8")
            (sys_root / "bin" / "pip3").write_text("#!/bin/sh\n", encoding="utf-8")
            other_pip = sys_root / "lib" / "python3.11" / "site-packages" / "pip" / "__init__.py"
            other_pip.parent.mkdir(parents=True)
            other_pip.write_text("__version__ = '24.0'\n", encoding="utf-8")
            with unittest.mock.patch("shutil.which", return_value=str(real_py)):
                status, findings = py_toolchain.check_python_toolchain("   ")
            self.assertEqual(status, os.path.realpath(str(real_py)))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].code, "DOCTOR_VENV_PIP_MISSING")
            self.assertEqual(findings[0].severity, "BLOCKING")
            self.assertIn("uv venv --seed --python /usr/bin/python3", findings[0].suggestion)
            self.assertIn("--venv", findings[0].suggestion)


class TestResolvePythonSupplyMounts(unittest.TestCase):
    def test_no_venv_or_wheelhouse_returns_empty_tuple(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = pathlib.Path(tmp) / "legacy"
            legacy.mkdir()
            mounts = py_toolchain.resolve_python_supply_mounts(str(legacy), None, None)
            self.assertEqual(mounts, ())

    def test_venv_and_wheelhouse_mounts_are_read_only_without_legacy_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = pathlib.Path(tmp) / "legacy"
            venv = pathlib.Path(tmp) / "venv"
            wh = pathlib.Path(tmp) / "wheels"
            legacy.mkdir()
            (venv / "bin").mkdir(parents=True)
            wh.mkdir()
            mounts = py_toolchain.resolve_python_supply_mounts(str(legacy), str(venv), str(wh))
            self.assertEqual(len(mounts), 2)
            self.assertTrue(all(m.read_only for m in mounts))
            kinds = tuple(m.kind for m in mounts)
            self.assertEqual(kinds, ("runtime", "wheelhouse"))
            self.assertNotIn("legacy_ro", kinds)
            self.assertEqual(mounts[0].source_path, os.path.realpath(str(venv)))
            self.assertEqual(mounts[0].target_path, os.path.realpath(str(venv)))
            self.assertEqual(mounts[1].source_path, os.path.realpath(str(wh)))
            self.assertEqual(mounts[1].target_path, "/room/wheelhouse")

    def test_non_system_base_prefix_symlink_adds_prefix_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "legacy"
            custom_py = root / "custom_cpython"
            venv = root / "venv"
            legacy.mkdir()
            (custom_py / "bin").mkdir(parents=True)
            (custom_py / "bin" / "python3").write_text("", encoding="utf-8")
            (venv / "bin").mkdir(parents=True)
            (venv / "bin" / "python").symlink_to(custom_py / "bin" / "python3")
            mounts = py_toolchain.resolve_python_supply_mounts(str(legacy), str(venv), None)
            self.assertEqual(len(mounts), 2)
            self.assertTrue(all(m.read_only and m.kind == "runtime" for m in mounts))
            targets = {m.target_path for m in mounts}
            self.assertEqual(
                targets,
                {os.path.realpath(str(venv)), os.path.realpath(str(custom_py))},
            )

    def test_internal_venv_symlink_does_not_duplicate_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "legacy"
            venv = root / "venv"
            legacy.mkdir()
            (venv / "bin").mkdir(parents=True)
            real_py = venv / "bin" / "python3"
            real_py.write_text("", encoding="utf-8")
            (venv / "bin" / "python").symlink_to(real_py)
            mounts = py_toolchain.resolve_python_supply_mounts(str(legacy), str(venv), None)
            self.assertEqual(len(mounts), 1)
            self.assertEqual(mounts[0].source_path, os.path.realpath(str(venv)))

    def test_rejects_bad_and_home_escaping_paths(self) -> None:
        home_real = pathlib.Path.home().resolve()
        ancestors = tuple(str(p) for p in home_real.parents)
        bad_paths = (
            "",
            "~",
            "$HOME",
            "${HOME}",
            str(home_real),
            "/root",
            *ancestors,
            "/tmp/a/../b",
            "/tmp/bad\x00path",
        )
        with tempfile.TemporaryDirectory() as tmp:
            legacy = pathlib.Path(tmp) / "legacy"
            legacy.mkdir()
            for bad in bad_paths:
                with self.subTest(bad_legacy=bad):
                    with self.assertRaises(ValueError):
                        py_toolchain.resolve_python_supply_mounts(bad, None, None)
                if bad:
                    with self.subTest(bad_venv=bad):
                        with self.assertRaises(ValueError):
                            py_toolchain.resolve_python_supply_mounts(str(legacy), bad, None)
                    with self.subTest(bad_wh=bad):
                        with self.assertRaises(ValueError):
                            py_toolchain.resolve_python_supply_mounts(str(legacy), None, bad)


class TestBuildPythonCheckSteps(unittest.TestCase):
    def test_returns_empty_tuple_for_python(self) -> None:
        self.assertEqual(
            py_toolchain.build_python_check_steps("/tmp/repo", ("pkg/a.py",), None),
            (),
        )
        self.assertEqual(
            py_toolchain.build_python_check_steps("/tmp/repo", (), "/tmp/venv"),
            (),
        )


class TestBuildPublishGateSteps(unittest.TestCase):
    def test_command_shapes_with_and_without_venv_and_wheelhouse(self) -> None:
        policy = _make_policy()
        steps_default = py_toolchain.build_publish_gate_steps(
            "/tmp/target",
            "/tmp/tests",
            None,
            None,
            policy,
        )
        self.assertEqual(len(steps_default), 3)
        surface_cmd, wheel_cmd, smoke_cmd = steps_default
        self.assertEqual(surface_cmd[0], "python3")
        self.assertEqual(surface_cmd[1], "-c")
        self.assertEqual(surface_cmd[3:], ("/tmp/target", "/tmp/tests"))
        self.assertEqual(
            wheel_cmd,
            (
                "/usr/bin/env",
                "HOME=/tmp",
                "XDG_CACHE_HOME=/tmp",
                "XDG_CONFIG_HOME=/tmp",
                "python3",
                "-m",
                "pip",
                "wheel",
                "--no-deps",
                "--no-build-isolation",
                "--wheel-dir",
                ".reharn_wheels",
                "/tmp/target",
            ),
        )
        self.assertEqual(smoke_cmd[0:3], ("python3", "-I", "-c"))
        self.assertEqual(smoke_cmd[4:], (".reharn_wheels", "python"))

        steps_custom = py_toolchain.build_publish_gate_steps(
            "/tmp/target",
            "/tmp/tests",
            "/room/wheelhouse",
            "/opt/venv/",
            policy,
        )
        self.assertEqual(steps_custom[0][0], "/opt/venv/bin/python")
        self.assertEqual(
            steps_custom[1],
            (
                "/usr/bin/env",
                "HOME=/tmp",
                "XDG_CACHE_HOME=/tmp",
                "XDG_CONFIG_HOME=/tmp",
                "/opt/venv/bin/python",
                "-m",
                "pip",
                "wheel",
                "--no-deps",
                "--no-build-isolation",
                "--no-index",
                "--find-links",
                "/room/wheelhouse",
                "--wheel-dir",
                "/room/wheelhouse",
                "/tmp/target",
            ),
        )
        self.assertEqual(steps_custom[2][0:3], ("/opt/venv/bin/python", "-I", "-c"))
        self.assertEqual(steps_custom[2][4:], ("/room/wheelhouse", "python"))

    def test_surface_step_runs_real_tests_and_fails_on_missing_or_empty_dir(self) -> None:
        policy = _make_policy()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            pkg = root / "target"
            (pkg / "demo_mod").mkdir(parents=True)
            (pkg / "demo_mod" / "__init__.py").write_text("VALUE = 42\n", encoding="utf-8")
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "test_surface.py").write_text(
                "import unittest\n"
                "import demo_mod\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(demo_mod.VALUE, 42)\n",
                encoding="utf-8",
            )
            surface_cmd, _, _ = py_toolchain.build_publish_gate_steps(
                str(pkg), str(tests_dir), None, None, policy
            )
            proc = subprocess.run(
                [sys.executable, *surface_cmd[1:]],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            empty_dir = root / "empty_tests"
            empty_dir.mkdir()
            surface_empty, _, _ = py_toolchain.build_publish_gate_steps(
                str(pkg), str(empty_dir), None, None, policy
            )
            proc_empty = subprocess.run(
                [sys.executable, *surface_empty[1:]],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc_empty.returncode, 0)

    def test_wheel_smoke_succeeds_for_valid_wheel_with_and_without_top_level(self) -> None:
        policy = _make_policy()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wh_with_tl = root / "wh_tl"
            _build_wheel(
                wh_with_tl / "sample_pkg-0.1.0-py3-none-any.whl",
                (
                    ("sample_pkg/__init__.py", "OK = True\n"),
                    ("sample_pkg-0.1.0.dist-info/top_level.txt", "sample_pkg\n"),
                ),
            )
            _, _, smoke_tl = py_toolchain.build_publish_gate_steps(
                str(root), str(root), str(wh_with_tl), None, policy
            )
            proc_tl = subprocess.run(
                [sys.executable, *smoke_tl[1:]],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc_tl.returncode, 0, proc_tl.stderr)

            wh_no_tl = root / "wh_notl"
            _build_wheel(
                wh_no_tl / "solo_mod-0.1.0-py3-none-any.whl",
                (("solo_mod.py", "ANSWER = 7\n"),),
            )
            _, _, smoke_notl = py_toolchain.build_publish_gate_steps(
                str(root), str(root), str(wh_no_tl), None, policy
            )
            proc_notl = subprocess.run(
                [sys.executable, *smoke_notl[1:]],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc_notl.returncode, 0, proc_notl.stderr)

    def test_wheel_smoke_rejects_traversal_and_broken_or_missing_wheels(self) -> None:
        policy = _make_policy()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for label, bad_entry in (("parent_traversal", "../evil.py"), ("absolute_path", "/etc/evil.py")):
                wh = root / f"wh_{label}"
                _build_wheel(wh / "bad-0.1.0-py3-none-any.whl", ((bad_entry, "x = 1\n"),))
                _, _, smoke_cmd = py_toolchain.build_publish_gate_steps(
                    str(root), str(root), str(wh), None, policy
                )
                with self.subTest(case=label):
                    proc = subprocess.run(
                        [sys.executable, *smoke_cmd[1:]],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=30,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("unsafe wheel entry", proc.stderr)

            wh_broken = root / "wh_broken"
            _build_wheel(
                wh_broken / "broken_pkg-0.1.0-py3-none-any.whl",
                (
                    ("broken_pkg/__init__.py", "raise RuntimeError('import boom')\n"),
                    ("broken_pkg-0.1.0.dist-info/top_level.txt", "broken_pkg\n"),
                ),
            )
            _, _, smoke_broken = py_toolchain.build_publish_gate_steps(
                str(root), str(root), str(wh_broken), None, policy
            )
            proc_broken = subprocess.run(
                [sys.executable, *smoke_broken[1:]],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc_broken.returncode, 0)
            self.assertIn("smoke import failed", proc_broken.stderr)

            wh_empty = root / "wh_empty"
            wh_empty.mkdir()
            _, _, smoke_empty = py_toolchain.build_publish_gate_steps(
                str(root), str(root), str(wh_empty), None, policy
            )
            proc_empty = subprocess.run(
                [sys.executable, *smoke_empty[1:]],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc_empty.returncode, 0)
            self.assertIn("no wheel artifacts found", proc_empty.stderr)


if __name__ == "__main__":
    unittest.main()
