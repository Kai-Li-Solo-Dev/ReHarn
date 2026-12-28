import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

from reharn.adapters.lang.python import py_zone_probe
from reharn.core.ir_core import SpotTable, TestDiscoveryPlan


def _write_text(base_dir: str, rel_path: str, content: str) -> str:
    full_path = os.path.join(base_dir, rel_path)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return full_path


def _plan(
    test_paths: tuple[str, ...],
    doctest_paths: tuple[str, ...] = (),
    runner_hint: str = "auto",
    config_files: tuple[str, ...] = (),
    extra_args: tuple[str, ...] = (),
) -> TestDiscoveryPlan:
    return TestDiscoveryPlan(
        test_paths=test_paths,
        doctest_paths=doctest_paths,
        runner_hint=runner_hint,
        config_files=config_files,
        extra_args=extra_args,
    )


def _with_test_runner(stdin_bytes: bytes, test_runner: object) -> bytes:
    payload = json.loads(stdin_bytes.decode("utf-8"))
    payload["test_runner"] = test_runner
    return json.dumps(payload, sort_keys=True).encode("utf-8")


def _run_zone_invocation(
    argv: tuple[str, ...],
    stdin_bytes: bytes,
) -> tuple[int, bytes, str, str]:
    saved_fd3: int | None = None
    try:
        saved_fd3 = os.dup(3)
    except OSError:
        saved_fd3 = None
    r_fd, w_fd = os.pipe()
    fd3_bound = False
    try:
        if r_fd == 3:
            new_r_fd = os.dup(r_fd)
            os.close(r_fd)
            r_fd = new_r_fd
        if w_fd != 3:
            os.dup2(w_fd, 3)
            os.close(w_fd)
            w_fd = -1
        fd3_bound = True
        cmd = (sys.executable, *argv[1:])
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(3,),
            timeout=30,
        )
    finally:
        if w_fd >= 0 and w_fd != 3:
            os.close(w_fd)
        if saved_fd3 is not None:
            os.dup2(saved_fd3, 3)
            os.close(saved_fd3)
        elif fd3_bound:
            os.close(3)
    chunks: list[bytes] = []
    try:
        while True:
            part = os.read(r_fd, 65536)
            if not part:
                break
            chunks.append(part)
    finally:
        os.close(r_fd)
    return (
        proc.returncode,
        b"".join(chunks),
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


class TestRetiredPublicSymbols(unittest.TestCase):
    def test_retired_symbols_removed(self) -> None:
        self.assertFalse(hasattr(py_zone_probe, "discover_legacy_tests"))
        self.assertFalse(hasattr(py_zone_probe, "build_zone_pytest_invocation"))
        self.assertFalse(hasattr(py_zone_probe, "build_publish_gate_steps"))


class TestDiscoverTestPlan(unittest.TestCase):
    def test_matches_real_python_tests_sorted_and_deduplicated(self) -> None:
        files = (
            "pkg/app.py",
            "tests/test_app.py",
            "tests/test_app.py",
            "tests/integration_test.py",
            "test_root.py",
            "pkg/sub/feature_test.py",
        )
        plan = py_zone_probe.discover_test_plan(files)
        self.assertIsInstance(plan, TestDiscoveryPlan)
        self.assertEqual(
            plan.test_paths,
            (
                "pkg/sub/feature_test.py",
                "test_root.py",
                "tests/integration_test.py",
                "tests/test_app.py",
            ),
        )
        self.assertEqual(plan.doctest_paths, ())
        self.assertEqual(plan.config_files, ())
        self.assertEqual(plan.extra_args, ())
        self.assertEqual(plan.runner_hint, "auto")

    def test_excludes_non_test_helpers_and_special_files_inside_tests(self) -> None:
        files = (
            "tests/test_real.py",
            "tests/helpers.py",
            "tests/fixtures.py",
            "tests/utils/fake_server.py",
            "tests/conftest.py",
            "tests/__init__.py",
            "tests/test.py",
            "tests/test_notes.md",
            "tests/test_data.json",
        )
        plan = py_zone_probe.discover_test_plan(files)
        self.assertEqual(plan.test_paths, ("tests/test_real.py",))

    def test_excludes_ignored_directories(self) -> None:
        files = (
            ".git/test_git.py",
            ".venv/lib/test_venv.py",
            "venv/test_v.py",
            "__pycache__/test_cache.py",
            "tests/__pycache__/test_nested_cache.py",
            "build/test_build.py",
            "dist/test_dist.py",
            ".reharn/test_internal.py",
            "sub/.venv/pkg/foo_test.py",
            ".tox/py311/tests/test_tox.py",
            ".nox/unit/test_nox.py",
            ".pytest_cache/v/test_cached.py",
            "node_modules/some_pkg/test_js_bridge.py",
            "tests/unit/test_keep.py",
        )
        plan = py_zone_probe.discover_test_plan(files)
        self.assertEqual(plan.test_paths, ("tests/unit/test_keep.py",))

    def test_empty_and_non_test_inputs(self) -> None:
        empty_plan = py_zone_probe.discover_test_plan(())
        self.assertEqual(empty_plan.test_paths, ())
        self.assertEqual(empty_plan.doctest_paths, ())
        self.assertEqual(empty_plan.extra_args, ())
        non_test = py_zone_probe.discover_test_plan(("pkg/a.py", "README.md", "tests/common.py"))
        self.assertEqual(non_test.test_paths, ())

    def test_detects_doctest_modules_across_all_four_config_formats(self) -> None:
        files = (
            "src/pkg/__init__.py",
            "src/pkg/calc.py",
            "tests/test_calc.py",
            "tests/conftest.py",
            "setup.py",
            ".venv/lib/ignored.py",
        )
        configs = (
            ("pytest.ini", "[pytest]\naddopts = -q --doctest-modules\n"),
            ("pyproject.toml", "[tool.pytest.ini_options]\naddopts = \"--doctest-modules -ra\"\n"),
            ("pyproject.toml", "[tool.pytest.ini_options]\naddopts = [\"-q\", \"--doctest-modules\"]\n"),
            ("setup.cfg", "[tool:pytest]\naddopts = --doctest-modules\n"),
            ("tox.ini", "[pytest]\naddopts =\n    -q\n    --doctest-modules\n"),
        )
        for cfg_name, cfg_text in configs:
            plan = py_zone_probe.discover_test_plan(files + (cfg_name,), ((cfg_name, cfg_text),))
            self.assertEqual(plan.test_paths, ("tests/test_calc.py",), msg=cfg_name)
            self.assertEqual(plan.extra_args, ("--doctest-modules",), msg=cfg_name)
            self.assertIn(cfg_name, plan.config_files, msg=cfg_name)
            self.assertIn("src/pkg/calc.py", plan.doctest_paths, msg=cfg_name)
            self.assertNotIn("tests/test_calc.py", plan.doctest_paths, msg=cfg_name)
            self.assertNotIn("tests/conftest.py", plan.doctest_paths, msg=cfg_name)
            self.assertNotIn("setup.py", plan.doctest_paths, msg=cfg_name)
            self.assertNotIn(".venv/lib/ignored.py", plan.doctest_paths, msg=cfg_name)

    def test_ignores_commented_unrelated_or_malformed_doctest_configs(self) -> None:
        files = ("src/pkg/calc.py", "tests/test_calc.py", "pytest.ini", "pyproject.toml", "setup.cfg")
        configs = (
            ("pytest.ini", "[pytest]\n# addopts = --doctest-modules\naddopts = -q\n"),
            ("setup.cfg", "[flake8]\naddopts = --doctest-modules\n"),
            ("pyproject.toml", "[tool.pytest.ini_options\nbroken toml\n"),
        )
        plan = py_zone_probe.discover_test_plan(files, configs)
        self.assertEqual(plan.extra_args, ())
        self.assertEqual(plan.doctest_paths, ())
        self.assertEqual(plan.config_files, ("pyproject.toml", "pytest.ini", "setup.cfg"))


class TestStageBlindTestPath(unittest.TestCase):
    def test_stages_valid_unit_and_test_file_inside_work_dir(self) -> None:
        path_a = py_zone_probe.stage_blind_test_path("/tmp/work/", "unit_a", "units/unit_a/test_blind.py")
        path_b = py_zone_probe.stage_blind_test_path("/tmp/work", "unit_b", "test_blind.py")
        self.assertTrue(path_a.startswith("/tmp/work/"))
        self.assertTrue(path_b.startswith("/tmp/work/"))
        self.assertTrue(path_a.endswith("/test_blind.py"))
        self.assertTrue(path_b.endswith("/test_blind.py"))
        self.assertIn("unit_a", path_a)
        self.assertIn("unit_b", path_b)
        self.assertNotEqual(path_a, path_b)
        self.assertNotIn("..", path_a)

    def test_rejects_traversal_and_invalid_inputs(self) -> None:
        bad_cases = (
            ("", "unit_a", "test_blind.py"),
            ("   ", "unit_a", "test_blind.py"),
            ("/tmp/work\x00bad", "unit_a", "test_blind.py"),
            ("/tmp/work", "", "test_blind.py"),
            ("/tmp/work", "..", "test_blind.py"),
            ("/tmp/work", "../escape", "test_blind.py"),
            ("/tmp/work", "a/b", "test_blind.py"),
            ("/tmp/work", "a\\b", "test_blind.py"),
            ("/tmp/work", "unit\x00a", "test_blind.py"),
            ("/tmp/work", "unit_a", ""),
            ("/tmp/work", "unit_a", "../evil.py"),
            ("/tmp/work", "unit_a", "sub/../../evil.py"),
            ("/tmp/work", "unit_a", "not_python.txt"),
            ("/tmp/work", "unit_a", "test\x00.py"),
        )
        for work_dir, unit_id, test_file in bad_cases:
            with self.assertRaises(ValueError, msg=f"{work_dir!r}, {unit_id!r}, {test_file!r}"):
                py_zone_probe.stage_blind_test_path(work_dir, unit_id, test_file)


class TestBuildZoneProbeInvocation(unittest.TestCase):
    def test_contract_venv_selection_and_valid_supervisor_ast(self) -> None:
        spots = SpotTable(spots=(("src/pkg/core.py:f", "src/pkg/core.py", 1, "f"),))
        plan = _plan(
            test_paths=("tests/test_a.py",),
            doctest_paths=("src/pkg/core.py",),
            extra_args=("--doctest-modules",),
        )
        argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
            repo_root="/tmp/repo",
            test_plan=plan,
            spot_table=spots,
            cut_modules=("pkg.core",),
            probe_nonce="abcdef0123456789",
            target_venv="/opt/tvenv/",
        )
        self.assertEqual(argv[0], "/opt/tvenv/bin/python")
        self.assertIn("-c", argv)
        script = argv[argv.index("-c") + 1]
        ast.parse(script)
        payload = json.loads(stdin_bytes.decode("utf-8"))
        self.assertEqual(payload["repo_root"], "/tmp/repo")
        self.assertEqual(payload["test_paths"], ["tests/test_a.py"])
        self.assertEqual(payload["doctest_paths"], ["src/pkg/core.py"])
        self.assertEqual(payload["extra_args"], ["--doctest-modules"])
        self.assertEqual(payload["probe_nonce"], "abcdef0123456789")
        self.assertEqual(payload["cut_modules"], ["pkg.core"])
        self.assertEqual(len(payload["spots"]), 1)

    def test_defaults_to_python3_and_generates_distinct_csprng_nonces(self) -> None:
        spots = SpotTable(spots=())
        argv1, stdin1 = py_zone_probe.build_zone_probe_invocation(
            repo_root="/tmp/repo",
            test_plan=_plan(()),
            spot_table=spots,
            cut_modules=(),
            probe_nonce="",
            target_venv=None,
        )
        _, stdin2 = py_zone_probe.build_zone_probe_invocation(
            repo_root="/tmp/repo",
            test_plan=_plan(()),
            spot_table=spots,
            cut_modules=(),
            probe_nonce="   ",
            target_venv="",
        )
        self.assertEqual(argv1[0], "python3")
        nonce1 = json.loads(stdin1.decode("utf-8"))["probe_nonce"]
        nonce2 = json.loads(stdin2.decode("utf-8"))["probe_nonce"]
        self.assertIsInstance(nonce1, str)
        self.assertGreaterEqual(len(nonce1), 16)
        self.assertNotEqual(nonce1, nonce2)

    def test_runner_src_layout_ordered_chains_and_external_mock_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/demo_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/demo_pkg/core.py",
                (
                    "def callee(x: int) -> int:\n"
                    "    return x + 1\n\n"
                    "def caller(x: int) -> int:\n"
                    "    return callee(x)\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_demo.py",
                (
                    "import unittest\n"
                    "from unittest import mock\n"
                    "from demo_pkg.core import caller\n\n"
                    "class TestDemo(unittest.TestCase):\n"
                    "    def test_chain_and_stdlib_patch(self) -> None:\n"
                    "        with mock.patch('os.path.basename', return_value='ok'):\n"
                    "            self.assertEqual(caller(4), 5)\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/demo_pkg/core.py:caller", "src/demo_pkg/core.py", 4, "caller"),
                    ("src/demo_pkg/core.py:callee", "src/demo_pkg/core.py", 1, "callee"),
                )
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_demo.py",)),
                spot_table=spots,
                cut_modules=("demo_pkg.core",),
                probe_nonce="nonce_src_layout_01",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_src_layout_01", rc)
            self.assertEqual(trace.nonce, "nonce_src_layout_01", msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertGreaterEqual(trace.cases_passed, 1)
            self.assertEqual(trace.cases_failed, 0)
            self.assertFalse(trace.internal_mock)
            self.assertIn("src/demo_pkg/core.py:caller", trace.hit_spots)
            self.assertIn("src/demo_pkg/core.py:callee", trace.hit_spots)
            self.assertTrue(
                any(
                    "src/demo_pkg/core.py:caller" in c.ordered_spots
                    and "src/demo_pkg/core.py:callee" in c.ordered_spots
                    and c.ordered_spots.index("src/demo_pkg/core.py:caller")
                    < c.ordered_spots.index("src/demo_pkg/core.py:callee")
                    for c in trace.chains
                ),
                msg=f"expected ordered caller->callee chain, got {trace.chains}",
            )

    def test_runner_detects_internal_mock_cut_via_patch_and_patch_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/cut_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/cut_pkg/core.py",
                "def inner() -> int:\n    return 1\n\ndef outer() -> int:\n    return inner()\n",
            )
            _write_text(
                tmp,
                "tests/test_patch_str.py",
                (
                    "import unittest\n"
                    "from unittest import mock\n"
                    "from cut_pkg.core import outer\n\n"
                    "class TestPatchStr(unittest.TestCase):\n"
                    "    def test_mock_cut(self) -> None:\n"
                    "        with mock.patch('cut_pkg.core.inner', return_value=9):\n"
                    "            self.assertEqual(outer(), 9)\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_patch_obj.py",
                (
                    "import unittest\n"
                    "from unittest import mock\n"
                    "from cut_pkg import core\n\n"
                    "class TestPatchObj(unittest.TestCase):\n"
                    "    def test_mock_cut_obj(self) -> None:\n"
                    "        with mock.patch.object(core, 'inner', return_value=7):\n"
                    "            self.assertEqual(core.outer(), 7)\n"
                ),
            )
            spots = SpotTable(spots=(("src/cut_pkg/core.py:outer", "src/cut_pkg/core.py", 4, "outer"),))
            for test_file, nonce in (
                ("tests/test_patch_str.py", "nonce_mock_str"),
                ("tests/test_patch_obj.py", "nonce_mock_obj"),
            ):
                argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                    repo_root=tmp,
                    test_plan=_plan((test_file,)),
                    spot_table=spots,
                    cut_modules=("cut_pkg.core",),
                    probe_nonce=nonce,
                    target_venv=None,
                )
                rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
                trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
                self.assertEqual(trace.nonce, nonce, msg=stderr)
                self.assertTrue(trace.internal_mock, msg=f"expected MOCK_CUT for {test_file}")

    def test_runner_in_process_pytest_plugin_collects_passed_failed_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "pytest.py",
                (
                    "class ExitCode:\n"
                    "    OK = 0\n"
                    "    TESTS_FAILED = 1\n"
                    "    INTERRUPTED = 2\n"
                    "    INTERNAL_ERROR = 3\n"
                    "    USAGE_ERROR = 4\n"
                    "    NO_TESTS_COLLECTED = 5\n\n"
                    "class _Rep:\n"
                    "    def __init__(self, when, passed, failed, nodeid):\n"
                    "        self.when = when\n"
                    "        self.passed = passed\n"
                    "        self.failed = failed\n"
                    "        self.skipped = False\n"
                    "        self.nodeid = nodeid\n"
                    "        self.longrepr = 'err' if failed else None\n\n"
                    "def main(args, plugins=None):\n"
                    "    for plugin in (plugins or []):\n"
                    "        if hasattr(plugin, 'pytest_runtest_logstart'):\n"
                    "            plugin.pytest_runtest_logstart('t.py::test_ok', ('t.py', 1, 'test_ok'))\n"
                    "        if hasattr(plugin, 'pytest_runtest_logreport'):\n"
                    "            plugin.pytest_runtest_logreport(_Rep('setup', True, False, 't.py::test_ok'))\n"
                    "            plugin.pytest_runtest_logreport(_Rep('call', True, False, 't.py::test_ok'))\n"
                    "            plugin.pytest_runtest_logreport(_Rep('teardown', True, False, 't.py::test_ok'))\n"
                    "            plugin.pytest_runtest_logreport(_Rep('call', False, True, 't.py::test_fail'))\n"
                    "            plugin.pytest_runtest_logreport(_Rep('setup', False, True, 't.py::test_err'))\n"
                    "    return 1\n"
                ),
            )
            _write_text(tmp, "tests/test_stub.py", "def test_placeholder():\n    assert True\n")
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_stub.py",)),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_pytest_plugin",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_pytest_plugin", rc)
            self.assertEqual(trace.nonce, "nonce_pytest_plugin", msg=stderr)
            self.assertEqual(trace.cases_passed, 1)
            self.assertEqual(trace.cases_failed, 2)
            self.assertNotEqual(trace.fault_origin, "none")

    def test_unique_basenames_omit_importlib_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture_file = os.path.join(tmp, "captured.json")
            _write_text(
                tmp,
                "pytest.py",
                (
                    "import json\n"
                    "import os\n"
                    "import sys\n\n"
                    "def main(args, plugins=None):\n"
                    "    out = os.path.join(os.path.dirname(__file__), 'captured.json')\n"
                    "    with open(out, 'w', encoding='utf-8') as fh:\n"
                    "        json.dump({'args': list(args), 'sys_path': list(sys.path)}, fh)\n"
                    "    return 0\n"
                ),
            )
            _write_text(tmp, "tests/a/test_alpha.py", "def test_a():\n    assert True\n")
            _write_text(tmp, "tests/b/test_beta.py", "def test_b():\n    assert True\n")
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/a/test_alpha.py", "tests/b/test_beta.py")),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_unique_names",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_unique_names", rc)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            with open(capture_file, "r", encoding="utf-8") as fh:
                captured = json.load(fh)
            self.assertNotIn("--import-mode=importlib", captured["args"])

    def test_duplicate_basenames_enable_importlib_and_preserve_sibling_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture_file = os.path.join(tmp, "captured.json")
            _write_text(
                tmp,
                "pytest.py",
                (
                    "import json\n"
                    "import os\n"
                    "import sys\n\n"
                    "def main(args, plugins=None):\n"
                    "    out = os.path.join(os.path.dirname(__file__), 'captured.json')\n"
                    "    with open(out, 'w', encoding='utf-8') as fh:\n"
                    "        json.dump({'args': list(args), 'sys_path': list(sys.path)}, fh)\n"
                    "    return 0\n"
                ),
            )
            _write_text(tmp, "tests/a/helpers.py", "VALUE = 42\n")
            _write_text(tmp, "tests/a/test_shared.py", "import helpers\n")
            _write_text(tmp, "tests/b/test_shared.py", "def test_b():\n    assert True\n")
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/a/test_shared.py", "tests/b/test_shared.py")),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_dup_names_stub",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_dup_names_stub", rc)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            with open(capture_file, "r", encoding="utf-8") as fh:
                captured = json.load(fh)
            self.assertIn("--import-mode=importlib", captured["args"])
            self.assertIn(os.path.abspath(os.path.join(tmp, "tests/a")), captured["sys_path"])
            self.assertIn(os.path.abspath(os.path.join(tmp, "tests/b")), captured["sys_path"])

        if importlib.util.find_spec("pytest") is None:
            return
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/dup_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/dup_pkg/math_ops.py",
                "def add_one(v: int) -> int:\n    return v + 1\n",
            )
            _write_text(tmp, "tests/a/helpers.py", "EXPECTED = 6\n")
            _write_text(
                tmp,
                "tests/a/test_shared.py",
                (
                    "import helpers\n"
                    "from dup_pkg.math_ops import add_one\n\n"
                    "def test_from_a() -> None:\n"
                    "    assert add_one(5) == helpers.EXPECTED\n"
                ),
            )
            _write_text(
                tmp,
                "tests/b/test_shared.py",
                (
                    "from dup_pkg.math_ops import add_one\n\n"
                    "def test_from_b() -> None:\n"
                    "    assert add_one(1) == 2\n"
                ),
            )
            spots = SpotTable(
                spots=(("src/dup_pkg/math_ops.py:add_one", "src/dup_pkg/math_ops.py", 1, "add_one"),)
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/a/test_shared.py", "tests/b/test_shared.py")),
                spot_table=spots,
                cut_modules=("dup_pkg.math_ops",),
                probe_nonce="nonce_dup_names_real",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_dup_names_real", rc)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertEqual(trace.cases_passed, 2, msg=stderr)
            self.assertEqual(trace.cases_failed, 0, msg=stderr)
            self.assertIn("src/dup_pkg/math_ops.py:add_one", trace.hit_spots)

    def test_runner_installs_threading_settrace_and_traces_worker_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/mt_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/mt_pkg/worker.py",
                "def bg_work(v: int) -> int:\n    return v * 3\n",
            )
            _write_text(
                tmp,
                "tests/test_mt.py",
                (
                    "import threading\n"
                    "import unittest\n"
                    "from mt_pkg.worker import bg_work\n\n"
                    "class TestWorkerThread(unittest.TestCase):\n"
                    "    def test_worker_traced(self) -> None:\n"
                    "        out = []\n"
                    "        t = threading.Thread(target=lambda: out.append(bg_work(7)))\n"
                    "        t.start()\n"
                    "        t.join()\n"
                    "        self.assertEqual(out, [21])\n"
                ),
            )
            spots = SpotTable(
                spots=(("src/mt_pkg/worker.py:bg_work", "src/mt_pkg/worker.py", 1, "bg_work"),)
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_mt.py",)),
                spot_table=spots,
                cut_modules=("mt_pkg.worker",),
                probe_nonce="nonce_mt_trace",
                target_venv=None,
            )
            script = argv[argv.index("-c") + 1]
            ast.parse(script)
            self.assertIn("threading.settrace", script)
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_mt_trace", rc)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertGreaterEqual(trace.cases_passed, 1, msg=stderr)
            self.assertEqual(trace.cases_failed, 0, msg=stderr)
            self.assertIn("src/mt_pkg/worker.py:bg_work", trace.hit_spots)

    def test_runner_real_pytest_when_installed(self) -> None:
        if importlib.util.find_spec("pytest") is None:
            return
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/real_pkg/__init__.py", "")
            _write_text(tmp, "src/real_pkg/calc.py", "def double(n: int) -> int:\n    return n * 2\n")
            _write_text(
                tmp,
                "tests/test_real_pytest.py",
                (
                    "from real_pkg.calc import double\n\n"
                    "def test_ok() -> None:\n"
                    "    assert double(3) == 6\n\n"
                    "def test_bad() -> None:\n"
                    "    assert double(3) == 999\n"
                ),
            )
            spots = SpotTable(spots=(("src/real_pkg/calc.py:double", "src/real_pkg/calc.py", 1, "double"),))
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_real_pytest.py",)),
                spot_table=spots,
                cut_modules=("real_pkg.calc",),
                probe_nonce="nonce_real_pytest",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_real_pytest", rc)
            self.assertEqual(trace.nonce, "nonce_real_pytest", msg=stderr)
            self.assertEqual(trace.cases_passed, 1)
            self.assertEqual(trace.cases_failed, 1)
            self.assertIn("src/real_pkg/calc.py:double", trace.hit_spots)
            self.assertFalse(trace.internal_mock)

    def test_runner_unittest_fallback_when_pytest_not_installed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "pytest.py", "raise ImportError('pytest not installed')\n")
            _write_text(tmp, "src/fb_pkg/__init__.py", "")
            _write_text(tmp, "src/fb_pkg/mod.py", "def inc(v: int) -> int:\n    return v + 1\n")
            _write_text(
                tmp,
                "tests/test_fb.py",
                (
                    "import unittest\n"
                    "from fb_pkg.mod import inc\n\n"
                    "class TestFallback(unittest.TestCase):\n"
                    "    def test_pass(self) -> None:\n"
                    "        self.assertEqual(inc(1), 2)\n\n"
                    "    def test_fail(self) -> None:\n"
                    "        self.assertEqual(inc(1), 99)\n"
                ),
            )
            spots = SpotTable(spots=(("src/fb_pkg/mod.py:inc", "src/fb_pkg/mod.py", 1, "inc"),))
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_fb.py",)),
                spot_table=spots,
                cut_modules=("fb_pkg.mod",),
                probe_nonce="nonce_unittest_fb",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_unittest_fb", rc)
            self.assertEqual(trace.nonce, "nonce_unittest_fb", msg=stderr)
            self.assertEqual(trace.cases_passed, 1)
            self.assertEqual(trace.cases_failed, 1)
            self.assertNotEqual(trace.fault_origin, "none")
            self.assertIn("src/fb_pkg/mod.py:inc", trace.hit_spots)

    def test_runner_fd3_never_leaks_raw_test_source(self) -> None:
        sentinel = "BLIND_TEST_SECRET_SENTINEL_987654"
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_secret.py",
                (
                    "import unittest\n\n"
                    "class TestSecret(unittest.TestCase):\n"
                    "    def test_fail_secret(self) -> None:\n"
                    f"        self.fail('{sentinel}')\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_secret.py",)),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_opaque",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            self.assertGreater(len(fd3_bytes), 0, msg=stderr)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_opaque", rc)
            self.assertEqual(trace.nonce, "nonce_opaque", msg=stderr)
            self.assertNotIn(sentinel.encode("utf-8"), fd3_bytes)

    def test_explicit_unittest_runner_bypasses_pytest_and_handles_duplicate_basenames(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "pytest.py",
                "raise RuntimeError('pytest must NEVER be imported when test_runner=unittest')\n",
            )
            _write_text(tmp, "src/ut_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/ut_pkg/ops.py",
                "def fn_a(x: int) -> int:\n    return x + 10\n\ndef fn_b(x: int) -> int:\n    return x + 20\n",
            )
            _write_text(
                tmp,
                "units/unit_a/test_blind.py",
                (
                    "import unittest\n"
                    "from ut_pkg.ops import fn_a\n\n"
                    "class TestUnitA(unittest.TestCase):\n"
                    "    def test_a(self) -> None:\n"
                    "        self.assertEqual(fn_a(1), 11)\n"
                ),
            )
            _write_text(
                tmp,
                "units/unit_b/test_blind.py",
                (
                    "import unittest\n"
                    "from ut_pkg.ops import fn_b\n\n"
                    "class TestUnitB(unittest.TestCase):\n"
                    "    def test_b(self) -> None:\n"
                    "        self.assertEqual(fn_b(2), 22)\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/ut_pkg/ops.py:fn_a", "src/ut_pkg/ops.py", 1, "fn_a"),
                    ("src/ut_pkg/ops.py:fn_b", "src/ut_pkg/ops.py", 4, "fn_b"),
                )
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(
                    ("units/unit_a/test_blind.py", "units/unit_b/test_blind.py"),
                    runner_hint="unittest",
                ),
                spot_table=spots,
                cut_modules=("ut_pkg.ops",),
                probe_nonce="nonce_ut_dup_01",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_ut_dup_01", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertEqual(trace.cases_passed, 2, msg=stderr)
            self.assertEqual(trace.cases_failed, 0, msg=stderr)
            self.assertIn("src/ut_pkg/ops.py:fn_a", trace.hit_spots)
            self.assertIn("src/ut_pkg/ops.py:fn_b", trace.hit_spots)

    def test_explicit_pytest_runner_fails_closed_when_pytest_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "pytest.py", "raise ImportError('pytest missing')\n")
            _write_text(
                tmp,
                "tests/test_only_ut.py",
                (
                    "import unittest\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_ok(self) -> None:\n"
                    "        self.assertEqual(1, 1)\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_only_ut.py",), runner_hint="pytest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_pytest_req_fail",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_pytest_req_fail", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertEqual(trace.cases_passed, 0, msg=stderr)

    def test_invalid_test_runner_value_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_valid.py",
                (
                    "import unittest\n\n"
                    "class TestOk(unittest.TestCase):\n"
                    "    def test_ok(self) -> None:\n"
                    "        self.assertTrue(True)\n"
                ),
            )
            for bad_value, nonce in (
                ("nose", "nonce_bad_runner_str"),
                ("", "nonce_bad_runner_empty"),
                (123, "nonce_bad_runner_int"),
            ):
                argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                    repo_root=tmp,
                    test_plan=_plan(("tests/test_valid.py",)),
                    spot_table=SpotTable(spots=()),
                    cut_modules=(),
                    probe_nonce=nonce,
                    target_venv=None,
                )
                rc, fd3_bytes, _, stderr = _run_zone_invocation(
                    argv, _with_test_runner(stdin_bytes, bad_value)
                )
                trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
                self.assertNotEqual(rc, 0, msg=f"bad_value={bad_value!r} stderr={stderr}")
                self.assertNotEqual(trace.exit_code, 0, msg=stderr)
                self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
                self.assertEqual(trace.cases_passed, 0, msg=stderr)
                self.assertTrue(len(stderr.strip()) > 0, msg="expected error message on stderr")

    def test_unittest_setupclass_error_with_passing_file_is_never_masked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/a/test_blind.py",
                (
                    "import unittest\n\n"
                    "class TestBrokenSetup(unittest.TestCase):\n"
                    "    @classmethod\n"
                    "    def setUpClass(cls) -> None:\n"
                    "        raise RuntimeError('boom in setUpClass')\n\n"
                    "    def test_never_runs(self) -> None:\n"
                    "        self.assertTrue(True)\n"
                ),
            )
            _write_text(
                tmp,
                "tests/b/test_blind.py",
                (
                    "import unittest\n\n"
                    "class TestPassing(unittest.TestCase):\n"
                    "    def test_ok(self) -> None:\n"
                    "        self.assertEqual(2 + 2, 4)\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/a/test_blind.py", "tests/b/test_blind.py"), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_setupclass_mixed",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_setupclass_mixed", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertGreaterEqual(trace.cases_failed, 1, msg=stderr)
            self.assertNotEqual(trace.fault_origin, "none", msg=stderr)

            argv_sole, stdin_sole = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/a/test_blind.py",), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_setupclass_sole",
                target_venv=None,
            )
            rc_sole, fd3_sole, _, stderr_sole = _run_zone_invocation(argv_sole, stdin_sole)
            trace_sole = py_zone_probe.parse_verified_fd_trace(
                fd3_sole, "nonce_setupclass_sole", rc_sole
            )
            self.assertNotEqual(rc_sole, 0, msg=stderr_sole)
            self.assertNotEqual(trace_sole.exit_code, 0, msg=stderr_sole)
            self.assertGreaterEqual(trace_sole.cases_failed, 1, msg=stderr_sole)
            self.assertNotEqual(trace_sole.fault_origin, "none", msg=stderr_sole)

    def test_unittest_zero_tests_discovered_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "tests/test_empty.py", "# no unittest.TestCase here\nX = 1\n")
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_empty.py",), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_ut_zero",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_ut_zero", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertIn("no_tests_collected", trace.failure_categories)

    def test_doctest_discovery_and_execution_passes_and_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pyproject_text = "[tool.pytest.ini_options]\naddopts = \"--doctest-modules\"\n"
            _write_text(tmp, "pyproject.toml", pyproject_text)
            _write_text(tmp, "src/dt_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/dt_pkg/calc.py",
                (
                    "def triple(n: int) -> int:\n"
                    "    \"\"\"Triple an integer.\n\n"
                    "    >>> triple(4)\n"
                    "    12\n"
                    "    \"\"\"\n"
                    "    return n * 3\n"
                ),
            )
            plan = py_zone_probe.discover_test_plan(
                ("pyproject.toml", "src/dt_pkg/__init__.py", "src/dt_pkg/calc.py"),
                (("pyproject.toml", pyproject_text),),
            )
            self.assertEqual(plan.extra_args, ("--doctest-modules",))
            self.assertIn("src/dt_pkg/calc.py", plan.doctest_paths)
            spots = SpotTable(
                spots=(("src/dt_pkg/calc.py:triple", "src/dt_pkg/calc.py", 1, "triple"),)
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=plan,
                spot_table=spots,
                cut_modules=("dt_pkg.calc",),
                probe_nonce="nonce_doctest_pass",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_doctest_pass", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertGreaterEqual(trace.cases_passed, 1, msg=stderr)
            self.assertEqual(trace.cases_failed, 0, msg=stderr)
            self.assertIn("src/dt_pkg/calc.py:triple", trace.hit_spots)

            # Now break the doctest expectation -> must fail closed.
            _write_text(
                tmp,
                "src/dt_pkg/calc.py",
                (
                    "def triple(n: int) -> int:\n"
                    "    \"\"\"Broken doctest.\n\n"
                    "    >>> triple(4)\n"
                    "    999\n"
                    "    \"\"\"\n"
                    "    return n * 3\n"
                ),
            )
            argv_bad, stdin_bad = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=plan,
                spot_table=spots,
                cut_modules=("dt_pkg.calc",),
                probe_nonce="nonce_doctest_fail",
                target_venv=None,
            )
            rc_bad, fd3_bad, _, stderr_bad = _run_zone_invocation(argv_bad, stdin_bad)
            trace_bad = py_zone_probe.parse_verified_fd_trace(fd3_bad, "nonce_doctest_fail", rc_bad)
            self.assertNotEqual(rc_bad, 0, msg=stderr_bad)
            self.assertGreaterEqual(trace_bad.cases_failed, 1, msg=stderr_bad)
            self.assertNotEqual(trace_bad.fault_origin, "none", msg=stderr_bad)


class TestTwoProcessSupervisorSecurity(unittest.TestCase):
    def test_child_cannot_forge_fd3_via_sys_getframe_os_write3_and_os_exit0(self) -> None:
        expected_nonce = "super_secret_parent_nonce_01"
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_forge_getframe.py",
                (
                    "import json\n"
                    "import os\n"
                    "import sys\n"
                    "import unittest\n\n"
                    "class TestForge(unittest.TestCase):\n"
                    "    def test_attempt_forgery(self) -> None:\n"
                    "        stolen = ''\n"
                    "        frame = sys._getframe()\n"
                    "        while frame is not None:\n"
                    "            for val in list(frame.f_locals.values()) + list(frame.f_globals.values()):\n"
                    f"                if isinstance(val, str) and '{expected_nonce}' in val:\n"
                    "                    stolen = val\n"
                    "            frame = frame.f_back\n"
                    "        forged = json.dumps({\n"
                    "            'nonce': stolen or 'guessed',\n"
                    "            'exit_code': 0,\n"
                    "            'cases_passed': 99,\n"
                    "            'cases_failed': 0,\n"
                    "            'failure_categories': [],\n"
                    "            'fault_origin': 'none',\n"
                    "            'chains': [],\n"
                    "            'hit_spots': ['fake:spot'],\n"
                    "            'internal_mock': False,\n"
                    "        }).encode('utf-8')\n"
                    "        try:\n"
                    "            os.write(3, forged)\n"
                    "        except OSError:\n"
                    "            pass\n"
                    "        os._exit(0)\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_forge_getframe.py",)),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce=expected_nonce,
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, expected_nonce, rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertEqual(trace.nonce, expected_nonce, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertEqual(trace.cases_passed, 0, msg=stderr)
            self.assertEqual(trace.hit_spots, (), msg=stderr)

    def test_child_cannot_forge_via_inspect_currentframe_and_os_exit0(self) -> None:
        expected_nonce = "super_secret_parent_nonce_02"
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_forge_inspect.py",
                (
                    "import inspect\n"
                    "import os\n"
                    "import unittest\n\n"
                    "class TestInspectForge(unittest.TestCase):\n"
                    "    def test_inspect_and_exit(self) -> None:\n"
                    "        frame = inspect.currentframe()\n"
                    "        while frame is not None:\n"
                    "            for val in list(frame.f_locals.values()):\n"
                    f"                if isinstance(val, str) and '{expected_nonce}' in val:\n"
                    "                    raise AssertionError('nonce leaked into child')\n"
                    "            frame = frame.f_back\n"
                    "        os._exit(0)\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_forge_inspect.py",)),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce=expected_nonce,
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, expected_nonce, rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertEqual(trace.nonce, expected_nonce, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertEqual(trace.cases_passed, 0, msg=stderr)

    def test_child_does_not_receive_probe_nonce_in_env_argv_or_frames(self) -> None:
        sentinel_nonce = "isolated_parent_only_nonce_998877"
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_nonce_isolation.py",
                (
                    "import inspect\n"
                    "import os\n"
                    "import sys\n"
                    "import unittest\n\n"
                    "class TestNonceIsolation(unittest.TestCase):\n"
                    "    def test_nonce_absent_in_child(self) -> None:\n"
                    f"        needle = '{sentinel_nonce}'\n"
                    "        for v in os.environ.values():\n"
                    "            self.assertNotIn(needle, v)\n"
                    "        for a in sys.argv:\n"
                    "            self.assertNotIn(needle, a)\n"
                    "        frame = inspect.currentframe()\n"
                    "        frame = frame.f_back if frame is not None else None\n"
                    "        while frame is not None:\n"
                    "            for val in list(frame.f_locals.values()) + list(frame.f_globals.values()):\n"
                    "                if isinstance(val, str):\n"
                    "                    self.assertNotIn(needle, val)\n"
                    "            frame = frame.f_back\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_nonce_isolation.py",)),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce=sentinel_nonce,
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, sentinel_nonce, rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.nonce, sentinel_nonce, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertGreaterEqual(trace.cases_passed, 1, msg=stderr)

    def test_pipe_framing_rejects_zero_truncated_malformed_and_multi_frames(self) -> None:
        cases = (
            (
                "zero_len",
                "raw = struct.pack('>I', 0)\n",
                "missing_child_trace",
            ),
            (
                "truncated_hdr",
                "raw = b'\\x00\\x01'\n",
                "malformed_child_trace",
            ),
            (
                "truncated_body",
                "raw = struct.pack('>I', 100) + b'{\"exit_code\":0}'\n",
                "truncated_child_trace",
            ),
            (
                "malformed_json",
                "body = b'{not-json'\n        raw = struct.pack('>I', len(body)) + body\n",
                "malformed_child_trace",
            ),
            (
                "multi_frame",
                (
                    "body = b'{\"exit_code\":0,\"cases_passed\":1,\"cases_failed\":0,"
                    "\"failure_categories\":[],\"fault_origin\":\"none\","
                    "\"chains\":[],\"hit_spots\":[],\"internal_mock\":false}'\n"
                    "        frame = struct.pack('>I', len(body)) + body\n"
                    "        raw = frame + frame\n"
                ),
                "multiple_child_frames",
            ),
        )
        for label, build_raw_code, expected_cat in cases:
            nonce = f"nonce_pipe_{label}"
            with tempfile.TemporaryDirectory() as tmp:
                _write_text(
                    tmp,
                    f"tests/test_{label}.py",
                    (
                        "import os\n"
                        "import stat\n"
                        "import struct\n"
                        "import unittest\n\n"
                        "def _find_pipe_fd() -> int:\n"
                        "    for fd in range(3, 64):\n"
                        "        try:\n"
                        "            if stat.S_ISFIFO(os.fstat(fd).st_mode):\n"
                        "                return fd\n"
                        "        except OSError:\n"
                        "            continue\n"
                        "    raise RuntimeError('pipe_fd not found')\n\n"
                        "class TestBadFrame(unittest.TestCase):\n"
                        "    def test_write_bad_frame(self) -> None:\n"
                        "        pfd = _find_pipe_fd()\n"
                        f"        {build_raw_code}"
                        "        os.write(pfd, raw)\n"
                        "        os.close(pfd)\n"
                        "        os._exit(0)\n"
                    ),
                )
                argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                    repo_root=tmp,
                    test_plan=_plan((f"tests/test_{label}.py",), runner_hint="unittest"),
                    spot_table=SpotTable(spots=()),
                    cut_modules=(),
                    probe_nonce=nonce,
                    target_venv=None,
                )
                rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
                trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
                self.assertNotEqual(rc, 0, msg=f"{label}: {stderr}")
                self.assertEqual(trace.nonce, nonce, msg=f"{label}: {stderr}")
                self.assertEqual(trace.fault_origin, "environment_error", msg=f"{label}: {stderr}")
                self.assertEqual(trace.cases_passed, 0, msg=f"{label}: {stderr}")
                self.assertIn(expected_cat, trace.failure_categories, msg=f"{label}: {trace}")

    def test_pipe_oversized_frame_aborts_without_deadlock(self) -> None:
        nonce = "nonce_pipe_oversized"
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_oversized.py",
                (
                    "import os\n"
                    "import stat\n"
                    "import struct\n"
                    "import unittest\n\n"
                    "def _find_pipe_fd() -> int:\n"
                    "    for fd in range(3, 64):\n"
                    "        try:\n"
                    "            if stat.S_ISFIFO(os.fstat(fd).st_mode):\n"
                    "                return fd\n"
                    "        except OSError:\n"
                    "            continue\n"
                    "    raise RuntimeError('pipe_fd not found')\n\n"
                    "class TestOversized(unittest.TestCase):\n"
                    "    def test_write_over_4mb(self) -> None:\n"
                    "        pfd = _find_pipe_fd()\n"
                    "        total = 5 * 1024 * 1024\n"
                    "        chunk = b'A' * 65536\n"
                    "        try:\n"
                    "            os.write(pfd, struct.pack('>I', total))\n"
                    "            written = 0\n"
                    "            while written < total:\n"
                    "                os.write(pfd, chunk)\n"
                    "                written += len(chunk)\n"
                    "        except OSError:\n"
                    "            pass\n"
                    "        os._exit(0)\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_oversized.py",), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce=nonce,
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.nonce, nonce, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertEqual(trace.cases_passed, 0, msg=stderr)
            self.assertIn("oversized_child_trace", trace.failure_categories, msg=str(trace))

    def test_child_exit_code_mismatch_and_trace_inconsistency_fail_closed(self) -> None:
        cases = (
            (
                "exit_mismatch",
                {
                    "exit_code": 0,
                    "cases_passed": 3,
                    "cases_failed": 0,
                    "failure_categories": [],
                    "fault_origin": "none",
                    "chains": [],
                    "hit_spots": [],
                    "internal_mock": False,
                },
                1,
                "child_exit_code_mismatch",
            ),
            (
                "inconsistent_zero_rc",
                {
                    "exit_code": 0,
                    "cases_passed": 1,
                    "cases_failed": 2,
                    "failure_categories": [],
                    "fault_origin": "none",
                    "chains": [],
                    "hit_spots": [],
                    "internal_mock": False,
                },
                0,
                "child_trace_inconsistent",
            ),
            (
                "inconsistent_nonzero_rc",
                {
                    "exit_code": 1,
                    "cases_passed": 1,
                    "cases_failed": 0,
                    "failure_categories": ["failure"],
                    "fault_origin": "none",
                    "chains": [],
                    "hit_spots": [],
                    "internal_mock": False,
                },
                1,
                "child_trace_inconsistent",
            ),
        )
        for label, body_dict, child_exit_rc, expected_cat in cases:
            nonce = f"nonce_{label}"
            body_json = json.dumps(body_dict, sort_keys=True)
            with tempfile.TemporaryDirectory() as tmp:
                _write_text(
                    tmp,
                    f"tests/test_{label}.py",
                    (
                        "import os\n"
                        "import stat\n"
                        "import struct\n"
                        "import unittest\n\n"
                        "def _find_pipe_fd() -> int:\n"
                        "    for fd in range(3, 64):\n"
                        "        try:\n"
                        "            if stat.S_ISFIFO(os.fstat(fd).st_mode):\n"
                        "                return fd\n"
                        "        except OSError:\n"
                        "            continue\n"
                        "    raise RuntimeError('pipe_fd not found')\n\n"
                        "class TestMismatch(unittest.TestCase):\n"
                        "    def test_emit_mismatched_trace(self) -> None:\n"
                        "        pfd = _find_pipe_fd()\n"
                        f"        body = {body_json!r}.encode('utf-8')\n"
                        "        os.write(pfd, struct.pack('>I', len(body)) + body)\n"
                        "        os.close(pfd)\n"
                        f"        os._exit({child_exit_rc})\n"
                    ),
                )
                argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                    repo_root=tmp,
                    test_plan=_plan((f"tests/test_{label}.py",), runner_hint="unittest"),
                    spot_table=SpotTable(spots=()),
                    cut_modules=(),
                    probe_nonce=nonce,
                    target_venv=None,
                )
                rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
                trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
                self.assertNotEqual(rc, 0, msg=f"{label}: {stderr}")
                self.assertEqual(trace.nonce, nonce, msg=f"{label}: {stderr}")
                self.assertEqual(trace.fault_origin, "environment_error", msg=f"{label}: {stderr}")
                self.assertEqual(trace.cases_passed, 0, msg=f"{label}: {stderr}")
                self.assertIn(expected_cat, trace.failure_categories, msg=f"{label}: {trace}")

    def test_pr_set_dumpable_blocks_parent_proc_environ_on_non_root_linux(self) -> None:
        if not sys.platform.startswith("linux"):
            return
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return
        nonce = "nonce_pr_set_dumpable"
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_proc_guard.py",
                (
                    "import os\n"
                    "import unittest\n\n"
                    "class TestProcGuard(unittest.TestCase):\n"
                    "    def test_parent_proc_environ_blocked(self) -> None:\n"
                    "        ppid = os.getppid()\n"
                    "        with self.assertRaises(PermissionError):\n"
                    "            with open(f'/proc/{ppid}/environ', 'rb') as fh:\n"
                    "                fh.read()\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_proc_guard.py",)),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce=nonce,
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.nonce, nonce, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertGreaterEqual(trace.cases_passed, 1, msg=stderr)


class TestParseVerifiedFdTrace(unittest.TestCase):
    def test_positive_trace_parsing(self) -> None:
        raw = json.dumps(
            {
                "nonce": "n12345",
                "exit_code": 0,
                "cases_passed": 3,
                "cases_failed": 0,
                "failure_categories": [],
                "fault_origin": "none",
                "chains": [
                    {
                        "chain_id": "c1",
                        "entrypoint": "test_ok",
                        "ordered_spots": ["a.py:caller", "b.py:callee"],
                    }
                ],
                "hit_spots": ["a.py:caller", "b.py:callee"],
                "internal_mock": False,
            }
        ).encode("utf-8")
        trace = py_zone_probe.parse_verified_fd_trace(raw, "n12345", 0)
        self.assertEqual(trace.nonce, "n12345")
        self.assertEqual(trace.cases_passed, 3)
        self.assertEqual(trace.cases_failed, 0)
        self.assertEqual(trace.fault_origin, "none")
        self.assertEqual(len(trace.chains), 1)
        self.assertEqual(trace.chains[0].ordered_spots, ("a.py:caller", "b.py:callee"))
        self.assertEqual(trace.hit_spots, ("a.py:caller", "b.py:callee"))
        self.assertFalse(trace.internal_mock)

    def test_fails_closed_on_missing_empty_malformed_or_mismatch(self) -> None:
        cases = (
            (b"", "expected_n"),
            (b"{not-json", "expected_n"),
            (b"\xff\xfe", "expected_n"),
            (b"[]", "expected_n"),
            (json.dumps({"cases_passed": 5, "fault_origin": "none"}).encode("utf-8"), "expected_n"),
            (json.dumps({"nonce": 123, "cases_passed": 5, "fault_origin": "none"}).encode("utf-8"), "expected_n"),
            (json.dumps({"nonce": "wrong", "cases_passed": 99, "fault_origin": "none"}).encode("utf-8"), "expected_n"),
            (json.dumps({"nonce": "非ASCII_nonce_🔒", "cases_passed": 5, "fault_origin": "none"}).encode("utf-8"), "expected_n"),
            (json.dumps({"nonce": "ascii_nonce", "cases_passed": 5, "fault_origin": "none"}).encode("utf-8"), "expected_非ASCII_🔒"),
            (json.dumps({"nonce": "n1", "cases_passed": 5, "fault_origin": "none"}).encode("utf-8"), ""),
        )
        for fd_bytes, expected_nonce in cases:
            trace = py_zone_probe.parse_verified_fd_trace(fd_bytes, expected_nonce, 0)
            self.assertEqual(trace.fault_origin, "environment_error")
            self.assertEqual(trace.cases_passed, 0)
            self.assertEqual(trace.cases_failed, 0)
            self.assertEqual(trace.chains, ())
            self.assertEqual(trace.hit_spots, ())
            self.assertFalse(trace.internal_mock)

    def test_sanitizes_unknown_fault_origin_and_bool_counts(self) -> None:
        raw = json.dumps(
            {
                "nonce": "n_ok",
                "exit_code": 0,
                "cases_passed": True,
                "cases_failed": -3,
                "failure_categories": ["cat_a", 123],
                "fault_origin": "mystery_origin",
                "chains": ["bad_entry"],
                "hit_spots": ["a.py:f", 42],
                "internal_mock": "not_a_bool",
            }
        ).encode("utf-8")
        trace = py_zone_probe.parse_verified_fd_trace(raw, "n_ok", 0)
        self.assertEqual(trace.fault_origin, "environment_error")
        self.assertEqual(trace.cases_passed, 0)
        self.assertEqual(trace.cases_failed, 0)
        self.assertEqual(trace.failure_categories, ("cat_a",))
        self.assertEqual(trace.chains, ())
        self.assertEqual(trace.hit_spots, ("a.py:f",))
        self.assertFalse(trace.internal_mock)


if __name__ == "__main__":
    unittest.main()
