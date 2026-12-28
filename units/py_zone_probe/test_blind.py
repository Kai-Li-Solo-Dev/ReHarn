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


def _patch_stdin_json(stdin_bytes: bytes, **updates: object) -> bytes:
    payload = json.loads(stdin_bytes.decode("utf-8"))
    for key, val in updates.items():
        payload[key] = val
    return json.dumps(payload, sort_keys=True).encode("utf-8")


def _run_zone_invocation(
    argv: tuple[str, ...],
    stdin_bytes: bytes,
    timeout: int = 30,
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
            timeout=timeout,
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
                    argv, _patch_stdin_json(stdin_bytes, test_runner=bad_value)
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


class TestQualifiedRuntimeMatchingP2(unittest.TestCase):
    def test_class_methods_and_nested_functions_do_not_collide(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/q_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/q_pkg/mod.py",
                (
                    "class Alpha:\n"
                    "    def run(self) -> int:\n"
                    "        def inner() -> int:\n"
                    "            return 10\n"
                    "        return inner()\n\n"
                    "class Beta:\n"
                    "    def run(self) -> int:\n"
                    "        return 20\n\n"
                    "def run() -> int:\n"
                    "    return 30\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_qual.py",
                (
                    "import unittest\n"
                    "from q_pkg.mod import Alpha\n\n"
                    "class TestQual(unittest.TestCase):\n"
                    "    def test_only_alpha(self) -> None:\n"
                    "        self.assertEqual(Alpha().run(), 10)\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/q_pkg/mod.py:Alpha.run", "src/q_pkg/mod.py", 2, "Alpha.run"),
                    (
                        "src/q_pkg/mod.py:Alpha.run.<locals>.inner",
                        "src/q_pkg/mod.py",
                        3,
                        "Alpha.run.<locals>.inner",
                    ),
                    ("src/q_pkg/mod.py:Beta.run", "src/q_pkg/mod.py", 8, "Beta.run"),
                    ("src/q_pkg/mod.py:run", "src/q_pkg/mod.py", 11, "run"),
                )
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_qual.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("q_pkg.mod",),
                probe_nonce="nonce_p2_qual",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p2_qual", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertIn("src/q_pkg/mod.py:Alpha.run", trace.hit_spots)
            self.assertIn("src/q_pkg/mod.py:Alpha.run.<locals>.inner", trace.hit_spots)
            self.assertNotIn("src/q_pkg/mod.py:Beta.run", trace.hit_spots)
            self.assertNotIn("src/q_pkg/mod.py:run", trace.hit_spots)

    def test_property_getter_setter_deleter_and_conditional_defs_match_by_first_lineno(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/prop_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/prop_pkg/box.py",
                (
                    "FLAG = True\n"
                    "if FLAG:\n"
                    "    def pick() -> int:\n"
                    "        return 1\n"
                    "else:\n"
                    "    def pick() -> int:\n"
                    "        return 2\n\n"
                    "class Box:\n"
                    "    def __init__(self, v: int) -> None:\n"
                    "        self._v = v\n"
                    "    @property\n"
                    "    def val(self) -> int:\n"
                    "        return self._v\n"
                    "    @val.setter\n"
                    "    def val(self, v: int) -> None:\n"
                    "        self._v = v\n"
                    "    @val.deleter\n"
                    "    def val(self) -> None:\n"
                    "        self._v = 0\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_prop_partial.py",
                (
                    "import unittest\n"
                    "from prop_pkg.box import Box, pick\n\n"
                    "class TestPropPartial(unittest.TestCase):\n"
                    "    def test_get_set_only(self) -> None:\n"
                    "        b = Box(3)\n"
                    "        b.val = 9\n"
                    "        self.assertEqual(b.val + pick(), 10)\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_prop_all.py",
                (
                    "import unittest\n"
                    "from prop_pkg.box import Box, pick\n\n"
                    "class TestPropAll(unittest.TestCase):\n"
                    "    def test_get_set_del(self) -> None:\n"
                    "        b = Box(3)\n"
                    "        b.val = 9\n"
                    "        self.assertEqual(b.val + pick(), 10)\n"
                    "        del b.val\n"
                    "        self.assertEqual(b.val, 0)\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/prop_pkg/box.py:pick:L3", "src/prop_pkg/box.py", 3, "pick"),
                    ("src/prop_pkg/box.py:pick:L6", "src/prop_pkg/box.py", 6, "pick"),
                    ("src/prop_pkg/box.py:Box.__init__", "src/prop_pkg/box.py", 10, "Box.__init__"),
                    ("src/prop_pkg/box.py:Box.val:L12", "src/prop_pkg/box.py", 12, "Box.val"),
                    ("src/prop_pkg/box.py:Box.val:L15", "src/prop_pkg/box.py", 15, "Box.val"),
                    ("src/prop_pkg/box.py:Box.val:L18", "src/prop_pkg/box.py", 18, "Box.val"),
                )
            )
            argv1, stdin1 = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_prop_partial.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("prop_pkg.box",),
                probe_nonce="nonce_prop_partial",
                target_venv=None,
            )
            rc1, fd3_1, _, stderr1 = _run_zone_invocation(argv1, stdin1)
            trace1 = py_zone_probe.parse_verified_fd_trace(fd3_1, "nonce_prop_partial", rc1)
            self.assertEqual(rc1, 0, msg=stderr1)
            self.assertIn("src/prop_pkg/box.py:pick:L3", trace1.hit_spots)
            self.assertNotIn("src/prop_pkg/box.py:pick:L6", trace1.hit_spots)
            self.assertIn("src/prop_pkg/box.py:Box.val:L12", trace1.hit_spots)
            self.assertIn("src/prop_pkg/box.py:Box.val:L15", trace1.hit_spots)
            self.assertNotIn("src/prop_pkg/box.py:Box.val:L18", trace1.hit_spots)

            argv2, stdin2 = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_prop_all.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("prop_pkg.box",),
                probe_nonce="nonce_prop_all",
                target_venv=None,
            )
            rc2, fd3_2, _, stderr2 = _run_zone_invocation(argv2, stdin2)
            trace2 = py_zone_probe.parse_verified_fd_trace(fd3_2, "nonce_prop_all", rc2)
            self.assertEqual(rc2, 0, msg=stderr2)
            self.assertIn("src/prop_pkg/box.py:Box.val:L12", trace2.hit_spots)
            self.assertIn("src/prop_pkg/box.py:Box.val:L15", trace2.hit_spots)
            self.assertIn("src/prop_pkg/box.py:Box.val:L18", trace2.hit_spots)


class TestCompactTracingAndCompactionP1(unittest.TestCase):
    def test_alternating_loop_dedup_in_full_chains_and_tiny_compact_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/loop_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/loop_pkg/alt.py",
                (
                    "def ping(n: int) -> int:\n"
                    "    return n + 1\n\n"
                    "def pong(n: int) -> int:\n"
                    "    return n + 2\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_alt.py",
                (
                    "import unittest\n"
                    "from loop_pkg.alt import ping, pong\n\n"
                    "class TestAlt(unittest.TestCase):\n"
                    "    def test_alternating_calls(self) -> None:\n"
                    "        total = 0\n"
                    "        for i in range(2000):\n"
                    "            total += ping(i) + pong(i)\n"
                    "        self.assertGreater(total, 0)\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/loop_pkg/alt.py:ping", "src/loop_pkg/alt.py", 1, "ping"),
                    ("src/loop_pkg/alt.py:pong", "src/loop_pkg/alt.py", 4, "pong"),
                )
            )
            argv_full, stdin_full = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_alt.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("loop_pkg.alt",),
                probe_nonce="nonce_p1_full",
                target_venv=None,
            )
            rc_f, fd3_f, _, stderr_f = _run_zone_invocation(argv_full, stdin_full)
            trace_f = py_zone_probe.parse_verified_fd_trace(fd3_f, "nonce_p1_full", rc_f)
            self.assertEqual(rc_f, 0, msg=stderr_f)
            self.assertEqual(len(trace_f.chains), 1)
            self.assertEqual(
                trace_f.chains[0].ordered_spots,
                ("src/loop_pkg/alt.py:ping", "src/loop_pkg/alt.py:pong"),
            )
            self.assertLess(len(fd3_f), 4096)

            argv_cmp, stdin_cmp = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_alt.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("loop_pkg.alt",),
                probe_nonce="nonce_p1_compact",
                target_venv=None,
            )
            stdin_cmp = _patch_stdin_json(stdin_cmp, trace_mode="compact_hits")
            rc_c, fd3_c, _, stderr_c = _run_zone_invocation(argv_cmp, stdin_cmp)
            trace_c = py_zone_probe.parse_verified_fd_trace(fd3_c, "nonce_p1_compact", rc_c)
            self.assertEqual(rc_c, 0, msg=stderr_c)
            self.assertEqual(trace_c.fault_origin, "none", msg=stderr_c)
            self.assertEqual(
                set(trace_c.hit_spots),
                {"src/loop_pkg/alt.py:ping", "src/loop_pkg/alt.py:pong"},
            )
            self.assertEqual(len(trace_c.chains), 1)
            self.assertLess(len(fd3_c), 4096)

    def test_compact_hits_keys_seen_codes_by_filename_for_identical_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            identical_body = "def compute(x: int) -> int:\n    return x + 1\n"
            _write_text(tmp, "src/dup_a.py", identical_body)
            _write_text(tmp, "src/dup_b.py", identical_body)
            _write_text(
                tmp,
                "tests/test_two_files.py",
                (
                    "import unittest\n"
                    "import dup_a\n"
                    "import dup_b\n\n"
                    "class TestTwoFiles(unittest.TestCase):\n"
                    "    def test_both_identical_bodies_recorded(self) -> None:\n"
                    "        self.assertEqual(dup_a.compute(1), 2)\n"
                    "        self.assertEqual(dup_b.compute(2), 3)\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/dup_a.py:compute", "src/dup_a.py", 1, "compute"),
                    ("src/dup_b.py:compute", "src/dup_b.py", 1, "compute"),
                )
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_two_files.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("dup_a", "dup_b"),
                probe_nonce="nonce_p1_two_files",
                target_venv=None,
            )
            stdin_bytes = _patch_stdin_json(stdin_bytes, trace_mode="compact_hits")
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p1_two_files", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertIn("src/dup_a.py:compute", trace.hit_spots)
            self.assertIn("src/dup_b.py:compute", trace.hit_spots)

    def test_invalid_trace_mode_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_ok.py",
                "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(True)\n",
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_ok.py",), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_bad_mode",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(
                argv, _patch_stdin_json(stdin_bytes, trace_mode="unknown_mode")
            )
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_bad_mode", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertIn("invalid_trace_mode", trace.failure_categories)

    def test_over_4mb_chains_compacts_gracefully_preserving_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/big_pkg/__init__.py", "")
            _write_text(tmp, "src/big_pkg/fn.py", "def hit_me() -> int:\n    return 1\n")
            _write_text(
                tmp,
                "tests/test_big.py",
                (
                    "import unittest\n"
                    "from big_pkg.fn import hit_me\n\n"
                    "class TestBig(unittest.TestCase):\n"
                    "    pass\n\n"
                    "def _make_case():\n"
                    "    def _case(self):\n"
                    "        self.assertEqual(hit_me(), 1)\n"
                    "    return _case\n\n"
                    "for _i in range(520):\n"
                    "    _name = 'test_' + ('x' * 8500) + f'_{_i}'\n"
                    "    setattr(TestBig, _name, _make_case())\n"
                ),
            )
            spots = SpotTable(spots=(("src/big_pkg/fn.py:hit_me", "src/big_pkg/fn.py", 1, "hit_me"),))
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_big.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("big_pkg.fn",),
                probe_nonce="nonce_p1_compact_4mb",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p1_compact_4mb", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertEqual(trace.cases_passed, 520, msg=stderr)
            self.assertIn("chains_truncated", trace.failure_categories)
            self.assertIn("src/big_pkg/fn.py:hit_me", trace.hit_spots)
            self.assertEqual(len(trace.chains), 1)
            self.assertIn("src/big_pkg/fn.py:hit_me", trace.chains[0].ordered_spots)

    def test_supervisor_rejects_out_of_range_and_non_int_spot_indices(self) -> None:
        spots = SpotTable(spots=(("src/s.py:f", "src/s.py", 1, "f"),))
        bad_payloads = (
            ("oob_pos", {"hit_spots": [5], "chains": []}),
            ("oob_neg", {"hit_spots": [-1], "chains": []}),
            ("str_idx", {"hit_spots": ["src/s.py:f"], "chains": []}),
            ("bool_idx", {"hit_spots": [True], "chains": []}),
            (
                "chain_oob",
                {
                    "hit_spots": [0],
                    "chains": [{"chain_id": "c0", "entrypoint": "t", "ordered_spots": [2]}],
                },
            ),
        )
        for label, extra in bad_payloads:
            nonce = f"nonce_idx_{label}"
            body = {
                "exit_code": 0,
                "cases_passed": 1,
                "cases_failed": 0,
                "failure_categories": [],
                "fault_origin": "none",
                "internal_mock": False,
            }
            body.update(extra)
            body_json = json.dumps(body, sort_keys=True)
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
                        "class TestBadIdx(unittest.TestCase):\n"
                        "    def test_bad_idx(self) -> None:\n"
                        "        pfd = _find_pipe_fd()\n"
                        f"        raw = {body_json!r}.encode('utf-8')\n"
                        "        os.write(pfd, struct.pack('>I', len(raw)) + raw)\n"
                        "        os.close(pfd)\n"
                        "        os._exit(0)\n"
                    ),
                )
                argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                    repo_root=tmp,
                    test_plan=_plan((f"tests/test_{label}.py",), runner_hint="unittest"),
                    spot_table=spots,
                    cut_modules=(),
                    probe_nonce=nonce,
                    target_venv=None,
                )
                rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
                trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
                self.assertNotEqual(rc, 0, msg=f"{label}: {stderr}")
                self.assertEqual(trace.fault_origin, "environment_error", msg=f"{label}: {trace}")
                self.assertIn("malformed_child_trace", trace.failure_categories, msg=f"{label}: {trace}")


class TestSupervisorDeadlineTimeoutP7(unittest.TestCase):
    def test_deadline_flushes_partial_hits_on_sigterm_with_exit_124(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/t_pkg/__init__.py", "")
            _write_text(
                tmp,
                "src/t_pkg/slow.py",
                (
                    "import time\n\n"
                    "def fast_hit() -> int:\n"
                    "    return 42\n\n"
                    "def hang_forever() -> None:\n"
                    "    time.sleep(15)\n"
                ),
            )
            _write_text(
                tmp,
                "tests/test_timeout.py",
                (
                    "import unittest\n"
                    "from t_pkg.slow import fast_hit, hang_forever\n\n"
                    "class TestTimeout(unittest.TestCase):\n"
                    "    def test_partial_then_hang(self) -> None:\n"
                    "        self.assertEqual(fast_hit(), 42)\n"
                    "        hang_forever()\n"
                ),
            )
            spots = SpotTable(
                spots=(
                    ("src/t_pkg/slow.py:fast_hit", "src/t_pkg/slow.py", 3, "fast_hit"),
                    ("src/t_pkg/slow.py:hang_forever", "src/t_pkg/slow.py", 6, "hang_forever"),
                )
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_timeout.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("t_pkg.slow",),
                probe_nonce="nonce_p7_soft",
                target_venv=None,
            )
            stdin_bytes = _patch_stdin_json(stdin_bytes, deadline_sec=1)
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes, timeout=15)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p7_soft", rc)
            self.assertEqual(rc, 124, msg=stderr)
            self.assertEqual(trace.exit_code, 124, msg=stderr)
            self.assertEqual(trace.nonce, "nonce_p7_soft", msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertIn("timeout", trace.failure_categories)
            self.assertIn("src/t_pkg/slow.py:fast_hit", trace.hit_spots)

    def test_deadline_sigkill_fallback_when_child_ignores_sigterm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_ign_sigterm.py",
                (
                    "import signal\n"
                    "import time\n"
                    "import unittest\n\n"
                    "class TestIgnoreTerm(unittest.TestCase):\n"
                    "    def test_ignore_and_sleep(self) -> None:\n"
                    "        signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                    "        time.sleep(15)\n"
                ),
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_ign_sigterm.py",), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_p7_kill",
                target_venv=None,
            )
            stdin_bytes = _patch_stdin_json(stdin_bytes, deadline_sec=1)
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes, timeout=15)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p7_kill", rc)
            self.assertEqual(rc, 124, msg=stderr)
            self.assertEqual(trace.exit_code, 124, msg=stderr)
            self.assertEqual(trace.nonce, "nonce_p7_kill", msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertIn("timeout", trace.failure_categories)
            self.assertEqual(trace.hit_spots, ())

    def test_invalid_deadline_sec_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_ok.py",
                "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(True)\n",
            )
            for bad_val, nonce in ((-1, "nonce_dl_neg"), (True, "nonce_dl_bool"), ("5", "nonce_dl_str")):
                argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                    repo_root=tmp,
                    test_plan=_plan(("tests/test_ok.py",), runner_hint="unittest"),
                    spot_table=SpotTable(spots=()),
                    cut_modules=(),
                    probe_nonce=nonce,
                    target_venv=None,
                )
                rc, fd3_bytes, _, stderr = _run_zone_invocation(
                    argv, _patch_stdin_json(stdin_bytes, deadline_sec=bad_val)
                )
                trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, nonce, rc)
                self.assertNotEqual(rc, 0, msg=f"{bad_val!r}: {stderr}")
                self.assertEqual(trace.fault_origin, "environment_error", msg=f"{bad_val!r}: {trace}")
                self.assertIn("invalid_deadline_sec", trace.failure_categories)

    def test_forked_child_sigterm_does_not_corrupt_parent_pipe(self) -> None:
        if not hasattr(os, "fork"):
            return
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/fk_pkg/__init__.py", "")
            _write_text(tmp, "src/fk_pkg/mod.py", "def after_fork() -> int:\n    return 7\n")
            _write_text(
                tmp,
                "tests/test_fork_sigterm.py",
                (
                    "import os\n"
                    "import signal\n"
                    "import time\n"
                    "import unittest\n"
                    "from fk_pkg.mod import after_fork\n\n"
                    "class TestForkSigterm(unittest.TestCase):\n"
                    "    def test_fork_and_terminate_child(self) -> None:\n"
                    "        pid = os.fork()\n"
                    "        if pid == 0:\n"
                    "            time.sleep(10)\n"
                    "            os._exit(0)\n"
                    "        time.sleep(0.05)\n"
                    "        os.kill(pid, signal.SIGTERM)\n"
                    "        os.waitpid(pid, 0)\n"
                    "        self.assertEqual(after_fork(), 7)\n"
                ),
            )
            spots = SpotTable(
                spots=(("src/fk_pkg/mod.py:after_fork", "src/fk_pkg/mod.py", 1, "after_fork"),)
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_fork_sigterm.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("fk_pkg.mod",),
                probe_nonce="nonce_p7_fork",
                target_venv=None,
            )
            stdin_bytes = _patch_stdin_json(stdin_bytes, deadline_sec=5)
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes, timeout=15)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p7_fork", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertEqual(trace.cases_passed, 1, msg=stderr)
            self.assertNotIn("multiple_child_frames", trace.failure_categories)
            self.assertNotIn("timeout", trace.failure_categories)
            self.assertIn("src/fk_pkg/mod.py:after_fork", trace.hit_spots)

    def test_grandchild_holding_open_fds_does_not_discard_complete_frame(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "src/gc_pkg/__init__.py", "")
            _write_text(tmp, "src/gc_pkg/mod.py", "def work() -> int:\n    return 99\n")
            _write_text(
                tmp,
                "tests/test_grandchild.py",
                (
                    "import subprocess\n"
                    "import sys\n"
                    "import unittest\n"
                    "from gc_pkg.mod import work\n\n"
                    "class TestGrandchild(unittest.TestCase):\n"
                    "    def test_spawn_fd_inheriting_grandchild(self) -> None:\n"
                    "        subprocess.Popen(\n"
                    "            [sys.executable, '-c', 'import time; time.sleep(3)'],\n"
                    "            close_fds=False,\n"
                    "        )\n"
                    "        self.assertEqual(work(), 99)\n"
                ),
            )
            spots = SpotTable(
                spots=(("src/gc_pkg/mod.py:work", "src/gc_pkg/mod.py", 1, "work"),)
            )
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_grandchild.py",), runner_hint="unittest"),
                spot_table=spots,
                cut_modules=("gc_pkg.mod",),
                probe_nonce="nonce_p7_grandchild",
                target_venv=None,
            )
            stdin_bytes = _patch_stdin_json(stdin_bytes, deadline_sec=2, grace_sec=0.5)
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes, timeout=15)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p7_grandchild", rc)
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "none", msg=stderr)
            self.assertEqual(trace.cases_passed, 1, msg=stderr)
            self.assertNotIn("timeout", trace.failure_categories)
            self.assertIn("src/gc_pkg/mod.py:work", trace.hit_spots)


class TestSandboxEnvErrorClassificationP8(unittest.TestCase):
    def test_unittest_classifies_missing_home_and_ro_fs_as_sandbox_env_error(self) -> None:
        cases = (
            ("home_err", "raise RuntimeError('Could not determine home directory')"),
            ("ro_fs", "raise OSError(30, 'Read-only file system')"),
        )
        for label, raise_stmt in cases:
            nonce = f"nonce_p8_ut_{label}"
            with tempfile.TemporaryDirectory() as tmp:
                _write_text(
                    tmp,
                    f"tests/test_{label}.py",
                    (
                        "import unittest\n\n"
                        "class TestEnvFail(unittest.TestCase):\n"
                        "    def test_boom(self) -> None:\n"
                        f"        {raise_stmt}\n"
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
                self.assertNotEqual(rc, 0, msg=stderr)
                self.assertEqual(trace.fault_origin, "environment_error", msg=f"{label}: {trace}")
                self.assertIn("sandbox_env_error", trace.failure_categories, msg=f"{label}: {trace}")

    def test_pytest_classifies_sandbox_env_error_and_preserves_normal_assertion_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "pytest.py",
                (
                    "class _Rep:\n"
                    "    def __init__(self, when, passed, failed, nodeid, longrepr):\n"
                    "        self.when = when\n"
                    "        self.passed = passed\n"
                    "        self.failed = failed\n"
                    "        self.skipped = False\n"
                    "        self.nodeid = nodeid\n"
                    "        self.longrepr = longrepr\n\n"
                    "def main(args, plugins=None):\n"
                    "    for plugin in (plugins or []):\n"
                    "        if hasattr(plugin, 'pytest_runtest_logreport'):\n"
                    "            plugin.pytest_runtest_logreport(\n"
                    "                _Rep('call', False, True, 't.py::test_env', 'RuntimeError: Could not determine home directory')\n"
                    "            )\n"
                    "    return 1\n"
                ),
            )
            _write_text(tmp, "tests/test_stub.py", "def test_x():\n    pass\n")
            argv, stdin_bytes = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_stub.py",), runner_hint="pytest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_p8_pytest",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(argv, stdin_bytes)
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_p8_pytest", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=str(trace))
            self.assertIn("sandbox_env_error", trace.failure_categories)

        with tempfile.TemporaryDirectory() as tmp:
            _write_text(
                tmp,
                "tests/test_normal_fail.py",
                (
                    "import unittest\n\n"
                    "class TestNormalFail(unittest.TestCase):\n"
                    "    def test_assert(self) -> None:\n"
                    "        self.assertEqual(1, 2)\n"
                ),
            )
            argv2, stdin2 = py_zone_probe.build_zone_probe_invocation(
                repo_root=tmp,
                test_plan=_plan(("tests/test_normal_fail.py",), runner_hint="unittest"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_p8_normal",
                target_venv=None,
            )
            rc2, fd3_2, _, stderr2 = _run_zone_invocation(argv2, stdin2)
            trace2 = py_zone_probe.parse_verified_fd_trace(fd3_2, "nonce_p8_normal", rc2)
            self.assertNotEqual(rc2, 0, msg=stderr2)
            self.assertEqual(trace2.fault_origin, "unit_under_test", msg=str(trace2))
            self.assertNotIn("sandbox_env_error", trace2.failure_categories)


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
                    "            'hit_spots': [],\n"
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
            ("zero_len", "raw = struct.pack('>I', 0)\n", "missing_child_trace"),
            ("truncated_hdr", "raw = b'\\x00\\x01'\n", "malformed_child_trace"),
            ("truncated_body", "raw = struct.pack('>I', 100) + b'{\"exit_code\":0}'\n", "truncated_child_trace"),
            ("malformed_json", "body = b'{not-json'\n        raw = struct.pack('>I', len(body)) + body\n", "malformed_child_trace"),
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
