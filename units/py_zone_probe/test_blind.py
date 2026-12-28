import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

from reharn.adapters.lang.python import py_zone_probe
from reharn.core.ir_core import SpotTable, TargetPolicy


def _default_policy() -> TargetPolicy:
    return TargetPolicy(
        lang="python",
        stdlib_only=True,
        forbid_inline_branch=True,
        default_max_cc=6,
        default_max_nesting=3,
        default_max_lines=25,
        allowed_third_party=(),
        require_load_purity=True,
    )


def _write_text(base_dir: str, rel_path: str, content: str) -> str:
    full_path = os.path.join(base_dir, rel_path)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return full_path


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


def _run_step(step: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    cmd = (sys.executable, *step[1:])
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
    )


def _create_wheel(wheel_path: str, entries: dict[str, str]) -> None:
    with zipfile.ZipFile(wheel_path, "w") as zf:
        for arcname, content in entries.items():
            zf.writestr(arcname, content)


class TestDiscoverLegacyTests(unittest.TestCase):
    def test_matches_real_python_tests_sorted_and_deduplicated(self) -> None:
        files = (
            "pkg/app.py",
            "tests/test_app.py",
            "tests/test_app.py",
            "tests/integration_test.py",
            "test_root.py",
            "pkg/sub/feature_test.py",
        )
        found = py_zone_probe.discover_legacy_tests(files)
        self.assertEqual(
            found,
            (
                "pkg/sub/feature_test.py",
                "test_root.py",
                "tests/integration_test.py",
                "tests/test_app.py",
            ),
        )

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
        found = py_zone_probe.discover_legacy_tests(files)
        self.assertEqual(found, ("tests/test_real.py",))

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
            "tests/unit/test_keep.py",
        )
        found = py_zone_probe.discover_legacy_tests(files)
        self.assertEqual(found, ("tests/unit/test_keep.py",))

    def test_excludes_tox_nox_pytest_cache_and_node_modules(self) -> None:
        files = (
            ".tox/py311/tests/test_tox.py",
            ".nox/unit/test_nox.py",
            ".pytest_cache/v/test_cached.py",
            "node_modules/some_pkg/test_js_bridge.py",
            "nested/.tox/env/bar_test.py",
            "nested/.nox/session/baz_test.py",
            "tests/.pytest_cache/test_meta.py",
            "frontend/node_modules/pkg/test_ui.py",
            "tests/test_active.py",
        )
        found = py_zone_probe.discover_legacy_tests(files)
        self.assertEqual(found, ("tests/test_active.py",))

    def test_empty_and_non_test_inputs(self) -> None:
        self.assertEqual(py_zone_probe.discover_legacy_tests(()), ())
        self.assertEqual(
            py_zone_probe.discover_legacy_tests(("pkg/a.py", "README.md", "tests/common.py")),
            (),
        )


class TestBuildZonePytestInvocation(unittest.TestCase):
    def test_contract_venv_selection_and_valid_runner_ast(self) -> None:
        spots = SpotTable(spots=(("src/pkg/core.py:f", "src/pkg/core.py", 1, "f"),))
        argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
            repo_root="/tmp/repo",
            test_paths=("tests/test_a.py",),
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
        self.assertEqual(payload["probe_nonce"], "abcdef0123456789")
        self.assertEqual(payload["cut_modules"], ["pkg.core"])
        self.assertEqual(len(payload["spots"]), 1)

    def test_defaults_to_python3_and_generates_distinct_csprng_nonces(self) -> None:
        spots = SpotTable(spots=())
        argv1, stdin1 = py_zone_probe.build_zone_pytest_invocation(
            repo_root="/tmp/repo",
            test_paths=(),
            spot_table=spots,
            cut_modules=(),
            probe_nonce="",
            target_venv=None,
        )
        _, stdin2 = py_zone_probe.build_zone_pytest_invocation(
            repo_root="/tmp/repo",
            test_paths=(),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_demo.py",),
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
                argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                    repo_root=tmp,
                    test_paths=(test_file,),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_stub.py",),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/a/test_alpha.py", "tests/b/test_beta.py"),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/a/test_shared.py", "tests/b/test_shared.py"),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/a/test_shared.py", "tests/b/test_shared.py"),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_mt.py",),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_real_pytest.py",),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_fb.py",),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_secret.py",),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("units/unit_a/test_blind.py", "units/unit_b/test_blind.py"),
                spot_table=spots,
                cut_modules=("ut_pkg.ops",),
                probe_nonce="nonce_ut_dup_01",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(
                argv, _with_test_runner(stdin_bytes, "unittest")
            )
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_only_ut.py",),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_pytest_req_fail",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(
                argv, _with_test_runner(stdin_bytes, "pytest")
            )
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
                argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                    repo_root=tmp,
                    test_paths=("tests/test_valid.py",),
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/a/test_blind.py", "tests/b/test_blind.py"),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_setupclass_mixed",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(
                argv, _with_test_runner(stdin_bytes, "unittest")
            )
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_setupclass_mixed", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertGreaterEqual(trace.cases_failed, 1, msg=stderr)
            self.assertNotEqual(trace.fault_origin, "none", msg=stderr)

            # Sole file with setUpClass failure (testsRun == 0) must also fail closed.
            argv_sole, stdin_sole = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/a/test_blind.py",),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_setupclass_sole",
                target_venv=None,
            )
            rc_sole, fd3_sole, _, stderr_sole = _run_zone_invocation(
                argv_sole, _with_test_runner(stdin_sole, "unittest")
            )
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
            argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
                repo_root=tmp,
                test_paths=("tests/test_empty.py",),
                spot_table=SpotTable(spots=()),
                cut_modules=(),
                probe_nonce="nonce_ut_zero",
                target_venv=None,
            )
            rc, fd3_bytes, _, stderr = _run_zone_invocation(
                argv, _with_test_runner(stdin_bytes, "unittest")
            )
            trace = py_zone_probe.parse_verified_fd_trace(fd3_bytes, "nonce_ut_zero", rc)
            self.assertNotEqual(rc, 0, msg=stderr)
            self.assertNotEqual(trace.exit_code, 0, msg=stderr)
            self.assertEqual(trace.fault_origin, "environment_error", msg=stderr)
            self.assertIn("no_tests_collected", trace.failure_categories)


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


class TestBuildPublishGateSteps(unittest.TestCase):
    def test_structure_with_venv_and_wheelhouse(self) -> None:
        steps = py_zone_probe.build_publish_gate_steps(
            target_root="/tmp/target",
            surface_tests_dir="/tmp/target/surface_tests",
            wheelhouse_dir="/tmp/wheels",
            target_venv="/opt/venv",
            target_policy=_default_policy(),
        )
        self.assertEqual(len(steps), 3)
        for step in steps:
            self.assertEqual(step[0], "/opt/venv/bin/python")
        self.assertIn("/tmp/target/surface_tests", steps[0])
        self.assertEqual(steps[1][1:5], ("-m", "pip", "wheel", "--no-deps"))
        self.assertIn("--no-index", steps[1])
        self.assertIn("--find-links", steps[1])
        self.assertIn("/tmp/wheels", steps[1])
        self.assertIn("/tmp/target", steps[1])
        step3_joined = " ".join(steps[2])
        self.assertNotIn("sys.version_info", step3_joined)
        self.assertIn("/tmp/wheels", steps[2])

    def test_structure_defaults_without_venv_or_wheelhouse(self) -> None:
        steps = py_zone_probe.build_publish_gate_steps(
            target_root="/tmp/target",
            surface_tests_dir="/tmp/target/surface_tests",
            wheelhouse_dir=None,
            target_venv=None,
            target_policy=_default_policy(),
        )
        self.assertEqual(len(steps), 3)
        for step in steps:
            self.assertEqual(step[0], "python3")
        self.assertEqual(steps[1][1:5], ("-m", "pip", "wheel", "--no-deps"))
        self.assertNotIn("--no-index", steps[1])

    def test_step1_runs_surface_tests_and_falls_back_to_unittest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            surface_dir = os.path.join(tmp, "surface_tests")
            _write_text(tmp, "src/surf_pkg/__init__.py", "VAL = 10\n")
            _write_text(
                tmp,
                "surface_tests/test_surface.py",
                (
                    "import unittest\n"
                    "import surf_pkg\n\n"
                    "class TestSurface(unittest.TestCase):\n"
                    "    def test_val(self) -> None:\n"
                    "        self.assertEqual(surf_pkg.VAL, 10)\n"
                ),
            )
            steps = py_zone_probe.build_publish_gate_steps(
                target_root=tmp,
                surface_tests_dir=surface_dir,
                wheelhouse_dir=None,
                target_venv=None,
                target_policy=_default_policy(),
            )
            ok_res = _run_step(steps[0])
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stderr + ok_res.stdout)

            # Force unittest fallback via shadow pytest module raising ImportError.
            _write_text(tmp, "pytest.py", "raise ImportError('no pytest')\n")
            fb_ok = _run_step(steps[0])
            self.assertEqual(fb_ok.returncode, 0, msg=fb_ok.stderr + fb_ok.stdout)

            # Failing surface test must exit non-zero.
            _write_text(
                tmp,
                "surface_tests/test_surface.py",
                (
                    "import unittest\n\n"
                    "class TestSurface(unittest.TestCase):\n"
                    "    def test_fail(self) -> None:\n"
                    "        self.assertEqual(1, 2)\n"
                ),
            )
            fb_fail = _run_step(steps[0])
            self.assertNotEqual(fb_fail.returncode, 0)

    def test_step1_unittest_fallback_fails_closed_on_zero_tests_and_setupclass_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            surface_dir = os.path.join(tmp, "surface_tests")
            os.makedirs(surface_dir, exist_ok=True)
            _write_text(tmp, "pytest.py", "raise ImportError('no pytest')\n")
            steps = py_zone_probe.build_publish_gate_steps(
                target_root=tmp,
                surface_tests_dir=surface_dir,
                wheelhouse_dir=None,
                target_venv=None,
                target_policy=_default_policy(),
            )

            # Case 1: 0 tests discovered in empty surface_tests dir -> must exit non-zero.
            empty_res = _run_step(steps[0])
            self.assertNotEqual(empty_res.returncode, 0, msg=empty_res.stderr + empty_res.stdout)

            # Case 2: setUpClass error (sole test file, testsRun == 0) -> must exit non-zero.
            _write_text(
                tmp,
                "surface_tests/test_setup_boom.py",
                (
                    "import unittest\n\n"
                    "class TestBoom(unittest.TestCase):\n"
                    "    @classmethod\n"
                    "    def setUpClass(cls) -> None:\n"
                    "        raise RuntimeError('surface setUpClass boom')\n\n"
                    "    def test_unreachable(self) -> None:\n"
                    "        self.assertTrue(True)\n"
                ),
            )
            boom_res = _run_step(steps[0])
            self.assertNotEqual(boom_res.returncode, 0, msg=boom_res.stderr + boom_res.stdout)

            # Case 3: setUpClass error alongside a passing test file -> must still exit non-zero.
            _write_text(
                tmp,
                "surface_tests/test_pass_other.py",
                (
                    "import unittest\n\n"
                    "class TestOther(unittest.TestCase):\n"
                    "    def test_ok(self) -> None:\n"
                    "        self.assertEqual(1, 1)\n"
                ),
            )
            mixed_res = _run_step(steps[0])
            self.assertNotEqual(mixed_res.returncode, 0, msg=mixed_res.stderr + mixed_res.stdout)

    def test_step3_isolated_wheel_smoke_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target_root = os.path.join(tmp, "empty_target")
            os.makedirs(target_root, exist_ok=True)
            wheel_dir = os.path.join(tmp, "wheels")
            os.makedirs(wheel_dir, exist_ok=True)
            steps = py_zone_probe.build_publish_gate_steps(
                target_root=target_root,
                surface_tests_dir=os.path.join(target_root, "surface_tests"),
                wheelhouse_dir=wheel_dir,
                target_venv=None,
                target_policy=_default_policy(),
            )

            # Negative 1: no wheel artifact in wheel_dir -> must fail.
            missing_res = _run_step(steps[2])
            self.assertNotEqual(missing_res.returncode, 0)

            # Positive 1: valid wheel with top_level.txt (absent from target_root).
            valid_whl = os.path.join(wheel_dir, "smoke_pkg-0.1.0-py3-none-any.whl")
            _create_wheel(
                valid_whl,
                {
                    "smoke_pkg/__init__.py": "READY = True\n",
                    "smoke_pkg-0.1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: smoke_pkg\nVersion: 0.1.0\n",
                    "smoke_pkg-0.1.0.dist-info/top_level.txt": "smoke_pkg\n",
                },
            )
            ok_res = _run_step(steps[2])
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stderr + ok_res.stdout)

            # Positive 2: valid wheel without top_level.txt (hatch/flit style).
            os.remove(valid_whl)
            no_tl_whl = os.path.join(wheel_dir, "flit_pkg-0.1.0-py3-none-any.whl")
            _create_wheel(
                no_tl_whl,
                {
                    "flit_pkg/__init__.py": "OK = 1\n",
                    "flit_pkg-0.1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: flit_pkg\nVersion: 0.1.0\n",
                },
            )
            ok_no_tl = _run_step(steps[2])
            self.assertEqual(ok_no_tl.returncode, 0, msg=ok_no_tl.stderr + ok_no_tl.stdout)

            # Negative 2: wheel whose package raises on import -> must fail.
            os.remove(no_tl_whl)
            broken_whl = os.path.join(wheel_dir, "broken_pkg-0.1.0-py3-none-any.whl")
            _create_wheel(
                broken_whl,
                {
                    "broken_pkg/__init__.py": "raise RuntimeError('broken wheel import')\n",
                    "broken_pkg-0.1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: broken_pkg\nVersion: 0.1.0\n",
                    "broken_pkg-0.1.0.dist-info/top_level.txt": "broken_pkg\n",
                },
            )
            broken_res = _run_step(steps[2])
            self.assertNotEqual(broken_res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
