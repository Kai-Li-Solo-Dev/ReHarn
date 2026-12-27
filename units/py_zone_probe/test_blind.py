import json
import unittest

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


class TestPyZoneProbe(unittest.TestCase):
    def test_discover_legacy_tests_positive(self) -> None:
        files = (
            "pkg/app.py",
            "tests/test_app.py",
            "tests/conftest.py",
            "tests/integration_test.py",
            ".venv/lib/test_ignored.py",
        )
        found = py_zone_probe.discover_legacy_tests(files)
        self.assertIn("tests/test_app.py", found)
        self.assertIn("tests/integration_test.py", found)
        self.assertNotIn("tests/conftest.py", found)
        self.assertNotIn(".venv/lib/test_ignored.py", found)

    def test_discover_legacy_tests_empty(self) -> None:
        self.assertEqual(py_zone_probe.discover_legacy_tests(("pkg/a.py", "README.md")), ())

    def test_build_zone_pytest_invocation_positive_and_venv(self) -> None:
        spots = SpotTable(spots=(("a.py:f", "a.py", 1, "f"),))
        argv, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
            repo_root="/tmp/repo",
            test_paths=("tests/test_a.py",),
            spot_table=spots,
            cut_modules=("pkg.core",),
            probe_nonce="abcdef0123456789",
            target_venv="/opt/tvenv",
        )
        self.assertTrue(len(argv) >= 2)
        self.assertEqual(argv[0], "/opt/tvenv/bin/python")
        payload = json.loads(stdin_bytes.decode("utf-8"))
        self.assertEqual(payload["probe_nonce"], "abcdef0123456789")
        self.assertEqual(payload["cut_modules"], ["pkg.core"])

    def test_build_zone_pytest_invocation_generates_nonce_if_empty(self) -> None:
        spots = SpotTable(spots=())
        _, stdin_bytes = py_zone_probe.build_zone_pytest_invocation(
            repo_root="/tmp/repo",
            test_paths=(),
            spot_table=spots,
            cut_modules=(),
            probe_nonce="",
            target_venv=None,
        )
        payload = json.loads(stdin_bytes.decode("utf-8"))
        self.assertIsInstance(payload["probe_nonce"], str)
        self.assertGreaterEqual(len(payload["probe_nonce"]), 16)

    def test_parse_verified_fd_trace_positive(self) -> None:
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
        self.assertEqual(trace.fault_origin, "none")
        self.assertEqual(len(trace.chains), 1)
        self.assertEqual(trace.chains[0].ordered_spots, ("a.py:caller", "b.py:callee"))
        self.assertFalse(trace.internal_mock)

    def test_parse_verified_fd_trace_fails_closed_on_missing_or_mismatch(self) -> None:
        empty_trace = py_zone_probe.parse_verified_fd_trace(b"", "expected_n", 0)
        self.assertEqual(empty_trace.fault_origin, "environment_error")
        self.assertEqual(empty_trace.cases_passed, 0)

        bad_nonce_raw = json.dumps({"nonce": "wrong", "cases_passed": 99, "fault_origin": "none"}).encode("utf-8")
        mismatch_trace = py_zone_probe.parse_verified_fd_trace(bad_nonce_raw, "expected_n", 0)
        self.assertEqual(mismatch_trace.fault_origin, "environment_error")
        self.assertEqual(mismatch_trace.cases_passed, 0)

        corrupt_trace = py_zone_probe.parse_verified_fd_trace(b"{not-json", "expected_n", 0)
        self.assertEqual(corrupt_trace.fault_origin, "environment_error")

    def test_build_publish_gate_steps_positive(self) -> None:
        steps = py_zone_probe.build_publish_gate_steps(
            target_root="/tmp/target",
            surface_tests_dir="/tmp/target/surface_tests",
            wheelhouse_dir="/tmp/wheels",
            target_venv="/opt/venv",
            target_policy=_default_policy(),
        )
        self.assertGreaterEqual(len(steps), 2)
        self.assertEqual(steps[0][0], "/opt/venv/bin/python")
        joined = " ".join(" ".join(step) for step in steps)
        self.assertIn("/tmp/wheels", joined)

    def test_build_publish_gate_steps_without_venv_or_wheelhouse(self) -> None:
        steps = py_zone_probe.build_publish_gate_steps(
            target_root="/tmp/target",
            surface_tests_dir="/tmp/target/surface_tests",
            wheelhouse_dir=None,
            target_venv=None,
            target_policy=_default_policy(),
        )
        self.assertGreaterEqual(len(steps), 1)
        self.assertEqual(steps[0][0], "python3")


if __name__ == "__main__":
    unittest.main()
