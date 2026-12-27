import unittest

from reharn.adapters.lang.python import py_static
from reharn.core.ir_core import TargetPolicy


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


class TestPyStatic(unittest.TestCase):
    def test_observe_legacy_python_positive(self) -> None:
        src = "def greet(name):\n    return 'hi ' + name\n"
        spots, metrics, loads, unchecked = py_static.observe_legacy_python((("a.py", src),))
        self.assertGreaterEqual(len(spots.spots), 1)
        self.assertGreaterEqual(len(metrics), 1)
        self.assertEqual(len(loads), 0)
        self.assertEqual(len(unchecked), 0)

    def test_observe_legacy_python_tolerates_syntax_error(self) -> None:
        bad = "def broken(:\n    pass\n"
        spots, metrics, loads, unchecked = py_static.observe_legacy_python((("bad.py", bad),))
        self.assertEqual(len(spots.spots), 0)
        self.assertEqual(len(metrics), 0)
        self.assertEqual(len(loads), 0)
        self.assertEqual(len(unchecked), 1)
        self.assertEqual(unchecked[0].item, "bad.py")

    def test_extract_python_public_surface_positive(self) -> None:
        src = "def run(x: int = 1) -> int:\n    return x\n\ndef _priv() -> None:\n    pass\n"
        pyproject = '[project.scripts]\nmycli = "pkg.cli:main"\n'
        inv = py_static.extract_python_public_surface((("pkg/mod.py", src),), pyproject)
        self.assertIn("run", inv.exports)
        self.assertNotIn("_priv", inv.exports)
        self.assertIn(("mycli", "pkg.cli:main"), inv.cli_scripts)

    def test_extract_python_public_surface_bad_toml(self) -> None:
        src = "class Tool:\n    pass\n"
        inv = py_static.extract_python_public_surface((("mod.py", src),), "[broken toml")
        self.assertIn("Tool", inv.exports)
        self.assertEqual(inv.cli_scripts, ())

    def test_parse_and_map_python_positive(self) -> None:
        src = "def add(a: int, b: int) -> int:\n    return a + b\n"
        spots, metrics, loads, findings = py_static.parse_and_map_python(
            (("m.py", src),),
            (),
            _default_policy(),
        )
        self.assertGreaterEqual(len(spots.spots), 1)
        self.assertEqual(len(metrics), 1)
        self.assertEqual(len(loads), 0)
        self.assertEqual(findings, ())

    def test_parse_and_map_python_rejects_inline_branch(self) -> None:
        src = "def pick(flag: bool) -> int:\n    return 1 if flag else 2\n"
        _, _, _, findings = py_static.parse_and_map_python(
            (("m.py", src),),
            (),
            _default_policy(),
        )
        self.assertTrue(len(findings) >= 1)

    def test_extract_links_and_typed_signatures_positive(self) -> None:
        src = "import json\n\ndef load_item(raw: str) -> dict:\n    return json.loads(raw)\n"
        graph = py_static.extract_links_and_typed_signatures((("a.py", src),))
        self.assertEqual(graph.files, ("a.py",))
        self.assertIn(("a.py", "json"), graph.import_edges)
        self.assertTrue(len(graph.signatures) >= 1)

    def test_extract_links_and_typed_signatures_empty(self) -> None:
        graph = py_static.extract_links_and_typed_signatures(())
        self.assertEqual(graph.files, ())
        self.assertEqual(graph.import_edges, ())
        self.assertEqual(graph.call_edges, ())

    def test_extract_python_signature_ir_positive(self) -> None:
        sigs = ("def compute(x: int, y: str) -> bool:",)
        irs = py_static.extract_python_signature_ir("unit_a", sigs)
        self.assertEqual(len(irs), 1)
        self.assertEqual(irs[0].unit_id, "unit_a")
        self.assertEqual(irs[0].symbol, "compute")
        self.assertEqual(irs[0].param_types, ("int", "str"))
        self.assertEqual(irs[0].return_type, "bool")

    def test_extract_python_signature_ir_unannotated_defaults(self) -> None:
        sigs = ("def legacy(a, b):",)
        irs = py_static.extract_python_signature_ir("unit_b", sigs)
        self.assertEqual(len(irs), 1)
        self.assertEqual(irs[0].param_types, ("Any", "Any"))
        self.assertEqual(irs[0].return_type, "Any")

    def test_validate_python_signatures_positive(self) -> None:
        sigs = ("def f(a: int) -> str:",)
        findings = py_static.validate_python_signatures(sigs)
        self.assertEqual(findings, ())

    def test_validate_python_signatures_rejects_missing_annotations(self) -> None:
        sigs = ("def bad(a):", "not a signature")
        findings = py_static.validate_python_signatures(sigs)
        self.assertGreaterEqual(len(findings), 2)

    def test_extract_static_env_signals_detects_variants(self) -> None:
        src = (
            "import os as operating_sys\n"
            "from os import getenv as gv, environb\n"
            "A = operating_sys.getenv('ALPHA', 'x')\n"
            "B = gv('BETA')\n"
            "C = operating_sys.environ.get('GAMMA', 'y')\n"
            "D = operating_sys.environ['DELTA']\n"
            "E = operating_sys.environ.copy()\n"
            "F = environb.get(b'EPS')\n"
            "G = operating_sys.getenvb(b'ZETA', b'0')\n"
        )
        sigs = py_static.extract_static_env_signals((("e.py", src),), ())
        keys = {s.key for s in sigs}
        self.assertIn("ALPHA", keys)
        self.assertIn("BETA", keys)
        self.assertIn("GAMMA", keys)
        self.assertIn("DELTA", keys)
        self.assertIn("EPS", keys)
        self.assertIn("ZETA", keys)
        self.assertTrue(any(s.is_dynamic for s in sigs))

    def test_extract_static_env_signals_marks_computed_dynamic(self) -> None:
        src = "import os\ndef read(name: str) -> str:\n    return os.getenv(name, '')\n"
        sigs = py_static.extract_static_env_signals((("d.py", src),), ())
        self.assertTrue(len(sigs) >= 1)
        self.assertTrue(all(s.is_dynamic for s in sigs))

    def test_validate_blind_test_ast_positive(self) -> None:
        clean = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        self.assertEqual(1 + 1, 2)\n"
        )
        findings = py_static.validate_blind_test_ast(clean, ("reharn.core.ir_core",), ())
        self.assertEqual(findings, ())

    def test_validate_blind_test_ast_rejects_fd3_and_trace(self) -> None:
        bad_fd = "import os\nos.write(3, b'spoof')\n"
        bad_tr = "import sys as s\ns.settrace(lambda *a: None)\n"
        self.assertTrue(len(py_static.validate_blind_test_ast(bad_fd, (), ())) >= 1)
        self.assertTrue(len(py_static.validate_blind_test_ast(bad_tr, (), ())) >= 1)

    def test_validate_blind_test_ast_rejects_eval_exec(self) -> None:
        self.assertTrue(len(py_static.validate_blind_test_ast("eval('1+1')\n", (), ())) >= 1)
        self.assertTrue(len(py_static.validate_blind_test_ast("exec('x=1')\n", (), ())) >= 1)

    def test_validate_blind_test_ast_rejects_internal_mock(self) -> None:
        mocked = (
            "from unittest.mock import patch\n"
            "patch('reharn.core.ir_core.seal_envelope')\n"
        )
        findings = py_static.validate_blind_test_ast(
            mocked,
            ("reharn.core.ir_core",),
            (),
        )
        self.assertTrue(len(findings) >= 1)

    def test_validate_blind_test_ast_rejects_undeclared_env(self) -> None:
        env_src = "import os as o\nX = o.environ.get('SECRET_TOKEN')\n"
        findings = py_static.validate_blind_test_ast(env_src, (), ("PUBLIC_FLAG",))
        self.assertTrue(len(findings) >= 1)


if __name__ == "__main__":
    unittest.main()
