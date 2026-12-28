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
    # --- Existing 0.4.2 baseline tests (100% preserved) ---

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

    # --- 0.4.3 Hardening Tests: H1 (dotted imports) ---

    def test_h1_dotted_import_os_path_tracks_env_and_fd3(self) -> None:
        src = (
            "import os.path\n"
            "X = os.environ['SECRET_A']\n"
            "Y = os.getenv('SECRET_B')\n"
        )
        sigs = py_static.extract_static_env_signals((("h1.py", src),), ())
        keys = {s.key for s in sigs}
        self.assertIn("SECRET_A", keys)
        self.assertIn("SECRET_B", keys)

        bad_fd = "import os.path\nos.write(3, b'x')\nos.fdopen(3)\n"
        fd_findings = py_static.validate_blind_test_ast(bad_fd, (), ())
        fd_codes = [f.code for f in fd_findings]
        self.assertEqual(fd_codes.count("FD3_TAMPER"), 2)

    def test_h1_dotted_import_os_path_aliased_does_not_bind_os(self) -> None:
        src = (
            "import os.path as op\n"
            "class FakeOs:\n"
            "    def getenv(self, k: str) -> str:\n"
            "        return k\n"
            "os = FakeOs()\n"
            "X = os.getenv('NOT_REAL_ENV')\n"
        )
        sigs = py_static.extract_static_env_signals((("h1_alias.py", src),), ())
        self.assertEqual(sigs, ())

    def test_h1_dotted_import_sys_tracks_trace_tamper(self) -> None:
        bad_tr = "import sys.path\nsys.settrace(lambda *a: None)\n"
        findings = py_static.validate_blind_test_ast(bad_tr, (), ())
        self.assertIn("TRACE_TAMPER", {f.code for f in findings})

    # --- 0.4.3 Hardening Tests: H2 & L1 (os.environ methods + kwarg key=) ---

    def test_h2_environ_pop_and_setdefault_emit_signals(self) -> None:
        src = (
            "import os\n"
            "a = os.environ.pop('POP_NO_DEF')\n"
            "b = os.environ.pop('POP_WITH_DEF', 'fallback')\n"
            "c = os.environ.setdefault('SETDEF_KEY', 'val')\n"
            "d = os.environ.pop(dyn_key)\n"
        )
        sigs = py_static.extract_static_env_signals((("h2a.py", src),), ())
        by_key = {s.key: s for s in sigs}
        self.assertIn("POP_NO_DEF", by_key)
        self.assertFalse(by_key["POP_NO_DEF"].has_default)
        self.assertFalse(by_key["POP_NO_DEF"].is_dynamic)
        self.assertIn("POP_WITH_DEF", by_key)
        self.assertTrue(by_key["POP_WITH_DEF"].has_default)
        self.assertIn("SETDEF_KEY", by_key)
        self.assertTrue(by_key["SETDEF_KEY"].has_default)
        self.assertIn("<dynamic>", by_key)
        self.assertTrue(by_key["<dynamic>"].is_dynamic)

    def test_h2_environ_bulk_and_unknown_methods_fail_closed_dynamic(self) -> None:
        methods = (
            "os.environ.copy()",
            "os.environ.update({'A': '1'})",
            "os.environ.clear()",
            "os.environ.popitem()",
            "os.environ.keys()",
            "os.environ.values()",
            "os.environ.items()",
            "os.environ.future_method()",
        )
        for expr in methods:
            with self.subTest(expr=expr):
                src = f"import os\n_ = {expr}\n"
                sigs = py_static.extract_static_env_signals((("h2b.py", src),), ())
                self.assertEqual(len(sigs), 1)
                self.assertEqual(sigs[0].key, "*")
                self.assertTrue(sigs[0].is_dynamic)

    def test_l1_kwarg_getenv_and_environ_get(self) -> None:
        src = (
            "import os\n"
            "a = os.getenv(key='KW_GETENV')\n"
            "b = os.getenv(key='KW_GETENV_DEF', default='1')\n"
            "c = os.environ.get(key='KW_MAP_GET', default='2')\n"
            "d = os.environ.pop(key='KW_MAP_POP')\n"
        )
        sigs = py_static.extract_static_env_signals((("l1.py", src),), ())
        by_key = {s.key: s for s in sigs}
        self.assertIn("KW_GETENV", by_key)
        self.assertFalse(by_key["KW_GETENV"].has_default)
        self.assertIn("KW_GETENV_DEF", by_key)
        self.assertTrue(by_key["KW_GETENV_DEF"].has_default)
        self.assertIn("KW_MAP_GET", by_key)
        self.assertTrue(by_key["KW_MAP_GET"].has_default)
        self.assertIn("KW_MAP_POP", by_key)
        self.assertFalse(by_key["KW_MAP_POP"].has_default)

    # --- 0.4.3 Hardening Tests: H3 (qualified builtins, kwarg FD-3, setprofile/monitoring, patch.object, re.compile) ---

    def test_h3_parse_and_map_detects_qualified_builtins_without_re_compile_fp(self) -> None:
        bad_src = (
            "import io\n"
            "import builtins\n"
            "def f() -> None:\n"
            "    io.open('a.txt')\n"
            "    builtins.open('b.txt')\n"
            "    builtins.eval('1')\n"
            "    builtins.exec('x=1')\n"
            "    builtins.compile('1', 'a', 'eval')\n"
            "    builtins.__import__('json')\n"
        )
        _, _, _, findings = py_static.parse_and_map_python(
            (("pkg/mod.py", bad_src),),
            (),
            _default_policy(),
        )
        builtin_findings = [f for f in findings if f.code == "DISALLOWED_META_BUILTIN"]
        self.assertEqual(len(builtin_findings), 6)

        clean_src = (
            "import re\n"
            "PAT = re.compile(r'^[a-z]+$')\n"
            "def match_it(s: str) -> bool:\n"
            "    return bool(re.compile(r'\\d+').search(s))\n"
        )
        _, _, _, clean_findings = py_static.parse_and_map_python(
            (("pkg/clean.py", clean_src),),
            (),
            _default_policy(),
        )
        self.assertEqual(clean_findings, ())

    def test_h3_blind_test_rejects_qualified_eval_importlib_and_allows_re_compile(self) -> None:
        cases = (
            "import builtins\nbuiltins.eval('1')\n",
            "import builtins as b\nb.exec('x=1')\n",
            "import builtins\nbuiltins.compile('1', 'f', 'eval')\n",
            "import builtins\nbuiltins.__import__('os')\n",
            "import importlib\nimportlib.import_module('os')\n",
            "from importlib import import_module as im\nim('os')\n",
        )
        for src in cases:
            with self.subTest(src=src):
                findings = py_static.validate_blind_test_ast(src, (), ())
                self.assertIn("FORBIDDEN_EVAL_EXEC", {f.code for f in findings})

        clean = "import re\nPAT = re.compile(r'[a-z]+')\n"
        self.assertEqual(py_static.validate_blind_test_ast(clean, (), ()), ())

    def test_h3_blind_test_rejects_kwarg_and_qualified_fd3(self) -> None:
        cases = (
            "open(file=3, mode='wb')\n",
            "import io\nio.open(3, 'wb')\n",
            "import io\nio.open(file=3, mode='wb')\n",
            "import builtins\nbuiltins.open(file=3)\n",
            "import os\nos.write(fd=3, data=b'spoof')\n",
            "import os\nos.fdopen(fd=3)\n",
        )
        for src in cases:
            with self.subTest(src=src):
                findings = py_static.validate_blind_test_ast(src, (), ())
                self.assertIn("FD3_TAMPER", {f.code for f in findings})

    def test_h3_blind_test_rejects_setprofile_and_monitoring(self) -> None:
        cases = (
            "import sys\nsys.setprofile(lambda *a: None)\n",
            "from sys import setprofile as sp\nsp(None)\n",
            "import sys\nsys.monitoring.use_tool_id(0, 'x')\n",
            "import sys.monitoring as mon\nmon.use_tool_id(0, 'x')\n",
            "from sys import monitoring\nmonitoring.use_tool_id(0, 'x')\n",
        )
        for src in cases:
            with self.subTest(src=src):
                findings = py_static.validate_blind_test_ast(src, (), ())
                self.assertIn("TRACE_TAMPER", {f.code for f in findings})

    def test_h3_l1_blind_test_rejects_patch_object_internal_mock(self) -> None:
        src_from = (
            "from unittest.mock import patch\n"
            "from reharn.core import ir_core\n"
            "patch.object(ir_core, 'seal_envelope')\n"
        )
        findings_from = py_static.validate_blind_test_ast(
            src_from,
            ("reharn.core.ir_core",),
            (),
        )
        self.assertIn("INTERNAL_MOCK", {f.code for f in findings_from})

        src_alias = (
            "from unittest.mock import patch\n"
            "import reharn.core.ir_core as ic\n"
            "patch.object(ic, 'seal_envelope')\n"
        )
        findings_alias = py_static.validate_blind_test_ast(
            src_alias,
            ("reharn.core.ir_core",),
            (),
        )
        self.assertIn("INTERNAL_MOCK", {f.code for f in findings_alias})

        src_external = (
            "import json\n"
            "from unittest.mock import patch\n"
            "patch.object(json, 'loads')\n"
        )
        self.assertEqual(
            py_static.validate_blind_test_ast(src_external, ("reharn.core.ir_core",), ()),
            (),
        )

    # --- 0.4.3 Hardening Tests: H4 (dynamic internal package root derivation) ---

    def test_h4_stdlib_only_allows_flat_and_src_external_repo_roots_and_rejects_foreign(self) -> None:
        flat_files = (
            ("mypkg/app.py", "import mypkg.util\ndef run() -> int:\n    return 1\n"),
            ("mypkg/util.py", "def helper() -> int:\n    return 2\n"),
        )
        _, _, _, flat_findings = py_static.parse_and_map_python(flat_files, (), _default_policy())
        self.assertEqual(flat_findings, ())

        src_files = (
            ("src/acme/app.py", "from acme.util import helper\ndef run() -> int:\n    return helper()\n"),
            ("src/acme/util.py", "def helper() -> int:\n    return 2\n"),
        )
        _, _, _, src_findings = py_static.parse_and_map_python(src_files, (), _default_policy())
        self.assertEqual(src_findings, ())

        # Importing 'reharn' in an unrelated repo must NOT be silently exempted
        foreign_files = (
            ("mypkg/app.py", "import reharn\ndef run() -> int:\n    return 1\n"),
        )
        _, _, _, foreign_findings = py_static.parse_and_map_python(foreign_files, (), _default_policy())
        self.assertIn("THIRD_PARTY_IMPORT_FORBIDDEN", {f.code for f in foreign_findings})

    # --- 0.4.3 Hardening Tests: M1 (no duplicate complexity/purity findings in parse_and_map_python) ---

    def test_m1_parse_and_map_delegates_complexity_and_purity_findings(self) -> None:
        complex_and_impure = (
            "def f(x: int) -> int:\n"
            "    if x > 0:\n"
            "        if x > 1:\n"
            "            if x > 2:\n"
            "                if x > 3:\n"
            "                    return 4\n"
            "    if x == -1:\n"
            "        return 1\n"
            "    if x == -2:\n"
            "        return 2\n"
            "    if x == -3:\n"
            "        return 3\n"
            "    a = 1\n"
            "    b = 2\n"
            "    c = 3\n"
            "    d = 4\n"
            "    e = 5\n"
            "    g = 6\n"
            "    h = 7\n"
            "    i = 8\n"
            "    j = 9\n"
            "    k = 10\n"
            "    m = 11\n"
            "    n = 12\n"
            "    p = 13\n"
            "    return a + b + c + d + e + g + h + i + j + k + m + n + p\n"
            "TOP_SIDE_EFFECT = f(1)\n"
        )
        _, metrics, loads, findings = py_static.parse_and_map_python(
            (("mypkg/heavy.py", complex_and_impure),),
            (),
            _default_policy(),
        )
        self.assertEqual(len(metrics), 1)
        self.assertGreater(metrics[0].cc, 6)
        self.assertGreater(metrics[0].nesting, 3)
        self.assertGreater(metrics[0].lines, 25)
        self.assertEqual(len(loads), 1)
        delegated_codes = {
            "CC_LIMIT_EXCEEDED",
            "NESTING_LIMIT_EXCEEDED",
            "LINES_LIMIT_EXCEEDED",
            "IMPURE_MODULE_LOAD",
        }
        self.assertEqual({f.code for f in findings} & delegated_codes, set())

    # --- 0.5.0 Upgrade Tests: Docstring-Excluded Line Counting ---

    def test_050_compute_lines_excludes_leading_docstring_and_doctests(self) -> None:
        doctest_lines = "\n".join(f"    >>> add({i}, 1)\n    {i + 1}" for i in range(15))
        src = (
            "def add(a: int, b: int) -> int:\n"
            '    """\n'
            f"{doctest_lines}\n"
            '    """\n'
            "    result = a + b\n"
            "    return result\n"
        )
        _, obs_metrics, _, _ = py_static.observe_legacy_python((("pkg/doc.py", src),))
        _, map_metrics, _, findings = py_static.parse_and_map_python(
            (("pkg/doc.py", src),),
            (),
            _default_policy(),
        )
        self.assertEqual(findings, ())
        self.assertEqual(len(obs_metrics), 1)
        self.assertEqual(len(map_metrics), 1)
        self.assertEqual(obs_metrics[0].lines, 3)
        self.assertEqual(map_metrics[0].lines, 3)

        async_src = (
            "async def fetch(x: int) -> int:\n"
            '    """\n'
            "    Line 1\n"
            "    Line 2\n"
            '    """\n'
            "    return x\n"
        )
        _, async_metrics, _, _ = py_static.observe_legacy_python((("pkg/a.py", async_src),))
        self.assertEqual(async_metrics[0].lines, 2)

        stub_src = 'def stub() -> None:\n    """Only a docstring."""\n'
        _, stub_metrics, _, _ = py_static.observe_legacy_python((("pkg/s.py", stub_src),))
        self.assertEqual(stub_metrics[0].lines, 1)

    def test_050_compute_lines_keeps_non_leading_and_non_string_exprs(self) -> None:
        non_leading = (
            "def f(x: int) -> int:\n"
            "    y = x + 1\n"
            '    """\n'
            "    not a leading docstring\n"
            "    must still be counted\n"
            '    """\n'
            "    return y\n"
        )
        _, metrics_nl, _, _ = py_static.observe_legacy_python((("pkg/nl.py", non_leading),))
        self.assertEqual(metrics_nl[0].lines, 7)

        bytes_leading = (
            "def g() -> int:\n"
            '    b"""\n'
            "    bytes literal is not a docstring\n"
            '    """\n'
            "    return 1\n"
        )
        _, metrics_b, _, _ = py_static.observe_legacy_python((("pkg/b.py", bytes_leading),))
        self.assertEqual(metrics_b[0].lines, 5)

        fstring_leading = (
            "def h(x: int) -> int:\n"
            '    f"""\n'
            "    {x}\n"
            '    """\n'
            "    return x\n"
        )
        _, metrics_f, _, _ = py_static.observe_legacy_python((("pkg/f.py", fstring_leading),))
        self.assertEqual(metrics_f[0].lines, 5)

    # --- 0.5.0 Upgrade Tests: FORBIDDEN_PROBE_TAMPER in parse_and_map_python ---

    def test_050_parse_and_map_blocks_probe_tamper_direct_even_when_whitelisted(self) -> None:
        whitelists = (("pkg/mod.py", ("os", "sys", "threading", "inspect")),)
        cases = (
            "import sys\ndef f() -> None:\n    sys._getframe()\n",
            "import sys\ndef f() -> None:\n    sys.settrace(None)\n",
            "import sys\ndef f() -> None:\n    sys.setprofile(None)\n",
            "import sys\ndef f() -> None:\n    _ = sys.monitoring\n",
            "import sys\ndef f() -> None:\n    sys._current_frames()\n",
            "import threading\ndef f() -> None:\n    threading.settrace(None)\n",
            "import inspect\ndef f() -> None:\n    inspect.currentframe()\n",
            "import inspect\ndef f() -> None:\n    inspect.stack()\n",
            "import os\ndef f() -> None:\n    os._exit(0)\n",
            "import os\ndef f() -> None:\n    os.execl('/bin/sh', 'sh')\n",
            "import os\ndef f() -> None:\n    os.execle('/bin/sh', 'sh', {})\n",
            "import os\ndef f() -> None:\n    os.execlp('sh', 'sh')\n",
            "import os\ndef f() -> None:\n    os.execlpe('sh', 'sh', {})\n",
            "import os\ndef f() -> None:\n    os.execv('/bin/sh', ['sh'])\n",
            "import os\ndef f() -> None:\n    os.execve('/bin/sh', ['sh'], {})\n",
            "import os\ndef f() -> None:\n    os.execvp('sh', ['sh'])\n",
            "import os\ndef f() -> None:\n    os.execvpe('sh', ['sh'], {})\n",
        )
        for src in cases:
            with self.subTest(src=src):
                _, _, _, findings = py_static.parse_and_map_python(
                    (("pkg/mod.py", src),),
                    whitelists,
                    _default_policy(),
                )
                tamper = [f for f in findings if f.code == "FORBIDDEN_PROBE_TAMPER"]
                self.assertGreaterEqual(len(tamper), 1)
                self.assertTrue(all(f.severity == "BLOCKING" for f in tamper))

    def test_050_parse_and_map_blocks_probe_tamper_aliased_and_from_import(self) -> None:
        whitelists = (("pkg/mod.py", ("os", "sys", "threading", "inspect")),)
        cases = (
            "import sys as s\ndef f() -> None:\n    s._getframe()\n",
            "import sys as s\ndef f() -> None:\n    s.settrace(None)\n",
            "import sys as s\ndef f() -> None:\n    s.setprofile(None)\n",
            "import sys as s\ndef f() -> None:\n    _ = s.monitoring\n",
            "import sys as s\ndef f() -> None:\n    s._current_frames()\n",
            "import sys.monitoring as mon\ndef f() -> None:\n    _ = mon\n",
            "import threading as th\ndef f() -> None:\n    th.settrace(None)\n",
            "import inspect as ins\ndef f() -> None:\n    ins.currentframe()\n",
            "import inspect as ins\ndef f() -> None:\n    ins.stack()\n",
            "import os as o\ndef f() -> None:\n    o._exit(0)\n",
            "import os as o\ndef f() -> None:\n    o.execv('/bin/sh', ['sh'])\n",
            "import os.path\ndef f() -> None:\n    os._exit(0)\n",
            "from sys import _getframe as gf\ndef f() -> None:\n    gf()\n",
            "from sys import settrace as st\ndef f() -> None:\n    st(None)\n",
            "from sys import setprofile as sp\ndef f() -> None:\n    sp(None)\n",
            "from sys import monitoring as m\ndef f() -> None:\n    _ = m\n",
            "from sys import _current_frames as cf\ndef f() -> None:\n    cf()\n",
            "from threading import settrace as tst\ndef f() -> None:\n    tst(None)\n",
            "from inspect import currentframe as icf\ndef f() -> None:\n    icf()\n",
            "from inspect import stack as ist\ndef f() -> None:\n    ist()\n",
            "from os import _exit as oe\ndef f() -> None:\n    oe(0)\n",
            "from os import execv as ev\ndef f() -> None:\n    ev('/bin/sh', ['sh'])\n",
            "from os import execve as eve\ndef f() -> None:\n    eve('/bin/sh', ['sh'], {})\n",
        )
        for src in cases:
            with self.subTest(src=src):
                _, _, _, findings = py_static.parse_and_map_python(
                    (("pkg/mod.py", src),),
                    whitelists,
                    _default_policy(),
                )
                self.assertIn("FORBIDDEN_PROBE_TAMPER", {f.code for f in findings})

    def test_050_parse_and_map_blocks_probe_tamper_getattr(self) -> None:
        whitelists = (("pkg/mod.py", ("os", "sys", "threading", "inspect")),)
        cases = (
            "import sys\ndef f() -> None:\n    getattr(sys, '_getframe')\n",
            "import sys as s\ndef f() -> None:\n    getattr(s, 'settrace')\n",
            "import sys\ndef f() -> None:\n    getattr(sys, 'setprofile', None)\n",
            "import sys\ndef f() -> None:\n    getattr(sys, 'monitoring')\n",
            "import sys\ndef f() -> None:\n    getattr(sys, '_current_frames')\n",
            "import threading\ndef f() -> None:\n    getattr(threading, 'settrace')\n",
            "import threading as th\ndef f() -> None:\n    getattr(th, 'settrace')\n",
            "import inspect\ndef f() -> None:\n    getattr(inspect, 'currentframe')\n",
            "import inspect as ins\ndef f() -> None:\n    getattr(ins, 'stack')\n",
            "import os\ndef f() -> None:\n    getattr(os, '_exit')\n",
            "import os\ndef f() -> None:\n    getattr(os, 'execv')\n",
            "import os as o\ndef f() -> None:\n    getattr(o, '_exit', None)\n",
            "import builtins as b\nimport os\ndef f() -> None:\n    b.getattr(os, '_exit')\n",
            "from builtins import getattr as ga\nimport sys\ndef f() -> None:\n    ga(sys, '_getframe')\n",
            "import sys\ndef f() -> None:\n    getattr(sys, '_get' + 'frame')\n",
            "import os\ndef f(k: str) -> None:\n    getattr(os, k)\n",
            "import threading as th\ndef f() -> None:\n    getattr(th, f'{\"set\"}trace')\n",
            "import inspect\ndef f() -> None:\n    getattr(inspect, 'st' + 'ack')\n",
        )
        for src in cases:
            with self.subTest(src=src):
                _, _, _, findings = py_static.parse_and_map_python(
                    (("pkg/mod.py", src),),
                    whitelists,
                    _default_policy(),
                )
                self.assertIn("FORBIDDEN_PROBE_TAMPER", {f.code for f in findings})

    def test_050_parse_and_map_allows_benign_os_sys_threading_and_getattr(self) -> None:
        whitelists = (("pkg/ok.py", ("os", "sys", "threading", "inspect")),)
        src = (
            "import inspect\n"
            "import os\n"
            "import sys\n"
            "import threading\n"
            "def f(obj: object, name: str) -> tuple[str, str, object, object]:\n"
            "    a = os.path.join('a', 'b')\n"
            "    b = sys.version\n"
            "    c = threading.Lock()\n"
            "    d = getattr(sys, 'version', '')\n"
            "    e = getattr(os, 'name', '')\n"
            "    g = getattr(threading, 'Lock', None)\n"
            "    h = getattr(inspect, 'signature', None)\n"
            "    i = getattr(obj, '_exit', None)\n"
            "    j = getattr(obj, name, None)\n"
            "    return (a, b, c, (d, e, g, h, i, j))\n"
        )
        _, _, _, findings = py_static.parse_and_map_python(
            (("pkg/ok.py", src),),
            whitelists,
            _default_policy(),
        )
        self.assertEqual(findings, ())

    # --- 0.5.0 Upgrade Tests: FORBIDDEN_PROBE_TAMPER in validate_blind_test_ast ---

    def test_050_blind_test_blocks_probe_tamper_direct_aliased_and_from_import(self) -> None:
        cases = (
            "import sys\nsys._getframe()\n",
            "import sys\nsys.settrace(None)\n",
            "import sys\nsys.setprofile(None)\n",
            "import sys\n_ = sys.monitoring\n",
            "import sys\nsys._current_frames()\n",
            "import threading\nthreading.settrace(None)\n",
            "import inspect\ninspect.currentframe()\n",
            "import inspect\ninspect.stack()\n",
            "import os\nos._exit(0)\n",
            "import os\nos.execv('/bin/sh', ['sh'])\n",
            "import os\nos.execve('/bin/sh', ['sh'], {})\n",
            "import os\nos.execl('/bin/sh', 'sh')\n",
            "import sys as s\ns._getframe()\n",
            "import threading as th\nth.settrace(None)\n",
            "import inspect as ins\nins.currentframe()\n",
            "import inspect as ins\nins.stack()\n",
            "import os as o\no._exit(0)\n",
            "import os as o\no.execv('/bin/sh', ['sh'])\n",
            "import sys.monitoring as mon\n_ = mon\n",
            "from sys import _getframe as gf\ngf()\n",
            "from sys import _current_frames as cf\ncf()\n",
            "from threading import settrace as tst\ntst(None)\n",
            "from inspect import currentframe as icf\nicf()\n",
            "from inspect import stack as ist\nist()\n",
            "from os import _exit as oe\noe(0)\n",
            "from os import execv as ev\nev('/bin/sh', ['sh'])\n",
        )
        for src in cases:
            with self.subTest(src=src):
                findings = py_static.validate_blind_test_ast(src, (), ())
                tamper = [f for f in findings if f.code == "FORBIDDEN_PROBE_TAMPER"]
                self.assertGreaterEqual(len(tamper), 1)
                self.assertTrue(all(f.severity == "BLOCKING" for f in tamper))

    def test_050_blind_test_blocks_probe_tamper_getattr(self) -> None:
        cases = (
            "import sys\ngetattr(sys, '_getframe')\n",
            "import sys as s\ngetattr(s, 'settrace')\n",
            "import sys\ngetattr(sys, 'setprofile')\n",
            "import sys\ngetattr(sys, 'monitoring')\n",
            "import sys\ngetattr(sys, '_current_frames')\n",
            "import threading\ngetattr(threading, 'settrace')\n",
            "import threading as th\ngetattr(th, 'settrace', None)\n",
            "import inspect\ngetattr(inspect, 'currentframe')\n",
            "import inspect as ins\ngetattr(ins, 'stack')\n",
            "import os\ngetattr(os, '_exit')\n",
            "import os\ngetattr(os, 'execv')\n",
            "import os as o\ngetattr(o, '_exit', None)\n",
            "import builtins\nimport os\nbuiltins.getattr(os, '_exit')\n",
            "from builtins import getattr as ga\nimport sys\nga(sys, '_getframe')\n",
            "import sys\ngetattr(sys, '_get' + 'frame')\n",
            "import os\ngetattr(os, attr_name)\n",
            "import threading\ngetattr(threading, 'set' + 'trace')\n",
            "import inspect\ngetattr(inspect, 'st' + 'ack')\n",
        )
        for src in cases:
            with self.subTest(src=src):
                findings = py_static.validate_blind_test_ast(src, (), ())
                self.assertIn("FORBIDDEN_PROBE_TAMPER", {f.code for f in findings})

    def test_050_blind_test_allows_benign_os_sys_threading_and_getattr(self) -> None:
        src = (
            "import inspect\n"
            "import os\n"
            "import sys\n"
            "import threading\n"
            "def f(obj: object, name: str) -> None:\n"
            "    _ = os.path.join('a', 'b')\n"
            "    _ = sys.version\n"
            "    _ = threading.Lock()\n"
            "    _ = inspect.signature(f)\n"
            "    _ = getattr(sys, 'version', '')\n"
            "    _ = getattr(inspect, 'signature', None)\n"
            "    _ = getattr(obj, '_getframe', None)\n"
            "    _ = getattr(obj, name, None)\n"
        )
        self.assertEqual(py_static.validate_blind_test_ast(src, (), ()), ())

    # --- 0.6.0 Dark-Spot Closure: _literal_str_elts (__all__ handling) ---

    def test_060_extract_python_public_surface_dunder_all_literal_str_elts(self) -> None:
        list_src = (
            "__all__ = ['alpha', 'Beta', 123]\n"
            "def alpha() -> int:\n"
            "    return 1\n"
            "def hidden_public() -> int:\n"
            "    return 2\n"
            "class Beta:\n"
            "    pass\n"
        )
        tuple_src = (
            "__all__ = ('gamma',)\n"
            "def gamma() -> str:\n"
            "    return 'g'\n"
            "def extra() -> str:\n"
            "    return 'e'\n"
        )
        inv = py_static.extract_python_public_surface(
            (("pkg/a.py", list_src), ("pkg/b.py", tuple_src)),
            "",
        )
        self.assertEqual(inv.exports, ("Beta", "alpha", "gamma"))
        self.assertNotIn("hidden_public", inv.exports)
        self.assertNotIn("extra", inv.exports)

    # --- 0.6.0 Upgrade Tests (P2): Qualified Spot IDs, @overload, first_lineno & Duplicate Disambiguation ---

    def test_060_qualified_spot_ids_same_method_across_two_classes(self) -> None:
        src = (
            "class A:\n"
            "    def to_dict(self) -> dict:\n"
            "        return {'a': 1}\n"
            "\n"
            "class B:\n"
            "    def to_dict(self) -> dict:\n"
            "        return {'b': 2}\n"
            "\n"
            "class Outer:\n"
            "    class Inner:\n"
            "        def run(self) -> int:\n"
            "            return 3\n"
        )
        obs_spots, obs_metrics, _, _ = py_static.observe_legacy_python((("pkg/models.py", src),))
        map_spots, map_metrics, _, findings = py_static.parse_and_map_python(
            (("pkg/models.py", src),),
            (),
            _default_policy(),
        )
        self.assertEqual(findings, ())
        expected_spots = (
            ("pkg/models.py:A.to_dict", "pkg/models.py", 2, "A.to_dict"),
            ("pkg/models.py:B.to_dict", "pkg/models.py", 6, "B.to_dict"),
            ("pkg/models.py:Outer.Inner.run", "pkg/models.py", 11, "Outer.Inner.run"),
        )
        self.assertEqual(obs_spots.spots, expected_spots)
        self.assertEqual(map_spots.spots, expected_spots)
        self.assertEqual(
            tuple(m.symbol for m in obs_metrics),
            ("A.to_dict", "B.to_dict", "Outer.Inner.run"),
        )
        self.assertEqual(
            tuple(m.symbol for m in map_metrics),
            ("A.to_dict", "B.to_dict", "Outer.Inner.run"),
        )

    def test_060_qualified_spot_ids_nested_functions_and_methods(self) -> None:
        src = (
            "def outer(x: int) -> int:\n"
            "    def inner(y: int) -> int:\n"
            "        def leaf() -> int:\n"
            "            return y\n"
            "        return leaf()\n"
            "    class LocalCls:\n"
            "        def act(self) -> int:\n"
            "            return x\n"
            "    return inner(LocalCls().act())\n"
            "\n"
            "class Cls:\n"
            "    async def method(self) -> int:\n"
            "        async def helper() -> int:\n"
            "            return 1\n"
            "        return await helper()\n"
        )
        spots, metrics, _, _ = py_static.observe_legacy_python((("pkg/nested.py", src),))
        expected_ids = (
            "pkg/nested.py:outer",
            "pkg/nested.py:outer.<locals>.inner",
            "pkg/nested.py:outer.<locals>.inner.<locals>.leaf",
            "pkg/nested.py:outer.<locals>.LocalCls.act",
            "pkg/nested.py:Cls.method",
            "pkg/nested.py:Cls.method.<locals>.helper",
        )
        self.assertEqual(tuple(s[0] for s in spots.spots), expected_ids)
        self.assertEqual(
            tuple(m.symbol for m in metrics),
            (
                "outer",
                "outer.<locals>.inner",
                "outer.<locals>.inner.<locals>.leaf",
                "outer.<locals>.LocalCls.act",
                "Cls.method",
                "Cls.method.<locals>.helper",
            ),
        )

    def test_060_skips_overload_stubs_all_forms(self) -> None:
        src = (
            "import typing\n"
            "import typing as t\n"
            "import typing_extensions\n"
            "import typing_extensions as te\n"
            "from typing import overload\n"
            "from typing import overload as ov\n"
            "from typing_extensions import overload as te_ov\n"
            "\n"
            "@overload\n"
            "def parse(x: int) -> int: ...\n"
            "@typing.overload\n"
            "def parse(x: str) -> str: ...\n"
            "@t.overload\n"
            "def parse(x: bytes) -> bytes: ...\n"
            "@typing_extensions.overload\n"
            "def parse(x: float) -> float: ...\n"
            "@te.overload\n"
            "def parse(x: bool) -> bool: ...\n"
            "@ov\n"
            "def parse(x: list) -> list: ...\n"
            "@te_ov\n"
            "def parse(x: dict) -> dict: ...\n"
            "def parse(x: object) -> object:\n"
            "    return x\n"
            "\n"
            "class Svc:\n"
            "    @typing.overload\n"
            "    def get(self, k: int) -> int: ...\n"
            "    def get(self, k: object) -> object:\n"
            "        return k\n"
        )
        spots, metrics, _, _ = py_static.observe_legacy_python((("pkg/ov.py", src),))
        expected_spots = (
            ("pkg/ov.py:parse", "pkg/ov.py", 23, "parse"),
            ("pkg/ov.py:Svc.get", "pkg/ov.py", 29, "Svc.get"),
        )
        self.assertEqual(spots.spots, expected_spots)
        self.assertEqual(tuple(m.symbol for m in metrics), ("parse", "Svc.get"))

    def test_060_property_accessors_and_multi_decorator_first_lineno(self) -> None:
        src = (
            "def wrap_a(fn):\n"
            "    return fn\n"
            "\n"
            "class Box:\n"
            "    @property\n"
            "    def val(self) -> int:\n"
            "        return 1\n"
            "\n"
            "    @wrap_a\n"
            "    @val.setter\n"
            "    def val(self, v: int) -> None:\n"
            "        pass\n"
            "\n"
            "    @val.deleter\n"
            "    def val(self) -> None:\n"
            "        pass\n"
            "\n"
            "    @property\n"
            "    def readonly(self) -> int:\n"
            "        return 2\n"
        )
        obs_spots, obs_metrics, _, _ = py_static.observe_legacy_python((("pkg/box.py", src),))
        map_spots, map_metrics, _, findings = py_static.parse_and_map_python(
            (("pkg/box.py", src),),
            (),
            _default_policy(),
        )
        self.assertEqual(findings, ())
        expected_spots = (
            ("pkg/box.py:wrap_a", "pkg/box.py", 1, "wrap_a"),
            ("pkg/box.py:Box.val:L5", "pkg/box.py", 5, "Box.val"),
            ("pkg/box.py:Box.val:L9", "pkg/box.py", 9, "Box.val"),
            ("pkg/box.py:Box.val:L14", "pkg/box.py", 14, "Box.val"),
            ("pkg/box.py:Box.readonly", "pkg/box.py", 18, "Box.readonly"),
        )
        self.assertEqual(obs_spots.spots, expected_spots)
        self.assertEqual(map_spots.spots, expected_spots)
        self.assertEqual(
            tuple(m.symbol for m in obs_metrics),
            ("wrap_a", "Box.val", "Box.val", "Box.val", "Box.readonly"),
        )
        self.assertEqual(
            tuple(m.symbol for m in map_metrics),
            ("wrap_a", "Box.val", "Box.val", "Box.val", "Box.readonly"),
        )

    def test_060_conditional_if_else_duplicate_defs_disambiguated_all(self) -> None:
        src = (
            "FLAG = True\n"
            "def dec(fn):\n"
            "    return fn\n"
            "\n"
            "if FLAG:\n"
            "    @dec\n"
            "    def choose() -> int:\n"
            "        return 1\n"
            "else:\n"
            "    def choose() -> int:\n"
            "        return 2\n"
            "\n"
            "class Impl:\n"
            "    if FLAG:\n"
            "        def op(self) -> int:\n"
            "            return 10\n"
            "    else:\n"
            "        def op(self) -> int:\n"
            "            return 20\n"
        )
        obs_spots, obs_metrics, _, _ = py_static.observe_legacy_python((("pkg/cond.py", src),))
        map_spots, _, _, findings = py_static.parse_and_map_python(
            (("pkg/cond.py", src),),
            (),
            _default_policy(),
        )
        self.assertEqual(findings, ())
        expected_spots = (
            ("pkg/cond.py:dec", "pkg/cond.py", 2, "dec"),
            ("pkg/cond.py:choose:L6", "pkg/cond.py", 6, "choose"),
            ("pkg/cond.py:choose:L10", "pkg/cond.py", 10, "choose"),
            ("pkg/cond.py:Impl.op:L15", "pkg/cond.py", 15, "Impl.op"),
            ("pkg/cond.py:Impl.op:L18", "pkg/cond.py", 18, "Impl.op"),
        )
        self.assertEqual(obs_spots.spots, expected_spots)
        self.assertEqual(map_spots.spots, expected_spots)
        self.assertEqual(
            tuple(m.symbol for m in obs_metrics),
            ("dec", "choose", "choose", "Impl.op", "Impl.op"),
        )


if __name__ == "__main__":
    unittest.main()
