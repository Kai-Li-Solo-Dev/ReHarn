from __future__ import annotations

import unittest

from reharn.core import ir_core, map_core

_SAMPLE_MAP = """
```toml
[target_policy]
lang = "python"
stdlib_only = true
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = []
require_load_purity = true

[tier_policy]
tiers = ["core", "unit"]

[tier_policy.allowed_deps]
core = ["core"]
unit = ["core", "unit"]

[tier_policy.unit_exceptions]

[ir_schema]
Finding = "code:str, severity:str"

[unit.ir_core]
unit_id = "ir_core"
order = 1
file = "reharn/core/ir_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "IR definitions"
invariants = ["frozen"]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = ["def compute_fingerprint(payload: bytes) -> str:"]

[unit.ports_core]
unit_id = "ports_core"
order = 2
file = "reharn/core/ports_core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["ir_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Ports"
invariants = ["pure"]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = ["def resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]:"]
```
"""


class TestMapCore(unittest.TestCase):
    def test_parse_structure_map_and_ir_defs(self) -> None:
        tp, tier, cut, surfaces, units = map_core.parse_structure_map(_SAMPLE_MAP)
        self.assertEqual(tp.lang, "python")
        self.assertEqual(len(units), 2)
        self.assertEqual(tier.tiers, ("core", "unit"))
        self.assertIsInstance(cut, ir_core.RepoCutPlan)
        self.assertEqual(surfaces, ())
        ir_defs = map_core.parse_ir_definitions(_SAMPLE_MAP)
        self.assertEqual(len(ir_defs), 1)
        self.assertIn("Finding", ir_defs[0])

    def test_parse_structure_map_rejects_missing_policy(self) -> None:
        with self.assertRaises(ValueError):
            map_core.parse_structure_map("no toml blocks here")

    def test_validate_unit_dag_positive_and_cycle(self) -> None:
        _, tier, _, _, units = map_core.parse_structure_map(_SAMPLE_MAP)
        self.assertEqual(map_core.validate_unit_dag(tier, units), ())
        bad_a = ir_core.UnitContract(
            "a", 1, "a.py", "core", "reconstruct", ("b",), (), (), "r", (), 6, 3, 25, ()
        )
        bad_b = ir_core.UnitContract(
            "b", 2, "b.py", "core", "reconstruct", ("a",), (), (), "r", (), 6, 3, 25, ()
        )
        findings = map_core.validate_unit_dag(tier, (bad_a, bad_b))
        codes = {f.code for f in findings}
        self.assertIn("DAG_CYCLE", codes)
        self.assertIn("DAG_ORDER_VIOLATION", codes)

    def test_check_cross_unit_handoffs(self) -> None:
        _, _, _, _, units = map_core.parse_structure_map(_SAMPLE_MAP)
        sig_irs = (
            ir_core.SignatureIR("ir_core", "compute_fingerprint", ("bytes",), "str"),
            ir_core.SignatureIR("ports_core", "resolve_plugin_id", ("str", "tuple", "str"), "tuple"),
        )
        self.assertEqual(map_core.check_cross_unit_handoffs(units, sig_irs), ())
        missing = map_core.check_cross_unit_handoffs(units, sig_irs[:1])
        self.assertEqual([f.code for f in missing], ["HANDOFF_MISSING_SIG_IR"])

    def test_slice_and_project_builder_orders(self) -> None:
        _, _, _, surfaces, units = map_core.parse_structure_map(_SAMPLE_MAP)
        u_slice = map_core.slice_unit_order(units, "ports_core", ("Finding = str",), surfaces)
        self.assertEqual(u_slice.unit_contract.unit_id, "ports_core")
        self.assertEqual(len(u_slice.upstream_signatures), 1)
        design_md = "```python\nfrom __future__ import annotations\n```\ndef resolve_plugin_id(requested_id: str, registered_ids: tuple[str, ...], kind: str) -> tuple[bool, str]:\n"
        spec, suite = map_core.parse_design_and_blind_suite(
            "ports_core",
            u_slice.slice_fp,
            design_md,
            "import unittest\nSECRET_TEST_MARKER = 1\n",
        )
        proj = map_core.project_builder_orders(spec, design_md, u_slice.upstream_signatures)
        self.assertNotIn("SECRET_TEST_MARKER", proj.design_md)
        self.assertEqual(
            map_core.validate_unit_design_spec(u_slice.unit_contract, spec, suite),
            (),
        )

    def test_validate_unit_design_spec_rejects_mismatch(self) -> None:
        _, _, _, _, units = map_core.parse_structure_map(_SAMPLE_MAP)
        spec = ir_core.DesignSpec("ir_core", "fp1", "", ())
        suite = ir_core.BlindTestSuite("ir_core", "fp2", "t.py", "", "x" * 64)
        findings = map_core.validate_unit_design_spec(units[0], spec, suite)
        codes = {f.code for f in findings}
        self.assertIn("DESIGN_SLICE_FP_MISMATCH", codes)
        self.assertIn("DESIGN_EMPTY_TESTS", codes)
        self.assertIn("DESIGN_MISSING_SIGNATURE", codes)

    def test_validate_unit_design_spec_missing_signature(self) -> None:
        contract = ir_core.UnitContract(
            "missing_sig_unit",
            1,
            "pkg/missing_sig_unit.py",
            "core",
            "adapt",
            (),
            (),
            (),
            "Missing signature check",
            (),
            6,
            3,
            25,
            (
                "def present_fn(x: int) -> int:",
                "async def missing_async(y: str) -> bool:",
            ),
        )
        design_md = (
            "```python\nfrom __future__ import annotations\n```\n"
            "def present_fn(x: int) -> int:\n"
        )
        spec, suite = map_core.parse_design_and_blind_suite(
            "missing_sig_unit",
            "e" * 64,
            design_md,
            "import unittest\n",
        )
        findings = map_core.validate_unit_design_spec(contract, spec, suite)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "DESIGN_MISSING_SIGNATURE")
        self.assertEqual(findings[0].pointer, "missing_async")

    def test_parse_design_async_def_single_line(self) -> None:
        expected_sig = "async def fetch_item(url: str, timeout: float = 5.0) -> bytes:"
        contract = ir_core.UnitContract(
            "async_unit",
            1,
            "pkg/async_unit.py",
            "core",
            "adapt",
            (),
            (),
            (),
            "Async fetcher",
            (),
            6,
            3,
            25,
            (expected_sig,),
        )
        design_md = (
            "## Exact Imports (`unit_preamble`)\n"
            "```python\nfrom __future__ import annotations\n```\n"
            + expected_sig
            + "\n"
        )
        spec, suite = map_core.parse_design_and_blind_suite(
            "async_unit",
            "a" * 64,
            design_md,
            "import unittest\n",
        )
        self.assertEqual(len(spec.symbols), 1)
        self.assertEqual(spec.symbols[0][0], "fetch_item")
        self.assertEqual(spec.symbols[0][1], expected_sig)
        self.assertEqual(map_core.validate_unit_design_spec(contract, spec, suite), ())
        sig_irs = (ir_core.SignatureIR("async_unit", "fetch_item", ("str", "float"), "bytes"),)
        self.assertEqual(map_core.check_cross_unit_handoffs((contract,), sig_irs), ())

    def test_parse_design_multiline_def_nested_parens_and_brackets(self) -> None:
        expected_sig = (
            "def combine_records(\n"
            "    items: tuple[tuple[str, int], ...],\n"
            "    default_pair: tuple[int, str] = (0, 'none'),\n"
            "    nested: tuple[int, tuple[int, int]] = (1, (2, 3)),\n"
            ") -> tuple[\n"
            "    str,\n"
            "    tuple[int, ...],\n"
            "]:"
        )
        contract = ir_core.UnitContract(
            "multi_unit",
            1,
            "pkg/multi_unit.py",
            "core",
            "adapt",
            (),
            (),
            (),
            "Multi-line parser",
            (),
            6,
            3,
            25,
            (
                "def combine_records(items: tuple[tuple[str, int], ...], default_pair: tuple[int, str] = (0, 'none'), nested: tuple[int, tuple[int, int]] = (1, (2, 3))) -> tuple[str, tuple[int, ...]]:",
            ),
        )
        design_md = (
            "```python\nfrom __future__ import annotations\n```\n"
            + expected_sig
            + "\n"
        )
        spec, suite = map_core.parse_design_and_blind_suite(
            "multi_unit",
            "b" * 64,
            design_md,
            "import unittest\n",
        )
        self.assertEqual(len(spec.symbols), 1)
        self.assertEqual(spec.symbols[0][0], "combine_records")
        self.assertEqual(spec.symbols[0][1], expected_sig)
        self.assertEqual(map_core.validate_unit_design_spec(contract, spec, suite), ())

    def test_parse_design_multiline_async_def_and_multiple_symbols(self) -> None:
        expected_first = (
            "async def stream_batches(\n"
            "    urls: tuple[str, ...],\n"
            "    limits: tuple[int, int] = (4, 16),\n"
            ") -> tuple[bytes, ...]:"
        )
        expected_second = (
            "def summarize_batch(\n"
            "    chunks: tuple[bytes, ...],\n"
            ") -> int:"
        )
        contract = ir_core.UnitContract(
            "async_multi",
            1,
            "pkg/async_multi.py",
            "core",
            "adapt",
            (),
            (),
            (),
            "Multi-line async",
            (),
            6,
            3,
            25,
            (
                "async def stream_batches(urls: tuple[str, ...], limits: tuple[int, int] = (4, 16)) -> tuple[bytes, ...]:",
                "def summarize_batch(chunks: tuple[bytes, ...]) -> int:",
            ),
        )
        design_md = (
            "```python\nfrom __future__ import annotations\n```\n"
            + expected_first
            + "\n\n"
            + expected_second
            + "\n"
        )
        spec, suite = map_core.parse_design_and_blind_suite(
            "async_multi",
            "c" * 64,
            design_md,
            "import unittest\n",
        )
        self.assertEqual([entry[0] for entry in spec.symbols], ["stream_batches", "summarize_batch"])
        self.assertEqual(spec.symbols[0][1], expected_first)
        self.assertEqual(spec.symbols[1][1], expected_second)
        self.assertEqual(map_core.validate_unit_design_spec(contract, spec, suite), ())

    def test_parse_design_string_literals_and_comments_with_parens(self) -> None:
        sig_f = 'def f(sep: str = ")") -> str:'
        sig_g = 'def g(sep: str = "(") -> Literal["]"]:'
        sig_h = (
            "async def h(\n"
            "    a: int,  # 1) item\n"
            "    b: str = ')',\n"
            ") -> tuple[\n"
            "    str,  # 2] note\n"
            "]:"
        )
        design_md = (
            "```python\nfrom __future__ import annotations\n```\n"
            + sig_f
            + "\n"
            + sig_g
            + "\n"
            + sig_h
            + "\n"
        )
        spec, _ = map_core.parse_design_and_blind_suite(
            "tok_unit",
            "f" * 64,
            design_md,
            "import unittest\n",
        )
        self.assertEqual([entry[0] for entry in spec.symbols], ["f", "g", "h"])
        self.assertEqual(spec.symbols[0][1], sig_f)
        self.assertEqual(spec.symbols[1][1], sig_g)
        self.assertEqual(spec.symbols[2][1], sig_h)

    def test_parse_design_ignores_unbalanced_and_colonless_fragments(self) -> None:
        expected_valid = "async def valid_endpoint(req: tuple[str, ...]) -> bool:"
        design_md = (
            "```python\nfrom __future__ import annotations\n```\n"
            "def broken_unbalanced(x: int\n"
            "def missing_colon(y: str) -> str\n"
            + expected_valid
            + "\n"
        )
        spec, _ = map_core.parse_design_and_blind_suite(
            "edge_unit",
            "d" * 64,
            design_md,
            "import unittest\n",
        )
        self.assertEqual([entry[0] for entry in spec.symbols], ["valid_endpoint"])
        self.assertEqual(spec.symbols[0][1], expected_valid)

    def test_parse_structure_map_repo_cut_plan_and_validation(self) -> None:
        cut_section = (
            "[repo_cut.keep]\n"
            'path = "pkg/keep.py"\n'
            'cut_scope = "preserve"\n'
            'subsystem = "legacy"\n'
            'compat_verdict = "KEEP_COMPAT"\n'
            'rationale = "keep untouched"\n\n'
            "[repo_cut.core]\n"
            'path = "pkg/core.py"\n'
            'cut_scope = "reconstruct"\n'
            'subsystem = "core"\n'
            'compat_verdict = "KEEP_COMPAT"\n'
            'rationale = "rebuild"\n\n'
            "[repo_cut.preserve_hashes]\n"
            '"pkg/keep.py" = "abc123"\n'
        )
        valid_md = _SAMPLE_MAP.replace("[ir_schema]", cut_section + "\n[ir_schema]")
        _, _, cut_plan, _, _ = map_core.parse_structure_map(valid_md)
        self.assertEqual(len(cut_plan.entries), 2)
        self.assertEqual(cut_plan.preserve_hashes, (("pkg/keep.py", "abc123"),))

        bad_scope_md = _SAMPLE_MAP.replace(
            "[ir_schema]",
            '[repo_cut.bad]\npath = "pkg/bad.py"\ncut_scope = "unknown"\n\n[ir_schema]',
        )
        with self.assertRaises(ValueError):
            map_core.parse_structure_map(bad_scope_md)

        conflict_md = _SAMPLE_MAP.replace(
            "[ir_schema]",
            '[repo_cut.a]\npath = "pkg/dup.py"\ncut_scope = "preserve"\n\n'
            '[repo_cut.b]\npath = "pkg/dup.py"\ncut_scope = "adapt"\n\n[ir_schema]',
        )
        with self.assertRaises(ValueError):
            map_core.parse_structure_map(conflict_md)


if __name__ == "__main__":
    unittest.main()
