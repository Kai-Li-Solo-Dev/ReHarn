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
        self.assertTrue(len(findings) > 0)

    def test_check_cross_unit_handoffs(self) -> None:
        _, _, _, _, units = map_core.parse_structure_map(_SAMPLE_MAP)
        sig_irs = (
            ir_core.SignatureIR("ir_core", "compute_fingerprint", ("bytes",), "str"),
            ir_core.SignatureIR("ports_core", "resolve_plugin_id", ("str", "tuple", "str"), "tuple"),
        )
        self.assertEqual(map_core.check_cross_unit_handoffs(units, sig_irs), ())
        missing = map_core.check_cross_unit_handoffs(units, sig_irs[:1])
        self.assertTrue(len(missing) > 0)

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
        self.assertTrue(len(findings) >= 2)


if __name__ == "__main__":
    unittest.main()
