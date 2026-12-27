from __future__ import annotations

import json
import unittest

from reharn.core import role_contract_core as rcc


class TestRoleContractCore(unittest.TestCase):
    def test_get_role_spec_positive(self) -> None:
        cb = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        self.assertEqual(cb.role, "code_builder")
        self.assertIn("test_blind.py", cb.denied_artifacts)
        self.assertIn("decisions.json", cb.denied_artifacts)
        self.assertIn("submit_unit_source", cb.allowed_fns)
        oa4 = rcc.get_role_spec("overall_auditor", "KP4", None)
        self.assertIn("decisions.json", oa4.denied_artifacts)

    def test_get_role_spec_rejects_invalid_combo_and_unit_id(self) -> None:
        with self.assertRaises(ValueError):
            rcc.get_role_spec("code_builder", "KP3", None)
        with self.assertRaises(ValueError):
            rcc.get_role_spec("overall_auditor", "KP1c", "unexpected")
        with self.assertRaises(ValueError):
            rcc.get_role_spec("root_admin", "KP1a", None)

    def test_get_fn_spec_positive(self) -> None:
        spec = rcc.get_fn_spec("submit_unit_source")
        self.assertEqual(spec.kind, "submit")
        schema = json.loads(spec.params_schema_json)
        self.assertEqual(schema.get("type"), "object")

    def test_get_fn_spec_blocks_forbidden_tools(self) -> None:
        for tool in ("bash", "shell", "write_file", "edit_file"):
            with self.assertRaises(ValueError):
                rcc.get_fn_spec(tool)

    def test_render_role_fn_schemas_positive(self) -> None:
        spec = rcc.get_role_spec("architect", "KP2a", "ir_core")
        schemas = rcc.render_role_fn_schemas(spec)
        names = tuple(name for name, _ in schemas)
        self.assertIn("submit_unit_design", names)
        for _, raw in schemas:
            parsed = json.loads(raw)
            self.assertIn("parameters", parsed)

    def test_render_role_fn_schemas_no_forbidden_tools(self) -> None:
        for role, stage, uid in (
            ("restructure_agent", "KP1a", None),
            ("overall_auditor", "KP1c", None),
            ("overall_auditor", "KP4", None),
            ("architect", "KP2a", "u1"),
            ("cold_auditor", "KP2b", "u1"),
            ("code_builder", "KP3", "u1"),
        ):
            spec = rcc.get_role_spec(role, stage, uid)
            names = {n for n, _ in rcc.render_role_fn_schemas(spec)}
            self.assertTrue(names.isdisjoint({"bash", "shell", "write_file", "edit_file"}))

    def test_filter_role_artifacts_strips_blind_tests_and_decisions(self) -> None:
        cb = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        filtered = rcc.filter_role_artifacts(
            cb,
            ("design.md", "units/ir_core/test_blind.py", "decisions.json", "upstream.json"),
        )
        self.assertIn("design.md", filtered)
        self.assertNotIn("units/ir_core/test_blind.py", filtered)
        self.assertNotIn("decisions.json", filtered)

    def test_verify_cross_model_diversity(self) -> None:
        ok, _ = rcc.verify_cross_model_diversity("anthropic", "openai")
        self.assertTrue(ok)
        bad_same, _ = rcc.verify_cross_model_diversity("OpenAI", " openai ")
        self.assertFalse(bad_same)
        bad_empty, _ = rcc.verify_cross_model_diversity("", "openai")
        self.assertFalse(bad_empty)

    def test_sanitize_display_output_redacts_secrets(self) -> None:
        raw = "ok line\nBearer abcdef1234567890XYZ\nkey=sk-1234567890abcdef123456"
        redacted, labels = rcc.sanitize_display_output(raw)
        self.assertNotIn("abcdef1234567890XYZ", redacted)
        self.assertNotIn("sk-1234567890abcdef123456", redacted)
        self.assertTrue(len(labels) >= 1)

    def test_sanitize_display_output_keeps_clean_text(self) -> None:
        clean = "KP3 sealed unit ir_core successfully"
        redacted, labels = rcc.sanitize_display_output(clean)
        self.assertEqual(redacted, clean)
        self.assertEqual(labels, ())


if __name__ == "__main__":
    unittest.main()
