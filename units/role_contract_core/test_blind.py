from __future__ import annotations

import json
import unittest

from reharn.core.ir_core import RoleSpec
from reharn.core.role_contract_core import (
    FORBIDDEN_AGENT_TOOLS,
    VALID_ROLES,
    build_role_packet_contract,
    filter_role_artifacts,
    get_fn_spec,
    get_role_spec,
    render_role_fn_schemas,
    sanitize_display_output,
    verify_cross_model_diversity,
)


class TestRoleSpecsAndFnSpecs(unittest.TestCase):
    def test_valid_roles_and_forbidden_tools_constants(self) -> None:
        self.assertIn("code_builder", VALID_ROLES)
        self.assertIn("cold_auditor", VALID_ROLES)
        self.assertIn("overall_auditor", VALID_ROLES)
        for tool in ("bash", "shell", "write_file", "edit_file"):
            self.assertIn(tool, FORBIDDEN_AGENT_TOOLS)

    def test_get_role_spec_all_valid_pairs(self) -> None:
        non_unit_pairs = (
            ("restructure_agent", "KP1a"),
            ("overall_auditor", "KP1c"),
            ("overall_auditor", "KP4"),
            ("human", "KP1b"),
        )
        for role, stage in non_unit_pairs:
            spec = get_role_spec(role, stage, None)
            self.assertEqual(spec.role, role)
            self.assertEqual(spec.stage, stage)
            self.assertFalse(spec.unit_scoped)
            self.assertIsNone(spec.unit_id)

        unit_pairs = (
            ("architect", "KP2a"),
            ("cold_auditor", "KP2b"),
            ("code_builder", "KP3"),
        )
        for role, stage in unit_pairs:
            spec = get_role_spec(role, stage, "  unit_alpha  ")
            self.assertEqual(spec.role, role)
            self.assertEqual(spec.stage, stage)
            self.assertTrue(spec.unit_scoped)
            self.assertEqual(spec.unit_id, "unit_alpha")

    def test_get_role_spec_blindness_invariants(self) -> None:
        kp3 = get_role_spec("code_builder", "KP3", "u1")
        self.assertIn("test_blind.py", kp3.denied_artifacts)
        self.assertIn("decisions.json", kp3.denied_artifacts)

        kp1c = get_role_spec("overall_auditor", "KP1c", None)
        kp4 = get_role_spec("overall_auditor", "KP4", None)
        kp2b = get_role_spec("cold_auditor", "KP2b", "u1")
        self.assertIn("decisions.json", kp1c.denied_artifacts)
        self.assertIn("decisions.json", kp4.denied_artifacts)
        self.assertIn("decisions.json", kp2b.denied_artifacts)
        self.assertNotIn("test_blind.py", kp2b.denied_artifacts)

    def test_get_role_spec_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            get_role_spec("unknown_role", "KP1a", None)
        with self.assertRaises(ValueError):
            get_role_spec("code_builder", "KP3", None)
        with self.assertRaises(ValueError):
            get_role_spec("code_builder", "KP3", "   ")
        with self.assertRaises(ValueError):
            get_role_spec("overall_auditor", "KP1c", "u1")

    def test_get_fn_spec_valid_forbidden_and_unknown(self) -> None:
        spec = get_fn_spec("submit_unit_source")
        self.assertEqual(spec.fn_name, "submit_unit_source")
        self.assertEqual(spec.kind, "submit")
        parsed = json.loads(spec.params_schema_json)
        self.assertEqual(parsed["required"], ["source"])

        for tool in FORBIDDEN_AGENT_TOOLS:
            with self.assertRaises(ValueError):
                get_fn_spec(tool)

        with self.assertRaises(ValueError):
            get_fn_spec("nonexistent_fn")

    def test_render_role_fn_schemas(self) -> None:
        kp3 = get_role_spec("code_builder", "KP3", "u1")
        schemas = render_role_fn_schemas(kp3)
        names = tuple(name for name, _ in schemas)
        self.assertEqual(names, kp3.allowed_fns)
        for name, raw_json in schemas:
            obj = json.loads(raw_json)
            self.assertEqual(obj["name"], name)
            self.assertIn("parameters", obj)

        human = get_role_spec("human", "KP1b", None)
        self.assertEqual(render_role_fn_schemas(human), ())


class TestArtifactFilteringDiversityAndRedaction(unittest.TestCase):
    def test_filter_role_artifacts_enforces_blindness(self) -> None:
        kp3 = get_role_spec("code_builder", "KP3", "u1")
        keys = (
            "design.md",
            "units/u1/test_blind.py",
            "units\\u1\\test_blind.py",
            "trust/decisions.json",
            "upstream_sigs.txt",
        )
        kept = filter_role_artifacts(kp3, keys)
        self.assertEqual(kept, ("design.md", "upstream_sigs.txt"))

        kp2b = get_role_spec("cold_auditor", "KP2b", "u1")
        kept_auditor = filter_role_artifacts(
            kp2b, ("design.md", "test_blind.py", "decisions.json")
        )
        self.assertEqual(kept_auditor, ("design.md", "test_blind.py"))

    def test_filter_role_artifacts_hard_deny_and_explicit_allowlist(self) -> None:
        weak_builder = RoleSpec(
            role="code_builder",
            stage="KP3",
            unit_scoped=True,
            unit_id="u1",
            system_prompt="build",
            allowed_read_artifacts=("design.md", "test_blind.py", "decisions.json"),
            denied_artifacts=(),
            allowed_fns=("read_artifact",),
        )
        kept = filter_role_artifacts(
            weak_builder,
            ("design.md", "other.md", "test_blind.py", "decisions.json"),
        )
        self.assertEqual(kept, ("design.md",))

    def test_verify_cross_model_diversity(self) -> None:
        ok, msg = verify_cross_model_diversity("Claude", "DeepSeek")
        self.assertTrue(ok)
        self.assertIn("claude", msg)

        same_ok, same_msg = verify_cross_model_diversity("  OpenAI ", "openai")
        self.assertFalse(same_ok)
        self.assertIn("openai", same_msg)

        empty_ok, _ = verify_cross_model_diversity("", "claude")
        self.assertFalse(empty_ok)
        empty_ok2, _ = verify_cross_model_diversity("claude", "   ")
        self.assertFalse(empty_ok2)

    def test_sanitize_display_output(self) -> None:
        clean, labels = sanitize_display_output("all checks passed")
        self.assertEqual(clean, "all checks passed")
        self.assertEqual(labels, ())

        raw = (
            "ant=sk-ant-1234567890abcdef "
            "oai=sk-abcdef1234567890 "
            "hdr=Bearer tok_1234567890ab "
            "aws=AKIA1234567890ABCDEF "
            "kv=api_key=secret_value_123456"
        )
        redacted, found = sanitize_display_output(raw)
        self.assertNotIn("sk-ant-1234567890abcdef", redacted)
        self.assertNotIn("sk-abcdef1234567890", redacted)
        self.assertNotIn("tok_1234567890ab", redacted)
        self.assertNotIn("AKIA1234567890ABCDEF", redacted)
        self.assertNotIn("secret_value_123456", redacted)
        self.assertEqual(
            found,
            ("anthropic_key", "openai_key", "bearer_token", "aws_key", "api_key_kv"),
        )


class TestBuildRolePacketContract(unittest.TestCase):
    def test_all_six_aliases_and_case_whitespace_normalization(self) -> None:
        expected = (
            ("kp1a", None, "restructure_agent", "KP1a", None),
            (" KP1C ", None, "overall_auditor", "KP1c", None),
            ("Kp2A", "u_core", "architect", "KP2a", "u_core"),
            ("kp2b", " u_core ", "cold_auditor", "KP2b", "u_core"),
            ("KP3", "u_core", "code_builder", "KP3", "u_core"),
            ("  kp4", None, "overall_auditor", "KP4", None),
        )
        for alias, unit_id, exp_role, exp_stage, exp_unit in expected:
            spec, allowed, denied = build_role_packet_contract(alias, unit_id, ())
            self.assertEqual(spec.role, exp_role)
            self.assertEqual(spec.stage, exp_stage)
            self.assertEqual(spec.unit_id, exp_unit)
            self.assertEqual(allowed, ())
            self.assertEqual(denied, ())

    def test_unknown_alias_and_unit_id_errors(self) -> None:
        for bad_alias in ("", "   ", "kp1b", "kp5", "code_builder", "unknown"):
            with self.assertRaises(ValueError):
                build_role_packet_contract(bad_alias, None, ())

        for unit_alias in ("kp2a", "kp2b", "kp3"):
            with self.assertRaises(ValueError):
                build_role_packet_contract(unit_alias, None, ())
            with self.assertRaises(ValueError):
                build_role_packet_contract(unit_alias, "   ", ())

        for repo_alias in ("kp1a", "kp1c", "kp4"):
            with self.assertRaises(ValueError):
                build_role_packet_contract(repo_alias, "u1", ())

    def test_kp3_blocks_path_spoofed_and_variant_blind_artifacts(self) -> None:
        candidates = (
            ("design.md", "units/u1/design.md"),
            ("harmless.txt", "units/u1/test_blind.py"),
            ("harmless_win.txt", "units\\u1\\test_blind.py"),
            ("harmless_pyc.txt", "units/u1/test_blind.pyc"),
            ("harmless_pycache.txt", "units/u1/__pycache__/test_blind.cpython-312.pyc"),
            ("harmless_bak.txt", "units/u1/test_blind.py.bak"),
            ("harmless_tilde.txt", "units/u1/test_blind.py~"),
            ("harmless_swp.txt", "units/u1/.test_blind.py.swp"),
            ("harmless_dir.txt", "units/test_blind.py/leak.txt"),
            ("units/u1/test_blind.py", "units/u1/clean_alias.txt"),
            ("harmless_upper.txt", "units/u1/TEST_BLIND.PY"),
            ("harmless_dec.txt", "trust/decisions.json"),
            ("harmless_dec_bak.txt", "trust/decisions.json.bak"),
            ("upstream_sigs.txt", "units/u1/upstream_sigs.txt"),
            ("test_blind_notes.md", "units/u1/test_blind_notes.md"),
        )
        spec, allowed, denied = build_role_packet_contract("kp3", "u1", candidates)
        self.assertEqual(spec.role, "code_builder")
        self.assertEqual(
            allowed,
            (
                ("design.md", "units/u1/design.md"),
                ("upstream_sigs.txt", "units/u1/upstream_sigs.txt"),
                ("test_blind_notes.md", "units/u1/test_blind_notes.md"),
            ),
        )
        self.assertEqual(denied, tuple(sorted(set(denied))))
        self.assertIn("test_blind.py", denied)
        self.assertIn("test_blind.pyc", denied)
        self.assertIn("test_blind.cpython-312.pyc", denied)
        self.assertIn("test_blind.py.bak", denied)
        self.assertIn("test_blind.py~", denied)
        self.assertIn("decisions.json", denied)
        self.assertIn("decisions.json.bak", denied)

    def test_cold_and_overall_auditors_block_decisions_variants(self) -> None:
        candidates = (
            ("structure_map.md", "run/structure_map.md"),
            ("design.md", "units/u1/design.md"),
            ("test_blind.py", "units/u1/test_blind.py"),
            ("spoofed_a.txt", "trust/decisions.json"),
            ("spoofed_b.txt", "trust/decisions.json.bak"),
            ("spoofed_c.txt", "trust/DECISIONS.JSON~"),
        )

        _, allowed_kp1c, denied_kp1c = build_role_packet_contract("kp1c", None, candidates)
        self.assertEqual(len(allowed_kp1c), 3)
        self.assertIn("decisions.json", denied_kp1c)
        self.assertIn("decisions.json.bak", denied_kp1c)

        _, allowed_kp2b, denied_kp2b = build_role_packet_contract("kp2b", "u1", candidates)
        self.assertIn(("test_blind.py", "units/u1/test_blind.py"), allowed_kp2b)
        self.assertIn("decisions.json", denied_kp2b)
        self.assertIn("decisions.json.bak", denied_kp2b)

        _, allowed_kp4, denied_kp4 = build_role_packet_contract("kp4", None, candidates)
        self.assertEqual(len(allowed_kp4), 3)
        self.assertIn("decisions.json", denied_kp4)
        self.assertIn("decisions.json.bak", denied_kp4)

    def test_kp1a_blocks_test_blind_and_decisions(self) -> None:
        candidates = (
            ("repo_scan.json", "run/repo_scan.json"),
            ("spoof_tb.txt", "units/u1/test_blind.py"),
            ("spoof_dec.txt", "trust/decisions.json.bak"),
        )
        _, allowed, denied = build_role_packet_contract("kp1a", None, candidates)
        self.assertEqual(allowed, (("repo_scan.json", "run/repo_scan.json"),))
        self.assertEqual(denied, ("decisions.json.bak", "test_blind.py"))


if __name__ == "__main__":
    unittest.main()
