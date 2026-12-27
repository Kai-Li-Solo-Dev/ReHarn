from __future__ import annotations

import json
import unittest

from reharn.core import ir_core, role_contract_core as rcc, room_core

_VALID_TOML = """
max_audit_attempts = 3
max_unit_roundtrips = 3
max_seam_roundtrips = 2
network_mode = "offline"
network_allowlist = []
room_driver = "bwrap"
max_room_steps = 20
max_repo_read_bytes = 65536
http_timeout_sec = 60

[[endpoints]]
role = "code_builder"
family = "openai"
endpoint = "https://api.example.com/v1/chat/completions"
model = "gpt-test"
api_key_env = "REHARN_BUILDER_API_KEY"
"""


class TestRoomCore(unittest.TestCase):
    def test_parse_harness_config_positive(self) -> None:
        cfg, findings = room_core.parse_harness_config(_VALID_TOML)
        self.assertEqual(findings, ())
        self.assertEqual(cfg.room_driver, "bwrap")
        self.assertEqual(cfg.endpoints[0].api_key_env, "REHARN_BUILDER_API_KEY")

    def test_parse_harness_config_rejects_policy_key_and_bad_env(self) -> None:
        bad = _VALID_TOML + '\nstdlib_only = true\n'
        _, findings = room_core.parse_harness_config(bad)
        self.assertIn("CONFIG_FORBIDDEN_POLICY_KEY", {f.code for f in findings})
        bad_env = _VALID_TOML.replace("REHARN_BUILDER_API_KEY", "AWS_SECRET_ACCESS_KEY")
        _, findings2 = room_core.parse_harness_config(bad_env)
        self.assertIn("CONFIG_DISALLOWED_API_KEY_ENV", {f.code for f in findings2})

    def test_build_room_manifest_and_admission_positive(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        mounts = (ir_core.SupplyMount("slice", "/ro", "/slice", True),)
        manifest, findings = room_core.build_room_manifest(
            "KP3", "code_builder", "ir_core", "/work", cfg, ("PATH",), mounts, True
        )
        self.assertIsNotNone(manifest)
        self.assertEqual(findings, ())
        assert manifest is not None
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        self.assertEqual(room_core.validate_room_admission(manifest, role_spec), ())

    def test_build_room_manifest_blocks_api_key_env_leak(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        manifest, findings = room_core.build_room_manifest(
            "KP3",
            "code_builder",
            "ir_core",
            "/work",
            cfg,
            ("REHARN_API_KEY",),
            (),
            False,
        )
        self.assertIsNone(manifest)
        self.assertIn("MANIFEST_FORBIDDEN_API_KEY_ENV", {f.code for f in findings})

    def test_validate_room_admission_rejects_writable_mount_and_api_key(self) -> None:
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        bad_manifest = ir_core.RoomManifest(
            stage="KP3",
            role="code_builder",
            unit_id="ir_core",
            work_dir="/work",
            network_mode="offline",
            network_allowlist=(),
            driver_name="bwrap",
            allowed_env=("REHARN_BUILDER_API_KEY",),
            mounts=(ir_core.SupplyMount("legacy_ro", "/l", "/l", False),),
            allowed_system_fns=("bash",),
            max_steps=5,
            max_read_bytes=1024,
            child_trace_fd=3,
        )
        codes = {f.code for f in room_core.validate_room_admission(bad_manifest, role_spec)}
        self.assertIn("ADMISSION_API_KEY_LEAK", codes)
        self.assertIn("ADMISSION_WRITABLE_MOUNT", codes)
        self.assertIn("ADMISSION_FORBIDDEN_TOOL", codes)

    def test_dispatch_system_fn_effect_and_denied_artifact(self) -> None:
        cfg, _ = room_core.parse_harness_config(_VALID_TOML)
        manifest, _ = room_core.build_room_manifest(
            "KP3", "code_builder", "ir_core", "/work", cfg, (), (), True
        )
        assert manifest is not None
        role_spec = rcc.get_role_spec("code_builder", "KP3", "ir_core")
        ctx = ir_core.DispatchContext(None, None, "", False, 0)
        probe_call = ir_core.SystemFnCall("c1", "run_unit_probe", "KP3", "code_builder", "ir_core", "{}")
        res, eff = room_core.dispatch_system_fn(probe_call, manifest, role_spec, (), None, ctx)
        self.assertIsNone(res)
        self.assertIsNotNone(eff)
        assert eff is not None
        self.assertEqual(eff.effect_kind, "run_unit_probe")
        read_call = ir_core.SystemFnCall(
            "c2",
            "read_artifact",
            "KP3",
            "code_builder",
            "ir_core",
            json.dumps({"key": "units/ir_core/test_blind.py"}),
        )
        res2, eff2 = room_core.dispatch_system_fn(
            read_call,
            manifest,
            role_spec,
            (("units/ir_core/test_blind.py", "secret"),),
            None,
            ctx,
        )
        self.assertIsNone(eff2)
        self.assertIsNotNone(res2)
        assert res2 is not None
        self.assertFalse(res2.ok)


if __name__ == "__main__":
    unittest.main()
