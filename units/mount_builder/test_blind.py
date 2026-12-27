import pathlib
import tempfile
import unittest

from reharn.adapters.sandbox import mount_builder
from reharn.core.ir_core import RoleSpec


def _builder_role() -> RoleSpec:
    return RoleSpec(
        role="code_builder",
        stage="KP3",
        unit_scoped=True,
        unit_id="u1",
        system_prompt="build unit",
        allowed_read_artifacts=("design.md", "builder_projection.json"),
        denied_artifacts=("test_blind.py", "decisions.json"),
        allowed_fns=("submit_unit_source",),
    )


class TestMountBuilder(unittest.TestCase):
    def test_stage_room_slice_positive_and_denylist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mounts = mount_builder.stage_room_slice(
                room_dir=tmp,
                role_spec=_builder_role(),
                artifacts=(
                    ("design.md", "# design"),
                    ("test_blind.py", "SECRET TEST"),
                    ("decisions.json", "SECRET DECISIONS"),
                ),
                data_nodes=("node_a",),
            )
            self.assertEqual(len(mounts), 1)
            self.assertTrue(mounts[0].read_only)
            slice_dir = pathlib.Path(mounts[0].source_path)
            self.assertTrue((slice_dir / "design.md").exists())
            self.assertFalse((slice_dir / "test_blind.py").exists())
            self.assertFalse((slice_dir / "decisions.json").exists())

    def test_stage_room_slice_rejects_traversal_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            role = RoleSpec(
                role="code_builder",
                stage="KP3",
                unit_scoped=True,
                unit_id="u1",
                system_prompt="build unit",
                allowed_read_artifacts=("../escape.txt",),
                denied_artifacts=("test_blind.py", "decisions.json"),
                allowed_fns=("submit_unit_source",),
            )
            with self.assertRaises(ValueError):
                mount_builder.stage_room_slice(
                    room_dir=tmp,
                    role_spec=role,
                    artifacts=(("../escape.txt", "boom"),),
                    data_nodes=(),
                )

    def test_resolve_runtime_mounts_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = pathlib.Path(tmp) / "legacy"
            venv = pathlib.Path(tmp) / "venv"
            wh = pathlib.Path(tmp) / "wheels"
            legacy.mkdir()
            venv.mkdir()
            wh.mkdir()
            mounts = mount_builder.resolve_runtime_mounts(str(legacy), str(venv), str(wh))
            self.assertEqual(len(mounts), 3)
            self.assertTrue(all(m.read_only for m in mounts))
            kinds = {m.kind for m in mounts}
            self.assertEqual(kinds, {"legacy_ro", "runtime", "wheelhouse"})

    def test_resolve_runtime_mounts_rejects_traversal_and_tilde(self) -> None:
        with self.assertRaises(ValueError):
            mount_builder.resolve_runtime_mounts("~/secret_repo", None, None)
        with self.assertRaises(ValueError):
            mount_builder.resolve_runtime_mounts("/tmp/a/../etc", None, None)


if __name__ == "__main__":
    unittest.main()
