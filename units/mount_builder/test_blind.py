import pathlib
import tempfile
import unittest

from reharn.adapters.sandbox import mount_builder
from reharn.core.ir_core import RoleSpec


def _builder_role(allowed: tuple[str, ...] = ("design.md", "builder_projection.json")) -> RoleSpec:
    return RoleSpec(
        role="code_builder",
        stage="KP3",
        unit_scoped=True,
        unit_id="u1",
        system_prompt="build unit",
        allowed_read_artifacts=allowed,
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
                data_nodes=("node_a", "node_b"),
            )
            self.assertEqual(len(mounts), 1)
            self.assertEqual(mounts[0].kind, "slice")
            self.assertEqual(mounts[0].target_path, "/room/slice")
            self.assertTrue(mounts[0].read_only)
            slice_dir = pathlib.Path(mounts[0].source_path)
            self.assertEqual((slice_dir / "design.md").read_text(encoding="utf-8"), "# design")
            self.assertFalse((slice_dir / "test_blind.py").exists())
            self.assertFalse((slice_dir / "decisions.json").exists())
            self.assertEqual(
                (slice_dir / "data_nodes.txt").read_text(encoding="utf-8").splitlines(),
                ["node_a", "node_b"],
            )

    def test_stage_room_slice_rejects_bad_keys_and_escaping_symlink(self) -> None:
        bad_keys = ("../escape.txt", "/etc/passwd", "~/secret.txt", "a\x00b.txt", ".", "")
        with tempfile.TemporaryDirectory() as tmp:
            for bad_key in bad_keys:
                with self.subTest(bad_key=bad_key):
                    with self.assertRaises(ValueError):
                        mount_builder.stage_room_slice(
                            room_dir=tmp,
                            role_spec=_builder_role(allowed=(bad_key,)),
                            artifacts=((bad_key, "boom"),),
                            data_nodes=(),
                        )
            outside = pathlib.Path(tmp) / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            slice_dir = pathlib.Path(tmp) / "room" / "slice"
            slice_dir.mkdir(parents=True)
            (slice_dir / "design.md").symlink_to(outside)
            with self.assertRaises(ValueError):
                mount_builder.stage_room_slice(
                    room_dir=str(pathlib.Path(tmp) / "room"),
                    role_spec=_builder_role(),
                    artifacts=(("design.md", "overwrite"),),
                    data_nodes=(),
                )

    def test_stage_room_slice_rejects_slice_root_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            outside_dir = root / "outside_dir"
            outside_dir.mkdir()
            for idx, target in enumerate((pathlib.Path.home(), outside_dir)):
                room = root / f"room_{idx}"
                room.mkdir()
                (room / "slice").symlink_to(target)
                with self.subTest(target=str(target)):
                    with self.assertRaises(ValueError):
                        mount_builder.stage_room_slice(
                            room_dir=str(room),
                            role_spec=_builder_role(),
                            artifacts=(("design.md", "escape"),),
                            data_nodes=(),
                        )
            self.assertFalse((outside_dir / "design.md").exists())

    def test_stage_room_slice_rejects_bad_room_dir_and_data_nodes(self) -> None:
        home_real = pathlib.Path.home().resolve()
        ancestors = tuple(str(p) for p in home_real.parents)
        bad_rooms = ("~", "$HOME", str(home_real), "/root", *ancestors, "/tmp/a/../b", "/tmp/bad\x00dir")
        for bad_room in bad_rooms:
            with self.subTest(bad_room=bad_room):
                with self.assertRaises(ValueError):
                    mount_builder.stage_room_slice(
                        room_dir=bad_room,
                        role_spec=_builder_role(),
                        artifacts=(),
                        data_nodes=(),
                    )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                mount_builder.stage_room_slice(
                    room_dir=tmp,
                    role_spec=_builder_role(),
                    artifacts=(),
                    data_nodes=("../escape_node",),
                )

    def test_resolve_runtime_mounts_positive_binds_venv_at_resolved_path(self) -> None:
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
            by_kind = {m.kind: m for m in mounts}
            self.assertEqual(set(by_kind), {"legacy_ro", "runtime", "wheelhouse"})
            self.assertEqual(by_kind["legacy_ro"].source_path, str(legacy.resolve()))
            self.assertEqual(by_kind["legacy_ro"].target_path, "/room/legacy")
            self.assertEqual(by_kind["runtime"].source_path, str(venv.resolve()))
            self.assertEqual(by_kind["runtime"].target_path, str(venv.resolve()))
            self.assertEqual(by_kind["wheelhouse"].source_path, str(wh.resolve()))
            self.assertEqual(by_kind["wheelhouse"].target_path, "/room/wheelhouse")

    def test_resolve_runtime_mounts_rejects_home_root_traversal_and_nul(self) -> None:
        home = pathlib.Path.home()
        home_ancestors = tuple(str(p) for p in home.resolve().parents)
        bad_paths = (
            "~",
            "~/",
            "~/secret_repo",
            "$HOME",
            "$HOME/",
            "${HOME}",
            str(home),
            f"{home}/",
            "/root",
            "/root/",
            "/",
            *home_ancestors,
            "/tmp/a/../etc",
            "/tmp/bad\x00path",
            "",
        )
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mount_builder.resolve_runtime_mounts(bad, None, None)

        with tempfile.TemporaryDirectory() as tmp:
            legacy = pathlib.Path(tmp) / "legacy"
            legacy.mkdir()
            for idx, link_target in enumerate((home, *home.resolve().parents)):
                bad_link = pathlib.Path(tmp) / f"link_home_or_ancestor_{idx}"
                bad_link.symlink_to(link_target)
                with self.subTest(link_target=str(link_target)):
                    with self.assertRaises(ValueError):
                        mount_builder.resolve_runtime_mounts(str(bad_link), None, None)
            opt_bad = ("~", "$HOME", str(home), "/root", "/", *home_ancestors, "/tmp/x/../y", "/tmp/v\x00")
            for bad_opt in opt_bad:
                with self.subTest(bad_venv=bad_opt):
                    with self.assertRaises(ValueError):
                        mount_builder.resolve_runtime_mounts(str(legacy), bad_opt, None)
                with self.subTest(bad_wh=bad_opt):
                    with self.assertRaises(ValueError):
                        mount_builder.resolve_runtime_mounts(str(legacy), None, bad_opt)

    def test_resolve_runtime_mounts_allows_explicit_subdir_under_home(self) -> None:
        home = pathlib.Path.home()
        repo_sub = home / "reharn_explicit_repo_subdir"
        venv_sub = repo_sub / ".venv"
        mounts = mount_builder.resolve_runtime_mounts(str(repo_sub), str(venv_sub), None)
        self.assertEqual(len(mounts), 2)
        self.assertTrue(all(m.read_only for m in mounts))
        self.assertEqual(mounts[0].kind, "legacy_ro")
        self.assertEqual(mounts[0].source_path, str(repo_sub.resolve()))
        self.assertEqual(mounts[0].target_path, "/room/legacy")
        self.assertEqual(mounts[1].kind, "runtime")
        self.assertEqual(mounts[1].source_path, str(venv_sub.resolve()))
        self.assertEqual(mounts[1].target_path, str(venv_sub.resolve()))

    def test_resolve_runtime_mounts_venv_base_python_prefix_outside_system(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "legacy"
            base_prefix = root / "uv_python" / "cpython-3.12"
            base_bin = base_prefix / "bin"
            venv = root / "venv"
            venv_bin = venv / "bin"
            legacy.mkdir()
            base_bin.mkdir(parents=True)
            venv_bin.mkdir(parents=True)
            base_py = base_bin / "python3.12"
            base_py.write_text("#!/bin/sh\n", encoding="utf-8")
            (venv_bin / "python").symlink_to(base_py)

            mounts = mount_builder.resolve_runtime_mounts(str(legacy), str(venv), None)
            self.assertEqual(len(mounts), 3)
            self.assertTrue(all(m.read_only for m in mounts))
            runtime_mounts = [m for m in mounts if m.kind == "runtime"]
            self.assertEqual(len(runtime_mounts), 2)
            self.assertEqual(runtime_mounts[0].source_path, str(venv.resolve()))
            self.assertEqual(runtime_mounts[0].target_path, str(venv.resolve()))
            self.assertEqual(runtime_mounts[1].source_path, str(base_prefix.resolve()))
            self.assertEqual(runtime_mounts[1].target_path, str(base_prefix.resolve()))

    def test_resolve_runtime_mounts_venv_python3_fallback_and_chained_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "legacy"
            base_prefix = root / "pyenv" / "3.12.4"
            (base_prefix / "bin").mkdir(parents=True)
            base_py = base_prefix / "bin" / "python3.12"
            base_py.write_text("#!/bin/sh\n", encoding="utf-8")
            legacy.mkdir()

            venv_py3 = root / "venv_py3_only"
            (venv_py3 / "bin").mkdir(parents=True)
            (venv_py3 / "bin" / "python3").symlink_to(base_py)
            mounts_py3 = mount_builder.resolve_runtime_mounts(str(legacy), str(venv_py3), None)
            runtime_targets = [(m.source_path, m.target_path) for m in mounts_py3 if m.kind == "runtime"]
            self.assertEqual(
                runtime_targets,
                [
                    (str(venv_py3.resolve()), str(venv_py3.resolve())),
                    (str(base_prefix.resolve()), str(base_prefix.resolve())),
                ],
            )

            venv_chain = root / "venv_chain"
            (venv_chain / "bin").mkdir(parents=True)
            (venv_chain / "bin" / "python3").symlink_to(base_py)
            (venv_chain / "bin" / "python").symlink_to("python3")
            mounts_chain = mount_builder.resolve_runtime_mounts(str(legacy), str(venv_chain), None)
            chain_targets = [(m.source_path, m.target_path) for m in mounts_chain if m.kind == "runtime"]
            self.assertEqual(
                chain_targets,
                [
                    (str(venv_chain.resolve()), str(venv_chain.resolve())),
                    (str(base_prefix.resolve()), str(base_prefix.resolve())),
                ],
            )
            self.assertTrue(all(m.read_only for m in mounts_chain))

    def test_resolve_runtime_mounts_omits_extra_mount_for_system_and_in_venv_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "legacy"
            legacy.mkdir()
            for idx, sys_target in enumerate(
                ("/usr/bin/python3", "/lib/py/bin/python3", "/lib64/py/bin/python3", "/bin/python3")
            ):
                venv = root / f"venv_sys_{idx}"
                (venv / "bin").mkdir(parents=True)
                (venv / "bin" / "python").symlink_to(sys_target)
                with self.subTest(sys_target=sys_target):
                    mounts = mount_builder.resolve_runtime_mounts(str(legacy), str(venv), None)
                    runtime_mounts = [m for m in mounts if m.kind == "runtime"]
                    self.assertEqual(len(runtime_mounts), 1)
                    self.assertEqual(runtime_mounts[0].source_path, str(venv.resolve()))
                    self.assertEqual(runtime_mounts[0].target_path, str(venv.resolve()))

            venv_local = root / "venv_local"
            (venv_local / "bin").mkdir(parents=True)
            local_py3 = venv_local / "bin" / "python3"
            local_py3.write_text("#!/bin/sh\n", encoding="utf-8")
            (venv_local / "bin" / "python").symlink_to("python3")
            mounts_local = mount_builder.resolve_runtime_mounts(str(legacy), str(venv_local), None)
            runtime_local = [m for m in mounts_local if m.kind == "runtime"]
            self.assertEqual(len(runtime_local), 1)
            self.assertEqual(runtime_local[0].source_path, str(venv_local.resolve()))

    def test_resolve_runtime_mounts_rejects_base_prefix_resolving_to_home_root_or_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "legacy"
            legacy.mkdir()
            home_real = pathlib.Path.home().resolve()
            bad_targets = [str(home_real / "bin" / "python3"), "/root/bin/python3", "/python3"]
            for anc in home_real.parents:
                if anc != pathlib.Path("/"):
                    bad_targets.append(str(anc / "bin" / "python3"))
            for idx, bad_target in enumerate(bad_targets):
                venv = root / f"venv_bad_{idx}"
                (venv / "bin").mkdir(parents=True)
                (venv / "bin" / "python").symlink_to(bad_target)
                with self.subTest(bad_target=bad_target):
                    with self.assertRaises(ValueError):
                        mount_builder.resolve_runtime_mounts(str(legacy), str(venv), None)


if __name__ == "__main__":
    unittest.main()
