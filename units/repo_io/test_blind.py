"""Blind unittest suite for reharn.units.repo_io."""

import hashlib
import json
import os
import tempfile
import unittest

from reharn.core.ir_core import RepoCutEntry, RepoCutPlan
from reharn.units import repo_io


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_text(root: str, rel: str, content: str) -> None:
    full_path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w", encoding="utf-8") as fh:
        fh.write(content)


_SKIPPED_DIR_SAMPLES = (
    ".git/config",
    ".venv/lib/site.py",
    "venv/lib/site.py",
    "__pycache__/app.cpython-311.pyc",
    "build/artifact.o",
    "dist/pkg.whl",
    ".pytest_cache/v/cache/lastfailed",
    ".mypy_cache/3.11/app.data.json",
    ".ruff_cache/0.5/cache",
    ".reharn/state.json",
    "node_modules/pkg/index.js",
)


class TestRepoIo(unittest.TestCase):
    def test_load_config_text_positive_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "reharn.toml")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write('room_driver = "bwrap"\n')
            old_val = os.environ.get("REHARN_CONFIG")
            try:
                if "REHARN_CONFIG" in os.environ:
                    del os.environ["REHARN_CONFIG"]
                text = repo_io.load_config_text(tmp)
                self.assertIn("bwrap", text)
                alt_path = os.path.join(tmp, "alt.toml")
                with open(alt_path, "w", encoding="utf-8") as fh:
                    fh.write('room_driver = "clean_dir"\n')
                os.environ["REHARN_CONFIG"] = alt_path
                alt_text = repo_io.load_config_text(tmp)
                self.assertIn("clean_dir", alt_text)
            finally:
                if old_val is None:
                    os.environ.pop("REHARN_CONFIG", None)
                else:
                    os.environ["REHARN_CONFIG"] = old_val

    def test_load_config_text_missing_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_val = os.environ.pop("REHARN_CONFIG", None)
            try:
                with self.assertRaises((FileNotFoundError, ValueError)):
                    repo_io.load_config_text(tmp)
            finally:
                if old_val is not None:
                    os.environ["REHARN_CONFIG"] = old_val

    def test_read_repo_snapshot_positive_and_fp_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "app.py"), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
            with open(os.path.join(tmp, "structure_map.md"), "w", encoding="utf-8") as fh:
                fh.write("# map\n")
            snap = repo_io.read_repo_snapshot(tmp, None)
            paths = [p for p, _ in snap.files]
            self.assertIn("app.py", paths)
            self.assertIn("structure_map.md", paths)
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(tmp, "0" * 64)

    def test_list_repo_tree_bounded_filters_denied_and_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "src"))
            with open(os.path.join(tmp, "src", "a.py"), "w", encoding="utf-8") as fh:
                fh.write("a = 1\n")
            with open(os.path.join(tmp, "src", "b.py"), "w", encoding="utf-8") as fh:
                fh.write("b = 2\n")
            with open(os.path.join(tmp, ".env"), "w", encoding="utf-8") as fh:
                fh.write("SECRET=1\n")
            with open(os.path.join(tmp, "src", "test_blind.py"), "w", encoding="utf-8") as fh:
                fh.write("# hidden\n")
            entries = repo_io.list_repo_tree_bounded(tmp, "", 10)
            self.assertIn("src/a.py", entries)
            self.assertNotIn(".env", entries)
            self.assertNotIn("src/test_blind.py", entries)
            capped = repo_io.list_repo_tree_bounded(tmp, "", 1)
            self.assertEqual(len(capped), 1)

    def test_read_repo_file_bounded_positive_and_adversarial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            secret_file = os.path.join(outside, "secret.txt")
            with open(secret_file, "w", encoding="utf-8") as fh:
                fh.write("TOP_SECRET")
            with open(os.path.join(tmp, "ok.py"), "w", encoding="utf-8") as fh:
                fh.write("print('ok')\n")
            with open(os.path.join(tmp, ".env"), "w", encoding="utf-8") as fh:
                fh.write("API_KEY=nope\n")
            os.symlink(secret_file, os.path.join(tmp, "escape.txt"))
            self.assertIn("print('ok')", repo_io.read_repo_file_bounded(tmp, "ok.py", 1024))
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.read_repo_file_bounded(tmp, ".env", 1024)
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.read_repo_file_bounded(tmp, "../secret.txt", 1024)
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.read_repo_file_bounded(tmp, "escape.txt", 1024)
            with self.assertRaises(ValueError):
                repo_io.read_repo_file_bounded(tmp, "ok.py", 2)

    def test_write_atomic_text_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "sub", "hello.txt")
            repo_io.write_atomic_text(out_path, "hello world\n")
            with open(out_path, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "hello world\n")
            manifest_path = os.path.join(tmp, ".build_manifest.json")
            repo_io.write_build_manifest(
                manifest_path,
                (("a.py", _sha256_bytes(b"a")),),
                "basefp",
            )
            with open(manifest_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["baseline_fp"], "basefp")
            self.assertIn("a.py", data["files"])

    def test_apply_overlay_as_patch_positive_and_preserves_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as base:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            keep_bytes = b"keep_me = True\n"
            with open(os.path.join(legacy, "keep.py"), "wb") as fh:
                fh.write(keep_bytes)
            with open(os.path.join(legacy, "core.py"), "wb") as fh:
                fh.write(b"v = 1\n")
            with open(os.path.join(overlay, "core.py"), "wb") as fh:
                fh.write(b"v = 2\n")
            plan = RepoCutPlan(
                entries=(
                    RepoCutEntry("keep.py", "preserve", "s1", "KEEP_COMPAT", "keep"),
                    RepoCutEntry("core.py", "reconstruct", "s1", "KEEP_COMPAT", "fix"),
                ),
                preserve_hashes=(("keep.py", _sha256_bytes(keep_bytes)),),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertTrue(result.preserve_verified)
            self.assertEqual(result.applied_files, ("core.py",))
            self.assertIn("-v = 1", result.diff_text)
            self.assertIn("+v = 2", result.diff_text)
            with open(os.path.join(legacy, "core.py"), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "v = 1\n")
            with open(os.path.join(target, "core.py"), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "v = 2\n")

    def test_apply_overlay_as_patch_rejects_disjoint_symlink_and_preserve_write(self) -> None:
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as outside:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            with open(os.path.join(legacy, "keep.py"), "wb") as fh:
                fh.write(b"keep = 1\n")
            plan = RepoCutPlan(
                entries=(RepoCutEntry("keep.py", "preserve", "s1", "KEEP_COMPAT", "k"),),
                preserve_hashes=(("keep.py", _sha256_bytes(b"keep = 1\n")),),
            )
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, legacy, plan)
            with open(os.path.join(overlay, "keep.py"), "wb") as fh:
                fh.write(b"hacked = 1\n")
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            os.remove(os.path.join(overlay, "keep.py"))
            ext = os.path.join(outside, "evil.py")
            with open(ext, "wb") as fh:
                fh.write(b"evil\n")
            os.symlink(ext, os.path.join(overlay, "core.py"))
            plan2 = RepoCutPlan(
                entries=(RepoCutEntry("core.py", "reconstruct", "s1", "KEEP_COMPAT", "c"),),
                preserve_hashes=(),
            )
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan2)
            os.remove(os.path.join(overlay, "core.py"))
            os.symlink(ext, os.path.join(legacy, "bad_link.py"))
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan2)

    def test_read_repo_snapshot_excludes_all_skipped_dirs_and_venv_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            host_py = os.path.join(outside, "host_python")
            with open(host_py, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            _write_text(tmp, "app.py", "x = 1\n")
            _write_text(tmp, "build_config.py", "cfg = True\n")
            _write_text(tmp, "src/mod.py", "y = 2\n")
            _write_text(tmp, "src/dist_utils/helper.py", "z = 3\n")
            _write_text(tmp, "structure_map.md", "# map\n")
            for rel in _SKIPPED_DIR_SAMPLES:
                _write_text(tmp, rel, "ignored\n")
            nested_skipped = (
                "src/__pycache__/mod.cpython-311.pyc",
                "src/node_modules/dep/index.js",
                "src/.pytest_cache/step",
                "src/.mypy_cache/sub.json",
                "src/.ruff_cache/sub.json",
                "src/build/out.o",
                "src/dist/sub.whl",
                "src/.venv/lib/x.py",
                "src/venv/lib/x.py",
            )
            for rel in nested_skipped:
                _write_text(tmp, rel, "ignored\n")
            os.makedirs(os.path.join(tmp, ".venv", "bin"), exist_ok=True)
            os.symlink(host_py, os.path.join(tmp, ".venv", "bin", "python"))
            snap = repo_io.read_repo_snapshot(tmp, None)
            expected = (
                "app.py",
                "build_config.py",
                "src/dist_utils/helper.py",
                "src/mod.py",
                "structure_map.md",
            )
            self.assertEqual(tuple(p for p, _ in snap.files), expected)
            self.assertEqual(tuple(p for p, _ in snap.file_hashes), expected)
            snap_verified = repo_io.read_repo_snapshot(tmp, snap.map_fp)
            self.assertEqual(snap_verified.map_fp, snap.map_fp)

    def test_read_repo_snapshot_rejects_out_of_tree_symlinks_in_scanned_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            secret = os.path.join(outside, "secret.txt")
            with open(secret, "w", encoding="utf-8") as fh:
                fh.write("secret\n")
            _write_text(tmp, "src/ok.py", "ok = 1\n")
            os.makedirs(os.path.join(tmp, ".venv", "bin"), exist_ok=True)
            os.symlink(secret, os.path.join(tmp, ".venv", "bin", "python"))
            root_link = os.path.join(tmp, "bad.py")
            os.symlink(secret, root_link)
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(tmp, None)
            os.remove(root_link)
            nested_link = os.path.join(tmp, "src", "escape.py")
            os.symlink(secret, nested_link)
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(tmp, None)
            os.remove(nested_link)
            dir_link = os.path.join(tmp, "src", "ext_dir")
            os.symlink(outside, dir_link)
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(tmp, None)

    def test_apply_overlay_as_patch_excludes_skipped_dirs_and_preserves_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as outside:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            host_py = os.path.join(outside, "host_python")
            with open(host_py, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            keep_bytes = b"keep = 1\n"
            _write_text(legacy, "keep.py", "keep = 1\n")
            _write_text(legacy, "core.py", "v = 1\n")
            _write_text(legacy, "seam.py", "s = 1\n")
            _write_text(legacy, "src/dist_utils/ok.py", "ok = True\n")
            for rel in _SKIPPED_DIR_SAMPLES:
                _write_text(legacy, rel, "ignored\n")
            _write_text(legacy, "src/__pycache__/ok.cpython-311.pyc", "pyc\n")
            os.makedirs(os.path.join(legacy, ".venv", "bin"), exist_ok=True)
            os.symlink(host_py, os.path.join(legacy, ".venv", "bin", "python"))
            _write_text(overlay, "core.py", "v = 2\n")
            _write_text(overlay, "seam.py", "s = 2\n")
            plan = RepoCutPlan(
                entries=(
                    RepoCutEntry("keep.py", "preserve", "s1", "KEEP_COMPAT", "k"),
                    RepoCutEntry("core.py", "reconstruct", "s1", "KEEP_COMPAT", "r"),
                    RepoCutEntry("seam.py", "adapt", "s1", "KEEP_COMPAT", "a"),
                ),
                preserve_hashes=(("keep.py", _sha256_bytes(keep_bytes)),),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertTrue(result.preserve_verified)
            self.assertEqual(result.applied_files, ("core.py", "seam.py"))
            self.assertIn("+v = 2", result.diff_text)
            self.assertIn("+s = 2", result.diff_text)
            self.assertTrue(os.path.exists(os.path.join(target, "src", "dist_utils", "ok.py")))
            for skipped_dir in (
                ".git",
                ".venv",
                "venv",
                "__pycache__",
                "build",
                "dist",
                ".pytest_cache",
                ".mypy_cache",
                ".ruff_cache",
                ".reharn",
                "node_modules",
            ):
                self.assertFalse(os.path.exists(os.path.join(target, skipped_dir)))
            self.assertFalse(os.path.exists(os.path.join(target, "src", "__pycache__")))
            self.assertTrue(os.path.islink(os.path.join(legacy, ".venv", "bin", "python")))
            self.assertTrue(os.path.exists(os.path.join(legacy, "node_modules", "pkg", "index.js")))
            with open(os.path.join(legacy, "core.py"), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "v = 1\n")

    def test_apply_overlay_as_patch_rejects_nested_symlink_unmapped_and_nonempty_target(self) -> None:
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as outside:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            ext = os.path.join(outside, "evil.py")
            with open(ext, "w", encoding="utf-8") as fh:
                fh.write("evil = 1\n")
            _write_text(legacy, "src/core.py", "v = 1\n")
            os.makedirs(os.path.join(legacy, ".venv", "bin"), exist_ok=True)
            os.symlink(ext, os.path.join(legacy, ".venv", "bin", "python"))
            plan = RepoCutPlan(
                entries=(RepoCutEntry("src/core.py", "reconstruct", "s1", "KEEP_COMPAT", "r"),),
                preserve_hashes=(),
            )
            nested_link = os.path.join(legacy, "src", "escape.py")
            os.symlink(ext, nested_link)
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            os.remove(nested_link)
            dir_link = os.path.join(legacy, "src", "escape_dir")
            os.symlink(outside, dir_link)
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            os.remove(dir_link)
            _write_text(overlay, "unmapped.py", "x = 1\n")
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            os.remove(os.path.join(overlay, "unmapped.py"))
            _write_text(overlay, "src/core.py", "v = 2\n")
            _write_text(target, "existing.txt", "occupied\n")
            with self.assertRaises((FileExistsError, ValueError)):
                repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)

    def test_bounded_tree_and_read_negative_caps_and_denied_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write_text(tmp, "ok.py", "x = 1\n")
            _write_text(tmp, ".env", "SECRET=1\n")
            _write_text(tmp, ".env.local", "SECRET=2\n")
            _write_text(tmp, "cert.pem", "PEM\n")
            _write_text(tmp, "priv.key", "KEY\n")
            _write_text(tmp, "store.p12", "P12\n")
            _write_text(tmp, "sub/decisions.json", "{}\n")
            _write_text(tmp, ".git/HEAD", "ref: refs/heads/main\n")
            os.symlink(os.path.join(tmp, ".env"), os.path.join(tmp, "env_alias.txt"))
            with self.assertRaises(ValueError):
                repo_io.list_repo_tree_bounded(tmp, "", 0)
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.list_repo_tree_bounded(tmp, ".git", 10)
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.list_repo_tree_bounded(tmp, "../", 10)
            with self.assertRaises(ValueError):
                repo_io.read_repo_file_bounded(tmp, "ok.py", 0)
            for denied in (
                ".env.local",
                "cert.pem",
                "priv.key",
                "store.p12",
                "sub/decisions.json",
                "env_alias.txt",
            ):
                with self.assertRaises((PermissionError, ValueError)):
                    repo_io.read_repo_file_bounded(tmp, denied, 1024)


if __name__ == "__main__":
    unittest.main()
