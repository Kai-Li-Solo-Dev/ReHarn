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


if __name__ == "__main__":
    unittest.main()
