"""Blind unittest suite for reharn.units.repo_io."""

import hashlib
import json
import os
import tempfile
import unittest
import warnings

from reharn.core.ir_core import RepoCutEntry, RepoCutPlan
from reharn.units import repo_io


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_text(root: str, rel: str, content: str) -> None:
    full_path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _write_bytes(root: str, rel: str, data: bytes) -> None:
    full_path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "wb") as fh:
        fh.write(data)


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

_EXTENDED_SKIPPED_DIR_SAMPLES = (
    ".tox/py311/lib/site.py",
    ".nox/tests/lib/site.py",
    ".eggs/pkg.egg/mod.py",
    "htmlcov/index.html",
    ".hg/dirstate",
    ".svn/entries",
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
            map_bytes = b"# map\n"
            with open(os.path.join(tmp, "structure_map.md"), "wb") as fh:
                fh.write(map_bytes)
            snap = repo_io.read_repo_snapshot(tmp, None)
            paths = [p for p, _ in snap.files]
            self.assertIn("app.py", paths)
            self.assertIn("structure_map.md", paths)
            self.assertEqual(snap.map_fp, _sha256_bytes(map_bytes))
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

    def test_apply_overlay_as_patch_preserve_verified_false_on_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as base:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            _write_text(legacy, "keep.py", "keep_me = True\n")
            _write_text(legacy, "core.py", "v = 1\n")
            _write_text(overlay, "core.py", "v = 2\n")
            plan_mismatch = RepoCutPlan(
                entries=(
                    RepoCutEntry("keep.py", "preserve", "s1", "KEEP_COMPAT", "keep"),
                    RepoCutEntry("core.py", "reconstruct", "s1", "KEEP_COMPAT", "fix"),
                ),
                preserve_hashes=(("keep.py", "0" * 64),),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan_mismatch)
            self.assertFalse(result.preserve_verified)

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
            _write_text(tmp, "certs.key/readme.txt", "allowed dir\n")
            _write_text(tmp, ".env", "SECRET=1\n")
            _write_text(tmp, ".env.local", "SECRET=2\n")
            _write_text(tmp, "cert.pem", "PEM\n")
            _write_text(tmp, "priv.key", "KEY\n")
            _write_text(tmp, "store.p12", "P12\n")
            _write_text(tmp, "sub/decisions.json", "{}\n")
            _write_text(tmp, ".git/HEAD", "ref: refs/heads/main\n")
            _write_text(tmp, "sub/.git/config", "[core]\n")
            os.symlink(os.path.join(tmp, ".env"), os.path.join(tmp, "env_alias.txt"))
            entries = repo_io.list_repo_tree_bounded(tmp, "", 100)
            self.assertIn("ok.py", entries)
            self.assertIn("certs.key/readme.txt", entries)
            self.assertNotIn("env_alias.txt", entries)
            self.assertNotIn("sub/.git/config", entries)
            self.assertEqual(
                repo_io.read_repo_file_bounded(tmp, "certs.key/readme.txt", 1024),
                "allowed dir\n",
            )
            with self.assertRaises(ValueError):
                repo_io.list_repo_tree_bounded(tmp, "", 0)
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.list_repo_tree_bounded(tmp, ".git", 10)
            with self.assertRaises((PermissionError, ValueError)):
                repo_io.list_repo_tree_bounded(tmp, "sub/.git", 10)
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
                "sub/.git/config",
                "env_alias.txt",
            ):
                with self.assertRaises((PermissionError, ValueError)):
                    repo_io.read_repo_file_bounded(tmp, denied, 1024)

    def test_extended_skip_dirs_excluded_in_snapshot_and_patch(self) -> None:
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as outside:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            host_py = os.path.join(outside, "host_python")
            with open(host_py, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            _write_text(legacy, "pkg/app.py", "v = 1\n")
            for rel in _EXTENDED_SKIPPED_DIR_SAMPLES:
                _write_text(legacy, rel, "ignored\n")
                _write_text(legacy, f"pkg/{rel}", "ignored\n")
            os.makedirs(os.path.join(legacy, ".tox", "py311", "bin"), exist_ok=True)
            os.symlink(host_py, os.path.join(legacy, ".tox", "py311", "bin", "python"))
            snap = repo_io.read_repo_snapshot(legacy, None)
            self.assertEqual(tuple(p for p, _ in snap.files), ("pkg/app.py",))
            _write_text(overlay, "pkg/app.py", "v = 2\n")
            plan = RepoCutPlan(
                entries=(RepoCutEntry("pkg/app.py", "adapt", "s1", "KEEP_COMPAT", "a"),),
                preserve_hashes=(),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertEqual(result.applied_files, ("pkg/app.py",))
            for skipped_dir in (".tox", ".nox", ".eggs", "htmlcov", ".hg", ".svn"):
                self.assertFalse(os.path.exists(os.path.join(target, skipped_dir)))
                self.assertFalse(os.path.exists(os.path.join(target, "pkg", skipped_dir)))

    def test_dangling_symlink_skipped_while_valid_out_of_tree_raises(self) -> None:
        with tempfile.TemporaryDirectory() as base, tempfile.TemporaryDirectory() as outside:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            _write_text(legacy, "app.py", "x = 1\n")
            os.makedirs(os.path.join(legacy, "docs"), exist_ok=True)
            os.symlink("missing_local_target.txt", os.path.join(legacy, "docs", "broken_rel.txt"))
            os.symlink(
                os.path.join(outside, "does_not_exist.txt"),
                os.path.join(legacy, "broken_ext.txt"),
            )
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                snap = repo_io.read_repo_snapshot(legacy, None)
            self.assertEqual(tuple(p for p, _ in snap.files), ("app.py",))
            self.assertEqual(tuple(p for p, _ in snap.file_hashes), ("app.py",))
            warn_msgs = [str(w.message) for w in caught if issubclass(w.category, UserWarning)]
            self.assertTrue(any("broken_ext.txt" in msg for msg in warn_msgs))
            self.assertTrue(any("docs/broken_rel.txt" in msg for msg in warn_msgs))
            _write_text(overlay, "app.py", "x = 2\n")
            plan = RepoCutPlan(
                entries=(RepoCutEntry("app.py", "adapt", "s1", "KEEP_COMPAT", "a"),),
                preserve_hashes=(),
            )
            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertEqual(result.applied_files, ("app.py",))
            self.assertFalse(os.path.lexists(os.path.join(target, "broken_ext.txt")))
            self.assertFalse(os.path.lexists(os.path.join(target, "docs", "broken_rel.txt")))
            # Dangling symlink inside overlay_root must still be rejected strictly.
            os.symlink("nonexistent.py", os.path.join(overlay, "dangling_overlay.py"))
            plan_dangling = RepoCutPlan(
                entries=(
                    RepoCutEntry("app.py", "adapt", "s1", "KEEP_COMPAT", "a"),
                    RepoCutEntry("dangling_overlay.py", "adapt", "s1", "KEEP_COMPAT", "a"),
                ),
                preserve_hashes=(),
            )
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, os.path.join(base, "t2"), plan_dangling)
            os.remove(os.path.join(overlay, "dangling_overlay.py"))
            # Valid out-of-tree symlink in legacy_root must still raise ValueError.
            secret = os.path.join(outside, "secret.txt")
            with open(secret, "w", encoding="utf-8") as fh:
                fh.write("top secret\n")
            os.symlink(secret, os.path.join(legacy, "valid_escape.txt"))
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(legacy, None)
            with self.assertRaises(ValueError):
                repo_io.apply_overlay_as_patch(legacy, overlay, os.path.join(base, "t3"), plan)

    def test_binary_files_empty_text_exact_hash_and_corrupted_py_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe"
            non_utf8_bin = b"\x80\x81\xfe\xffnot-utf8"
            _write_text(tmp, "app.py", "x = 1\n")
            _write_text(tmp, "README.md", "# Title\n")
            _write_bytes(tmp, "assets/logo.png", png_bytes)
            _write_bytes(tmp, "assets/blob.bin", non_utf8_bin)
            snap = repo_io.read_repo_snapshot(tmp, None)
            files_map = dict(snap.files)
            hashes_map = dict(snap.file_hashes)
            self.assertEqual(files_map["app.py"], "x = 1\n")
            self.assertEqual(files_map["README.md"], "# Title\n")
            self.assertEqual(files_map["assets/logo.png"], "")
            self.assertEqual(files_map["assets/blob.bin"], "")
            self.assertEqual(hashes_map["assets/logo.png"], _sha256_bytes(png_bytes))
            self.assertEqual(hashes_map["assets/blob.bin"], _sha256_bytes(non_utf8_bin))
            # Corrupted .py with invalid UTF-8 must fail closed, never silently return "".
            _write_bytes(tmp, "broken.py", b"x = '\xff\xfe'\n")
            with self.assertRaises((ValueError, UnicodeDecodeError)):
                repo_io.read_repo_snapshot(tmp, None)
            os.remove(os.path.join(tmp, "broken.py"))
            # Corrupted .py with NUL bytes must also fail closed.
            _write_bytes(tmp, "nul.py", b"x = 1\x00\n")
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(tmp, None)

    def test_pep263_latin1_python_file_decoded_while_undeclared_invalid_utf8_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            latin1_bytes = b"# -*- coding: latin-1 -*-\nLABEL = 'caf\xe9'\n"
            _write_bytes(tmp, "legacy_latin1.py", latin1_bytes)
            snap = repo_io.read_repo_snapshot(tmp, None)
            files_map = dict(snap.files)
            hashes_map = dict(snap.file_hashes)
            self.assertEqual(
                files_map["legacy_latin1.py"],
                "# -*- coding: latin-1 -*-\nLABEL = 'café'\n",
            )
            self.assertEqual(hashes_map["legacy_latin1.py"], _sha256_bytes(latin1_bytes))
            _write_bytes(tmp, "undeclared_bad.py", b"LABEL = 'caf\xe9'\n")
            with self.assertRaises(ValueError):
                repo_io.read_repo_snapshot(tmp, None)

    def test_apply_overlay_as_patch_preserve_entry_with_empty_preserve_hashes_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as base:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            _write_text(legacy, "keep.py", "keep = 1\n")
            _write_text(legacy, "core.py", "v = 1\n")
            _write_text(overlay, "core.py", "v = 2\n")
            plan = RepoCutPlan(
                entries=(
                    RepoCutEntry("keep.py", "preserve", "s1", "KEEP_COMPAT", "keep"),
                    RepoCutEntry("core.py", "adapt", "s1", "KEEP_COMPAT", "adapt"),
                ),
                preserve_hashes=(),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertFalse(result.preserve_verified)

    def test_apply_overlay_as_patch_partial_preserve_hashes_omission_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as base:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            keep_a_bytes = b"a = 1\n"
            _write_bytes(legacy, "keep_a.py", keep_a_bytes)
            _write_bytes(legacy, "keep_b.py", b"b = 2\n")
            _write_text(legacy, "core.py", "v = 1\n")
            _write_text(overlay, "core.py", "v = 2\n")
            plan = RepoCutPlan(
                entries=(
                    RepoCutEntry("keep_a.py", "preserve", "s1", "KEEP_COMPAT", "keep a"),
                    RepoCutEntry("keep_b.py", "preserve", "s1", "KEEP_COMPAT", "keep b"),
                    RepoCutEntry("core.py", "adapt", "s1", "KEEP_COMPAT", "adapt"),
                ),
                preserve_hashes=(("keep_a.py", _sha256_bytes(keep_a_bytes)),),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertFalse(result.preserve_verified)

    def test_apply_overlay_as_patch_empty_or_whitespace_preserve_hash_fails_closed(self) -> None:
        for bad_hash in ("", "   ", "\t\n"):
            with self.subTest(bad_hash=bad_hash):
                with tempfile.TemporaryDirectory() as base:
                    legacy = os.path.join(base, "legacy")
                    overlay = os.path.join(base, "overlay")
                    target = os.path.join(base, "target")
                    os.makedirs(legacy)
                    os.makedirs(overlay)
                    _write_text(legacy, "keep.py", "keep = 1\n")
                    _write_text(legacy, "core.py", "v = 1\n")
                    _write_text(overlay, "core.py", "v = 2\n")
                    plan = RepoCutPlan(
                        entries=(
                            RepoCutEntry("keep.py", "preserve", "s1", "KEEP_COMPAT", "keep"),
                            RepoCutEntry("core.py", "adapt", "s1", "KEEP_COMPAT", "adapt"),
                        ),
                        preserve_hashes=(("keep.py", bad_hash),),
                    )
                    result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
                    self.assertFalse(result.preserve_verified)

    def test_apply_overlay_as_patch_all_preserve_entries_hashed_and_intact_passes(self) -> None:
        with tempfile.TemporaryDirectory() as base:
            legacy = os.path.join(base, "legacy")
            overlay = os.path.join(base, "overlay")
            target = os.path.join(base, "target")
            os.makedirs(legacy)
            os.makedirs(overlay)
            keep_a_bytes = b"a = 1\n"
            keep_b_bytes = b"b = 2\n"
            _write_bytes(legacy, "keep_a.py", keep_a_bytes)
            _write_bytes(legacy, "pkg/keep_b.py", keep_b_bytes)
            _write_text(legacy, "core.py", "v = 1\n")
            _write_text(overlay, "core.py", "v = 2\n")
            plan = RepoCutPlan(
                entries=(
                    RepoCutEntry("./keep_a.py", "preserve", "s1", "KEEP_COMPAT", "keep a"),
                    RepoCutEntry("pkg/keep_b.py", "preserve", "s1", "KEEP_COMPAT", "keep b"),
                    RepoCutEntry("core.py", "adapt", "s1", "KEEP_COMPAT", "adapt"),
                ),
                preserve_hashes=(
                    ("keep_a.py", _sha256_bytes(keep_a_bytes)),
                    ("./pkg/keep_b.py", _sha256_bytes(keep_b_bytes)),
                ),
            )
            result = repo_io.apply_overlay_as_patch(legacy, overlay, target, plan)
            self.assertTrue(result.preserve_verified)
            self.assertEqual(result.applied_files, ("core.py",))


if __name__ == "__main__":
    unittest.main()
