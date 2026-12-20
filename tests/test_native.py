import os
import tempfile
import unittest
from pathlib import Path

from omni import native


class NativeFormatTests(unittest.TestCase):
    def _stage(self, root: Path) -> None:
        (root / "usr/bin").mkdir(parents=True)
        binary = root / "usr/bin/hello"
        binary.write_text("#!/bin/sh\necho hello\n")
        binary.chmod(0o755)
        (root / "usr/share/hello").mkdir(parents=True)
        (root / "usr/share/hello/link").symlink_to("../bin-placeholder")

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_build_and_read_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            self._stage(stage)
            pkg = native.build_omni_package(
                str(stage),
                str(root / "out"),
                name="hello",
                version="1.0-1",
                arch="x86_64",
                deps=["glibc"],
                scriptlets={"post_install": "echo installed\n"},
                source={"kind": "deb", "url": "https://example.invalid/hello.deb"},
            )
            meta = native.read_omni_package(pkg)
            self.assertEqual(meta["format"], "omni-package")
            self.assertEqual(meta["name"], "hello")
            self.assertEqual(meta["version"], "1.0-1")
            self.assertEqual(meta["deps"], ["glibc"])
            self.assertEqual(meta["scriptlets"]["post_install"], "echo installed\n")
            paths = {e["path"] for e in meta["files"]}
            self.assertIn("/usr/bin/hello", paths)
            self.assertIn("/usr/share/hello/link", paths)
            by_path = {e["path"]: e for e in meta["files"]}
            self.assertEqual(by_path["/usr/share/hello/link"]["type"], "symlink")
            self.assertEqual(by_path["/usr/bin/hello"]["type"], "file")
            self.assertEqual(len(by_path["/usr/bin/hello"]["sha256"]), 64)

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_install_conflict_and_remove_use_database(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            self._stage(stage)
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="hello", version="1.0-1"
            )
            dest_root = root / "system"
            dest_root.mkdir()
            db = str(root / "db.json")
            files = native.install_omni_package(pkg, root=str(dest_root), db=db)
            self.assertIn("/usr/bin/hello", files)
            self.assertTrue((dest_root / "usr/bin/hello").exists())
            self.assertEqual(native.file_owner("/usr/bin/hello", native.load_db(db)), "hello")

            # A second package owning the same path is refused.
            other = root / "other"
            (other / "usr/bin").mkdir(parents=True)
            (other / "usr/bin/hello").write_text("x")
            pkg2 = native.build_omni_package(
                str(other), str(root / "out"), name="other", version="1.0-1"
            )
            with self.assertRaises(RuntimeError):
                native.install_omni_package(pkg2, root=str(dest_root), db=db)

            removed = native.remove_omni_package("hello", root=str(dest_root), db=db)
            self.assertIn("/usr/bin/hello", removed)
            self.assertFalse((dest_root / "usr/bin/hello").exists())
            self.assertEqual(native.load_db(db)["packages"], {})

    def test_invalid_metadata_rejected(self):
        with self.assertRaises(ValueError):
            native.build_omni_package("/nonexistent", "/tmp", name="", version="1")
        self.assertFalse(native._is_safe_rel_path("../evil"))
        self.assertFalse(native._is_safe_rel_path("/abs"))
        self.assertTrue(native._is_safe_rel_path("usr/bin/hello"))

    def test_host_mode_without_native_manager(self):
        self.assertEqual(native.install_mode("pacman"), "native")
        self.assertEqual(native.install_mode(None), "omni-native")
        self.assertEqual(native.install_mode(""), "omni-native")


if __name__ == "__main__":
    unittest.main()
