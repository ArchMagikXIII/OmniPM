import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omni import cli as cli_module
from omni import convert as convert_module
from omni import native
from omni.cli import _convert_arch_input, _omni_native_host, build_parser, cmd_convert


def _build_arch_fixture(pkg_path: Path, install_text: str = "") -> None:
    stage = pkg_path.parent / "arch-stage"
    stage.mkdir(exist_ok=True)
    (stage / ".PKGINFO").write_text(
        "pkgname = hello\n"
        "pkgver = 1.2-3\n"
        "pkgdesc = Test package\n"
        "url = https://example.invalid/hello\n"
        "arch = x86_64\n"
        "depend = glibc\n"
        "depend = openssl>=3.0\n"
        "provides = hello-virtual\n"
        "conflict = old-hello\n",
        encoding="utf-8",
    )
    (stage / "usr/bin").mkdir(parents=True, exist_ok=True)
    binary = stage / "usr/bin/hello"
    binary.write_text("#!/bin/sh\necho hello\n", encoding="utf-8")
    binary.chmod(0o755)
    if install_text:
        (stage / ".INSTALL").write_text(install_text, encoding="utf-8")
    subprocess.run(
        ["bsdtar", "-caf", str(pkg_path), "--format=ustar", "-C", str(stage), "."],
        check=True,
    )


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


@unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
class OmniConversionTests(unittest.TestCase):
    def _make_arch(self, root: Path) -> Path:
        pkg = root / "hello-1.2-3-x86_64.pkg.tar.zst"
        _build_arch_fixture(pkg, "post_install() {\n  echo installed\n}\n")
        return pkg

    def test_convert_arch_package_to_omni(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = self._make_arch(root)
            res = convert_module.convert_to_omni(str(arch_pkg), out_dir=str(root / "out"))
            self.assertTrue(res.ok, res.error)
            self.assertTrue(res.target_package.endswith(".omni.tar.zst"))
            meta = native.read_omni_package(res.target_package)
            self.assertEqual(meta["name"], "hello")
            self.assertEqual(meta["version"], "1.2-3")
            self.assertEqual(meta["arch"], "x86_64")
            self.assertEqual(meta["deps"], ["glibc", "openssl>=3.0"])
            self.assertEqual(meta["provides"], ["hello-virtual"])
            self.assertEqual(meta["conflicts"], ["old-hello"])
            self.assertIn("post_install", meta["scriptlets"])
            self.assertEqual(meta["source"]["kind"], "arch")
            paths = {e["path"] for e in meta["files"]}
            self.assertEqual(paths, {"/usr/bin/hello"})

            dest = root / "system"
            dest.mkdir()
            db = str(root / "db.json")
            native.install_omni_package(res.target_package, root=str(dest), db=db)
            self.assertTrue((dest / "usr/bin/hello").exists())
            self.assertEqual(native.load_db(db)["packages"]["hello"]["version"], "1.2-3")

    def test_convert_package_omni_target(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = self._make_arch(root)
            res = convert_module.convert_package(str(arch_pkg), "omni", out_dir=str(root / "out"))
            self.assertTrue(res.ok, res.error)
            again = convert_module.convert_package(res.target_package, "omni")
            self.assertFalse(again.ok)
            self.assertIn("already an Omni package", again.error)
            back = convert_module.convert_package(res.target_package, "deb")
            self.assertFalse(back.ok)
            self.assertIn("not supported", back.error)

    def test_cli_convert_target_omni(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = self._make_arch(root)
            parser = build_parser()
            args = parser.parse_args(
                ["convert", str(arch_pkg), "--target", "omni", "--out", str(root / "out")]
            )
            self.assertEqual(args.target, "omni")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmd_convert(args)
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertIn("Converted package:", buf.getvalue())
            omni_pkgs = list((root / "out").glob("*.omni.tar.zst"))
            self.assertEqual(len(omni_pkgs), 1)

    def test_omni_native_host_detection(self):
        with mock.patch.object(
            cli_module, "detect_system", return_value=mock.Mock(primary_manager=None)
        ):
            self.assertTrue(_omni_native_host())
        with mock.patch.object(
            cli_module, "detect_system", return_value=mock.Mock(primary_manager="pacman")
        ):
            self.assertFalse(_omni_native_host())

    def test_omni_native_host_cross_install_uses_omni(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = self._make_arch(root)
            dest = root / "system"
            dest.mkdir()
            db = str(root / "db.json")
            installed = []
            orig_install = cli_module._install_omni_native

            def fake_install(pkg_path):
                installed.append(pkg_path)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    return orig_install(pkg_path, root=str(dest), db=db)

            parser = build_parser()
            args = parser.parse_args(
                [
                    "convert",
                    str(arch_pkg),
                    "--target",
                    "deb",
                    "--install",
                    "--yes",
                    "--out",
                    str(root / "out"),
                ]
            )
            fake_info = mock.Mock(primary_manager=None, distro_family="unknown")
            buf = io.StringIO()
            with (
                mock.patch.object(cli_module, "detect_system", return_value=fake_info),
                mock.patch.object(cli_module, "_install_omni_native", side_effect=fake_install),
                contextlib.redirect_stdout(buf),
            ):
                rc = cmd_convert(args)
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(len(installed), 1)
            self.assertTrue(installed[0].endswith(".omni.tar.zst"))
            self.assertTrue((dest / "usr/bin/hello").exists())
            self.assertIn("hello", native.load_db(db)["packages"])

    def test_arch_input_cross_install_without_host_manager_builds_omni(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = self._make_arch(root)
            dest = root / "system"
            dest.mkdir()
            db = str(root / "db.json")
            fake_info = mock.Mock(primary_manager=None, distro_family="unknown")
            seen = []
            orig_install = cli_module._install_omni_native

            def fake_install(pkg_path):
                seen.append(pkg_path)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    return orig_install(pkg_path, root=str(dest), db=db)

            buf = io.StringIO()
            with (
                mock.patch.object(cli_module, "detect_system", return_value=fake_info),
                mock.patch.object(cli_module, "_install_omni_native", side_effect=fake_install),
                contextlib.redirect_stdout(buf),
            ):
                rc = _convert_arch_input(
                    str(arch_pkg),
                    out_dir=str(root / "out"),
                    target="deb",
                    install=True,
                    yes=True,
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(len(seen), 1)
            self.assertTrue(seen[0].endswith(".omni.tar.zst"))
            self.assertTrue((dest / "usr/bin/hello").exists())


if __name__ == "__main__":
    unittest.main()
