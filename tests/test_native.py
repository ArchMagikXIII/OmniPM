import contextlib
import io
import json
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

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_install_refuses_unowned_existing_file_even_with_dep_force(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            self._stage(stage)
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="hello", version="1.0-1"
            )
            dest_root = root / "system"
            (dest_root / "usr/bin").mkdir(parents=True)
            existing = dest_root / "usr/bin/hello"
            existing.write_text("base-system-file\n")
            db = str(root / "db.json")
            with self.assertRaises(RuntimeError) as ctx:
                native.install_omni_package(pkg, root=str(dest_root), db=db)
            self.assertIn("unowned", str(ctx.exception))
            self.assertEqual(existing.read_text(), "base-system-file\n")
            with self.assertRaises(RuntimeError) as ctx:
                native.install_omni_package(pkg, root=str(dest_root), db=db, force=True)
            self.assertIn("unowned", str(ctx.exception))
            self.assertEqual(existing.read_text(), "base-system-file\n")

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_install_rejects_tampered_payload_before_writing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            self._stage(stage)
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="hello", version="1.0-1"
            )
            tamper = root / "tamper"
            tamper.mkdir()
            subprocess.run(["bsdtar", "-xf", pkg, "-C", str(tamper)], check=True)
            (tamper / "usr/bin/hello").write_text("evil\n")
            bad = root / "bad.omni.tar.zst"
            subprocess.run(
                ["bsdtar", "--zstd", "-cf", str(bad), "-C", str(tamper), "."], check=True
            )
            dest_root = root / "system"
            dest_root.mkdir()
            db = str(root / "db.json")
            with self.assertRaises(RuntimeError) as ctx:
                native.install_omni_package(str(bad), root=str(dest_root), db=db)
            self.assertIn("hash mismatch", str(ctx.exception).lower())
            self.assertFalse((dest_root / "usr/bin/hello").exists())
            self.assertEqual(native.load_db(db)["packages"], {})

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_install_refuses_destination_escaping_through_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            self._stage(stage)
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="hello", version="1.0-1"
            )
            dest_root = root / "system"
            outside = root / "outside"
            dest_root.mkdir()
            outside.mkdir()
            (dest_root / "usr").symlink_to(outside)
            db = str(root / "db.json")
            with self.assertRaises(RuntimeError) as ctx:
                native.install_omni_package(pkg, root=str(dest_root), db=db)
            self.assertIn("symlink", str(ctx.exception).lower())
            self.assertFalse((outside / "bin/hello").exists())
            self.assertEqual(native.load_db(db)["packages"], {})

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_remove_keeps_modified_file(self):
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
            native.install_omni_package(pkg, root=str(dest_root), db=db)
            (dest_root / "usr/bin/hello").write_text("user change\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                removed = native.remove_omni_package("hello", root=str(dest_root), db=db)
            self.assertNotIn("/usr/bin/hello", removed)
            self.assertTrue((dest_root / "usr/bin/hello").exists())
            self.assertIn("modified file", err.getvalue())
            self.assertEqual(native.load_db(db)["packages"], {})

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_upgrade_removes_orphaned_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage1 = root / "stage1"
            (stage1 / "usr/bin").mkdir(parents=True)
            (stage1 / "usr/bin/hello").write_text("one\n")
            (stage1 / "usr/bin/old-tool").write_text("old\n")
            pkg1 = native.build_omni_package(
                str(stage1), str(root / "out"), name="hello", version="1.0-1"
            )
            dest_root = root / "system"
            dest_root.mkdir()
            db = str(root / "db.json")
            native.install_omni_package(pkg1, root=str(dest_root), db=db)
            self.assertTrue((dest_root / "usr/bin/old-tool").exists())
            stage2 = root / "stage2"
            (stage2 / "usr/bin").mkdir(parents=True)
            (stage2 / "usr/bin/hello").write_text("two\n")
            pkg2 = native.build_omni_package(
                str(stage2), str(root / "out"), name="hello", version="2.0-1"
            )
            native.install_omni_package(pkg2, root=str(dest_root), db=db)
            self.assertFalse((dest_root / "usr/bin/old-tool").exists())
            self.assertEqual((dest_root / "usr/bin/hello").read_text(), "two\n")
            self.assertEqual(native.load_db(db)["packages"]["hello"]["version"], "2.0-1")

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_empty_directory_recorded_installed_and_removed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "var/empty").mkdir(parents=True)
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="dirs", version="1.0-1"
            )
            meta = native.read_omni_package(pkg)
            dir_paths = {e["path"] for e in meta["files"] if e.get("type") == "directory"}
            self.assertIn("/var/empty", dir_paths)
            dest_root = root / "system"
            dest_root.mkdir()
            db = str(root / "db.json")
            native.install_omni_package(pkg, root=str(dest_root), db=db)
            self.assertTrue((dest_root / "var/empty").is_dir())
            removed = native.remove_omni_package("dirs", root=str(dest_root), db=db)
            self.assertIn("/var/empty", removed)
            self.assertFalse((dest_root / "var/empty").exists())

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_cli_remove_uses_native_database(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/bin/hello").write_text("hi\n")
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="hello", version="1.0-1"
            )
            dest_root = root / "system"
            dest_root.mkdir()
            db = str(root / "db.json")
            native.install_omni_package(pkg, root=str(dest_root), db=db)
            buf = io.StringIO()
            with (
                mock.patch.object(native, "db_path", return_value=db),
                mock.patch.object(
                    native, "system_db_path", return_value=str(root / "system-db.json")
                ),
                contextlib.redirect_stdout(buf),
            ):
                rc = cli_module.main(["remove", "hello"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertFalse((dest_root / "usr/bin/hello").exists())
            self.assertEqual(native.load_db(db)["packages"], {})

    def test_scriptlet_runs_in_function_with_version_args(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "out"
            body = (
                'local first="$1"\n'
                'local second="$2"\n'
                'printf "%s|%s" "$first" "$second" > "$3"\n'
                "return 0\n"
            )
            ok = native._run_scriptlet(
                body, cwd=td, args=["2.0-1", "1.0-1", str(marker)], name="post_upgrade"
            )
            self.assertTrue(ok)
            self.assertEqual(marker.read_text(), "2.0-1|1.0-1")
            self.assertEqual(native._scriptlet_args("post_install", "1.0-1", ""), ["1.0-1"])
            self.assertEqual(
                native._scriptlet_args("pre_upgrade", "2.0-1", "1.0-1"), ["2.0-1", "1.0-1"]
            )
            self.assertEqual(native._scriptlet_args("post_remove", "0", "1.0-1"), ["1.0-1"])

    def test_failed_scriptlet_returns_false_and_warns(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok = native._run_scriptlet("exit 3\n", cwd="/", name="post_install")
        self.assertFalse(ok)
        self.assertIn("post_install scriptlet exited with status 3", err.getvalue())

    def test_check_dependencies_uses_other_providers_host_and_base(self):
        meta = {
            "name": "app",
            "provides": ["libapp=1"],
            "deps": ["libapp", "glibc", "openssl>=3.0"],
        }
        db = {"packages": {"other": {"provides": ["openssl=3.1"]}}}
        self.assertEqual(
            native.check_dependencies(meta, db, host_manager=""), ["libapp", "glibc"]
        )
        with mock.patch.object(
            native, "_host_satisfies", side_effect=lambda dep, mgr: dep.startswith("glibc")
        ):
            self.assertEqual(
                native.check_dependencies(meta, db, host_manager="pacman"), ["libapp"]
            )
        self.assertEqual(
            native.check_dependencies(
                meta, db, host_manager="", base_provides={"libapp", "glibc"}
            ),
            [],
        )
        with tempfile.TemporaryDirectory() as td:
            sidecar = Path(td) / "base-provides.json"
            sidecar.write_text('{"provides": ["glibc=2.0", "zlib"]}', encoding="utf-8")
            provided = native._load_base_provides(
                str(Path(td) / "installed-db.json"), {"base_provides": ["libc"]}
            )
            self.assertEqual(provided, {"libc", "glibc", "zlib"})

    def test_host_satisfies_xbps_uses_installed_list(self):
        called = []

        def fake_run(cmd, capture_output=True, text=True, timeout=None, **_kwargs):
            called.append(cmd)
            if cmd == ["xbps-query", "-l"]:
                return mock.Mock(returncode=0, stdout="ii  glibc-2.39_1  GNU C library\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")

        with (
            mock.patch.object(native, "_which", return_value=True),
            mock.patch.object(native.subprocess, "run", side_effect=fake_run),
        ):
            self.assertTrue(native._host_satisfies("glibc>=2.0", "xbps-install"))
            self.assertFalse(native._host_satisfies("zlib", "xbps-install"))
        self.assertNotIn(["xbps-query", "-S", "glibc"], called)

    def test_base_provides_seed_from_host(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "installed-db.json")
            fake = mock.Mock(returncode=0, stdout="glibc\nzlib\n", stderr="")
            with (
                mock.patch.object(native, "_which", return_value=True),
                mock.patch.object(native.subprocess, "run", return_value=fake),
            ):
                names = native._host_installed_packages("pacman")
            self.assertEqual(names, ["glibc", "zlib"])
            path = native.base_provides_path(db)
            native.write_base_provides(names, path)
            self.assertEqual(path, str(Path(td) / "base-provides.json"))
            self.assertEqual(
                native._load_base_provides(db, {"packages": {}}), {"glibc", "zlib"}
            )

    def test_base_provides_dpkg_filters_not_installed(self):
        called = []
        fake = mock.Mock(
            returncode=0,
            stdout="installed glibc\nconfig-files libold\ninstalled zlib\n",
            stderr="",
        )

        def fake_run(cmd, capture_output=True, text=True, timeout=None, **_kwargs):
            called.append(cmd)
            return fake

        with (
            mock.patch.object(native, "_which", return_value=True),
            mock.patch.object(native.subprocess, "run", side_effect=fake_run),
        ):
            names = native._host_installed_packages("apt")
        self.assertEqual(names, ["glibc", "zlib"])
        self.assertIn("db:Status-Status", called[0][2])

    def test_base_provides_seed_from_root_dpkg_status(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            status = root / "var/lib/dpkg/status"
            status.parent.mkdir(parents=True)
            status.write_text(
                "Package: glibc\nStatus: install ok installed\n\n"
                "Package: libold\nStatus: deinstall ok config-files\n\n"
                "Package: zlib\nStatus: install ok installed\n\n"
            )
            out = root / "base-provides.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_module.main(
                    [
                        "base-provides",
                        "--root",
                        str(root),
                        "--manager",
                        "apt",
                        "--output",
                        str(out),
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(
                native._load_base_provides(str(root / "db.json"), {"packages": {}}),
                {"glibc", "zlib"},
            )

    def test_base_provides_root_xbps_keeps_hyphenated_version_name(self):
        with tempfile.TemporaryDirectory() as td:
            fake = mock.Mock(
                returncode=0,
                stdout="ii  foo-1.0-beta_1  example package\n",
                stderr="",
            )
            with (
                mock.patch.object(native, "_which", return_value=True),
                mock.patch.object(native.subprocess, "run", return_value=fake),
            ):
                names = native._installed_packages_under_root(td, "xbps-install")
            self.assertEqual(names, ["foo"])

    def test_base_provides_root_warns_on_query_failure(self):
        err = io.StringIO()
        with (
            mock.patch.object(native, "_which", return_value=True),
            mock.patch.object(native.subprocess, "run", side_effect=OSError("boom")),
            contextlib.redirect_stderr(err),
        ):
            names = native._installed_packages_under_root("/tmp", "dnf")
        self.assertEqual(names, [])
        self.assertIn("could not fully read package databases", err.getvalue())

    def test_base_provides_root_warns_when_requested_db_missing(self):
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stderr(err):
            names = native._installed_packages_under_root(td, "apt")
        self.assertEqual(names, [])
        self.assertIn("dpkg status file not found", err.getvalue())

    def test_base_provides_root_warns_when_host_tool_missing(self):
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            native, "_which", return_value=False
        ), contextlib.redirect_stderr(err):
            names = native._installed_packages_under_root(td, "xbps-install")
        self.assertEqual(names, [])
        self.assertIn("xbps-query not found on host", err.getvalue())

    def test_base_provides_root_warns_when_no_database_found(self):
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            native, "_which", return_value=False
        ), contextlib.redirect_stderr(err):
            names = native._installed_packages_under_root(td, None)
        self.assertEqual(names, [])
        self.assertIn("no installed packages found", err.getvalue())

    def test_base_provides_root_warns_on_empty_existing_database(self):
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stderr(err):
            root = Path(td)
            status = root / "var/lib/dpkg/status"
            status.parent.mkdir(parents=True)
            status.write_text("")
            names = native._installed_packages_under_root(td, "apt")
        self.assertEqual(names, [])
        self.assertIn("no installed packages found", err.getvalue())

    def test_base_provides_root_warns_on_empty_rpm_result(self):
        err = io.StringIO()
        fake = mock.Mock(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            native, "_which", return_value=True
        ), mock.patch.object(
            native.subprocess, "run", return_value=fake
        ), contextlib.redirect_stderr(err):
            names = native._installed_packages_under_root(td, "dnf")
        self.assertEqual(names, [])
        self.assertIn("no installed packages found", err.getvalue())

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_missing_dependencies_refuse_install_unless_force(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/bin/app").write_text("x\n")
            pkg = native.build_omni_package(
                str(stage),
                str(root / "out"),
                name="app",
                version="1.0-1",
                deps=["omni-missing-dependency-xyz"],
            )
            dest = root / "system"
            dest.mkdir()
            db = str(root / "db.json")
            with self.assertRaises(RuntimeError) as ctx:
                native.install_omni_package(pkg, root=str(dest), db=db)
            self.assertIn("missing dependencies", str(ctx.exception))
            self.assertFalse((dest / "usr/bin/app").exists())
            native.write_base_provides(
                ["omni-missing-dependency-xyz"],
                native.base_provides_path(db),
            )
            native.install_omni_package(pkg, root=str(dest), db=db)
            self.assertTrue((dest / "usr/bin/app").exists())

            stage2 = root / "stage2"
            (stage2 / "usr/bin").mkdir(parents=True)
            (stage2 / "usr/bin/app2").write_text("y\n")
            pkg2 = native.build_omni_package(
                str(stage2),
                str(root / "out"),
                name="app2",
                version="1.0-1",
                deps=["omni-other-missing-dep-xyz"],
            )
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                native.install_omni_package(pkg2, root=str(dest), db=db, force=True)
            self.assertTrue((dest / "usr/bin/app2").exists())
            self.assertIn("installing with --force despite missing dependencies", err.getvalue())

    def test_cli_base_provides_writes_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            out = str(Path(td) / "base-provides.json")
            buf = io.StringIO()
            with (
                mock.patch.object(
                    native, "_host_installed_packages", return_value=["glibc", "zlib"]
                ),
                contextlib.redirect_stdout(buf),
            ):
                rc = cli_module.main(["base-provides", "--output", out])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(
                native._load_base_provides(str(Path(td) / "db.json"), {"packages": {}}),
                {"glibc", "zlib"},
            )

    def test_cli_remove_falls_back_when_system_db_unreadable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            user_db = str(root / "user-db.json")
            system_db = str(root / "system-db.json")
            calls = []

            def fake_load_db(path):
                if path == system_db:
                    raise PermissionError("denied")
                return {"format_version": 1, "packages": {}}

            def fake_remove_install(target, recent=False):
                calls.append((target, recent))
                return True, "Removed converted package 'hello'."

            buf = io.StringIO()
            with (
                mock.patch.object(native, "db_path", return_value=user_db),
                mock.patch.object(native, "system_db_path", return_value=system_db),
                mock.patch.object(native, "load_db", side_effect=fake_load_db),
                mock.patch.object(cli_module.os, "geteuid", return_value=1000),
                mock.patch.object(cli_module.shutil, "which", return_value="/usr/bin/sudo"),
                mock.patch.object(
                    cli_module, "_root_helper_package_path",
                    return_value=cli_module._omni_package_parent(),
                ),
                mock.patch.object(
                    cli_module.subprocess, "run", return_value=mock.Mock(returncode=4)
                ),
                mock.patch("omni.bridge.remove_install", side_effect=fake_remove_install),
                contextlib.redirect_stdout(buf),
            ):
                rc = cli_module.main(["remove", "hello"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(calls, [("hello", False)])
            self.assertIn("Removed converted", buf.getvalue())

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_cli_remove_removes_native_and_converted_records(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/bin/hello").write_text("hi\n")
            pkg = native.build_omni_package(
                str(stage), str(root / "out"), name="hello", version="1.0-1"
            )
            dest_root = root / "system"
            dest_root.mkdir()
            db = str(root / "db.json")
            native.install_omni_package(pkg, root=str(dest_root), db=db)
            buf = io.StringIO()
            with (
                mock.patch.object(native, "db_path", return_value=db),
                mock.patch.object(
                    native, "system_db_path", return_value=str(root / "system-db.json")
                ),
                mock.patch(
                    "omni.bridge.remove_install",
                    return_value=(True, "Removed converted package 'hello'."),
                ),
                contextlib.redirect_stdout(buf),
            ):
                rc = cli_module.main(["remove", "hello"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(native.load_db(db)["packages"], {})
            self.assertFalse((dest_root / "usr/bin/hello").exists())
            self.assertIn("Removed Omni-native package hello", buf.getvalue())
            self.assertIn("Removed converted package 'hello'", buf.getvalue())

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


def _seed_base_provides(root: Path) -> None:
    """Tell the dependency check that glibc/openssl come from the base system.

    Without this the Omni-native install path depends on what the *host* has
    installed (works on an Arch box, fails on a bare CI runner).
    """
    (root / "base-provides.json").write_text(
        json.dumps({"provides": ["glibc", "openssl"]}), encoding="utf-8"
    )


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
            paths = {e["path"] for e in meta["files"] if e.get("type") != "directory"}
            self.assertEqual(paths, {"/usr/bin/hello"})
            types = {e["path"]: e.get("type") for e in meta["files"]}
            self.assertEqual(types["/usr"], "directory")
            self.assertEqual(types["/usr/bin"], "directory")

            dest = root / "system"
            dest.mkdir()
            db = str(root / "db.json")
            _seed_base_provides(root)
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
            _seed_base_provides(root)
            installed = []
            orig_install = cli_module._install_omni_native

            def fake_install(pkg_path, **kwargs):
                installed.append(pkg_path)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    return orig_install(pkg_path, root=str(dest), db=db, **kwargs)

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
            _seed_base_provides(root)
            fake_info = mock.Mock(primary_manager=None, distro_family="unknown")
            seen = []
            orig_install = cli_module._install_omni_native

            def fake_install(pkg_path, **kwargs):
                seen.append(pkg_path)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    return orig_install(pkg_path, root=str(dest), db=db, **kwargs)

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
