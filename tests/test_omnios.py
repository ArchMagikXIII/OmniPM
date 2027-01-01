"""OmniOS native backend: .omni packaging, repo scan, dep-ordered install."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omni import __version__ as omni_version, omnios


def _make_pkg(repo: Path, name: str, version: str, depends=(), files=None, desc="", provides=()):
    pkginfo = [f"pkgname={name}", f"pkgver={version}", "arch=x86_64",
               f"description={desc}"]
    pkginfo += [f"depends={d}" for d in depends]
    pkginfo += [f"provides={p}" for p in provides]
    path = repo / f"{name}-{version}.omni"
    with tarfile.open(path, "w:gz") as tf:
        data = ("\n".join(pkginfo) + "\n").encode()
        ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
        for rel, content in (files or {}).items():
            ti = tarfile.TarInfo(rel); ti.size = len(content); ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(content))
    return path


def _root_with_repo(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    repo = tmp_path / "repo"
    (root / "etc/omni").mkdir(parents=True)
    repo.mkdir()
    (root / "etc/omni/repos.conf").write_text(f"{repo}\n")
    return root


def test_search_and_deps_install_to_root(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libfoo", "1.0", files={"usr/lib/libfoo.so": b"x"})
    _make_pkg(repo, "app", "2.0", depends=["libfoo"],
              files={"usr/bin/app": b"#!/bin/sh\n"})

    assert [r["name"] for r in omnios.search_omnios("libfoo", root)] == ["libfoo"]
    assert omnios.local_package_info_omnios("app", root)["exists"] is True
    assert omnios.local_package_info_omnios("nope", root)["exists"] is False

    assert omnios.install_packages(["app"], root=root) == 0
    assert (root / "usr/bin/app").exists()
    assert (root / "usr/lib/libfoo.so").exists()
    db = json.loads((root / "var/lib/omni/installed.json").read_text())
    assert set(db) == {"app", "libfoo"}
    assert omnios.is_installed_omnios("app", root) is True
    # idempotent re-install
    assert omnios.install_packages(["app"], root=root) == 0


def test_missing_and_unsafe(tmp_path):
    root = _root_with_repo(tmp_path)
    assert omnios.install_packages(["ghost"], root=root) == 1

    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    evil = repo / "evil-1.omni"
    with tarfile.open(evil, "w:gz") as tf:
        data = b"pkgname=evil\npkgver=1\n"
        ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        ti = tarfile.TarInfo("../escape"); ti.size = 4
        tf.addfile(ti, io.BytesIO(b"boom"))
    try:
        omnios.install_packages(["evil"], root=root)
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_remove(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "tiny", "1.0", files={"usr/bin/tiny": b"x"})
    assert omnios.install_packages(["tiny"], root=root) == 0
    assert omnios.remove_packages(["tiny"], root=root) == 0
    assert not (root / "usr/bin/tiny").exists()
    assert omnios.is_installed_omnios("tiny", root) is False


def test_zstd_package_readable(tmp_path):
    """OmniOS ships Python 3.13 (no native tarfile zstd): .omni packages
    packed with zstd must still be readable via the zstd-binary fallback."""
    import shutil as _sh
    import subprocess
    if not _sh.which("zstd"):
        import pytest
        pytest.skip("zstd binary not available")
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    # Build a zstd tarball by hand (tarfile w:zstd may not exist on 3.13).
    staging = tmp_path / "staging"
    (staging / "usr/bin").mkdir(parents=True)
    (staging / ".PKGINFO").write_text("pkgname=zt\npkgver=1\n")
    (staging / "usr/bin/zt").write_bytes(b"x")
    with tarfile.open(repo / "zt-1.omni", "w") as tf:
        tf.add(str(staging / ".PKGINFO"), arcname=".PKGINFO")
        tf.add(str(staging / "usr/bin/zt"), arcname="usr/bin/zt")
    # Re-compress to zstd on disk.
    subprocess.run(["zstd", "-q", "-f", str(repo / "zt-1.omni"), "-o", str(repo / "ztz.omni")], check=True)
    (repo / "zt-1.omni").unlink()
    (repo / "ztz.omni").rename(repo / "zt-1.omni")
    assert omnios.install_packages(["zt"], root=root) == 0
    assert (root / "usr/bin/zt").exists()


def test_hardlink_install(tmp_path):
    """Meson installs files as hardlinks; omni must copy link targets."""
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    path = repo / "hl-1.omni"
    with tarfile.open(path, "w:gz") as tf:
        data = b"pkgname=hl\npkgver=1\n"
        ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
        ti = tarfile.TarInfo("usr/share/data/file"); ti.size = 3; ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(b"abc"))
        ti = tarfile.TarInfo("usr/share/X11/file")
        ti.type = tarfile.LNKTYPE; ti.linkname = "./usr/share/data/file"
        tf.addfile(ti)
    assert omnios.install_packages(["hl"], root=root) == 0
    assert (root / "usr/share/X11/file").read_bytes() == b"abc"


def test_seeded_base_entry_upgrades(tmp_path):
    """Base-seeded DB entries (version 'base') must not block installing
    a rebuilt .omni of the same name (dogfood chroot builds rely on it)."""
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libx", "2.0", files={"usr/lib/libx.so": b"new"})
    (root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
    (root / "var/lib/omni/installed.json").write_text(
        json.dumps({"libx": {"version": "base", "files": [], "base": True}}))
    assert omnios.install_packages(["libx"], root=root) == 0
    assert (root / "usr/lib/libx.so").read_bytes() == b"new"
    db = json.loads((root / "var/lib/omni/installed.json").read_text())
    assert db["libx"]["version"] == "2.0"


def test_newest_version_wins(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "liby", "1.0", files={"usr/lib/liby.so": b"old"})
    _make_pkg(repo, "liby", "2.0", files={"usr/lib/liby.so": b"new"})
    assert omnios.install_packages(["liby"], root=root) == 0
    assert (root / "usr/lib/liby.so").read_bytes() == b"new"


def test_force_reinstall_same_version(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libz", "1.0", files={"usr/lib/libz.so": b"x"})
    assert omnios.install_packages(["libz"], root=root) == 0
    # Same version again: no-op without force, reinstalls with force.
    assert omnios.install_packages(["libz"], root=root) == 0
    (root / "usr/lib/libz.so").write_bytes(b"corrupt")
    assert omnios.install_packages(["libz"], root=root, force=True) == 0
    assert (root / "usr/lib/libz.so").read_bytes() == b"x"


def test_force_with_base_only_dep(tmp_path):
    """--force on a top package must not break deps satisfied by the base
    system (in DB but not in repo, e.g. openssl)."""
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "top", "1.0", depends=["openssl"], files={"usr/bin/top": b"x"})
    (root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
    (root / "var/lib/omni/installed.json").write_text(
        json.dumps({"openssl": {"version": "base", "files": [], "base": True}}))
    assert omnios.install_packages(["top"], root=root, force=True) == 0
    assert (root / "usr/bin/top").exists()


def test_find_ldconfig_falls_back_to_sbin():
    from omni import __version__ as omni_version, omnios

    with (
        mock.patch.object(omnios.shutil, "which", return_value=None),
        mock.patch.object(omnios.os.path, "isfile", side_effect=lambda p: p == "/sbin/ldconfig"),
        mock.patch.object(omnios.os, "access", side_effect=lambda p, m: p == "/sbin/ldconfig"),
    ):
        assert omnios._find_ldconfig() == "/sbin/ldconfig"


def test_detect_omnios(monkeypatch):
    from omni import detect
    info = detect._family_from("omnios", ["arch"], ["omni"])
    assert info == "omnios"
    assert detect.family_to_manager("omnios") == "omni"
    assert detect._primary_manager("omnios", ["omni"]) == "omni"


def _build_arch_fixture(pkg_path: Path) -> None:
    stage = pkg_path.parent / "arch-stage"
    (stage / "usr/bin").mkdir(parents=True, exist_ok=True)
    (stage / ".PKGINFO").write_text(
        "pkgname = hello\n"
        "pkgver = 1.2-3\n"
        "pkgdesc = Test package\n"
        "arch = x86_64\n"
        "depend = glibc\n"
        "depend = glib2>=2.0\n"
        "depend = openssl>=3.0\n"
        "provides = hello-virtual=1.0\n",
        encoding="utf-8",
    )
    (stage / ".INSTALL").write_text(
        "post_install() {\n  echo installed\n}\n", encoding="utf-8"
    )
    binary = stage / "usr/bin/hello"
    binary.write_text("#!/bin/sh\necho hello\n", encoding="utf-8")
    binary.chmod(0o755)
    subprocess.run(
        ["bsdtar", "-caf", str(pkg_path), "--format=ustar", "-C", str(stage), "."],
        check=True,
    )


def _seed_base(root: Path, names):
    (root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
    db = {name: {"version": "base", "files": []} for name in names}
    (root / "var/lib/omni/installed.json").write_text(json.dumps(db))


def test_convert_arch_to_omnios_format_and_install(tmp_path):
    if not shutil.which("bsdtar"):
        import pytest
        pytest.skip("bsdtar required")
    from omni.convert import convert_to_omnios

    arch_pkg = tmp_path / "hello-1.2-3-x86_64.pkg.tar.zst"
    _build_arch_fixture(arch_pkg)
    res = convert_to_omnios(str(arch_pkg), out_dir=str(tmp_path / "out"))
    assert res.ok, res.error
    assert res.target_package.endswith(".omni")
    assert not res.target_package.endswith(".omni.tar.zst")
    pkg = Path(res.target_package)
    info = omnios.read_pkginfo(pkg)
    assert info["pkgname"] == "hello"
    assert info["pkgver"] == "1.2-3"
    assert info["description"] == "Test package"
    assert info["depends"] == ["glibc", "glib", "openssl"]
    assert info["provides"] == ["hello-virtual"]
    with tarfile.open(pkg) as tf:
        names = {omnios._norm(m.name) for m in tf.getmembers()}
        assert ".PKGINFO" in names
        assert ".INSTALL" in names
        install_text = tf.extractfile(".INSTALL").read().decode()
        assert "post_install()" in install_text

    dest = tmp_path / "system"
    _seed_base(dest, ["glibc", "glib", "openssl"])
    assert omnios.install_local_package(pkg, root=dest) == 0
    assert (dest / "usr/bin/hello").exists()
    db = json.loads((dest / "var/lib/omni/installed.json").read_text())
    assert db["hello"]["version"] == "1.2-3"


def test_install_local_package_resolves_repo_deps(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libfoo", "1.0", files={"usr/lib/libfoo.so": b"x"})
    stage = tmp_path / "local-stage"
    (stage / "usr/bin").mkdir(parents=True)
    (stage / "usr/bin/app").write_bytes(b"app")
    pkg = Path(
        omnios.build_omnios_package(
            stage,
            tmp_path / "local-out",
            name="app",
            version="1.0",
            depends=["libfoo"],
        )
    )
    assert omnios.install_local_package(pkg, root=root) == 0
    assert (root / "usr/bin/app").exists()
    assert (root / "usr/lib/libfoo.so").exists()
    db = json.loads((root / "var/lib/omni/installed.json").read_text())
    assert set(db) == {"app", "libfoo"}


def test_cli_install_arch_file_on_omnios_converts_and_installs(tmp_path):
    if not shutil.which("bsdtar"):
        import pytest
        pytest.skip("bsdtar required")
    from omni import cli as cli_module

    arch_pkg = tmp_path / "hello-1.2-3-x86_64.pkg.tar.zst"
    _build_arch_fixture(arch_pkg)
    root = tmp_path / "system"
    _seed_base(root, ["glibc", "glib", "openssl"])
    fake_info = mock.Mock(
        distro_family="omnios",
        primary_manager="omni",
        package_managers=["omni"],
        name="OmniOS",
        os_id="omnios",
    )
    buf = io.StringIO()
    with (
        mock.patch.object(cli_module, "detect_system", return_value=fake_info),
        contextlib.redirect_stdout(buf),
    ):
        rc = cli_module.main(
            [
                "install",
                str(arch_pkg),
                "--root",
                str(root),
                "--out",
                str(tmp_path / "out"),
                "-y",
            ]
        )
    assert rc == 0, buf.getvalue()
    assert (root / "usr/bin/hello").exists()
    db = json.loads((root / "var/lib/omni/installed.json").read_text())
    assert db["hello"]["version"] == "1.2-3"
    assert "Converted package:" in buf.getvalue()


def test_cli_convert_target_omnios(tmp_path):
    if not shutil.which("bsdtar"):
        import pytest
        pytest.skip("bsdtar required")
    from omni import cli as cli_module

    arch_pkg = tmp_path / "hello-1.2-3-x86_64.pkg.tar.zst"
    _build_arch_fixture(arch_pkg)
    parser = cli_module.build_parser()
    args = parser.parse_args(
        ["convert", str(arch_pkg), "--target", "omnios", "--out", str(tmp_path / "out")]
    )
    fake_info = mock.Mock(distro_family="debian", primary_manager="apt", package_managers=["apt"])
    buf = io.StringIO()
    with (
        mock.patch.object(cli_module, "detect_system", return_value=fake_info),
        contextlib.redirect_stdout(buf),
    ):
        rc = cli_module.cmd_convert(args)
    assert rc == 0, buf.getvalue()
    pkgs = list((tmp_path / "out").glob("*.omni"))
    assert len(pkgs) == 1
    assert not list((tmp_path / "out").glob("*.omni.tar.zst"))
    info = omnios.read_pkginfo(pkgs[0])
    assert info["pkgname"] == "hello"
    assert info["depends"] == ["glibc", "glib", "openssl"]


class TestOmniOSInstallFixes(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.root = self.tmp / "root"
        self.repo = self.tmp / "repo"
        (self.root / "etc/omni").mkdir(parents=True)
        self.repo.mkdir()
        (self.root / "etc/omni/repos.conf").write_text(f"{self.repo}\n")

    def test_versioned_dependencies_and_provides_resolve(self):
        _make_pkg(self.repo, "libbar", "1.0",
                  files={"usr/lib/libbar.so": b"x"},
                  provides=["libbar-api=2.0"])
        _make_pkg(self.repo, "libbaz", "1.0",
                  files={"usr/lib/libbaz.so": b"y"})
        _make_pkg(self.repo, "app", "2.0",
                  depends=["libbar-api>=1.0", "libbaz=1.0"],
                  files={"usr/bin/app": b"#!/bin/sh\n"})
        self.assertEqual(omnios.install_packages(["app"], root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/app").exists())
        self.assertTrue((self.root / "usr/lib/libbar.so").exists())
        self.assertTrue((self.root / "usr/lib/libbaz.so").exists())
        db = json.loads((self.root / "var/lib/omni/installed.json").read_text())
        self.assertEqual(set(db), {"app", "libbar", "libbaz"})

    def test_installed_provides_satisfy_virtual_dependency(self):
        # Base gcc provides libstdc++/libgcc_s but is not in any repo;
        # a converted package depending on libstdc++ (luciole case)
        # must resolve against the installed provides, not fail missing.
        (self.root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/omni/installed.json").write_text(json.dumps({
            "gcc": {"version": "14.2.0",
                    "files": ["usr/lib64/libstdc++.so.6"],
                    "provides": ["libstdc++", "libgcc_s"]}}))
        _make_pkg(self.repo, "app", "1.0", depends=["libstdc++"],
                  files={"usr/bin/app": b"#!/bin/sh\n"})
        self.assertIn("libstdc++", omnios.available_package_names(self.root))
        self.assertEqual(omnios.install_packages(["app"], root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/app").exists())
        db = json.loads((self.root / "var/lib/omni/installed.json").read_text())
        self.assertEqual(set(db), {"gcc", "app"})

    def test_versioned_local_package_dependencies(self):
        _make_pkg(self.repo, "libfoo", "1.0", files={"usr/lib/libfoo.so": b"x"})
        stage = self.tmp / "stage"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/tool").write_bytes(b"tool")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out", name="tool", version="1.0",
            depends=["libfoo>=0.5"],
        ))
        self.assertEqual(omnios.install_local_package(pkg, root=self.root), 0)
        self.assertTrue((self.root / "usr/lib/libfoo.so").exists())

    def test_cli_install_by_name_on_omnios(self):
        from omni import cli as cli_module
        _make_pkg(self.repo, "libx", "1.0", files={"usr/lib/libx.so": b"x"})
        _make_pkg(self.repo, "tool", "1.0", depends=["libx"],
                  files={"usr/bin/tool": b"#!/bin/sh\n"})
        fake_info = mock.Mock(
            distro_family="omnios", primary_manager="omni",
            package_managers=["omni"], name="OmniOS", os_id="omnios",
        )
        buf = io.StringIO()
        with (
            mock.patch.object(cli_module, "detect_system", return_value=fake_info),
            contextlib.redirect_stdout(buf),
        ):
            rc = cli_module.main(
                ["install", "tool", "--root", str(self.root), "-y"]
            )
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertTrue((self.root / "usr/bin/tool").exists())
        db = json.loads((self.root / "var/lib/omni/installed.json").read_text())
        self.assertEqual(set(db), {"tool", "libx"})

    def test_tar_open_does_not_mask_writer_permission_error(self):
        p = self.tmp / "pkg.omni"
        with tarfile.open(p, "w:gz") as tf:
            data = b"pkgname=pkg\npkgver=1\n"
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        with self.assertRaises(PermissionError):
            with omnios._tar_open(p):
                raise PermissionError(13, "Permission denied")

    def test_non_root_install_uses_sudo(self):
        from omni import cli as cli_module
        calls = []

        def fake_run(cmd, *args, **kwargs):
            calls.append(cmd)
            return mock.Mock(returncode=0)

        with (
            mock.patch.object(cli_module.os, "geteuid", return_value=1000),
            mock.patch.object(cli_module.shutil, "which", return_value="/usr/bin/sudo"),
            mock.patch.object(
                cli_module, "_root_helper_package_path",
                return_value=cli_module._omni_package_parent(),
            ),
            mock.patch.object(cli_module.subprocess, "run", side_effect=fake_run),
        ):
            rc = cli_module._omnios_install_command(
                ["tool"], root="/", force=False, allow_replace=True
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 1)
        cmd = calls[0]
        self.assertEqual(cmd[0], "sudo")
        self.assertIn("-c", cmd)
        payload = json.loads(cmd[cmd.index("-c") + 2])
        self.assertEqual(payload["names"], ["tool"])
        self.assertEqual(payload["root"], "/")
        self.assertTrue(payload["allow_replace"])
        self.assertNotIn("pkginfo_cache", payload)

    def test_remove_omnios_package(self):
        from omni import cli as cli_module
        _make_pkg(self.repo, "tiny", "1.0", files={"usr/bin/tiny": b"x"})
        self.assertEqual(omnios.install_packages(["tiny"], root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/tiny").exists())
        # stop sudo escalation in the test; use the temp root directly
        with mock.patch.object(cli_module, "_omnios_needs_root", return_value=False):
            rc = cli_module._omnios_remove_command(["tiny"], root=str(self.root))
        self.assertEqual(rc, 0)
        self.assertFalse((self.root / "usr/bin/tiny").exists())
        self.assertFalse(omnios.is_installed_omnios("tiny", self.root))

    def test_converted_package_converts_missing_dep(self):
        if not shutil.which("bsdtar") or not shutil.which("zstd"):
            self.skipTest("bsdtar and zstd required")
        from omni import cli as cli_module

        def build_arch(name, depends=()):
            stage = self.tmp / f"stage-{name}"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/bin" / name).write_text("#!/bin/sh\n", encoding="utf-8")
            lines = [
                f"pkgname = {name}", "pkgver = 1.0-1",
                f"pkgdesc = {name}", "arch = x86_64",
            ]
            lines.extend(f"depend = {d}" for d in depends)
            (stage / ".PKGINFO").write_text("\n".join(lines) + "\n", encoding="utf-8")
            path = self.tmp / f"{name}-1.0-1-x86_64.pkg.tar.zst"
            subprocess.run(
                ["bsdtar", "-caf", str(path), "--format=ustar", "-C", str(stage), "."],
                check=True,
            )
            return path

        click_pkg = build_arch("python-click")
        userpath_pkg = build_arch("python-userpath", depends=["python-click"])
        fetched = []

        def fake_fetch(name, out_dir=None, host_arch=None):
            fetched.append(name)
            if name == "python-click":
                return (str(click_pkg), "https://example.com/click", "python-click")
            return None

        buf = io.StringIO()
        with (
            mock.patch("omni.convert.fetch_arch_package_by_name", side_effect=fake_fetch),
            contextlib.redirect_stdout(buf),
            contextlib.redirect_stderr(buf),
        ):
            rc = cli_module._convert_to_omnios_and_maybe_install(
                str(userpath_pkg), out_dir=str(self.tmp / "out"),
                install=True, yes=True, root=str(self.root),
            )
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("python-click", fetched)
        self.assertTrue((self.root / "usr/bin/python-click").exists())
        self.assertTrue((self.root / "usr/bin/python-userpath").exists())
        db = json.loads((self.root / "var/lib/omni/installed.json").read_text())
        self.assertIn("python-click", db)
        self.assertIn("python-userpath", db)

    def test_converted_base_package_allowed_with_allow_base(self):
        if not shutil.which("bsdtar") or not shutil.which("zstd"):
            self.skipTest("bsdtar and zstd required")
        from omni import cli as cli_module

        stage = self.tmp / "stage-glibc-arch"
        (stage / "usr/lib64").mkdir(parents=True)
        (stage / "usr/lib64/libc.so.6").write_bytes(b"new-libc")
        (stage / ".PKGINFO").write_text(
            "pkgname = glibc\npkgver = 2.44-1\npkgdesc = glibc\narch = x86_64\n",
            encoding="utf-8",
        )
        arch_pkg = self.tmp / "glibc-2.44-1-x86_64.pkg.tar.zst"
        subprocess.run(
            ["bsdtar", "-caf", str(arch_pkg), "--format=ustar", "-C", str(stage), "."],
            check=True,
        )
        libc = self.root / "usr/lib64/libc.so.6"
        libc.parent.mkdir(parents=True, exist_ok=True)
        libc.write_bytes(b"old-base")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_module._convert_to_omnios_and_maybe_install(
                str(arch_pkg), out_dir=str(self.tmp / "out-glibc"),
                install=True, yes=True, root=str(self.root),
            )
        self.assertEqual(rc, 1, buf.getvalue())
        self.assertIn("base system", buf.getvalue())
        self.assertEqual(libc.read_bytes(), b"old-base")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_module._convert_to_omnios_and_maybe_install(
                str(arch_pkg), out_dir=str(self.tmp / "out-glibc"),
                install=True, yes=True, root=str(self.root), allow_base=True,
            )
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertEqual(libc.read_bytes(), b"new-libc")
        self.assertIn("glibc", omnios.load_db(self.root))

    def test_read_pkginfo_streams_zstd_and_caches(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        stage = self.tmp / "stage-z"
        (stage / "usr/share").mkdir(parents=True)
        (stage / "usr/share/data").write_bytes(b"payload" * 1000)
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out-z", name="zpkg", version="2.0",
            depends=["libfoo"],
        ))
        self.assertTrue(omnios._has_zstd_magic(pkg))
        info = omnios.read_pkginfo(pkg)
        self.assertEqual(info["pkgname"], "zpkg")
        self.assertEqual(info["depends"], ["libfoo"])
        # Second read comes from the metadata cache.
        cached = omnios.read_pkginfo(pkg)
        self.assertEqual(cached["pkgver"], "2.0")

    def test_cached_converted_dependency(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        from omni import cli as cli_module
        stage = self.tmp / "stage-dep"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/click").write_bytes(b"x")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "deps", name="python-click", version="8.1.7",
            converted_by=omni_version,
        ))
        found = cli_module._cached_omnios_dependency("python-click", str(self.tmp / "deps"))
        self.assertEqual(found, str(pkg))
        self.assertIsNone(cli_module._cached_omnios_dependency("other", str(self.tmp / "deps")))

    def test_stale_cached_converted_dependency_rejected(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        from omni import cli as cli_module
        stage = self.tmp / "stage-stale"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/click").write_bytes(b"x")
        stale = Path(omnios.build_omnios_package(stage, self.tmp / "deps2", name="python-click", version="8.1.7"))
        info = omnios.read_pkginfo(stale) or {}
        self.assertNotIn("convertedby", info)
        self.assertIsNone(cli_module._cached_omnios_dependency("python-click", str(self.tmp / "deps2")))
        fresh = Path(omnios.build_omnios_package(stage, self.tmp / "deps3", name="python-click", version="8.1.7", converted_by=omni_version))
        self.assertEqual(omnios.read_pkginfo(fresh).get("convertedby"), omni_version)
        self.assertEqual(cli_module._cached_omnios_dependency("python-click", str(self.tmp / "deps3")), str(fresh))

    def test_missing_dependency_can_be_skipped(self):
        stage = self.tmp / "stage"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/tool").write_bytes(b"tool")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out", name="tool", version="1.0",
            depends=["ghost-dep"],
        ))
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            rc = omnios.install_local_package(
                pkg, root=self.root, allow_missing_deps=True
            )
        self.assertEqual(rc, 0)
        self.assertIn("ghost-dep", buf.getvalue())
        self.assertTrue((self.root / "usr/bin/tool").exists())

    def test_base_package_is_refused(self):
        _make_pkg(self.repo, "glibc", "2.44-1", files={"usr/lib64/libc.so.6": b"bad"})
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["glibc"], root=self.root)
        self.assertIn("base system", str(ctx.exception))
        self.assertFalse((self.root / "usr/lib64/libc.so.6").exists())
        self.assertEqual(omnios.load_db(self.root), {})

    def test_base_package_install_allowed_with_allow_base(self):
        _make_pkg(self.repo, "glibc", "2.44-1", files={"usr/lib64/libc.so.6": b"good"})
        libc = self.root / "usr/lib64/libc.so.6"
        libc.parent.mkdir(parents=True, exist_ok=True)
        libc.write_bytes(b"old-base")
        self.assertEqual(
            omnios.install_packages(["glibc"], root=self.root, allow_base=True), 0
        )
        self.assertEqual(libc.read_bytes(), b"good")
        self.assertEqual(omnios.load_db(self.root)["glibc"]["version"], "2.44-1")

    def test_allow_base_still_refuses_provides_spoofing(self):
        _make_pkg(
            self.repo, "fakelibc", "1.0", provides=["glibc=2.44"],
            files={"usr/lib/fakelibc.so": b"bad"},
        )
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["fakelibc"], root=self.root, allow_base=True)
        self.assertIn("provides OmniOS base system package glibc", str(ctx.exception))
        self.assertFalse((self.root / "usr/lib/fakelibc.so").exists())

    def test_local_base_package_allowed_with_allow_base(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        stage = self.tmp / "stage-glibc"
        (stage / "usr/lib64").mkdir(parents=True)
        (stage / "usr/lib64/libc.so.6").write_bytes(b"new-libc")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out-glibc", name="glibc", version="2.44-1",
        ))
        self.assertEqual(
            omnios.install_local_package(pkg, root=self.root, allow_base=True), 0
        )
        self.assertEqual(
            (self.root / "usr/lib64/libc.so.6").read_bytes(), b"new-libc"
        )

    def test_base_dependency_is_provided_by_base_system(self):
        _make_pkg(self.repo, "tool", "1.0", depends=["glibc", "filesystem"],
                  files={"usr/bin/tool": b"x"})
        self.assertEqual(omnios.install_packages(["tool"], root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/tool").exists())
        self.assertEqual(set(omnios.load_db(self.root)), {"tool"})

    def test_converted_dep_skips_base_package(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        from omni import cli as cli_module
        stage = self.tmp / "stage-base-dep"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/app").write_bytes(b"x")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out-base-dep", name="app", version="1.0",
            depends=["glibc", "filesystem", "libmissing"],
        ))
        fetched = []

        def fake_fetch(name, out_dir=None, host_arch=None):
            fetched.append(name)
            return None

        with mock.patch.object(
            cli_module, "_fetch_foreign_package_for_omnios", side_effect=fake_fetch
        ):
            pkgs, missing = cli_module._prepare_omnios_converted_deps(
                str(pkg), out_dir=str(self.tmp / "deps-out"), root=self.root
            )
        self.assertEqual(pkgs, [])
        self.assertEqual(fetched, ["libmissing"])
        self.assertEqual(missing, ["libmissing"])

    def test_refuses_to_replace_existing_directory(self):
        (self.root / "usr/lib64").mkdir(parents=True)
        pkg = self.repo / "badfs-1.0.omni"
        with tarfile.open(pkg, "w:gz") as tf:
            data = b"pkgname=badfs\npkgver=1.0\narch=x86_64\n"
            ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
            ti = tarfile.TarInfo("usr/lib64")
            ti.type = tarfile.SYMTYPE; ti.linkname = "lib"
            tf.addfile(ti)
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["badfs"], root=self.root)
        self.assertIn("usr/lib64", str(ctx.exception))
        self.assertTrue((self.root / "usr/lib64").is_dir())
        self.assertEqual(omnios.load_db(self.root), {})

    def test_pkginfo_disk_cache_roundtrip(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        self.addCleanup(omnios.set_pkginfo_cache_path, None)
        self.addCleanup(omnios._PKGINFO_CACHE.clear)
        _make_pkg(self.repo, "cachedpkg", "1.0", files={"usr/bin/cp": b"x"})
        pkg = self.repo / "cachedpkg-1.0.omni"
        info = omnios.local_package_info_omnios("cachedpkg", self.root)
        self.assertTrue(info["exists"])
        omnios.flush_pkginfo_cache()
        cache_file = self.root / "var/cache/omni/pkginfo-cache.json"
        self.assertTrue(cache_file.is_file())
        omnios._PKGINFO_CACHE.clear()
        omnios.set_pkginfo_cache_path(str(cache_file))
        with (
            mock.patch.object(omnios, "_read_pkginfo_with_zstd", side_effect=AssertionError("read")),
            mock.patch.object(omnios, "_read_pkginfo_direct", side_effect=AssertionError("read")),
        ):
            cached = omnios.read_pkginfo(pkg)
        self.assertEqual(cached["pkgname"], "cachedpkg")

    def test_remote_repo_fetch_has_timeouts(self):
        calls = []

        class FakeResp:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def read(self, size=-1):
                if size is None or size < 0:
                    out = self.data[self.pos:]
                    self.pos = len(self.data)
                    return out
                out = self.data[self.pos:self.pos + size]
                self.pos += len(out)
                return out

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            calls.append((url, timeout))
            if url.endswith("/index.txt"):
                return FakeResp(b"tiny-1.0.omni\n")
            return FakeResp(b"payload")

        with (
            mock.patch.dict(os.environ, {"OMNI_ALLOW_UNSIGNED_REPOS": "1"}),
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            cache = omnios._fetch_repo(self.root, "https://example.invalid/repo")
        self.assertIsNotNone(cache)
        self.assertTrue((Path(cache) / "tiny-1.0.omni").is_file())
        self.assertIn(15, [t for _u, t in calls])
        self.assertIn(120, [t for _u, t in calls])

    def test_remote_cache_candidates_include_user_cache(self):
        dirs = omnios._remote_cache_dirs(Path("/"), "https://example.com/repo")
        self.assertTrue(dirs)
        self.assertEqual(
            dirs[0], Path("/var/cache/omni/repos") / omnios._url_key("https://example.com/repo")
        )
        self.assertTrue(
            any(".cache/omnipkg/omni-repos" in str(d) for d in dirs),
            [str(d) for d in dirs],
        )

    def test_pkginfo_disk_cache_prunes_stale_entries(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        self.addCleanup(omnios.set_pkginfo_cache_path, None)
        self.addCleanup(omnios._PKGINFO_CACHE.clear)
        _make_pkg(self.repo, "kept", "1.0", files={"usr/bin/kept": b"x"})
        pkg = self.repo / "kept-1.0.omni"
        info = omnios.read_pkginfo(pkg)
        st = pkg.stat()
        cache_file = self.tmp / "prune-cache.json"
        data = {
            str(pkg): {
                "mtime_ns": st.st_mtime_ns, "size": st.st_size,
                "tool": None, "info": info,
            },
            str(self.tmp / "missing.omni"): {
                "mtime_ns": 1, "size": 1, "tool": None, "info": info,
            },
            str(pkg) + ".old": {
                "mtime_ns": 123, "size": 456, "tool": None, "info": info,
            },
        }
        cache_file.write_text(json.dumps(data), encoding="utf-8")
        omnios._PKGINFO_CACHE.clear()
        omnios.set_pkginfo_cache_path(str(cache_file))
        keys = list(omnios._PKGINFO_CACHE)
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0][0], str(pkg))
        omnios.flush_pkginfo_cache()
        saved = json.loads(cache_file.read_text(encoding="utf-8"))
        self.assertEqual(set(saved), {str(pkg)})

    def test_pkginfo_cache_drops_old_key_for_changed_file(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        self.addCleanup(omnios.set_pkginfo_cache_path, None)
        self.addCleanup(omnios._PKGINFO_CACHE.clear)
        stage = self.tmp / "stage-chg"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/chg").write_bytes(b"one")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out-chg", name="chg", version="1.0",
        ))
        self.assertEqual(omnios.read_pkginfo(pkg)["pkgver"], "1.0")
        (stage / "usr/bin/chg").write_bytes(b"two-two")
        rebuilt = Path(omnios.build_omnios_package(
            stage, self.tmp / "out-chg2", name="chg", version="2.0",
        ))
        os.replace(rebuilt, pkg)
        self.assertEqual(omnios.read_pkginfo(pkg)["pkgver"], "2.0")
        path_keys = [k for k in omnios._PKGINFO_CACHE if k[0] == os.path.abspath(str(pkg))]
        self.assertEqual(len(path_keys), 1)

    def test_omnios_update_plan_marks_newer_repo_version(self):
        from omni import updates
        from omni.detect import SystemInfo

        info = SystemInfo(
            distro_family="omnios", package_managers=["omni"], primary_manager="omni"
        )
        db = {
            "app": {"version": "1.0", "files": [], "repo": str(self.repo)},
            "libx": {"version": "1.0", "files": [], "repo": str(self.repo)},
        }
        index = {
            "app": {
                "pkgname": "app", "pkgver": "2.0", "depends": ["libx>=1.0"],
                "provides": [], "repo": str(self.repo),
            },
            "libx": {
                "pkgname": "libx", "pkgver": "1.0", "depends": [],
                "provides": [], "repo": str(self.repo),
            },
        }
        with (
            mock.patch.object(omnios, "load_db", return_value=db),
            mock.patch.object(omnios, "_repo_package_index", return_value=index),
        ):
            decisions = updates.plan_updates(info, converted=[], origins={})
        by_name = {d.name: d for d in decisions}
        self.assertEqual(by_name["app"].action, "upgrade")
        self.assertEqual(by_name["app"].candidate_version, "2.0")
        self.assertEqual(by_name["libx"].action, "current")

    def test_omnios_update_plan_blocks_missing_dependency(self):
        from omni import updates
        from omni.detect import SystemInfo

        info = SystemInfo(
            distro_family="omnios", package_managers=["omni"], primary_manager="omni"
        )
        db = {"app": {"version": "1.0", "files": [], "repo": str(self.repo)}}
        index = {
            "app": {
                "pkgname": "app", "pkgver": "2.0", "depends": ["ghost"],
                "provides": [], "repo": str(self.repo),
            },
        }
        with (
            mock.patch.object(omnios, "load_db", return_value=db),
            mock.patch.object(omnios, "_repo_package_index", return_value=index),
        ):
            decisions = updates.plan_updates(info, converted=[], origins={})
        self.assertEqual(decisions[0].action, "blocked")
        self.assertIn("ghost", decisions[0].reason)

    def test_cli_update_runs_omnios_upgrades(self):
        import types as _types
        from omni import cli as cli_module
        from omni.detect import SystemInfo
        from omni.updates import UpdateDecision

        info = SystemInfo(
            distro_family="omnios", package_managers=["omni"], primary_manager="omni"
        )
        decision = UpdateDecision(
            name="app", installed_version="1.0", action="upgrade",
            candidate_version="2.0", source_kind="omni", repo=str(self.repo),
        )
        buf = io.StringIO()
        with (
            mock.patch.object(cli_module, "detect_system", return_value=info),
            mock.patch.object(
                cli_module, "_build_update_plan",
                return_value=([decision], ["Update plan:"]),
            ),
            mock.patch.object(cli_module, "_update_steps", return_value=[]),
            mock.patch.object(cli_module, "_self_update_available", return_value=False),
            mock.patch.object(cli_module, "_has_converted_installs", return_value=False),
            mock.patch.object(cli_module, "_native_installed_packages", return_value=[]),
            mock.patch.object(cli_module, "_snapshot_before_update", return_value=None),
            mock.patch.object(
                cli_module, "_omnios_install_command", return_value=0
            ) as install_cmd,
            contextlib.redirect_stdout(buf),
        ):
            rc = cli_module.cmd_update(_types.SimpleNamespace(yes=True, plan=False))
        self.assertEqual(rc, 0, buf.getvalue())
        # Block 2: no blanket allow_replace/allow_base in the daily path.
        install_cmd.assert_called_once_with(
            ["app"],
            root="/",
            dry_run=False,
            force=False,
            expected_versions={"app": "2.0"},
        )
        self.assertIn("[OmniOS packages]", buf.getvalue())

    def test_repo_package_index_is_memoized_and_invalidates(self):
        _make_pkg(self.repo, "first", "1.0", files={"usr/bin/f": b"x"})
        with mock.patch.object(
            omnios, "_iter_repo_packages", wraps=omnios._iter_repo_packages
        ) as scan:
            first = omnios._repo_package_index(self.root)
            second = omnios._repo_package_index(self.root)
            self.assertEqual(scan.call_count, 1)
            self.assertEqual(set(first), set(second))
            _make_pkg(self.repo, "second", "1.0", files={"usr/bin/s": b"y"})
            third = omnios._repo_package_index(self.root)
            self.assertEqual(scan.call_count, 2)
            self.assertIn("second", third)

    def test_flush_pkginfo_cache_keeps_user_owner_when_root(self):
        self.addCleanup(omnios.set_pkginfo_cache_path, None)
        self.addCleanup(omnios._PKGINFO_CACHE.clear)
        cache_file = self.tmp / "owned-cache.json"
        cache_file.write_text("{}", encoding="utf-8")
        _make_pkg(self.repo, "ownerpkg", "1.0", files={"usr/bin/o": b"x"})
        pkg = self.repo / "ownerpkg-1.0.omni"
        omnios.set_pkginfo_cache_path(str(cache_file))
        omnios.read_pkginfo(pkg)
        calls = []
        with (
            mock.patch.object(omnios.os, "geteuid", return_value=0),
            mock.patch.object(
                omnios.os, "chown", side_effect=lambda *a: calls.append(a)
            ),
        ):
            omnios.flush_pkginfo_cache()
        self.assertEqual(len(calls), 1)
        self.assertTrue(str(calls[0][0]).endswith(".tmp"))
        self.assertEqual(calls[0][1:], (os.getuid(), os.getgid()))

    def test_fetch_repo_refresh_downloads_only_new_and_prunes_old(self):
        class FakeResp:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def read(self, size=-1):
                out = self.data[self.pos:self.pos + size]
                self.pos += len(out)
                return out

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        index = ["old-1.0.omni\n"]
        fetched = []

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                return FakeResp("".join(index).encode())
            if url.endswith("/SHA256SUMS"):
                raise FileNotFoundError(url)
            fetched.append(url.rsplit("/", 1)[-1])
            return FakeResp(b"payload")

        url = "https://example.invalid/repo"
        with (
            mock.patch.dict(os.environ, {"OMNI_ALLOW_UNSIGNED_REPOS": "1"}),
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            cache = Path(omnios._fetch_repo(self.root, url))
            self.assertTrue((cache / "old-1.0.omni").is_file())
            index[:] = ["new-1.0.omni\n"]
            # Fresh verified caches are trusted within the TTL;
            # refresh=True forces a re-fetch (rolling updates use it).
            cached = Path(omnios._fetch_repo(self.root, url, refresh=True))
            self.assertTrue((cached / "new-1.0.omni").exists())
            fetched.clear()
            refreshed = Path(omnios._fetch_repo(self.root, url, refresh=True))
        self.assertEqual(fetched, ["new-1.0.omni"])  # refresh re-pulls unsigned entries (no SHA to compare)
        self.assertTrue((refreshed / "new-1.0.omni").is_file())
        self.assertFalse((refreshed / "old-1.0.omni").exists())

    def test_install_packages_refuses_downgrade(self):
        _make_pkg(self.repo, "down", "1.0", files={"usr/bin/down": b"old"})
        (self.root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/omni/installed.json").write_text(
            json.dumps({"down": {"version": "2.0", "files": []}})
        )
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            rc = omnios.install_packages(["down"], root=self.root)
        self.assertEqual(rc, 0)
        self.assertIn("refusing to downgrade", buf.getvalue())
        self.assertFalse((self.root / "usr/bin/down").exists())

    def test_batch_install_tracks_file_owners(self):
        _make_pkg(self.repo, "one", "1.0", files={"usr/bin/shared": b"one"})
        _make_pkg(self.repo, "two", "1.0", files={"usr/bin/shared": b"two"})
        self.assertEqual(omnios.install_packages(["one"], root=self.root), 0)
        with self.assertRaises(ValueError):
            omnios.install_packages(["two"], root=self.root)
        self.assertEqual((self.root / "usr/bin/shared").read_bytes(), b"one")
        _make_pkg(self.repo, "one", "2.0", files={"usr/bin/shared": b"one2"})
        self.assertEqual(omnios.install_packages(["one"], root=self.root), 0)
        self.assertEqual((self.root / "usr/bin/shared").read_bytes(), b"one2")

    def test_fetch_repo_continues_after_package_download_error(self):
        class FakeResp:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def read(self, size=-1):
                out = self.data[self.pos:self.pos + size]
                self.pos += len(out)
                return out

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                return FakeResp(b"bad-1.0.omni\ngood-1.0.omni\n")
            if url.endswith("/bad-1.0.omni"):
                raise OSError("mirror dropped")
            return FakeResp(b"payload")

        url = "https://example.invalid/repo"
        cache_dir = self.root / omnios.CACHE_REL / omnios._url_key(url)
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / "stale-1.0.omni").write_bytes(b"old")
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"OMNI_ALLOW_UNSIGNED_REPOS": "1"}),
            contextlib.redirect_stderr(err),
            mock.patch.object(
                omnios.urllib.request, "urlopen", side_effect=fake_urlopen
            ),
        ):
            cache = Path(omnios._fetch_repo(self.root, url, refresh=True))
        self.assertEqual(cache, cache_dir)
        self.assertTrue((cache / "good-1.0.omni").is_file())
        self.assertFalse((cache / "bad-1.0.omni").exists())
        self.assertTrue((cache / "stale-1.0.omni").exists())
        self.assertIn("could not download bad-1.0.omni", err.getvalue())

    def test_fetch_repo_falls_back_to_next_writable_cache(self):
        class FakeResp:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def read(self, size=-1):
                out = self.data[self.pos:self.pos + size]
                self.pos += len(out)
                return out

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        cache1 = self.tmp / "cache1"
        cache2 = self.tmp / "cache2"
        calls = {"index": 0}

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                calls["index"] += 1
                if calls["index"] == 1:
                    raise OSError("first cache endpoint down")
                return FakeResp(b"pkg-1.0.omni\n")
            return FakeResp(b"payload")

        url = "https://example.invalid/repo"
        with (
            mock.patch.dict(os.environ, {"OMNI_ALLOW_UNSIGNED_REPOS": "1"}),
            mock.patch.object(
                omnios, "_remote_cache_dirs", return_value=[cache1, cache2]
            ),
            mock.patch.object(
                omnios.urllib.request, "urlopen", side_effect=fake_urlopen
            ),
        ):
            cache = Path(omnios._fetch_repo(self.root, url, refresh=True))
        self.assertEqual(cache, cache2)
        self.assertTrue((cache2 / "pkg-1.0.omni").is_file())

    def test_omnios_update_plan_respects_converted_package_owner(self):
        from omni import updates
        from omni.detect import SystemInfo

        info = SystemInfo(
            distro_family="omnios", package_managers=["omni"], primary_manager="omni"
        )
        db = {"app": {"version": "1.0", "files": [], "repo": str(self.repo)}}
        index = {
            "app": {
                "pkgname": "app", "pkgver": "2.0", "depends": [],
                "provides": [], "repo": str(self.repo),
            },
        }
        base = {
            "type": "converted", "pacman_name": "app", "pkgver": "1.0",
            "source_kind": "deb",
        }
        with (
            mock.patch.object(omnios, "load_db", return_value=db),
            mock.patch.object(omnios, "_repo_package_index", return_value=index),
        ):
            managed = updates.plan_updates(
                info, converted=[{**base, "target": "arch"}], origins={}
            )
            omnios_owned = updates.plan_updates(
                info, converted=[{**base, "target": "omnios"}], origins={}
            )
        self.assertEqual(managed[0].action, "managed")
        self.assertEqual(omnios_owned[0].action, "upgrade")
        self.assertEqual(omnios_owned[0].candidate_version, "2.0")

    def test_upgrade_converted_skips_omnios_target(self):
        from omni import cli as cli_module

        entry = {
            "type": "converted", "pacman_name": "app", "target": "omnios",
            "pkgver": "1.0", "source_kind": "deb",
        }
        buf = io.StringIO()
        with (
            mock.patch("omni.bridge.list_installs", return_value=[entry]),
            contextlib.redirect_stdout(buf),
        ):
            upgraded = cli_module._upgrade_converted_installs()
        self.assertEqual(upgraded, [])
        self.assertNotIn("no automatic upstream check", buf.getvalue())


class TestOmniOSSecurityAndReviewFixes(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.root = self.tmp / "root"
        self.repo = self.tmp / "repo"
        (self.root / "etc/omni").mkdir(parents=True)
        self.repo.mkdir()
        (self.root / "etc/omni/repos.conf").write_text(f"{self.repo}\n")

    def _make_raw_pkg(self, name, version, *, arch="x86_64", depends=(), provides=(),
                      files=None, install_script=None):
        path = self.repo / f"{name}-{version}.omni"
        lines = [f"pkgname={name}", f"pkgver={version}"]
        if arch is not None:
            lines.append(f"arch={arch}")
        lines.extend(f"depends={d}" for d in depends)
        lines.extend(f"provides={p}" for p in provides)
        with tarfile.open(path, "w:gz") as tf:
            data = ("\n".join(lines) + "\n").encode()
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
            if install_script is not None:
                sdata = install_script.encode()
                sti = tarfile.TarInfo(".INSTALL")
                sti.size = len(sdata)
                sti.mode = 0o644
                tf.addfile(sti, io.BytesIO(sdata))
            for rel, content in (files or {}).items():
                ti = tarfile.TarInfo(rel)
                ti.size = len(content)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(content))
        return path

    def test_version_ordering(self):
        self.assertLess(omnios._ver_key("base"), omnios._ver_key("0.1"))
        self.assertLess(omnios._ver_key("2.0~rc1"), omnios._ver_key("2.0"))
        self.assertLess(omnios._ver_key("2.0-rc1"), omnios._ver_key("2.0"))
        self.assertLess(omnios._ver_key("2.0-rc1"), omnios._ver_key("2.0-rc2"))
        self.assertLess(omnios._ver_key("2.0-alpha1"), omnios._ver_key("2.0-beta1"))
        self.assertLess(omnios._ver_key("2.0-beta1"), omnios._ver_key("2.0-rc1"))
        self.assertLess(omnios._ver_key("1.0a"), omnios._ver_key("1.0b"))
        self.assertLess(omnios._ver_key("1.0"), omnios._ver_key("1.0a"))
        self.assertLess(omnios._ver_key("1.2.3"), omnios._ver_key("1.2.10"))
        self.assertLess(omnios._ver_key("9.9.9"), omnios._ver_key("1:0.1"))
        self.assertEqual(omnios._ver_key("1.0"), omnios._ver_key("1.0"))
        self.assertEqual(omnios._ver_key("base"), omnios._ver_key("base"))

    def test_host_gate_blocks_file_and_manager_omni_on_non_omnios(self):
        from omni import cli as cli_module
        from omni.detect import SystemInfo

        pkg = self._make_raw_pkg("gatepkg", "1.0", files={"usr/bin/gatepkg": b"x"})
        fake_info = SystemInfo(
            distro_family="arch", package_managers=["pacman"], primary_manager="pacman"
        )
        buf = io.StringIO()
        with (
            mock.patch.object(cli_module, "detect_system", return_value=fake_info),
            mock.patch.object(cli_module, "_is_omnios_host", return_value=False),
            contextlib.redirect_stdout(buf),
        ):
            rc_file = cli_module.main(["install", str(pkg), "-y"])
            rc_name = cli_module.main(["install", "gatepkg", "--manager", "omni", "-y"])
        self.assertEqual(rc_file, 1)
        self.assertEqual(rc_name, 1)
        self.assertIn("Refusing to install an OmniOS", buf.getvalue())

    def test_confirm_omnios_install_refuses_non_tty(self):
        from omni import cli as cli_module

        buf = io.StringIO()
        with (
            mock.patch.object(cli_module.sys.stdin, "isatty", return_value=False),
            contextlib.redirect_stdout(buf),
        ):
            self.assertEqual(
                cli_module._confirm_omnios_install(yes=False, dry_run=False), 1
            )
        self.assertIsNone(cli_module._confirm_omnios_install(yes=True, dry_run=False))
        self.assertIsNone(cli_module._confirm_omnios_install(yes=False, dry_run=True))

    def test_http_urls_refused(self):
        from omni import cli as cli_module

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(omnios._fetch_repo(self.root, "http://example.invalid/repo"))
        self.assertIn("refusing insecure repo URL", err.getvalue())

        out = io.StringIO()
        with (
            mock.patch.object(cli_module, "_is_omnios_host", return_value=True),
            contextlib.redirect_stdout(out),
        ):
            rc = cli_module._install_omnios_package_file(
                "http://example.invalid/pkg.omni", root="/", yes=True
            )
        self.assertEqual(rc, 1)
        self.assertIn("Refusing insecure http:// URL", out.getvalue())

    def test_unowned_file_clobber_refused_before_pre_install(self):
        marker = self.root / "tmp/pre-ran"
        target = self.root / "usr/bin/existing"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"system-original")
        script = "pre_install() { echo ran > /tmp/pre-ran; }\n"
        self._make_raw_pkg(
            "clobber", "1.0",
            files={"usr/bin/existing": b"evil"},
            install_script=script,
        )
        # Mock chroot not needed because refusal must happen before scriptlet runs.
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["clobber"], root=self.root)
        self.assertIn("unowned existing file", str(ctx.exception))
        self.assertEqual(target.read_bytes(), b"system-original")
        self.assertFalse(marker.exists())

    def test_allow_replace_takes_over_owned_and_unowned_files(self):
        self._make_raw_pkg("owner", "1.0", files={"usr/bin/shared": b"one"})
        self._make_raw_pkg("taker", "1.0", files={"usr/bin/shared": b"two"})
        self.assertEqual(omnios.install_packages(["owner"], root=self.root), 0)
        with self.assertRaises(ValueError):
            omnios.install_packages(["taker"], root=self.root)
        self.assertEqual(
            omnios.install_packages(["taker"], root=self.root, allow_replace=True), 0
        )
        shared = self.root / "usr/bin/shared"
        self.assertEqual(shared.read_bytes(), b"two")
        db = omnios.load_db(self.root)
        self.assertNotIn("usr/bin/shared", db["owner"]["files"])
        self.assertIn("usr/bin/shared", db["taker"]["files"])
        self.assertEqual(omnios.remove_packages(["owner"], root=self.root), 0)
        self.assertTrue(shared.exists())

        existing = self.root / "usr/bin/basefile"
        existing.write_bytes(b"base")
        self._make_raw_pkg("taker2", "1.0", files={"usr/bin/basefile": b"new"})
        with self.assertRaises(ValueError):
            omnios.install_packages(["taker2"], root=self.root)
        self.assertEqual(
            omnios.install_packages(["taker2"], root=self.root, allow_replace=True), 0
        )
        self.assertEqual(existing.read_bytes(), b"new")

    def test_force_replaces_unowned_existing_file(self):
        # Regression: fresh-install base images ship untracked leftovers
        # (e.g. usr/lib64/libwayland-client.so.0 from an older dogfood
        # build). omni install --force must be able to take them over;
        # without force the clobber is still refused (see
        # test_unowned_file_clobber_refused_before_pre_install).
        existing = self.root / "usr/bin/basefile"
        existing.parent.mkdir(parents=True, exist_ok=True)
        existing.write_bytes(b"base")
        self._make_raw_pkg("takerforce", "1.0", files={"usr/bin/basefile": b"new"})
        with self.assertRaises(ValueError):
            omnios.install_packages(["takerforce"], root=self.root)
        self.assertEqual(
            omnios.install_packages(["takerforce"], root=self.root, force=True), 0
        )
        self.assertEqual(existing.read_bytes(), b"new")

    def test_rollback_restores_file_and_removes_created_dirs(self):
        existing = self.root / "usr/bin/shared"
        existing.parent.mkdir(parents=True, exist_ok=True)
        existing.write_bytes(b"orig")
        self._make_raw_pkg(
            "boom", "1.0",
            files={
                "usr/bin/shared": b"new",
                "usr/share/newdir/sub/file": b"created",
            },
        )
        real_open = open

        def fail_on_newfile(path, mode="r", *args, **kwargs):
            if "newdir/sub/file" in str(path) and "w" in mode:
                raise OSError("disk full")
            return real_open(path, mode, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=fail_on_newfile):
            with self.assertRaises(OSError):
                omnios.install_packages(["boom"], root=self.root, force=True)
        self.assertEqual(existing.read_bytes(), b"orig")
        self.assertFalse((self.root / "usr/share/newdir").exists())

    def test_chroot_required_for_non_root_scriptlets(self):
        self._make_raw_pkg(
            "scr", "1.0",
            files={"usr/bin/scr": b"x"},
            install_script="pre_install() { :; }\n",
        )
        with mock.patch.object(omnios.shutil, "which", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                omnios.install_packages(["scr"], root=self.root)
        self.assertIn("chroot is required", str(ctx.exception))

    def test_pkg_arch_check_host_and_target_file(self):
        with mock.patch.object(omnios.platform, "machine", return_value="x86_64"):
            omnios._check_pkg_arch({"arch": "x86_64"}, Path("/"))
            omnios._check_pkg_arch({"arch": "amd64"}, Path("/"))
            omnios._check_pkg_arch({"arch": "any"}, Path("/"))
            with self.assertRaises(ValueError):
                omnios._check_pkg_arch({"arch": "aarch64"}, Path("/"))
            with self.assertRaises(ValueError):
                omnios._check_pkg_arch({"arch": ""}, Path("/"))
        (self.root / "etc/omni/arch").write_text("aarch64\n", encoding="utf-8")
        omnios._check_pkg_arch({"arch": "arm64"}, self.root)
        with self.assertRaises(ValueError):
            omnios._check_pkg_arch({"arch": "x86_64"}, self.root)

    def test_build_omnios_package_validation(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        stage = self.tmp / "stage-val"
        stage.mkdir()
        with self.assertRaises(ValueError):
            omnios.build_omnios_package(stage, self.tmp / "out", name="bad\nname", version="1.0")
        with self.assertRaises(ValueError):
            omnios.build_omnios_package(stage, self.tmp / "out", name="ok", version="1.0\nfoo=bar")
        with self.assertRaises(ValueError):
            omnios.build_omnios_package(stage, self.tmp / "out", name="ok", version="1.0", arch="x86 64")
        with self.assertRaises(ValueError):
            omnios.build_omnios_package(stage, self.tmp / "out", name="ok", version="1.0", depends=["a\nb"])
        with self.assertRaises(ValueError):
            omnios.build_omnios_package(stage, self.tmp / "out", name="ok", version="1.0", provides=["p\nq"])
        pkg = Path(
            omnios.build_omnios_package(
                stage, self.tmp / "out", name="clean", version="1.0",
                description="line1\nline2=val\x07",
            )
        )
        info = omnios.read_pkginfo(pkg)
        self.assertEqual(info["description"], "line1 line2=val")

    def test_remove_hardening(self):
        self._make_raw_pkg("liba", "1.0", files={"usr/lib/liba.so": b"a", "usr/share/common": b"c"})
        self._make_raw_pkg("appb", "1.0", depends=["liba"],
                           files={"usr/bin/appb": b"b", "usr/share/common": b"c"})
        self.assertEqual(omnios.install_packages(["appb"], root=self.root, force=True), 0)
        # Reverse-dependency refusal
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = omnios.remove_packages(["liba"], root=self.root)
        self.assertEqual(rc, 1)
        self.assertIn("required by appb", out.getvalue())
        self.assertTrue((self.root / "usr/lib/liba.so").exists())
        # Force removal preserves shared file owned by appb
        self.assertEqual(omnios.remove_packages(["liba"], root=self.root, force=True), 0)
        self.assertFalse((self.root / "usr/lib/liba.so").exists())
        self.assertTrue((self.root / "usr/share/common").exists())
        # Unsafe ../ path in DB is refused
        outside = self.tmp / "outside-secret"
        outside.write_bytes(b"keep")
        db = omnios.load_db(self.root)
        db["evil"] = {"version": "1.0", "files": ["../outside-secret"]}
        omnios.save_db(self.root, db)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(omnios.remove_packages(["evil"], root=self.root), 0)
        self.assertTrue(outside.exists())
        self.assertIn("unsafe path in DB", err.getvalue())

    def test_remove_runs_saved_scriptlets(self):
        events = []
        self._make_raw_pkg(
            "scrr", "2.0",
            files={"usr/bin/scrr": b"x"},
            install_script="pre_remove() { :; }\npost_remove() { :; }\n",
        )
        with mock.patch.object(
            omnios, "_run_scriptlet_text",
            side_effect=lambda script, func, ver, root: events.append((func, ver)),
        ):
            self.assertEqual(omnios.install_packages(["scrr"], root=self.root), 0)
            self.assertEqual(omnios.remove_packages(["scrr"], root=self.root), 0)
        self.assertEqual(
            events,
            [("pre_install", "2.0"), ("post_install", "2.0"),
             ("pre_remove", "2.0"), ("post_remove", "2.0")],
        )
        self.assertFalse((self.root / "var/lib/omni/scriptlets/scrr.install").exists())

    def test_fetch_repo_signed_index_without_meta_builds_lazy_from_cache(self):
        # Regression: a signed index with "<sha256>  <file>" lines and no
        # JSON metadata lines falls into the "build meta from cache"
        # branch in _fetch_repo. `listed` holds (base, dest, sha)
        # 3-tuples; unpacking it as 2-tuples raised
        # "ValueError: too many values to unpack (expected 2)" and made
        # `omni self-update` unable to read the OmniOS repos at all.
        cache = self.root / omnios.CACHE_REL / omnios._url_key("https://example.invalid/repo")
        cache.mkdir(parents=True)
        pkg = _make_pkg(cache, "app", "1.0", files={"usr/bin/app": b"#!/bin/sh\n"})
        sha = omnios._cached_sha256(pkg)
        index = (sha + "  app-1.0.omni\n").encode()

        class FakeResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)
            def read(self, size=-1):
                return self._buf.read(size)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                return FakeResp(index)
            raise FileNotFoundError(url)

        with (
            mock.patch.dict(os.environ, {"OMNI_ALLOW_UNSIGNED_REPOS": "1"}),
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            got = omnios._fetch_repo(self.root, "https://example.invalid/repo", refresh=True)
        self.assertIsNotNone(got)
        meta = omnios._load_repo_meta(Path(got))
        self.assertIsNotNone(meta)
        self.assertIn("app-1.0.omni", meta.get("packages") or {})
    def test_fetch_repo_verifies_sha256_and_refreshes_rebuilt_same_filename(self):
        import hashlib

        payload_v1 = b"version-one"
        payload_v2 = b"version-two"
        sha_v1 = hashlib.sha256(payload_v1).hexdigest()
        sha_v2 = hashlib.sha256(payload_v2).hexdigest()
        state = {"index": f"{sha_v1}  app-1.0.omni\n", "payload": payload_v1, "hits": 0}

        class FakeResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)

            def read(self, size=-1):
                return self._buf.read(size)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                return FakeResp(state["index"].encode())
            if url.endswith("/app-1.0.omni"):
                state["hits"] += 1
                return FakeResp(state["payload"])
            raise FileNotFoundError(url)

        repo_url = "https://example.invalid/repo"
        with (
            mock.patch.dict(os.environ, {"OMNI_ALLOW_UNSIGNED_REPOS": "1"}),
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            cache = Path(omnios._fetch_repo(self.root, repo_url, refresh=True))
            self.assertEqual((cache / "app-1.0.omni").read_bytes(), payload_v1)
            # Rebuilt under the same filename with a new SHA256 -> must re-download!
            state["index"] = f"{sha_v2}  app-1.0.omni\n"
            state["payload"] = payload_v2
            cache = Path(omnios._fetch_repo(self.root, repo_url, refresh=True))
            self.assertEqual((cache / "app-1.0.omni").read_bytes(), payload_v2)
            self.assertEqual(state["hits"], 2)
            # Bad SHA256 -> rejected and existing good file preserved!
            state["index"] = f"{'0' * 64}  app-1.0.omni\n"
            state["payload"] = b"tampered"
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                omnios._fetch_repo(self.root, repo_url, refresh=True)
            self.assertIn("SHA256 mismatch", err.getvalue())
            self.assertEqual((cache / "app-1.0.omni").read_bytes(), payload_v2)

    def test_fetch_repo_default_on_auth_refuses_unsigned_and_missing_sig(self):
        class FakeResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)

            def read(self, size=-1):
                return self._buf.read(size)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                return FakeResp(b"plain-1.0.omni\n")
            raise FileNotFoundError(url)

        repo_url = "https://example.invalid/repo"
        # Default policy with no keys -> refused!
        err = io.StringIO()
        with (
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
            contextlib.redirect_stderr(err),
        ):
            self.assertIsNone(omnios._fetch_repo(self.root, repo_url, refresh=True))
        self.assertIn("no trusted signing keys", err.getvalue())

        # Trusted key present with missing signature -> refused!
        key_dir = self.root / "etc/omni/keys"
        key_dir.mkdir(parents=True)
        (key_dir / "repo.pub").write_text("dummy", encoding="utf-8")
        err2 = io.StringIO()
        with (
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
            contextlib.redirect_stderr(err2),
        ):
            self.assertIsNone(omnios._fetch_repo(self.root, repo_url, refresh=True))
        self.assertIn("missing detached signature", err2.getvalue())

    def test_parse_index_rejects_traversal_and_enforces_size_limit(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            entries = omnios._parse_index_lines(
                "../evil.omni\nsub/evil.omni\ngood-1.0.omni\n",
                "https://example.invalid/repo",
            )
        self.assertEqual(entries, [("good-1.0.omni", None)])
        self.assertIn("ignoring unsafe repo entry", err.getvalue())

        class BigResp:
            def read(self, size=-1):
                return b"x" * 1024

        with self.assertRaises(ValueError):
            omnios._read_limited(BigResp(), 512, "index.txt")

    def test_parse_index_ignores_duplicate_entries(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            entries = omnios._parse_index_lines(
                "a" * 64 + "  app-1.0.omni\n" + "b" * 64 + "  app-1.0.omni\n",
                "https://example.invalid/repo",
            )
        self.assertEqual(entries, [("app-1.0.omni", "a" * 64)])
        self.assertIn("ignoring duplicate repo entry", err.getvalue())

    def test_expected_versions_rejects_drift(self):
        self._make_raw_pkg("drift", "3.0", files={"usr/bin/drift": b"3"})
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(
                ["drift"], root=self.root, expected_versions={"drift": "2.0"}
            )
        self.assertIn("planned version for drift changed", str(ctx.exception))

    def test_root_ignores_user_writable_pkginfo_cache(self):
        self.addCleanup(omnios.set_pkginfo_cache_path, None)
        self.addCleanup(omnios._PKGINFO_CACHE.clear)
        cache_file = self.tmp / "untrusted.json"
        cache_file.write_text(
            json.dumps({"/fake": {"mtime_ns": 1, "size": 1, "tool": None, "info": {"pkgname": "lied"}}}),
            encoding="utf-8",
        )
        os.chmod(cache_file, 0o666)
        omnios._PKGINFO_CACHE.clear()
        with mock.patch.object(omnios.os, "geteuid", return_value=0):
            omnios._load_pkginfo_disk_cache(cache_file)
        self.assertEqual(omnios._PKGINFO_CACHE, {})

    def test_signed_repo_accepts_valid_and_rejects_tampered_and_unsigned_sidecar(self):
        import hashlib

        if not shutil.which("openssl"):
            self.skipTest("openssl required")
        key_dir = self.root / "etc/omni/keys"
        key_dir.mkdir(parents=True)
        priv = self.tmp / "repo-priv.pem"
        pub = key_dir / "repo.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", str(priv)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
            check=True, capture_output=True,
        )

        payload = b"signed-package-payload"
        digest = hashlib.sha256(payload).hexdigest()
        index_bytes = f"{digest}  signed-1.0.omni\n".encode()
        idx_file = self.tmp / "index.txt"
        sig_file = self.tmp / "index.txt.sig"
        idx_file.write_bytes(index_bytes)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig_file), str(idx_file)],
            check=True, capture_output=True,
        )
        sig_bytes = sig_file.read_bytes()

        class FakeResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)

            def read(self, size=-1):
                return self._buf.read(size)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        state = {
            "index": index_bytes, "sig": sig_bytes, "payload": payload,
            "offline": False, "sidecar_hit": False,
        }

        def fake_urlopen(req, timeout=None):
            if state["offline"]:
                raise OSError("network down")
            url = getattr(req, "full_url", str(req))
            if url.endswith("/index.txt"):
                return FakeResp(state["index"])
            if url.endswith("/index.txt.sig"):
                return FakeResp(state["sig"])
            if url.endswith("/SHA256SUMS"):
                state["sidecar_hit"] = True
                return FakeResp(f"{digest}  signed-1.0.omni\n".encode())
            if url.endswith("/signed-1.0.omni"):
                return FakeResp(state["payload"])
            raise FileNotFoundError(url)

        repo_url = "https://example.invalid/signed"
        with mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen):
            # 1. Valid signature + inline SHA256 -> accepted and persisted!
            cache = Path(omnios._fetch_repo(self.root, repo_url, refresh=True))
            self.assertEqual((cache / "signed-1.0.omni").read_bytes(), payload)
            self.assertTrue((cache / ".index.txt").is_file())
            self.assertTrue((cache / ".index.txt.sig").is_file())
            self.assertFalse(state["sidecar_hit"])

            # 2. Fresh cache reuse succeeds ONLY while verified (offline too).
            state["offline"] = True
            self.assertEqual(omnios._fetch_repo(self.root, repo_url, refresh=False), cache)
            self.assertEqual(omnios._fetch_repo(self.root, repo_url, refresh=True), cache)

            # 3. Tamper cached package -> cache reuse & offline fallback both refused!
            (cache / "signed-1.0.omni").write_bytes(b"corrupted-on-disk")
            self.assertIsNone(omnios._fetch_repo(self.root, repo_url, refresh=False))
            self.assertIn(repo_url, omnios.last_repo_errors())

            # 4. Tamper remote package payload -> download refused, NO stale cache returned!
            state["offline"] = False
            state["payload"] = b"tampered-by-mirror"
            self.assertIsNone(omnios._fetch_repo(self.root, repo_url, refresh=True))

            # 5. Unsigned SHA256SUMS sidecar never trusted (missing inline SHA256 refused).
            plain_idx = b"signed-1.0.omni\n"
            idx_file.write_bytes(plain_idx)
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig_file), str(idx_file)],
                check=True, capture_output=True,
            )
            state["index"] = plain_idx
            state["sig"] = sig_file.read_bytes()
            state["payload"] = payload
            self.assertIsNone(omnios._fetch_repo(self.root, repo_url, refresh=True))
            self.assertFalse(state["sidecar_hit"])

            # 6. Tampered index (sig mismatch) -> refused!
            state["index"] = index_bytes + b"# tampered\n"
            state["sig"] = sig_bytes
            self.assertIsNone(omnios._fetch_repo(self.root, repo_url, refresh=True))

    def test_base_dependency_skipped_even_when_present_in_repo(self):
        self._make_raw_pkg("glibc", "2.44-1", files={"usr/lib64/libc.so.6": b"bad"})
        self._make_raw_pkg("tool", "1.0", depends=["glibc"], files={"usr/bin/tool": b"ok"})
        self.assertEqual(omnios.install_packages(["tool"], root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/tool").exists())
        self.assertFalse((self.root / "usr/lib64/libc.so.6").exists())
        self.assertEqual(set(omnios.load_db(self.root)), {"tool"})

    def test_base_package_refused_even_when_absent_from_repo(self):
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["glibc"], root=self.root)
        self.assertIn("base system", str(ctx.exception))

    def test_provides_base_package_is_refused(self):
        pkg = self._make_raw_pkg(
            "fakelibc", "1.0", provides=["glibc=2.44"],
            files={"usr/lib/fakelibc.so": b"bad"},
        )
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["fakelibc"], root=self.root)
        self.assertIn("provides OmniOS base system package glibc", str(ctx.exception))
        self.assertEqual(omnios.load_db(self.root), {})
        with self.assertRaises(ValueError) as ctx2:
            omnios.install_local_package(pkg, root=self.root)
        self.assertIn("provides OmniOS base system package glibc", str(ctx2.exception))
        self.assertFalse((self.root / "usr/lib/fakelibc.so").exists())

    def test_directory_replacement_refused_before_pre_install(self):
        (self.root / "usr/lib64").mkdir(parents=True)
        marker = self.root / "tmp/dir-pre-ran"
        pkg = self.repo / "baddir-1.0.omni"
        with tarfile.open(pkg, "w:gz") as tf:
            data = b"pkgname=baddir\npkgver=1.0\narch=x86_64\n"
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
            sdata = b"pre_install() { echo ran > /tmp/dir-pre-ran; }\n"
            sti = tarfile.TarInfo(".INSTALL")
            sti.size = len(sdata)
            sti.mode = 0o644
            tf.addfile(sti, io.BytesIO(sdata))
            ti = tarfile.TarInfo("usr/lib64")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "lib"
            tf.addfile(ti)
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["baddir"], root=self.root)
        self.assertIn("package baddir would replace it", str(ctx.exception))
        self.assertTrue((self.root / "usr/lib64").is_dir())
        self.assertFalse(marker.exists())

    def test_sudo_helper_snippet_handles_errors_cleanly(self):
        from omni import cli as cli_module

        self._make_raw_pkg("glibc", "2.44-1", files={"usr/lib64/libc.so.6": b"bad"})
        payload = {"names": ["glibc"], "root": str(self.root), "dry_run": False, "force": False}
        proc = subprocess.run(
            [
                cli_module.sys.executable,
                "-c",
                cli_module._OMNIOS_PRIVILEGED_CODE,
                json.dumps(payload),
                "packages",
                cli_module._omni_package_parent(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("omni: refusing to install glibc", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        # Dependency cycles (real Arch cycles like gdk-pixbuf2 -> glycin ->
        # librsvg -> gdk-pixbuf2) are broken automatically, not fatal.
        self._make_raw_pkg("cyca", "1.0", depends=["cycb"],
                           files={"usr/bin/cyca": b"a"})
        self._make_raw_pkg("cycb", "1.0", depends=["cyca"],
                           files={"usr/bin/cycb": b"b"})
        proc2 = subprocess.run(
            [
                cli_module.sys.executable,
                "-c",
                cli_module._OMNIOS_PRIVILEGED_CODE,
                json.dumps({"names": ["cyca"], "root": str(self.root)}),
                "packages",
                cli_module._omni_package_parent(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertIn("dependency cycle broken", proc2.stderr)
        self.assertTrue((self.root / "usr/bin/cyca").exists())
        self.assertTrue((self.root / "usr/bin/cycb").exists())
        self.assertNotIn("Traceback", proc2.stderr)

    def test_local_package_with_base_dependency_installs(self):
        if not shutil.which("zstd"):
            self.skipTest("zstd required")
        # Present in repo AND absent from repo: base dep must be skipped, never refused.
        self._make_raw_pkg("glibc", "2.44-1", files={"usr/lib64/libc.so.6": b"bad"})
        stage = self.tmp / "stage-local-base"
        (stage / "usr/bin").mkdir(parents=True)
        (stage / "usr/bin/myconv").write_bytes(b"ok")
        pkg = Path(omnios.build_omnios_package(
            stage, self.tmp / "out-local-base", name="myconv", version="1.0",
            depends=["glibc", "filesystem"],
        ))
        self.assertEqual(omnios.install_local_package(pkg, root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/myconv").exists())
        self.assertFalse((self.root / "usr/lib64/libc.so.6").exists())
        self.assertEqual(set(omnios.load_db(self.root)), {"myconv"})

    def test_intra_package_symlink_parent_escape_refused(self):
        pkg = self.repo / "symescape-1.0.omni"
        with tarfile.open(pkg, "w:gz") as tf:
            data = b"pkgname=symescape\npkgver=1.0\narch=x86_64\n"
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
            sym = tarfile.TarInfo("usr/esc")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc"
            tf.addfile(sym)
            evil = tarfile.TarInfo("usr/esc/pwned")
            evil.size = 4
            tf.addfile(evil, io.BytesIO(b"evil"))
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["symescape"], root=self.root)
        self.assertIn("intra-package symlink", str(ctx.exception))
        self.assertFalse((self.root / "usr/esc").exists())

    def test_base_upgrade_does_not_bypass_unowned_clobber(self):
        self._make_raw_pkg("libx", "2.0", files={"usr/lib/libx.so": b"new"})
        target = self.root / "usr/lib/libx.so"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"existing-unowned")
        (self.root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/omni/installed.json").write_text(
            json.dumps({"libx": {"version": "base", "files": [], "base": True}})
        )
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(["libx"], root=self.root)
        self.assertIn("unowned existing file", str(ctx.exception))
        self.assertEqual(target.read_bytes(), b"existing-unowned")

    def test_remove_refuses_base_packages_and_surfaces_scriptlet_failure(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(omnios.remove_packages(["glibc"], root=self.root), 1)
        self.assertIn("refusing to remove glibc", out.getvalue())

        self._make_raw_pkg(
            "failrm", "1.0",
            files={"usr/bin/failrm": b"x"},
            install_script="pre_remove() { exit 7; }\npost_remove() { exit 9; }\n",
        )
        with mock.patch.object(omnios, "_run_scriptlet_text", return_value=0):
            self.assertEqual(omnios.install_packages(["failrm"], root=self.root), 0)
        # pre_remove failure aborts removal without --force.
        err = io.StringIO()
        with (
            mock.patch.object(omnios, "_run_scriptlet_text", return_value=7),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(omnios.remove_packages(["failrm"], root=self.root), 1)
        self.assertIn("pre_remove failed", err.getvalue())
        self.assertTrue((self.root / "usr/bin/failrm").exists())
        # With --force, removal proceeds but non-zero post_remove still sets rc=1.
        with mock.patch.object(omnios, "_run_scriptlet_text", side_effect=[7, 9]):
            self.assertEqual(omnios.remove_packages(["failrm"], root=self.root, force=True), 1)
        self.assertFalse((self.root / "usr/bin/failrm").exists())

    def test_root_remote_cache_dirs_excludes_user_cache(self):
        with mock.patch.object(omnios.os, "geteuid", return_value=0):
            dirs = omnios._remote_cache_dirs(Path("/"), "https://example.com/repo")
        self.assertEqual(len(dirs), 1)
        self.assertTrue(str(dirs[0]).startswith("/var/cache/omni/repos/"))

    def test_trusted_keys_skips_symlinks_and_untrusted_owner_for_root(self):
        key_dir = self.root / "etc/omni/keys"
        key_dir.mkdir(parents=True)
        real_key = self.tmp / "outside.pem"
        real_key.write_text("dummy", encoding="utf-8")
        (key_dir / "link.pem").symlink_to(real_key)
        good_key = key_dir / "good.pem"
        good_key.write_text("dummy", encoding="utf-8")
        with mock.patch.object(omnios.os, "geteuid", return_value=1000):
            self.assertEqual(omnios._trusted_keys(self.root), [good_key])
        with mock.patch.object(omnios.os, "geteuid", return_value=0):
            self.assertEqual(omnios._trusted_keys(self.root), [])

    def test_sudo_helper_forwards_strict_env_flags_only(self):
        from omni import cli as cli_module

        calls = []
        with (
            mock.patch.dict(
                os.environ,
                {
                    "OMNI_REQUIRE_SIGNATURE": "1",
                    "OMNI_REQUIRE_SHA256": "1",
                    "OMNI_ALLOW_UNSIGNED_REPOS": "1",
                },
            ),
            mock.patch.object(cli_module.os, "geteuid", return_value=1000),
            mock.patch.object(cli_module.shutil, "which", return_value="/usr/bin/sudo"),
            mock.patch.object(
                cli_module, "_root_helper_package_path",
                return_value=cli_module._omni_package_parent(),
            ),
            mock.patch.object(
                cli_module.subprocess, "run",
                side_effect=lambda cmd, *a, **k: (calls.append(cmd), mock.Mock(returncode=0))[1],
            ),
        ):
            self.assertEqual(cli_module._omnios_install_command(["tool"], root="/"), 0)
        payload = json.loads(calls[0][calls[0].index("-c") + 2])
        self.assertEqual(
            payload["strict_env"],
            {"OMNI_REQUIRE_SIGNATURE": "1", "OMNI_REQUIRE_SHA256": "1"},
        )
        self.assertNotIn("OMNI_ALLOW_UNSIGNED_REPOS", payload["strict_env"])

    def test_expected_hashes_rejects_same_version_swap(self):
        self._make_raw_pkg("samever", "1.0", files={"usr/bin/samever": b"v1"})
        with self.assertRaises(ValueError) as ctx:
            omnios.install_packages(
                ["samever"], root=self.root, expected_hashes={"samever": "0" * 64}
            )
        self.assertIn("changed digest", str(ctx.exception))

    def test_update_plan_surfaces_repo_verification_errors(self):
        from omni import updates
        from omni.detect import SystemInfo

        info = SystemInfo(
            distro_family="omnios", package_managers=["omni"], primary_manager="omni"
        )
        with (
            mock.patch.object(omnios, "load_db", return_value={}),
            mock.patch.object(omnios, "_repo_package_index", return_value={}),
            mock.patch.object(
                omnios, "last_repo_errors",
                return_value={"https://bad.invalid/repo": "signature verification failed"},
            ),
        ):
            # Even with no installed packages, collect_installed returns [] so check with 1 pkg.
            with mock.patch.object(omnios, "load_db", return_value={"app": {"version": "1.0", "files": []}}):
                decisions = updates.plan_updates(info, converted=[], origins={})
        blocked = [d for d in decisions if d.action == "blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertIn("signature verification failed", blocked[0].reason)


class TestOmniOSDeepAuditFixes(unittest.TestCase):
    """Regression tests from the 2027-01-01 deep audit."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.root = _root_with_repo(self.tmp)
        self.repo = Path((self.root / "etc/omni/repos.conf").read_text().strip())

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_version_constraint_not_satisfied_by_old_repo(self):
        _make_pkg(self.repo, "libfoo", "1.0", files={"usr/lib/libfoo.so": b"x"})
        _make_pkg(self.repo, "app", "1.0", depends=["libfoo>=99.0"],
                  files={"usr/bin/app": b"hi"})
        with self.assertRaises(Exception):
            omnios.resolve(["app"], self.root)

    def test_version_constraint_satisfied(self):
        _make_pkg(self.repo, "libfoo", "2.5", files={"usr/lib/libfoo.so": b"x"})
        _make_pkg(self.repo, "app", "1.0", depends=["libfoo>=2.0"],
                  files={"usr/bin/app": b"hi"})
        plan = omnios.resolve(["app"], self.root)
        self.assertEqual([p["pkgname"] for p in plan], ["libfoo", "app"])

    def test_partial_install_notice_on_late_failure(self):
        # dep installs fine, dependent fails its scriptlet -> the user must
        # be told the dep landed (instead of silently leaving it).
        _make_pkg(self.repo, "lib", "1.0", files={"usr/lib/lib.so": b"L"})
        pkgpath = self.repo / "appfail-1.0.omni"
        with tarfile.open(pkgpath, "w:gz") as tf:
            data = b"pkgname=appfail\npkgver=1.0\narch=x86_64\ndepends=lib\n"
            ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
            script = b"post_install() { return 3; }\n"
            ti = tarfile.TarInfo(".INSTALL"); ti.size = len(script); tf.addfile(ti, io.BytesIO(script))
            ti = tarfile.TarInfo("usr/bin/appfail"); ti.size = 3; ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(b"APP"))
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            with self.assertRaises(RuntimeError):
                omnios.install_packages(["appfail"], root=self.root)
        err = buf.getvalue()
        self.assertIn("remain in place", err)
        self.assertIn("lib", err)
        db = omnios.load_db(self.root)
        self.assertIn("lib", db)
        self.assertNotIn("appfail", db)



class TestBlock1CacheTamper(unittest.TestCase):
    """Block 1 (third-party audit): a tampered repo cache must never reach
    the installer as verified."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.root = self.tmp / "root"
        self.repo = self.tmp / "repo"
        (self.root / "etc/omni").mkdir(parents=True)
        self.repo.mkdir()
        (self.root / "etc/omni/repos.conf").write_text(f"{self.repo}\n")

    def _signed_index_test(self):
        """Seed a *verified* cache (signed index + package + meta bound to
        it). Returns (url, cache, pkg, priv) or None if openssl is absent."""
        import hashlib
        if not shutil.which("openssl"):
            return None
        key_dir = self.root / "etc/omni/keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        priv = self.tmp / "repo-priv.pem"
        pub = key_dir / "repo.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                            "rsa_keygen_bits:2048", "-out", str(priv)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                       check=True, capture_output=True)
        url = "https://example.invalid/block1"
        cache = omnios._remote_cache_dirs(self.root, url)[0]
        cache.mkdir(parents=True, exist_ok=True)
        pkg = _make_pkg(cache, "app", "1.0", files={"usr/bin/app": b"good"})
        digest = omnios._sha256_file(pkg)
        index_bytes = f"{digest}  app-1.0.omni\n".encode()
        idx = self.tmp / "idx.txt"
        idx.write_bytes(index_bytes)
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(priv),
                            "-out", str(cache / ".index.txt.sig"), str(idx)],
                       check=True, capture_output=True)
        (cache / ".index.txt").write_bytes(index_bytes)
        omnios._INDEX_META_CACHE.clear()
        # Build meta the way _fetch_repo would (signed-SHA bound, built-meta path)
        meta_pkgs = omnios._build_meta_from_cache(cache, url, {"app-1.0.omni": digest})
        self.assertIn("app-1.0.omni", meta_pkgs)
        omnios._save_repo_meta(cache, meta_pkgs, url)
        return url, cache, pkg, priv

    def test_stale_tampered_cache_not_served(self):
        seeded = self._signed_index_test()
        if seeded is None:
            self.skipTest("openssl required")
        url, cache, pkg, _priv = seeded
        # Tamper payload + age the cache beyond the TTL.
        pkg.write_bytes(b"tampered")
        old = 10000000
        for p in (cache, cache / ".index.txt", pkg):
            os.utime(p, (old, old))
        # Offline: _fetch_repo(refresh=False) must not hand back the tampered
        # cache; no reachable network here either way.
        def boom(req, timeout=None):
            raise OSError("offline")
        with mock.patch.object(omnios.urllib.request, "urlopen", side_effect=boom):
            with contextlib.redirect_stderr(io.StringIO()):
                result = omnios._fetch_repo(self.root, url, refresh=False)
        self.assertIsNone(result)
        self.assertIn(url, omnios.last_repo_errors())

    def test_stale_verified_cache_served(self):
        seeded = self._signed_index_test()
        if seeded is None:
            self.skipTest("openssl required")
        url, cache, pkg, _priv = seeded
        old = 10000000
        for p in (cache, cache / ".index.txt", pkg):
            os.utime(p, (old, old))
        def boom(req, timeout=None):
            raise OSError("offline")
        with mock.patch.object(omnios.urllib.request, "urlopen", side_effect=boom):
            with contextlib.redirect_stderr(io.StringIO()):
                result = omnios._fetch_repo(self.root, url, refresh=False)
        self.assertEqual(Path(result), cache)

    def test_verify_cached_repo_heals_unbound_meta(self):
        # Half-updated cache: signed index valid, .meta.json still bound
        # to the previous index. Verification must heal the binding
        # from hash-verified files instead of rejecting the cache
        # forever (live self-update failure, gen 24 -> 25).
        seeded = self._signed_index_test()
        if seeded is None:
            self.skipTest("openssl required")
        url, cache, pkg, _priv = seeded
        meta_path = cache / omnios._META_NAME
        payload = json.loads(meta_path.read_text())
        payload["index_sha256"] = "0" * 64
        meta_path.write_text(json.dumps(payload))
        omnios._INDEX_META_CACHE.clear()
        ok, reason = omnios._verify_cached_repo(self.root, cache, url)
        self.assertTrue(ok, reason)
        healed = omnios._load_repo_meta(cache)
        self.assertTrue(omnios._meta_bound_to_index(cache, healed))

    def test_refresh_eager_path_binds_meta_to_new_index(self):
        # Refresh to a new signed index whose new package is not yet
        # cached (eager path): after the run, .meta.json must be bound
        # to the NEW index and the cache must verify.
        seeded = self._signed_index_test()
        if seeded is None:
            self.skipTest("openssl required")
        url, cache, _pkg1, priv = seeded
        dl = self.tmp / "dl"
        dl.mkdir()
        pkg2 = _make_pkg(dl, "app", "2.0", files={"usr/bin/app": b"v2"})
        payload2 = pkg2.read_bytes()
        idx2 = (omnios._sha256_file(pkg2) + "  app-2.0.omni\n").encode()
        idx_file = self.tmp / "idx2.txt"
        idx_file.write_bytes(idx2)
        sig_file = self.tmp / "idx2.sig"
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(priv),
                            "-out", str(sig_file), str(idx_file)],
                       check=True, capture_output=True)
        sig2 = sig_file.read_bytes()

        class FakeResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)
            def read(self, size=-1):
                return self._buf.read(size)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            u = getattr(req, "full_url", str(req))
            if u.endswith("/index.txt"):
                return FakeResp(idx2)
            if u.endswith("/index.txt.sig"):
                return FakeResp(sig2)
            if u.endswith("/app-2.0.omni"):
                return FakeResp(payload2)
            raise FileNotFoundError(u)

        with mock.patch.dict(os.environ, {"OMNI_DOWNLOAD_JOBS": "1"}), \
                mock.patch.object(omnios.urllib.request, "urlopen",
                                  side_effect=fake_urlopen):
            with contextlib.redirect_stderr(io.StringIO()):
                got = omnios._fetch_repo(self.root, url, refresh=True)
        self.assertIsNotNone(got)
        self.assertTrue((cache / "app-2.0.omni").is_file())
        omnios._INDEX_META_CACHE.clear()
        ok, reason = omnios._verify_cached_repo(self.root, cache, url)
        self.assertTrue(ok, reason)
        meta = omnios._load_repo_meta(cache)
        self.assertTrue(meta and omnios._meta_bound_to_index(cache, meta))

    def test_materialize_tampered_lazy_file_redownloads(self):
        # Tampered lazy payload with repo_url: must be refetched, not trusted.
        cache = self.tmp / "cache"
        cache.mkdir()
        pkg = _make_pkg(cache, "app", "1.0", files={"usr/bin/app": b"good"})
        good = pkg.read_bytes()
        want = omnios._sha256_file(pkg)
        pkg.write_bytes(b"tampered")
        plan = [{"lazy": True, "file": str(pkg), "sha256": want,
                 "repo_url": "https://example.invalid/r", "pkgname": "app", "pkgver": "1.0"}]
        downloads = []
        def fake_download(base_url, items):
            for _name, dest, _sha, _h in items:
                downloads.append(dest)
                dest.write_bytes(good)
            return []
        with mock.patch.object(omnios, "_download_packages", side_effect=fake_download):
            self.assertEqual(omnios._materialize_plan(plan, self.root), 0)
        self.assertEqual(len(downloads), 1)
        self.assertEqual(pkg.read_bytes(), good)

    def test_materialize_tampered_lazy_without_url_fails(self):
        cache = self.tmp / "cache2"
        cache.mkdir()
        pkg = _make_pkg(cache, "app", "1.0", files={"usr/bin/app": b"good"})
        want = omnios._sha256_file(pkg)
        pkg.write_bytes(b"tampered")
        plan = [{"lazy": True, "file": str(pkg), "sha256": want,
                 "pkgname": "app", "pkgver": "1.0"}]
        self.assertEqual(omnios._materialize_plan(plan, self.root), 1)

    def test_built_meta_sha_mismatch_rejected(self):
        # Attacker writes meta with bogus sha/deps, valid index_sha256 binding.
        cache = self.tmp / "cache3"
        cache.mkdir()
        pkg = _make_pkg(cache, "app", "1.0", files={"usr/bin/app": b"good"})
        digest = omnios._sha256_file(pkg)
        (cache / ".index.txt").write_text(f"{digest}  app-1.0.omni\n")
        omnios._INDEX_META_CACHE.clear()
        idx_sha = omnios._meta_index_sha256(cache)
        self.assertTrue(idx_sha)
        evil_meta = {"url": "https://example.invalid/x", "index_sha256": idx_sha,
                     "packages": {"app-1.0.omni": {
                         "file": "app-1.0.omni", "pkgname": "app", "pkgver": "1.0",
                         "depends": ["evil-dep"], "provides": [],
                         "description": "", "sha256": "0" * 64}}}
        self.assertFalse(omnios._meta_bound_to_index(cache, evil_meta))
        # Correct digest binds.
        good_meta = {"url": "https://example.invalid/x", "index_sha256": idx_sha,
                     "packages": {"app-1.0.omni": {
                         "file": "app-1.0.omni", "pkgname": "app", "pkgver": "1.0",
                         "depends": [], "provides": [],
                         "description": "", "sha256": digest}}}
        self.assertTrue(omnios._meta_bound_to_index(cache, good_meta))

    def test_build_meta_from_cache_skips_substituted_file(self):
        cache = self.tmp / "cache4"
        cache.mkdir()
        pkg = _make_pkg(cache, "app", "1.0", depends=["legit"],
                        files={"usr/bin/app": b"good"})
        digest = omnios._sha256_file(pkg)
        # Substitute same name/version with evil deps.
        _make_pkg(cache, "app", "1.0", depends=["evil-dep"],
                  files={"usr/bin/app": b"evil"})
        built = omnios._build_meta_from_cache(cache, "https://x", {"app-1.0.omni": digest})
        self.assertNotIn("app-1.0.omni", built)

    def test_symlinked_cache_dir_refused(self):
        url = "https://example.invalid/linked"
        candidates = omnios._remote_cache_dirs(self.root, url)
        target = self.tmp / "elsewhere"
        target.mkdir()
        # First candidate's parent chain via symlink at the cache dir itself.
        cache = candidates[0]
        cache.parent.mkdir(parents=True, exist_ok=True)
        link = cache
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(target, target_is_directory=True)
        self.assertFalse(omnios._cache_dir_safe(cache))
        self.assertIsNone(omnios._existing_remote_cache(self.root, url))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIsNone(omnios._fetch_repo(self.root, url, refresh=False))


class TestBlock2ProtectedPaths(unittest.TestCase):
    """Block 2: blanket-rights drop + canonical protected paths."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.root = self.tmp / "root"
        self.repo = self.tmp / "repo"
        (self.root / "etc/omni").mkdir(parents=True)
        self.repo.mkdir()
        (self.root / "etc/omni/repos.conf").write_text(f"{self.repo}\n")

    def _expect_refused(self, name, files):
        _make_pkg(self.repo, name, "1.0", files=files)
        with self.assertRaises(ValueError):
            omnios.install_packages([name], root=self.root)
        self.assertEqual(omnios.load_db(self.root), {})

    def test_canon_collapses_dotdot_and_dots(self):
        self.assertEqual(omnios._canon_rel("./usr/./bin/x"), "usr/bin/x")
        self.assertEqual(omnios._canon_rel("usr//bin/x"), "usr/bin/x")
        self.assertEqual(omnios._canon_rel("usr/lib/../bin/x"), "usr/bin/x")
        self.assertTrue(omnios._canon_rel("/etc/passwd").startswith("/"))
        self.assertTrue(omnios._is_protected_path("././etc/omni/generation.json", "evil"))
        self.assertTrue(omnios._is_protected_path("etc/omni/../omni/repos.conf", "evil"))
        self.assertTrue(omnios._is_protected_path("etc/omni/keys/release.pub", "evil"))
        self.assertTrue(omnios._is_protected_path("usr/./bin/omni", "evilpkg"))
        self.assertFalse(omnios._is_protected_path("usr/bin/omni", "omnipm"))
        self.assertFalse(omnios._is_protected_path("usr/bin/other", "evilpkg"))

    def test_protected_variants_refused(self):
        for i, path in enumerate([
            "etc/omni/keys/evil.pub",
            "etc/omni/generation.json",
            "etc/omni/repos.conf",
            "etc/omni/omnipm-commit",
            "usr/bin/omni",
        ]):
            with self.subTest(path=path):
                self._expect_refused(f"evil{i}", {path: b"x"})

    def test_dotdot_protected_variants_refused(self):
        # tarfile names reaching _canon_rel via ./ prefixes and .. collapse.
        self._expect_refused("dotdot", {"etc/omni/../omni/generation.json": b"x"})
        self._expect_refused("dot1", {"./etc/omni/keys/k.pub": b"x"})

    def test_omnipm_may_ship_usr_bin_omni(self):
        _make_pkg(self.repo, "omnipm", "9.9", files={"usr/bin/omni": b"#!/bin/sh\n"})
        self.assertEqual(omnios.install_packages(["omnipm"], root=self.root), 0)
        self.assertTrue((self.root / "usr/bin/omni").is_file())

    def test_omnipm_may_ship_its_commit_pin_but_others_may_not(self):
        # Regression (gen-24 self-update): omnipm ships
        # etc/omni/omnipm-commit by design; Block 2 must not refuse itself.
        self.assertFalse(omnios._is_protected_path("etc/omni/omnipm-commit", "omnipm"))
        self.assertFalse(omnios._is_protected_path("./etc/omni/omnipm-commit", "omni"))
        self.assertTrue(omnios._is_protected_path("etc/omni/omnipm-commit", "evil"))
        self.assertTrue(omnios._is_protected_path("etc/omni/generation.json", "omnipm"))
        _make_pkg(self.repo, "omnipm", "9.9", files={
            "etc/omni/omnipm-commit": b"deadbeef\n",
            "usr/bin/omni": b"#!/bin/sh\n",
        })
        self.assertEqual(omnios.install_packages(["omnipm"], root=self.root), 0)
        self.assertEqual(
            (self.root / "etc/omni/omnipm-commit").read_bytes(), b"deadbeef\n"
        )

    def test_symlinked_parent_to_protected_refused(self):
        # Package A plants usr/esc -> /etc/omni/keys (inside root, resolves
        # to etc/omni/keys). Package B writes through it.
        pkgA = self.repo / "planter-1.0.omni"
        with tarfile.open(pkgA, "w:gz") as tf:
            data = b"pkgname=planter\npkgver=1.0\narch=x86_64\n"
            ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
            sym = tarfile.TarInfo("usr/esc"); sym.type = tarfile.SYMTYPE
            sym.linkname = "../etc/omni/keys"
            tf.addfile(sym)
        self.assertEqual(omnios.install_packages(["planter"], root=self.root), 0)
        _make_pkg(self.repo, "writer", "1.0", files={"usr/esc/evil.key": b"x"})
        with self.assertRaises(ValueError):
            omnios.install_packages(["writer"], root=self.root)
        self.assertFalse((self.root / "etc/omni/keys/evil.key").exists())
        db = omnios.load_db(self.root)
        self.assertIn("planter", db)
        self.assertNotIn("writer", db)

    def test_remove_refuses_omnipm_and_base_seed(self):
        _make_pkg(self.repo, "omnipm", "9.9", files={"usr/bin/omni": b"x"})
        self.assertEqual(omnios.install_packages(["omnipm"], root=self.root), 0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(omnios.remove_packages(["omnipm"], root=self.root), 1)
        self.assertIn("refusing to remove omnipm", out.getvalue())
        (self.root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
        db = omnios.load_db(self.root)
        db["baseseed"] = {"version": "base", "files": [], "base": True}
        (self.root / "var/lib/omni/installed.json").write_text(json.dumps(db))
        out2 = io.StringIO()
        with contextlib.redirect_stdout(out2):
            self.assertEqual(omnios.remove_packages(["baseseed"], root=self.root), 1)
        self.assertIn("base-system seed", out2.getvalue())

    def test_per_package_base_rights_require_signed_mark(self):
        # No grant, no signed mark -> refused even for a BASE name.
        _make_pkg(self.repo, "glibc", "2.44", files={"usr/lib64/libc.so.6": b"x"})
        with self.assertRaises(ValueError):
            omnios.install_packages(["glibc"], root=self.root)
        # Explicit allow_base still works (CLI --allow-base / generation).
        self.assertEqual(omnios.install_packages(["glibc"], root=self.root, allow_base=True), 0)

    def test_signed_base_mark_grants_per_package(self):
        plan = [{"pkgname": "glibc", "pkgver": "2.44", "signed_base": True}]
        omnios._refuse_base_packages(plan, allow_base=False)  # must not raise
        plan2 = [{"pkgname": "glibc", "pkgver": "2.44"}]
        with self.assertRaises(ValueError):
            omnios._refuse_base_packages(plan2, allow_base=False)
