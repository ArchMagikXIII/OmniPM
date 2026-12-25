"""Tests for OmniOS conffile preservation, generation upgrades, and AUR .install review."""
import contextlib
import hashlib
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

from omni import cli as cli_module
from omni import omnios, upgrade
from omni.detect import SystemInfo


class TestConffilesAndUpgrade(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.root = self.tmp / "root"
        self.repo = self.tmp / "repo"
        (self.root / "etc/omni").mkdir(parents=True)
        self.repo.mkdir()
        (self.root / "etc/omni/repos.conf").write_text(f"{self.repo}\n", encoding="utf-8")

    def _make_pkg(self, name, version, files):
        path = self.repo / f"{name}-{version}.omni"
        with tarfile.open(path, "w:gz") as tf:
            info = f"pkgname={name}\npkgver={version}\narch=x86_64\n".encode()
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(info)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(info))
            for rel, content in files.items():
                ti = tarfile.TarInfo(rel)
                ti.size = len(content)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(content))
        return path

    def test_conffile_preservation_on_upgrade_and_remove(self):
        self._make_pkg("cfgpkg", "1.0", {"etc/app.conf": b"v1=true\n", "etc/drop.conf": b"old\n"})
        self.assertEqual(omnios.install_packages(["cfgpkg"], root=self.root), 0)
        self.assertEqual((self.root / "etc/app.conf").read_bytes(), b"v1=true\n")

        # User modifies etc/app.conf and etc/drop.conf before upgrade.
        (self.root / "etc/app.conf").write_bytes(b"v1=custom\n")
        (self.root / "etc/drop.conf").write_bytes(b"keep-me\n")

        self._make_pkg("cfgpkg", "2.0", {"etc/app.conf": b"v2=true\n"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(omnios.install_packages(["cfgpkg"], root=self.root), 0)

        self.assertEqual((self.root / "etc/app.conf").read_bytes(), b"v1=custom\n")
        self.assertEqual((self.root / "etc/app.conf.omni-new").read_bytes(), b"v2=true\n")
        self.assertTrue((self.root / "etc/drop.conf").exists())
        self.assertIn("etc/app.conf.omni-new", out.getvalue())
        self.assertIn("kept removed-upstream modified config /etc/drop.conf", out.getvalue())

        # Unmodified config is replaced cleanly; modified config survives remove.
        self._make_pkg("unmod", "1.0", {"etc/unmod.conf": b"a\n"})
        self.assertEqual(omnios.install_packages(["unmod"], root=self.root), 0)
        self._make_pkg("unmod", "2.0", {"etc/unmod.conf": b"b\n"})
        self.assertEqual(omnios.install_packages(["unmod"], root=self.root), 0)
        self.assertEqual((self.root / "etc/unmod.conf").read_bytes(), b"b\n")
        self.assertFalse((self.root / "etc/unmod.conf.omni-new").exists())

        self.assertEqual(omnios.remove_packages(["cfgpkg"], root=self.root), 0)
        self.assertEqual((self.root / "etc/app.conf").read_bytes(), b"v1=custom\n")

    def test_adopt_and_validate_manifest(self):
        state = upgrade.adopt_current_generation(self.root)
        self.assertEqual(state["generation"], 0)
        self.assertEqual(state["omnios_commit"], "adopted")
        with self.assertRaises(ValueError):
            upgrade.adopt_current_generation(self.root)

        valid_sha = "a" * 64
        m = {
            "generation": 1,
            "omnios_commit": "abc1234",
            "packages": [{"name": "app", "version": "1.0", "file": "app-1.0.omni", "sha256": valid_sha}],
        }
        parsed = upgrade.validate_manifest(m, current_generation=0)
        self.assertEqual(parsed["generation"], 1)

        with self.assertRaises(ValueError):
            upgrade.validate_manifest({**m, "generation": 0}, current_generation=1)
        with self.assertRaises(ValueError):
            upgrade.validate_manifest({
                **m,
                "packages": [{"name": "app", "version": "1.0", "file": "../evil.omni", "sha256": valid_sha}],
            })

    def test_signed_manifest_upgrade_and_rollback(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl required")
        key_dir = self.root / "etc/omni/keys"
        key_dir.mkdir(parents=True)
        priv = self.tmp / "priv.pem"
        pub = key_dir / "release.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", str(priv)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
            check=True, capture_output=True,
        )

        p1 = self._make_pkg("app", "1.0", {"usr/bin/app": b"v1"})
        self.assertEqual(omnios.install_local_package(p1, root=self.root), 0)
        upgrade.adopt_current_generation(self.root)

        p2 = self._make_pkg("app", "2.0", {"usr/bin/app": b"v2"})
        p2_bytes = p2.read_bytes()
        p2_sha = hashlib.sha256(p2_bytes).hexdigest()

        manifest = {
            "generation": 1,
            "omnios_commit": "def5678",
            "packages": [
                {"name": "app", "version": "2.0", "file": p2.name, "sha256": p2_sha},
            ],
            "kernel": {"version": "6.12.9", "package": "linux-omnios", "sha256": p2_sha},
        }
        m_bytes = json.dumps(manifest).encode("utf-8")
        m_file = self.tmp / "manifest.json"
        s_file = self.tmp / "manifest.json.sig"
        m_file.write_bytes(m_bytes)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(s_file), str(m_file)],
            check=True, capture_output=True,
        )
        sig_bytes = s_file.read_bytes()

        class FakeResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)

            def read(self, size=-1):
                return self._buf.read(size)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        pkg_payload = {"data": p2_bytes}

        def fake_urlopen(req, timeout=None):
            url = getattr(req, "full_url", str(req))
            if url.endswith("/manifest.json"):
                return FakeResp(m_bytes)
            if url.endswith("/manifest.json.sig"):
                return FakeResp(sig_bytes)
            if url.endswith(f"/{p2.name}"):
                return FakeResp(pkg_payload["data"])
            raise FileNotFoundError(url)

        repo_url = "https://example.invalid/release"
        with mock.patch.object(upgrade.urllib.request, "urlopen", side_effect=fake_urlopen):
            _raw, fetched_m, digest = upgrade._fetch_verified_manifest(self.root, repo_url)
            plan = upgrade.plan_upgrade(
                self.root, fetched_m, manifest_sha256=digest, repo_url=repo_url
            )
            self.assertEqual(len(plan.upgrades), 1)
            self.assertEqual(plan.kernel_change[1], "6.12.9")
            self.assertIn("kernel", plan.reboot_reasons)

            # Tampered package download must abort BEFORE touching root.
            pkg_payload["data"] = b"tampered"
            with self.assertRaises(ValueError) as ctx:
                upgrade.execute_upgrade(self.root, plan, fetched_m)
            self.assertIn("SHA256 mismatch", str(ctx.exception))
            self.assertEqual((self.root / "usr/bin/app").read_bytes(), b"v1")

            # Valid download succeeds and updates generation.json.
            pkg_payload["data"] = p2_bytes
            new_state = upgrade.execute_upgrade(self.root, plan, fetched_m)
            self.assertEqual(new_state["generation"], 1)
            self.assertEqual((self.root / "usr/bin/app").read_bytes(), b"v2")

            # Rollback restores generation 0 and previous DB entry.
            rolled = upgrade.rollback_generation(self.root)
            self.assertEqual(rolled["generation"], 0)
            self.assertEqual(omnios.load_db(self.root)["app"]["version"], "1.0")

    def test_cli_upgrade_refuses_non_omnios_host(self):
        fake_info = SystemInfo(
            distro_family="arch", package_managers=["pacman"], primary_manager="pacman"
        )
        out = io.StringIO()
        with (
            mock.patch.object(cli_module, "detect_system", return_value=fake_info),
            mock.patch.object(cli_module, "_is_omnios_host", return_value=False),
            contextlib.redirect_stdout(out),
        ):
            rc = cli_module.main(["upgrade"])
        self.assertEqual(rc, 1)
        self.assertIn("omni update", out.getvalue())

    def test_aur_install_script_extraction_and_dry_run(self):
        pkgbuild = "pkgname=foo\npkgver=1.0\ninstall=${pkgname}.install\n"
        self.assertEqual(cli_module._extract_aur_install_file(pkgbuild, "foo"), "foo.install")
        self.assertIsNone(cli_module._extract_aur_install_file("pkgname=bar\n", "bar"))

        fake_info = SystemInfo(
            distro_family="arch", package_managers=["pacman"], primary_manager="pacman"
        )
        out = io.StringIO()

        def fake_fetch(base, fname):
            if fname == "PKGBUILD":
                return pkgbuild
            if fname == "foo.install":
                return "post_install() { echo hi; }\n"
            return None

        with (
            mock.patch.object(cli_module, "detect_system", return_value=fake_info),
            mock.patch.object(cli_module, "_fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"),
            mock.patch.object(cli_module, "_fetch_aur_file", side_effect=fake_fetch),
            contextlib.redirect_stdout(out),
        ):
            rc = cli_module.main(["install", "--aur", "--dry-run", "--json", "foo"])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["install_file"], "foo.install")
        self.assertIn("post_install()", data["install_script"])

    def test_execute_upgrade_refuses_manifest_mismatch(self):
        manifest = {
            "generation": 1,
            "omnios_commit": "commit-a",
            "packages": [
                {"name": "app", "version": "1.0", "file": "app-1.0.omni", "sha256": "b" * 64}
            ],
        }
        plan = upgrade.plan_upgrade(
            self.root,
            manifest,
            manifest_sha256="c" * 64,
            repo_url="https://example.invalid/release",
        )
        swapped = {**manifest, "omnios_commit": "commit-b"}
        with self.assertRaises(ValueError) as ctx:
            upgrade.execute_upgrade(self.root, plan, swapped)
        self.assertIn("does not match the reviewed upgrade plan", str(ctx.exception))
        # The mismatch must be caught before any download or backup happens.
        self.assertFalse((self.root / "var/lib/omni/upgrade-backups").exists())

    def test_rollback_refuses_backup_outside_allowed_dir(self):
        outsider = self.tmp / "outside-backup"
        outsider.mkdir()
        (outsider / "generation.json").write_text(
            json.dumps({"generation": 0}), encoding="utf-8"
        )
        upgrade.save_generation(self.root, {
            "generation": 1,
            "omnios_commit": "deadbeef",
            "backup": str(outsider),
        })
        with self.assertRaises(ValueError) as ctx:
            upgrade.rollback_generation(self.root)
        self.assertIn("refusing backup outside", str(ctx.exception))
        self.assertEqual(upgrade.load_generation(self.root)["generation"], 1)
