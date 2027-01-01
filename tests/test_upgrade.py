"""Tests for OmniOS conffile preservation, generation upgrades, and AUR .install review."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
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

    def _make_pkg(self, name, version, files, depends=()):
        return self._make_pkg_in(self.repo, name, version, files, depends=depends)

    def _make_pkg_in(self, dirpath, name, version, files, depends=()):
        path = Path(dirpath) / f"{name}-{version}.omni"
        with tarfile.open(path, "w:gz") as tf:
            deps = "".join(f"depends={d}\n" for d in depends)
            info = f"pkgname={name}\npkgver={version}\narch=x86_64\n{deps}".encode()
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


    def test_upgrade_prunes_dropped_files_before_post_scriptlet(self):
        # Regression (fontconfig gen 42 live): the new version moved its
        # library from /usr/lib64 to /usr/lib. The stale /usr/lib64 copy
        # must be pruned BEFORE post_upgrade runs, and _refresh_ldcache
        # must be called before the scriptlet too, or the new binary
        # keeps loading the old library. A failing scriptlet must roll
        # the pruned file back.
        seen = {}
        pkg_fails = [False]

        def fake_scriptlet(script, func, version, root):
            seen.setdefault("calls", []).append(func)
            seen["lib64_present"] = (Path(root) / "usr/lib64/libx.so.1").exists()
            seen["lib_present"] = (Path(root) / "usr/lib/libx.so.1").exists()
            return 3 if func == "post_upgrade" and pkg_fails[0] else 0

        def make_pkg(version, files, script=None):
            path = self.repo / f"libdirpkg-{version}.omni"
            with tarfile.open(path, "w:gz") as tf:
                info = f"pkgname=libdirpkg\npkgver={version}\narch=x86_64\n".encode()
                ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(info); ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(info))
                if script is not None:
                    ti = tarfile.TarInfo(".INSTALL"); ti.size = len(script); ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(script))
                for rel, content in files.items():
                    ti = tarfile.TarInfo(rel); ti.size = len(content); ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(content))
            return path

        self._make_pkg("libdirpkg", "1.0", {"usr/lib64/libx.so.1": b"OLD", "usr/lib64/libx.so": b"OLDL"})
        self.assertEqual(omnios.install_packages(["libdirpkg"], root=self.root), 0)
        self.assertTrue((self.root / "usr/lib64/libx.so.1").exists())

        make_pkg("2.0", {"usr/lib/libx.so.1": b"NEW"}, script=b"post_upgrade() { return 0; }\n")
        with mock.patch.object(omnios, "_run_scriptlet_text", side_effect=fake_scriptlet), mock.patch.object(omnios, "_refresh_ldcache") as refresh:
            self.assertEqual(omnios.install_packages(["libdirpkg"], root=self.root), 0)
        self.assertIn("post_upgrade", seen["calls"])
        self.assertFalse(seen["lib64_present"])
        self.assertTrue(seen["lib_present"])
        self.assertGreaterEqual(refresh.call_count, 1)
        self.assertFalse((self.root / "usr/lib64/libx.so.1").exists())
        self.assertTrue((self.root / "usr/lib/libx.so.1").exists())
        self.assertEqual(omnios.load_db(self.root)["libdirpkg"]["version"], "2.0")

        # Failing scriptlet rolls the pruned file back: 2.0 -> 2.1 drops
        # nothing new, but a 2.1 that drops usr/lib/libx.so.1 and fails must
        # restore it.
        make_pkg("2.1", {"usr/lib/liby.so.1": b"Y"}, script=b"post_upgrade() { return 3; }\n")
        pkg_fails[0] = True
        with mock.patch.object(omnios, "_run_scriptlet_text", side_effect=fake_scriptlet), mock.patch.object(omnios, "_refresh_ldcache"):
            with self.assertRaises(RuntimeError):
                omnios.install_packages(["libdirpkg"], root=self.root)
        self.assertEqual(omnios.load_db(self.root)["libdirpkg"]["version"], "2.0")
        self.assertTrue((self.root / "usr/lib/libx.so.1").exists())
        self.assertEqual((self.root / "usr/lib/libx.so.1").read_bytes(), b"NEW")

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

    def test_empty_plan_generation_advance_wording(self):
        # Regression (gen 29 live): all catalog packages already match
        # the manifest, so the plan is empty, but the generation still
        # advances. The plan must say so instead of claiming the system
        # is already at the target generation.
        from omni.upgrade import UpgradePlan
        plan = UpgradePlan(
            current_generation=28, target_generation=29,
            current_commit="a", target_commit="b",
            manifest_sha256="c" * 64,
            repo_url="https://example.invalid/repo",
            upgrades=[], installs=[], removals=[], kernel_change=None,
        )
        lines = upgrade.format_upgrade_plan(plan)
        joined = "\n".join(lines)
        self.assertIn("No package changes needed", joined)
        self.assertIn("28 -> 29", joined)
        self.assertNotIn("already at this generation", joined)
        # True already-at-target is still reported as such.
        plan2 = UpgradePlan(
            current_generation=29, target_generation=29,
            current_commit="b", target_commit="b",
            manifest_sha256="c" * 64,
            repo_url="https://example.invalid/repo",
            upgrades=[], installs=[], removals=[], kernel_change=None,
        )
        self.assertIn("already at this generation", "\n".join(upgrade.format_upgrade_plan(plan2)))

    def test_adopt_recognises_kernel_cachyos_packages(self):
        # Regression: adopt only looked for linux-* names, so a system
        # running kernel-cachyos-rc fell back to the uname label and
        # later tripped the manifest kernel identity check.
        import json as _json
        dbdir = self.root / "var/lib/omni"
        dbdir.mkdir(parents=True, exist_ok=True)
        db = {}
        if (dbdir / "installed.json").is_file():
            db = _json.loads((dbdir / "installed.json").read_text())
        db["kernel-cachyos-rc"] = {"version": "7.4.rc5-2", "files": []}
        (dbdir / "installed.json").write_text(_json.dumps(db))
        state = upgrade.adopt_current_generation(self.root)
        self.assertEqual(state["kernel"], "7.4.rc5-2")

    def test_generation_set_semantics(self):
        """Catalog packages are not installed unless the manifest adds them."""
        sha = "a" * 64
        upgrade.adopt_current_generation(self.root)
        manifest = {
            "generation": 1,
            "omnios_commit": "abc1234",
            "packages": [
                {"name": "extra", "version": "1.0", "file": "extra-1.0.omni", "sha256": sha},
            ],
        }
        plan = upgrade.plan_upgrade(
            self.root, manifest, manifest_sha256="b" * 64,
            repo_url="https://example.invalid/release",
        )
        self.assertEqual(plan.installs, [])

        manifest_add = {**manifest, "install": ["extra"]}
        plan = upgrade.plan_upgrade(
            self.root, manifest_add, manifest_sha256="b" * 64,
            repo_url="https://example.invalid/release",
        )
        self.assertEqual([i[0] for i in plan.installs], ["extra"])

        # 'install' must name a catalog package.
        with self.assertRaises(ValueError):
            upgrade.validate_manifest({**manifest, "install": ["ghost"]})

        # Explicit removal of an installed package lands in the plan.
        self.assertEqual(omnios.install_local_package(
            self._make_pkg("extra", "1.0", {"usr/bin/extra": b"x"}), root=self.root), 0)
        manifest_rm = {**manifest, "remove": ["extra"]}
        plan = upgrade.plan_upgrade(
            self.root, manifest_rm, manifest_sha256="b" * 64,
            repo_url="https://example.invalid/release",
        )
        self.assertEqual(plan.removals, ["extra"])
        self.assertEqual(plan.installs, [])

    def test_replay_chain_and_downgrade_refused(self):
        sha = "a" * 64
        # Simulate a system already at generation 1 with manifest lineage.
        upgrade.save_generation(self.root, {
            "generation": 1,
            "omnios_commit": "lineage-1",
            "omnipm_version": "0.55.60",
            "manifest_sha256": "c" * 64,
            "installed_at": "2026-12-26T00:00:00Z",
            "kernel": "",
            "previous_generation": 0,
            "backup": None,
        })
        base = {
            "omnios_commit": "next",
            "packages": [
                {"name": "app", "version": "2.0", "file": "app-2.0.omni", "sha256": sha},
            ],
        }
        # Equal generation is a replay.
        with self.assertRaises(ValueError):
            upgrade.validate_manifest({**base, "generation": 1}, current_generation=1)
        # Broken chain: generation 3 must follow generation 1, not 2.
        with self.assertRaises(ValueError):
            upgrade.validate_manifest(
                {**base, "generation": 3, "previous_generation": 2},
                current_generation=1, current_commit="lineage-1",
            )
        ok = upgrade.validate_manifest(
            {**base, "generation": 2, "previous_generation": 1},
            current_generation=1, current_commit="lineage-1",
        )
        self.assertEqual(ok["generation"], 2)

        # Downgrades are refused in the plan, before applying anything.
        self.assertEqual(omnios.install_local_package(
            self._make_pkg("app", "2.0", {"usr/bin/app": b"v2"}), root=self.root), 0)
        downgrade = {
            "generation": 2,
            "omnios_commit": "next",
            "previous_generation": 1,
            "packages": [
                {"name": "app", "version": "1.0", "file": "app-1.0.omni", "sha256": sha},
            ],
        }
        with self.assertRaises(ValueError) as ctx:
            upgrade.plan_upgrade(
                self.root, downgrade, manifest_sha256="d" * 64,
                repo_url="https://example.invalid/release",
            )
        self.assertIn("refusing to downgrade", str(ctx.exception))

    def test_install_trusted_key_refuses_private_key(self):
        priv = self.tmp / "release.pem"
        priv.write_text(
            "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError) as ctx:
            upgrade.install_trusted_key(self.root, priv)
        self.assertIn("private key material", str(ctx.exception))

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
            # Kernel block must name a catalog package with a matching
            # digest (validate_manifest binds it); here the kernel identity
            # rides on the app package payload for the fixture.
            "kernel": {"version": "6.12.9", "package": "app", "sha256": p2_sha},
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

            # Rollback without a Btrfs snapshot refuses and changes nothing:
            # restoring only DB+marker would leave v2 files in place while
            # the DB claimed 1.0.
            with self.assertRaises(ValueError) as ctx:
                upgrade.rollback_generation(self.root)
            self.assertIn("refusing rollback without a Btrfs snapshot", str(ctx.exception))
            self.assertEqual(omnios.load_db(self.root)["app"]["version"], "2.0")
            self.assertEqual((self.root / "usr/bin/app").read_bytes(), b"v2")

            # With the pre-upgrade snapshot recorded, rollback restores the
            # v1 file content, generation 0 and the previous DB entry.
            backup_dir = Path(new_state["backup"])
            snapshot = self.tmp / "snapshot-gen0"
            (snapshot / "usr/bin").mkdir(parents=True)
            (snapshot / "usr/bin/app").write_bytes(b"v1")
            (backup_dir / "btrfs-snapshot").write_text(str(snapshot) + "\n", encoding="utf-8")
            rolled = upgrade.rollback_generation(self.root)
            self.assertEqual(rolled["generation"], 0)
            self.assertEqual(omnios.load_db(self.root)["app"]["version"], "1.0")
            self.assertEqual((self.root / "usr/bin/app").read_bytes(), b"v1")

    def test_sudo_helper_installs_upgrade_key(self):
        pub = self.tmp / "release.pub"
        pub.write_text("dummy-key\n", encoding="utf-8")
        payload = {"root": str(self.root), "path": str(pub)}
        proc = subprocess.run(
            [
                sys.executable, "-c", cli_module._OMNIOS_PRIVILEGED_CODE,
                json.dumps(payload), "upgrade_key", cli_module._omni_package_parent(),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Installed trusted signing key", proc.stdout)
        self.assertTrue((self.root / "etc/omni/keys/release.pub").is_file())

    def test_cli_repo_add_list_remove(self):
        import types
        from omni import cli as cli_module

        args = types.SimpleNamespace(
            repo_action="add", target="https://example.invalid/repo",
            root=str(self.root),
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli_module.cmd_repo(args), 0)
        conf = self.root / "etc/omni/repos.conf"
        self.assertIn("https://example.invalid/repo", conf.read_text(encoding="utf-8"))

        args.repo_action = "list"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli_module.cmd_repo(args), 0)
        self.assertIn("https://example.invalid/repo", buf.getvalue())

        args.repo_action = "remove"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli_module.cmd_repo(args), 0)
        self.assertNotIn("https://example.invalid/repo", conf.read_text(encoding="utf-8"))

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

    def test_execute_upgrade_installs_base_package_from_manifest(self):
        pkg = self._make_pkg("glibc", "2.41", {"usr/lib64/libc.so.6": b"new"})
        pkg_bytes = pkg.read_bytes()
        pkg_sha = hashlib.sha256(pkg_bytes).hexdigest()
        (self.root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/omni/installed.json").write_text(
            json.dumps({"glibc": {"version": "2.40", "files": [], "base": True}})
        )
        manifest = {
            "generation": 1,
            "omnios_commit": "commit-a",
            "packages": [
                # Only manifest-listed base packages get allow_base rights.
                {"name": "glibc", "version": "2.41", "file": pkg.name, "sha256": pkg_sha, "base": True}
            ],
        }
        plan = upgrade.plan_upgrade(
            self.root,
            manifest,
            manifest_sha256="c" * 64,
            repo_url="https://example.invalid/release",
        )
        self.assertEqual(len(plan.upgrades), 1)
        cache = self.root / omnios.CACHE_REL / omnios._url_key(plan.repo_url)
        cache.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pkg, cache / pkg.name)
        state = upgrade.execute_upgrade(self.root, plan, manifest)
        self.assertEqual(state["generation"], 1)
        self.assertEqual((self.root / "usr/lib64/libc.so.6").read_bytes(), b"new")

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

    def test_execute_upgrade_refuses_changed_package_plan(self):
        # app must be installed for the manifest entry to enter the plan
        # (catalog packages alone are not installed by a generation upgrade).
        self.assertEqual(omnios.install_local_package(
            self._make_pkg("app", "1.0", {"usr/bin/app": b"v1"}), root=self.root), 0)
        manifest = {
            "generation": 1,
            "omnios_commit": "commit-a",
            "packages": [
                {"name": "app", "version": "2.0", "file": "app-2.0.omni", "sha256": "b" * 64}
            ],
        }
        plan = upgrade.plan_upgrade(
            self.root,
            manifest,
            manifest_sha256="c" * 64,
            repo_url="https://example.invalid/release",
        )
        self.assertEqual(len(plan.upgrades), 1)
        swapped = {
            **manifest,
            "packages": [
                {"name": "app", "version": "3.0", "file": "app-3.0.omni", "sha256": "d" * 64}
            ],
        }
        with self.assertRaises(ValueError) as ctx:
            upgrade.execute_upgrade(self.root, plan, swapped)
        self.assertIn("package list changed for app", str(ctx.exception))
        self.assertFalse((self.root / "var/lib/omni/upgrade-backups").exists())

    def test_repo_command_add_list_remove(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli_module.main(["repo", "add", "/srv/local-repo", "--root", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertIn("Added repo: /srv/local-repo", out.getvalue())
        self.assertIn("/srv/local-repo", omnios.repo_conf_entries(self.root))

        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli_module.main(["repo", "add", "/srv/local-repo", "--root", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertIn("already configured", out.getvalue())

        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli_module.main(
                ["repo", "add", "http://insecure.example/omni", "--root", str(self.root)]
            )
        self.assertEqual(rc, 1)
        self.assertNotIn("http://insecure.example/omni", omnios.repo_conf_entries(self.root))

        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli_module.main(["repo", "list", "--root", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertIn("local    /srv/local-repo", out.getvalue())

        for expected_rc in (0, 1):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = cli_module.main(
                    ["repo", "remove", "/srv/local-repo", "--root", str(self.root)]
                )
            self.assertEqual(rc, expected_rc)
        self.assertNotIn("/srv/local-repo", omnios.repo_conf_entries(self.root))

    def test_omni_remove_root_and_dry_run(self):
        self._make_pkg("systemd", "257.1", {"usr/lib/systemd/systemd": b"s"})
        (self.root / "etc/omni/repos.conf").write_text(f"{self.repo}\n", encoding="utf-8")
        self.assertEqual(omnios.install_packages(["systemd"], root=self.root), 0)

        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli_module.main(["remove", "systemd", "--root", str(self.root), "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("systemd", out.getvalue())
        self.assertIn("systemd", omnios.load_db(self.root))

        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli_module.main(["remove", "systemd", "--root", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertNotIn("systemd", omnios.load_db(self.root))

    def test_generate_release_key_installs_public_key(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl required")
        priv, dest = upgrade.generate_release_key(
            self.root, bits=2048, private_path=self.tmp / "release-test.pem"
        )
        self.assertTrue(priv.is_file())
        self.assertEqual(priv.stat().st_mode & 0o777, 0o600)
        self.assertEqual(dest.parent, self.root / "etc/omni/keys")
        self.assertEqual(dest.suffix, ".pub")
        self.assertTrue(dest.is_file())
        self.assertIn(dest, omnios._trusted_keys(self.root))

        # The generated public key actually verifies a signature from the private key.
        data = self.tmp / "index.txt"
        data.write_bytes(b"payload\n")
        sig = self.tmp / "index.txt.sig"
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(priv), "-out", str(sig), str(data)],
            check=True, capture_output=True,
        )
        self.assertTrue(
            omnios._verify_sig_with_keys(data, sig, "index.txt.sig", [dest])
        )

        # Re-running is idempotent: the existing key is reused and re-trusted.
        priv2, dest2 = upgrade.generate_release_key(
            self.root, bits=2048, private_path=priv
        )
        self.assertEqual(priv2, priv)
        self.assertEqual(dest2, dest)
        self.assertEqual(priv2.read_bytes(), priv.read_bytes())
        self.assertEqual(dest2.stat().st_mode & 0o777, 0o644)

        # Regenerating can be forced off.
        with self.assertRaises(ValueError) as ctx:
            upgrade.generate_release_key(
                self.root, bits=2048, private_path=priv, reuse_existing=False
            )
        self.assertIn("refusing to overwrite", str(ctx.exception))

        # A file that is not a usable private key is reported clearly.
        junk = self.tmp / "junk.pem"
        junk.write_text("not a key\n", encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            upgrade.generate_release_key(self.root, private_path=junk)
        self.assertIn("not a usable private key", str(ctx.exception))

    def test_upgrade_plan_carries_omnipm_pin_and_pin_helpers(self):
        pin = "abcdef1234567890"
        manifest = {
            "generation": 1,
            "omnios_commit": "commit-a",
            "omnipm_pin": pin,
            "packages": [
                {"name": "app", "version": "1.0", "file": "app-1.0.omni", "sha256": "b" * 64}
            ],
        }
        plan = upgrade.plan_upgrade(
            self.root, manifest, manifest_sha256="c" * 64,
            repo_url="https://example.invalid/release",
        )
        self.assertEqual(plan.omnipm_pin, pin)
        self.assertIn("OmniPM pin: abcdef123456", "\n".join(upgrade.format_upgrade_plan(plan)))

        with mock.patch.object(cli_module, "_omnipm_commit", return_value=pin):
            self.assertTrue(cli_module._omnipm_pin_satisfied(pin))
        with mock.patch.object(cli_module, "_omnipm_commit", return_value="0" * 40):
            self.assertFalse(cli_module._omnipm_pin_satisfied(pin))
        with mock.patch.object(cli_module, "_omnipm_commit", return_value=None):
            self.assertFalse(cli_module._omnipm_pin_satisfied(pin))
            # Installed systems have no checkout: min_omnipm_version decides.
            self.assertTrue(cli_module._omnipm_pin_satisfied(pin, "0.0.1"))
            self.assertFalse(cli_module._omnipm_pin_satisfied(pin, "999.0"))
        self.assertTrue(cli_module._omnipm_pin_satisfied(""))

    def test_lazy_repo_fetch_downloads_only_needed_packages(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl required")
        repo = self.tmp / "lazyrepo"
        repo.mkdir()
        self._make_pkg_in(repo, "alpha", "1.0", {"usr/bin/alpha": b"a"}, depends=["beta"])
        self._make_pkg_in(repo, "beta", "2.0", {"usr/lib/beta": b"b"})

        priv = self.tmp / "release.pem"
        pub = self.tmp / "release.pub"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", str(priv)], check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
            check=True, capture_output=True,
        )
        script = Path(__file__).resolve().parents[1] / "scripts" / "sign-repo.py"
        proc = subprocess.run(
            [sys.executable, str(script), str(repo), "--key", str(priv)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        index_bytes = (repo / "index.txt").read_bytes()
        sig_bytes = (repo / "index.txt.sig").read_bytes()
        self.assertIn(b'"name":"alpha"', index_bytes)

        upgrade.install_trusted_key(self.root, pub)
        url = "https://repo.example/omni"
        (self.root / "etc/omni/repos.conf").write_text(f"{url}\n", encoding="utf-8")

        requested: list = []

        class Resp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)

            def read(self, size=-1):
                return self._buf.read(size)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            full = getattr(req, "full_url", str(req))
            name = full.rsplit("/", 1)[-1]
            requested.append(name)
            if name == "index.txt":
                return Resp(index_bytes)
            if name == "index.txt.sig":
                return Resp(sig_bytes)
            pkg = repo / name
            if pkg.is_file():
                return Resp(pkg.read_bytes())
            raise FileNotFoundError(full)

        with mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen):
            dirs = omnios.repo_dirs(self.root, fetch_remote=True)
            self.assertEqual(len(dirs), 1)
            cache = dirs[0]
            # Lazy: metadata cached, packages not downloaded.
            self.assertTrue((cache / ".meta.json").is_file())
            self.assertEqual(list(cache.glob("*.omni")), [])
            names = {str(i["pkgname"]) for i in omnios._iter_repo_packages(self.root)}
            self.assertEqual(names, {"alpha", "beta"})

            rc = omnios.install_packages(["alpha"], root=self.root)
            self.assertEqual(rc, 0)

        # Only the packages the plan needed were fetched.
        self.assertIn("alpha-1.0.omni", requested)
        self.assertIn("beta-2.0.omni", requested)
        self.assertEqual(
            {n for n in requested if n.endswith(".omni")},
            {"alpha-1.0.omni", "beta-2.0.omni"},
        )
        db = omnios.load_db(self.root)
        self.assertEqual(db["alpha"]["version"], "1.0")
        self.assertEqual(db["beta"]["version"], "2.0")

    def test_cached_sha256_reuses_digest_until_file_changes(self):
        pkg = self.tmp / "pkg-1.0.omni"
        pkg.write_bytes(b"hello")
        want = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(omnios._cached_sha256(pkg), want)
        self.assertTrue((self.tmp / omnios._HASH_CACHE_NAME).is_file())
        # Second call must not re-read the file.
        with mock.patch.object(omnios, "_sha256_file", side_effect=AssertionError("rehashed")):
            self.assertEqual(omnios._cached_sha256(pkg), want)
        # A changed file is hashed again.
        pkg.write_bytes(b"hello world")
        self.assertEqual(
            omnios._cached_sha256(pkg), hashlib.sha256(b"hello world").hexdigest()
        )

    def test_parallel_repo_downloads(self):
        import threading
        import time

        cache = self.tmp / "cache"
        cache.mkdir()
        payloads = {f"pkg{i}-1.0.omni": f"data-{i}".encode() for i in range(6)}
        shas = {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}
        lock = threading.Lock()
        stats = {"now": 0, "max": 0}

        class SlowResp:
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
            name = url.rsplit("/", 1)[-1]
            if name not in payloads:
                raise FileNotFoundError(url)
            with lock:
                stats["now"] += 1
                stats["max"] = max(stats["max"], stats["now"])
            try:
                time.sleep(0.05)  # long enough for the other workers to overlap
            finally:
                with lock:
                    stats["now"] -= 1
            return SlowResp(payloads[name])

        items = [
            (name, cache / name, shas[name], {"User-Agent": "test"}) for name in payloads
        ]
        with (
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
            mock.patch.dict(os.environ, {"OMNI_DOWNLOAD_JOBS": "6"}),
        ):
            failures = omnios._download_packages("https://repo.example/omni", items)
        self.assertEqual(failures, [])
        for name, data in payloads.items():
            self.assertEqual((cache / name).read_bytes(), data)
        self.assertEqual(list(cache.glob("*.part")), [])
        self.assertGreaterEqual(stats["max"], 2, "downloads did not run concurrently")

        # A checksum mismatch is reported per package rather than raising.
        mismatched = [
            (name, cache / name, "0" * 64, {"User-Agent": "test"})
            for name in list(payloads)[:1]
        ]
        with (
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
            mock.patch.dict(os.environ, {"OMNI_DOWNLOAD_JOBS": "4"}),
        ):
            failures = omnios._download_packages("https://repo.example/omni", mismatched)
        self.assertEqual(len(failures), 1)
        self.assertIn("SHA256 mismatch", failures[0][1])

    def test_cached_sha256_reuses_digest_until_file_changes(self):
        pkg = self.tmp / "pkg-1.0.omni"
        pkg.write_bytes(b"hello")
        want = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(omnios._cached_sha256(pkg), want)
        self.assertTrue((self.tmp / omnios._HASH_CACHE_NAME).is_file())
        # Second call must not re-read the file.
        with mock.patch.object(omnios, "_sha256_file", side_effect=AssertionError("rehashed")):
            self.assertEqual(omnios._cached_sha256(pkg), want)
        # A changed file is hashed again.
        pkg.write_bytes(b"hello world")
        self.assertEqual(
            omnios._cached_sha256(pkg), hashlib.sha256(b"hello world").hexdigest()
        )

    def test_unsigned_remote_repo_refusal_hints_remedy(self):
        from urllib.error import HTTPError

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
                return FakeResp(b"foo-1.0.omni\n")
            raise HTTPError(url, 404, "Not Found", {}, None)

        err = io.StringIO()
        with (
            mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen),
            contextlib.redirect_stderr(err),
        ):
            result = omnios._fetch_repo(self.root, "https://repo.example/omni")
        self.assertIsNone(result)
        message = err.getvalue()
        self.assertIn("refusing unverified repo", message)
        self.assertIn("index.txt.sig", message)
        self.assertIn("OMNI_ALLOW_UNSIGNED_REPOS=1", message)

    def test_sign_repo_script_produces_verifiable_index(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl required")
        repo = self.tmp / "pkgrepo"
        repo.mkdir()
        (repo / "foo-1.0.omni").write_bytes(b"payload-a")
        (repo / "bar-2.0.omni").write_bytes(b"payload-b")
        priv = self.tmp / "release.pem"
        pub = self.tmp / "release.pub"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", str(priv)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
            check=True, capture_output=True,
        )
        script = Path(__file__).resolve().parents[1] / "scripts" / "sign-repo.py"
        proc = subprocess.run(
            [sys.executable, str(script), str(repo), "--key", str(priv), "--pubkey", str(pub)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        index_bytes = (repo / "index.txt").read_bytes()
        sig_bytes = (repo / "index.txt.sig").read_bytes()
        parsed = omnios._parse_index_lines(index_bytes.decode(), "https://repo.example/omni")
        self.assertEqual(len(parsed), 2)
        self.assertTrue(all(sha is not None for _base, sha in parsed))

        upgrade.install_trusted_key(self.root, pub)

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
            if url.endswith("index.txt.sig"):
                return FakeResp(sig_bytes)
            raise FileNotFoundError(url)

        with mock.patch.object(omnios.urllib.request, "urlopen", side_effect=fake_urlopen):
            ok, status, sig_name, _sig = omnios._verify_repo_index(
                self.root, "https://repo.example/omni", index_bytes
            )
        self.assertTrue(ok, status)
        self.assertEqual(sig_name, "index.txt.sig")

    def test_trusted_key_install_and_manifest_fetch_errors(self):
        from urllib.error import HTTPError

        with mock.patch.object(upgrade, "_release_with_manifest_tag", return_value=None):
            self.assertEqual(
                upgrade.normalize_repo_url("https://github.com/ArchMagikXIII/OmniOS"),
                "https://raw.githubusercontent.com/ArchMagikXIII/OmniOS/HEAD",
            )
        with mock.patch.object(upgrade, "_release_with_manifest_tag", return_value="repo"):
            self.assertEqual(
                upgrade.normalize_repo_url("https://github.com/ArchMagikXIII/OmniOS"),
                "https://github.com/ArchMagikXIII/OmniOS/releases/download/repo",
            )
        self.assertEqual(
            upgrade.normalize_repo_url("https://github.com/o/r/tree/main"),
            "https://raw.githubusercontent.com/o/r/main",
        )
        self.assertEqual(
            upgrade.normalize_repo_url("https://repo.example/omni/"),
            "https://repo.example/omni",
        )
        self.assertEqual(
            upgrade.normalize_repo_url("https://github.com/o/r/releases/tag/repo"),
            "https://github.com/o/r/releases/download/repo",
        )
        with mock.patch.object(
            upgrade, "_latest_release_tag", return_value="repo"
        ):
            self.assertEqual(
                upgrade.normalize_repo_url("https://github.com/o/r/releases/latest"),
                "https://github.com/o/r/releases/download/repo",
            )
        # A plain repo URL resolves to the newest release that ships manifest.json.
        with mock.patch.object(
            upgrade, "_release_with_manifest_tag", return_value="repo"
        ):
            self.assertEqual(
                upgrade.normalize_repo_url("https://github.com/o/r"),
                "https://github.com/o/r/releases/download/repo",
            )
        with mock.patch.object(
            upgrade, "_release_with_manifest_tag", return_value=None
        ):
            self.assertEqual(
                upgrade.normalize_repo_url("https://github.com/o/r"),
                "https://raw.githubusercontent.com/o/r/HEAD",
            )

        # With no trusted key the error must name the key dir and how to add one.
        with self.assertRaises(ValueError) as ctx:
            upgrade._fetch_verified_manifest(self.root, "https://repo.example/omni")
        self.assertIn("no trusted signing keys", str(ctx.exception))
        self.assertIn("etc/omni/keys", str(ctx.exception))
        self.assertIn("--key", str(ctx.exception))

        pub = self.tmp / "release.pub"
        pub.write_text("dummy-key\n", encoding="utf-8")
        dest = upgrade.install_trusted_key(self.root, pub)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.stat().st_mode & 0o777, 0o644)
        self.assertIn(dest, omnios._trusted_keys(self.root))

        with self.assertRaises(ValueError) as ctx:
            upgrade.install_trusted_key(self.root, self.tmp / "missing.pub")
        self.assertIn("not found", str(ctx.exception))
        bad = self.tmp / "key.txt"
        bad.write_text("x", encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            upgrade.install_trusted_key(self.root, bad)
        self.assertIn("unsupported signing key suffix", str(ctx.exception))

        def fake_urlopen(req, timeout=None):
            raise HTTPError(getattr(req, "full_url", str(req)), 404, "Not Found", {}, None)

        with mock.patch.object(upgrade.urllib.request, "urlopen", side_effect=fake_urlopen):
            with self.assertRaises(ValueError) as ctx:
                upgrade._fetch_verified_manifest(self.root, "https://repo.example/omni")
        self.assertIn("HTTP 404", str(ctx.exception))
        self.assertIn("manifest.json", str(ctx.exception))

    def test_repos_conf_parsing_for_upgrade(self):
        conf = self.root / "etc/omni/repos.conf"
        conf.write_text(
            "# comment\n/repos/local\nhttps://repo.example/omni  # trailing note\n"
            "http://insecure.example/omni\n",
            encoding="utf-8",
        )
        # Inline comments are stripped, so the URL is usable as-is.
        self.assertEqual(upgrade.default_remote_repo(self.root), "https://repo.example/omni")
        entries = upgrade.scan_repos_conf(self.root)
        self.assertEqual(entries["https"], ["https://repo.example/omni"])
        self.assertEqual(entries["insecure"], ["http://insecure.example/omni"])
        self.assertEqual(entries["local"], ["/repos/local"])

        conf.write_text("/repos/local\n", encoding="utf-8")
        self.assertIsNone(upgrade.default_remote_repo(self.root))
        self.assertIn("local repo directories", upgrade.remote_repo_problem(self.root))

        conf.write_text("http://insecure.example/omni\n", encoding="utf-8")
        self.assertIsNone(upgrade.default_remote_repo(self.root))
        self.assertIn("require https://", upgrade.remote_repo_problem(self.root))

        self.assertIn("does not exist", upgrade.remote_repo_problem(self.tmp / "absent"))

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

    def test_validate_manifest_kernel_must_bind_to_catalog(self):
        sha = "a" * 64
        base = {
            "generation": 1,
            "omnios_commit": "x",
            "packages": [
                {"name": "app", "version": "1", "file": "app-1.omni", "sha256": sha}
            ],
        }
        # Kernel package absent from the signed catalog: refuse.
        bad = dict(base, kernel={"version": "1", "package": "linux-omnios", "sha256": sha})
        with self.assertRaises(ValueError) as ctx:
            upgrade.validate_manifest(bad)
        self.assertIn("not in the signed package catalog", str(ctx.exception))
        # Kernel digest mismatching its catalog entry: refuse.
        bad2 = {
            "generation": 1,
            "omnios_commit": "x",
            "packages": [
                {"name": "linux-omnios", "version": "1", "file": "linux-omnios-1.omni", "sha256": sha}
            ],
            "kernel": {"version": "1", "package": "linux-omnios", "sha256": "b" * 64},
        }
        with self.assertRaises(ValueError) as ctx:
            upgrade.validate_manifest(bad2)
        self.assertIn("does not match catalog", str(ctx.exception))
        # Matching kernel block: accepted.
        ok = dict(bad2)
        ok["kernel"] = {"version": "1", "package": "linux-omnios", "sha256": sha}
        self.assertEqual(upgrade.validate_manifest(ok)["kernel"]["package"], "linux-omnios")

    def test_validate_manifest_duplicate_file_and_bad_minver(self):
        sha = "a" * 64
        dup = {
            "generation": 1,
            "omnios_commit": "x",
            "packages": [
                {"name": "a", "version": "1", "file": "x-1.omni", "sha256": sha},
                {"name": "b", "version": "1", "file": "x-1.omni", "sha256": sha},
            ],
        }
        with self.assertRaises(ValueError) as ctx:
            upgrade.validate_manifest(dup)
        self.assertIn("duplicate package file", str(ctx.exception))
        badver = {
            "generation": 1,
            "omnios_commit": "x",
            "min_omnipm_version": "notaversion!!",
            "packages": [{"name": "a", "version": "1", "file": "a-1.omni", "sha256": sha}],
        }
        with self.assertRaises(ValueError) as ctx:
            upgrade.validate_manifest(badver)
        self.assertIn("min_omnipm_version is not a numeric version", str(ctx.exception))


class TestBlock5GenerationHardening(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.root = self.tmp / "root"
        (self.root / "etc/omni").mkdir(parents=True)

    def _manifest(self, **kw):
        m = {
            "generation": 2,
            "previous_generation": 1,
            "omnios_commit": "abc1234",
            "packages": [
                {"name": "app", "version": "2.0", "file": "app-2.0.omni", "sha256": "a" * 64},
            ],
        }
        m.update(kw)
        return m

    def test_absent_previous_generation_refused_with_lineage(self):
        # Block 5: absent previous_generation must not skip chain (1->99).
        m = self._manifest()
        del m["previous_generation"]
        with self.assertRaises(ValueError) as ctx:
            upgrade.validate_manifest(m, current_generation=1, current_commit="lineage-1")
        self.assertIn("missing 'previous_generation'", str(ctx.exception))

    def test_absent_previous_generation_allowed_from_adopted_gen0(self):
        m = self._manifest(generation=99)
        del m["previous_generation"]
        parsed = upgrade.validate_manifest(m, current_generation=0, current_commit="adopted")
        self.assertEqual(parsed["generation"], 99)

    def test_format_plan_never_truncates(self):
        plan = upgrade.UpgradePlan(
            current_generation=1, target_generation=2,
            current_commit="old", target_commit="new",
            manifest_sha256="x" * 64, repo_url="https://example.invalid/r",
            upgrades=[(f"pkg{i}" , "1.0", "2.0", f"pkg{i}-2.0.omni", "a" * 64) for i in range(45)],
            installs=[], removals=[f"old{i}" for i in range(35)],
            kernel_change=None, reboot_reasons=[],
            min_omnipm_version=None, omnipm_pin="", download_count=45,
        )
        lines = upgrade.format_upgrade_plan(plan)
        joined = "\n".join(lines)
        self.assertIn("pkg44", joined)
        self.assertIn("old34", joined)
        self.assertNotIn("more", joined)

    def test_execute_upgrade_refuses_stale_plan(self):
        # Plan built from gen1, system meanwhile at gen2 -> apply refuses.
        upgrade.save_generation(self.root, {
            "generation": 2, "omnios_commit": "lineage-2", "omnipm_version": "1.0",
            "manifest_sha256": "c" * 64, "installed_at": "2026-12-26T00:00:00Z",
            "kernel": "", "previous_generation": 1, "backup": None,
        })
        manifest = self._manifest()
        plan = upgrade.UpgradePlan(
            current_generation=1, target_generation=2,
            current_commit="lineage-1", target_commit="abc1234",
            manifest_sha256="d" * 64, repo_url="https://example.invalid/r",
            upgrades=[], installs=[], removals=[],
            kernel_change=None, reboot_reasons=[],
            min_omnipm_version=None, omnipm_pin="", download_count=0,
        )
        with self.assertRaises(ValueError) as ctx:
            upgrade.execute_upgrade(self.root, plan, manifest, manifest_bytes=None)
        self.assertIn("stale generation plan", str(ctx.exception))

    def test_preflight_rejects_pkginfo_identity_mismatch(self):
        # Downloaded payload whose .PKGINFO name/version != manifest entry.
        import tarfile, io as _io
        def make_pkg(path, name, ver):
            data = f"pkgname={name}\npkgver={ver}\narch=x86_64\n".encode()
            with tarfile.open(path, "w") as tf:
                ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
                tf.addfile(ti, _io.BytesIO(data))
                body = b"x"
                ti2 = tarfile.TarInfo("usr/bin/app"); ti2.size = len(body); ti2.mode = 0o755
                tf.addfile(ti2, _io.BytesIO(body))
            return path
        pkg = make_pkg(self.tmp / "app-2.0.omni", "evilpkg", "9.9")
        sha = omnios._sha256_file(pkg)
        manifest_pkgs = {"app": {"name": "app", "version": "2.0", "file": "app-2.0.omni", "sha256": sha}}
        with self.assertRaises(ValueError) as ctx:
            upgrade._preflight_upgrade_apply(
                self.root, [("app", "2.0", "app-2.0.omni", sha)],
                {"app": pkg}, manifest_pkgs, [],
            )
        self.assertIn("does not match signed manifest", str(ctx.exception))

    def test_preflight_strict_dep_constraint_in_plan(self):
        # app depends foo>=99; planned foo is 1.0 -> preflight refuses.
        import tarfile, io as _io
        def make_pkg(path, name, ver, depends=()) -> str:
            lines = [f"pkgname={name}", f"pkgver={ver}", "arch=x86_64"]
            if depends:
                lines.append("depends=" + ",".join(depends))
            data = ("\n".join(lines) + "\n").encode()
            with tarfile.open(path, "w") as tf:
                ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
                tf.addfile(ti, _io.BytesIO(data))
                body = b"x"
                ti2 = tarfile.TarInfo(f"usr/bin/{name}"); ti2.size = len(body); ti2.mode = 0o755
                tf.addfile(ti2, _io.BytesIO(body))
            return omnios._sha256_file(path)
        sha_foo = make_pkg(self.tmp / "foo-1.0.omni", "foo", "1.0")
        sha_app = make_pkg(self.tmp / "app-2.0.omni", "app", "2.0", depends=["foo>=99"])
        manifest_pkgs = {
            "foo": {"name": "foo", "version": "1.0", "file": "foo-1.0.omni", "sha256": sha_foo},
            "app": {"name": "app", "version": "2.0", "file": "app-2.0.omni", "sha256": sha_app},
        }
        with self.assertRaises(ValueError) as ctx:
            upgrade._preflight_upgrade_apply(
                self.root,
                [("foo", "1.0", "foo-1.0.omni", sha_foo), ("app", "2.0", "app-2.0.omni", sha_app)],
                {"foo": self.tmp / "foo-1.0.omni", "app": self.tmp / "app-2.0.omni"},
                manifest_pkgs, [],
            )
        self.assertIn("foo>=99", str(ctx.exception))

    def test_preflight_removal_stranding_uses_new_deps(self):
        # Upgraded app's NEW depends brings in soledep, which manifest removes.
        import tarfile, io as _io
        def make_pkg(path, name, ver, depends=()) -> str:
            lines = [f"pkgname={name}", f"pkgver={ver}", "arch=x86_64"]
            if depends:
                lines.append("depends=" + ",".join(depends))
            data = ("\n".join(lines) + "\n").encode()
            with tarfile.open(path, "w") as tf:
                ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
                tf.addfile(ti, _io.BytesIO(data))
                body = b"x"
                ti2 = tarfile.TarInfo(f"usr/bin/{name}"); ti2.size = len(body); ti2.mode = 0o755
                tf.addfile(ti2, _io.BytesIO(body))
            return omnios._sha256_file(path)
        # DB: app 1.0 (no deps), soledep 1.0 installed.
        upgrade.save_generation(self.root, {
            "generation": 1, "omnios_commit": "c1", "omnipm_version": "1.0",
            "manifest_sha256": "c" * 64, "installed_at": "t", "kernel": "",
            "previous_generation": 0, "backup": None,
        })
        db = {
            "app": {"version": "1.0", "files": ["usr/bin/app"], "depends": []},
            "soledep": {"version": "1.0", "files": ["usr/bin/soledep"], "depends": []},
        }
        (self.root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/omni/installed.json").write_text(json.dumps(db))
        sha_app = make_pkg(self.tmp / "app-2.0.omni", "app", "2.0", depends=["soledep"])
        manifest_pkgs = {"app": {"name": "app", "version": "2.0", "file": "app-2.0.omni", "sha256": sha_app}}
        with self.assertRaises(ValueError) as ctx:
            upgrade._preflight_upgrade_apply(
                self.root, [("app", "2.0", "app-2.0.omni", sha_app)],
                {"app": self.tmp / "app-2.0.omni"}, manifest_pkgs, ["soledep"],
            )
        self.assertIn("would strand", str(ctx.exception))

    def test_resolve_seen_cache_stricter_constraint(self):
        # foo (satisfied by installed 1.0 loosely) then bar needs foo>=99:
        # stricter later constraint must not be ignored via seen cache.
        repo = self.tmp / "repo"; repo.mkdir()
        (self.root / "etc/omni/repos.conf").write_text(str(repo) + "\n")
        def mk(name, ver, depends=()):
            lines = [f"pkgname={name}", f"pkgver={ver}", "arch=x86_64"]
            # _make_pkg-style: use tarfile directly with depends line
            if depends:
                for _d in depends:
                    lines.append("depends=" + _d)
            data = ("\n".join(lines) + "\n").encode()
            import tarfile as _tf, io as _io2
            p = repo / f"{name}-{ver}.omni"
            with _tf.open(p, "w:gz") as tf:
                ti = _tf.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
                tf.addfile(ti, _io2.BytesIO(data))
                body = b"x"
                ti2 = _tf.TarInfo(f"usr/bin/{name}"); ti2.size = len(body); ti2.mode = 0o755
                tf.addfile(ti2, _io2.BytesIO(body))
            return p
        mk("foo", "1.0")
        mk("bar", "1.0", depends=["foo>=99"])
        mk("app", "1.0", depends=["foo", "bar"])
        with self.assertRaises(KeyError) as ctx:
            omnios.resolve(["app"], root=self.root)
        self.assertIn("foo>=99", str(ctx.exception))
