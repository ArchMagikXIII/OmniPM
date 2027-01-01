import contextlib
import io
import os
import tempfile
import types
import unittest
from unittest import mock

from omni import bridge as bridge_module
from omni import updates
from omni.cli import cmd_update
from omni.detect import SystemInfo


class TestPackageProvenance(unittest.TestCase):
    def test_origin_roundtrip_and_remove(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = os.path.join(td, "installs.json")
            with mock.patch.object(bridge_module, "_manifest_path", return_value=manifest):
                bridge_module.record_package_origin(
                    "ripgrep", "arch", repo="extra", manager="pacman"
                )
                origins = bridge_module.get_package_origins()
                self.assertEqual(origins["ripgrep"]["repo"], "extra")
                self.assertEqual(origins["ripgrep"]["source_kind"], "arch")
                bridge_module.remove_package_origin("ripgrep")
                self.assertNotIn("ripgrep", bridge_module.get_package_origins())


class TestCollectInstalled(unittest.TestCase):
    def test_arch_origin_default_foreign_and_provenance(self):
        info = SystemInfo(
            distro_family="arch",
            package_managers=["pacman", "yay"],
            primary_manager="pacman",
        )

        def fake_run(cmd, timeout=30):
            if cmd == ["pacman", "-Q"]:
                return 0, "ripgrep 14.1\nfoo 1.0\nbar 2.0\nbaz 3.0\n", ""
            if cmd == ["pacman", "-Qm"]:
                return 0, "foo 1.0\n", ""
            return 1, "", ""

        converted = [
            {
                "type": "converted",
                "source_kind": "deb",
                "pacman_name": "baz",
                "debian_name": "baz",
                "debian_url": "https://deb.debian.org/debian/baz.deb",
                "source_url": "https://deb.debian.org/debian/baz.deb",
            }
        ]
        origins = {"bar": {"source_kind": "arch", "repo": "cachyos", "manager": "pacman"}}

        with (
            mock.patch.object(updates, "_run", side_effect=fake_run),
            mock.patch.object(updates, "_which", side_effect=lambda n: n in ("pacman", "yay")),
        ):
            pkgs = {p.name: p for p in updates.collect_installed(info, converted, origins)}

        # Official repo package -> Arch repo.
        self.assertEqual(pkgs["ripgrep"].source_kind, "arch")
        # Foreign package with AUR helper -> AUR.
        self.assertEqual(pkgs["foo"].source_kind, "aur")
        self.assertTrue(pkgs["foo"].foreign)
        # Explicit provenance from another configured repo is kept.
        self.assertEqual(pkgs["bar"].repo, "cachyos")
        self.assertTrue(pkgs["bar"].provenance)
        # Converted package keeps its original repo (Debian), not Arch.
        self.assertEqual(pkgs["baz"].source_kind, "deb")
        self.assertTrue(pkgs["baz"].provenance)


class TestPlanUpdates(unittest.TestCase):
    def _info(self):
        return SystemInfo(
            distro_family="arch",
            package_managers=["pacman", "yay"],
            primary_manager="pacman",
        )

    def test_plan_picks_newest_from_origin_and_blocks_conflicts(self):
        converted = [
            {
                "type": "converted",
                "source_kind": "deb",
                "pacman_name": "pkgb",
                "debian_name": "pkgb",
                "debian_url": "https://deb.debian.org/debian/pkgb.deb",
                "source_url": "https://deb.debian.org/debian/pkgb.deb",
            }
        ]

        def fake_run(cmd, timeout=30):
            if cmd == ["pacman", "-Q"]:
                return (
                    0,
                    "pkga 1.0\npkgb 1.0\npkgc 1.0\npkgd 1.0\n",
                    "",
                )
            if cmd == ["pacman", "-Qm"]:
                return 0, "pkgd 1.0\n", ""
            if cmd == ["pacman", "-Qu"]:
                return 0, "pkga 1.0 -> 2.0\npkgc 1.0 -> 2.0\n", ""
            if cmd == ["pacman", "-Si", "pkga"]:
                return 0, "Repository : extra\nName : pkga\nVersion : 2.0\n", ""
            if cmd == ["pacman", "-Si", "pkgc"]:
                return 0, "Repository : extra\nName : pkgc\nVersion : 2.0\nConflicts With : pkga\n", ""
            if cmd == ["yay", "-Si", "pkgd"]:
                return 0, "Repository : aur\nName : pkgd\nVersion : 2.0\n", ""
            return 1, "", ""

        def fake_find_deb(name):
            if name == "pkgb":
                return ("https://deb.debian.org/debian/pkgb.deb", "2.0-1", "pkgb")
            return None

        with (
            mock.patch.object(updates, "_run", side_effect=fake_run),
            mock.patch.object(updates, "_which", side_effect=lambda n: n in ("pacman", "yay")),
            mock.patch("omni.convert.find_debian_package", side_effect=fake_find_deb),
        ):
            decisions = updates.plan_updates(self._info(), converted=converted, origins={})

        by_name = {d.name: d for d in decisions}
        self.assertEqual(by_name["pkga"].action, "upgrade")
        self.assertEqual(by_name["pkga"].source_kind, "arch")
        self.assertEqual(by_name["pkga"].candidate_version, "2.0")
        self.assertEqual(by_name["pkgb"].action, "upgrade")
        self.assertEqual(by_name["pkgb"].source_kind, "deb")
        self.assertEqual(by_name["pkgb"].candidate_version, "2.0-1")
        self.assertEqual(by_name["pkgc"].action, "blocked")
        self.assertIn("conflicts with installed package pkga", by_name["pkgc"].reason)
        self.assertEqual(by_name["pkgd"].action, "upgrade")
        self.assertEqual(by_name["pkgd"].source_kind, "aur")

        lines = updates.format_plan(decisions)
        text = "\n".join(lines)
        self.assertIn("pkga: 1.0 -> 2.0 [arch/extra] upgrade", text)
        self.assertIn("pkgc: 1.0 -> 2.0 [arch/extra] blocked", text)
        self.assertIn("Plan: 3 upgrade(s), 1 blocked", text)

    def test_missing_dependency_blocks(self):
        pkg = updates.InstalledPackage(name="app", version="1.0", source_kind="arch")
        cand = updates.Candidate(
            version="2.0", source_kind="arch", repo="extra", depends=["missinglib"]
        )
        safe, reason = updates.assess_candidate(
            pkg, cand, {"app"}, repo_has_dep=lambda dep: False
        )
        self.assertFalse(safe)
        self.assertIn("missing dependency missinglib", reason)

    def test_aur_package_without_helper_is_blocked(self):
        info = self._info()

        def fake_run(cmd, timeout=30):
            if cmd == ["pacman", "-Q"]:
                return 0, "foo 1.0\n", ""
            if cmd == ["pacman", "-Qm"]:
                return 0, "foo 1.0\n", ""
            if cmd == ["pacman", "-Qu"]:
                return 0, "", ""
            return 1, "", ""

        with (
            mock.patch.object(updates, "_run", side_effect=fake_run),
            mock.patch.object(updates, "_which", side_effect=lambda n: n == "pacman"),
        ):
            decisions = updates.plan_updates(info, converted=[], origins={})
        # No AUR helper: package is foreign but reported as current/blocked, not upgraded.
        self.assertEqual(len(decisions), 1)
        self.assertIn(decisions[0].action, ("blocked", "current"))


class TestDebianPlanBulk(unittest.TestCase):
    def test_debian_plan_uses_bulk_apt_cache_policy(self):
        info = SystemInfo(
            distro_family="debian", package_managers=["apt"], primary_manager="apt"
        )
        calls = []

        def fake_run(cmd, timeout=30):
            calls.append(list(cmd))
            if cmd[:2] == ["dpkg-query", "-W"]:
                names = [f"pkg{i}" for i in range(500)]
                return 0, "".join(f"{n} 1.0\n" for n in names), ""
            if cmd[:2] == ["apt-cache", "policy"]:
                names = cmd[2:]
                body = ""
                for n in names:
                    if n == "pkg1":
                        body += f"{n}:\n  Installed: 1.0\n  Candidate: 2.0\n"
                    else:
                        body += f"{n}:\n  Installed: 1.0\n  Candidate: 1.0\n"
                return 0, body, ""
            return 1, "", ""

        with (
            mock.patch.object(updates, "_run", side_effect=fake_run),
            mock.patch.object(
                updates,
                "_which",
                side_effect=lambda n: n in ("apt-cache", "dpkg-query"),
            ),
        ):
            decisions = updates.plan_updates(info, converted=[], origins={})

        policy_calls = [c for c in calls if c[:2] == ["apt-cache", "policy"]]
        # 500 packages must not mean 500 apt-cache calls.
        self.assertEqual(len(policy_calls), 3)
        by_name = {d.name: d for d in decisions}
        self.assertEqual(len(by_name), 500)
        self.assertEqual(by_name["pkg1"].action, "upgrade")
        self.assertEqual(by_name["pkg1"].candidate_version, "2.0")
        self.assertEqual(by_name["pkg0"].action, "current")


    def test_debian_plan_handles_arch_converted_install_without_pacman(self):
        info = SystemInfo(
            distro_family="debian", package_managers=["apt"], primary_manager="apt"
        )
        converted = [
            {
                "type": "converted",
                "source_kind": "arch",
                "target": "deb",
                "package_name": "luciole",
                "project": "luciole",
                "arch_name": "luciole",
                "arch_url": "https://geo.mirror.pkgbuild.com/extra/os/x86_64/luciole-1.2.0-1-x86_64.pkg.tar.zst",
                "source_url": "https://geo.mirror.pkgbuild.com/extra/os/x86_64/luciole-1.2.0-1-x86_64.pkg.tar.zst",
            }
        ]
        calls = []

        def fake_run(cmd, timeout=30):
            calls.append(list(cmd))
            if cmd[:2] == ["dpkg-query", "-W"]:
                return 0, "luciole 1.2.0-1\nfoo 1.0\n", ""
            if cmd[:2] == ["apt-cache", "policy"]:
                return 0, "luciole:\n  Candidate: (none)\nfoo:\n  Candidate: 1.0\n", ""
            return 1, "", ""

        with (
            mock.patch.object(updates, "_run", side_effect=fake_run),
            mock.patch.object(
                updates,
                "_which",
                side_effect=lambda n: n in ("apt-cache", "dpkg-query"),
            ),
        ):
            decisions = updates.plan_updates(info, converted=converted, origins={})

        by_name = {d.name: d for d in decisions}
        # Converted Arch install must not route Debian planning into the Arch branch.
        self.assertFalse(any(c[:1] == ["pacman"] for c in calls))
        self.assertEqual(by_name["luciole"].action, "managed")
        self.assertEqual(by_name["luciole"].source_kind, "arch")
        self.assertEqual(by_name["foo"].action, "current")
        self.assertEqual(by_name["foo"].source_kind, "debian")

    def test_apt_candidates_strips_arch_qualified_header(self):
        def fake_run(cmd, timeout=30):
            if cmd[:2] == ["apt-cache", "policy"]:
                return 0, "libc6:amd64:\n  Candidate: 2.39-1\n", ""
            return 1, "", ""

        with (
            mock.patch.object(updates, "_run", side_effect=fake_run),
            mock.patch.object(updates, "_which", side_effect=lambda n: n == "apt-cache"),
        ):
            found = updates._apt_candidates(["libc6"])
        self.assertIn("libc6", found)
        self.assertEqual(found["libc6"].version, "2.39-1")


class TestUpdatePlanCli(unittest.TestCase):
    def test_plan_flag_prints_and_skips_updates(self):
        buf = io.StringIO()
        info = SystemInfo(
            distro_family="arch", package_managers=["pacman"], primary_manager="pacman"
        )
        with (
            mock.patch("omni.cli.detect_system", return_value=info),
            mock.patch(
                "omni.cli._build_update_plan",
                return_value=([], ["Update plan:", "  pkga: 1.0 -> 2.0 upgrade"]),
            ),
            mock.patch("omni.cli._update_steps", return_value=[("System update", [["sudo", "pacman", "-Syu"]])]) as steps,
            mock.patch("omni.cli._self_update_available", return_value=False),
            mock.patch("omni.cli._has_converted_installs", return_value=False),
            mock.patch("omni.cli._native_installed_packages", return_value=[]),
            contextlib.redirect_stdout(buf),
        ):
            rc = cmd_update(types.SimpleNamespace(yes=False, plan=True))
        self.assertEqual(rc, 0)
        self.assertIn("pkga: 1.0 -> 2.0 upgrade", buf.getvalue())
        # Block 3: --plan renders the step list (never executes steps).
        self.assertIn("Steps that would run:", buf.getvalue())
        steps.assert_called_once()


if __name__ == "__main__":
    unittest.main()
