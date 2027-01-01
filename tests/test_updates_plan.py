import unittest
from unittest import mock

from omni.updates import (
    Candidate,
    InstalledPackage,
    assess_candidate,
    plan_updates,
    version_key,
)


class FakeInfo:
    def __init__(self, family="arch", managers=("pacman",)):
        self.distro_family = family
        self.package_managers = list(managers)


class TestVersionKey(unittest.TestCase):
    def test_epoch_is_significant(self):
        self.assertGreater(version_key("1:0.1"), version_key("2.0"))
        self.assertGreater(version_key("2:1.0"), version_key("1:9.9"))

    def test_tilde_prerelease_sorts_below_release(self):
        self.assertLess(version_key("1.0~rc1"), version_key("1.0"))
        self.assertLess(version_key("1.0~rc1"), version_key("1.0~rc2"))

    def test_numeric_ordering(self):
        self.assertLess(version_key("1.9"), version_key("1.10"))
        self.assertLess(version_key("2.0"), version_key("2.0.1"))


class TestAssessCandidate(unittest.TestCase):
    def pkg(self, name="app", version="1.0"):
        return InstalledPackage(name=name, version=version, source_kind="arch")

    def test_newer_is_safe(self):
        ok, reason = assess_candidate(self.pkg(), Candidate("2.0", "arch"), {"app"})
        self.assertTrue(ok)

    def test_same_version_blocked(self):
        ok, reason = assess_candidate(self.pkg(), Candidate("1.0", "arch"), {"app"})
        self.assertFalse(ok)
        self.assertIn("up to date", reason)

    def test_older_blocked(self):
        ok, _ = assess_candidate(self.pkg(version="3.0"), Candidate("2.0", "arch"), {"app"})
        self.assertFalse(ok)

    def test_conflict_with_other_installed_blocked(self):
        cand = Candidate("2.0", "arch", conflicts=["libbad"])
        ok, reason = assess_candidate(self.pkg(), cand, {"app", "libbad"})
        self.assertFalse(ok)
        self.assertIn("libbad", reason)

    def test_self_conflict_ignored(self):
        cand = Candidate("2.0", "arch", conflicts=["app"])
        ok, _ = assess_candidate(self.pkg(), cand, {"app"})
        self.assertTrue(ok)

    def test_missing_dep_blocked(self):
        cand = Candidate("2.0", "arch", depends=["libmissing.so.1", "ghostdep"])
        # .so deps are skipped (loader/sonamefix domain); plain names block.
        ok, reason = assess_candidate(self.pkg(), cand, {"app"})
        self.assertFalse(ok)
        self.assertIn("ghostdep", reason)

    def test_dep_satisfied_by_repo(self):
        cand = Candidate("2.0", "arch", depends=["ghostdep"])
        ok, _ = assess_candidate(
            self.pkg(), cand, {"app"}, repo_has_dep=lambda d: d == "ghostdep"
        )
        self.assertTrue(ok)

    def test_dep_satisfied_by_provides(self):
        cand = Candidate("2.0", "arch", depends=["ghostdep"], provides=["ghostdep"])
        ok, _ = assess_candidate(self.pkg(), cand, {"app"})
        self.assertTrue(ok)


class TestPlanUpdatesArch(unittest.TestCase):
    def _plan(self, installed, converted=None, upgrade_map=None, **patches):
        with mock.patch("omni.updates.collect_installed", return_value=installed),              mock.patch("omni.updates._arch_helper", return_value=None),              mock.patch("omni.updates._run", return_value=(0, "", "")),              mock.patch("omni.updates._arch_candidate_from_pacman", return_value=None),              mock.patch("omni.updates.parse_pacman_upgrades", return_value=upgrade_map or {}):
            for k, v in patches.items():
                p = mock.patch(k, return_value=v)
                p.start()
                self.addCleanup(p.stop)
            return plan_updates(FakeInfo(), converted=converted)

    def test_current_when_no_upgrade(self):
        d = self._plan([InstalledPackage("app", "1.0", "arch")])
        self.assertEqual(d[0].action, "current")

    def test_upgrade_when_newer_in_repo(self):
        d = self._plan(
            [InstalledPackage("app", "1.0", "arch")], upgrade_map={"app": "2.0"}
        )
        self.assertEqual(d[0].action, "upgrade")
        self.assertEqual(d[0].candidate_version, "2.0")

    def test_blocked_when_candidate_conflicts(self):
        cand = Candidate("2.0", "arch", conflicts=["other"])
        installed = [
            InstalledPackage("app", "1.0", "arch"),
            InstalledPackage("other", "1.0", "arch"),
        ]
        d = self._plan(
            installed,
            upgrade_map={"app": "2.0"},
            **{"omni.updates._arch_candidate_from_pacman": cand},
        )
        app_d = [x for x in d if x.name == "app"][0]
        self.assertEqual(app_d.action, "blocked")
        self.assertIn("other", app_d.reason)

    def test_converted_deb_upgrade_path(self):
        entry = {"source_kind": "deb", "debian_name": "app"}
        pkg = InstalledPackage("app", "1.0", "deb", converted=entry)
        cand = Candidate("2.0", "deb", repo="debian", url="https://x/app.deb")
        d = self._plan(
            [pkg],
            converted=[entry],
            **{"omni.updates._converted_candidate": cand},
        )
        self.assertEqual(d[0].action, "upgrade")
        self.assertEqual(d[0].candidate_version, "2.0")

    def test_converted_deb_no_candidate_is_current(self):
        entry = {"source_kind": "deb", "debian_name": "app"}
        pkg = InstalledPackage("app", "1.0", "deb", converted=entry)
        d = self._plan(
            [pkg],
            converted=[entry],
            **{"omni.updates._converted_candidate": None},
        )
        self.assertEqual(d[0].action, "current")

    def test_aur_without_helper_blocked(self):
        pkg = InstalledPackage("aurapp", "1.0", "aur", foreign=True)
        d = self._plan([pkg])
        self.assertEqual(d[0].action, "blocked")
        self.assertIn("AUR helper", d[0].reason)

    def test_empty_installed_empty_plan(self):
        self.assertEqual(self._plan([]), [])


if __name__ == "__main__":
    unittest.main()
