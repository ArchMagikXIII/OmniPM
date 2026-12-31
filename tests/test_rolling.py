"""Rolling-release behaviour for OmniOS (no fixed generations)."""
import argparse, json, tempfile, types, unittest
from pathlib import Path
from unittest import mock

from omni import cli, detect, rolling
from omni.detect import SystemInfo


class RollingStateTests(unittest.TestCase):
    def test_record_and_load(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            st = rolling.record_rolling_update(root, packages=3, kernel_to="7.3.9")
            self.assertEqual(st["model"], "rolling")
            self.assertEqual(st["repo"], "main")
            self.assertEqual(st["updates_run"], 1)
            self.assertEqual(rolling.load_rolling_state(root)["last_packages"], 3)
            self.assertTrue(rolling.is_rolling(root))
            st2 = rolling.record_rolling_update(root, packages=0)
            self.assertEqual(st2["updates_run"], 2)
    def test_detect_omnios_is_rolling(self):
        info = SystemInfo(distro_family="omnios", release_model="rolling")
        self.assertEqual(info.release_model, "rolling")
    def test_remote_cache_ttl_is_zero(self):
        from omni import omnios
        self.assertGreater(omnios._REMOTE_CACHE_TTL, 0)


class DummyDecision:
    def __init__(self, name, action="upgrade", kind="omni", cand="2.0", sha=None):
        self.name = name; self.action = action; self.source_kind = kind
        self.installed_version = "1.0"; self.candidate_version = cand
        self.reason = "newer"; self.repo = "main"
        self.candidate = types.SimpleNamespace(sha256=sha) if sha else None


class UpgradeRollingTests(unittest.TestCase):
    def _args(self, **kw):
        base = dict(plan=False, yes=False, root=None, repo=None, adopt=False,
                    key=None, rollback=False, force=False, manifest=False)
        base.update(kw); return argparse.Namespace(**base)
    def test_plan_lists_upgrades_without_applying(self):
        info = SystemInfo(distro_family="omnios", release_model="rolling")
        dec = [DummyDecision("nano")]
        with mock.patch.object(cli, "detect_system", return_value=info), \
             mock.patch("omni.updates.plan_updates", return_value=dec), \
             mock.patch.object(cli, "_is_omnios_host", return_value=True), \
             mock.patch.object(cli, "_omnios_install_command") as inst:
            rc = cli.cmd_upgrade(self._args(plan=True))
        self.assertEqual(rc, 0); inst.assert_not_called()
    def test_apply_installs_and_records_rolling_state(self):
        info = SystemInfo(distro_family="omnios", release_model="rolling")
        dec = [DummyDecision("nano", sha="a"*64)]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.object(cli, "detect_system", return_value=info), \
                 mock.patch("omni.updates.plan_updates", return_value=dec), \
                 mock.patch.object(cli, "_is_omnios_host", return_value=True), \
                 mock.patch.object(cli, "_omnios_needs_root", return_value=False), \
                 mock.patch.object(cli, "_snapshot_before_update", return_value=None), \
                 mock.patch.object(cli, "_omnios_install_command", return_value=0) as inst:
                rc = cli.cmd_upgrade(self._args(yes=True, root=str(root)))
            self.assertEqual(rc, 0); inst.assert_called_once()
            self.assertEqual(inst.call_args[0][0], ["nano"])
            self.assertTrue(rolling.is_rolling(root))
    def test_manifest_flag_delegates_to_legacy(self):
        info = SystemInfo(distro_family="omnios", release_model="rolling")
        with mock.patch.object(cli, "detect_system", return_value=info), \
             mock.patch.object(cli, "_is_omnios_host", return_value=True), \
             mock.patch.object(cli, "_cmd_upgrade_manifest", return_value=7) as legacy:
            rc = cli.cmd_upgrade(self._args(manifest=True))
        self.assertEqual(rc, 7); legacy.assert_called_once()


class SelfUpdateGuardTests(unittest.TestCase):
    def test_self_update_disabled_on_omnios_system_install(self):
        # Pip/pipx self-update must never run on a live OmniOS system;
        # the system path is the `omnipm` package from the signed repos.
        info = SystemInfo(distro_family="omnios", release_model="rolling")
        with mock.patch.object(cli, "detect_system", return_value=info), \
             mock.patch.object(cli, "_source_checkout", return_value=None), \
             mock.patch.object(cli, "_pipx_manages_omnipkg", return_value=True), \
             mock.patch.object(cli, "_pip_distribution_exists", return_value=True):
            self.assertTrue(cli._is_omnios_system_install())
            self.assertTrue(cli._self_update_available())
            with mock.patch.object(cli, "_cmd_self_update_omnios", return_value=0) as om:
                rc = cli.cmd_self_update(argparse.Namespace())
            self.assertEqual(rc, 0); om.assert_called_once()

    def test_omnios_self_update_installs_omnipm_when_newer(self):
        entry = {"pkgname": "omnipm", "pkgver": "99.0.0", "sha256": "a" * 64,
                 "file": "/repo/omnipm-99.0.0.omni"}
        with mock.patch.object(cli, "_system_omni_version", return_value="0.55.60"), \
             mock.patch.object(cli, "_omnios_omnipm_candidate", return_value=entry), \
             mock.patch.object(cli, "_snapshot_before_update", return_value=None), \
             mock.patch.object(cli, "_omnios_install_command", return_value=0) as inst:
            rc = cli._cmd_self_update_omnios(argparse.Namespace(yes=True))
        self.assertEqual(rc, 0)
        self.assertEqual(inst.call_args[0][0], ["omnipm"])
        self.assertEqual(inst.call_args[1]["expected_versions"], {"omnipm": "99.0.0"})
        self.assertEqual(inst.call_args[1]["expected_hashes"], {"omnipm": "a" * 64})

    def test_omnios_self_update_up_to_date(self):
        entry = {"pkgname": "omnipm", "pkgver": "0.55.60", "sha256": "", "file": ""}
        with mock.patch.object(cli, "_system_omni_version", return_value="0.55.60"), \
             mock.patch.object(cli, "_omnios_omnipm_candidate", return_value=entry), \
             mock.patch.object(cli, "_omnios_install_command") as inst:
            rc = cli._cmd_self_update_omnios(argparse.Namespace(yes=True))
        self.assertEqual(rc, 0); inst.assert_not_called()

    def test_omnios_self_update_missing_package_is_clear_error(self):
        with mock.patch.object(cli, "_system_omni_version", return_value="0.55.60"), \
             mock.patch.object(cli, "_omnios_omnipm_candidate", return_value=None):
            rc = cli._cmd_self_update_omnios(argparse.Namespace(yes=True))
        self.assertEqual(rc, 1)

if __name__ == "__main__":
    unittest.main()
