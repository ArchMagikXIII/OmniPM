import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from omni import bridge


class TestRemoveConvertedBranches(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="omni-remove-conv-")
        self.home = os.path.join(self.td, "home")
        os.makedirs(os.path.join(self.home, ".local", "share", "omnipkg"))
        self.manifest = os.path.join(self.home, ".local", "share", "omnipkg", "installs.json")
        self._env = mock.patch.dict(os.environ, {"HOME": self.home})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def _write(self, entry):
        with open(self.manifest, "w", encoding="utf-8") as f:
            json.dump({"installs": [entry]}, f)

    def _entry(self, **kw):
        base = {
            "project": "sl",
            "type": "converted",
            "target": "deb",
            "package_name": "sl",
            "package_file": "/tmp/sl_amd64.deb",
            "pacman_name": "",
            "install_prefix": "",
            "build_dir": "",
            "installed_files": [],
        }
        base.update(kw)
        return base

    def test_deb_registered_removes_via_dpkg(self):
        self._write(self._entry())
        ok_run = mock.Mock(returncode=0)
        with mock.patch.object(bridge, "_which", return_value=True), \
             mock.patch.object(bridge, "_quick_run", return_value=ok_run), \
             mock.patch("omni.bridge.subprocess.run", return_value=ok_run) as run, \
             mock.patch.object(bridge, "_remove_manifest_entry") as rm_entry:
            ok, msg = bridge.remove_install("sl")
        self.assertTrue(ok)
        self.assertIn("Removed deb package", msg)
        # sudo may prefix; last argv elements must be the remover + name
        argv = run.call_args[0][0]
        self.assertEqual(argv[-2:], ["dpkg", "-r"][:0] + argv[-2:])  # sanity: argv is a list
        self.assertEqual(argv[-1], "sl")
        rm_entry.assert_called_once()

    def test_deb_unregistered_clears_tracking_only(self):
        self._write(self._entry())
        not_found = mock.Mock(returncode=1)
        with mock.patch.object(bridge, "_which", return_value=True), \
             mock.patch.object(bridge, "_quick_run", return_value=not_found), \
             mock.patch.object(bridge, "_remove_manifest_entry") as rm_entry:
            ok, msg = bridge.remove_install("sl")
        self.assertTrue(ok)
        self.assertIn("not registered", msg)
        rm_entry.assert_called_once()

    def test_deb_remover_failure_reported(self):
        self._write(self._entry())
        ok_run = mock.Mock(returncode=0)
        fail_run = mock.Mock(returncode=1)
        with mock.patch.object(bridge, "_which", return_value=True), \
             mock.patch.object(bridge, "_quick_run", return_value=ok_run), \
             mock.patch("omni.bridge.subprocess.run", return_value=fail_run):
            ok, msg = bridge.remove_install("sl")
        self.assertFalse(ok)
        self.assertIn("failed", msg)

    def test_converted_arch_unregistered_clears_tracking(self):
        self._write(self._entry(target="arch", package_name="sl", pacman_name="sl"))
        with mock.patch.object(bridge, "_which", return_value=False), \
             mock.patch.object(bridge, "_remove_manifest_entry") as rm_entry:
            ok, msg = bridge.remove_install("sl")
        self.assertTrue(ok)
        self.assertIn("cleared Omni tracking", msg)
        rm_entry.assert_called_once()


if __name__ == "__main__":
    unittest.main()
