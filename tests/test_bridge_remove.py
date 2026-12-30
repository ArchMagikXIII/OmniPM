import json
import os
import tempfile
import unittest
from unittest import mock

from omni import bridge


class TestRemoveInstallGuards(unittest.TestCase):
    """remove_install must refuse forged/malicious tracking records."""

    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="omni-remove-test-")
        self.prefix = os.path.join(self.td, "prefix")
        os.makedirs(os.path.join(self.prefix, "bin"))
        self.home = os.path.join(self.td, "home")
        os.makedirs(self.home)
        self._env = mock.patch.dict(os.environ, {"HOME": self.home})
        self._env.start()
        self.manifest_dir = os.path.join(self.home, ".local", "share", "omnipkg")
        os.makedirs(self.manifest_dir)
        self.manifest = os.path.join(self.manifest_dir, "installs.json")

    def tearDown(self):
        self._env.stop()
        import shutil
        shutil.rmtree(self.td, ignore_errors=True)

    def _write_entry(self, entry):
        with open(self.manifest, "w", encoding="utf-8") as f:
            json.dump({"installs": [entry]}, f)

    def _entry(self, **kw):
        base = {
            "project": "myproj",
            "type": "source",
            "install_prefix": self.prefix,
            "build_dir": "",
            "installed_files": [],
        }
        base.update(kw)
        return base

    def test_refuses_recorded_path_outside_prefix(self):
        victim = os.path.join(self.td, "victim.txt")
        with open(victim, "w") as f:
            f.write("keep me")
        self._write_entry(self._entry(installed_files=[victim]))
        ok, msg = bridge.remove_install("myproj")
        self.assertTrue(ok)
        self.assertTrue(os.path.exists(victim), "outside-prefix file must survive")

    def test_refuses_recorded_root_path(self):
        self._write_entry(self._entry(installed_files=["/"]))
        ok, msg = bridge.remove_install("myproj")
        self.assertTrue(ok)
        self.assertTrue(os.path.isdir("/"))

    def test_refuses_recursive_directory_from_record(self):
        subdir = os.path.join(self.prefix, "bin", "somedir")
        os.makedirs(subdir)
        inner = os.path.join(subdir, "inner.txt")
        with open(inner, "w") as f:
            f.write("keep")
        self._write_entry(self._entry(installed_files=[subdir]))
        ok, msg = bridge.remove_install("myproj")
        self.assertTrue(ok)
        self.assertTrue(os.path.exists(inner), "recorded directory must not be rmtree-d")

    def test_deletes_recorded_file_inside_prefix(self):
        victim = os.path.join(self.prefix, "bin", "myproj")
        with open(victim, "w") as f:
            f.write("x")
        self._write_entry(self._entry(installed_files=[victim]))
        ok, msg = bridge.remove_install("myproj")
        self.assertTrue(ok)
        self.assertFalse(os.path.exists(victim))

    def test_refuses_build_dir_outside_cache(self):
        bdir = os.path.join(self.td, "keepbuild")
        os.makedirs(bdir)
        marker = os.path.join(bdir, "marker.txt")
        with open(marker, "w") as f:
            f.write("keep")
        self._write_entry(self._entry(build_dir=bdir))
        ok, msg = bridge.remove_install("myproj")
        self.assertTrue(ok)
        self.assertTrue(os.path.exists(marker))

    def test_no_match_returns_false(self):
        self._write_entry(self._entry())
        ok, msg = bridge.remove_install("nonexistent-proj")
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
