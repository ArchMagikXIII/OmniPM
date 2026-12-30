import os
import shutil
import tempfile
import unittest
from pathlib import Path

from omni.sonamefix import _expand_runpath_dirs, missing_sonames_for_files


class TestBundledRunpath(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="omni-sonamefix-")
        self.lib = os.path.join(self.td, "lib")
        os.makedirs(self.lib)
        with open(os.path.join(self.lib, "libflutter_linux_gtk.so"), "wb") as f:
            f.write(b"not-elf")

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def test_expand_origin(self):
        dirs = _expand_runpath_dirs(["$ORIGIN/lib", "${ORIGIN}/lib/plugins"], self.td, Path("/"))
        names = [str(d) for d in dirs]
        self.assertIn(os.path.join(self.td, "lib"), names)
        self.assertIn(os.path.join(self.td, "lib/plugins"), names)

    def test_expand_absolute_is_root_relative(self):
        dirs = _expand_runpath_dirs(["/usr/lib/localsend/lib"], "/somewhere", Path("/tmp/root"))
        self.assertEqual(str(dirs[0]), "/tmp/root/usr/lib/localsend/lib")

    def test_missing_when_lib_absent_from_runpath_dir(self):
        src = "/usr/lib/localsend/localsend_app"
        if not os.path.isfile(src):
            self.skipTest("LocalSend not installed on this host")
        dst_dir = tempfile.mkdtemp(prefix="omni-sonamefix-copy-")
        self.addCleanup(shutil.rmtree, dst_dir, ignore_errors=True)
        dst = os.path.join(dst_dir, "localsend_app")
        shutil.copy2(src, dst)
        missing = missing_sonames_for_files([dst])
        self.assertIn("libflutter_linux_gtk.so", missing)

    def test_present_when_bundled(self):
        src = "/usr/lib/localsend/localsend_app"
        if not os.path.isfile(src):
            self.skipTest("LocalSend not installed on this host")
        missing = missing_sonames_for_files([src])
        self.assertNotIn("libflutter_linux_gtk.so", missing)
        self.assertNotIn("libdesktop_drop_plugin.so", missing)


if __name__ == "__main__":
    unittest.main()
