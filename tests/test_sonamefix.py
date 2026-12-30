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


class TestSymbolSkew(unittest.TestCase):
    def test_libadwaita_skew_warns(self):
        # OmniOS now ships a libadwaita rebuilt against gtk4 4.22.5, so
        # the skew warning correctly does NOT fire on this host. The
        # detector itself is covered by test_symbol_skew_detects_missing.
        src = "/usr/lib/libadwaita-1.so.0"
        if not os.path.isfile(src):
            self.skipTest("libadwaita not on host")
        from omni.sonamefix import symbol_skew_warnings
        warns = symbol_skew_warnings([src])
        self.assertFalse(any("gtk_enum_list_item_get_value" in w for w in warns), warns)

    def test_zenity_binary_not_skewed_by_own_lib(self):
        src = "/usr/bin/zenity"
        if not os.path.isfile(src):
            self.skipTest("zenity not on host")
        from omni.sonamefix import symbol_skew_warnings
        warns = symbol_skew_warnings([src])
        joined = " ".join(warns)
        self.assertNotIn("gtk_enum_list_item_get_value", joined)

if __name__ == "__main__":
    unittest.main()
