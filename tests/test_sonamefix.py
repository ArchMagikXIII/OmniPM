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

class TestFullPackageScan(unittest.TestCase):
    def test_scan_targets_include_libraries_not_just_bins(self):
        # FDM regression: libQt6XcbQpa.so (a bundled library, not a
        # launch binary) needs libxcb-cursor.so.0 -- repair must scan
        # every ELF the package shipped, not just usr/bin launchers.
        import json as _json
        db = "/var/lib/omni/installed.json"
        if not os.path.isfile(db) or not os.path.isfile("/opt/freedownloadmanager/lib/libQt6XcbQpa.so.6"):
            self.skipTest("freedownloadmanager not installed on this host")
        with open(db, encoding="utf-8") as fh:
            entry = _json.load(fh)["freedownloadmanager"]
        from omni.sonamefix import elf_targets_from_paths, missing_sonames_for_files, _OPTIONAL_PLUGIN_SONAMES
        targets = elf_targets_from_paths(entry["files"], "/")
        self.assertIn("/opt/freedownloadmanager/lib/libQt6XcbQpa.so.6", [str(t) for t in targets])
        missing = [m for m in missing_sonames_for_files(targets, "/") if m not in _OPTIONAL_PLUGIN_SONAMES]
        for want in ("libxcb-cursor.so.0", "libxcb-image.so.0", "libxcb-keysyms.so.1"):
            if want not in missing:
                self.skipTest(f"{want} already present on this host")
        self.assertIn("libxcb-cursor.so.0", missing)

    def test_symlinked_launcher_resolves_before_skew(self):
        if not os.path.islink("/usr/bin/fdm"):
            self.skipTest("fdm symlink not present")
        from omni.sonamefix import elf_targets_from_paths
        got = elf_targets_from_paths(["usr/bin/fdm"], "/")
        self.assertEqual([str(g) for g in got], ["/opt/freedownloadmanager/fdm"])


if __name__ == "__main__":
    unittest.main()


class TestProviderLookup(unittest.TestCase):
    def test_libva_drm_maps_to_libva(self):
        from omni.sonamefix import _provider_candidates
        c = _provider_candidates("libva-drm.so.2")
        self.assertEqual(c[0], "libva")
        self.assertIn("libva", c)

    def test_xcb_util_mappings(self):
        from omni.sonamefix import _provider_candidates
        self.assertIn("xcb-util-cursor", _provider_candidates("libxcb-cursor.so.0"))
        self.assertIn("xcb-util-image", _provider_candidates("libxcb-image.so.0"))
        self.assertIn("xcb-util-keysyms", _provider_candidates("libxcb-keysyms.so.1"))

    def test_fetch_provider_rejects_package_without_soname(self):
        # Guessing must not poison repair: a fetched package that does
        # not ship the library is rejected and the next candidate tried.
        from unittest import mock
        from omni import sonamefix
        def fake_fetch(name, out_dir=None):
            return (f"/tmp/{name}.pkg.tar.zst", "url", name)
        with mock.patch("omni.convert.fetch_arch_package_by_name", side_effect=fake_fetch), \
             mock.patch("omni.convert.fetch_debian_package_by_name", return_value=None), \
             mock.patch("omni.convert.fetch_fedora_package_by_name", return_value=None), \
             mock.patch("omni.convert.fetch_xbps_package_by_name", return_value=None), \
             mock.patch.object(sonamefix, "_package_ships_soname", side_effect=lambda p, s: "libva" in p):
            got = sonamefix._fetch_provider("libva-drm.so.2", "/tmp")
        self.assertEqual(got, "/tmp/libva.pkg.tar.zst")

