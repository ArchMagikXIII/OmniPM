import unittest

from omni.mappings import load_mappings, translate_with_mappings
from omni.translate import normalize_family, resolve_package


class TestMappings(unittest.TestCase):
    def test_normalize_family_aliases(self):
        self.assertEqual(normalize_family("deb"), "debian")
        self.assertEqual(normalize_family("apt"), "debian")
        self.assertEqual(normalize_family("pacman"), "arch")
        self.assertEqual(normalize_family("aur"), "arch")
        self.assertEqual(normalize_family("dnf"), "fedora")
        self.assertEqual(normalize_family("xbps"), "void")

    def test_builtin_mapping_openssl(self):
        mappings = load_mappings()
        canonical, candidates, desc = translate_with_mappings(mappings, "libssl-dev", "debian", "arch")
        self.assertEqual(canonical, "openssl")
        self.assertIn("openssl", candidates)
        self.assertTrue(desc)

    def test_builtin_mapping_reverse(self):
        mappings = load_mappings()
        canonical, candidates, _ = translate_with_mappings(mappings, "openssl-devel", "fedora", "debian")
        self.assertEqual(canonical, "openssl")
        self.assertIn("libssl-dev", candidates)

    def test_resolve_offline_uses_mappings(self):
        res = resolve_package("libssl-dev", target_family="fedora", source_family="debian", use_repology=False)
        self.assertEqual(res.source, "mappings")
        self.assertIn("openssl-devel", res.target_names)

    def test_unknown_offline_fallback(self):
        res = resolve_package("some-nonexistent-package-xyz", target_family="arch", source_family="debian", use_repology=False)
        self.assertEqual(res.source, "heuristic")
        self.assertEqual(res.target_names, ["some-nonexistent-package-xyz"])
        self.assertTrue(res.notes)

    def test_profile_prefers_dev_or_runtime(self):
        dev = resolve_package("openssl", target_family="debian", source_family="arch", use_repology=False, profile="dev")
        runtime = resolve_package("openssl", target_family="debian", source_family="arch", use_repology=False, profile="runtime")
        self.assertEqual(dev.target_names[0], "libssl-dev")
        self.assertEqual(runtime.target_names[0], "openssl")


if __name__ == "__main__":
    unittest.main()
