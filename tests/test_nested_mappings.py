import unittest
from omni.translate import resolve_package

class TestNestedMappings(unittest.TestCase):
    def test_nested_profile_mapping_from_data(self):
        # libgtk-3-dev is defined in omni/data/mappings.json as nested schema
        res = resolve_package("libgtk-3-dev", target_family="arch", source_family="debian", use_repology=False, profile="default")
        self.assertEqual(res.canonical, "gtk3")
        self.assertIn("gtk3", res.target_names)

    def test_nested_profile_dev_runtime(self):
        res = resolve_package("sdl2", target_family="debian", source_family="arch", use_repology=False, profile="dev")
        self.assertEqual(res.canonical, "sdl2")
        self.assertTrue(res.target_names[0].endswith("-dev"))

if __name__ == '__main__':
    unittest.main()
