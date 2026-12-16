import ast
import unittest
from pathlib import Path
from unittest import mock

import omni.mappings as mappings_module
from omni import backend
from omni.cli import _normalize_argv, _update_steps, build_parser, install_argv, install_command, main
from omni.detect import SystemInfo, is_repo_in_family, repo_family
from omni.mappings import load_mappings, translate_with_mappings
from omni.repology import summarize_packages
from omni.translate import _pick_best_package_name, normalize_family, resolve_package


class TestRepoClassification(unittest.TestCase):
    def test_future_release_repos_classify_by_prefix(self):
        self.assertEqual(repo_family("fedora_44"), "fedora")
        self.assertEqual(repo_family("debian_14"), "debian")
        self.assertEqual(repo_family("ubuntu_26_04"), "debian")
        self.assertEqual(repo_family("void_x86_64"), "void")
        self.assertEqual(repo_family("aur"), "arch")
        self.assertTrue(is_repo_in_family("fedora_rawhide", "fedora"))
        self.assertIsNone(repo_family("unknown_repo"))

    def test_unknown_ecosystem_is_rejected(self):
        self.assertIsNone(normalize_family("archh"))
        self.assertIsNone(normalize_family("not-a-distro"))

    def test_stable_repo_beats_unstable_for_candidate_name(self):
        packages = [
            {"repo": "debian_unstable", "binname": "unstable-name", "visiblename": "src-a"},
            {"repo": "debian_13", "binname": "stable-name", "visiblename": "src-b"},
        ]
        self.assertEqual(_pick_best_package_name(packages, "debian")[0], "stable-name")

    def test_summary_prefers_binary_name(self):
        [item] = summarize_packages(
            [{"repo": "debian_13", "binname": "bat", "visiblename": "rust-bat", "srcname": "rust-bat"}]
        )
        self.assertEqual(item["name"], "bat")


class TestBackendParsers(unittest.TestCase):
    def test_dnf_parser_preserves_dotted_package_names(self):
        sample = "python3.11.x86_64 : Python interpreter\n"
        with (
            mock.patch.object(backend, "_which", return_value=True),
            mock.patch.object(backend, "_run", return_value=(0, sample, "")),
        ):
            results = backend.search_dnf("python3.11")
        self.assertEqual(results[0]["name"], "python3.11")

    def test_pacman_parser(self):
        sample = "extra/ripgrep 16.0.0-1\n    Fast search tool\n"
        with (
            mock.patch.object(backend, "_which", return_value=True),
            mock.patch.object(backend, "_run", return_value=(0, sample, "")),
        ):
            results = backend.search_pacman("ripgrep")
        self.assertEqual(results[0]["name"], "ripgrep")
        self.assertEqual(results[0]["repo"], "extra")


class TestMappingSafety(unittest.TestCase):
    def test_no_duplicate_builtin_mapping_keys(self):
        tree = ast.parse(Path(mappings_module.__file__).read_text(encoding="utf-8"))
        for node in tree.body:
            value = None
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "BUILTIN_MAPPINGS" for t in node.targets
            ):
                value = node.value
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "BUILTIN_MAPPINGS"
            ):
                value = node.value
            if isinstance(value, ast.Dict):
                keys = [k.value for k in value.keys if isinstance(k, ast.Constant)]
                self.assertEqual(len(keys), len(set(keys)), f"duplicate keys: {[k for k in keys if keys.count(k) > 1]}")
                return
        self.fail("BUILTIN_MAPPINGS not found")

    def test_every_declared_family_resolves_for_default_profile(self):
        mappings = load_mappings()
        for canonical, entry in mappings.items():
            for fam in ("debian", "arch", "fedora", "void", "suse"):
                if fam not in entry and f"{fam}_dev" not in entry and f"{fam}_runtime" not in entry:
                    continue
                found, candidates, _desc = translate_with_mappings(mappings, canonical, None, fam)
                self.assertEqual(found, canonical)
                self.assertTrue(candidates, f"{canonical} -> {fam} resolved to no candidates")

    def test_bundled_mapping_data_is_packaged_and_loaded(self):
        bundled = Path(mappings_module.__file__).parent / "data" / "mappings.json"
        self.assertTrue(bundled.exists(), "bundled omni/data/mappings.json missing")
        self.assertIn("gtk3", load_mappings())

    def test_fuzzy_mapping_is_not_high_confidence(self):
        res = resolve_package(
            "libssl-devl", target_family="arch", source_family="debian", use_repology=False
        )
        self.assertEqual(res.canonical, "openssl")
        self.assertEqual(res.confidence, "medium")


class TestCliSafetyAndParsing(unittest.TestCase):
    def test_install_commands_are_argv_lists(self):
        self.assertEqual(
            install_argv("dnf", ["gtk4-devel"]),
            ["sudo", "dnf", "install", "gtk4-devel"],
        )
        self.assertEqual(install_command("dnf", ["gtk4-devel"]), "sudo dnf install gtk4-devel")
        with self.assertRaises(ValueError):
            install_argv("dnf", ["--noconfirm"])

    def test_arch_update_does_not_duplicate_pacman_and_yay(self):
        info = SystemInfo(
            distro_family="arch",
            package_managers=["pacman", "yay"],
            primary_manager="pacman",
        )
        labels = [name for name, _cmd in _update_steps(info)]
        self.assertIn("yay", labels)
        self.assertNotIn("pacman", labels)

    def test_simple_alias_syntax(self):
        self.assertEqual(_normalize_argv(["ripgrep"]), ["search", "ripgrep"])
        self.assertEqual(_normalize_argv(["i", "ripgrep"]), ["install", "ripgrep"])
        self.assertEqual(_normalize_argv(["Search", "ripgrep"]), ["search", "ripgrep"])

        parser = build_parser()
        args = parser.parse_args(["install", "-U", "https://github.com/user/repo"])
        self.assertEqual(args.source_url, "https://github.com/user/repo")

    def test_source_url_dry_run_does_not_execute(self):
        self.assertEqual(
            main(["install", "-U", "https://github.com/user/repo", "--dry-run"]),
            0,
        )


if __name__ == "__main__":
    unittest.main()
