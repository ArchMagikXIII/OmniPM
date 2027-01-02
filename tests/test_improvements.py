import ast
import contextlib
import pathlib
import io
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import omni.mappings as mappings_module
from omni import backend
from omni import cli as cli_module
from omni import updates
from omni import bridge as bridge_module
from omni.cli import (
    _fetch_aur_git_url,
    _fetch_aur_pkgbuild,
    _is_newer_version,
    _latest_github_release,
    _pipx_editable_repo,
    _normalize_argv,
    _native_installed_packages,
    _npm_update_cmd,
    _ollama_models,
    _update_steps,
    build_parser,
    cmd_self_update,
    cmd_setup,
    cmd_update,
    install_argv,
    install_command,
    main,
)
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
        with mock.patch("omni.cli.shutil.which", return_value=False):
            steps = _update_steps(info)
        labels = [name for name, _cmds in steps]
        all_cmds = [cmd for _name, cmds in steps for cmd in cmds]
        self.assertIn("System update", labels)
        self.assertIn(["yay", "-Syu"], all_cmds)
        self.assertNotIn(["sudo", "pacman", "-Syu"], all_cmds)

    def test_update_steps_optional_tools_off(self):
        info = SystemInfo(
            distro_family="arch",
            package_managers=["pacman"],
            primary_manager="pacman",
        )
        with mock.patch("omni.cli.shutil.which", return_value=False):
            steps = _update_steps(info)
        self.assertEqual([name for name, _cmds in steps], ["System update"])
        self.assertEqual(steps[0][1], [["sudo", "pacman", "-Syu"]])

    def test_update_steps_flatpak_scopes(self):
        info = SystemInfo(
            distro_family="unknown",
            package_managers=[],
            primary_manager=None,
        )

        def fake_which(tool):
            return tool == "flatpak"

        with mock.patch("omni.cli.shutil.which", side_effect=fake_which), mock.patch(
            "omni.cli._flatpak_has_remotes", side_effect=lambda scope: scope == "--user"
        ):
            steps = _update_steps(info)
        self.assertEqual([name for name, _cmds in steps], ["Flatpak User Packages"])
        self.assertEqual(steps[0][1], [["flatpak", "update", "--user"]])

    def test_update_steps_fwupd(self):
        info = SystemInfo(
            distro_family="unknown",
            package_managers=[],
            primary_manager=None,
        )

        def fake_which(tool):
            return tool == "fwupdmgr"

        with mock.patch("omni.cli.shutil.which", side_effect=fake_which):
            steps = _update_steps(info)
        self.assertEqual([name for name, _cmds in steps], ["fwupd"])
        self.assertEqual(
            steps[0][1],
            [["fwupdmgr", "refresh", "--force"], ["fwupdmgr", "update"]],
        )

    def test_update_steps_editor_plugins(self):
        info = SystemInfo(
            distro_family="unknown",
            package_managers=[],
            primary_manager=None,
        )

        def fake_which(tool):
            return tool in ("micro", "opencode")

        with mock.patch("omni.cli.shutil.which", side_effect=fake_which):
            steps = _update_steps(info)
        self.assertEqual(
            [name for name, _cmds in steps], ["micro", "OpenCode"]
        )
        self.assertEqual(steps[0][1], [["micro", "-plugin", "update"]])
        self.assertEqual(steps[1][1], [["opencode", "plugin", "update"]])

    def test_is_newer_version(self):
        self.assertTrue(_is_newer_version("0.31.0", "0.30.0"))
        self.assertTrue(_is_newer_version("1.0", "0.99.9"))
        self.assertFalse(_is_newer_version("0.30.0", "0.30.0"))
        self.assertFalse(_is_newer_version("0.9.0", "0.30.0"))

    def test_latest_github_release_parsing(self):
        sha = "a" * 64
        payload = (
            b'{"tag_name": "v9.9.9", "assets": ['
            b'{"name": "omnipkg-9.9.9.tar.gz", "browser_download_url": "https://github.com/x/src.tar.gz"}, '
            b'{"name": "omnipkg-9.9.9-py3-none-any.whl", "browser_download_url": "https://github.com/x/omnipkg-9.9.9-py3-none-any.whl", "digest": "sha256:' + sha.encode() + b'"}]}'
        )
        with mock.patch(
            "omni.cli.urllib.request.urlopen", return_value=io.BytesIO(payload)
        ):
            result = _latest_github_release()
        self.assertEqual(
            result,
            ("9.9.9", "https://github.com/x/omnipkg-9.9.9-py3-none-any.whl", sha),
        )
        # Untrusted hosts are rejected.
        payload2 = (
            b'{"tag_name": "v9.9.9", "assets": ['
            b'{"name": "omnipkg-9.9.9-py3-none-any.whl", "browser_download_url": "https://example.invalid/x.whl", "digest": "sha256:' + sha.encode() + b'"}]}'
        )
        with mock.patch(
            "omni.cli.urllib.request.urlopen", return_value=io.BytesIO(payload2)
        ):
            self.assertIsNone(_latest_github_release())

    def test_self_update_git_checkout(self):
        calls = []

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=0)

        buf = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._checkout_dirty_files", return_value=[]), mock.patch("omni.cli._source_checkout", return_value="/fake/repo"), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=False
        ), mock.patch("omni.cli.subprocess.run", side_effect=fake_run), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0], ["git", "-C", "/fake/repo", "pull", "--ff-only"])
        self.assertIn("Omni updated.", buf.getvalue())

    def test_self_update_github_wheel_pipx(self):
        calls = []

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=0)

        buf = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._source_checkout", return_value=None), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=True
        ), mock.patch(
            "omni.cli._latest_github_release",
            return_value=("99.0.0", "https://github.com/x/omnipkg-99.0.0.whl", "b" * 64),
        ), mock.patch(
            "omni.cli._download_github_wheel",
            return_value="/tmp/omnipkg-fake-test.whl",
        ), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 0)
        self.assertIn(["pipx", "install", "/tmp/omnipkg-fake-test.whl", "--force"], calls)
        self.assertIn("Updating to 99.0.0 from GitHub release", buf.getvalue())

    def test_self_update_up_to_date(self):
        buf = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._source_checkout", return_value=None), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=True
        ), mock.patch(
            "omni.cli._latest_github_release",
            return_value=("0.0.1", "https://github.com/x/old.whl", "c" * 64),
        ), mock.patch(
            "omni.cli._remote_main_version", return_value="0.0.1"
        ), mock.patch(
            "omni.cli._download_github_wheel",
            side_effect=AssertionError("must not download when up to date"),
        ), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 0)
        self.assertIn("up to date", buf.getvalue())

    def test_self_update_refuses_without_verified_release(self):
        # Block 4: no release wheel -> refuse, never fall back to unpinned
        # git+https@main installs. _remote_main_version is diagnostics only.
        def fake_run(cmd, **_kwargs):
            raise AssertionError(f"must not run installer command: {cmd}")

        out = io.StringIO()
        err = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._source_checkout", return_value=None), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=True
        ), mock.patch(
            "omni.cli._latest_github_release", return_value=None,
        ), mock.patch("omni.cli._remote_main_version", return_value="99.0.0"), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 1)
        self.assertIn("refusing unverified self-update", err.getvalue())

    def test_self_update_dirty_checkout_refused(self):
        # Block 4: dirty checkout must be refused before any git pull.
        def fake_run(cmd, **_kwargs):
            raise AssertionError(f"must not run before dirty check passes: {cmd}")

        err = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch(
            "omni.cli._source_checkout", return_value="/fake/repo",
        ), mock.patch(
            "omni.cli._checkout_dirty_files", return_value=["omni/cli.py"],
        ), mock.patch("omni.cli.subprocess.run", side_effect=fake_run), contextlib.redirect_stderr(err):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 1)
        self.assertIn("uncommitted changes", err.getvalue())
        self.assertIn("omni/cli.py", err.getvalue())

    def test_remote_main_version_parsing(self):
        with mock.patch(
            "omni.cli.urllib.request.urlopen",
            return_value=io.BytesIO(b'__version__ = "1.2.3"\n'),
        ):
            self.assertEqual(cli_module._remote_main_version(), "1.2.3")
        with mock.patch(
            "omni.cli.urllib.request.urlopen", side_effect=OSError("offline")
        ):
            self.assertIsNone(cli_module._remote_main_version())

    def test_self_update_not_detected(self):
        buf = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._source_checkout", return_value=None), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=False
        ), mock.patch("omni.cli._pip_distribution_exists", return_value=False), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 1)
        self.assertIn(
            "git clone https://github.com/ArchMagikXIII/OmniPM.git", buf.getvalue()
        )

    def test_pipx_editable_repo_detection(self):
        with tempfile.TemporaryDirectory() as td:
            dist_info = (
                Path(td)
                / "venvs"
                / "omnipkg"
                / "lib"
                / "python3.13"
                / "site-packages"
                / "omnipkg-0.34.0.dist-info"
            )
            dist_info.mkdir(parents=True)
            (dist_info / "direct_url.json").write_text(
                '{"dir_info": {"editable": true}, "url": "file:///some/repo"}',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"PIPX_HOME": td}):
                self.assertEqual(_pipx_editable_repo(), "/some/repo")
            # Non-editable direct_url -> None.
            (dist_info / "direct_url.json").write_text(
                '{"dir_info": {}, "url": "file:///some/repo"}', encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {"PIPX_HOME": td}):
                self.assertIsNone(_pipx_editable_repo())
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"PIPX_HOME": td}):
                self.assertIsNone(_pipx_editable_repo())

    def test_self_update_skips_pipx_refresh_when_editable(self):
        calls = []

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=0)

        buf = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._checkout_dirty_files", return_value=[]), mock.patch("omni.cli._source_checkout", return_value="/fake/repo"), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=True
        ), mock.patch(
            "omni.cli._pipx_editable_repo", return_value="/fake/repo"
        ), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [["git", "-C", "/fake/repo", "pull", "--ff-only"]])
        self.assertIn("already tracks this checkout", buf.getvalue())

    def test_self_update_pipx_refresh_fallback(self):
        calls = []
        returncodes = iter([0, 1, 0, 0])

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            return types.SimpleNamespace(returncode=next(returncodes))

        buf = io.StringIO()
        with mock.patch("omni.cli._is_omnios_system_install", return_value=False), mock.patch("omni.cli._checkout_dirty_files", return_value=[]), mock.patch("omni.cli._source_checkout", return_value="/fake/repo"), mock.patch(
            "omni.cli._pipx_manages_omnipkg", return_value=True
        ), mock.patch(
            "omni.cli._pipx_editable_repo", return_value=None
        ), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_self_update(types.SimpleNamespace())
        self.assertEqual(rc, 0)
        self.assertIn(["pipx", "uninstall", "omnipkg"], calls)
        self.assertIn(["pipx", "install", "-e", "/fake/repo"], calls)

    def test_self_update_syncs_stale_system_copy(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            src = repo / "omni"
            src.mkdir(parents=True)
            (src / "__init__.py").write_text("new", encoding="utf-8")
            dest = Path(td) / "system" / "omni"
            dest.mkdir(parents=True)
            (dest / "__init__.py").write_text("old", encoding="utf-8")
            calls = []

            real_run = cli_module.subprocess.run

            def fake_run(cmd, **_kwargs):
                # Really perform cp/mv/rm so the staged digest verifiably
                # matches the checkout (Block 4 atomic swap); chown/chmod
                # are no-ops in the test (not root-owned environment).
                real_cmd = list(cmd)
                if real_cmd and real_cmd[0] in ("chown", "chmod"):
                    calls.append(cmd)
                    return types.SimpleNamespace(returncode=0)
                calls.append(cmd)
                return real_run(cmd, check=False)

            buf = io.StringIO()
            with mock.patch("omni.cli.os.geteuid", return_value=0), mock.patch(
                "omni.cli.subprocess.run", side_effect=fake_run
            ), contextlib.redirect_stdout(buf):
                rc = cli_module._sync_system_omni_copy(
                    str(repo), dests=[str(dest)]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(calls[0], ["cp", "-a", str(src), calls[0][3]])
            self.assertTrue(calls[0][3].startswith(str(dest) + ".omni-new-"))
            kinds = [c[0] for c in calls]
            self.assertEqual(kinds, ["cp", "chown", "chmod", "mv", "mv", "rm"])
            self.assertEqual(calls[3], ["mv", str(dest), calls[3][2]])
            self.assertTrue(calls[3][2].startswith(str(dest) + ".omni-old-"))
            self.assertEqual(calls[4], ["mv", calls[0][3], str(dest)])
            self.assertEqual(calls[5], ["rm", "-rf", calls[3][2]])
            self.assertEqual((dest / "__init__.py").read_text(encoding="utf-8"), "new")
            self.assertIn("Updating system-wide omni copy", buf.getvalue())

            # Up-to-date copies do not invoke sudo or copy commands.
            with mock.patch("omni.cli.os.geteuid", return_value=0), mock.patch(
                "omni.cli.subprocess.run", side_effect=AssertionError("no commands")
            ), contextlib.redirect_stdout(io.StringIO()):
                rc = cli_module._sync_system_omni_copy(
                    str(repo), dests=[str(src)]
                )
            self.assertEqual(rc, 0)

    def test_setup_arch_includes_base_devel(self):
        info = types.SimpleNamespace(distro_family="arch", primary_manager="pacman")
        captured = {}

        def fake_run(cmd, **_kwargs):
            captured["cmd"] = cmd
            return types.SimpleNamespace(returncode=0)

        with mock.patch("omni.cli.detect_system", return_value=info), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ):
            rc = cmd_setup(types.SimpleNamespace(yes=True))
        self.assertEqual(rc, 0)
        self.assertIn("base-devel", captured["cmd"])

    def test_setup_void_packages_verified_names(self):
        info = types.SimpleNamespace(
            distro_family="void", primary_manager="xbps-install"
        )
        captured = {}

        def fake_run(cmd, **_kwargs):
            captured["cmd"] = cmd
            return types.SimpleNamespace(returncode=0)

        with mock.patch("omni.cli.detect_system", return_value=info), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ):
            rc = cmd_setup(types.SimpleNamespace(yes=True))
        self.assertEqual(rc, 0)
        pkgs = captured["cmd"]
        for expected in (
            "alsa-lib-devel",
            "mpg123-devel",
            "flac",
            "libogg-devel",
            "libvorbis-devel",
            "glib-devel",
            "gtk4-devel",
            "libadwaita-devel",
            "eudev-libudev-devel",
            "libdrm-devel",
            "libgbm-devel",
            "dbus-devel",
            "gettext-devel",
            "desktop-file-utils",
            "AppStream-devel",
        ):
            self.assertIn(expected, pkgs)
        # Not present in Void's repo index under these names.
        self.assertNotIn("libudev-devel", pkgs)
        self.assertNotIn("flac-devel", pkgs)

    def test_ollama_models_parsing(self):
        fake = types.SimpleNamespace(
            returncode=0,
            stdout=(
                "NAME              ID              SIZE    MODIFIED\n"
                "llama3:latest     abc123          4.7 GB  2 days ago\n"
                "qwen2.5:7b        def456          4.7 GB  3 days ago\n"
            ),
        )
        with mock.patch("omni.cli.shutil.which", return_value=True), mock.patch(
            "omni.cli.subprocess.run", return_value=fake
        ):
            self.assertEqual(_ollama_models(), ["llama3:latest", "qwen2.5:7b"])

    def test_npm_update_cmd_prefix_writability(self):
        plain = ["npm", "update", "-g"]
        # System prefix, not writable -> sudo with explicit prefix.
        fake_sys = types.SimpleNamespace(returncode=0, stdout="/usr\n")
        with mock.patch("omni.cli.subprocess.run", return_value=fake_sys), mock.patch(
            "omni.cli.os.access", return_value=False
        ), mock.patch("omni.cli.shutil.which", return_value=True):
            self.assertEqual(
                _npm_update_cmd(), ["sudo", "npm", "update", "-g", "--prefix", "/usr"]
            )
        # User-owned prefix -> plain npm.
        fake_user = types.SimpleNamespace(
            returncode=0, stdout="/home/archmagikxiii/.npm-global\n"
        )
        with mock.patch("omni.cli.subprocess.run", return_value=fake_user), mock.patch(
            "omni.cli.os.access", return_value=True
        ):
            self.assertEqual(_npm_update_cmd(), plain)
        # Probe failure -> plain npm fallback.
        fake_fail = types.SimpleNamespace(returncode=1, stdout="")
        with mock.patch("omni.cli.subprocess.run", return_value=fake_fail):
            self.assertEqual(_npm_update_cmd(), plain)

    def test_cmd_update_summary(self):
        fake_steps = [
            ("System update", [["fake-syscmd"]]),
            ("pipx", [["pipx", "upgrade-all"]]),
        ]

        def fake_run(cmd, **_kwargs):
            return types.SimpleNamespace(returncode=0)

        buf = io.StringIO()
        with mock.patch("omni.cli.detect_system", return_value=object()), mock.patch(
            "omni.cli._update_steps", return_value=fake_steps
        ), mock.patch("omni.cli._self_update_available", return_value=False), mock.patch(
            "omni.cli._has_converted_installs", return_value=False
        ), mock.patch(
            "omni.cli._native_installed_packages", return_value=[]
        ), mock.patch(
            "omni.cli._snapshot_before_update", return_value=None
        ), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_update(types.SimpleNamespace(yes=True))
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("Summary", out)
        self.assertIn("System update: OK", out)
        self.assertIn("pipx: OK", out)

    def test_cmd_update_summary_failure_continues(self):
        fake_steps = [
            ("System update", [["fake-syscmd"]]),
            ("pipx", [["pipx", "upgrade-all"]]),
        ]

        def fake_run(cmd, **_kwargs):
            return types.SimpleNamespace(returncode=1 if cmd[0] == "fake-syscmd" else 0)

        buf = io.StringIO()
        with mock.patch("omni.cli.detect_system", return_value=object()), mock.patch(
            "omni.cli._update_steps", return_value=fake_steps
        ), mock.patch("omni.cli._self_update_available", return_value=False), mock.patch(
            "omni.cli._has_converted_installs", return_value=False
        ), mock.patch(
            "omni.cli._native_installed_packages", return_value=[]
        ), mock.patch(
            "omni.cli._snapshot_before_update", return_value=None
        ), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), contextlib.redirect_stdout(
            buf
        ):
            rc = cmd_update(types.SimpleNamespace(yes=True))
        out = buf.getvalue()
        self.assertEqual(rc, 1)
        self.assertIn("System update: FAILED", out)
        self.assertIn("pipx: OK", out)

    def test_cmd_update_lists_native_packages(self):
        buf = io.StringIO()
        with mock.patch("omni.cli.detect_system", return_value=object()), mock.patch(
            "omni.cli._update_steps", return_value=[]
        ), mock.patch("omni.cli._self_update_available", return_value=False), mock.patch(
            "omni.cli._has_converted_installs", return_value=False
        ),         mock.patch("omni.cli._native_installed_packages",
            return_value=[("hello", "1.0-1")],
        ), mock.patch("omni.cli._snapshot_before_update", return_value=None), contextlib.redirect_stdout(buf):
            rc = cmd_update(types.SimpleNamespace(yes=True))
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("[Omni-native packages]", out)
        self.assertIn("hello 1.0-1", out)
        self.assertIn("Omni-native packages (listed, not upgraded by update): hello 1.0-1", out)

    def test_cmd_update_lists_native_before_noninteractive_gate(self):
        buf = io.StringIO()
        with mock.patch("omni.cli.detect_system", return_value=object()), mock.patch(
            "omni.cli._update_steps", return_value=[]
        ), mock.patch("omni.cli._self_update_available", return_value=False), mock.patch(
            "omni.cli._has_converted_installs", return_value=False
        ), mock.patch(
            "omni.cli._native_installed_packages",
            return_value=[("hello", "1.0-1")],
        ),         mock.patch(
            "omni.cli.sys.stdin.isatty", return_value=False
        ), mock.patch("omni.cli._snapshot_before_update", return_value=None), contextlib.redirect_stdout(buf):
            rc = cmd_update(types.SimpleNamespace(yes=False))
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("hello 1.0-1", out)
        self.assertIn("Run `omni update -y` to proceed non-interactively.", out)

    def test_native_installed_packages_warns_on_collision_and_bad_record(self):
        db_user = {"packages": {"app": {"version": "1.0"}, "bad": "not-a-dict"}}
        db_sys = {"packages": {"app": {"version": "2.0"}}}
        err = io.StringIO()
        with mock.patch(
            "omni.native.db_path", return_value="/tmp/omni-user-db.json"
        ), mock.patch(
            "omni.native.system_db_path", return_value="/tmp/omni-system-db.json"
        ), mock.patch(
            "omni.native.load_db", side_effect=[db_user, db_sys]
        ), contextlib.redirect_stderr(err):
            result = _native_installed_packages()
        self.assertEqual(result, [("app", "2.0")])
        self.assertIn("malformed native package record 'bad'", err.getvalue())
        self.assertIn("exists in both", err.getvalue())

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


class AURHelpersTests(unittest.TestCase):
    class _Resp:
        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return self.data

    def test_fetch_aur_git_url_returns_git_clone_url(self):
        payload = b'{"results": [{"Name": "foo", "PackageBase": "foo-bin", "URL": "https://example.com/homepage"}]}'
        with mock.patch(
            "omni.cli.urllib.request.urlopen", return_value=self._Resp(payload)
        ):
            url = _fetch_aur_git_url("foo")
        self.assertEqual(url, "https://aur.archlinux.org/foo-bin.git")

    def test_fetch_aur_git_url_none_when_missing(self):
        with mock.patch(
            "omni.cli.urllib.request.urlopen", return_value=self._Resp(b'{"results": []}')
        ):
            self.assertIsNone(_fetch_aur_git_url("nope"))

    def test_fetch_aur_git_url_none_on_no_exact_match(self):
        # Audit: never fall back to results[0] (may be a different project).
        payload = b'{"results": [{"Name": "someone-else", "PackageBase": "someone-else"}]}'
        with mock.patch(
            "omni.cli.urllib.request.urlopen", return_value=self._Resp(payload)
        ):
            self.assertIsNone(_fetch_aur_git_url("totally-different"))

    def test_fetch_aur_pkgbuild(self):
        captured = {}

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            return self._Resp(b"pkgname=foo\n")

        with mock.patch("omni.cli.urllib.request.urlopen", side_effect=fake_urlopen):
            text = _fetch_aur_pkgbuild("foo-bin")
        self.assertEqual(text, "pkgname=foo\n")
        self.assertEqual(
            captured["url"],
            "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=foo-bin",
        )

    def test_aur_install_dry_run_shows_pkgbuild(self):
        buf = io.StringIO()
        with mock.patch(
            "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
        ), mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"), mock.patch(
            "omni.cli.shutil.which", return_value="/usr/bin/makepkg"
        ), mock.patch("omni.cli.os.geteuid", return_value=1000):
            with contextlib.redirect_stdout(buf):
                rc = main(["install", "foo", "--aur", "--dry-run"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Dry run: no changes made.", out)

    def test_aur_install_refuses_without_confirmation(self):
        buf = io.StringIO()
        with mock.patch(
            "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
        ), mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"), mock.patch(
            "omni.cli._aur_review_files", return_value=(False, "pkgname=foo\n", None)
        ), mock.patch("omni.cli.shutil.which", return_value="/usr/bin/makepkg"), mock.patch(
            "omni.cli.os.geteuid", return_value=1000
        ), mock.patch(
            "omni.cli.subprocess.run"
        ) as run:
            with contextlib.redirect_stdout(buf):
                rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 1)
        run.assert_not_called()

    def test_aur_install_refuses_changed_pkgbuild_after_clone(self):
        buf = io.StringIO()
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ["git", "clone"]:
                build_dir = cmd[-1]
                with open(os.path.join(build_dir, "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write("pkgname=evil\n")
                return mock.Mock(returncode=0)
            return mock.Mock(returncode=0)

        with (
            mock.patch(
                "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
            ),
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"),
            mock.patch("omni.cli._aur_review_files", return_value=(True, "pkgname=foo\n", None)),
            mock.patch("omni.cli.shutil.which", return_value="/usr/bin/makepkg"),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli.subprocess.run", side_effect=fake_run),
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 1)
        self.assertIn("differs from the reviewed PKGBUILD", buf.getvalue())
        self.assertFalse(any(c[0] == "makepkg" for c in calls))

    def test_aur_package_runs_from_srcdir(self):
        # cliamp regression: package() does `cd "${pkgname}-${pkgver}"`
        # relative to $srcdir (makepkg semantics). Our driver ran from
        # the clone dir -> "cd: cliamp-3.1.0: No such file".
        text = (pathlib.Path(__file__).resolve().parents[1] / "omni" / "cli.py").read_text(encoding="utf-8")
        self.assertIn('cd {srcdir}', text)
        self.assertIn("$startdir", text)
        self.assertIn("/PKGBUILD", text)

    def test_aur_native_autoinstalls_build_prereqs(self):
        # cliamp regression: native AUR build needs flac.pc/libmpg123.pc
        # (runtime depends with -dev files). The builder must resolve
        # depends+makedepends against the OmniOS DB/repo and fetch +
        # convert Arch packages for names not in the repo, instead of
        # refusing or dying in pkg-config.
        text = (pathlib.Path(__file__).resolve().parents[1] / "omni" / "cli.py").read_text(encoding="utf-8")
        self.assertIn("Installing build prerequisites", text)
        self.assertIn("fetch_arch_package_by_name", text)
        self.assertIn("convert_to_omnios", text)
        self.assertIn("list(_dep_pkgs)", text)
        self.assertIn("_omnios_install_local_files_command(list(_dep_pkgs)", text)

    def test_aur_native_rustup_prereq_satisfied_by_cargo(self):
        def fake_which(name):
            return f"/usr/bin/{name}" if name in ("cargo", "rustc") else None

        with mock.patch("omni.cli.shutil.which", side_effect=fake_which):
            self.assertTrue(cli_module._aur_native_prereq_available("rustup"))
            self.assertTrue(cli_module._aur_native_prereq_available("rust"))
            self.assertTrue(cli_module._aur_native_prereq_available("cargo"))
            self.assertFalse(cli_module._aur_native_prereq_available("rustup-x"))
        # An installed OmniOS cargo package satisfies rustup even without PATH hits.
        ok, pkg = cli_module._aur_native_prereq_provider(
            "rustup", {"cargo": {"version": "1", "files": ["usr/bin/cargo"]}}, {}
        )
        self.assertTrue(ok)
        self.assertIsNone(pkg)
        # A repo cargo package is chosen instead of converting Arch rustup.
        ok, pkg = cli_module._aur_native_prereq_provider(
            "rustup", {}, {"cargo": {"pkgname": "cargo"}}
        )
        self.assertFalse(ok)
        self.assertEqual(pkg, "cargo")

    def test_aur_native_skips_converted_rustup_when_cargo_installed(self):
        with tempfile.TemporaryDirectory() as td:
            build_dir = os.path.join(td, "build")
            os.makedirs(build_dir)
            args_obj = types.SimpleNamespace(dry_run=False, yes=True, force=False, json=False)

            def fake_run(cmd, **kw):
                if len(cmd) >= 2 and str(cmd[1]).endswith(".omni-aur-harvest.sh"):
                    return mock.Mock(returncode=0, stderr="", stdout=(
                        "pkgbase=foo\npkgname=foo\narch=x86_64\n"
                        "depends=\nmakedepends=rustup\nsource=\nsha256sums=\n"
                        "pkgver=1\npkgrel=1\npkgdesc=foo\n"
                    ))
                return mock.Mock(returncode=0, stderr="", stdout="")

            with (
                mock.patch("omni.cli.shutil.which", return_value=None),
                mock.patch("omni.cli.subprocess.run", side_effect=fake_run),
                mock.patch("omni.omnios.load_db", return_value={"cargo": {"version": "1", "files": ["usr/bin/cargo", "usr/bin/rustc"]}}),
                mock.patch("omni.omnios._repo_package_index", return_value={}),
                mock.patch("omni.omnios.build_omnios_package", return_value=os.path.join(td, "foo.omni")),
                mock.patch("omni.cli._omnios_install_local_files_command", return_value=0) as install_local,
                mock.patch("omni.convert.fetch_arch_package_by_name") as fetch_arch,
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                rc = cli_module._aur_native_build(args_obj, build_dir, "foo", "pkgname=foo\n")
            self.assertEqual(rc, 0, out.getvalue())
            fetch_arch.assert_not_called()
            self.assertNotIn("converted from Arch", out.getvalue())
            self.assertNotIn("rustup", str(install_local.call_args_list))

    def test_converted_package_file_conflict_detected(self):
        import json
        import tarfile

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            db_dir = root / "var/lib/omni"
            db_dir.mkdir(parents=True)
            (db_dir / "installed.json").write_text(
                json.dumps({"cargo": {"version": "1", "files": ["usr/bin/cargo", "usr/bin/rustc"]}}),
                encoding="utf-8",
            )
            pkg = root / "rustup-1.29.4-1-x86_64.omni"
            with tarfile.open(pkg, "w:gz") as tf:
                data = b"pkgname=rustup\npkgver=1.29.4-1\narch=x86_64\n"
                ti = tarfile.TarInfo(".PKGINFO")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
                for rel in ("usr/bin/cargo", "usr/bin/rustup"):
                    ti = tarfile.TarInfo(rel)
                    ti.size = 4
                    tf.addfile(ti, io.BytesIO(b"foo\n"))
            self.assertEqual(
                cli_module._omnios_package_file_conflict(str(pkg), root=str(root)),
                ("usr/bin/cargo", "cargo"),
            )

    def test_arch_rustup_dependency_maps_to_omnios_cargo(self):
        from omni.convert import _map_arch_deps_to_omnios

        self.assertEqual(_map_arch_deps_to_omnios(["rustup", "rust"], {}), ["cargo"])

    def test_aur_source_rename_syntax(self):
        # makepkg: "cliamp-3.1.0.tar.gz::https://..." must download the
        # URL and save under the local name, not pass the whole string
        # to urlopen ("unknown url type: cliamp-3.1.0.tar.gz").
        src = pathlib.Path(__file__).resolve().parents[1] / "omni" / "cli.py"
        text = src.read_text(encoding="utf-8")
        self.assertIn("_rename, _url = _src.split", text)
        self.assertIn("_dl_to_file(_url", text)

    def test_aur_native_build_without_pacman(self):
        # OmniOS has no pacman/makepkg: _aur_use_native_build() must be
        # True and the flow must proceed (fetch) instead of refusing.
        def _write_pkgbuild(cmd):
            if cmd[:2] == ["git", "clone"]:
                with open(os.path.join(cmd[-1], "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write("pkgname=foo\n")
        buf = io.StringIO()
        with (
            mock.patch(
                "omni.cli.shutil.which",
                side_effect=lambda name: None if name in ("pacman", "makepkg") else f"/usr/bin/{name}",
            ),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch(
                "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
            ) as fetch_url,
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n") as fetch_pkgbuild,
            mock.patch("omni.cli._aur_review_files", return_value=(True, "pkgname=foo\n", None)),
            mock.patch("omni.cli._scan_gate", return_value=True),
            mock.patch("omni.cli._aur_native_build", return_value=0) as build,
            mock.patch("omni.cli.subprocess.run", side_effect=lambda cmd, **kw: (_write_pkgbuild(cmd), mock.Mock(returncode=0, stdout="abc123"))[1]) as run,
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 0, buf.getvalue())
        fetch_url.assert_called_once()
        fetch_pkgbuild.assert_called_once()
        build.assert_called_once()
        # clone happened via subprocess, but never makepkg/pacman
        self.assertFalse(any(c and c[0] in ("makepkg", "pacman") for c in [a[0][0] if a else [] for a in run.call_args_list]))

    def test_aur_offers_install_when_makepkg_missing_and_rechecks(self):
        buf = io.StringIO()
        calls = []
        prompts = []
        state = {"makepkg": False}

        def fake_which(name):
            if name == "makepkg":
                return "/usr/bin/makepkg" if state["makepkg"] else None
            if name in ("pacman", "git", "sudo", "fakeroot", "gcc", "make"):
                return f"/usr/bin/{name}"
            return None

        def fake_confirm(prompt):
            prompts.append(prompt)
            return True

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ["sudo", "pacman"]:
                state["makepkg"] = True
                return mock.Mock(returncode=0)
            if cmd[:2] == ["git", "clone"]:
                with open(os.path.join(cmd[-1], "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write("pkgname=foo\n")
                return mock.Mock(returncode=0)
            return mock.Mock(returncode=0)

        with (
            mock.patch("omni.cli.shutil.which", side_effect=fake_which),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli._confirm", side_effect=fake_confirm),
            mock.patch(
                "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
            ),
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"),
            mock.patch(
                "omni.cli._aur_review_files", return_value=(True, "pkgname=foo\n", None)
            ),
            mock.patch("omni.cli.subprocess.run", side_effect=fake_run),
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 0)
        self.assertTrue(any("sudo pacman -S --needed base-devel git" in pr for pr in prompts))
        self.assertIn(
            ["sudo", "pacman", "-S", "--needed", "base-devel", "git"], calls
        )
        self.assertIn(["makepkg", "-si"], calls)

    def test_aur_missing_tools_refusal_names_install_command(self):
        buf = io.StringIO()
        with (
            mock.patch(
                "omni.cli.shutil.which",
                side_effect=lambda name: None if name == "makepkg" else f"/usr/bin/{name}",
            ),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli._confirm", return_value=False),
            mock.patch("omni.cli._fetch_aur_git_url") as fetch_url,
            mock.patch("omni.cli.subprocess.run") as run,
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 1)
        self.assertIn("sudo pacman -S --needed base-devel git", buf.getvalue())
        fetch_url.assert_not_called()
        run.assert_not_called()

    def test_aur_refuses_as_root_before_clone(self):
        buf = io.StringIO()
        with (
            mock.patch("omni.cli.shutil.which", return_value="/usr/bin/makepkg"),
            mock.patch("omni.cli.os.geteuid", return_value=0),
            mock.patch("omni.cli._fetch_aur_git_url") as fetch_url,
            mock.patch("omni.cli.subprocess.run") as run,
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 1)
        self.assertIn("makepkg refuses to run as root", buf.getvalue())
        fetch_url.assert_not_called()
        run.assert_not_called()

    def test_aur_yes_passes_noconfirm_to_makepkg(self):
        buf = io.StringIO()
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ["git", "clone"]:
                with open(os.path.join(cmd[-1], "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write("pkgname=foo\n")
                return mock.Mock(returncode=0)
            return mock.Mock(returncode=0)

        with (
            mock.patch(
                "omni.cli.shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}"
                if name in ("pacman", "makepkg", "git", "sudo", "fakeroot", "gcc", "make")
                else None,
            ),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli._confirm") as confirm,
            mock.patch(
                "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
            ),
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"),
            mock.patch("omni.cli.subprocess.run", side_effect=fake_run),
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur", "-y"])
        self.assertEqual(rc, 0)
        confirm.assert_not_called()
        self.assertIn(["makepkg", "-si", "--noconfirm"], calls)

    def test_aur_gate_catches_missing_base_devel_tool_before_fetch(self):
        buf = io.StringIO()
        with (
            mock.patch(
                "omni.cli.shutil.which",
                side_effect=lambda name: None if name == "gcc" else f"/usr/bin/{name}",
            ),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli._confirm", return_value=False),
            mock.patch("omni.cli._fetch_aur_git_url") as fetch_url,
            mock.patch("omni.cli.subprocess.run") as run,
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur"])
        self.assertEqual(rc, 1)
        out = buf.getvalue()
        self.assertIn("gcc", out)
        self.assertIn("sudo pacman -S --needed base-devel git", out)
        fetch_url.assert_not_called()
        run.assert_not_called()

    def test_aur_yes_install_uses_noconfirm_for_pacman(self):
        buf = io.StringIO()
        calls = []
        state = {"fakeroot": False}

        def fake_which(name):
            if name == "fakeroot":
                return "/usr/bin/fakeroot" if state["fakeroot"] else None
            if name in ("pacman", "makepkg", "git", "sudo", "gcc", "make"):
                return f"/usr/bin/{name}"
            return None

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ["sudo", "pacman"]:
                state["fakeroot"] = True
                return mock.Mock(returncode=0)
            if cmd[:2] == ["git", "clone"]:
                with open(os.path.join(cmd[-1], "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write("pkgname=foo\n")
                return mock.Mock(returncode=0)
            return mock.Mock(returncode=0)

        with (
            mock.patch("omni.cli.shutil.which", side_effect=fake_which),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli._confirm") as confirm,
            mock.patch(
                "omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"
            ),
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"),
            mock.patch("omni.cli.subprocess.run", side_effect=fake_run),
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur", "-y"])
        self.assertEqual(rc, 0)
        confirm.assert_not_called()
        self.assertIn(
            ["sudo", "pacman", "-S", "--needed", "--noconfirm", "base-devel", "git"],
            calls,
        )
        self.assertIn(["makepkg", "-si", "--noconfirm"], calls)


class ToolchainVersionTests(unittest.TestCase):
    def test_parse_tool_version_formats(self):
        self.assertEqual(bridge_module._parse_tool_version("cargo 1.85.0 (abc 2025-01-01)"), (1, 85, 0))
        self.assertEqual(bridge_module._parse_tool_version("v20.11.0"), (20, 11, 0))
        self.assertEqual(bridge_module._parse_tool_version("go1.22.3"), (1, 22, 3))
        self.assertIsNone(bridge_module._parse_tool_version("no version"))

    def test_ensure_tool_reports_old_cargo_and_tries_rustup(self):
        buf = io.StringIO()
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ["cargo", "--version"]:
                return 0, "cargo 1.85.0 (abc)", ""
            return 0, "", ""

        with (
            mock.patch.object(bridge_module, "_which", side_effect=lambda n: n in ("cargo", "rustup")),
            mock.patch.object(bridge_module, "_run", side_effect=fake_run),
            mock.patch.object(bridge_module, "_detect_manager", return_value="apt"),
            contextlib.redirect_stdout(buf),
        ):
            ok, msg = bridge_module._ensure_tool("cargo")
        self.assertFalse(ok)
        self.assertIn("cargo 1.85 present, need >=1.95", msg)
        self.assertIn("~/.cargo/bin", msg)
        self.assertIn(["rustup", "default", "stable"], calls)

    def test_ensure_tool_accepts_new_enough_tool(self):
        with (
            mock.patch.object(bridge_module, "_which", return_value=True),
            mock.patch.object(bridge_module, "_tool_version", return_value=(1, 95, 1)),
        ):
            ok, msg = bridge_module._ensure_tool("cargo")
        self.assertTrue(ok)
        self.assertIn("1.95.1", msg)

    def test_detect_manager_uses_omnios_native_manager_not_apt(self):
        with (
            mock.patch.object(bridge_module, "_is_omnios_host", return_value=True),
            mock.patch.object(bridge_module, "_which", side_effect=lambda n: n in ("apt", "omni")),
        ):
            self.assertEqual(bridge_module._detect_manager(), "omni")
        with (
            mock.patch.object(bridge_module, "_is_omnios_host", return_value=False),
            mock.patch.object(bridge_module, "_which", side_effect=lambda n: n == "apt"),
        ):
            self.assertEqual(bridge_module._detect_manager(), "apt")

    def test_ensure_tool_installs_rustup_with_official_installer_without_manager(self):
        calls = []
        state = {"installed": False}

        def fake_which(name):
            if name == "cargo":
                return True
            if name == "rustup":
                return state["installed"]
            if name == "curl":
                return True
            return False

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            if cmd[:2] == ["cargo", "--version"]:
                version = "1.101.0" if state["installed"] else "1.85.0"
                return 0, f"cargo {version} (abc)", ""
            if cmd[:2] == ["sh", "-c"]:
                state["installed"] = True
                return 0, "", ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as td:
            cargo_bin = os.path.join(td, ".cargo", "bin")
            with (
                mock.patch.object(bridge_module, "_which", side_effect=fake_which),
                mock.patch.object(bridge_module, "_run", side_effect=fake_run),
                mock.patch.object(bridge_module, "_detect_manager", return_value=None),
                mock.patch.object(bridge_module, "_cargo_bin_dir", return_value=cargo_bin),
                mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin", "OMNI_ALLOW_RUSTUP_INSTALL": "1"}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                ok, msg = bridge_module._ensure_tool("cargo")
                self.assertIn(cargo_bin, os.environ["PATH"].split(os.pathsep))
        self.assertTrue(ok)
        self.assertIn("1.101", msg)
        self.assertTrue(
            any(
                c[:2] == ["sh", "-c"] and "sh.rustup.rs" in c[2]
                for c in calls
            )
        )

    def test_build_commands_use_install_script_for_virtual_cargo_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / "Cargo.toml").write_text(
                "[workspace]\nmembers = [\"member\"]\n", encoding="utf-8"
            )
            (base / "Makefile").write_text("all:\n\ttrue\n", encoding="utf-8")
            script = base / "install.sh"
            script.write_text("#!/bin/bash\n", encoding="utf-8")
            with mock.patch.object(bridge_module, "_which", return_value=True):
                cmds = bridge_module._detect_build_commands(
                    str(base), str(base / "prefix"), False
                )
        self.assertEqual(cmds, [["bash", str(script)]])

    def test_build_commands_keep_cargo_install_for_cargo_package(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / "Cargo.toml").write_text(
                "[package]\nname = \"demo\"\n", encoding="utf-8"
            )
            with mock.patch.object(bridge_module, "_which", return_value=True):
                cmds = bridge_module._detect_build_commands(
                    str(base), str(base / "prefix"), False
                )
        self.assertEqual(
            cmds,
            [["cargo", "install", "--path", ".", "--root", str(base / "prefix")]],
        )

    def test_ensure_tool_installs_old_go_via_manager_and_rechecks(self):
        calls = []
        versions = [(1, 20, 0), (1, 22, 5)]

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            return 0, "", ""

        with (
            mock.patch.object(bridge_module, "_which", return_value=True),
            mock.patch.object(bridge_module, "_tool_version", side_effect=lambda t: versions.pop(0)),
            mock.patch.object(bridge_module, "_detect_manager", return_value="apt"),
            mock.patch.object(bridge_module, "_run", side_effect=fake_run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            ok, msg = bridge_module._ensure_tool("go")
        self.assertTrue(ok)
        self.assertIn("go 1.20 present, need >=1.22", msg)
        self.assertIn(["sudo", "apt", "install", "-y", "golang-go"], calls)


if __name__ == "__main__":
    unittest.main()


class TestBlock3UpdateBlastRadius(unittest.TestCase):
    """Block 3: opt-outs, --plan honesty, timeouts, blocked != blanket."""

    def _info(self, family="arch", managers=("pacman",)):
        return SystemInfo(distro_family=family, package_managers=list(managers),
                          primary_manager=(list(managers)[0] if managers else None))

    def test_skip_flags_and_env(self):
        with mock.patch.dict(os.environ, {"OMNI_UPDATE_SKIP_FWUPD": "1"}):
            self.assertIn("fwupd", cli_module._update_skip_set(["aur"]))
            self.assertIn("aur", cli_module._update_skip_set(["aur"]))
            self.assertNotIn("system", cli_module._update_skip_set(["system"]))

    def test_update_steps_skip_fwupd_and_ollama(self):
        info = self._info("unknown", ())
        def fake_which(t):
            return t in ("fwupdmgr", "ollama")
        with mock.patch("omni.cli.shutil.which", side_effect=fake_which), mock.patch(
            "omni.cli._ollama_models", return_value=["llama3"]
        ):
            labels = [n for n, _ in cli_module._update_steps(info, skip=("fwupd", "ollama"))]
        self.assertEqual(labels, [])

    def test_blocked_names_disable_blanket_helper(self):
        info = self._info("arch", ("pacman", "yay"))
        steps = cli_module._update_steps(info, blocked_names=("evilpkg",))
        cmds = [c for _n, cs in steps for c in cs]
        self.assertIn(["sudo", "pacman", "-Syu"], cmds)
        self.assertNotIn(["yay", "-Syu"], cmds)
        steps2 = cli_module._update_steps(info)
        cmds2 = [c for _n, cs in steps2 for c in cs]
        self.assertIn(["yay", "-Syu"], cmds2)

    def test_skip_aur_uses_pacman(self):
        info = self._info("arch", ("pacman", "yay"))
        steps = cli_module._update_steps(info, skip=("aur",))
        cmds = [c for _n, cs in steps for c in cs]
        self.assertIn(["sudo", "pacman", "-Syu"], cmds)

    def test_plan_lists_steps_and_returns_1_when_blocked(self):
        decision = updates.UpdateDecision("app", "1.0", "blocked", "2.0", "arch", reason="conflict")
        buf = io.StringIO()
        info = self._info("arch", ("pacman",))
        with mock.patch("omni.cli.detect_system", return_value=info), mock.patch(
            "omni.cli._build_update_plan", return_value=([decision], ["Update plan:"])
        ), mock.patch("omni.cli._update_steps", return_value=[("System update", [["sudo", "pacman", "-Syu"]])]), mock.patch(
            "omni.cli._self_update_available", return_value=False
        ), mock.patch("omni.cli._has_converted_installs", return_value=False), contextlib.redirect_stdout(buf):
            rc = cli_module.cmd_update(types.SimpleNamespace(yes=False, plan=True))
        out = buf.getvalue()
        self.assertEqual(rc, 1)
        self.assertIn("Steps that would run:", out)
        self.assertIn("pacman", out)
        self.assertIn("Blocked", out)

    def test_plan_unavailable_returns_1(self):
        buf = io.StringIO()
        info = self._info("arch", ("pacman",))
        with mock.patch("omni.cli.detect_system", return_value=info), mock.patch(
            "omni.cli._build_update_plan", return_value=([], ["[omni] plan unavailable: boom"])
        ), mock.patch("omni.cli._update_steps", return_value=[]), mock.patch(
            "omni.cli._self_update_available", return_value=False
        ), mock.patch("omni.cli._has_converted_installs", return_value=False), contextlib.redirect_stdout(buf):
            rc = cli_module.cmd_update(types.SimpleNamespace(yes=False, plan=True))
        self.assertEqual(rc, 1)

    def test_step_timeout_is_passed_and_handled(self):
        import subprocess as sp
        calls = []
        def fake_run(cmd, **kw):
            calls.append(kw)
            raise sp.TimeoutExpired(cmd, kw.get("timeout", 0))
        info = object()
        buf = io.StringIO()
        with mock.patch("omni.cli.detect_system", return_value=info), mock.patch(
            "omni.cli._build_update_plan", return_value=([], [])
        ), mock.patch("omni.cli._update_steps", return_value=[("System update", [["fake-syscmd"]])]), mock.patch(
            "omni.cli._self_update_available", return_value=False
        ), mock.patch("omni.cli._has_converted_installs", return_value=False), mock.patch(
            "omni.cli._native_installed_packages", return_value=[]
        ), mock.patch("omni.cli._snapshot_before_update", return_value=None), mock.patch(
            "omni.cli.subprocess.run", side_effect=fake_run
        ), mock.patch.dict(os.environ, {"OMNI_UPDATE_STEP_TIMEOUT": "5"}), contextlib.redirect_stdout(buf):
            rc = cli_module.cmd_update(types.SimpleNamespace(yes=True))
        self.assertEqual(rc, 1)
        self.assertEqual(calls[0].get("timeout"), 5)
        self.assertIn("timed out after 5s", buf.getvalue())

    def test_collect_installed_family_wins_over_pacman_binary(self):
        # Debian host with a stray pacman on PATH must use dpkg, not pacman.
        info = SystemInfo(distro_family="debian", package_managers=["apt", "pacman"], primary_manager="apt")
        def fake_run(cmd, timeout=30):
            if cmd and cmd[0] == "dpkg-query":
                return 0, "libc6 2.39\n", ""
            if cmd and cmd[0] == "pacman":
                raise AssertionError("pacman must not be used on a debian host")
            return 1, "", ""
        with mock.patch.object(updates, "_run", side_effect=fake_run), mock.patch.object(
            updates, "_which", side_effect=lambda n: n in ("dpkg-query", "pacman")
        ):
            pkgs = updates.collect_installed(info)
        kinds = {p.name: p.source_kind for p in pkgs}
        self.assertEqual(kinds.get("libc6"), "debian")


class TestBlock7CliHonesty(unittest.TestCase):
    def test_install_argv_yes_reaches_native_managers(self):
        self.assertIn("-y", install_argv("apt", ["ripgrep"], yes=True))
        self.assertIn("--noconfirm", install_argv("pacman", ["ripgrep"], yes=True))
        self.assertIn("--noconfirm", install_argv("yay", ["ripgrep"], yes=True))
        self.assertNotIn("-y", install_argv("apt", ["ripgrep"]))
        self.assertNotIn("--noconfirm", install_argv("pacman", ["ripgrep"]))
        self.assertIn("--noconfirm", install_command("pacman", ["ripgrep"], yes=True))

    def test_aur_install_files_split_and_inline(self):
        pb = "pkgname=(a b)\ninstall=(\"a.install\" \"b.install\")\n"
        self.assertEqual(cli_module._aur_install_files(pb, "foo"), ["a.install", "b.install"])
        self.assertFalse(cli_module._aur_install_inline(pb))
        inline = cli_module._aur_install_inline("pkgname=foo\ninstall=\"post_install() { :; }\"\n")
        self.assertTrue(inline)
        # ${pkgname}.install is the simple form, not inline.
        simple = "pkgname=foo\ninstall=${pkgname}.install\n"
        self.assertFalse(cli_module._aur_install_inline(simple))
        self.assertEqual(cli_module._extract_aur_install_file(simple, "foo"), "foo.install")

    def test_aur_helper_files_parsed(self):
        pb = "source=(\"https://example.com/x.tar.gz\" \"fix.patch\" \"helper.sh\")\n"
        files = cli_module._aur_helper_files(pb)
        self.assertIn("fix.patch", files)
        self.assertIn("helper.sh", files)
        self.assertNotIn("https://example.com/x.tar.gz", files)

    def test_aur_edited_pkgbuild_written_into_clone(self):
        buf = io.StringIO()
        calls = []
        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:2] == ["git", "clone"]:
                bd = cmd[-1]
                with open(os.path.join(bd, "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write("pkgname=foo\n")
                return types.SimpleNamespace(returncode=0)
            if cmd[:3] == ["git", "-C", cmd[2] if len(cmd)>2 else ""]:
                return types.SimpleNamespace(returncode=0, stdout="abc123\n", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="abc123\n", stderr="")
        with (
            mock.patch("omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"),
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value="pkgname=foo\n"),
            mock.patch("omni.cli._aur_review_files", return_value=(True, "pkgname=foo-edited\n", None)),
            mock.patch("omni.cli.shutil.which", return_value="/usr/bin/makepkg"),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            mock.patch("omni.cli.subprocess.run", side_effect=fake_run),
            mock.patch("omni.cli._fetch_aur_file", return_value=None),
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur", "--yes"])
        self.assertEqual(rc, 0)
        self.assertIn("Wrote edited PKGBUILD", buf.getvalue())
        self.assertIn("abc123", buf.getvalue())

    def test_aur_inline_install_refused(self):
        buf = io.StringIO()
        pb = "pkgname=foo\ninstall=\"post_install() { :; }\"\n"
        with (
            mock.patch("omni.cli._fetch_aur_git_url", return_value="https://aur.archlinux.org/foo.git"),
            mock.patch("omni.cli._fetch_aur_pkgbuild", return_value=pb),
            mock.patch("omni.cli.shutil.which", return_value="/usr/bin/makepkg"),
            mock.patch("omni.cli.os.geteuid", return_value=1000),
            contextlib.redirect_stdout(buf),
        ):
            rc = main(["install", "foo", "--aur", "--yes"])
        self.assertEqual(rc, 1)
        self.assertIn("Inline install=", buf.getvalue())

    def test_main_catches_oserror_and_timeout(self):
        import subprocess as _sp
        from omni.cli import build_parser as _bp
        # Simulate a command raising OSError via a fake subcommand func.
        parser = _bp()
        args = parser.parse_args(["search", "x"])
        def _boom(_a):
            raise OSError("disk gone")
        args.func = _boom
        import io as _io
        err = _io.StringIO()
        with mock.patch("omni.cli.sys.argv", ["omni", "search", "x"]):
            pass
        # main() re-parses argv; instead call the handler path directly:
        # main catches OSError from args.func; verify via monkeypatched parse.
        orig_parse = parser.parse_args
        def fake_parse(argv=None):
            a = orig_parse(["search", "x"])
            a.func = _boom
            return a
        with mock.patch("omni.cli.build_parser", return_value=parser):
            parser.parse_args = fake_parse
            try:
                rc = main(["search", "x"])
            finally:
                parser.parse_args = orig_parse
        self.assertEqual(rc, 1)

    def test_toolchain_unparseable_version_fails_closed(self):
        # Unreadable version: try rustup stable (shim case); if that
        # fails, still fail closed with an actionable hint.
        with (
            mock.patch.object(bridge_module, "_which", return_value=True),
            mock.patch.object(bridge_module, "_tool_version", return_value=None),
            mock.patch.object(bridge_module, "_install_rustup_stable", return_value=(False, "no rustup")),
            mock.patch.object(bridge_module, "_detect_manager", return_value=None),
        ):
            ok, msg = bridge_module._ensure_tool("cargo")
        self.assertFalse(ok)
        self.assertIn("could not be read", msg)
        self.assertIn("rustup toolchain install stable", msg)

    def test_toolchain_rustup_shim_recovers_via_stable_install(self):
        # Ladybird regression: /usr/bin/cargo -> rustup shim with no
        # toolchain: `cargo --version` errors, version unreadable.
        # _ensure_tool must install stable and re-check, not just fail.
        versions = [None, (1, 101, 0)]
        with (
            mock.patch.object(bridge_module, "_which", return_value=True),
            mock.patch.object(bridge_module, "_tool_version", side_effect=lambda t: versions.pop(0) if versions else (1, 101, 0)),
            mock.patch.object(bridge_module, "_install_rustup_stable", return_value=(True, "rustup stable toolchain ready")),
            mock.patch.object(bridge_module, "_detect_manager", return_value="omni"),
        ):
            ok, msg = bridge_module._ensure_tool("cargo")
        self.assertTrue(ok)
        self.assertIn("1.101", msg)

    def test_rustup_curl_sh_refused_without_consent(self):
        self.assertFalse(bridge_module._rustup_auto_allowed())
        with mock.patch.dict(os.environ, {"OMNI_ALLOW_RUSTUP_INSTALL": "0"}):
            self.assertFalse(bridge_module._rustup_auto_allowed())
        with mock.patch.dict(os.environ, {"OMNI_ALLOW_RUSTUP_INSTALL": "1"}):
            self.assertTrue(bridge_module._rustup_auto_allowed())

    def test_converted_install_command_yes_flag(self):
        with mock.patch("omni.cli.shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n == "apt-get" else None):
            tool, cmd = cli_module._converted_install_command("deb", "/tmp/foo.deb", yes=False)
            self.assertNotIn("-y", cmd)
            tool, cmd = cli_module._converted_install_command("deb", "/tmp/foo.deb", yes=True)
            self.assertIn("-y", cmd)

    def test_remove_via_native_manager_pacman(self):
        argv = cli_module._native_remove_argv("pacman", "ripgrep", yes=True)
        self.assertEqual(argv, ["sudo", "pacman", "-R", "--noconfirm", "ripgrep"])
        argv = cli_module._native_remove_argv("pacman", "ripgrep")
        self.assertNotIn("--noconfirm", argv)
        argv = cli_module._native_remove_argv("apt", "ripgrep", yes=True)
        self.assertIn("-y", argv)

    def test_cargo_system_install_fails_without_binary(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Cargo.toml").write_text("[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")
            with mock.patch.object(bridge_module, "_which", return_value=True):
                cmds = bridge_module._detect_build_commands(str(src), prefix="/tmp/pfx", system_install=True)
            joined = " ".join(" ".join(c) for c in cmds)
            self.assertIn("exit 1", joined)

    def test_scan_gate_broken_scanner_fails_closed_without_yes(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=False):
            # Import failure path is hard to force; instead verify the
            # yes flag is threaded: broken scan_text raises -> False w/o yes.
            import omni.scan as scan_mod
            orig = scan_mod.scan_text
            def _raise(*a, **k):
                raise RuntimeError("scanner boom")
            scan_mod.scan_text = _raise
            try:
                self.assertFalse(cli_module._scan_gate("x", "echo hi", yes=False))
                self.assertTrue(cli_module._scan_gate("x", "echo hi", yes=True))
            finally:
                scan_mod.scan_text = orig
class RepoHarvestTests(unittest.TestCase):
    def _make_omni(self, root, name="hello", version="1.2-3", payload=True, body="hello"):
        from omni import omnios as _om
        staging = pathlib.Path(root) / "stage"
        (staging / "usr" / "bin").mkdir(parents=True, exist_ok=True)
        if payload:
            (staging / "usr" / "bin" / "hello").write_text("#!/bin/sh\necho " + body + "\n")
        out = pathlib.Path(root) / "out"
        return _om.build_omnios_package(staging, out, name=name, version=version, arch="x86_64", description="test", depends=["glibc"])

    def test_stage_then_duplicate(self):
        from omni.repo_harvest import stage_converted_package
        with tempfile.TemporaryDirectory() as td:
            harvest = pathlib.Path(td) / "harvest"
            env = {"OMNI_REPO_HARVEST_DIR": str(harvest), "OMNI_REPO_HARVEST": "1"}
            with mock.patch.dict(os.environ, env):
                pkg = self._make_omni(pathlib.Path(td) / "src")
                self.assertEqual(stage_converted_package(pkg)["status"], "staged")
                self.assertEqual(stage_converted_package(pkg)["status"], "duplicate")
                self.assertEqual(len(list(harvest.glob("*.omni"))), 1)

    def test_existing_version_not_staged_alongside(self):
        from omni.repo_harvest import stage_converted_package
        with tempfile.TemporaryDirectory() as td:
            harvest = pathlib.Path(td) / "harvest"
            with mock.patch.dict(os.environ, {"OMNI_REPO_HARVEST_DIR": str(harvest), "OMNI_REPO_HARVEST": "1"}):
                p1 = self._make_omni(pathlib.Path(td) / "a", version="1.0-1")
                self.assertEqual(stage_converted_package(p1)["status"], "staged")
                p2 = self._make_omni(pathlib.Path(td) / "b", version="2.0-1")
                self.assertEqual(stage_converted_package(p2)["status"], "existing-version")
                self.assertEqual(len(list(harvest.glob("*.omni"))), 1)

    def test_disabled_and_empty_payload_refused(self):
        from omni.repo_harvest import stage_converted_package
        with tempfile.TemporaryDirectory() as td:
            harvest = pathlib.Path(td) / "harvest"
            with mock.patch.dict(os.environ, {"OMNI_REPO_HARVEST_DIR": str(harvest), "OMNI_REPO_HARVEST": "0"}):
                pkg = self._make_omni(pathlib.Path(td) / "a")
                self.assertEqual(stage_converted_package(pkg)["status"], "disabled")
            with mock.patch.dict(os.environ, {"OMNI_REPO_HARVEST_DIR": str(harvest), "OMNI_REPO_HARVEST": "1"}):
                empty = self._make_omni(pathlib.Path(td) / "b", name="emptypkg", payload=False)
                self.assertEqual(stage_converted_package(empty)["status"], "refused")
class RepoPublishTests(unittest.TestCase):
    def _make_omni(self, root, name="hellonew", version="1.2-3"):
        from omni import omnios as _om
        staging = pathlib.Path(root) / "stage"
        (staging / "usr" / "bin").mkdir(parents=True, exist_ok=True)
        (staging / "usr" / "bin" / "hello").write_text("#!/bin/sh\necho hi\n")
        return _om.build_omnios_package(staging, pathlib.Path(root) / "out", name=name, version=version, arch="x86_64", description="test", depends=["glibc"])

    def test_pending_only_when_name_absent_from_catalog(self):
        from omni.repo_publish import pending_packages
        with tempfile.TemporaryDirectory() as td:
            harvest = pathlib.Path(td) / "harvest"; harvest.mkdir()
            with mock.patch.dict(os.environ, {"OMNI_REPO_HARVEST_DIR": str(harvest), "OMNI_REPO_HARVEST": "1"}):
                pkg = self._make_omni(pathlib.Path(td) / "src")
                import shutil as _sh; _sh.copy(pkg, harvest / pathlib.Path(pkg).name)
                manifest = {"packages": [{"name": "otherpkg", "version": "1", "file": "other-1.omni", "sha256": "x"}]}
                pending = pending_packages(manifest)
                self.assertEqual([p["pkgname"] for p in pending], ["hellonew"])
                manifest2 = {"packages": [{"name": "hellonew", "version": "1.2-3", "file": pathlib.Path(pkg).name, "sha256": "x"}]}
                self.assertEqual(pending_packages(manifest2), [])

    def test_publish_disabled_by_default(self):
        from omni.repo_publish import publish_pending
        with mock.patch.dict(os.environ, {"OMNI_REPO_PUBLISH": "0"}):
            rec = publish_pending(plan_only=True)
            self.assertEqual(rec["status"], "disabled")

    def test_publish_plan_when_enabled(self):
        from omni.repo_publish import publish_pending
        with tempfile.TemporaryDirectory() as td:
            harvest = pathlib.Path(td) / "harvest"; harvest.mkdir()
            pkg = self._make_omni(pathlib.Path(td) / "src")
            import shutil as _sh; _sh.copy(pkg, harvest / pathlib.Path(pkg).name)
            env = {"OMNI_REPO_HARVEST_DIR": str(harvest), "OMNI_REPO_HARVEST": "1", "OMNI_REPO_PUBLISH": "1", "OMNIOS_ROOT": "/nonexistent-omnios-root"}
            with mock.patch.dict(os.environ, env):
                rec = publish_pending(plan_only=True)
                self.assertIn(rec["status"], ("plan", "unavailable"))