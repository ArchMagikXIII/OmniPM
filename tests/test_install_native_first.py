import contextlib
import io
import json
import types
import unittest
from unittest import mock

from omni import cli
from omni.cli import build_parser, cmd_install
from omni.detect import SystemInfo
from omni.translate import ResolvedPackage


def _arch_info():
    return SystemInfo(
        distro_family="arch",
        package_managers=["pacman", "yay"],
        primary_manager="pacman",
    )


def _deb_info():
    return SystemInfo(
        distro_family="debian",
        package_managers=["apt"],
        primary_manager="apt",
    )


def _mapping_res(target_family="arch", name="foo", repology_project=None):
    return ResolvedPackage(
        query=name,
        source_family=None,
        target_family=target_family,
        canonical=name,
        target_names=[name],
        source="mappings",
        confidence="high",
        profile="default",
        repology_project=repology_project,
    )


class TestNativeFirstInstall(unittest.TestCase):
    def test_native_package_installs_before_conversion(self):
        args = build_parser().parse_args(["install", "ripgrep", "--yes"])
        info = _arch_info()

        def fake_info(name, manager):
            if name == "ripgrep":
                return {"name": name, "exists": True, "repo": "extra", "manager": "pacman"}
            return {"name": name, "exists": False, "repo": None, "manager": manager}

        with (
            mock.patch.object(cli, "detect_system", return_value=info),
            mock.patch.object(cli, "local_package_info", side_effect=fake_info),
            mock.patch.object(cli, "local_package_exists", side_effect=lambda n, m: n == "ripgrep"),
            mock.patch.object(cli, "search_native", return_value=[]),
            mock.patch.object(cli, "subprocess") as subprocess_mod,
            mock.patch.object(cli, "_record_installed_origins"),
            mock.patch.object(cli, "_fetch_and_convert_deb") as conv_deb,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            subprocess_mod.run.return_value = types.SimpleNamespace(returncode=0)
            rc = cmd_install(args)

        self.assertEqual(rc, 0)
        conv_deb.assert_not_called()
        called = [c.args[0] for c in subprocess_mod.run.call_args_list]
        self.assertIn(["sudo", "pacman", "-S", "--noconfirm", "ripgrep"], called)  # Block 7: -y reaches pacman

    def test_mapping_missing_from_native_repo_falls_back_to_conversion(self):
        args = build_parser().parse_args(["install", "foo", "--yes"])
        info = _arch_info()
        res = _mapping_res()
        with (
            mock.patch.object(cli, "detect_system", return_value=info),
            mock.patch.object(cli, "_fast_local_resolve", return_value=None),
            mock.patch.object(cli, "resolve_package", return_value=res),
            mock.patch.object(
                cli, "local_package_info", return_value={"exists": False, "repo": None}
            ),
            mock.patch.object(cli, "_fetch_and_convert_deb", return_value=0) as conv_deb,
            mock.patch.object(cli, "_fetch_and_convert_rpm") as conv_rpm,
            mock.patch.object(cli, "_fetch_and_convert_xbps") as conv_xbps,
            mock.patch.object(cli, "subprocess") as subprocess_mod,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = cmd_install(args)

        self.assertEqual(rc, 0)
        conv_deb.assert_called_once()
        conv_rpm.assert_not_called()
        conv_xbps.assert_not_called()
        subprocess_mod.run.assert_not_called()

    def test_missing_native_on_debian_falls_back_to_source_build(self):
        args = build_parser().parse_args(["install", "foo", "--yes", "--dry-run"])
        info = _deb_info()
        res = _mapping_res(target_family="debian")
        plan = types.SimpleNamespace(
            ok=True,
            source_url="https://example.invalid/foo.git",
            build_dir="/tmp/foo",
            install_prefix="/home/user/.local",
            steps=["git clone"],
            error=None,
        )
        with (
            mock.patch.object(cli, "detect_system", return_value=info),
            mock.patch.object(cli, "_fast_local_resolve", return_value=None),
            mock.patch.object(cli, "resolve_package", return_value=res),
            mock.patch.object(
                cli, "local_package_info", return_value={"exists": False, "repo": None}
            ),
            mock.patch(
                "omni.convert.fetch_arch_package_by_name", return_value=None
            ) as fetch_arch,
            mock.patch("omni.bridge.build_from_source", return_value=plan) as build,
            mock.patch.object(cli, "subprocess") as subprocess_mod,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = cmd_install(args)

        self.assertEqual(rc, 0)
        fetch_arch.assert_called_once()
        build.assert_called_once()
        self.assertFalse(build.call_args.kwargs.get("execute", False))
        subprocess_mod.run.assert_not_called()

    def test_missing_native_on_debian_tries_arch_package_conversion(self):
        args = build_parser().parse_args(["install", "luciole", "--yes"])
        info = _deb_info()
        res = _mapping_res(target_family="debian", name="luciole")
        with (
            mock.patch.object(cli, "detect_system", return_value=info),
            mock.patch.object(cli, "_fast_local_resolve", return_value=None),
            mock.patch.object(cli, "resolve_package", return_value=res),
            mock.patch.object(
                cli, "local_package_info", return_value={"exists": False, "repo": None}
            ),
            mock.patch(
                "omni.convert.fetch_arch_package_by_name",
                return_value=("/tmp/luciole.pkg.tar.zst", "https://example.invalid/luciole.pkg.tar.zst", "luciole"),
            ) as fetch_arch,
            mock.patch.object(cli, "_convert_arch_input", return_value=0) as convert,
            mock.patch("omni.bridge.build_from_source") as build,
            mock.patch.object(cli, "subprocess") as subprocess_mod,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = cmd_install(args)

        self.assertEqual(rc, 0)
        fetch_arch.assert_called_once()
        convert.assert_called_once()
        self.assertEqual(convert.call_args.kwargs["target"], "deb")
        self.assertTrue(convert.call_args.kwargs["install"])
        build.assert_not_called()
        subprocess_mod.run.assert_not_called()

    def test_json_marks_missing_native_package_not_executable(self):
        args = build_parser().parse_args(["install", "foo", "--json"])
        info = _arch_info()
        res = _mapping_res()
        buf = io.StringIO()
        with (
            mock.patch.object(cli, "detect_system", return_value=info),
            mock.patch.object(cli, "resolve_package", return_value=res),
            mock.patch.object(cli, "_fast_local_resolve", return_value=None),
            mock.patch.object(
                cli, "local_package_info", return_value={"exists": False, "repo": None}
            ),
            contextlib.redirect_stdout(buf),
        ):
            rc = cmd_install(args)

        data = json.loads(buf.getvalue())
        self.assertEqual(rc, 2)
        self.assertFalse(data["executable"])
        self.assertFalse(data["native_repo_found"])
        self.assertIsNone(data["install_command"])


if __name__ == "__main__":
    unittest.main()
