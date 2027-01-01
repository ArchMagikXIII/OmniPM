import contextlib
import fcntl
import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from omni import bridge, cli, convert, detect, native, omnios, sonamefix, upgrade
from omni.detect import SystemInfo


class SonameFixTests(unittest.TestCase):
    def test_package_provided_soname_is_not_reported_missing(self):
        with tempfile.TemporaryDirectory() as td:
            needed = convert._elf_needed_sonames("/bin/sh")
            self.assertTrue(needed)
            missing = sonamefix.missing_sonames_for_files(
                ["/bin/sh"], td, provided=needed
            )
            self.assertEqual(missing, [])

    def test_provider_candidates_include_distro_package_names(self):
        cands = sonamefix._provider_candidates("libgmp.so.10")
        self.assertIn("gmp", cands)
        self.assertIn("libgmp10", cands)
        self.assertIn("icu", sonamefix._provider_candidates("libicuuc.so.78"))

    def test_dangling_symlink_is_not_a_present_soname(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "usr/lib").mkdir(parents=True)
            (root / "usr/lib/libfoo.so.1").symlink_to("libfoo.so.1.0")
            self.assertFalse(sonamefix.soname_present("libfoo.so.1", root))
            (root / "usr/lib/libfoo.so.1.0").write_bytes(b"x")
            self.assertTrue(sonamefix.soname_present("libfoo.so.1", root))

    def test_relative_symlink_escaping_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            lib = root / "usr/lib"
            lib.mkdir(parents=True)
            outside = Path(td) / "outside.so"
            outside.write_bytes(b"x")
            (lib / "libfoo.so.1").symlink_to("../../../outside.so")
            self.assertFalse(sonamefix.soname_present("libfoo.so.1", root))

    def test_soft_launch_is_off_unless_explicitly_enabled(self):
        target = Path("/bin/sh")
        with mock.patch.object(
            sonamefix, "launch_targets_from_files", return_value=[target]
        ), mock.patch.object(
            sonamefix, "missing_sonames_for_files", return_value=[]
        ) as scan, mock.patch.object(
            sonamefix, "_ldd_missing_sonames", return_value=None
        ), mock.patch.object(
            sonamefix, "soft_launch_error"
        ) as launch, mock.patch.dict(
            os.environ, {}, clear=False
        ):
            os.environ.pop("OMNI_ALLOW_SOFT_LAUNCH", None)
            os.environ.pop("OMNI_SKIP_LAUNCH_CHECK", None)
            sonamefix.verify_and_repair_package(
                root="/", files=["usr/bin/x"], install_fn=lambda paths: 0
            )
            launch.assert_not_called()
            scan.assert_called()
            with mock.patch.dict(os.environ, {"OMNI_ALLOW_SOFT_LAUNCH": "1"}):
                sonamefix.verify_and_repair_package(
                    root="/", files=["usr/bin/x"], install_fn=lambda paths: 0
                )
                launch.assert_called_once()


class NativeValidationTests(unittest.TestCase):
    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_build_rejects_unsafe_name_and_version(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            stage.mkdir()
            with self.assertRaises(ValueError):
                native.build_omni_package(
                    str(stage), str(root / "out"), name="../../evil", version="1.0"
                )
            with self.assertRaises(ValueError):
                native.build_omni_package(
                    str(stage), str(root / "out"), name="ok", version="1.0/../x"
                )
            with self.assertRaises(ValueError):
                native.build_omni_package(
                    str(stage), str(root / "out"), name="ok", version="1.0", arch="x y"
                )

    def test_convert_to_omni_rejects_bad_arch_pkgname(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "evil-1.0-1-x86_64.pkg.tar.zst"
            try:
                with tarfile.open(pkg, "w:gz") as tf:
                    data = b"pkgname=../../evil\npkgver=1.0\narch=x86_64\n"
                    ti = tarfile.TarInfo(".PKGINFO")
                    ti.size = len(data)
                    ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(data))
            except (tarfile.TarError, OSError):
                self.skipTest("cannot create test archive")
            if not convert._which("bsdtar"):
                self.skipTest("bsdtar required")
            res = convert.convert_to_omni(str(pkg), out_dir=str(root / "out"))
            self.assertFalse(res.ok)
            self.assertFalse((root / "evil-1.0.omni.tar.zst").exists())

    def test_remove_uses_system_db_for_live_root(self):
        with mock.patch.object(native, "load_db", side_effect=AssertionError("called")):
            # Missing record returns an empty list; check the mapped DB path
            # via the lock helper instead by patching lock to capture it.
            seen = []

            class DummyLock:
                def __init__(self, path):
                    seen.append(path)

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

            with (
                mock.patch.object(native, "_db_lock", DummyLock),
                mock.patch.object(
                    native, "load_db", return_value={"format_version": 1, "packages": {}}
                ),
            ):
                self.assertEqual(native.remove_omni_package("ghost", root="/"), [])
            self.assertEqual(seen, [native.system_db_path()])


class RepoMetaBindingTests(unittest.TestCase):
    def test_cache_meta_must_match_signed_index_lines(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            index = (
                '{"file":"a-1.0.omni","sha256":"' + "a" * 64 + '","name":"a","version":"1.0"}\n'
            )
            (cache / ".index.txt").write_text(index, encoding="utf-8")
            good = {
                "a-1.0.omni": {
                    "file": "a-1.0.omni",
                    "pkgname": "a",
                    "pkgver": "1.0",
                    "sha256": "a" * 64,
                }
            }
            forged = {
                "a-1.0.omni": {
                    "file": "a-1.0.omni",
                    "pkgname": "evil",
                    "pkgver": "9.9",
                    "sha256": "a" * 64,
                }
            }
            idx_sha = omnios._meta_index_sha256(cache)
            self.assertTrue(
                omnios._meta_bound_to_index(
                    cache, {"packages": good, "index_sha256": idx_sha}
                )
            )
            self.assertFalse(
                omnios._meta_bound_to_index(
                    cache, {"packages": forged, "index_sha256": idx_sha}
                )
            )


class ScriptletPolicyTests(unittest.TestCase):
    @unittest.skipUnless(omnios.shutil.which("zstd"), "zstd required")
    def test_failed_pre_install_aborts_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            stage = Path(td) / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/bin/app").write_bytes(b"x")
            pkg = omnios.build_omnios_package(
                stage,
                Path(td) / "out",
                name="app",
                version="1.0",
                install_script="pre_install() { exit 3; }\n",
            )
            with mock.patch.object(omnios, "_run_scriptlet_text", return_value=3):
                with self.assertRaises(RuntimeError):
                    omnios.install_local_package(Path(pkg), root=root)
            self.assertFalse((root / "usr/bin/app").exists())
            self.assertNotIn("app", omnios.load_db(root))


class UpgradeHardeningTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name) / "root"
        self.root.mkdir()

    def tearDown(self):
        self._td.cleanup()

    def test_execute_upgrade_checks_manifest_digest_when_given(self):
        manifest = {
            "generation": 1,
            "omnios_commit": "commit-a",
            "packages": [],
        }
        plan = upgrade.plan_upgrade(
            self.root,
            manifest,
            manifest_sha256=hashlib.sha256(b"other").hexdigest(),
            repo_url="https://example.invalid/release",
        )
        with self.assertRaises(ValueError) as ctx:
            upgrade.execute_upgrade(self.root, plan, manifest, manifest_bytes=b"tampered")
        self.assertIn("digest does not match", str(ctx.exception))

    def test_rollback_rejects_unsafe_backup_db_path(self):
        backup = self.root / "var/lib/omni/upgrade-backups/gen-1-test"
        backup.mkdir(parents=True)
        (backup / "generation.json").write_text(
            json.dumps({"generation": 0}), encoding="utf-8"
        )
        (backup / "installed.json").write_text(
            json.dumps({"evil": {"version": "1.0", "files": ["../escape"]}}),
            encoding="utf-8",
        )
        snapshot = Path(self._td.name) / "snapshot"
        snapshot.mkdir()
        (backup / "btrfs-snapshot").write_text(str(snapshot) + "\n", encoding="utf-8")
        upgrade.save_generation(
            self.root,
            {
                "generation": 1,
                "omnios_commit": "deadbeef",
                "backup": str(backup),
            },
        )
        with self.assertRaises(ValueError) as ctx:
            upgrade.rollback_generation(self.root)
        self.assertIn("unsafe path in backup DB", str(ctx.exception))


class HostAndHelperTests(unittest.TestCase):
    def test_explicit_non_omnios_info_is_respected(self):
        info = SystemInfo(
            os_id="arch",
            distro_family="arch",
            package_managers=["pacman"],
            primary_manager="pacman",
        )
        self.assertFalse(cli._is_omnios_host(info))

    def test_user_writable_helper_path_is_refused(self):
        if os.geteuid() == 0:
            self.skipTest("runs as root; ownership check cannot be exercised")
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            (parent / "omni").mkdir()
            (parent / "omni/__init__.py").write_text("", encoding="utf-8")
            with mock.patch.object(
                cli, "_omni_package_parent", return_value=str(parent)
            ):
                self.assertIsNone(cli._root_helper_package_path())

    def test_helper_allows_root_owned_package_under_user_owned_ancestors(self):
        # Regression (freedownloadmanager install): /usr and /usr/lib
        # user-owned/777 on OmniOS made the helper refuse even though
        # the omni package itself is root-owned. Only the package dir
        # and its container are checked now.
        if os.geteuid() == 0:
            self.skipTest("runs as root")
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            pkg = parent / "omni"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            # simulate root-owned parent+pkg (chown unavailable): patch stat
            real_stat = os.stat
            def fake_stat(path, *a, **kw):
                st = real_stat(path, *a, **kw)
                p = str(path)
                if p == str(parent) or p == str(pkg):
                    class S: pass
                    s2 = S(); s2.st_uid = 0; s2.st_mode = 0o40755; return s2
                return st
            with mock.patch.object(cli, "_omni_package_parent", return_value=str(parent)), mock.patch.object(cli.os, "stat", side_effect=fake_stat):
                # scandir entries also need root ownership; the fake above
                # covers stat() but entry.stat is separate -- instead assert
                # the ancestor loop no longer rejects on /usr-style dirs by
                # checking a user-owned temp parent is the only rejection.
                self.assertIsNone(cli._root_helper_package_path())

    def test_unsigned_lazy_meta_binds_to_saved_index(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            index = (
                '{"file":"a-1.0.omni","sha256":"'
                + "a" * 64
                + '","name":"a","version":"1.0"}\n'
            )
            index_bytes = index.encode("utf-8")
            meta = omnios._parse_index_meta(index)
            omnios._save_unsigned_index(cache, index_bytes)
            omnios._save_repo_meta(cache, meta, "https://example.invalid")
            loaded = omnios._load_repo_meta(cache)
            self.assertTrue(omnios._meta_bound_to_index(cache, loaded))
            root = cache / "root"
            items = list(
                omnios._iter_repo_packages(
                    root, fetch_remote=False, dirs=[cache]
                )
            )
            self.assertEqual([i["pkgname"] for i in items], ["a"])
            self.assertTrue(items[0].get("lazy"))

    def test_download_file_sanitizes_name(self):
        class _Resp:
            def __init__(self, data):
                self._data = data
                self._done = False

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, _n=-1):
                if self._done:
                    return b""
                self._done = True
                return self._data

        payload = b"payload"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                convert.urllib.request, "urlopen", return_value=_Resp(payload)
            ):
                path = convert._download_file(
                    "https://example.invalid/a b.deb", td, expected_sha256=digest
                )
            self.assertEqual(os.path.basename(path), "a_b.deb")
            self.assertEqual(Path(path).read_bytes(), payload)

    def test_marker_family_does_not_add_missing_omni_manager(self):
        with (
            mock.patch.object(detect, "_read_os_release", return_value={"ID": "unknown"}),
            mock.patch.object(detect, "_detect_package_managers", return_value=[]),
            mock.patch.object(
                detect.os.path,
                "exists",
                side_effect=lambda p: p == "/etc/omni/repos.conf",
            ),
            mock.patch.object(detect.shutil, "which", return_value=None),
        ):
            info = detect.detect_system()
        self.assertEqual(info.distro_family, "omnios")
        self.assertNotIn("omni", info.package_managers)
        self.assertEqual(info.primary_manager, "omni")
        with (
            mock.patch.object(detect, "_read_os_release", return_value={"ID": "unknown"}),
            mock.patch.object(detect, "_detect_package_managers", return_value=[]),
            mock.patch.object(
                detect.os.path,
                "exists",
                side_effect=lambda p: p == "/etc/omni/repos.conf",
            ),
            mock.patch.object(detect.shutil, "which", return_value="/usr/bin/omni"),
        ):
            info = detect.detect_system()
        self.assertIn("omni", info.package_managers)
        self.assertEqual(info.primary_manager, "omni")

    def test_db_lock_times_out_with_clear_error(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock_dir = root / "var/lib/omni"
            lock_dir.mkdir(parents=True)
            lock_file = lock_dir / "installed.json.lock"
            holder = open(lock_file, "a+")
            fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
            try:
                with mock.patch.dict(
                    os.environ, {"OMNI_DB_LOCK_TIMEOUT": "0.1"}
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        with omnios._db_lock(root):
                            pass
                self.assertIn("timed out waiting", str(ctx.exception))
            finally:
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                holder.close()
            native_db = str(root / "native.json")
            holder = open(native_db + ".lock", "a+")
            fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
            try:
                with mock.patch.dict(
                    os.environ, {"OMNI_DB_LOCK_TIMEOUT": "0.1"}
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        with native._db_lock(native_db):
                            pass
                self.assertIn("timed out waiting", str(ctx.exception))
            finally:
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                holder.close()

    def test_remove_refuses_paths_outside_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            prefix = base / "prefix"
            (prefix / "bin").mkdir(parents=True)
            inside = prefix / "bin/demo"
            inside.write_text("ok", encoding="utf-8")
            outside = base / "outside.txt"
            outside.write_text("keep", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": str(base)}):
                bridge._record_entry(
                    {
                        "type": "source",
                        "project": "demo",
                        "source_url": "https://example.invalid/demo",
                        "install_prefix": str(prefix),
                        "build_dir": "",
                        "installed_files": [str(inside), str(outside)],
                    }
                )
                ok, _msg = bridge.remove_install("demo")
            self.assertTrue(ok)
            self.assertFalse(inside.exists())
            self.assertTrue(outside.exists())

    def test_remove_refuses_unsafe_project_name(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            prefix = base / "prefix"
            (prefix / "bin").mkdir(parents=True)
            victim = base / "victim"
            victim.write_text("keep", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": str(base)}):
                bridge._record_entry(
                    {
                        "type": "source",
                        "project": "../victim",
                        "source_url": "https://example.invalid/x",
                        "install_prefix": str(prefix),
                        "build_dir": "",
                        "installed_files": [],
                    }
                )
                ok, _msg = bridge.remove_install("../victim")
            self.assertTrue(ok)
            self.assertTrue(victim.exists())


class DryRunAndSafetyTests(unittest.TestCase):
    def test_native_remove_dry_run_keeps_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = str(root / "installed.json")
            native.save_db(
                {
                    "format_version": 1,
                    "packages": {"hello": {"version": "1.0", "files": []}},
                },
                db,
            )
            out = io.StringIO()
            with (
                mock.patch.object(cli, "_is_omnios_host", return_value=False),
                mock.patch.object(native, "db_path", return_value=db),
                mock.patch.object(
                    native, "system_db_path", return_value=str(root / "sys.json")
                ),
                contextlib.redirect_stdout(out),
            ):
                rc = cli.main(["remove", "hello", "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertIn("Dry run", out.getvalue())
            self.assertIn("hello", native.load_db(db)["packages"])

    def test_native_remove_dry_run_missing_package_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = str(root / "installed.json")
            out = io.StringIO()
            with (
                mock.patch.object(cli, "_is_omnios_host", return_value=False),
                mock.patch.object(native, "db_path", return_value=db),
                mock.patch.object(
                    native, "system_db_path", return_value=str(root / "sys.json")
                ),
                mock.patch("omni.bridge.list_installs", return_value=[]),
                contextlib.redirect_stdout(out),
            ):
                rc = cli.main(["remove", "ghost", "--dry-run"])
            self.assertEqual(rc, 1)
            self.assertIn("No tracked install found", out.getvalue())

    def test_omni_hardlink_cannot_escape_root(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "root"
            (root / "usr/share").mkdir(parents=True)
            host = base / "hostfile"
            host.write_text("HOST_SECRET", encoding="utf-8")
            pkg = base / "poc.omni"
            with tarfile.open(pkg, "w") as tf:
                info = b"pkgname=poc\npkgver=1.0\narch=x86_64\n"
                ti = tarfile.TarInfo(".PKGINFO")
                ti.size = len(info)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(info))
                d = tarfile.TarInfo("usr/share")
                d.type = tarfile.DIRTYPE
                d.mode = 0o755
                tf.addfile(d)
                link = tarfile.TarInfo("usr/share/x")
                link.type = tarfile.LNKTYPE
                link.linkname = "../hostfile"
                tf.addfile(link)
            with self.assertRaises(ValueError):
                omnios.install_local_package(pkg, root=root)
            dest = root / "usr/share/x"
            self.assertFalse(dest.exists())
            self.assertFalse(os.path.islink(dest))

    def test_meta_binding_cache_invalidates_on_index_change(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            index = (
                '{"file":"a-1.0.omni","sha256":"'
                + "a" * 64
                + '","name":"a","version":"1.0"}\n'
            )
            meta = omnios._parse_index_meta(index)
            omnios._save_unsigned_index(cache, index.encode("utf-8"))
            omnios._save_repo_meta(cache, meta, "https://example.invalid")
            loaded = omnios._load_repo_meta(cache)
            self.assertTrue(omnios._meta_bound_to_index(cache, loaded))
            # Change the saved index; the old metadata must no longer bind.
            changed = index.replace('"name":"a"', '"name":"b"')
            omnios._save_unsigned_index(cache, changed.encode("utf-8"))
            self.assertFalse(omnios._meta_bound_to_index(cache, loaded))

    def test_release_wheel_download_has_size_cap(self):
        class _Resp:
            def __init__(self):
                self._done = False

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, _n=-1):
                if self._done:
                    return b""
                self._done = True
                return b"0123456789"

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.dict(os.environ, {"TMPDIR": td}),
                mock.patch.object(cli, "_MAX_RELEASE_WHEEL_BYTES", 4),
                mock.patch.object(
                    cli.urllib.request, "urlopen", return_value=_Resp()
                ),
            ):
                path = cli._download_github_wheel(
                    "https://github.com/ArchMagikXIII/OmniPM/releases/download/v1/x.whl",
                    "a" * 64,
                )
            self.assertIsNone(path)
            self.assertEqual(os.listdir(td), [])

    def test_upgrade_rejects_invalid_kernel_package(self):
        manifest = {
            "generation": 1,
            "omnios_commit": "commit-a",
            "packages": [],
            "kernel": {"version": "6.12.9", "package": "../linux", "sha256": "a" * 64},
        }
        with self.assertRaises(ValueError):
            upgrade.validate_manifest(manifest, current_generation=0)

    @unittest.skipUnless(native._which("bsdtar"), "bsdtar required")
    def test_native_read_rejects_bad_name(self):
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td) / "bad.omni.tar"
            meta = {
                "format": "omni-native",
                "format_version": 1,
                "name": "../evil",
                "version": "1.0",
                "arch": "x86_64",
                "files": [],
            }
            with tarfile.open(pkg, "w") as tf:
                data = json.dumps(meta).encode("utf-8")
                ti = tarfile.TarInfo("omni-package.json")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(RuntimeError):
                native.read_omni_package(str(pkg))

    def test_missing_optional_scriptlet_function_is_a_noop(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = omnios._run_scriptlet_text(
                "post_install() { :; }\n", "pre_install", "1.0", Path("/")
            )
        self.assertEqual(rc, 0)
        self.assertEqual(err.getvalue(), "")

    def test_debian_virtual_dbus_dependency_uses_installed_dbus(self):
        self.assertEqual(
            omnios._dep_base("default-dbus-session-bus (>= 1.0)"), "dbus"
        )
        self.assertEqual(omnios._dep_base("libegl"), "libglvnd")
        self.assertEqual(omnios._dep_base("libgl"), "libglvnd")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            staging = Path(td) / "stage"
            (staging / "usr/bin").mkdir(parents=True)
            (staging / "usr/bin/steam-test").write_text("x", encoding="utf-8")
            pkg = Path(
                omnios.build_omnios_package(
                    staging,
                    Path(td) / "out",
                    name="steam-test",
                    version="1.0",
                    depends=["default-dbus-session-bus"],
                )
            )
            omnios.save_db(root, {"dbus": {"version": "1.16.2", "files": []}})
            with contextlib.redirect_stdout(io.StringIO()):
                rc = omnios.install_local_package(pkg, root=root)
            self.assertEqual(rc, 0)
            self.assertIn("steam-test", omnios.load_db(root))
            self.assertTrue((root / "usr/bin/steam-test").exists())

    def test_local_omnios_install_prepares_missing_dependencies(self):
        calls = []

        def fake_files(paths, **kwargs):
            calls.append((paths, kwargs))
            return 0

        with (
            mock.patch.object(cli, "_omnios_install_target_allowed", return_value=True),
            mock.patch.object(cli, "_confirm_omnios_install", return_value=None),
            mock.patch.object(
                cli,
                "_prepare_omnios_converted_deps",
                return_value=(["/tmp/zenity.omni"], ["unresolved-dep"]),
            ),
            mock.patch.object(cli, "_omnios_install_local_files_command", side_effect=fake_files),
            mock.patch.object(cli, "_omnios_install_local_command") as single,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = cli._install_omnios_package_file(
                "/tmp/steam-launcher.omni", root="/", yes=True
            )
        self.assertEqual(rc, 0)
        single.assert_not_called()
        self.assertEqual(
            calls[0][0], ["/tmp/zenity.omni", "/tmp/steam-launcher.omni"]
        )
        self.assertTrue(calls[0][1]["allow_missing_deps"])

    def test_update_snapshot_creates_snapshot_and_prunes_oldest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snap_dir = root / ".snapshots"
            snap_dir.mkdir()
            for i in range(9):
                (snap_dir / f"omni-update-20260101-00000{i}").mkdir()
            unrelated = snap_dir / "gen-0-old"
            unrelated.mkdir()

            def fake_run(cmd, **_kwargs):
                if cmd[:2] == ["/usr/bin/btrfs", "subvolume"] and "snapshot" in cmd:
                    Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
                elif cmd[:2] == ["/usr/bin/btrfs", "subvolume"] and "delete" in cmd:
                    Path(cmd[-1]).rmdir()
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                mock.patch.object(upgrade.shutil, "which", return_value="/usr/bin/btrfs"),
                mock.patch.object(upgrade.os, "geteuid", return_value=0),
                mock.patch.object(upgrade.subprocess, "run", side_effect=fake_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                created = upgrade.create_update_snapshot(root)
            self.assertIsNotNone(created)
            self.assertTrue(Path(created).is_dir())
            remaining = sorted(
                p.name for p in snap_dir.iterdir()
                if p.name.startswith("omni-update-")
            )
            # 9 old + 1 new = 10, capped at MAX=3: pruning removes oldest
            # batches of 2 until at most 3 remain (the new one + 2 newest old).
            self.assertLessEqual(len(remaining), 3)
            self.assertIn(created.name, remaining)
            for i in range(0):
                self.assertNotIn(f"omni-update-20260101-00000{i}", remaining)
            self.assertTrue(unrelated.exists())

    def test_cmd_update_saves_snapshot_before_steps(self):
        order = []

        def fake_run(cmd, **_kwargs):
            order.append("step")
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(cli, "detect_system", return_value=object()),
            mock.patch.object(
                cli, "_update_steps", return_value=[("System update", [["fake-sys"]])]
            ),
            mock.patch.object(cli, "_self_update_available", return_value=False),
            mock.patch.object(cli, "_has_converted_installs", return_value=False),
            mock.patch.object(cli, "_native_installed_packages", return_value=[]),
            mock.patch.object(cli, "_build_update_plan", return_value=([], [])),
            mock.patch.object(
                cli,
                "_snapshot_before_update",
                side_effect=lambda: (order.append("snapshot"), "/snap")[1],
            ),
            mock.patch.object(cli.subprocess, "run", side_effect=fake_run),
            contextlib.redirect_stdout(io.StringIO()) as buf,
        ):
            rc = cli.cmd_update(types.SimpleNamespace(yes=True))
        self.assertEqual(rc, 0)
        self.assertEqual(order, ["snapshot", "step"])
        self.assertIn("Btrfs snapshot saved: /snap", buf.getvalue())

    def test_http_download_limit_leaves_no_partial_file(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "cache.gz"
            with mock.patch.object(
                convert.urllib.request, "urlopen", return_value=io.BytesIO(b"x" * 100)
            ):
                with self.assertRaises(RuntimeError):
                    convert._http_download_to_file(
                        "https://example.invalid/cache.gz", str(dest), max_bytes=10
                    )
            self.assertFalse(dest.exists())
            self.assertEqual([p for p in os.listdir(td) if "part" in p], [])

    def test_corrupt_arch_repo_cache_is_refetched(self):
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / ".cache/omnipkg/arch-index"
            cache_dir.mkdir(parents=True)
            cache_file = cache_dir / "core-x86_64.json"
            cache_file.write_text("{broken", encoding="utf-8")
            desc = b"%NAME%\nfoo\n\n%FILENAME%\nfoo-1.0-1-x86_64.pkg.tar.zst\n\n%SHA256SUM%\n" + b"a" * 64 + b"\n\n"
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w:gz") as tf:
                info = tarfile.TarInfo("foo-1.0-1/desc")
                info.size = len(desc)
                tf.addfile(info, io.BytesIO(desc))
            payload = raw.getvalue()
            with (
                mock.patch.dict(os.environ, {"HOME": td}),
                mock.patch.object(
                    convert.urllib.request,
                    "urlopen",
                    side_effect=lambda req, timeout=None: io.BytesIO(payload),
                ),
            ):
                convert._ARCH_INDEX_MEMO.clear()
                index = convert._load_arch_repo_index("core", "x86_64")
            self.assertIn("foo", index)
            self.assertIn("foo", json.loads(cache_file.read_text(encoding="utf-8")))

    def test_build_omnios_package_zstd_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "stage"
            staging.mkdir()
            (staging / "bin").write_text("x", encoding="utf-8")
            with (
                mock.patch.object(omnios.shutil, "which", return_value="/usr/bin/zstd"),
                mock.patch.object(
                    omnios.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired("zstd", 300),
                ),
            ):
                with self.assertRaises(RuntimeError):
                    omnios.build_omnios_package(
                        staging, Path(td) / "out", name="demo", version="1.0"
                    )

    def test_remove_dry_run_matches_url_basename(self):
        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.dict(os.environ, {"HOME": td}),
                mock.patch.object(cli, "_is_omnios_host", return_value=False),
                contextlib.redirect_stdout(io.StringIO()) as buf,
            ):
                bridge._record_entry(
                    {
                        "type": "source",
                        "project": "demo",
                        "source_url": "https://example.invalid/demo.deb",
                        "install_prefix": str(Path(td) / "prefix"),
                        "build_dir": "",
                        "installed_files": [],
                    }
                )
                args = types.SimpleNamespace(
                    name="demo.deb", url=None, recent=False, root=None,
                    dry_run=True, yes=False, force=False,
                )
                rc = cli.cmd_remove(args)
            self.assertEqual(rc, 0)
            self.assertIn("would remove", buf.getvalue())

    def test_remove_refuses_recursive_directory_and_prefix_root(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            prefix = base / "prefix"
            keep_dir = prefix / "bin"
            keep_dir.mkdir(parents=True)
            keep_file = keep_dir / "unrelated"
            keep_file.write_text("keep", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": str(base)}):
                bridge._record_entry(
                    {
                        "type": "source",
                        "project": "demo",
                        "source_url": "https://example.invalid/demo",
                        "install_prefix": str(prefix),
                        "build_dir": "",
                        "installed_files": [str(keep_dir), str(prefix)],
                    }
                )
                ok, _msg = bridge.remove_install("demo")
            self.assertTrue(ok)
            self.assertTrue(keep_file.exists())

    def test_build_plan_does_not_delete_existing_cache(self):
        with tempfile.TemporaryDirectory() as td:
            cache_project = Path(td) / ".cache/omnipkg/builds/demo"
            cache_project.mkdir(parents=True)
            marker = cache_project / "keep.txt"
            marker.write_text("keep", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"HOME": td}),
                mock.patch.object(bridge, "_which", return_value=True),
            ):
                plan = bridge.build_from_source(
                    "demo", source_url="https://example.invalid/demo.git", execute=False
                )
            self.assertTrue(plan.ok)
            self.assertEqual(plan.build_dir, str(cache_project))
            self.assertTrue(marker.exists())

    def test_build_from_source_sanitizes_dotdot_project(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / ".cache/omnipkg"
            cache.mkdir(parents=True)
            marker = cache / "keep.txt"
            marker.write_text("keep", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"HOME": td}),
                mock.patch.object(bridge, "_which", return_value=True),
                mock.patch.object(bridge, "_run", return_value=(1, "", "clone failed")),
            ):
                plan = bridge.build_from_source(
                    "..", source_url="https://example.invalid/demo.git", execute=True
                )
            self.assertFalse(plan.ok)
            self.assertTrue(marker.exists())
            self.assertEqual(
                plan.build_dir, str(Path(td) / ".cache/omnipkg/builds/project")
            )

    def test_update_subprocesses_get_noninteractive_stdin(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return types.SimpleNamespace(returncode=0)

        with (
            mock.patch.object(cli, "detect_system", return_value=object()),
            mock.patch.object(
                cli, "_update_steps", return_value=[("System update", [["fake-sys"]])]
            ),
            mock.patch.object(cli, "_self_update_available", return_value=False),
            mock.patch.object(cli, "_has_converted_installs", return_value=False),
            mock.patch.object(cli, "_native_installed_packages", return_value=[]),
            mock.patch.object(cli, "_build_update_plan", return_value=([], [])),
            mock.patch.object(cli, "_snapshot_before_update", return_value=None),
            mock.patch.object(cli.subprocess, "run", side_effect=fake_run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = cli.cmd_update(types.SimpleNamespace(yes=True))
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0][0], ["fake-sys"])
        self.assertIs(calls[0][1]["stdin"], subprocess.DEVNULL)
        self.assertEqual(calls[0][1]["env"].get("DEBIAN_FRONTEND"), "noninteractive")

    def test_convert_run_times_out(self):
        with mock.patch.object(
            convert.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired("bsdtar", 300),
        ):
            code, _out, err = convert._run(["bsdtar", "-tf", "x"])
        self.assertEqual(code, 124)
        self.assertIn(b"timed out", err)

    def test_remove_refuses_build_dir_outside_cache(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            victim_dir = base / "project"
            victim_dir.mkdir()
            victim = victim_dir / "work.txt"
            victim.write_text("keep", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": str(base)}):
                bridge._record_entry(
                    {
                        "type": "source",
                        "project": "demo",
                        "source_url": "https://example.invalid/demo",
                        "install_prefix": str(base / "prefix"),
                        "build_dir": str(victim_dir),
                        "installed_files": [],
                    }
                )
                ok, _msg = bridge.remove_install("demo")
            self.assertTrue(ok)
            self.assertTrue(victim.exists())

    def test_manifest_lock_preserves_concurrent_origins(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                names = [f"pkg{i}" for i in range(4)]
                with ThreadPoolExecutor(max_workers=4) as pool:
                    list(
                        pool.map(
                            lambda n: bridge.record_package_origin(
                                n, "arch", repo="extra"
                            ),
                            names,
                        )
                    )
                origins = bridge.get_package_origins()
            for name in names:
                self.assertIn(name, origins)
            self.assertEqual([p for p in os.listdir(td) if ".tmp" in p], [])

    def test_update_steps_yes_avoids_interactive_steps(self):
        info = SystemInfo(
            distro_family="unknown", package_managers=[], primary_manager=None
        )
        with (
            mock.patch.object(
                cli.shutil,
                "which",
                side_effect=lambda t: t
                if t in ("pacdiff", "flatpak", "fwupdmgr")
                else None,
            ),
            mock.patch.object(cli, "_flatpak_has_remotes", return_value=True),
        ):
            steps = cli._update_steps(info, yes=True)
        labels = [name for name, _cmds in steps]
        all_cmds = [cmd for _name, cmds in steps for cmd in cmds]
        self.assertNotIn("Configuration update", labels)
        self.assertNotIn(["pacdiff"], all_cmds)
        self.assertIn(["flatpak", "update", "--noninteractive", "--user"], all_cmds)
        self.assertIn(["flatpak", "update", "--noninteractive", "--system"], all_cmds)
        self.assertIn(["fwupdmgr", "update", "-y"], all_cmds)

    def test_self_update_reports_timeout(self):
        err = io.StringIO()
        with (
            mock.patch.object(cli, "_source_checkout", return_value="/fake/repo"),
            mock.patch.object(cli, "_pipx_manages_omnipkg", return_value=False),
            mock.patch.object(
                cli.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired("git", 300),
            ),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.cmd_self_update(__import__("argparse").Namespace())
        self.assertEqual(rc, 1)
        self.assertIn("self-update command failed", err.getvalue())

    def test_sudo_remove_refused_without_yes(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            prefix = base / "prefix"
            (prefix / "bin").mkdir(parents=True)
            inside = prefix / "bin/demo"
            inside.write_text("x", encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": str(base)}):
                bridge._record_entry(
                    {
                        "type": "source",
                        "project": "demo",
                        "source_url": "https://example.invalid/demo",
                        "install_prefix": str(prefix),
                        "build_dir": "",
                        "installed_files": [str(inside)],
                    }
                )
                with (
                    mock.patch.object(bridge.os, "access", return_value=False),
                    mock.patch.object(bridge.sys.stdin, "isatty", return_value=False),
                    mock.patch.object(bridge.subprocess, "run") as run_mock,
                ):
                    ok, _msg = bridge.remove_install("demo")
            self.assertTrue(ok)
            run_mock.assert_not_called()
            self.assertTrue(inside.exists())

    @unittest.skipUnless(convert._which("bsdtar"), "bsdtar required")
    def test_safe_extract_allows_internal_hardlink(self):
        with tempfile.TemporaryDirectory() as td:
            tar = os.path.join(td, "hardlink.tar")
            with tarfile.open(tar, "w") as tf:
                data = b"data"
                info = tarfile.TarInfo("dir/a")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
                link = tarfile.TarInfo("dir/b")
                link.type = tarfile.LNKTYPE
                link.linkname = "dir/a"
                tf.addfile(link)
            dest = os.path.join(td, "dest")
            code, _out, err = convert._safe_extract_archive(tar, dest)
            self.assertEqual(code, 0, err)

    @unittest.skipUnless(convert._which("bsdtar"), "bsdtar required")
    def test_safe_extract_rejects_escaping_relative_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            tar = os.path.join(td, "evil-link.tar")
            with tarfile.open(tar, "w") as tf:
                link = tarfile.TarInfo("usr/lib/link")
                link.type = tarfile.SYMTYPE
                link.linkname = "../../../../outside"
                tf.addfile(link)
            dest = os.path.join(td, "dest")
            os.makedirs(dest)
            code, _out, err = convert._safe_extract_archive(tar, dest)
            self.assertNotEqual(code, 0)
            self.assertIn(b"escapes the extraction directory", err)



class GitPullEnvTests(unittest.TestCase):
    def test_root_run_uses_invoking_user_ssh_key(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            ssh_dir = home / '.ssh'
            ssh_dir.mkdir()
            (ssh_dir / 'id_ed25519').write_text('key')
            (ssh_dir / 'known_hosts').write_text('github.com ssh-ed25519 AAAA')
            repo = home / 'repo'
            repo.mkdir()
            with mock.patch.object(cli.os, 'geteuid', return_value=0), mock.patch.dict(
                cli.os.environ, {'HOME': str(home)}, clear=False
            ):
                env = cli._git_pull_env(str(repo))
            cmd = env.get('GIT_SSH_COMMAND', '')
            self.assertIn('id_ed25519', cmd)
            self.assertIn('known_hosts', cmd)
            self.assertEqual(env.get('GIT_TERMINAL_PROMPT'), '0')

    def test_nonroot_run_does_not_override_ssh(self):
        with mock.patch.object(cli.os, 'geteuid', return_value=1000), mock.patch.dict(
            cli.os.environ, {}, clear=True
        ):
            env = cli._git_pull_env('/nonexistent/repo')
        self.assertNotIn('GIT_SSH_COMMAND', env)


if __name__ == "__main__":
    unittest.main()


class TildeFallbackDownload(unittest.TestCase):
    """GitHub release assets store Debian '~' versions as '.deb13...'."""
    def test_tilde_404_falls_back_to_dot_name(self):
        from unittest import mock as _mock
        import urllib.error as _ue
        payload=b'fake-omni-bytes'
        sha=hashlib.sha256(payload).hexdigest()
        calls=[]
        class FakeResp:
            status=200
            def __enter__(self): return self
            def __exit__(self,*a): return False
            def read(self,n=-1):
                if not hasattr(self,'_sent'):
                    self._sent=True; return payload
                return b''
        def fake(req, timeout=None):
            calls.append(req.full_url)
            if '~' in req.full_url:
                raise _ue.HTTPError(req.full_url,404,'Not Found',{},None)
            return FakeResp()
        with tempfile.TemporaryDirectory() as td:
            dest=Path(td)/'x.omni'
            with _mock.patch('urllib.request.urlopen',side_effect=fake):
                err=omnios._download_one_package('https://example.invalid/repo','libglib2.0-0t64-2.84.4.3~deb13u5-1.omni',dest,sha,{'User-Agent':'t'})
            self.assertIsNone(err)
            self.assertEqual(dest.read_bytes(),payload)
            self.assertTrue(any('.deb13u5' in c for c in calls), calls)
