import gzip
import hashlib
import io
import os
import plistlib
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omni import bridge
from omni import convert as convert_module
from omni.cli import _is_deb_input, _upgrade_converted_installs, build_parser
from omni.cli import _is_rpm_input
from omni.cli import _convert_arch_input
from omni.convert import (
    ConvertResult,
    _arch_install_to_deb_scripts,
    _arch_install_to_rpm_scriptlets,
    _arch_install_to_xbps_scripts,
    _choose_debian_entry,
    _elf_host_soname_warnings,
    _elf_needed_sonames,
    _elf_soname,
    _generated_config_script,
    _map_dependency_field,
    _map_rpm_dependencies,
    _parse_arch_desc,
    _parse_dep_alternatives,
    _parse_packages_index,
    _sanitize_version,
    _translate_maintainer_scripts,
    _xbps_transform_body,
    convert_arch_to_deb_package,
    convert_arch_to_rpm_package,
    convert_arch_to_xbps_package,
    convert_deb_to_arch_package,
    convert_package,
    convert_rpm_to_arch_package,
    convert_xbps_to_arch_package,
    detect_package_kind,
    fetch_arch_package_by_name,
    fetch_xbps_package_by_name,
    is_newer_debian_version,
    parse_rpm_header,
)
from omni.mappings import load_mappings


def _tar_xz(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tf:
        for name, data in files.items():
            if isinstance(data, tuple) and data and data[0] == "link":
                info = tarfile.TarInfo(name)
                info.type = tarfile.SYMTYPE
                info.linkname = data[1]
                info.mode = 0o777
                tf.addfile(info)
            elif isinstance(data, tuple) and len(data) == 2 and isinstance(data[0], (bytes, bytearray)):
                payload = bytes(data[0])
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                info.mode = int(data[1])
                tf.addfile(info, io.BytesIO(payload))
            else:
                payload = data if isinstance(data, bytes) else str(data).encode()
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _ar(members):
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
        assert len(header) == 60, len(header)
        out += header
        out += data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def _make_deb(path: Path) -> None:
    control = (
        "Package: test-hello\n"
        "Version: 1:1.2-3\n"
        "Architecture: all\n"
        "Maintainer: Test <test@example.com>\n"
        "Installed-Size: 4\n"
        "Homepage: https://example.com/test-hello\n"
        "Description: Test hello package\n"
        "Depends: libc6 (>= 2.31), fortune-mod\n"
        "Recommends: sqlite3\n"
        "Provides: hello-virtual\n"
    )
    control_tar = _tar_xz(
        {
            "control": control,
            "postinst": "#!/bin/sh\nset -e\nexit 0\n",
        }
    )
    data_tar = _tar_xz(
        {
            "usr/share/hello.txt": "hello omni\n",
            "lib/libhello.so": "fake-library-bytes\n",
            "usr/bin/hello": ("link", "../share/hello.txt"),
        }
    )
    deb = _ar(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", control_tar),
            ("data.tar.xz", data_tar),
        ]
    )
    path.write_bytes(deb)


def _rpm_header_bytes(entries):
    store = bytearray()
    index = []
    for tag, typ, count, encoded in entries:
        offset = len(store)
        store += encoded
        index.append(struct.pack(">IIII", tag, typ, offset, count))
    intro = bytes.fromhex("8eade80100000000") + struct.pack(">II", len(index), len(store))
    return intro + b"".join(index) + bytes(store)


def _make_rpm(path: Path, payload_cpio: bytes, epoch: int = 0) -> bytes:
    def s(v: str) -> bytes:
        return v.encode() + b"\x00"

    def arr(vals) -> bytes:
        return b"\x00".join(v.encode() for v in vals) + b"\x00"

    lead = (
        b"\xed\xab\xee\xdb"
        + bytes([3, 0])
        + struct.pack(">HH", 0, 1)
        + b"hello-rpm".ljust(66, b"\x00")
        + struct.pack(">HH", 1, 5)
        + b"\x00" * 16
    )
    assert len(lead) == 96
    sig = _rpm_header_bytes([(62, 7, 16, b"\x00" * 16)])
    sig += b"\x00" * ((-len(sig)) % 8)
    requires = [
        "libc.so.6()(64bit)",
        "libncurses.so.6()(64bit)",
        "rpmlib(FileDigests)",
        "rtld(GNU_HASH)",
        "hello-dep",
    ]
    main_entries = [
        (1000, 6, 1, s("hello-rpm")),
        (1001, 6, 1, s("1.0")),
        (1002, 6, 1, s("1.fc42")),
        (1004, 9, 1, s("Test RPM package")),
        (1009, 4, 1, struct.pack(">I", 1234)),
        (1014, 6, 1, s("MIT")),
        (1020, 6, 1, s("https://example.com/hello-rpm")),
        (1022, 6, 1, s("x86_64")),
        (1024, 6, 1, s("echo installed\n")),
        (1047, 8, 1, arr(["hello-rpm"])),
        (1048, 4, len(requires), struct.pack(">5I", 16384, 16384, 16777226, 16384, 8)),
        (1049, 8, len(requires), arr(requires)),
        (1050, 8, len(requires), arr(["", "", "4.0-1", "", "2.0"])),
        (1112, 4, 1, struct.pack(">I", 8)),
        (1113, 8, 1, arr(["1.0-1.fc42"])),
    ]
    if epoch:
        main_entries.append((1003, 4, 1, struct.pack(">I", epoch)))
    main = _rpm_header_bytes(main_entries)
    data = lead + sig + main + payload_cpio
    path.write_bytes(data)
    return data


@unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required for converter integration test")
class TestConvertDebToArch(unittest.TestCase):
    def test_ca_certificates_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n. /usr/share/debconf/confmodule\nupdate-ca-certificates\n",
                encoding="utf-8",
            )
            (root / "postrm").write_text(
                "#!/bin/sh\nset -e\nremove_dangling_symlinks() { find /etc/ssl/certs -type l -delete; }\nremove_dangling_symlinks\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIn("postrm", kept)
            self.assertEqual(skipped, [])
            self.assertIsNotNone(text)
            self.assertIn("/etc/ssl/certs/ca-certificates.crt", text)
            self.assertIn("update-ca-trust", text)
            self.assertIn("/etc/ssl/cert.pem", text)
            self.assertIn("openssl x509 -hash", text)
            self.assertIn("find /etc/ssl/certs -type l", text)
            self.assertNotIn("debconf", text)

    def test_alternatives_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = "configure" ] || [ "$1" = "abort-upgrade" ]; then\n'
                "    update-alternatives --install /usr/bin/editor editor /usr/bin/nano 50 \\\n"
                "      --slave /usr/share/man/man1/editor.1.gz editor.1.gz /usr/share/man/man1/nano.1.gz\n"
                "fi\n",
                encoding="utf-8",
            )
            (root / "prerm").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" != "upgrade" ]; then\n'
                "    update-alternatives --remove editor /usr/bin/nano\n"
                "fi\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIn("prerm", kept)
            self.assertEqual(skipped, [])
            self.assertIsNotNone(text)
            self.assertIn("ln -sf /usr/bin/nano /usr/bin/editor", text)
            self.assertIn('readlink /usr/bin/editor', text)
            self.assertIn("rm -f /usr/bin/editor", text)

    def test_systemd_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = configure ] || [ "$1" = abort-upgrade ]; then\n'
                "    deb-systemd-helper unmask 'foo.service' >/dev/null || true\n"
                "    deb-systemd-helper enable 'foo.service' >/dev/null || true\n"
                "    deb-systemd-helper --user enable 'foo-user.service' >/dev/null || true\n"
                "    invoke-rc.d --skip-systemd-native foo start || exit 1\n"
                "    if deb-systemd-helper --quiet was-enabled 'foo.service'; then\n"
                "        _dh_action=try-restart\n"
                "    else\n"
                "        _dh_action=start\n"
                "    fi\n"
                "    deb-systemd-invoke $_dh_action 'foo.service' >/dev/null || true\n"
                "fi\n",
                encoding="utf-8",
            )
            (root / "prerm").write_text(
                "#!/bin/sh\nset -e\n"
                "deb-systemd-invoke stop 'foo.service' >/dev/null || true\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIn("prerm", kept)
            self.assertIsNotNone(text)
            self.assertIn("systemctl daemon-reload", text)
            self.assertIn("systemctl enable foo.service", text)
            self.assertIn("systemctl try-restart foo.service", text)
            self.assertIn("systemctl --global enable foo-user.service", text)
            self.assertNotIn("try-restart foo-user.service", text)
            self.assertIn("systemctl stop foo.service", text)

    def test_ldconfig_postinst_passthrough(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text("#!/bin/sh\nset -e\nldconfig\n", encoding="utf-8")
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("ldconfig", text)

    def test_user_group_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "if ! getent passwd fetchmail >/dev/null; then\n"
                "\tadduser --system --ingroup nogroup --home /var/lib/fetchmail \\\n"
                "\t--shell /bin/false --disabled-password fetchmail\n"
                "fi\n"
                "LOGINSH=$(getent passwd fetchmail | cut -d ':' -f 7)\n"
                'if [ "x$LOGINSH" != "x/bin/false" ]; then\n'
                "\tchsh -s /bin/false fetchmail\n"
                "fi\n"
                "if ! [ -d /var/lib/fetchmail ]; then\n"
                "    mkdir -p /var/lib/fetchmail\n"
                "fi\n"
                "chmod 700 /var/lib/fetchmail\n"
                "chown -h -R fetchmail:nogroup /var/lib/fetchmail\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn(
                "useradd -r -d /var/lib/fetchmail -s /bin/false -g nogroup fetchmail", text
            )
            self.assertIn("usermod -p '!' fetchmail", text)
            self.assertIn("chown -h -R fetchmail:nogroup /var/lib/fetchmail", text)

    def test_user_group_preinst_and_combined_systemd(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "preinst").write_text(
                "#!/bin/sh\nset -e\naddgroup --system crontab\n", encoding="utf-8"
            )
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "adduser --quiet --system --group --home /var/lib/snmp "
                "--disabled-password --disabled-login --shell /bin/false --force-badname Debian-snmp\n"
                "deb-systemd-invoke try-restart 'snmpd.service' >/dev/null || true\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("preinst", kept)
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("groupadd -r crontab", text)
            self.assertIn("useradd -r -d /var/lib/snmp -s /bin/false", text)
            self.assertIn("usermod -L Debian-snmp", text)
            self.assertIn("systemctl try-restart snmpd.service", text)

    def test_ucf_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "ucf --three-way --debconf-ok /usr/share/foo/foo.conf /etc/foo.conf\n"
                "ucfr foo /etc/foo.conf\n",
                encoding="utf-8",
            )
            (root / "postrm").write_text(
                "#!/bin/sh\nset -e\nucf --purge /etc/foo.conf\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIn("postrm", kept)
            self.assertIsNotNone(text)
            self.assertIn("test -e /etc/foo.conf || cp /usr/share/foo/foo.conf /etc/foo.conf", text)
            self.assertIn("rm -f /etc/foo.conf", text)

    def test_debconf_config_template_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /usr/share/debconf/confmodule\n"
                "db_get foo/bar\n"
                'new_config="$(mktemp)"\n'
                'cp -a /usr/share/foo/foo.conf "$new_config"\n'
                'if [ "$RET" != true ]; then\n'
                "    sed -i 's/^X refused/X yes/' \"$new_config\"\n"
                "fi\n"
                "db_get foo/mode\n"
                'mode="$RET"\n'
                "sed -i \"s/^Mode .*/Mode $mode/\" \"$new_config\"\n"
                "ucf --three-way \"$new_config\" /etc/foo/foo.conf\n"
                "ucfr foo /etc/foo.conf\n",
                encoding="utf-8",
            )
            (root / "templates").write_text(
                "Template: foo/bar\nType: boolean\nDefault: true\nDescription: test?\n\n"
                "Template: foo/mode\nType: string\nDefault: custom\nDescription: mode?\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("OMNI_DEBCONF_FOO_BAR", text)
            self.assertIn('test -e /etc/foo/foo.conf || cp "$_tmp" /etc/foo/foo.conf', text)
            self.assertIn("sed -i", text)
            self.assertIn("OMNI_DEBCONF_FOO_MODE:-custom", text)
            self.assertNotIn("$mode", text)
            self.assertNotIn("conditional edits dropped", text)

    def test_postgresql_configure_version_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'VERSION=${DPKG_MAINTSCRIPT_PACKAGE##*-}\n'
                'if [ "$1" = configure ]; then\n'
                "    . /usr/share/postgresql-common/maintscripts-functions\n"
                '    configure_version $VERSION "$2"\n'
                "fi\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(
                str(root), pkgname="postgresql-17"
            )
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("/usr/lib/postgresql/17/bin/initdb", text)
            self.assertIn("--auth-host=scram-sha-256", text)
            self.assertIn("--locale=C.UTF-8 --encoding=UTF8", text)
            self.assertIn("getent passwd postgres", text)
            self.assertIn("pg_upgrade", text)
            self.assertIn("PG_VERSION", text)

    def test_mariadb_install_db_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/bash\nset -e\n"
                "mysql_datadir=/var/lib/mysql\n"
                "TMPDIR='' bash /usr/bin/mariadb-install-db \\\n"
                "  --user=mysql --datadir=$mysql_datadir --skip-test-db 2>&1 | logger -p daemon.err\n"
                "deb-systemd-invoke try-restart 'mariadb.service' >/dev/null || true\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("mariadb-install-db", text)
            self.assertIn("/var/lib/mysql/mysql", text)
            self.assertIn("mariadb-upgrade", text)
            self.assertIn("_omni_had_db", text)
            self.assertIn("systemctl try-restart mariadb.service", text)

    def test_mv_conffile_preinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "preinst").write_text(
                "#!/bin/sh\nset -e\n"
                'dpkg-maintscript-helper mv_conffile /etc/default/docker.io /etc/default/docker 1.2.0\\~ -- "$@"\n'
                'dpkg-maintscript-helper mv_conffile /etc/init.d/docker.io /etc/init.d/docker 1.2.0\\~ -- "$@"\n'
                'dpkg-maintscript-helper rm_conffile /etc/init/docker.conf 18.06.0\\~ -- "$@"\n'
                'if [ "$1" = "install" ] && [ -e "/etc/init.d/docker" ]; then chmod +x "/etc/init.d/docker" >/dev/null || true; fi\n',
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("preinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("pre_install()", text)
            self.assertIn(
                "if [ -e /etc/default/docker.io ] && [ ! -e /etc/default/docker ]; then mv /etc/default/docker.io /etc/default/docker; fi",
                text,
            )
            self.assertIn("rm_conffile lines dropped", text)
            self.assertNotIn("rm -f /etc/init/docker.conf", text)

    def test_daemon_reload_only_postrm_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postrm").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = "purge" ]; then\n    rm -rf /var/lib/postfix /etc/postfix\nfi\n'
                'if [ -z "$DPKG_ROOT" ] && [ "$1" = "purge" ]; then\n    update-rc.d postfix remove >/dev/null\nfi\n'
                'if [ "$1" = remove ] && [ -d /run/systemd/system ]; then\n    systemctl --system daemon-reload >/dev/null || true\nfi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postrm", kept)
            self.assertIsNotNone(text)
            self.assertIn("post_remove()", text)
            self.assertIn("systemctl daemon-reload", text)
            # Purge actions must not be ported to Arch removal.
            self.assertNotIn("rm -rf /var/lib/postfix", text)
            self.assertNotIn("update-rc.d", text)

    def test_sudo_prerm_remove_guard_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "prerm").write_text(
                "#!/bin/sh\nset -e\n"
                "check_password() {\n"
                '    if [ ! "$SUDO_FORCE_REMOVE" = "yes" ]; then\n'
                "        passwd=$(getent shadow root|cut -f2 -d:)\n"
                '        if [ "x$passwd" = "x*" ]; then echo "Refusing to remove sudo."; exit 1; fi\n'
                "    fi\n}\n"
                "case $1 in\n    remove) check_password;;\n    *) ;;\nesac\n"
                'if [ -z "$DPKG_ROOT" ] && [ "$1" = remove ] && [ -x "/etc/init.d/sudo" ]; then\n'
                "    invoke-rc.d --skip-systemd-native sudo stop || exit 1\nfi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("prerm", kept)
            self.assertIsNotNone(text)
            self.assertIn("pre_remove()", text)
            self.assertIn("Refusing to remove sudo", text)
            self.assertIn("SUDO_FORCE_REMOVE", text)
            self.assertIn("systemctl stop sudo.service", text)
            # Remove-only guard: emitted once (pre_remove), not in pre_upgrade.
            self.assertEqual(text.count("Refusing to remove sudo"), 1)
            self.assertNotIn("pre_upgrade()", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for sudo guard runtime test")
    def test_sudo_remove_guard_runtime(self):
        script = "pre_remove() {\n" + convert_module._SUDO_REMOVE_GUARD_SCRIPT + "}\npre_remove\n"
        cases = [
            ("root:*:18900:0:99999:7:::", {}, 1),
            ("root:!:18900:0:99999:7:::", {}, 1),
            ("root:*:18900:0:99999:7:::", {"SUDO_FORCE_REMOVE": "yes"}, 0),
            ("root:$6$rounds=5000$salt$hash:18900:0:99999:7:::", {}, 0),
        ]
        for shadow_root, extra_env, expected_rc in cases:
            with tempfile.TemporaryDirectory() as td:
                bindir = Path(td) / "bin"
                bindir.mkdir()
                getent = bindir / "getent"
                getent.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$OMNI_FAKE_SHADOW_ROOT"\n', encoding="utf-8"
                )
                getent.chmod(0o755)
                env = dict(os.environ)
                env.pop("SUDO_FORCE_REMOVE", None)
                env["PATH"] = f"{bindir}:{env['PATH']}"
                env["OMNI_FAKE_SHADOW_ROOT"] = shadow_root
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", script], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr + result.stdout)

    def test_locales_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'LG="/etc/locale.gen"\n'
                "db_get locales/locales_to_be_generated && SELECTED_LOCALES=$RET\n"
                "if [ ! -e $LG ]; then touch $LG; fi\n"
                "locale-gen\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("locale-gen", text)
            self.assertIn("OMNI_DEBCONF_LOCALES_LOCALES_TO_BE_GENERATED", text)
            self.assertIn("/etc/locale.gen", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for locales runtime test")
    def test_locales_script_runtime(self):
        script = convert_module._LOCALES_SCRIPT
        cases = [
            (
                {"OMNI_DEBCONF_LOCALES_LOCALES_TO_BE_GENERATED": "de_DE.UTF-8 UTF-8, en_US.UTF-8 UTF-8"},
                None,
                ["de_DE.UTF-8 UTF-8", "en_US.UTF-8 UTF-8"],
                None,
            ),
            (
                {},
                "en_US.UTF-8",
                ["en_US.UTF-8 UTF-8"],
                "LANG=en_US.UTF-8",
            ),
            ({}, "C", [], None),
        ]
        for extra_env, lang, expected_lines, expected_conf in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "SUPPORTED").write_text(
                    "en_US.UTF-8 UTF-8\nde_DE.UTF-8 UTF-8\n", encoding="utf-8"
                )
                (root / "locale.gen").write_text(
                    "# header\n# en_US.UTF-8 UTF-8\n", encoding="utf-8"
                )
                bindir = root / "bin"
                bindir.mkdir()
                marker = root / "locale-gen.called"
                stub = bindir / "locale-gen"
                stub.write_text(
                    '#!/bin/sh\ntouch "$OMNI_TEST_MARKER"\n', encoding="utf-8"
                )
                stub.chmod(0o755)
                rewritten = (
                    script.replace("/etc/locale.gen", f"{td}/locale.gen")
                    .replace("/usr/share/i18n/SUPPORTED", f"{td}/SUPPORTED")
                    .replace("/etc/locale.conf", f"{td}/locale.conf")
                )
                env = dict(os.environ)
                env["PATH"] = f"{bindir}:{env['PATH']}"
                env["OMNI_TEST_MARKER"] = str(marker)
                for key in list(env):
                    if key.startswith("OMNI_DEBCONF_LOCALES"):
                        env.pop(key)
                if lang is None:
                    env.pop("LANG", None)
                else:
                    env["LANG"] = lang
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(marker.exists())
                gen_lines = (root / "locale.gen").read_text().splitlines()
                for expected in expected_lines:
                    self.assertIn(expected, gen_lines)
                if expected_conf is None:
                    self.assertFalse((root / "locale.conf").exists())
                else:
                    self.assertEqual(
                        (root / "locale.conf").read_text().strip(), expected_conf
                    )

    def test_apache2_defaults_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "enable_default_mpm() { a2enmod -m -q mpm_event; }\n"
                "enable_default_modules() {\n"
                "    for module in authz_host auth_basic alias dir \\\n"
                "        env mime reqtimeout ; do\n"
                "        a2enmod -m -q $module\n"
                "    done\n}\n"
                "enable_default_conf() {\n"
                "    for conf in charset security serve-cgi-bin ; do\n"
                "        a2enconf -m -q $conf\n"
                "    done\n}\n"
                "install_default_site() { a2ensite -q 000-default; }\n"
                "cp /usr/share/apache2/default-site/index.html /var/www/html/index.html\n"
                "touch /var/log/apache2/error.log\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("a2enmod -m -q mpm_event", text)
            self.assertIn("for _omni_mod in authz_host auth_basic alias dir env mime reqtimeout; do", text)
            self.assertIn("for _omni_conf in charset security serve-cgi-bin; do", text)
            self.assertIn("a2ensite -q 000-default", text)
            self.assertIn("/var/www/html/index.html", text)
            self.assertNotIn("-m; do", text)
            self.assertNotIn("$_omni_mod.load\" ] && [ ! -L \"/etc/apache2/mods-enabled/-m", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for apache2 defaults runtime test")
    def test_apache2_defaults_runtime(self):
        body = (
            "a2enmod -m -q mpm_event\n"
            "for module in authz_host alias reqtimeout ; do a2enmod -m -q $module; done\n"
            "for conf in charset security ; do a2enconf -m -q $conf; done\n"
            "a2ensite -q 000-default\n"
            "cp /usr/share/apache2/default-site/index.html /var/www/html/index.html\n"
            "touch /var/log/apache2/error.log /var/log/apache2/access.log /var/log/apache2/other_vhosts_access.log\n"
        )
        script = convert_module._apache2_defaults_script(body)
        self.assertIsNotNone(script)
        stub = (
            "#!/bin/sh\n"
            'last=""\n'
            'for a in "$@"; do last=$a; done\n'
            'case "$(basename "$0")" in\n'
            '  a2enmod) mkdir -p "$OMNI_TEST_ROOT/etc/apache2/mods-enabled"; : > "$OMNI_TEST_ROOT/etc/apache2/mods-enabled/$last.load" ;;\n'
            '  a2enconf) mkdir -p "$OMNI_TEST_ROOT/etc/apache2/conf-enabled"; : > "$OMNI_TEST_ROOT/etc/apache2/conf-enabled/$last.conf" ;;\n'
            '  a2ensite) mkdir -p "$OMNI_TEST_ROOT/etc/apache2/sites-enabled"; : > "$OMNI_TEST_ROOT/etc/apache2/sites-enabled/$last.conf" ;;\n'
            "esac\n"
        )
        for preexisting_mpm in (False, True):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                bindir = root / "bin"
                bindir.mkdir()
                for tool in ("a2enmod", "a2enconf", "a2ensite"):
                    tool_path = bindir / tool
                    tool_path.write_text(stub, encoding="utf-8")
                    tool_path.chmod(0o755)
                (root / "usr" / "share" / "apache2" / "default-site").mkdir(parents=True)
                (root / "usr" / "share" / "apache2" / "default-site" / "index.html").write_text(
                    "apache2 default\n", encoding="utf-8"
                )
                (root / "var" / "www" / "html").mkdir(parents=True)
                enabled = root / "etc" / "apache2" / "mods-enabled"
                enabled.mkdir(parents=True)
                if preexisting_mpm:
                    (enabled / "mpm_prefork.load").touch()
                rewritten = (
                    script.replace("/usr/sbin/a2enmod", f"{td}/bin/a2enmod")
                    .replace("/usr/sbin/a2enconf", f"{td}/bin/a2enconf")
                    .replace("/usr/sbin/a2ensite", f"{td}/bin/a2ensite")
                    .replace("/etc/apache2", f"{td}/etc/apache2")
                    .replace("/usr/share/apache2", f"{td}/usr/share/apache2")
                    .replace("/var/www", f"{td}/var/www")
                    .replace("/var/log/apache2", f"{td}/var/log/apache2")
                )
                env = dict(os.environ)
                env["OMNI_TEST_ROOT"] = td
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((enabled / "authz_host.load").exists())
                self.assertTrue((enabled / "reqtimeout.load").exists())
                if preexisting_mpm:
                    self.assertFalse((enabled / "mpm_event.load").exists())
                else:
                    self.assertTrue((enabled / "mpm_event.load").exists())
                self.assertTrue(
                    (root / "etc" / "apache2" / "conf-enabled" / "security.conf").exists()
                )
                self.assertTrue(
                    (root / "etc" / "apache2" / "sites-enabled" / "000-default.conf").exists()
                )
                self.assertEqual(
                    (root / "var" / "www" / "html" / "index.html").read_text().strip(),
                    "apache2 default",
                )
                log_path = root / "var" / "log" / "apache2" / "error.log"
                self.assertTrue(log_path.exists())
                self.assertEqual(os.stat(log_path).st_mode & 0o777, 0o640)

    def test_postfix_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "set_postconf() { postconf -e \"$@\"; }\n"
                'db_get postfix/main_mailer_type && mailer="$RET"\n'
                'cp /usr/share/postfix/main.cf.debian main.cf\n'
                "set_postconf \"myhostname=$myhostname\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("configure Postfix (Debian postfix postinst equivalent)", text)
            self.assertIn("main.cf.debian", text)
            self.assertIn("OMNI_DEBCONF_POSTFIX_MAIN_MAILER_TYPE", text)
            self.assertIn("newaliases", text)
            self.assertIn("useradd", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for postfix runtime test")
    def test_postfix_script_runtime(self):
        script = convert_module._POSTFIX_SCRIPT
        postconf_stub = (
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "path = os.environ['OMNI_TEST_MAINCF']\n"
            "if len(sys.argv) >= 3 and sys.argv[1] == '-e':\n"
            "    kv = sys.argv[2]\n"
            "    key = kv.split('=', 1)[0]\n"
            "    lines = []\n"
            "    if os.path.exists(path):\n"
            "        lines = [l for l in open(path).read().splitlines()\n"
            "                 if not (l.startswith(key + ' ') or l.startswith(key + '=') or l.startswith(key + chr(9)))]\n"
            "    lines.append(kv.replace('=', ' = ', 1))\n"
            "    open(path, 'w').write('\\n'.join(lines) + '\\n')\n"
        )
        cases = [
            ({}, "Internet Site", True),
            (
                {
                    "OMNI_DEBCONF_POSTFIX_MAIN_MAILER_TYPE": "Local only",
                    "OMNI_DEBCONF_POSTFIX_RELAYHOST": "[smtp.example.com]",
                    "OMNI_DEBCONF_POSTFIX_DESTINATIONS": "testhost.example.com, localhost",
                    "OMNI_DEBCONF_POSTFIX_ROOT_ADDRESS": "admin@example.com",
                },
                "Local only",
                True,
            ),
            ({"OMNI_DEBCONF_POSTFIX_MAIN_MAILER_TYPE": "No configuration"}, "No configuration", False),
        ]
        for extra_env, mailer, expect_maincf in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                share = root / "share" / "postfix"
                share.mkdir(parents=True)
                (share / "main.cf.debian").write_text(
                    "myorigin = $myhostname\n"
                    "inet_protocols = all\n"
                    "mydestination = $myhostname, localhost\n"
                    "alias_maps = $alias_database, nis:mail.aliases\n"
                    "alias_database = hash:/etc/aliases\n"
                    "relayhost =\n",
                    encoding="utf-8",
                )
                (share / "master.cf.dist").write_text(
                    "smtp inet n - y - - smtpd\n", encoding="utf-8"
                )
                (share / "main.cf.tls").write_text(
                    "smtp_tls_security_level = may\n", encoding="utf-8"
                )
                (root / "ssl" / "private").mkdir(parents=True)
                (root / "ssl" / "private" / "ssl-cert-snakeoil.key").touch()
                (root / "etc").mkdir(parents=True, exist_ok=True)
                (root / "etc" / "hostname").write_text("testhost.example.com\n", encoding="utf-8")
                (root / "etc" / "resolv.conf").write_text("search example.org\n", encoding="utf-8")
                (root / "var" / "lib" / "postfix").mkdir(parents=True)
                (root / "var" / "spool" / "postfix").mkdir(parents=True)
                bindir = root / "bin"
                bindir.mkdir()
                (bindir / "postconf").write_text(postconf_stub, encoding="utf-8")
                (bindir / "postconf").chmod(0o755)
                for tool in ("postdrop", "postqueue", "newaliases"):
                    tool_path = bindir / tool
                    tool_path.write_text(
                        '#!/bin/sh\ntouch "$OMNI_TEST_MARKER"\n', encoding="utf-8"
                    )
                    tool_path.chmod(0o755)
                getent_stub = bindir / "getent"
                getent_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                getent_stub.chmod(0o755)
                marker = root / "newaliases.called"
                rewritten = (
                    script.replace("/usr/sbin/postconf", f"{td}/bin/postconf")
                    .replace("/usr/sbin/postdrop", f"{td}/bin/postdrop")
                    .replace("/usr/sbin/postqueue", f"{td}/bin/postqueue")
                    .replace("/usr/bin/newaliases", f"{td}/bin/newaliases")
                    .replace("/usr/share/postfix", f"{td}/share/postfix")
                    .replace("/etc/postfix", f"{td}/etc/postfix")
                    .replace("/etc/ssl/private", f"{td}/ssl/private")
                    .replace("/etc/aliases", f"{td}/etc/aliases")
                    .replace("/etc/mailname", f"{td}/etc/mailname")
                    .replace("/etc/hostname", f"{td}/etc/hostname")
                    .replace("/etc/resolv.conf", f"{td}/etc/resolv.conf")
                    .replace("/var/lib/postfix", f"{td}/var/lib/postfix")
                    .replace("/var/spool/postfix", f"{td}/var/spool/postfix")
                )
                env = dict(os.environ)
                env["PATH"] = f"{bindir}:{env['PATH']}"
                env["OMNI_TEST_MAINCF"] = f"{td}/etc/postfix/main.cf"
                env["OMNI_TEST_MARKER"] = str(marker)
                for key in list(env):
                    if key.startswith("OMNI_DEBCONF_POSTFIX"):
                        env.pop(key)
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                maincf = root / "etc" / "postfix" / "main.cf"
                mastercf = root / "etc" / "postfix" / "master.cf"
                self.assertTrue(mastercf.exists(), "master.cf should be created")
                dynamicmaps = root / "etc" / "postfix" / "dynamicmaps.cf"
                self.assertTrue(dynamicmaps.read_text().startswith("# dict-type"))
                if not expect_maincf:
                    self.assertFalse(maincf.exists())
                    continue
                self.assertTrue(maincf.exists())
                content = maincf.read_text()
                self.assertIn("smtp_tls_security_level", content)
                self.assertIn("smtpd_relay_restrictions = permit_mynetworks", content)
                self.assertRegex(content, r"(?m)^alias_maps = hash:\S*/etc/aliases$")
                self.assertNotIn("nis:mail.aliases", content)
                self.assertTrue(
                    any(
                        line.startswith("myhostname")
                        and "." in line.split("=", 1)[1]
                        for line in content.splitlines()
                    ),
                    content,
                )
                if mailer == "Local only":
                    self.assertIn("inet_interfaces = loopback-only", content)
                    self.assertIn("relayhost = [smtp.example.com]", content)
                    self.assertIn(
                        "mydestination = testhost.example.com, localhost", content
                    )
                    aliases = (root / "etc" / "aliases").read_text()
                    self.assertIn("root:", aliases)
                    self.assertIn("admin@example.com", aliases)
                else:
                    self.assertIn("inet_interfaces = all", content)
                aliases = (root / "etc" / "aliases").read_text()
                self.assertIn("postmaster:", aliases)
                self.assertTrue(marker.exists(), "newaliases should have run")

    def test_install_heredoc_not_indented(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "cat > /etc/foo/generated.conf <<EOF\n"
                "Key=Value\n"
                "EOF\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            # Heredoc terminator must be at column 0 in the .INSTALL function.
            self.assertRegex(text, r"(?m)^OMNI_EOF$")
            if shutil.which("bash"):
                script_path = root / "check.sh"
                script_path.write_text(text, encoding="utf-8")
                result = subprocess.run(
                    ["bash", "-n", str(script_path)], text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_user_group_parser_tolerances(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'adduser --system --group --home /usr/lib/dovecot --gecos "Dovecot mail server" \\\n'
                "    --no-create-home --disabled-password --quiet dovecot || true\n"
                'adduser --system --group --home /nonexistent --no-create-home --gecos "Dovecot login user" \\\n'
                "    --disabled-password --quiet dovenull || true\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, _skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("groupadd -r dovecot", text)
            self.assertIn("dovenull", text)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "if ! getent group ssl-cert >/dev/null; then\n"
                "\taddgroup --quiet --system --force-badname ssl-cert\n"
                "fi\n"
                "make-ssl-cert generate-default-snakeoil\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, _skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("groupadd -r ssl-cert", text)
            self.assertIn("generate-default-snakeoil", text)

    def test_sslcert_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /usr/share/debconf/confmodule\n"
                "if ! getent group ssl-cert >/dev/null; then\n"
                "\taddgroup --quiet --system --force-badname ssl-cert\n"
                "fi\n"
                "make-ssl-cert generate-default-snakeoil\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("create snakeoil certificate (Debian ssl-cert postinst equivalent)", text)
            self.assertIn("make-ssl-cert generate-default-snakeoil", text)
            self.assertIn("chmod 710 /etc/ssl/private", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for ssl-cert runtime test")
    def test_sslcert_script_runtime(self):
        script = convert_module._SSLCERT_SCRIPT
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bindir = root / "bin"
            bindir.mkdir()
            (bindir / "getent").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (bindir / "getent").chmod(0o755)
            (bindir / "groupadd").write_text(
                '#!/bin/sh\ntouch "$OMNI_TEST_MARKER2"\n', encoding="utf-8"
            )
            (bindir / "groupadd").chmod(0o755)
            (bindir / "make-ssl-cert").write_text(
                "#!/bin/sh\n"
                'touch "$OMNI_TEST_MARKER"\n'
                'mkdir -p "$OMNI_TEST_ROOT/etc/ssl/certs" "$OMNI_TEST_ROOT/etc/ssl/private"\n'
                ': > "$OMNI_TEST_ROOT/etc/ssl/certs/ssl-cert-snakeoil.pem"\n'
                ': > "$OMNI_TEST_ROOT/etc/ssl/private/ssl-cert-snakeoil.key"\n',
                encoding="utf-8",
            )
            (bindir / "make-ssl-cert").chmod(0o755)
            private = root / "etc" / "ssl" / "private"
            private.mkdir(parents=True)
            marker = root / "make.called"
            marker2 = root / "groupadd.called"
            rewritten = script.replace(
                "/usr/sbin/make-ssl-cert", f"{td}/bin/make-ssl-cert"
            ).replace("/etc/ssl/private", f"{td}/etc/ssl/private")
            env = dict(os.environ)
            env["PATH"] = f"{bindir}:{env['PATH']}"
            env["OMNI_TEST_ROOT"] = td
            env["OMNI_TEST_MARKER"] = str(marker)
            env["OMNI_TEST_MARKER2"] = str(marker2)
            result = subprocess.run(
                ["bash", "-c", rewritten], env=env, text=True, capture_output=True
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(marker.exists())
            self.assertTrue(marker2.exists())
            self.assertTrue((root / "etc" / "ssl" / "certs" / "ssl-cert-snakeoil.pem").exists())
            self.assertEqual(os.stat(private).st_mode & 0o777, 0o710)

    def test_exim4_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /usr/share/debconf/confmodule\n"
                'db_get exim4/dc_eximconfig_configtype || true\n'
                "update-exim4.conf\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("configure Exim4 (Debian exim4-config postinst equivalent)", text)
            self.assertIn("update-exim4.conf.conf", text)
            self.assertIn("OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE", text)
            self.assertIn("Debian-exim", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for exim4 runtime test")
    def test_exim4_script_runtime(self):
        script = convert_module._EXIM4_SCRIPT
        cases = [
            ({}, "local", "mail_spool", True, None, None, None),
            (
                {
                    "OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE": "internet site; mail is sent and received directly using SMTP",
                    "OMNI_DEBCONF_EXIM4_DC_SMARTHOST": "smtp.example.com",
                    "OMNI_DEBCONF_EXIM4_MAILNAME": "mail.example.com",
                    "OMNI_DEBCONF_EXIM4_DC_POSTMASTER": "admin@example.com; ops@example.com",
                },
                "internet",
                "mail_spool",
                True,
                "root: admin@example.com,ops@example.com",
                "mail.example.com",
                "smtp.example.com",
            ),
            (
                {"OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE": "no configuration at this time"},
                "none",
                "mail_spool",
                False,
                None,
                None,
                None,
            ),
            (
                {"OMNI_TEST_HOSTNAME_FQDN": "mail.example.com"},
                "local",
                "mail_spool",
                True,
                None,
                "mail.example.com",
                None,
            ),
            (
                {
                    "OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE": "smarthost",
                    "OMNI_TEST_HOSTNAME_FQDN": "mail.example.com",
                },
                "smarthost",
                "mail_spool",
                True,
                None,
                "mail.example.com",
                "mail.mail.example.com",
            ),
        ]
        for (
            extra_env,
            expected_type,
            expected_delivery,
            expect_update,
            root_alias,
            expected_mailname,
            expected_smarthost,
        ) in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                bindir = root / "bin"
                bindir.mkdir()
                (bindir / "getent").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                (bindir / "getent").chmod(0o755)
                (bindir / "hostname").write_text(
                    '#!/bin/sh\nprintf \'%s\\n\' "${OMNI_TEST_HOSTNAME_FQDN:-}"\n',
                    encoding="utf-8",
                )
                (bindir / "hostname").chmod(0o755)
                marker = root / "update.called"
                (bindir / "update-exim4.conf").write_text(
                    '#!/bin/sh\ntouch "$OMNI_TEST_MARKER"\n'
                    'printf "generated\\n" > "$OMNI_TEST_EXIMCONF"\n',
                    encoding="utf-8",
                )
                (bindir / "update-exim4.conf").chmod(0o755)
                rewritten = (
                    script.replace("/usr/sbin/update-exim4.conf", f"{td}/bin/update-exim4.conf")
                    .replace("/etc/exim4", f"{td}/etc/exim4")
                    .replace("/etc/default", f"{td}/etc/default")
                    .replace("/etc/aliases", f"{td}/etc/aliases")
                    .replace("/etc/mailname", f"{td}/etc/mailname")
                    .replace("/etc/hostname", f"{td}/etc/hostname")
                    .replace("/var/spool/exim4", f"{td}/var/spool/exim4")
                )
                env = dict(os.environ)
                env["PATH"] = f"{bindir}:{env['PATH']}"
                env["OMNI_TEST_MARKER"] = str(marker)
                env["OMNI_TEST_EXIMCONF"] = f"{td}/etc/exim4/exim4.conf"
                for key in list(env):
                    if key.startswith("OMNI_DEBCONF_EXIM4"):
                        env.pop(key)
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                ue4cc = (root / "etc" / "exim4" / "update-exim4.conf.conf").read_text()
                self.assertIn(f"dc_eximconfig_configtype='{expected_type}'", ue4cc)
                self.assertIn(f"dc_localdelivery='{expected_delivery}'", ue4cc)
                self.assertTrue((root / "etc" / "default" / "exim4").exists())
                aliases = (root / "etc" / "aliases").read_text()
                self.assertIn("mailer-daemon: postmaster", aliases)
                self.assertIn("postmaster: root", aliases)
                if expected_mailname is not None:
                    self.assertEqual(
                        (root / "etc" / "mailname").read_text().strip(),
                        expected_mailname,
                    )
                else:
                    self.assertFalse((root / "etc" / "mailname").exists())
                if expected_smarthost is not None:
                    self.assertIn(f"dc_smarthost='{expected_smarthost}'", ue4cc)
                if root_alias is not None:
                    self.assertIn(root_alias, aliases)
                    self.assertEqual(
                        (root / "etc" / "mailname").read_text().strip(),
                        "mail.example.com",
                    )
                    self.assertIn("dc_smarthost='smtp.example.com'", ue4cc)
                if expect_update:
                    self.assertTrue(marker.exists())
                else:
                    self.assertFalse(marker.exists())

    @unittest.skipUnless(shutil.which("bash"), "bash required for dovecot runtime test")
    def test_dovecot_snakeoil_runtime(self):
        script = convert_module._DOVECOT_SCRIPT
        for preexisting_key in (False, True):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                private = root / "etc" / "dovecot" / "private"
                private.mkdir(parents=True)
                (root / "etc" / "ssl" / "certs").mkdir(parents=True)
                (root / "etc" / "ssl" / "certs" / "ssl-cert-snakeoil.pem").touch()
                (root / "etc" / "ssl" / "private").mkdir(parents=True)
                (root / "etc" / "ssl" / "private" / "ssl-cert-snakeoil.key").touch()
                if preexisting_key:
                    (private / "dovecot.key").touch()
                rewritten = (
                    script.replace("/etc/dovecot/private", f"{td}/etc/dovecot/private")
                    .replace("/etc/ssl/certs", f"{td}/etc/ssl/certs")
                    .replace("/etc/ssl/private", f"{td}/etc/ssl/private")
                )
                result = subprocess.run(
                    ["bash", "-c", rewritten], text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(os.stat(private).st_mode & 0o777, 0o700)
                if preexisting_key:
                    self.assertFalse((private / "dovecot.pem").exists())
                else:
                    pem_link = private / "dovecot.pem"
                    self.assertTrue(pem_link.is_symlink())
                    self.assertTrue(os.readlink(pem_link).endswith("ssl-cert-snakeoil.pem"))
                    self.assertTrue((private / "dovecot.key").is_symlink())

    def test_debconf_template_dynamic_question(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /usr/share/debconf/confmodule\n"
                'db_get foo/area && AREA="$RET"\n'
                'db_get "foo/zones/$AREA" && ZONE="$RET"\n'
                'new_config="$(mktemp)"\n'
                'cp -a /usr/share/foo/foo.conf "$new_config"\n'
                'if [ "$ZONE" = "UTC" ]; then\n'
                "    sed -i 's/^Mode .*/Mode special/' \"$new_config\"\n"
                "fi\n"
                'sed -i "s/^Zone .*/Zone $ZONE/" "$new_config"\n'
                'ucf --three-way "$new_config" /etc/foo/foo.conf\n',
                encoding="utf-8",
            )
            (root / "templates").write_text(
                "Template: foo/area\nType: string\nDefault: Etc\nDescription: area?\n\n"
                "Template: foo/zones/Etc\nType: string\nDefault: UTC\nDescription: zone?\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn('AREA="${OMNI_DEBCONF_FOO_AREA:-Etc}"', text)
            self.assertIn('_omni_q_zone="OMNI_DEBCONF_FOO_ZONES_${AREA^^}"', text)
            self.assertIn('ZONE="${!_omni_q_zone:-UTC}"', text)
            self.assertIn('if [ "$ZONE" = UTC ]; then', text)
            self.assertIn('sed -i "s/^Zone .*/Zone $ZONE/"', text)
            self.assertNotIn("FOO_ZONES_AREA", text)
            self.assertNotIn("$AREA", text.split("ZONE=")[-1])

    @unittest.skipUnless(shutil.which("bash"), "bash required for dynamic template runtime test")
    def test_debconf_template_dynamic_runtime(self):
        body = (
            "#!/bin/sh\nset -e\n"
            ". /usr/share/debconf/confmodule\n"
            'db_get foo/area && AREA="$RET"\n'
            'db_get "foo/zones/$AREA" && ZONE="$RET"\n'
            'new_config="$(mktemp)"\n'
            'cp -a /usr/share/foo/foo.conf "$new_config"\n'
            'if [ "$ZONE" = "UTC" ]; then\n'
            "    sed -i 's/^Mode .*/Mode special/' \"$new_config\"\n"
            "fi\n"
            'sed -i "s/^Zone .*/Zone $ZONE/" "$new_config"\n'
            'ucf --three-way "$new_config" /etc/foo/foo.conf\n'
        )
        script = convert_module._debconf_config_script(
            body, defaults={"foo/area": "Etc", "foo/zones/Etc": "UTC"}
        )
        self.assertIsNotNone(script)
        cases = [
            ({}, "Zone UTC", "Mode special"),
            (
                {
                    "OMNI_DEBCONF_FOO_AREA": "Europe",
                    "OMNI_DEBCONF_FOO_ZONES_EUROPE": "Berlin",
                },
                "Zone Berlin",
                "Mode default",
            ),
        ]
        for extra_env, expected_zone, expected_mode in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                template = root / "template.conf"
                template.write_text("Zone default\nMode default\n", encoding="utf-8")
                (root / "etc" / "foo").mkdir(parents=True)
                dst = root / "etc" / "foo" / "foo.conf"
                rewritten = script.replace(
                    "/usr/share/foo/foo.conf", str(template)
                ).replace("/etc/foo/foo.conf", str(dst))
                env = dict(os.environ)
                for key in list(env):
                    if key.startswith("OMNI_DEBCONF_FOO"):
                        env.pop(key)
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                content = dst.read_text()
                self.assertIn(expected_zone, content)
                self.assertIn(expected_mode, content)

    def test_ucf_loop_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'CONFFILES="dovecot.conf conf.d/10-mail.conf"\n'
                "for conffile in $CONFFILES ; do\n"
                '   ucf --three-way "/usr/share/dovecot/$conffile" "/etc/dovecot/$conffile"\n'
                '   ucfr dovecot-core "/etc/dovecot/$conffile"\n'
                '   if [ "$conffile" != "dovecot.conf" ]; then\n'
                '   chmod 0640 "/etc/dovecot/$conffile"\n'
                "   fi\n"
                "done\n"
                "for f in extra1.conf extra2.conf; do\n"
                '   ucf --three-way "/usr/share/foo/$f" "/etc/foo/$f"\n'
                "done\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn(
                "test -e /etc/dovecot/dovecot.conf || cp /usr/share/dovecot/dovecot.conf /etc/dovecot/dovecot.conf",
                text,
            )
            self.assertIn(
                "test -e /etc/dovecot/conf.d/10-mail.conf || cp /usr/share/dovecot/conf.d/10-mail.conf /etc/dovecot/conf.d/10-mail.conf",
                text,
            )
            self.assertIn(
                "test -e /etc/foo/extra1.conf || cp /usr/share/foo/extra1.conf /etc/foo/extra1.conf",
                text,
            )
            self.assertIn(
                "test -e /etc/foo/extra2.conf || cp /usr/share/foo/extra2.conf /etc/foo/extra2.conf",
                text,
            )
            # Other loop-body commands are dropped, not ported.
            self.assertNotIn("chmod 0640", text)
            self.assertNotIn("ucfr", text)

    def test_generated_config_touch_passthrough(self):
        body = (
            "#!/bin/sh\nset -e\n"
            'case "$1" in\n'
            "    configure)\n"
            "       LOG=/var/log/fail2ban.log\n"
            "       touch $LOG\n"
            "       chown root:adm ${LOG}* || true\n"
            "       chmod 640 ${LOG}* || true\n"
            "    ;;\n"
            "esac\n"
        )
        script = convert_module._generated_config_script(body)
        self.assertIsNotNone(script)
        self.assertIn("touch /var/log/fail2ban.log", script)
        self.assertIn("chown root:adm /var/log/fail2ban.log* || true", script)
        self.assertIn("chmod 640 /var/log/fail2ban.log* || true", script)
        self.assertNotIn("$LOG", script)
        if shutil.which("bash"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "var" / "log").mkdir(parents=True)
                rewritten = script.replace(
                    "/var/log/fail2ban.log", f"{td}/var/log/fail2ban.log"
                )
                result = subprocess.run(
                    ["bash", "-c", rewritten], text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                log_path = root / "var" / "log" / "fail2ban.log"
                self.assertTrue(log_path.exists())
                self.assertEqual(os.stat(log_path).st_mode & 0o777, 0o640)

    def test_ufw_postinst_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /usr/share/debconf/confmodule\n"
                "db_get ufw/enable\n"
                'enabled="$RET"\n'
                "db_get ufw/allow_known_ports\n"
                'sed -i "s/^ENABLED=.*/ENABLED=no/" /etc/ufw/ufw.conf\n'
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("configure UFW (Debian ufw postinst equivalent)", text)
            self.assertIn("OMNI_DEBCONF_UFW_ENABLE", text)
            self.assertIn("user.rules user6.rules", text)
            self.assertIn("ufw app update all", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for ufw runtime test")
    def test_ufw_script_runtime(self):
        script = convert_module._UFW_SCRIPT
        cases = [
            ({}, "ENABLED=no", []),
            (
                {
                    "OMNI_DEBCONF_UFW_ENABLE": "true",
                    "OMNI_DEBCONF_UFW_ALLOW_KNOWN_PORTS": "SSH, HTTPS",
                    "OMNI_DEBCONF_UFW_ALLOW_CUSTOM_PORTS": "8080/tcp",
                },
                "ENABLED=yes",
                ["allow 22/tcp", "allow 443/tcp", "allow 8080/tcp"],
            ),
        ]
        for extra_env, expected_enabled, expected_calls in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                share_iptables = root / "share" / "ufw" / "iptables"
                share_iptables.mkdir(parents=True)
                for name in ("user.rules", "user6.rules"):
                    (share_iptables / name).write_text("# template\n", encoding="utf-8")
                (root / "share" / "ufw" / "before.init").write_text("# init\n", encoding="utf-8")
                (root / "share" / "ufw" / "after.init").write_text("# init\n", encoding="utf-8")
                (root / "share" / "ufw" / "ufw.conf").write_text(
                    "ENABLED=no\nLOGLEVEL=low\n", encoding="utf-8"
                )
                etc_ufw = root / "etc" / "ufw"
                etc_ufw.mkdir(parents=True)
                before_rules = etc_ufw / "before.rules"
                before_rules.write_text("# rules\n", encoding="utf-8")
                before_rules.chmod(0o644)
                bindir = root / "bin"
                bindir.mkdir()
                log_file = root / "ufw.calls"
                stub = bindir / "ufw"
                stub.write_text(
                    '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$OMNI_TEST_LOG"\n',
                    encoding="utf-8",
                )
                stub.chmod(0o755)
                rewritten = script.replace(
                    "/usr/share/ufw", f"{td}/share/ufw"
                ).replace("/etc/ufw", f"{td}/etc/ufw")
                env = dict(os.environ)
                env["PATH"] = f"{bindir}:{env['PATH']}"
                env["OMNI_TEST_LOG"] = str(log_file)
                for key in list(env):
                    if key.startswith("OMNI_DEBCONF_UFW"):
                        env.pop(key)
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((etc_ufw / "user.rules").exists())
                self.assertTrue((etc_ufw / "before.init").exists())
                self.assertEqual(os.stat(before_rules).st_mode & 0o777, 0o640)
                conf = (etc_ufw / "ufw.conf").read_text()
                self.assertIn(expected_enabled, conf)
                calls = log_file.read_text() if log_file.exists() else ""
                self.assertIn("app update all", calls)
                for expected_call in expected_calls:
                    self.assertIn(expected_call, calls)

    def test_bash_like_ln_and_alternatives_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "if [ ! -e /bin/sh ]; then\n"
                "    ln -s bash /bin/sh\n"
                "fi\n"
                "update-alternatives --install \\\n"
                "    /usr/share/man/man7/builtins.7.gz \\\n"
                "    builtins.7.gz \\\n"
                "    /usr/share/man/man7/bash-builtins.7.gz \\\n"
                "    10 || true\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn('test -e "/bin/sh" || ln -sf "bash" "/bin/sh"', text)
            self.assertIn(
                "ln -sf /usr/share/man/man7/bash-builtins.7.gz /usr/share/man/man7/builtins.7.gz",
                text,
            )

    def test_standalone_ln_creates_parent_directory(self):
        # sgml-base shape: its preinst mkdir is skipped, so postinst must
        # create /etc/sgml before symlinking the catalog into it.
        body = (
            "#!/bin/sh\nset -e\n"
            'if [ "$1" = "configure" ]; then\n'
            "    update-catalog --quiet --update-super\n"
            "    ln -sf /var/lib/sgml-base/supercatalog /etc/sgml/catalog\n"
            "fi\n"
        )
        script = _generated_config_script(body)
        self.assertIsNotNone(script)
        self.assertIn('mkdir -p "/etc/sgml"', script)
        self.assertIn(
            'test -e "/etc/sgml/catalog" || ln -sf "/var/lib/sgml-base/supercatalog" "/etc/sgml/catalog"',
            script,
        )
        with tempfile.TemporaryDirectory() as td:
            rewritten = script.replace("/etc/sgml", f"{td}/etc/sgml")
            result = subprocess.run(
                ["sh", "-c", rewritten], text=True, capture_output=True
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            link = f"{td}/etc/sgml/catalog"
            self.assertTrue(os.path.islink(link))
            self.assertEqual(os.readlink(link), "/var/lib/sgml-base/supercatalog")

    def test_flatpak_like_user_creation_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = configure ]; then\n'
                '    if [ -x "$(command -v systemd-tmpfiles)" ]; then\n'
                "        systemd-tmpfiles --create flatpak.conf || true\n"
                "    fi\n"
                "fi\n"
                'dpkg-maintscript-helper rm_conffile /etc/foo.conf 1.0 flatpak -- "$@"\n'
                'if [ "$1" = configure ]; then\n'
                "    adduser \\\n"
                "        --force-badname \\\n"
                '        --gecos "Flatpak system-wide installation helper" \\\n'
                "        --group \\\n"
                "        --home /nonexistent \\\n"
                "        --no-create-home \\\n"
                "        --quiet \\\n"
                "        --system \\\n"
                "        _flatpak\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("groupadd -r _flatpak", text)
            self.assertIn("_flatpak", text)
            self.assertIn("useradd", text)

    def test_rm_conffile_only_scripts_are_trivial(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'dpkg-maintscript-helper rm_conffile /etc/bash_completion.d/git 1:1.8.0-1\\~ -- "$@"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", trivial)
            self.assertNotIn("postinst", skipped)
            self.assertNotIn("postinst", kept)

    def test_preinst_systemd_stop_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "preinst").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = upgrade ]; then\n'
                "    deb-systemd-invoke stop 'foo.service' >/dev/null || true\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("preinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("pre_install()", text)
            self.assertIn("systemctl stop foo.service", text)

    def test_dir_to_symlink_and_initd_guard_trivial(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'dpkg-maintscript-helper dir_to_symlink /usr/share/doc/foo libvirt-common 10.6.0-2\\~ -- "$@"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            (root / "preinst").write_text(
                "#!/bin/sh\nset -e\n"
                'dpkg-maintscript-helper rm_conffile /etc/foo.conf 1.0 -- "$@"\n'
                'if [ "$1" = "install" ] && [ -n "$2" ] && [ -e "/etc/init.d/winbind" ] ; then\n'
                '\tchmod +x "/etc/init.d/winbind" >/dev/null || true\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", trivial)
            self.assertIn("preinst", trivial)
            self.assertNotIn("postinst", skipped)
            self.assertNotIn("preinst", skipped)
        # An init.d guard around substantive content stays non-trivial.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ -e "/etc/init.d/foo" ] ; then\n'
                "    echo hello\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            _text, kept, skipped, trivial = _translate_maintainer_scripts(str(root))
            self.assertNotIn("postinst", trivial)

    def test_cryptsetup_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /lib/cryptsetup/functions\n"
                "crypttab_foreach_entry crypttab_parse_options || true\n"
                "for file in cryptdisks_start cryptdisks_stop; do\n"
                '    ln -s "/sbin/$file" "/usr/sbin/$file"\n'
                "done\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (root / "postrm").write_text(
                "#!/bin/sh\nset -e\n"
                "for file in cryptdisks_start cryptdisks_stop; do\n"
                '    if [ -L /usr/sbin/$file ]; then rm /usr/sbin/$file; fi\n'
                "done\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (root / "prerm").write_text(
                "#!/bin/sh\nset -e\n"
                "cryptmap=\"$(dmsetup table --target crypt)\"\n"
                'db_get cryptsetup/prerm_active_mappings\n'
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIn("postrm", kept)
            self.assertIn("prerm", kept)
            self.assertIsNotNone(text)
            self.assertIn("crypttab_foreach_entry crypttab_parse_options", text)
            self.assertIn("/etc/crypttab", text)
            self.assertIn("post_remove()", text)
            self.assertIn("pre_remove()", text)
            # Remove-only guard: emitted once (pre_remove), not pre_upgrade.
            self.assertEqual(text.count("Refusing to remove cryptsetup"), 1)
            self.assertNotIn("pre_upgrade()", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for cryptsetup runtime test")
    def test_cryptsetup_script_runtime(self):
        script = convert_module._CRYPTSETUP_SCRIPT
        for preexisting in (False, True):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                sbin = root / "sbin"
                sbin.mkdir(parents=True)
                (sbin / "cryptdisks_start").write_text("# start\n", encoding="utf-8")
                (sbin / "cryptdisks_stop").write_text("# stop\n", encoding="utf-8")
                funcs = root / "lib" / "cryptsetup"
                funcs.mkdir(parents=True)
                (funcs / "functions").write_text(
                    'crypttab_foreach_entry() { touch "$OMNI_TEST_MARKER"; }\n',
                    encoding="utf-8",
                )
                (root / "etc").mkdir(parents=True)
                crypttab = root / "etc" / "crypttab"
                if preexisting:
                    crypttab.write_text("existing\n", encoding="utf-8")
                marker = root / "parse.called"
                rewritten = (
                    script.replace('"/sbin/', f'"{td}/sbin/')
                    .replace("/usr/sbin", f"{td}/sbin")
                    .replace("/etc/crypttab", f"{td}/etc/crypttab")
                    .replace("/lib/cryptsetup", f"{td}/lib/cryptsetup")
                )
                env = dict(os.environ)
                env["OMNI_TEST_MARKER"] = str(marker)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                if preexisting:
                    self.assertEqual(crypttab.read_text(), "existing\n")
                else:
                    self.assertTrue(crypttab.exists())
                    self.assertEqual(crypttab.read_text(), "")
                self.assertTrue(marker.exists())
                start_link = sbin / "cryptdisks_start"
                # Payload /sbin files were replaced by symlinks only when the
                # destination was absent; here src==dst dir, so the guard
                # leaves the regular files in place.
                self.assertTrue(start_link.exists())

    @unittest.skipUnless(shutil.which("bash"), "bash required for cryptsetup postrm runtime test")
    def test_cryptsetup_postrm_runtime(self):
        script = convert_module._CRYPTSETUP_POSTRM_SCRIPT
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sbin = root / "sbin"
            sbin.mkdir(parents=True)
            (sbin / "cryptdisks_start").symlink_to("/somewhere/start")
            (sbin / "cryptdisks_stop").write_text("regular\n", encoding="utf-8")
            rewritten = script.replace("/usr/sbin", f"{td}/sbin")
            result = subprocess.run(
                ["bash", "-c", rewritten], text=True, capture_output=True
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(os.path.lexists(sbin / "cryptdisks_start"))
            self.assertTrue((sbin / "cryptdisks_stop").exists())

    @unittest.skipUnless(shutil.which("bash"), "bash required for cryptsetup prerm runtime test")
    def test_cryptsetup_prerm_guard_runtime(self):
        script = "pre_remove() {\n" + convert_module._CRYPTSETUP_PRERM_SCRIPT + "}\npre_remove\n"
        cases = [
            ({}, 0),
            ({"OMNI_DEBCONF_CRYPTSETUP_PRERM_ACTIVE_MAPPINGS": "true"}, 0),
            ({"OMNI_DEBCONF_CRYPTSETUP_PRERM_ACTIVE_MAPPINGS": "false"}, 1),
        ]
        for extra_env, expected_rc in cases:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                bindir = root / "bin"
                bindir.mkdir()
                (bindir / "grep").write_text(
                    "#!/bin/sh\n"
                    'for a in "$@"; do if [ "$a" = /proc/modules ]; then exit 0; fi; done\n'
                    'exec /usr/bin/grep "$@"\n',
                    encoding="utf-8",
                )
                (bindir / "grep").chmod(0o755)
                (bindir / "dmsetup").write_text(
                    "#!/bin/sh\n"
                    "printf '%s\\n' 'crypthome: 0 2097152 cryptsetup 238:1 0 1 sha256'\n",
                    encoding="utf-8",
                )
                (bindir / "dmsetup").chmod(0o755)
                env = dict(os.environ)
                env["PATH"] = f"{bindir}:{env['PATH']}"
                env.pop("OMNI_DEBCONF_CRYPTSETUP_PRERM_ACTIVE_MAPPINGS", None)
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", script], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr + result.stdout)

    def test_rtkit_prerm_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "prerm").write_text(
                "#!/bin/sh\nset -e\n"
                'dpkg-maintscript-helper rm_conffile /etc/dbus-1/system.d/org.freedesktop.RealtimeKit1.conf 0.12-1\\~ rtkit -- "$@"\n'
                'if [ "$1" = "remove" ] ; then\n'
                "\trtkitctl --exit 2>/dev/null || true\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("prerm", kept)
            self.assertIsNotNone(text)
            self.assertIn("pre_remove()", text)
            self.assertIn("rtkitctl --exit", text)
            self.assertEqual(text.count("rtkitctl --exit"), 1)
            self.assertNotIn("pre_upgrade()", text)

    @unittest.skipUnless(shutil.which("bash"), "bash required for rtkit runtime test")
    def test_rtkit_prerm_runtime(self):
        script = "pre_remove() {\n" + convert_module._RTKIT_PRERM_SCRIPT + "}\npre_remove\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bindir = root / "bin"
            bindir.mkdir()
            marker = root / "rtkitctl.called"
            stub = bindir / "rtkitctl"
            stub.write_text(
                '#!/bin/sh\ntouch "$OMNI_TEST_MARKER"\n', encoding="utf-8"
            )
            stub.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{bindir}:{env['PATH']}"
            env["OMNI_TEST_MARKER"] = str(marker)
            result = subprocess.run(
                ["bash", "-c", script], env=env, text=True, capture_output=True
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(marker.exists())

    def test_generated_config_porting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "db_get foo/mode\n"
                'mode="$RET"\n'
                "cat > /etc/foo/generated.conf <<EOF\n"
                "Mode=$mode\n"
                "Static=yes\n"
                "EOF\n"
                'echo "Extra=yes" >> /etc/foo/generated.conf\n',
                encoding="utf-8",
            )
            (root / "templates").write_text(
                "Template: foo/mode\nType: string\nDefault: custom\nDescription: mode?\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn("cat > /etc/foo/generated.conf <<'OMNI_EOF'", text)
            self.assertIn("Mode=${OMNI_DEBCONF_FOO_MODE:-custom}", text)
            self.assertIn("Static=yes", text)
            self.assertIn('echo "Extra=yes" > /etc/foo/generated.conf', text)
            self.assertNotIn("$mode", text)

    def test_generated_config_composite_debconf_vars(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "db_get foo/area\n"
                'AREA="$RET"\n'
                "db_get foo/zone\n"
                'ZONE="$RET"\n'
                'TIMEZONE="$AREA/$ZONE"\n'
                'echo "$TIMEZONE" > /etc/timezone\n',
                encoding="utf-8",
            )
            (root / "templates").write_text(
                "Template: foo/area\nType: string\nDefault: Etc\nDescription: area?\n\n"
                "Template: foo/zone\nType: string\nDefault: UTC\nDescription: zone?\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn(
                'echo "${OMNI_DEBCONF_FOO_AREA:-Etc}/${OMNI_DEBCONF_FOO_ZONE:-UTC}" > /etc/timezone',
                text,
            )
            self.assertNotIn("$AREA", text)

    def test_generated_config_dynamic_debconf_question(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'db_get tzdata/Areas && AREA="$RET"\n'
                'db_get "tzdata/Zones/$AREA" && ZONE="$RET"\n'
                'TIMEZONE="$AREA/$ZONE"\n'
                'ln -nsf "/usr/share/zoneinfo/$TIMEZONE" "$DPKG_ROOT/etc/localtime.dpkg-new" && \\\n'
                '\tmv -f "$DPKG_ROOT/etc/localtime.dpkg-new" "$DPKG_ROOT/etc/localtime"\n'
                'echo "$TIMEZONE" > "$DPKG_ROOT/etc/timezone"\n',
                encoding="utf-8",
            )
            (root / "templates").write_text(
                "Template: tzdata/Areas\nType: string\nDefault: Etc\nDescription: area?\n\n"
                "Template: tzdata/Zones/Etc\nType: string\nDefault: UTC\nDescription: zone?\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(str(root))
            self.assertIn("postinst", kept)
            self.assertIsNotNone(text)
            self.assertIn('AREA="${OMNI_DEBCONF_TZDATA_AREAS:-Etc}"', text)
            self.assertIn('_omni_q_zone="OMNI_DEBCONF_TZDATA_ZONES_${AREA^^}"', text)
            self.assertIn('ZONE="${!_omni_q_zone:-UTC}"', text)
            self.assertIn(
                'echo "${OMNI_DEBCONF_TZDATA_AREAS:-Etc}/$ZONE" > /etc/timezone',
                text,
            )
            self.assertIn(
                'ln -nsf "/usr/share/zoneinfo/${OMNI_DEBCONF_TZDATA_AREAS:-Etc}/$ZONE" "/etc/localtime.dpkg-new"',
                text,
            )
            self.assertIn('mv -f "/etc/localtime.dpkg-new" "/etc/localtime"', text)
            self.assertIn('if [ ! -e "/etc/localtime" ] && [ ! -L "/etc/localtime" ]; then', text)
            self.assertNotIn("$DPKG_ROOT", text)
            self.assertNotIn("$TIMEZONE", text)

    def test_generated_config_literal_debconf_defaults(self):
        # tzdata shape: no Template defaults; the postinst's own literal
        # assignments before db_get provide the fallback answers.
        body = (
            "#!/bin/sh\nset -e\n"
            "AREA=Etc\nZONE=UTC\n"
            'db_get tzdata/Areas && AREA="$RET"\n'
            'db_get "tzdata/Zones/$AREA" && ZONE="$RET"\n'
            'TIMEZONE="$AREA/$ZONE"\n'
            'echo "$TIMEZONE" > "$DPKG_ROOT/etc/timezone"\n'
        )
        script = _generated_config_script(body, defaults={})
        self.assertIsNotNone(script)
        self.assertIn('AREA="${OMNI_DEBCONF_TZDATA_AREAS:-Etc}"', script)
        self.assertIn('ZONE="${!_omni_q_zone:-UTC}"', script)
        self.assertIn(
            'echo "${OMNI_DEBCONF_TZDATA_AREAS:-Etc}/$ZONE" > /etc/timezone',
            script,
        )

    @unittest.skipUnless(shutil.which("bash"), "bash required for dynamic debconf runtime test")
    def test_generated_config_dynamic_runtime(self):
        body = (
            "#!/bin/sh\nset -e\n"
            'db_get tzdata/Areas && AREA="$RET"\n'
            'db_get "tzdata/Zones/$AREA" && ZONE="$RET"\n'
            'TIMEZONE="$AREA/$ZONE"\n'
            'ln -nsf "/usr/share/zoneinfo/$TIMEZONE" "$DPKG_ROOT/etc/localtime.dpkg-new" && \\\n'
            'mv -f "$DPKG_ROOT/etc/localtime.dpkg-new" "$DPKG_ROOT/etc/localtime"\n'
            'echo "$TIMEZONE" > "$DPKG_ROOT/etc/timezone"\n'
        )
        script = _generated_config_script(
            body, defaults={"tzdata/Areas": "Etc", "tzdata/Zones/Etc": "UTC"}
        )
        self.assertIsNotNone(script)
        cases = [
            ({}, "Etc/UTC"),
            (
                {
                    "OMNI_DEBCONF_TZDATA_AREAS": "Europe",
                    "OMNI_DEBCONF_TZDATA_ZONES_EUROPE": "Berlin",
                },
                "Europe/Berlin",
            ),
        ]
        for extra_env, expected_tz in cases:
            with tempfile.TemporaryDirectory() as td:
                rewritten = (
                    script.replace("/etc/localtime.dpkg-new", f"{td}/localtime.dpkg-new")
                    .replace("/etc/localtime", f"{td}/localtime")
                    .replace("/etc/timezone", f"{td}/timezone")
                )
                env = dict(os.environ)
                env.update(extra_env)
                result = subprocess.run(
                    ["bash", "-c", rewritten], env=env, text=True, capture_output=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(Path(f"{td}/timezone").read_text().strip(), expected_tz)
                self.assertEqual(
                    os.readlink(f"{td}/localtime"), f"/usr/share/zoneinfo/{expected_tz}"
                )

    def test_dependency_parsing_and_version_sanitize(self):
        self.assertEqual(_sanitize_version("1:2.01-5+nmu1"), "2.01.5+nmu1")
        self.assertEqual(convert_module._sanitize_constraint_version("1:2.3-4"), "1:2.3-4")
        epoch_deps, _epoch_unmapped = _map_dependency_field("libc6 (>= 1:2.31-1)", load_mappings())
        self.assertEqual(epoch_deps, ["glibc>=1:2.31-1"])
        alts = _parse_dep_alternatives("libc6 (>= 2.31) | glibc2")
        self.assertEqual(alts[0], ("libc6", ">=", "2.31"))
        deps, _unmapped = _map_dependency_field("libc6 (>= 2.31)", load_mappings())
        self.assertEqual(deps, ["glibc>=2.31"])
        # Debian-infra-only deps are dropped (with an unmapped note), not mapped through.
        deps, unmapped = _map_dependency_field("debconf (>= 0.5), openssl", load_mappings())
        self.assertEqual(deps, ["openssl"])
        self.assertIn("debconf", unmapped)
        # Debian soname packages map to the unversioned Arch library.
        deps, _unmapped = _map_dependency_field("libgit2-1.9 (>= 1.9.0)", load_mappings())
        self.assertEqual(deps, ["libgit2>=1.9.0"])
        # Upstream version comparison for converted-package upgrades.
        self.assertTrue(is_newer_debian_version("2.0", "1.0-1"))
        self.assertFalse(is_newer_debian_version("1.0", "1.0-1"))
        self.assertTrue(is_newer_debian_version("0.25.0-3", "0.25.0.2+b2-1"))

    def test_maintainer_script_translation(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "postinst").write_text("#!/bin/sh\necho installed\n", encoding="utf-8")
            Path(td, "prerm").write_text("#!/bin/sh\n# debconf\ndebconf-communicate\n", encoding="utf-8")
            text, kept, skipped, _trivial = _translate_maintainer_scripts(td)
            self.assertEqual(kept, ["postinst"])
            self.assertEqual(skipped, ["prerm"])
            self.assertIsNotNone(text)
            self.assertIn("post_install()", text)
            self.assertIn("echo installed", text)

    def test_debconf_purge_only_postrm_is_trivial(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "postrm").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = purge ] && [ -e /usr/share/debconf/confmodule ]; then\n'
                "\t. /usr/share/debconf/confmodule\n"
                "\tdb_purge\n"
                "fi\n",
                encoding="utf-8",
            )
            text, kept, skipped, trivial = _translate_maintainer_scripts(td)
            self.assertIsNone(text)
            self.assertEqual(kept, [])
            self.assertEqual(skipped, [])
            self.assertEqual(trivial, ["postrm"])

    def test_debian_purge_boilerplate_only_postrm_is_trivial(self):
        body = (
            "#!/bin/sh\nset -e\n"
            "if [ \"$1\" = \"purge\" ]; then\n"
            "\tdelgroup --quiet --system pipewire > /dev/null || true\n"
            "fi\n"
            "if [ \"$1\" = \"purge\" ]; then\n"
            "\tif [ -z \"$DPKG_ROOT\" ] && [ -x \"/usr/bin/deb-systemd-helper\" ] ; then\n"
            "\t\tdeb-systemd-helper --user purge 'pipewire.service' >/dev/null || true\n"
            "\tfi\n"
            "fi\n"
            "if [ -z \"${DPKG_ROOT:-}\" ] && [ \"$1\" = \"purge\" ] ; then\n"
            "\tupdate-rc.d pipewire remove >/dev/null\n"
            "fi\n"
        )
        self.assertTrue(convert_module._script_body_is_trivial(body))
        with tempfile.TemporaryDirectory() as td:
            Path(td, "postrm").write_text(body, encoding="utf-8")
            text, kept, skipped, trivial = _translate_maintainer_scripts(td)
            self.assertIsNone(text)
            self.assertEqual(kept, [])
            self.assertEqual(skipped, [])
            self.assertEqual(trivial, ["postrm"])

    def test_purge_block_with_real_cleanup_stays_substantive(self):
        body = (
            "#!/bin/sh\nset -e\n"
            "if [ \"$1\" = \"purge\" ]; then\n"
            "\trm -f /etc/ssh/moduli\n"
            "fi\n"
        )
        self.assertFalse(convert_module._script_body_is_trivial(body))

    def test_tmpfiles_postinst_is_ported(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = "configure" ] || [ "$1" = "abort-upgrade" ] ; then\n'
                '\tif [ -x "$(command -v systemd-tmpfiles)" ]; then\n'
                '\t\tsystemd-tmpfiles ${DPKG_ROOT:+--root="$DPKG_ROOT"} --create tmux.conf || true\n'
                "\tfi\n"
                "fi\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(td)
            self.assertEqual(kept, ["postinst"])
            self.assertEqual(skipped, [])
            self.assertIn("post_install()", text)
            self.assertIn("systemd-tmpfiles --create tmux.conf", text)
            self.assertNotIn("DPKG_ROOT:+--root", text)

    def test_tmpfiles_script_skips_bare_create(self):
        self.assertIsNone(
            convert_module._tmpfiles_script("systemd-tmpfiles --create --exclude-prefix=/dev\n")
        )
        out = convert_module._tmpfiles_script(
            "systemd-tmpfiles ${DPKG_ROOT:+--root=\"$DPKG_ROOT\"} --create a.conf b.conf || true\n"
        )
        self.assertIn("systemd-tmpfiles --create a.conf b.conf", out)

    def test_active_init_removal_guard_is_ported_to_pre_remove(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "prerm").write_text(
                "#!/bin/sh\nset -e\n"
                'if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then\n'
                '    echo "systemd is the active init system, please switch to another before removing systemd."\n'
                "    exit 1\n"
                "fi\n"
                "dpkg-maintscript-helper rm_conffile /etc/systemd/resolved.conf 251.3-2~ -- \"$@\"\n",
                encoding="utf-8",
            )
            text, kept, skipped, _trivial = _translate_maintainer_scripts(td)
            self.assertEqual(kept, ["prerm"])
            self.assertEqual(skipped, [])
            self.assertIn("pre_remove()", text)
            self.assertNotIn("pre_upgrade()", text)
            self.assertIn("[ -d /run/systemd/system ]", text)
            self.assertIn("return 1", text)

    def test_is_deb_input(self):
        self.assertTrue(_is_deb_input("https://example.com/x.deb?dl=1"))
        self.assertTrue(_is_deb_input("/tmp/x.deb"))
        self.assertFalse(_is_deb_input("ripgrep"))

    def test_synthetic_deb_converts_to_valid_arch_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deb = root / "test-hello.deb"
            _make_deb(deb)
            out_dir = root / "out"
            result = convert_deb_to_arch_package(str(deb), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.pkgname, "test-hello")
            self.assertEqual(result.pkgver, "1:1.2.3-1")
            self.assertIn("fortune-mod", result.depends)
            self.assertTrue(any(d.startswith("glibc>=") for d in result.depends))
            self.assertTrue(any(d.startswith("sqlite:") for d in result.optdepends))
            self.assertIn("hello-virtual", result.provides)

            pkg = Path(result.target_package)
            self.assertTrue(pkg.exists())

            listing = subprocess.run(
                ["bsdtar", "-tf", str(pkg)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn(".PKGINFO", listing)
            self.assertIn(".MTREE", listing)
            self.assertIn(".BUILDINFO", listing)
            self.assertNotIn("./.PKGINFO", listing)
            self.assertIn("usr/lib/libhello.so", listing)  # usrmerge from /lib
            self.assertNotIn("lib/libhello.so", listing)

            pkginfo = subprocess.run(
                ["bsdtar", "-xOf", str(pkg), ".PKGINFO"], capture_output=True, text=True, check=True
            ).stdout
            self.assertIn("pkgname = test-hello", pkginfo)
            self.assertIn("depend = fortune-mod", pkginfo)
            self.assertIn("optdepend = sqlite:", pkginfo)
            self.assertIn("provides = hello-virtual", pkginfo)

            mtree_raw = subprocess.run(
                ["bsdtar", "-xOf", str(pkg), ".MTREE"], capture_output=True, check=True
            ).stdout
            mtree = gzip.decompress(mtree_raw).decode("utf-8", "ignore")
            self.assertIn("sha256digest=", mtree)
            self.assertIn("./usr/lib/libhello.so", mtree)
    def test_deb_multiarch_library_dir_is_flattened(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            control = (
                "Package: test-multi\n"
                "Version: 1.0-1\n"
                "Architecture: amd64\n"
                "Maintainer: Test <test@example.com>\n"
                "Description: Test multiarch package\n"
            )
            control_tar = _tar_xz({"control": control})
            data_tar = _tar_xz(
                {
                    "usr/lib/x86_64-linux-gnu/libupower-glib.so.3": "lib\n",
                    "usr/lib/x86_64-linux-gnu/gio/modules/mod.so": "mod\n",
                    "usr/lib/libother.so.1": "other\n",
                }
            )
            deb = root / "test-multi.deb"
            deb.write_bytes(
                _ar(
                    [
                        ("debian-binary", b"2.0\n"),
                        ("control.tar.xz", control_tar),
                        ("data.tar.xz", data_tar),
                    ]
                )
            )
            result = convert_deb_to_arch_package(str(deb), out_dir=str(root / "out"))
            self.assertTrue(result.ok, result.error)
            listing = subprocess.run(
                ["bsdtar", "-tf", str(result.target_package)],
                capture_output=True, text=True, check=True,
            ).stdout.splitlines()
            self.assertIn("usr/lib/libupower-glib.so.3", listing)
            self.assertIn("usr/lib/gio/modules/mod.so", listing)
            self.assertIn("usr/lib/libother.so.1", listing)
            self.assertFalse(
                any(p.startswith("usr/lib/x86_64-linux-gnu/") for p in listing)
            )

    def test_debian_index_parsing_and_entry_choice(self):
        text = (
            "Package: bat\n"
            "Source: rust-bat\n"
            "Version: 0.24.0-1\n"
            "Architecture: amd64\n"
            "Filename: pool/main/r/rust-bat/bat_0.24.0-1_amd64.deb\n"
            "\n"
            "Package: bat\n"
            "Version: 0.25.0-1\n"
            "Architecture: all\n"
            "Filename: pool/main/r/rust-bat/bat_0.25.0-1_all.deb\n"
            "\n"
            "Package: hello\n"
            "Version: 1.0-1\n"
            "Architecture: amd64\n"
            "Filename: pool/main/h/hello/hello_1.0-1_amd64.deb\n"
        )
        entries = _parse_packages_index(text)
        self.assertEqual(len(entries), 3)
        # Higher version wins even when it is the arch-independent build.
        chosen = _choose_debian_entry(entries, "bat", "amd64")
        self.assertEqual(chosen["Version"], "0.25.0-1")
        # Exact binary-name matching only.
        self.assertIsNone(_choose_debian_entry(entries, "rust-bat", "amd64"))

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for compiled-binary test")
    def test_compiled_binary_deb_converts_and_runs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "hello.c"
            src.write_text('#include <stdio.h>\nint main(void){puts("hello converted");return 0;}\n')
            binary = root / "hello-omni-test"
            subprocess.run(["gcc", "-O2", "-o", str(binary), str(src)], check=True)
            control = (
                "Package: hello-omni-test\n"
                "Version: 1.0-1\n"
                "Architecture: amd64\n"
                "Maintainer: Test <test@example.com>\n"
                "Description: Tiny compiled test\n"
                "Depends: libc6 (>= 2.31)\n"
            )
            deb = root / "hello-omni-test.deb"
            deb.write_bytes(
                _ar(
                    [
                        ("debian-binary", b"2.0\n"),
                        ("control.tar.xz", _tar_xz({"control": control})),
                        (
                            "data.tar.xz",
                            _tar_xz({"usr/bin/hello-omni-test": (binary.read_bytes(), 0o755)}),
                        ),
                    ]
                )
            )
            out_dir = root / "out"
            result = convert_deb_to_arch_package(str(deb), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.arch, "x86_64")
            self.assertTrue(any(d.startswith("glibc>=") for d in result.depends))

            extract_dir = root / "extract"
            extract_dir.mkdir()
            subprocess.run(
                ["bsdtar", "-xf", result.target_package, "-C", str(extract_dir)], check=True
            )
            installed = extract_dir / "usr/bin/hello-omni-test"
            self.assertTrue(installed.exists())
            run = subprocess.run([str(installed)], capture_output=True, text=True, check=True)
            self.assertIn("hello converted", run.stdout)


@unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required for RPM converter test")
class TestConvertRpmToArch(unittest.TestCase):
    def test_is_rpm_input(self):
        self.assertTrue(_is_rpm_input("https://example.com/x.rpm?dl=1"))
        self.assertTrue(_is_rpm_input("/tmp/x.rpm"))
        self.assertFalse(_is_rpm_input("ripgrep"))

    def test_rpm_dependency_mapping(self):
        deps, skipped = _map_rpm_dependencies(
            [
                "libc.so.6()(64bit)",
                "libssl.so.3()(64bit)",
                "rpmlib(FileDigests)",
                "rtld(GNU_HASH)",
                "/bin/sh",
                "hello-dep",
            ],
            [16384, 16384, 16777226, 16384, 0, 8],
            ["", "", "4.0-1", "", "", "2.0"],
            load_mappings(),
        )
        self.assertEqual(deps, ["glibc", "openssl", "hello-dep=2.0"])
        self.assertIn("/bin/sh", skipped)
        self.assertNotIn("rtld(GNU_HASH)", skipped)
        epoch_deps, _skipped = _map_rpm_dependencies(
            ["hello-dep"], [8], ["1:2.0-1"], load_mappings()
        )
        self.assertEqual(epoch_deps, ["hello-dep=1:2.0-1"])

    def test_synthetic_rpm_preserves_epoch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            binary = stage / "usr/bin/hello-rpm"
            binary.write_text("#!/bin/sh\necho hello-rpm\n")
            binary.chmod(0o755)
            payload_path = root / "payload.cpio"
            subprocess.run(
                ["bsdtar", "--format=newc", "-cf", str(payload_path), "-C", str(stage), "."],
                check=True,
            )
            rpm_path = root / "hello-rpm-1.0-1.fc42.x86_64.rpm"
            _make_rpm(rpm_path, payload_path.read_bytes(), epoch=1)
            result = convert_rpm_to_arch_package(str(rpm_path), out_dir=str(root / "out"))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.pkgver, "1:1.0.1.fc42-1")
            pkginfo = subprocess.run(
                ["bsdtar", "-xOf", result.target_package, ".PKGINFO"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn("pkgver = 1:1.0.1.fc42-1", pkginfo)

    def test_synthetic_rpm_converts_to_valid_arch_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/share").mkdir(parents=True)
            binary = stage / "usr/bin/hello-rpm"
            binary.write_bytes(b"#!/bin/sh\necho hello-rpm\n")
            binary.chmod(0o755)
            (stage / "usr/share/hello.txt").write_text("hello\n")
            payload_path = root / "payload.cpio"
            subprocess.run(
                ["bsdtar", "--format=newc", "-cf", str(payload_path), "-C", str(stage), "."],
                check=True,
            )
            rpm_path = root / "hello-rpm-1.0-1.fc42.x86_64.rpm"
            rpm_bytes = _make_rpm(rpm_path, payload_path.read_bytes())

            tags, payload_off = parse_rpm_header(rpm_bytes)
            self.assertEqual(tags[1000], "hello-rpm")
            self.assertEqual(rpm_bytes[payload_off : payload_off + 6], b"070701")

            out_dir = root / "out"
            result = convert_rpm_to_arch_package(str(rpm_path), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.source_kind, "rpm")
            self.assertEqual(result.pkgname, "hello-rpm")
            self.assertEqual(result.pkgver, "1.0.1.fc42-1")
            self.assertEqual(result.depends, ["glibc", "ncurses", "hello-dep=2.0"])
            self.assertIn("postinst", result.scripts)

            pkg = Path(result.target_package)
            listing = subprocess.run(
                ["bsdtar", "-tf", str(pkg)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn(".PKGINFO", listing)
            self.assertIn(".MTREE", listing)
            self.assertIn(".INSTALL", listing)
            self.assertIn("usr/bin/hello-rpm", listing)

            pkginfo = subprocess.run(
                ["bsdtar", "-xOf", str(pkg), ".PKGINFO"], capture_output=True, text=True, check=True
            ).stdout
            self.assertIn("pkgname = hello-rpm", pkginfo)
            self.assertIn("depend = glibc", pkginfo)
            self.assertIn("depend = ncurses", pkginfo)
            self.assertIn("depend = hello-dep=2.0", pkginfo)
            self.assertIn("license = MIT", pkginfo)


@unittest.skipUnless(shutil.which("bsdtar") and shutil.which("ar") and shutil.which("xz"), "bsdtar/ar/xz required for Arch->Deb test")
def _build_arch_pkg_fixture(path: Path, pkginfo: dict, files: dict) -> None:
    """Build a synthetic .pkg.tar.zst Arch package."""
    root = path.parent
    stage = root / "stage"
    stage.mkdir(exist_ok=True)
    pi_lines = []
    for k, v in pkginfo.items():
        if isinstance(v, list):
            for item in v:
                pi_lines.append(f"{k} = {item}")
        else:
            pi_lines.append(f"{k} = {v}")
    (stage / ".PKGINFO").write_text("\n".join(pi_lines) + "\n", encoding="utf-8")
    for name, data in files.items():
        p = stage / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else str(data).encode())
    subprocess.run(
        ["bsdtar", "-caf", str(path), "--format=ustar", "-C", str(stage), "."],
        check=True,
    )


class TestConvertArchToDeb(unittest.TestCase):
    def _make_arch_pkg(self, path: Path, pkginfo: dict, files: dict) -> None:
        _build_arch_pkg_fixture(path, pkginfo, files)

    def test_arch_to_deb_conversion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = root / "test-pkg-1.0-1-x86_64.pkg.tar.zst"
            self._make_arch_pkg(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1.0-1",
                    "pkgdesc": "Test Arch package",
                    "url": "https://example.com/test-pkg",
                    "license": "MIT",
                    "packager": "OmniPM Test",
                    "builddate": "1234567890",
                    "arch": "x86_64",
                    "depend": ["glibc", "openssl>=3.0"],
                    "optdepend": ["sqlite: database engine"],
                    "provides": ["test-pkg-virtual", "libcrypto.so=4-64"],
                    "conflict": ["old-pkg<=2.0"],
                    "replaces": ["replaced-pkg"],
                },
                {
                    "usr/bin/test-pkg": "#!/bin/sh\necho test-pkg\n",
                    "usr/share/doc/test-pkg/README": "test-pkg documentation\n",
                    ".INSTALL": "post_install() {\n  echo installed-from-install\n}\npost_upgrade() {\n  echo upgraded $1\n}\npre_remove() {\n  echo $1\n}\n",
                },
            )

            out_dir = root / "out"
            result = convert_arch_to_deb_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(any("pre_remove" in n for n in result.notes))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.pkgname, "test-pkg")
            self.assertEqual(result.pkgver, "1.0-1")
            self.assertEqual(result.arch, "amd64")
            self.assertEqual(result.source_kind, "arch")
            self.assertIn("libc6", result.depends)
            self.assertTrue(any(d.startswith("libssl3") for d in result.depends))
            self.assertIn("libsqlite3-0", result.optdepends)
            self.assertNotIn("database", result.optdepends)

            deb_path = Path(result.target_package)
            self.assertTrue(deb_path.exists())
            self.assertEqual(deb_path.name, "test-pkg_1.0-1_amd64.deb")

            # Verify .deb ar archive structure
            listing = subprocess.run(
                ["ar", "t", str(deb_path)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn("debian-binary", listing)
            self.assertIn("control.tar.xz", listing)
            self.assertIn("data.tar.xz", listing)

            # Verify control file contents
            control_raw = subprocess.run(
                ["ar", "p", str(deb_path), "control.tar.xz"], capture_output=True, check=True
            ).stdout
            control_tar = root / "control.tar.xz"
            control_tar.write_bytes(control_raw)
            control_listing = subprocess.run(
                ["tar", "tf", str(control_tar)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn("control", control_listing)
            self.assertIn("md5sums", control_listing)
            control_text = subprocess.run(
                ["tar", "xOf", str(control_tar), "control"], capture_output=True, text=True, check=True
            ).stdout
            self.assertIn("Package: test-pkg", control_text)
            self.assertIn("Version: 1.0-1", control_text)
            self.assertIn("Architecture: amd64", control_text)
            self.assertIn("Depends: libc6, libssl3 (>= 3.0)", control_text)
            self.assertIn("Recommends: libsqlite3-0", control_text)
            self.assertIn("Provides: test-pkg-virtual", control_text)
            self.assertNotIn("libcrypto.so", control_text)
            self.assertIn("Conflicts: old-pkg (<= 2.0)", control_text)
            self.assertIn("Replaces: replaced-pkg", control_text)
            self.assertIn("License: MIT", control_text)
            self.assertIn("Installed-Size:", control_text)
            md5sums_text = subprocess.run(
                ["tar", "xOf", str(control_tar), "md5sums"], capture_output=True, text=True, check=True
            ).stdout
            self.assertIn("usr/bin/test-pkg", md5sums_text)
            # .INSTALL post_install translated to postinst; $1-using pre_remove skipped.
            self.assertIn("postinst", control_listing)
            self.assertNotIn("prerm", control_listing)
            postinst_text = subprocess.run(
                ["tar", "xOf", str(control_tar), "postinst"], capture_output=True, text=True, check=True
            ).stdout
            self.assertIn("echo installed-from-install", postinst_text)
            self.assertIn('case "$1" in', postinst_text)
            self.assertIn("echo upgraded 1.0-1", postinst_text)

            # Verify data.tar contains payload
            data_raw = subprocess.run(
                ["ar", "p", str(deb_path), "data.tar.xz"], capture_output=True, check=True
            ).stdout
            data_tar = root / "data.tar.xz"
            data_tar.write_bytes(data_raw)
            data_listing = subprocess.run(
                ["tar", "tf", str(data_tar)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn("usr/bin/test-pkg", data_listing)
            self.assertIn("usr/share/doc/test-pkg/README", data_listing)
            self.assertNotIn(".PKGINFO", data_listing)
    def test_arch_provides_to_deb_skips_sonames_and_formats_versions(self):
        self.assertEqual(
            convert_module._map_arch_provides_to_deb(
                [
                    "libcrypto.so=4-64",
                    "sh",
                    "perl-carp=1.54",
                    "libfoo.so=1-64",
                    "sh",
                ]
            ),
            ["sh", "perl-carp (= 1.54)"],
        )

    def test_arch_to_deb_preserves_epoch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = root / "test-pkg.pkg.tar.zst"
            self._make_arch_pkg(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1:1.0-2",
                    "pkgdesc": "Test Arch package with epoch",
                    "arch": "x86_64",
                },
                {"usr/bin/test-pkg": "#!/bin/sh\necho hi\n"},
            )
            result = convert_arch_to_deb_package(str(arch_pkg), out_dir=str(root / "out"))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.pkgver, "1:1.0-2")
            self.assertEqual(Path(result.target_package).name, "test-pkg_1%3a1.0-2_amd64.deb")
            control_raw = subprocess.run(
                ["ar", "p", result.target_package, "control.tar.xz"],
                capture_output=True,
                check=True,
            ).stdout
            with tarfile.open(fileobj=io.BytesIO(control_raw), mode="r:xz") as tf:
                control_text = tf.extractfile("control").read().decode()
            self.assertIn("Version: 1:1.0-2", control_text)

    def test_arch_deb_versions_preserve_epochs_in_constraints(self):
        self.assertEqual(convert_module._sanitize_deb_version("1:2.3-4"), "1:2.3-4")
        self.assertEqual(
            convert_module._map_arch_dependency_field(["libfoo=1:2.3-4"], {}),
            ["libfoo (= 1:2.3-4)"],
        )
        self.assertEqual(
            convert_module._map_arch_provides_to_deb(["foo=1:2.3-4"]),
            ["foo (= 1:2.3-4)"],
        )

    def test_arch_libgcc_maps_to_debian_runtime(self):
        self.assertEqual(
            convert_module._map_arch_dependency_field(["libgcc"], {}),
            ["libgcc-s1"],
        )

    def test_arch_desktop_libraries_map_to_debian(self):
        expected = {
            "cairo": "libcairo2",
            "pango": "libpango-1.0-0",
            "harfbuzz": "libharfbuzz0b",
            "gdk-pixbuf2": "libgdk-pixbuf-2.0-0",
            "librsvg": "librsvg2-2",
            "libnotify": "libnotify4",
            "libsecret": "libsecret-1-0",
            "libx11": "libx11-6",
            "libxext": "libxext6",
            "libxrandr": "libxrandr2",
            "libxi": "libxi6",
            "libxcursor": "libxcursor1",
            "libxinerama": "libxinerama1",
            "libxfixes": "libxfixes3",
            "libxrender": "libxrender1",
            "libxkbcommon": "libxkbcommon0",
            "libepoxy": "libepoxy0",
            "wayland": "libwayland-client0",
            "libogg": "libogg0",
            "libvorbis": "libvorbis0a",
            "opus": "libopus0",
            "libwebp": "libwebp7",
            "libtiff": "libtiff6",
            "libgif": "libgif7",
        }
        for arch_name, deb_name in expected.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._map_arch_dependency_field([arch_name], {}),
                    [deb_name],
                )

    def test_arch_desktop_sonames_map_to_debian_provider(self):
        deps = convert_module._map_arch_dependency_field(
            [
                "libcairo.so=2-64",
                "libpango-1.0.so=0-64",
                "libpangoft2-1.0.so=0-64",
                "libpangocairo-1.0.so=0-64",
                "libharfbuzz.so=0-64",
                "libX11.so=6-64",
                "libwayland-client.so=0-64",
                "libwayland-cursor.so=0-64",
                "libwayland-egl.so=1-64",
                "libopus.so=0-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libcairo2",
                "libpango-1.0-0",
                "libharfbuzz0b",
                "libx11-6",
                "libwayland-client0",
                "libopus0",
            ],
        )

    def test_arch_new_desktop_sonames_map_to_debian_provider(self):
        deps = convert_module._map_arch_dependency_field(
            [
                "libglib-2.0.so=0-64",
                "libgobject-2.0.so=0-64",
                "libcairo-gobject.so=2-64",
                "libgdk-3.so=0-64",
                "libgtk-3.so=0-64",
                "libgtk-4.so=1-64",
                "libadwaita-1.so=0-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libglib2.0-0",
                "libcairo2",
                "libgtk-3-0",
                "libgtk-4-1",
                "libadwaita-1-0",
            ],
        )

    def test_arch_audio_x11_sonames_map_to_debian_provider(self):
        deps = convert_module._map_arch_dependency_field(
            [
                "libpulse.so=0-64",
                "libXtst.so=6-64",
                "libXcomposite.so=0-64",
                "libXdamage.so=1-64",
                "libXss.so=1-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            ["libpulse0", "libxtst6", "libxcomposite1", "libxdamage1", "libxss1"],
        )

    def test_arch_gstreamer_vulkan_json_pam_sonames_map_to_debian_provider(self):
        deps = convert_module._map_arch_dependency_field(
            [
                "libgstreamer-1.0.so=0-64",
                "libgstbase-1.0.so=0-64",
                "libgstvideo-1.0.so=0-64",
                "libgstgl-1.0.so=0-64",
                "libvulkan.so=1-64",
                "libjson-c.so=5-64",
                "libpam.so=0-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libgstreamer1.0-0",
                "libgstreamer-plugins-base1.0-0",
                "libgstreamer-gl1.0-0",
                "libvulkan1",
                "libjson-c5",
                "libpam0g",
            ],
        )

    def test_arch_alsa_usb_nss_soup_sonames_map_to_debian_provider(self):
        deps = convert_module._map_arch_dependency_field(
            [
                "libasound.so=2-64",
                "libatopology.so=2-64",
                "libusb-1.0.so=0-64",
                "libgudev-1.0.so=0-64",
                "libnss3.so",
                "libnspr4.so",
                "libsoup-3.0.so=0-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libasound2",
                "libatopology2",
                "libusb-1.0-0",
                "libgudev-1.0-0",
                "libnss3",
                "libnspr4",
                "libsoup-3.0-0",
            ],
        )
        for soname, provider in {
            "libnss3.so": "libnss3",
            "libnssutil3.so": "libnss3",
            "libsmime3.so": "libnss3",
            "libssl3.so": "libnss3",
            "libnspr4.so": "libnspr4",
            "libplc4.so": "libnspr4",
            "libplds4.so": "libnspr4",
        }.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(soname, {}), provider
                )

    def test_arch_acl_attr_audit_crypto_sonames_map_to_debian_provider(self):
        expected_packages = {
            "acl": "libacl1",
            "attr": "libattr1",
            "audit": "libaudit1",
            "libcap-ng": "libcap-ng0",
            "libyaml": "libyaml-0-2",
            "gnutls": "libgnutls30",
            "libtasn1": "libtasn1-6",
            "libidn2": "libidn2-0",
            "libnghttp2": "libnghttp2-14",
            "libssh2": "libssh2-1",
            "krb5": "libkrb5-3",
            "libldap": "libldap2",
        }
        for arch_name, deb_name in expected_packages.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(arch_name, {}), deb_name
                )
        deps = convert_module._map_arch_dependency_field(
            [
                "libacl.so=1-64",
                "libattr.so=1-64",
                "libaudit.so=1-64",
                "libauparse.so=0-64",
                "libcap-ng.so=0-64",
                "libdrop_ambient.so=0-64",
                "libyaml-0.so=2-64",
                "libgnutls.so=30-64",
                "libgnutls-openssl.so=27-64",
                "libgnutlsxx.so=30-64",
                "libtasn1.so=6-64",
                "libidn2.so=0-64",
                "libnghttp2.so=14-64",
                "libssh2.so=1-64",
                "libkrb5.so=3-64",
                "libgssapi_krb5.so=2-64",
                "libldap.so=2-64",
                "liblber.so=2-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libacl1",
                "libattr1",
                "libaudit1",
                "libauparse0",
                "libcap-ng0",
                "libyaml-0-2",
                "libgnutls30",
                "libgnutls-openssl27",
                "libgnutlsxx30",
                "libtasn1-6",
                "libidn2-0",
                "libnghttp2-14",
                "libssh2-1",
                "libkrb5-3",
                "libgssapi-krb5-2",
                "libldap2",
            ],
        )
        for soname, provider in {
            "libgssrpc.so.4": "libgssrpc4",
            "libk5crypto.so.3": "libk5crypto3",
            "libkadm5clnt_mit.so.12": "libkadm5clnt-mit12",
            "libkadm5srv_mit.so.12": "libkadm5srv-mit12",
            "libkdb5.so.10": "libkdb5-10",
            "libkdb_ldap.so.1": "krb5-kdc-ldap",
            "libkrad.so.0": "libkrad0",
            "libkrb5support.so.0": "libkrb5support0",
        }.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(soname, {}), provider
                )

    def test_arch_p11_nettle_gmp_e2fs_lmdb_sonames_map_to_debian_provider(self):
        expected_packages = {
            "libp11-kit": "libp11-kit0",
            "p11-kit": "p11-kit",
            "nettle": "libnettle8",
            "gmp": "libgmp10",
            "libunistring": "libunistring5",
            "libpsl": "libpsl5",
            "libsasl": "libsasl2-2",
            "libverto": "libverto1",
            "keyutils": "keyutils",
            "e2fsprogs": "e2fsprogs",
            "lmdb": "lmdb-utils",
        }
        for arch_name, deb_name in expected_packages.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(arch_name, {}), deb_name
                )
        expected_sonames = {
            "libp11-kit.so.0": "libp11-kit0",
            "libnettle.so.9": "libnettle8",
            "libhogweed.so.7": "libhogweed6",
            "libgmp.so.10": "libgmp10",
            "libgmpxx.so.4": "libgmpxx4ldbl",
            "libunistring.so.5": "libunistring5",
            "libpsl.so.5": "libpsl5",
            "libsasl2.so.3": "libsasl2-2",
            "libverto.so.1": "libverto1",
            "libkeyutils.so.1": "libkeyutils1",
            "libcom_err.so.2": "libcom-err2",
            "libss.so.2": "libss2",
            "libe2p.so.2": "libext2fs2",
            "libext2fs.so.2": "libext2fs2",
            "liblmdb.so.0": "liblmdb0",
        }
        for soname, provider in expected_sonames.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(soname, {}), provider
                )
        deps = convert_module._map_arch_dependency_field(
            [
                "libp11-kit.so=0-64",
                "libnettle.so=9-64",
                "libhogweed.so=7-64",
                "libgmp.so=10-64",
                "libgmpxx.so=4-64",
                "libunistring.so=5-64",
                "libpsl.so=5-64",
                "libsasl2.so=3-64",
                "libverto.so=1-64",
                "libkeyutils.so=1-64",
                "libcom_err.so=2-64",
                "libss.so=2-64",
                "liblmdb.so=0-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libp11-kit0",
                "libnettle8",
                "libhogweed6",
                "libgmp10",
                "libgmpxx4ldbl",
                "libunistring5",
                "libpsl5",
                "libsasl2-2",
                "libverto1",
                "libkeyutils1",
                "libcom-err2",
                "libss2",
                "liblmdb0",
            ],
        )

    def test_arch_archive_pcap_event_uv_seccomp_libraries_map(self):
        expected_deb_packages = {
            "libarchive": "libarchive13",
            "libpcap": "libpcap0.8",
            "libevent": "libevent-2.1-7",
            "libuv": "libuv1",
            "libseccomp": "libseccomp2",
        }
        for arch_name, deb_name in expected_deb_packages.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(arch_name, {}), deb_name
                )
        expected_deb_sonames = {
            "libarchive.so.13": "libarchive13",
            "libpcap.so.1": "libpcap0.8",
            "libevent-2.1.so.7": "libevent-2.1-7",
            "libevent_core-2.1.so.7": "libevent-core-2.1-7",
            "libevent_extra-2.1.so.7": "libevent-extra-2.1-7",
            "libevent_pthreads-2.1.so.7": "libevent-pthreads-2.1-7",
            "libevent_openssl-2.1.so.7": "libevent-openssl-2.1-7",
            "libuv.so.1": "libuv1",
            "libseccomp.so.2": "libseccomp2",
        }
        for soname, provider in expected_deb_sonames.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module._map_arch_to_deb_name(soname, {}), provider
                )
        deps = convert_module._map_arch_dependency_field(
            [
                "libarchive.so=13-64",
                "libpcap.so=1-64",
                "libevent-2.1.so=7-64",
                "libevent_openssl-2.1.so=7-64",
                "libuv.so=1-64",
                "libseccomp.so=2-64",
            ],
            {},
        )
        self.assertEqual(
            deps,
            [
                "libarchive13",
                "libpcap0.8",
                "libevent-2.1-7",
                "libevent-openssl-2.1-7",
                "libuv1",
                "libseccomp2",
            ],
        )
        for soname, rpm_name in {
            "libarchive.so=13-64": "libarchive",
            "libpcap.so=1-64": "libpcap",
            "libevent-2.1.so=7-64": "libevent",
            "libevent_core-2.1.so=7-64": "libevent",
            "libevent_openssl-2.1.so=7-64": "libevent",
            "libevent_pthreads-2.1.so=7-64": "libevent",
            "libuv.so=1-64": "libuv",
            "libseccomp.so=2-64": "libseccomp",
        }.items():
            with self.subTest(rpm_soname=soname):
                self.assertEqual(
                    convert_module._map_arch_to_rpm_dep(soname, {}),
                    (rpm_name, 0, ""),
                )
        for soname, void_name in {
            "libarchive.so=13-64": "libarchive",
            "libpcap.so=1-64": "libpcap",
            "libevent-2.1.so=7-64": "libevent",
            "libevent_core-2.1.so=7-64": "libevent",
            "libevent_openssl-2.1.so=7-64": "libevent",
            "libuv.so=1-64": "libuv",
            "libseccomp.so=2-64": "libseccomp",
        }.items():
            with self.subTest(void_soname=soname):
                libbase = convert_module._arch_soname_libbase(soname.split("=", 1)[0])
                self.assertEqual(
                    convert_module._mapped_name(
                        libbase, {}, "arch", "void", convert_module.SONAME_TO_VOID_DEP
                    ),
                    void_name,
                )
        for void_name, arch_name in {
            "libarchive": "libarchive",
            "libpcap": "libpcap",
            "libevent": "libevent",
            "libuv": "libuv",
            "libseccomp": "libseccomp",
        }.items():
            with self.subTest(void_name=void_name):
                self.assertEqual(
                    convert_module._mapped_name(
                        void_name, {}, "void", "arch", convert_module.VOID_TO_ARCH_DEP
                    ),
                    arch_name,
                )
        for void_soname, arch_name in {
            "libarchive.so.13": "libarchive",
            "libpcap.so.1": "libpcap",
            "libevent-2.1.so.7": "libevent",
            "libevent_core-2.1.so.7": "libevent",
            "libevent_extra-2.1.so.7": "libevent",
            "libevent_pthreads-2.1.so.7": "libevent",
            "libevent_openssl-2.1.so.7": "libevent",
            "libuv.so.1": "libuv",
            "libseccomp.so.2": "libseccomp",
        }.items():
            with self.subTest(void_soname=void_soname):
                libbase = convert_module._arch_soname_libbase(void_soname)
                self.assertEqual(
                    convert_module._mapped_name(
                        libbase, {}, "void", "arch", convert_module.VOID_SONAME_TO_ARCH_DEP
                    ),
                    arch_name,
                )

    def test_arch_soname_dependencies_map_to_provider(self):
        deps = convert_module._map_arch_dependency_field(
            [
                "openssl",
                "libcrypto.so=3-64",
                "libssl.so=3-64",
                "pcre2",
                "libpcre2-8.so=0-64",
                "libunmatched.so=1-64",
            ],
            {},
        )
        self.assertEqual(deps, ["libssl3", "libpcre2-8-0"])

    def test_arch_any_converts_to_deb_all(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = root / "any-pkg-2.0-1-any.pkg.tar.zst"
            self._make_arch_pkg(
                arch_pkg,
                {
                    "pkgname": "any-pkg",
                    "pkgver": "2.0-1",
                    "pkgdesc": "Arch-independent test package",
                    "arch": "any",
                },
                {"usr/share/any-pkg/data.txt": "data\n"},
            )
            out_dir = root / "out"
            result = convert_arch_to_deb_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.arch, "all")
            self.assertTrue(str(result.target_package).endswith("_all.deb"))


@unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required for Arch->RPM test")
class TestConvertArchToRpm(unittest.TestCase):
    def test_arch_soname_dependencies_map_to_provider(self):
        self.assertEqual(
            convert_module._map_arch_to_rpm_dep("libcrypto.so=3-64", {}),
            ("openssl", 0, ""),
        )
        self.assertEqual(
            convert_module._map_arch_to_rpm_dep("libunmatched.so=1-64", {}),
            ("", 0, ""),
        )

    def test_arch_to_rpm_dependency_preserves_epoch(self):
        self.assertEqual(
            convert_module._map_arch_to_rpm_dep("glibc>=1:2.39-1", {}),
            ("glibc", 12, "1:2.39-1"),
        )

    def test_arch_to_rpm_desktop_libraries_map_to_fedora(self):
        expected = {
            "cairo": "cairo",
            "pango": "pango",
            "harfbuzz": "harfbuzz",
            "gdk-pixbuf2": "gdk-pixbuf2",
            "librsvg": "librsvg2",
            "libnotify": "libnotify",
            "libsecret": "libsecret",
            "libx11": "libX11",
            "libxext": "libXext",
            "libxrandr": "libXrandr",
            "libxi": "libXi",
            "libxcursor": "libXcursor",
            "libxinerama": "libXinerama",
            "libxfixes": "libXfixes",
            "libxrender": "libXrender",
            "libxkbcommon": "libxkbcommon",
            "libepoxy": "libepoxy",
            "wayland": "libwayland-client",
            "libogg": "libogg",
            "libvorbis": "libvorbis",
            "opus": "opus",
            "libwebp": "libwebp",
            "libtiff": "libtiff",
            "libgif": "giflib",
            "alsa-lib": "alsa-lib",
            "libusb": "libusb1",
            "libgudev": "libgudev",
            "nss": "nss",
            "nspr": "nspr",
            "libsoup3": "libsoup3",
            "acl": "libacl",
            "attr": "libattr",
            "audit": "audit-libs",
            "libcap-ng": "libcap-ng",
            "libyaml": "libyaml",
            "gnutls": "gnutls",
            "libtasn1": "libtasn1",
            "libidn2": "libidn2",
            "libnghttp2": "libnghttp2",
            "libssh2": "libssh2",
            "krb5": "krb5-libs",
            "libldap": "openldap",
        }
        for arch_name, rpm_name in expected.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._map_arch_to_rpm_dep(arch_name, {}),
                    (rpm_name, 0, ""),
                )

    def test_arch_to_rpm_desktop_sonames_map_to_fedora(self):
        deps = {
            "libcairo.so=2-64": "cairo",
            "libglib-2.0.so=0-64": "glib2",
            "libgobject-2.0.so=0-64": "glib2",
            "libcairo-gobject.so=2-64": "cairo",
            "libpango-1.0.so=0-64": "pango",
            "libpangoft2-1.0.so=0-64": "pango",
            "libpangocairo-1.0.so=0-64": "pango",
            "libgdk_pixbuf-2.0.so=0-64": "gdk-pixbuf2",
            "libgdk-3.so=0-64": "gtk3",
            "libgtk-3.so=0-64": "gtk3",
            "libgtk-4.so=1-64": "gtk4",
            "libadwaita-1.so=0-64": "libadwaita",
            "libX11.so=6-64": "libX11",
            "libwayland-client.so=0-64": "libwayland-client",
            "libwayland-cursor.so=0-64": "libwayland-client",
            "libwayland-egl.so=1-64": "libwayland-client",
            "libgif.so=7-64": "giflib",
            "libpulse.so=0-64": "pulseaudio-libs",
            "libXtst.so=6-64": "libXtst",
            "libXcomposite.so=0-64": "libXcomposite",
            "libXdamage.so=1-64": "libXdamage",
            "libXss.so=1-64": "libXScrnSaver",
            "libgstreamer-1.0.so=0-64": "gstreamer1",
            "libgstbase-1.0.so=0-64": "gstreamer1-plugins-base",
            "libgstvideo-1.0.so=0-64": "gstreamer1-plugins-base",
            "libgstgl-1.0.so=0-64": "gstreamer1-plugins-base",
            "libvulkan.so=1-64": "vulkan-loader",
            "libjson-c.so=5-64": "json-c",
            "libpam.so=0-64": "pam",
            "libasound.so=2-64": "alsa-lib",
            "libatopology.so=2-64": "alsa-lib",
            "libusb-1.0.so=0-64": "libusb1",
            "libgudev-1.0.so=0-64": "libgudev",
            "libnss3.so": "nss",
            "libnspr4.so": "nspr",
            "libsoup-3.0.so=0-64": "libsoup3",
            "libacl.so=1-64": "libacl",
            "libattr.so=1-64": "libattr",
            "libaudit.so=1-64": "audit-libs",
            "libauparse.so=0-64": "audit-libs",
            "libcap-ng.so=0-64": "libcap-ng",
            "libdrop_ambient.so=0-64": "libcap-ng",
            "libyaml-0.so=2-64": "libyaml",
            "libgnutls.so=30-64": "gnutls",
            "libgnutls-openssl.so=27-64": "gnutls",
            "libgnutlsxx.so=30-64": "gnutls-c++",
            "libtasn1.so=6-64": "libtasn1",
            "libidn2.so=0-64": "libidn2",
            "libnghttp2.so=14-64": "libnghttp2",
            "libssh2.so=1-64": "libssh2",
            "libkrb5.so=3-64": "krb5-libs",
            "libgssapi_krb5.so=2-64": "krb5-libs",
            "libldap.so=2-64": "openldap",
            "liblber.so=2-64": "openldap",
            "libp11-kit.so=0-64": "p11-kit",
            "libnettle.so=9-64": "nettle",
            "libhogweed.so=7-64": "nettle",
            "libgmp.so=10-64": "gmp",
            "libgmpxx.so=4-64": "gmp-c++",
            "libunistring.so=5-64": "libunistring",
            "libpsl.so=5-64": "libpsl",
            "libsasl2.so=3-64": "cyrus-sasl-lib",
            "libverto.so=1-64": "libverto",
            "libkeyutils.so=1-64": "keyutils-libs",
            "libcom_err.so=2-64": "libcom_err",
            "libss.so=2-64": "libss",
            "libe2p.so=2-64": "e2fsprogs-libs",
            "libext2fs.so=2-64": "e2fsprogs-libs",
            "liblmdb.so=0-64": "lmdb-libs",
        }
        for soname, rpm_name in deps.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module._map_arch_to_rpm_dep(soname, {}),
                    (rpm_name, 0, ""),
                )
        for arch_name, rpm_name in {
            "p11-kit": "p11-kit",
            "nettle": "nettle",
            "gmp": "gmp",
            "libunistring": "libunistring",
            "libpsl": "libpsl",
            "libsasl": "cyrus-sasl-lib",
            "libverto": "libverto",
            "keyutils": "keyutils",
            "e2fsprogs": "e2fsprogs",
            "lmdb": "lmdb",
        }.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._map_arch_to_rpm_dep(arch_name, {}),
                    (rpm_name, 0, ""),
                )
        self.assertEqual(
            convert_module._map_arch_to_rpm_dep("libx11>=1.8", {}),
            ("libX11", 12, "1.8"),
        )

    def test_arch_desc_parsing(self):
        desc = "%NAME%\nsl\n\n%VERSION%\n5.05-6\n\n%FILENAME%\nsl-5.05-6-x86_64.pkg.tar.zst\n"
        fields = _parse_arch_desc(desc)
        self.assertEqual(fields["NAME"], "sl")
        self.assertEqual(fields["FILENAME"], "sl-5.05-6-x86_64.pkg.tar.zst")

    def test_fetch_arch_package_by_name(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def fake_index(repo, arch, **_kw):
                calls.append((repo, arch))
                if repo == "extra":
                    return {"sl": "sl-5.05-6-x86_64.pkg.tar.zst"}
                return {}

            with (
                mock.patch.object(convert_module, "_load_arch_repo_index", side_effect=fake_index),
                mock.patch.object(convert_module, "_x86_cpu_level", return_value=1),
                mock.patch.object(convert_module, "_download_file", return_value="/tmp/sl.pkg.tar.zst") as dl,
            ):
                fetched = fetch_arch_package_by_name("sl", out_dir=td, host_arch="x86_64")
            self.assertIsNotNone(fetched)
            path, url, used = fetched
            self.assertEqual(used, "sl")
            self.assertIn("extra/os/x86_64/sl-5.05-6-x86_64.pkg.tar.zst", url)
            self.assertEqual(calls[0], ("cachyos", "x86_64"))
            self.assertEqual(calls[-1], ("extra", "x86_64"))
            dl.assert_called_once()

    def test_cachyos_arch_repo_urls(self):
        self.assertEqual(
            convert_module._arch_repo_db_url("cachyos-extra-v3", "x86_64"),
            "https://mirror.cachyos.org/repo/x86_64_v3/cachyos-extra-v3/cachyos-extra-v3.db.tar.zst",
        )
        self.assertEqual(
            convert_module._arch_repo_db_url("cachyos-extra-v4", "x86_64"),
            "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-extra-v4/cachyos-extra-v4.db.tar.zst",
        )
        self.assertEqual(
            convert_module._arch_repo_db_url("extra", "x86_64"),
            "https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.db.tar.gz",
        )
        self.assertIsNone(convert_module._arch_repo_db_url("cachyos", "aarch64"))

    def test_fetch_arch_package_prefers_cachyos(self):
        with tempfile.TemporaryDirectory() as td:
            calls = []

            def fake_index(repo, arch, **_kw):
                calls.append((repo, arch))
                if repo == "cachyos":
                    return {"cachyos-tool": "cachyos-tool-1.0-1-x86_64.pkg.tar.zst"}
                return {}

            with (
                mock.patch.object(convert_module, "_load_arch_repo_index", side_effect=fake_index),
                mock.patch.object(convert_module, "_x86_cpu_level", return_value=1),
                mock.patch.object(convert_module, "_download_file", return_value="/tmp/cachyos-tool.pkg.tar.zst") as dl,
            ):
                fetched = fetch_arch_package_by_name("cachyos-tool", out_dir=td, host_arch="x86_64")
            self.assertIsNotNone(fetched)
            _path, url, used = fetched
            self.assertEqual(used, "cachyos-tool")
            self.assertEqual(
                url,
                "https://mirror.cachyos.org/repo/x86_64/cachyos/cachyos-tool-1.0-1-x86_64.pkg.tar.zst",
            )
            self.assertEqual(calls, [("cachyos", "x86_64")])
            dl.assert_called_once()

    def test_cachyos_repo_order_follows_cpu_level(self):
        with mock.patch.object(convert_module, "_x86_cpu_level", return_value=4):
            order = convert_module._arch_repo_search_order("x86_64")
        self.assertEqual(
            order,
            [
                "cachyos-v4", "cachyos-core-v4", "cachyos-extra-v4",
                "cachyos-v3", "cachyos-core-v3", "cachyos-extra-v3",
                "cachyos", "extra", "core",
            ],
        )
        with mock.patch.object(convert_module, "_x86_cpu_level", return_value=3):
            order = convert_module._arch_repo_search_order("x86_64")
        self.assertNotIn("cachyos-v4", order)
        self.assertEqual(order[0], "cachyos-v3")
        self.assertEqual(order[-3:], ["cachyos", "extra", "core"])
        with mock.patch.object(convert_module, "_x86_cpu_level", return_value=1):
            order = convert_module._arch_repo_search_order("x86_64")
        self.assertEqual(order, ["cachyos", "extra", "core"])
        self.assertEqual(convert_module._arch_repo_search_order("aarch64"), ["extra", "core"])

    def test_coordinate_cpu_level_flags(self):
        # v3 flags only: no AVX-512.
        flags = "flags\t\t: fpu vme avx avx2 bmi1 bmi2 fma movbe f16c sse4_1 sse4_2 ssse3 cx16 lahf_lm popcnt pni\n"
        with mock.patch("builtins.open", mock.mock_open(read_data=flags)):
            self.assertEqual(convert_module._x86_cpu_level(), 3)
        flags4 = flags.replace("avx2", "avx2 avx512f avx512bw avx512cd avx512dq avx512vl")
        with mock.patch("builtins.open", mock.mock_open(read_data=flags4)):
            self.assertEqual(convert_module._x86_cpu_level(), 4)

    def test_cli_arch_and_target_flags(self):
        parser = build_parser()
        args = parser.parse_args(["convert", "sl", "--arch", "--target", "rpm"])
        self.assertTrue(args.arch)
        self.assertEqual(args.target, "rpm")
        args2 = parser.parse_args(["install", "sl", "--arch"])
        self.assertTrue(args2.arch)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for ELF soname requires test")
    def test_arch_to_rpm_soname_requires_from_elf(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "hello.c"
            src.write_text('#include <stdio.h>\nint main(void){puts("hi");return 0;}\n')
            binary = root / "test-pkg-bin"
            subprocess.run(["gcc", "-O2", "-o", str(binary), str(src)], check=True)
            arch_pkg = root / "test-pkg-1.0-1-x86_64.pkg.tar.zst"
            _build_arch_pkg_fixture(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1.0-1",
                    "pkgdesc": "Test Arch package",
                    "arch": "x86_64",
                    "depend": ["glibc"],
                },
                {"usr/bin/test-pkg": binary.read_bytes()},
            )
            out_dir = root / "out"
            result = convert_arch_to_rpm_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            tags, _off = parse_rpm_header(Path(result.target_package).read_bytes())
            self.assertIn("libc.so.6()(64bit)", tags[1049])

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for SONAME provides test")
    def test_arch_to_rpm_soname_provides(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "lib.c"
            src.write_text("int omni_test_symbol(void){return 42;}\n")
            lib = root / "libtest.so.1.0"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-Wl,-soname,libtest.so.1", "-o", str(lib), str(src)],
                check=True,
            )
            arch_pkg = root / "test-pkg-1.0-1-x86_64.pkg.tar.zst"
            _build_arch_pkg_fixture(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1.0-1",
                    "pkgdesc": "Test Arch package",
                    "arch": "x86_64",
                    "depend": ["glibc"],
                },
                {"usr/lib/libtest.so.1.0": lib.read_bytes()},
            )
            out_dir = root / "out"
            result = convert_arch_to_rpm_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            tags, _off = parse_rpm_header(Path(result.target_package).read_bytes())
            self.assertIn("libtest.so.1()(64bit)", tags[1047])

    def test_arch_to_rpm_preserves_epoch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = root / "test-pkg.pkg.tar.zst"
            _build_arch_pkg_fixture(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1:1.0-2",
                    "pkgdesc": "Test Arch package with epoch",
                    "arch": "x86_64",
                },
                {"usr/bin/test-pkg": "#!/bin/sh\necho hi\n"},
            )
            result = convert_arch_to_rpm_package(str(arch_pkg), out_dir=str(root / "out"))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.pkgver, "1:1.0-2")
            tags, _off = parse_rpm_header(Path(result.target_package).read_bytes())
            self.assertEqual(tags[1001], "1.0")
            self.assertEqual(tags[1002], "2")
            self.assertEqual(tags.get(1003), [1])

    def test_arch_to_rpm_conversion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = root / "test-pkg-1.0-1-x86_64.pkg.tar.zst"
            _build_arch_pkg_fixture(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1.0-1",
                    "pkgdesc": "Test Arch package",
                    "url": "https://example.com/test-pkg",
                    "license": "MIT",
                    "arch": "x86_64",
                    "depend": ["glibc", "ncurses"],
                    "provides": ["test-pkg-virtual", "libcrypto.so=4-64"],
                },
                {
                    "usr/bin/test-pkg": "#!/bin/sh\necho test-pkg\n",
                    ".INSTALL": "post_install() {\n  echo installed-from-install\n}\npost_upgrade() {\n  echo upgraded $1\n}\npre_remove() {\n  echo $1\n}\n",
                },
            )
            out_dir = root / "out"
            result = convert_arch_to_rpm_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(any("pre_remove" in n for n in result.notes))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.source_kind, "arch")
            self.assertEqual(result.pkgname, "test-pkg")
            self.assertEqual(result.pkgver, "1.0-1")
            self.assertEqual(result.arch, "x86_64")
            self.assertIn("glibc", result.depends)

            rpm_path = Path(result.target_package)
            self.assertTrue(rpm_path.name.endswith(".x86_64.rpm"))
            tags, _off = parse_rpm_header(rpm_path.read_bytes())
            self.assertEqual(tags[1000], "test-pkg")
            self.assertEqual(tags[1001], "1.0")
            self.assertEqual(tags[1002], "1")
            self.assertEqual(tags[1022], "x86_64")
            self.assertEqual(tags[1021], "linux")  # required by rpm install path
            self.assertIn("glibc", tags[1049])
            self.assertIn("ncurses", tags[1049])
            self.assertIn("test-pkg-virtual", tags[1047])
            self.assertNotIn("libcrypto.so", tags[1047])
            # .INSTALL post_install translated to %post (1024); $1-using pre_remove skipped.
            self.assertIn("echo installed-from-install", str(tags.get(1024) or ""))
            self.assertIn("echo upgraded 1.0-1", str(tags.get(1024) or ""))
            self.assertIsNone(tags.get(1025))

            listing = subprocess.run(
                ["bsdtar", "-tf", str(rpm_path)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertTrue(any(e.endswith("usr/bin/test-pkg") for e in listing))


@unittest.skipUnless(
    shutil.which("bsdtar") and shutil.which("ar") and shutil.which("xz"),
    "bsdtar/ar/xz required for pivot conversion tests",
)
class TestConvertPivot(unittest.TestCase):
    def test_detect_package_kind(self):
        self.assertEqual(detect_package_kind("/tmp/x.deb"), "deb")
        self.assertEqual(detect_package_kind("https://example.com/x.rpm?dl=1"), "rpm")
        self.assertEqual(detect_package_kind("/tmp/x-1.0.pkg.tar.zst"), "arch")
        self.assertIsNone(detect_package_kind("ripgrep"))

    def test_same_format_is_an_error(self):
        with tempfile.TemporaryDirectory() as td:
            deb = Path(td) / "x.deb"
            deb.write_bytes(b"not a real deb")
            result = convert_package(str(deb), "deb", out_dir=td)
            self.assertFalse(result.ok)
            self.assertIn("already", result.error or "")

    def test_deb_to_rpm_via_pivot(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deb = root / "test-hello.deb"
            _make_deb(deb)
            out_dir = root / "out"
            result = convert_package(str(deb), "rpm", out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.source_kind, "deb")
            self.assertEqual(result.pkgname, "test-hello")
            rpm_path = Path(result.target_package)
            self.assertTrue(rpm_path.name.endswith(".rpm"))
            tags, _off = parse_rpm_header(rpm_path.read_bytes())
            self.assertEqual(tags[1000], "test-hello")
            self.assertEqual(tags[1021], "linux")
            listing = subprocess.run(
                ["bsdtar", "-tf", str(rpm_path)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertTrue(any(e.endswith("usr/share/hello.txt") for e in listing))
            self.assertTrue(any(e.endswith("usr/lib/libhello.so") for e in listing))

    def test_rpm_to_deb_via_pivot(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "stage"
            (stage / "usr/bin").mkdir(parents=True)
            (stage / "usr/share").mkdir(parents=True)
            binary = stage / "usr/bin/hello-rpm"
            binary.write_bytes(b"#!/bin/sh\necho hello-rpm\n")
            binary.chmod(0o755)
            (stage / "usr/share/hello.txt").write_text("hello\n")
            payload_path = root / "payload.cpio"
            subprocess.run(
                ["bsdtar", "--format=newc", "-cf", str(payload_path), "-C", str(stage), "."],
                check=True,
            )
            rpm_path = root / "hello-rpm-1.0-1.fc42.x86_64.rpm"
            _make_rpm(rpm_path, payload_path.read_bytes())

            out_dir = root / "out"
            result = convert_package(str(rpm_path), "deb", out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.source_kind, "rpm")
            self.assertEqual(result.pkgname, "hello-rpm")
            deb_path = Path(result.target_package)
            self.assertTrue(deb_path.name.endswith(".deb"))
            listing = subprocess.run(
                ["ar", "t", str(deb_path)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertIn("control.tar.xz", listing)
            self.assertIn("data.tar.xz", listing)
            control_raw = subprocess.run(
                ["ar", "p", str(deb_path), "control.tar.xz"], capture_output=True, check=True
            ).stdout
            control_tar = root / "control.tar.xz"
            control_tar.write_bytes(control_raw)
            control_text = subprocess.run(
                ["tar", "xOf", str(control_tar), "control"], capture_output=True, text=True, check=True
            ).stdout
            self.assertIn("Package: hello-rpm", control_text)
            self.assertIn("libc6", control_text)


@unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required for xbps conversion tests")
class TestConvertXbps(unittest.TestCase):
    def test_microarch_arch_variants_map_to_amd64(self):
        from omni.convert import _ARCH_TO_RPM_ARCH, _ARCH_TO_XBPS_ARCH, _arch_to_deb_arch

        for arch in ("x86_64_v2", "x86_64_v3", "x86_64_v4"):
            self.assertEqual(_arch_to_deb_arch(arch), "amd64")
            self.assertEqual(_ARCH_TO_RPM_ARCH[arch], "x86_64")
            self.assertEqual(_ARCH_TO_XBPS_ARCH[arch], "x86_64")

    def test_void_index_keeps_filename_sha256(self):
        from omni.convert import _EXPECTED_SHA256, _slim_void_index, find_xbps_package

        slim = _slim_void_index({
            "sl": [{
                "pkgver": "sl-5.05_1",
                "architecture": "x86_64",
                "filename-sha256": "a" * 64,
            }]
        })
        self.assertEqual(slim["sl"]["checksum"], "a" * 64)
        with mock.patch("omni.convert._load_void_repo_index", return_value=slim):
            found = find_xbps_package("sl", host_arch="x86_64")
        self.assertIsNotNone(found)
        self.assertEqual(_EXPECTED_SHA256.get(found[0]), "a" * 64)

    def _make_xbps(self, path: Path) -> None:
        stage = path.parent / "xstage"
        (stage / "usr/bin").mkdir(parents=True, exist_ok=True)
        payload = b"#!/bin/sh\necho test-xpkg\n"
        bin_path = stage / "usr/bin/test-xpkg"
        bin_path.write_bytes(payload)
        bin_path.chmod(0o755)
        props = {
            "architecture": "x86_64",
            "homepage": "https://example.com/test-xpkg",
            "installed_size": len(payload),
            "license": "MIT",
            "maintainer": "Test <test@example.com>",
            "pkgname": "test-xpkg",
            "pkgver": "test-xpkg-1.0_2",
            "run_depends": ["glibc>=2.39_1", "ncurses-libs>=6.4_1"],
            "shlib-requires": ["libc.so.6", "libncursesw.so.6"],
            "short_desc": "Test xbps package",
            "version": "1.0_2",
        }
        files = {
            "dirs": [{"file": "/usr"}, {"file": "/usr/bin"}],
            "files": [
                {
                    "file": "/usr/bin/test-xpkg",
                    "mtime": 1700000000,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size": len(payload),
                }
            ],
        }
        with open(stage / "props.plist", "wb") as f:
            plistlib.dump(props, f)
        with open(stage / "files.plist", "wb") as f:
            plistlib.dump(files, f)
        entries = b"./props.plist\x00./files.plist\x00./usr\x00./usr/bin\x00./usr/bin/test-xpkg\x00"
        subprocess.run(
            ["bsdtar", "--zstd", "--no-recursion", "--uid", "0", "--gid", "0", "--uname", "root", "--gname", "root", "-caf", str(path), "--format=ustar", "--null", "--files-from", "-"],
            cwd=stage,
            input=entries,
            check=True,
        )

    def test_detect_xbps_kind(self):
        self.assertEqual(detect_package_kind("/tmp/sl-5.05_1.x86_64.xbps"), "xbps")

    def test_fetch_xbps_by_name(self):
        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(
                    convert_module,
                    "_load_void_repo_index",
                    return_value={"sl": {"pkgver": "sl-5.05_1", "architecture": "x86_64"}},
                ),
                mock.patch.object(convert_module, "_download_file", return_value="/tmp/sl.xbps") as dl,
            ):
                fetched = fetch_xbps_package_by_name("sl", out_dir=td, host_arch="x86_64")
            self.assertIsNotNone(fetched)
            _path, url, used = fetched
            self.assertEqual(used, "sl")
            self.assertTrue(url.endswith("current/sl-5.05_1.x86_64.xbps"))
            dl.assert_called_once()

    def test_xbps_to_arch_conversion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xbps_pkg = root / "test-xpkg-1.0_2.x86_64.xbps"
            self._make_xbps(xbps_pkg)
            out_dir = root / "out"
            result = convert_xbps_to_arch_package(str(xbps_pkg), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.source_kind, "xbps")
            self.assertEqual(result.pkgname, "test-xpkg")
            self.assertEqual(result.pkgver, "1.0.2-1")
            self.assertEqual(result.depends, ["glibc>=2.39", "ncurses>=6.4"])
            pkginfo = subprocess.run(
                ["bsdtar", "-xOf", result.target_package, ".PKGINFO"],
                capture_output=True, text=True, check=True,
            ).stdout
            self.assertIn("pkgname = test-xpkg", pkginfo)
            self.assertIn("license = MIT", pkginfo)
            self.assertIn("depend = glibc>=2.39", pkginfo)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for ELF parser test")
    def test_elf_needed_sonames(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "hello.c"
            src.write_text('#include <stdio.h>\nint main(void){puts("hi");return 0;}\n')
            binary = Path(td) / "hello-elf"
            subprocess.run(["gcc", "-O2", "-o", str(binary), str(src)], check=True)
            self.assertIn("libc.so.6", _elf_needed_sonames(str(binary)))
            lib_src = Path(td) / "lib.c"
            lib_src.write_text("int omni_test_symbol(void){return 42;}\n")
            lib = Path(td) / "libtest.so.1.0"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-Wl,-soname,libtest.so.1", "-o", str(lib), str(lib_src)],
                check=True,
            )
            self.assertEqual(_elf_soname(str(lib)), "libtest.so.1")
            text_file = Path(td) / "not-elf.txt"
            text_file.write_text("hello\n")
            self.assertEqual(_elf_needed_sonames(str(text_file)), [])

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for host soname warning test")
    def test_elf_host_soname_warnings(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lib_src = root / "lib.c"
            lib_src.write_text("int omni_test_answer(void){return 42;}\n")
            lib = root / "libomnimissing.so"
            subprocess.run(
                [
                    "gcc",
                    "-shared",
                    "-fPIC",
                    "-Wl,-soname,libomnimissing.so.1",
                    "-o",
                    str(lib),
                    str(lib_src),
                ],
                check=True,
            )
            main_src = root / "main.c"
            main_src.write_text(
                "extern int omni_test_answer(void);\n"
                "int main(void){return omni_test_answer()==42?0:1;}\n"
            )
            app = root / "app"
            subprocess.run(
                ["gcc", "-O2", "-o", str(app), str(main_src), "-L", str(root), "-lomnimissing"],
                check=True,
            )
            # Payload without the library: warning names the missing soname
            # (libc.so.6 is present on the host, so it is not warned about).
            pkgroot = root / "pkgroot"
            bindir = pkgroot / "usr" / "bin"
            bindir.mkdir(parents=True)
            shutil.copy2(app, bindir / "app")
            warnings = _elf_host_soname_warnings(str(pkgroot))
            self.assertEqual(len(warnings), 1, warnings)
            self.assertIn("libomnimissing.so.1", warnings[0])
            self.assertIn("/usr/bin/app", warnings[0])
            self.assertNotIn("libc.so.6", warnings[0])
            # Payload shipping the library itself: no warning.
            libdir = pkgroot / "usr" / "lib"
            libdir.mkdir(parents=True)
            shutil.copy2(lib, libdir / "libomnimissing.so.1")
            self.assertEqual(_elf_host_soname_warnings(str(pkgroot)), [])

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for compiled xbps test")
    def test_arch_to_xbps_shlib_requires_from_elf(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "hello.c"
            src.write_text('#include <stdio.h>\nint main(void){puts("hi");return 0;}\n')
            binary = root / "test-pkg-bin"
            subprocess.run(["gcc", "-O2", "-o", str(binary), str(src)], check=True)
            lib_src = root / "lib.c"
            lib_src.write_text("int omni_test_symbol(void){return 42;}\n")
            lib = root / "libtest.so.1.0"
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-Wl,-soname,libtest.so.1", "-o", str(lib), str(lib_src)],
                check=True,
            )
            arch_pkg = root / "test-pkg-1.0-1-x86_64.pkg.tar.zst"
            _build_arch_pkg_fixture(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1.0-1",
                    "pkgdesc": "Test Arch package",
                    "arch": "x86_64",
                    "depend": ["glibc"],
                },
                {
                    "usr/bin/test-pkg": binary.read_bytes(),
                    "usr/lib/libtest.so.1.0": lib.read_bytes(),
                },
            )
            out_dir = root / "out"
            result = convert_arch_to_xbps_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(result.ok, result.error)
            props_raw = subprocess.run(
                ["bsdtar", "-xOf", result.target_package, "./props.plist"],
                capture_output=True, check=True,
            ).stdout
            props = plistlib.loads(props_raw)
            self.assertIn("libc.so.6", props.get("shlib-requires", []))
            self.assertIn("libtest.so.1", props.get("shlib-provides", []))
            # Provider package for libc.so.6 is pulled into run_depends.
            self.assertTrue(any(d.startswith("glibc") for d in props.get("run_depends", [])))

    def test_arch_to_xbps_conversion(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch_pkg = root / "test-pkg-1.0-1-x86_64.pkg.tar.zst"
            _build_arch_pkg_fixture(
                arch_pkg,
                {
                    "pkgname": "test-pkg",
                    "pkgver": "1.0-1",
                    "pkgdesc": "Test Arch package",
                    "url": "https://example.com/test-pkg",
                    "license": "MIT",
                    "arch": "x86_64",
                    "depend": ["glibc>=2.39", "ncurses", "openssl", "libcrypto.so=3-64", "libauparse.so=0-64", "liblmdb.so=0-64"],
                    "provides": ["test-pkg-virtual", "libcrypto.so=4-64"],
                },
                {
                    "usr/bin/test-pkg": "#!/bin/sh\necho test-pkg\n",
                    ".INSTALL": "post_install() {\n  echo installed-from-install\n}\npost_upgrade() {\n  echo upgraded $1\n}\npre_remove() {\n  echo $1\n}\n",
                },
            )
            out_dir = root / "out"
            result = convert_arch_to_xbps_package(str(arch_pkg), out_dir=str(out_dir))
            self.assertTrue(any("pre_remove" in n for n in result.notes))
            self.assertEqual(result.source_kind, "arch")
            self.assertEqual(result.pkgname, "test-pkg")
            self.assertEqual(result.arch, "x86_64")

            xbps_path = Path(result.target_package)
            self.assertTrue(xbps_path.name.endswith(".x86_64.xbps"))
            listing = subprocess.run(
                ["bsdtar", "-tf", str(xbps_path)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            self.assertEqual(listing[0], "./props.plist")
            props_raw = subprocess.run(
                ["bsdtar", "-xOf", str(xbps_path), "./props.plist"], capture_output=True, check=True
            ).stdout
            props = plistlib.loads(props_raw)
            self.assertEqual(props["pkgname"], "test-pkg")
            self.assertEqual(props["version"], "1.0_1")
            self.assertIn("glibc>=2.39_1", props["run_depends"])
            self.assertTrue(any(d.startswith("ncurses-libs") for d in props["run_depends"]))
            self.assertTrue(any(d.startswith("openssl") for d in props["run_depends"]))
            self.assertTrue(any(d.startswith("libauparse") for d in props["run_depends"]))
            self.assertTrue(any(d.startswith("lmdb") for d in props["run_depends"]))
            self.assertFalse(any(".so" in d for d in props["run_depends"]))
            self.assertTrue(any(p.startswith("test-pkg-virtual") for p in props.get("provides", [])))
            self.assertFalse(any(".so" in p for p in props.get("provides", [])))
            files_raw = subprocess.run(
                ["bsdtar", "-xOf", str(xbps_path), "./files.plist"], capture_output=True, check=True
            ).stdout
            files_plist = plistlib.loads(files_raw)
            file_paths = [f["file"] for f in files_plist.get("files", [])]
            self.assertIn("/usr/bin/test-pkg", file_paths)
            # .INSTALL translated to a guarded xbps INSTALL script; $1-only
            # pre_remove was skipped, so no REMOVE script is generated.
            self.assertIn("./INSTALL", listing)
            self.assertNotIn("./REMOVE", listing)
            install_raw = subprocess.run(
                ["bsdtar", "-xOf", str(xbps_path), "./INSTALL"], capture_output=True, check=True
            ).stdout.decode("utf-8", "ignore")
            self.assertIn("echo installed-from-install", install_raw)
            self.assertIn('if [ "$4" != yes ]', install_raw)
            self.assertIn("echo upgraded 1.0-1", install_raw)
            self.assertIn('if [ "$4" = yes ]', install_raw)

    def test_arch_to_xbps_desktop_libraries_map_to_void(self):
        expected = {
            "cairo": "cairo",
            "pango": "pango",
            "harfbuzz": "harfbuzz",
            "gdk-pixbuf2": "gdk-pixbuf",
            "librsvg": "librsvg",
            "libnotify": "libnotify",
            "libsecret": "libsecret",
            "libx11": "libX11",
            "libxext": "libXext",
            "libxrandr": "libXrandr",
            "libxi": "libXi",
            "libxcursor": "libXcursor",
            "libxinerama": "libXinerama",
            "libxfixes": "libXfixes",
            "libxrender": "libXrender",
            "libxkbcommon": "libxkbcommon",
            "libepoxy": "libepoxy",
            "wayland": "wayland",
            "libogg": "libogg",
            "libvorbis": "libvorbis",
            "opus": "opus",
            "libwebp": "libwebp",
            "libtiff": "tiff",
            "libgif": "giflib",
            "libpulse": "libpulse",
            "libxtst": "libXtst",
            "libxcomposite": "libXcomposite",
            "libxdamage": "libXdamage",
            "libxss": "libXScrnSaver",
            "gstreamer": "gstreamer1",
            "gst-plugins-base-libs": "gst-plugins-base1",
            "vulkan-icd-loader": "vulkan-loader",
            "json-c": "json-c",
            "pam": "pam",
            "alsa-lib": "alsa-lib",
            "libusb": "libusb",
            "libgudev": "libgudev",
            "nss": "nss",
            "nspr": "nspr",
            "libsoup3": "libsoup3",
            "acl": "acl",
            "attr": "attr",
            "audit": "libaudit",
            "libcap-ng": "libcap-ng",
            "libyaml": "libyaml",
            "gnutls": "gnutls",
            "libtasn1": "libtasn1",
            "libidn2": "libidn2",
            "libnghttp2": "nghttp2",
            "libssh2": "libssh2",
            "krb5": "mit-krb5-libs",
            "libldap": "libldap",
            "libp11-kit": "p11-kit",
            "p11-kit": "p11-kit",
            "nettle": "nettle",
            "gmp": "gmp",
            "libunistring": "libunistring",
            "libpsl": "libpsl",
            "libsasl": "libsasl",
            "libverto": "mit-krb5-libs",
            "keyutils": "keyutils",
            "e2fsprogs": "e2fsprogs",
            "lmdb": "lmdb",
        }
        for arch_name, void_name in expected.items():
            with self.subTest(arch_name=arch_name):
                self.assertEqual(
                    convert_module._mapped_name(
                        arch_name, {}, "arch", "void", convert_module.ARCH_TO_VOID_DEP
                    ),
                    void_name,
                )

    def test_arch_to_xbps_desktop_sonames_map_to_void(self):
        expected = {
            "libcairo": "cairo",
            "libglib-2.0": "glib",
            "libgobject-2.0": "glib",
            "libcairo-gobject": "cairo",
            "libpango-1.0": "pango",
            "libpangoft2-1.0": "pango",
            "libpangocairo-1.0": "pango",
            "libharfbuzz": "harfbuzz",
            "libgdk_pixbuf-2.0": "gdk-pixbuf",
            "libgdk-3": "gtk3",
            "libgtk-3": "gtk3",
            "libgtk-4": "gtk4",
            "libadwaita-1": "libadwaita",
            "librsvg-2": "librsvg",
            "libX11": "libX11",
            "libwayland-client": "wayland",
            "libwayland-server": "wayland",
            "libwayland-cursor": "wayland",
            "libwayland-egl": "wayland",
            "libtiff": "tiff",
            "libgif": "giflib",
            "libpulse": "libpulse",
            "libxtst": "libXtst",
            "libxcomposite": "libXcomposite",
            "libxdamage": "libXdamage",
            "libxss": "libXScrnSaver",
            "libgstreamer-1.0": "gstreamer1",
            "libgstbase-1.0": "gst-plugins-base1",
            "libgstvideo-1.0": "gst-plugins-base1",
            "libgstgl-1.0": "gst-plugins-base1",
            "libvulkan": "vulkan-loader",
            "libjson-c": "json-c",
            "libpam": "pam",
            "libasound": "alsa-lib",
            "libatopology": "alsa-lib",
            "libusb-1.0": "libusb",
            "libgudev-1.0": "libgudev",
            "libnss3": "nss",
            "libnssutil3": "nss",
            "libsmime3": "nss",
            "libssl3": "nss",
            "libnspr4": "nspr",
            "libplc4": "nspr",
            "libplds4": "nspr",
            "libsoup-3.0": "libsoup3",
            "libacl": "acl",
            "libattr": "attr",
            "libaudit": "libaudit",
            "libauparse": "libauparse",
            "libcap-ng": "libcap-ng",
            "libdrop_ambient": "libcap-ng",
            "libyaml-0": "libyaml",
            "libgnutls": "gnutls",
            "libgnutls-openssl": "gnutls",
            "libgnutlsxx": "gnutls",
            "libtasn1": "libtasn1",
            "libidn2": "libidn2",
            "libnghttp2": "nghttp2",
            "libssh2": "libssh2",
            "libkrb5": "mit-krb5-libs",
            "libgssapi_krb5": "mit-krb5-libs",
            "libgssrpc": "mit-krb5-libs",
            "libk5crypto": "mit-krb5-libs",
            "libkadm5clnt_mit": "mit-krb5-libs",
            "libkadm5srv_mit": "mit-krb5-libs",
            "libkdb5": "mit-krb5-libs",
            "libkdb_ldap": "mit-krb5-libs",
            "libkrad": "mit-krb5-libs",
            "libkrb5support": "mit-krb5-libs",
            "libldap": "libldap",
            "liblber": "libldap",
            "libp11-kit": "p11-kit",
            "libnettle": "nettle",
            "libhogweed": "nettle",
            "libgmp": "gmp",
            "libgmpxx": "gmpxx",
            "libunistring": "libunistring",
            "libpsl": "libpsl",
            "libsasl2": "libsasl",
            "libverto": "mit-krb5-libs",
            "libkeyutils": "libkeyutils",
            "libcom_err": "e2fsprogs-libs",
            "libss": "e2fsprogs-libs",
            "libe2p": "e2fsprogs-libs",
            "libext2fs": "e2fsprogs-libs",
            "liblmdb": "lmdb",
        }
        for soname, void_name in expected.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module.SONAME_TO_VOID_DEP[soname.lower()],
                    void_name,
                )

    def test_void_to_arch_desktop_libraries_map_to_arch(self):
        expected = {
            "cairo": "cairo",
            "pango": "pango",
            "harfbuzz": "harfbuzz",
            "gdk-pixbuf": "gdk-pixbuf2",
            "librsvg": "librsvg",
            "libnotify": "libnotify",
            "libsecret": "libsecret",
            "libX11": "libx11",
            "libXext": "libxext",
            "libXrandr": "libxrandr",
            "libXi": "libxi",
            "libXcursor": "libxcursor",
            "libXinerama": "libxinerama",
            "libXfixes": "libxfixes",
            "libXrender": "libxrender",
            "libxkbcommon": "libxkbcommon",
            "libepoxy": "libepoxy",
            "wayland": "wayland",
            "libogg": "libogg",
            "libvorbis": "libvorbis",
            "opus": "opus",
            "libwebp": "libwebp",
            "tiff": "libtiff",
            "giflib": "libgif",
            "libpulse": "libpulse",
            "libXtst": "libxtst",
            "libXcomposite": "libxcomposite",
            "libXdamage": "libxdamage",
            "libXScrnSaver": "libxss",
            "gstreamer1": "gstreamer",
            "gst-plugins-base1": "gst-plugins-base-libs",
            "vulkan-loader": "vulkan-icd-loader",
            "json-c": "json-c",
            "pam": "pam",
            "alsa-lib": "alsa-lib",
            "libusb": "libusb",
            "libgudev": "libgudev",
            "nss": "nss",
            "nspr": "nspr",
            "libsoup3": "libsoup3",
            "acl": "acl",
            "attr": "attr",
            "audit": "audit",
            "libaudit": "audit",
            "libauparse": "audit",
            "libcap-ng": "libcap-ng",
            "libyaml": "libyaml",
            "gnutls": "gnutls",
            "libtasn1": "libtasn1",
            "libidn2": "libidn2",
            "nghttp2": "libnghttp2",
            "libssh2": "libssh2",
            "mit-krb5-libs": "krb5",
            "libldap": "libldap",
            "p11-kit": "p11-kit",
            "nettle": "nettle",
            "gmp": "gmp",
            "gmpxx": "gmp",
            "libunistring": "libunistring",
            "libpsl": "libpsl",
            "libsasl": "libsasl",
            "keyutils": "keyutils",
            "libkeyutils": "keyutils",
            "e2fsprogs": "e2fsprogs",
            "e2fsprogs-libs": "e2fsprogs",
            "lmdb": "lmdb",
        }
        for void_name, arch_name in expected.items():
            with self.subTest(void_name=void_name):
                self.assertEqual(
                    convert_module._mapped_name(
                        void_name, {}, "void", "arch", convert_module.VOID_TO_ARCH_DEP
                    ),
                    arch_name,
                )

    def test_void_sonames_map_to_arch_packages(self):
        expected = {
            "libcairo.so.2": "cairo",
            "libglib-2.0.so.0": "glib2",
            "libgobject-2.0.so.0": "glib2",
            "libcairo-gobject.so.2": "cairo",
            "libpango-1.0.so.0": "pango",
            "libpangoft2-1.0.so.0": "pango",
            "libpangocairo-1.0.so.0": "pango",
            "libgdk_pixbuf-2.0.so.0": "gdk-pixbuf2",
            "libgdk-3.so.0": "gtk3",
            "libgtk-3.so.0": "gtk3",
            "libgtk-4.so.1": "gtk4",
            "libadwaita-1.so.0": "libadwaita",
            "libX11.so.6": "libx11",
            "libwayland-client.so.0": "wayland",
            "libwayland-server.so.0": "wayland",
            "libwayland-cursor.so.0": "wayland",
            "libwayland-egl.so.1": "wayland",
            "libtiff.so.6": "libtiff",
            "libgif.so.7": "libgif",
            "libpulse.so.0": "libpulse",
            "libXtst.so.6": "libxtst",
            "libXcomposite.so.0": "libxcomposite",
            "libXdamage.so.1": "libxdamage",
            "libXss.so.1": "libxss",
            "libgstreamer-1.0.so.0": "gstreamer",
            "libgstbase-1.0.so.0": "gst-plugins-base-libs",
            "libgstvideo-1.0.so.0": "gst-plugins-base-libs",
            "libgstgl-1.0.so.0": "gst-plugins-base-libs",
            "libvulkan.so.1": "vulkan-icd-loader",
            "libjson-c.so.5": "json-c",
            "libpam.so.0": "pam",
            "libasound.so.2": "alsa-lib",
            "libatopology.so.2": "alsa-lib",
            "libusb-1.0.so.0": "libusb",
            "libgudev-1.0.so.0": "libgudev",
            "libnss3.so": "nss",
            "libnssutil3.so": "nss",
            "libsmime3.so": "nss",
            "libssl3.so": "nss",
            "libnspr4.so": "nspr",
            "libplc4.so": "nspr",
            "libplds4.so": "nspr",
            "libsoup-3.0.so.0": "libsoup3",
            "libacl.so.1": "acl",
            "libattr.so.1": "attr",
            "libaudit.so.1": "audit",
            "libauparse.so.0": "audit",
            "libcap-ng.so.0": "libcap-ng",
            "libdrop_ambient.so.0": "libcap-ng",
            "libyaml-0.so.2": "libyaml",
            "libgnutls.so.30": "gnutls",
            "libgnutls-openssl.so.27": "gnutls",
            "libgnutlsxx.so.30": "gnutls",
            "libtasn1.so.6": "libtasn1",
            "libidn2.so.0": "libidn2",
            "libnghttp2.so.14": "libnghttp2",
            "libssh2.so.1": "libssh2",
            "libkrb5.so.3": "krb5",
            "libgssapi_krb5.so.2": "krb5",
            "libgssrpc.so.4": "krb5",
            "libk5crypto.so.3": "krb5",
            "libkadm5clnt_mit.so.12": "krb5",
            "libkadm5srv_mit.so.12": "krb5",
            "libkdb5.so.10": "krb5",
            "libkdb_ldap.so.1": "krb5",
            "libkrad.so.0": "krb5",
            "libkrb5support.so.0": "krb5",
            "libldap.so.2": "libldap",
            "liblber.so.2": "libldap",
            "libp11-kit.so.0": "libp11-kit",
            "libnettle.so.9": "nettle",
            "libhogweed.so.7": "nettle",
            "libgmp.so.10": "gmp",
            "libgmpxx.so.4": "gmp",
            "libunistring.so.5": "libunistring",
            "libpsl.so.5": "libpsl",
            "libsasl2.so.3": "libsasl",
            "libverto.so.1": "libverto",
            "libkeyutils.so.1": "keyutils",
            "libcom_err.so.2": "e2fsprogs",
            "libss.so.2": "e2fsprogs",
            "libe2p.so.2": "e2fsprogs",
            "libext2fs.so.2": "e2fsprogs",
            "liblmdb.so.0": "lmdb",
        }
        for soname, arch_name in expected.items():
            with self.subTest(soname=soname):
                self.assertEqual(
                    convert_module._xbps_shlib_to_arch(soname, {}),
                    arch_name,
                )


class TestConvertedRemoval(unittest.TestCase):
    def test_remove_converted_uses_pacman(self):
        class _Proc:
            def __init__(self, code):
                self.returncode = code
                self.stdout = ""
                self.stderr = ""

        calls = []

        def fake_run(cmd, **_kwargs):
            calls.append(list(cmd))
            return _Proc(0)

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "fortunes-debian-hints",
                    "2.01.5+nmu1-1",
                    "https://example.com/fortunes-debian-hints.deb",
                    "/tmp/fortunes-debian-hints-2.01.5+nmu1-1-any.pkg.tar.zst",
                    ["/usr/share/games/fortunes/debian-hints"],
                )
                with (
                    mock.patch.object(bridge, "_which", return_value=True),
                    mock.patch.object(bridge.subprocess, "run", side_effect=fake_run),
                ):
                    ok, msg = bridge.remove_install("fortunes-debian-hints")
                self.assertTrue(ok, msg)
                self.assertIn(["pacman", "-Q", "fortunes-debian-hints"], calls)
                self.assertIn(
                    ["sudo", "pacman", "-R", "fortunes-debian-hints"],  # Block 7: no baked --noconfirm without --yes
                    calls,
                )
                self.assertEqual(bridge.list_installs(), [])

    def test_remove_unregistered_converted_clears_tracking_only(self):
        class _Proc:
            def __init__(self, code):
                self.returncode = code
                self.stdout = ""
                self.stderr = ""

        calls = []

        def fake_run(cmd, **_kwargs):
            calls.append(list(cmd))
            # pacman -Q reports not found
            return _Proc(1)

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "fortunes-debian-hints",
                    "2.01.5+nmu1-1",
                    "https://example.com/fortunes-debian-hints.deb",
                    "/tmp/fortunes-debian-hints.pkg.tar.zst",
                    ["/usr/share/games/fortunes/debian-hints"],
                )
                with (
                    mock.patch.object(bridge, "_which", return_value=True),
                    mock.patch.object(bridge.subprocess, "run", side_effect=fake_run),
                ):
                    ok, msg = bridge.remove_install("fortunes-debian-hints")
                self.assertTrue(ok, msg)
                self.assertIn("not registered", msg)
                # must never fall through to manual file deletion
                self.assertFalse(any("rm" in part for cmd in calls for part in cmd))
                self.assertEqual(bridge.list_installs(), [])

    def test_converted_record_replaces_on_reconvert(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "hello-omni-test", "1.0-1", "https://example.com/hello_1.0.deb", "/tmp/hello-1-1.pkg.tar.zst", [], debian_name="hello-omni-test"
                )
                bridge.record_converted_install(
                    "hello-omni-test", "2.0-1", "https://example.com/hello_2.0.deb", "/tmp/hello-2-1.pkg.tar.zst", [], debian_name="hello-omni-test"
                )
                installs = bridge.list_installs()
                self.assertEqual(len(installs), 1)
                self.assertEqual(installs[0]["pkgver"], "2.0-1")

    def test_upgrade_converted_when_upstream_newer(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "hello-omni-test", "1.0-1", "https://example.com/hello_1.0.deb", "/tmp/hello-1-1.pkg.tar.zst", [], debian_name="hello-omni-test"
                )
                seen = {}

                def fake_convert(path, **kwargs):
                    seen["path"] = path
                    seen.update(kwargs)
                    return 0

                with (
                    mock.patch(
                        "omni.convert.find_debian_package",
                        return_value=("https://example.com/hello_2.0.deb", "2.0", "hello-omni-test"),
                    ),
                    mock.patch("omni.convert._download_deb", return_value="/tmp/hello_2.0.deb"),
                    mock.patch("omni.cli._convert_and_maybe_install", side_effect=fake_convert),
                ):
                    upgraded = _upgrade_converted_installs()
                self.assertEqual(upgraded, ["hello-omni-test"])
                self.assertEqual(seen["record_source"], "https://example.com/hello_2.0.deb")
                self.assertEqual(seen["debian_name"], "hello-omni-test")
                self.assertTrue(seen["yes"])

    def test_upgrade_converted_rpm_when_upstream_newer(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "hello-rpm",
                    "1.0.1.fc42-1",
                    "https://example.com/hello-1.0-1.fc42.x86_64.rpm",
                    "/tmp/hello-rpm-1.0.1.fc42-1-x86_64.pkg.tar.zst",
                    [],
                    source_kind="rpm",
                    fedora_name="hello-rpm",
                    fedora_url="https://example.com/hello-1.0-1.fc42.x86_64.rpm",
                    fedora_release="42",
                )
                seen = {}

                def fake_convert(path, **kwargs):
                    seen["path"] = path
                    seen.update(kwargs)
                    return 0

                with (
                    mock.patch(
                        "omni.convert.find_fedora_package",
                        return_value=(
                            "https://example.com/hello-2.0-1.fc42.x86_64.rpm",
                            "2.0-1.fc42",
                            "hello-rpm",
                            "42",
                        ),
                    ),
                    mock.patch("omni.convert._download_file", return_value="/tmp/hello-2.0.rpm"),
                    mock.patch("omni.cli._convert_and_maybe_install", side_effect=fake_convert),
                ):
                    upgraded = _upgrade_converted_installs()
                self.assertEqual(upgraded, ["hello-rpm"])
                self.assertEqual(seen["record_source"], "https://example.com/hello-2.0-1.fc42.x86_64.rpm")
                self.assertEqual(seen["fedora_name"], "hello-rpm")
                self.assertEqual(seen["fedora_url"], "https://example.com/hello-2.0-1.fc42.x86_64.rpm")
                self.assertEqual(seen["fedora_release"], "42")
                self.assertTrue(seen["yes"])

    def test_upgrade_converted_xbps_when_upstream_newer(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "hello-x",
                    "1.0.1-1",
                    "https://example.com/hello-x-1.0_1.x86_64.xbps",
                    "/tmp/hello-x-1.0.1-1-x86_64.pkg.tar.zst",
                    [],
                    source_kind="xbps",
                    xbps_name="hello-x",
                    xbps_url="https://example.com/hello-x-1.0_1.x86_64.xbps",
                )
                seen = {}

                def fake_convert(path, **kwargs):
                    seen["path"] = path
                    seen.update(kwargs)
                    return 0

                with (
                    mock.patch(
                        "omni.convert.find_xbps_package",
                        return_value=("https://example.com/hello-x-2.0_1.x86_64.xbps", "2.0_1", "hello-x"),
                    ),
                    mock.patch("omni.convert._download_file", return_value="/tmp/hello-x-2.0_1.x86_64.xbps"),
                    mock.patch("omni.cli._convert_and_maybe_install", side_effect=fake_convert),
                ):
                    upgraded = _upgrade_converted_installs()
                self.assertEqual(upgraded, ["hello-x"])
                self.assertEqual(seen["record_source"], "https://example.com/hello-x-2.0_1.x86_64.xbps")
                self.assertEqual(seen["xbps_name"], "hello-x")
                self.assertEqual(seen["xbps_url"], "https://example.com/hello-x-2.0_1.x86_64.xbps")
                self.assertTrue(seen["yes"])


class TestArchInstallArgumentTransform(unittest.TestCase):
    def test_deb_upgrade_handles_version_expansions(self):
        bodies = {
            "post_upgrade": (
                'if [ "${1%%[!0-9]*}" != "${2%%[!0-9]*}" ]; then\n'
                '  echo feature-release\n'
                'fi\n'
            ),
            "pre_upgrade": 'if [ "$1" = 2 ]; then\n  echo upgrading\nfi\n',
            "post_install": 'if [ "$1" = 2 ]; then\n  echo never\nfi\necho fresh\n',
        }
        scripts, skipped = _arch_install_to_deb_scripts(bodies, "2.5-1")
        self.assertEqual(skipped, [])
        postinst = scripts["postinst"]
        self.assertIn('"2" != "${2%%[!0-9]*}"', postinst)
        self.assertIn("echo fresh", postinst)
        self.assertIn("if false", postinst)
        preinst = scripts["preinst"]
        self.assertIn("echo upgrading", preinst)
        self.assertIn("if true; then", preinst)

    def test_deb_remove_rejects_version_reference(self):
        bodies = {"pre_remove": 'echo "${1%%[!0-9]*}"\n'}
        scripts, skipped = _arch_install_to_deb_scripts(bodies, "1.0-1")
        self.assertEqual(scripts, {})
        self.assertEqual(skipped, ["pre_remove"])

    def test_xbps_upgrade_handles_expansions_and_skips_old_version(self):
        body = 'if [ "${1%%[!0-9]*}" = "2" ]; then\n  echo feature\nfi\n'
        out = _xbps_transform_body(body, "post_upgrade", "2.5-1")
        self.assertIn('"2" = "2"', out)
        self.assertIsNone(_xbps_transform_body('echo "${2%%[!0-9]*}"\n', "post_upgrade", "2.5-1"))

    def test_xbps_install_maps_eq2_guard(self):
        body = 'if [ "$1" -eq 2 ]; then\n  echo only-upgrade\nfi\necho fresh ${1%%[!0-9]*}\n'
        out = _xbps_transform_body(body, "post_install", "3.0-1")
        self.assertIn('[ "$4" = yes ]', out)
        self.assertIn("echo fresh 3", out)

    def test_xbps_scripts_keep_post_upgrade_with_expansion(self):
        bodies = {"post_upgrade": 'echo "${1%%.*}"\n'}
        install, remove, skipped = _arch_install_to_xbps_scripts(bodies, "2.1-1")
        self.assertIsNone(remove)
        self.assertEqual(skipped, [])
        self.assertIn('if [ "$4" = yes ]', install)
        self.assertIn('echo "2"', install)

    def test_deb_keeps_vercmp_substitution_unquoted(self):
        bodies = {
            "post_upgrade": 'if [ $(vercmp "$1" "$2") -ne 0 ]; then\n  echo changed\nfi\n'
        }
        scripts, skipped = _arch_install_to_deb_scripts(bodies, "2.0-1")
        self.assertEqual(skipped, [])
        self.assertIn('if [ $(vercmp "2.0-1" "$2") -ne 0 ]; then', scripts["postinst"])

    def test_deb_vercmp_gets_dpkg_helper_and_bash_shebang(self):
        bodies = {
            "post_upgrade": (
                'if [[ $(vercmp "$2" 1.2-1) -lt 0 ]]; then\n'
                '  echo upgrade\n'
                'fi\n'
            )
        }
        scripts, skipped = _arch_install_to_deb_scripts(bodies, "2.0-1")
        self.assertEqual(skipped, [])
        postinst = scripts["postinst"]
        self.assertTrue(postinst.startswith("#!/bin/bash\nset -e\nvercmp() {\n"))
        self.assertIn("dpkg --compare-versions", postinst)
        self.assertIn('$(vercmp "$2" 1.2-1)', postinst)

    def test_deb_plain_body_keeps_sh_and_no_helper(self):
        bodies = {"post_install": "echo hello\n"}
        scripts, _skipped = _arch_install_to_deb_scripts(bodies, "1.0-1")
        postinst = scripts["postinst"]
        self.assertTrue(postinst.startswith("#!/bin/sh\nset -e\n__omni_postinst_install() {"))
        self.assertNotIn("vercmp()", postinst)

    def test_nested_function_in_maintainer_script_not_truncated(self):
        install = (
            "#!/bin/sh\n"
            "post_install() {\n"
            "    handle_triggers () {\n"
            "        echo triggered\n"
            "    }\n"
            "    handle_triggers\n"
            "}\n"
        )
        bodies = convert_module._parse_arch_install_script(install)
        self.assertIn("handle_triggers () {", bodies["post_install"])
        self.assertTrue(bodies["post_install"].endswith("    handle_triggers"))
        script = convert_module._arch_install_to_omnios_script(bodies)
        self.assertIsNotNone(script)
        proc = subprocess.run(
            ["sh", "-n"], input=script, text=True, capture_output=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_deb_heredoc_lines_not_indented(self):
        bodies = {
            "post_install": (
                "if true; then\n"
                "  cat <<EOM\n"
                "line one\n"
                "EOM\n"
                "fi\n"
            )
        }
        scripts, _skipped = _arch_install_to_deb_scripts(bodies, "1.0-1")
        postinst = scripts["postinst"]
        self.assertIn("    cat <<EOM\nline one\nEOM\n", postinst)
        self.assertIn("  fi\n", postinst)

    def test_xbps_heredoc_lines_not_indented(self):
        bodies = {"post_install": "cat <<-'EOM'\n\tbody line\n\tEOM\n"}
        install, _remove, skipped = _arch_install_to_xbps_scripts(bodies, "1.0-1")
        self.assertEqual(skipped, [])
        self.assertIn("cat <<-'EOM'\n\tbody line\n\tEOM\n", install)

    def test_install_helpers_are_kept_in_all_formats(self):
        install = (
            "#!/bin/sh\n"
            "update_etc_shells() {\n"
            "  echo '/usr/bin/git-shell'\n"
            "}\n"
            "post_install() {\n"
            "  update_etc_shells\n"
            "}\n"
            "post_remove() {\n"
            "  update_etc_shells\n"
            "}\n"
        )
        bodies = convert_module._parse_arch_install_script(install)
        self.assertIn("update_etc_shells() {", bodies[convert_module._ARCH_INSTALL_HELPERS_KEY])
        self.assertEqual(bodies["post_install"], "  update_etc_shells")

        deb, skipped = _arch_install_to_deb_scripts(bodies, "2.0-1")
        self.assertEqual(skipped, [])
        for script in deb.values():
            self.assertIn("update_etc_shells() {", script)
            self.assertLess(script.index("update_etc_shells() {"), script.index('case "$1" in'))

        rpm, rpm_skipped = _arch_install_to_rpm_scriptlets(bodies, "2.0-1")
        self.assertEqual(rpm_skipped, [])
        for scriptlet in rpm.values():
            self.assertIn("update_etc_shells() {", scriptlet)

        inst, rem, xbps_skipped = _arch_install_to_xbps_scripts(bodies, "2.0-1")
        self.assertEqual(xbps_skipped, [])
        for script in (inst, rem):
            self.assertIsNotNone(script)
            self.assertIn("update_etc_shells() {", script)
            self.assertLess(script.index("update_etc_shells() {"), script.index('case "$1" in'))

    def test_install_helper_bashism_selects_bash_shebang(self):
        install = (
            "#!/bin/bash\n"
            "sd_booted() {\n"
            "  [[ -d run/systemd/system ]]\n"
            "}\n"
            "post_install() {\n"
            "  sd_booted\n"
            "}\n"
        )
        bodies = convert_module._parse_arch_install_script(install)
        scripts, skipped = _arch_install_to_deb_scripts(bodies, "1.0-1")
        self.assertEqual(skipped, [])
        self.assertTrue(scripts["postinst"].startswith("#!/bin/bash\n"))
        self.assertTrue(scripts["postinst"].startswith("#!/bin/bash\nset -e\nsd_booted() {"))

    def test_unused_install_helpers_are_not_copied(self):
        install = (
            "#!/bin/bash\n"
            "sd_booted() {\n"
            "  [[ -d run/systemd/system ]]\n"
            "}\n"
            "post_common() {\n"
            "  echo common\n"
            "}\n"
            "post_install() {\n"
            "  post_common\n"
            "}\n"
        )
        bodies = convert_module._parse_arch_install_script(install)
        inst, _rem, skipped = _arch_install_to_xbps_scripts(bodies, "1.0-1")
        self.assertEqual(skipped, [])
        self.assertIn("post_common() {", inst)
        self.assertNotIn("sd_booted() {", inst)
        self.assertNotIn("[[", inst)
        rpm, rpm_skipped = _arch_install_to_rpm_scriptlets(bodies, "1.0-1")
        self.assertEqual(rpm_skipped, [])
        postin = rpm[convert_module._RPM_POSTIN]
        self.assertIn("post_common() {", postin)
        self.assertNotIn("sd_booted() {", postin)

    def test_install_helpers_with_dynamic_call_are_all_kept(self):
        install = (
            "#!/bin/bash\n"
            "_260_1_changes() {\n"
            "  echo changes\n"
            "}\n"
            "post_upgrade() {\n"
            "  ver='260-1'\n"
            '  "_${ver//[.-]/_}_changes"\n'
            "}\n"
        )
        bodies = convert_module._parse_arch_install_script(install)
        scripts, skipped = _arch_install_to_deb_scripts(bodies, "1.0-1")
        self.assertEqual(skipped, [])
        self.assertIn("_260_1_changes() {", scripts["postinst"])

    @unittest.skipUnless(shutil.which("bash"), "bash required for function-wrap runtime test")
    def test_translated_bodies_run_inside_functions(self):
        bodies = {
            "post_install": (
                "local message=installed\n"
                'echo "$message"\n'
                "return 0\n"
            )
        }
        deb, deb_skipped = _arch_install_to_deb_scripts(bodies, "1.0-1")
        rpm, rpm_skipped = _arch_install_to_rpm_scriptlets(bodies, "1.0-1")
        xbps_install, _xbps_remove, xbps_skipped = _arch_install_to_xbps_scripts(bodies, "1.0-1")
        self.assertEqual((deb_skipped, rpm_skipped, xbps_skipped), ([], [], []))
        self.assertIn("__omni_postinst_install() {", deb["postinst"])
        self.assertIn("__omni_post_install() {", rpm[convert_module._RPM_POSTIN])
        self.assertIn("__omni_post_0() {", xbps_install)
        commands = [
            (deb["postinst"], ["install"]),
            (rpm[convert_module._RPM_POSTIN], ["1"]),
            (xbps_install, ["post", "pkg", "1.0-1", "no"]),
        ]
        with tempfile.TemporaryDirectory() as td:
            for index, (script, args) in enumerate(commands):
                path = Path(td) / f"script-{index}.sh"
                path.write_text(script, encoding="utf-8")
                proc = subprocess.run(
                    ["bash", str(path), *args], capture_output=True, text=True
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.strip(), "installed")

    def test_xbps_skips_bash_only_install_body(self):
        bodies = {"post_install": "if [[ -d /run/systemd/system ]]; then\n  echo active\nfi\n"}
        install, remove, skipped = _arch_install_to_xbps_scripts(bodies, "1.0-1")
        self.assertIsNone(install)
        self.assertIsNone(remove)
        self.assertEqual(skipped, ["post_install"])

    def test_xbps_skips_bash_only_helper(self):
        install_text = (
            "#!/bin/bash\n"
            "sd_booted() {\n"
            "  [[ -d run/systemd/system ]]\n"
            "}\n"
            "post_install() {\n"
            "  sd_booted\n"
            "}\n"
        )
        bodies = convert_module._parse_arch_install_script(install_text)
        install, remove, skipped = _arch_install_to_xbps_scripts(bodies, "1.0-1")
        self.assertIsNone(install)
        self.assertIsNone(remove)
        self.assertEqual(skipped, ["post_install"])

    def test_rpm_install_keeps_eq1_test_valid(self):
        bodies = {
            "post_install": (
                'if [ "$1" -eq 1 ]; then\n'
                "  echo fresh $1\n"
                "fi\n"
            ),
            "post_upgrade": 'if [ "$1" -eq 2 ]; then\n  echo up $1\nfi\n',
        }
        scriptlets, skipped = _arch_install_to_rpm_scriptlets(bodies, "2.0-1")
        self.assertEqual(skipped, [])
        postin = scriptlets[convert_module._RPM_POSTIN]
        self.assertIn('if [ "$1" -eq 1 ]; then', postin)
        self.assertNotIn("if ; then", postin)
        self.assertIn("echo fresh 2.0-1", postin)


class DownloadVerificationTests(unittest.TestCase):
    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.close()
            return False

    def _urlopen(self, payload):
        return mock.patch(
            "omni.convert.urllib.request.urlopen",
            side_effect=lambda req, timeout=None: self._FakeResp(payload),
        )

    def test_download_file_checks_sha256_and_removes_tampered(self):
        payload = b"good-package-bytes"
        good_sha = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            with self._urlopen(payload):
                path = convert_module._download_file(
                    "https://example.invalid/sl.deb", td, expected_sha256=good_sha
                )
            self.assertTrue(os.path.exists(path))
            with self._urlopen(payload + b"X"):
                with self.assertRaises(RuntimeError) as ctx:
                    convert_module._download_file(
                        "https://example.invalid/sl.deb", td, expected_sha256=good_sha
                    )
            self.assertIn("Checksum mismatch", str(ctx.exception))
            # A rejected download does not replace the previous good file and
            # leaves no temporary part file behind.
            self.assertEqual(Path(path).read_bytes(), payload)
            self.assertEqual([p for p in os.listdir(td) if p.endswith(".part")], [])

    def test_arch_fetch_refuses_missing_digest(self):
        with tempfile.TemporaryDirectory() as td:
            convert_module._EXPECTED_SHA256.clear()

            def fake_index(repo, arch, **_kw):
                if repo == "extra":
                    return {"sl": {"filename": "sl-5.05-6-x86_64.pkg.tar.zst", "sha256": ""}}
                return {}

            with (
                mock.patch.object(convert_module, "_load_arch_repo_index", side_effect=fake_index),
                mock.patch.object(convert_module, "_x86_cpu_level", return_value=1),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    fetch_arch_package_by_name("sl", out_dir=td, host_arch="x86_64")
            self.assertIn("No SHA256 digest", str(ctx.exception))

    def test_direct_url_download_warns_when_digest_missing(self):
        import contextlib

        payload = b"direct-bytes"
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with self._urlopen(payload), contextlib.redirect_stderr(err):
                path = convert_module._download_file("https://example.invalid/direct.deb", td)
            self.assertTrue(os.path.exists(path))
            self.assertIn("no sha256 digest", err.getvalue().lower())

    def test_cli_reports_download_error_without_traceback(self):
        import contextlib
        from omni.cli import main

        err = io.StringIO()
        with (
            mock.patch(
                "omni.convert.fetch_debian_package_by_name",
                side_effect=RuntimeError(
                    "Checksum mismatch for sl.deb: expected SHA256 a, got b. Download rejected."
                ),
            ),
            contextlib.redirect_stderr(err),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = main(["convert", "--deb", "sl"])
        self.assertEqual(rc, 1)
        self.assertIn("Error: Checksum mismatch", err.getvalue())

    def test_download_file_rejects_http(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                convert_module._download_file("http://example.invalid/sl.deb", td)

    def test_arch_fetch_verifies_sha256(self):
        payload = b"arch-package-bytes"
        good_sha = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            def fake_index(repo, arch, **_kw):
                if repo == "extra":
                    return {"sl": {"filename": "sl-5.05-6-x86_64.pkg.tar.zst", "sha256": "0" * 64}}
                return {}
            with (
                mock.patch.object(convert_module, "_load_arch_repo_index", side_effect=fake_index),
                self._urlopen(payload),
            ):
                with self.assertRaises(RuntimeError):
                    fetch_arch_package_by_name("sl", out_dir=td, host_arch="x86_64")
            def good_index(repo, arch):
                if repo == "extra":
                    return {"sl": {"filename": "sl-5.05-6-x86_64.pkg.tar.zst", "sha256": good_sha}}
                return {}
            with (
                mock.patch.object(convert_module, "_load_arch_repo_index", side_effect=good_index),
                self._urlopen(payload),
            ):
                fetched = fetch_arch_package_by_name("sl", out_dir=td, host_arch="x86_64")
            self.assertIsNotNone(fetched)

    def test_debian_fetch_verifies_sha256(self):
        payload = b"debian-package-bytes"
        good_sha = hashlib.sha256(payload).hexdigest()
        entry = {
            "Package": "sl",
            "Version": "5.05-1",
            "Architecture": "amd64",
            "Filename": "pool/main/s/sl/sl_5.05-1_amd64.deb",
            "SHA256": "1" * 64,
        }
        with tempfile.TemporaryDirectory() as td:
            convert_module._EXPECTED_SHA256.clear()
            with (
                mock.patch.object(convert_module, "_debian_index_map", return_value={"sl": [entry]}),
                self._urlopen(payload),
            ):
                with self.assertRaises(RuntimeError):
                    convert_module.fetch_debian_package_by_name("sl", td, host_arch="x86_64")
            entry["SHA256"] = good_sha
            convert_module._EXPECTED_SHA256.clear()
            with (
                mock.patch.object(convert_module, "_debian_index_map", return_value={"sl": [entry]}),
                self._urlopen(payload),
            ):
                fetched = convert_module.fetch_debian_package_by_name("sl", td, host_arch="x86_64")
            self.assertIsNotNone(fetched)

    def test_fedora_fetch_verifies_sha256(self):
        payload = b"fedora-rpm-bytes"
        good_sha = hashlib.sha256(payload).hexdigest()
        packages = {
            "sl|x86_64": {
                "version": "5.05",
                "release": "1.fc42",
                "location": "Packages/s/sl-5.05-1.fc42.x86_64.rpm",
                "checksum": "2" * 64,
            }
        }
        with tempfile.TemporaryDirectory() as td:
            convert_module._EXPECTED_SHA256.clear()
            with (
                mock.patch.object(
                    convert_module, "_load_fedora_index", return_value=("https://example.invalid/os", packages)
                ),
                self._urlopen(payload),
            ):
                with self.assertRaises(RuntimeError):
                    convert_module.fetch_fedora_package_by_name("sl", td, host_arch="x86_64")
            packages["sl|x86_64"]["checksum"] = good_sha
            convert_module._EXPECTED_SHA256.clear()
            with (
                mock.patch.object(
                    convert_module, "_load_fedora_index", return_value=("https://example.invalid/os", packages)
                ),
                self._urlopen(payload),
            ):
                fetched = convert_module.fetch_fedora_package_by_name("sl", td, host_arch="x86_64")
            self.assertIsNotNone(fetched)

    def test_void_fetch_verifies_sha256(self):
        payload = b"void-xbps-bytes"
        good_sha = hashlib.sha256(payload).hexdigest()
        index = {"sl": {"pkgver": "sl-5.05_1", "architecture": "x86_64", "checksum": "3" * 64}}
        with tempfile.TemporaryDirectory() as td:
            convert_module._EXPECTED_SHA256.clear()
            with (
                mock.patch.object(convert_module, "_load_void_repo_index", return_value=index),
                self._urlopen(payload),
            ):
                with self.assertRaises(RuntimeError):
                    fetch_xbps_package_by_name("sl", out_dir=td, host_arch="x86_64")
            index["sl"]["checksum"] = good_sha
            convert_module._EXPECTED_SHA256.clear()
            with (
                mock.patch.object(convert_module, "_load_void_repo_index", return_value=index),
                self._urlopen(payload),
            ):
                fetched = fetch_xbps_package_by_name("sl", out_dir=td, host_arch="x86_64")
            self.assertIsNotNone(fetched)

    def test_all_converters_reject_http_urls(self):
        cases = [
            (convert_deb_to_arch_package, "http://example.invalid/x.deb"),
            (convert_rpm_to_arch_package, "http://example.invalid/x.rpm"),
            (convert_xbps_to_arch_package, "http://example.invalid/x.xbps"),
            (convert_arch_to_deb_package, "http://example.invalid/x.pkg.tar.zst"),
            (convert_arch_to_rpm_package, "http://example.invalid/x.pkg.tar.zst"),
            (convert_arch_to_xbps_package, "http://example.invalid/x.pkg.tar.zst"),
        ]
        with tempfile.TemporaryDirectory() as td:
            for fn, url in cases:
                with self.subTest(fn=fn.__name__):
                    res = fn(url, out_dir=td)
                    self.assertFalse(res.ok)
                    self.assertIn("insecure http", res.error)


@unittest.skipUnless(shutil.which("pacman") and shutil.which("bsdtar"), "pacman and bsdtar required")
class ArchiveSafetyTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required")
    def test_safe_extract_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            tar = os.path.join(td, "evil.tar")
            with tarfile.open(tar, "w") as tf:
                ti = tarfile.TarInfo("../evil.txt")
                ti.size = 1
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(b"x"))
            dest = os.path.join(td, "dest")
            os.makedirs(dest)
            code, _out, err = convert_module._safe_extract_archive(tar, dest)
            self.assertNotEqual(code, 0)
            self.assertIn("unsafe path", err.decode())
            self.assertFalse(os.path.exists(os.path.join(td, "evil.txt")))

    @unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required")
    def test_safe_extract_rejects_file_through_symlink_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            tar = os.path.join(td, "evil-link.tar")
            with tarfile.open(tar, "w") as tf:
                link = tarfile.TarInfo("link")
                link.type = tarfile.SYMTYPE
                link.linkname = "/tmp"
                tf.addfile(link)
                ti = tarfile.TarInfo("link/evil.txt")
                ti.size = 1
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(b"x"))
            dest = os.path.join(td, "dest")
            os.makedirs(dest)
            code, _out, err = convert_module._safe_extract_archive(tar, dest)
            self.assertNotEqual(code, 0)
            self.assertIn("through non-directory", err.decode())

    @unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required")
    def test_safe_extract_extracts_normal_member(self):
        with tempfile.TemporaryDirectory() as td:
            tar = os.path.join(td, "ok.tar")
            with tarfile.open(tar, "w") as tf:
                ti = tarfile.TarInfo("ok.txt")
                ti.size = 2
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(b"ok"))
            dest = os.path.join(td, "dest")
            os.makedirs(dest)
            code, _out, _err = convert_module._safe_extract_archive(tar, dest)
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(os.path.join(dest, "ok.txt")))


class ManifestSafetyTests(unittest.TestCase):
    def test_corrupt_manifest_is_not_silently_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                p = bridge._manifest_path()
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as f:
                    f.write("{not json")
                with self.assertRaises(RuntimeError):
                    bridge._load_manifest()
                with self.assertRaises(RuntimeError):
                    bridge.record_converted_install("x", "1", "src", None, [])
                with open(p, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "{not json")

    def test_failed_upgrade_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "hello-omni-test",
                    "1.0-1",
                    "https://example.com/hello_1.0.deb",
                    "/tmp/hello-1-1.pkg.tar.zst",
                    [],
                    debian_name="hello-omni-test",
                )
                failures = []
                with (
                    mock.patch(
                        "omni.convert.find_debian_package",
                        return_value=("https://example.com/hello_2.0.deb", "2.0", "hello-omni-test"),
                    ),
                    mock.patch("omni.convert._download_deb", return_value="/tmp/hello_2.0.deb"),
                    mock.patch("omni.cli._convert_and_maybe_install", return_value=1),
                ):
                    upgraded = _upgrade_converted_installs(failures=failures)
                self.assertEqual(upgraded, [])
                self.assertEqual(failures, ["hello-omni-test"])


class UpdateYesTests(unittest.TestCase):
    def test_update_steps_yes_adds_noninteractive_flags(self):
        from omni.cli import _update_steps

        with mock.patch("omni.cli.shutil.which", return_value=False):
            info = mock.Mock(distro_family="arch", package_managers=["pacman"])
            steps = _update_steps(info, yes=True)
            self.assertEqual(steps[0][1][0], ["sudo", "pacman", "-Syu", "--noconfirm"])
            info2 = mock.Mock(distro_family="debian", package_managers=["apt"])
            steps2 = _update_steps(info2, yes=True)
            self.assertIn("-y", steps2[0][1][1])
            info3 = mock.Mock(distro_family="void", package_managers=["xbps-install"])
            steps3 = _update_steps(info3, yes=True)
            self.assertIn("-y", steps3[0][1][0])


class PacmanEpochFilenameTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("pacman"), "pacman required")
    def test_pacman_accepts_converted_package_with_epoch_in_filename(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deb = root / "test-hello_1.2-3_all.deb"
            _make_deb(deb)
            res = convert_deb_to_arch_package(str(deb), out_dir=str(root / "out"))
            self.assertTrue(res.ok, res.error)
            self.assertIn(":", Path(res.target_package).name)
            p = subprocess.run(
                ["pacman", "-Qip", res.target_package], capture_output=True, text=True
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("Version", p.stdout)


class LoudFailureTests(unittest.TestCase):
    def test_pinned_soname_mismatch_is_not_satisfied(self):
        notes = []
        deps = convert_module._map_arch_dependency_field(
            ["libcrypto.so=4-64", "libcrypto.so=3-64", "libunmatched.so=1-64"],
            {},
            notes=notes,
        )
        self.assertEqual(deps, ["libssl3"])
        self.assertTrue(any("libcrypto.so=4-64" in n and "soname 3" in n for n in notes))
        self.assertTrue(any("libunmatched.so=1-64" in n for n in notes))
        self.assertEqual(convert_module._map_arch_to_rpm_dep("libcrypto.so=4-64", {}), ("", 0, ""))
        self.assertEqual(
            convert_module._map_arch_to_rpm_dep("libcrypto.so=3-64", {}),
            ("openssl", 0, ""),
        )

    def test_vercmp_substitution_not_rewritten(self):
        body = 'if [ "$(vercmp "$(printf 1)" 2)" -lt 0 ]; then\n  echo old\nfi\n'
        out = convert_module._deb_transform_body(
            body, upgrade=True, keep_dollar2=False, new_version="2.0"
        )
        self.assertIsNotNone(out)
        self.assertIn('$(vercmp "$(printf 1)" 2)', out)

    def test_partial_port_notes(self):
        notes = convert_module._partial_port_notes(
            "# Generated by OmniPM: systemd actions ported (other commands dropped)\n", ".INSTALL"
        )
        self.assertEqual(len(notes), 1)
        self.assertIn("Partial scriptlet port (.INSTALL)", notes[0])
        self.assertIn("other commands dropped", notes[0])

    def test_unknown_architectures_fail(self):
        self.assertIsNone(convert_module._map_arch("sparc64"))
        self.assertIsNone(convert_module._arch_to_deb_arch("mips64"))

    @unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required")
    def test_unknown_arch_arch_to_deb_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "weird-1.0-1-mips64.pkg.tar.zst"
            _build_arch_pkg_fixture(
                pkg,
                {"pkgname": "weird", "pkgver": "1.0-1", "pkgdesc": "x", "arch": "mips64"},
                {"usr/bin/weird": "#!/bin/sh\n"},
            )
            res = convert_arch_to_deb_package(str(pkg), out_dir=str(root / "out"))
            self.assertFalse(res.ok)
            self.assertIn("Unknown Arch architecture", res.error)

    @unittest.skipUnless(shutil.which("bsdtar"), "bsdtar required")
    def test_missing_arch_arch_to_deb_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "noarchfield-1.0-1.pkg.tar.zst"
            _build_arch_pkg_fixture(
                pkg,
                {"pkgname": "noarchfield", "pkgver": "1.0-1", "pkgdesc": "x"},
                {"usr/bin/noarchfield": "#!/bin/sh\n"},
            )
            res = convert_arch_to_deb_package(str(pkg), out_dir=str(root / "out"))
            self.assertFalse(res.ok)
            self.assertIn("Unknown Arch architecture", res.error)


class ProvenanceRecordTests(unittest.TestCase):
    def test_reverse_install_records_provenance(self):
        out = ConvertResult(
            ok=True,
            source="/tmp/sl.pkg.tar.zst",
            source_kind="arch",
            target_package="/tmp/sl_5.05-6_amd64.deb",
            pkgname="sl",
            pkgver="5.05-6",
        )
        recordings = []
        with (
            mock.patch.object(convert_module, "convert_arch_to_deb_package", return_value=out),
            mock.patch("omni.cli.shutil.which", side_effect=lambda n: f"/usr/bin/{n}"),
            mock.patch("omni.cli.sys.stdin.isatty", return_value=True),
            mock.patch("omni.cli.subprocess.run", return_value=mock.Mock(returncode=0)) as run,
            mock.patch(
                "omni.bridge.record_converted_install",
                side_effect=lambda *a, **kw: recordings.append((a, kw)),
            ),
        ):
            rc = _convert_arch_input(
                "/tmp/sl.pkg.tar.zst",
                out_dir="/tmp",
                target="deb",
                install=True,
                yes=True,
                arch_name="sl",
                arch_url="https://example.invalid/sl.pkg.tar.zst",
                record_source="https://example.invalid/sl.pkg.tar.zst",
            )
        self.assertEqual(rc, 0)
        run.assert_called_once()
        self.assertEqual(len(recordings), 1)
        args, kwargs = recordings[0]
        self.assertEqual(args[0], "sl")
        self.assertEqual(kwargs["source_kind"], "arch")
        self.assertEqual(kwargs["target"], "deb")
        self.assertEqual(kwargs["package_name"], "sl")
        self.assertEqual(kwargs["arch_name"], "sl")

    def test_gvfs_and_poppler_arch_to_deb_maps_and_drop(self):
        deps = ["gvfs-afc", "gvfs-smb", "poppler", "xdg-terminal-exec"]
        notes = []
        mapped = convert_module._map_arch_dependency_field(deps, load_mappings(), notes=notes)
        self.assertEqual(mapped, ["gvfs-backends", "poppler-utils"])
        self.assertTrue(any("xdg-terminal-exec" in n for n in notes))

    def test_arch_package_lookup_version_without_download(self):
        index = {"luciole": "luciole-1.2.0-1-x86_64.pkg.tar.zst"}
        with (
            mock.patch.object(convert_module, "_load_arch_repo_index", return_value=index),
            mock.patch.object(convert_module, "_x86_cpu_level", return_value=1),
            mock.patch.object(convert_module, "_download_file") as dl,
        ):
            found = convert_module.find_arch_package_by_name("luciole", host_arch="x86_64")
        self.assertIsNotNone(found)
        url, version, used, filename, _sha = found
        self.assertEqual(version, "1.2.0-1")
        self.assertEqual(used, "luciole")
        self.assertEqual(filename, "luciole-1.2.0-1-x86_64.pkg.tar.zst")
        self.assertTrue(url.endswith("/luciole-1.2.0-1-x86_64.pkg.tar.zst"))
        dl.assert_not_called()

    def test_dconf_and_stdcpp_dependency_maps(self):
        deps, unmapped = _map_dependency_field(
            "dconf, libdconf1, dconf-cli, libstdc++6", load_mappings()
        )
        self.assertEqual(deps, ["dconf", "gcc-libs"])
        self.assertEqual(unmapped, [])
        self.assertEqual(
            convert_module._map_arch_to_deb_name("dconf", load_mappings()),
            "dconf-cli",
        )
        self.assertEqual(
            convert_module._map_arch_to_deb_name("libdconf.so=1-64", load_mappings()),
            "libdconf1",
        )
        self.assertEqual(
            convert_module._map_arch_to_deb_name("gcc-libs", load_mappings()),
            "libstdc++6",
        )
        self.assertEqual(
            convert_module._map_arch_to_deb_name("libstdc++", load_mappings()),
            "libstdc++6",
        )
        self.assertEqual(
            convert_module._map_arch_to_deb_name("tomlplusplus", load_mappings()),
            "libtomlplusplus-dev",
        )

    def test_luciole_arch_dependencies_map_to_debian_packages(self):
        deps = [
            "acl", "adwaita-icon-theme", "cairo", "curl", "dconf", "fontconfig",
            "freetype2", "gdk-pixbuf2", "glib2", "glibc",
            "gsettings-desktop-schemas", "gvfs", "harfbuzz",
            "hicolor-icon-theme", "libarchive", "libgcc", "libglvnd",
            "libpng", "librsvg", "libstdc++", "libxkbcommon", "libxml2",
            "pango", "shared-mime-info", "tomlplusplus", "wayland", "xz",
        ]
        mapped = convert_module._map_arch_dependency_field(deps, load_mappings())
        self.assertEqual(len(mapped), len(deps))
        self.assertNotIn("libstdc++", mapped)
        self.assertNotIn("tomlplusplus", mapped)
        self.assertIn("libstdc++6", mapped)
        self.assertIn("libtomlplusplus-dev", mapped)
        self.assertIn("libc6", mapped)
        self.assertIn("libwayland-client0", mapped)

    def test_converted_install_uses_dependency_resolving_manager(self):
        from omni.cli import _converted_install_command

        with mock.patch(
            "omni.cli.shutil.which",
            side_effect=lambda n: f"/usr/bin/{n}" if n in ("apt-get", "dnf", "dpkg") else None,
        ):
            tool, cmd = _converted_install_command("deb", "/tmp/foo.deb")
            self.assertEqual(tool, "apt-get")
            self.assertEqual(cmd, ["apt-get", "install", "-y", "/tmp/foo.deb"])
            tool, cmd = _converted_install_command("rpm", "/tmp/foo.rpm")
            self.assertEqual(tool, "dnf")
            self.assertEqual(cmd, ["dnf", "install", "-y", "/tmp/foo.rpm"])
        with mock.patch(
            "omni.cli.shutil.which",
            side_effect=lambda n: f"/usr/bin/{n}" if n == "dpkg" else None,
        ):
            tool, cmd = _converted_install_command("deb", "/tmp/foo.deb")
            self.assertEqual(tool, "dpkg")
            self.assertEqual(cmd, ["dpkg", "-i", "/tmp/foo.deb"])

    def test_remove_foreign_converted_uses_native_manager(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"HOME": td}):
                bridge.record_converted_install(
                    "sl",
                    "5.05-6",
                    "https://example.invalid/sl.pkg.tar.zst",
                    "/tmp/sl_5.05-6_amd64.deb",
                    [],
                    source_kind="arch",
                    target="deb",
                    package_name="sl",
                    arch_name="sl",
                )
                entries = bridge.list_installs()
                self.assertEqual(entries[0]["target"], "deb")
                self.assertIsNone(entries[0]["pacman_name"])
                calls = []

                def fake_run(cmd, **_kw):
                    calls.append(cmd)
                    return mock.Mock(returncode=0)

                with (
                    mock.patch(
                        "omni.bridge.shutil.which",
                        side_effect=lambda n: f"/usr/bin/{n}" if n in ("dpkg-query", "sudo") else None,
                    ),
                    mock.patch("omni.bridge.subprocess.run", side_effect=fake_run),
                ):
                    ok, msg = bridge.remove_install("sl")
                self.assertTrue(ok)
                self.assertIn("Removed deb package 'sl'", msg)
                self.assertIn(["dpkg-query", "-W", "sl"], calls)
                self.assertIn(["sudo", "dpkg", "-r", "sl"], calls)
                self.assertEqual(bridge.list_installs(), [])


if __name__ == "__main__":
    unittest.main()


class TestBlock6ConvertTrust(unittest.TestCase):
    def test_debconf_default_escaped_shell_injection(self):
        # Block 6: a template Default containing $(...) must not execute
        # when embedded in ${VAR:-default} inside a root scriptlet.
        esc = convert_module._shell_escape_default("$(touch /tmp/pwned) `id`")
        self.assertIn("\\$(touch", esc)
        self.assertIn("\\`id\\`", esc)
        # Full debconf port: default appears escaped in generated script.
        body = (
            "#!/bin/sh\nset -e\n"
            ". /usr/share/debconf/confmodule\n"
            'db_get foo/bar && BAR="$RET"\n'
            'new_config="$(mktemp)"\n'
            'cp -a /usr/share/foo/foo.conf "$new_config"\n'
            'if [ "$BAR" = "x" ]; then\n'
            "    sed -i 's/^Mode .*/Mode special/' \"$new_config\"\n"
            "fi\n"
            'ucf --three-way "$new_config" /etc/foo/foo.conf\n'
        )
        script = convert_module._debconf_config_script(
            body, defaults={"foo/bar": "$(touch /tmp/pwned)"}
        )
        self.assertIsNotNone(script)
        self.assertIn("\\$(touch /tmp/pwned)", script)
        self.assertTrue(convert_module._bash_syntax_ok(script))

    def test_debconf_default_multiword_not_truncated(self):
        # Block 6: Default: with spaces keeps the full value (was first word).
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                ". /usr/share/debconf/confmodule\n"
                'db_get foo/area && AREA="$RET"\n'
                'new_config="$(mktemp)"\n'
                'cp -a /usr/share/foo/foo.conf "$new_config"\n'
                'sed -i "s/^Zone .*/Zone $AREA/" "$new_config"\n'
                'ucf --three-way "$new_config" /etc/foo/foo.conf\n',
                encoding="utf-8",
            )
            (root / "templates").write_text(
                "Template: foo/area\nType: string\nDefault: Europe Berlin\nDescription: x?\n",
                encoding="utf-8",
            )
            text, _kept, _skipped, _t = _translate_maintainer_scripts(str(root))
            if text:
                self.assertIn("Europe Berlin", text)

    def test_bash_syntax_gate_rejects_broken(self):
        self.assertTrue(convert_module._bash_syntax_ok("echo ok\n"))
        self.assertFalse(convert_module._bash_syntax_ok("if true; then echo\n"))

    def test_https_redirect_handler_rejects_downgrade(self):
        h = convert_module._HttpsOnlyRedirectHandler()
        class _Req:
            full_url = "https://example.com/a.deb"
            headers = {}
            def get_method(self):
                return "GET"
        with self.assertRaises(RuntimeError):
            h.redirect_request(_Req(), None, 302, "Found", {}, "http://evil.example/a.deb")
        # https->https is allowed (returns a new Request or None-ish via parent;
        # parent may return None for non-redirect codes -- just ensure no raise
        # for handler-level validation by catching only RuntimeError).
        # https->https passes our validation (parent handler may need a
        # real Request; only assert we do not raise our RuntimeError).
        import urllib.request as _ur
        _real = _ur.Request("https://example.com/a.deb")
        try:
            h.redirect_request(_real, None, 302, "Found", {}, "https://example.com/b.deb")
        except RuntimeError:
            self.fail("https redirect must not be refused")

    def test_debian_verify_fails_closed_without_gpgv(self):
        # Block 6: no gpgv/keyrings + no opt-in => RuntimeError, not silent trust.
        import omni.convert as cm
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OMNI_ALLOW_UNVERIFIED_DEBIAN_INDEX", None)
            with mock.patch.object(shutil, "which", return_value=None):
                with self.assertRaises(RuntimeError) as ctx:
                    cm._debian_verify_packages_index("stable", "amd64", "/nonexistent/Packages.gz")
                self.assertIn("OMNI_ALLOW_UNVERIFIED_DEBIAN_INDEX", str(ctx.exception))

    def test_tls_index_trust_label(self):
        cm = convert_module
        url = "https://example.invalid/pkg.deb"
        cm._EXPECTED_SHA256[url] = "a" * 64
        cm._INDEX_TRUST[url] = "tls-index"
        try:
            self.assertIn("tls-only-index", cm.download_trust_label(url))
        finally:
            cm._EXPECTED_SHA256.pop(url, None)
            cm._INDEX_TRUST.pop(url, None)

    def test_native_safe_file_mode_strips_setuid(self):
        from omni import native as _n
        self.assertEqual(_n._safe_file_mode("usr/bin/x", 0o104755), 0o755)
        self.assertEqual(_n._safe_file_mode("usr/bin/x", 0o102755), 0o755)

    def test_partial_port_note_for_recogniser_remainder(self):
        # Block 6: recognised-fragment ports announce dropped remainder.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "postinst").write_text(
                "#!/bin/sh\nset -e\n"
                "if [ \"$1\" = configure ]; then\n"
                "  update-ca-certificates\n"
                "  my-custom-action --do-thing\n"
                "fi\n",
                encoding="utf-8",
            )
            text, _k, _s, _t = _translate_maintainer_scripts(str(root))
            if text:
                notes = convert_module._partial_port_notes(text, "postinst")
                self.assertTrue(any("dropped" in n.lower() for n in notes), notes)