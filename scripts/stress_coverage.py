#!/usr/bin/env python3
"""Batch-convert popular Debian packages and report maintainer-script coverage.

For each package: fetch the .deb by name (cached under --cache-dir), extract
its control scripts, and run the same translation used by `omni convert`.
Reports kept/skipped/trivial scripts per package, ranked by substantive
skipped lines, so follow-up porting rounds target real gaps.

This is a development/analysis tool, not part of the installed omni package.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from omni.convert import (  # noqa: E402
    _BASHISM_RE,
    _arch_install_to_deb_scripts,
    _arch_install_to_rpm_scriptlets,
    _arch_install_to_xbps_scripts,
    _download_file,
    _parse_arch_install_script,
    _strip_debian_purge_boilerplate,
    _translate_maintainer_scripts,
    fetch_arch_package_by_name,
    find_debian_package,
)

DEFAULT_PACKAGES = [
    "bash", "coreutils", "systemd", "util-linux", "openssh-server",
    "openssh-client", "sudo", "git", "curl", "wget", "python3", "perl",
    "rsyslog", "cron", "logrotate", "man-db", "dbus-daemon", "polkitd",
    "udisks2", "avahi-daemon", "cups", "cups-daemon", "samba", "bind9",
    "isc-dhcp-server", "nfs-common", "openvpn", "unattended-upgrades",
    "needrestart", "apt", "dpkg", "initramfs-tools", "mdadm", "lvm2",
    "network-manager", "wpasupplicant", "bluez", "fwupd", "flatpak",
    "docker.io", "nginx", "apache2", "postfix", "mariadb-server",
    "postgresql", "redis-server", "vim", "neovim", "tmux", "htop",
    "libvirt-daemon-system", "qemu-system-x86", "winbind", "squid",
    "haproxy", "keepalived", "pure-ftpd", "vsftpd", "tftpd-hpa",
    "spamassassin", "gpsd", "monit", "cryptsetup", "btrfs-progs",
    "xfsprogs", "multipath-tools", "pipewire", "wireplumber",
    "accountsservice", "colord", "rtkit", "sane-utils", "bolt",
    "power-profiles-daemon", "upower",
]

_TRIVIAL_LINES = {"set -e", "set -eu", "exit 0"}


def _substantive_lines(body: str) -> int:
    count = 0
    for line in _strip_debian_purge_boilerplate(body).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped in _TRIVIAL_LINES:
            continue
        # Mirror _translate_maintainer_scripts' trivial-line rules.
        if "dpkg-maintscript-helper" in stripped and any(
            marker in stripped
            for marker in ("rm_conffile", "dir_to_symlink", "symlink_to_dir")
        ):
            continue
        if stripped.startswith("if ") and "/etc/init.d/" in stripped:
            continue
        if re.match(r'^chmod\s+[+-]x\s+"?/etc/init\.d/', stripped):
            continue
        if stripped.startswith("if ") and "debconf/confmodule" in stripped:
            continue
        if re.match(r"^\.\s+/usr/share/debconf/confmodule\b", stripped):
            continue
        if stripped in ("db_purge", "fi"):
            continue
        count += 1
    return count


def _extract_control(deb_path: str, ctl_dir: str) -> None:
    os.makedirs(ctl_dir, exist_ok=True)
    extract_dir = ctl_dir + ".extract"
    os.makedirs(extract_dir, exist_ok=True)
    subprocess.run(
        ["bsdtar", "-xf", deb_path, "-C", extract_dir],
        check=True,
        capture_output=True,
    )
    control_tar = None
    for entry in sorted(os.listdir(extract_dir)):
        if entry.startswith("control.tar"):
            control_tar = os.path.join(extract_dir, entry)
            break
    if control_tar is None:
        raise RuntimeError(f"no control.tar in {deb_path}")
    with tarfile.open(control_tar) as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if "/" in name:
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            with open(os.path.join(ctl_dir, name), "wb") as out:
                out.write(extracted.read())
    with open(os.path.join(ctl_dir, ".done"), "w", encoding="utf-8") as fh:
        fh.write("ok\n")


ARCH_PACKAGES = [
    "bash", "coreutils", "systemd", "util-linux", "openssh", "sudo",
    "git", "curl", "wget", "python", "perl", "rsyslog", "cronie",
    "logrotate", "man-db", "dbus", "polkit", "udisks2", "avahi",
    "cups", "samba", "nginx", "apache", "postfix", "mariadb",
    "redis", "vim", "neovim", "tmux", "htop", "grep", "sed", "tar",
    "gzip", "flatpak", "docker", "pipewire", "wireplumber",
    "accountsservice", "colord", "rtkit", "sane", "fwupd",
    "networkmanager", "wpa_supplicant", "bluez", "bind", "nfs-utils",
    "openvpn", "dhcpcd",
]


def _syntax_check(script: str, shell: str = "bash"):
    """Check a generated script with ``<shell> -n``.

    Returns (checked, error). ``checked`` is False when the shell is missing
    on this host; ``error`` is None when the script parses cleanly.
    """
    shell_path = shutil.which(shell)
    if not shell_path:
        return False, None
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
        fh.write(script)
        path = fh.name
    try:
        proc = subprocess.run([shell_path, "-n", path], capture_output=True, text=True)
        if proc.returncode != 0:
            return True, (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        return True, None
    finally:
        os.unlink(path)


def _bashism_error(script: str):
    """Return a message if a /bin/sh script uses bash-only syntax."""
    match = _BASHISM_RE.search(script)
    if not match:
        return None
    line_no = script[: match.start()].count("\n") + 1
    line = script.splitlines()[line_no - 1].strip()
    return f"bash-only syntax at line {line_no}: {line}"


def _reverse_record(name: str, cache_dir: str) -> dict:
    found = fetch_arch_package_by_name(name, cache_dir)
    if not found:
        return {"package": name, "error": "not found in Arch repos"}
    pkg_path = found[0]
    proc = subprocess.run(
        ["bsdtar", "-xOf", pkg_path, ".INSTALL"],
        capture_output=True,
        text=True,
    )
    install_text = proc.stdout if proc.returncode == 0 else ""
    bodies = _parse_arch_install_script(install_text)
    deb_scripts, deb_skipped = _arch_install_to_deb_scripts(bodies, "1.0")
    rpm_scriptlets, rpm_skipped = _arch_install_to_rpm_scriptlets(bodies, "1.0")
    inst_script, rem_script, xbps_skipped = _arch_install_to_xbps_scripts(bodies, "1.0")
    syntax_checked = 0
    syntax_failures: dict = {}
    for script_name, script_text in deb_scripts.items():
        shell = "sh" if script_text.startswith("#!/bin/sh") else "bash"
        checked, err = _syntax_check(script_text, shell)
        syntax_checked += int(checked)
        if not err and shell == "sh":
            err = _bashism_error(script_text)
        if err:
            syntax_failures[f"deb:{script_name}"] = err
    for scriptlet_name, script_text in rpm_scriptlets.items():
        checked, err = _syntax_check(script_text, "bash")
        syntax_checked += int(checked)
        if err:
            syntax_failures[f"rpm:{scriptlet_name}"] = err
    for script_name, script_text in (("install", inst_script), ("remove", rem_script)):
        if not script_text:
            continue
        checked, err = _syntax_check(script_text, "sh")
        syntax_checked += int(checked)
        if not err:
            err = _bashism_error(script_text)
        if err:
            syntax_failures[f"xbps:{script_name}"] = err
    lines_by_func = {
        func: _substantive_lines(bodies.get(func, ""))
        for func in set(deb_skipped) | set(rpm_skipped) | set(xbps_skipped)
    }
    return {
        "package": name,
        "functions": sorted(bodies),
        "deb_kept": sorted(deb_scripts),
        "deb_skipped": {f: lines_by_func[f] for f in deb_skipped},
        "rpm_kept": sorted(rpm_scriptlets),
        "rpm_skipped": rpm_skipped,
        "xbps_skipped": xbps_skipped,
        "skipped": {f: n for f, n in lines_by_func.items() if n},
        "skipped_lines": sum(lines_by_func.values()),
        "syntax_checked": syntax_checked,
        "syntax_failures": syntax_failures,
        "pkg": os.path.basename(pkg_path),
    }


def _package_record(name: str, cache_dir: str) -> dict:
    found = find_debian_package(name)
    if not found:
        return {"package": name, "error": "not found in Debian index"}
    url, _version, _used = found
    deb_path = _download_file(url, cache_dir)
    ctl_dir = os.path.join(cache_dir, "ctl", name)
    if not os.path.exists(os.path.join(ctl_dir, ".done")):
        _extract_control(deb_path, ctl_dir)
    text, kept, skipped, trivial = _translate_maintainer_scripts(ctl_dir, pkgname=name)
    skipped_detail = {}
    for script in skipped:
        path = os.path.join(ctl_dir, script)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                skipped_detail[script] = _substantive_lines(fh.read())
    syntax_checked = 0
    syntax_failures: dict = {}
    if text:
        checked, err = _syntax_check(text, "bash")
        syntax_checked += int(checked)
        if err:
            syntax_failures["install"] = err
    return {
        "package": name,
        "kept": kept,
        "skipped": skipped_detail,
        "trivial": trivial,
        "skipped_lines": sum(skipped_detail.values()),
        "syntax_checked": syntax_checked,
        "syntax_failures": syntax_failures,
        "deb": os.path.basename(deb_path),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="*", help="Package names (default: built-in popular list)")
    parser.add_argument("--cache-dir", default="/tmp/omni-coverage")
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--limit", type=int, default=None, help="Only process the first N packages")
    parser.add_argument(
        "--reverse",
        action="store_true",
        help="Measure Arch .INSTALL translation to deb/rpm/xbps instead of Debian->Arch",
    )
    args = parser.parse_args(argv)

    names = args.packages or (ARCH_PACKAGES if args.reverse else DEFAULT_PACKAGES)
    if args.limit:
        names = names[: args.limit]
    os.makedirs(args.cache_dir, exist_ok=True)
    record_fn = _reverse_record if args.reverse else _package_record

    records = []
    for name in names:
        try:
            record = record_fn(name, args.cache_dir)
        except Exception as exc:  # keep going: this is a report tool
            record = {"package": name, "error": str(exc)}
        records.append(record)
        if "error" in record:
            print(f"{name}: ERROR {record['error']}", flush=True)
        elif args.reverse:
            skipped = ", ".join(
                f"{func}({lines})" for func, lines in sorted(record["deb_skipped"].items())
            ) or "-"
            print(
                f"{name}: funcs={','.join(record['functions']) or '-'} "
                f"deb_kept={','.join(record['deb_kept']) or '-'} deb_skipped={skipped} "
                f"rpm_skipped={','.join(record['rpm_skipped']) or '-'} "
                f"xbps_skipped={','.join(record['xbps_skipped']) or '-'}",
                flush=True,
            )
        else:
            skipped = ", ".join(
                f"{script}({lines})" for script, lines in sorted(record["skipped"].items())
            ) or "-"
            print(
                f"{name}: kept={','.join(record['kept']) or '-'} "
                f"skipped={skipped} trivial={','.join(record['trivial']) or '-'}",
                flush=True,
            )

    ok_records = [r for r in records if "error" not in r]
    total_skipped_lines = sum(r["skipped_lines"] for r in ok_records)
    print()
    print(f"Packages: {len(ok_records)}/{len(records)} processed")
    if args.reverse:
        total_funcs = sum(len(r["functions"]) for r in ok_records)
        total_kept = sum(len(r["deb_kept"]) for r in ok_records)
        total_skipped = sum(len(r["skipped"]) for r in ok_records)
        total_rpm_skipped = sum(len(r["rpm_skipped"]) for r in ok_records)
        total_xbps_skipped = sum(len(r["xbps_skipped"]) for r in ok_records)
        print(
            f"Debian scripts kept: {total_kept}, functions skipped in any target: {total_skipped} "
            f"(of {total_funcs} .INSTALL functions, {total_skipped_lines} substantive lines)"
        )
        print(
            f"RPM scriptlets skipped: {total_rpm_skipped}, "
            f"xbps scripts skipped: {total_xbps_skipped}"
        )
        skipped_key = "skipped"
    else:
        total_kept = sum(len(r["kept"]) for r in ok_records)
        total_skipped = sum(len(r["skipped"]) for r in ok_records)
        print(f"Scripts kept: {total_kept}, skipped: {total_skipped} ({total_skipped_lines} substantive lines)")
        skipped_key = "skipped"
    total_syntax_checked = sum(r.get("syntax_checked", 0) for r in ok_records)
    failed_syntax = [
        (r["package"], name, err)
        for r in ok_records
        for name, err in r.get("syntax_failures", {}).items()
    ]
    print(
        f"Syntax checks: {total_syntax_checked - len(failed_syntax)}/{total_syntax_checked} "
        f"script(s) OK"
    )
    for pkg_name, script_name, err in failed_syntax:
        print(f"  {pkg_name} [{script_name}]: {err.splitlines()[0] if err else 'syntax error'}")
    print()
    print("Worst offenders (by skipped substantive lines):")
    for record in sorted(ok_records, key=lambda r: -r["skipped_lines"])[:15]:
        if record["skipped_lines"] == 0:
            continue
        detail = ", ".join(
            f"{script}:{lines}" for script, lines in sorted(record[skipped_key].items())
        )
        print(f"  {record['package']}: {record['skipped_lines']} lines ({detail})")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
