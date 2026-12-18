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
import subprocess
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from omni.convert import (  # noqa: E402
    _download_file,
    _translate_maintainer_scripts,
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
    for line in body.splitlines():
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


def _package_record(name: str, cache_dir: str) -> dict:
    found = find_debian_package(name)
    if not found:
        return {"package": name, "error": "not found in Debian index"}
    url, _version, _used = found
    deb_path = _download_file(url, cache_dir)
    ctl_dir = os.path.join(cache_dir, "ctl", name)
    if not os.path.exists(os.path.join(ctl_dir, ".done")):
        _extract_control(deb_path, ctl_dir)
    _text, kept, skipped, trivial = _translate_maintainer_scripts(ctl_dir, pkgname=name)
    skipped_detail = {}
    for script in skipped:
        path = os.path.join(ctl_dir, script)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                skipped_detail[script] = _substantive_lines(fh.read())
    return {
        "package": name,
        "kept": kept,
        "skipped": skipped_detail,
        "trivial": trivial,
        "skipped_lines": sum(skipped_detail.values()),
        "deb": os.path.basename(deb_path),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", nargs="*", help="Debian package names (default: built-in popular list)")
    parser.add_argument("--cache-dir", default="/tmp/omni-coverage")
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--limit", type=int, default=None, help="Only process the first N packages")
    args = parser.parse_args(argv)

    names = args.packages or DEFAULT_PACKAGES
    if args.limit:
        names = names[: args.limit]
    os.makedirs(args.cache_dir, exist_ok=True)

    records = []
    for name in names:
        try:
            record = _package_record(name, args.cache_dir)
        except Exception as exc:  # keep going: this is a report tool
            record = {"package": name, "error": str(exc)}
        records.append(record)
        if "error" in record:
            print(f"{name}: ERROR {record['error']}", flush=True)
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
    total_kept = sum(len(r["kept"]) for r in ok_records)
    total_skipped = sum(len(r["skipped"]) for r in ok_records)
    total_skipped_lines = sum(r["skipped_lines"] for r in ok_records)
    print()
    print(f"Packages: {len(ok_records)}/{len(records)} processed")
    print(f"Scripts kept: {total_kept}, skipped: {total_skipped} ({total_skipped_lines} substantive lines)")
    print()
    print("Worst offenders (by skipped substantive lines):")
    for record in sorted(ok_records, key=lambda r: -r["skipped_lines"])[:15]:
        if record["skipped_lines"] == 0:
            continue
        detail = ", ".join(
            f"{script}:{lines}" for script, lines in sorted(record["skipped"].items())
        )
        print(f"  {record['package']}: {record['skipped_lines']} lines ({detail})")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
