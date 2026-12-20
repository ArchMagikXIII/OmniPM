#!/usr/bin/env python3
"""Convert one real package per direction and validate with native tools.

Run in CI (Arch container) or on a host with bsdtar + pacman/dpkg/rpm/xbps.
Exits nonzero if a fetch, conversion, or tool check fails.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from omni.convert import (  # noqa: E402
    convert_arch_to_deb_package,
    convert_arch_to_rpm_package,
    convert_arch_to_xbps_package,
    convert_deb_to_arch_package,
    convert_rpm_to_arch_package,
    convert_xbps_to_arch_package,
    fetch_arch_package_by_name,
    fetch_debian_package_by_name,
    fetch_fedora_package_by_name,
    fetch_xbps_package_by_name,
)


def _run(cmd: list[str]) -> None:
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(
            f"{' '.join(cmd)} failed (exit {p.returncode}): "
            f"{(p.stderr or p.stdout).strip()[-500:]}"
        )
    print("ok:", " ".join(cmd))


def _need(tool: str) -> None:
    if shutil.which(tool) is None:
        raise RuntimeError(f"required tool missing: {tool}")


def main() -> int:
    _need("bsdtar")
    _need("pacman")
    for tool in ("dpkg-deb", "rpm"):
        _need(tool)

    with tempfile.TemporaryDirectory(prefix="omni-real-") as td:
        out = Path(td)
        # Debian -> Arch
        fetched = fetch_debian_package_by_name("sl", str(out))
        if not fetched:
            raise RuntimeError("could not fetch real Debian package sl")
        res = convert_deb_to_arch_package(fetched[0], out_dir=str(out))
        if not res.ok:
            raise RuntimeError(f"Debian->Arch failed: {res.error}")
        _run(["pacman", "-Qip", res.target_package])

        # Fedora -> Arch
        fetched = fetch_fedora_package_by_name("sl", str(out))
        if not fetched:
            raise RuntimeError("could not fetch real Fedora package sl")
        res = convert_rpm_to_arch_package(fetched[0], out_dir=str(out))
        if not res.ok:
            raise RuntimeError(f"Fedora->Arch failed: {res.error}")
        _run(["pacman", "-Qip", res.target_package])

        # Void -> Arch
        fetched = fetch_xbps_package_by_name("sl", str(out))
        if not fetched:
            raise RuntimeError("could not fetch real Void package sl")
        res = convert_xbps_to_arch_package(fetched[0], out_dir=str(out))
        if not res.ok:
            raise RuntimeError(f"Void->Arch failed: {res.error}")
        _run(["pacman", "-Qip", res.target_package])

        # Arch source package for reverse conversions
        fetched = fetch_arch_package_by_name("sl", out_dir=str(out))
        if not fetched:
            raise RuntimeError("could not fetch real Arch package sl")
        arch_pkg = fetched[0]

        deb = convert_arch_to_deb_package(arch_pkg, out_dir=str(out))
        if not deb.ok:
            raise RuntimeError(f"Arch->Deb failed: {deb.error}")
        _run(["dpkg-deb", "-I", deb.target_package])

        rpm = convert_arch_to_rpm_package(arch_pkg, out_dir=str(out))
        if not rpm.ok:
            raise RuntimeError(f"Arch->RPM failed: {rpm.error}")
        _run(["rpm", "-qp", rpm.target_package])

        xbps = convert_arch_to_xbps_package(arch_pkg, out_dir=str(out))
        if not xbps.ok:
            raise RuntimeError(f"Arch->xbps failed: {xbps.error}")
        _run(["bsdtar", "-tf", xbps.target_package])
        if shutil.which("xbps-rindex"):
            _run(["xbps-rindex", "-a", xbps.target_package])
    print("All real-package conversion checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
