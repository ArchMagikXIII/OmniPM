from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Optional


@dataclass
class ConvertResult:
    ok: bool
    source: str
    target_package: Optional[str] = None
    install_path: Optional[str] = None
    error: Optional[str] = None
    notes: list[str] = None

    def __post_init__(self):
        if self.notes is None:
            self.notes = []


def _run(cmd: list[str], cwd: Optional[str] = None) -> tuple[int, str, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return p.returncode, p.stdout or "", p.stderr or ""


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def _parse_control(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    last = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and last:
            data[last] = data.get(last, "") + "\n" + line.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            data[k] = v
            last = k
    return data


def _map_arch(deb_arch: str) -> str:
    m = {
        "all": "any",
        "amd64": "x86_64",
        "arm64": "aarch64",
        "armhf": "armv7h",
        "i386": "i686",
    }
    return m.get(deb_arch.strip().lower(), "x86_64")


def convert_deb_to_arch_package(deb_path: str, out_dir: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=deb_path)
    if not os.path.exists(deb_path):
        res.error = f"File not found: {deb_path}"
        return res
    for tool in ("bsdtar",):
        if not _which(tool):
            res.error = f"Required tool missing: {tool}"
            return res

    out_dir = out_dir or os.path.dirname(os.path.abspath(deb_path)) or "."
    os.makedirs(out_dir, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="omni-deb-") as td:
        extract = os.path.join(td, "extract")
        pkgroot = os.path.join(td, "pkgroot")
        os.makedirs(extract)
        os.makedirs(pkgroot)

        code, _, err = _run(["bsdtar", "-xf", os.path.abspath(deb_path), "-C", extract])
        if code != 0:
            res.error = f"Failed to extract deb: {err.strip()[-500:]}"
            return res

        # find control and data archives
        control_arc = None
        data_arc = None
        for name in os.listdir(extract):
            if name.startswith("control.tar"):
                control_arc = os.path.join(extract, name)
            if name.startswith("data.tar"):
                data_arc = os.path.join(extract, name)
        if not control_arc or not data_arc:
            res.error = "Deb is missing control/data archive."
            return res

        control_dir = os.path.join(td, "control")
        os.makedirs(control_dir)
        code, _, err = _run(["bsdtar", "-xf", control_arc, "-C", control_dir])
        if code != 0:
            res.error = f"Failed to extract control: {err.strip()[-500:]}"
            return res

        control_path = os.path.join(control_dir, "control")
        if not os.path.exists(control_path):
            res.error = "control file not found in deb."
            return res
        control = _parse_control(open(control_path, "r", encoding="utf-8", errors="ignore").read())

        pkgname = control.get("Package", "").strip()
        version = control.get("Version", "").strip().replace(":", ".").replace("-", ".")
        arch = _map_arch(control.get("Architecture", "all"))
        desc = control.get("Description", pkgname).splitlines()[0].strip() or pkgname
        url = control.get("Homepage", "")
        if not pkgname or not version:
            res.error = "Deb control missing Package/Version."
            return res

        code, _, err = _run(["bsdtar", "-xf", data_arc, "-C", pkgroot])
        if code != 0:
            res.error = f"Failed to extract data: {err.strip()[-500:]}"
            return res

        # Basic .PKGINFO
        size = 0
        for root, _, files in os.walk(pkgroot):
            for f in files:
                try:
                    size += os.path.getsize(os.path.join(root, f))
                except Exception:
                    pass
        pkginfo = "\n".join([
            f"pkgname = {pkgname}",
            f"pkgver = {version}-1",
            f"pkgdesc = {desc}",
            f"arch = {arch}",
            f"size = {size}",
            f"url = {url}",
            "license = unknown",
        ]) + "\n"
        with open(os.path.join(pkgroot, ".PKGINFO"), "w", encoding="utf-8") as f:
            f.write(pkginfo)

        # Build package archive
        pkgfile = os.path.join(out_dir, f"{pkgname}-{version}-1-{arch}.pkg.tar.zst")
        # bsdtar creates tar; use --zstd if supported
        cmd = ["bsdtar", "--zstd", "-cf", pkgfile, "-C", pkgroot, "."]
        code, _, err = _run(cmd)
        if code != 0:
            # fallback to uncompressed tar.zst via zstd not available; try .tar
            pkgfile2 = os.path.join(out_dir, f"{pkgname}-{version}-1-{arch}.pkg.tar")
            code2, _, err2 = _run(["bsdtar", "-cf", pkgfile2, "-C", pkgroot, "."])
            if code2 != 0:
                res.error = f"Failed to create package: {err.strip()[-300:]} / {err2.strip()[-300:]}"
                return res
            pkgfile = pkgfile2

        res.ok = True
        res.target_package = pkgfile
        res.notes.append(f"Converted {pkgname} ({control.get('Architecture','?')}) -> {arch} pacman package")
        res.notes.append("Dependencies/maintainer scripts not fully translated (best-effort data-package slice).")
        return res
