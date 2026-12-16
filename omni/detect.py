from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class SystemInfo:
    os_id: str = "unknown"
    os_id_like: List[str] = field(default_factory=list)
    name: str = "Unknown Linux"
    version: str = ""
    arch: str = ""
    package_managers: List[str] = field(default_factory=list)
    primary_manager: Optional[str] = None
    distro_family: str = "unknown"  # debian, arch, fedora, void, suse, unknown


def _read_os_release() -> dict:
    data: dict[str, str] = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                v = v.strip().strip('"').strip("'")
                data[k] = v
        break
    return data


def _detect_package_managers() -> List[str]:
    # Order matters: prefer native/high-level frontends where appropriate.
    candidates = [
        ("pacman", "pacman"),
        ("yay", "yay"),
        ("paru", "paru"),
        ("apt", "apt"),
        ("apt-get", "apt-get"),
        ("dnf", "dnf"),
        ("yum", "yum"),
        ("xbps-install", "xbps-install"),
        ("zypper", "zypper"),
        ("apk", "apk"),
        ("nix-env", "nix-env"),
        ("brew", "brew"),
    ]
    found = []
    for name, binary in candidates:
        if shutil.which(binary):
            found.append(name)
    return found


def _family_from(os_id: str, id_like: List[str], managers: List[str]) -> str:
    tokens = {os_id.lower(), *[t.lower() for t in id_like]}
    if tokens & {"debian", "ubuntu", "linuxmint", "pop", "elementary", "kali", "raspbian"}:
        return "debian"
    if tokens & {"arch", "manjaro", "endeavouros", "cachyos", "artix", "arco"}:
        return "arch"
    if tokens & {"fedora", "rhel", "centos", "rocky", "almalinux", "nobara"}:
        return "fedora"
    if tokens & {"void"}:
        return "void"
    if tokens & {"suse", "opensuse"}:
        return "suse"
    # Fallback to managers
    if "pacman" in managers:
        return "arch"
    if "apt" in managers or "apt-get" in managers:
        return "debian"
    if "dnf" in managers or "yum" in managers:
        return "fedora"
    if "xbps-install" in managers:
        return "void"
    return "unknown"


def _primary_manager(family: str, managers: List[str]) -> Optional[str]:
    prefs = {
        "debian": ["apt", "apt-get"],
        "arch": ["pacman", "yay", "paru"],
        "fedora": ["dnf", "yum"],
        "void": ["xbps-install"],
        "suse": ["zypper"],
        "unknown": [],
    }
    for p in prefs.get(family, []):
        if p in managers:
            return p
    return managers[0] if managers else None


def detect_system() -> SystemInfo:
    osr = _read_os_release()
    os_id = osr.get("ID", "unknown")
    id_like_raw = osr.get("ID_LIKE", "")
    id_like = [t for t in id_like_raw.replace(",", " ").split() if t]
    name = osr.get("PRETTY_NAME") or osr.get("NAME") or platform.system()
    version = osr.get("VERSION_ID", "")
    arch = platform.machine() or "unknown"
    managers = _detect_package_managers()
    family = _family_from(os_id, id_like, managers)
    primary = _primary_manager(family, managers)

    # On Arch family, prefer pacman as primary but note AUR helpers.
    # If user is on Arch and has yay/paru, we keep pacman primary for official repos
    # but expose helpers in package_managers.
    if family == "arch" and "pacman" in managers:
        primary = "pacman"

    return SystemInfo(
        os_id=os_id,
        os_id_like=id_like,
        name=name,
        version=version,
        arch=arch,
        package_managers=managers,
        primary_manager=primary,
        distro_family=family,
    )


def family_to_repology_repos(family: str) -> List[str]:
    """Return Repology repo filters most relevant for a distro family."""
    mapping = {
        "debian": ["debian_13", "debian_12", "debian_unstable", "ubuntu_24_04", "ubuntu_24_10"],
        "arch": ["arch", "aur"],
        "fedora": ["fedora_41", "fedora_40", "fedora_rawhide"],
        "void": ["void_x86_64"],
        "suse": ["opensuse_tumbleweed", "opensuse_leap_15_6"],
    }
    return mapping.get(family, [])


def family_to_manager(family: str) -> Optional[str]:
    return {
        "debian": "apt",
        "arch": "pacman",
        "fedora": "dnf",
        "void": "xbps-install",
        "suse": "zypper",
    }.get(family)
