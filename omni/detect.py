from __future__ import annotations

import os
import platform
import re
import shutil
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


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
    release_model: str = ""  # omnios => rolling (continuous newest-in-repo)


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
        ("omni", "omni"),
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
    # OmniOS (LFS-based, omni is its native manager) must win over ID_LIKE.
    if os_id.lower() == "omnios":
        return "omnios"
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
        "omnios": ["omni"],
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
    if family == "unknown":
        # An OmniOS image may omit ID=omnios in os-release; its install
        # markers still identify the system.
        try:
            if any(
                os.path.exists(p)
                for p in (
                    "/etc/omni/repos.conf",
                    "/etc/omni/generation.json",
                    "/var/lib/omni/installed.json",
                )
            ):
                family = "omnios"
                if "omni" not in managers and shutil.which("omni"):
                    managers.append("omni")
        except OSError:
            pass
    primary = _primary_manager(family, managers)
    if family == "omnios" and primary is None:
        # The OmniOS backend is built in; it does not need an `omni` binary
        # on PATH to manage packages.
        primary = "omni"

    # On Arch family, prefer pacman as primary but note AUR helpers.
    # If user is on Arch and has yay/paru, we keep pacman primary for official repos
    # but expose helpers in package_managers.
    if family == "arch" and "pacman" in managers:
        primary = "pacman"

    # OmniOS is rolling-release: no fixed generations/releases. `omni
    # update`/`omni upgrade` always move every package to the newest
    # version in the signed repos.
    release_model = "rolling" if family == "omnios" else ""
    return SystemInfo(
        os_id=os_id,
        os_id_like=id_like,
        name=name,
        version=version,
        arch=arch,
        package_managers=managers,
        primary_manager=primary,
        distro_family=family,
        release_model=release_model,
    )


def repo_family(repo: Optional[str]) -> Optional[str]:
    """Classify a Repology repository name by distro family.

    Matching is intentionally prefix-based so new Fedora/Debian/Ubuntu
    releases are recognised without a code change each release cycle.
    """
    r = (repo or "").strip().lower()
    if r in {"arch", "aur"}:
        return "arch"
    if r.startswith(("debian_", "ubuntu_", "raspbian")):
        return "debian"
    if r.startswith("fedora_"):
        return "fedora"
    if r.startswith("void"):
        return "void"
    if r.startswith("opensuse"):
        return "suse"
    return None


def is_repo_in_family(repo: Optional[str], family: str) -> bool:
    return repo_family(repo) == family


def repo_preference_key(repo: Optional[str], family: str) -> Tuple[int, int, int, str]:
    """Sort key preferring stable releases over unstable/backports/rawhide."""
    r = (repo or "").strip().lower()

    def numbers(text: str) -> List[int]:
        return [int(x) for x in re.findall(r"\d+", text)]

    if family == "debian":
        if "backports" in r:
            return (3, 0, 0, r)
        m = re.fullmatch(r"debian_(\d+)", r)
        if m:
            return (0, -int(m.group(1)), 0, r)
        m = re.fullmatch(r"ubuntu_(\d+)_(\d+)", r)
        if m:
            return (1, -int(m.group(1)), -int(m.group(2)), r)
        if "unstable" in r or "testing" in r:
            return (2, 0, 0, r)
        nums = numbers(r)
        return (2, -nums[0] if nums else 0, 0, r)

    if family == "arch":
        if r == "arch":
            return (0, 0, 0, r)
        if r == "aur":
            return (1, 0, 0, r)
        return (2, 0, 0, r)

    if family == "fedora":
        m = re.fullmatch(r"fedora_(\d+)", r)
        if m:
            return (0, -int(m.group(1)), 0, r)
        if "rawhide" in r:
            return (1, 0, 0, r)
        return (2, 0, 0, r)

    if family == "void":
        if "x86_64" in r:
            return (0, 0, 0, r)
        if "aarch64" in r:
            return (1, 0, 0, r)
        return (2, 0, 0, r)

    if family == "suse":
        if "tumbleweed" in r:
            return (0, 0, 0, r)
        if "leap" in r:
            nums = numbers(r)
            return (1, -nums[0] if nums else 0, 0, r)
        return (2, 0, 0, r)

    return (9, 0, 0, r)


def family_to_manager(family: str) -> Optional[str]:
    return {
        "omnios": "omni",
        "debian": "apt",
        "arch": "pacman",
        "fedora": "dnf",
        "void": "xbps-install",
        "suse": "zypper",
    }.get(family)
