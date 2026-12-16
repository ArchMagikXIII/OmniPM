from __future__ import annotations

import copy
import difflib
import json
import os
from typing import Dict, List, Optional, Tuple

# Built-in small mapping table for common package name differences.
# Keys are canonical project names. Values map distro family -> package names.
BUILTIN_MAPPINGS: Dict[str, Dict[str, object]] = {
    "openssl": {
        "description": "TLS/SSL toolkit",
        "debian": ["libssl-dev", "openssl"],
        "arch": ["openssl"],
        "fedora": ["openssl-devel", "openssl"],
        "void": ["openssl-devel", "openssl"],
    },
    "libcurl": {
        "description": "URL transfer library",
        "debian": ["libcurl4-openssl-dev", "curl"],
        "arch": ["curl"],
        "fedora": ["libcurl-devel", "curl"],
        "void": ["libcurl-devel", "curl"],
    },
    "zlib": {
        "description": "Compression library",
        "debian": ["zlib1g-dev", "zlib1g"],
        "arch": ["zlib"],
        "fedora": ["zlib-devel", "zlib"],
        "void": ["zlib-devel", "zlib"],
    },
    "libffi": {
        "description": "Foreign function interface library",
        "debian": ["libffi-dev"],
        "arch": ["libffi"],
        "fedora": ["libffi-devel"],
        "void": ["libffi-devel"],
    },
    "ncurses": {
        "description": "Terminal UI library",
        "debian": ["libncurses-dev", "ncurses-bin"],
        "arch": ["ncurses"],
        "fedora": ["ncurses-devel", "ncurses"],
        "void": ["ncurses-devel", "ncurses"],
    },
    "readline": {
        "description": "Readline library",
        "debian": ["libreadline-dev"],
        "arch": ["readline"],
        "fedora": ["readline-devel"],
        "void": ["readline-devel"],
    },
    "bzip2": {
        "description": "bzip2 compression",
        "debian": ["libbz2-dev", "bzip2"],
        "arch": ["bzip2"],
        "fedora": ["bzip2-devel", "bzip2"],
        "void": ["bzip2-devel", "bzip2"],
    },
    "xz": {
        "description": "XZ/LZMA compression",
        "debian": ["liblzma-dev", "xz-utils"],
        "arch": ["xz"],
        "fedora": ["xz-devel", "xz"],
        "void": ["liblzma-devel", "xz"],
    },
    "libjpeg": {
        "description": "JPEG image library",
        "debian": ["libjpeg-dev"],
        "arch": ["libjpeg-turbo"],
        "fedora": ["libjpeg-turbo-devel"],
        "void": ["libjpeg-turbo-devel"],
    },
    "libpng": {
        "description": "PNG image library",
        "debian": ["libpng-dev"],
        "arch": ["libpng"],
        "fedora": ["libpng-devel"],
        "void": ["libpng-devel"],
    },
    "freetype": {
        "description": "Font rendering library",
        "debian": ["libfreetype6-dev"],
        "arch": ["freetype2"],
        "fedora": ["freetype-devel"],
        "void": ["freetype-devel"],
    },
    "fontconfig": {
        "description": "Font configuration library",
        "debian": ["libfontconfig1-dev"],
        "arch": ["fontconfig"],
        "fedora": ["fontconfig-devel"],
        "void": ["fontconfig-devel"],
    },
    "pkg-config": {
        "description": "Package config tool",
        "debian": ["pkg-config"],
        "arch": ["pkgconf"],
        "fedora": ["pkgconf-pkg-config"],
        "void": ["pkg-config"],
    },
    "cmake": {
        "description": "Build system",
        "debian": ["cmake"],
        "arch": ["cmake"],
        "fedora": ["cmake"],
        "void": ["cmake"],
    },
    "python": {
        "description": "Python interpreter",
        "debian": ["python3"],
        "arch": ["python"],
        "fedora": ["python3"],
        "void": ["python3"],
    },
    "pip": {
        "description": "Python package installer",
        "debian": ["python3-pip"],
        "arch": ["python-pip"],
        "fedora": ["python3-pip"],
        "void": ["python3-pip"],
    },
    "nodejs": {
        "description": "Node.js runtime",
        "debian": ["nodejs"],
        "arch": ["nodejs"],
        "fedora": ["nodejs"],
        "void": ["nodejs"],
    },
    "go": {
        "description": "Go compiler",
        "debian": ["golang-go"],
        "arch": ["go"],
        "fedora": ["golang"],
        "void": ["go"],
    },
    "rust": {
        "description": "Rust toolchain",
        "debian": ["rustc", "cargo"],
        "arch": ["rust"],
        "fedora": ["rust", "cargo"],
        "void": ["rust", "cargo"],
    },
    "firefox": {
        "description": "Firefox web browser",
        "debian": ["firefox-esr", "firefox"],
        "arch": ["firefox"],
        "fedora": ["firefox"],
        "void": ["firefox"],
    },
    "vlc": {
        "description": "VLC media player",
        "debian": ["vlc"],
        "arch": ["vlc"],
        "fedora": ["vlc"],
        "void": ["vlc"],
    },
    "gimp": {
        "description": "GNU Image Manipulation Program",
        "debian": ["gimp"],
        "arch": ["gimp"],
        "fedora": ["gimp"],
        "void": ["gimp"],
    },
    "steam": {
        "description": "Steam client",
        "debian": ["steam"],
        "arch": ["steam"],
        "fedora": ["steam"],
        "void": ["steam"],
    },
    "vulkan-loader": {
        "description": "Vulkan loader",
        "debian": ["libvulkan1"],
        "arch": ["vulkan-icd-loader"],
        "fedora": ["vulkan-loader"],
        "void": ["vulkan-loader"],
    },
    "vulkan-headers": {
        "description": "Vulkan headers",
        "debian": ["libvulkan-dev"],
        "arch": ["vulkan-headers"],
        "fedora": ["vulkan-headers"],
        "void": ["vulkan-headers"],
    },
    "mesa": {
        "description": "Mesa 3D graphics",
        "debian": ["mesa-utils", "libgl1-mesa-dri"],
        "arch": ["mesa"],
        "fedora": ["mesa-dri-drivers", "mesa-libGL"],
        "void": ["mesa", "mesa-dri"],
    },
    "build-essential": {
        "description": "Basic build tools meta package",
        "debian": ["build-essential"],
        "arch": ["base-devel"],
        "fedora": ["@development-tools", "gcc", "gcc-c++", "make"],
        "void": ["base-devel"],
    },
    "git": {
        "description": "Distributed version control system",
        "debian": ["git"],
        "arch": ["git"],
        "fedora": ["git"],
        "void": ["git"],
    },
    "curl": {
        "description": "URL transfer tool",
        "debian": ["curl"],
        "arch": ["curl"],
        "fedora": ["curl"],
        "void": ["curl"],
    },
    "wget": {
        "description": "Network downloader",
        "debian": ["wget"],
        "arch": ["wget"],
        "fedora": ["wget"],
        "void": ["wget"],
    },
    "ffmpeg": {
        "description": "Multimedia framework",
        "debian": ["ffmpeg"],
        "arch": ["ffmpeg"],
        "fedora": ["ffmpeg"],
        "void": ["ffmpeg"],
    },
    "htop": {
        "description": "Interactive process viewer",
        "debian": ["htop"],
        "arch": ["htop"],
        "fedora": ["htop"],
        "void": ["htop"],
    },
    "neovim": {
        "description": "Neovim editor",
        "debian": ["neovim"],
        "arch": ["neovim"],
        "fedora": ["neovim"],
        "void": ["neovim"],
    },
    "vim": {
        "description": "Vim editor",
        "debian": ["vim"],
        "arch": ["vim"],
        "fedora": ["vim"],
        "void": ["vim"],
    },
    "make": {
        "description": "Build automation tool",
        "debian": ["make"],
        "arch": ["make"],
        "fedora": ["make"],
        "void": ["make"],
    },
    "gcc": {
        "description": "GNU C compiler",
        "debian": ["gcc"],
        "arch": ["gcc"],
        "fedora": ["gcc"],
        "void": ["gcc"],
    },
    "clang": {
        "description": "Clang C/C++ compiler",
        "debian": ["clang"],
        "arch": ["clang"],
        "fedora": ["clang"],
        "void": ["clang"],
    },
    "openssh": {
        "description": "OpenSSH tools",
        "debian": ["openssh-client", "openssh-server"],
        "arch": ["openssh"],
        "fedora": ["openssh-clients", "openssh-server"],
        "void": ["openssh"],
    },
    "docker": {
        "description": "Container engine",
        "debian": ["docker.io"],
        "arch": ["docker"],
        "fedora": ["docker"],
        "void": ["docker"],
    },
    "podman": {
        "description": "Container engine",
        "debian": ["podman"],
        "arch": ["podman"],
        "fedora": ["podman"],
        "void": ["podman"],
    },
    "flatpak": {
        "description": "Flatpak application sandboxing",
        "debian": ["flatpak"],
        "arch": ["flatpak"],
        "fedora": ["flatpak"],
        "void": ["flatpak"],
    },
    "7zip": {
        "description": "7-Zip file archiver",
        "debian": ["7zip", "p7zip-full"],
        "arch": ["7zip"],
        "fedora": ["7zip"],
        "void": ["7zip"],
    },
    "ripgrep": {
        "description": "Fast grep alternative",
        "debian": ["ripgrep"],
        "arch": ["ripgrep"],
        "fedora": ["ripgrep"],
        "void": ["ripgrep"],
    },
    "fd": {
        "description": "Fast find alternative",
        "debian": ["fd-find"],
        "arch": ["fd"],
        "fedora": ["fd-find"],
        "void": ["fd"],
    },
    "bat": {
        "description": "cat with syntax highlighting",
        "debian": ["bat"],
        "arch": ["bat"],
        "fedora": ["bat"],
        "void": ["bat"],
    },
    "egl": {
        "description": "EGL runtime/library",
        "debian": {"dev": ["libegl1-mesa-dev"], "runtime": ["libegl1"]},
        "arch": {"dev": ["libglvnd"], "runtime": ["libglvnd"]},
        "fedora": {"dev": ["mesa-libEGL-devel"], "runtime": ["mesa-libEGL"]},
        "void": {"dev": ["libglvnd-devel"], "runtime": ["libglvnd"]},
    },
    "libdrm": {
        "description": "Direct Rendering Manager library",
        "debian": {"dev": ["libdrm-dev"], "runtime": ["libdrm2"]},
        "arch": {"dev": ["libdrm"], "runtime": ["libdrm"]},
        "fedora": {"dev": ["libdrm-devel"], "runtime": ["libdrm"]},
        "void": {"dev": ["libdrm-devel"], "runtime": ["libdrm"]},
    },
    "gtk4": {
        "description": "GTK 4 toolkit",
        "debian": {"dev": ["libgtk-4-dev"], "runtime": ["libgtk-4-1"]},
        "arch": ["gtk4"],
        "fedora": {"dev": ["gtk4-devel"], "runtime": ["gtk4"]},
        "void": {"dev": ["gtk4-devel"], "runtime": ["gtk4"]},
    },
    "libadwaita": {
        "description": "GNOME libadwaita",
        "debian": {"dev": ["libadwaita-1-dev"], "runtime": ["libadwaita-1-0"]},
        "arch": ["libadwaita"],
        "fedora": {"dev": ["libadwaita-devel"], "runtime": ["libadwaita"]},
        "void": {"dev": ["libadwaita-devel"], "runtime": ["libadwaita"]},
    },
    "libgbm": {
        "description": "Generic Buffer Management (GBM)",
        "debian": {"dev": ["libgbm-dev"], "runtime": ["libgbm1"]},
        "arch": ["mesa"],
        "fedora": {"dev": ["mesa-libgbm-devel", "libgbm-devel"], "runtime": ["mesa-libgbm"]},
        "void": {"dev": ["libgbm-devel"], "runtime": ["libgbm"]},
    },
    "libsystemd": {
        "description": "systemd development libraries",
        "debian": {"dev": ["libsystemd-dev"], "runtime": ["libsystemd0"]},
        "arch": ["systemd-libs"],
        "fedora": {"dev": ["systemd-devel"], "runtime": ["systemd-libs"]},
        "void": {"dev": ["elogind-devel"], "runtime": ["elogind"]},
    },
    "dbus": {
        "description": "D-Bus development libraries",
        "debian": {"dev": ["libdbus-1-dev"], "runtime": ["libdbus-1-3"]},
        "arch": ["dbus"],
        "fedora": {"dev": ["dbus-devel"], "runtime": ["dbus-libs"]},
        "void": {"dev": ["dbus-devel"], "runtime": ["dbus-libs"]},
    },
    "appstream": {
        "description": "AppStream metadata tools/library",
        "debian": ["appstream", "libappstream-dev"],
        "arch": ["appstream"],
        "fedora": ["appstream", "appstream-devel"],
        "void": ["AppStream", "appstream-devel"],
    },
    "blueprint-compiler": {
        "description": "Blueprint compiler for GTK UI files",
        "debian": ["blueprint-compiler"],
        "arch": ["blueprint-compiler"],
        "fedora": ["blueprint-compiler"],
        "void": ["blueprint-compiler"],
    },
    "sqlite": {
        "description": "SQLite library",
        "debian": {"dev": ["libsqlite3-dev"], "runtime": ["libsqlite3-0","sqlite3"]},
        "arch": ["sqlite"],
        "fedora": {"dev": ["sqlite-devel"], "runtime": ["sqlite-libs"]},
        "void": {"dev": ["sqlite-devel"], "runtime": ["sqlite"]},
    },
}


def load_mappings(extra_path: Optional[str] = None) -> Dict[str, Dict[str, object]]:
    mappings = copy.deepcopy(BUILTIN_MAPPINGS)
    paths: List[str] = []
    here = os.path.dirname(os.path.abspath(__file__))
    # Bundled package data first (present in wheels/sdists), then the legacy
    # source-checkout location, then user overrides.
    paths.append(os.path.join(here, "data", "mappings.json"))
    paths.append(os.path.join(os.path.dirname(here), "data", "mappings.json"))
    paths.append(os.path.expanduser("~/.config/omnipkg/mappings.json"))
    if extra_path:
        paths.append(extra_path)

    for path in paths:
        if not path or not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                # allow {"canonical": {...}} or direct dict
                if "canonical" in data and isinstance(data["canonical"], dict):
                    data = data["canonical"]
                for k, v in data.items():
                    if isinstance(v, dict):
                        mappings.setdefault(k, {}).update(v)
        except Exception:
            # ignore bad user mapping files; core should still work
            continue
    return mappings


def normalize_name(name: str) -> str:
    return name.strip().lower()


def _iter_family_names(vals: object) -> List[str]:
    out: List[str] = []
    if isinstance(vals, list):
        out.extend([str(x) for x in vals])
    elif isinstance(vals, str):
        out.append(vals)
    elif isinstance(vals, dict):
        for v in vals.values():
            out.extend(_iter_family_names(v))
    return out


def find_canonical_detailed(
    mappings: Dict[str, Dict[str, object]], name: str, family: Optional[str] = None
) -> Tuple[Optional[str], str]:
    """Return ``(canonical_name, match_quality)`` for a package name.

    Quality is one of ``exact``, ``heuristic``, ``fuzzy`` or ``unknown``.
    Callers can use it to avoid reporting fuzzy guesses as high confidence.
    """
    n = normalize_name(name)
    if n in mappings:
        return n, "exact"

    for canonical, entry in mappings.items():
        if normalize_name(canonical) == n:
            return canonical, "exact"
        families = [family] if family else ["debian", "arch", "fedora", "void", "suse"]
        for fam in families:
            for v in _iter_family_names(entry.get(fam)):
                if n == normalize_name(v):
                    return canonical, "exact"
            for prof in ("dev", "runtime"):
                for v in _iter_family_names(entry.get(f"{fam}_{prof}")):
                    if n == normalize_name(v):
                        return canonical, "exact"

    heuristic = n.replace("-dev", "").replace("-devel", "").replace("lib", "", 1) if n.startswith("lib") else n
    if heuristic in mappings:
        return heuristic, "heuristic"

    candidates: Dict[str, str] = {}
    for canonical, entry in mappings.items():
        candidates[normalize_name(canonical)] = canonical
        for fam in ["debian", "arch", "fedora", "void", "suse"]:
            for v in _iter_family_names(entry.get(fam)):
                candidates[normalize_name(v)] = canonical
            for prof in ("dev", "runtime"):
                for v in _iter_family_names(entry.get(f"{fam}_{prof}")):
                    candidates[normalize_name(v)] = canonical
    close = difflib.get_close_matches(n, list(candidates.keys()), n=1, cutoff=0.88)
    if close:
        return candidates.get(close[0]), "fuzzy"
    return None, "unknown"


def find_canonical(mappings: Dict[str, Dict[str, object]], name: str, family: Optional[str] = None) -> Optional[str]:
    return find_canonical_detailed(mappings, name, family)[0]


def _coerce_names(vals: object) -> List[str]:
    if isinstance(vals, list):
        return [str(x) for x in vals if str(x).strip()]
    if isinstance(vals, str) and vals.strip():
        return [vals.strip()]
    return []


def translate_with_mappings_detailed(
    mappings: Dict[str, Dict[str, object]],
    package_name: str,
    from_family: Optional[str],
    to_family: str,
    profile: str = "default",
) -> Tuple[Optional[str], List[str], Optional[str], str]:
    """
    Returns (canonical, candidate_names, description, match_quality).
    Supports schemas:
      - family -> ["pkg", ...]
      - family -> {"default": [...], "dev": [...], "runtime": [...]}
      - family_dev / family_runtime keys
    """
    canonical, quality = find_canonical_detailed(mappings, package_name, from_family)
    if not canonical:
        return None, [], None, quality
    entry = mappings.get(canonical, {})
    desc = entry.get("description") if isinstance(entry.get("description"), str) else None

    candidates: List[str] = []

    # Profile-specific top-level key (e.g. debian_dev)
    if profile in ("dev", "runtime"):
        prof_key = f"{to_family}_{profile}"
        candidates.extend(_coerce_names(entry.get(prof_key)))

    vals = entry.get(to_family)
    if isinstance(vals, dict):
        # nested profile dict
        if profile in ("dev", "runtime"):
            candidates.extend(_coerce_names(vals.get(profile)))
            candidates.extend(_coerce_names(vals.get("default")))
        else:
            # default profile: prefer explicit default, then runtime, then dev
            candidates.extend(_coerce_names(vals.get("default")))
            if not candidates:
                candidates.extend(_coerce_names(vals.get("runtime")))
                candidates.extend(_coerce_names(vals.get("dev")))
        # also include any other list values as fallback
        for k, v in vals.items():
            if k in ("default", "dev", "runtime"):
                continue
            candidates.extend(_coerce_names(v))
    else:
        candidates.extend(_coerce_names(vals))

    # de-dupe
    out: List[str] = []
    for c in candidates:
        if c not in out:
            out.append(c)
    return canonical, out, desc, quality


def translate_with_mappings(
    mappings: Dict[str, Dict[str, object]],
    package_name: str,
    from_family: Optional[str],
    to_family: str,
    profile: str = "default",
) -> Tuple[Optional[str], List[str], Optional[str]]:
    """Backward-compatible wrapper returning only canonical/candidates/description."""
    canonical, candidates, desc, _quality = translate_with_mappings_detailed(
        mappings, package_name, from_family, to_family, profile=profile
    )
    return canonical, candidates, desc
