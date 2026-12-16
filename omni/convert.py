from __future__ import annotations

import gzip
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import __version__

# Well-known Debian -> Arch dependency renames (checked before generic mapping).
DEB_TO_ARCH_DEP = {
    "libc6": "glibc",
    "libc6-dev": "glibc",
    "libstdc++6": "gcc-libs",
    "libstdc++6-dev": "gcc",
    "libgcc-s1": "gcc-libs",
    "libgcc1": "gcc-libs",
    "libgtk-3-0": "gtk3",
    "libgtk-3-dev": "gtk3",
    "libgtk-4-1": "gtk4",
    "libgtk-4-dev": "gtk4",
    "libadwaita-1-0": "libadwaita",
    "libadwaita-1-dev": "libadwaita",
    "libdrm2": "libdrm",
    "libdrm-dev": "libdrm",
    "libegl1": "libglvnd",
    "libegl1-mesa-dev": "mesa",
    "libgl1": "libglvnd",
    "libgl1-mesa-dri": "mesa",
    "libgbm1": "mesa",
    "libgbm-dev": "mesa",
    "mesa-libgbm": "mesa",
    "libsystemd0": "systemd-libs",
    "libsystemd-dev": "systemd-libs",
    "libdbus-1-3": "dbus",
    "libdbus-1-dev": "dbus",
    "libsqlite3-0": "sqlite",
    "libsqlite3-dev": "sqlite",
    "sqlite3": "sqlite",
    "libssl-dev": "openssl",
    "libssl3": "openssl",
    "libssl1.1": "openssl",
    "libcrypto3": "openssl",
    "zlib1g": "zlib",
    "zlib1g-dev": "zlib",
    "libbz2-1.0": "bzip2",
    "libbz2-dev": "bzip2",
    "liblzma5": "xz",
    "liblzma-dev": "xz",
    "libncurses6": "ncurses",
    "libncursesw6": "ncurses",
    "libncurses-dev": "ncurses",
    "libreadline8": "readline",
    "libreadline-dev": "readline",
    "libffi8": "libffi",
    "libffi7": "libffi",
    "libffi-dev": "libffi",
    "libcurl4": "curl",
    "libcurl4-openssl-dev": "curl",
    "libcurl3-gnutls": "curl",
    "libgit2-1.9": "libgit2",
    "libgit2-1.8": "libgit2",
    "libgit2-1.7": "libgit2",
    "libgit2-1.6": "libgit2",
    "libgit2-1.5": "libgit2",
    "libgit2-1.4": "libgit2",
    "libgit2-1.3": "libgit2",
    "libgit2-1.1": "libgit2",
    "libgit2-1.0": "libgit2",
    "libgit2-dev": "libgit2",
    "libpng16-16": "libpng",
    "libpng-dev": "libpng",
    "libjpeg62-turbo": "libjpeg-turbo",
    "libjpeg-turbo": "libjpeg-turbo",
    "libjpeg-dev": "libjpeg-turbo",
    "libfreetype6": "freetype2",
    "libfreetype6-dev": "freetype2",
    "libfontconfig1": "fontconfig",
    "libfontconfig1-dev": "fontconfig",
    "libxml2": "libxml2",
    "libxml2-dev": "libxml2",
    "libglib2.0-0": "glib2",
    "libglib2.0-dev": "glib2",
    "python3": "python",
    "python3-minimal": "python",
    "perl": "perl",
    "perl-base": "perl",
    "fortune-mod": "fortune-mod",
    "adduser": "useradd",
}

_ALLOWED_OPS = {">=": ">=", "<=": "<=", "=": "=", ">": ">", "<": "<"}
_PKGNAME_RE = re.compile(r"^[a-z0-9][a-z0-9@._+\-]*$")
_DEP_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9+._-]*)(?::[^\s(|]+)?\s*(?:\(([^)]*)\))?\s*(?:\[[^\]]*\])?\s*(?:<[^>]*>)?\s*$"
)
_VER_CONSTRAINT_RE = re.compile(r"^\s*(>=|<=|=|>>|<<|>)\s*(\S+)\s*$")


@dataclass
class ConvertResult:
    ok: bool
    source: str
    target_package: Optional[str] = None
    install_path: Optional[str] = None
    error: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    pkgname: Optional[str] = None
    pkgver: Optional[str] = None
    arch: Optional[str] = None
    depends: List[str] = field(default_factory=list)
    optdepends: List[str] = field(default_factory=list)
    provides: List[str] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)


def _run(cmd: List[str], cwd: Optional[str] = None, input_data: Optional[bytes] = None) -> Tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, cwd=cwd, input=input_data, capture_output=True)
    return p.returncode, p.stdout or b"", p.stderr or b""


def _run_text(cmd: List[str], cwd: Optional[str] = None) -> Tuple[int, str, str]:
    code, out, err = _run(cmd, cwd=cwd)
    return code, out.decode("utf-8", "ignore"), err.decode("utf-8", "ignore")


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def _parse_control(text: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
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
        "armel": "armv6h",
        "i386": "i686",
        "ppc64el": "ppc64le",
        "s390x": "s390x",
        "riscv64": "riscv64",
    }
    return m.get((deb_arch or "").strip().lower(), "x86_64")


def _single_line(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "")).strip()


def _sanitize_version(version: str) -> str:
    v = (version or "").strip()
    if ":" in v and v.split(":", 1)[0].isdigit():
        v = v.split(":", 1)[1]
    v = re.sub(r"[^A-Za-z0-9._+~]", ".", v).strip(".")
    if not v:
        v = "1"
    if not v[0].isdigit():
        v = "0." + v
    return v


def _sanitize_constraint_version(version: str) -> str:
    return _sanitize_version(version)


def _parse_dep_alternatives(expr: str) -> List[Tuple[str, str, str]]:
    """Parse one dependency group into (name, op, version) alternatives."""
    out: List[Tuple[str, str, str]] = []
    for alt in expr.split("|"):
        m = _DEP_RE.match(alt)
        if not m:
            continue
        name = m.group(1).strip()
        op = ""
        ver = ""
        if m.group(2):
            vm = _VER_CONSTRAINT_RE.match(m.group(2).strip())
            if vm:
                op = _ALLOWED_OPS.get(vm.group(1), "")
                if vm.group(1) == ">>":
                    op = ">"
                elif vm.group(1) == "<<":
                    op = "<"
                ver = vm.group(2)
        out.append((name, op, ver))
    return out


def _host_arch_exists(name: str) -> Optional[bool]:
    """Best-effort check whether an Arch package exists on this host."""
    if not _which("pacman"):
        return None
    try:
        from .backend import local_package_exists

        helper = "yay" if _which("yay") else "paru" if _which("paru") else "pacman"
        return local_package_exists(name, helper)
    except Exception:
        return None


def _map_one_arch_name(deb_name: str, mappings: Optional[Dict[str, object]] = None) -> List[str]:
    name = deb_name.strip().lower()
    if not name:
        return []
    if name in DEB_TO_ARCH_DEP:
        return [DEB_TO_ARCH_DEP[name]]
    if mappings:
        try:
            from .mappings import translate_with_mappings

            _canon, candidates, _desc = translate_with_mappings(mappings, name, "debian", "arch", profile="runtime")
            if candidates:
                return candidates
        except Exception:
            pass

    # Debian soname packages (e.g. libgit2-1.9, libfoo1.4) usually correspond
    # to the unversioned Arch library package (libgit2, libfoo).
    stripped_bases: List[str] = []
    m = re.match(r"^(.+?)-\d+(?:\.\d+)*$", name)
    if m:
        stripped_bases.append(m.group(1))
    m = re.match(r"^(.+?)\d+(?:\.\d+)*$", name)
    if m:
        stripped_bases.append(m.group(1))
    for base in dict.fromkeys(stripped_bases):
        if base == name:
            continue
        if base in DEB_TO_ARCH_DEP:
            return [DEB_TO_ARCH_DEP[base]]
        if mappings:
            try:
                from .mappings import translate_with_mappings

                _canon, candidates, _desc = translate_with_mappings(
                    mappings, base, "debian", "arch", profile="runtime"
                )
                if candidates:
                    return candidates
            except Exception:
                pass
        if _host_arch_exists(base):
            return [base]
    return [name]


def _choose_arch_dep(alternatives: List[Tuple[str, str, str]], mappings) -> Tuple[Optional[str], List[str]]:
    """Return (formatted_arch_depend_or_None, unmapped_debian_names)."""
    unmapped: List[str] = []
    fallback: Optional[str] = None
    for deb_name, op, ver in alternatives:
        candidates = _map_one_arch_name(deb_name, mappings)
        if not candidates:
            unmapped.append(deb_name)
            continue
        chosen = None
        for cand in candidates:
            exists = _host_arch_exists(cand)
            if exists:
                chosen = cand
                break
            if exists is None and chosen is None:
                chosen = cand
        if chosen is None:
            chosen = candidates[0]
        formatted = chosen
        if op and ver:
            formatted = f"{chosen}{op}{_sanitize_constraint_version(ver)}"
        if _host_arch_exists(chosen):
            return formatted, unmapped
        if fallback is None:
            fallback = formatted
    return fallback, unmapped


def _map_dependency_field(field_text: str, mappings, *, optional: bool = False) -> Tuple[List[str], List[str]]:
    depends: List[str] = []
    unmapped: List[str] = []
    if not field_text:
        return depends, unmapped
    for group in field_text.split(","):
        group = group.strip()
        if not group:
            continue
        alts = _parse_dep_alternatives(group)
        formatted, missing = _choose_arch_dep(alts, mappings)
        unmapped.extend(missing)
        if formatted:
            if optional:
                depends.append(f"{formatted}: Debian package dependency")
            else:
                depends.append(formatted)
        elif alts:
            unmapped.extend(a[0] for a in alts if a[0] not in unmapped)
    # de-dupe preserving order
    out: List[str] = []
    for d in depends:
        if d not in out:
            out.append(d)
    return out, sorted(set(unmapped))


def _map_name_list(field_text: str, mappings) -> List[str]:
    names: List[str] = []
    if not field_text:
        return names
    for group in field_text.split(","):
        for deb_name, _op, _ver in _parse_dep_alternatives(group.strip()):
            for cand in _map_one_arch_name(deb_name, mappings):
                # Provides/Conflicts should use bare names (no version ops by default).
                base = re.split(r"[<>=]", cand)[0].strip()
                if base and base not in names:
                    names.append(base)
                break
    return names


def _script_body_is_trivial(body: str) -> bool:
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in {"set -e", "set -eu", "exit 0"}:
            continue
        return False
    return True


def _strip_shebang(body: str) -> str:
    lines = body.splitlines()
    while lines and (not lines[0].strip() or lines[0].startswith("#!")):
        lines.pop(0)
    return "\n".join(lines).strip("\n")


def _translate_maintainer_scripts(control_dir: str) -> Tuple[Optional[str], List[str], List[str], List[str]]:
    """Return (.INSTALL text or None, kept, skipped, trivial) script names."""
    kept: Dict[str, str] = {}
    skipped: List[str] = []
    trivial: List[str] = []
    debconf_markers = ("debconf", "ucf", "update-alternatives", "dpkg-", "deb-systemd", "/usr/share/debconf")

    for name in ("preinst", "postinst", "prerm", "postrm"):
        path = os.path.join(control_dir, name)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            body = fh.read()
        if _script_body_is_trivial(body):
            trivial.append(name)
            continue
        if any(marker in body for marker in debconf_markers) or re.search(
            r"\$1[^\n]*(configure|remove|purge|upgrade|abort)", body
        ):
            skipped.append(name)
            continue
        kept[name] = _strip_shebang(body)

    if not kept:
        return None, [], skipped, trivial

    def fn(fname: str, *bodies: str) -> str:
        chunks = [f"{fname}() {{"]
        for b in bodies:
            for line in b.splitlines():
                chunks.append(f"    {line}" if line.strip() else "")
        chunks.append("}")
        chunks.append("")
        return "\n".join(chunks)

    parts: List[str] = []
    if "preinst" in kept:
        parts.append(fn("pre_install", kept["preinst"]))
    if "postinst" in kept:
        parts.append(fn("post_install", kept["postinst"]))
    upgrade_pre = [kept[k] for k in ("preinst", "prerm") if k in kept]
    if upgrade_pre:
        parts.append(fn("pre_upgrade", *upgrade_pre))
    upgrade_post = [kept[k] for k in ("postinst", "postrm") if k in kept]
    if upgrade_post:
        parts.append(fn("post_upgrade", *upgrade_post))
    if "prerm" in kept:
        parts.append(fn("pre_remove", kept["prerm"]))
    if "postrm" in kept:
        parts.append(fn("post_remove", kept["postrm"]))

    text = "\n".join(parts).strip() + "\n"
    return text, sorted(kept.keys()), skipped, trivial


def _merge_move(src: str, dst: str) -> None:
    os.makedirs(dst, exist_ok=True)
    for entry in os.listdir(src):
        s = os.path.join(src, entry)
        d = os.path.join(dst, entry)
        if os.path.isdir(s) and not os.path.islink(s) and os.path.isdir(d) and not os.path.islink(d):
            _merge_move(s, d)
            os.rmdir(s)
        else:
            if os.path.lexists(d):
                if os.path.isdir(d) and not os.path.islink(d):
                    shutil.rmtree(d)
                else:
                    os.remove(d)
            shutil.move(s, d)


def _usrmerge(pkgroot: str) -> List[str]:
    notes: List[str] = []
    for src_name, dst_rel in (("lib", "usr/lib"), ("lib64", "usr/lib"), ("bin", "usr/bin"), ("sbin", "usr/bin")):
        src = os.path.join(pkgroot, src_name)
        dst = os.path.join(pkgroot, dst_rel)
        if not os.path.lexists(src):
            continue
        if os.path.islink(src):
            os.remove(src)
            notes.append(f"usrmerge: removed /{src_name} symlink (now {dst_rel})")
            continue
        if os.path.isdir(src):
            _merge_move(src, dst)
            try:
                os.rmdir(src)
            except OSError:
                shutil.rmtree(src, ignore_errors=True)
            notes.append(f"usrmerge: merged /{src_name} -> /{dst_rel}")
    return notes


def _collect_rel_paths(pkgroot: str, exclude_top: set[str]) -> List[str]:
    paths: List[str] = []
    for root, dirs, files in os.walk(pkgroot):
        dirs.sort()
        files.sort()
        for d in dirs:
            rel = os.path.relpath(os.path.join(root, d), pkgroot)
            if rel.split(os.sep)[0] not in exclude_top:
                paths.append(rel)
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), pkgroot)
            if rel.split(os.sep)[0] not in exclude_top:
                paths.append(rel)
    return sorted(paths)


def _set_mtimes(pkgroot: str, epoch: int) -> None:
    for root, dirs, files in os.walk(pkgroot):
        for name in dirs + files:
            p = os.path.join(root, name)
            try:
                os.utime(p, (epoch, epoch), follow_symlinks=False)
            except Exception:
                pass
    try:
        os.utime(pkgroot, (epoch, epoch), follow_symlinks=False)
    except Exception:
        pass


def _write_mtree(pkgroot: str, epoch: int) -> bool:
    rel_paths = [".BUILDINFO", ".PKGINFO"]
    if os.path.exists(os.path.join(pkgroot, ".INSTALL")):
        rel_paths.append(".INSTALL")
    rel_paths.extend(_collect_rel_paths(pkgroot, {".MTREE"}))
    # de-dupe preserve order
    seen = set()
    ordered: List[str] = []
    for p in rel_paths:
        if p not in seen:
            seen.add(p)
            ordered.append(p)
    _set_mtimes(pkgroot, epoch)
    input_data = b"\0".join(p.encode("utf-8") for p in ordered) + b"\0"
    cmd = [
        "bsdtar",
        "-cnf",
        "-",
        "--format=mtree",
        "--options=!all,use-set,type,uid,gid,mode,time,size,sha256,link",
        "--uid",
        "0",
        "--gid",
        "0",
        "--uname",
        "root",
        "--gname",
        "root",
        "--null",
        "--files-from",
        "-",
        "--exclude",
        ".MTREE",
    ]
    code, out, err = _run(cmd, cwd=pkgroot, input_data=input_data)
    if code != 0 or not out:
        return False
    with open(os.path.join(pkgroot, ".MTREE"), "wb") as f:
        f.write(gzip.compress(out, compresslevel=6, mtime=0))
    return True


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _deb_version_key(version: str) -> tuple:
    v = (version or "").strip()
    if ":" in v and v.split(":", 1)[0].isdigit():
        v = v.split(":", 1)[1]
    parts = re.split(r"[^0-9A-Za-z]+", v)
    key = []
    for p in parts:
        if not p:
            continue
        key.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return tuple(key)


def _parse_packages_index(text: str) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    stanza: Dict[str, str] = {}
    last_key: Optional[str] = None
    for line in text.splitlines():
        if not line.strip():
            if stanza:
                entries.append(stanza)
            stanza = {}
            last_key = None
            continue
        if line[:1] in (" ", "\t") and last_key:
            stanza[last_key] = stanza.get(last_key, "") + "\n" + line.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip()
            stanza[k] = v.strip()
            last_key = k
    if stanza:
        entries.append(stanza)
    return entries


def _choose_debian_entry(
    entries: List[Dict[str, str]], binary_name: str, preferred_arch: str
) -> Optional[Dict[str, str]]:
    matches = [
        e
        for e in entries
        if (e.get("Package") or "").strip().lower() == binary_name.strip().lower()
        and (e.get("Filename") or "").strip()
    ]
    if not matches:
        return None

    def rank(e: Dict[str, str]):
        arch = (e.get("Architecture") or "").strip().lower()
        arch_rank = 0 if arch == preferred_arch else 1 if arch == "all" else 2
        return (_deb_version_key(e.get("Version", "")), -arch_rank)

    return max(matches, key=rank)


def _debian_index_text(suite: str, arch: str) -> str:
    cache_dir = os.path.expanduser("~/.cache/omnipkg/debian-index")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, f"{suite}-{arch}.Packages.gz")
    fresh = os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path) < 86400)
    if not fresh:
        url = f"https://deb.debian.org/debian/dists/{suite}/main/binary-{arch}/Packages.gz"
        req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
        tmp_path = cache_path + ".tmp"
        with open(tmp_path, "wb") as f:
            f.write(data)
        os.replace(tmp_path, cache_path)
    with open(cache_path, "rb") as f:
        return gzip.decompress(f.read()).decode("utf-8", "ignore")


_INDEX_CACHE: Dict[tuple[str, str], Dict[str, List[Dict[str, str]]]] = {}


def _debian_index_map(suite: str, arch: str) -> Dict[str, List[Dict[str, str]]]:
    key = (suite, arch)
    if key in _INDEX_CACHE:
        return _INDEX_CACHE[key]
    entries = _parse_packages_index(_debian_index_text(suite, arch))
    by_name: Dict[str, List[Dict[str, str]]] = {}
    for e in entries:
        name = (e.get("Package") or "").strip().lower()
        if name:
            by_name.setdefault(name, []).append(e)
    _INDEX_CACHE[key] = by_name
    return by_name


def find_debian_package(
    binary_name: str, host_arch: str = "x86_64"
) -> Optional[Tuple[str, str, str]]:
    """Find (url, version, binary_name) for a Debian binary package (exact match)."""
    deb_arch = {
        "x86_64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "i686": "i386",
        "armv7h": "armhf",
    }.get((host_arch or "x86_64").strip().lower(), "amd64")
    for suite in ("stable", "testing"):
        for arch in dict.fromkeys([deb_arch, "all"]):
            try:
                entries = _debian_index_map(suite, arch).get(binary_name.strip().lower(), [])
            except Exception:
                continue
            chosen = _choose_debian_entry(entries, binary_name, deb_arch)
            if chosen:
                filename = (chosen.get("Filename") or "").strip().lstrip("/")
                url = f"https://deb.debian.org/debian/{filename}"
                version = (chosen.get("Version") or "").strip()
                return url, version, binary_name.strip().lower()
    return None


def find_debian_package_url(binary_name: str, host_arch: str = "x86_64") -> Optional[str]:
    """Find the current Debian pool URL for a binary package name (exact match)."""
    found = find_debian_package(binary_name, host_arch=host_arch)
    return found[0] if found else None


def is_newer_debian_version(new_version: str, recorded_pkgver: str) -> bool:
    """True if an upstream Debian version is newer than a converted pkgver.

    Recorded pkgvers look like ``2.01.5+nmu1-1`` (upstream + Arch rel); the
    upstream part is compared with a tolerant numeric/string key.
    """
    old = (recorded_pkgver or "").strip()
    if "-" in old:
        old = old.rsplit("-", 1)[0]
    return _deb_version_key(new_version) > _deb_version_key(old)


def fetch_debian_package_by_name(
    name: str,
    out_dir: str,
    host_arch: Optional[str] = None,
) -> Optional[Tuple[str, str, str]]:
    """Download a Debian package by binary name. Returns (path, url, used_name)."""
    import platform

    arch = host_arch or platform.machine() or "x86_64"
    variants: List[str] = []
    for cand in (name, f"rust-{name}", f"python3-{name}", f"python-{name}", f"lib{name}"):
        c = (cand or "").strip().lower()
        if c and c not in variants:
            variants.append(c)
    os.makedirs(out_dir, exist_ok=True)
    for cand in variants:
        url = find_debian_package_url(cand, host_arch=arch)
        if url:
            return _download_deb(url, out_dir), url, cand
    return None


def _download_deb(url: str, out_dir: str) -> str:
    name = os.path.basename(urllib.parse.urlparse(url).path) or "package.deb"
    if not name.endswith(".deb"):
        name += ".deb"
    dest = os.path.join(out_dir, name)
    req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as f:
        shutil.copyfileobj(resp, f)
    return dest


def convert_deb_to_arch_package(
    source: str,
    out_dir: Optional[str] = None,
) -> ConvertResult:
    """Convert a local .deb path or http(s) .deb URL into an Arch package file."""
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    if is_url:
        try:
            local = _download_deb(source, out_dir)
        except Exception as e:
            return ConvertResult(ok=False, source=source, error=f"Download failed: {e}")
        return _convert_local_deb(local, out_dir, source_label=source)
    return _convert_local_deb(source, out_dir, source_label=source)


def _convert_local_deb(deb_path: str, out_dir: str, source_label: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=source_label or deb_path)
    if not os.path.exists(deb_path):
        res.error = f"File not found: {deb_path}"
        return res
    for tool in ("bsdtar",):
        if not _which(tool):
            res.error = f"Required tool missing: {tool}"
            return res
    os.makedirs(out_dir, exist_ok=True)

    try:
        from .mappings import load_mappings

        mappings = load_mappings()
    except Exception:
        mappings = {}

    with tempfile.TemporaryDirectory(prefix="omni-deb-") as td:
        extract = os.path.join(td, "extract")
        pkgroot = os.path.join(td, "pkgroot")
        os.makedirs(extract)
        os.makedirs(pkgroot)

        code, _out, err = _run(["bsdtar", "-xf", os.path.abspath(deb_path), "-C", extract])
        if code != 0:
            res.error = f"Failed to extract deb: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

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
        code, _out, err = _run(["bsdtar", "-xf", control_arc, "-C", control_dir])
        if code != 0:
            res.error = f"Failed to extract control: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        control_path = os.path.join(control_dir, "control")
        if not os.path.exists(control_path):
            res.error = "control file not found in deb."
            return res
        with open(control_path, "r", encoding="utf-8", errors="ignore") as f:
            control = _parse_control(f.read())

        pkgname = _single_line(control.get("Package", "")).lower()
        raw_version = control.get("Version", "").strip()
        deb_arch = control.get("Architecture", "all").strip()
        arch = _map_arch(deb_arch)
        version = _sanitize_version(raw_version)
        pkgver = f"{version}-1"
        desc = _single_line((control.get("Description", pkgname).splitlines() or [pkgname])[0]) or pkgname
        url = _single_line(control.get("Homepage", ""))
        maintainer = _single_line(control.get("Maintainer", ""))

        if not _PKGNAME_RE.match(pkgname):
            res.error = f"Invalid Debian package name for conversion: {pkgname!r}"
            return res
        if not raw_version:
            res.error = "Deb control missing Version."
            return res

        res.pkgname = pkgname
        res.pkgver = pkgver
        res.arch = arch

        code, _out, err = _run(["bsdtar", "-xf", data_arc, "-C", pkgroot])
        if code != 0:
            res.error = f"Failed to extract data: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        res.notes.extend(_usrmerge(pkgroot))

        depends, unmapped_depends = _map_dependency_field(control.get("Depends", ""), mappings)
        pre_depends, unmapped_pre = _map_dependency_field(control.get("Pre-Depends", ""), mappings)
        # Arch has no pre-depends phase distinction for local installs; treat as depends.
        depends = list(dict.fromkeys(depends + pre_depends))
        optdepends, unmapped_rec = _map_dependency_field(control.get("Recommends", ""), mappings, optional=True)
        suggests, unmapped_sug = _map_dependency_field(control.get("Suggests", ""), mappings, optional=True)
        optdepends = list(dict.fromkeys(optdepends + suggests))
        provides = _map_name_list(control.get("Provides", ""), mappings)
        conflicts = _map_name_list(
            ",".join([control.get("Conflicts", ""), control.get("Breaks", "")]), mappings
        )
        replaces = _map_name_list(control.get("Replaces", ""), mappings)
        res.depends = depends
        res.optdepends = optdepends
        res.provides = provides
        unmapped = sorted(set(unmapped_depends + unmapped_pre + unmapped_rec + unmapped_sug))
        if unmapped:
            res.notes.append(f"Unmapped Debian dependencies (omitted): {', '.join(unmapped)}")

        install_text, kept_scripts, skipped_scripts, trivial_scripts = _translate_maintainer_scripts(control_dir)
        res.scripts = kept_scripts
        if install_text:
            with open(os.path.join(pkgroot, ".INSTALL"), "w", encoding="utf-8") as f:
                f.write(install_text)
            res.notes.append(f"Translated maintainer scripts to .INSTALL: {', '.join(kept_scripts)}")
        if skipped_scripts:
            res.notes.append(
                f"Skipped non-trivial Debian maintainer scripts (need manual Arch port): {', '.join(skipped_scripts)}"
            )
        if trivial_scripts:
            res.notes.append(f"Ignored trivial maintainer scripts: {', '.join(trivial_scripts)}")

        size_bytes = 0
        for root, _dirs, files in os.walk(pkgroot):
            for fname in files:
                p = os.path.join(root, fname)
                if os.path.islink(p):
                    continue
                try:
                    size_bytes += os.path.getsize(p)
                except OSError:
                    pass
        installed_kib = control.get("Installed-Size", "").strip()
        if installed_kib.isdigit() and int(installed_kib) > 0:
            size_bytes = int(installed_kib) * 1024

        builddate = int(time.time())
        packager = "OmniPM Convert"
        if maintainer:
            packager = f"OmniPM Convert (from {maintainer})"

        pkginfo_lines = [
            f"pkgname = {pkgname}",
            f"pkgbase = {pkgname}",
            "xdata = pkgtype=pkg",
            f"pkgver = {pkgver}",
            f"pkgdesc = {desc}",
        ]
        if url:
            pkginfo_lines.append(f"url = {url}")
        pkginfo_lines.extend(
            [
                f"builddate = {builddate}",
                f"packager = {packager}",
                f"size = {size_bytes}",
                f"arch = {arch}",
                "license = unknown",
            ]
        )
        for dep in depends:
            pkginfo_lines.append(f"depend = {dep}")
        for dep in optdepends:
            pkginfo_lines.append(f"optdepend = {dep}")
        for prov in provides:
            pkginfo_lines.append(f"provides = {prov}")
        for conf in conflicts:
            pkginfo_lines.append(f"conflict = {conf}")
        for repl in replaces:
            pkginfo_lines.append(f"replaces = {repl}")
        with open(os.path.join(pkgroot, ".PKGINFO"), "w", encoding="utf-8") as f:
            f.write("\n".join(pkginfo_lines) + "\n")

        buildinfo_lines = [
            "format = 2",
            f"pkgname = {pkgname}",
            f"pkgbase = {pkgname}",
            f"pkgver = {pkgver}",
            f"pkgarch = {arch}",
            f"packager = {packager}",
            f"builddate = {builddate}",
            f"buildtool = omnipm",
            f"buildtoolver = {__version__}",
        ]
        with open(os.path.join(pkgroot, ".BUILDINFO"), "w", encoding="utf-8") as f:
            f.write("\n".join(buildinfo_lines) + "\n")

        if not _write_mtree(pkgroot, builddate):
            res.notes.append("Warning: could not generate .MTREE (package still contains .PKGINFO/.BUILDINFO).")

        pkgfile = os.path.join(out_dir, f"{pkgname}-{pkgver}-{arch}.pkg.tar.zst")
        top_entries = sorted(os.listdir(pkgroot))
        order = {".BUILDINFO": 0, ".MTREE": 1, ".PKGINFO": 2, ".INSTALL": 3}
        top_entries.sort(key=lambda e: (order.get(e, 4), e))
        code, _nout, err = _run(["bsdtar", "--zstd", "-cf", pkgfile, "-C", pkgroot, *top_entries])
        if code != 0:
            pkgfile2 = os.path.join(out_dir, f"{pkgname}-{pkgver}-{arch}.pkg.tar")
            code2, _nout2, err2 = _run(["bsdtar", "-cf", pkgfile2, "-C", pkgroot, *top_entries])
            if code2 != 0:
                res.error = (
                    f"Failed to create package: {err.decode('utf-8', 'ignore').strip()[-300:]} / "
                    f"{err2.decode('utf-8', 'ignore').strip()[-300:]}"
                )
                return res
            pkgfile = pkgfile2
            res.notes.append("Created uncompressed .pkg.tar (bsdtar --zstd unavailable).")

        res.ok = True
        res.target_package = pkgfile
        res.install_path = pkgfile
        res.notes.append(f"Converted {pkgname} ({deb_arch}) -> {arch} pacman package")
        if not kept_scripts and not skipped_scripts:
            res.notes.append("No maintainer scripts required translation.")
        return res
