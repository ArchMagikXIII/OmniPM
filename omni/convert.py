from __future__ import annotations

import gzip
import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import stat
import struct
import subprocess
import threading
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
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
    "libyyjson0": "yyjson",
    "libyyjson-dev": "yyjson",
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
    "dconf": "dconf",
    "dconf-cli": "dconf",
    "libdconf1": "dconf",
    "libdconf-dev": "dconf",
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
    source_kind: str = "deb"
    depends: List[str] = field(default_factory=list)
    optdepends: List[str] = field(default_factory=list)
    provides: List[str] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)
    install_text: str = ""  # translated .INSTALL/scriptlet body (scanned before install)
    scan_texts: Dict[str, str] = field(default_factory=dict)  # name -> script body, ALL directions (Block 6)
    trust: str = ""  # authenticity label for by-name/direct downloads (Block 6)


def _run(cmd: List[str], cwd: Optional[str] = None, input_data: Optional[bytes] = None,
         timeout: float = 300) -> Tuple[int, bytes, bytes]:
    try:
        p = subprocess.run(
            cmd, cwd=cwd, input=input_data, capture_output=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return 124, b"", f"command timed out after {timeout}s: {' '.join(cmd)}".encode()
    except OSError as e:
        return 127, b"", str(e).encode()
    return p.returncode, p.stdout or b"", p.stderr or b""


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Pin redirects to HTTPS: an https initial URL must never be
    silently downgraded to http by a 3xx (Block 6)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = (newurl or "").strip()
        if newurl.lower().startswith("http://"):
            raise RuntimeError(f"Refusing redirect from {req.full_url} to insecure {newurl}")
        if newurl and not newurl.lower().startswith("https://"):
            raise RuntimeError(f"Refusing redirect to unsupported scheme: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_HTTPS_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
try:
    urllib.request.install_opener(_HTTPS_OPENER)
except Exception:
    pass


def _https_urlopen(req, timeout=60):
    # Goes through urllib.request.urlopen so callers/tests mocking urlopen
    # still intercept; the installed opener enforces https-only redirects.
    return urllib.request.urlopen(req, timeout=timeout)


def _http_read_limited(url: str, max_bytes: int, timeout: float = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
    chunks: List[bytes] = []
    total = 0
    with _https_urlopen(req, timeout=timeout) as resp:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError(f"Download from {url} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    return b"".join(chunks)


def _http_download_to_file(
    url: str, dest: str, max_bytes: int, timeout: float = 120
) -> None:
    parent = os.path.dirname(os.path.abspath(dest))
    os.makedirs(parent, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
    tmp_path: Optional[str] = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=os.path.basename(dest) + ".", suffix=".part", dir=parent
        )
        os.close(fd)
        total = 0
        with open(tmp_path, "wb") as f, _https_urlopen(req, timeout=timeout) as resp:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RuntimeError(f"Download from {url} exceeds {max_bytes} bytes")
                f.write(chunk)
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _write_json_atomic(path: str, data: object) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=os.path.basename(path) + ".", suffix=".tmp", dir=parent
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def _safe_extract_archive(
    archive: str,
    dest: str,
    *,
    input_data: Optional[bytes] = None,
    label: str = "archive",
) -> Tuple[int, bytes, bytes]:
    """List-check and safely extract an archive with bsdtar.

    Rejects absolute paths and ``..`` path escapes, and passes
    ``--no-same-owner`` so extracted files are owned by the current user.
    """
    is_stdin = archive == "-"
    list_cmd = ["bsdtar", "-tf", "-"] if is_stdin else ["bsdtar", "-tf", archive]
    code, out, err = _run(list_cmd, input_data=input_data)
    if code != 0:
        return code, out, err
    _names = [n.strip() for n in out.decode("utf-8", "ignore").splitlines() if n.strip()]
    # Block 6: decompression-bomb caps (entries + total uncompressed size).
    _MAX_ENTRIES = int(os.environ.get("OMNI_MAX_ARCHIVE_ENTRIES", "200000"))
    _MAX_TOTAL = int(os.environ.get("OMNI_MAX_ARCHIVE_BYTES", str(16 * 1024 * 1024 * 1024)))
    if len(_names) > _MAX_ENTRIES:
        msg = f"Refusing to extract {label}: {len(_names)} entries exceeds cap {_MAX_ENTRIES} (decompression bomb guard)."
        return 1, b"", msg.encode("utf-8")
    for name in _names:
        if name.startswith(("/", "\\")) or any(part == ".." for part in name.replace("\\", "/").split("/")):
            msg = f"Refusing to extract {label}: unsafe path {name!r} (absolute or '..' escape)."
            return 1, b"", msg.encode("utf-8")
    os.makedirs(dest, exist_ok=True)
    extract_cmd = [
        "bsdtar",
        "-xf",
        "-" if is_stdin else archive,
        "-C",
        dest,
        "--no-same-owner",
    ]
    code, out, err = _run(extract_cmd, input_data=input_data)
    if code != 0:
        if b"through symlink" in (err or b""):
            msg = (
                f"Refusing to extract {label}: an entry would be extracted "
                "through non-directory or symlink prefix."
            )
            return 1, b"", msg.encode("utf-8")
        return code, out, err
    # Block 6: total-size cap + strip setuid/setgid/sticky from extracted files.
    _total = 0
    for _cur, _dirs, _files in os.walk(dest, followlinks=False):
        for _fn in _files:
            _p = os.path.join(_cur, _fn)
            try:
                if os.path.islink(_p):
                    continue
                _total += os.lstat(_p).st_size
                _m = os.lstat(_p).st_mode
                if _m & 0o7000:
                    os.chmod(_p, _m & ~0o7000)
            except OSError:
                continue
        if _total > _MAX_TOTAL:
            msg = f"Refusing {label}: extracted size exceeds cap {_MAX_TOTAL} bytes (decompression bomb guard)."
            return 1, b"", msg.encode("utf-8")
    # Validate the extracted tree instead of parsing human-readable
    # bsdtar listings. Relative symlinks must stay inside the destination;
    # absolute symlinks are package-root links and must not contain '..'.
    dest_root = os.path.realpath(dest)
    for cur, dirs, files in os.walk(dest, followlinks=False):
        for name in list(dirs) + list(files):
            p = os.path.join(cur, name)
            if not os.path.islink(p):
                continue
            try:
                target = os.readlink(p)
            except OSError as e:
                return 1, b"", str(e).encode("utf-8")
            if os.path.isabs(target):
                if any(part == ".." for part in target.replace("\\", "/").split("/")):
                    msg = (
                        f"Refusing to extract {label}: symlink {p!r} has an "
                        f"unsafe absolute target {target!r}."
                    )
                    return 1, b"", msg.encode("utf-8")
                continue
            resolved = os.path.realpath(os.path.join(cur, target))
            if resolved != dest_root and not resolved.startswith(dest_root + os.sep):
                msg = (
                    f"Refusing to extract {label}: symlink {p!r} escapes the "
                    f"extraction directory (target {target!r})."
                )
                return 1, b"", msg.encode("utf-8")
    # Hardlinks must point at another file inside the extraction directory.
    # A file with extra links and no partner here links outside the archive.
    inode_groups: Dict[tuple, List[str]] = {}
    for cur, _dirs, files in os.walk(dest, followlinks=False):
        for name in files:
            p = os.path.join(cur, name)
            try:
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                st = os.lstat(p)
            except OSError:
                continue
            if st.st_nlink > 1:
                inode_groups.setdefault((st.st_dev, st.st_ino), []).append(p)
    for group in inode_groups.values():
        if len(group) < 2:
            msg = (
                f"Refusing to extract {label}: hardlink {group[0]!r} links "
                "outside the extraction directory."
            )
            return 1, b"", msg.encode("utf-8")
    return 0, out, err


def _is_single_token(line: str) -> bool:
    """True if the line is a pure ``VAR=value`` assignment (one shell word).

    Env-prefixed command lines (``TMPDIR='' bash …``) must not be mistaken
    for assignments, while ``VAR=$(...)`` command-substitution assignments
    (which contain spaces inside the substitution) still count.
    """
    m = re.match(r"^[A-Za-z_][A-Za-z0-9_]*=(.*)$", line)
    if not m:
        return False
    try:
        if len(shlex.split(line)) == 1:
            return True
    except ValueError:
        pass
    val = m.group(1)
    return val.startswith("$(") and line.rstrip().endswith(")")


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


def _map_arch(deb_arch: str) -> Optional[str]:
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
    return m.get((deb_arch or "").strip().lower())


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


def _split_arch_epoch(raw_version: str) -> tuple[str, str]:
    """Split Arch's ``epoch:version-release`` form when an epoch is present."""
    value = (raw_version or "").strip()
    if ":" in value:
        epoch, rest = value.split(":", 1)
        if epoch.isdigit():
            return epoch, rest
    return "", value


def _sanitize_constraint_version(version: str) -> str:
    """Sanitize a dependency version constraint, keeping epochs and revisions."""
    epoch, v = _split_arch_epoch(version)
    v = re.sub(r"[^A-Za-z0-9._+~-]", ".", v).strip(".")
    if not v:
        v = "1"
    if not v[0].isdigit() and v[0] not in "+~":
        v = "0." + v
    if epoch and int(epoch) != 0:
        v = f"{int(epoch)}:{v}"
    return v


def _sanitize_deb_version(version: str) -> str:
    """Sanitize a version for a .deb control field, keeping epochs and revision.

    Debian versions like ``1.0-1`` (upstream 1.0, Debian revision 1) and
    ``1:1.0-1`` (epoch 1) are kept intact; only truly invalid characters are
    replaced.
    """
    epoch, v = _split_arch_epoch(version)
    v = re.sub(r"[^A-Za-z0-9.+~-]", ".", v).strip(".")
    if not v:
        v = "1"
    if not v[0].isdigit() and v[0] not in "+~":
        v = "0." + v
    if epoch and int(epoch) != 0:
        v = f"{int(epoch)}:{v}"
    return v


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
        # Debian libfoo* soname packages sometimes correspond to an
        # Arch package without the lib prefix (libyyjson0 -> yyjson).
        if base.startswith("lib") and _host_arch_exists(base[3:]):
            return [base[3:]]
    return [name]


# Debian infrastructure packages with no Arch equivalent; mapping them
# through would produce unresolvable depends, so they are dropped + noted.
DEB_ONLY_DEPS = {"debconf", "debconf-i18n", "ucf", "dpkg", "init-system-helpers"}


def _choose_arch_dep(alternatives: List[Tuple[str, str, str]], mappings) -> Tuple[Optional[str], List[str]]:
    """Return (formatted_arch_depend_or_None, unmapped_debian_names)."""
    unmapped: List[str] = []
    fallback: Optional[str] = None
    for deb_name, op, ver in alternatives:
        _lower = deb_name.strip().lower()
        if _lower in DEB_ONLY_DEPS or _lower.startswith("debconf"):
            unmapped.append(deb_name)
            continue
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


# Debian-only purge cleanup blocks: sysvinit update-rc.d removal and
# deb-systemd-helper purge calls (plus purge-time user/group deletion) have no
# Arch equivalent. Arch packages leave users and cleanup policy to the admin.
_PURGE_BOILERPLATE_BLOCK_RE = re.compile(
    r'^[ \t]*if\b[^\n]*"[^"]*purge[^"]*"[^\n]*;\s*then\n'
    r'(?:[ \t]*(?:'
    r'if\b[^\n]*deb-systemd-helper[^\n]*then'
    r'|deb-systemd-helper\b[^\n]*\bpurge\b[^\n]*'
    r'|(?:deluser|delgroup)\b[^\n]*'
    r'|update-rc\.d\s+\S+\s+remove\b[^\n]*'
    r'|#[^\n]*'
    r'|fi'
    r')[ \t]*\n)+'
    r'[ \t]*fi[ \t]*\n',
    re.M,
)


def _strip_debian_purge_boilerplate(body: str) -> str:
    """Drop purge-only Debian sysvinit/systemd-helper cleanup blocks."""
    return _PURGE_BOILERPLATE_BLOCK_RE.sub("", body)


def _script_body_is_trivial(body: str) -> bool:
    body = _strip_debian_purge_boilerplate(body)
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in {"set -e", "set -eu", "exit 0"}:
            continue
        # rm_conffile-only scripts need no Arch action (pacman handles
        # obsolete backup files itself); mv_conffile lines stay substantive
        # because _mv_conffile_script ports them.
        if "dpkg-maintscript-helper" in line and "rm_conffile" in line:
            continue
        # dir_to_symlink/symlink_to_dir doc-dir conversions are handled by
        # the payload/pacman on Arch; no scriptlet action needed.
        if "dpkg-maintscript-helper" in line and (
            "dir_to_symlink" in line or "symlink_to_dir" in line
        ):
            continue
        # debhelper sysvinit boilerplate: chmod +x/-x on /etc/init.d/<svc>
        # guarded by an existence test. Meaningless on Arch (init.d files
        # are inert and payload modes are preserved).
        if line.startswith("if ") and "/etc/init.d/" in line:
            continue
        if re.match(r'^chmod\s+[+-]x\s+"?/etc/init\.d/', line):
            continue
        # debconf purge-only boilerplate: Arch has no debconf database.
        if line.startswith("if ") and "debconf/confmodule" in line:
            continue
        if re.match(r"^\.\s+/usr/share/debconf/confmodule\b", line):
            continue
        if line == "db_purge":
            continue
        if line == "fi":
            continue
        return False
    return True


def _bash_syntax_ok(text: str) -> bool:
    """True if bash accepts the generated script (Block 6 gate).

    Generated/translated scriptlets run as root; a syntax error should
    fail conversion loudly instead of shipping a broken .INSTALL.
    """
    if not text or not text.strip():
        return True
    if not shutil.which("bash"):
        return True  # cannot check; do not block conversion on missing bash
    try:
        p = subprocess.run(["bash", "-n", "/dev/stdin"], input=text.encode(), capture_output=True, timeout=30)
        return p.returncode == 0
    except Exception:
        return False


def _partial_port_notes(script_text: Optional[str], label: str) -> List[str]:
    """Turn 'dropped' markers in generated scripts into visible notes."""
    if not script_text:
        return []
    seen: List[str] = []
    for line in script_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") and "dropped" in stripped.lower():
            msg = stripped.lstrip("#").strip()
            if msg and msg not in seen:
                seen.append(msg)
    return [f"Partial scriptlet port ({label}): {msg}" for msg in seen]


def _strip_shebang(body: str) -> str:
    lines = body.splitlines()
    while lines and (not lines[0].strip() or lines[0].startswith("#!")):
        lines.pop(0)
    return "\n".join(lines).strip("\n")


# Generated Arch script replacing Debian's update-ca-certificates invocation
# (used by the ca-certificates package's postinst/postrm).
_CA_CERTIFICATES_SCRIPT = """# Generated by OmniPM: rebuild CA trust bundle (Debian update-ca-certificates equivalent)
mkdir -p /etc/ssl/certs /etc/ca-certificates/extracted
if [ -x /usr/bin/update-ca-trust ]; then
    # Arch layout: p11-kit bundle under /usr/share/ca-certificates/trust-source.
    # Prefer the system extractor so every consumer path stays consistent.
    update-ca-trust extract >/dev/null 2>&1 || true
fi
if ls /usr/share/ca-certificates/mozilla/*.crt >/dev/null 2>&1; then
    cat /usr/share/ca-certificates/mozilla/*.crt > /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true
    for f in /usr/share/ca-certificates/mozilla/*.crt; do
        [ -f "$f" ] || continue
        h=$(openssl x509 -hash -noout -in "$f" 2>/dev/null) || continue
        [ -n "$h" ] && ln -sf "$f" "/etc/ssl/certs/$h.0"
    done
    ln -sf certs/ca-certificates.crt /etc/ssl/cert.pem 2>/dev/null || true
elif [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ -s /etc/ca-certificates/extracted/tls-ca-bundle.pem ]; then
    ln -sf ../../ca-certificates/extracted/tls-ca-bundle.pem /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true
    ln -sf certs/ca-certificates.crt /etc/ssl/cert.pem 2>/dev/null || true
fi"""


_CA_CERTIFICATES_REMOVE_SCRIPT = """# Generated by OmniPM: remove dangling cert symlinks and rebuild bundle
mkdir -p /etc/ssl/certs /etc/ca-certificates/extracted
find /etc/ssl/certs -type l ! -exec test -e {} \\; -delete 2>/dev/null || true
if [ -x /usr/bin/update-ca-trust ]; then
    update-ca-trust extract >/dev/null 2>&1 || true
fi
if ls /usr/share/ca-certificates/mozilla/*.crt >/dev/null 2>&1; then
    cat /usr/share/ca-certificates/mozilla/*.crt > /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true
    for f in /usr/share/ca-certificates/mozilla/*.crt; do
        [ -f "$f" ] || continue
        h=$(openssl x509 -hash -noout -in "$f" 2>/dev/null) || continue
        [ -n "$h" ] && ln -sf "$f" "/etc/ssl/certs/$h.0"
    done
else
    rm -f /etc/ssl/certs/ca-certificates.crt
fi"""


# Generated Arch script replacing Debian locales postinst locale generation.
# Selected locales come from the OMNI_DEBCONF_LOCALES_* env overrides, or are
# derived from $LANG when they are valid entries in /usr/share/i18n/SUPPORTED.
_LOCALES_SCRIPT = """# Generated by OmniPM: generate locales (Debian locales postinst equivalent)
_omni_locale_gen=/etc/locale.gen
_omni_supported=/usr/share/i18n/SUPPORTED
if [ ! -e "$_omni_locale_gen" ]; then
    cat > "$_omni_locale_gen" <<'OMNI_EOF'
# This file lists locales that you wish to have built. You can find a list
# of valid supported locales at /usr/share/i18n/SUPPORTED. If you change
# this file, you need to rerun locale-gen.
#
OMNI_EOF
fi
_omni_selected="${OMNI_DEBCONF_LOCALES_LOCALES_TO_BE_GENERATED:-}"
if [ -z "$_omni_selected" ] && [ -n "${LANG:-}" ]; then
    _omni_lang_base=$(printf '%s' "$LANG" | cut -d. -f1 | cut -d@ -f1)
    _omni_lang_name=$(printf '%s' "$LANG" | cut -d@ -f1)
    _omni_charmap=$(printf '%s' "$LANG" | cut -d. -f2- | cut -d@ -f1 | tr '[:lower:]' '[:upper:]')
    case "$_omni_charmap" in
        UTF8) _omni_charmap=UTF-8 ;;
    esac
    case "$_omni_lang_base" in
        ""|C|POSIX) ;;
        *) _omni_selected="$_omni_lang_name $_omni_charmap" ;;
    esac
    if [ -n "$_omni_selected" ] && [ -f "$_omni_supported" ] && ! grep -qxF "$_omni_selected" "$_omni_supported"; then
        _omni_selected=""
    fi
fi
if [ -n "$_omni_selected" ]; then
    printf '%s\\n' "$_omni_selected" | tr ',' '\\n' | while IFS= read -r _omni_loc; do
        _omni_loc=$(printf '%s' "$_omni_loc" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [ -n "$_omni_loc" ] || continue
        if [ -f "$_omni_supported" ] && ! grep -qxF "$_omni_loc" "$_omni_supported"; then
            continue
        fi
        grep -qxF "$_omni_loc" "$_omni_locale_gen" || printf '%s\\n' "$_omni_loc" >> "$_omni_locale_gen"
    done
fi
locale-gen >/dev/null 2>&1 || true
_omni_lang_value="${OMNI_DEBCONF_LOCALES_DEFAULT_ENVIRONMENT_LOCALE:-${LANG:-}}"
case "$_omni_lang_value" in
    ""|None|C|POSIX|C.UTF-8) ;;
    *)
        if [ ! -e /etc/locale.conf ]; then
            printf 'LANG=%s\\n' "$_omni_lang_value" > /etc/locale.conf
        fi
        ;;
esac
"""


# Generated Arch script replacing Debian sudo prerm's locked-root check:
# refuse removal while root has no password (unless SUDO_FORCE_REMOVE=yes).
_SUDO_REMOVE_GUARD_SCRIPT = """# Generated by OmniPM: refuse removing sudo while the root account is locked (Debian sudo prerm equivalent)
if [ "${SUDO_FORCE_REMOVE:-}" != "yes" ]; then
    _omni_root_pw=$(getent shadow root | cut -d: -f2)
    _omni_root_pw1=$(printf '%s' "$_omni_root_pw" | cut -c1)
    if [ "x$_omni_root_pw" = "x*" ] || [ "x$_omni_root_pw1" = "x!" ]; then
        echo "You have asked that the sudo package be removed,"
        echo "but no root password has been set."
        echo "Without sudo, you may not be able to gain administrative privileges."
        echo "If you would prefer to access the root account with su(1)"
        echo "or by logging in directly, you must set a root password first."
        echo "You may bypass this check by setting SUDO_FORCE_REMOVE=yes."
        echo "Refusing to remove sudo."
        return 1
    fi
fi
"""


# Generated Arch script fragment replacing Debian postfix postinst configuration:
# creates main.cf/master.cf from payload templates, applies guarded postconf
# defaults, and honors OMNI_DEBCONF_POSTFIX_* overrides for debconf-changed values.
_POSTFIX_SCRIPT = """# Generated by OmniPM: configure Postfix (Debian postfix postinst equivalent)
_omni_pf_dir=/etc/postfix
mkdir -p "$_omni_pf_dir" >/dev/null 2>&1 || true
if ! getent passwd postfix >/dev/null; then
    getent group postfix >/dev/null || groupadd --system postfix || true
    useradd --system --gid postfix --home-dir /var/spool/postfix --no-create-home --comment "Postfix MTA" --shell /usr/sbin/nologin postfix || true
fi
if ! getent group postdrop >/dev/null; then
    groupadd --system postdrop || true
fi
if [ -d /var/lib/postfix ]; then
    chown postfix:postfix /var/lib/postfix >/dev/null 2>&1 || true
fi
for _omni_pf_bin in postdrop postqueue; do
    if [ -e "/usr/sbin/$_omni_pf_bin" ]; then
        chown root:postdrop "/usr/sbin/$_omni_pf_bin" >/dev/null 2>&1 || true
        chmod 2555 "/usr/sbin/$_omni_pf_bin" || true
    fi
done
if [ ! -f "$_omni_pf_dir/master.cf" ] && [ -e /usr/share/postfix/master.cf.dist ]; then
    cp /usr/share/postfix/master.cf.dist "$_omni_pf_dir/master.cf" || true
fi
if [ ! -f "$_omni_pf_dir/dynamicmaps.cf" ]; then
    printf '# dict-type\\tso-name (pathname)\\tdict-function\\tmkmap-function\\n' > "$_omni_pf_dir/dynamicmaps.cf" || true
fi
_omni_pf_mailer="${OMNI_DEBCONF_POSTFIX_MAIN_MAILER_TYPE:-Internet Site}"
if [ "$_omni_pf_mailer" != "No configuration" ]; then
    _omni_pf_maincf="$_omni_pf_dir/main.cf"
    if [ ! -f "$_omni_pf_maincf" ] && [ -e /usr/share/postfix/main.cf.debian ]; then
        cp /usr/share/postfix/main.cf.debian "$_omni_pf_maincf" || true
        if [ -f /etc/ssl/private/ssl-cert-snakeoil.key ] && [ -e /usr/share/postfix/main.cf.tls ]; then
            cat /usr/share/postfix/main.cf.tls >> "$_omni_pf_maincf" || true
        fi
    fi
    _omni_pf_postconf=/usr/sbin/postconf
    if [ -x "$_omni_pf_postconf" ] && [ -f "$_omni_pf_maincf" ]; then
        grep -q '^smtpd_relay_restrictions[[:space:]]*=' "$_omni_pf_maincf" || "$_omni_pf_postconf" -e "smtpd_relay_restrictions=permit_mynetworks permit_sasl_authenticated defer_unauth_destination" >/dev/null 2>&1 || true
        grep -q '^myhostname[[:space:]]*=' "$_omni_pf_maincf" || {
            _omni_pf_host=$(hostname --fqdn 2>/dev/null || echo "")
            if [ -z "$_omni_pf_host" ] && [ -r /etc/hostname ]; then
                _omni_pf_host=$(cat /etc/hostname)
            fi
            case "$_omni_pf_host" in
                *.*) ;;
                *)
                    _omni_pf_dom=$(sed -n 's/^search[[:space:]]*\\.*\\([^[:space:]]*\\).*/\\1/p;s/^domain[[:space:]]*\\.*\\([^[:space:]]*\\).*/\\1/p' /etc/resolv.conf 2>/dev/null | head -n 1)
                    if [ -n "$_omni_pf_dom" ]; then
                        _omni_pf_host="$_omni_pf_host.$_omni_pf_dom"
                    else
                        _omni_pf_host="$_omni_pf_host.UNKNOWN"
                    fi
                    ;;
            esac
            [ -n "$_omni_pf_host" ] && "$_omni_pf_postconf" -e "myhostname=$_omni_pf_host" >/dev/null 2>&1 || true
        }
        grep -q '^alias_maps[[:space:]]*=.*nis:' "$_omni_pf_maincf" && "$_omni_pf_postconf" -e "alias_maps=hash:/etc/aliases" >/dev/null 2>&1 || true
        grep -q '^inet_interfaces[[:space:]]*=' "$_omni_pf_maincf" || {
            case "$_omni_pf_mailer" in
                "Local only"|"Satellite system") _omni_pf_ifaces="loopback-only" ;;
                *) _omni_pf_ifaces="all" ;;
            esac
            "$_omni_pf_postconf" -e "inet_interfaces=$_omni_pf_ifaces" >/dev/null 2>&1 || true
        }
        if [ -n "${OMNI_DEBCONF_POSTFIX_DESTINATIONS:-}" ]; then
            "$_omni_pf_postconf" -e "mydestination=$OMNI_DEBCONF_POSTFIX_DESTINATIONS" >/dev/null 2>&1 || true
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_RELAYHOST:-}" ]; then
            "$_omni_pf_postconf" -e "relayhost=$OMNI_DEBCONF_POSTFIX_RELAYHOST" >/dev/null 2>&1 || true
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_MYNETWORKS:-}" ]; then
            "$_omni_pf_postconf" -e "mynetworks=$OMNI_DEBCONF_POSTFIX_MYNETWORKS" >/dev/null 2>&1 || true
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_MAILBOX_LIMIT:-}" ]; then
            "$_omni_pf_postconf" -e "mailbox_size_limit=$OMNI_DEBCONF_POSTFIX_MAILBOX_LIMIT" >/dev/null 2>&1 || true
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_RECIPIENT_DELIM:-}" ]; then
            "$_omni_pf_postconf" -e "recipient_delimiter=$OMNI_DEBCONF_POSTFIX_RECIPIENT_DELIM" >/dev/null 2>&1 || true
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_PROTOCOLS:-}" ]; then
            "$_omni_pf_postconf" -e "inet_protocols=$OMNI_DEBCONF_POSTFIX_PROTOCOLS" >/dev/null 2>&1 || true
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_PROCMAIL:-}" ]; then
            case "$OMNI_DEBCONF_POSTFIX_PROCMAIL" in
                true) "$_omni_pf_postconf" -e 'mailbox_command=procmail -a "$EXTENSION"' >/dev/null 2>&1 || true ;;
                false) "$_omni_pf_postconf" -e "mailbox_command=" >/dev/null 2>&1 || true ;;
            esac
        fi
        if [ -n "${OMNI_DEBCONF_POSTFIX_MAILNAME:-}" ]; then
            _omni_pf_mailname="$OMNI_DEBCONF_POSTFIX_MAILNAME"
            case "$_omni_pf_mailname" in
                *.*)
                    case "$_omni_pf_mailname" in
                        debian.org|ubuntu.com) ;;
                        *)
                            printf '%s\\n' "$_omni_pf_mailname" > /etc/mailname || true
                            grep -q '^myorigin[[:space:]]*=[[:space:]]*/etc/mailname' "$_omni_pf_maincf" || "$_omni_pf_postconf" -e "myorigin=/etc/mailname" >/dev/null 2>&1 || true
                            ;;
                    esac
                    ;;
            esac
        fi
    fi
    _omni_pf_newaliases=""
    if [ ! -f /etc/aliases ]; then
        printf 'postmaster:    root\\n' > /etc/aliases || true
        _omni_pf_newaliases=yes
    fi
    if [ -n "${OMNI_DEBCONF_POSTFIX_ROOT_ADDRESS:-}" ]; then
        case "$OMNI_DEBCONF_POSTFIX_ROOT_ADDRESS" in
            [Nn][Oo][Nn][Ee]) ;;
            *)
                if ! grep -q '^root:' /etc/aliases 2>/dev/null; then
                    printf 'root:\\t%s\\n' "$OMNI_DEBCONF_POSTFIX_ROOT_ADDRESS" >> /etc/aliases || true
                    _omni_pf_newaliases=yes
                fi
                ;;
        esac
    fi
    if [ -n "$_omni_pf_newaliases" ] || { [ -f /etc/aliases ] && [ ! -f /etc/aliases.db ]; }; then
        if [ -x /usr/bin/newaliases ]; then
            /usr/bin/newaliases >/dev/null 2>&1 || true
        elif command -v newaliases >/dev/null 2>&1; then
            newaliases >/dev/null 2>&1 || true
        fi
    fi
fi
"""


# Generated Arch script fragment replacing Debian ssl-cert postinst:
# ssl-cert group, snakeoil certificate via the payload make-ssl-cert tool,
# and /etc/ssl/private group/mode equivalent of the dpkg-statoverride.
_SSLCERT_SCRIPT = """# Generated by OmniPM: create snakeoil certificate (Debian ssl-cert postinst equivalent)
if ! getent group ssl-cert >/dev/null; then
    groupadd --system ssl-cert || true
fi
if [ -x /usr/sbin/make-ssl-cert ]; then
    /usr/sbin/make-ssl-cert generate-default-snakeoil >/dev/null 2>&1 || true
fi
if [ -d /etc/ssl/private ]; then
    chgrp ssl-cert /etc/ssl/private >/dev/null 2>&1 || true
    chmod 710 /etc/ssl/private || true
fi
"""


# Generated Arch script fragment replacing Debian dovecot-core postinst
# private-dir permissions and fresh-install snakeoil symlinks.
_DOVECOT_SCRIPT = """# Generated by OmniPM: Dovecot private dir and snakeoil symlinks (Debian dovecot-core postinst equivalent)
if [ -d /etc/dovecot/private ]; then
    chown root:root /etc/dovecot/private >/dev/null 2>&1 || true
    chmod 700 /etc/dovecot/private || true
fi
if [ ! -e /etc/dovecot/private/dovecot.key ] && [ ! -e /etc/dovecot/private/dovecot.pem ] && [ -e /etc/ssl/certs/ssl-cert-snakeoil.pem ] && [ -e /etc/ssl/private/ssl-cert-snakeoil.key ]; then
    ln -s /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/dovecot/private/dovecot.pem || true
    ln -s /etc/ssl/private/ssl-cert-snakeoil.key /etc/dovecot/private/dovecot.key || true
fi
"""


# Generated Arch script fragment replacing Debian ufw postinst configuration:
# template rule files install-if-absent, ENABLED= from the debconf answer
# (default false), allow-known/custom-port rules from OMNI_DEBCONF_UFW_*
# overrides, and the triggered app-profile update.
_UFW_SCRIPT = """# Generated by OmniPM: configure UFW (Debian ufw postinst equivalent)
mkdir -p /etc/ufw >/dev/null 2>&1 || true
for _omni_ufw_file in user.rules user6.rules; do
    if [ ! -e "/etc/ufw/$_omni_ufw_file" ] && [ -e "/usr/share/ufw/iptables/$_omni_ufw_file" ]; then
        cp "/usr/share/ufw/iptables/$_omni_ufw_file" "/etc/ufw/$_omni_ufw_file" || true
        chmod 640 "/etc/ufw/$_omni_ufw_file" || true
    fi
done
for _omni_ufw_file in before.init after.init; do
    if [ ! -e "/etc/ufw/$_omni_ufw_file" ] && [ -e "/usr/share/ufw/$_omni_ufw_file" ]; then
        cp "/usr/share/ufw/$_omni_ufw_file" "/etc/ufw/$_omni_ufw_file" || true
        chmod 640 "/etc/ufw/$_omni_ufw_file" || true
    fi
done
if [ ! -e /etc/ufw/ufw.conf ] && [ -e /usr/share/ufw/ufw.conf ]; then
    cp /usr/share/ufw/ufw.conf /etc/ufw/ufw.conf || true
fi
for _omni_ufw_file in before.rules before6.rules after.rules after6.rules; do
    if [ -e "/etc/ufw/$_omni_ufw_file" ]; then
        chmod 640 "/etc/ufw/$_omni_ufw_file" || true
    fi
done
if [ "${OMNI_DEBCONF_UFW_ENABLE:-false}" = "true" ]; then
    _omni_ufw_services="${OMNI_DEBCONF_UFW_ALLOW_KNOWN_PORTS:-}"
    if [ -n "$_omni_ufw_services" ]; then
        printf '%s\\n' "$_omni_ufw_services" | tr ',' '\\n' | while IFS= read -r _omni_ufw_svc; do
            _omni_ufw_svc=$(printf '%s' "$_omni_ufw_svc" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/ /#/g')
            case "$_omni_ufw_svc" in
                CUPS) ufw allow 631 >/dev/null 2>&1 || true ;;
                DNS) ufw allow 53 >/dev/null 2>&1 || true ;;
                IMAPS) ufw allow 993/tcp >/dev/null 2>&1 || true ;;
                POP3S) ufw allow 995/tcp >/dev/null 2>&1 || true ;;
                SSH) ufw allow 22/tcp >/dev/null 2>&1 || true ;;
                "CIFS#(Samba)") ufw allow 137/udp >/dev/null 2>&1 || true; ufw allow 138/udp >/dev/null 2>&1 || true; ufw allow 139/tcp >/dev/null 2>&1 || true; ufw allow 445/tcp >/dev/null 2>&1 || true ;;
                SMTP) ufw allow 25/tcp >/dev/null 2>&1 || true ;;
                HTTP) ufw allow 80/tcp >/dev/null 2>&1 || true ;;
                HTTPS) ufw allow 443/tcp >/dev/null 2>&1 || true ;;
            esac
        done
    fi
    _omni_ufw_ports="${OMNI_DEBCONF_UFW_ALLOW_CUSTOM_PORTS:-}"
    if [ -n "$_omni_ufw_ports" ]; then
        for _omni_ufw_port in $_omni_ufw_ports; do
            ufw allow "$_omni_ufw_port" >/dev/null 2>&1 || true
        done
    fi
fi
if [ -f /etc/ufw/ufw.conf ]; then
    case "${OMNI_DEBCONF_UFW_ENABLE:-false}" in
        true) sed -i "s/^ENABLED=.*/ENABLED=yes/" /etc/ufw/ufw.conf || true ;;
        false) sed -i "s/^ENABLED=.*/ENABLED=no/" /etc/ufw/ufw.conf || true ;;
    esac
fi
if command -v ufw >/dev/null 2>&1; then
    ufw app update all >/dev/null 2>&1 || true
fi
"""


# Generated Arch script fragment replacing Debian cryptsetup postinst
# configuration: empty /etc/crypttab creation, cryptdisks_start/stop
# symlinks, and crypttab parse validation via the payload functions lib.
_CRYPTSETUP_SCRIPT = """# Generated by OmniPM: crypttab and cryptdisks symlinks (Debian cryptsetup postinst equivalent; dpkg-divert handling dropped)
if [ ! -f /etc/crypttab ]; then
    cat > /etc/crypttab <<'OMNI_EOF'
OMNI_EOF
fi
for _omni_cs_file in cryptdisks_start cryptdisks_stop; do
    if [ ! -e "/usr/sbin/$_omni_cs_file" ] && [ -e "/sbin/$_omni_cs_file" ]; then
        ln -s "/sbin/$_omni_cs_file" "/usr/sbin/$_omni_cs_file" || true
    fi
done
if [ -e /lib/cryptsetup/functions ]; then
    ( . /lib/cryptsetup/functions; crypttab_foreach_entry crypttab_parse_options ) >/dev/null 2>&1 || true
fi
"""


# Generated Arch script fragment replacing Debian cryptsetup postrm
# remove-case cryptdisks symlink cleanup.
_CRYPTSETUP_POSTRM_SCRIPT = """# Generated by OmniPM: remove cryptdisks symlinks (Debian cryptsetup postrm equivalent)
for _omni_cs_file in cryptdisks_start cryptdisks_stop; do
    if [ -L "/usr/sbin/$_omni_cs_file" ]; then
        rm -f "/usr/sbin/$_omni_cs_file" || true
    fi
done
"""


# Generated Arch script fragment replacing Debian cryptsetup prerm's
# active-mapping debconf check (remove-only): warn, and refuse only when
# OMNI_DEBCONF_CRYPTSETUP_PRERM_ACTIVE_MAPPINGS=false (debconf default true
# means "continue with removal").
_CRYPTSETUP_PRERM_SCRIPT = """# Generated by OmniPM: warn about active crypt mappings on removal (Debian cryptsetup prerm equivalent)
if grep -q '^dm_mod[[:space:]]' /proc/modules 2>/dev/null; then
    _omni_cryptmap=$(dmsetup table --target crypt 2>/dev/null | sed -n 's/:.*//p' | tr '\\n' ' ')
    if [ -n "$_omni_cryptmap" ]; then
        echo "Warning: crypt mappings are active: $_omni_cryptmap"
        if [ "${OMNI_DEBCONF_CRYPTSETUP_PRERM_ACTIVE_MAPPINGS:-true}" = "false" ]; then
            echo "Refusing to remove cryptsetup while crypt mappings are active."
            echo "Close the mappings first, or unset OMNI_DEBCONF_CRYPTSETUP_PRERM_ACTIVE_MAPPINGS to continue."
            return 1
        fi
    fi
fi
"""


# Generated Arch script fragment replacing Debian systemd prerm's active-init
# removal guard (remove-only).
_ACTIVE_INIT_REMOVE_GUARD_SCRIPT = """# Generated by OmniPM: refuse to remove systemd while it is the active init (Debian systemd prerm equivalent)
if [ -d /run/systemd/system ]; then
    echo "systemd is the active init system, please switch to another before removing systemd." >&2
    return 1
fi
"""


# Generated Arch script fragment replacing Debian rtkit prerm's daemon
# shutdown on removal (remove-only).
_RTKIT_PRERM_SCRIPT = """# Generated by OmniPM: stop the rtkit daemon on removal (Debian rtkit prerm equivalent)
if command -v rtkitctl >/dev/null 2>&1; then
    rtkitctl --exit 2>/dev/null || true
fi
"""


# Generated Arch script fragment replacing Debian exim4-config postinst:
# update-exim4.conf.conf generation from OMNI_DEBCONF_EXIM4_* overrides
# (template defaults preselected like the Debian config script), aliases,
# mailname, Debian-exim user, and update-exim4.conf regeneration.
_EXIM4_SCRIPT = """# Generated by OmniPM: configure Exim4 (Debian exim4-config postinst equivalent)
_omni_exim_cc=/etc/exim4/update-exim4.conf.conf
mkdir -p /etc/exim4 >/dev/null 2>&1 || true
if ! getent passwd Debian-exim >/dev/null; then
    getent group Debian-exim >/dev/null || groupadd --system Debian-exim || true
    useradd --system --gid Debian-exim --home-dir /var/spool/exim4 --no-create-home --shell /usr/sbin/nologin Debian-exim || true
fi
if [ -e /etc/exim4/passwd.client ]; then
    chown root:Debian-exim /etc/exim4/passwd.client >/dev/null 2>&1 || true
    chmod 0640 /etc/exim4/passwd.client || true
fi
if [ ! -e "$_omni_exim_cc" ]; then
    cat > "$_omni_exim_cc" <<'OMNI_EOF'
# /etc/exim4/update-exim4.conf.conf
#
# Edit this file and /etc/mailname by hand and execute update-exim4.conf
# yourself or use 'dpkg-reconfigure exim4-config'
#
# Please note that this is _not_ a dpkg-conffile and that automatic changes
# to this file might happen. The code handling this will honor your local
# changes, so this is usually fine, but will break local schemes that mess
# around with multiple versions of the file.
#
# update-exim4.conf uses this file to determine variable values to generate
# exim configuration macros for the configuration file.
#
# Most settings found in here do have corresponding questions in the
# Debconf configuration, but not all of them.
#
# This is a Debian specific file

dc_eximconfig_configtype=
dc_other_hostnames=
dc_local_interfaces=
dc_readhost=
dc_relay_domains=
dc_minimaldns=
dc_relay_nets=
dc_smarthost=
CFILEMODE=
dc_use_split_config=
dc_hide_mailname=
dc_mailname_in_oh=
dc_localdelivery=
OMNI_EOF
fi
if [ ! -e /etc/default/exim4 ]; then
    mkdir -p /etc/default >/dev/null 2>&1 || true
    cat > /etc/default/exim4 <<'OMNI_EOF'
# /etc/default/exim4

# Options/arguments for exim daemon when run from systemd service
# EXIMSERVICE='-bdf -q30m'

# Options/arguments for exim daemon when run from init script
# EXIMDAEMONOPTS='-bd -q30m'

# Additional options for update-exim4.conf(8)
# UPEX4OPTS=''
OMNI_EOF
    chmod 0644 /etc/default/exim4 || true
fi
_omni_exim_set() {
    if grep -q "^$1=" "$_omni_exim_cc" 2>/dev/null; then
        _omni_exim_val=$(printf '%s' "$2" | sed 's/[&|]/\\&/g')
        sed -i "s|^$1=.*|$1='$_omni_exim_val'|" "$_omni_exim_cc" || true
    else
        printf "%s='%s'\\n" "$1" "$2" >> "$_omni_exim_cc" || true
    fi
}
if [ -n "${OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE:-}" ]; then
    case "$OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE" in
        "internet site"*) _omni_exim_set dc_eximconfig_configtype internet ;;
        "mail sent by smarthost; received via SMTP or fetchmail") _omni_exim_set dc_eximconfig_configtype smarthost ;;
        "mail sent by smarthost; no local mail") _omni_exim_set dc_eximconfig_configtype satellite ;;
        "local delivery only; not on a network") _omni_exim_set dc_eximconfig_configtype local ;;
        "no configuration at this time") _omni_exim_set dc_eximconfig_configtype none ;;
        internet|smarthost|satellite|local|none) _omni_exim_set dc_eximconfig_configtype "$OMNI_DEBCONF_EXIM4_DC_EXIMCONFIG_CONFIGTYPE" ;;
    esac
fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_LOCALDELIVERY:-}" ]; then
    case "$OMNI_DEBCONF_EXIM4_DC_LOCALDELIVERY" in
        "Maildir format in home directory") _omni_exim_set dc_localdelivery maildir_home ;;
        "mbox format in /var/mail/"*) _omni_exim_set dc_localdelivery mail_spool ;;
        maildir_home|mail_spool|custom) _omni_exim_set dc_localdelivery "$OMNI_DEBCONF_EXIM4_DC_LOCALDELIVERY" ;;
    esac
fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_OTHER_HOSTNAMES:-}" ]; then _omni_exim_set dc_other_hostnames "$OMNI_DEBCONF_EXIM4_DC_OTHER_HOSTNAMES"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_LOCAL_INTERFACES:-}" ] && [ "$OMNI_DEBCONF_EXIM4_DC_LOCAL_INTERFACES" != "notset" ]; then _omni_exim_set dc_local_interfaces "$OMNI_DEBCONF_EXIM4_DC_LOCAL_INTERFACES"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_READHOST:-}" ]; then _omni_exim_set dc_readhost "$OMNI_DEBCONF_EXIM4_DC_READHOST"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_RELAY_DOMAINS:-}" ]; then _omni_exim_set dc_relay_domains "$OMNI_DEBCONF_EXIM4_DC_RELAY_DOMAINS"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_RELAY_NETS:-}" ]; then _omni_exim_set dc_relay_nets "$OMNI_DEBCONF_EXIM4_DC_RELAY_NETS"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_SMARTHOST:-}" ]; then _omni_exim_set dc_smarthost "$OMNI_DEBCONF_EXIM4_DC_SMARTHOST"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_MINIMALDNS:-}" ]; then _omni_exim_set dc_minimaldns "$OMNI_DEBCONF_EXIM4_DC_MINIMALDNS"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_USE_SPLIT_CONFIG:-}" ]; then _omni_exim_set dc_use_split_config "$OMNI_DEBCONF_EXIM4_USE_SPLIT_CONFIG"; fi
if [ -n "${OMNI_DEBCONF_EXIM4_HIDE_MAILNAME:-}" ]; then _omni_exim_set dc_hide_mailname "$OMNI_DEBCONF_EXIM4_HIDE_MAILNAME"; fi
_omni_exim_type=$(sed -n "s/^dc_eximconfig_configtype='\\([^']*\\)'/\\1/p" "$_omni_exim_cc" | head -n 1)
if [ -z "$_omni_exim_type" ]; then
    _omni_exim_set dc_eximconfig_configtype local
    _omni_exim_type=local
fi
_omni_exim_delivery=$(sed -n "s/^dc_localdelivery='\\([^']*\\)'/\\1/p" "$_omni_exim_cc" | head -n 1)
if [ -z "$_omni_exim_delivery" ]; then
    _omni_exim_set dc_localdelivery mail_spool
fi
if [ -n "${OMNI_DEBCONF_EXIM4_MAILNAME:-}" ]; then
    printf '%s\\n' "$OMNI_DEBCONF_EXIM4_MAILNAME" > /etc/mailname || true
fi
if [ ! -e /etc/mailname ]; then
    _omni_exim_mailname=$(hostname --fqdn 2>/dev/null || echo "")
    if [ -z "$_omni_exim_mailname" ] && [ -r /etc/hostname ]; then
        _omni_exim_mailname=$(cat /etc/hostname)
    fi
    case "$_omni_exim_mailname" in
        *.*) printf '%s\\n' "$_omni_exim_mailname" > /etc/mailname || true ;;
    esac
fi
if [ "$_omni_exim_type" = "smarthost" ]; then
    _omni_exim_smarthost=$(sed -n "s/^dc_smarthost='\\([^']*\\)'/\\1/p" "$_omni_exim_cc" | head -n 1)
    if [ -z "$_omni_exim_smarthost" ] && [ -r /etc/mailname ]; then
        _omni_exim_mailname=$(head -n 1 /etc/mailname)
        if [ -n "$_omni_exim_mailname" ]; then
            _omni_exim_set dc_smarthost "mail.$_omni_exim_mailname"
        fi
    fi
fi
if [ ! -e /etc/aliases ]; then
    printf '%s\\n' '# /etc/aliases' 'mailer-daemon: postmaster' 'postmaster: root' 'nobody: root' 'hostmaster: root' 'usenet: root' 'news: root' 'webmaster: root' 'www: root' 'ftp: root' 'abuse: root' 'noc: root' 'security: root' > /etc/aliases || true
fi
if [ -n "${OMNI_DEBCONF_EXIM4_DC_POSTMASTER:-}" ] && [ "$OMNI_DEBCONF_EXIM4_DC_POSTMASTER" != "none" ]; then
    if ! grep -q '^root:[[:space:]]*[[:alnum:]]' /etc/aliases 2>/dev/null; then
        _omni_exim_postmaster=$(printf '%s' "$OMNI_DEBCONF_EXIM4_DC_POSTMASTER" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/[[:space:];][[:space:]]*/,/g')
        if [ -n "$_omni_exim_postmaster" ]; then
            printf 'root: %s\\n' "$_omni_exim_postmaster" >> /etc/aliases || true
        fi
    fi
fi
if [ "$_omni_exim_type" != "none" ] && [ -x /usr/sbin/update-exim4.conf ]; then
    /usr/sbin/update-exim4.conf >/dev/null 2>&1 || true
fi
"""


def _alternatives_install_script(body: str) -> Optional[str]:
    """Port a postinst consisting solely of update-alternatives --install calls.

    Returns a shell script creating the master alternative symlinks directly
    (slave links are ignored), or None if the body does anything else.
    """
    joined = body.replace("\\\n", " ")
    installs: List[Tuple[str, str]] = []
    guard_seen = False
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line in ("set -e", "set -eu"):
            continue
        if "debconf" in line and ("confmodule" in line or line.startswith(".")):
            continue
        # Unwrap the common `if [ "$1" = configure ] ... fi` guard.
        if re.match(r'^if\s+\[\s*"?\$1"?\s*(?:!=|=).*?\]\s*(?:\|\|\s*\[.*\]\s*)?;?\s*then\s*$', line):
            guard_seen = True
            continue
        if line == "fi" and guard_seen:
            continue
        m = re.match(r"update-alternatives\s+--install\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if m:
            installs.append((m.group(1), m.group(3)))
            continue
        return None
    if not installs:
        return None
    lines = ["# Generated by OmniPM: alternatives symlinks (Debian update-alternatives equivalent; slave links ignored)"]
    for link, path in installs:
        lines.append(f"ln -sf {path} {link}")
    return "\n".join(lines) + "\n"


def _alternatives_install_lines(body: str) -> Optional[str]:
    """Extract update-alternatives --install lines from a mixed postinst.

    Partial counterpart to _alternatives_install_script (which requires the
    script to consist solely of alternatives calls): each install becomes a
    direct ``ln -sf`` for the master link (slave links ignored), letting
    combined postinst ports keep alternatives alongside other components.
    """
    installs: List[Tuple[str, str]] = []
    for raw_line in body.replace("\\\n", " ").splitlines():
        line = raw_line.strip()
        m = re.match(
            r"update-alternatives\s+--install\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line
        )
        if not m:
            continue
        link = m.group(1).strip("'\"")
        path = m.group(3).strip("'\"")
        if "$" in link or "$" in path:
            continue
        if (link, path) not in installs:
            installs.append((link, path))
    if not installs:
        return None
    lines = [
        "# Generated by OmniPM: alternatives symlinks (Debian update-alternatives equivalent; slave links ignored)"
    ]
    for link, path in installs:
        lines.append(f"ln -sf {path} {link}")
    return "\n".join(lines) + "\n"


def _alternatives_remove_script(body: str) -> Optional[str]:
    """Port a postrm consisting solely of update-alternatives --remove calls."""
    joined = body.replace("\\\n", " ")
    removes: List[Tuple[str, str]] = []
    guard_seen = False
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line in ("set -e", "set -eu"):
            continue
        if "debconf" in line and ("confmodule" in line or line.startswith(".")):
            continue
        if re.match(r'^if\s+\[\s*"?\$1"?\s*(?:!=|=).*?\]\s*(?:\|\|\s*\[.*\]\s*)?;?\s*then\s*$', line):
            guard_seen = True
            continue
        if line == "fi" and guard_seen:
            continue
        m = re.match(r"update-alternatives\s+--remove\s+(\S+)\s+(\S+)", line)
        if m:
            removes.append((m.group(1), m.group(2)))
            continue
        return None
    if not removes:
        return None
    lines = ["# Generated by OmniPM: remove alternatives symlinks pointing at our binary"]
    for alt_name, target in removes:
        link = f"/usr/bin/{alt_name}"
        lines.append(f'[ "$(readlink {link} 2>/dev/null)" = "{target}" ] && rm -f {link} || true')
    return "\n".join(lines) + "\n"


def _tmpfiles_script(body: str) -> Optional[str]:
    """Port debhelper ``systemd-tmpfiles --create <conf>...`` postinst calls.

    Debian's dh_installtmpfiles snippet creates tmpfiles entries at configure
    time. Arch normally relies on boot-time tmpfiles processing, so emit an
    explicit guarded call to keep the same immediate effect.
    """
    calls: List[List[str]] = []
    joined = body.replace("\\\n", " ")
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if "systemd-tmpfiles" not in line or "--create" not in line:
            continue
        # Drop the DPKG_ROOT prefix option and trailing error suppression.
        line = re.sub(r'\$\{DPKG_ROOT:\+--root="\$DPKG_ROOT"\}\s*', "", line)
        line = re.sub(r"\s*(?:\|\|\s*true|>\s*/dev/null\s*2>&1|2>\s*/dev/null)\s*$", "", line)
        if any(ch in line for ch in ("$", ";", "`", ">", "|", "&")):
            continue
        parts = line.split()
        if not parts or parts[0] != "systemd-tmpfiles" or "--create" not in parts:
            continue
        create_idx = parts.index("--create")
        after = parts[create_idx + 1 :]
        configs = [p for p in after if not p.startswith("-")]
        # Only port calls with explicit tmpfiles configs; bare --create calls
        # would apply every tmpfiles snippet on the system.
        if not configs or any(p.startswith("--prefix") for p in after):
            continue
        args = parts[1:]
        if args not in calls:
            calls.append(args)
    if not calls:
        return None
    lines = [
        "# Generated by OmniPM: apply systemd tmpfiles (Debian systemd-tmpfiles postinst equivalent)",
        "if command -v systemd-tmpfiles >/dev/null 2>&1; then",
    ]
    for args in calls:
        lines.append(f"    systemd-tmpfiles {' '.join(args)} >/dev/null 2>&1 || true")
    lines.append("fi")
    return "\n".join(lines) + "\n"


_SYSTEMD_UNIT_RE = re.compile(r"([A-Za-z0-9_.@-]+\.(?:service|socket|timer|path|target))")


def _systemd_actions_script(body: str) -> Optional[str]:
    """Port systemd restart/enable actions from a Debian postinst body.

    Handles both direct ``systemctl`` calls and debhelper's
    ``deb-systemd-helper``/``deb-systemd-invoke`` snippets, plus sysvinit
    ``invoke-rc.d`` service starts. Units referenced with ``--user`` are
    user units (ported to ``systemctl --global enable`` and never restarted
    from the system postinst, matching Debian behaviour). Only systemd
    actions are ported (other commands in the body are dropped, which the
    generated script states in its header comment).
    """
    if "systemd" not in body and "systemctl" not in body and "invoke-rc.d" not in body:
        return None
    units: List[str] = []
    enable_units: List[str] = []
    restart_units: List[str] = []
    user_units: List[str] = []
    for raw_line in body.replace("\\\n", " ").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        found = [u.strip("'\"") for u in _SYSTEMD_UNIT_RE.findall(line)]
        # invoke-rc.d lines name services without the .service suffix.
        invoke_match = re.search(r"invoke-rc\.d\s+(?:--[A-Za-z0-9-]+\s+)*([A-Za-z0-9_.@-]+)", line)
        invoke_unit: Optional[str] = None
        if invoke_match:
            svc = invoke_match.group(1).strip("'\"")
            if not re.search(r"\.(service|socket|timer|path|target)$", svc):
                svc = svc + ".service"
            invoke_unit = svc
            if svc not in found:
                found.append(svc)
        if not found:
            continue
        is_user_line = "--user" in line
        for unit in found:
            if unit not in units:
                units.append(unit)
            if is_user_line and unit not in user_units:
                user_units.append(unit)
        if ("systemctl" in line or "deb-systemd-helper" in line) and (
            " enable" in line or "--now" in line or "preset" in line
        ):
            for unit in found:
                if unit not in enable_units:
                    enable_units.append(unit)
        if (
            "try-restart" in line
            or " restart" in line
            or "deb-systemd-invoke" in line
            or "deb-systemd-restart" in line
            or " start" in line
            or invoke_unit is not None
        ):
            targets = [invoke_unit] if invoke_unit is not None else found
            for unit in targets:
                if unit and unit not in restart_units:
                    restart_units.append(unit)
    if not units:
        return None
    lines = [
        "# Generated by OmniPM: systemd actions ported from Debian postinst (other commands dropped)",
        "systemctl daemon-reload >/dev/null 2>&1 || true",
    ]
    for unit in enable_units:
        if unit in user_units:
            lines.append(f"systemctl --global enable {unit} >/dev/null 2>&1 || true")
        else:
            lines.append(f"systemctl enable {unit} >/dev/null 2>&1 || true")
    for unit in units:
        if unit in user_units:
            continue  # user units are enabled globally above, never system-restarted
        if unit in restart_units or not enable_units:
            lines.append(f"systemctl try-restart {unit} >/dev/null 2>&1 || true")
    return "\n".join(lines) + "\n"


def _systemd_stop_script(body: str) -> Optional[str]:
    """Port systemd stop actions from a Debian prerm/postrm body.

    Also ports bare ``invoke-rc.d <name> stop`` lines and postrm bodies whose
    only systemd action is ``systemctl daemon-reload`` (other commands in
    such bodies, e.g. purge cleanups, are dropped and stated in the header).
    """
    if "systemd" not in body and "systemctl" not in body and "invoke-rc.d" not in body:
        return None
    units: List[str] = []
    saw_daemon_reload = False
    for raw_line in body.replace("\\\n", " ").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "systemctl" in line and "daemon-reload" in line:
            saw_daemon_reload = True
        if "stop" not in line and "deb-systemd-invoke" not in line:
            continue
        for unit in _SYSTEMD_UNIT_RE.findall(line):
            base = unit.strip("'\"")
            if base not in units:
                units.append(base)
        if "invoke-rc.d" in line:
            try:
                tokens = shlex.split(line)
            except ValueError:
                tokens = []
            if "invoke-rc.d" in tokens:
                idx = tokens.index("invoke-rc.d")
                for tok in tokens[idx + 1 :]:
                    if tok.startswith("-"):
                        continue
                    if re.fullmatch(r"[A-Za-z0-9_.@-]+", tok) and tok != "stop":
                        unit_name = tok if "." in tok else tok + ".service"
                        if unit_name not in units:
                            units.append(unit_name)
                    break
    if not units and not saw_daemon_reload:
        return None
    if units:
        lines = ["# Generated by OmniPM: systemd stop actions ported from Debian prerm/postrm"]
        for unit in units:
            lines.append(f"systemctl stop {unit} >/dev/null 2>&1 || true")
    else:
        lines = [
            "# Generated by OmniPM: systemd daemon-reload ported from Debian prerm/postrm (other commands dropped)"
        ]
    lines.append("systemctl daemon-reload >/dev/null 2>&1 || true")
    return "\n".join(lines) + "\n"


def _parse_group_cmd(tokens: List[str]) -> Optional[List[str]]:
    """Translate a Debian addgroup/groupadd line to guarded Arch groupadd."""
    args = tokens[1:]
    system = False
    gid: Optional[str] = None
    positionals: List[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--system", "-r", "-S"):
            system = True
        elif arg in ("--gid", "-g"):
            i += 1
            if i >= len(args):
                return None
            gid = args[i]
        elif arg in ("--force", "--force-badname", "--quiet", "-q"):
            pass
        elif arg.startswith("-"):
            return None
        else:
            positionals.append(arg)
        i += 1
    if len(positionals) != 1:
        return None
    name = positionals[0]
    cmd = ["groupadd"] + (["-r"] if system else []) + (["--gid", gid] if gid else []) + [name]
    return [f"getent group {name} >/dev/null || {' '.join(cmd)}"]


def _parse_adduser_cmd(tokens: List[str]) -> Optional[List[str]]:
    """Translate a Debian adduser line to guarded Arch useradd/groupadd lines."""
    if len(tokens) < 2:
        return None
    system = False
    create_group = False
    ingroup: Optional[str] = None
    gid: Optional[str] = None
    home: Optional[str] = None
    shell: Optional[str] = None
    uid: Optional[str] = None
    gecos: Optional[str] = None
    no_create_home = False
    disabled_password = False
    disabled_login = False
    force_badname = False
    positionals: List[str] = []
    args = tokens[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        key, eq, inline_val = arg.partition("=")
        val = inline_val if eq else None

        def _next_value() -> Optional[str]:
            nonlocal i
            if val is not None:
                return val
            i += 1
            return args[i] if i < len(args) else None

        if key in ("--system",):
            system = True
        elif key in ("--group",):
            create_group = True
        elif key in ("--no-create-home",):
            no_create_home = True
        elif key in ("--disabled-password",):
            disabled_password = True
        elif key in ("--disabled-login",):
            disabled_login = True
        elif key in ("--force-badname", "--allow-bad-names"):
            force_badname = True
        elif key in ("--quiet", "-q"):
            pass
        elif key in ("--home", "--home-dir"):
            home = _next_value()
            if home is None:
                return None
        elif key in ("--shell",):
            shell = _next_value()
            if shell is None:
                return None
        elif key in ("--uid",):
            uid = _next_value()
            if uid is None:
                return None
        elif key in ("--gid",):
            gid = _next_value()
            if gid is None:
                return None
        elif key in ("--ingroup",):
            ingroup = _next_value()
            if ingroup is None:
                return None
        elif key in ("--gecos", "--comment"):
            gecos = _next_value()
            if gecos is None:
                return None
        elif key in ("--password",):
            if _next_value() is None:
                return None
        elif arg.startswith("-"):
            return None
        else:
            positionals.append(arg)
        i += 1

    if len(positionals) == 2 and not system:
        # adduser <existing-user> <group>: add user to group.
        return [f"usermod -aG {positionals[1]} {positionals[0]}"]
    if len(positionals) != 1 or not system:
        return None
    username = positionals[0]
    lines: List[str] = []
    group_name: Optional[str] = None
    if create_group:
        group_name = username
    elif ingroup:
        group_name = ingroup
    if group_name:
        gcmd = "groupadd -r"
        if create_group and gid:
            gcmd += f" --gid {gid}"
        lines.append(f"getent group {group_name} >/dev/null || {gcmd} {group_name}")
    ucmd = ["useradd", "-r"]
    if no_create_home or home in ("/nonexistent", "/none"):
        ucmd.append("-M")
    if home:
        ucmd += ["-d", home]
    if shell:
        ucmd += ["-s", shell]
    if uid:
        ucmd += ["-u", uid]
    if gecos:
        ucmd += ["-c", gecos]
    if force_badname:
        ucmd.append("--force-badname")
    primary_group = group_name or gid
    if primary_group:
        ucmd += ["-g", primary_group]
    ucmd.append(username)
    lines.append(f"getent passwd {username} >/dev/null || {' '.join(ucmd)}")
    if disabled_password:
        lines.append(f"usermod -p '!' {username}")
    if disabled_login:
        lines.append(f"usermod -L {username}")
    return lines


def _parse_useradd_cmd(tokens: List[str]) -> Optional[List[str]]:
    """Translate a Debian useradd line to guarded Arch useradd lines."""
    system = False
    no_create_home = False
    home: Optional[str] = None
    shell: Optional[str] = None
    uid: Optional[str] = None
    gid: Optional[str] = None
    groups: Optional[str] = None
    gecos: Optional[str] = None
    password: Optional[str] = None
    user_group = False
    disabled_password = False
    disabled_login = False
    force_badname = False
    positionals: List[str] = []
    args = tokens[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        key, eq, inline_val = arg.partition("=")
        val = inline_val if eq else None

        def _next_value() -> Optional[str]:
            nonlocal i
            if val is not None:
                return val
            i += 1
            return args[i] if i < len(args) else None

        if key in ("--system", "-r"):
            system = True
        elif key in ("--create-home", "-m"):
            pass
        elif key in ("--no-create-home", "-M"):
            no_create_home = True
        elif key in ("--disabled-password",):
            disabled_password = True
        elif key in ("--disabled-login",):
            disabled_login = True
        elif key in ("--force-badname",):
            force_badname = True
        elif key in ("--user-group", "-U"):
            user_group = True
        elif key in ("--home-dir", "-d"):
            home = _next_value()
            if home is None:
                return None
        elif key in ("--shell", "-s"):
            shell = _next_value()
            if shell is None:
                return None
        elif key in ("--uid", "-u"):
            uid = _next_value()
            if uid is None:
                return None
        elif key in ("--gid", "-g"):
            gid = _next_value()
            if gid is None:
                return None
        elif key in ("--groups", "-G"):
            groups = _next_value()
            if groups is None:
                return None
        elif key in ("--comment", "-c"):
            gecos = _next_value()
            if gecos is None:
                return None
        elif key in ("--password", "-p"):
            password = _next_value()
            if password is None:
                return None
        elif arg.startswith("-") and arg != "-":
            return None
        else:
            positionals.append(arg)
        i += 1
    if len(positionals) != 1:
        return None
    username = positionals[0]
    lines: List[str] = []
    if user_group:
        lines.append(f"getent group {username} >/dev/null || groupadd {username}")
    ucmd = ["useradd"]
    if system:
        ucmd.append("-r")
    if no_create_home:
        ucmd.append("-M")
    if home:
        ucmd += ["-d", home]
    if shell:
        ucmd += ["-s", shell]
    if uid:
        ucmd += ["-u", uid]
    if gid:
        ucmd += ["-g", gid]
    elif user_group:
        ucmd += ["-g", username]
    if groups:
        ucmd += ["-G", groups]
    if gecos:
        ucmd += ["-c", gecos]
    if password:
        ucmd += ["-p", password]
    if force_badname:
        ucmd.append("--force-badname")
    ucmd.append(username)
    lines.append(f"getent passwd {username} >/dev/null || {' '.join(ucmd)}")
    if disabled_password:
        lines.append(f"usermod -p '!' {username}")
    if disabled_login:
        lines.append(f"usermod -L {username}")
    return lines


def _user_group_script(body: str, *, allow_systemd_lines: bool = False) -> Optional[str]:
    """Port user/group creation lines from a Debian script to Arch equivalents.

    Recognized passthrough commands (mkdir/chmod/chown/chsh/install) are kept
    verbatim with simple shell variables substituted. Any other substantive
    command aborts the port (returns None) so the caller can fall back.
    """
    import shlex as _shlex

    joined = body.replace("\\\n", " ")
    variables: Dict[str, str] = {}
    out_lines: List[str] = []
    saw_user_cmd = False

    def _substitute(token: str) -> str:
        def _repl(m: "re.Match[str]") -> str:
            return variables.get(m.group(1) or m.group(2), m.group(0))

        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, token)

    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line in ("set -e", "set -eu"):
            continue
        assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", line)
        if assign and not line.startswith(("if", "for", "while")) and _is_single_token(line):
            val = assign.group(2).strip().strip('"').strip("'")
            if "$(" not in val:
                # Resolve references to previously assigned variables now
                # (e.g. SNMP_GROUP="$SNMP_USER").
                val = _substitute(val)
                if re.search(r"\$[A-Za-z_]", val):
                    variables.pop(assign.group(1), None)
                else:
                    variables[assign.group(1)] = val
            else:
                variables.pop(assign.group(1), None)
            continue
        if "debconf" in line and ("confmodule" in line or line.startswith(".") or line.startswith("db_")):
            continue
        if line.startswith("db_"):
            continue
        if "dpkg-maintscript-helper" in line:
            continue
        # Guards/case labels whose inner commands we emit unconditionally
        # (getent guards are regenerated around useradd/groupadd lines).
        if (
            re.match(r"^if\s+!?\s*getent\s+(passwd|group)\s+\S+", line)
            or re.match(r"^if\s+!\s*\[\s+-d\s+", line)
            or re.match(r'^if\s+\[\s*"?x?\$[A-Za-z_][A-Za-z0-9_]*"?\s*(?:!=|=)', line)
            or line in ("fi", "esac")
            or line.startswith("case ")
            or re.match(r"^\w+\)$", line)
        ):
            continue
        if allow_systemd_lines and (
            "systemd" in line
            or "systemctl" in line
            or line.startswith("_dh_action=")
            or (line.startswith("if ") and "$1" in line)
        ):
            continue
        try:
            tokens = _shlex.split(line)
        except ValueError:
            return None
        if not tokens:
            continue
        tokens = [_substitute(tok) for tok in tokens]
        if any(re.search(r"\$[A-Za-z_]", tok) for tok in tokens):
            if allow_systemd_lines and saw_user_cmd:
                break
            return None
        cmd = tokens[0]
        # Trailing `|| true` / `|| :` guards are common on adduser lines;
        # strip them for dispatch (passthrough commands keep them verbatim).
        dispatch = tokens[:]
        while len(dispatch) >= 2 and dispatch[-2] == "||" and dispatch[-1] in ("true", ":"):
            dispatch = dispatch[:-2]
        if cmd in ("addgroup", "groupadd"):
            parsed = _parse_group_cmd(dispatch)
            if parsed is None:
                return None
            saw_user_cmd = True
            out_lines.extend(parsed)
        elif cmd == "adduser":
            parsed = _parse_adduser_cmd(dispatch)
            if parsed is None:
                return None
            saw_user_cmd = True
            out_lines.extend(parsed)
        elif cmd == "useradd":
            parsed = _parse_useradd_cmd(dispatch)
            if parsed is None:
                return None
            saw_user_cmd = True
            out_lines.extend(parsed)
        elif cmd in ("mkdir", "chmod", "chown", "chsh", "install"):
            out_lines.append(_shlex.join(tokens))
        elif allow_systemd_lines and saw_user_cmd:
            # Partial port: keep user/group lines collected so far and stop
            # at the first unrecognized command (combined with systemd script).
            break
        else:
            return None
    if not saw_user_cmd or not out_lines:
        return None
    return "\n".join(out_lines) + "\n"


def _ucf_port_script(body: str, *, remove: bool = False) -> Optional[str]:
    """Port ucf config-file installs/purges from a Debian script (partial).

    Extracts ``ucf`` invocations with literal (or simply-assigned variable)
    paths, including simple ``for VAR in WORDS|$LIST; do ucf ... $VAR ...;
    done`` loops (install mode only; purge loops depend on loop-body
    conditions and are skipped): installs become install-if-absent copies
    (Arch has no ucf registry), purges become ``rm -f``. ``ucfr``
    registration lines and other loop-body commands are dropped.
    Invocations with unresolved variables are skipped.
    """
    import shlex as _shlex

    variables: Dict[str, str] = {}
    out_lines: List[str] = []
    loop_var: Optional[str] = None
    loop_items: List[str] = []

    def _subst_with(tok: str, mapping: Dict[str, str]) -> str:
        return re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
            lambda m: mapping.get(m.group(1) or m.group(2), m.group(0)),
            tok,
        )

    def _emit(tokens: List[str]) -> None:
        if not tokens or tokens[0] != "ucf":
            return
        positional: List[str] = []
        purge = False
        bad = False
        i = 1
        value_flags = {"--sum-file"}
        plain_flags = {
            "--three-way",
            "--debconf-ok",
            "--debconf-noninteractive",
            "--force-confnew",
            "--force-confold",
            "--force-confdef",
            "--force-confmiss",
            "--verbose",
            "-v",
            "--yes",
            "-y",
            "--replace-old",
            "--replace-new",
        }
        while i < len(tokens):
            arg = tokens[i]
            if arg == "--purge":
                purge = True
            elif arg in plain_flags:
                pass
            elif arg in value_flags:
                i += 1
                if i >= len(tokens):
                    bad = True
                    break
            elif arg.startswith("-"):
                bad = True
                break
            else:
                positional.append(arg)
            i += 1
        if bad:
            return
        if any(re.search(r"\$[A-Za-z_{]", tok) for tok in positional):
            return
        if remove:
            if purge and positional:
                out_lines.append(f"rm -f {_shlex.quote(positional[-1])}")
        elif not purge and len(positional) >= 2:
            src, dst = positional[-2], positional[-1]
            out_lines.append(f"test -e {_shlex.quote(dst)} || cp {_shlex.quote(src)} {_shlex.quote(dst)}")

    for raw_line in body.replace("\\\n", " ").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", line)
        if assign and not line.startswith(("if", "for", "while")) and _is_single_token(line):
            val = assign.group(2).strip().strip('"').strip("'")
            if "$(" not in val and not re.search(r"\$[A-Za-z_]", val):
                variables[assign.group(1)] = val
            continue
        for_match = re.match(r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+)$", line)
        if for_match and loop_var is None:
            rest = re.split(r";\s*do\b|;\s*$|\s+do\b", for_match.group(2), maxsplit=1)[0]
            items: List[str] = []
            for tok in rest.split():
                m_var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", tok)
                if m_var and m_var.group(1) in variables:
                    items.extend(variables[m_var.group(1)].split())
                else:
                    items.append(_subst_with(tok, variables))
            loop_var = for_match.group(1)
            loop_items = items
            continue
        if loop_var is not None and (
            line == "done" or line.startswith("done ") or line.startswith("done;")
        ):
            loop_var = None
            loop_items = []
            continue
        if not (line.startswith("ucf ") or line.startswith("ucf\t")):
            continue
        try:
            tokens = _shlex.split(line)
        except ValueError:
            continue
        if loop_var is not None:
            if remove:
                continue
            for item in loop_items:
                mapping = dict(variables)
                mapping[loop_var] = item
                _emit([_subst_with(tok, mapping) for tok in tokens])
        else:
            _emit([_subst_with(tok, variables) for tok in tokens])
    if not out_lines:
        return None
    if remove:
        header = "# Generated by OmniPM: ucf purges ported (other commands dropped)"
    else:
        header = "# Generated by OmniPM: ucf config installs ported as install-if-absent (other commands dropped)"
    return "\n".join([header] + out_lines) + "\n"


def _shell_escape_default(value: str) -> str:
    """Escape a debconf default for safe embedding in ${VAR:-...} (Block 6).

    The expansion sits inside double quotes in generated scriptlets, so a
    default containing $(...), backticks, quotes or a closing brace must
    never execute / break out. Backslash-escape the dangerous characters;
    the shell then treats them literally inside the parameter expansion.
    """
    out = []
    for ch in str(value or ""):
        if ch in ('\\', '"', '$', '`'):
            out.append('\\' + ch)
        else:
            out.append(ch)
    return "".join(out)


def _debconf_config_script(body: str, defaults: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Port debconf-generated config installs (mktemp template + ucf) to Arch.

    Recognizes the common shape: a template is copied to a mktemp file,
    optionally edited by debconf-conditional ``sed`` commands, then installed
    via ``ucf``. Conditional edits are ported as environment-guarded edits
    (``OMNI_DEBCONF_<QUESTION>`` with the debconf template default), so the
    generated script replays the Debian defaults while allowing overrides.
    """
    import shlex as _shlex

    defaults = dict(defaults or {})
    joined = body.replace("\\\n", " ")
    mktemp_vars: set[str] = set()
    variables: Dict[str, str] = {}
    # Last plain-literal value assigned to each var; used as the fallback
    # debconf default when a question has no Default: in the templates file.
    literal_vars: Dict[str, str] = {}
    templates: Dict[str, str] = {}
    installs: List[Tuple[str, str]] = []
    # (guard LHS expression, default, op, rhs, [lines]) for ported conditional blocks
    cond_blocks: List[Tuple[str, str, str, str, List[str]]] = []
    cond_stack: List[Optional[Tuple[str, str, str, str, List[str]]]] = []
    unconditional_seds: List[str] = []
    dropped_conditional_edits = False
    pending_question: Optional[str] = None
    debconf_vars: Dict[str, str] = {}

    def _subst(token: str) -> str:
        return re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
            lambda m: variables.get(m.group(1) or m.group(2), m.group(0)),
            token,
        )

    def _env_name(question: str) -> str:
        return "OMNI_DEBCONF_" + re.sub(r"[^A-Za-z0-9]+", "_", question).strip("_").upper()

    dyn_lines: List[str] = []
    dyn_done: set[str] = set()
    dyn_assigned: set[str] = set()

    def _static_question(question_template: str) -> str:
        """Expand a dynamic question template with known component defaults.

        Returns "" when any component question/default is unknown.
        """
        static_q = question_template
        for comp in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", question_template):
            comp_q = debconf_vars.get(comp)
            if not comp_q or "$" in comp_q or comp_q not in defaults:
                return ""
            static_q = static_q.replace("${" + comp + "}", defaults[comp_q])
            static_q = static_q.replace("$" + comp, defaults[comp_q])
        return static_q

    def _note_debconf(var: str, question: str) -> None:
        """Record a debconf-answer variable, seeding its default if known."""
        debconf_vars[var] = question
        lit = literal_vars.get(var)
        if not lit:
            return
        if "$" not in question:
            defaults.setdefault(question, lit)
        else:
            static_q = _static_question(question)
            if static_q:
                defaults.setdefault(static_q, lit)

    def _register_dynamic(var: str, question_template: str) -> None:
        """Register preamble lines for a debconf var with a dynamic question name."""
        if var in dyn_done:
            return
        dyn_done.add(var)
        # Component variables first (their env assignments must precede use).
        for comp in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", question_template):
            comp_q = debconf_vars.get(comp)
            if comp_q and "$" not in comp_q and comp not in dyn_assigned:
                dyn_lines.append(
                    f'{comp}="${{{_env_name(comp_q)}:-{_shell_escape_default(defaults.get(comp_q, ""))}}}"'
                )
                dyn_assigned.add(comp)
        # Build runtime env-var name expression, e.g. OMNI_DEBCONF_FOO_ZONES_${AREA^^}
        expr_parts: List[str] = []
        for segment in re.split(r"(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)", question_template):
            if not segment:
                continue
            var_match = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", segment)
            if var_match:
                expr_parts.append("${" + var_match.group(1) + "^^}")
            else:
                cleaned = re.sub(r"[^A-Za-z0-9]+", "_", segment).strip("_").upper()
                if cleaned:
                    expr_parts.append(cleaned)
        q_var = f"_omni_q_{var.lower()}"
        dyn_lines.append(f'{q_var}="OMNI_DEBCONF_' + "_".join(expr_parts) + '"')
        static_q = _static_question(question_template)
        default = (defaults.get(static_q, "") if static_q else "") or literal_vars.get(var, "")
        dyn_lines.append(f'{var}="${{{"!" + q_var}:-{_shell_escape_default(default)}}}"')

    def _env_subst(text: str) -> str:
        """Replace debconf-answer variables with env-var expansions."""

        def _repl(m: "re.Match[str]") -> str:
            var = m.group(1) or m.group(2)
            question = debconf_vars.get(var)
            if question is None and var == "RET":
                question = pending_question
            if question is None:
                return m.group(0)
            if "$" in question:
                _register_dynamic(var, question)
                return "$" + var
            return "${" + _env_name(question) + ":-" + _shell_escape_default(defaults.get(question, "")) + "}"

        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, text)

    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", line)
        if assign and not line.startswith(("if", "for", "while")) and _is_single_token(line):
            var_name = assign.group(1)
            val = assign.group(2).strip()
            if "mktemp" in val:
                mktemp_vars.add(var_name)
            elif "$(" not in val:
                resolved = _subst(val.strip('"').strip("'"))
                if re.search(r"\$[A-Za-z_]", resolved):
                    variables.pop(var_name, None)
                else:
                    variables[var_name] = resolved
                    if "$" not in resolved and "`" not in resolved:
                        literal_vars[var_name] = resolved
            # VAR="$RET" right after a db_get maps the variable to its question.
            if pending_question and re.search(r"\$\{?RET\}?$", val.strip('"')):
                _note_debconf(var_name, pending_question)
                pending_question = None
            continue
        try:
            tokens = _shlex.split(line)
        except ValueError:
            continue
        if not tokens:
            continue
        # Track debconf question for the next $RET assignment / $RET condition.
        if tokens[0] == "db_get" and len(tokens) >= 2:
            pending_question = tokens[1]
            # Handle compound lines like: db_get q && VAR="$RET"
            for tok in tokens[2:]:
                m_ret = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)=\"?\$\{?RET\}?\"?$', tok)
                if m_ret:
                    _note_debconf(m_ret.group(1), pending_question)
                    pending_question = None
            continue
        # Conditional guards on debconf answers.
        cond_match = re.match(
            r'^if\s+\[\s*"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"?\s*(!=|=)\s*"?([^"\]]+?)"?\s*\]\s*;?\s*then\s*$',
            line,
        )
        if cond_match:
            cond_var, cond_op, cond_rhs = cond_match.group(1), cond_match.group(2), cond_match.group(3).strip()
            question = debconf_vars.get(cond_var)
            if question is None and cond_var == "RET":
                question = pending_question
            if question:
                if "$" in question:
                    _register_dynamic(cond_var, question)
                    cond_stack.append(("$" + cond_var, "", cond_op, cond_rhs, []))
                else:
                    if question in defaults:
                        default = defaults[question]
                    elif cond_rhs == "true":
                        default = "true" if cond_op == "!=" else "false"
                    else:
                        default = ""
                    expr = "${" + _env_name(question) + ":-" + _shell_escape_default(default) + "}"
                    cond_stack.append((expr, default, cond_op, cond_rhs, []))
            else:
                cond_stack.append(None)
            continue
        if line == "fi":
            if cond_stack:
                finished = cond_stack.pop()
                if finished is not None and finished[4]:
                    cond_blocks.append(finished)
            continue
        tokens = [_subst(tok) for tok in tokens]
        positional = [t for t in tokens[1:] if not t.startswith("-")]
        # cp/install <template> "$mktemp_var"
        if tokens[0] in ("cp", "install") and len(positional) >= 2:
            dst_var = positional[-1]
            m_var = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", dst_var)
            if m_var and m_var.group(1) in mktemp_vars:
                templates[m_var.group(1)] = positional[-2]
            continue
        # echo/printf appends to a mktemp var (config line generation).
        if tokens[0] in ("echo", "printf") and any(
            re.search(r"\$\{?" + re.escape(v) + r"\}?(?![A-Za-z0-9_])", tok)
            for tok in tokens
            for v in mktemp_vars
        ) and (">>" in line or re.search(r">\s*\"?\$", line)):
            gen_line = line
            for v in mktemp_vars:
                gen_line = re.sub(r"\$\{" + re.escape(v) + r"\}|\$" + re.escape(v) + r"(?![A-Za-z0-9_])", "$_tmp", gen_line)
            gen_line = _env_subst(gen_line)
            if cond_stack and cond_stack[-1] is not None:
                cond_stack[-1][4].append(gen_line)
            elif cond_stack:
                dropped_conditional_edits = True
            else:
                unconditional_seds.append(gen_line)
            continue
        # sed edits on a mktemp var.
        if tokens[0] == "sed" and any(
            re.search(r"\$\{?" + re.escape(v) + r"\}?(?![A-Za-z0-9_])", tok)
            for tok in tokens
            for v in mktemp_vars
        ):
            sed_line = line
            for v in mktemp_vars:
                sed_line = re.sub(r"\$\{" + re.escape(v) + r"\}|\$" + re.escape(v) + r"(?![A-Za-z0-9_])", "$_tmp", sed_line)
            sed_line = _env_subst(sed_line)
            if cond_stack and cond_stack[-1] is not None:
                cond_stack[-1][4].append(sed_line)
            elif cond_stack:
                dropped_conditional_edits = True
            else:
                unconditional_seds.append(sed_line)
            continue
        if tokens[0] == "ucf":
            pos: List[str] = []
            bad = False
            i = 1
            while i < len(tokens):
                arg = tokens[i]
                if arg == "--sum-file":
                    i += 2
                    continue
                if arg.startswith("-"):
                    if arg in ("--three-way", "--debconf-ok", "--debconf-noninteractive", "--purge"):
                        i += 1
                        continue
                    bad = True
                    break
                pos.append(arg)
                i += 1
            if bad or len(pos) < 2:
                continue
            src_tok, dst = pos[-2], pos[-1]
            m_var = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", src_tok)
            template = None
            if m_var and m_var.group(1) in templates:
                template = templates[m_var.group(1)]
            elif not re.search(r"\$[A-Za-z_]", src_tok):
                template = src_tok
            if template is None or re.search(r"\$[A-Za-z_]", dst):
                continue
            if (template, dst) not in installs:
                installs.append((template, dst))
    if not installs:
        return None

    def _direct_lines() -> List[str]:
        out: List[str] = []
        for template, dst in installs:
            parent = os.path.dirname(dst)
            if parent and parent != "/" and f"mkdir -p {_shlex.quote(parent)}" not in out:
                out.append(f"mkdir -p {_shlex.quote(parent)}")
            out.append(f"test -e {_shlex.quote(dst)} || cp {_shlex.quote(template)} {_shlex.quote(dst)}")
        return out

    # Temp-file flow only when conditional/unconditional edits exist and
    # there is exactly one install target (the common openssh shape).
    if (cond_blocks or unconditional_seds) and len(installs) == 1 and not dropped_conditional_edits:
        template, dst = installs[0]
        lines = [
            "# Generated by OmniPM: debconf config template installed (env-overridable debconf answers)",
        ]
        lines.extend(dyn_lines)
        lines.extend(
            [
                "_tmp=$(mktemp)",
                f"cp {_shlex.quote(template)} \"$_tmp\"",
            ]
        )
        for sed_line in unconditional_seds:
            lines.append(sed_line)
        for expr, _default, op, rhs, sed_lines in cond_blocks:
            lines.append(f'if [ "{expr}" {op} {_shlex.quote(rhs)} ]; then')
            for sed_line in sed_lines:
                lines.append(f"    {sed_line}")
            lines.append("fi")
        parent = os.path.dirname(dst)
        if parent and parent != "/":
            lines.append(f"mkdir -p {_shlex.quote(parent)}")
        lines.append(f"test -e {_shlex.quote(dst)} || cp \"$_tmp\" {_shlex.quote(dst)}")
        lines.append('rm -f "$_tmp"')
        return "\n".join(lines) + "\n"

    out_lines = _direct_lines()
    if dropped_conditional_edits or cond_blocks or unconditional_seds:
        header = "# Generated by OmniPM: debconf config template installed (defaults; conditional edits dropped)"
    else:
        header = "# Generated by OmniPM: debconf config template installed (defaults)"
    return "\n".join([header] + out_lines) + "\n"


def _postgresql_init_script(pkgname: str) -> str:
    """Generated Arch script replacing Debian postgresql-common cluster creation."""
    m_major = re.search(r"-(\d+)$", pkgname or "")
    bindir = f"/usr/lib/postgresql/{m_major.group(1)}/bin" if m_major else "/usr/lib/postgresql/bin"
    return (
        "# Generated by OmniPM: initialize PostgreSQL data directory (Debian pg_createcluster equivalent)\n"
        "if ! getent passwd postgres >/dev/null; then\n"
        "    groupadd -r postgres\n"
        "    useradd -r -g postgres -d /var/lib/postgres -s /bin/bash postgres\n"
        "fi\n"
        "if [ ! -s /var/lib/postgres/data/PG_VERSION ]; then\n"
        "    install -dm700 -o postgres -g postgres /var/lib/postgres/data\n"
        f'    su postgres -s /bin/bash -c "{bindir}/initdb -D /var/lib/postgres/data --locale=C.UTF-8 --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256" >/dev/null 2>&1 || true\n'
        "fi\n"
        "# Upgrade an existing cluster when its catalog version differs from this package's server.\n"
        "if [ -s /var/lib/postgres/data/PG_VERSION ]; then\n"
        "    _omni_cur=$(cat /var/lib/postgres/data/PG_VERSION)\n"
        f"    _omni_new=$({bindir}/postgres --version | sed -n 's/.*PostgreSQL \\([0-9][0-9]*\\).*/\\1/p')\n"
        '    if [ -n "$_omni_new" ] && [ "$_omni_cur" != "$_omni_new" ] && [ -x "/usr/lib/postgresql/$_omni_cur/bin/pg_upgrade" ]; then\n'
        "        systemctl stop postgresql >/dev/null 2>&1 || true\n"
        "        _omni_tmp=$(mktemp -d)\n"
        "        chown postgres:postgres \"$_omni_tmp\" || true\n"
        f"        su postgres -s /bin/bash -c \"{bindir}/initdb -D '$_omni_tmp' --locale=C.UTF-8 --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256\" >/dev/null 2>&1 || true\n"
        f"        su postgres -s /bin/bash -c \"{bindir}/pg_upgrade --old-datadir=/var/lib/postgres/data --new-datadir='$_omni_tmp' --old-bindir=/usr/lib/postgresql/$_omni_cur/bin --new-bindir={bindir}\" >/dev/null 2>&1 || true\n"
        '        if [ -s "$_omni_tmp/PG_VERSION" ]; then\n'
        '            mv /var/lib/postgres/data "/var/lib/postgres/data.bak-$_omni_cur"\n'
        '            mv "$_omni_tmp" /var/lib/postgres/data\n'
        "        fi\n"
        "    fi\n"
        "fi\n"
    )


def _mariadb_init_script(body: str) -> Optional[str]:
    """Port mariadb-install-db invocation(s) from a Debian postinst body."""
    import shlex as _shlex

    joined = body.replace("\\\n", " ")
    variables: Dict[str, str] = {}
    invocations: List[Tuple[List[str], str]] = []
    datadir_default = "/var/lib/mysql"
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", line)
        if assign and not line.startswith(("if", "for", "while")) and _is_single_token(line):
            val = assign.group(2).strip().strip('"').strip("'")
            if "$(" not in val and not re.search(r"\$[A-Za-z_]", val):
                variables[assign.group(1)] = val
            continue
        try:
            tokens = _shlex.split(line)
        except ValueError:
            continue
        if not tokens:
            continue
        idx = 0
        while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
            idx += 1
        if idx < len(tokens) and tokens[idx] in ("bash", "sh"):
            idx += 1
        if idx >= len(tokens):
            continue
        cmd_name = os.path.basename(tokens[idx])
        if cmd_name not in ("mariadb-install-db", "mysql_install_db"):
            continue
        cmd_tokens = tokens[idx:]
        # Cut any trailing pipe (e.g. | $ERR_LOGGER) and redirection tokens
        # (e.g. 2>&1), which are shell syntax, not command arguments.
        if "|" in cmd_tokens:
            cmd_tokens = cmd_tokens[: cmd_tokens.index("|")]
        cleaned: List[str] = []
        skip_next = False
        for tok in cmd_tokens:
            if skip_next:
                skip_next = False
                continue
            if tok in (">", ">>", "2>", "2>>"):
                skip_next = True
                continue
            if re.match(r"^\d*(?:>>?|<&?\d*)$", tok) or tok in ("2>&1", "1>&2"):
                continue
            cleaned.append(tok)
        cmd_tokens = cleaned

        def _subst(tok: str) -> str:
            return re.sub(
                r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                lambda m: variables.get(m.group(1) or m.group(2), m.group(0)),
                tok,
            )

        cmd_tokens = [_subst(tok) for tok in cmd_tokens]
        if any(re.search(r"\$[A-Za-z_]", tok) for tok in cmd_tokens):
            continue
        datadir = variables.get("mysql_datadir") or datadir_default
        for j, tok in enumerate(cmd_tokens):
            if tok.startswith("--datadir="):
                datadir = tok.split("=", 1)[1]
            elif tok == "--datadir" and j + 1 < len(cmd_tokens):
                datadir = cmd_tokens[j + 1]
        invocations.append((cmd_tokens, datadir))
    if not invocations:
        return None
    datadir = invocations[0][1]
    lines = [
        "# Generated by OmniPM: initialize MariaDB data directory (Debian mariadb-install-db port)",
        f"_omni_had_db=0; [ -d {_shlex.quote(datadir + '/mysql')} ] && _omni_had_db=1",
        f"if [ ! -d {_shlex.quote(datadir + '/mysql')} ]; then",
        f"    mkdir -p {_shlex.quote(datadir)}",
    ]
    for cmd_tokens, _dd in invocations:
        lines.append(f"    {_shlex.join(cmd_tokens)}")
    lines.append("fi")
    if "debian.cnf" in body:
        # Modern Debian mariadb-server keeps /etc/mysql/debian.cnf as a
        # root/socket defaults file for --defaults-file tooling.
        lines.extend(
            [
                "# Generated by OmniPM: debian.cnf defaults file (Debian mariadb-server equivalent).",
                "install -dm755 -o root -g root /etc/mysql",
                "if [ ! -e /etc/mysql/debian.cnf ]; then",
                "    cat > /etc/mysql/debian.cnf <<'OMNI_EOF'",
                "# THIS FILE IS OBSOLETE. STOP USING IT IF POSSIBLE.",
                "# This file exists only for backwards compatibility for",
                "# tools that run '--defaults-file=/etc/mysql/debian.cnf'",
                "# and have root level access to the local filesystem.",
                "# With those permissions one can run 'mariadb' directly",
                "# anyway thanks to unix socket authentication and hence",
                "# this file is useless. See package README for more info.",
                "[client]",
                "host     = localhost",
                "user     = root",
                "[mysql_upgrade]",
                "host     = localhost",
                "user     = root",
                "# THIS FILE WILL BE REMOVED IN A FUTURE DEBIAN RELEASE.",
                "OMNI_EOF",
                "fi",
                "chmod 600 /etc/mysql/debian.cnf",
            ]
        )
    lines.extend(
        [
            "# Upgrade an existing data directory (Debian mariadb-upgrade equivalent).",
            'if [ "$_omni_had_db" = 1 ] && [ -f /etc/mysql/debian.cnf ]; then',
            "    mariadb-upgrade --defaults-file=/etc/mysql/debian.cnf >/dev/null 2>&1 || true",
            'elif [ "$_omni_had_db" = 1 ] && command -v mariadb-upgrade >/dev/null 2>&1; then',
            f"    mariadb-upgrade --datadir={_shlex.quote(datadir)} >/dev/null 2>&1 || true",
            "fi",
        ]
    )
    return "\n".join(lines) + "\n"


def _generated_config_script(body: str, defaults: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Port config files generated by heredocs/echo chains in a postinst.

    Handles ``cat > <dst> <<EOF`` heredocs and consecutive ``echo`` lines
    appending to a literal destination. Debconf-answer variables become
    ``OMNI_DEBCONF_*`` env expansions (template defaults), plain shell
    variables assigned literals in the script are substituted. Blocks using
    command substitution or unresolved variables abort the whole port.
    """
    import shlex as _shlex

    defaults = dict(defaults or {})
    joined = body.replace("\\\n", " ")
    variables: Dict[str, str] = {}
    # Last plain-literal value assigned to each var; used as the fallback
    # debconf default when a question has no Default: in the templates file
    # (e.g. tzdata postinst: AREA=Etc / ZONE=UTC before the db_get calls).
    literal_vars: Dict[str, str] = {}
    debconf_vars: Dict[str, str] = {}
    composite_vars: Dict[str, str] = {}
    mktemp_vars: set[str] = set()
    pending_question: Optional[str] = None
    blocks: List[List[str]] = []
    echo_group: List[str] = []
    echo_dst: Optional[str] = None

    def _env_name(question: str) -> str:
        return "OMNI_DEBCONF_" + re.sub(r"[^A-Za-z0-9]+", "_", question).strip("_").upper()

    def _strip_dpkg_root(path: str) -> str:
        return re.sub(r"^\$\{?DPKG_ROOT\}?/", "/", path)

    def _dq(value: str) -> str:
        """Double-quote a value for generated script, keeping $ expansions live."""
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`")
        return '"' + escaped + '"'

    dyn_lines: List[str] = []
    dyn_done: set[str] = set()
    dyn_assigned: set[str] = set()

    def _static_question(question_template: str) -> str:
        """Expand a dynamic question template with known component defaults.

        Returns "" when any component question/default is unknown.
        """
        static_q = question_template
        for comp in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", question_template):
            comp_q = debconf_vars.get(comp)
            if not comp_q or "$" in comp_q or comp_q not in defaults:
                return ""
            static_q = static_q.replace("${" + comp + "}", defaults[comp_q])
            static_q = static_q.replace("$" + comp, defaults[comp_q])
        return static_q

    def _note_debconf(var: str, question: str) -> None:
        """Record a debconf-answer variable, seeding its default if known."""
        debconf_vars[var] = question
        lit = literal_vars.get(var)
        if not lit:
            return
        if "$" not in question:
            defaults.setdefault(question, lit)
        else:
            static_q = _static_question(question)
            if static_q:
                defaults.setdefault(static_q, lit)

    def _register_dynamic(var: str, question_template: str) -> None:
        """Register preamble lines for a debconf var with a dynamic question name."""
        if var in dyn_done:
            return
        dyn_done.add(var)
        # Component variables first (their env assignments must precede use).
        for comp in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", question_template):
            comp_q = debconf_vars.get(comp)
            if comp_q and "$" not in comp_q and comp not in dyn_assigned:
                dyn_lines.append(
                    f'{comp}="${{{_env_name(comp_q)}:-{_shell_escape_default(defaults.get(comp_q, ""))}}}"'
                )
                dyn_assigned.add(comp)
        # Build runtime env-var name expression, e.g. OMNI_DEBCONF_TZDATA_ZONES_${AREA}
        expr_parts: List[str] = []
        for segment in re.split(r"(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)", question_template):
            if not segment:
                continue
            var_match = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", segment)
            if var_match:
                # Uppercase at runtime so the computed env name matches the
                # static naming convention (e.g. ..._ZONES_EUROPE).
                expr_parts.append("${" + var_match.group(1) + "^^}")
            else:
                cleaned = re.sub(r"[^A-Za-z0-9]+", "_", segment).strip("_").upper()
                if cleaned:
                    expr_parts.append(cleaned)
        q_var = f"_omni_q_{var.lower()}"
        dyn_lines.append(f'{q_var}="OMNI_DEBCONF_' + "_".join(expr_parts) + '"')
        # Default via static expansion of the template when possible,
        # falling back to the variable's last literal assignment.
        static_q = _static_question(question_template)
        default = (defaults.get(static_q, "") if static_q else "") or literal_vars.get(var, "")
        dyn_lines.append(f'{var}="${{{"!" + q_var}:-{_shell_escape_default(default)}}}"')

    def _subst_text(text: str, *, keep_composite: bool = False) -> Optional[str]:
        if "$(" in text:
            return None

        def _repl(m: "re.Match[str]") -> str:
            var = m.group(1) or m.group(2)
            question = debconf_vars.get(var)
            if question is None and var == "RET":
                question = pending_question
            if question is not None and "$" in question:
                _register_dynamic(var, question)
                return "$" + var
            if question is not None:
                return "${" + _env_name(question) + ":-" + _shell_escape_default(defaults.get(question, "")) + "}"
            if var in variables:
                return variables[var]
            if keep_composite and var in composite_vars:
                return "$" + var
            return "\x00" + m.group(0)

        out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, text)
        return None if "\x00" in out else out

    def _flush_echo_group() -> None:
        nonlocal echo_group, echo_dst
        if echo_group and echo_dst:
            block = [f"test -e {_shlex.quote(echo_dst)} || {{"]
            for idx, echo_line in enumerate(echo_group):
                op = ">" if idx == 0 else ">>"
                block.append(f"    {echo_line} {op} {_shlex.quote(echo_dst)}")
            block.append("}")
            blocks.append(block)
        echo_group = []
        echo_dst = None

    lines = joined.splitlines()
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        i += 1
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", line)
        if assign and not line.startswith(("if", "for", "while")) and _is_single_token(line):
            var_name = assign.group(1)
            val = assign.group(2).strip()
            if "mktemp" in val:
                mktemp_vars.add(var_name)
            elif "$(" not in val:
                raw_val = val.strip('"').strip("'")
                resolved = _subst_text(raw_val)
                if resolved is not None:
                    variables[var_name] = resolved
                    composite_vars.pop(var_name, None)
                    if "$" not in resolved and "`" not in resolved:
                        literal_vars[var_name] = resolved
                else:
                    kept = _subst_text(raw_val, keep_composite=True)
                    if kept is not None and re.search(r"\$[A-Za-z_]", kept):
                        # Composite assignment referencing debconf/composite vars:
                        # emit it as a preamble assignment in the generated script.
                        composite_vars[var_name] = kept
                        variables.pop(var_name, None)
                    else:
                        variables.pop(var_name, None)
                        composite_vars.pop(var_name, None)
            if pending_question and re.search(r"\$\{?RET\}?$", val.strip('"')):
                _note_debconf(var_name, pending_question)
                pending_question = None
            continue
        try:
            tokens = _shlex.split(line)
        except ValueError:
            continue
        if not tokens:
            continue
        if tokens[0] == "db_get" and len(tokens) >= 2:
            pending_question = tokens[1]
            # Handle compound lines like: db_get q && VAR="$RET"
            for tok in tokens[2:]:
                m_ret = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)=\"?\$\{?RET\}?\"?$', tok)
                if m_ret:
                    _note_debconf(m_ret.group(1), pending_question)
                    pending_question = None
            continue
        # Heredoc config generation: cat > <dst> <<EOF
        heredoc_match = re.match(
            r"^cat\b[^>]*>\s*(\"?[^\s\"]+\"?)\s*<<-?\s*'?([A-Za-z_][A-Za-z0-9_]*)'?\s*$", line
        )
        if heredoc_match:
            _flush_echo_group()
            dst_raw = heredoc_match.group(1).strip('"').strip("'")
            delim = heredoc_match.group(2)
            quoted_heredoc = ("<<'" in line) or ('<<"' in line)
            content_lines: List[str] = []
            while i < len(lines):
                content_line = lines[i]
                i += 1
                if content_line.strip() == delim:
                    break
                content_lines.append(content_line)
            else:
                return None  # unterminated heredoc
            dst_var_match = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", dst_raw)
            if dst_var_match and dst_var_match.group(1) in mktemp_vars:
                continue  # owned by the debconf template port
            dst_raw = _strip_dpkg_root(dst_raw)
            dst = _subst_text(dst_raw)
            if dst is None or not dst.startswith("/"):
                continue
            processed: List[str] = []
            failed = False
            for content_line in content_lines:
                if quoted_heredoc:
                    processed.append(content_line)
                else:
                    substituted = _subst_text(content_line, keep_composite=True)
                    if substituted is None:
                        failed = True
                        break
                    processed.append(substituted)
            if failed:
                return None
            block = []
            parent = os.path.dirname(dst)
            if parent and parent != "/":
                block.append(f"mkdir -p {_shlex.quote(parent)}")
            block.append(f"test -e {_shlex.quote(dst)} || cat > {_shlex.quote(dst)} <<'OMNI_EOF'")
            block.extend(processed)
            block.append("OMNI_EOF")
            blocks.append(block)
            continue
        # Temp-symlink rename pattern: ln -nsf <src> <tmp> && mv -f <tmp> <dst>
        # (e.g. tzdata's /etc/localtime handling). Ported as an
        # install-if-absent block so a converted package never clobbers an
        # existing host configuration file/symlink.
        if tokens[0] == "ln":
            _flush_echo_group()
            try:
                and_idx = tokens.index("&&")
            except ValueError:
                and_idx = len(tokens)
            ln_tokens = tokens[1:and_idx]
            tail_tokens = tokens[and_idx + 1 :] if and_idx < len(tokens) else []
            ln_flags = "".join(t.lstrip("-") for t in ln_tokens if t.startswith("-"))
            ln_args = [t for t in ln_tokens if not t.startswith("-")]
            if (
                "s" in ln_flags
                and "f" in ln_flags
                and len(ln_args) == 2
                and tail_tokens
                and tail_tokens[0] == "mv"
            ):
                mv_args = [t for t in tail_tokens[1:] if not t.startswith("-")]
                src_raw = _strip_dpkg_root(ln_args[0])
                tmp_raw = _strip_dpkg_root(ln_args[1])
                mv_src_raw = _strip_dpkg_root(mv_args[0]) if mv_args else ""
                mv_dst_raw = _strip_dpkg_root(mv_args[1]) if len(mv_args) == 2 else ""
                if len(mv_args) == 2 and mv_src_raw == tmp_raw:
                    src = _subst_text(src_raw, keep_composite=True)
                    tmp = _subst_text(tmp_raw, keep_composite=True)
                    final = _subst_text(mv_dst_raw, keep_composite=True)
                    if (
                        src is not None
                        and tmp is not None
                        and final is not None
                        and tmp.startswith("/")
                        and final.startswith("/")
                        and "`" not in src
                        and "`" not in tmp
                        and "`" not in final
                    ):
                        block = [
                            f"if [ ! -e {_dq(final)} ] && [ ! -L {_dq(final)} ]; then"
                        ]
                        parent = os.path.dirname(tmp)
                        if parent and parent != "/":
                            block.append(f"    mkdir -p {_dq(parent)}")
                        block.append(f"    ln -nsf {_dq(src)} {_dq(tmp)}")
                        block.append(f"    mv -f {_dq(tmp)} {_dq(final)}")
                        block.append("fi")
                        blocks.append(block)
            elif "s" in ln_flags and len(ln_args) == 2 and not tail_tokens:
                # Standalone symlink creation (e.g. bash's /bin/sh link):
                # ported install-if-absent so existing links/files survive.
                src = _subst_text(_strip_dpkg_root(ln_args[0]), keep_composite=True)
                dst = _subst_text(_strip_dpkg_root(ln_args[1]), keep_composite=True)
                if (
                    src is not None
                    and dst is not None
                    and dst.startswith("/")
                    and "`" not in src
                    and "`" not in dst
                ):
                    parent = os.path.dirname(dst)
                    if parent and parent != "/":
                        blocks.append([f"mkdir -p {_dq(parent)}"])
                    blocks.append([f"test -e {_dq(dst)} || ln -sf {_dq(src)} {_dq(dst)}"])
            continue
        # touch/chown/chmod/mkdir lines on resolvable paths (e.g. fail2ban
        # log-file creation): pass through with variables substituted.
        if tokens[0] in ("touch", "chown", "chmod", "mkdir"):
            _flush_echo_group()
            substituted = _subst_text(line, keep_composite=True)
            if substituted is not None and not re.search(r"\$[A-Za-z_]", substituted):
                blocks.append([substituted])
            continue
        # Echo chains building a config file.
        echo_match = re.match(r"^(echo|printf)\s+(.+?)\s*(>>?)\s*(\S+)\s*$", line)
        if echo_match:
            echo_dst_raw = echo_match.group(4).strip('"').strip("'")
            dst_var_match = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", echo_dst_raw)
            if dst_var_match and dst_var_match.group(1) in mktemp_vars:
                continue  # owned by the debconf template port
            dst = _subst_text(_strip_dpkg_root(echo_dst_raw))
            if dst is None or not dst.startswith("/"):
                _flush_echo_group()
                continue
            content = _subst_text(echo_match.group(2), keep_composite=True)
            if content is None:
                _flush_echo_group()
                return None
            if echo_dst is not None and echo_dst != dst:
                _flush_echo_group()
            echo_dst = dst
            echo_group.append(f"{echo_match.group(1)} {content}")
            continue
        _flush_echo_group()
    _flush_echo_group()
    if not blocks:
        return None
    header = "# Generated by OmniPM: generated config files ported from Debian postinst (other commands dropped)"
    flat: List[str] = [header]
    flat.extend(dyn_lines)
    for var_name, template in composite_vars.items():
        flat.append(f'{var_name}="{template}"')
    for block in blocks:
        flat.extend(block)
    return "\n".join(flat) + "\n"


def _mv_conffile_script(body: str) -> Optional[str]:
    """Port dpkg-maintscript-helper mv_conffile lines to guarded moves.

    Each ``mv_conffile <old> <new> <ver> -- ...`` becomes
    ``if [ -e <old> ] && [ ! -e <new> ]; then mv <old> <new>; fi``.
    ``rm_conffile`` lines are dropped (they need dpkg md5 checks that have
    no Arch equivalent); the header notes this when present.
    """
    moves: List[Tuple[str, str]] = []
    dropped_rm = False
    for raw_line in body.replace("\\\n", " ").splitlines():
        line = raw_line.strip()
        if "dpkg-maintscript-helper" not in line:
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if len(tokens) < 5 or tokens[0] != "dpkg-maintscript-helper":
            continue
        if tokens[1] == "mv_conffile":
            old, new = tokens[2], tokens[3]
            if (
                old.startswith("/")
                and new.startswith("/")
                and "$" not in old
                and "$" not in new
                and old != new
                and (old, new) not in moves
            ):
                moves.append((old, new))
        elif tokens[1] == "rm_conffile":
            dropped_rm = True
    if not moves:
        return None
    note = "; rm_conffile lines dropped (need dpkg md5 checks)" if dropped_rm else ""
    lines = [
        f"# Generated by OmniPM: moved conffiles (Debian dpkg-maintscript-helper mv_conffile equivalent{note})"
    ]
    for old, new in moves:
        lines.append(
            f"if [ -e {shlex.quote(old)} ] && [ ! -e {shlex.quote(new)} ]; then mv {shlex.quote(old)} {shlex.quote(new)}; fi"
        )
    return "\n".join(lines) + "\n"


def _apache2_defaults_script(body: str) -> Optional[str]:
    """Port Debian apache2 postinst default module/conf/site enabling.

    The Debian postinst enables defaults only on fresh installs, using the
    payload's a2enmod/a2enconf/a2ensite tools. The generated script enables
    missing items only (idempotent on upgrade), preferring the payload
    tools and falling back to direct symlinks. Deferred actions requested
    by other packages are not ported.
    """
    if "a2enmod" not in body and "a2enconf" not in body and "a2ensite" not in body:
        return None
    joined = body.replace("\\\n", " ")
    name_re = r"[A-Za-z0-9_.+-]+"

    def _loop_items(var: str) -> List[str]:
        items: List[str] = []
        for m in re.finditer(rf"for\s+{var}\s+in\s+([^;]+?)(?:;|\bdo\b)", joined):
            for tok in m.group(1).split():
                if re.fullmatch(name_re, tok) and tok not in items:
                    items.append(tok)
        return items

    def _direct(tool: str) -> List[str]:
        items: List[str] = []
        for m in re.finditer(rf"\b{tool}\s+(?:-\w+\s+)*([A-Za-z0-9_][A-Za-z0-9_.+-]*)", joined):
            if m.group(1) not in items and not m.group(1).startswith("-"):
                items.append(m.group(1))
        return items

    modules = _loop_items("module")
    for _item in _direct("a2enmod"):
        if _item not in modules:
            modules.append(_item)
    mpms = [m for m in modules if m.startswith("mpm_")]
    modules = [m for m in modules if not m.startswith("mpm_")]
    confs = _loop_items("conf")
    for _item in _direct("a2enconf"):
        if _item not in confs:
            confs.append(_item)
    sites = [(s[:-5] if s.endswith(".conf") else s) for s in _direct("a2ensite")]
    has_index_copy = "default-site/index.html" in body
    has_logs = "/var/log/apache2/error.log" in body
    if not modules and not mpms and not confs and not sites and not has_index_copy and not has_logs:
        return None

    note = "; deferred actions from other packages dropped" if "deferred_actions" in body else ""
    lines: List[str] = [
        f"# Generated by OmniPM: enable Apache2 defaults (Debian apache2 postinst equivalent{note})"
    ]
    for mpm in mpms:
        lines.extend(
            [
                'if [ -z "$(ls /etc/apache2/mods-enabled/mpm_*.load 2>/dev/null)" ]; then',
                "    if [ -x /usr/sbin/a2enmod ]; then",
                f"        /usr/sbin/a2enmod -m -q {mpm} >/dev/null 2>&1 || true",
                f"    elif [ -e /etc/apache2/mods-available/{mpm}.load ]; then",
                f"        ln -s ../mods-available/{mpm}.load /etc/apache2/mods-enabled/{mpm}.load || true",
                "    fi",
                "fi",
            ]
        )
    if modules:
        lines.append(f"for _omni_mod in {' '.join(modules)}; do")
        lines.extend(
            [
                '    if [ ! -e "/etc/apache2/mods-enabled/$_omni_mod.load" ] && [ ! -L "/etc/apache2/mods-enabled/$_omni_mod.load" ]; then',
                "        if [ -x /usr/sbin/a2enmod ]; then",
                '            /usr/sbin/a2enmod -m -q "$_omni_mod" >/dev/null 2>&1 || true',
                '        elif [ -e "/etc/apache2/mods-available/$_omni_mod.load" ]; then',
                '            ln -s "../mods-available/$_omni_mod.load" "/etc/apache2/mods-enabled/$_omni_mod.load" || true',
                '            if [ -e "/etc/apache2/mods-available/$_omni_mod.conf" ]; then',
                '                ln -s "../mods-available/$_omni_mod.conf" "/etc/apache2/mods-enabled/$_omni_mod.conf" || true',
                "            fi",
                "        fi",
                "    fi",
                "done",
            ]
        )
    if confs:
        lines.append(f"for _omni_conf in {' '.join(confs)}; do")
        lines.extend(
            [
                '    if [ ! -e "/etc/apache2/conf-enabled/$_omni_conf.conf" ] && [ ! -L "/etc/apache2/conf-enabled/$_omni_conf.conf" ]; then',
                "        if [ -x /usr/sbin/a2enconf ]; then",
                '            /usr/sbin/a2enconf -m -q "$_omni_conf" >/dev/null 2>&1 || true',
                '        elif [ -e "/etc/apache2/conf-available/$_omni_conf.conf" ]; then',
                '            ln -s "../conf-available/$_omni_conf.conf" "/etc/apache2/conf-enabled/$_omni_conf.conf" || true',
                "        fi",
                "    fi",
                "done",
            ]
        )
    for site in sites:
        lines.extend(
            [
                f'if [ ! -e /etc/apache2/sites-enabled/{site}.conf ] && [ ! -L /etc/apache2/sites-enabled/{site}.conf ]; then',
                "    if [ -x /usr/sbin/a2ensite ]; then",
                f"        /usr/sbin/a2ensite -q {site} >/dev/null 2>&1 || true",
                f"    elif [ -e /etc/apache2/sites-available/{site}.conf ]; then",
                f"        ln -s ../sites-available/{site}.conf /etc/apache2/sites-enabled/{site}.conf || true",
                "    fi",
                "fi",
            ]
        )
    if has_index_copy:
        lines.extend(
            [
                "if [ ! -e /var/www/html/index.html ] && [ -e /usr/share/apache2/default-site/index.html ]; then",
                "    mkdir -p /var/www/html || true",
                "    cp /usr/share/apache2/default-site/index.html /var/www/html/index.html || true",
                "fi",
            ]
        )
    if has_logs:
        lines.extend(
            [
                "mkdir -p /var/log/apache2 || true",
                "touch /var/log/apache2/error.log /var/log/apache2/access.log /var/log/apache2/other_vhosts_access.log || true",
                "chown root:adm /var/log/apache2/error.log /var/log/apache2/access.log /var/log/apache2/other_vhosts_access.log >/dev/null 2>&1 || true",
                "chmod 0640 /var/log/apache2/error.log /var/log/apache2/access.log /var/log/apache2/other_vhosts_access.log || true",
            ]
        )
    return "\n".join(lines) + "\n"


def _translate_maintainer_scripts(
    control_dir: str, pkgname: str = ""
) -> Tuple[Optional[str], List[str], List[str], List[str]]:
    """Return (.INSTALL text or None, kept, skipped, trivial) script names."""
    kept: Dict[str, str] = {}
    skipped: List[str] = []
    trivial: List[str] = []
    extra_post_remove: Optional[str] = None
    # Remove-only prerm bodies (e.g. sudo's locked-root guard): emitted as
    # pre_remove only, never pre_upgrade.
    extra_pre_remove: Optional[str] = None
    debconf_markers = ("debconf", "ucf", "update-alternatives", "dpkg-", "deb-systemd", "/usr/share/debconf")

    # Debconf template defaults (question -> default answer), if present.
    debconf_defaults: Dict[str, str] = {}
    templates_path = os.path.join(control_dir, "templates")
    if os.path.exists(templates_path):
        try:
            with open(templates_path, "r", encoding="utf-8", errors="ignore") as fh:
                current_template: Optional[str] = None
                for tline in fh.read().splitlines():
                    if tline.startswith("Template:"):
                        current_template = tline.split(":", 1)[1].strip()
                    elif tline.startswith("Default:") and current_template:
                        debconf_defaults.setdefault(
                            current_template,
                            tline.split(":", 1)[1].strip() or "true",
                        )
        except Exception:
            debconf_defaults = {}

    for name in ("preinst", "postinst", "prerm", "postrm"):
        path = os.path.join(control_dir, name)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            body = fh.read()
        if _script_body_is_trivial(body):
            trivial.append(name)
            continue
        if name in ("postinst", "postrm") and "update-ca-certificates" in body:
            kept[name] = ("# dropped: unrecognised remainder of " + name + " after update-ca-certificates port\n" + _CA_CERTIFICATES_SCRIPT)
            continue
        if name == "postinst" and "locales_to_be_generated" in body and "locale.gen" in body:
            kept[name] = ("# dropped: unrecognised remainder of " + name + " after locales port\n" + _LOCALES_SCRIPT)
            continue
        if name == "postinst" and "configure_version" in body and "maintscripts-functions" in body:
            kept[name] = ("# dropped: unrecognised remainder of " + name + " after postgresql port\n" + _postgresql_init_script(pkgname))
            continue
        if name == "postinst":
            alt_script = _alternatives_install_script(body)
            if alt_script is not None:
                kept[name] = alt_script
                continue
        if name == "postrm":
            alt_remove = _alternatives_remove_script(body)
            if alt_remove is not None:
                kept[name] = alt_remove
                continue
        if name == "prerm":
            # Debian prerm alternatives removal maps to Arch post_remove only
            # (running it in pre_upgrade would break upgraded links).
            alt_remove = _alternatives_remove_script(body)
            if alt_remove is not None:
                extra_post_remove = alt_remove
                continue
        if name == "postinst":
            ug_script = _user_group_script(body, allow_systemd_lines=True)
            debconf_script = _debconf_config_script(body, defaults=debconf_defaults)
            mariadb_script = _mariadb_init_script(body)
            generated_script = _generated_config_script(body, defaults=debconf_defaults)
            postfix_script = (
                _POSTFIX_SCRIPT
                if "main_mailer_type" in body and "postconf" in body
                else None
            )
            apache_script = _apache2_defaults_script(body)
            alternatives_script = _alternatives_install_lines(body)
            sslcert_script = (
                _SSLCERT_SCRIPT
                if "make-ssl-cert" in body and "generate-default-snakeoil" in body
                else None
            )
            exim_script = (
                _EXIM4_SCRIPT
                if "dc_eximconfig_configtype" in body and "update-exim4.conf" in body
                else None
            )
            dovecot_script = (
                _DOVECOT_SCRIPT
                if "/etc/dovecot/private" in body and "snakeoil" in body
                else None
            )
            ufw_script = (
                _UFW_SCRIPT
                if "ufw/enable" in body and "allow_known_ports" in body
                else None
            )
            cryptsetup_script = (
                _CRYPTSETUP_SCRIPT
                if "cryptdisks_start" in body and "crypttab_foreach_entry" in body
                else None
            )
            ucf_script = _ucf_port_script(body)
            systemd_script = _systemd_actions_script(body)
            tmpfiles_script = _tmpfiles_script(body)
            combined = "".join(
                p
                for p in (
                    ug_script,
                    mariadb_script,
                    debconf_script,
                    generated_script,
                    postfix_script,
                    apache_script,
                    alternatives_script,
                    sslcert_script,
                    exim_script,
                    dovecot_script,
                    ufw_script,
                    cryptsetup_script,
                    ucf_script,
                    systemd_script,
                    tmpfiles_script,
                )
                if p
            )
            if combined:
                kept[name] = "# dropped: unrecognised remainder of " + name + " (fragment ports only; other postinst actions not ported)\n" + combined
                continue
        if name == "preinst":
            mv_script = _mv_conffile_script(body)
            ug_script = _user_group_script(body)
            stop_script = _systemd_stop_script(body)
            combined_pre = "".join(p for p in (mv_script, ug_script, stop_script) if p)
            if combined_pre:
                kept[name] = "# dropped: unrecognised remainder of " + name + " (fragment ports only)\n" + combined_pre
                continue
        if name in ("prerm", "postrm"):
            stop_script = _systemd_stop_script(body)
            if (
                name == "prerm"
                and "/run/systemd/system" in body
                and "active init" in body
                and "exit 1" in body
            ):
                extra_pre_remove = (
                    (extra_pre_remove or "") + _ACTIVE_INIT_REMOVE_GUARD_SCRIPT + (stop_script or "")
                )
                continue
            if name == "prerm" and "rtkitctl" in body and "--exit" in body:
                extra_pre_remove = (
                    (extra_pre_remove or "") + _RTKIT_PRERM_SCRIPT + (stop_script or "")
                )
                continue
            if (
                name == "prerm"
                and "prerm_active_mappings" in body
                and "dmsetup table" in body
            ):
                extra_pre_remove = _CRYPTSETUP_PRERM_SCRIPT + (stop_script or "")
                continue
            if (
                name == "prerm"
                and "check_password" in body
                and "SUDO_FORCE_REMOVE" in body
                and "getent shadow root" in body
            ):
                extra_pre_remove = _SUDO_REMOVE_GUARD_SCRIPT + (stop_script or "")
                continue
            if name == "postrm":
                cryptsetup_postrm_script = (
                    _CRYPTSETUP_POSTRM_SCRIPT if "cryptdisks_start" in body else None
                )
                ucf_remove = _ucf_port_script(body, remove=True)
                combined_remove = (
                    (stop_script or "")
                    + (cryptsetup_postrm_script or "")
                    + (ucf_remove or "")
                )
                if combined_remove:
                    kept[name] = combined_remove
                    continue
            elif stop_script is not None:
                kept[name] = stop_script
                continue
        if name == "postrm" and "remove_dangling_symlinks" in body:
            kept[name] = _CA_CERTIFICATES_REMOVE_SCRIPT
            continue
        if any(marker in body for marker in debconf_markers) or re.search(
            r"\$1[^\n]*(configure|remove|purge|upgrade|abort)", body
        ):
            skipped.append(name)
            continue
        kept[name] = _strip_shebang(body)

    if not kept and not extra_post_remove and not extra_pre_remove:
        return None, [], skipped, trivial

    def fn(fname: str, *bodies: str) -> str:
        chunks = [f"{fname}() {{"]
        heredoc_delim: Optional[str] = None
        for b in bodies:
            for line in b.splitlines():
                if heredoc_delim is not None:
                    # Heredoc content and its terminator must stay verbatim:
                    # indenting the terminator would prevent it from ending
                    # the heredoc.
                    chunks.append(line)
                    if line.strip() == heredoc_delim:
                        heredoc_delim = None
                    continue
                chunks.append(f"    {line}" if line.strip() else "")
                if "$((" not in line:
                    m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]{1,})['\"]?", line)
                    if m:
                        heredoc_delim = m.group(1)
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
    pre_remove_bodies: List[str] = []
    if "prerm" in kept:
        pre_remove_bodies.append(kept["prerm"])
    if extra_pre_remove:
        pre_remove_bodies.append(extra_pre_remove)
    if pre_remove_bodies:
        parts.append(fn("pre_remove", *pre_remove_bodies))
    post_remove_bodies: List[str] = []
    if "postrm" in kept:
        post_remove_bodies.append(kept["postrm"])
    if extra_post_remove:
        post_remove_bodies.append(extra_post_remove)
    if post_remove_bodies:
        parts.append(fn("post_remove", *post_remove_bodies))

    text = "\n".join(parts).strip() + "\n"
    if not _bash_syntax_ok(text):
        # Block 6: never ship an unparseable root scriptlet. Surface as
        # skipped (caller notes it) rather than a broken .INSTALL.
        skipped.append("postinst-syntax")
        return None, [], skipped, trivial
    kept_names = set(kept.keys())
    if extra_post_remove or extra_pre_remove:
        kept_names.add("prerm")
    return text, sorted(kept_names), skipped, trivial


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


_MULTIARCH_LIB_DIR_RE = re.compile(r"^[a-z0-9_]+-linux-gnu[a-z0-9_]*$")


_BIN_PATH_PREFIXES = (
    "bin/",
    "sbin/",
    "usr/bin/",
    "usr/sbin/",
    "usr/local/bin/",
    "usr/local/sbin/",
)


def _ensure_exec_permissions(pkgroot: str) -> None:
    """Give executable payload files (ELF or #! scripts) an execute bit."""
    for cur, dirs, files in os.walk(pkgroot):
        dirs.sort()
        for fname in sorted(files):
            full = os.path.join(cur, fname)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, pkgroot).replace(os.sep, "/")
            if not rel.startswith(_BIN_PATH_PREFIXES):
                continue
            try:
                mode = stat.S_IMODE(os.stat(full).st_mode)
                if mode & 0o111:
                    continue
                with open(full, "rb") as fh:
                    head = fh.read(4)
            except OSError:
                continue
            if head[:4] == b"\x7fELF" or head[:2] == b"#!":
                try:
                    os.chmod(full, mode | 0o111)
                except OSError:
                    pass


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
    # Debian multiarch library directories (usr/lib/x86_64-linux-gnu, ...) are
    # not on the dynamic loader path of non-Debian hosts such as Arch or
    # OmniOS. Flatten them into usr/lib so the converted package's libraries
    # are actually found (otherwise e.g. upowerd cannot load libupower-glib).
    libdir = os.path.join(pkgroot, "usr", "lib")
    if os.path.isdir(libdir) and not os.path.islink(libdir):
        for entry in sorted(os.listdir(libdir)):
            if not _MULTIARCH_LIB_DIR_RE.match(entry):
                continue
            src = os.path.join(libdir, entry)
            if not os.path.isdir(src) or os.path.islink(src):
                continue
            _merge_move(src, libdir)
            try:
                os.rmdir(src)
            except OSError:
                shutil.rmtree(src, ignore_errors=True)
            notes.append(f"usrmerge: merged /usr/lib/{entry} -> usr/lib")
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


# Expected SHA256 values registered by find_* lookups, keyed by download URL.
_EXPECTED_SHA256: Dict[str, str] = {}
# Block 6: provenance of each pinned digest. "signed" = digest came from a
# cryptographically verified index (Debian InRelease); "tls-index" = digest
# came from an unsigned index over TLS only (Fedora/Arch/CachyOS/Void).
_INDEX_TRUST: Dict[str, str] = {}
_LAST_DOWNLOAD_TRUST: Dict[str, str] = {"label": ""}
_DEBIAN_INDEX_VERIFIED: Dict[tuple, bool] = {}


def index_trust_label(url: str) -> str:
    return _INDEX_TRUST.get(url or "", "unknown")


def download_trust_label(url: str) -> str:
    """Human-readable authenticity label for a by-name download."""
    if url in _EXPECTED_SHA256:
        if _INDEX_TRUST.get(url) == "signed":
            return "signed-index"
        return "tls-only-index (unsigned index; digest guards corruption, not a compromised mirror)"
    return "unverified (no digest)"



def _verify_sha256(path: str, expected: Optional[str], label: Optional[str] = None) -> None:
    """Verify a downloaded file against an expected SHA256 hex digest."""
    if not expected:
        raise RuntimeError(
            f"No SHA256 digest available for {label or os.path.basename(path)}; "
            "refusing to use an unverified download."
        )
    actual = _sha256_file(path)
    if actual.lower() != expected.strip().lower():
        try:
            os.remove(path)
        except OSError:
            pass
        raise RuntimeError(
            f"Checksum mismatch for {label or os.path.basename(path)}: "
            f"expected SHA256 {expected.strip()}, got {actual}. Download rejected."
        )


def _require_https_url(url: str) -> str:
    """Reject plain http:// URLs (downloads must use https://)."""
    u = (url or "").strip()
    if u.lower().startswith("http://"):
        raise ValueError(f"Refusing insecure http:// URL: {u}")
    if u and not u.lower().startswith("https://"):
        raise ValueError(f"Unsupported URL scheme: {u}")
    return u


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



def _debian_verify_packages_index(suite: str, arch: str, packages_gz_path: str) -> None:
    """Verify Packages.gz against the signed Debian Release file.

    Fetches dists/<suite>/InRelease, verifies its detached signature with
    gpgv against the host apt keyrings (/usr/share/keyrings + trusted.gpg.d),
    then checks the SHA256 listed for main/binary-<arch>/Packages.gz matches
    the downloaded file. Fail-closed when gpgv exists and InRelease is
    fetchable; if verification cannot even be attempted (no gpgv / no
    keyrings / InRelease unreachable), warns and proceeds on TLS + the
    in-index per-package SHA256 (existing behaviour). Cached indexes older
    than this check existed are unverified by definition - the 24h cache is
    refreshed through this path on next fetch.
    """
    import shutil as _sh
    gpgv = _sh.which("gpgv")
    keyrings = [
        d for d in ("/usr/share/keyrings", "/etc/apt/trusted.gpg.d")
        if os.path.isdir(d)
    ]
    kr_files = []
    for d in keyrings:
        try:
            kr_files += [os.path.join(d, f) for f in os.listdir(d) if f.endswith((".gpg", ".asc"))]
        except OSError:
            pass
    _allow_unverified = os.environ.get("OMNI_ALLOW_UNVERIFIED_DEBIAN_INDEX", "").strip().lower() in ("1", "true", "yes")
    if not gpgv or not kr_files:
        if _allow_unverified:
            print(
                "[omni] Warning: OMNI_ALLOW_UNVERIFIED_DEBIAN_INDEX set; "
                "trusting Debian index over TLS without signature verification.",
                file=sys.stderr,
            )
            _DEBIAN_INDEX_VERIFIED[(suite, arch)] = False
            return
        raise RuntimeError(
            "cannot verify Debian index signature (no gpgv/keyrings); refusing. "
            "Install gpgv + Debian apt keyrings, or set "
            "OMNI_ALLOW_UNVERIFIED_DEBIAN_INDEX=1 to explicitly opt in to TLS-only trust."
        )
    import tempfile as _tf
    tmpdir = _tf.mkdtemp(prefix="omni-deb-verify-")
    try:
        inrel = os.path.join(tmpdir, "InRelease")
        try:
            _http_download_to_file(
                f"https://deb.debian.org/debian/dists/{suite}/InRelease", inrel,
                16 * 1024 * 1024, timeout=60,
            )
        except Exception as e:
            raise RuntimeError(f"cannot fetch Debian InRelease for {suite}: {e}") from e
        sig_ok = False
        for kr in kr_files:
            code, _out, _err = _run([gpgv, "--keyring", kr, inrel])
            if code == 0:
                sig_ok = True
                break
        if not sig_ok:
            raise RuntimeError(
                f"Debian InRelease signature verification FAILED for suite {suite}; "
                "refusing to trust the index."
            )
        with open(inrel, "r", encoding="utf-8", errors="ignore") as f:
            release_text = f.read()
        rel_path = f"main/binary-{arch}/Packages.gz"
        expected = None
        in_sha256 = False
        for line in release_text.splitlines():
            s = line.strip()
            if s == "SHA256:":
                in_sha256 = True
                continue
            if in_sha256:
                parts = s.split()
                if len(parts) >= 3 and parts[2] == rel_path:
                    expected = parts[0].lower()
                    break
                if s and not line[:1].isspace():
                    break
        if not expected:
            raise RuntimeError(
                f"Debian Release for {suite} lists no SHA256 for {rel_path}; refusing."
            )
        import hashlib as _hl
        h = _hl.sha256()
        with open(packages_gz_path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        if h.hexdigest().lower() != expected:
            raise RuntimeError(
                f"Debian Packages.gz SHA256 mismatch for {suite}/{arch}; refusing."
            )
        _DEBIAN_INDEX_VERIFIED[(suite, arch)] = True
    finally:
        import shutil as _sh2
        _sh2.rmtree(tmpdir, ignore_errors=True)


def _debian_index_text(suite: str, arch: str) -> str:
    cache_dir = os.path.expanduser("~/.cache/omnipkg/debian-index")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, f"{suite}-{arch}.Packages.gz")
    fresh = os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path) < 86400)
    if fresh:
        # Block 6: a fresh cache is verified too -- freshness alone never
        # skips verification (a poisoned cache planted within 24h must not
        # be trusted). A cache that fails verification is deleted and
        # refetched once; a second failure propagates.
        try:
            _debian_verify_packages_index(suite, arch, cache_path)
            with open(cache_path, "rb") as f:
                return gzip.decompress(f.read()).decode("utf-8", "ignore")
        except RuntimeError:
            try:
                os.remove(cache_path)
            except OSError:
                pass
            # fall through to refetch below (which verifies before caching)
        except Exception:
            pass  # corrupt/unreadable cache: refetch below
    url = f"https://deb.debian.org/debian/dists/{suite}/main/binary-{arch}/Packages.gz"
    # Verify-before-cache: stage to a temp file, verify, only then move
    # into the cache. A failed verification leaves NO cache entry behind.
    fd, stage_path = tempfile.mkstemp(prefix=f"{suite}-{arch}.", suffix=".Packages.gz.part", dir=cache_dir)
    os.close(fd)
    try:
        _http_download_to_file(url, stage_path, 256 * 1024 * 1024, timeout=60)
        _debian_verify_packages_index(suite, arch, stage_path)
        os.replace(stage_path, cache_path)
        stage_path = None
    finally:
        if stage_path is not None:
            try:
                os.remove(stage_path)
            except OSError:
                pass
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
                sha = (chosen.get("SHA256") or "").strip()
                if sha:
                    _EXPECTED_SHA256[url] = sha
                    _INDEX_TRUST[url] = "signed" if _DEBIAN_INDEX_VERIFIED.get((suite, arch)) else "tls-index"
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


def is_newer_rpm_version(new_version_release: str, recorded_pkgver: str) -> bool:
    """True if an upstream Fedora version-release is newer than a converted RPM pkgver.

    Recorded pkgvers look like ``1.0.1.fc42-1`` (upstream ver.rel + Arch rel);
    both sides are normalized to ``ver.rel`` and compared with a tolerant
    numeric/string key.
    """
    old = (recorded_pkgver or "").strip()
    if "-" in old:
        old = old.rsplit("-", 1)[0]
    new = (new_version_release or "").strip()
    if ":" in new and new.split(":", 1)[0].isdigit():
        new = new.split(":", 1)[1]
    if "-" in new:
        new = new.replace("-", ".", 1)
    return _deb_version_key(new) > _deb_version_key(old)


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
            return _download_deb(url, out_dir, require_sha256=True), url, cand
    return None


FEDORA_RELEASES = ("45", "44", "43", "42", "41")


def _find_primary_href(repomd_text: str) -> Optional[str]:
    m = re.search(r'<data type="primary">.*?<location href="([^"]+)"', repomd_text, re.S)
    return m.group(1) if m else None


def _fedora_bases(release: str, arch: str) -> List[str]:
    return [
        f"https://download.fedoraproject.org/pub/fedora/linux/releases/{release}/Everything/{arch}/os",
        f"https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/{release}/Everything/{arch}/os",
    ]


def _choose_fedora_entry(
    packages: Dict[str, Dict[str, str]], binary_name: str, arch: str
) -> Optional[Tuple[Dict[str, str], str]]:
    name = (binary_name or "").strip().lower()
    for candidate_arch in dict.fromkeys([arch, "noarch"]):
        entry = packages.get(f"{name}|{candidate_arch}")
        if entry:
            return entry, candidate_arch
    return None


def _load_fedora_index(release: str, arch: str) -> Tuple[str, Dict[str, Dict[str, str]]]:
    """Load (and cache for 24h) a Fedora repo package index.

    Returns (base_url, {name|arch: {version, release, location}}).
    """
    import xml.etree.ElementTree as ET

    cache_dir = os.path.expanduser("~/.cache/omnipkg/fedora-index")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, f"{release}-{arch}.json")
    if os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path) < 86400):
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return str(data.get("base", "")), data.get("packages", {})
        except Exception:
            pass  # corrupt or partial cache: refetch below

    last_error: Optional[Exception] = None
    for base in _fedora_bases(release, arch):
        try:
            repomd_url = f"{base}/repodata/repomd.xml"
            repomd_text = _http_read_limited(
                repomd_url, 8 * 1024 * 1024, timeout=60
            ).decode("utf-8", "ignore")
            href = _find_primary_href(repomd_text)
            if not href:
                continue
            primary_name = os.path.basename(urllib.parse.urlparse(href).path)
            primary_path = os.path.join(cache_dir, f"{release}-{arch}-{primary_name}")
            if not os.path.exists(primary_path):
                _http_download_to_file(
                    f"{base}/{href}", primary_path,
                    2 * 1024 * 1024 * 1024, timeout=300,
                )

            packages: Dict[str, Dict[str, str]] = {}

            def _local(tag: str) -> str:
                return tag.rsplit("}", 1)[-1]

            def _child_text(elem, local: str) -> str:
                for child in elem:
                    if _local(child.tag) == local:
                        return (child.text or "").strip()
                return ""

            proc = None
            timer = None
            stream = None
            close_stream = False
            try:
                if primary_path.endswith(".zst"):
                    if not _which("zstd"):
                        raise RuntimeError("zstd required to read Fedora repo metadata")
                    proc = subprocess.Popen(["zstd", "-dc", primary_path], stdout=subprocess.PIPE)
                    timer = threading.Timer(
                        120.0, lambda: proc.kill() if proc.poll() is None else None
                    )
                    timer.start()
                    stream = proc.stdout
                elif primary_path.endswith(".gz"):
                    stream = gzip.open(primary_path, "rb")
                    close_stream = True
                else:
                    stream = open(primary_path, "rb")
                    close_stream = True
                context = ET.iterparse(stream, events=("start", "end"))
                root = None
                for event, elem in context:
                    if event == "start":
                        if root is None:
                            root = elem
                        continue
                    if _local(elem.tag) != "package":
                        continue
                    name = _child_text(elem, "name").lower()
                    pkg_arch = _child_text(elem, "arch").lower()
                    if name and pkg_arch in {arch, "noarch"}:
                        ver_elem = None
                        loc_href = ""
                        checksum = ""
                        checksum_type = ""
                        for child in elem:
                            lname = _local(child.tag)
                            if lname == "version":
                                ver_elem = child
                            elif lname == "location":
                                loc_href = child.get("href", "")
                            elif lname == "checksum":
                                checksum = (child.text or "").strip()
                                checksum_type = (child.get("type") or "").strip().lower()
                        if ver_elem is not None and loc_href:
                            packages[f"{name}|{pkg_arch}"] = {
                                "version": ver_elem.get("ver", ""),
                                "release": ver_elem.get("rel", ""),
                                "location": loc_href,
                                "checksum": checksum if checksum_type in ("", "sha256") else "",
                            }
                    elem.clear()
                    if root is not None:
                        try:
                            root.remove(elem)
                        except Exception:
                            pass
                if proc is not None:
                    proc.wait(timeout=60)
            finally:
                if timer is not None:
                    timer.cancel()
                if proc is not None:
                    if proc.poll() is None:
                        proc.kill()
                if stream is not None and close_stream:
                    try:
                        stream.close()
                    except Exception:
                        pass
                if proc is not None and proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass
                if proc is not None:
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass

            payload = {"base": base, "packages": packages}
            _write_json_atomic(cache_path, payload)
            return base, packages
        except Exception as e:  # try next base / release
            last_error = e
            continue
    raise RuntimeError(f"Could not load Fedora {release} repo metadata: {last_error}")


def find_fedora_package(
    binary_name: str, host_arch: str = "x86_64"
) -> Optional[Tuple[str, str, str, str]]:
    """Find (url, version-release, binary_name, fedora_release) for an RPM."""
    arch_map = {
        "x86_64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "aarch64",
        "i686": "i386",
        "armv7h": "armhfp",
    }
    arch = arch_map.get((host_arch or "x86_64").strip().lower(), "x86_64")
    for release in FEDORA_RELEASES:
        try:
            base, packages = _load_fedora_index(release, arch)
        except Exception:
            continue
        chosen = _choose_fedora_entry(packages, binary_name, arch)
        if chosen:
            entry, _entry_arch = chosen
            url = f"{base.rstrip('/')}/{entry['location'].lstrip('/')}"
            version_release = f"{entry.get('version', '')}-{entry.get('release', '')}"
            sha = str(entry.get("checksum") or "").strip()
            if sha:
                _EXPECTED_SHA256[url] = sha
                _INDEX_TRUST[url] = "tls-index"
            return url, version_release, binary_name.strip().lower(), release
    return None


def fetch_fedora_package_by_name(
    name: str,
    out_dir: str,
    host_arch: Optional[str] = None,
) -> Optional[Tuple[str, str, str, str]]:
    """Download a Fedora RPM by name. Returns (path, url, used_name, fedora_release)."""
    import platform

    arch = host_arch or platform.machine() or "x86_64"
    variants: List[str] = []
    raw = (name or "").strip().lower()
    for cand in (raw, raw[5:] if raw.startswith("rust-") else ""):
        if cand and cand not in variants:
            variants.append(cand)
    os.makedirs(out_dir, exist_ok=True)
    for cand in variants:
        found = find_fedora_package(cand, host_arch=arch)
        if found:
            url, _ver_rel, _used, release = found
            return (
                _download_file(
                    url, out_dir, require_sha256=True, label=f"Fedora package {cand}"
                ),
                url,
                cand,
                release,
            )
    return None


def _parse_arch_desc(text: str) -> Dict[str, str]:
    """Parse one Arch repo ``desc`` file (%FIELD% blocks) into a dict."""
    fields: Dict[str, str] = {}
    current: Optional[str] = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("%") and stripped.endswith("%") and len(stripped) > 2:
            current = stripped.strip("%")
            fields.setdefault(current, "")
        elif current and not fields.get(current):
            fields[current] = stripped
    return fields


_ARCH_REPOS = ("extra", "core")
_CACHYOS_REPOS = {
    "cachyos": "x86_64",
    "cachyos-v3": "x86_64_v3",
    "cachyos-core-v3": "x86_64_v3",
    "cachyos-extra-v3": "x86_64_v3",
    "cachyos-v4": "x86_64_v4",
    "cachyos-core-v4": "x86_64_v4",
    "cachyos-extra-v4": "x86_64_v4",
}
_CACHYOS_LEVEL_REPOS = {
    4: ("cachyos-v4", "cachyos-core-v4", "cachyos-extra-v4"),
    3: ("cachyos-v3", "cachyos-core-v3", "cachyos-extra-v3"),
}


def _x86_cpu_level() -> int:
    """Best-effort x86-64 microarchitecture level (1-4) from CPU flags."""
    flags: set[str] = set()
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.lower().startswith("flags"):
                    flags = set(line.split(":", 1)[1].split())
                    break
    except OSError:
        return 1
    if not flags:
        return 1
    if {"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"} <= flags:
        return 4
    if {"avx2", "bmi1", "bmi2", "fma", "avx", "movbe", "f16c"} <= flags:
        return 3
    if {"cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3"} <= flags:
        return 2
    return 1


def _arch_repo_search_order(arch: str) -> List[str]:
    """Repos to search for a package, in order.

    CachyOS optimized repos come first only for CPU levels the host supports
    (v4, then v3); the generic CachyOS repo is last among CachyOS repos.
    Official Arch repos come last. NOTE (Block 6): every repo db here is an
    UNSIGNED index fetched over TLS, so its per-package SHA256 only guards
    against corruption -- a compromised mirror could serve a db+package
    pair that agree. Search order is a performance choice, not trust.
    """
    repos: List[str] = []
    if (arch or "").strip().lower() == "x86_64":
        level = _x86_cpu_level()
        for lvl in range(level, 2, -1):
            repos.extend(_CACHYOS_LEVEL_REPOS.get(lvl, ()))
        repos.append("cachyos")
    repos.extend(_ARCH_REPOS)
    return repos


def _arch_repo_base_url(repo: str, arch: str) -> Optional[str]:
    """Return the package base URL for an official Arch or CachyOS repo."""
    cachyos_arch = _CACHYOS_REPOS.get(repo)
    if cachyos_arch:
        if (arch or "").strip().lower() != "x86_64":
            return None
        return f"https://mirror.cachyos.org/repo/{cachyos_arch}/{repo}"
    return f"https://geo.mirror.pkgbuild.com/{repo}/os/{arch}"


def _arch_repo_db_url(repo: str, arch: str) -> Optional[str]:
    base = _arch_repo_base_url(repo, arch)
    if base is None:
        return None
    suffix = ".db.tar.zst" if repo in _CACHYOS_REPOS else ".db.tar.gz"
    return f"{base}/{repo}{suffix}"


_ARCH_INDEX_MEMO: Dict[tuple, Dict[str, object]] = {}


def _load_arch_repo_index(repo: str, arch: str, force_refresh: bool = False) -> Dict[str, object]:
    """Load (and cache for 24h) an Arch repo index.

    Maps pkgname to {"filename": ..., "sha256": ...} (older caches may map
    pkgname to the filename string only).
    """
    import io
    import tarfile

    cache_dir = os.path.expanduser("~/.cache/omnipkg/arch-index")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, f"{repo}-{arch}.json")
    try:
        st = os.stat(cache_path)
    except OSError:
        st = None
    if st is not None and not force_refresh:
        memo_key = (cache_path, st.st_mtime_ns, st.st_size)
        memo = _ARCH_INDEX_MEMO.get(memo_key)
        if memo is not None:
            return memo
        if time.time() - st.st_mtime < 86400 and not force_refresh:
            try:
                with open(cache_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    _ARCH_INDEX_MEMO[memo_key] = data
                    return data
            except Exception:
                pass  # corrupt or partial cache: refetch below

    if force_refresh:
        for _k in [k for k in _ARCH_INDEX_MEMO if k[0] == cache_path]:
            del _ARCH_INDEX_MEMO[_k]
    db_url = _arch_repo_db_url(repo, arch)
    if db_url is None:
        return {}
    is_zstd = repo in _CACHYOS_REPOS
    db_name = f"{repo}.db.tar.zst" if is_zstd else f"{repo}.db.tar.gz"
    db_path = os.path.join(cache_dir, f"{repo}-{arch}.{'db.tar.zst' if is_zstd else 'db.tar.gz'}")
    _http_download_to_file(
        db_url, db_path, 2 * 1024 * 1024 * 1024, timeout=120
    )

    index: Dict[str, object] = {}
    if is_zstd:
        try:
            from compression import zstd

            with zstd.open(db_path, "rb") as raw:
                raw_bytes = raw.read()
        except ImportError:
            if not _which("zstd"):
                raise RuntimeError(
                    f"Cannot read CachyOS repo {db_name}: Python zstd support and the "
                    "zstd tool are both missing. Install zstd and try again."
                )
            try:
                proc = subprocess.run(
                    ["zstd", "-dc", db_path], capture_output=True, timeout=300
                )
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"Timed out decompressing {db_name}")
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Failed to decompress {db_name}: {proc.stderr.decode('utf-8', 'ignore').strip()[-300:]}"
                )
            raw_bytes = proc.stdout
        tf_context = tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:")
    else:
        tf_context = tarfile.open(db_path, "r:gz")
    with tf_context as tf:
        for member in tf.getmembers():
            if not member.name.endswith("/desc"):
                continue
            fh = tf.extractfile(member)
            if fh is None:
                continue
            fields = _parse_arch_desc(fh.read().decode("utf-8", "ignore"))
            name = (fields.get("NAME") or "").strip().lower()
            filename = (fields.get("FILENAME") or "").strip()
            sha256 = (fields.get("SHA256SUM") or "").strip()
            if name and filename:
                index[name] = {"filename": filename, "sha256": sha256}
    _write_json_atomic(cache_path, index)
    try:
        st2 = os.stat(cache_path)
        _ARCH_INDEX_MEMO[(cache_path, st2.st_mtime_ns, st2.st_size)] = index
    except OSError:
        pass
    return index


def _arch_package_version_from_filename(filename: str, used_name: str) -> str:
    """Derive ``pkgver-pkgrel`` from an Arch package filename."""
    name = (used_name or "").strip().lower()
    base = os.path.basename(filename or "")
    for suffix in (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    if name and base.lower().startswith(name + "-"):
        rest = base[len(name) + 1 :]
        parts = rest.rsplit("-", 2)
        if len(parts) == 3:
            # rest = pkgver-pkgrel-arch
            return f"{parts[0]}-{parts[1]}"
    return ""


def find_arch_package_by_name(
    name: str,
    host_arch: Optional[str] = None,
    force_refresh: bool = False,
) -> Optional[Tuple[str, str, str, str, str]]:
    """Find (url, version, used_name, filename, sha256) without downloading."""
    import platform

    arch = (host_arch or platform.machine() or "x86_64").strip().lower()
    used = (name or "").strip().lower()
    if not used:
        return None
    for repo in _arch_repo_search_order(arch):
        try:
            try:
                index = _load_arch_repo_index(repo, arch, force_refresh=force_refresh)
            except TypeError:
                index = _load_arch_repo_index(repo, arch)
        except Exception as e:
            if repo in _CACHYOS_REPOS:
                print(f"[omni] Warning: could not load CachyOS repo {repo}: {e}", file=sys.stderr)
            continue
        entry = index.get(used)
        if not entry:
            continue
        if isinstance(entry, dict):
            filename = str(entry.get("filename") or "").strip()
            sha256 = str(entry.get("sha256") or "").strip()
        else:
            filename = str(entry).strip()
            sha256 = ""
        if not filename:
            continue
        base = _arch_repo_base_url(repo, arch)
        if not base:
            continue
        url = f"{base}/{filename}"
        version = _arch_package_version_from_filename(filename, used)
        return url, version, used, filename, sha256
    return None


def fetch_arch_package_by_name(
    name: str,
    out_dir: str,
    host_arch: Optional[str] = None,
) -> Optional[Tuple[str, str, str]]:
    """Download an Arch package by name from Arch and CachyOS repos."""
    os.makedirs(out_dir, exist_ok=True)
    found = find_arch_package_by_name(name, host_arch=host_arch)
    if not found:
        return None
    url, _version, used, _filename, sha256 = found
    if sha256:
        _EXPECTED_SHA256[url] = sha256
        _INDEX_TRUST[url] = "tls-index"
    try:
        return (
            _download_file(
                url,
                out_dir,
                require_sha256=True,
                label=f"Arch package {name}",
            ),
            url,
            used,
        )
    except RuntimeError as e:
        # Stale cached index (24h TTL) pointing at a superseded file is
        # the common cause: the mirror now serves a newer build under/
        # instead of the indexed filename. Refresh every Arch index
        # once and retry with the fresh digest/filename before failing.
        if "Checksum mismatch" not in str(e):
            raise
        print(f"[omni] Checksum mismatch for {name} (stale index?); refreshing Arch repo indexes and retrying...", file=sys.stderr)
        fresh = find_arch_package_by_name(name, host_arch=host_arch, force_refresh=True)
        if not fresh:
            raise
        url2, _v2, _u2, _f2, sha2 = fresh
        if sha2:
            _EXPECTED_SHA256[url2] = sha2
            _INDEX_TRUST[url2] = "tls-index"
        return (
            _download_file(
                url2,
                out_dir,
                require_sha256=True,
                label=f"Arch package {name}",
            ),
            url2,
            used,
        )


def _void_index_filename(entry: object) -> Optional[str]:
    """Derive the .xbps filename from a Void repo index entry."""
    if not isinstance(entry, dict):
        return None
    pkgver = str(entry.get("pkgver") or "").strip()
    arch = str(entry.get("architecture") or "").strip()
    if not pkgver or not arch:
        return None
    return f"{pkgver}.{arch}.xbps"


def _slim_void_index(loaded: Dict[str, object]) -> Dict[str, object]:
    """Keep only what fetch-by-name needs (index values may hold plist blobs)."""
    slim: Dict[str, object] = {}
    for key, val in loaded.items():
        entry = val[0] if isinstance(val, list) and val else val
        if isinstance(entry, dict):
            slim[str(key)] = {
                "pkgver": str(entry.get("pkgver") or ""),
                "architecture": str(entry.get("architecture") or ""),
                # Void's index.plist names the digest filename-sha256.
                "checksum": str(
                    entry.get("filename-sha256") or entry.get("checksum") or ""
                ),
            }
    return slim


def _load_void_repo_index(arch: str) -> Dict[str, object]:
    """Load (and cache for 24h) the Void repo index.plist as a dict."""
    import tarfile

    cache_dir = os.path.expanduser("~/.cache/omnipkg/void-index")
    os.makedirs(cache_dir, exist_ok=True)
    cache_path = os.path.join(cache_dir, f"{arch}-index.json")
    if os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path) < 86400):
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            pass  # corrupt/partial cache: fall through and refetch

    repodata_path = os.path.join(cache_dir, f"{arch}-repodata.zst")
    url = f"https://repo-default.voidlinux.org/current/{arch}-repodata"
    _http_download_to_file(
        url, repodata_path, 2 * 1024 * 1024 * 1024, timeout=300
    )

    index: Dict[str, object] = {}
    raw: Optional[bytes] = None
    try:
        with tarfile.open(repodata_path, "r:*") as tf:
            member = tf.extractfile("index.plist") or tf.extractfile("./index.plist")
            if member is not None:
                raw = member.read()
    except Exception:
        raw = None
    if raw is None and _which("bsdtar"):
        code, out, _err = _run(["bsdtar", "-xOf", repodata_path, "./index.plist"])
        if code == 0 and out:
            raw = out
        else:
            code, out, _err = _run(["bsdtar", "-xOf", repodata_path, "index.plist"])
            if code == 0 and out:
                raw = out
    if raw:
        loaded = plistlib.loads(raw)
        if isinstance(loaded, dict):
            index = _slim_void_index(loaded)
    _write_json_atomic(cache_path, index)
    return index


def find_xbps_package(
    name: str, host_arch: Optional[str] = None
) -> Optional[Tuple[str, str, str]]:
    """Find (url, version_field, used_name) for a Void package without downloading."""
    import platform

    arch = (host_arch or platform.machine() or "x86_64").strip().lower()
    if arch == "armv7h":
        arch = "armv7l"
    try:
        index = _load_void_repo_index(arch)
    except Exception:
        return None
    entry = index.get((name or "").strip().lower())
    if isinstance(entry, list) and entry:
        entry = entry[0]
    filename = _void_index_filename(entry)
    if not filename or not isinstance(entry, dict):
        return None
    pkgver = str(entry.get("pkgver") or "").strip()
    used = (name or "").strip().lower()
    version_field = pkgver[len(used) + 1 :] if pkgver.lower().startswith(f"{used}-") else pkgver
    url = f"https://repo-default.voidlinux.org/current/{filename}"
    sha = str(entry.get("checksum") or "").strip()
    if sha:
        _EXPECTED_SHA256[url] = sha
        _INDEX_TRUST[url] = "tls-index"
    return url, version_field, used


def fetch_xbps_package_by_name(
    name: str,
    out_dir: str,
    host_arch: Optional[str] = None,
) -> Optional[Tuple[str, str, str]]:
    """Download a Void package by name from the current repo."""
    os.makedirs(out_dir, exist_ok=True)
    found = find_xbps_package(name, host_arch=host_arch)
    if not found:
        return None
    url, _version_field, used = found
    return (
        _download_file(
            url, out_dir, require_sha256=True, label=f"Void package {name}"
        ),
        url,
        used,
    )


def _download_file(
    url: str,
    out_dir: str,
    expected_sha256: Optional[str] = None,
    *,
    require_sha256: bool = False,
    label: Optional[str] = None,
) -> str:
    url = _require_https_url(url)
    raw_name = os.path.basename(urllib.parse.urlparse(url).path)
    name = re.sub(r"[^A-Za-z0-9._+-]", "_", raw_name).lstrip(".") or "package"
    if not (
        name.endswith(".deb")
        or name.endswith(".rpm")
        or name.endswith(".xbps")
        or name.endswith(".pkg.tar.zst")
        or name.endswith(".pkg.tar")
    ):
        name += ".pkg"
    expected = expected_sha256 or _EXPECTED_SHA256.get(url)
    _LAST_DOWNLOAD_TRUST["label"] = download_trust_label(url) if expected else "unverified (no digest; direct URL/local download)"
    if not expected:
        if require_sha256:
            raise RuntimeError(
                f"No SHA256 digest available for {label or name} from the repo index; "
                "refusing to use an unverified download."
            )
        print(
            f"[omni] Warning: no SHA256 digest available for {name}; "
            "proceeding with an UNVERIFIED download (no authenticity check).",
            file=sys.stderr,
        )
    dest = os.path.join(out_dir, name)
    max_bytes = 2 * 1024 * 1024 * 1024
    req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
    tmp_path: Optional[str] = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=name + ".", suffix=".part", dir=out_dir
        )
        os.close(fd)
        with _https_urlopen(req, timeout=60) as resp, open(tmp_path, "wb") as f:
            total = 0
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RuntimeError(
                        f"Download too large for {label or name} "
                        f"(limit {max_bytes} bytes)"
                    )
                f.write(chunk)
        if total == 0:
            raise RuntimeError(f"Empty download for {label or name}")
        if expected:
            _verify_sha256(tmp_path, expected, name)
        os.replace(tmp_path, dest)
        tmp_path = None
        return dest
    finally:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _download_deb(url: str, out_dir: str, **kwargs) -> str:
    return _download_file(url, out_dir, **kwargs)


def _archive_package(
    pkgroot: str, out_dir: str, pkgname: str, pkgver: str, arch: str
) -> Tuple[Optional[str], Optional[str], bool]:
    """Create a pacman package archive from pkgroot. Returns (path, error, used_fallback)."""
    pkgfile = os.path.join(out_dir, f"{pkgname}-{pkgver}-{arch}.pkg.tar.zst")
    top_entries = sorted(os.listdir(pkgroot))
    order = {".BUILDINFO": 0, ".MTREE": 1, ".PKGINFO": 2, ".INSTALL": 3}
    top_entries.sort(key=lambda e: (order.get(e, 4), e))
    code, _out, err = _run(["bsdtar", "--zstd", "-cf", pkgfile, "-C", pkgroot, *top_entries])
    if code == 0:
        return pkgfile, None, False
    pkgfile2 = os.path.join(out_dir, f"{pkgname}-{pkgver}-{arch}.pkg.tar")
    code2, _out2, err2 = _run(["bsdtar", "-cf", pkgfile2, "-C", pkgroot, *top_entries])
    if code2 != 0:
        return (
            None,
            f"Failed to create package: {err.decode('utf-8', 'ignore').strip()[-300:]} / "
            f"{err2.decode('utf-8', 'ignore').strip()[-300:]}",
            False,
        )
    return pkgfile2, None, True


def convert_deb_to_arch_package(
    source: str,
    out_dir: Optional[str] = None,
) -> ConvertResult:
    """Convert a local .deb path or http(s) .deb URL into an Arch package file."""
    if source.lower().startswith("http://"):
        return ConvertResult(ok=False, source=source, error="Refusing insecure http:// URL; use https://")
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

        code, _out, err = _safe_extract_archive(os.path.abspath(deb_path), extract, label="deb")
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
        code, _out, err = _safe_extract_archive(control_arc, control_dir, label="deb control")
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
        if arch is None:
            res.error = f"Unknown Debian architecture {deb_arch!r}; cannot convert."
            return res
        epoch, version_rest = _split_arch_epoch(raw_version)
        version = _sanitize_version(version_rest)
        pkgver = f"{epoch}:{version}-1" if epoch and int(epoch) != 0 else f"{version}-1"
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

        code, _out, err = _safe_extract_archive(data_arc, pkgroot, label="deb data")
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

        install_text, kept_scripts, skipped_scripts, trivial_scripts = _translate_maintainer_scripts(
            control_dir, pkgname=pkgname
        )
        res.scripts = kept_scripts
        res.install_text = install_text or ""
        if install_text:
            res.scan_texts["deb-INSTALL"] = install_text
            with open(os.path.join(pkgroot, ".INSTALL"), "w", encoding="utf-8") as f:
                f.write(install_text)
            res.notes.append(f"Translated maintainer scripts to .INSTALL: {', '.join(kept_scripts)}")
            res.notes.extend(_partial_port_notes(install_text, ".INSTALL"))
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
            "buildtool = omnipm",
            f"buildtoolver = {__version__}",
        ]
        with open(os.path.join(pkgroot, ".BUILDINFO"), "w", encoding="utf-8") as f:
            f.write("\n".join(buildinfo_lines) + "\n")

        if not _write_mtree(pkgroot, builddate):
            res.notes.append("Warning: could not generate .MTREE (package still contains .PKGINFO/.BUILDINFO).")

        pkgfile, archive_error, used_fallback = _archive_package(pkgroot, out_dir, pkgname, pkgver, arch)
        if archive_error or not pkgfile:
            res.error = archive_error or "Failed to create package."
            return res
        if used_fallback:
            res.notes.append("Created uncompressed .pkg.tar (bsdtar --zstd unavailable).")

        res.ok = True
        res.target_package = pkgfile
        res.install_path = pkgfile
        for _soname_warning in _elf_host_soname_warnings(pkgroot):
            res.notes.append(_soname_warning)
        res.notes.append(f"Converted {pkgname} ({deb_arch}) -> {arch} pacman package")
        if not kept_scripts and not skipped_scripts:
            res.notes.append("No maintainer scripts required translation.")
        return res


# ---------------------------------------------------------------------------
# RPM -> Arch conversion
# ---------------------------------------------------------------------------

# RPM header tags used by the converter.
_RPM_NAME = 1000
_RPM_VERSION = 1001
_RPM_RELEASE = 1002
_RPM_SUMMARY = 1004
_RPM_SIZE = 1009
_RPM_LICENSE = 1014
_RPM_URL = 1020
_RPM_ARCH = 1022
_RPM_PREIN = 1023
_RPM_POSTIN = 1024
_RPM_PREUN = 1025
_RPM_POSTUN = 1026
_RPM_PROVIDENAME = 1047
_RPM_REQUIREFLAGS = 1048
_RPM_REQUIRENAME = 1049
_RPM_REQUIREVERSION = 1050
_RPM_PROVIDEFLAGS = 1112
_RPM_PROVIDEVERSION = 1113

_RPM_SONAME_DEP = {
    "libc": "glibc",
    "libm": "glibc",
    "libpthread": "glibc",
    "libdl": "glibc",
    "librt": "glibc",
    "libutil": "glibc",
    "libstdc++": "gcc-libs",
    "libgcc_s": "gcc-libs",
    "libdconf": "dconf",
    "libssl": "openssl",
    "libcrypto": "openssl",
    "libz": "zlib",
    "libbz2": "bzip2",
    "liblzma": "xz",
    "libncurses": "ncurses",
    "libncursesw": "ncurses",
    "libtinfo": "ncurses",
    "libreadline": "readline",
    "libhistory": "readline",
    "libffi": "libffi",
    "libcurl": "curl",
    "libgit2": "libgit2",
    "libpng": "libpng",
    "libpng16": "libpng",
    "libjpeg": "libjpeg-turbo",
    "libturbojpeg": "libjpeg-turbo",
    "libfreetype": "freetype2",
    "libfontconfig": "fontconfig",
    "libexpat": "expat",
    "libxml2": "libxml2",
    "libsqlite3": "sqlite",
    "libsystemd": "systemd-libs",
    "libdbus-1": "dbus",
    "libcap": "libcap",
    "liblz4": "lz4",
    "libzstd": "zstd",
    "libbrotlidec": "brotli",
    "libbrotlicommon": "brotli",
    "libbrotlienc": "brotli",
    "libudev": "systemd-libs",
    "libblkid": "util-linux-libs",
    "libmount": "util-linux-libs",
    "libuuid": "util-linux-libs",
    "libpcre2-8": "pcre2",
    "libpcre": "pcre",
    "libselinux": "libselinux",
    "libargon2": "libargon2",
    "libcryptsetup": "cryptsetup",
    "libdevmapper": "device-mapper",
    "libgpgme": "gpgme",
    "libassuan": "libassuan",
    "libgcrypt": "libgcrypt",
    "libgpg-error": "libgpg-error",
    "libsodium": "libsodium",
    "libglib-2.0": "glib2",
    "libgobject-2.0": "glib2",
    "libgmodule-2.0": "glib2",
    "libgio-2.0": "glib2",
    "libgthread-2.0": "glib2",
    "libcairo": "cairo",
    "libcairo-gobject": "cairo",
    "libpango-1.0": "pango",
    "libpangoft2-1.0": "pango",
    "libpangocairo-1.0": "pango",
    "libharfbuzz": "harfbuzz",
    "libgdk_pixbuf-2.0": "gdk-pixbuf2",
    "libgdk-3": "gtk3",
    "libgtk-3": "gtk3",
    "libgtk-4": "gtk4",
    "libadwaita-1": "libadwaita",
    "librsvg-2": "librsvg",
    "libnotify": "libnotify",
    "libsecret-1": "libsecret",
    "libx11": "libx11",
    "libxext": "libxext",
    "libxrandr": "libxrandr",
    "libxi": "libxi",
    "libxcursor": "libxcursor",
    "libxinerama": "libxinerama",
    "libxfixes": "libxfixes",
    "libxrender": "libxrender",
    "libxkbcommon": "libxkbcommon",
    "libepoxy": "libepoxy",
    "libwayland-client": "wayland",
    "libwayland-server": "wayland",
    "libwayland-cursor": "wayland",
    "libwayland-egl": "wayland",
    "libogg": "libogg",
    "libvorbis": "libvorbis",
    "libopus": "opus",
    "libwebp": "libwebp",
    "libtiff": "libtiff",
    "libgif": "libgif",
    "libpulse": "libpulse",
    "libxtst": "libxtst",
    "libxcomposite": "libxcomposite",
    "libxdamage": "libxdamage",
    "libxss": "libxss",
    "libgstreamer-1.0": "gstreamer",
    "libgstbase-1.0": "gst-plugins-base-libs",
    "libgstvideo-1.0": "gst-plugins-base-libs",
    "libgstaudio-1.0": "gst-plugins-base-libs",
    "libgstpbutils-1.0": "gst-plugins-base-libs",
    "libgstapp-1.0": "gst-plugins-base-libs",
    "libgsttag-1.0": "gst-plugins-base-libs",
    "libgstriff-1.0": "gst-plugins-base-libs",
    "libgstallocators-1.0": "gst-plugins-base-libs",
    "libgstfft-1.0": "gst-plugins-base-libs",
    "libgstgl-1.0": "gst-plugins-base-libs",
    "libvulkan": "vulkan-icd-loader",
    "libjson-c": "json-c",
    "libpam": "pam",
    "libpam_misc": "pam",
    "libpamc": "pam",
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
    "libaudit": "audit",
    "libauparse": "audit",
    "libcap-ng": "libcap-ng",
    "libdrop_ambient": "libcap-ng",
    "libyaml-0": "libyaml",
    "libgnutls": "gnutls",
    "libgnutls-openssl": "gnutls",
    "libgnutlsxx": "gnutls",
    "libtasn1": "libtasn1",
    "libidn2": "libidn2",
    "libnghttp2": "libnghttp2",
    "libssh2": "libssh2",
    "libkrb5": "krb5",
    "libgssapi_krb5": "krb5",
    "libgssrpc": "krb5",
    "libk5crypto": "krb5",
    "libkadm5clnt_mit": "krb5",
    "libkadm5srv_mit": "krb5",
    "libkdb5": "krb5",
    "libkdb_ldap": "krb5",
    "libkrad": "krb5",
    "libkrb5support": "krb5",
    "libldap": "libldap",
    "liblber": "libldap",
    "libp11-kit": "libp11-kit",
    "libnettle": "nettle",
    "libhogweed": "nettle",
    "libgmp": "gmp",
    "libgmpxx": "gmp",
    "libunistring": "libunistring",
    "libpsl": "libpsl",
    "libsasl2": "libsasl",
    "libverto": "libverto",
    "libkeyutils": "keyutils",
    "libcom_err": "e2fsprogs",
    "libss": "e2fsprogs",
    "libe2p": "e2fsprogs",
    "libext2fs": "e2fsprogs",
    "liblmdb": "lmdb",
    "libarchive": "libarchive",
    "libpcap": "libpcap",
    "libevent-2.1": "libevent",
    "libevent_core-2.1": "libevent",
    "libevent_extra-2.1": "libevent",
    "libevent_pthreads-2.1": "libevent",
    "libevent_openssl-2.1": "libevent",
    "libuv": "libuv",
    "libseccomp": "libseccomp",
}


def _rpm_parse_header(data: bytes, offset: int):
    import struct as _struct

    if data[offset : offset + 3] != bytes.fromhex("8eade8"):
        raise ValueError(f"Bad RPM header magic at offset {offset}")
    nindex, hlen = _struct.unpack_from(">II", data, offset + 8)
    entries = []
    for i in range(nindex):
        tag, typ, o, cnt = _struct.unpack_from(">IIII", data, offset + 16 + i * 16)
        entries.append((tag, typ, o, cnt))
    store_off = offset + 16 + nindex * 16
    store = data[store_off : store_off + hlen]
    return entries, store, store_off + hlen


def _rpm_decode(typ: int, store: bytes, off: int, cnt: int):
    import struct as _struct

    if typ == 6:  # STRING
        end = store.index(b"\x00", off)
        return store[off:end].decode("utf-8", "ignore")
    if typ in (8, 9):  # STRING_ARRAY / I18NSTRING
        vals: List[str] = []
        p = off
        for _ in range(cnt):
            end = store.index(b"\x00", p)
            vals.append(store[p:end].decode("utf-8", "ignore"))
            p = end + 1
        return vals
    if typ == 4:
        return list(_struct.unpack_from(f">{cnt}I", store, off))
    if typ == 5:
        return list(_struct.unpack_from(f">{cnt}Q", store, off))
    if typ == 3:
        return list(_struct.unpack_from(f">{cnt}H", store, off))
    if typ == 2:
        return list(store[off : off + cnt])
    if typ == 7:
        return f"<bin {cnt} bytes>"
    return None


def parse_rpm_header(data: bytes) -> Tuple[Dict[int, object], int]:
    """Parse an RPM file's main header. Returns (tags, payload_offset)."""
    if len(data) < 96 or data[:4] != b"\xed\xab\xee\xdb":
        raise ValueError("Not an RPM file (bad lead magic)")
    _sig_entries, _sig_store, sig_end = _rpm_parse_header(data, 96)
    # Signature header is padded to an 8-byte boundary.
    main_off = 96 + ((sig_end - 96 + 7) // 8) * 8
    entries, store, payload_off = _rpm_parse_header(data, main_off)
    tags: Dict[int, object] = {}
    for tag, typ, o, cnt in entries:
        try:
            tags[tag] = _rpm_decode(typ, store, o, cnt)
        except Exception:
            continue
    return tags, payload_off


def _rpm_first_str(tags: Dict[int, object], tag: int, default: str = "") -> str:
    v = tags.get(tag)
    if isinstance(v, list):
        return str(v[0]) if v else default
    return str(v) if v is not None else default


def _rpm_str_list(tags: Dict[int, object], tag: int) -> List[str]:
    v = tags.get(tag)
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, str) and v:
        return [v]
    return []


def _rpm_int_list(tags: Dict[int, object], tag: int) -> List[int]:
    v = tags.get(tag)
    if isinstance(v, list):
        out: List[int] = []
        for x in v:
            try:
                out.append(int(x))  # type: ignore[arg-type]
            except Exception:
                out.append(0)
        return out
    if isinstance(v, int):
        return [v]
    return []


def _map_rpm_plain_name(name: str, mappings: Optional[Dict[str, object]] = None) -> List[str]:
    n = (name or "").strip().lower()
    if not n:
        return []
    if n in _RPM_SONAME_DEP:
        return [_RPM_SONAME_DEP[n]]
    if n in DEB_TO_ARCH_DEP:
        return [DEB_TO_ARCH_DEP[n]]
    if mappings:
        try:
            from .mappings import translate_with_mappings

            _canon, candidates, _desc = translate_with_mappings(mappings, n, "fedora", "arch", profile="runtime")
            if candidates:
                return candidates
        except Exception:
            pass
    return [n]


def _rpm_dep_to_arch(raw: str, mappings) -> Optional[Tuple[str, bool]]:
    """Map one RPM requirement name to (arch_name, is_soname). None means skip."""
    name = (raw or "").strip()
    if not name or name.startswith("rpmlib(") or name.startswith("/"):
        return None
    if any(ch in name for ch in (" ", "<", ">")):
        return None  # rich/boolean deps are not directly portable
    base = name.split("(", 1)[0].strip()
    if not base or base.startswith("rpmlib") or base.lower() == "rtld":
        return None
    m = re.match(r"^(.+?)\.so(?:\.\d+(?:\.\d+)*)?$", base)
    if m:
        libbase = m.group(1).strip().lower()
        if libbase in _RPM_SONAME_DEP:
            return _RPM_SONAME_DEP[libbase], True
        cands = _map_rpm_plain_name(libbase, mappings)
        return (cands[0], True) if cands else None
    cands = _map_rpm_plain_name(base, mappings)
    return (cands[0], False) if cands else None


def _map_rpm_dependencies(
    names: List[str], flags_list: List[int], versions: List[str], mappings
) -> Tuple[List[str], List[str]]:
    depends: List[str] = []
    skipped: List[str] = []
    sense_map = {8: "=", 12: ">=", 10: "<=", 4: ">", 2: "<"}
    for i, raw in enumerate(names):
        mapped = _rpm_dep_to_arch(raw, mappings)
        if mapped is None:
            if raw and not raw.strip().startswith(("rpmlib(", "rtld(")):
                skipped.append(raw.strip())
            continue
        arch_name, is_soname = mapped
        dep = arch_name
        if not is_soname and i < len(versions) and versions[i]:
            flag = flags_list[i] if i < len(flags_list) else 0
            op = sense_map.get(flag & 0xF, "")
            if op:
                dep = f"{arch_name}{op}{_sanitize_constraint_version(versions[i])}"
        if dep not in depends:
            depends.append(dep)
    return depends, skipped


def _map_rpm_provides(names: List[str], mappings, pkgname: str) -> List[str]:
    provides: List[str] = []
    for raw in names:
        name = (raw or "").strip()
        if not name or name.startswith("/") or name.startswith("rpmlib("):
            continue
        if ".so" in name:
            # Soname provides (e.g. libncursesw.so.6()(64bit)): keep the bare
            # soname as an Arch provides entry.
            base = name.split("(", 1)[0].strip()
            if base and base not in provides:
                provides.append(base)
            continue
        if "(" in name:
            continue
        cands = _map_rpm_plain_name(name, mappings)
        if not cands:
            continue
        cand = cands[0]
        if cand and cand != pkgname and cand not in provides:
            provides.append(cand)
    return provides


def _translate_rpm_scripts(tags: Dict[int, object]) -> Tuple[Optional[str], List[str], List[str]]:
    bodies: Dict[str, str] = {}
    skipped: List[str] = []
    field_map = {_RPM_PREIN: "preinst", _RPM_POSTIN: "postinst", _RPM_PREUN: "prerm", _RPM_POSTUN: "postrm"}
    skip_markers = ("update-ca-trust", "debconf", "%{", "/sbin/ldconfig")
    for tag, label in field_map.items():
        body = _rpm_first_str(tags, tag, "")
        if not body.strip():
            continue
        if _script_body_is_trivial(body):
            continue
        if any(marker in body for marker in skip_markers) or re.search(r"\$1[^\n]*( -eq | -ne | -gt | -lt )", body):
            skipped.append(label)
            continue
        bodies[label] = _strip_shebang(body)
    if not bodies:
        return None, [], skipped

    def fn(fname: str, *bs: str) -> str:
        chunks = [f"{fname}() {{"]
        for b in bs:
            for line in b.splitlines():
                chunks.append(f"    {line}" if line.strip() else "")
        chunks.append("}")
        chunks.append("")
        return "\n".join(chunks)

    parts: List[str] = []
    if "preinst" in bodies:
        parts.append(fn("pre_install", bodies["preinst"]))
    if "postinst" in bodies:
        parts.append(fn("post_install", bodies["postinst"]))
    pre_up = [bodies[k] for k in ("preinst", "prerm") if k in bodies]
    if pre_up:
        parts.append(fn("pre_upgrade", *pre_up))
    post_up = [bodies[k] for k in ("postinst", "postrm") if k in bodies]
    if post_up:
        parts.append(fn("post_upgrade", *post_up))
    if "prerm" in bodies:
        parts.append(fn("pre_remove", bodies["prerm"]))
    if "postrm" in bodies:
        parts.append(fn("post_remove", bodies["postrm"]))
    return "\n".join(parts).strip() + "\n", sorted(bodies.keys()), skipped


def _extract_rpm_payload(rpm_path: str, pkgroot: str) -> Tuple[bool, str]:
    code, _out, err = _safe_extract_archive(os.path.abspath(rpm_path), pkgroot, label="rpm")
    if code == 0:
        return True, ""
    if _which("rpm2cpio"):
        code2, cpio, err2 = _run(["rpm2cpio", os.path.abspath(rpm_path)])
        if code2 == 0 and cpio:
            code3, _o3, err3 = _safe_extract_archive("-", pkgroot, input_data=cpio, label="rpm payload")
            if code3 == 0:
                return True, ""
            return False, err3.decode("utf-8", "ignore").strip()[-400:]
        return False, err2.decode("utf-8", "ignore").strip()[-400:]
    return False, err.decode("utf-8", "ignore").strip()[-400:]


def _map_rpm_arch(rpm_arch: str) -> Tuple[str, bool]:
    m = {
        "x86_64": ("x86_64", True),
        "noarch": ("any", True),
        "aarch64": ("aarch64", True),
        "i386": ("i686", True),
        "i586": ("i686", True),
        "i686": ("i686", True),
        "armhfp": ("armv7h", True),
        "armv7hl": ("armv7h", True),
        "ppc64le": ("ppc64le", True),
        "s390x": ("s390x", True),
        "src": ("src", False),
    }
    return m.get((rpm_arch or "").strip().lower(), ("x86_64", False))


def convert_rpm_to_arch_package(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a local .rpm path or http(s) .rpm URL into an Arch package file."""
    if source.lower().startswith("http://"):
        return ConvertResult(ok=False, source=source, source_kind="rpm", error="Refusing insecure http:// URL; use https://")
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    if is_url:
        try:
            local = _download_file(source, out_dir)
        except Exception as e:
            return ConvertResult(ok=False, source=source, source_kind="rpm", error=f"Download failed: {e}")
        return _convert_local_rpm(local, out_dir, source_label=source)
    return _convert_local_rpm(source, out_dir, source_label=source)


def _convert_local_rpm(rpm_path: str, out_dir: str, source_label: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=source_label or rpm_path, source_kind="rpm")
    if not os.path.exists(rpm_path):
        res.error = f"File not found: {rpm_path}"
        return res
    if not _which("bsdtar") and not _which("rpm2cpio"):
        res.error = "Required tool missing: bsdtar (or rpm2cpio)"
        return res

    try:
        with open(rpm_path, "rb") as f:
            data = f.read()
        tags, _payload_off = parse_rpm_header(data)
    except Exception as e:
        res.error = f"Failed to parse RPM header: {e}"
        return res

    pkgname = _single_line(_rpm_first_str(tags, _RPM_NAME, "")).lower()
    version = _rpm_first_str(tags, _RPM_VERSION, "").strip()
    release = _rpm_first_str(tags, _RPM_RELEASE, "").strip()
    rpm_arch_raw = _rpm_first_str(tags, _RPM_ARCH, "").strip()
    arch, arch_ok = _map_rpm_arch(rpm_arch_raw)
    desc = _single_line(_rpm_first_str(tags, _RPM_SUMMARY, "") or pkgname) or pkgname
    url = _single_line(_rpm_first_str(tags, _RPM_URL, ""))
    license_text = _single_line(_rpm_first_str(tags, _RPM_LICENSE, ""))
    src_name = _rpm_first_str(tags, 1044, "")

    if not _PKGNAME_RE.match(pkgname):
        res.error = f"Invalid RPM package name for conversion: {pkgname!r}"
        return res
    if not version:
        res.error = "RPM header missing Version."
        return res
    if rpm_arch_raw.lower() == "src" or (src_name and rpm_path.lower().endswith(".src.rpm")):
        res.error = "Source RPMs are not supported (binary RPM required)."
        return res
    if not arch_ok:
        res.error = f"Unknown RPM architecture {rpm_arch_raw!r}; cannot convert."
        return res

    pkgver_core = _sanitize_version(version)
    if release:
        pkgver_core = f"{pkgver_core}.{_sanitize_version(release)}"
    epoch_list = _rpm_int_list(tags, 1003)
    epoch = epoch_list[0] if epoch_list else 0
    pkgver = f"{epoch}:{pkgver_core}-1" if epoch else f"{pkgver_core}-1"
    res.pkgname = pkgname
    res.pkgver = pkgver
    res.arch = arch

    try:
        from .mappings import load_mappings

        mappings = load_mappings()
    except Exception:
        mappings = {}

    with tempfile.TemporaryDirectory(prefix="omni-rpm-") as td:
        pkgroot = os.path.join(td, "pkgroot")
        os.makedirs(pkgroot)
        ok, extract_err = _extract_rpm_payload(rpm_path, pkgroot)
        if not ok:
            res.error = f"Failed to extract RPM payload: {extract_err}"
            return res

        # Fedora/RHEL ship debuginfo link files under .build-id; Arch does
        # not use them, so drop that directory from the converted package.
        build_id_dir = os.path.join(pkgroot, "usr", "lib", ".build-id")
        if os.path.isdir(build_id_dir):
            shutil.rmtree(build_id_dir, ignore_errors=True)
            res.notes.append("Dropped Fedora .build-id link directory (not used on Arch).")

        res.notes.extend(_usrmerge(pkgroot))

        depends, skipped_deps = _map_rpm_dependencies(
            _rpm_str_list(tags, _RPM_REQUIRENAME),
            _rpm_int_list(tags, _RPM_REQUIREFLAGS),
            _rpm_str_list(tags, _RPM_REQUIREVERSION),
            mappings,
        )
        provides = _map_rpm_provides(_rpm_str_list(tags, _RPM_PROVIDENAME), mappings, pkgname)
        res.depends = depends
        res.provides = provides
        if skipped_deps:
            res.notes.append(f"Skipped RPM dependencies (not portable): {', '.join(skipped_deps[:8])}")

        install_text, kept_scripts, skipped_scripts = _translate_rpm_scripts(tags)
        res.scripts = kept_scripts
        res.install_text = install_text or ""
        if install_text:
            res.scan_texts["rpm-INSTALL"] = install_text
            with open(os.path.join(pkgroot, ".INSTALL"), "w", encoding="utf-8") as f:
                f.write(install_text)
            res.notes.append(f"Translated RPM scriptlets to .INSTALL: {', '.join(kept_scripts)}")
            res.notes.extend(_partial_port_notes(install_text, ".INSTALL"))
        if skipped_scripts:
            res.notes.append(
                f"Skipped RPM scriptlets (need manual Arch port): {', '.join(skipped_scripts)}"
            )

        size_list = _rpm_int_list(tags, _RPM_SIZE)
        size_bytes = size_list[0] if size_list and size_list[0] > 0 else 0
        if not size_bytes:
            for root, _dirs, files in os.walk(pkgroot):
                for fname in files:
                    p = os.path.join(root, fname)
                    if os.path.islink(p):
                        continue
                    try:
                        size_bytes += os.path.getsize(p)
                    except OSError:
                        pass

        builddate = int(time.time())
        packager = "OmniPM Convert (from RPM)"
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
                f"license = {license_text or 'unknown'}",
            ]
        )
        for dep in depends:
            pkginfo_lines.append(f"depend = {dep}")
        for prov in provides:
            pkginfo_lines.append(f"provides = {prov}")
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
            "buildtool = omnipm",
            f"buildtoolver = {__version__}",
        ]
        with open(os.path.join(pkgroot, ".BUILDINFO"), "w", encoding="utf-8") as f:
            f.write("\n".join(buildinfo_lines) + "\n")

        if not _write_mtree(pkgroot, builddate):
            res.notes.append("Warning: could not generate .MTREE (package still contains .PKGINFO/.BUILDINFO).")

        pkgfile, archive_error, used_fallback = _archive_package(pkgroot, out_dir, pkgname, pkgver, arch)
        if archive_error or not pkgfile:
            res.error = archive_error or "Failed to create package."
            return res
        if used_fallback:
            res.notes.append("Created uncompressed .pkg.tar (bsdtar --zstd unavailable).")

        res.ok = True
        res.target_package = pkgfile
        res.install_path = pkgfile
        for _soname_warning in _elf_host_soname_warnings(pkgroot):
            res.notes.append(_soname_warning)
        res.notes.append(f"Converted {pkgname} ({rpm_arch_raw}) -> {arch} pacman package")
        if not kept_scripts and not skipped_scripts:
            res.notes.append("No RPM scriptlets required translation.")
        return res


# ---------------------------------------------------------------------------
# Arch .INSTALL script translation (for reverse conversions)
# ---------------------------------------------------------------------------

_ARCH_INSTALL_FUNCTIONS = {
    "pre_install",
    "post_install",
    "pre_upgrade",
    "post_upgrade",
    "pre_remove",
    "post_remove",
}


# Key under which helper function definitions (anything in .INSTALL that is
# not a pre_*/post_* function) are stored by _parse_arch_install_script.
_ARCH_INSTALL_HELPERS_KEY = "__arch_helpers__"


def _parse_arch_install_script(text: str) -> Dict[str, str]:
    """Parse shell functions from an Arch .INSTALL script by name.

    Helper functions defined outside the pre_*/post_* set are kept together
    under ``_ARCH_INSTALL_HELPERS_KEY`` so generated scripts do not call
    undefined functions.
    """
    bodies: Dict[str, str] = {}
    helpers: List[str] = []
    current: Optional[str] = None
    is_helper = False
    buf: List[str] = []
    for line in text.splitlines():
        if current is None:
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{", line)
            if m:
                current = m.group(1)
                is_helper = current not in _ARCH_INSTALL_FUNCTIONS
                buf = [line] if is_helper else []
            continue
        # Only a top-level closing brace ends the function. Nested shell
        # functions (for example handle_triggers() inside post_install after
        # converting a Debian postinst) have indented closing braces and must
        # stay in the body instead of truncating it.
        if line.rstrip() == "}":
            if is_helper:
                buf.append(line)
                helpers.append("\n".join(buf))
            else:
                bodies[current] = "\n".join(buf).strip("\n")
            current = None
            buf = []
            continue
        buf.append(line)
    if helpers:
        bodies[_ARCH_INSTALL_HELPERS_KEY] = "\n\n".join(helpers)
    return bodies


_HELPER_FUNC_RE = re.compile(
    r"(?ms)^([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{.*?^\}"
)

# A command whose name comes from a variable, e.g. "_${ver//./_}_changes".
_DYNAMIC_CALL_RE = re.compile(r'(?m)^\s*(?:"|\$|eval\b|exec\b)')


def _select_arch_helpers(bodies: Dict[str, str], used_text: str) -> str:
    """Return only the Arch .INSTALL helper functions ``used_text`` calls.

    Unused helpers are dropped so generated scripts do not carry unrelated
    code (for example bash-only helpers in an xbps /bin/sh script). If the
    kept text or a kept helper calls a function through a variable, keep all
    helpers because the target cannot be determined statically.
    """
    helper_text = bodies.get(_ARCH_INSTALL_HELPERS_KEY, "").strip("\n")
    if not helper_text:
        return ""
    defs = [(m.group(1), m.group(0)) for m in _HELPER_FUNC_RE.finditer(helper_text)]
    if not defs:
        return helper_text
    by_name = dict(defs)
    chosen: List[str] = []
    seen: set[str] = set()
    pending = [used_text]
    while pending:
        text = pending.pop(0)
        if _DYNAMIC_CALL_RE.search(text):
            return helper_text
        for name, body in defs:
            if name in seen or name not in by_name:
                continue
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", text):
                seen.add(name)
                chosen.append(body)
                pending.append(body)
    if not chosen:
        return ""
    order = [name for name, _body in defs if name in seen]
    return "\n\n".join(by_name[name] for name in order)


_TEST_EQ1_RE = re.compile(
    r'\[\s*"?\$1"?\s*(?:-eq\s*1|=+\s*"?1"?)\s*\]|\btest\s+"?\$1"?\s+-eq\s+1\b'
)
_TEST_EQ2_RE = re.compile(
    r'\[\s*"?\$1"?\s*(?:-eq\s*2|=+\s*"?2"?)\s*\]|\btest\s+"?\$1"?\s+-eq\s+2\b'
)
_DOLLAR1_RE = re.compile(r"\$\{1\}|\$1(?![0-9])")
_DOLLAR2_RE = re.compile(r"\$\{2\}|\$2(?![0-9])")
# $1/$2 in any form, including parameter expansions like ${1%%[!0-9]*}.
_DOLLAR1_EXP_RE = re.compile(r"\$\{1[^}]*\}|\$1(?![0-9])")
_DOLLAR2_EXP_RE = re.compile(r"\$\{2[^}]*\}|\$2(?![0-9])")
_DOLLAR1_STRIP_RE = re.compile(r"\$\{1(##?|%%?)([^}]*)\}")


def _shell_strip(op: str, pattern: str, value: str) -> Optional[str]:
    """Evaluate the shell pattern-strip operators for a fixed value.

    ``op`` is one of #, ##, %, %%. Patterns support the usual glob syntax
    (fnmatch, including [!0-9] character classes). Returns None when the
    pattern cannot be evaluated.
    """
    import fnmatch

    if op in ("#", "##"):
        lengths = range(len(value) + 1)
        if op == "##":
            lengths = reversed(lengths)
        for i in lengths:
            if fnmatch.fnmatchcase(value[:i], pattern):
                return value[i:]
        return value  # no match: shell leaves the value unchanged
    if op in ("%", "%%"):
        lengths = range(len(value) + 1)
        if op == "%%":
            lengths = reversed(lengths)
        for i in lengths:
            if fnmatch.fnmatchcase(value[len(value) - i:], pattern):
                return value[: len(value) - i]
        return value  # no match: shell leaves the value unchanged
    return None


def _subst_dollar1_expansions(text: str, new_version: str) -> Optional[str]:
    """Replace ${1...} expansions with values derived from the new version.

    Returns None if an expansion is not understood or if a parameter form
    remains after substitution.
    """
    failed = False

    def repl(m: re.Match) -> str:
        nonlocal failed
        result = _shell_strip(m.group(1), m.group(2), new_version)
        if result is None:
            failed = True
            return m.group(0)
        return result

    text = _DOLLAR1_STRIP_RE.sub(repl, text)
    if failed:
        return None
    text = _DOLLAR1_RE.sub(new_version, text)
    if _DOLLAR1_EXP_RE.search(text):
        return None
    return text




def _deb_transform_body(
    body: str, *, upgrade: bool, keep_dollar2: bool, new_version: str, is_remove: bool = False
) -> Optional[str]:
    """Transform an Arch .INSTALL body for a Debian maintainer script.

    Arch install/upgrade functions receive the new version in $1 and (for
    upgrade functions) the old version in $2; Debian postinst/preinst
    upgrade cases receive the old version in $2 too, so vercmp-style $2
    guards carry over directly there. $1 forms (including ${1%%...}
    expansions) are replaced by the literal new version in install/upgrade
    contexts. Remove contexts have no version in $1, so any remaining
    $1/$2 reference makes the body unusable.
    """
    text = body
    if upgrade:
        text = _TEST_EQ2_RE.sub("true", text)
        text = _TEST_EQ1_RE.sub("false", text)
        text = _subst_dollar1_expansions(text, new_version)
        if text is None:
            return None
        if _DOLLAR2_EXP_RE.search(text) and not keep_dollar2:
            return None
    elif is_remove:
        text = _TEST_EQ1_RE.sub("true", text)
        text = _TEST_EQ2_RE.sub("false", text)
        if _DOLLAR1_EXP_RE.search(text) or _DOLLAR2_EXP_RE.search(text):
            return None
    else:  # install
        text = _TEST_EQ1_RE.sub("true", text)
        text = _TEST_EQ2_RE.sub("false", text)
        text = _subst_dollar1_expansions(text, new_version)
        if text is None:
            return None
        if _DOLLAR2_EXP_RE.search(text):
            return None
    return text


_HEREDOC_START_RE = re.compile(
    r"<<(?!<)(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))"
)


def _emit_indented_lines(body: str, indent: str) -> List[str]:
    """Indent shell lines for a block, leaving heredoc bodies untouched.

    Heredoc content and its terminator line must keep their original
    columns; indenting the terminator stops it matching and breaks the
    script syntax.
    """
    out: List[str] = []
    pending: List[Tuple[bool, str]] = []
    current: Optional[Tuple[bool, str]] = None
    for line in body.splitlines():
        if current is not None:
            out.append(line)
            strip_tabs, delim = current
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate == delim:
                current = pending.pop(0) if pending else None
            continue
        out.append(f"{indent}{line}" if line.strip() else "")
        for m in _HEREDOC_START_RE.finditer(line):
            delim = next(g for g in m.groups()[1:] if g is not None)
            pending.append((m.group(1) == "-", delim))
        if pending:
            current = pending.pop(0)
    return out


def _shell_function(name: str, body: str) -> str:
    """Wrap a translated Arch function body in a shell function.

    Arch runs pre_*/post_* as functions, so bodies may use local variables
    and return. Generated maintainer scripts and scriptlets run at top level
    unless wrapped, where local is invalid.
    """
    lines = [f"{name}() {{"]
    lines.extend(_emit_indented_lines(body, "  "))
    lines.append("}")
    return "\n".join(lines)


# bash-only shell constructs that dash (Debian /bin/sh) rejects.
_BASHISM_RE = re.compile(
    r"\[\[|(?<!\$)\(\(|\b(?:function|select|source)\s|\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*\(|\$\{?[A-Za-z_][A-Za-z0-9_]*\[|"
    r"\$\{[A-Za-z_][A-Za-z0-9_]*/|\$\{[A-Za-z_][A-Za-z0-9_]*:[^=?+\-]|\$\{[A-Za-z_][A-Za-z0-9_]*\^|"
    r"\[[^\]\n]*==[^\]\n]*\]"
)

# Debian scripts call Arch's vercmp command; replace it with a dpkg-based helper.
_DEB_VERCMP_HELPER = (
    "vercmp() {\n"
    '  if dpkg --compare-versions "$1" lt "$2" 2>/dev/null; then\n'
    "    echo -1\n"
    '  elif dpkg --compare-versions "$1" gt "$2" 2>/dev/null; then\n'
    "    echo 1\n"
    "  else\n"
    "    echo 0\n"
    "  fi\n"
    "}\n"
)


def _arch_install_to_deb_scripts(bodies: Dict[str, str], new_version: str) -> Tuple[Dict[str, str], List[str]]:
    """Map Arch .INSTALL functions to Debian maintainer scripts.

    Returns (scripts, skipped_function_names). Bodies are transformed only
    where argument semantics can be made equivalent; anything else is skipped.
    """
    contexts = {
        "preinst": [("install", "pre_install", False, False), ("upgrade", "pre_upgrade", True, True)],
        "postinst": [("install", "post_install", False, False), ("upgrade", "post_upgrade", True, True)],
        "prerm": [("remove", "pre_remove", False, False), ("upgrade", "pre_upgrade", True, False)],
        "postrm": [("remove", "post_remove", False, False), ("upgrade", "post_upgrade", True, False)],
    }
    scripts: Dict[str, str] = {}
    kept_funcs: set[str] = set()
    candidate_funcs: set[str] = set()
    for script_name, cases in contexts.items():
        parts: List[Tuple[str, str]] = []
        for case_value, func_name, is_upgrade, keep2 in cases:
            body = bodies.get(func_name)
            if body is None or not body.strip() or _script_body_is_trivial(body):
                continue
            candidate_funcs.add(func_name)
            transformed = _deb_transform_body(
                body,
                upgrade=is_upgrade,
                keep_dollar2=keep2,
                new_version=new_version,
                is_remove=(case_value == "remove"),
            )
            if transformed is None:
                continue
            kept_funcs.add(func_name)
            parts.append((case_value, transformed))
        if not parts:
            continue
        combined = "\n".join(body for _case, body in parts)
        helpers = _select_arch_helpers(bodies, combined)
        all_code = f"{helpers}\n{combined}" if helpers else combined
        lines = ["#!/bin/bash" if _BASHISM_RE.search(all_code) else "#!/bin/sh", "set -e"]
        if helpers:
            lines.append(helpers)
        if re.search(r"\bvercmp\b", all_code):
            lines.append(_DEB_VERCMP_HELPER.rstrip("\n"))
        case_entries: List[Tuple[str, str]] = []
        for case_value, body in parts:
            func_name = f"__omni_{script_name}_{case_value}"
            lines.append(_shell_function(func_name, body))
            case_entries.append((case_value, func_name))
        lines.append('case "$1" in')
        for case_value, func_name in case_entries:
            lines.append(f"  {case_value})")
            lines.append(f'    {func_name} "$@"')
            lines.append("    ;;")
        lines.append("esac")
        lines.append("exit 0")
        scripts[script_name] = "\n".join(lines) + "\n"
    return scripts, sorted(candidate_funcs - kept_funcs)


def _rpm_transform_body(body: str, func_name: str, new_version: str) -> Optional[str]:
    text = body
    if func_name in ("pre_upgrade", "post_upgrade"):
        text = _TEST_EQ2_RE.sub("true", text)
        text = _TEST_EQ1_RE.sub("false", text)
        text = _subst_dollar1_expansions(text, new_version)
        if text is None or _DOLLAR2_EXP_RE.search(text):
            return None
    elif func_name in ("pre_remove", "post_remove"):
        text = _TEST_EQ1_RE.sub("true", text)
        text = _TEST_EQ2_RE.sub("false", text)
        if _DOLLAR1_EXP_RE.search(text) or _DOLLAR2_EXP_RE.search(text):
            return None
    else:  # pre_install / post_install: $1 -eq 1 tests stay valid in RPM (fresh install == 1)
        protected: List[str] = []

        def _protect(m: re.Match) -> str:
            protected.append(m.group(0))
            return f"__OMNI_EQ1_{len(protected) - 1}__"

        stripped = _TEST_EQ2_RE.sub("false", text)
        stripped = _TEST_EQ1_RE.sub(_protect, stripped)
        stripped = _subst_dollar1_expansions(stripped, new_version)
        if stripped is None or _DOLLAR2_EXP_RE.search(stripped):
            return None
        for i, expr in enumerate(protected):
            stripped = stripped.replace(f"__OMNI_EQ1_{i}__", expr)
        return stripped
    return text


def _arch_install_to_rpm_scriptlets(
    bodies: Dict[str, str], new_version: str
) -> Tuple[Dict[int, str], List[str]]:
    order = [
        (_RPM_PREIN, "pre_install"),
        (_RPM_PREIN, "pre_upgrade"),
        (_RPM_POSTIN, "post_install"),
        (_RPM_POSTIN, "post_upgrade"),
        (_RPM_PREUN, "pre_remove"),
        (_RPM_POSTUN, "post_remove"),
    ]
    combined: Dict[int, List[Tuple[str, str]]] = {
        _RPM_PREIN: [], _RPM_POSTIN: [], _RPM_PREUN: [], _RPM_POSTUN: []
    }
    skipped: List[str] = []
    for tag, func_name in order:
        body = bodies.get(func_name)
        if body is None or not body.strip() or _script_body_is_trivial(body):
            continue
        transformed = _rpm_transform_body(body, func_name, new_version)
        if transformed is None:
            if func_name not in skipped:
                skipped.append(func_name)
            continue
        combined[tag].append((func_name, transformed))
    scriptlets = {}
    for tag, entries in combined.items():
        if not entries:
            continue
        text = "\n".join(body for _func_name, body in entries)
        helpers = _select_arch_helpers(bodies, text)
        blocks: List[str] = []
        calls: List[str] = []
        for func_name, body in entries:
            generated_name = f"__omni_{func_name}"
            blocks.append(_shell_function(generated_name, body))
            calls.append(f'{generated_name} "$@"')
        prefix = f"{helpers}\n\n" if helpers else ""
        scriptlets[tag] = prefix + "\n".join(blocks) + "\n" + "\n".join(calls) + "\n"
    return scriptlets, sorted(skipped)


# ---------------------------------------------------------------------------
# Arch -> Debian conversion
# ---------------------------------------------------------------------------

# Arch -> Debian dependency renames. Complements DEB_TO_ARCH_DEP; Arch names
# not in this map fall back to the Arch name as-is (many packages are
# identically named in Debian).
ARCH_TO_DEB_DEP = {
    "glibc": "libc6",
    "gcc-libs": "libstdc++6",
    "libstdc++": "libstdc++6",
    "libgcc": "libgcc-s1",
    "gtk3": "libgtk-3-0",
    "gtk4": "libgtk-4-1",
    "libadwaita": "libadwaita-1-0",
    "libdrm": "libdrm2",
    "libglvnd": "libgl1",
    "mesa": "libgl1-mesa-dri",
    "systemd-libs": "libsystemd0",
    "dbus": "libdbus-1-3",
    "sqlite": "libsqlite3-0",
    "openssl": "libssl3",
    "libcrypto": "libssl3",
    "libssl": "libssl3",
    "zlib": "zlib1g",
    "bzip2": "libbz2-1.0",
    "xz": "liblzma5",
    "ncurses": "libncurses6",
    "readline": "libreadline8",
    "libffi": "libffi8",
    "curl": "libcurl4",
    "libgit2": "libgit2-1.9",
    "dconf": "dconf-cli",
    "gvfs-afc": "gvfs-backends",
    "gvfs-dnssd": "gvfs-backends",
    "gvfs-goa": "gvfs-backends",
    "gvfs-mtp": "gvfs-backends",
    "gvfs-nfs": "gvfs-backends",
    "gvfs-smb": "gvfs-backends",
    "poppler": "poppler-utils",
    "tomlplusplus": "libtomlplusplus-dev",
    "libpng": "libpng16-16",
    "libjpeg-turbo": "libjpeg62-turbo",
    "freetype2": "libfreetype6",
    "fontconfig": "libfontconfig1",
    "expat": "libexpat1",
    "libxml2": "libxml2",
    "glib2": "libglib2.0-0",
    "python": "python3",
    "perl": "perl",
    "fortune-mod": "fortune-mod",
    "util-linux-libs": "libblkid1",
    "pcre2": "libpcre2-8-0",
    "pcre": "libpcre3",
    "libselinux": "libselinux1",
    "libargon2": "libargon2-1",
    "cryptsetup": "cryptsetup",
    "device-mapper": "libdevmapper1.02.1",
    "gpgme": "libgpgme11",
    "libassuan": "libassuan0",
    "libgcrypt": "libgcrypt20",
    "libgpg-error": "libgpg-error0",
    "libsodium": "libsodium23",
    "lz4": "liblz4-1",
    "zstd": "libzstd1",
    "brotli": "libbrotli1",
    "libcap": "libcap2",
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
    "libpulse": "libpulse0",
    "libxtst": "libxtst6",
    "libxcomposite": "libxcomposite1",
    "libxdamage": "libxdamage1",
    "libxss": "libxss1",
    "gstreamer": "libgstreamer1.0-0",
    "gst-plugins-base-libs": "libgstreamer-plugins-base1.0-0",
    "vulkan-icd-loader": "libvulkan1",
    "json-c": "libjson-c5",
    "pam": "libpam0g",
    "alsa-lib": "libasound2",
    "libusb": "libusb-1.0-0",
    "libgudev": "libgudev-1.0-0",
    "nss": "libnss3",
    "nspr": "libnspr4",
    "libsoup3": "libsoup-3.0-0",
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
    "libarchive": "libarchive13",
    "libpcap": "libpcap0.8",
    "libevent": "libevent-2.1-7",
    "libuv": "libuv1",
    "libseccomp": "libseccomp2",
}

# Debian splits some Arch sonames into separate packages. This map overrides
# the ARCH_TO_DEB_DEP lookup for those sonames.
_ARCH_SONAME_TO_DEB_OVERRIDE = {
    "libgstgl-1.0": "libgstreamer-gl1.0-0",
    "libatopology": "libatopology2",
    "libauparse": "libauparse0",
    "libgnutls-openssl": "libgnutls-openssl27",
    "libgnutlsxx": "libgnutlsxx30",
    "libgssapi_krb5": "libgssapi-krb5-2",
    "libgssrpc": "libgssrpc4",
    "libk5crypto": "libk5crypto3",
    "libkadm5clnt_mit": "libkadm5clnt-mit12",
    "libkadm5srv_mit": "libkadm5srv-mit12",
    "libkdb5": "libkdb5-10",
    "libkdb_ldap": "krb5-kdc-ldap",
    "libkrad": "libkrad0",
    "libkrb5support": "libkrb5support0",
    "libhogweed": "libhogweed6",
    "libgmpxx": "libgmpxx4ldbl",
    "libkeyutils": "libkeyutils1",
    "libcom_err": "libcom-err2",
    "libss": "libss2",
    "libe2p": "libext2fs2",
    "libext2fs": "libext2fs2",
    "liblmdb": "liblmdb0",
    "libevent_core-2.1": "libevent-core-2.1-7",
    "libevent_extra-2.1": "libevent-extra-2.1-7",
    "libevent_pthreads-2.1": "libevent-pthreads-2.1-7",
    "libevent_openssl-2.1": "libevent-openssl-2.1-7",
    "libdconf": "libdconf1",
}

# Arch packages with no Debian equivalent. They are dropped from generated
# Debian Depends/Recommends with a note instead of emitting a name that
# apt cannot resolve.
ARCH_DROP_DEBS = {"xdg-terminal-exec"}

_ARCH_SONAME_RE = re.compile(r"^(.+?)\.so(?:\.[0-9][0-9.]*)?$", re.IGNORECASE)


def _arch_soname_libbase(base: str) -> Optional[str]:
    """Return the library base of an Arch soname dependency, if it is one.

    Arch .PKGINFO entries such as ``libcrypto.so=4-64`` pin an exact soname
    (``libcrypto.so.4``) instead of naming a package. The version has no
    meaning for Debian/RPM/xbps packages, so callers map the winning package
    instead of keeping the constraint.
    """
    match = _ARCH_SONAME_RE.match((base or "").strip())
    if not match:
        return None
    return match.group(1).strip().lower()


_ARCH_TO_DEB_ARCH = {
    "x86_64": "amd64",
    # CachyOS/Arch micro-architecture builds are still x86_64 packages.
    "x86_64_v2": "amd64",
    "x86_64_v3": "amd64",
    "x86_64_v4": "amd64",
    "aarch64": "arm64",
    "armv7h": "armhf",
    "i686": "i386",
    "any": "all",
    "ppc64le": "ppc64el",
    "s390x": "s390x",
    "riscv64": "riscv64",
}


# Known Arch soname majors provided by the mapped provider packages.
_ARCH_SONAME_MAJOR = {
    "libcrypto": "3",
    "libssl": "3",
    "libarchive": "13",
    "libpcap": "1",
    "libseccomp": "2",
    "libevent-2.1": "7",
    "libevent_core-2.1": "7",
    "libevent_extra-2.1": "7",
    "libevent_openssl-2.1": "7",
    "libevent_pthreads-2.1": "7",
}


def _arch_soname_pin_warning(base: str, ver: str) -> Optional[str]:
    """Warn when a pinned Arch soname version differs from the provider's soname."""
    libbase = _arch_soname_libbase(base)
    if libbase is None:
        return None
    known = _ARCH_SONAME_MAJOR.get(libbase)
    if not known:
        return None
    pin = ""
    if ver:
        m = re.match(r"^(\d+)", ver.strip())
        if m:
            pin = m.group(1)
    if not pin:
        m = re.search(r"\.so\.(\d+)", base)
        if m:
            pin = m.group(1)
    if pin and pin != known:
        return (
            f"unresolved soname dependency {base}{('=' + ver) if ver else ''}: "
            f"provider provides soname {known}, not {pin}"
        )
    return None


def _parse_pkginfo(text: str) -> Dict[str, object]:
    """Parse pacman .PKGINFO (key = value per line; multi-value keys repeat).

    Returns a dict with scalar fields plus lists for depend/optdepend/
    provides/conflict/replaces.
    """
    data: Dict[str, object] = {}
    depends: List[str] = []
    optdepends: List[str] = []
    provides: List[str] = []
    conflicts: List[str] = []
    replaces: List[str] = []
    licenses: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "depend":
            depends.append(v)
        elif k == "optdepend":
            optdepends.append(v)
        elif k == "provides":
            provides.append(v)
        elif k == "conflict":
            conflicts.append(v)
        elif k == "replaces":
            replaces.append(v)
        elif k == "license":
            licenses.append(v)
            data[k] = v
        else:
            data[k] = v
    data["depend"] = depends
    data["optdepend"] = optdepends
    data["provides"] = provides
    data["conflict"] = conflicts
    data["replaces"] = replaces
    data["licenses"] = licenses
    return data


def _arch_to_deb_arch(arch: str) -> Optional[str]:
    return _ARCH_TO_DEB_ARCH.get((arch or "").strip().lower())


def _map_arch_to_deb_name(name: str, mappings) -> Optional[str]:
    n = (name or "").strip()
    if not n:
        return n
    # Arch dep format: name[op version] with op attached (e.g. glibc>=2.39).
    # Debian format:   name (op version) with parenthesised constraint.
    m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", n)
    if m:
        base = m.group(1).strip()
        op = m.group(2) or ""
        ver = (m.group(3) or "").strip()
    else:
        base = n
        op = ""
        ver = ""
    libbase = _arch_soname_libbase(base)
    if libbase is not None:
        if _arch_soname_pin_warning(base, ver):
            return None
        arch_pkg = _RPM_SONAME_DEP.get(libbase)
        deb = _ARCH_SONAME_TO_DEB_OVERRIDE.get(libbase)
        if deb is None:
            deb = ARCH_TO_DEB_DEP.get(arch_pkg) if arch_pkg else None
        if deb is None and mappings:
            try:
                from .mappings import translate_with_mappings

                _canon, candidates, _desc = translate_with_mappings(
                    mappings, arch_pkg or libbase, "arch", "debian", profile="runtime"
                )
                if candidates:
                    deb = candidates[0]
            except Exception:
                pass
        # Drop soname constraints and unresolved soname entries: the
        # version pin is Arch-only, and the explicit provider package
        # dependency (when present) is already mapped separately.
        return deb
    if base in ARCH_DROP_DEBS:
        return None
    deb = None
    if base in ARCH_TO_DEB_DEP:
        deb = ARCH_TO_DEB_DEP[base]
    elif mappings:
        try:
            from .mappings import translate_with_mappings

            _canon, candidates, _desc = translate_with_mappings(mappings, base, "arch", "debian", profile="runtime")
            if candidates:
                deb = candidates[0]
        except Exception:
            pass
    if deb is None:
        deb = base
    if op and ver:
        return f"{deb} ({op} {_sanitize_deb_version(ver)})"
    return deb


def _map_arch_provides_to_deb(provides: List[str]) -> List[str]:
    """Convert Arch .PKGINFO provides entries to Debian Provides syntax.

    Arch soname provides (e.g. libcrypto.so=4-64) are not Debian package
    names, so they are dropped; versioned provides use Debian's
    ``name (= version)`` form.
    """
    out: List[str] = []
    for prov in provides or []:
        text = str(prov).strip()
        if not text:
            continue
        m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", text)
        if m:
            base, op, ver = m.group(1).strip(), m.group(2), m.group(3).strip()
        else:
            base, op, ver = text, "", ""
        if _arch_soname_libbase(base) is not None:
            continue
        entry = base
        if op == "=" and ver:
            entry = f"{base} (= {_sanitize_deb_version(ver)})"
        if entry and entry not in out:
            out.append(entry)
    return out


def _map_arch_dependency_field(
    deps: List[str],
    mappings,
    *,
    strip_description: bool = False,
    notes: Optional[List[str]] = None,
) -> List[str]:
    """Map Arch depend/optdepend entries (may include version ops) to Debian names.

    With ``strip_description`` (for optdepends), a trailing ``: description``
    is dropped first so description words are not mistaken for packages.
    Unresolved soname dependencies are reported through ``notes``.
    """
    out: List[str] = []
    for dep in deps or []:
        dep = (dep or "").strip()
        if strip_description:
            dep = re.split(r":\s", dep, maxsplit=1)[0].strip()
        if not dep:
            continue
        m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", dep)
        if m:
            base, ver = m.group(1).strip(), (m.group(3) or "").strip()
        else:
            base, ver = dep, ""
        if base.startswith("lib32-"):
            if base not in out:
                out.append(base)
            continue
        libbase = _arch_soname_libbase(base)
        if libbase is not None:
            issue = _arch_soname_pin_warning(base, ver)
            if issue and notes is not None:
                notes.append(f"Dropped {issue}")
            if issue:
                continue
        mapped = _map_arch_to_deb_name(dep, mappings)
        if not mapped:
            if notes is not None:
                if libbase is not None:
                    notes.append(f"Dropped unresolved soname dependency (no Debian provider mapping): {dep}")
                else:
                    notes.append(f"Dropped dependency with no Debian equivalent: {dep}")
            continue
        if mapped not in out:
            out.append(mapped)
    return out


def convert_arch_to_deb_package(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a local .pkg.tar.zst/.pkg.tar path or URL into a Debian .deb package."""
    if source.lower().startswith("http://"):
        return ConvertResult(ok=False, source=source, source_kind="arch", error="Refusing insecure http:// URL; use https://")
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    if is_url:
        try:
            local = _download_file(source, out_dir)
        except Exception as e:
            return ConvertResult(ok=False, source=source, source_kind="arch", error=f"Download failed: {e}")
        return _convert_local_arch(local, out_dir, source_label=source)
    return _convert_local_arch(source, out_dir, source_label=source)


def _convert_local_arch(pkg_path: str, out_dir: str, source_label: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=source_label or pkg_path, source_kind="arch")
    if not os.path.exists(pkg_path):
        res.error = f"File not found: {pkg_path}"
        return res
    for tool in ("bsdtar", "ar", "xz"):
        if not _which(tool):
            res.error = f"Required tool missing: {tool}"
            return res

    try:
        from .mappings import load_mappings

        mappings = load_mappings()
    except Exception:
        mappings = {}

    with tempfile.TemporaryDirectory(prefix="omni-arch2deb-") as td:
        extract = os.path.join(td, "extract")
        os.makedirs(extract)
        code, _out, err = _safe_extract_archive(os.path.abspath(pkg_path), extract, label="Arch package")
        if code != 0:
            res.error = f"Failed to extract Arch package: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        pkginfo_path = os.path.join(extract, ".PKGINFO")
        if not os.path.exists(pkginfo_path):
            res.error = "Arch package missing .PKGINFO."
            return res
        with open(pkginfo_path, "r", encoding="utf-8", errors="ignore") as f:
            pkginfo = _parse_pkginfo(f.read())

        pkgname = (pkginfo.get("pkgname") or "").strip().lower()
        raw_version = (pkginfo.get("pkgver") or "").strip()
        # .PKGINFO uses `arch`; .BUILDINFO uses `pkgarch` -- accept either.
        arch_raw = str(pkginfo.get("arch") or pkginfo.get("pkgarch") or "").strip().lower()
        arch = _arch_to_deb_arch(arch_raw)
        if arch is None:
            res.error = f"Unknown Arch architecture {arch_raw!r}; cannot convert."
            return res
        desc = (pkginfo.get("pkgdesc") or pkgname).strip()
        url = (pkginfo.get("url") or "").strip()
        license_text = (pkginfo.get("license") or "unknown").strip()

        if not _PKGNAME_RE.match(pkgname):
            res.error = f"Invalid Arch package name for conversion: {pkgname!r}"
            return res
        if not raw_version:
            res.error = "Arch package missing pkgver."
            return res

        version = _sanitize_deb_version(raw_version)
        res.pkgname = pkgname
        res.pkgver = version
        res.arch = arch

        depends = _map_arch_dependency_field(list(pkginfo.get("depend", [])), mappings, notes=res.notes)
        optdepends = _map_arch_dependency_field(
            list(pkginfo.get("optdepend", [])), mappings, strip_description=True, notes=res.notes
        )
        provides = _map_arch_provides_to_deb(list(pkginfo.get("provides", [])))
        conflicts = _map_arch_dependency_field(list(pkginfo.get("conflict", [])), mappings, notes=res.notes)
        replaces = _map_arch_dependency_field(list(pkginfo.get("replaces", [])), mappings, notes=res.notes)

        res.depends = depends
        res.optdepends = optdepends
        res.provides = provides

        # Translate simple Arch .INSTALL functions to Debian maintainer
        # scripts; bodies referencing $1/$2 are skipped (argument semantics
        # differ between Arch and Debian script calling conventions).
        deb_scripts: Dict[str, str] = {}
        install_script = os.path.join(extract, ".INSTALL")
        if os.path.exists(install_script) and os.path.getsize(install_script) > 0:
            with open(install_script, "r", encoding="utf-8", errors="ignore") as fh:
                install_bodies = _parse_arch_install_script(fh.read())
            deb_scripts, skipped_funcs = _arch_install_to_deb_scripts(install_bodies, version)
            # Block 6: bash -n gate + scan coverage for arch->deb.
            deb_scripts = {k: v for k, v in deb_scripts.items() if _bash_syntax_ok(v)}
            res.scan_texts.update({f"deb-{k}": v for k, v in deb_scripts.items()})
            if deb_scripts:
                res.install_text = "\n".join(deb_scripts.values())
                res.notes.append(
                    f"Translated Arch .INSTALL functions to Debian scripts: {', '.join(sorted(deb_scripts))}"
                )
                for _name, _script in sorted(deb_scripts.items()):
                    res.notes.extend(_partial_port_notes(_script, _name))
            if skipped_funcs:
                res.notes.append(
                    f"Skipped Arch .INSTALL functions referencing $1/$2 (need manual port): {', '.join(sorted(skipped_funcs))}"
                )
            if not deb_scripts and not skipped_funcs:
                res.notes.append("Arch .INSTALL script was empty/trivial; nothing to translate.")

        # Separate control metadata from payload (keep directory entries so
        # permissions/ownership of directories survive into the .deb).
        control_top = {".PKGINFO", ".MTREE", ".BUILDINFO", ".INSTALL"}
        payload_files: List[str] = []
        regular_files: List[str] = []
        size_bytes = 0
        for root, dirs, files in os.walk(extract):
            dirs.sort()
            files.sort()
            for dname in dirs:
                rel = os.path.relpath(os.path.join(root, dname), extract)
                if rel.split(os.sep)[0] in control_top:
                    continue
                payload_files.append(rel)
            for fname in files:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, extract)
                if rel.split(os.sep)[0] in control_top:
                    continue
                if os.path.islink(full) or os.path.isfile(full):
                    payload_files.append(rel)
                    if os.path.isfile(full) and not os.path.islink(full):
                        regular_files.append(rel)
                        try:
                            size_bytes += os.path.getsize(full)
                        except OSError:
                            pass
        installed_kib = (size_bytes + 1023) // 1024
        if payload_files and installed_kib == 0:
            installed_kib = 1
        payload_files = sorted(set(payload_files))

        # Build data.tar.xz from payload
        data_tar = os.path.join(td, "data.tar.xz")
        if payload_files:
            input_data = b"\0".join(p.encode("utf-8") for p in sorted(payload_files)) + b"\0"
            code, _out, err = _run(
                [
                    "bsdtar",
                    "--no-recursion",
                    "--uid",
                    "0",
                    "--gid",
                    "0",
                    "--uname",
                    "root",
                    "--gname",
                    "root",
                    "-caf",
                    data_tar,
                    "--format=ustar",
                    "--null",
                    "--files-from",
                    "-",
                ],
                cwd=extract,
                input_data=input_data,
            )
        else:
            code, _out, err = _run(["bsdtar", "-caf", data_tar, "--format=ustar", "-T", "/dev/null"], cwd=extract)
        if code != 0 or not os.path.exists(data_tar):
            res.error = f"Failed to create data.tar: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        # Build control file
        control_lines = [
            f"Package: {pkgname}",
            f"Version: {version}",
            f"Architecture: {arch}",
            "Maintainer: OmniPM Convert (from Arch)",
            f"Installed-Size: {installed_kib}",
            f"Description: {desc}",
        ]
        if url:
            control_lines.append(f"Homepage: {url}")
        control_lines.append(f"License: {license_text}")
        if depends:
            control_lines.append(f"Depends: {', '.join(depends)}")
        if optdepends:
            control_lines.append(f"Recommends: {', '.join(optdepends)}")
        if provides:
            control_lines.append(f"Provides: {', '.join(provides)}")
        if conflicts:
            control_lines.append(f"Conflicts: {', '.join(conflicts)}")
        if replaces:
            control_lines.append(f"Replaces: {', '.join(replaces)}")
        control_text = "\n".join(control_lines) + "\n"

        control_tar = os.path.join(td, "control.tar.xz")
        control_dir = os.path.join(td, "control")
        os.makedirs(control_dir)
        with open(os.path.join(control_dir, "control"), "w", encoding="utf-8") as f:
            f.write(control_text)
        # md5sums for payload files (expected by dpkg/debsums conventions).
        md5_lines: List[str] = []
        for rel in sorted(regular_files):
            full = os.path.join(extract, rel)
            try:
                md5 = hashlib.md5()
                with open(full, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        md5.update(chunk)
                md5_lines.append(f"{md5.hexdigest()}  {rel}")
            except OSError:
                continue
        control_members = ["control"]
        if md5_lines:
            with open(os.path.join(control_dir, "md5sums"), "w", encoding="utf-8") as f:
                f.write("\n".join(md5_lines) + "\n")
            control_members.append("md5sums")
        for script_name, script_text in deb_scripts.items():
            script_path = os.path.join(control_dir, script_name)
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script_text)
            os.chmod(script_path, 0o755)
            control_members.append(script_name)
        code, _out, err = _run(
            [
                "bsdtar",
                "--uid",
                "0",
                "--gid",
                "0",
                "--uname",
                "root",
                "--gname",
                "root",
                "-caf",
                control_tar,
                "--format=ustar",
                *control_members,
            ],
            cwd=control_dir,
        )
        if code != 0 or not os.path.exists(control_tar):
            res.error = f"Failed to create control.tar: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        # Build .deb (ar archive: debian-binary, control.tar.xz, data.tar.xz)
        deb_name = f"{pkgname}_{version.replace(':', '%3a')}_{arch}.deb"
        deb_path = os.path.join(out_dir, deb_name)
        debian_binary = b"2.0\n"

        def _ar_member(name: str, data: bytes) -> bytes:
            nb = name.encode("ascii")[:16].ljust(16, b" ")
            ts = b"0".ljust(12, b" ")
            uid = b"0".ljust(6, b" ")
            gid = b"0".ljust(6, b" ")
            mode = b"100644".ljust(8, b" ")
            size = str(len(data)).encode().ljust(10, b" ")
            end = b"`\n"
            header = nb + ts + uid + gid + mode + size + end
            assert len(header) == 60, len(header)
            out = bytearray(header)
            out += data
            if len(data) % 2:
                out += b"\n"
            return bytes(out)

        with open(deb_path, "wb") as f:
            f.write(b"!<arch>\n")
            f.write(_ar_member("debian-binary", debian_binary))
            with open(control_tar, "rb") as cf:
                f.write(_ar_member("control.tar.xz", cf.read()))
            with open(data_tar, "rb") as df:
                f.write(_ar_member("data.tar.xz", df.read()))

        res.ok = True
        res.target_package = deb_path
        res.install_path = deb_path
        res.notes.append(f"Converted {pkgname} ({arch}) -> Debian .deb")
        return res


# ---------------------------------------------------------------------------
# Arch -> RPM conversion
# ---------------------------------------------------------------------------

ARCH_TO_RPM_DEP = {
    "glibc": "glibc",
    "gcc-libs": "libstdc++",
    "openssl": "openssl",
    "ncurses": "ncurses",
    "sqlite": "sqlite-libs",
    "zlib": "zlib",
    "xz": "xz-libs",
    "bzip2": "bzip2-libs",
    "libffi": "libffi",
    "readline": "readline",
    "curl": "libcurl",
    "libgit2": "libgit2",
    "gtk3": "gtk3",
    "gtk4": "gtk4",
    "libadwaita": "libadwaita",
    "systemd-libs": "systemd-libs",
    "dbus": "dbus-libs",
    "freetype2": "freetype",
    "fontconfig": "fontconfig",
    "expat": "expat",
    "libxml2": "libxml2",
    "glib2": "glib2",
    "python": "python3",
    "perl": "perl",
    "fortune-mod": "fortune-mod",
    "util-linux-libs": "util-linux-libs",
    "pcre2": "pcre2-libs",
    "pcre": "pcre2-libs",
    "libselinux": "libselinux",
    "cryptsetup": "cryptsetup-libs",
    "device-mapper": "device-mapper",
    "gpgme": "gpgme",
    "libgcrypt": "libgcrypt",
    "libsodium": "libsodium",
    "lz4": "lz4-libs",
    "zstd": "zstd-libs",
    "brotli": "brotli",
    "libcap": "libcap",
    "libdrm": "libdrm",
    "mesa": "mesa-filesystem",
    "libglvnd": "libglvnd",
    "libpng": "libpng",
    "libjpeg-turbo": "libjpeg-turbo",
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
    "libpulse": "pulseaudio-libs",
    "libxtst": "libXtst",
    "libxcomposite": "libXcomposite",
    "libxdamage": "libXdamage",
    "libxss": "libXScrnSaver",
    "gstreamer": "gstreamer1",
    "gst-plugins-base-libs": "gstreamer1-plugins-base",
    "vulkan-icd-loader": "vulkan-loader",
    "json-c": "json-c",
    "pam": "pam",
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
    "libp11-kit": "p11-kit",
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
    "libarchive": "libarchive",
    "libpcap": "libpcap",
    "libevent": "libevent",
    "libuv": "libuv",
    "libseccomp": "libseccomp",
}

# Fedora splits some Arch sonames into separate packages. This map overrides
# the ARCH_TO_RPM_DEP lookup for those sonames.
_ARCH_SONAME_TO_RPM_OVERRIDE = {
    "libgnutlsxx": "gnutls-c++",
    "libgmpxx": "gmp-c++",
    "libkeyutils": "keyutils-libs",
    "libcom_err": "libcom_err",
    "libss": "libss",
    "libe2p": "e2fsprogs-libs",
    "libext2fs": "e2fsprogs-libs",
    "liblmdb": "lmdb-libs",
}

_ARCH_TO_XBPS_ARCH = {
    "x86_64": "x86_64",
    "x86_64_v2": "x86_64",
    "x86_64_v3": "x86_64",
    "x86_64_v4": "x86_64",
    "any": "noarch",
    "aarch64": "aarch64",
    "armv7h": "armv7l",
    "i686": "i686",
    "ppc64le": "ppc64le",
    "s390x": "s390x",
    "riscv64": "riscv64",
}


_ARCH_TO_OMNIOS_ARCH = {
    "x86_64_v2": "x86_64",
    "x86_64_v3": "x86_64",
    "x86_64_v4": "x86_64",
    "armv7h": "armv7l",
}


_ARCH_TO_RPM_ARCH = {
    "x86_64": "x86_64",
    "x86_64_v2": "x86_64",
    "x86_64_v3": "x86_64",
    "x86_64_v4": "x86_64",
    "any": "noarch",
    "aarch64": "aarch64",
    "i686": "i686",
    "armv7h": "armhfp",
    "ppc64le": "ppc64le",
    "s390x": "s390x",
    "riscv64": "riscv64",
}


def _rpm_build_header(entries, immutable_tag: int) -> bytes:
    """Build an RPM header blob from (tag, type, count, encoded) entries.

    Real RPM headers start with an immutable trailer entry (tag 62 for the
    signature header, 63 for the main header) whose 16-byte value at the end
    of the store is a copy of its own index record with a negative offset
    of ``-(16 * nindex)``. ``rpm`` rejects headers without it.
    """
    # rpm requires the header index sorted ascending by tag (immutable first).
    entries = sorted(entries, key=lambda e: e[0])
    nindex = len(entries) + 1
    store = bytearray()
    index = []
    align_map = {2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 1, 9: 1}
    for tag, typ, count, encoded in entries:
        align = align_map.get(typ, 1)
        if align > 1:
            pad = (-len(store)) % align
            store += b"\x00" * pad
        offset = len(store)
        store += encoded
        index.append(struct.pack(">IIII", tag, typ, offset, count))
    immutable_offset = len(store)
    immutable_data = struct.pack(
        ">IIII", immutable_tag, 7, (-(16 * nindex)) & 0xFFFFFFFF, 16
    )
    store += immutable_data
    immutable_index = struct.pack(">IIII", immutable_tag, 7, immutable_offset, 16)
    index.insert(0, immutable_index)
    intro = bytes.fromhex("8eade80100000000") + struct.pack(">II", len(index), len(store))
    return intro + b"".join(index) + bytes(store)


def _rpm_str_entry(tag: int, typ: int, value: str):
    return (tag, typ, 1, value.encode("utf-8") + b"\x00")


def _rpm_arr_entry(tag: int, values: List[str]):
    encoded = b"\x00".join(str(v).encode("utf-8") for v in values) + b"\x00" if values else b"\x00"
    return (tag, 8, len(values), encoded)


def _rpm_intarr_entry(tag: int, values: List[int]):
    return (tag, 4, len(values), struct.pack(">" + "I" * len(values), *[int(v) & 0xFFFFFFFF for v in values]))


def _rpm_lead_bytes(name: str) -> bytes:
    return (
        b"\xed\xab\xee\xdb"
        + bytes([3, 0])
        + struct.pack(">HH", 0, 1)
        + name.encode("utf-8")[:66].ljust(66, b"\x00")
        + struct.pack(">HH", 1, 5)
        + b"\x00" * 16
    )


def _map_arch_to_rpm_dep(dep: str, mappings) -> Tuple[str, int, str]:
    """Map one Arch depend token to (rpm_name, sense_flags, version)."""
    n = (dep or "").strip()
    m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", n)
    if m:
        base, op, ver = m.group(1).strip(), m.group(2), m.group(3).strip()
    else:
        base, op, ver = n, "", ""
    flags = {">=": 12, "<=": 10, "=": 8, ">": 4, "<": 2}.get(op, 0)
    libbase = _arch_soname_libbase(base)
    if libbase is not None:
        if _arch_soname_pin_warning(base, ver):
            return "", 0, ""
        rpm_name = _ARCH_SONAME_TO_RPM_OVERRIDE.get(libbase)
        arch_pkg = _RPM_SONAME_DEP.get(libbase)
        if rpm_name is None:
            rpm_name = ARCH_TO_RPM_DEP.get(arch_pkg) if arch_pkg else None
        if rpm_name is None and mappings:
            try:
                from .mappings import translate_with_mappings

                _canon, candidates, _desc = translate_with_mappings(
                    mappings, arch_pkg or libbase, "arch", "fedora", profile="runtime"
                )
                non_devel = [c for c in candidates if not c.endswith(("-devel", "-dev"))]
                rpm_name = (non_devel or candidates or [None])[0]
            except Exception:
                pass
        if rpm_name is None:
            rpm_name = arch_pkg
        if not rpm_name:
            return "", 0, ""
        return rpm_name, 0, ""
    rpm_name = None
    if base in ARCH_TO_RPM_DEP:
        rpm_name = ARCH_TO_RPM_DEP[base]
    elif mappings:
        try:
            from .mappings import translate_with_mappings

            _canon, candidates, _desc = translate_with_mappings(mappings, base, "arch", "fedora", profile="runtime")
            non_devel = [c for c in candidates if not c.endswith(("-devel", "-dev"))]
            rpm_name = (non_devel or candidates or [base])[0]
        except Exception:
            rpm_name = base
    else:
        rpm_name = base
    return rpm_name, flags if ver else 0, _sanitize_constraint_version(ver) if ver else ""


def convert_arch_to_rpm_package(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a local .pkg.tar.zst/.pkg.tar path or URL into a binary .rpm package."""
    if source.lower().startswith("http://"):
        return ConvertResult(ok=False, source=source, source_kind="arch", error="Refusing insecure http:// URL; use https://")
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    if is_url:
        try:
            local = _download_file(source, out_dir)
        except Exception as e:
            return ConvertResult(ok=False, source=source, source_kind="arch", error=f"Download failed: {e}")
        return _convert_local_arch_to_rpm(local, out_dir, source_label=source)
    return _convert_local_arch_to_rpm(source, out_dir, source_label=source)


def _convert_local_arch_to_rpm(pkg_path: str, out_dir: str, source_label: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=source_label or pkg_path, source_kind="arch")
    if not os.path.exists(pkg_path):
        res.error = f"File not found: {pkg_path}"
        return res
    if not _which("bsdtar"):
        res.error = "Required tool missing: bsdtar"
        return res

    try:
        from .mappings import load_mappings

        mappings = load_mappings()
    except Exception:
        mappings = {}

    with tempfile.TemporaryDirectory(prefix="omni-arch2rpm-") as td:
        extract = os.path.join(td, "extract")
        os.makedirs(extract)
        code, _out, err = _safe_extract_archive(os.path.abspath(pkg_path), extract, label="Arch package")
        if code != 0:
            res.error = f"Failed to extract Arch package: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        pkginfo_path = os.path.join(extract, ".PKGINFO")
        if not os.path.exists(pkginfo_path):
            res.error = "Arch package missing .PKGINFO."
            return res
        with open(pkginfo_path, "r", encoding="utf-8", errors="ignore") as f:
            pkginfo = _parse_pkginfo(f.read())

        pkgname = (pkginfo.get("pkgname") or "").strip().lower()
        raw_version = (pkginfo.get("pkgver") or "").strip()
        arch_raw = (pkginfo.get("arch") or pkginfo.get("pkgarch") or "").strip().lower()
        if arch_raw not in _ARCH_TO_RPM_ARCH:
            res.error = f"Unknown Arch architecture {arch_raw!r}; cannot convert."
            return res
        rpm_arch = _ARCH_TO_RPM_ARCH[arch_raw]
        desc = (pkginfo.get("pkgdesc") or pkgname).strip()
        url = (pkginfo.get("url") or "").strip()
        licenses = pkginfo.get("licenses") or ([pkginfo.get("license")] if pkginfo.get("license") else [])
        license_text = " AND ".join(str(x).strip() for x in licenses if str(x).strip()) or "unknown"
        raw_epoch, raw_version_rest = _split_arch_epoch(raw_version)
        try:
            epoch = int(str(pkginfo.get("epoch") or raw_epoch or "0"))
        except Exception:
            epoch = 0

        if not _PKGNAME_RE.match(pkgname):
            res.error = f"Invalid Arch package name for conversion: {pkgname!r}"
            return res
        if not raw_version:
            res.error = "Arch package missing pkgver."
            return res

        if "-" in raw_version_rest:
            version_part, release_part = raw_version_rest.rsplit("-", 1)
        else:
            version_part, release_part = raw_version_rest, "1"
        version = _sanitize_version(version_part)
        release = _sanitize_version(release_part)
        res.pkgname = pkgname
        res.pkgver = f"{epoch}:{version}-{release}" if epoch else f"{version}-{release}"
        res.arch = rpm_arch

        # Payload collection (dirs + files, excluding Arch metadata).
        control_top = {".PKGINFO", ".MTREE", ".BUILDINFO", ".INSTALL"}
        payload_files: List[str] = []
        size_bytes = 0
        for root, dirs, files in os.walk(extract):
            dirs.sort()
            files.sort()
            for dname in dirs:
                rel = os.path.relpath(os.path.join(root, dname), extract)
                if rel.split(os.sep)[0] not in control_top:
                    payload_files.append(rel)
            for fname in files:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, extract)
                if rel.split(os.sep)[0] in control_top:
                    continue
                if os.path.islink(full) or os.path.isfile(full):
                    payload_files.append(rel)
                    if os.path.isfile(full) and not os.path.islink(full):
                        try:
                            size_bytes += os.path.getsize(full)
                        except OSError:
                            pass
        payload_files = sorted(set(payload_files))

        # RPM file-list tags (basenames/dirnames/dirindexes + stat data) --
        # without these, rpm sees the package as containing no files.
        file_basenames: List[str] = []
        file_dirindexes: List[int] = []
        file_dirnames: List[str] = []
        file_sizes: List[int] = []
        file_modes: List[int] = []
        file_mtimes: List[int] = []
        file_digests: List[str] = []
        file_linktos: List[str] = []
        file_flags: List[int] = []
        file_verifyflags: List[int] = []
        for rel in payload_files:
            full = os.path.join(extract, rel)
            parent = os.path.dirname(rel)
            dirname = f"/{parent}/" if parent else "/"
            if dirname not in file_dirnames:
                file_dirnames.append(dirname)
            file_dirindexes.append(file_dirnames.index(dirname))
            file_basenames.append(os.path.basename(rel))
            try:
                st = os.lstat(full)
                file_modes.append(int(st.st_mode))
                file_mtimes.append(int(st.st_mtime) & 0xFFFFFFFF)
                file_sizes.append(int(st.st_size) if not os.path.isdir(full) or os.path.islink(full) else 0)
            except OSError:
                file_modes.append(0o100644)
                file_mtimes.append(0)
                file_sizes.append(0)
            if os.path.islink(full):
                try:
                    file_linktos.append(os.readlink(full))
                except OSError:
                    file_linktos.append("")
                file_digests.append("")
                file_flags.append(0)
                file_verifyflags.append(0)
            elif os.path.isdir(full):
                file_linktos.append("")
                file_digests.append("")
                file_flags.append(4096)  # RPMFILE_DIR
                file_verifyflags.append(0)
            elif os.path.isfile(full):
                file_linktos.append("")
                try:
                    file_digests.append(_sha256_file(full))
                except OSError:
                    file_digests.append("")
                file_flags.append(0)
                file_verifyflags.append(2)  # RPMVERIFY_FILEDIGEST
            else:
                file_linktos.append("")
                file_digests.append("")
                file_flags.append(0)
                file_verifyflags.append(0)

        rpm_scriptlets: Dict[int, str] = {}
        install_script = os.path.join(extract, ".INSTALL")
        if os.path.exists(install_script) and os.path.getsize(install_script) > 0:
            with open(install_script, "r", encoding="utf-8", errors="ignore") as fh:
                install_bodies = _parse_arch_install_script(fh.read())
            rpm_scriptlets, skipped_funcs = _arch_install_to_rpm_scriptlets(
                install_bodies, f"{version}-{release}"
            )
            rpm_scriptlets = {k: v for k, v in rpm_scriptlets.items() if _bash_syntax_ok(v)}
            res.scan_texts.update({f"rpm-scriptlet-{k}": v for k, v in rpm_scriptlets.items()})
            if rpm_scriptlets:
                res.install_text = "\n".join(rpm_scriptlets.values())
                res.notes.append("Translated Arch .INSTALL functions to RPM scriptlets.")
                for _tag, _script in sorted(rpm_scriptlets.items()):
                    res.notes.extend(_partial_port_notes(_script, f"RPM tag {_tag}"))
            if skipped_funcs:
                res.notes.append(
                    f"Skipped Arch .INSTALL functions referencing $1/$2 (need manual port): {', '.join(sorted(skipped_funcs))}"
                )
            if not rpm_scriptlets and not skipped_funcs:
                res.notes.append("Arch .INSTALL script was empty/trivial; nothing to translate.")

        # Dependencies Fedora-style.
        req_names: List[str] = []
        req_flags: List[int] = []
        req_versions: List[str] = []
        depends_out: List[str] = []
        for dep in list(pkginfo.get("depend", [])):
            dep_str = str(dep).strip()
            m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", dep_str)
            dep_base, dep_ver = (m.group(1).strip(), (m.group(3) or "").strip()) if m else (dep_str, "")
            dep_libbase = _arch_soname_libbase(dep_base)
            if dep_libbase is not None:
                issue = _arch_soname_pin_warning(dep_base, dep_ver)
                if issue:
                    res.notes.append(f"Dropped {issue}")
                    continue
            rpm_name, flags, ver = _map_arch_to_rpm_dep(dep_str, mappings)
            if not rpm_name:
                if dep_libbase is not None:
                    res.notes.append(
                        f"Dropped unresolved soname dependency (no RPM provider mapping): {dep_str}"
                    )
                continue
            if rpm_name in req_names:
                continue
            req_names.append(rpm_name)
            req_flags.append(flags)
            req_versions.append(ver)
            depends_out.append(rpm_name + (f" {ver}" if ver and flags else ""))

        # Fedora-style ELF soname requires from DT_NEEDED (e.g.
        # libc.so.6()(64bit)), mirroring what Fedora packages carry.
        soname_reqs: List[str] = []
        for rel in payload_files:
            full = os.path.join(extract, rel)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            for soname in _elf_needed_sonames(full):
                req = soname if rpm_arch in ("noarch",) else f"{soname}()(64bit)" if rpm_arch in ("x86_64", "aarch64", "ppc64le", "s390x", "riscv64") else soname
                if req not in soname_reqs and req not in req_names:
                    soname_reqs.append(req)
        for req in soname_reqs:
            req_names.append(req)
            req_flags.append(0)
            req_versions.append("")
            depends_out.append(req)
        if soname_reqs:
            res.notes.append(f"Generated ELF soname requires: {', '.join(soname_reqs)}")
        res.depends = depends_out

        provide_names = [pkgname]
        for prov in list(pkginfo.get("provides", [])):
            base = re.split(r"[<>=]", str(prov))[0].strip()
            if _arch_soname_libbase(base) is not None:
                continue
            if base and base not in provide_names:
                provide_names.append(base)
        # ELF DT_SONAME provides (Fedora-style libfoo.so.N()(64bit) entries).
        soname_provides: List[str] = []
        for rel in payload_files:
            full = os.path.join(extract, rel)
            if os.path.islink(full):
                # Versioned symlink names (libtinfo.so.6 -> libncursesw.so.6)
                # are themselves sonames consumers link against.
                base = os.path.basename(rel)
                if re.search(r"\.so\.\d", base):
                    entry = f"{base}()(64bit)" if rpm_arch in ("x86_64", "aarch64", "ppc64le", "s390x", "riscv64") else base
                    if entry not in soname_provides:
                        soname_provides.append(entry)
                continue
            if not os.path.isfile(full):
                continue
            soname = _elf_soname(full)
            if not soname:
                continue
            entry = f"{soname}()(64bit)" if rpm_arch in ("x86_64", "aarch64", "ppc64le", "s390x", "riscv64") else soname
            if entry not in provide_names and entry not in soname_provides:
                soname_provides.append(entry)
        if soname_provides:
            provide_names.extend(soname_provides)
            res.provides = provide_names
            res.notes.append(f"Generated ELF soname provides: {', '.join(soname_provides)}")

        conflicts = list(pkginfo.get("conflict", []))
        if conflicts:
            res.notes.append(f"Arch conflicts not translated to RPM: {', '.join(str(c) for c in conflicts)}")

        # Payload: uncompressed newc cpio via bsdtar. Entry names use the
        # conventional "./" prefix that rpm's cpio reader expects.
        payload_input = (
            b"\0".join((f"./{p}").encode("utf-8") for p in payload_files) + b"\0" if payload_files else b""
        )
        code, payload_cpio, err = _run(
            [
                "bsdtar",
                "--no-recursion",
                "--uid",
                "0",
                "--gid",
                "0",
                "--uname",
                "root",
                "--gname",
                "root",
                "-cf",
                "-",
                "--format=newc",
                "--null",
                "--files-from",
                "-",
            ],
            cwd=extract,
            input_data=payload_input,
        )
        if code != 0:
            res.error = f"Failed to create RPM payload: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res
        # rpm's install path expects a recognised payload compressor; use
        # deterministic gzip (mtime=0) over the cpio stream.
        payload_raw = payload_cpio
        payload_cpio = gzip.compress(payload_raw, compresslevel=6, mtime=0)

        evr = f"{epoch}:{version}-{release}" if epoch else f"{version}-{release}"
        entries = [
            _rpm_arr_entry(100, ["C"]),  # HEADERI18NTABLE (expected after immutable)
            _rpm_str_entry(_RPM_NAME, 6, pkgname),
            _rpm_str_entry(_RPM_VERSION, 6, version),
            _rpm_str_entry(_RPM_RELEASE, 6, release),
        ]
        if epoch:
            entries.append(_rpm_intarr_entry(1003, [epoch]))
        entries.extend(
            [
                _rpm_str_entry(_RPM_SUMMARY, 9, desc),
                _rpm_str_entry(1005, 9, desc),
                _rpm_intarr_entry(1006, [int(time.time()) & 0xFFFFFFFF]),
                _rpm_str_entry(1007, 6, "omnipm"),
                _rpm_intarr_entry(_RPM_SIZE, [min(size_bytes, 0xFFFFFFFF)]),
                _rpm_str_entry(_RPM_LICENSE, 6, license_text),
            ]
        )
        if url:
            entries.append(_rpm_str_entry(_RPM_URL, 6, url))
        entries.append(_rpm_str_entry(_RPM_ARCH, 6, rpm_arch))
        # RPMTAG_OS is required by rpm's install-time header load.
        entries.append(_rpm_str_entry(1021, 6, "linux"))
        entries.append(_rpm_str_entry(1044, 6, f"{pkgname}-{version}-{release}.src.rpm"))
        entries.append(_rpm_arr_entry(_RPM_PROVIDENAME, provide_names))
        if req_names:
            entries.append(_rpm_intarr_entry(_RPM_REQUIREFLAGS, req_flags))
            entries.append(_rpm_arr_entry(_RPM_REQUIRENAME, req_names))
            entries.append(_rpm_arr_entry(_RPM_REQUIREVERSION, req_versions))
        entries.append(_rpm_intarr_entry(_RPM_PROVIDEFLAGS, [8] * len(provide_names)))
        entries.append(_rpm_arr_entry(_RPM_PROVIDEVERSION, [evr] * len(provide_names)))
        entries.append(_rpm_str_entry(1124, 6, "cpio"))
        entries.append(_rpm_str_entry(1125, 6, "gzip"))
        for _tag in (_RPM_PREIN, _RPM_POSTIN, _RPM_PREUN, _RPM_POSTUN):
            if _tag in rpm_scriptlets:
                entries.append(_rpm_str_entry(_tag, 6, rpm_scriptlets[_tag]))
        entries.append(_rpm_arr_entry(5092, [hashlib.sha256(payload_cpio).hexdigest()]))
        entries.append(_rpm_intarr_entry(5093, [8]))
        entries.append(_rpm_arr_entry(5097, [hashlib.sha256(payload_raw).hexdigest()]))
        if payload_files:
            entries.append(_rpm_intarr_entry(1028, file_sizes))
            entries.append(
                (
                    1030,
                    3,
                    len(file_modes),
                    struct.pack(">" + "H" * len(file_modes), *[int(m) & 0xFFFF for m in file_modes]),
                )
            )
            entries.append(_rpm_intarr_entry(1034, file_mtimes))
            entries.append(_rpm_arr_entry(1035, file_digests))
            entries.append(_rpm_arr_entry(1036, file_linktos))
            entries.append(_rpm_intarr_entry(1037, file_flags))
            entries.append(_rpm_arr_entry(1039, ["root"] * len(payload_files)))
            entries.append(_rpm_arr_entry(1040, ["root"] * len(payload_files)))
            entries.append(_rpm_intarr_entry(1116, file_dirindexes))
            entries.append(_rpm_arr_entry(1117, file_basenames))
            entries.append(_rpm_arr_entry(1118, file_dirnames))
            entries.append(_rpm_intarr_entry(1140, file_verifyflags))
            entries.append(_rpm_intarr_entry(5011, [8]))  # FILEDIGESTALGO_SHA256

        main_header = _rpm_build_header(entries, immutable_tag=63)
        # Signature header: size + MD5 of (main header + payload), plus
        # payload size. rpm's install path reads these even with --nosignature.
        header_payload = main_header + payload_cpio
        sig_entries = [
            (269, 6, 1, hashlib.sha1(main_header).hexdigest().encode() + b"\x00"),
            (273, 6, 1, hashlib.sha256(main_header).hexdigest().encode() + b"\x00"),
            (1000, 4, 1, struct.pack(">I", len(header_payload) & 0xFFFFFFFF)),
            (1004, 7, 16, hashlib.md5(header_payload).digest()),
            (1007, 4, 1, struct.pack(">I", len(payload_cpio) & 0xFFFFFFFF)),
        ]
        sig_header = _rpm_build_header(sig_entries, immutable_tag=62)
        sig_header += b"\x00" * ((-len(sig_header)) % 8)
        rpm_bytes = _rpm_lead_bytes(pkgname) + sig_header + main_header + payload_cpio

        rpm_name = f"{pkgname}-{version}-{release}.{rpm_arch}.rpm"
        rpm_path = os.path.join(out_dir, rpm_name)
        with open(rpm_path, "wb") as f:
            f.write(rpm_bytes)

        res.ok = True
        res.target_package = rpm_path
        res.install_path = rpm_path
        res.notes.append(f"Converted {pkgname} ({arch_raw}) -> RPM ({rpm_arch})")
        return res


# ---------------------------------------------------------------------------
# Generic conversion dispatcher (Arch package format is the pivot)
# ---------------------------------------------------------------------------


def detect_package_kind(source: str) -> Optional[str]:
    """Detect package kind from a path/URL: 'deb', 'rpm', 'arch', 'xbps', 'omni' or None."""
    clean = (source or "").split("?", 1)[0].split("#", 1)[0].strip().lower()
    if clean.endswith(".omni.tar.zst") or clean.endswith(".omni.tar"):
        return "omni"
    if clean.endswith(".omni"):
        return "omnios"
    if clean.endswith(".pkg.tar.zst") or clean.endswith(".pkg.tar"):
        return "arch"
    if clean.endswith(".xbps"):
        return "xbps"
    if clean.endswith(".rpm"):
        return "rpm"
    if clean.endswith(".deb"):
        return "deb"
    return None


def convert_package(source: str, target: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a package between formats: target is 'arch', 'deb', 'rpm', 'xbps' or 'omni'.

    Cross conversions pivot through an intermediate Arch package in a
    temporary directory (the format all converters can produce/consume).
    """
    kind = detect_package_kind(source)
    target = (target or "").strip().lower()
    if kind is None:
        return ConvertResult(
            ok=False,
            source=source,
            source_kind="unknown",
            error=f"Unrecognised package file (expected .deb, .rpm, .xbps, or .pkg.tar.zst): {source}",
        )
    if target not in ("arch", "deb", "rpm", "xbps", "omni", "omnios"):
        return ConvertResult(
            ok=False, source=source, source_kind=kind, error=f"Unknown target format: {target!r}"
        )
    if kind in ("omni", "omnios"):
        if target == kind:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error="Source is already an Omni package; no conversion needed.",
            )
        return ConvertResult(
            ok=False,
            source=source,
            source_kind=kind,
            error=f"Converting Omni packages to {target} is not supported.",
        )
    if kind == target:
        return ConvertResult(
            ok=False,
            source=source,
            source_kind=kind,
            error=f"Source is already a {target} package; no conversion needed.",
        )
    if target == "omni":
        return convert_to_omni(source, out_dir=out_dir)
    if target == "omnios":
        return convert_to_omnios(source, out_dir=out_dir)

    if kind == "arch":
        if target == "deb":
            return convert_arch_to_deb_package(source, out_dir=out_dir)
        if target == "rpm":
            return convert_arch_to_rpm_package(source, out_dir=out_dir)
        return convert_arch_to_xbps_package(source, out_dir=out_dir)

    if target == "arch":
        if kind == "deb":
            return convert_deb_to_arch_package(source, out_dir=out_dir)
        if kind == "rpm":
            return convert_rpm_to_arch_package(source, out_dir=out_dir)
        return convert_xbps_to_arch_package(source, out_dir=out_dir)

    # Cross conversion via Arch pivot.
    with tempfile.TemporaryDirectory(prefix="omni-pivot-") as td:
        if kind == "deb":
            intermediate = convert_deb_to_arch_package(source, out_dir=td)
        elif kind == "rpm":
            intermediate = convert_rpm_to_arch_package(source, out_dir=td)
        else:
            intermediate = convert_xbps_to_arch_package(source, out_dir=td)
        if not intermediate.ok or not intermediate.target_package:
            intermediate.source_kind = kind
            return intermediate
        if target == "deb":
            final = convert_arch_to_deb_package(intermediate.target_package, out_dir=out_dir)
        elif target == "rpm":
            final = convert_arch_to_rpm_package(intermediate.target_package, out_dir=out_dir)
        else:
            final = convert_arch_to_xbps_package(intermediate.target_package, out_dir=out_dir)
        final.source_kind = kind
        # Block 6: pivot conversions carry BOTH legs' scripts to the scan gate.
        merged_scan = dict(getattr(intermediate, "scan_texts", {}) or {})
        if getattr(intermediate, "install_text", ""):
            merged_scan.setdefault("pivot-intermediate", intermediate.install_text)
        merged_scan.update(getattr(final, "scan_texts", {}) or {})
        final.scan_texts = merged_scan
        if merged_scan and not getattr(final, "install_text", ""):
            final.install_text = "\n".join(merged_scan.values())
        final.notes = [f"Converted via Arch package pivot ({kind} -> arch -> {target})."] + intermediate.notes + final.notes
        return final


def convert_to_omni(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a foreign package (.deb/.rpm/.xbps/.pkg.tar.zst) to an Omni package.

    The input first becomes an intermediate Arch package; its payload and
    metadata are then written as an Omni-native package (``.omni.tar.zst``).
    """
    from . import native

    if source.lower().startswith("http://"):
        return ConvertResult(
            ok=False, source=source, error="Refusing insecure http:// URL; use https://"
        )
    kind = detect_package_kind(source)
    if kind is None:
        return ConvertResult(
            ok=False,
            source=source,
            source_kind="unknown",
            error=f"Unrecognised package file (expected .deb, .rpm, .xbps, or .pkg.tar.zst): {source}",
        )
    if kind == "omni":
        return ConvertResult(
            ok=False,
            source=source,
            source_kind="omni",
            error="Source is already an Omni package; no conversion needed.",
        )
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    notes: List[str] = []
    with tempfile.TemporaryDirectory(prefix="omni-to-omni-") as td:
        if kind == "arch":
            if is_url:
                try:
                    arch_pkg = _download_file(source, td)
                except Exception as e:
                    return ConvertResult(
                        ok=False, source=source, source_kind=kind, error=f"Download failed: {e}"
                    )
            else:
                arch_pkg = source
        else:
            converter = {
                "deb": convert_deb_to_arch_package,
                "rpm": convert_rpm_to_arch_package,
                "xbps": convert_xbps_to_arch_package,
            }[kind]
            intermediate = converter(source, out_dir=td)
            if not intermediate.ok or not intermediate.target_package:
                intermediate.source_kind = kind
                return intermediate
            arch_pkg = intermediate.target_package
            notes.extend(intermediate.notes)

        extract = os.path.join(td, "stage")
        os.makedirs(extract)
        code, _out, err = _safe_extract_archive(
            os.path.abspath(arch_pkg), extract, label="Arch package"
        )
        if code != 0:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error=f"Failed to extract Arch package: {err.decode('utf-8', 'ignore').strip()[-500:]}",
            )
        pkginfo_path = os.path.join(extract, ".PKGINFO")
        if not os.path.exists(pkginfo_path):
            return ConvertResult(
                ok=False, source=source, source_kind=kind, error="Arch package missing .PKGINFO."
            )
        with open(pkginfo_path, "r", encoding="utf-8", errors="ignore") as f:
            pkginfo = _parse_pkginfo(f.read())
        pkgname = str(pkginfo.get("pkgname") or "").strip().lower()
        raw_version = str(pkginfo.get("pkgver") or "").strip()
        arch = str(pkginfo.get("arch") or pkginfo.get("pkgarch") or "").strip() or "any"
        if not pkgname or not raw_version:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error="Arch package metadata is missing pkgname or pkgver.",
            )
        if not _PKGNAME_RE.match(pkgname):
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error=f"Invalid Arch package name for conversion: {pkgname!r}",
            )
        scriptlets: Dict[str, str] = {}
        install_path = os.path.join(extract, ".INSTALL")
        if os.path.exists(install_path):
            with open(install_path, "r", encoding="utf-8", errors="ignore") as f:
                bodies = _parse_arch_install_script(f.read())
            helpers = bodies.pop(_ARCH_INSTALL_HELPERS_KEY, "")
            for func_name, body in bodies.items():
                if body.strip():
                    scriptlets[func_name] = f"{helpers}\n{body}" if helpers else body
        for meta_name in (".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL", ".CHANGELOG"):
            meta_path = os.path.join(extract, meta_name)
            if os.path.isfile(meta_path) or os.path.islink(meta_path):
                os.remove(meta_path)
        notes.extend(_usrmerge(extract))
        _ensure_exec_permissions(extract)
        deps = [str(d).strip() for d in (pkginfo.get("depend") or []) if str(d).strip()]
        provides = [str(d).strip() for d in (pkginfo.get("provides") or []) if str(d).strip()]
        conflicts = [str(d).strip() for d in (pkginfo.get("conflict") or []) if str(d).strip()]
        try:
            target_pkg = native.build_omni_package(
                extract,
                out_dir,
                name=pkgname,
                version=raw_version,
                arch=arch,
                deps=deps,
                provides=provides,
                conflicts=conflicts,
                scriptlets=scriptlets,
                source={
                    "kind": kind,
                    "source": source,
                    "url": str(pkginfo.get("url") or "").strip(),
                },
            )
        except Exception as e:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error=f"Failed to build Omni package: {e}",
            )
    notes.append(
        f"Built Omni-native package {os.path.basename(target_pkg)} (format {native.FORMAT_NAME} v{native.FORMAT_VERSION})."
    )
    _scan = {f"omni-{k}": v for k, v in scriptlets.items() if v and v.strip()}
    return ConvertResult(
        ok=True,
        source=source,
        target_package=target_pkg,
        pkgname=pkgname,
        pkgver=raw_version,
        arch=arch,
        source_kind=kind,
        depends=deps,
        provides=provides,
        notes=notes,
        install_text="\n".join(_scan.values()),
        scan_texts=_scan,
    )


# ---------------------------------------------------------------------------
# Foreign package -> OmniOS .omni format (.PKGINFO + optional .INSTALL)
# ---------------------------------------------------------------------------

# Arch package names to OmniOS base/recipe names. Names not in this map are
# kept as-is (most OmniOS recipes use the same upstream library name).
ARCH_TO_OMNIOS_DEP = {
    "gcc-libs": "gcc",
    "libgcc": "gcc",
    "glib2": "glib",
    "freetype2": "freetype",
    "systemd-libs": "systemd",
    "util-linux-libs": "util-linux",
    "sh": "busybox",
    "libcrypt": "libxcrypt",
    "rustup": "cargo",
    "rust": "cargo",
}


def _map_arch_deps_to_omnios(
    deps: List[str],
    mappings,
    notes: Optional[List[str]] = None,
    *,
    source_pkgname: str = "",
    lib32_names=None,
) -> List[str]:
    """Map Arch depend entries to plain OmniOS package names.

    When the source package is a lib32-* package, a bare dependency such
    as ``libgpg-error`` in Arch's .PKGINFO means the 32-bit counterpart
    (``lib32-libgpg-error``) on OmniOS: the 32-bit binaries in a lib32
    package link against /usr/lib32, never the 64-bit libraries. Bare
    deps that are the source package itself with the ``lib32-`` prefix
    stripped (``glibc`` in ``lib32-glibc``) are self-deps and dropped.
    ``lib32_names`` is the set of known lib32-* package names; bare deps
    are only prefixed when their lib32 twin is known, so genuine 64-bit
    deps (``xorgproto``, ``xkeyboard-config``) are kept as-is.
    """
    is_lib32 = (source_pkgname or "").startswith("lib32-")
    known_lib32 = set(lib32_names or ())
    out: List[str] = []
    for dep in deps or []:
        text = str(dep).strip()
        if not text:
            continue
        m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", text)
        base = m.group(1).strip() if m else text
        if m and notes is not None:
            notes.append(f"Dropped version constraint from dependency: {dep} -> {base}")
        if base.startswith("lib32-"):
            if base not in out:
                out.append(base)
            continue
        if is_lib32:
            stripped = source_pkgname[len("lib32-") :]
            if base == stripped or base == source_pkgname:
                continue
            _cands = ["lib32-" + base]
            if base.startswith("lib"):
                _cands.append("lib32-" + base[3:])
            _hit = next((c for c in _cands if c in known_lib32), None)
            if _hit:
                if _hit not in out:
                    out.append(_hit)
                continue
        libbase = _arch_soname_libbase(base)
        if libbase is not None:
            arch_pkg = _RPM_SONAME_DEP.get(libbase)
            if not arch_pkg:
                if notes is not None:
                    notes.append(
                        f"Dropped unresolved soname dependency (no OmniOS provider mapping): {dep}"
                    )
                continue
            base = arch_pkg
            _cands = ["lib32-" + base]
            if base.startswith("lib"):
                _cands.append("lib32-" + base[3:])
            _hit = _cands[0] if _cands[0] in known_lib32 else (_cands[1] if len(_cands) > 1 and _cands[1] in known_lib32 else None)
            if is_lib32 and _hit:
                _m32 = _hit
                if _m32 not in out:
                    out.append(_m32)
                continue
        if base in ARCH_TO_OMNIOS_DEP:
            mapped = ARCH_TO_OMNIOS_DEP[base]
            if is_lib32 and base == stripped:
                continue
        else:
            mapped = base
            if mappings:
                try:
                    from .mappings import translate_with_mappings

                    _canon, candidates, _desc = translate_with_mappings(
                        mappings, base, "arch", "omnios", profile="runtime"
                    )
                    if candidates:
                        mapped = candidates[0]
                except Exception:
                    pass
        _mb = (mapped or base)
        _mhit = None
        if is_lib32:
            for _c in ("lib32-" + _mb, "lib32-" + _mb[3:] if _mb.startswith("lib") else None):
                if _c and _c in known_lib32:
                    _mhit = _c
                    break
        if _mhit:
            _m32 = _mhit
            if _m32 not in out:
                out.append(_m32)
            continue
        if is_lib32 and (mapped or base) == stripped:
            continue
        mapped = (mapped or base).strip()
        if mapped and mapped not in out:
            out.append(mapped)
    return out


def _map_arch_provides_to_omnios(provides: List[str]) -> List[str]:
    out: List[str] = []
    for prov in provides or []:
        text = str(prov).strip()
        if not text:
            continue
        m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", text)
        base = m.group(1).strip() if m else text
        if _arch_soname_libbase(base) is not None:
            continue
        if base and base not in out:
            out.append(base)
    return out


def _arch_install_to_omnios_script(bodies: Dict[str, str]) -> Optional[str]:
    """Build an OmniOS .INSTALL script from Arch .INSTALL function bodies."""
    order = [
        "pre_install",
        "post_install",
        "pre_upgrade",
        "post_upgrade",
        "pre_remove",
        "post_remove",
    ]
    blocks: List[str] = []
    used: List[str] = []
    for name in order:
        body = bodies.get(name)
        if not body or not body.strip() or _script_body_is_trivial(body):
            continue
        blocks.append(_shell_function(name, body))
        used.append(body)
    if not blocks:
        return None
    helpers = _select_arch_helpers(bodies, "\n".join(used))
    prefix = f"{helpers}\n\n" if helpers else ""
    return "#!/bin/sh\n" + prefix + "\n\n".join(blocks) + "\n"


def _harvest_converted_omnios(pkg_path) -> None:
    try:
        from .repo_harvest import stage_converted_package
        rec = stage_converted_package(pkg_path, reason="convert_to_omnios")
        if rec.get("status") == "staged":
            print(f"[omni] Staged converted package for the OmniOS repo: {rec.get('dest')}")
    except Exception:
        pass


def convert_to_omnios(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a foreign package to an OmniOS-installable `.omni` archive.

    OmniOS packages contain `.PKGINFO`, an optional `.INSTALL` with POSIX-sh
    scriptlets, and payload paths relative to `/`, compressed with zstd.
    """
    from . import omnios
    from .mappings import load_mappings

    if source.lower().startswith("http://"):
        return ConvertResult(
            ok=False, source=source, error="Refusing insecure http:// URL; use https://"
        )
    kind = detect_package_kind(source)
    if kind is None:
        return ConvertResult(
            ok=False,
            source=source,
            source_kind="unknown",
            error=f"Unrecognised package file (expected .deb, .rpm, .xbps, or .pkg.tar.zst): {source}",
        )
    if kind in ("omni", "omnios"):
        return ConvertResult(
            ok=False,
            source=source,
            source_kind=kind,
            error="Source is already an Omni package; no conversion needed.",
        )
    try:
        mappings = load_mappings()
    except Exception:
        mappings = {}
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    notes: List[str] = []
    with tempfile.TemporaryDirectory(prefix="omni-to-omnios-") as td:
        if kind == "arch":
            if is_url:
                try:
                    arch_pkg = _download_file(source, td)
                except Exception as e:
                    return ConvertResult(
                        ok=False, source=source, source_kind=kind, error=f"Download failed: {e}"
                    )
            else:
                arch_pkg = source
        else:
            converter = {
                "deb": convert_deb_to_arch_package,
                "rpm": convert_rpm_to_arch_package,
                "xbps": convert_xbps_to_arch_package,
            }[kind]
            intermediate = converter(source, out_dir=td)
            if not intermediate.ok or not intermediate.target_package:
                intermediate.source_kind = kind
                return intermediate
            arch_pkg = intermediate.target_package
            notes.extend(intermediate.notes)

        extract = os.path.join(td, "stage")
        os.makedirs(extract)
        code, _out, err = _safe_extract_archive(
            os.path.abspath(arch_pkg), extract, label="Arch package"
        )
        if code != 0:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error=f"Failed to extract Arch package: {err.decode('utf-8', 'ignore').strip()[-500:]}",
            )
        pkginfo_path = os.path.join(extract, ".PKGINFO")
        if not os.path.exists(pkginfo_path):
            return ConvertResult(
                ok=False, source=source, source_kind=kind, error="Arch package missing .PKGINFO."
            )
        with open(pkginfo_path, "r", encoding="utf-8", errors="ignore") as f:
            pkginfo = _parse_pkginfo(f.read())
        pkgname = str(pkginfo.get("pkgname") or "").strip().lower()
        raw_version = str(pkginfo.get("pkgver") or "").strip()
        arch = str(pkginfo.get("arch") or pkginfo.get("pkgarch") or "").strip()
        if not pkgname or not raw_version:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error="Arch package metadata is missing pkgname or pkgver.",
            )
        if not arch:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error="Arch package metadata is missing arch.",
            )
        if not _PKGNAME_RE.match(pkgname):
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error=f"Invalid Arch package name for conversion: {pkgname!r}",
            )
        norm_arch = _ARCH_TO_OMNIOS_ARCH.get(arch.lower())
        if norm_arch and norm_arch != arch.lower():
            notes.append(f"Normalized Arch architecture {arch} to {norm_arch}.")
            arch = norm_arch
        description = str(pkginfo.get("pkgdesc") or "").strip()
        scriptlets: Dict[str, str] = {}
        install_path = os.path.join(extract, ".INSTALL")
        if os.path.exists(install_path):
            with open(install_path, "r", encoding="utf-8", errors="ignore") as f:
                scriptlets = _parse_arch_install_script(f.read())
        for meta_name in (".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL", ".CHANGELOG"):
            meta_path = os.path.join(extract, meta_name)
            if os.path.isfile(meta_path) or os.path.islink(meta_path):
                os.remove(meta_path)
        notes.extend(_usrmerge(extract))
        _ensure_exec_permissions(extract)
        _lib32_names = set()
        for _cand_dir in (out_dir, os.path.dirname(os.path.abspath(arch_pkg))):
            try:
                for _fn in os.listdir(_cand_dir):
                    _m = re.match(r"(lib32-[a-z0-9_.+-]+?)-[0-9]", _fn)
                    if _m:
                        _lib32_names.add(_m.group(1))
            except OSError:
                pass
        if pkgname.startswith("lib32-"):
            _lib32_names.add(pkgname)
        deps = _map_arch_deps_to_omnios(
            [str(d) for d in (pkginfo.get("depend") or [])],
            mappings,
            notes,
            source_pkgname=pkgname,
            lib32_names=_lib32_names,
        )
        deps = [d for d in deps if d != pkgname]
        provides = _map_arch_provides_to_omnios(
            [str(p) for p in (pkginfo.get("provides") or [])]
        )
        install_script = _arch_install_to_omnios_script(scriptlets)
        _omnios_scan = {}
        if install_script:
            _omnios_scan["omnios-INSTALL"] = install_script
        for _k, _v in (scriptlets or {}).items():
            if _v and str(_v).strip():
                _omnios_scan.setdefault(f"omnios-{_k}", str(_v))
        try:
            target_pkg = omnios.build_omnios_package(
                Path(extract),
                Path(out_dir),
                name=pkgname,
                version=raw_version,
                arch=arch,
                description=description,
                depends=deps,
                provides=provides,
                install_script=install_script,
                converted_by=__version__,
            )
        except Exception as e:
            return ConvertResult(
                ok=False,
                source=source,
                source_kind=kind,
                error=f"Failed to build OmniOS package: {e}",
            )
    _harvest_converted_omnios(target_pkg)
    notes.append(f"Built OmniOS package {os.path.basename(target_pkg)} (.omni with .PKGINFO).")
    return ConvertResult(
        ok=True,
        source=source,
        target_package=target_pkg,
        pkgname=pkgname,
        pkgver=raw_version,
        arch=arch,
        source_kind=kind,
        depends=deps,
        provides=provides,
        notes=notes,
        install_text=install_script or "",
        scan_texts=_omnios_scan,
    )


# ---------------------------------------------------------------------------
# xbps <-> Arch conversion
# ---------------------------------------------------------------------------

VOID_TO_ARCH_DEP = {
    "glibc": "glibc",
    "ncurses-libs": "ncurses",
    "ncurses": "ncurses",
    "libstdc++": "gcc-libs",
    "libgcc": "gcc-libs",
    "zlib": "zlib",
    "openssl": "openssl",
    "libsqlite3": "sqlite",
    "sqlite": "sqlite",
    "libcurl": "curl",
    "curl": "curl",
    "libffi": "libffi",
    "readline": "readline",
    "libgit2": "libgit2",
    "liblzma": "xz",
    "bzip2": "bzip2",
    "expat": "expat",
    "libxml2": "libxml2",
    "glib": "glib2",
    "python3": "python",
    "perl": "perl",
    "fortune-mod": "fortune-mod",
    "libpcre2-8": "pcre2",
    "pcre2-libs": "pcre2",
    "libselinux": "libselinux",
    "cryptsetup": "cryptsetup",
    "libcryptsetup": "cryptsetup",
    "device-mapper": "device-mapper",
    "gpgme": "gpgme",
    "libgcrypt": "libgcrypt",
    "libsodium": "libsodium",
    "liblz4": "lz4",
    "libzstd": "zstd",
    "libcap": "libcap",
    "cairo": "cairo",
    "pango": "pango",
    "harfbuzz": "harfbuzz",
    "gdk-pixbuf": "gdk-pixbuf2",
    "librsvg": "librsvg",
    "libnotify": "libnotify",
    "libsecret": "libsecret",
    "libx11": "libx11",
    "libxext": "libxext",
    "libxrandr": "libxrandr",
    "libxi": "libxi",
    "libxcursor": "libxcursor",
    "libxinerama": "libxinerama",
    "libxfixes": "libxfixes",
    "libxrender": "libxrender",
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
    "libxtst": "libxtst",
    "libxcomposite": "libxcomposite",
    "libxdamage": "libxdamage",
    "libxscrnsaver": "libxss",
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
    "libarchive": "libarchive",
    "libpcap": "libpcap",
    "libevent": "libevent",
    "libuv": "libuv",
    "libseccomp": "libseccomp",
}

ARCH_TO_VOID_DEP = {
    "glibc": "glibc",
    "gcc-libs": "libstdc++",
    "openssl": "openssl",
    "ncurses": "ncurses-libs",
    "sqlite": "libsqlite3",
    "zlib": "zlib",
    "xz": "liblzma",
    "bzip2": "bzip2",
    "libffi": "libffi",
    "readline": "readline",
    "curl": "libcurl",
    "libgit2": "libgit2",
    "gtk3": "gtk3",
    "gtk4": "gtk4",
    "libadwaita": "libadwaita",
    "systemd-libs": "systemd",
    "dbus": "dbus",
    "freetype2": "freetype",
    "fontconfig": "fontconfig",
    "expat": "expat",
    "libxml2": "libxml2",
    "glib2": "glib",
    "python": "python3",
    "perl": "perl",
    "fortune-mod": "fortune-mod",
    "util-linux-libs": "util-linux-libs",
    "pcre2": "libpcre2-8",
    "libselinux": "libselinux",
    "cryptsetup": "cryptsetup",
    "device-mapper": "device-mapper",
    "gpgme": "gpgme",
    "libgcrypt": "libgcrypt",
    "libsodium": "libsodium",
    "lz4": "liblz4",
    "zstd": "libzstd",
    "brotli": "brotli",
    "libcap": "libcap",
    "libdrm": "libdrm",
    "mesa": "mesa",
    "libglvnd": "libglvnd",
    "libpng": "libpng",
    "libjpeg-turbo": "libjpeg-turbo",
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
    "libarchive": "libarchive",
    "libpcap": "libpcap",
    "libevent": "libevent",
    "libuv": "libuv",
    "libseccomp": "libseccomp",
}


SONAME_TO_VOID_DEP = {
    "libc": "glibc",
    "libm": "glibc",
    "libpthread": "glibc",
    "libdl": "glibc",
    "librt": "glibc",
    "libutil": "glibc",
    "libncursesw": "ncurses-libs",
    "libncurses": "ncurses-libs",
    "libtinfo": "ncurses-libs",
    "libstdc++": "libstdc++",
    "libgcc_s": "libgcc",
    "libssl": "openssl",
    "libcrypto": "openssl",
    "libz": "zlib",
    "libbz2": "bzip2",
    "liblzma": "liblzma",
    "libffi": "libffi",
    "libreadline": "readline",
    "libhistory": "readline",
    "libcurl": "libcurl",
    "libgit2": "libgit2",
    "libsqlite3": "libsqlite3",
    "libexpat": "expat",
    "libxml2": "libxml2",
    "libglib-2.0": "glib",
    "libgobject-2.0": "glib",
    "libgmodule-2.0": "glib",
    "libgio-2.0": "glib",
    "libgthread-2.0": "glib",
    "libcairo": "cairo",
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
    "libnotify": "libnotify",
    "libsecret-1": "libsecret",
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
    "libwayland-client": "wayland",
    "libwayland-server": "wayland",
    "libwayland-cursor": "wayland",
    "libwayland-egl": "wayland",
    "libogg": "libogg",
    "libvorbis": "libvorbis",
    "libopus": "opus",
    "libwebp": "libwebp",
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
    "libgstaudio-1.0": "gst-plugins-base1",
    "libgstpbutils-1.0": "gst-plugins-base1",
    "libgstapp-1.0": "gst-plugins-base1",
    "libgsttag-1.0": "gst-plugins-base1",
    "libgstriff-1.0": "gst-plugins-base1",
    "libgstallocators-1.0": "gst-plugins-base1",
    "libgstfft-1.0": "gst-plugins-base1",
    "libgstgl-1.0": "gst-plugins-base1",
    "libvulkan": "vulkan-loader",
    "libjson-c": "json-c",
    "libpam": "pam",
    "libpam_misc": "pam",
    "libpamc": "pam",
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
    "libarchive": "libarchive",
    "libpcap": "libpcap",
    "libevent-2.1": "libevent",
    "libevent_core-2.1": "libevent",
    "libevent_extra-2.1": "libevent",
    "libevent_pthreads-2.1": "libevent",
    "libevent_openssl-2.1": "libevent",
    "libuv": "libuv",
    "libseccomp": "libseccomp",
}


VOID_SONAME_TO_ARCH_DEP = {
    "libglib-2.0": "glib2",
    "libgobject-2.0": "glib2",
    "libgmodule-2.0": "glib2",
    "libgio-2.0": "glib2",
    "libgthread-2.0": "glib2",
    "libcairo": "cairo",
    "libcairo-gobject": "cairo",
    "libpango-1.0": "pango",
    "libpangoft2-1.0": "pango",
    "libpangocairo-1.0": "pango",
    "libharfbuzz": "harfbuzz",
    "libgdk_pixbuf-2.0": "gdk-pixbuf2",
    "libgdk-3": "gtk3",
    "libgtk-3": "gtk3",
    "libgtk-4": "gtk4",
    "libadwaita-1": "libadwaita",
    "librsvg-2": "librsvg",
    "libnotify": "libnotify",
    "libsecret-1": "libsecret",
    "libx11": "libx11",
    "libxext": "libxext",
    "libxrandr": "libxrandr",
    "libxi": "libxi",
    "libxcursor": "libxcursor",
    "libxinerama": "libxinerama",
    "libxfixes": "libxfixes",
    "libxrender": "libxrender",
    "libxkbcommon": "libxkbcommon",
    "libepoxy": "libepoxy",
    "libwayland-client": "wayland",
    "libwayland-server": "wayland",
    "libwayland-cursor": "wayland",
    "libwayland-egl": "wayland",
    "libogg": "libogg",
    "libvorbis": "libvorbis",
    "libopus": "opus",
    "libwebp": "libwebp",
    "libtiff": "libtiff",
    "libgif": "libgif",
    "libpulse": "libpulse",
    "libxtst": "libxtst",
    "libxcomposite": "libxcomposite",
    "libxdamage": "libxdamage",
    "libxss": "libxss",
    "libgstreamer-1.0": "gstreamer",
    "libgstbase-1.0": "gst-plugins-base-libs",
    "libgstvideo-1.0": "gst-plugins-base-libs",
    "libgstaudio-1.0": "gst-plugins-base-libs",
    "libgstpbutils-1.0": "gst-plugins-base-libs",
    "libgstapp-1.0": "gst-plugins-base-libs",
    "libgsttag-1.0": "gst-plugins-base-libs",
    "libgstriff-1.0": "gst-plugins-base-libs",
    "libgstallocators-1.0": "gst-plugins-base-libs",
    "libgstfft-1.0": "gst-plugins-base-libs",
    "libgstgl-1.0": "gst-plugins-base-libs",
    "libvulkan": "vulkan-icd-loader",
    "libjson-c": "json-c",
    "libpam": "pam",
    "libpam_misc": "pam",
    "libpamc": "pam",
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
    "libaudit": "audit",
    "libauparse": "audit",
    "libcap-ng": "libcap-ng",
    "libdrop_ambient": "libcap-ng",
    "libyaml-0": "libyaml",
    "libgnutls": "gnutls",
    "libgnutls-openssl": "gnutls",
    "libgnutlsxx": "gnutls",
    "libtasn1": "libtasn1",
    "libidn2": "libidn2",
    "libnghttp2": "libnghttp2",
    "libssh2": "libssh2",
    "libkrb5": "krb5",
    "libgssapi_krb5": "krb5",
    "libgssrpc": "krb5",
    "libk5crypto": "krb5",
    "libkadm5clnt_mit": "krb5",
    "libkadm5srv_mit": "krb5",
    "libkdb5": "krb5",
    "libkdb_ldap": "krb5",
    "libkrad": "krb5",
    "libkrb5support": "krb5",
    "libldap": "libldap",
    "liblber": "libldap",
    "libp11-kit": "libp11-kit",
    "libnettle": "nettle",
    "libhogweed": "nettle",
    "libgmp": "gmp",
    "libgmpxx": "gmp",
    "libunistring": "libunistring",
    "libpsl": "libpsl",
    "libsasl2": "libsasl",
    "libverto": "libverto",
    "libkeyutils": "keyutils",
    "libcom_err": "e2fsprogs",
    "libss": "e2fsprogs",
        "libe2p": "e2fsprogs",
    "libext2fs": "e2fsprogs",
    "liblmdb": "lmdb",
    "libarchive": "libarchive",
    "libpcap": "libpcap",
    "libevent-2.1": "libevent",
    "libevent_core-2.1": "libevent",
    "libevent_extra-2.1": "libevent",
    "libevent_pthreads-2.1": "libevent",
    "libevent_openssl-2.1": "libevent",
    "libuv": "libuv",
    "libseccomp": "libseccomp",
}


def _mapped_name(name: str, mappings, from_family: str, to_family: str, explicit: Dict[str, str]) -> str:
    n = (name or "").strip().lower()
    if not n:
        return n
    if n in explicit:
        return explicit[n]
    if mappings:
        try:
            from .mappings import translate_with_mappings

            _canon, candidates, _desc = translate_with_mappings(
                mappings, n, from_family, to_family, profile="runtime"
            )
            non_devel = [c for c in candidates if not c.endswith(("-devel", "-dev"))]
            if non_devel:
                return non_devel[0]
            if candidates:
                return candidates[0]
        except Exception:
            pass
    return n


def _parse_void_dep(dep: str) -> Tuple[str, str, str]:
    """Parse a Void run_depends entry like ``glibc>=2.36_1``."""
    n = (dep or "").strip()
    m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", n)
    if m:
        name, op, ver = m.group(1).strip(), m.group(2), m.group(3).strip()
    else:
        name, op, ver = n, "", ""
    if "_" in ver:
        base, _sep, tail = ver.rpartition("_")
        if tail.isdigit() and base:
            ver = base
    return name, op, ver


def _xbps_shlib_to_arch(raw: str, mappings) -> Optional[str]:
    name = (raw or "").strip()
    if not name or name.startswith("/"):
        return None
    m = re.match(r"^(.+?)\.so(?:\.\d+(?:\.\d+)*)?$", name.split("(", 1)[0].strip())
    if m:
        libbase = m.group(1).strip().lower()
        if libbase in VOID_SONAME_TO_ARCH_DEP:
            return VOID_SONAME_TO_ARCH_DEP[libbase]
        if libbase in _RPM_SONAME_DEP:
            return _RPM_SONAME_DEP[libbase]
        return _mapped_name(libbase, mappings, "void", "arch", VOID_TO_ARCH_DEP)
    return _mapped_name(name, mappings, "void", "arch", VOID_TO_ARCH_DEP)


def convert_xbps_to_arch_package(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a local .xbps path or http(s) .xbps URL into an Arch package file."""
    if source.lower().startswith("http://"):
        return ConvertResult(ok=False, source=source, source_kind="xbps", error="Refusing insecure http:// URL; use https://")
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    if is_url:
        try:
            local = _download_file(source, out_dir)
        except Exception as e:
            return ConvertResult(ok=False, source=source, source_kind="xbps", error=f"Download failed: {e}")
        return _convert_local_xbps_to_arch(local, out_dir, source_label=source)
    return _convert_local_xbps_to_arch(source, out_dir, source_label=source)


def _convert_local_xbps_to_arch(xbps_path: str, out_dir: str, source_label: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=source_label or xbps_path, source_kind="xbps")
    if not os.path.exists(xbps_path):
        res.error = f"File not found: {xbps_path}"
        return res
    if not _which("bsdtar"):
        res.error = "Required tool missing: bsdtar"
        return res

    try:
        from .mappings import load_mappings

        mappings = load_mappings()
    except Exception:
        mappings = {}

    with tempfile.TemporaryDirectory(prefix="omni-xbps2arch-") as td:
        extract = os.path.join(td, "extract")
        os.makedirs(extract)
        code, _out, err = _safe_extract_archive(os.path.abspath(xbps_path), extract, label="xbps package")
        if code != 0:
            res.error = f"Failed to extract xbps package: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        props_path = os.path.join(extract, "props.plist")
        if not os.path.exists(props_path):
            res.error = "xbps package missing props.plist."
            return res
        with open(props_path, "rb") as f:
            props = plistlib.load(f)
        if not isinstance(props, dict):
            res.error = "Invalid props.plist in xbps package."
            return res

        pkgname = str(props.get("pkgname") or "").strip().lower()
        version_field = str(props.get("version") or "").strip()
        arch_raw = str(props.get("architecture") or "").strip().lower()
        arch_map = {
            "x86_64": "x86_64",
            "noarch": "any",
            "aarch64": "aarch64",
            "armv7l": "armv7h",
            "i686": "i686",
        }
        if arch_raw not in arch_map:
            res.error = f"Unknown xbps architecture {arch_raw!r}; cannot convert."
            return res
        arch = arch_map[arch_raw]
        desc = str(props.get("short_desc") or props.get("desc") or pkgname).strip()
        url = str(props.get("homepage") or "").strip()
        maintainer = _single_line(str(props.get("maintainer") or ""))

        if not _PKGNAME_RE.match(pkgname):
            res.error = f"Invalid xbps package name for conversion: {pkgname!r}"
            return res
        if not version_field:
            res.error = "xbps props missing version."
            return res

        if "_" in version_field and version_field.rsplit("_", 1)[1].isdigit():
            upstream, revision = version_field.rsplit("_", 1)
        else:
            upstream, revision = version_field, "1"
        pkgver = f"{_sanitize_version(upstream)}.{_sanitize_version(revision)}-1"
        res.pkgname = pkgname
        res.pkgver = pkgver
        res.arch = arch

        for script_name in ("INSTALL", "REMOVE", "INSTALL.rshlibs", "REMOVE.rshlibs"):
            sp = os.path.join(extract, script_name)
            if os.path.exists(sp) and os.path.getsize(sp) > 0:
                with open(sp, "r", encoding="utf-8", errors="ignore") as fh:
                    body = fh.read()
                # Block 6: dropped scripts are still scanned (they were
                # authored to run as root on the source distro).
                if body.strip():
                    res.scan_texts[f"xbps-{script_name}"] = body
                if not _script_body_is_trivial(body):
                    first = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
                    detail = f" (starts with: {first[:80]})" if first else ""
                    res.notes.append(
                        f"Warning: xbps {script_name} script not translated to Arch .INSTALL "
                        f"(dropped; needs manual port){detail}."
                    )

        for meta in ("props.plist", "files.plist", "INSTALL", "REMOVE", "INSTALL.rshlibs", "REMOVE.rshlibs"):
            p = os.path.join(extract, meta)
            if os.path.lexists(p):
                os.remove(p)

        res.notes.extend(_usrmerge(extract))

        depends: List[str] = []
        for dep in list(props.get("run_depends") or props.get("depends") or []):
            dname, op, dver = _parse_void_dep(str(dep))
            arch_name = _mapped_name(dname, mappings, "void", "arch", VOID_TO_ARCH_DEP)
            if not arch_name:
                continue
            formatted = arch_name
            if op and dver:
                formatted = f"{arch_name}{op}{_sanitize_version(dver)}"
            if formatted not in depends:
                depends.append(formatted)
        for shlib in list(props.get("shlib-requires") or []):
            arch_name = _xbps_shlib_to_arch(str(shlib), mappings)
            if not arch_name:
                continue
            # Skip if run_depends already covers this package (bare or versioned).
            if any(
                d == arch_name or d.startswith((arch_name + ">", arch_name + "<", arch_name + "="))
                for d in depends
            ):
                continue
            depends.append(arch_name)
        res.depends = depends

        provides: List[str] = []
        for prov in list(props.get("provides") or []):
            m = re.match(r"^(.+?)-([0-9].*)$", str(prov).strip())
            pname = m.group(1) if m else str(prov).strip()
            arch_name = _mapped_name(pname, mappings, "void", "arch", VOID_TO_ARCH_DEP)
            if arch_name and arch_name != pkgname and arch_name not in provides:
                provides.append(arch_name)
        for soname in list(props.get("shlib-provides") or []):
            soname = str(soname).strip()
            if soname and soname not in provides:
                provides.append(soname)
        res.provides = provides

        license_raw = str(props.get("license") or "unknown")
        licenses = []
        for tok in license_raw.split():
            tok = tok[7:] if tok.lower().startswith("custom:") else tok
            if tok and tok not in licenses:
                licenses.append(tok)
        if not licenses:
            licenses = ["unknown"]

        size_bytes = 0
        try:
            size_bytes = int(props.get("installed_size") or 0)
        except Exception:
            size_bytes = 0
        if not size_bytes:
            for root, _dirs, files in os.walk(extract):
                for fname in files:
                    p = os.path.join(root, fname)
                    if not os.path.islink(p):
                        try:
                            size_bytes += os.path.getsize(p)
                        except OSError:
                            pass

        builddate = int(time.time())
        packager = "OmniPM Convert (from xbps)"
        if maintainer:
            packager = f"OmniPM Convert (from xbps: {maintainer})"
        pkginfo_lines = [
            f"pkgname = {pkgname}",
            f"pkgbase = {pkgname}",
            "xdata = pkgtype=pkg",
            f"pkgver = {pkgver}",
            f"pkgdesc = {_single_line(desc)}",
        ]
        if url:
            pkginfo_lines.append(f"url = {_single_line(url)}")
        pkginfo_lines.extend(
            [
                f"builddate = {builddate}",
                f"packager = {packager}",
                f"size = {size_bytes}",
                f"arch = {arch}",
            ]
        )
        for lic in licenses:
            pkginfo_lines.append(f"license = {lic}")
        for dep in depends:
            pkginfo_lines.append(f"depend = {dep}")
        for prov in provides:
            pkginfo_lines.append(f"provides = {prov}")
        with open(os.path.join(extract, ".PKGINFO"), "w", encoding="utf-8") as f:
            f.write("\n".join(pkginfo_lines) + "\n")

        buildinfo_lines = [
            "format = 2",
            f"pkgname = {pkgname}",
            f"pkgbase = {pkgname}",
            f"pkgver = {pkgver}",
            f"pkgarch = {arch}",
            f"packager = {packager}",
            f"builddate = {builddate}",
            "buildtool = omnipm",
            f"buildtoolver = {__version__}",
        ]
        with open(os.path.join(extract, ".BUILDINFO"), "w", encoding="utf-8") as f:
            f.write("\n".join(buildinfo_lines) + "\n")

        if not _write_mtree(extract, builddate):
            res.notes.append("Warning: could not generate .MTREE (package still contains .PKGINFO/.BUILDINFO).")

        pkgfile, archive_error, used_fallback = _archive_package(extract, out_dir, pkgname, pkgver, arch)
        if archive_error or not pkgfile:
            res.error = archive_error or "Failed to create package."
            return res
        if used_fallback:
            res.notes.append("Created uncompressed .pkg.tar (bsdtar --zstd unavailable).")

        res.ok = True
        res.target_package = pkgfile
        res.install_path = pkgfile
        for _soname_warning in _elf_host_soname_warnings(extract):
            res.notes.append(_soname_warning)
        res.notes.append(f"Converted {pkgname} ({arch_raw}) -> {arch} pacman package")
        return res


def _xbps_transform_body(body: str, func_name: str, new_version: str) -> Optional[str]:
    """Transform one Arch .INSTALL body for xbps INSTALL/REMOVE scripts.

    xbps scripts receive $1=pre|post, $2=pkgname, $3=version, $4=update(yes/no).
    Arch install-only bodies ($1==1) map to the ``$4 != yes`` guard and
    upgrade-only bodies ($1==2) to the ``$4 = yes`` guard; upgrade bodies get
    $1 (including ${1...} expansions) replaced by the literal new version;
    remove bodies treat ``$1 -eq 1`` tests as true. Anything else referencing
    $1/$2 is unsafe, and no old version ($2) is available in xbps.
    """
    text = body
    if func_name in ("pre_upgrade", "post_upgrade"):
        text = _TEST_EQ2_RE.sub("true", text)
        text = _TEST_EQ1_RE.sub("false", text)
        text = _subst_dollar1_expansions(text, new_version)
        if text is None or _DOLLAR2_EXP_RE.search(text):
            return None
    elif func_name in ("pre_remove", "post_remove"):
        text = _TEST_EQ1_RE.sub("true", text)
        text = _TEST_EQ2_RE.sub("false", text)
        if _DOLLAR1_EXP_RE.search(text) or _DOLLAR2_EXP_RE.search(text):
            return None
    else:  # pre_install / post_install
        text = _TEST_EQ1_RE.sub('[ "$4" != yes ]', text)
        text = _TEST_EQ2_RE.sub('[ "$4" = yes ]', text)
        text = _subst_dollar1_expansions(text, new_version)
        if text is None or _DOLLAR2_EXP_RE.search(text):
            return None
    return text


def _arch_install_to_xbps_scripts(
    bodies: Dict[str, str], new_version: str
) -> Tuple[Optional[str], Optional[str], List[str]]:
    """Build xbps INSTALL/REMOVE scripts from Arch .INSTALL bodies.

    Returns (install_text, remove_text, skipped_function_names). Install-only
    bodies are wrapped in ``$4 != yes`` guards and upgrade bodies in
    ``$4 = yes`` guards, matching Arch's fresh-vs-upgrade distinction.
    """

    def _bash_only(func_name: str) -> bool:
        body = bodies.get(func_name)
        if body is None or not body.strip() or _script_body_is_trivial(body):
            return False
        transformed = _xbps_transform_body(body, func_name, new_version)
        if transformed is None:
            return False
        helpers = _select_arch_helpers(bodies, transformed)
        return bool(_BASHISM_RE.search(transformed) or (helpers and _BASHISM_RE.search(helpers)))

    def _guarded(func_name: str, guard: Optional[str]) -> Optional[str]:
        body = bodies.get(func_name)
        if body is None or not body.strip() or _script_body_is_trivial(body):
            return None
        transformed = _xbps_transform_body(body, func_name, new_version)
        if transformed is None or _bash_only(func_name):
            return None
        if guard is None:
            return transformed
        indented = "\n".join(_emit_indented_lines(transformed, "    "))
        return f'if [ "$4" {guard} ]; then\n{indented}\nfi'

    def _script(pre_parts: List[str], post_parts: List[str]) -> Optional[str]:
        pre_parts = [p for p in pre_parts if p]
        post_parts = [p for p in post_parts if p]
        if not pre_parts and not post_parts:
            return None
        helpers = _select_arch_helpers(bodies, "\n".join(pre_parts + post_parts))
        lines = ["#!/bin/sh"]
        if helpers:
            lines.append(helpers)
        branches: List[Tuple[str, List[str]]] = []
        for label, parts in (("pre", pre_parts), ("post", post_parts)):
            if not parts:
                continue
            calls: List[str] = []
            for index, part in enumerate(parts):
                func_name = f"__omni_{label}_{index}"
                lines.append(_shell_function(func_name, part))
                calls.append(f'{func_name} "$@"')
            branches.append((label, calls))
        lines.append('case "$1" in')
        for label, calls in branches:
            lines.append(f"  {label})")
            for call in calls:
                lines.append(f"    {call}")
            lines.append("    ;;")
        lines.append("esac")
        lines.append("exit 0")
        return "\n".join(lines) + "\n"

    install_text = _script(
        [_guarded("pre_install", "!= yes"), _guarded("pre_upgrade", "= yes")],
        [_guarded("post_install", "!= yes"), _guarded("post_upgrade", "= yes")],
    )
    remove_text = _script(
        [_guarded("pre_remove", "!= yes")],
        [_guarded("post_remove", "!= yes")],
    )
    skipped: List[str] = []
    for func_name in ("pre_install", "post_install", "pre_upgrade", "post_upgrade", "pre_remove", "post_remove"):
        body = bodies.get(func_name)
        if body is None or not body.strip() or _script_body_is_trivial(body):
            continue
        if _xbps_transform_body(body, func_name, new_version) is None or _bash_only(func_name):
            skipped.append(func_name)
    return install_text, remove_text, sorted(skipped)


def _elf_dynamic(path: str) -> Tuple[List[str], Optional[str], List[str]]:
    """Return (DT_NEEDED sonames, DT_SONAME, DT_RUNPATH/DT_RPATH dirs)."""
    try:
        with open(path, "rb") as f:
            ident = f.read(16)
            if len(ident) < 16 or ident[:4] != b"\x7fELF":
                return [], None, []
            ei_class = ident[4]
            ei_data = ident[5]
            endian = "<" if ei_data == 1 else ">"
            is64 = ei_class == 2
            if is64:
                f.seek(32)
                phoff = struct.unpack(endian + "Q", f.read(8))[0]
                f.seek(54)
                phentsize, phnum = struct.unpack(endian + "HH", f.read(4))
            else:
                f.seek(28)
                phoff = struct.unpack(endian + "I", f.read(4))[0]
                f.seek(42)
                phentsize, phnum = struct.unpack(endian + "HH", f.read(4))
            if phoff == 0 or phnum == 0 or phentsize == 0:
                return [], None, []

            loads: List[Tuple[int, int, int]] = []  # (vaddr, offset, filesz)
            dyn_offset = None
            dyn_filesz = 0
            for i in range(phnum):
                f.seek(phoff + i * phentsize)
                raw = f.read(phentsize)
                if len(raw) < phentsize:
                    break
                if is64:
                    p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack(
                        endian + "IIQQQQQQ", raw[:56]
                    )
                else:
                    p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _flags, _align = struct.unpack(
                        endian + "IIIIIIII", raw[:32]
                    )
                if p_type == 1:  # PT_LOAD
                    loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == 2:  # PT_DYNAMIC
                    dyn_offset = p_offset
                    dyn_filesz = p_filesz
            if dyn_offset is None:
                return [], None, []

            needed_offsets: List[int] = []
            soname_offset: Optional[int] = None
            runpath_offsets: List[int] = []
            strtab_vaddr = None
            strsz = 0
            entry_size = 16 if is64 else 8
            f.seek(dyn_offset)
            remaining = dyn_filesz
            while remaining >= entry_size:
                raw = f.read(entry_size)
                if len(raw) < entry_size:
                    break
                remaining -= entry_size
                if is64:
                    d_tag, d_val = struct.unpack(endian + "qQ", raw)
                else:
                    d_tag, d_val = struct.unpack(endian + "iI", raw)
                if d_tag == 0:
                    break
                if d_tag == 1:  # DT_NEEDED
                    needed_offsets.append(int(d_val))
                elif d_tag == 5:  # DT_STRTAB
                    strtab_vaddr = int(d_val)
                elif d_tag == 10:  # DT_STRSZ
                    strsz = int(d_val)
                elif d_tag == 14:  # DT_SONAME
                    soname_offset = int(d_val)
                elif d_tag in (15, 29):  # DT_RPATH=15, DT_RUNPATH=29
                    runpath_offsets.append(int(d_val))
            if strtab_vaddr is None:
                return [], None, []

            strtab_offset = None
            for vaddr, offset, filesz in loads:
                if vaddr <= strtab_vaddr < vaddr + filesz:
                    strtab_offset = offset + (strtab_vaddr - vaddr)
                    break
            if strtab_offset is None:
                return [], None, []
            f.seek(strtab_offset)
            strtab = f.read(strsz) if strsz > 0 else b""
            out: List[str] = []
            for off in needed_offsets:
                if off < 0 or off >= len(strtab):
                    continue
                end = strtab.find(b"\x00", off)
                if end == -1:
                    continue
                name = strtab[off:end].decode("utf-8", "ignore").strip()
                if name and name not in out:
                    out.append(name)
            soname: Optional[str] = None
            if soname_offset is not None and 0 <= soname_offset < len(strtab):
                end = strtab.find(b"\x00", soname_offset)
                if end != -1:
                    soname = strtab[soname_offset:end].decode("utf-8", "ignore").strip() or None
            runpaths: List[str] = []
            for off in runpath_offsets:
                if 0 <= off < len(strtab):
                    end = strtab.find(bytes([0]), off)
                    if end != -1:
                        val = strtab[off:end].decode('utf-8', 'ignore').strip()
                        for part in val.split(':'):
                            part = part.strip()
                            if part and part not in runpaths:
                                runpaths.append(part)
            return out, soname, runpaths
    except Exception:
        return [], None, []


_HOST_LIB_DIRS = ("/usr/lib", "/lib", "/usr/lib64", "/lib64", "/usr/lib32", "/usr/local/lib")


def _elf_host_soname_warnings(pkgroot: str) -> List[str]:
    """Warn about payload DT_NEEDED sonames missing from this host's lib dirs.

    A converted package can install cleanly yet fail to run when a foreign
    binary needs a soname this host doesn't ship (e.g. Fedora's narrow
    ``libncurses.so.6``). Sonames provided by the payload itself are excluded.
    """
    needed: Dict[str, List[str]] = {}
    # soname -> dirs (payload-relative) the loader would search for it
    search_dirs: Dict[str, List[str]] = {}
    provided: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(pkgroot):
        dirnames.sort()
        for fname in sorted(filenames):
            path = os.path.join(dirpath, fname)
            try:
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                if os.path.getsize(path) > 64 * 1024 * 1024:
                    continue
            except OSError:
                continue
            sonames, own, runpaths = _elf_dynamic(path)
            if own:
                provided.add(own)
            # A bundled library file in the payload provides its own
            # filename even without DT_SONAME (Flutter/Electron trees).
            if fname.endswith(".so") or ".so." in fname:
                provided.add(fname)
            if not sonames:
                continue
            rel = "/" + os.path.relpath(path, pkgroot)
            origin_dir = os.path.dirname(path)
            dirs: List[str] = [origin_dir]
            for entry in runpaths or []:
                val = str(entry).replace("${ORIGIN}", origin_dir).replace("$ORIGIN", origin_dir)
                val = val.replace("${LIB}", "lib").replace("$LIB", "lib")
                val = val.replace("${PLATFORM}", "x86_64").replace("$PLATFORM", "x86_64")
                cand = val if os.path.isabs(val) else os.path.normpath(os.path.join(origin_dir, val))
                if os.path.isabs(val):
                    cand = os.path.normpath(os.path.join(pkgroot, val.lstrip("/")))
                if cand not in dirs:
                    dirs.append(cand)
            for soname in sonames:
                users = needed.setdefault(soname, [])
                if rel not in users:
                    users.append(rel)
                sdirs = search_dirs.setdefault(soname, [])
                for d in dirs:
                    if d not in sdirs:
                        sdirs.append(d)
    warnings: List[str] = []
    for soname in sorted(needed):
        if soname in provided:
            continue
        if any(os.path.lexists(os.path.join(d, soname)) for d in _HOST_LIB_DIRS):
            continue
        # Bundled beside the consumer, or under its DT_RUNPATH/RPATH.
        if any(os.path.lexists(os.path.join(d, soname)) for d in search_dirs.get(soname, [])):
            continue
        examples = ", ".join(needed[soname][:3])
        warnings.append(
            f"Warning: {soname} not found on this host; binaries needing it may not run: {examples}"
        )
    return warnings


def _elf_needed_sonames(path: str) -> List[str]:
    return _elf_dynamic(path)[0]


def _elf_soname(path: str) -> Optional[str]:
    return _elf_dynamic(path)[1]


def convert_arch_to_xbps_package(source: str, out_dir: Optional[str] = None) -> ConvertResult:
    """Convert a local .pkg.tar.zst/.pkg.tar path or URL into a binary .xbps package."""
    if source.lower().startswith("http://"):
        return ConvertResult(ok=False, source=source, source_kind="arch", error="Refusing insecure http:// URL; use https://")
    is_url = source.startswith(("http://", "https://"))
    out_dir = out_dir or ("/tmp" if is_url else (os.path.dirname(os.path.abspath(source)) or "."))
    os.makedirs(out_dir, exist_ok=True)
    if is_url:
        try:
            local = _download_file(source, out_dir)
        except Exception as e:
            return ConvertResult(ok=False, source=source, source_kind="arch", error=f"Download failed: {e}")
        return _convert_local_arch_to_xbps(local, out_dir, source_label=source)
    return _convert_local_arch_to_xbps(source, out_dir, source_label=source)


def _convert_local_arch_to_xbps(pkg_path: str, out_dir: str, source_label: Optional[str] = None) -> ConvertResult:
    res = ConvertResult(ok=False, source=source_label or pkg_path, source_kind="arch")
    if not os.path.exists(pkg_path):
        res.error = f"File not found: {pkg_path}"
        return res
    if not _which("bsdtar"):
        res.error = "Required tool missing: bsdtar"
        return res

    try:
        from .mappings import load_mappings

        mappings = load_mappings()
    except Exception:
        mappings = {}

    with tempfile.TemporaryDirectory(prefix="omni-arch2xbps-") as td:
        extract = os.path.join(td, "extract")
        os.makedirs(extract)
        code, _out, err = _safe_extract_archive(os.path.abspath(pkg_path), extract, label="Arch package")
        if code != 0:
            res.error = f"Failed to extract Arch package: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        pkginfo_path = os.path.join(extract, ".PKGINFO")
        if not os.path.exists(pkginfo_path):
            res.error = "Arch package missing .PKGINFO."
            return res
        with open(pkginfo_path, "r", encoding="utf-8", errors="ignore") as f:
            pkginfo = _parse_pkginfo(f.read())

        pkgname = (pkginfo.get("pkgname") or "").strip().lower()
        raw_version = (pkginfo.get("pkgver") or "").strip()
        arch_raw = (pkginfo.get("arch") or pkginfo.get("pkgarch") or "").strip().lower()
        arch_map = _ARCH_TO_XBPS_ARCH
        if arch_raw not in arch_map:
            res.error = f"Unknown Arch architecture {arch_raw!r}; cannot convert."
            return res
        void_arch = arch_map[arch_raw]
        desc = (pkginfo.get("pkgdesc") or pkgname).strip()
        url = (pkginfo.get("url") or "").strip()
        licenses = pkginfo.get("licenses") or ([pkginfo.get("license")] if pkginfo.get("license") else [])
        license_text = " ".join(str(x).strip() for x in licenses if str(x).strip()) or "custom:unknown"

        if not _PKGNAME_RE.match(pkgname):
            res.error = f"Invalid Arch package name for conversion: {pkgname!r}"
            return res
        if not raw_version:
            res.error = "Arch package missing pkgver."
            return res

        if "-" in raw_version:
            version_part, release_part = raw_version.rsplit("-", 1)
        else:
            version_part, release_part = raw_version, "1"
        version_core = _sanitize_version(version_part)
        revision = _sanitize_version(release_part)
        version_field = f"{version_core}_{revision}"
        res.pkgname = pkgname
        res.pkgver = version_field
        res.arch = void_arch

        control_top = {".PKGINFO", ".MTREE", ".BUILDINFO", ".INSTALL"}
        payload_entries: List[str] = []
        dirs_list: List[Dict[str, str]] = []
        files_list: List[Dict[str, object]] = []
        links_list: List[Dict[str, str]] = []
        size_bytes = 0
        for root, dirs, files in os.walk(extract):
            dirs.sort()
            files.sort()
            for dname in dirs:
                full = os.path.join(root, dname)
                rel = os.path.relpath(full, extract)
                if rel.split(os.sep)[0] in control_top:
                    continue
                payload_entries.append(rel)
                if os.path.islink(full):
                    try:
                        links_list.append({"file": f"/{rel}", "target": os.readlink(full)})
                    except OSError:
                        pass
                else:
                    dirs_list.append({"file": f"/{rel}"})
            for fname in files:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, extract)
                if rel.split(os.sep)[0] in control_top:
                    continue
                if os.path.islink(full):
                    payload_entries.append(rel)
                    try:
                        links_list.append({"file": f"/{rel}", "target": os.readlink(full)})
                    except OSError:
                        pass
                elif os.path.isfile(full):
                    payload_entries.append(rel)
                    try:
                        st = os.lstat(full)
                        digest = _sha256_file(full)
                        fsize = int(st.st_size)
                        size_bytes += fsize
                        files_list.append(
                            {
                                "file": f"/{rel}",
                                "mtime": int(st.st_mtime),
                                "sha256": digest,
                                "size": fsize,
                            }
                        )
                    except OSError:
                        continue
        payload_entries = sorted(set(payload_entries))
        dirs_list.sort(key=lambda d: d["file"])
        files_list.sort(key=lambda d: str(d["file"]))
        links_list.sort(key=lambda d: d["file"])

        run_depends: List[str] = []
        depends_out: List[str] = []
        for dep in list(pkginfo.get("depend", [])):
            dep_str = str(dep).strip()
            m = re.match(r"^([^<>=]+?)\s*(>=|<=|=|>|<)\s*(\S.*)$", dep_str)
            if m:
                base, op, ver = m.group(1).strip(), m.group(2), m.group(3).strip()
            else:
                base, op, ver = dep_str, "", ""
            libbase = _arch_soname_libbase(base)
            if libbase is not None:
                issue = _arch_soname_pin_warning(base, ver)
                if issue:
                    res.notes.append(f"Dropped {issue}")
                    continue
                void_name = SONAME_TO_VOID_DEP.get(libbase)
                if not void_name:
                    arch_pkg = _RPM_SONAME_DEP.get(libbase)
                    void_name = (
                        _mapped_name(arch_pkg, mappings, "arch", "void", ARCH_TO_VOID_DEP)
                        if arch_pkg
                        else None
                    )
                if not void_name:
                    res.notes.append(
                        f"Dropped unresolved soname dependency (no xbps provider mapping): {dep_str}"
                    )
                    continue
                if any(re.split(r"[<>=]", rd, maxsplit=1)[0] == void_name for rd in run_depends):
                    continue
                formatted = f"{void_name}>=0_1"
                run_depends.append(formatted)
                depends_out.append(formatted)
                continue
            void_name = _mapped_name(base, mappings, "arch", "void", ARCH_TO_VOID_DEP)
            if not void_name:
                continue
            if op and ver:
                base_ver = _sanitize_version(ver.rsplit("-", 1)[0] if "-" in ver else ver)
                formatted = f"{void_name}{op}{base_ver}_1"
            else:
                # xbps dep parsing requires a version comparator.
                formatted = f"{void_name}>=0_1"
            if formatted not in run_depends:
                run_depends.append(formatted)
                depends_out.append(formatted)
        res.depends = depends_out

        # shlib-requires from ELF DT_NEEDED entries of payload binaries.
        shlib_requires: List[str] = []
        shlib_provides: List[str] = []
        for rel in payload_entries:
            full = os.path.join(extract, rel)
            if os.path.islink(full):
                base = os.path.basename(rel)
                if re.search(r"\.so\.\d", base) and base not in shlib_provides:
                    shlib_provides.append(base)
                continue
            if not os.path.isfile(full):
                continue
            needed_list, own_soname, _runpaths2 = _elf_dynamic(full)
            for soname in needed_list:
                if soname not in shlib_requires:
                    shlib_requires.append(soname)
            if own_soname and own_soname not in shlib_provides:
                shlib_provides.append(own_soname)
        if shlib_provides:
            res.notes.append(f"Generated shlib-provides from ELF binaries: {', '.join(shlib_provides)}")
        if shlib_requires:
            res.notes.append(f"Generated shlib-requires from ELF binaries: {', '.join(shlib_requires)}")
            # xbps verifies shlib-requires against installed providers, so
            # ensure the providing packages are in run_depends (Arch omits
            # implicit deps like glibc that Void lists explicitly).
            for soname in shlib_requires:
                m = re.match(r"^(.+?)\.so(?:\.\d+(?:\.\d+)*)?$", soname)
                if not m:
                    continue
                void_pkg = SONAME_TO_VOID_DEP.get(m.group(1).strip().lower())
                if not void_pkg:
                    continue
                if any(
                    rd == void_pkg or rd.startswith((void_pkg + ">", void_pkg + "<", void_pkg + "="))
                    for rd in run_depends
                ):
                    continue
                entry = f"{void_pkg}>=0_1"
                run_depends.append(entry)
                depends_out.append(entry)
                res.depends = depends_out

        provides: List[str] = []
        for prov in list(pkginfo.get("provides", [])):
            base = re.split(r"[<>=]", str(prov))[0].strip()
            if not base or _arch_soname_libbase(base) is not None:
                continue
            void_name = _mapped_name(base, mappings, "arch", "void", ARCH_TO_VOID_DEP)
            entry = f"{void_name}-{version_field}"
            if void_name != pkgname and entry not in provides:
                provides.append(entry)
        res.provides = provides

        conflicts = list(pkginfo.get("conflict", []))
        if conflicts:
            res.notes.append(f"Arch conflicts not translated to xbps: {', '.join(str(c) for c in conflicts)}")

        install_text = None
        remove_text = None
        install_script = os.path.join(extract, ".INSTALL")
        if os.path.exists(install_script) and os.path.getsize(install_script) > 0:
            with open(install_script, "r", encoding="utf-8", errors="ignore") as fh:
                install_bodies = _parse_arch_install_script(fh.read())
            install_text, remove_text, skipped_funcs = _arch_install_to_xbps_scripts(
                install_bodies, raw_version
            )
            if install_text or remove_text:
                res.notes.append("Translated Arch .INSTALL functions to xbps INSTALL/REMOVE scripts.")
                res.notes.extend(_partial_port_notes(install_text, "xbps INSTALL"))
                res.notes.extend(_partial_port_notes(remove_text, "xbps REMOVE"))
            if skipped_funcs:
                res.notes.append(
                    f"Skipped Arch .INSTALL functions referencing $1/$2 (need manual port): {', '.join(sorted(skipped_funcs))}"
                )

        props: Dict[str, object] = {
            "architecture": void_arch,
            "installed_size": int(size_bytes),
            "license": license_text,
            "maintainer": "OmniPM Convert (from Arch)",
            "pkgname": pkgname,
            "pkgver": f"{pkgname}-{version_field}",
            "run_depends": run_depends,
            "short_desc": _single_line(desc),
            "version": version_field,
        }
        if url:
            props["homepage"] = _single_line(url)
        if provides:
            props["provides"] = provides
        if shlib_requires:
            props["shlib-requires"] = shlib_requires
        if shlib_provides:
            props["shlib-provides"] = shlib_provides
        files_plist: Dict[str, object] = {"dirs": dirs_list, "files": files_list}
        if links_list:
            files_plist["links"] = links_list

        with open(os.path.join(extract, "props.plist"), "wb") as f:
            plistlib.dump(props, f)
        with open(os.path.join(extract, "files.plist"), "wb") as f:
            plistlib.dump(files_plist, f)
        res.install_text = install_text or ""
        if remove_text:
            res.scan_texts["xbps-REMOVE"] = remove_text
            res.install_text = (res.install_text + "\n" + remove_text).strip()
        if install_text:
            res.scan_texts.setdefault("xbps-INSTALL", install_text)
        script_entries: List[str] = []
        if install_text:
            with open(os.path.join(extract, "INSTALL"), "w", encoding="utf-8") as f:
                f.write(install_text)
            os.chmod(os.path.join(extract, "INSTALL"), 0o755)
            script_entries.append("./INSTALL")
        if remove_text:
            with open(os.path.join(extract, "REMOVE"), "w", encoding="utf-8") as f:
                f.write(remove_text)
            os.chmod(os.path.join(extract, "REMOVE"), 0o755)
            script_entries.append("./REMOVE")

        xbps_name = f"{pkgname}-{version_field}.{void_arch}.xbps"
        xbps_path = os.path.join(out_dir, xbps_name)
        tar_entries = ["./props.plist", "./files.plist"] + script_entries + [f"./{p}" for p in payload_entries]
        input_data = b"\0".join(e.encode("utf-8") for e in tar_entries) + b"\0"
        code, _out, err = _run(
            [
                "bsdtar",
                "--zstd",
                "--no-recursion",
                "--uid",
                "0",
                "--gid",
                "0",
                "--uname",
                "root",
                "--gname",
                "root",
                "-caf",
                xbps_path,
                "--format=ustar",
                "--null",
                "--files-from",
                "-",
            ],
            cwd=extract,
            input_data=input_data,
        )
        if code != 0 or not os.path.exists(xbps_path):
            res.error = f"Failed to create xbps package: {err.decode('utf-8', 'ignore').strip()[-500:]}"
            return res

        res.ok = True
        res.target_package = xbps_path
        res.install_path = xbps_path
        res.notes.append(f"Converted {pkgname} ({arch_raw}) -> xbps ({void_arch})")
        return res
