"""Omni-native package format, installed database and host-mode groundwork.

An Omni package is a tar.zst archive with ``.omni-meta.json`` at the root.
The metadata records name, version, arch, dependencies, provides/conflicts,
scriptlets, source provenance and the owned file list (with sha256/size/mode/
symlink targets and directory entries). The installed database records
ownership, roots, conflicts and removal data for installed Omni packages.
When a host has no native package manager, ``install_mode`` returns
``"omni-native"`` instead of guessing.
"""
from __future__ import annotations

import fcntl
import time
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

FORMAT_NAME = "omni-package"
FORMAT_VERSION = 1
META_FILENAME = ".omni-meta.json"
SYSTEM_DB_PATH = "/var/lib/omnipkg/installed-db.json"
_PKGNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+-]*$")


def _which(name: str) -> bool:
    return shutil.which(name) is not None


_BIN_REL_PREFIXES = (
    "bin/",
    "sbin/",
    "usr/bin/",
    "usr/sbin/",
    "usr/local/bin/",
    "usr/local/sbin/",
)


def _safe_file_mode(rel: str, mode: object) -> int:
    """Return a usable file mode; fall back when metadata mode is zero/broken."""
    try:
        value = int(mode) & 0o777  # Block 6: strip setuid/setgid/sticky
    except (TypeError, ValueError):
        value = 0
    if not value or not (value & 0o444):
        value = 0o755 if rel.startswith(_BIN_REL_PREFIXES) else 0o644
    return value


def _apply_installed_mode(dst: str, rel: str, mode: object) -> None:
    """Set a safe file mode, adding execute bits for binary payload files."""
    value = _safe_file_mode(rel, mode)
    if rel.startswith(_BIN_REL_PREFIXES) and not (value & 0o111):
        try:
            with open(dst, "rb") as fh:
                head = fh.read(4)
            if head == b"\x7fELF" or head[:2] == b"#!":
                value |= 0o111
        except OSError:
            pass
    os.chmod(dst, value)


def _refresh_ldconfig(root_real: str) -> None:
    """Refresh the dynamic linker cache after library changes."""
    if root_real == os.sep:
        ldconfig = shutil.which("ldconfig")
        if not ldconfig:
            for cand in ("/sbin/ldconfig", "/usr/sbin/ldconfig"):
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    ldconfig = cand
                    break
        if ldconfig:
            try:
                subprocess.run([ldconfig], capture_output=True, timeout=60, check=False)
            except (OSError, subprocess.SubprocessError):
                pass
        return
    if shutil.which("chroot"):
        for cand in ("/sbin/ldconfig", "/usr/sbin/ldconfig"):
            if os.path.exists(os.path.join(root_real, cand.lstrip("/"))):
                try:
                    subprocess.run(
                        ["chroot", root_real, cand],
                        capture_output=True, timeout=60, check=False,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass
                break


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_safe_rel_path(rel: str) -> bool:
    if not rel or rel.startswith(("/", "\\")):
        return False
    return not any(part == ".." for part in rel.replace("\\", "/").split("/"))


def _inside(root_real: str, path_real: str) -> bool:
    if root_real == os.sep:
        return path_real.startswith(os.sep)
    root = root_real.rstrip(os.sep)
    return path_real == root or path_real.startswith(root + os.sep)


def _collect_files(pkgroot: str) -> List[Dict[str, Any]]:
    files: List[Dict[str, Any]] = []
    root_abs = os.path.abspath(pkgroot)
    for cur, dirs, names in os.walk(pkgroot):
        dirs.sort()
        names.sort()
        for name in dirs:
            full = os.path.join(cur, name)
            rel = os.path.relpath(full, pkgroot).replace(os.sep, "/")
            if rel == META_FILENAME:
                continue
            if not _is_safe_rel_path(rel):
                raise ValueError(f"Unsafe payload path: {rel!r}")
            if os.path.abspath(full) != os.path.join(root_abs, rel):
                raise ValueError(f"Payload path escapes package root: {rel!r}")
            st = os.lstat(full)
            entry: Dict[str, Any] = {"path": "/" + rel, "mode": stat.S_IMODE(st.st_mode)}
            if stat.S_ISLNK(st.st_mode):
                entry["type"] = "symlink"
                entry["link_target"] = os.readlink(full)
            else:
                entry["type"] = "directory"
            files.append(entry)
        for name in names:
            full = os.path.join(cur, name)
            rel = os.path.relpath(full, pkgroot).replace(os.sep, "/")
            if rel == META_FILENAME:
                continue
            if not _is_safe_rel_path(rel):
                raise ValueError(f"Unsafe payload path: {rel!r}")
            if os.path.abspath(full) != os.path.join(root_abs, rel):
                raise ValueError(f"Payload path escapes package root: {rel!r}")
            st = os.lstat(full)
            entry = {"path": "/" + rel, "mode": stat.S_IMODE(st.st_mode)}
            if stat.S_ISLNK(st.st_mode):
                entry["type"] = "symlink"
                entry["link_target"] = os.readlink(full)
            elif stat.S_ISREG(st.st_mode):
                entry["type"] = "file"
                entry["size"] = int(st.st_size)
                entry["sha256"] = _sha256_file(full)
            else:
                raise ValueError(f"Unsupported payload file type: {rel!r}")
            files.append(entry)
    files.sort(key=lambda e: str(e.get("path") or ""))
    return files


def build_omni_package(
    pkgroot: str,
    out_dir: str,
    *,
    name: str,
    version: str,
    arch: str = "any",
    deps: Optional[List[str]] = None,
    provides: Optional[List[str]] = None,
    conflicts: Optional[List[str]] = None,
    scriptlets: Optional[Dict[str, str]] = None,
    source: Optional[Dict[str, Any]] = None,
) -> str:
    """Create an Omni-native package from a staging tree and metadata."""
    if not name or not version:
        raise ValueError("Omni package needs a name and version")
    name = str(name).strip()
    version = str(version).strip()
    arch = str(arch or "").strip()
    if not _PKGNAME_RE.match(name) or ".." in name:
        raise ValueError(f"Invalid Omni package name: {name!r}")
    for label, value in (("version", version), ("architecture", arch)):
        if not value or any(
            ord(c) < 32 or ord(c) == 127 or c.isspace() or c in "/\\"
            for c in value
        ):
            raise ValueError(f"Invalid Omni package {label}: {value!r}")
    if ".." in version or ".." in arch:
        raise ValueError("Invalid Omni package version or architecture")
    if not _which("bsdtar"):
        raise RuntimeError("bsdtar is required to build an Omni package")
    os.makedirs(out_dir, exist_ok=True)
    files = _collect_files(pkgroot)
    meta = {
        "format": FORMAT_NAME,
        "format_version": FORMAT_VERSION,
        "name": name,
        "version": version,
        "arch": arch,
        "deps": list(deps or []),
        "provides": list(provides or []),
        "conflicts": list(conflicts or []),
        "scriptlets": dict(scriptlets or {}),
        "source": dict(source or {}),
        "files": files,
    }
    meta_dir = tempfile.mkdtemp(prefix="omni-native-meta-")
    try:
        with open(os.path.join(meta_dir, META_FILENAME), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2, ensure_ascii=False)
        safe_ver = version.replace("/", "_").replace(":", "_")
        safe_arch = arch.replace("/", "_")
        pkgfile = os.path.join(out_dir, f"{name}-{safe_ver}-{safe_arch}.omni.tar.zst")
        top = sorted(os.listdir(pkgroot))
        cmd = [
            "bsdtar",
            "--zstd",
            "-cf",
            pkgfile,
            "-C",
            pkgroot,
            *top,
            "-C",
            meta_dir,
            META_FILENAME,
        ]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if p.returncode != 0:
            pkgfile2 = os.path.join(out_dir, f"{name}-{safe_ver}-{safe_arch}.omni.tar")
            cmd2 = [
                "bsdtar",
                "-cf",
                pkgfile2,
                "-C",
                pkgroot,
                *top,
                "-C",
                meta_dir,
                META_FILENAME,
            ]
            p2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=300)
            if p2.returncode != 0:
                raise RuntimeError(
                    f"Failed to build Omni package: {(p.stderr or p2.stderr).strip()[-400:]}"
                )
            return pkgfile2
        return pkgfile
    finally:
        shutil.rmtree(meta_dir, ignore_errors=True)


def read_omni_package(pkg_path: str) -> Dict[str, Any]:
    """Read and validate the metadata of an Omni-native package."""
    if not _which("bsdtar"):
        raise RuntimeError("bsdtar is required to read an Omni package")
    p = subprocess.run(
        ["bsdtar", "-xOf", pkg_path, META_FILENAME],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"Omni package missing {META_FILENAME}: {pkg_path}")
    try:
        meta = json.loads(p.stdout)
    except Exception as e:
        raise RuntimeError(f"Invalid Omni package metadata: {e}") from e
    if not isinstance(meta, dict) or meta.get("format") != FORMAT_NAME:
        raise RuntimeError("Not an Omni-native package (format mismatch)")
    try:
        format_version = int(meta.get("format_version") or 0)
    except (TypeError, ValueError):
        format_version = 0
    if format_version != FORMAT_VERSION:
        raise RuntimeError(f"Unsupported Omni package format version: {meta.get('format_version')}")
    name = str(meta.get("name") or "").strip()
    version = str(meta.get("version") or "").strip()
    arch = str(meta.get("arch") or "").strip()
    if not name or not _PKGNAME_RE.match(name):
        raise RuntimeError(f"Invalid Omni package name: {meta.get('name')!r}")
    if not version:
        raise RuntimeError("Omni package metadata missing version")
    if (
        any(ord(c) < 32 or ord(c) == 127 or c.isspace() or c in "/\\" for c in version)
        or ".." in version
    ):
        raise RuntimeError(f"Invalid Omni package version: {version!r}")
    if arch and (
        any(ord(c) < 32 or ord(c) == 127 or c.isspace() or c in "/\\" for c in arch)
        or ".." in arch
    ):
        raise RuntimeError(f"Invalid Omni package architecture: {arch!r}")
    for entry in meta.get("files") or []:
        rel = str((entry or {}).get("path") or "")
        if not _is_safe_rel_path(rel.lstrip("/")):
            raise RuntimeError(f"Unsafe path in Omni package metadata: {rel!r}")
    return meta


def db_path() -> str:
    env = os.environ.get("OMNI_NATIVE_DB")
    if env:
        return os.path.expanduser(env)
    return os.path.expanduser("~/.local/share/omnipkg/installed-db.json")


def system_db_path() -> str:
    env = os.environ.get("OMNI_SYSTEM_DB")
    if env:
        return os.path.expanduser(env)
    return SYSTEM_DB_PATH


def _db_for_root(root: str, db: Optional[str]) -> str:
    if db:
        return os.path.expanduser(db)
    if os.path.abspath(root) == os.sep:
        return system_db_path()
    return db_path()


def load_db(path: Optional[str] = None) -> Dict[str, Any]:
    p = path or db_path()
    if not os.path.exists(p):
        return {"format_version": 1, "packages": {}}
    with open(p, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not (isinstance(data, dict) and isinstance(data.get("packages"), dict)):
        raise RuntimeError(f"Invalid installed database: {p}")
    return data


def save_db(db: Dict[str, Any], path: Optional[str] = None) -> None:
    p = path or db_path()
    parent = os.path.dirname(p) or "."
    os.makedirs(parent, exist_ok=True)
    tmp: Optional[str] = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix=os.path.basename(p) + ".", suffix=".tmp", dir=parent
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(db, f, indent=2, ensure_ascii=False)
        os.replace(tmp, p)
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


def _lock_timeout_seconds() -> float:
    raw = os.environ.get("OMNI_DB_LOCK_TIMEOUT", "").strip()
    if raw:
        try:
            value = float(raw)
            if value >= 0:
                return value
        except ValueError:
            pass
    return 60.0


@contextmanager
def _db_lock(path: str) -> Iterator[None]:
    """Serialize package DB changes for one database across processes."""
    lock_file = path + ".lock"
    try:
        os.makedirs(os.path.dirname(lock_file) or ".", exist_ok=True)
        fh = open(lock_file, "a+")
    except OSError as _e:
        raise RuntimeError(f"omni: cannot open package DB lock {lock_file}: {_e}; refusing to proceed unlocked (Block 6)") from _e
    try:
        deadline = time.monotonic() + _lock_timeout_seconds()
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "omni: timed out waiting for the package database lock "
                        f"{lock_file}; is another omni process running?"
                    )
                time.sleep(0.05)
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


def file_owner(path: str, db: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Return the Omni package that owns ``path``, or None."""
    data = db if db is not None else load_db()
    norm = "/" + path.lstrip("/")
    for pkg_name, pkg in (data.get("packages") or {}).items():
        for entry in pkg.get("files") or []:
            if entry.get("path") == norm:
                return pkg_name
    return None


def check_conflicts(
    meta: Dict[str, Any],
    db: Optional[Dict[str, Any]] = None,
    root: Optional[str] = None,
) -> List[str]:
    """Return conflict messages for installing ``meta`` (empty when clean)."""
    data = db if db is not None else load_db()
    packages = data.get("packages") or {}
    name = str(meta.get("name") or "")
    issues: List[str] = []
    for conflict in meta.get("conflicts") or []:
        if conflict in packages and conflict != name:
            issues.append(f"conflicts with installed package {conflict}")
    owned_by_other: Dict[str, str] = {}
    for other_name, other in packages.items():
        if other_name == name:
            continue
        for entry in other.get("files") or []:
            if entry.get("type") == "directory":
                continue
            owned_by_other[str(entry.get("path") or "")] = other_name
    root_real = os.path.realpath(root) if root else None
    for entry in meta.get("files") or []:
        if entry.get("type") == "directory":
            continue
        path = str(entry.get("path") or "")
        other = owned_by_other.get(path)
        if other:
            issues.append(f"file {path} is owned by {other}")
            continue
        if root_real is None:
            continue
        rel = path.lstrip("/")
        if not _is_safe_rel_path(rel):
            issues.append(f"unsafe path {path!r}")
            continue
        dst = os.path.join(root_real, rel)
        owner = file_owner(path, data)
        if owner is None and os.path.lexists(dst):
            issues.append(f"existing unowned path {path} would be overwritten")
        elif owner is not None and owner != name:
            issues.append(f"file {path} is owned by {owner}")
    return issues


def _dep_name(dep: str) -> str:
    return re.split(r"[<>=:]", str(dep).strip(), maxsplit=1)[0].strip()


def _provide_name(prov: str) -> str:
    return str(prov).strip().split("=", 1)[0].strip()


def _pkg_name_from_pkgver(pkgver: str, revision_pattern: str = r"_\d+$") -> str:
    """Return the package name from a pkgver string, keeping hyphenated versions."""
    stem = re.sub(revision_pattern, "", str(pkgver).strip())
    m = re.match(r"^(.+)-(\d.*)$", stem)
    return m.group(1) if m else stem.rsplit("-", 1)[0]


_HOST_MANAGER_AUTO = object()


def _host_satisfies(dep: str, manager: Optional[str]) -> bool:
    """Best-effort check whether the host package manager satisfies ``dep``."""
    if not manager or not dep:
        return False
    try:
        if manager in ("pacman", "yay", "paru"):
            if not _which("pacman"):
                return False
            p = subprocess.run(["pacman", "-T", dep], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
        if manager in ("apt", "apt-get"):
            if not _which("dpkg-query"):
                return False
            p = subprocess.run(
                ["dpkg-query", "-W", "-f=${Status}", _dep_name(dep)], capture_output=True, text=True,
                timeout=20,
            )
            return p.returncode == 0 and "installed" in (p.stdout or "")
        if manager in ("dnf", "yum", "zypper"):
            if not _which("rpm"):
                return False
            p = subprocess.run(
                ["rpm", "-q", "--whatprovides", dep], capture_output=True, text=True,
                timeout=20,
            )
            return p.returncode == 0
        if manager == "xbps-install":
            if not _which("xbps-query"):
                return False
            p = subprocess.run(["xbps-query", "-l"], capture_output=True, text=True, timeout=20)
            if p.returncode != 0:
                return False
            want = _dep_name(dep)
            for line in (p.stdout or "").splitlines():
                parts = line.split(None, 2)
                if len(parts) < 2:
                    continue
                if _pkg_name_from_pkgver(parts[1], r"_\d+$") == want:
                    return True
            return False
        if manager == "apk":
            if not _which("apk"):
                return False
            p = subprocess.run(["apk", "info", "-e", _dep_name(dep)], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
    except Exception:
        return False
    return False


def _dpkg_status_packages(path: str) -> List[str]:
    """Return installed package names from a dpkg status file."""
    names: List[str] = []
    block: Dict[str, str] = {}

    def flush() -> None:
        status = block.get("Status", "").split()
        if status and status[-1] == "installed" and block.get("Package"):
            names.append(block["Package"])

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.rstrip("\n")
                if not line.strip():
                    flush()
                    block = {}
                    continue
                if line[:1] in (" ", "\t"):
                    continue
                key, sep, value = line.partition(":")
                if sep:
                    block[key.strip()] = value.strip()
            flush()
    except OSError:
        return []
    return names


def _pacman_local_packages(root_real: str) -> List[str]:
    """Return installed package names from a pacman local database under a root."""
    local = os.path.join(root_real, "var", "lib", "pacman", "local")
    try:
        entries = os.listdir(local)
    except OSError:
        return []
    names: List[str] = []
    for entry in entries:
        desc = os.path.join(local, entry, "desc")
        try:
            with open(desc, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines):
            if line.strip() == "%NAME%" and i + 1 < len(lines) and lines[i + 1].strip():
                names.append(lines[i + 1].strip())
                break
    return names


def _apk_installed_packages(root_real: str) -> List[str]:
    """Return installed package names from an apk database under a root."""
    db = os.path.join(root_real, "lib", "apk", "db", "installed")
    names: List[str] = []
    try:
        with open(db, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("P:"):
                    name = line[2:].strip()
                    if name:
                        names.append(name)
    except OSError:
        return []
    return names


def _installed_packages_under_root(root: str, manager: Optional[str] = None) -> List[str]:
    """Return installed package names from package databases under ``root``."""
    root_real = os.path.abspath(root)
    names: List[str] = []

    def wants(*mgrs: str) -> bool:
        return manager is None or manager in mgrs

    reported: List[bool] = [False]

    def warn(msg: str) -> None:
        reported[0] = True
        print(f"[omni] Warning: {msg}", file=sys.stderr)

    if not os.path.isdir(root_real):
        warn(f"root directory not found: {root_real}")
        return []

    def rpm_db_present() -> bool:
        base = os.path.join(root_real, "var", "lib", "rpm")
        return any(
            os.path.exists(os.path.join(base, name))
            for name in ("rpmdb.sqlite", "Packages", "Packages.db")
        )

    def xbps_db_present() -> bool:
        base = os.path.join(root_real, "var", "db", "xbps")
        try:
            return any(name.startswith("pkgdb-") for name in os.listdir(base))
        except OSError:
            return False

    saw_source = False
    try:
        if wants("apt", "apt-get", "debian"):
            status = os.path.join(root_real, "var", "lib", "dpkg", "status")
            if os.path.isfile(status):
                found = _dpkg_status_packages(status)
                if found:
                    saw_source = True
                    names.extend(found)
            elif manager is not None:
                warn(f"dpkg status file not found under {root_real}; base-provides may be incomplete.")
        if wants("pacman", "yay", "paru", "arch"):
            local = os.path.join(root_real, "var", "lib", "pacman", "local")
            if os.path.isdir(local):
                found = _pacman_local_packages(root_real)
                if found:
                    saw_source = True
                    names.extend(found)
            elif manager is not None:
                warn(f"pacman local database not found under {root_real}; base-provides may be incomplete.")
        if wants("apk", "alpine"):
            apk_db = os.path.join(root_real, "lib", "apk", "db", "installed")
            if os.path.isfile(apk_db):
                found = _apk_installed_packages(root_real)
                if found:
                    saw_source = True
                    names.extend(found)
            elif manager is not None:
                warn(f"apk installed database not found under {root_real}; base-provides may be incomplete.")
        if wants("dnf", "yum", "zypper", "rpm", "fedora"):
            if not _which("rpm"):
                if manager is not None or rpm_db_present():
                    warn(
                        f"rpm not found on host; cannot read rpm database under {root_real}."
                    )
            else:
                p = subprocess.run(
                    ["rpm", "--root", root_real, "-qa", "--qf", "%{NAME}\\n"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                if p.returncode != 0:
                    warn(f"rpm query under {root_real} failed; base-provides may be incomplete.")
                else:
                    found = [n for n in (p.stdout or "").splitlines() if n.strip()]
                    if found:
                        saw_source = True
                        names.extend(found)
        if wants("xbps-install", "xbps", "void"):
            if not _which("xbps-query"):
                if manager is not None or xbps_db_present():
                    warn(
                        f"xbps-query not found on host; cannot read xbps database under {root_real}."
                    )
            else:
                p = subprocess.run(
                    ["xbps-query", "--rootdir", root_real, "-l"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                if p.returncode != 0:
                    warn(f"xbps query under {root_real} failed; base-provides may be incomplete.")
                else:
                    found: List[str] = []
                    for line in (p.stdout or "").splitlines():
                        parts = line.split(None, 2)
                        if len(parts) >= 2:
                            found.append(_pkg_name_from_pkgver(parts[1], r"_\d+$"))
                    if found:
                        saw_source = True
                        names.extend(found)
    except Exception as e:
        warn(f"could not fully read package databases under {root_real}: {e}")
    if not saw_source and not reported[0]:
        warn(f"no installed packages found under {root_real}; base-provides may be incomplete.")
    return sorted({str(n).strip() for n in names if str(n).strip()})


def _host_installed_packages(
    manager: Optional[str] = None, root: Optional[str] = None
) -> List[str]:
    """Return installed package names from the host package manager or a root."""
    if root:
        return _installed_packages_under_root(root, manager)
    if manager is None:
        try:
            from .detect import detect_system

            manager = detect_system().primary_manager
        except Exception:
            manager = None
    if not manager:
        return []
    try:
        if manager in ("pacman", "yay", "paru"):
            if not _which("pacman"):
                return []
            p = subprocess.run(["pacman", "-Qq"], capture_output=True, text=True, timeout=30)
            names = (p.stdout or "").splitlines() if p.returncode == 0 else []
        elif manager in ("apt", "apt-get"):
            if not _which("dpkg-query"):
                return []
            p = subprocess.run(
                ["dpkg-query", "-W", "-f=${db:Status-Status} ${Package}\\n"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            names = []
            if p.returncode == 0:
                for line in (p.stdout or "").splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and parts[0] == "installed":
                        names.append(parts[1].strip())
        elif manager in ("dnf", "yum", "zypper"):
            if not _which("rpm"):
                return []
            p = subprocess.run(
                ["rpm", "-qa", "--qf", "%{NAME}\\n"], capture_output=True, text=True,
                timeout=30,
            )
            names = (p.stdout or "").splitlines() if p.returncode == 0 else []
        elif manager == "xbps-install":
            if not _which("xbps-query"):
                return []
            p = subprocess.run(["xbps-query", "-l"], capture_output=True, text=True, timeout=30)
            names = []
            if p.returncode == 0:
                for line in (p.stdout or "").splitlines():
                    parts = line.split(None, 2)
                    if len(parts) >= 2:
                        names.append(_pkg_name_from_pkgver(parts[1], r"_\d+$"))
        elif manager == "apk":
            if not _which("apk"):
                return []
            p = subprocess.run(["apk", "info"], capture_output=True, text=True, timeout=30)
            names = []
            if p.returncode == 0:
                for line in (p.stdout or "").splitlines():
                    parts = line.split(None, 1)
                    if parts:
                        names.append(_pkg_name_from_pkgver(parts[0], r"-r\d+$"))
        else:
            return []
    except Exception:
        return []
    return sorted({str(n).strip() for n in names if str(n).strip()})


def base_provides_path(db_file: Optional[str] = None) -> str:
    """Return the base-provides sidecar path beside an installed database."""
    db = os.path.abspath(db_file or system_db_path())
    return os.path.join(os.path.dirname(db), "base-provides.json")


def write_base_provides(names: List[str], path: str) -> str:
    """Write a base-provides JSON sidecar and return its path."""
    out_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(out_dir, exist_ok=True)
    tmp: Optional[str] = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix=os.path.basename(path) + ".", suffix=".tmp", dir=out_dir
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"provides": sorted({str(n).strip() for n in names if str(n).strip()})}, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return path


def _load_base_provides(db_file: str, data: Dict[str, Any]) -> set:
    """Return base-system names from the DB and a base-provides sidecar."""
    provided = set()
    for item in data.get("base_provides") or []:
        if isinstance(item, str) and item.strip():
            provided.add(_provide_name(item))
    sidecar = os.path.join(os.path.dirname(db_file), "base-provides.json")
    try:
        if os.path.isfile(sidecar):
            with open(sidecar, "r", encoding="utf-8") as f:
                raw = json.load(f)
            items = raw.get("provides") if isinstance(raw, dict) else raw
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, str) and item.strip():
                        provided.add(_provide_name(item))
    except (OSError, ValueError):
        pass
    return provided


def check_dependencies(
    meta: Dict[str, Any],
    db: Optional[Dict[str, Any]] = None,
    host_manager: Any = _HOST_MANAGER_AUTO,
    base_provides: Optional[set] = None,
) -> List[str]:
    """Return dependencies not satisfied by installed packages or the base system."""
    data = db if db is not None else load_db()
    packages = data.get("packages") or {}
    provided = set(base_provides or ())
    for pkg_name, pkg in packages.items():
        provided.add(str(pkg_name))
        for prov in pkg.get("provides") or []:
            provided.add(_provide_name(prov))
    manager = host_manager
    if manager is _HOST_MANAGER_AUTO:
        try:
            from .detect import detect_system

            manager = detect_system().primary_manager
        except Exception:
            manager = None
    missing: List[str] = []
    for dep in meta.get("deps") or []:
        dep_name = _dep_name(dep)
        if not dep_name or dep_name in provided:
            continue
        if manager and _host_satisfies(str(dep), str(manager)):
            continue
        missing.append(str(dep))
    return missing


def _scriptlet_args(kind: str, version: str, old_version: str) -> List[str]:
    """Return pacman-style scriptlet arguments ($1/$2) for ``kind``."""
    if kind in ("pre_install", "post_install"):
        return [str(version)]
    if kind in ("pre_upgrade", "post_upgrade"):
        return [str(version), str(old_version or "")]
    if kind in ("pre_remove", "post_remove"):
        return [str(old_version or version)]
    return []


def _run_scriptlet(
    body: Optional[str],
    cwd: str = "/",
    args: Optional[List[str]] = None,
    name: str = "scriptlet",
) -> bool:
    """Run a stored scriptlet body inside a shell function with version args."""
    if not body or not str(body).strip():
        return True
    script = "omni_scriptlet() {\n" + str(body).rstrip() + "\n}\nomni_scriptlet \"$@\"\n"
    # Run from an exclusive temp file (like omnios.py scriptlets) rather
    # than `sh -c`, so the body is never re-parsed by a second shell layer
    # and args pass purely as argv.
    fd, path = tempfile.mkstemp(prefix=f"omni-{name}-", suffix=".sh")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(script)
        p = subprocess.run(
            ["/bin/sh", path, *(str(a) for a in (args or []))],
            cwd=cwd or "/",
            check=False,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(
            f"[omni] Warning: Omni {name} scriptlet could not run: {e}.",
            file=sys.stderr,
        )
        try:
            os.unlink(path)
        except OSError:
            pass
        return False
    try:
        if p.returncode != 0:
            print(
                f"[omni] Warning: Omni {name} scriptlet exited with status {p.returncode}.",
                file=sys.stderr,
            )
            return False
        return True
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _verify_extracted_payload(td: str, entries: List[Dict[str, Any]]) -> None:
    expected_files: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        rel = str(entry.get("path") or "").lstrip("/")
        if not _is_safe_rel_path(rel):
            raise RuntimeError(f"Unsafe payload path: {entry.get('path')!r}")
        kind = entry.get("type")
        src = os.path.join(td, rel)
        if kind == "directory":
            if os.path.islink(src) or not os.path.isdir(src):
                raise RuntimeError(
                    f"Package metadata lists directory {entry.get('path')} but it is missing "
                    "or not a directory in the archive."
                )
        elif kind == "symlink":
            if not os.path.islink(src):
                raise RuntimeError(
                    f"Package metadata lists symlink {entry.get('path')} but the archive does not contain it."
                )
            if os.readlink(src) != str(entry.get("link_target") or ""):
                raise RuntimeError(f"Symlink target mismatch for {entry.get('path')}.")
            expected_files[rel] = entry
        else:
            if os.path.islink(src) or not os.path.isfile(src):
                raise RuntimeError(
                    f"Package metadata lists file {entry.get('path')} but the archive does not contain a regular file."
                )
            expected_sha = str(entry.get("sha256") or "").strip().lower()
            if not expected_sha:
                raise RuntimeError(f"Package metadata has no SHA256 for {entry.get('path')}.")
            actual = _sha256_file(src)
            if actual.lower() != expected_sha:
                raise RuntimeError(
                    f"Payload hash mismatch for {entry.get('path')}: expected {expected_sha}, got {actual}."
                )
            if "size" in entry:
                try:
                    if int(entry.get("size")) != os.path.getsize(src):
                        raise RuntimeError(f"Payload size mismatch for {entry.get('path')}.")
                except (TypeError, ValueError):
                    pass
            expected_files[rel] = entry
    for cur, dirs, names in os.walk(td):
        dirs.sort()
        names.sort()
        for name in list(dirs):
            full = os.path.join(cur, name)
            if os.path.islink(full):
                rel = os.path.relpath(full, td).replace(os.sep, "/")
                if rel == META_FILENAME:
                    continue
                if rel not in expected_files:
                    raise RuntimeError(
                        f"Package contents do not match metadata: unlisted symlink {rel}."
                    )
                dirs.remove(name)
        for name in names:
            full = os.path.join(cur, name)
            rel = os.path.relpath(full, td).replace(os.sep, "/")
            if rel == META_FILENAME:
                continue
            if rel not in expected_files:
                raise RuntimeError(
                    f"Package contents do not match metadata: unlisted file {rel}."
                )


def _prepare_destination(dst: str, root_real: str, created_dirs: List[str]) -> str:
    """Create missing parent directories and return a destination inside root."""
    parent = os.path.dirname(dst)
    missing: List[str] = []
    cur = parent
    while not os.path.lexists(cur):
        missing.append(cur)
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    base_real = os.path.realpath(cur)
    if not _inside(root_real, base_real):
        raise RuntimeError(f"Destination path escapes root via symlink: {dst}")
    if os.path.islink(cur) and not os.path.exists(cur):
        raise RuntimeError(f"Dangling symlink in destination path: {cur}")
    for d in reversed(missing):
        rel = os.path.relpath(d, cur)
        target = os.path.join(base_real, rel)
        if not _inside(root_real, target):
            raise RuntimeError(f"Destination path escapes root via symlink: {dst}")
        if not os.path.lexists(target):
            os.mkdir(target)
            created_dirs.append(target)
    final_parent = os.path.realpath(parent)
    if not _inside(root_real, final_parent):
        raise RuntimeError(f"Destination path escapes root via symlink: {dst}")
    return os.path.join(final_parent, os.path.basename(dst))


def _backup_existing(dst: str, backup_dir: str, idx: int) -> Optional[Dict[str, Any]]:
    if not os.path.lexists(dst):
        return None
    if os.path.islink(dst):
        return {"kind": "symlink", "dst": dst, "target": os.readlink(dst)}
    if os.path.isfile(dst):
        bpath = os.path.join(backup_dir, f"backup-{idx}")
        shutil.copy2(dst, bpath)
        return {"kind": "file", "dst": dst, "backup": bpath}
    if os.path.isdir(dst):
        return {"kind": "directory", "dst": dst}
    return {"kind": "other", "dst": dst}


def _rollback(installed: List[Dict[str, Any]], backups: List[Dict[str, Any]], created_dirs: List[str]) -> None:
    for item in reversed(installed):
        dst = item["dst"]
        try:
            if os.path.lexists(dst) and not os.path.isdir(dst):
                os.remove(dst)
        except OSError:
            pass
        tmp = item.get("tmp")
        if tmp:
            try:
                if os.path.lexists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    for b in reversed(backups):
        dst = b["dst"]
        try:
            if b["kind"] == "symlink":
                if os.path.lexists(dst) and not os.path.isdir(dst):
                    os.remove(dst)
                os.symlink(b["target"], dst)
            elif b["kind"] == "file":
                if os.path.lexists(dst) and not os.path.isdir(dst):
                    os.remove(dst)
                shutil.copy2(b["backup"], dst)
        except OSError:
            pass
    for d in sorted(set(created_dirs), key=len, reverse=True):
        try:
            os.rmdir(d)
        except OSError:
            pass


def _remove_recorded_file(
    entry: Dict[str, Any], root_real: str, removed: List[str]
) -> None:
    path = str(entry.get("path") or "")
    rel = path.lstrip("/")
    if not _is_safe_rel_path(rel):
        return
    dst = os.path.realpath(os.path.dirname(os.path.join(root_real, rel)))
    if not _inside(root_real, dst):
        return
    dst = os.path.join(dst, os.path.basename(rel))
    kind = entry.get("type")
    if kind == "directory":
        try:
            if os.path.isdir(dst) and not os.path.islink(dst):
                os.rmdir(dst)
                removed.append(path)
        except OSError:
            pass
        return
    if not os.path.lexists(dst):
        return
    if kind == "symlink":
        if os.path.islink(dst):
            if os.readlink(dst) != str(entry.get("link_target") or ""):
                print(
                    f"[omni] Warning: keeping modified symlink {path}.",
                    file=sys.stderr,
                )
                return
            try:
                os.remove(dst)
                removed.append(path)
            except OSError:
                pass
        return
    if os.path.islink(dst) or not os.path.isfile(dst):
        return
    expected_sha = str(entry.get("sha256") or "").strip().lower()
    if expected_sha and _sha256_file(dst).lower() != expected_sha:
        print(f"[omni] Warning: keeping modified file {path}.", file=sys.stderr)
        return
    try:
        os.remove(dst)
        removed.append(path)
    except OSError:
        pass


def install_omni_package(
    pkg_path: str,
    *,
    root: str = "/",
    db: Optional[str] = None,
    force: bool = False,
    execute_scriptlets: bool = False,
) -> List[str]:
    """Install an Omni package under the database lock."""
    db_file = _db_for_root(root, db)
    with _db_lock(db_file):
        return _install_omni_package_unlocked(
            pkg_path,
            root=root,
            db=db,
            force=force,
            execute_scriptlets=execute_scriptlets,
        )


def _install_omni_package_unlocked(
    pkg_path: str,
    *,
    root: str = "/",
    db: Optional[str] = None,
    force: bool = False,
    execute_scriptlets: bool = False,
) -> List[str]:
    """Extract an Omni package into ``root`` and record it in the database."""
    from .convert import _safe_extract_archive

    meta = read_omni_package(pkg_path)
    db_file = _db_for_root(root, db)
    data = load_db(db_file)
    root_abs = os.path.abspath(root)
    root_real = os.path.realpath(root_abs)
    name = str(meta["name"])
    issues = check_conflicts(meta, data, root=root_real)
    if issues:
        raise RuntimeError("Refusing to install Omni package: " + "; ".join(issues))
    base_provides = _load_base_provides(db_file, data)
    missing_deps = check_dependencies(meta, data, base_provides=base_provides)
    if missing_deps:
        if not force:
            raise RuntimeError(
                "Refusing to install Omni package: missing dependencies: "
                + ", ".join(missing_deps)
                + " (use --force to install anyway)"
            )
        print(
            "[omni] Warning: installing with --force despite missing dependencies: "
            + ", ".join(missing_deps),
            file=sys.stderr,
        )
    _meta_arch = str(meta.get("arch") or "").strip().lower()
    if _meta_arch and _meta_arch not in ("any", "all", "noarch") and not force:
        import platform as _plat
        _host = (_plat.machine() or "").lower()
        _aliases = {"x86_64": {"x86_64", "amd64"}, "aarch64": {"aarch64", "arm64"}, "arm64": {"aarch64", "arm64"}}
        _ok_arch = _aliases.get(_host, {_host})
        if _host and _meta_arch not in _ok_arch:
            raise RuntimeError(
                f"Refusing to install Omni package: architecture {_meta_arch!r} does not match host {_host!r} (use --force to override)"
            )
    entries = list(meta.get("files") or [])
    packages = data.setdefault("packages", {})
    old_record = packages.get(name)
    scriptlets = meta.get("scriptlets") or {}
    can_run_scriptlets = execute_scriptlets and root_real == os.sep
    with tempfile.TemporaryDirectory(prefix="omni-native-extract-") as td:
        code, _out, err = _safe_extract_archive(pkg_path, td, label="Omni package")
        if code != 0:
            raise RuntimeError(f"Failed to extract Omni package: {err.decode('utf-8', 'ignore').strip()}")
        meta_file = os.path.join(td, META_FILENAME)
        if os.path.lexists(meta_file):
            os.remove(meta_file)
        _verify_extracted_payload(td, entries)
        old_version = str(old_record.get("version") or "") if old_record else ""
        if can_run_scriptlets:
            pre_key = "pre_upgrade" if old_record else "pre_install"
            if not _run_scriptlet(
                scriptlets.get(pre_key),
                cwd=root_real,
                args=_scriptlet_args(pre_key, str(meta["version"]), old_version),
                name=pre_key,
            ):
                raise RuntimeError(f"Omni {pre_key} scriptlet failed; install aborted.")
        os.makedirs(root_real, exist_ok=True)
        dir_entries = [e for e in entries if e.get("type") == "directory"]
        other_entries = [e for e in entries if e.get("type") != "directory"]
        dir_entries.sort(key=lambda e: (str(e.get("path") or "").count("/"), str(e.get("path") or "")))
        other_entries.sort(key=lambda e: str(e.get("path") or ""))
        created_dirs: List[str] = []
        installed: List[Dict[str, Any]] = []
        backups: List[Dict[str, Any]] = []
        backup_dir = tempfile.mkdtemp(prefix="omni-native-backup-")
        try:
            for entry in dir_entries:
                rel = str(entry.get("path") or "").lstrip("/")
                dst = _prepare_destination(os.path.join(root_real, rel), root_real, created_dirs)
                if os.path.islink(dst):
                    resolved = os.path.realpath(dst)
                    if not _inside(root_real, resolved) or not os.path.isdir(resolved):
                        raise RuntimeError(
                            f"Refusing to install directory through a symlink: {entry.get('path')}"
                        )
                elif os.path.isdir(dst):
                    pass
                elif os.path.lexists(dst):
                    raise RuntimeError(
                        f"Destination {entry.get('path')} exists and is not a directory."
                    )
                else:
                    os.mkdir(dst)
                    created_dirs.append(dst)
                    os.chmod(dst, int(entry.get("mode") or 0o755) & 0o777)
            for entry in other_entries:
                rel = str(entry.get("path") or "").lstrip("/")
                dst = _prepare_destination(os.path.join(root_real, rel), root_real, created_dirs)
                if os.path.isdir(dst) and not os.path.islink(dst):
                    raise RuntimeError(f"Destination {entry.get('path')} is a directory.")
                src = os.path.join(td, rel)
                backup = _backup_existing(dst, backup_dir, len(backups))
                if backup is not None:
                    backups.append(backup)
                if entry.get("type") == "symlink":
                    if os.path.lexists(dst):
                        os.remove(dst)
                    os.symlink(str(entry.get("link_target") or ""), dst)
                    installed.append({"dst": dst, "kind": "symlink"})
                else:
                    tmp_dst = dst + f".omni-tmp-{os.getpid()}"
                    installed.append({"dst": dst, "kind": "file", "tmp": tmp_dst})
                    shutil.copy2(src, tmp_dst)
                    _apply_installed_mode(
                        tmp_dst,
                        str(entry.get("path") or "").lstrip("/"),
                        entry.get("mode"),
                    )
                    os.replace(tmp_dst, dst)
            packages[name] = {
                **meta,
                "root": root_real,
                "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            if can_run_scriptlets:
                post_key = "post_upgrade" if old_record else "post_install"
                if not _run_scriptlet(
                    scriptlets.get(post_key),
                    cwd=root_real,
                    args=_scriptlet_args(post_key, str(meta["version"]), old_version),
                    name=post_key,
                ):
                    raise RuntimeError(f"Omni {post_key} scriptlet failed; install rolled back.")
            save_db(data, db_file)
        except Exception:
            _rollback(installed, backups, created_dirs)
            raise
        finally:
            shutil.rmtree(backup_dir, ignore_errors=True)
    _refresh_ldconfig(root_real)
    # Remove files that existed only in the old version.
    if old_record:
        new_paths = {str(e.get("path") or "") for e in entries}
        old_entries = list(old_record.get("files") or [])
        for old_entry in old_entries:
            if old_entry.get("type") == "directory":
                continue
            if str(old_entry.get("path") or "") in new_paths:
                continue
            _remove_recorded_file(old_entry, root_real, [])
        for old_entry in sorted(
            (e for e in old_entries if e.get("type") == "directory"),
            key=lambda e: str(e.get("path") or "").count("/"),
            reverse=True,
        ):
            if str(old_entry.get("path") or "") not in new_paths:
                _remove_recorded_file(old_entry, root_real, [])
    return [str(e.get("path") or "") for e in entries]


def remove_omni_package(
    name: str,
    *,
    root: Optional[str] = None,
    db: Optional[str] = None,
    execute_scriptlets: bool = False,
) -> List[str]:
    """Remove an Omni package under the database lock."""
    if db:
        db_file = os.path.expanduser(db)
    elif root is not None:
        db_file = _db_for_root(root, None)
    else:
        db_file = db_path()
    with _db_lock(db_file):
        return _remove_omni_package_unlocked(
            name,
            root=root,
            db=db,
            execute_scriptlets=execute_scriptlets,
            db_file=db_file,
        )


def _remove_omni_package_unlocked(
    name: str,
    *,
    root: Optional[str] = None,
    db: Optional[str] = None,
    execute_scriptlets: bool = False,
    db_file: Optional[str] = None,
) -> List[str]:
    """Remove files owned by an Omni package and drop its database record."""
    if db_file is None:
        if db:
            db_file = os.path.expanduser(db)
        elif root is not None:
            db_file = _db_for_root(root, None)
        else:
            db_file = db_path()
    data = load_db(db_file)
    record = (data.get("packages") or {}).get(name)
    if record is None:
        return []
    _provided_by_others: set = set()
    for _other, _orec in (data.get("packages") or {}).items():
        if _other == name or not isinstance(_orec, dict):
            continue
        _provided_by_others.add(_other)
        for _prov in _orec.get("provides") or []:
            _provided_by_others.add(_provide_name(_prov))
    _stranded: List[str] = []
    for _other, _orec in (data.get("packages") or {}).items():
        if _other == name or not isinstance(_orec, dict):
            continue
        for _dep in _orec.get("deps") or _orec.get("depends") or []:
            if _dep_name(str(_dep)) == name and name not in _provided_by_others:
                _stranded.append(f"{_other} depends on {name}")
    if _stranded:
        raise RuntimeError(
            "Refusing to remove Omni package (reverse dependencies): " + "; ".join(sorted(set(_stranded)))
            + " (remove those packages first)"
        )
    if root is None:
        root = str(record.get("root") or "/")
    root_real = os.path.realpath(os.path.abspath(root))
    scriptlets = record.get("scriptlets") or {}
    can_run_scriptlets = execute_scriptlets and root_real == os.sep
    old_version = str(record.get("version") or "")
    if can_run_scriptlets:
        if not _run_scriptlet(
            scriptlets.get("pre_remove"),
            cwd=root_real,
            args=_scriptlet_args("pre_remove", old_version, old_version),
            name="pre_remove",
        ):
            raise RuntimeError("Omni pre_remove scriptlet failed; removal aborted.")
    removed: List[str] = []
    entries = list(record.get("files") or [])
    for entry in entries:
        if entry.get("type") == "directory":
            continue
        _remove_recorded_file(entry, root_real, removed)
    for entry in sorted(
        (e for e in entries if e.get("type") == "directory"),
        key=lambda e: str(e.get("path") or "").count("/"),
        reverse=True,
    ):
        _remove_recorded_file(entry, root_real, removed)
    data["packages"].pop(name, None)
    save_db(data, db_file)
    _refresh_ldconfig(root_real)
    if can_run_scriptlets:
        _run_scriptlet(
            scriptlets.get("post_remove"),
            cwd=root_real,
            args=_scriptlet_args("post_remove", old_version, old_version),
            name="post_remove",
        )
    return removed


def install_mode(primary_manager: Optional[str]) -> str:
    """Return 'native' when a host manager exists, else 'omni-native'.

    When the host has no native package manager, Omni uses its own package
    format and installed database instead of guessing a host manager.
    """
    return "native" if primary_manager else "omni-native"
