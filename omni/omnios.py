"""Native OmniOS package backend.

OmniOS is an LFS-based distro whose package manager is `omni` itself.
Packages are `.omni` files: a tar archive (zstd/xz/gzip/plain tar,
detected by magic via tarfile) containing

    .PKGINFO      key=value lines: pkgname, pkgver, arch, depends
                  (space-separated, one `depends=` line per dependency is
                  also accepted), description, provides
    .INSTALL      optional POSIX sh scriptlets with functions
                  pre_install / post_install / pre_upgrade / post_upgrade /
                  pre_remove / post_remove (each receives $1 = new version)
    <files...>    payload paths relative to the install root (usr/...)

Installed state lives in ``<root>/var/lib/omni/installed.json`` and repos
are listed in ``<root>/etc/omni/repos.conf`` (one directory or URL per
line, `#` comments; directories are scanned for *.omni, URLs are fetched
to a cache dir under ``<root>/var/cache/omni/repos/``).

This module is deliberately dependency-free (stdlib only) so it can run
inside the minimal OmniOS base system.
"""
from __future__ import annotations

import atexit
import email.utils
import fcntl
import time
import functools
import hashlib
import json
import os
import platform
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

REPOS_CONF = Path("etc/omni/repos.conf")
KEYS_REL = Path("etc/omni/keys")
KEY_SUFFIXES = frozenset({".pub", ".pem", ".gpg", ".kbx", ".asc", ".key"})
SCRIPTLETS_REL = Path("var/lib/omni/scriptlets")
DB_REL = Path("var/lib/omni/installed.json")
CACHE_REL = Path("var/cache/omni/repos")

# Packages that belong to the OmniOS base system. They are provided by the
# base system and are never installed by omni. A foreign conversion of one
# of these (for example Arch "filesystem" with usr/lib64 -> lib) would
# replace the system C library or the core directory layout.
BASE_PACKAGES = frozenset({"glibc", "glibc-common", "filesystem"})

_MAX_INDEX_BYTES = 10 * 1024 * 1024
_MAX_PACKAGE_BYTES = 2 * 1024 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PKGNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+-]*$")


def _norm(name: str) -> str:
    """Strip a leading ./ from a tar member name (NOT .PKGINFO's dot!)."""
    return name[2:] if name.startswith("./") else name


def _canon_rel(name: object) -> str:
    """Canonical relative path: collapse ./ // and .. segments.

    ``_norm`` strips only one leading ``./`` (so ``././etc/...`` survives
    string prefix checks); every security check must run on this form.
    Absolute or escaping paths keep a leading ``/``/``../`` so callers can
    refuse them instead of silently re-rooting them.
    """
    text = str(name or "")
    absolute = text.startswith("/")
    for _ in range(8):
        if text.startswith("./"):
            text = text[2:]
        elif text.startswith("/") and not absolute:
            text = text[1:]
        else:
            break
    out = posixpath.normpath(text)
    if absolute:
        out = "/" + out.lstrip("/")
    return out


# Paths no package may overwrite, whatever rights it was granted (keys,
# generation state, repo config, OMNIPM pin). Mirrors upgrade.py's list;
# omnipm (the omni package itself) is exempt only for usr/bin/omni below.
PROTECTED_PREFIXES = ("etc/omni/keys/",)
PROTECTED_FILES = frozenset({
    "etc/omni/generation.json",
    "etc/omni/repos.conf",
    "etc/omni/omnipm-commit",
})
# The omnipm package itself owns its build-pin record; every other package
# is refused (Block 2 list was unconditional, which broke self-update).
_OMNIPM_OWNED_FILES = frozenset({"etc/omni/omnipm-commit"})
# Packages allowed to ship the omni binary / omnipm pin record itself.
_OMNI_OWNERS = frozenset({"omni", "omnipm"})


def _is_protected_path(rel: str, pkgname: str) -> bool:
    """True when canonical *rel* is off-limits to package *pkgname*."""
    canon = _canon_rel(rel)
    if canon.startswith(("/", "../")) or canon in ("..", "."):
        return True
    if canon.startswith(PROTECTED_PREFIXES):
        return True
    if canon in _OMNIPM_OWNED_FILES and str(pkgname) in _OMNI_OWNERS:
        return False
    if canon in PROTECTED_FILES:
        return True
    if canon == "usr/bin/omni" and str(pkgname) not in _OMNI_OWNERS:
        return True
    return False


def _dest_rel_inside_root(root: Path, rel: str) -> str:
    """Resolve parent symlinks of ``root/rel``; return the root-relative
    canonical path actually written, refusing escapes outside *root*.

    A package may legitimately ship ``usr/lib64 -> lib`` etc., so parents
    that resolve inside the root are fine — but a symlinked parent planted
    by an earlier package (``usr/esc -> /etc/omni/keys``) must make the
    *canonical* destination subject to protected-path checks. Raises
    ValueError when the resolved parent is outside the root.
    """
    canon = _canon_rel(rel)
    if canon.startswith(("/", "../")) or canon in ("..", "."):
        raise ValueError(f"omni: refusing unsafe path: {rel!r}")
    root_resolved = Path(root).resolve()
    dest = root_resolved / canon
    parent_resolved = dest.parent.resolve()
    if parent_resolved != root_resolved and root_resolved not in parent_resolved.parents:
        raise ValueError(f"omni: refusing path that escapes root: /{canon}")
    try:
        return str(parent_resolved.relative_to(root_resolved) / dest.name)
    except ValueError:
        if parent_resolved == root_resolved:
            return dest.name
        raise ValueError(f"omni: refusing path that escapes root: /{canon}")



_BIN_REL_PREFIXES = (
    "bin/",
    "sbin/",
    "usr/bin/",
    "usr/sbin/",
    "usr/local/bin/",
    "usr/local/sbin/",
)


def _safe_file_mode(rel: str, mode: object) -> int:
    """Return a usable mode; fall back when the archive mode is zero/broken."""
    try:
        value = int(mode) & 0o7777
    except (TypeError, ValueError):
        value = 0
    if not value or not (value & 0o444):
        value = 0o755 if rel.startswith(_BIN_REL_PREFIXES) else 0o644
    return value


def _apply_installed_mode(dest: Path, rel: str, mode: object) -> None:
    """Set a safe file mode, adding execute bits for binary payload files."""
    value = _safe_file_mode(rel, mode)
    if rel.startswith(_BIN_REL_PREFIXES) and not (value & 0o111):
        try:
            with open(dest, "rb") as fh:
                head = fh.read(4)
            if head == b"\x7fELF" or head[:2] == b"#!":
                value |= 0o111
        except OSError:
            pass
    os.chmod(dest, value)


# --------------------------------------------------------------------------
# metadata
# --------------------------------------------------------------------------

def parse_pkginfo(text: str) -> Dict[str, object]:
    info: Dict[str, object] = {"depends": [], "provides": []}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if key == "depends":
            info["depends"].extend(val.split())  # type: ignore[attr-defined]
        elif key == "provides":
            info["provides"].extend(val.split())  # type: ignore[attr-defined]
        else:
            info[key] = val
    return info


_PKGINFO_CACHE: Dict[tuple, Optional[Dict[str, object]]] = {}
_PKGINFO_CACHE_PATH: Optional[Path] = None
_PKGINFO_DISK_LOADED = False
_PKGINFO_DISK_DIRTY = False
_PKGINFO_CACHE_LOCKED = False


def _is_trusted_root_cache(path: Path) -> bool:
    """Return True if a cache file (or its parent if absent) is safe for root."""
    try:
        if path.is_symlink():
            return False
        if path.exists():
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode):
                return False
            return st.st_uid == 0 and (st.st_mode & 0o022) == 0
        parent = path.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        st = parent.lstat()
        return st.st_uid == 0 and (st.st_mode & 0o022) == 0
    except OSError:
        return False


def pkginfo_cache_path(root: Path = Path("/")) -> Path:
    """Return the persistent metadata cache file for an install root."""
    root_text = str(root or "/").strip() or "/"
    if root_text == "/":
        env = os.environ.get("OMNI_PKGINFO_CACHE")
        if env:
            env_path = Path(env)
            if os.geteuid() != 0 or _is_trusted_root_cache(env_path):
                return env_path
        if os.geteuid() == 0:
            return Path("/var/cache/omni/pkginfo-cache.json")
        try:
            return Path.home() / ".cache/omnipkg/omni-pkginfo-cache.json"
        except RuntimeError:
            return Path("/var/cache/omni/pkginfo-cache.json")
    return root / "var/cache/omni/pkginfo-cache.json"


def _load_pkginfo_disk_cache(path: Path) -> None:
    global _PKGINFO_DISK_DIRTY
    if os.geteuid() == 0 and not _is_trusted_root_cache(path):
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    pruned = False
    for abs_path, entry in data.items():
        if not isinstance(entry, dict):
            pruned = True
            continue
        try:
            mtime_ns = int(entry["mtime_ns"])
            size = int(entry["size"])
        except (KeyError, TypeError, ValueError):
            pruned = True
            continue
        abs_text = str(abs_path)
        try:
            st = os.stat(abs_text)
        except OSError:
            pruned = True
            continue
        if st.st_mtime_ns != mtime_ns or st.st_size != size:
            pruned = True
            continue
        tool = entry.get("tool")
        info = entry.get("info")
        if isinstance(info, dict):
            clean = {str(k): v for k, v in info.items() if isinstance(k, str)}
            _PKGINFO_CACHE[(abs_text, mtime_ns, size, tool)] = _copy_pkginfo(clean)
        else:
            # Stored failure from an older version: drop it so the file
            # is re-read instead of staying "unreadable" forever.
            pruned = True
    if pruned:
        _PKGINFO_DISK_DIRTY = True


def flush_pkginfo_cache() -> None:
    """Save new metadata entries to the persistent cache file."""
    global _PKGINFO_DISK_DIRTY
    if not _PKGINFO_DISK_DIRTY or _PKGINFO_CACHE_PATH is None:
        return
    data: Dict[str, Dict[str, object]] = {}
    for (abs_path, mtime_ns, size, tool), info in _PKGINFO_CACHE.items():
        data[abs_path] = {
            "mtime_ns": mtime_ns,
            "size": size,
            "tool": tool,
            "info": _copy_pkginfo(info) if info is not None else None,
        }
    path = _PKGINFO_CACHE_PATH
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
        if os.geteuid() == 0:
            # The sudo helper writes the user's cache; keep it user-owned.
            try:
                st = path.stat()
                os.chown(tmp, st.st_uid, st.st_gid)
                os.chmod(tmp, st.st_mode & 0o7777)
            except OSError:
                pass
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        return
    _PKGINFO_DISK_DIRTY = False


def set_pkginfo_cache_path(path: Optional[str]) -> None:
    """Use an explicit cache path (called by the sudo helper process)."""
    global _PKGINFO_CACHE_PATH, _PKGINFO_DISK_LOADED
    global _PKGINFO_DISK_DIRTY, _PKGINFO_CACHE_LOCKED
    _PKGINFO_CACHE_LOCKED = path is not None
    _PKGINFO_CACHE_PATH = Path(path) if path else None
    _PKGINFO_DISK_LOADED = False
    _PKGINFO_DISK_DIRTY = False
    if _PKGINFO_CACHE_PATH is not None:
        _load_pkginfo_disk_cache(_PKGINFO_CACHE_PATH)
        _PKGINFO_DISK_LOADED = True


def _ensure_disk_cache_for_root(root: Path) -> None:
    global _PKGINFO_CACHE_PATH, _PKGINFO_DISK_LOADED, _PKGINFO_DISK_DIRTY
    if _PKGINFO_CACHE_LOCKED:
        if not _PKGINFO_DISK_LOADED and _PKGINFO_CACHE_PATH is not None:
            _load_pkginfo_disk_cache(_PKGINFO_CACHE_PATH)
            _PKGINFO_DISK_LOADED = True
        return
    path = pkginfo_cache_path(root)
    if _PKGINFO_CACHE_PATH != path:
        if _PKGINFO_DISK_DIRTY:
            flush_pkginfo_cache()
        _PKGINFO_CACHE_PATH = path
        _PKGINFO_DISK_LOADED = False
        _PKGINFO_DISK_DIRTY = False
    if not _PKGINFO_DISK_LOADED:
        _load_pkginfo_disk_cache(path)
        _PKGINFO_DISK_LOADED = True


atexit.register(flush_pkginfo_cache)


def _copy_pkginfo(info: Dict[str, object]) -> Dict[str, object]:
    out = dict(info)
    out["depends"] = list(info.get("depends") or [])
    out["provides"] = list(info.get("provides") or [])
    return out


def _has_zstd_magic(pkg_path: Path) -> bool:
    try:
        with open(pkg_path, "rb") as f:
            return f.read(4) == b"\x28\xb5\x2f\xfd"
    except OSError:
        return False


def _read_pkginfo_with_zstd(pkg_path: Path, tool: str) -> Optional[Dict[str, object]]:
    """Read .PKGINFO from a zstd stream, stopping as soon as it is found."""
    cmd = [tool, str(pkg_path)] if tool == "zstdcat" else [tool, "-dc", str(pkg_path)]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return None
    timer = threading.Timer(
        60.0, lambda: proc.kill() if proc.poll() is None else None
    )
    timer.start()
    try:
        if proc.stdout is None:
            return None
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for member in tf:
                if _norm(member.name) == ".PKGINFO":
                    f = tf.extractfile(member)
                    if f is None:
                        return None
                    return parse_pkginfo(f.read().decode("utf-8", "replace"))
    except (tarfile.TarError, OSError, EOFError, RuntimeError):
        return None
    finally:
        timer.cancel()
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        else:
            proc.wait()
    return None


def _read_pkginfo_direct(pkg_path: Path) -> Optional[Dict[str, object]]:
    """Read .PKGINFO with tarfile directly (fast when tarfile supports the format).

    Stream mode stops right after .PKGINFO instead of decompressing the
    whole payload to list every member.
    """
    try:
        with tarfile.open(pkg_path, "r|*") as tf:
            for member in tf:
                if _norm(member.name) == ".PKGINFO":
                    f = tf.extractfile(member)
                    if f is None:
                        return None
                    return parse_pkginfo(f.read().decode("utf-8", "replace"))
    except (tarfile.TarError, OSError, EOFError, RuntimeError, ImportError):
        return None
    return None


def read_pkginfo(pkg_path: Path) -> Optional[Dict[str, object]]:
    """Read .PKGINFO from a .omni file without extracting the payload."""
    global _PKGINFO_DISK_DIRTY
    pkg_path = Path(pkg_path)
    try:
        st = pkg_path.stat()
    except OSError:
        return None
    tool = _zstd_binary()
    key = (os.path.abspath(str(pkg_path)), st.st_mtime_ns, st.st_size, tool)
    if key in _PKGINFO_CACHE:
        cached = _PKGINFO_CACHE[key]
        return _copy_pkginfo(cached) if cached is not None else None
    info = _read_pkginfo_direct(pkg_path)
    if info is None and tool is not None and _has_zstd_magic(pkg_path):
        info = _read_pkginfo_with_zstd(pkg_path, tool)
    abs_path = key[0]
    for old_key in [k for k in _PKGINFO_CACHE if k[0] == abs_path and k != key]:
        del _PKGINFO_CACHE[old_key]
    # Never cache a failure: a transient permission/IO error must not
    # poison the persistent cache (146 root-owned 0600 packages stayed
    # "unreadable" forever even after chmod, because mtime/size were
    # unchanged and the cached None was trusted).
    if info is not None:
        _PKGINFO_CACHE[key] = info
        _PKGINFO_DISK_DIRTY = True
    else:
        _PKGINFO_CACHE.pop(key, None)
    return _copy_pkginfo(info) if info is not None else None


def _zstd_binary() -> Optional[str]:
    for name in ("zstd", "unzstd", "zstdcat"):
        if shutil.which(name):
            return name
    return None


@contextmanager
def _tar_open(pkg_path: Path) -> Iterator[tarfile.TarFile]:
    """Open a .omni tarball.

    Python 3.13's tarfile cannot decompress zstd (added in 3.14), and
    OmniOS ships Python 3.13, so fall back to decompressing through the
    `zstd` binary into a temp file when tarfile can't read it natively.
    """
    # Only catch errors from opening the archive itself. Errors raised by
    # the caller inside the with-block must propagate unchanged.
    tf: Optional[tarfile.TarFile]
    try:
        tf = tarfile.open(pkg_path)
    except (tarfile.TarError, OSError, EOFError):
        tf = None
    if tf is not None:
        try:
            yield tf
        finally:
            tf.close()
        return
    tool = _zstd_binary()
    if tool is None:
        raise RuntimeError(
            f"omni: cannot read compressed package {pkg_path}: "
            "zstd is required to read .omni packages on this Python version"
        )
    cmd = [tool, str(pkg_path)] if tool == "zstdcat" else [tool, "-dc", str(pkg_path)]
    fd, tmp_name = tempfile.mkstemp(suffix=".tar", prefix="omni-pkg-")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        try:
            with open(tmp_path, "wb") as out:
                subprocess.run(
                    cmd, stdout=out, stderr=subprocess.PIPE, check=True, timeout=300
                )
        except (OSError, subprocess.SubprocessError) as e:
            raise RuntimeError(
                f"omni: could not decompress package {pkg_path} with {tool}: {e}"
            ) from e
        with tarfile.open(tmp_path) as decompressed:
            yield decompressed
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------
# repos / search
# --------------------------------------------------------------------------

# OmniOS is a rolling-release distro: there are no frozen release
# generations. `omni update` compares installed packages against the
# newest version in the signed repos on every run, so remote indexes are
# re-fetched (ETag/Last-Modified revalidated where supported) rather than
# trusting a multi-hour cache. The TTL only bounds how fresh a *verified*
# cache may be for read-only queries (search/info) that do not refresh.
# Fresh verified caches are trusted for this many seconds without a
# network round-trip (OMNI_REPO_CACHE_TTL overrides). Stale caches are
# still usable immediately while a background thread revalidates.
def _remote_cache_ttl() -> int:
    raw = os.environ.get("OMNI_REPO_CACHE_TTL", "").strip()
    if raw.isdigit():
        return int(raw)
    return _REMOTE_CACHE_TTL


_REMOTE_CACHE_TTL = 600
_REPO_REVALIDATE_STARTED: set = set()
_LAST_REPO_ERRORS: Dict[str, str] = {}


def last_repo_errors() -> Dict[str, str]:
    """Return errors recorded during the most recent remote repo fetches."""
    return dict(_LAST_REPO_ERRORS)


def _record_repo_error(url: str, message: str) -> None:
    _LAST_REPO_ERRORS[url] = message


def _url_key(url: str) -> str:
    return url.replace("/", "_").replace(":", "_")


def _remote_cache_dirs(root: Path, url: str) -> List[Path]:
    """Candidate cache dirs for a remote repo, system first then per-user.

    When running as root, never use a per-user writable cache directory.
    """
    key = _url_key(url)
    dirs = [root / CACHE_REL / key]
    if os.geteuid() != 0 and root.resolve() == Path("/").resolve():
        try:
            user_cache = Path.home() / ".cache/omnipkg/omni-repos" / key
        except RuntimeError:
            user_cache = None
        if user_cache is not None and user_cache != dirs[0]:
            dirs.append(user_cache)
    return dirs


def _cache_dir_safe(cache: Path) -> bool:
    """True when no existing component of the cache path is a symlink.

    A pre-planted symlink under a root-writable base (e.g. the system
    cache dir) would let root write `.part` downloads and metadata into
    an attacker-chosen directory. Refuse symlinked components outright.
    Missing components are fine (they will be created by us).
    """
    probe = Path(cache)
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    chain = []
    p = Path(cache)
    parts = list(reversed(list(p.parents))) + [p]
    for comp in parts:
        if comp.exists() or comp.is_symlink():
            if comp.is_symlink():
                return False
        chain.append(comp)
    return True


def _cache_has_readable_pkg(cache: Path) -> bool:
    """True when the cache dir has at least one .omni file this user can read."""
    if not cache.is_dir():
        return False
    for pkg in cache.glob("*.omni"):
        if os.access(pkg, os.R_OK):
            return True
    return False


def _existing_remote_cache(root: Path, url: str) -> Optional[Path]:
    candidates = [c for c in _remote_cache_dirs(root, url) if _cache_dir_safe(c)]
    for cache in candidates:
        if _cache_has_readable_pkg(cache):
            return cache
    for cache in candidates:
        if cache.is_dir():
            return cache
    return None


def _remote_cache_dir(root: Path, url: str) -> Path:
    return root / CACHE_REL / _url_key(url)


def repo_conf_entries(root: Path = Path("/")) -> List[str]:
    """Configured OmniOS repo entries (directories and URLs) in file order."""
    conf = Path(root) / REPOS_CONF
    if not conf.is_file():
        return []
    entries: List[str] = []
    for raw in conf.read_text(encoding="utf-8", errors="ignore").splitlines():
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        if "://" in text:
            text = text.split()[0]
        entries.append(text)
    return entries


def _entry_token(line: str) -> str:
    stripped = line.strip()
    return stripped.split()[0] if "://" in stripped else stripped


def _rewrite_repo_conf(root: Path, lines: List[str]) -> None:
    conf = Path(root) / REPOS_CONF
    conf.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(ln if ln.endswith("\n") else ln + "\n" for ln in lines)
    tmp: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=conf.name + ".", suffix=".tmp", dir=str(conf.parent)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        tmp.write_text(body, encoding="utf-8")
        os.replace(tmp, conf)
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def add_repo(root: Path, target: str) -> Tuple[str, bool]:
    """Add a local repo directory or https:// URL to <root>/etc/omni/repos.conf.

    Returns (stored_entry, added).
    """
    text = (target or "").strip()
    if not text:
        raise ValueError("omni: empty repo target")
    if "://" in text:
        entry = text.split()[0]
        if not entry.lower().startswith("https://"):
            raise ValueError(f"omni: refusing insecure repo URL (use https://): {entry}")
    else:
        if not Path(text).is_absolute():
            raise ValueError(f"omni: repo directory must be an absolute path: {text}")
        entry = text
    if entry in repo_conf_entries(root):
        return entry, False
    conf = Path(root) / REPOS_CONF
    lines = (
        conf.read_text(encoding="utf-8", errors="ignore").splitlines()
        if conf.is_file() else []
    )
    if not lines:
        lines = [
            "# OmniOS package repositories: one directory (or http(s) URL) per line.",
            "# The live ISO / Calamares installer adds /opt/omnios/repo automatically.",
        ]
    lines.append(entry)
    _rewrite_repo_conf(root, lines)
    return entry, True


def remove_repo(root: Path, target: str) -> bool:
    """Remove one repo entry from <root>/etc/omni/repos.conf. True when removed."""
    token = _entry_token(target or "")
    if not token:
        return False
    conf = Path(root) / REPOS_CONF
    if not conf.is_file():
        return False
    kept: List[str] = []
    removed = False
    for raw in conf.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and _entry_token(stripped) == token:
            removed = True
            continue
        kept.append(raw)
    if removed:
        _rewrite_repo_conf(root, kept)
    return removed


def repo_dirs(root: Path, fetch_remote: bool = True,
              refresh_remote: bool = False) -> List[Path]:
    """Local repo directories from <root>/etc/omni/repos.conf (+ ISO repo)."""
    _ensure_disk_cache_for_root(root)
    if fetch_remote:
        _LAST_REPO_ERRORS.clear()
    dirs: List[Path] = []
    conf = root / REPOS_CONF
    if conf.is_file():
        for line in conf.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "://" in line:
                if not line.lower().startswith("https://"):
                    print(f"omni: refusing insecure repo URL (use https://): {line}", file=sys.stderr)
                    continue
                if fetch_remote:
                    cached = _fetch_repo(root, line, refresh=refresh_remote)
                    if cached:
                        dirs.append(cached)
                else:
                    cached = _existing_remote_cache(root, line)
                    if cached is not None:
                        dirs.append(cached)
                continue
            p = Path(line)
            dirs.append(p if p.is_absolute() else root / p)
    # Offline install media (Calamares/live ISO) always counts, but only the
    # target root's own /opt/omnios/repo: the host's /run/omnios/repo and
    # /opt/omnios/repo must never leak into a --root <other> operation.
    extras = [root / "opt/omnios/repo"]
    if root.resolve() == Path("/").resolve():
        extras += [Path("/run/omnios/repo"), Path("/opt/omnios/repo")]
    for extra in extras:
        if extra.is_dir() and extra not in dirs:
            dirs.append(extra)
    return dirs


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


_HASH_CACHE_NAME = ".hashes.json"


def _cached_sha256(path: Path) -> str:
    """SHA256 of a cached package, reusing a size+mtime keyed digest.

    Repo syncs re-verify every cached package; hashing a 175 MB kernel on each
    run is wasted work when the file has not changed since the last check.
    """
    try:
        st = path.stat()
    except OSError:
        return _sha256_file(path)
    cache_file = path.parent / _HASH_CACHE_NAME
    known: Dict[str, object] = {}
    try:
        loaded = json.loads(cache_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            known = loaded
    except (OSError, ValueError):
        known = {}
    entry = known.get(path.name)
    size, mtime = int(st.st_size), int(st.st_mtime_ns)
    if (
        isinstance(entry, list)
        and len(entry) == 3
        and entry[0] == size
        and entry[1] == mtime
        and isinstance(entry[2], str)
    ):
        return entry[2]
    digest = _sha256_file(path)
    known[path.name] = [size, mtime, digest]
    tmp: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=cache_file.name + ".", suffix=".tmp", dir=str(cache_file.parent)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        tmp.write_text(json.dumps(known), encoding="utf-8")
        os.replace(tmp, cache_file)
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
    return digest


def _read_limited(resp: object, max_bytes: int, label: str) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)  # type: ignore[attr-defined]
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _copy_limited(resp: object, out_f: object, max_bytes: int, label: str) -> int:
    total = 0
    while True:
        chunk = resp.read(1024 * 1024)  # type: ignore[attr-defined]
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        out_f.write(chunk)  # type: ignore[attr-defined]
    return total


def _sanitize_index_filename(raw: str) -> Optional[str]:
    """Validate a single filename from a repo index or SHA256SUMS."""
    name = raw.strip()
    if name.startswith("*"):
        name = name[1:]
    if not name or not name.endswith(".omni"):
        return None
    if (
        "/" in name
        or "\\" in name
        or ".." in name
        or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in name)
    ):
        return None
    base = Path(name).name
    if not base or base in (".", "..") or base != name:
        return None
    return base


def _parse_index_lines(text: str, url: str) -> List[Tuple[str, Optional[str]]]:
    """Parse repo index.txt entries with optional inline SHA256 checksums.

    Supported formats per non-comment line:
      - ``<sha256>  <file.omni>``
      - ``<file.omni> <sha256>``
      - ``<file.omni>``
    """
    entries: List[Tuple[str, Optional[str]]] = []
    seen: set = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("{"):
            # JSON metadata lines (see _parse_index_meta) are not entries.
            continue
        parts = line.split()
        raw_name: Optional[str] = None
        expected_sha: Optional[str] = None
        if len(parts) == 1:
            if not parts[0].endswith(".omni"):
                continue
            raw_name = parts[0]
        elif len(parts) == 2:
            if _SHA256_RE.match(parts[0]) and parts[1].endswith(".omni"):
                expected_sha = parts[0].lower()
                raw_name = parts[1]
            elif _SHA256_RE.match(parts[1]) and parts[0].endswith(".omni"):
                raw_name = parts[0]
                expected_sha = parts[1].lower()
            else:
                print(
                    f"omni: warning: ignoring invalid repo entry {line!r} from {url}",
                    file=sys.stderr,
                )
                continue
        else:
            print(
                f"omni: warning: ignoring invalid repo entry {line!r} from {url}",
                file=sys.stderr,
            )
            continue
        base = _sanitize_index_filename(raw_name)
        if base is None:
            print(
                f"omni: warning: ignoring unsafe repo entry {raw_name!r} from {url}",
                file=sys.stderr,
            )
            continue
        if base in seen:
            print(
                f"omni: warning: ignoring duplicate repo entry {base!r} from {url}",
                file=sys.stderr,
            )
            continue
        seen.add(base)
        entries.append((base, expected_sha))
    return entries


def _parse_index_meta(text: str) -> Dict[str, Dict[str, object]]:
    """Parse optional JSON metadata lines from a repo index.txt.

    One JSON object per line:

        {"file": "foo-1.0.omni", "sha256": "\u2026", "name": "foo",
         "version": "1.0", "depends": ["\u2026"], "provides": ["\u2026"],
         "description": "\u2026"}

    When every package in the index has metadata, ``omni`` can resolve an
    install plan without downloading the packages first (lazy fetch).
    """
    meta: Dict[str, Dict[str, object]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        fname = _sanitize_index_filename(str(obj.get("file") or ""))
        if fname is None:
            continue
        name = str(obj.get("name") or "").strip()
        if not name or not _PKGNAME_RE.match(name):
            continue
        sha = str(obj.get("sha256") or "").strip().lower()
        if sha and not _SHA256_RE.match(sha):
            continue
        entry: Dict[str, object] = {
            "file": fname,
            "pkgname": name,
            "pkgver": str(obj.get("version") or "").strip(),
        }
        if sha:
            entry["sha256"] = sha
        deps = obj.get("depends")
        if isinstance(deps, list):
            entry["depends"] = [str(d) for d in deps if str(d).strip()]
        provs = obj.get("provides")
        if isinstance(provs, list):
            entry["provides"] = [str(p) for p in provs if str(p).strip()]
        desc = str(obj.get("description") or "").strip()
        if desc:
            entry["description"] = desc
        arch = str(obj.get("arch") or "").strip()
        if arch:
            entry["arch"] = arch
        if obj.get("base") is True:
            entry["base"] = True
        meta[fname] = entry
    return meta


def _trusted_keys(root: Path) -> List[Path]:
    """Return trusted repo signing key files under <root>/etc/omni/keys/."""
    key_dir = root / KEYS_REL
    if not key_dir.is_dir() or key_dir.is_symlink():
        return []
    if os.geteuid() == 0:
        try:
            dst = key_dir.lstat()
            if dst.st_uid != 0 or (dst.st_mode & 0o022) != 0:
                return []
        except OSError:
            return []
    allowed = KEY_SUFFIXES
    keys: List[Path] = []
    for p in sorted(key_dir.iterdir()):
        if p.name.startswith(".") or p.is_symlink():
            continue
        try:
            st = p.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if os.geteuid() == 0 and (st.st_uid != 0 or (st.st_mode & 0o022) != 0):
            continue
        if p.suffix.lower() in allowed:
            # Never trust a private key that landed in the keys directory.
            try:
                if b"PRIVATE KEY" in p.read_bytes():
                    continue
            except OSError:
                continue
            keys.append(p)
    return keys


def _verify_sig_with_keys(index_path: Path, sig_path: Path, sig_name: str,
                          keys: List[Path]) -> bool:
    """Verify a detached signature file against any trusted key."""
    if sig_name.endswith(".minisig") and shutil.which("minisign"):
        for key in keys:
            if key.suffix.lower() not in (".pub", ".key"):
                continue
            proc = subprocess.run(
                ["minisign", "-Vm", str(index_path), "-x", str(sig_path), "-p", str(key)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if proc.returncode == 0:
                return True
        return False
    if sig_name.endswith((".asc", ".gpg")):
        gpgv = shutil.which("gpgv")
        gpg = shutil.which("gpg")
        for key in keys:
            if key.suffix.lower() not in (".gpg", ".kbx", ".asc", ".pub"):
                continue
            if gpgv and key.suffix.lower() in (".gpg", ".kbx"):
                proc = subprocess.run(
                    [gpgv, "--keyring", str(key), str(sig_path), str(index_path)],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                if proc.returncode == 0:
                    return True
            elif gpg:
                with tempfile.TemporaryDirectory(prefix="omni-gpg-") as gpghome:
                    os.chmod(gpghome, 0o700)
                    imp = subprocess.run(
                        [gpg, "--homedir", gpghome, "--batch", "--quiet", "--import", str(key)],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                    if imp.returncode != 0:
                        continue
                    proc = subprocess.run(
                        [gpg, "--homedir", gpghome, "--batch", "--verify",
                         str(sig_path), str(index_path)],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                    if proc.returncode == 0:
                        return True
        return False
    if sig_name.endswith(".sig") and shutil.which("openssl"):
        for key in keys:
            if key.suffix.lower() not in (".pem", ".pub", ".key"):
                continue
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(key),
                 "-signature", str(sig_path), str(index_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if proc.returncode == 0:
                return True
        return False
    return False


_SIG_NAMES = ("index.txt.minisig", "index.txt.asc", "index.txt.gpg", "index.txt.sig")


def _remote_policy(root: Path) -> Tuple[bool, bool, bool]:
    """Return (require_sig, require_sha, allow_unsigned) for remote repos."""
    keys = _trusted_keys(root)
    req_sig_env = _env_truthy("OMNI_REQUIRE_SIGNATURE")
    req_sha_env = _env_truthy("OMNI_REQUIRE_SHA256")
    allow_unsigned = (
        _env_truthy("OMNI_ALLOW_UNSIGNED_REPOS")
        and not keys
        and not req_sig_env
        and not req_sha_env
    )
    return (not allow_unsigned), (not allow_unsigned), allow_unsigned


def _verify_repo_index(
    root: Path, base_url: str, index_bytes: bytes, prefer: Optional[str] = None
) -> Tuple[bool, str, Optional[str], Optional[bytes]]:
    """Verify detached signature on index.txt.

    Verification is ON by default for remote repos; only explicit
    ``OMNI_ALLOW_UNSIGNED_REPOS=1`` (with no trusted keys and no
    ``OMNI_REQUIRE_*`` flags) allows unsigned repos.
    """
    keys = _trusted_keys(root)
    require_sig, _require_sha, _allow_unsigned = _remote_policy(root)
    if not require_sig:
        return True, "unsigned", None, None
    if not keys:
        return False, f"no trusted signing keys found in {root / KEYS_REL}", None, None
    with tempfile.TemporaryDirectory(prefix="omni-sig-") as td:
        idx_path = Path(td) / "index.txt"
        idx_path.write_bytes(index_bytes)
        sig_names = list(_SIG_NAMES)
        if prefer and prefer in sig_names:
            # Try the flavour this repo used last time first, so a sync does not
            # spend a round trip on every other flavour's 404.
            sig_names.remove(prefer)
            sig_names.insert(0, prefer)
        for _attempt in range(2):
            saw_sig = False
            for sig_name in sig_names:
                try:
                    req = urllib.request.Request(
                        f"{base_url}/{sig_name}", headers={"User-Agent": "OmniPM"}
                    )
                    with urllib.request.urlopen(req, timeout=15) as r:
                        sig_bytes = _read_limited(r, _MAX_INDEX_BYTES, sig_name)
                except Exception:
                    continue
                saw_sig = True
                sig_path = Path(td) / sig_name
                sig_path.write_bytes(sig_bytes)
                if _verify_sig_with_keys(idx_path, sig_path, sig_name, keys):
                    return True, f"verified ({sig_name})", sig_name, sig_bytes
            if not saw_sig:
                return False, "missing detached signature for index.txt", None, None
            # Signature bytes arrived but did not verify: retry once
            # (truncated fetch / racing publish) before refusing.
        return False, "signature verification failed for index.txt", None, None


def _save_verified_index(cache: Path, index_bytes: bytes, sig_name: str,
                         sig_bytes: bytes) -> None:
    """Persist the signed index and detached signature in the repo cache."""
    idx_file = cache / ".index.txt"
    idx_tmp = cache / ".index.txt.part"
    idx_tmp.write_bytes(index_bytes)
    os.replace(idx_tmp, idx_file)
    _INDEX_META_CACHE.clear()
    for old_sig in _SIG_NAMES:
        p = cache / f".{old_sig}"
        if old_sig != sig_name and p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    sig_file = cache / f".{sig_name}"
    sig_tmp = cache / f".{sig_name}.part"
    sig_tmp.write_bytes(sig_bytes)
    os.replace(sig_tmp, sig_file)


_META_NAME = ".meta.json"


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


def _save_unsigned_index(cache: Path, index_bytes: bytes) -> None:
    """Save an unsigned index (explicitly allowed repo) for metadata binding."""
    idx_file = cache / ".index.txt"
    idx_tmp = cache / ".index.txt.part"
    idx_tmp.write_bytes(index_bytes)
    os.replace(idx_tmp, idx_file)
    _INDEX_META_CACHE.clear()
    for old_sig in _SIG_NAMES:
        p = cache / f".{old_sig}"
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


_INDEX_META_CACHE: Dict[tuple, Tuple[str, Dict[str, Dict[str, object]]]] = {}


def _cached_index_meta(cache: Path) -> Tuple[str, Dict[str, Dict[str, object]]]:
    """Return (sha256, parsed metadata) of the saved index, cached by stat."""
    idx = Path(cache) / ".index.txt"
    try:
        st = idx.lstat()
    except OSError:
        return "", {}
    if not stat.S_ISREG(st.st_mode):
        return "", {}
    key = (str(idx), st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    cached = _INDEX_META_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        index_text = idx.read_text(encoding="utf-8", errors="replace")
        sha = _sha256_file(idx)
    except OSError:
        return "", {}
    parsed = _parse_index_meta(index_text)
    if len(_INDEX_META_CACHE) >= 64:
        _INDEX_META_CACHE.clear()
    value = (sha, parsed)
    _INDEX_META_CACHE[key] = value
    return value


def _meta_index_sha256(cache: Path) -> str:
    """SHA256 of the saved signed index in a repo cache ("" when absent)."""
    return _cached_index_meta(cache)[0]


def _meta_bound_to_index(cache: Path, meta: Optional[Dict[str, object]]) -> bool:
    """True when cached metadata is bound to and matches the saved signed index.

    Metadata saved without an index binding (older caches) is not trusted.
    The stored metadata must also equal the JSON lines parsed from the saved
    index, so a cache writer cannot inject different package metadata while
    keeping the signed index unchanged.
    """
    if not meta:
        return False
    bound = str(meta.get("index_sha256") or "")
    idx_sha, parsed = _cached_index_meta(cache)
    if not bound or not idx_sha or bound != idx_sha:
        return False
    stored = meta.get("packages")
    if not isinstance(stored, dict) or not stored:
        return False
    if parsed:
        if set(stored) != set(parsed):
            return False
        for fname, entry in parsed.items():
            other = stored.get(fname)
            if not isinstance(other, dict) or other != entry:
                return False
        return True
    # Cache-built metadata (signed index without JSON lines): still bind
    # every entry's sha256 to the signed index's inline digest. The index
    # digest alone proves only that *some* metadata was saved; the inline
    # SHAs are what enumerate exactly which packages may be trusted.
    try:
        index_text = (Path(cache) / ".index.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    want = {}
    for base, sha in _parse_index_lines(index_text, ""):
        if sha is None:
            return False
        want[base] = sha.lower()
    stored = meta.get("packages")
    if not isinstance(stored, dict) or set(stored) != set(want):
        return False
    for fname, wsha in want.items():
        entry = stored.get(fname)
        if not isinstance(entry, dict) or str(entry.get("sha256") or "").lower() != wsha:
            return False
    return True


def _save_repo_meta(cache: Path, meta: Dict[str, Dict[str, object]], url: str) -> None:
    """Persist per-package metadata parsed from the signed index.

    The payload is bound to the SHA256 of the saved signed index so a
    cache write cannot inject crafted metadata into a "verified" repo:
    consumers must re-check the binding against the signed index bytes.
    """
    if not meta:
        try:
            (cache / _META_NAME).unlink()
        except OSError:
            pass
        return
    payload = {"url": url, "packages": meta, "index_sha256": _meta_index_sha256(cache)}
    tmp = cache / (_META_NAME + ".part")
    tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, cache / _META_NAME)


def _load_repo_meta(cache: Path) -> Optional[Dict[str, object]]:
    """Return the cached repo metadata payload (url + packages) if present."""
    path = Path(cache) / _META_NAME
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        return None
    return data


def _verify_cached_repo(root: Path, cache: Path, url: str) -> Tuple[bool, str]:
    """Verify a cached remote repo's saved index signature and package SHA256s."""
    keys = _trusted_keys(root)
    if not keys:
        return False, f"no trusted signing keys found in {root / KEYS_REL}"
    idx_file = cache / ".index.txt"
    if not idx_file.is_file() or idx_file.is_symlink():
        return False, "cached repo has no saved index.txt"
    sig_file: Optional[Path] = None
    sig_name: Optional[str] = None
    for cand in _SIG_NAMES:
        p = cache / f".{cand}"
        if p.is_file() and not p.is_symlink():
            sig_file = p
            sig_name = cand
            break
    if sig_file is None or sig_name is None:
        return False, "cached repo has no saved index signature"
    if not _verify_sig_with_keys(idx_file, sig_file, sig_name, keys):
        return False, "cached index signature verification failed"
    try:
        index_text = idx_file.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return False, f"cannot read cached index: {e}"
    parsed = _parse_index_lines(index_text, url)
    expected: Dict[str, str] = {}
    for base, sha in parsed:
        if sha is None:
            return False, f"cached index entry {base} lacks inline SHA256"
        expected[base] = sha
    # A lazy cache keeps only the signed index + metadata; packages are
    # fetched on demand, so an empty package set is fine when metadata
    # covers the index.
    pkgs = sorted(cache.glob("*.omni"))
    meta = _load_repo_meta(cache)
    if meta and not _meta_bound_to_index(cache, meta):
        # The signed index itself verified above, but the saved metadata
        # belongs to a previous index (half-updated cache). Rebuild it
        # from cache files whose digests match THIS signed index; when
        # the rebuild covers every listed package, persist the healed
        # metadata. A partial (lazy) rebuild cannot rebind, so drop the
        # stale metadata instead: consumers ignore unbound metadata, and
        # every cached package is still digest-checked below.
        try:
            rebuilt = _build_meta_from_cache(cache, url, dict(expected))
        except Exception:
            rebuilt = {}
        if rebuilt and all(base in rebuilt for base in expected):
            try:
                _save_repo_meta(cache, rebuilt, url)
                meta = _load_repo_meta(cache)
            except OSError:
                meta = None
        else:
            meta = None
    meta_pkgs = dict(meta.get("packages") or {}) if meta else {}
    if not pkgs and expected and not meta_pkgs:
        return False, "cached repo has no packages"
    for base, want_sha in expected.items():
        entry = meta_pkgs.get(base)
        if entry is not None:
            meta_sha = str((entry or {}).get("sha256") or "").lower() if isinstance(entry, dict) else ""
            if meta_sha and meta_sha != want_sha:
                return False, f"cached metadata for {base} does not match the signed index"
    for pkg in pkgs:
        want = expected.get(pkg.name)
        if want is None:
            return False, f"cached package {pkg.name} is not in signed index"
        try:
            # Strong hash: the size/mtime memo must not be able to bless a
            # substituted cache file as verified.
            if _sha256_file(pkg) != want:
                return False, f"cached package {pkg.name} failed SHA256 check"
        except OSError as e:
            return False, f"cannot hash cached package {pkg.name}: {e}"
    return True, "verified"


_DOWNLOAD_RETRIES = 3


def _download_backoff() -> float:
    """Base retry delay in seconds (OMNI_DOWNLOAD_BACKOFF overrides, 0 disables)."""
    raw = os.environ.get("OMNI_DOWNLOAD_BACKOFF", "").strip()
    if not raw:
        return 0.4
    try:
        return max(0.0, min(float(raw), 30.0))
    except ValueError:
        return 0.4


def _download_jobs() -> int:
    """Worker count for parallel repo downloads (OMNI_DOWNLOAD_JOBS overrides)."""
    raw = os.environ.get("OMNI_DOWNLOAD_JOBS", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return min(int(raw), 32)
    return max(1, min(4, os.cpu_count() or 2))


def _download_one_package(base_url: str, base: str, dest: Path,
                          expected_sha: Optional[str],
                          headers: Dict[str, str]) -> Optional[str]:
    """Download one repo package into dest atomically (SHA256-verified).

    Returns None on success (or an unchanged 304) and an error string on failure.
    """
    dl_url = f"{base_url}/{urllib.parse.quote(base, safe='')}"
    # GitHub release assets cannot carry '~' in the download path: uploads
    # land as '.deb13...' (dot) and only the dot name resolves (tilde and
    # %7E both 404). Debian tilde versions (libglib2.0-0t64 etc.) therefore
    # need the '~'->'.' fallback on 404 so canonical repos stay fetchable.
    alt_url = dl_url
    if '~' in base:
        alt_url = f"{base_url}/{urllib.parse.quote(base.replace('~', '.'), safe='')}"
    err: Optional[str] = None
    for attempt in range(_DOWNLOAD_RETRIES):
        tmp: Optional[Path] = None
        try:
            req = urllib.request.Request(dl_url, headers=headers)
            try:
                resp = urllib.request.urlopen(req, timeout=120)
            except urllib.error.HTTPError as he:
                if he.code == 404 and alt_url != dl_url:
                    resp = urllib.request.urlopen(urllib.request.Request(alt_url, headers=headers), timeout=120)
                else:
                    raise
            with resp as r:
                if getattr(r, "status", None) == 304 and dest.is_file():
                    return None
                fd, tmp_name = tempfile.mkstemp(
                    prefix=dest.name + ".", suffix=".part", dir=str(dest.parent)
                )
                os.close(fd)
                tmp = Path(tmp_name)
                with open(tmp, "wb") as f:
                    written = _copy_limited(r, f, _MAX_PACKAGE_BYTES, base)
            # mkstemp creates 0600 files; shared repo caches must stay readable
            # when root downloads them for normal users.
            os.chmod(tmp, 0o644)
            if written == 0:
                raise OSError(f"empty package file: {base}")
            if expected_sha is not None:
                actual_sha = _sha256_file(tmp)
                if actual_sha != expected_sha:
                    raise ValueError(
                        f"SHA256 mismatch for {base}: expected {expected_sha}, got {actual_sha}"
                    )
            os.replace(tmp, dest)
            return None
        except urllib.error.HTTPError as e:
            if e.code == 304 and dest.is_file():
                return None
            err = str(e)
        except Exception as e:
            err = str(e)
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
        if attempt + 1 < _DOWNLOAD_RETRIES:
            # GitHub's release CDN occasionally 404s or truncates under load;
            # a short backoff makes those retries succeed.
            time.sleep(_download_backoff() * (attempt + 1))
    return err or "download failed"


def _download_packages(base_url: str,
                       items: List[Tuple[str, Path, Optional[str], Dict[str, str]]]
                       ) -> List[Tuple[str, str]]:
    """Download repo packages concurrently; returns (name, error) for failures."""
    failures: List[Tuple[str, str]] = []
    if not items:
        return failures
    jobs = min(_download_jobs(), len(items))
    if jobs <= 1:
        for base, dest, sha, headers in items:
            err = _download_one_package(base_url, base, dest, sha, headers)
            if err:
                failures.append((base, err))
        return failures
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {
            pool.submit(_download_one_package, base_url, base, dest, sha, headers): base
            for base, dest, sha, headers in items
        }
        for fut in as_completed(futures):
            base = futures[fut]
            try:
                err = fut.result()
            except Exception as e:  # pragma: no cover - defensive
                err = str(e)
            if err:
                failures.append((base, err))
    return failures


def _revalidate_repo_background(root: Path, url: str) -> None:
    """Refresh a stale remote repo cache without blocking the caller."""
    try:
        _fetch_repo(root, url, refresh=True)
    except Exception:
        pass


def _build_meta_from_cache(cache: Path, url: str,
                           expected_shas: Optional[Dict[str, str]] = None) -> Dict[str, Dict[str, object]]:
    """Build lazy metadata from .omni files already in the cache.

    Used when the signed index carries no JSON metadata lines: read each
    cached package's .PKGINFO (pkginfo cache makes repeats cheap) so the
    repo can switch to lazy mode and download only what an install needs.

    Trust rule: only files whose strong SHA256 matches the signed index
    line may contribute metadata, and the stored sha256 is the signed one.
    A substituted same-name/version file therefore cannot launder its
    metadata (deps!) or its digest into the lazy catalog.
    """
    meta: Dict[str, Dict[str, object]] = {}
    for pkg in sorted(cache.glob("*.omni")):
        want = (expected_shas or {}).get(pkg.name, "")
        if want:
            try:
                if _sha256_file(pkg) != want.lower():
                    continue
            except OSError:
                continue
        elif expected_shas is not None:
            # Caller supplied the signed catalog; a file not in it (or
            # without an inline SHA) must not contribute trust.
            continue
        info = read_pkginfo(pkg)
        if not info or not info.get("pkgname"):
            continue
        entry: Dict[str, object] = {
            "file": pkg.name,
            "pkgname": str(info.get("pkgname") or ""),
            "pkgver": str(info.get("pkgver") or ""),
            "depends": [str(d) for d in (info.get("depends") or [])],
            "provides": [str(d) for d in (info.get("provides") or [])],
            "description": str(info.get("description") or ""),
            "sha256": want.lower() if want else _sha256_file(pkg),
        }
        if info.get("arch"):
            entry["arch"] = info["arch"]
        meta[pkg.name] = entry
    return meta


def _fetch_repo(root: Path, url: str, refresh: bool = False) -> Optional[Path]:
    if not url.lower().startswith("https://"):
        msg = f"refusing insecure repo URL (use https://): {url}"
        _record_repo_error(url, msg)
        print(f"omni: {msg}", file=sys.stderr)
        return None
    candidates = _remote_cache_dirs(root, url)
    require_sig, require_sha, allow_unsigned = _remote_policy(root)
    # A fresh readable cache avoids the network ONLY when it passes full
    # verification (signature + inline SHA256s), or when unsigned repos were
    # explicitly allowed.
    if not refresh:
        ttl = _remote_cache_ttl()
        for cache in candidates:
            if not _cache_dir_safe(cache):
                _record_repo_error(url, f"refusing symlinked repo cache: {cache}")
                continue
            if not cache.is_dir():
                continue
            has_pkgs = _cache_has_readable_pkg(cache)
            meta_ok = bool(_load_repo_meta(cache)) and _meta_bound_to_index(cache, _load_repo_meta(cache))
            if not has_pkgs and not meta_ok:
                continue
            # Index mtime is the freshness signal for lazy caches (which
            # may hold zero .omni files); package mtimes cover eager ones.
            stamps = [cache.stat().st_mtime]
            idx = cache / ".index.txt"
            if idx.is_file():
                stamps.append(idx.stat().st_mtime)
            if has_pkgs:
                stamps.append(max(p.stat().st_mtime for p in cache.glob("*.omni")))
            age = time.time() - max(stamps)
            if age < ttl:
                if allow_unsigned:
                    _LAST_REPO_ERRORS.pop(url, None)
                    return cache
                ok, _reason = _verify_cached_repo(root, cache, url)
                if ok:
                    _LAST_REPO_ERRORS.pop(url, None)
                    return cache
            else:
                # Stale but present: serve only after full verification
                # (signature + metadata binding + every cached package
                # digest). An unverified cache is never handed to the
                # resolver; background revalidation still refreshes it.
                if allow_unsigned:
                    if url not in _REPO_REVALIDATE_STARTED:
                        _REPO_REVALIDATE_STARTED.add(url)
                        t = threading.Thread(
                            target=_revalidate_repo_background, args=(root, url),
                            daemon=True, name=f"omni-revalidate-{url[:40]}",
                        )
                        t.start()
                    _LAST_REPO_ERRORS.pop(url, None)
                    return cache
                ok, _reason = _verify_cached_repo(root, cache, url)
                if ok:
                    if url not in _REPO_REVALIDATE_STARTED:
                        _REPO_REVALIDATE_STARTED.add(url)
                        t = threading.Thread(
                            target=_revalidate_repo_background, args=(root, url),
                            daemon=True, name=f"omni-revalidate-{url[:40]}",
                        )
                        t.start()
                    _LAST_REPO_ERRORS.pop(url, None)
                    return cache
                _record_repo_error(url, f"stale cache failed verification: {_reason}")
                continue
    # Try writable cache dirs in order (root uses system cache only).
    base_url = url.rstrip("/")
    fallback: Optional[Path] = None
    last_error: Optional[Exception] = None
    fetched_index = False
    for cache in candidates:
        if not _cache_dir_safe(cache):
            continue
        try:
            cache.mkdir(parents=True, exist_ok=True)
            if not _cache_dir_safe(cache):
                continue
            probe = cache / ".write-test"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
        except OSError:
            continue
        cached = list(cache.glob("*.omni")) if cache.is_dir() else []
        if cached and fallback is None:
            fallback = cache
        try:
            req = urllib.request.Request(
                base_url + "/index.txt", headers={"User-Agent": "OmniPM"}
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                index_bytes = _read_limited(r, _MAX_INDEX_BYTES, "index.txt")
        except Exception as e:
            last_error = e
            continue
        fetched_index = True
        preferred_sig: Optional[str] = None
        for cand_dir in candidates:
            for cand in _SIG_NAMES:
                if (cand_dir / f".{cand}").is_file():
                    preferred_sig = cand
                    break
            if preferred_sig:
                break
        sig_ok, sig_status, sig_name, sig_bytes = _verify_repo_index(
            root, base_url, index_bytes, prefer=preferred_sig
        )
        if not sig_ok:
            _record_repo_error(url, sig_status)
            print(
                f"omni: refusing unverified repo {url}: {sig_status}",
                file=sys.stderr,
            )
            print(
                "omni: publish index.txt.sig (minisign/openssl/gpg) next to index.txt "
                "and trust the public key in /etc/omni/keys (`omni upgrade --key release.pub`), "
                "or set OMNI_ALLOW_UNSIGNED_REPOS=1 for an unsigned/local repo.",
                file=sys.stderr,
            )
            # One failed signature fetch (truncated download, racing
            # publish) must not discard a cache that fully verifies
            # against the trusted keys.
            for cand_cache in candidates:
                if not _cache_dir_safe(cand_cache):
                    continue
                ok, _reason = _verify_cached_repo(root, cand_cache, url)
                if ok:
                    print(
                        f"omni: warning: refresh of {url} failed signature "
                        "verification; using verified cached repo",
                        file=sys.stderr,
                    )
                    _LAST_REPO_ERRORS.pop(url, None)
                    return cand_cache
            return None
        parsed = _parse_index_lines(index_bytes.decode("utf-8", "replace"), url)
        missing_hashes = [base for base, sha in parsed if sha is None]
        if missing_hashes:
            if require_sha:
                msg = (
                    f"{len(missing_hashes)} package(s) lack inline SHA256 checksums "
                    "in signed index.txt"
                )
                _record_repo_error(url, msg)
                print(f"omni: refusing repo {url}: {msg}", file=sys.stderr)
                return None
            print(
                f"omni: warning: repo {url} has {len(missing_hashes)} package(s) "
                "without inline SHA256 checksums or a signed index "
                "(OMNI_ALLOW_UNSIGNED_REPOS=1)",
                file=sys.stderr,
            )
        listed: List[Tuple[str, Path, Optional[str]]] = [
            (base, cache / base, sha) for base, sha in parsed
        ]
        # Lazy mode: when the signed index carries metadata for every package,
        # resolve and verify from that metadata and download only the packages an
        # install/upgrade actually needs.
        index_meta = _parse_index_meta(index_bytes.decode("utf-8", "replace"))
        lazy = (
            bool(parsed)
            and all(base in index_meta for base, _sha in parsed)
            and not _env_truthy("OMNI_EAGER_REPO")
        )
        if not lazy and not _env_truthy("OMNI_EAGER_REPO") and parsed:
            # Signed index without JSON metadata: derive it from the
            # packages already cached (first sync downloads them, later
            # syncs stay lazy). Covers every index entry?
            built = _build_meta_from_cache(cache, base_url, {b: (sha or "") for b, _d, sha in listed})
            if built and all(base in built for base, _dest, _sha in listed):
                index_meta = built
                lazy = True
        if lazy:
            try:
                if sig_name and sig_bytes is not None:
                    _save_verified_index(cache, index_bytes, sig_name, sig_bytes)
                else:
                    # Explicitly allowed unsigned repo: keep the index so the
                    # cached metadata is bound to the exact index lines.
                    _save_unsigned_index(cache, index_bytes)
            except OSError:
                pass
            try:
                _save_repo_meta(cache, index_meta, base_url)
            except OSError:
                pass
            keep = {base for base, _sha in parsed}
            for old in cache.glob("*.omni"):
                if old.name not in keep:
                    try:
                        old.unlink()
                    except OSError:
                        pass
            _LAST_REPO_ERRORS.pop(url, None)
            return cache
        pending: List[Tuple[str, Path, Optional[str], Dict[str, str]]] = []
        for base, dest, expected_sha in listed:
            need_download = True
            headers = {"User-Agent": "OmniPM"}
            if dest.is_file():
                if expected_sha is not None:
                    try:
                        # Strong hash: a size+mtime memo must never bless
                        # a substituted cache file as the signed package.
                        if _sha256_file(dest) == expected_sha:
                            need_download = False
                    except OSError:
                        pass
                elif allow_unsigned:
                    try:
                        headers["If-Modified-Since"] = email.utils.formatdate(
                            dest.stat().st_mtime, usegmt=True
                        )
                    except OSError:
                        pass
                    if not refresh:
                        need_download = False
            if not need_download:
                continue
            pending.append((base, dest, expected_sha, headers))
        failures = _download_packages(base_url, pending)
        download_failed = bool(failures)
        if failures:
            last_error = failures[0][1]
            for base, err in failures:
                print(
                    f"omni: warning: could not download {base} from {url}: {err}",
                    file=sys.stderr,
                )
        if download_failed and not allow_unsigned:
            msg = f"package download/verification failed: {last_error}"
            _record_repo_error(url, msg)
            print(f"omni: refusing repo {url}: {msg}", file=sys.stderr)
            return None
        if not download_failed:
            if sig_name is not None and sig_bytes is not None:
                try:
                    _save_verified_index(cache, index_bytes, sig_name, sig_bytes)
                except OSError as e:
                    if require_sig:
                        msg = f"could not save verified index metadata: {e}"
                        _record_repo_error(url, msg)
                        print(f"omni: refusing repo {url}: {msg}", file=sys.stderr)
                        return None
            # Keep .meta.json bound to the NEW index. This path used to
            # save only the index, leaving the previous generation's
            # metadata in place, so _verify_cached_repo rejected the
            # cache on every later read even though the signed index
            # and all packages verified. Rebuild from the just-fetched
            # digest-verified files when the fetched metadata is
            # incomplete; an empty save clears stale metadata.
            try:
                if not index_meta or any(
                        base not in index_meta for base, _sha in parsed):
                    built = _build_meta_from_cache(
                        cache, base_url,
                        {b: (sha or "") for b, _fb, sha in listed})
                    if built and all(base in built for base, _sha in parsed):
                        index_meta = built
                _save_repo_meta(cache, index_meta, base_url)
            except OSError:
                pass
            # Drop cached packages that the repo index no longer lists.
            keep = {dest.name for _base, dest, _sha in listed}
            if keep:
                for old in cache.glob("*.omni"):
                    if old.name not in keep:
                        try:
                            old.unlink()
                        except OSError:
                            pass
        cached = list(cache.glob("*.omni")) if cache.is_dir() else []
        if cached:
            _LAST_REPO_ERRORS.pop(url, None)
            return cache
        if not listed:
            _LAST_REPO_ERRORS.pop(url, None)
            return cache
        # Nothing usable yet; try the next writable cache dir.
    if fallback is not None:
        if allow_unsigned:
            if not fetched_index and last_error is not None:
                print(
                    f"omni: warning: could not refresh repo {url}: {last_error}; "
                    "using cached packages",
                    file=sys.stderr,
                )
            return fallback
        ok, reason = _verify_cached_repo(root, fallback, url)
        if ok:
            if not fetched_index and last_error is not None:
                print(
                    f"omni: warning: could not refresh repo {url}: {last_error}; "
                    "using verified cached packages",
                    file=sys.stderr,
                )
            return fallback
        msg = f"could not refresh ({last_error}) and cached repo failed verification: {reason}"
        _record_repo_error(url, msg)
        print(f"omni: refusing repo {url}: {msg}", file=sys.stderr)
        return None
    if allow_unsigned:
        return _existing_remote_cache(root, url)
    existing = _existing_remote_cache(root, url)
    if existing is not None:
        ok, reason = _verify_cached_repo(root, existing, url)
        if ok:
            return existing
        _record_repo_error(url, f"cached repo failed verification: {reason}")
        return None
    if last_error is not None:
        _record_repo_error(url, str(last_error))
    return None


def _iter_repo_packages(root: Path, fetch_remote: bool = True,
                        refresh_remote: bool = False,
                        dirs: Optional[List[Path]] = None) -> Iterable[Dict[str, object]]:
    if dirs is None:
        dirs = repo_dirs(root, fetch_remote=fetch_remote,
                         refresh_remote=refresh_remote)
    for d in dirs:
        if not d.is_dir():
            continue
        meta = _load_repo_meta(d)
        if meta and _meta_bound_to_index(d, meta):
            url = str(meta.get("url") or "")
            packages = meta.get("packages") or {}
            for fname in sorted(packages):
                entry = packages.get(fname)
                if not isinstance(entry, dict):
                    continue
                pkg = d / str(fname)
                info: Optional[Dict[str, object]] = None
                if pkg.is_file():
                    info = read_pkginfo(pkg)
                if not info or not info.get("pkgname"):
                    info = {
                        "pkgname": str(entry.get("pkgname") or ""),
                        "pkgver": str(entry.get("pkgver") or ""),
                        "depends": list(entry.get("depends") or []),
                        "provides": list(entry.get("provides") or []),
                        "description": str(entry.get("description") or ""),
                        "sha256": str(entry.get("sha256") or ""),
                        "repo_url": url,
                        "lazy": not pkg.is_file(),
                    }
                    if entry.get("arch"):
                        info["arch"] = entry["arch"]
                    if entry.get("base") is True:
                        info["signed_base"] = True
                if info.get("pkgname"):
                    info["file"] = str(pkg)
                    info["repo"] = str(d)
                    yield info
            continue
        for pkg in sorted(d.glob("*.omni")):
            info = read_pkginfo(pkg)
            if info and info.get("pkgname"):
                info["file"] = str(pkg)
                info["repo"] = str(d)
                yield info


def search_omnios(query: str, root: Path = Path("/"), limit: int = 30) -> List[Dict[str, str]]:
    q = query.lower()
    results: List[Dict[str, str]] = []
    for info in _iter_repo_packages(root):
        name = str(info.get("pkgname", ""))
        if q not in name.lower() and q not in str(info.get("description", "")).lower():
            continue
        results.append({
            "manager": "omni", "repo": str(info.get("repo", "omnios")),
            "name": name, "version": str(info.get("pkgver", "")),
            "description": str(info.get("description", "")),
        })
        if len(results) >= limit:
            break
    return results


_VIRTUAL_DEP_ALIASES = {
    # Debian virtual D-Bus package names resolved to our dbus package.
    "default-dbus-session-bus": "dbus",
    "default-dbus-system-bus": "dbus",
    "dbus-user-session": "dbus",
    "dbus-session-bus": "dbus",
    "dbus-system-bus": "dbus",
    # Arch split package names provided by libglvnd.
    "libegl": "libglvnd",
    "libgl": "libglvnd",
    "libgles": "libglvnd",
    "libglesv2": "libglvnd",
    "libglx": "libglvnd",
}


def _dep_base(name: object) -> str:
    """Return a dependency/provides name without a version constraint."""
    text = str(name or "").strip()
    m = re.match(r"^([^<>=!~\s]+)", text)
    base = m.group(1) if m else text
    return _VIRTUAL_DEP_ALIASES.get(base.lower(), base)


_DEP_CONSTRAINT_RE = re.compile(r"^([^<>=!~\s]+)\s*(>=|<=|==|=|>|<|!=)?\s*([^\s]+)?$")


def _parse_dep_constraint(raw: object) -> tuple:
    """Split a dependency/provides string into (base, operator, version).

    Handles ``name``, ``name>=1.0``, ``name=1.0``, ``name>1.0``,
    ``name<=2.0``, ``name<2.0``, ``name!=1.5``. Returns op="" / ver=""
    for a bare name.
    """
    text = str(raw or "").strip()
    m = _DEP_CONSTRAINT_RE.match(text)
    if not m:
        return _dep_base(text), "", ""
    base, op, ver = m.group(1), (m.group(2) or ""), (m.group(3) or "")
    return _VIRTUAL_DEP_ALIASES.get(base.lower(), base), op, ver


def _version_satisfies(candidate_version: object, op: str, want_version: str) -> bool:
    """True when candidate_version satisfies ``op want_version`` (bare = any)."""
    if not op or not want_version:
        return True
    have = _ver_key(candidate_version)
    want = _ver_key(want_version)
    if op == ">=":
        return have >= want
    if op == "<=":
        return have <= want
    if op == ">":
        return have > want
    if op == "<":
        return have < want
    if op in ("=", "=="):
        return have == want
    if op == "!=":
        return have != want
    return True


def _provides_satisfies(entry: object, op: str, want_version: str) -> bool:
    """True when a package entry satisfies a constraint via pkgname/provides."""
    if not isinstance(entry, dict):
        return False
    if _version_satisfies(entry.get("pkgver") or entry.get("version"), op, want_version):
        return True
    for prov in entry.get("provides") or []:
        _pbase, pop, pver = _parse_dep_constraint(prov)
        if pver and _version_satisfies(pver, op, want_version):
            return True
    return False


def available_package_names(root: Path = Path("/"), fetch_remote: bool = True) -> set:
    """Return installed and repo package names (including provides)."""
    _db = load_db(root)
    names = {_dep_base(n) for n in _db}
    for _entry in _db.values():
        if isinstance(_entry, dict):
            for _prov in _entry.get("provides") or []:
                _pname = _dep_base(_prov)
                if _pname:
                    names.add(_pname)
    for info in _iter_repo_packages(root, fetch_remote=fetch_remote):
        name = _dep_base(info.get("pkgname"))
        if name:
            names.add(name)
        for prov in info.get("provides") or []:
            pname = _dep_base(prov)
            if pname:
                names.add(pname)
    return names


def local_package_info_omnios(package: str, root: Path = Path("/"),
                              fetch_remote: bool = True) -> Dict[str, object]:
    want = _dep_base(package)
    dirs = repo_dirs(root, fetch_remote=fetch_remote)
    # Check matching filenames first so a lookup can avoid reading all archives.
    direct: List[Path] = []
    for d in dirs:
        if not d.is_dir():
            continue
        exact = d / f"{want}.omni"
        if exact.is_file():
            direct.append(exact)
        direct.extend(sorted(d.glob(f"{want}-*.omni")))
    for pkg in direct:
        info = read_pkginfo(pkg)
        if info and _dep_base(info.get("pkgname")) == want:
            return {"name": package, "exists": True, "repo": str(pkg.parent),
                    "manager": "omni", "version": info.get("pkgver"), "file": str(pkg)}
    # Metadata-only (lazy) repos: names and versions come from the signed index.
    for d in dirs:
        meta = _load_repo_meta(d)
        if not meta or not _meta_bound_to_index(d, meta):
            continue
        for fname, entry in sorted((meta.get("packages") or {}).items()):
            if not isinstance(entry, dict):
                continue
            if _dep_base(entry.get("pkgname")) == want or any(
                _dep_base(p) == want for p in (entry.get("provides") or [])
            ):
                return {"name": package, "exists": True, "repo": str(d),
                        "manager": "omni", "version": entry.get("pkgver"),
                        "file": str(d / str(fname))}
    for d in dirs:
        if not d.is_dir():
            continue
        for pkg in sorted(d.glob("*.omni")):
            info = read_pkginfo(pkg)
            if not info:
                continue
            if _dep_base(info.get("pkgname")) == want or any(
                _dep_base(p) == want for p in (info.get("provides") or [])
            ):
                return {"name": package, "exists": True, "repo": str(d),
                        "manager": "omni", "version": info.get("pkgver"), "file": str(pkg)}
    return {"name": package, "exists": False, "repo": None, "manager": "omni"}


def unreadable_repo_packages(root: Path = Path("/"), fetch_remote: bool = False) -> int:
    """Count repo `.omni` files whose metadata cannot be read (best-effort)."""
    count = 0
    seen: set = set()
    for d in repo_dirs(root, fetch_remote=fetch_remote):
        if not d.is_dir():
            continue
        for pkg in sorted(d.glob("*.omni")):
            real = str(pkg.resolve())
            if real in seen:
                continue
            seen.add(real)
            if read_pkginfo(pkg) is None:
                count += 1
    return count


# --------------------------------------------------------------------------
# installed DB
# --------------------------------------------------------------------------

def load_db(root: Path) -> Dict[str, Dict[str, object]]:
    db_file = root / DB_REL
    if db_file.is_file():
        try:
            data = json.loads(db_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except PermissionError:
            raise PermissionError(
                f"cannot read {db_file}: permission denied "
                "(run with pkexec/sudo, or chmod 0644 /var/lib/omni/installed.json)"
            ) from None
        except (ValueError, OSError):
            pass
    return {}


def save_db(root: Path, db: Dict[str, Dict[str, object]]) -> None:
    db_file = root / DB_REL
    db_file.parent.mkdir(parents=True, exist_ok=True)
    tmp: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=db_file.name + ".", suffix=".tmp", dir=str(db_file.parent)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        tmp.write_text(
            json.dumps(db, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        # mkstemp makes 0600; keep the DB world-readable so plain
        # `omni list` works without root (see load_db note).
        os.chmod(tmp, 0o644)
        os.replace(tmp, db_file)
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


@contextmanager
def _db_lock(root: Path) -> Iterator[None]:
    """Serialize package DB changes for one root across processes."""
    db_file = Path(root) / DB_REL
    lock_file = db_file.with_name(db_file.name + ".lock")
    try:
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        fh = open(lock_file, "a+")
    except OSError:
        yield
        return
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


def is_installed_omnios(package: str, root: Path = Path("/")) -> Optional[bool]:
    return package in load_db(root)


# --------------------------------------------------------------------------
# dependency resolution / install / remove
# --------------------------------------------------------------------------

_PRERELEASE_RANK = {
    "dev": 1,
    "alpha": 2,
    "beta": 3,
    "pre": 4,
    "preview": 4,
    "rc": 5,
}
_VER_TOKEN_RE = re.compile(r"~|\d+|[A-Za-z]+|[._-]")


def _split_epoch(version: str) -> Tuple[int, str]:
    m = re.match(r"^(\d+):(.*)$", version)
    if m:
        return int(m.group(1)), m.group(2)
    return 0, version


def _tokenize_version(text: str) -> List[Tuple[int, object]]:
    """Tokenize a version component into comparable (kind, value) tuples.

    Ordering kinds:
      -2: '~' (sorts before everything, including end-of-string)
      -1: pre-release tag (dev < alpha < beta < pre/preview < rc, before end)
       0: end-of-string (implicit sentinel during comparison)
       1: other alphabetic suffix (e.g. 'a' < 'b', after end-of-string)
       2: numeric segment (compared as int, after alphabetic suffixes)
    """
    tokens: List[Tuple[int, object]] = []
    raw = _VER_TOKEN_RE.findall(text)
    for idx, tok in enumerate(raw):
        if tok == "~":
            tokens.append((-2, "~"))
        elif tok in (".", "_", "-"):
            continue
        elif tok.isdigit():
            tokens.append((2, int(tok)))
        else:
            low = tok.lower()
            prev = raw[idx - 1] if idx > 0 else ""
            if low in _PRERELEASE_RANK and (prev in ("-", ".", "_", "~") or len(low) >= 2):
                tokens.append((-1, _PRERELEASE_RANK[low]))
            else:
                tokens.append((1, low))
    return tokens


def _cmp_token_lists(a: List[Tuple[int, object]], b: List[Tuple[int, object]]) -> int:
    n = max(len(a), len(b))
    for i in range(n):
        ta = a[i] if i < len(a) else (0, 0)
        tb = b[i] if i < len(b) else (0, 0)
        if ta[0] != tb[0]:
            return -1 if ta[0] < tb[0] else 1
        if ta[1] != tb[1]:
            return -1 if ta[1] < tb[1] else 1  # type: ignore[operator]
    return 0


def _cmp_versions(a_raw: object, b_raw: object) -> int:
    """Compare two OmniOS version strings (epochs, '~', pre-releases, digits)."""
    a = str(a_raw or "").strip()
    b = str(b_raw or "").strip()
    if a == b:
        return 0
    if a == "base":
        return -1
    if b == "base":
        return 1
    ea, ra = _split_epoch(a)
    eb, rb = _split_epoch(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_token_lists(_tokenize_version(ra), _tokenize_version(rb))


@functools.total_ordering
class _VersionKey:
    """Orderable wrapper around OmniOS version comparison."""

    __slots__ = ("raw",)

    def __init__(self, version: object) -> None:
        self.raw = str(version or "").strip()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _VersionKey):
            return NotImplemented
        return _cmp_versions(self.raw, other.raw) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, _VersionKey):
            return NotImplemented
        return _cmp_versions(self.raw, other.raw) < 0

    def __repr__(self) -> str:
        return f"_VersionKey({self.raw!r})"


def _ver_key(version: object) -> _VersionKey:
    """Version ordering key supporting epochs, '~', pre-releases, and digits."""
    return _VersionKey(version)


_REPO_INDEX_CACHE: Dict[tuple, Dict[str, Dict[str, object]]] = {}


def _repo_dirs_signature(dirs: List[Path]) -> tuple:
    """Cheap snapshot of repo dirs/files; changes when a .omni is added or replaced."""
    sig = []
    for d in dirs:
        try:
            st = d.stat()
        except OSError:
            continue
        files = []
        for pkg in sorted(d.glob("*.omni")):
            try:
                pst = pkg.stat()
            except OSError:
                continue
            files.append((pkg.name, pst.st_mtime_ns, pst.st_size))
        sig.append((str(d), st.st_mtime_ns, tuple(files)))
    return tuple(sig)


def _repo_package_index(root: Path, fetch_remote: bool = True,
                        refresh_remote: bool = False) -> Dict[str, Dict[str, object]]:
    """Repo package name/provides index; newest version wins per name."""
    root_key = os.path.abspath(str(root))
    dirs = repo_dirs(root, fetch_remote=fetch_remote,
                     refresh_remote=refresh_remote)
    key = (root_key, fetch_remote, _repo_dirs_signature(dirs))
    cached = _REPO_INDEX_CACHE.get(key)
    if cached is not None:
        return cached
    pkgs: Dict[str, Dict[str, object]] = {}
    for info in _iter_repo_packages(root, fetch_remote=fetch_remote,
                                    refresh_remote=refresh_remote, dirs=dirs):
        # Repos can accumulate old builds; the newest version wins so a
        # rebuilt/downgraded package is not shadowed by a stale .omni.
        pkgname = str(info["pkgname"])
        existing = pkgs.get(pkgname)
        if existing is None or _ver_key(info.get("pkgver")) >= _ver_key(existing.get("pkgver")):
            pkgs[pkgname] = info
    by_name: Dict[str, Dict[str, object]] = dict(pkgs)
    for info in pkgs.values():
        for prov in info.get("provides") or []:
            pname = _dep_base(prov)
            if pname:
                by_name.setdefault(pname, info)
    for old_key in [k for k in _REPO_INDEX_CACHE
                    if k[0] == root_key and k[1] == fetch_remote and k != key]:
        del _REPO_INDEX_CACHE[old_key]
    _REPO_INDEX_CACHE[key] = by_name
    return by_name


def _missing_hints(name: str, by_name: Dict[str, Dict[str, object]],
                   db: Dict[str, Dict[str, object]]) -> List[str]:
    """Near-match suggestions for an unresolvable dependency name."""
    hints: List[str] = []
    low = name.lower()
    installed = {_dep_base(k) for k in db}
    if name in installed or any(low == _dep_base(k).lower() for k in db):
        hints.append("already installed under a different case or provides name")
    for cand in list(by_name)[:2000]:
        if cand.lower() == low and cand != name:
            hints.append(f"repo has '{cand}' (case differs)")
            break
    if not hints:
        stems = {n for n in by_name if n.startswith(low[:5]) or low.startswith(n[:5])}
        for cand in sorted(stems)[:3]:
            hints.append(f"similar repo names: {cand}")
    for entry in db.values():
        if isinstance(entry, dict):
            for prov in entry.get("provides") or []:
                if _dep_base(prov) == name:
                    hints.append("satisfied by an installed package's provides")
                    return hints
    return hints


def resolve(names: List[str], root: Path = Path("/"), force: bool = False,
            allow_missing: bool = False,
            expected_versions: Optional[Dict[str, str]] = None,
            expected_hashes: Optional[Dict[str, str]] = None,
            deps_are_top: bool = True, allow_base: bool = False,
            break_cycles: bool = False) -> List[Dict[str, object]]:
    """Topologically ordered install plan (deps first). Raises KeyError/ValueError."""
    db = load_db(root)
    by_name: Dict[str, Dict[str, object]] = _repo_package_index(root)
    # Virtual names provided by installed packages (e.g. libstdc++ is
    # provided by the base gcc package, which is not in any repo). A
    # dependency on such a name is already satisfied and must not be
    # reported missing just because no repo package carries that name.
    installed_provides: Dict[str, str] = {}
    for _owner, _entry in db.items():
        if isinstance(_entry, dict):
            for _prov in _entry.get("provides") or []:
                _pname = _dep_base(_prov)
                if _pname and _pname not in db:
                    installed_provides.setdefault(_pname, _owner)

    plan: List[Dict[str, object]] = []
    seen: set = set()
    missing: List[Tuple[str, List[str]]] = []

    # Block 5: seen-cache must not ignore a later stricter constraint.
    # Track the strictest constraint seen per name; a repeat visit with a
    # constraint the earlier visit did not satisfy re-checks (and reports
    # missing when neither installed nor repo version satisfies it).
    strictest: Dict[str, Tuple[str, str]] = {}

    def visit(raw_name: str, chain: List[str], top: bool = False) -> None:
        name = _dep_base(raw_name)
        if not name:
            return
        _cb, _cop0, _cver0 = _parse_dep_constraint(raw_name)
        _prev_op, _prev_ver = strictest.get(name, ("", ""))
        if name in seen:
            if not (_cop0 and _cver0):
                return
            have = _ver_key(_prev_ver) if _prev_ver else None
            if have is not None and _version_satisfies(_prev_ver, _cop0, _cver0):
                return
            # Stricter constraint arrived after the loose visit: fall
            # through and re-evaluate against db/repo below.
            seen.discard(name)
        if name in BASE_PACKAGES:
            if not top:
                # Always skip base packages as dependencies (even if a repo
                # or stale cache contains a package of that name).
                seen.add(name)
                return
            if not allow_base:
                raise ValueError(
                    f"omni: refusing to install {name}: it is part of the OmniOS "
                    "base system and is not managed by omni (use --allow-base to replace it)"
                )
        info = by_name.get(name)
        _cbase, _cop, _cver = _parse_dep_constraint(raw_name)
        if name in installed_provides and name not in chain and not (
            _cop and _cver
            and not _provides_satisfies(db.get(installed_provides[name]), _cop, _cver)
        ):
            # Satisfied by an installed package's provides (e.g. the base
            # gcc package provides libstdc++). Unless the user explicitly
            # requested this virtual name on the command line, treat it as
            # satisfied; an explicit top-level request falls through to
            # the repo lookup below.
            if not top:
                seen.add(name)
                return
        if name in db and name not in chain and not (
            _cop and _cver and not _provides_satisfies(db[name], _cop, _cver)
        ):
            # Already installed: skip when no repo version exists (base
            # package like openssl/systemd, satisfied by the base system)
            # or when versions match. Base seeds use version "base", so a
            # rebuilt .omni of the same name correctly upgrades them.
            # force applies only to explicitly requested (top) packages.
            if info is None or (not (force and top)
                                and str(db[name].get("version", "")) == str(info.get("pkgver", ""))):
                seen.add(name)
                return
            installed_ver = str(db[name].get("version", ""))
            repo_ver = str(info.get("pkgver", ""))
            if not (force and top) and _ver_key(installed_ver) > _ver_key(repo_ver):
                print(
                    f"omni: refusing to downgrade {name} from {installed_ver} "
                    f"to {repo_ver}; use --force",
                    file=sys.stderr,
                )
                seen.add(name)
                return
        if info is None:
            if allow_missing:
                print(
                    f"omni: warning: skipping missing dependency: {name} "
                    f"(needed by {' -> '.join(chain)})",
                    file=sys.stderr,
                )
                seen.add(name)
                return
            missing.append((name, list(chain)))
            seen.add(name)
            return
        if _cop and _cver:
            # Record the strictest constraint for the seen-cache re-check.
            if not _prev_ver or _ver_key(_cver) > _ver_key(_prev_ver):
                strictest[name] = (_cop, _cver)
        if _cop and _cver and not _provides_satisfies(info, _cop, _cver):
            avail_ver = str(info.get("pkgver") or "")
            missing.append((f"{name}{_cop}{_cver} (repo has {avail_ver or 'unknown'})", list(chain)))
            seen.add(name)
            return
        if name in chain:
            if break_cycles:
                print(
                    f"omni: warning: dependency cycle broken at {name} "
                    f"({' -> '.join(chain + [name])})",
                    file=sys.stderr,
                )
                seen.add(name)
                return
            raise KeyError(f"omni: dependency cycle: {' -> '.join(chain + [name])}")
        for dep in info.get("depends") or []:
            visit(str(dep), chain + [name])
        seen.add(name)
        plan.append(info)

    for n in names:
        visit(n, [], top=deps_are_top)
    if missing:
        lines = ["omni: could not resolve all dependencies:"]
        for mname, mchain in missing:
            lines.append(
                f"  - {mname} (needed by {' -> '.join(mchain) or 'command line'})"
            )
            for hint in _missing_hints(mname, by_name, db):
                lines.append(f"      hint: {hint}")
        raise KeyError(chr(10).join(lines))
    if expected_versions:
        planned = {str(item.get("pkgname") or ""): str(item.get("pkgver") or "") for item in plan}
        for pkgname, want in expected_versions.items():
            want_s = str(want)
            if pkgname not in planned:
                have = str((by_name.get(pkgname) or {}).get("pkgver") or "")
                raise ValueError(
                    f"omni: planned version for {pkgname} ({want_s}) is no longer "
                    f"available to upgrade (repo has {have or 'none'}); re-run omni update"
                )
            if planned[pkgname] != want_s:
                raise ValueError(
                    f"omni: planned version for {pkgname} changed from {want_s} "
                    f"to {planned[pkgname]}; re-run omni update"
                )
    if expected_hashes:
        planned_files = {
            str(item.get("pkgname") or ""): str(item.get("file") or "")
            for item in plan
        }
        for pkgname, want_sha in expected_hashes.items():
            fpath = planned_files.get(pkgname)
            if not fpath:
                raise ValueError(
                    f"omni: planned package {pkgname} is no longer in the install plan; "
                    "re-run omni update"
                )
            actual_sha = _sha256_file(Path(fpath))
            if actual_sha != str(want_sha).lower():
                raise ValueError(
                    f"omni: planned package {pkgname} changed digest from "
                    f"{want_sha} to {actual_sha}; re-run omni update"
                )
    return plan


def _safe_scriptlet_path(root: Path, name: str) -> Optional[Path]:
    if not _PKGNAME_RE.match(name):
        return None
    return root / SCRIPTLETS_REL / f"{name}.install"


def _run_scriptlet_text(script: str, func: str, version: str, root: Path) -> int:
    if not script:
        return 0
    # A package may define only some scriptlet functions (for example,
    # post_install but no pre_install). Missing functions are a no-op.
    script = script + (
        f"\nif type {func} >/dev/null 2>&1; then\n"
        f"    {func} {shlex.quote(str(version))}\n"
        "fi\n"
    )
    use_chroot = root != Path("/")
    if use_chroot:
        if shutil.which("chroot") is None:
            raise RuntimeError(
                f"omni: chroot is required to run scriptlets into {root}; "
                "refusing to run the scriptlet on the host"
            )
        # The script must live inside the target root to be visible after
        # chroot; a host /tmp path would silently fail to open. Use an
        # exclusive temp file so a shared /tmp symlink cannot hijack it.
        tmp_dir = root / "tmp"
        try:
            tmp_dir.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix="omni-scriptlet-", suffix=".sh", dir=str(tmp_dir))
            with os.fdopen(fd, "w", encoding="utf-8") as tf:
                tf.write(script)
            path = Path(name)
        except OSError as e:
            raise RuntimeError(f"omni: cannot write scriptlet inside {root}: {e}") from e
        chroot_path = "/tmp/" + path.name
    else:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as tf:
            tf.write(script)
            path = Path(tf.name)
        chroot_path = str(path)
    try:
        # Scriptlets run chrooted into the target root so Calamares can
        # install into /target from the live environment.
        if use_chroot:
            proc = subprocess.run(
                ["chroot", str(root), "/bin/sh", chroot_path], check=False,
                capture_output=True, text=True, timeout=300,
            )
        else:
            env = dict(os.environ)
            proc = subprocess.run(
                ["/bin/sh", str(path)], check=False, env=env,
                capture_output=True, text=True, timeout=300,
            )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            msg = f"omni: warning: {func} scriptlet exited with status {proc.returncode}"
            if detail:
                msg += f": {detail.splitlines()[-1]}"
            print(msg, file=sys.stderr)
        return proc.returncode
    except (OSError, subprocess.SubprocessError) as e:
        print(f"omni: warning: {func} scriptlet could not run: {e}", file=sys.stderr)
        return 1
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def _read_install_script(tar: tarfile.TarFile) -> Optional[str]:
    member = next((m for m in tar.getmembers() if _norm(m.name) == ".INSTALL"), None)
    if member is None:
        return None
    f = tar.extractfile(member)
    if f is None:
        return None
    return f.read().decode("utf-8", "replace")


def _run_scriptlet(tar: tarfile.TarFile, func: str, version: str, root: Path) -> None:
    script = _read_install_script(tar)
    if script is not None:
        _run_scriptlet_text(script, func, version, root)


def _safe_members(tf: tarfile.TarFile, root: Path) -> List[tarfile.TarInfo]:
    out = []
    root_resolved = root.resolve()
    raw_members = tf.getmembers()
    symlink_paths: set = set()
    member_names: set = set()
    for m in raw_members:
        name = posixpath.normpath(_norm(m.name))
        if name:
            member_names.add(name)
        if name and m.issym():
            symlink_paths.add(name)
    for m in raw_members:
        name = _norm(m.name)
        if not name:
            continue
        norm_name = posixpath.normpath(name)
        if norm_name == "." and m.isdir():
            continue
        if norm_name in ("..", ".") or norm_name.startswith("../") or norm_name.startswith("/"):
            raise ValueError(f"omni: refusing unsafe path in package: {m.name}")
        # Prevent intra-package symlink parent escape: member 1 = symlink
        # usr/foo -> /etc, member 2 = regular file usr/foo/bar.
        cur = posixpath.dirname(norm_name)
        while cur and cur != ".":
            if cur in symlink_paths:
                raise ValueError(
                    f"omni: refusing package path traversing intra-package symlink {cur}: {m.name}"
                )
            nxt = posixpath.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        dest = root_resolved / norm_name
        if root_resolved not in dest.resolve().parents and dest.resolve() != root_resolved:
            raise ValueError(f"omni: refusing unsafe path in package: {m.name}")
        if m.issym():
            target = m.linkname
            if os.path.isabs(target):
                # absolute symlink target is fine inside the rootfs view
                pass
            elif root_resolved not in (dest.parent / target).resolve().parents:
                raise ValueError(f"omni: refusing escaping symlink in package: {m.name}")
        elif m.islnk():
            raw_target = _norm(m.linkname)
            target = posixpath.normpath(raw_target)
            if (
                not target
                or target in (".", "..")
                or target.startswith(("../", "/"))
                or os.path.isabs(raw_target)
                or ".." in target.split("/")
                or target not in member_names
            ):
                raise ValueError(
                    f"omni: refusing unsafe hardlink in package: {m.name} -> {m.linkname}"
                )
            target_dest = root_resolved / target
            if root_resolved not in target_dest.resolve().parents:
                raise ValueError(
                    f"omni: refusing escaping hardlink in package: {m.name} -> {m.linkname}"
                )
        out.append(m)
    return out


def build_omnios_package(
    staging: Path,
    out_dir: Path,
    *,
    name: str,
    version: str,
    arch: str = "x86_64",
    description: str = "",
    depends: Iterable[str] = (),
    provides: Iterable[str] = (),
    install_script: Optional[str] = None,
    compress_level: int = 3,
    converted_by: str = "",
) -> str:
    """Pack a staging tree into an OmniOS `.omni` package.

    Writes `.PKGINFO` (and `.INSTALL` when scriptlets are given) beside
    the payload, matching packages built by OmniOS's `pack_omni`.
    """
    if not name or not version:
        raise ValueError("OmniOS package needs a name and version")
    name = str(name).strip()
    version = str(version).strip()
    arch = str(arch or "").strip()
    if not _PKGNAME_RE.match(name):
        raise ValueError(f"Invalid OmniOS package name: {name!r}")
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in version):
        raise ValueError(f"Invalid OmniOS package version: {version!r}")
    if not arch:
        raise ValueError("OmniOS package needs an architecture")
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in arch):
        raise ValueError(f"Invalid OmniOS package architecture: {arch!r}")
    clean_deps: List[str] = []
    for dep in depends:
        text = str(dep).strip()
        if not text or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in text):
            raise ValueError(f"Invalid OmniOS dependency: {dep!r}")
        clean_deps.append(text)
    clean_provides: List[str] = []
    for prov in provides:
        text = str(prov).strip()
        if not text or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in text):
            raise ValueError(f"Invalid OmniOS provides entry: {prov!r}")
        clean_provides.append(text)
    if not shutil.which("zstd"):
        raise RuntimeError("zstd is required to build OmniOS .omni packages")
    try:
        level = int(compress_level)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid zstd compression level: {compress_level!r}")
    if level < 1 or level > 19:
        raise ValueError(f"zstd compression level must be 1..19: {compress_level!r}")
    staging = Path(staging)
    out_dir = Path(out_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_desc = "".join(
        ch if ord(ch) >= 32 and ord(ch) != 127 else " "
        for ch in " ".join(str(description or "").splitlines())
    ).strip()
    info_lines = [
        f"pkgname={name}",
        f"pkgver={version}",
        f"arch={arch}",
        f"description={safe_desc}",
    ]
    info_lines.extend(f"depends={dep}" for dep in clean_deps)
    info_lines.extend(f"provides={prov}" for prov in clean_provides)
    if converted_by:
        # Stamp foreign conversions with the converter version so cached
        # conversions built by an older OmniPM are re-converted instead of
        # silently reinstalled (stale sgml-base .INSTALL broke Steam).
        info_lines.append(f"convertedby={converted_by}")
    (staging / ".PKGINFO").write_text("\n".join(info_lines) + "\n", encoding="utf-8")
    if install_script is not None:
        (staging / ".INSTALL").write_text(install_script, encoding="utf-8")
        os.chmod(staging / ".INSTALL", 0o644)
    safe_name = name.replace("/", "_")
    safe_ver = version.replace("/", "_").replace(":", "_")
    out_path = out_dir / f"{safe_name}-{safe_ver}.omni"
    tmp_tar = None
    try:
        tmp = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
        tmp.close()
        tmp_tar = Path(tmp.name)
        with tarfile.open(tmp_tar, "w", format=tarfile.PAX_FORMAT) as tf:
            _add_tree(tf, staging)
        try:
            subprocess.run(
                ["zstd", f"-{level}", "-T0", "-q", "-f", "-o", str(out_path), str(tmp_tar)],
                check=True, timeout=300,
            )
        except subprocess.TimeoutExpired as e:
            raise RuntimeError("zstd timed out while building the OmniOS package") from e
        except (OSError, subprocess.SubprocessError) as e:
            raise RuntimeError(f"zstd failed while building the OmniOS package: {e}") from e
    finally:
        if tmp_tar is not None:
            try:
                tmp_tar.unlink()
            except OSError:
                pass
    return str(out_path)


def _add_tree(tf: tarfile.TarFile, staging: Path) -> None:
    def add_entries(dirpath: Path, prefix: str) -> None:
        for entry in sorted(os.scandir(dirpath), key=lambda e: e.name):
            arc = f"{prefix}/{entry.name}" if prefix else entry.name
            tf.add(entry.path, arcname=arc, recursive=False)
            if entry.is_dir(follow_symlinks=False):
                add_entries(Path(entry.path), arc)

    add_entries(staging, "")


_ARCH_ALIASES = {
    "amd64": "x86_64",
    "arm64": "aarch64",
    "i386": "i686",
    "x86": "i686",
}

_X86_64_LEVEL_FLAGS = {
    2: {"cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"},
    # Linux /proc/cpuinfo exposes x86-64-v3's LZCNT requirement as "abm".
    3: {"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe"},
    4: {"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"},
}


def _x86_64_microarch_level(arch: str) -> Optional[int]:
    if arch == "x86_64":
        return 1
    for lvl in (2, 3, 4):
        if arch == f"x86_64_v{lvl}":
            return lvl
    return None


def _host_x86_64_level() -> int:
    """Return the highest x86_64 micro-arch level supported by the running CPU."""
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 1
    flags: set[str] = set()
    for line in cpuinfo.splitlines():
        if line.startswith("flags"):
            _, _, rhs = line.partition(":")
            flags = set(rhs.split())
            break
    level = 1
    for lvl in (2, 3, 4):
        req = _X86_64_LEVEL_FLAGS[lvl]
        if req.issubset(flags):
            level = lvl
        else:
            break
    return level


def _target_arch(root: Path) -> Optional[str]:
    """Return the architecture of the host root or of a target declaring /etc/omni/arch."""
    if root.resolve() == Path("/").resolve():
        return platform.machine().lower()
    arch_file = root / "etc/omni/arch"
    if arch_file.is_file():
        for line in arch_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            text = line.strip()
            if text and not text.startswith("#"):
                return text.lower()
    return None


def _arch_matches(pkg_arch: object, target_arch: Optional[str]) -> bool:
    """Return True when ``pkg_arch`` can install on ``target_arch``."""
    pkg = str(pkg_arch or "").strip().lower()
    if pkg in ("any", "all", "noarch"):
        return True
    if not pkg or not target_arch:
        return False
    have = target_arch.strip().lower()
    return _ARCH_ALIASES.get(pkg, pkg) == _ARCH_ALIASES.get(have, have)


def _check_pkg_arch(info: Dict[str, object], root: Path) -> None:
    """Refuse an architecture mismatch on the host root or a target declaring /etc/omni/arch."""
    is_host_root = root.resolve() == Path("/").resolve()
    have_raw = _target_arch(root)
    if not have_raw:
        return
    pkg_arch = str(info.get("arch") or "").strip().lower()
    if not pkg_arch:
        raise ValueError("omni: package metadata is missing arch")
    if _arch_matches(pkg_arch, have_raw):
        return
    want = _ARCH_ALIASES.get(pkg_arch, pkg_arch)
    have = _ARCH_ALIASES.get(have_raw.strip().lower(), have_raw.strip().lower())
    want_lvl = _x86_64_microarch_level(want)
    have_lvl = _x86_64_microarch_level(have)
    if want_lvl is not None and have_lvl is not None:
        supported = _host_x86_64_level() if is_host_root else have_lvl
        if want_lvl <= supported:
            return
        raise ValueError(
            f"omni: package architecture {pkg_arch} requires x86_64_v{want_lvl} CPU support "
            f"(target supports x86_64_v{supported})"
        )
    raise ValueError(
        f"omni: package architecture {pkg_arch} does not match target architecture {have_raw}"
    )


def _plan_entry_base_rights(info: Dict[str, object], allow_base: bool) -> bool:
    """Per-package base rights: explicit grant, or the signed-repo ``base``
    mark (``signed_base``) propagated from the verified index/manifest."""
    if allow_base:
        return True
    return info.get("signed_base") is True


def _refuse_base_packages(plan: List[Dict[str, object]],
                          allow_base: bool = False) -> None:
    """Refuse packages that are (or claim to provide) an OmniOS base package.

    Base rights are per-package: a package may install a BASE_PACKAGES name
    only via the explicit allow_base grant or when the verified repo marks
    it ``signed_base`` — the old blanket grant let any signed package do so.
    """
    for info in plan:
        name = _dep_base(info.get("pkgname"))
        if name in BASE_PACKAGES:
            if _plan_entry_base_rights(info, allow_base):
                continue
            raise ValueError(
                f"omni: refusing to install {name}: it is part of the OmniOS "
                "base system and is not managed by omni"
            )
        for prov in info.get("provides") or []:
            pname = _dep_base(prov)
            if pname in BASE_PACKAGES:
                raise ValueError(
                    f"omni: refusing to install {name}: it provides OmniOS "
                    f"base system package {pname}, which is not managed by omni"
                )


def _is_conffile(rel: str) -> bool:
    """Return True when a payload path is an /etc configuration file."""
    return _norm(rel).startswith("etc/")


def _materialize_plan(plan: List[Dict[str, object]], root: Path) -> int:
    """Download metadata-only (lazy) plan entries before installing them."""
    groups: Dict[str, List[Tuple[str, Path, Optional[str], Dict[str, str]]]] = {}
    for info in plan:
        if not info.get("lazy"):
            continue
        pkg = Path(str(info.get("file") or ""))
        if pkg.is_file():
            # Already-present lazy payload: verify the strong digest
            # against the signed index before trusting it. A substituted
            # same-name/version file must trigger a re-download (or fail),
            # never install.
            want = str(info.get("sha256") or "").lower()
            if want:
                try:
                    actual = _sha256_file(pkg)
                except OSError as e:
                    print(f"omni: cannot verify cached package {pkg.name}: {e}")
                    return 1
                if actual != want:
                    url = str(info.get("repo_url") or "").rstrip("/")
                    if not url:
                        print(f"omni: cached package {pkg.name} failed SHA256 check and no repo URL to refetch it")
                        return 1
                    try:
                        pkg.unlink()
                    except OSError:
                        pass
                    groups.setdefault(url, []).append(
                        (pkg.name, pkg, want, {"User-Agent": "OmniPM"})
                    )
            continue
        url = str(info.get("repo_url") or "").rstrip("/")
        sha = str(info.get("sha256") or "")
        if not url or not sha:
            print(f"omni: cannot fetch {pkg.name}: repo URL or SHA256 is missing")
            return 1
        try:
            pkg.parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print(f"omni: cannot prepare the repo cache for {pkg.name}: {e}")
            return 1
        groups.setdefault(url, []).append(
            (pkg.name, pkg, sha, {"User-Agent": "OmniPM"})
        )
    for url, items in groups.items():
        failures = _download_packages(url, items)
        if failures:
            print(f"omni: could not download {failures[0][0]}: {failures[0][1]}")
            return 1
        for name, dest, _sha, _headers in items:
            if not dest.is_file():
                print(f"omni: downloading {name} did not produce {dest}")
                return 1
    # The signed index metadata must describe the real package metadata.
    for info in plan:
        if not info.get("lazy"):
            continue
        pkg = Path(str(info.get("file") or ""))
        actual = read_pkginfo(pkg)
        if not actual or not actual.get("pkgname"):
            print(f"omni: downloaded package {pkg.name} has no readable .PKGINFO")
            return 1
        if _dep_base(actual.get("pkgname")) != _dep_base(info.get("pkgname")):
            print(
                f"omni: downloaded package {pkg.name} name mismatch: "
                f"index says {info.get('pkgname')}, package says {actual.get('pkgname')}"
            )
            return 1
        if str(actual.get("pkgver") or "") != str(info.get("pkgver") or ""):
            print(
                f"omni: downloaded package {pkg.name} version mismatch: "
                f"index says {info.get('pkgver')}, package says {actual.get('pkgver')}"
            )
            return 1
    return 0


def _confirm_overwrite(prompt: str) -> bool:
    """Ask on a tty whether to overwrite; False when non-interactive."""
    if not sys.stdin.isatty():
        return False
    try:
        ans = input(f"{prompt} " + chr(10) + "Overwrite? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


def _is_base_owned_file(db: Dict[str, Dict[str, object]], rel: str) -> bool:
    """True when rel is tracked by a base-seed DB entry (or unowned but
    present under a base path on an installed OmniOS system)."""
    for entry in db.values():
        if isinstance(entry, dict) and entry.get("base"):
            if rel in {_norm(str(f)) for f in (entry.get("files") or [])}:
                return True
    return False


def _execute_plan(plan: List[Dict[str, object]], root: Path, force: bool = False,
                  allow_replace: bool = False, allow_base: bool = False) -> int:
    _refuse_base_packages(plan, allow_base=allow_base)
    if _materialize_plan(plan, root) != 0:
        return 1
    db = load_db(root)
    for info in plan:
        _check_pkg_arch(info, root)
    file_owners: Dict[str, List[str]] = {}

    def add_owner(owner: str, files: Iterable[object]) -> None:
        for rel in files or []:
            key = _norm(str(rel))
            owners = file_owners.setdefault(key, [])
            if owner not in owners:
                owners.append(owner)

    def drop_owner(owner: str) -> None:
        for owners in file_owners.values():
            if owner in owners:
                owners.remove(owner)

    def take_over(rel: str, other: str) -> None:
        """Drop a replaced file from the previous owner's DB entry."""
        entry = db.get(other)
        if isinstance(entry, dict):
            entry["files"] = [
                f for f in entry.get("files") or []
                if _norm(str(f)) != rel
            ]
            hashes = entry.get("file_hashes")
            if isinstance(hashes, dict):
                for key in [k for k in hashes if _norm(str(k)) == rel]:
                    hashes.pop(key, None)
        owners = file_owners.get(rel)
        if owners is not None and other in owners:
            owners.remove(other)

    for owner, entry in db.items():
        if isinstance(entry, dict):
            add_owner(owner, entry.get("files") or [])

    completed_plans: List[str] = []
    for info in plan:
        pkg = Path(str(info["file"]))
        name = str(info["pkgname"])
        version = str(info.get("pkgver", ""))
        # A base-system package replaces files that the base seed did not track.
        # Rights are per-package (Block 2): the blanket flags remain as the
        # *caller's* grant, but a base name also needs its own signed mark
        # unless the caller explicitly granted allow_base.
        _base_rights = _plan_entry_base_rights(info, allow_base)
        replacing_base = bool(_base_rights and _dep_base(name) in BASE_PACKAGES)
        may_replace = bool(force or allow_replace or replacing_base)
        upgrading = name in db
        old_entry = db.get(name)
        old_files = {
            _norm(str(rel))
            for rel in (old_entry.get("files") or [])
        } if isinstance(old_entry, dict) else set()
        old_file_hashes: Dict[str, str] = (
            {str(k): str(v) for k, v in (old_entry.get("file_hashes") or {}).items()}
            if isinstance(old_entry, dict) and isinstance(old_entry.get("file_hashes"), dict)
            else {}
        )
        backup_dir = Path(tempfile.mkdtemp(prefix="omni-rollback-"))
        backups: Dict[str, tuple] = {}
        created_dirs: List[Path] = []

        root_resolved = root.resolve()

        def ensure_parent(dest: Path) -> None:
            # Refuse a parent that resolves outside the root through a symlink
            # BEFORE creating any directories there.
            parent_resolved = dest.parent.resolve()
            if (
                parent_resolved != root_resolved
                and root_resolved not in parent_resolved.parents
            ):
                raise ValueError(
                    f"omni: refusing path that escapes root: /{dest}"
                )
            missing: List[Path] = []
            cur = dest.parent
            while cur != root and not cur.exists():
                missing.append(cur)
                cur = cur.parent
            dest.parent.mkdir(parents=True, exist_ok=True)
            created_dirs.extend(reversed(missing))

        def backup_dest(rel: str, dest: Path) -> None:
            if rel in backups:
                return
            if dest.is_symlink():
                backups[rel] = ("symlink", os.readlink(dest))
            elif dest.is_dir():
                raise ValueError(
                    f"omni: refusing to overwrite directory: {rel} "
                    f"(package {name} would replace it)"
                )
            elif dest.exists():
                bpath = backup_dir / rel
                bpath.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dest, bpath, follow_symlinks=False)
                backups[rel] = ("file", bpath)
            else:
                backups[rel] = ("absent", None)

        def rollback() -> None:
            for rel, (kind, value) in backups.items():
                dest = root / rel
                try:
                    dest.unlink(missing_ok=True)
                    if kind == "symlink":
                        os.symlink(value, dest)
                    elif kind == "file":
                        shutil.copy2(value, dest, follow_symlinks=False)
                except OSError:
                    pass
            for d in reversed(created_dirs):
                try:
                    d.rmdir()
                except OSError:
                    pass

        try:
            with _tar_open(pkg) as tf:
                # Validate archive paths and check all file conflicts BEFORE
                # running pre_install/pre_upgrade so a refused install never
                # executes package scriptlets.
                members = [m for m in _safe_members(tf, root)
                           if _norm(m.name) not in (".PKGINFO", ".INSTALL")]
                for m in members:
                    if m.isdir():
                        continue
                    rel = _canon_rel(m.name)
                    if _is_protected_path(rel, name):
                        raise ValueError(
                            f"omni: refusing to install {name}: it would "
                            f"overwrite protected path /{rel} "
                            f"(signing keys / omni state are managed only by omni)"
                        )
                    # Symlinked-parent canonical check: resolve parents
                    # planted by earlier packages and re-run the protected
                    # check on the path that will actually be written.
                    real_rel = _dest_rel_inside_root(root, rel)
                    if _is_protected_path(real_rel, name):
                        raise ValueError(
                            f"omni: refusing to install {name}: path /{rel} "
                            f"resolves through a symlink to protected path /{real_rel}"
                        )
                    conflicting_owners = [
                        o for o in file_owners.get(rel, []) if o != name
                    ]
                    conflicting_owners = [
                        o for o in conflicting_owners
                        if not (isinstance(db.get(o), dict) and db.get(o, {}).get("base"))
                    ]
                    if conflicting_owners:
                        if not may_replace and not _confirm_overwrite(
                            f"omni: {name} wants to overwrite /{rel} owned by "
                            f"{', '.join(conflicting_owners)}"
                        ):
                            raise ValueError(
                                f"omni: refusing to overwrite {rel} owned by "
                                f"{conflicting_owners[0]} (use --force to override)"
                            )
                        if not may_replace:
                            may_replace = True
                        for other in conflicting_owners:
                            print(
                                f"omni: warning: replacing /{rel} owned by {other} "
                                f"with {name}-{version}",
                                file=sys.stderr,
                            )
                            take_over(rel, other)
                    dest = root / rel
                    if dest.is_dir() and not dest.is_symlink():
                        raise ValueError(
                            f"omni: refusing to overwrite directory: {rel} "
                            f"(package {name} would replace it)"
                        )
                    if (
                        (dest.is_symlink() or dest.exists())
                        and rel not in old_files
                        and not may_replace
                    ):
                        # Files owned by the base seed (or merely present
                        # from the base system) are normal on OmniOS:
                        # warn and replace instead of demanding --force.
                        owner_of_rel = file_owners.get(rel) or []
                        if owner_of_rel or _is_base_owned_file(db, rel):
                            print(
                                f"omni: warning: replacing existing file /{rel} "
                                f"with {name}-{version}",
                                file=sys.stderr,
                            )
                        elif _confirm_overwrite(
                            f"omni: {name} wants to overwrite unowned file /{rel} "
                            f"(not in any package database)"
                        ):
                            print(
                                f"omni: warning: replacing existing file /{rel} "
                                f"with {name}-{version}",
                                file=sys.stderr,
                            )
                        else:
                            raise ValueError(
                                f"omni: refusing to overwrite unowned existing file {rel} "
                                "(use --force to override, or remove/rename it first)"
                            )
                    if (
                        (dest.is_symlink() or dest.exists())
                        and rel not in old_files
                        and may_replace
                        and not force
                    ):
                        print(
                            f"omni: warning: replacing existing file /{rel} "
                            f"with {name}-{version}",
                            file=sys.stderr,
                        )
                install_script = _read_install_script(tf)
                pre_func = "pre_upgrade" if upgrading else "pre_install"
                post_func = "post_upgrade" if upgrading else "post_install"
                if install_script is not None:
                    pre_rc = _run_scriptlet_text(
                        install_script, pre_func, version, root,
                    )
                    if pre_rc not in (None, 0):
                        raise RuntimeError(
                            f"omni: {name}: {pre_func} scriptlet failed; install aborted"
                        )
                installed_files = []
                new_file_hashes: Dict[str, str] = {}
                conffile_notices: List[str] = []
                by_name = {posixpath.normpath(_norm(x.name)): x for x in members}
                for m in members:
                    rel = posixpath.normpath(_norm(m.name))
                    if m.isdir():
                        target_dir = root / rel
                        ensure_parent(target_dir / "x")
                        target_dir.mkdir(parents=True, exist_ok=True)
                        continue
                    dest = root / rel
                    ensure_parent(dest)
                    # Re-run protected checks on the resolved destination:
                    # an earlier member of this (or a prior) package may
                    # have planted a symlinked parent.
                    real_rel = _dest_rel_inside_root(root, rel)
                    if _is_protected_path(real_rel, name):
                        raise ValueError(
                            f"omni: refusing to write {name}: /{rel} resolves "
                            f"through a symlink to protected path /{real_rel}"
                        )
                    parent_resolved = dest.parent.resolve()
                    root_resolved = root.resolve()
                    if parent_resolved != root_resolved and root_resolved not in parent_resolved.parents:
                        raise ValueError(f"omni: refusing escaping parent path during extract: {rel}")
                    if m.issym():
                        backup_dest(rel, dest)
                        dest.unlink(missing_ok=True)
                        os.symlink(m.linkname, dest)
                        installed_files.append(rel)
                        continue
                    if m.islnk():
                        backup_dest(rel, dest)
                        dest.unlink(missing_ok=True)
                        # Hardlink: copy the target member's content (meson
                        # installs duplicate files as hardlinks whose linkname
                        # tarfile cannot always resolve, e.g. via symlinked dirs).
                        tname = posixpath.normpath(_norm(m.linkname))
                        target = by_name.get(tname)
                        tsrc = tf.extractfile(target) if target is not None else None
                        if tsrc is None:
                            raise ValueError(
                                f"omni: refusing unresolved hardlink in package: "
                                f"{m.name} -> {m.linkname}"
                            )
                        h = hashlib.sha256()
                        with open(dest, "wb") as out:
                            while True:
                                chunk = tsrc.read(1024 * 1024)
                                if not chunk:
                                    break
                                h.update(chunk)
                                out.write(chunk)
                        new_file_hashes[rel] = h.hexdigest()
                        _apply_installed_mode(dest, rel, target.mode or m.mode)
                        installed_files.append(rel)
                        continue
                    src = tf.extractfile(m)
                    if src is None:
                        continue
                    # Preserve user-modified /etc configuration files on upgrade.
                    if (
                        upgrading
                        and _is_conffile(rel)
                        and rel in old_files
                        and dest.is_file()
                        and not dest.is_symlink()
                    ):
                        old_pkg_sha = old_file_hashes.get(rel)
                        try:
                            on_disk_sha = _sha256_file(dest)
                        except OSError:
                            on_disk_sha = None
                        if old_pkg_sha and on_disk_sha and on_disk_sha != old_pkg_sha:
                            new_bytes = src.read()
                            new_sha = hashlib.sha256(new_bytes).hexdigest()
                            new_file_hashes[rel] = new_sha
                            if new_sha != on_disk_sha:
                                new_rel = f"{rel}.omni-new"
                                new_path = root / new_rel
                                backup_dest(new_rel, new_path)
                                new_path.write_bytes(new_bytes)
                                _apply_installed_mode(new_path, new_rel, m.mode)
                                conffile_notices.append(
                                    f"omni: kept modified config /{rel}; "
                                    f"saved package version as /{new_rel}"
                                )
                            else:
                                conffile_notices.append(
                                    f"omni: config /{rel} already matches new package version"
                                )
                            installed_files.append(rel)
                            continue
                    backup_dest(rel, dest)
                    dest.unlink(missing_ok=True)
                    h = hashlib.sha256()
                    with open(dest, "wb") as out:
                        while True:
                            chunk = src.read(1024 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                            out.write(chunk)
                    new_file_hashes[rel] = h.hexdigest()
                    _apply_installed_mode(dest, rel, m.mode)
                    installed_files.append(rel)
                # Verify every extracted file landed at its destination before
                # recording the package in the database.
                for rel in installed_files:
                    dest = root / rel
                    if not os.path.lexists(dest):
                        raise ValueError(
                            f"omni: install check failed: /{rel} was not created"
                        )
                if upgrading:
                    # Prune files the old version owned that the new one no
                    # longer ships BEFORE the post scriptlet runs: a stale
                    # copy in an earlier-searched libdir (e.g.
                    # /usr/lib64/libfontconfig.so.1 after a move to
                    # /usr/lib) would otherwise shadow the new library and
                    # break the scriptlet. Conffiles keep their existing
                    # handling below; every prune is backed up so a failing
                    # scriptlet still rolls back cleanly.
                    _new_set = set(installed_files)
                    for _old_rel in sorted(old_files - _new_set):
                        if _is_conffile(_old_rel):
                            continue
                        _target = _safe_remove_target(root.resolve(), _old_rel)
                        if _target is None or _is_protected_path(_old_rel, name):
                            continue
                        # Never prune a path another package now owns.
                        _owners = file_owners.get(_old_rel)
                        if _owners and any(o != name for o in _owners):
                            continue
                        if os.path.lexists(_target):
                            backup_dest(_old_rel, _target)
                            try:
                                _target.unlink()
                            except OSError:
                                pass
                    _refresh_ldcache(root)
                if install_script is not None:
                    post_rc = _run_scriptlet_text(
                        install_script, post_func, version, root,
                    )
                    if post_rc not in (None, 0):
                        raise RuntimeError(
                            f"omni: {name}: {post_func} scriptlet failed; install rolled back"
                        )
            if upgrading:
                new_set = set(installed_files)
                for old_rel in sorted(old_files - new_set):
                    if not _is_conffile(old_rel):
                        continue
                    old_pkg_sha = old_file_hashes.get(old_rel)
                    old_dest = root / old_rel
                    if (
                        old_pkg_sha
                        and old_dest.is_file()
                        and not old_dest.is_symlink()
                    ):
                        try:
                            if _sha256_file(old_dest) != old_pkg_sha:
                                conffile_notices.append(
                                    f"omni: kept removed-upstream modified config /{old_rel}"
                                )
                        except OSError:
                            pass
            scriptlet_path = _safe_scriptlet_path(root, name)
            if scriptlet_path is not None:
                if install_script is not None:
                    scriptlet_path.parent.mkdir(parents=True, exist_ok=True)
                    scriptlet_path.write_text(install_script, encoding="utf-8")
                    os.chmod(scriptlet_path, 0o644)
                else:
                    scriptlet_path.unlink(missing_ok=True)
            drop_owner(name)
            if isinstance(old_entry, dict):
                for rel in old_entry.get("files") or []:
                    key = _norm(str(rel))
                    owners = file_owners.get(key)
                    if owners is not None and not any(o != name for o in owners):
                        file_owners.pop(key, None)
            add_owner(name, installed_files)
            db[name] = {
                "version": version,
                "depends": info.get("depends", []),
                "provides": info.get("provides", []),
                "files": installed_files,
                "file_hashes": new_file_hashes,
                "repo": info.get("repo"),
                "sha256": str(info.get("sha256") or ""),
            }
            save_db(root, db)
            for notice in conffile_notices:
                print(notice)
            print(f"omni: installed {name} {version}")
            completed_plans.append(name)
        except Exception:
            rollback()
            if completed_plans:
                print(
                    "omni: note: these packages were installed before the failure "
                    f"and remain in place: {', '.join(completed_plans)} "
                    "(remove with `omni remove <name>` if unwanted)",
                    file=sys.stderr,
                )
            raise
        finally:
            shutil.rmtree(backup_dir, ignore_errors=True)
    _refresh_ldcache(root)
    return 0


def _refresh_ldcache(root: Path) -> None:
    """Refresh the dynamic-linker cache for *root* (best-effort).

    Used after each package is extracted (not just at the end of a plan)
    so a package that moved its library directory (e.g. /usr/lib64 ->
    /usr/lib) has its new libraries visible to its own post scriptlet.
    """
    root = Path(root)
    if root.resolve() == Path("/").resolve():
        ldconfig_bin = _find_ldconfig()
        if ldconfig_bin:
            try:
                subprocess.run([ldconfig_bin], capture_output=True, timeout=60, check=False)
            except (OSError, subprocess.SubprocessError):
                pass
    elif shutil.which("chroot"):
        for cand in ("/sbin/ldconfig", "/usr/sbin/ldconfig"):
            if (root / cand.lstrip("/")).exists():
                try:
                    subprocess.run(
                        ["chroot", str(root), cand], capture_output=True,
                        timeout=60, check=False,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass
                break


def _find_ldconfig() -> Optional[str]:
    """Locate ldconfig even when /sbin is not on PATH (normal user PATH)."""
    found = shutil.which("ldconfig")
    if found:
        return found
    for cand in ("/sbin/ldconfig", "/usr/sbin/ldconfig"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def install_packages(names: List[str], root: Path = Path("/"), dry_run: bool = False,
                     force: bool = False,
                     expected_versions: Optional[Dict[str, str]] = None,
                     expected_hashes: Optional[Dict[str, str]] = None,
                     allow_replace: bool = False, allow_base: bool = False) -> int:
    """Resolve and install packages. Returns a process-style exit code."""
    root = Path(root)
    try:
        plan = resolve(
            names, root, force=force,
            expected_versions=expected_versions,
            expected_hashes=expected_hashes,
            allow_base=allow_base,
        )
    except KeyError as e:
        # Real-world dependency cycles (krb5 <-> keyutils, glycin <->
        # librsvg via gdk-pixbuf2) are normal in Arch-derived repos. Break
        # them automatically with a warning: the packages only need each
        # other's files present at runtime, not at install time.
        if "dependency cycle" in str(e):
            try:
                plan = resolve(
                    names, root, force=force,
                    expected_versions=expected_versions,
                    expected_hashes=expected_hashes,
                    allow_base=allow_base,
                    break_cycles=True,
                )
            except KeyError as e2:
                print(str(e2))
                return 1
        else:
            print(str(e))
            unreadable = unreadable_repo_packages(root)
            if unreadable:
                print(
                    f"omni: warning: {unreadable} package file(s) in the OmniOS repos "
                    "could not be read (if they are owned by root with mode 0600, run: sudo chmod 0644 <repo>/*.omni; zstd is also required)",
                    file=sys.stderr,
                )
            return 1
    if not plan:
        print("omni: nothing to do (all requested packages already installed)")
        return 0
    _refuse_base_packages(plan, allow_base=allow_base)
    print("omni: will install: " + " ".join(f"{p['pkgname']}-{p.get('pkgver','')}" for p in plan))
    if dry_run:
        return 0
    with _db_lock(root):
        return _execute_plan(plan, root, force=force, allow_replace=allow_replace,
                             allow_base=allow_base)


def install_local_package(pkg_path: Path, root: Path = Path("/"), dry_run: bool = False,
                          force: bool = False, allow_missing_deps: bool = False,
                          allow_replace: bool = False, allow_base: bool = False,
                          only_local_deps: bool = False,
                          expected_sha256: str = "") -> int:
    """Install an explicit `.omni` file plus its repo dependencies.

    ``only_local_deps`` confines dependencies to what is already installed
    (or a base package): nothing is resolved or fetched from repos. Used by
    generation upgrades, whose signed manifest is the only allowed source.
    ``expected_sha256`` additionally verifies the file hash and records it
    in the package DB (same-version rebuild detection).
    """
    root = Path(root)
    pkg_path = Path(pkg_path)
    if expected_sha256:
        try:
            if _sha256_file(pkg_path) != expected_sha256.lower():
                print(f"omni: SHA256 mismatch for {pkg_path.name}")
                return 1
        except OSError as e:
            print(f"omni: cannot hash {pkg_path}: {e}")
            return 1
    info = read_pkginfo(pkg_path)
    name = str((info or {}).get("pkgname") or "")
    if not info or not name:
        print(f"omni: not a valid OmniOS package (missing .PKGINFO): {pkg_path}")
        return 1
    version = str(info.get("pkgver", ""))
    db = load_db(root)
    if name in db and not force:
        installed_version = str(db[name].get("version", ""))
        if installed_version == version:
            print("omni: nothing to do (all requested packages already installed)")
            return 0
        if _ver_key(version) < _ver_key(installed_version):
            print(
                f"omni: refusing to downgrade {name} from {installed_version} "
                f"to {version}; use --force"
            )
            return 1
    # Keep version constraints (Block 5): resolve() honors foo>=99;
    # install_local_package previously stripped them to bare names so
    # foo-1 escaped a foo>=99 requirement in generation mode.
    deps: List[str] = []
    for dep in info.get("depends") or []:
        text = str(dep or "").strip()
        if text and text not in deps and _dep_base(text):
            deps.append(text)
    if only_local_deps and deps:
        # Generation-upgrade mode: every dependency must already be
        # installed (or be a base package) by the time this package applies;
        # deps are applied earlier in manifest topo order. Block 5:
        # version constraints are honored, not stripped to bare names.
        db_now = load_db(root)
        def _dep_ok(raw_dep: str) -> bool:
            d, dop, dver = _parse_dep_constraint(raw_dep)
            if d in BASE_PACKAGES:
                return True
            entry = db_now.get(d)
            if isinstance(entry, dict) and (
                not (dop and dver) or _provides_satisfies(entry, dop, dver)
            ):
                return True
            return any(
                isinstance(e, dict)
                and (not (dop and dver) or _provides_satisfies(e, dop, dver))
                and d in {_dep_base(p) for p in (e.get("provides") or [])}
                for e in db_now.values()
            )
        missing = [d for d in info.get("depends") or [] if not _dep_ok(str(d))]
        if missing:
            print(
                f"omni: refusing {name}: dependencies not satisfied by the "
                f"signed upgrade set or installed packages: {', '.join(missing)}"
            )
            return 1
        dep_plan = []
    else:
        try:
            dep_plan = (
                resolve(deps, root, allow_missing=allow_missing_deps, deps_are_top=False)
                if deps else []
            )
        except KeyError as e:
            if "dependency cycle" in str(e):
                try:
                    dep_plan = resolve(
                        deps, root, allow_missing=allow_missing_deps,
                        deps_are_top=False, break_cycles=True,
                    )
                except KeyError as e2:
                    print(str(e2))
                    unreadable = unreadable_repo_packages(root)
                    if unreadable:
                        print(
                            f"omni: warning: {unreadable} package file(s) in the OmniOS repos "
                            "could not be read (if they are owned by root with mode 0600, run: sudo chmod 0644 <repo>/*.omni; zstd is required)",
                            file=sys.stderr,
                        )
                    return 1
            else:
                print(str(e))
                unreadable = unreadable_repo_packages(root)
                if unreadable:
                    print(
                        f"omni: warning: {unreadable} package file(s) in the OmniOS repos "
                        "could not be read (if they are owned by root with mode 0600, run: sudo chmod 0644 <repo>/*.omni; zstd is required)",
                        file=sys.stderr,
                    )
                return 1
    if expected_sha256:
        info["sha256"] = expected_sha256.lower()
    info["file"] = str(pkg_path)
    info["repo"] = str(pkg_path.parent)
    plan = dep_plan + [info]
    _refuse_base_packages(plan, allow_base=allow_base)
    print("omni: will install: " + " ".join(f"{p['pkgname']}-{p.get('pkgver','')}" for p in plan))
    if dry_run:
        return 0
    with _db_lock(root):
        return _execute_plan(plan, root, force=force, allow_replace=allow_replace,
                             allow_base=allow_base)


def install_local_packages(pkg_paths: Iterable[Path], root: Path = Path("/"),
                           dry_run: bool = False, force: bool = False,
                           allow_missing_deps: bool = False,
                           allow_replace: bool = False,
                           allow_base: bool = False) -> int:
    """Install several `.omni` files in order (dependencies first)."""
    for pkg_path in pkg_paths:
        rc = install_local_package(
            Path(pkg_path), root=root, dry_run=dry_run, force=force,
            allow_missing_deps=allow_missing_deps,
            allow_replace=allow_replace, allow_base=allow_base,
        )
        if rc != 0:
            return rc
    return 0


def _safe_remove_target(root_resolved: Path, rel: object) -> Optional[Path]:
    """Resolve a DB-recorded payload path strictly inside root, or return None."""
    text = str(rel or "")
    if not text or "\x00" in text or os.path.isabs(text):
        return None
    norm = posixpath.normpath(_norm(text))
    if not norm or norm in (".", "..") or norm.startswith("../") or norm.startswith("/"):
        return None
    candidate = root_resolved / norm
    parent_resolved = candidate.parent.resolve()
    if parent_resolved != root_resolved and root_resolved not in parent_resolved.parents:
        return None
    return candidate


def remove_packages(names: List[str], root: Path = Path("/"), dry_run: bool = False,
                    force: bool = False) -> int:
    guard = nullcontext() if dry_run else _db_lock(Path(root))
    with guard:
        return _remove_packages_unlocked(names, root=root, dry_run=dry_run, force=force)


def _remove_packages_unlocked(names: List[str], root: Path = Path("/"), dry_run: bool = False,
                              force: bool = False) -> int:
    root = Path(root)
    root_resolved = root.resolve()
    db = load_db(root)
    rc = 0
    removing = {n for n in names if n in db}

    def _reverse_deps(target: str) -> List[str]:
        entry = db.get(target)
        if not isinstance(entry, dict):
            return []
        provided = {_dep_base(target)}
        for prov in entry.get("provides") or []:
            pname = _dep_base(prov)
            if pname:
                provided.add(pname)
        remaining_provides: set = set()
        for other, oentry in db.items():
            if other == target or other in removing or not isinstance(oentry, dict):
                continue
            remaining_provides.add(_dep_base(other))
            for prov in oentry.get("provides") or []:
                pname = _dep_base(prov)
                if pname:
                    remaining_provides.add(pname)
        blockers: List[str] = []
        for other, oentry in db.items():
            if other == target or other in removing or not isinstance(oentry, dict):
                continue
            for dep in oentry.get("depends") or []:
                base = _dep_base(dep)
                if base in provided and base not in remaining_provides:
                    blockers.append(other)
                    break
        return sorted(blockers)

    for name in names:
        if _dep_base(name) in BASE_PACKAGES:
            print(
                f"omni: refusing to remove {name}: it is part of the OmniOS "
                "base system and is not managed by omni"
            )
            rc = 1
            continue
        entry0 = db.get(name)
        if isinstance(entry0, dict) and entry0.get("base"):
            print(
                f"omni: refusing to remove {name}: it is a base-system seed "
                "package and is not managed by omni"
            )
            rc = 1
            continue
        if _dep_base(name) in ("omni", "omnipm"):
            print(
                f"omni: refusing to remove {name}: omnipm is the package "
                "manager itself; install/remove it via `omni self-update`"
            )
            rc = 1
            continue
        entry = db.get(name)
        if not entry:
            print(f"omni: {name}: not installed")
            rc = 1
            continue
        blockers = _reverse_deps(name)
        if blockers and not force:
            print(
                f"omni: refusing to remove {name}: required by {', '.join(blockers)} "
                "(use --force to override)"
            )
            removing.discard(name)
            rc = 1
            continue
        version = str(entry.get("version", ""))
        print(f"omni: remove {name} {version}")
        if dry_run:
            continue
        scriptlet_path = _safe_scriptlet_path(root, name)
        script_text: Optional[str] = None
        if scriptlet_path is not None and scriptlet_path.is_file():
            try:
                script_text = scriptlet_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                script_text = None
        if script_text is not None:
            pre_rc = _run_scriptlet_text(script_text, "pre_remove", version, root)
            if pre_rc not in (None, 0) and not force:
                print(
                    f"omni: pre_remove failed for {name} (exit {pre_rc}); "
                    "aborting removal (use --force to override)",
                    file=sys.stderr,
                )
                removing.discard(name)
                rc = 1
                continue
        other_files: set = set()
        for other, oentry in db.items():
            if other == name or not isinstance(oentry, dict):
                continue
            for rel in oentry.get("files") or []:
                other_files.add(_norm(str(rel)))
        entry_hashes = (
            {str(k): str(v) for k, v in (entry.get("file_hashes") or {}).items()}
            if isinstance(entry.get("file_hashes"), dict)
            else {}
        )
        for rel in entry.get("files") or []:
            key = _norm(str(rel))
            if key in other_files:
                continue
            target = _safe_remove_target(root_resolved, rel)
            if target is None:
                print(
                    f"omni: warning: refusing unsafe path in DB for {name}: {rel!r}",
                    file=sys.stderr,
                )
                continue
            if (
                not force
                and _is_conffile(key)
                and key in entry_hashes
                and target.is_file()
                and not target.is_symlink()
            ):
                try:
                    if _sha256_file(target) != entry_hashes[key]:
                        print(f"omni: kept user-modified config /{key}")
                        continue
                except OSError:
                    pass
            try:
                target.unlink()
            except (IsADirectoryError, FileNotFoundError):
                pass
            except OSError as e:
                print(
                    f"omni: warning: could not remove {rel}: {e}",
                    file=sys.stderr,
                )
        if script_text is not None:
            post_rc = _run_scriptlet_text(script_text, "post_remove", version, root)
            if post_rc not in (None, 0):
                rc = 1
        if scriptlet_path is not None:
            try:
                scriptlet_path.unlink(missing_ok=True)
            except OSError:
                pass
        del db[name]
        removing.discard(name)
        save_db(root, db)
    return rc
