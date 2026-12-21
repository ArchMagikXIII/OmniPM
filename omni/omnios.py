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

import json
import os
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional

REPOS_CONF = Path("etc/omni/repos.conf")
DB_REL = Path("var/lib/omni/installed.json")
CACHE_REL = Path("var/cache/omni/repos")


def _norm(name: str) -> str:
    """Strip a leading ./ from a tar member name (NOT .PKGINFO's dot!)."""
    return name[2:] if name.startswith("./") else name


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


def read_pkginfo(pkg_path: Path) -> Optional[Dict[str, object]]:
    """Read .PKGINFO from a .omni file without extracting the payload."""
    try:
        with _tar_open(pkg_path) as tf:
            for member in tf.getmembers():
                if _norm(member.name) == ".PKGINFO":
                    f = tf.extractfile(member)
                    if f is None:
                        return None
                    return parse_pkginfo(f.read().decode("utf-8", "replace"))
    except (tarfile.TarError, OSError, EOFError):
        return None
    return None


@contextmanager
def _tar_open(pkg_path: Path) -> Iterator[tarfile.TarFile]:
    """Open a .omni tarball.

    Python 3.13's tarfile cannot decompress zstd (added in 3.14), and
    OmniOS ships Python 3.13, so fall back to decompressing through the
    `zstd` binary into a temp file when tarfile can't read it natively.
    """
    try:
        with tarfile.open(pkg_path) as tf:
            yield tf
        return
    except (tarfile.TarError, OSError, EOFError):
        pass
    tmp = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
    try:
        with open(tmp.name, "wb") as out:
            subprocess.run(["zstd", "-dc", str(pkg_path)], stdout=out, check=True)
        with tarfile.open(tmp.name) as tf:
            yield tf
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


# --------------------------------------------------------------------------
# repos / search
# --------------------------------------------------------------------------

def repo_dirs(root: Path) -> List[Path]:
    """Local repo directories from <root>/etc/omni/repos.conf (+ ISO repo)."""
    dirs: List[Path] = []
    conf = root / REPOS_CONF
    if conf.is_file():
        for line in conf.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "://" in line:
                cached = _fetch_repo(root, line)
                if cached:
                    dirs.append(cached)
                continue
            p = Path(line)
            dirs.append(p if p.is_absolute() else root / p)
    # Offline install media (Calamares/live ISO) always counts.
    for extra in (root / "opt/omnios/repo", Path("/run/omnios/repo"), Path("/opt/omnios/repo")):
        if extra.is_dir() and extra not in dirs:
            dirs.append(extra)
    return dirs


def _fetch_repo(root: Path, url: str) -> Optional[Path]:
    cache = root / CACHE_REL / url.replace("/", "_").replace(":", "_")
    if any(cache.glob("*.omni")):
        return cache
    try:
        cache.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url.rstrip("/") + "/index.txt", timeout=15) as r:
            names = r.read().decode().splitlines()
        for name in names:
            name = name.strip()
            if not name.endswith(".omni"):
                continue
            dest = cache / Path(name).name
            if not dest.exists():
                urllib.request.urlretrieve(url.rstrip("/") + "/" + name, dest)
        return cache
    except Exception:
        return cache if cache.is_dir() else None


def _iter_repo_packages(root: Path) -> Iterable[Dict[str, object]]:
    for d in repo_dirs(root):
        if not d.is_dir():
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


def local_package_info_omnios(package: str, root: Path = Path("/")) -> Dict[str, object]:
    for info in _iter_repo_packages(root):
        if info.get("pkgname") == package or package in (info.get("provides") or []):
            return {"name": package, "exists": True, "repo": info.get("repo"),
                    "manager": "omni", "version": info.get("pkgver"), "file": info.get("file")}
    return {"name": package, "exists": False, "repo": None, "manager": "omni"}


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
        except (ValueError, OSError):
            pass
    return {}


def save_db(root: Path, db: Dict[str, Dict[str, object]]) -> None:
    db_file = root / DB_REL
    db_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(db, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, db_file)


def is_installed_omnios(package: str, root: Path = Path("/")) -> Optional[bool]:
    return package in load_db(root)


# --------------------------------------------------------------------------
# dependency resolution / install / remove
# --------------------------------------------------------------------------

def _ver_key(version: object) -> tuple:
    """Rough version ordering key: numeric components, newest wins."""
    import re as _re
    parts = [int(x) for x in _re.findall(r"\d+", str(version or ""))]
    return tuple(parts) + (0,) * (6 - len(parts)) if len(parts) < 6 else tuple(parts)


def resolve(names: List[str], root: Path = Path("/"), force: bool = False) -> List[Dict[str, object]]:
    """Topologically ordered install plan (deps first). Raises KeyError."""
    db = load_db(root)
    by_name: Dict[str, Dict[str, object]] = {}
    for info in _iter_repo_packages(root):
        # Repos can accumulate old builds; the newest version wins so a
        # rebuilt/downgraded package is not shadowed by a stale .omni.
        existing = by_name.get(str(info["pkgname"]))
        if existing is None or _ver_key(info.get("pkgver")) >= _ver_key(existing.get("pkgver")):
            by_name[str(info["pkgname"])] = info
        for prov in info.get("provides") or []:
            by_name.setdefault(str(prov), info)

    plan: List[Dict[str, object]] = []
    seen: set = set()

    def visit(name: str, chain: List[str], top: bool = False) -> None:
        if name in seen:
            return
        info = by_name.get(name)
        if name in db and name not in chain:
            # Already installed: skip when no repo version exists (base
            # package like openssl/systemd, satisfied by the base system)
            # or when versions match. Base seeds use version "base", so a
            # rebuilt .omni of the same name correctly upgrades them.
            # force applies only to explicitly requested (top) packages.
            if info is None or (not (force and top)
                                and str(db[name].get("version", "")) == str(info.get("pkgver", ""))):
                seen.add(name)
                return
        if info is None:
            raise KeyError(f"omni: package not found in any OmniOS repo: {name} "
                           f"(needed by {' -> '.join(chain) or 'command line'})")
        if name in chain:
            raise KeyError(f"omni: dependency cycle: {' -> '.join(chain + [name])}")
        for dep in info.get("depends") or []:
            visit(str(dep), chain + [name])
        seen.add(name)
        plan.append(info)

    for n in names:
        visit(n, [], top=True)
    return plan


def _run_scriptlet(tar: tarfile.TarFile, func: str, version: str, root: Path) -> None:
    member = next((m for m in tar.getmembers() if _norm(m.name) == ".INSTALL"), None)
    if member is None:
        return
    f = tar.extractfile(member)
    if f is None:
        return
    script = f.read().decode("utf-8", "replace")
    script = script + f"\n{func} {version!r}\n"
    use_chroot = root != Path("/") and shutil.which("chroot") is not None
    if use_chroot:
        # The script must live inside the target root to be visible after
        # chroot; a host /tmp path would silently fail to open.
        tmp_dir = root / "tmp"
        try:
            tmp_dir.mkdir(parents=True, exist_ok=True)
            path = tmp_dir / f"omni-scriptlet-{os.getpid()}.sh"
            path.write_text(script, encoding="utf-8")
        except OSError:
            return
        chroot_path = "/tmp/" + path.name
    else:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as tf:
            tf.write(script)
            path = Path(tf.name)
        chroot_path = str(path)
    try:
        # Scriptlets run chrooted into the target root when possible so
        # Calamares can install into /target from the live environment.
        if use_chroot:
            subprocess.run(["chroot", str(root), "/bin/sh", chroot_path], check=False,
                           capture_output=True, text=True, timeout=300)
        else:
            env = dict(os.environ)
            subprocess.run(["/bin/sh", str(path)], check=False, env=env,
                           capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        pass
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    # NOTE: scriptlets generated by OmniOS recipes must use absolute paths
    # under / (they run chrooted); failures are tolerated by design (best
    # effort, like maintainer scripts) and never abort an install.


def _safe_members(tf: tarfile.TarFile, root: Path) -> List[tarfile.TarInfo]:
    out = []
    root_resolved = root.resolve()
    for m in tf.getmembers():
        name = _norm(m.name)
        if not name:
            continue
        dest = (root_resolved / name)
        if root_resolved not in dest.resolve().parents and dest.resolve() != root_resolved:
            raise ValueError(f"omni: refusing unsafe path in package: {m.name}")
        if m.islnk() or m.issym():
            target = m.linkname
            if os.path.isabs(target):
                # absolute symlink target is fine inside the rootfs view
                pass
            elif root_resolved not in (dest.parent / target).resolve().parents:
                raise ValueError(f"omni: refusing escaping symlink in package: {m.name}")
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
) -> str:
    """Pack a staging tree into an OmniOS `.omni` package.

    Writes `.PKGINFO` (and `.INSTALL` when scriptlets are given) beside
    the payload, matching packages built by OmniOS's `pack_omni`.
    """
    if not name or not version:
        raise ValueError("OmniOS package needs a name and version")
    staging = Path(staging)
    out_dir = Path(out_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_desc = " ".join(str(description or "").splitlines())
    info_lines = [
        f"pkgname={name}",
        f"pkgver={version}",
        f"arch={arch or 'x86_64'}",
        f"description={safe_desc}",
    ]
    info_lines.extend(f"depends={dep}" for dep in depends)
    info_lines.extend(f"provides={prov}" for prov in provides)
    (staging / ".PKGINFO").write_text("\n".join(info_lines) + "\n", encoding="utf-8")
    if install_script is not None:
        (staging / ".INSTALL").write_text(install_script, encoding="utf-8")
        os.chmod(staging / ".INSTALL", 0o644)
    safe_name = name.replace("/", "_")
    safe_ver = version.replace("/", "_").replace(":", "_")
    out_path = out_dir / f"{safe_name}-{safe_ver}.omni"
    tmp_tar = None
    try:
        if shutil.which("zstd"):
            tmp = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
            tmp.close()
            tmp_tar = Path(tmp.name)
            with tarfile.open(tmp_tar, "w", format=tarfile.PAX_FORMAT) as tf:
                _add_tree(tf, staging)
            subprocess.run(
                ["zstd", "-19", "-T0", "-q", "-f", "-o", str(out_path), str(tmp_tar)],
                check=True,
            )
        else:
            with tarfile.open(out_path, "w:gz") as tf:
                _add_tree(tf, staging)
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


def _execute_plan(plan: List[Dict[str, object]], root: Path) -> int:
    db = load_db(root)
    for info in plan:
        pkg = Path(str(info["file"]))
        name = str(info["pkgname"])
        version = str(info.get("pkgver", ""))
        upgrading = name in db
        with _tar_open(pkg) as tf:
            _run_scriptlet(tf, "pre_upgrade" if upgrading else "pre_install", version, root)
            members = [m for m in _safe_members(tf, root)
                       if _norm(m.name) not in (".PKGINFO", ".INSTALL")]
            installed_files = []
            by_name = {_norm(x.name): x for x in members}
            for m in members:
                rel = _norm(m.name)
                if m.isdir():
                    (root / rel).mkdir(parents=True, exist_ok=True)
                    continue
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                if m.issym():
                    dest.unlink(missing_ok=True)
                    os.symlink(m.linkname, dest)
                    installed_files.append(rel)
                    continue
                if m.islnk():
                    # Hardlink: copy the target member's content (meson
                    # installs duplicate files as hardlinks whose linkname
                    # tarfile cannot always resolve, e.g. via symlinked dirs).
                    tname = posixpath.normpath(_norm(m.linkname)).lstrip("/")
                    target = by_name.get(tname)
                    tsrc = tf.extractfile(target) if target is not None else None
                    if tsrc is not None:
                        with open(dest, "wb") as out:
                            shutil.copyfileobj(tsrc, out)
                        os.chmod(dest, target.mode or m.mode)
                    elif (root / tname).exists():
                        dest.unlink(missing_ok=True)
                        os.link(root / tname, dest)
                    else:
                        dest.unlink(missing_ok=True)
                        os.symlink(m.linkname, dest)
                    installed_files.append(rel)
                    continue
                src = tf.extractfile(m)
                if src is None:
                    continue
                with open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
                os.chmod(dest, m.mode)
                installed_files.append(rel)
            _run_scriptlet(tf, "post_upgrade" if upgrading else "post_install", version, root)
        db[name] = {"version": version, "depends": info.get("depends", []),
                    "provides": info.get("provides", []), "files": installed_files,
                    "repo": info.get("repo")}
        save_db(root, db)
        print(f"omni: installed {name} {version}")
    if shutil.which("ldconfig"):
        try:
            subprocess.run(["ldconfig"], capture_output=True, timeout=60, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
    return 0


def install_packages(names: List[str], root: Path = Path("/"), dry_run: bool = False,
                     force: bool = False) -> int:
    """Resolve and install packages. Returns a process-style exit code."""
    root = Path(root)
    try:
        plan = resolve(names, root, force=force)
    except KeyError as e:
        print(str(e))
        return 1
    if not plan:
        print("omni: nothing to do (all requested packages already installed)")
        return 0
    print("omni: will install: " + " ".join(f"{p['pkgname']}-{p.get('pkgver','')}" for p in plan))
    if dry_run:
        return 0
    return _execute_plan(plan, root)


def install_local_package(pkg_path: Path, root: Path = Path("/"), dry_run: bool = False,
                          force: bool = False) -> int:
    """Install an explicit `.omni` file plus its repo dependencies."""
    root = Path(root)
    pkg_path = Path(pkg_path)
    info = read_pkginfo(pkg_path)
    name = str((info or {}).get("pkgname") or "")
    if not info or not name:
        print(f"omni: not a valid OmniOS package (missing .PKGINFO): {pkg_path}")
        return 1
    version = str(info.get("pkgver", ""))
    db = load_db(root)
    if name in db and not force and str(db[name].get("version", "")) == version:
        print("omni: nothing to do (all requested packages already installed)")
        return 0
    deps = [str(d) for d in (info.get("depends") or [])]
    try:
        dep_plan = resolve(deps, root) if deps else []
    except KeyError as e:
        print(str(e))
        return 1
    info["file"] = str(pkg_path)
    info["repo"] = str(pkg_path.parent)
    plan = dep_plan + [info]
    print("omni: will install: " + " ".join(f"{p['pkgname']}-{p.get('pkgver','')}" for p in plan))
    if dry_run:
        return 0
    return _execute_plan(plan, root)


def remove_packages(names: List[str], root: Path = Path("/"), dry_run: bool = False) -> int:
    root = Path(root)
    db = load_db(root)
    rc = 0
    for name in names:
        entry = db.get(name)
        if not entry:
            print(f"omni: {name}: not installed")
            rc = 1
            continue
        print(f"omni: remove {name} {entry.get('version', '')}")
        if dry_run:
            continue
        for rel in entry.get("files", []):
            try:
                (root / str(rel)).unlink()
            except (IsADirectoryError, FileNotFoundError):
                pass
        del db[name]
        save_db(root, db)
    return rc
