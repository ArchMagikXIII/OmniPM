"""Omni-native package format, installed database and host-mode groundwork.

An Omni package is a tar.zst archive with ``.omni-meta.json`` at the root.
The metadata records name, version, arch, dependencies, provides/conflicts,
scriptlets, source provenance and the owned file list (with sha256/size/mode/
symlink targets). The installed database records ownership, conflicts and
removal data for installed Omni packages. When a host has no native package
manager, ``install_mode`` returns ``"omni-native"`` instead of guessing.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional

FORMAT_NAME = "omni-package"
FORMAT_VERSION = 1
META_FILENAME = ".omni-meta.json"


def _which(name: str) -> bool:
    import shutil

    return shutil.which(name) is not None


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


def _collect_files(pkgroot: str) -> List[Dict[str, Any]]:
    files: List[Dict[str, Any]] = []
    root_abs = os.path.abspath(pkgroot)
    for cur, dirs, names in os.walk(pkgroot):
        dirs.sort()
        names.sort()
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
            entry: Dict[str, Any] = {"path": "/" + rel, "mode": stat.S_IMODE(st.st_mode)}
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
        p = subprocess.run(cmd, capture_output=True, text=True)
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
            p2 = subprocess.run(cmd2, capture_output=True, text=True)
            if p2.returncode != 0:
                raise RuntimeError(
                    f"Failed to build Omni package: {(p.stderr or p2.stderr).strip()[-400:]}"
                )
            return pkgfile2
        return pkgfile
    finally:
        import shutil

        shutil.rmtree(meta_dir, ignore_errors=True)


def read_omni_package(pkg_path: str) -> Dict[str, Any]:
    """Read and validate the metadata of an Omni-native package."""
    if not _which("bsdtar"):
        raise RuntimeError("bsdtar is required to read an Omni package")
    p = subprocess.run(
        ["bsdtar", "-xOf", pkg_path, META_FILENAME],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"Omni package missing {META_FILENAME}: {pkg_path}")
    try:
        meta = json.loads(p.stdout)
    except Exception as e:
        raise RuntimeError(f"Invalid Omni package metadata: {e}") from e
    if not isinstance(meta, dict) or meta.get("format") != FORMAT_NAME:
        raise RuntimeError("Not an Omni-native package (format mismatch)")
    if int(meta.get("format_version") or 0) != FORMAT_VERSION:
        raise RuntimeError(f"Unsupported Omni package format version: {meta.get('format_version')}")
    if not str(meta.get("name") or "").strip() or not str(meta.get("version") or "").strip():
        raise RuntimeError("Omni package metadata missing name or version")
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
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)
    os.replace(tmp, p)


def file_owner(path: str, db: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Return the Omni package that owns ``path``, or None."""
    data = db if db is not None else load_db()
    norm = "/" + path.lstrip("/")
    for pkg_name, pkg in (data.get("packages") or {}).items():
        for entry in pkg.get("files") or []:
            if entry.get("path") == norm:
                return pkg_name
    return None


def check_conflicts(meta: Dict[str, Any], db: Optional[Dict[str, Any]] = None, force: bool = False) -> List[str]:
    """Return conflict messages for installing ``meta`` (empty when clean)."""
    data = db if db is not None else load_db()
    packages = data.get("packages") or {}
    name = str(meta.get("name") or "")
    issues: List[str] = []
    for conflict in meta.get("conflicts") or []:
        if conflict in packages and conflict != name:
            issues.append(f"conflicts with installed package {conflict}")
    for other_name, other in packages.items():
        if other_name == name:
            continue
        owned = {e.get("path") for e in other.get("files") or []}
        for entry in meta.get("files") or []:
            if entry.get("path") in owned:
                issues.append(f"file {entry.get('path')} is owned by {other_name}")
                break
    if force:
        return []
    return issues


def install_omni_package(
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
    db_file = db or db_path()
    data = load_db(db_file)
    issues = check_conflicts(meta, data, force=force)
    if issues:
        raise RuntimeError("Refusing to install Omni package: " + "; ".join(issues))
    root_abs = os.path.abspath(root)
    with tempfile.TemporaryDirectory(prefix="omni-native-extract-") as td:
        code, _out, err = _safe_extract_archive(pkg_path, td, label="Omni package")
        if code != 0:
            raise RuntimeError(f"Failed to extract Omni package: {err.decode('utf-8', 'ignore').strip()}")
        for entry in meta.get("files") or []:
            rel = str(entry["path"]).lstrip("/")
            if not _is_safe_rel_path(rel):
                raise RuntimeError(f"Unsafe payload path: {rel!r}")
            src = os.path.join(td, rel)
            dst = os.path.join(root_abs, rel)
            dst_dir = os.path.dirname(dst)
            os.makedirs(dst_dir, exist_ok=True)
            if not os.path.abspath(dst).startswith(root_abs.rstrip(os.sep) + os.sep) and os.path.abspath(dst) != root_abs:
                raise RuntimeError(f"Destination escapes root: {dst}")
            if os.path.lexists(dst):
                os.remove(dst)
            if entry.get("type") == "symlink":
                os.symlink(str(entry.get("link_target") or ""), dst)
            else:
                import shutil

                shutil.copy2(src, dst)
                os.chmod(dst, int(entry.get("mode") or 0o644))
    if execute_scriptlets:
        for _name, body in (meta.get("scriptlets") or {}).items():
            if body:
                subprocess.run(["/bin/sh", "-c", body], cwd=root, check=False)
    packages = data.setdefault("packages", {})
    packages[str(meta["name"])] = {
        **meta,
        "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    save_db(data, db_file)
    return [e["path"] for e in meta.get("files") or []]


def remove_omni_package(name: str, *, root: str = "/", db: Optional[str] = None) -> List[str]:
    """Remove files owned by an Omni package and drop its database record."""
    db_file = db or db_path()
    data = load_db(db_file)
    record = (data.get("packages") or {}).get(name)
    if record is None:
        return []
    root_abs = os.path.abspath(root)
    removed: List[str] = []
    for entry in record.get("files") or []:
        rel = str(entry.get("path") or "").lstrip("/")
        if not _is_safe_rel_path(rel):
            continue
        p = os.path.join(root_abs, rel)
        if not os.path.abspath(p).startswith(root_abs.rstrip(os.sep) + os.sep):
            continue
        if os.path.lexists(p):
            try:
                os.remove(p)
                removed.append("/" + rel)
            except OSError:
                pass
    data["packages"].pop(name, None)
    save_db(data, db_file)
    return removed


def install_mode(primary_manager: Optional[str]) -> str:
    """Return 'native' when a host manager exists, else 'omni-native'.

    When the host has no native package manager, Omni uses its own package
    format and installed database instead of guessing a host manager.
    """
    return "native" if primary_manager else "omni-native"
