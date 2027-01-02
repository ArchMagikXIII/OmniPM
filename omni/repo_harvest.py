"""Auto-harvest converted OmniOS packages into a durable repo staging dir.

Protocol (conservative):
- Stage, never publish. Copies converted .omni into durable harvest dir
  ($OMNI_REPO_HARVEST_DIR, default ~/.cache/omnipkg/repo-harvest).
  Signing/publishing stays maintainer step in OmniOS checkout.
- Double-check: .PKGINFO pkgname/pkgver + SHA256 vs existing payloads
  in harvest dirs. Repo catalog forbids duplicate pkgnames, so ANY
  existing same-name payload blocks staging.
- Never overwrite: temp copy, verify hash, hard-link into place.
- Fence empty payloads unless metadata-only allowlist.
- Opt out: OMNI_REPO_HARVEST=0. Never fails an install.
"""
from __future__ import annotations
import hashlib, json, os, shutil, tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
from . import omnios

_META_ONLY_NAMES = frozenset({"ca-certificates"})

def harvest_enabled() -> bool:
    raw = os.environ.get("OMNI_REPO_HARVEST", "").strip().lower()
    return raw not in ("0", "false", "no", "off")

def harvest_dir() -> Path:
    override = os.environ.get("OMNI_REPO_HARVEST_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override))
    cache_home = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(cache_home) if cache_home else Path.home() / ".cache"
    return base / "omnipkg" / "repo-harvest"

def harvest_dirs() -> List[Path]:
    dirs: List[Path] = []
    extra = os.environ.get("OMNI_REPO_HARVEST_DIRS", "").strip()
    if extra:
        for part in extra.split(os.pathsep):
            part = part.strip()
            if part:
                dirs.append(Path(os.path.expanduser(part)))
    primary = harvest_dir()
    if primary not in dirs:
        dirs.append(primary)
    return dirs

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def _is_metadata_only_pkgname(name: str) -> bool:
    n = str(name or "").strip().lower()
    if n in _META_ONLY_NAMES or n.startswith("meta-"):
        return True
    return any(s in n for s in ("session-manager", "soname", "-base"))

def _has_real_payload(pkg_path: Path) -> bool:
    try:
        with omnios._tar_open(pkg_path) as tf:
            for member in tf.getmembers():
                rel = omnios._norm(member.name)
                if not rel or rel in (".PKGINFO", ".INSTALL") or member.isdir():
                    continue
                return True
    except Exception:
        return False
    return False

def _canonical_filename(name: str, version: str) -> str:
    return str(name).replace("/", "_") + "-" + str(version).replace("/", "_").replace(":", "_") + ".omni"

def _find_existing(name: str) -> Optional[Dict[str, object]]:
    wanted = str(name or "").strip().lower()
    if not wanted:
        return None
    for directory in harvest_dirs():
        try:
            if not directory.is_dir():
                continue
            entries = sorted(directory.glob("*.omni"))
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            info = omnios.read_pkginfo(entry)
            existing_name = str((info or {}).get("pkgname") or "").strip().lower()
            if not existing_name and "-" in entry.name:
                existing_name = entry.name.rsplit("-", 1)[0].lower()
            if existing_name == wanted:
                return {"path": str(entry), "version": str((info or {}).get("pkgver") or "")}
    return None

def _log(record: Dict[str, object]) -> None:
    try:
        dest_dir = harvest_dir()
        dest_dir.mkdir(parents=True, exist_ok=True)
        with open(dest_dir / "harvest.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError:
        pass

def stage_converted_package(pkg_path: object, *, reason: str = "converted") -> Dict[str, object]:
    record: Dict[str, object] = {"status": "error", "reason": reason, "source": str(pkg_path or ""), "dest": "", "pkgname": "", "pkgver": "", "sha256": "", "note": ""}
    try:
        if not harvest_enabled():
            record.update(status="disabled", note="OMNI_REPO_HARVEST=0; not staged")
            return record
        src = Path(str(pkg_path or ""))
        if not src.is_file() or src.suffix != ".omni":
            record.update(status="refused", note="not an existing .omni file"); return record
        info = omnios.read_pkginfo(src)
        name = str((info or {}).get("pkgname") or "").strip()
        version = str((info or {}).get("pkgver") or "").strip()
        record.update(pkgname=name, pkgver=version)
        if not name or not version:
            record.update(status="refused", note="unreadable .PKGINFO pkgname/pkgver"); return record
        if name.lower() in omnios.BASE_PACKAGES:
            record.update(status="refused", note="base-system package; never harvested"); return record
        if not _has_real_payload(src) and not _is_metadata_only_pkgname(name):
            record.update(status="refused", note="empty payload (metadata only)"); return record
        digest = _sha256_file(src); record["sha256"] = digest
        existing = _find_existing(name)
        if existing is not None:
            ex_path = Path(str(existing["path"])); ex_ver = str(existing.get("version") or "")
            record["dest"] = str(ex_path)
            try: ex_digest = _sha256_file(ex_path)
            except OSError: ex_digest = ""
            record["existing_sha256"] = ex_digest
            if ex_ver == version and ex_digest == digest:
                record.update(status="duplicate", note="identical payload already staged; not copied again"); return record
            if ex_ver == version:
                record.update(status="conflict", note=f"same name+version but different sha256 at {ex_path}; manual review, nothing overwritten"); return record
            record.update(status="existing-version", note=f"{name} {ex_ver or '?'} already staged at {ex_path}; not staging {version} alongside it"); return record
        dest_dir = harvest_dir(); dest_dir.mkdir(parents=True, exist_ok=True)
        if dest_dir.is_symlink():
            record.update(status="refused", note=f"harvest dir is a symlink: {dest_dir}"); return record
        final = dest_dir / _canonical_filename(name, version)
        tmp = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".harvest-", suffix=".part", dir=str(dest_dir))
            tmp = Path(tmp_name)
            with os.fdopen(fd, "wb") as out_fh, open(src, "rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh, length=1024*1024); out_fh.flush(); os.fsync(out_fh.fileno())
            os.chmod(tmp, 0o644)
            if _sha256_file(tmp) != digest:
                record.update(status="error", note="staged copy failed SHA256 verification"); return record
            try:
                os.link(tmp, final)
            except FileExistsError:
                record.update(status="conflict", dest=str(final), note="destination appeared during staging; existing file kept"); return record
            except OSError:
                with open(final, "xb") as out_fh, open(tmp, "rb") as in_fh:
                    shutil.copyfileobj(in_fh, out_fh, length=1024*1024)
            record.update(status="staged", dest=str(final), note="staged for next signed repo generation"); return record
        finally:
            if tmp is not None:
                try: tmp.unlink()
                except OSError: pass
    except Exception as exc:
        record.update(status="error", note=f"{type(exc).__name__}: {exc}"); return record
    finally:
        rec = dict(record); rec["time"] = datetime.now(timezone.utc).isoformat(); _log(rec)