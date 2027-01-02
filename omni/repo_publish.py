"""Publish harvested converted packages to the OmniOS repo (pre-update step).

`omni update` runs this BEFORE the Btrfs snapshot: it checks the durable
harvest dir for converted `.omni` payloads that are not yet in the
published repo catalog, stages any new ones into the canonical repo,
regenerates+signs the next generation, and uploads it. Publishing is
strictly opt-in (OMNI_REPO_PUBLISH=1) and maintainer-only: it requires
the OmniOS checkout tools, the release signing key and `gh` auth, none
of which a normal install/run should touch. Any failure is reported and
never blocks the update itself.

Check logic (double-check, no duplicates):
- Remote manifest comes from the live GitHub `repo` release URL
  (default) or, offline, from the staged canonical manifest.
- A harvested payload is "new" only when its pkgname is absent from
  the catalog entirely. Same name+version+sha256 = already published;
  same name = skipped (catalog forbids duplicate pkgnames; upgrades
  replace payloads by an explicit maintainer action).
- New payloads are copied with link-or-fail semantics (never overwrite
  an existing canonical file), the index is appended, and
  make-release-manifest.py regenerates generation+1 signed.
- --plan lists what would be published without touching anything.
"""
from __future__ import annotations
import json, os, shutil, subprocess, tempfile, urllib.request
from pathlib import Path
from typing import Dict, List, Optional

from . import omnios
from .repo_harvest import harvest_dir, harvest_enabled

DEFAULT_GH_REPO = "ArchMagikXIII/OmniOS"
DEFAULT_TAG = "repo"

def publish_enabled() -> bool:
    raw = os.environ.get("OMNI_REPO_PUBLISH", "").strip().lower()
    return raw in ("1", "true", "yes", "on")

def _truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")

def gh_repo() -> str:
    return os.environ.get("OMNI_REPO_GH_REPO", "").strip() or DEFAULT_GH_REPO

def gh_tag() -> str:
    return os.environ.get("OMNI_REPO_GH_TAG", "").strip() or DEFAULT_TAG

def remote_base_url() -> str:
    return f"https://github.com/{gh_repo()}/releases/download/{gh_tag()}"

def _fetch_json(url: str, timeout: int = 30) -> Optional[dict]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "omni-repo-publish"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None

def _catalog_names(manifest: Optional[dict]) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    for item in ((manifest or {}).get("packages") or []):
        if isinstance(item, dict) and item.get("name"):
            out[str(item["name"]).lower()] = item
    return out

def _run(cmd, *, cwd=None, timeout=1800, env=None, check=False):
    proc = subprocess.run(cmd, cwd=cwd, timeout=timeout, env=env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed rc={proc.returncode}: {(proc.stderr or proc.stdout)[-500:]}")
    return proc

def _gh_env() -> dict:
    env = dict(os.environ)
    if not env.get("XDG_CONFIG_HOME"):
        cfg = Path.home() / ".config"
        if (cfg / "gh" / "hosts.yml").is_file():
            env["XDG_CONFIG_HOME"] = str(cfg)
    return env

def _find_omnios_root() -> Optional[Path]:
    override = os.environ.get("OMNIOS_ROOT", "").strip()
    candidates = []
    if override:
        candidates.append(Path(override).expanduser())
    candidates.append(Path.home() / "Projects" / "OmniOS")
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidates.append(parent.parent)
    for cand in candidates:
        if (cand / "tools" / "make-release-manifest.py").is_file() and (cand / "tools" / "publish-repo.sh").is_file():
            return cand
    return None

def _sha256(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def pending_packages(manifest: Optional[dict] = None) -> List[Dict[str, object]]:
    """Harvested payloads whose pkgname is not in the catalog at all."""
    catalog = _catalog_names(manifest)
    pending: List[Dict[str, object]] = []
    hdir = harvest_dir()
    if not hdir.is_dir():
        return pending
    for entry in sorted(hdir.glob("*.omni")):
        if entry.is_symlink():
            continue
        info = omnios.read_pkginfo(entry)
        name = str((info or {}).get("pkgname") or "").strip()
        version = str((info or {}).get("pkgver") or "").strip()
        if not name:
            continue
        key = name.lower()
        if key in catalog:
            continue
        pending.append({"path": str(entry), "pkgname": name, "pkgver": version, "sha256": _sha256(entry)})
    return pending

def publish_pending(*, plan_only: bool = False, verbose: bool = True) -> Dict[str, object]:
    """Check for harvested-but-unpublished packages and publish them.

    Returns a JSON-friendly record. plan_only=True changes nothing.
    Never raises."""
    record: Dict[str, object] = {"status": "error", "published": [], "pending": [], "note": ""}
    try:
        if not publish_enabled():
            record.update(status="disabled", note="set OMNI_REPO_PUBLISH=1 to publish harvested packages during update")
            if verbose: print(f"[omni] Repo publish: {record['note']}")
            return record
        if not harvest_enabled():
            record.update(status="disabled", note="harvesting disabled (OMNI_REPO_HARVEST=0)")
            return record
        root = _find_omnios_root()
        if root is None:
            record.update(status="unavailable", note="OmniOS checkout not found (set OMNIOS_ROOT)")
            if verbose: print(f"[omni] Repo publish skipped: {record['note']}")
            return record
        canonical = root / "work" / "canonical-repo"
        key = root / "work" / "keys" / "omnios-release.pem"
        local_manifest = None
        mp = canonical / "manifest.json"
        if mp.is_file():
            try: local_manifest = json.loads(mp.read_text(encoding="utf-8"))
            except (OSError, ValueError): local_manifest = None
        remote = _fetch_json(remote_base_url().rstrip("/") + "/manifest.json")
        manifest = remote if remote is not None else local_manifest
        if manifest is None:
            record.update(status="unavailable", note="could not read published manifest (offline?)")
            if verbose: print(f"[omni] Repo publish skipped: {record['note']}")
            return record
        pending = pending_packages(manifest)
        record["pending"] = pending
        if not pending:
            record.update(status="none", note="no harvested packages waiting to publish")
            if verbose: print("[omni] Repo publish: nothing new to publish")
            return record
        names = [str(p.get("pkgname") or "") for p in pending]
        if plan_only:
            record.update(status="plan", note=f"would publish {len(pending)} package(s): {', '.join(names)}")
            if verbose: print(f"[omni] Repo publish (plan): {record['note']}")
            return record
        if not key.is_file():
            record.update(status="unavailable", note=f"signing key missing: {key}")
            if verbose: print(f"[omni] Repo publish skipped: {record['note']}")
            return record
        if shutil.which("gh") is None:
            record.update(status="unavailable", note="gh CLI not found")
            if verbose: print(f"[omni] Repo publish skipped: {record['note']}")
            return record
        env = _gh_env()
        auth = _run(["gh", "auth", "status"], env=env, timeout=60)
        if auth.returncode != 0:
            record.update(status="unavailable", note="gh is not logged in")
            if verbose: print(f"[omni] Repo publish skipped: {record['note']}")
            return record
        # Stage new payloads (hard-link-or-fail: never overwrite canonical).
        canonical.mkdir(parents=True, exist_ok=True)
        created_main = (canonical / "manifest.json").is_file()
        prev_gen = manifest.get("generation") if isinstance(manifest.get("generation"), int) else None
        for item in pending:
            src = Path(str(item["path"]))
            dest = canonical / src.name
            if dest.exists():
                record.update(status="conflict", note=f"{dest.name} already exists in canonical repo; keeping it")
                if verbose: print(f"[omni] Repo publish: {record['note']}")
                return record
            fd, tmp_name = tempfile.mkstemp(prefix=".publish-", suffix=".part", dir=str(canonical))
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as out_fh, open(src, "rb") as in_fh:
                    shutil.copyfileobj(in_fh, out_fh, length=1024*1024)
                os.chmod(tmp, 0o644)
                if _sha256(tmp) != str(item.get("sha256") or ""):
                    record.update(status="error", note=f"staged copy of {src.name} failed SHA256 check")
                    return record
                try: os.link(tmp, dest)
                except FileExistsError:
                    record.update(status="conflict", note=f"{dest.name} appeared during publish; keeping existing")
                    return record
                except OSError:
                    with open(dest, "xb") as out_fh, open(tmp, "rb") as in_fh:
                        shutil.copyfileobj(in_fh, out_fh, length=1024*1024)
            finally:
                try: tmp.unlink()
                except OSError: pass
            with open(canonical / "index.txt", "a", encoding="utf-8") as idx:
                idx.write(f"{item.get('sha256')}  {src.name}\n")
        # Regenerate + sign next generation.
        tool = str(root / "tools" / "make-release-manifest.py")
        gen_cmd = ["python3", tool, "--repo", str(canonical), "--key", str(key)]
        for n in names:
            gen_cmd += ["--install", n]
        gen = _run(gen_cmd, cwd=str(root), timeout=600, env=env)
        if gen.returncode != 0:
            record.update(status="error", note=f"manifest generation failed: {(gen.stderr or gen.stdout)[-800:]}")
            if verbose: print(f"[omni] Repo publish: {record['note']}")
            return record
        # Upload in safe order: payloads, pubkey/sigs, index, manifest last.
        files: List[str] = []
        for item in pending:
            files.append(str(canonical / Path(str(item["path"])).name))
        files += [str(canonical / "omnios-release.pub"), str(canonical / "index.txt.sig"), str(canonical / "manifest.json.sig"), str(canonical / "index.txt"), str(canonical / "manifest.json")]
        for chunk_start in (files,):  # single upload keeps order; payloads are few
            up = _run(["gh", "release", "upload", gh_tag(), "--repo", gh_repo(), "--clobber", *chunk_start], cwd=str(canonical), timeout=1800, env=env)
            if up.returncode != 0:
                record.update(status="error", note=f"upload failed rc={up.returncode}: {(up.stderr or up.stdout)[-800:]}")
                if verbose: print(f"[omni] Repo publish: {record['note']}")
                return record
        new_manifest = None
        try: new_manifest = json.loads((canonical / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError): pass
        record.update(status="published", published=names, note=f"published generation {new_manifest.get('generation') if new_manifest else '?'} ({', '.join(names)})")
        if verbose: print(f"[omni] Repo publish: {record['note']}")
        return record
    except Exception as exc:
        record.update(status="error", note=f"{type(exc).__name__}: {exc}")
        if verbose: print(f"[omni] Repo publish failed (continuing update): {record['note']}")
        return record