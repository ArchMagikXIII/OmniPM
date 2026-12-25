"""OmniOS system generation upgrade engine (`omni upgrade`).

Moves an installed OmniOS system from generation N to generation N+1 using a
cryptographically signed release ``manifest.json`` and verified `.omni`
packages. Never applies raw git diffs to `/`.

This module is stdlib-only so it runs inside the minimal OmniOS base system.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__, omnios

GENERATION_REL = Path("etc/omni/generation.json")
STATE_BACKUP_REL = Path("var/lib/omni/upgrade-backups")
_MANIFEST_SIG_NAMES = (
    "manifest.json.minisig",
    "manifest.json.asc",
    "manifest.json.gpg",
    "manifest.json.sig",
)
_REBOOT_PACKAGES = frozenset({"glibc", "systemd", "linux", "linux-omnios", "linux-cachyos"})


@dataclass
class UpgradePlan:
    current_generation: Optional[int]
    target_generation: int
    current_commit: str
    target_commit: str
    manifest_sha256: str
    repo_url: str
    upgrades: List[Tuple[str, str, str, str, str]] = field(default_factory=list)  # (name, old, new, file, sha256)
    installs: List[Tuple[str, str, str, str]] = field(default_factory=list)  # (name, new, file, sha256)
    removals: List[str] = field(default_factory=list)
    kernel_change: Optional[Tuple[str, str]] = None
    reboot_reasons: List[str] = field(default_factory=list)
    min_omnipm_version: Optional[str] = None
    omnipm_pin: str = ""
    download_count: int = 0
    boot_free_bytes: Optional[int] = None


def generation_path(root: Path = Path("/")) -> Path:
    return Path(root) / GENERATION_REL


def load_generation(root: Path = Path("/")) -> Optional[Dict[str, Any]]:
    path = generation_path(root)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_generation(root: Path, state: Dict[str, Any]) -> None:
    path = generation_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def adopt_current_generation(root: Path = Path("/")) -> Dict[str, Any]:
    """Record the currently installed system as generation 0."""
    root = Path(root)
    existing = load_generation(root)
    if existing is not None:
        raise ValueError(
            f"omni: {generation_path(root)} already exists (generation {existing.get('generation')})"
        )
    db = omnios.load_db(root)
    kernel = ""
    for kname in ("linux-omnios", "linux-cachyos", "linux-cachyos-rc", "linux"):
        entry = db.get(kname)
        if isinstance(entry, dict) and entry.get("version"):
            kernel = str(entry["version"])
            break
    if not kernel and root.resolve() == Path("/").resolve():
        kernel = platform.release()
    state: Dict[str, Any] = {
        "generation": 0,
        "omnios_commit": "adopted",
        "omnipm_version": __version__,
        "manifest_sha256": None,
        "installed_at": _now_iso(),
        "kernel": kernel,
        "previous_generation": None,
        "backup": None,
    }
    save_generation(root, state)
    return state


def validate_manifest(
    data: Any,
    *,
    current_generation: Optional[int] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Validate an OmniOS release manifest strictly."""
    if not isinstance(data, dict):
        raise ValueError("omni: manifest must be a JSON object")
    if "generation" not in data or isinstance(data["generation"], bool):
        raise ValueError("omni: manifest is missing integer 'generation'")
    try:
        gen = int(data["generation"])
    except (TypeError, ValueError):
        raise ValueError("omni: manifest 'generation' must be an integer")
    if gen < 0:
        raise ValueError("omni: manifest 'generation' must be non-negative")
    if current_generation is not None and gen < current_generation and not force:
        raise ValueError(
            f"omni: refusing generation downgrade from {current_generation} to {gen} "
            "(use --force to override)"
        )
    commit = str(data.get("omnios_commit") or "").strip()
    if not commit:
        raise ValueError("omni: manifest is missing 'omnios_commit'")
    packages_raw = data.get("packages")
    if not isinstance(packages_raw, list):
        raise ValueError("omni: manifest 'packages' must be a list")
    clean_packages: List[Dict[str, str]] = []
    seen_names: set = set()
    for item in packages_raw:
        if not isinstance(item, dict):
            raise ValueError("omni: manifest package entry must be an object")
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        raw_file = str(item.get("file") or "").strip()
        sha = str(item.get("sha256") or "").strip().lower()
        if not name or not omnios._PKGNAME_RE.match(name):
            raise ValueError(f"omni: invalid manifest package name: {name!r}")
        if name in seen_names:
            raise ValueError(f"omni: duplicate package in manifest: {name}")
        seen_names.add(name)
        if not version:
            raise ValueError(f"omni: manifest package {name} is missing version")
        fname = omnios._sanitize_index_filename(raw_file)
        if fname is None:
            raise ValueError(f"omni: unsafe manifest package filename: {raw_file!r}")
        if not omnios._SHA256_RE.match(sha):
            raise ValueError(f"omni: manifest package {name} has invalid SHA256: {sha!r}")
        clean_packages.append({
            "name": name,
            "version": version,
            "file": fname,
            "sha256": sha,
        })
    kernel = data.get("kernel")
    clean_kernel: Optional[Dict[str, str]] = None
    if kernel is not None:
        if not isinstance(kernel, dict):
            raise ValueError("omni: manifest 'kernel' must be an object")
        kver = str(kernel.get("version") or "").strip()
        kpkg = str(kernel.get("package") or "").strip()
        ksha = str(kernel.get("sha256") or "").strip().lower()
        if not kver or not kpkg:
            raise ValueError("omni: manifest 'kernel' requires 'version' and 'package'")
        if ksha and not omnios._SHA256_RE.match(ksha):
            raise ValueError(f"omni: manifest kernel has invalid SHA256: {ksha!r}")
        clean_kernel = {"version": kver, "package": kpkg, "sha256": ksha}
    min_ver = data.get("min_omnipm_version")
    return {
        "generation": gen,
        "omnios_commit": commit,
        "omnipm_pin": str(data.get("omnipm_pin") or ""),
        "created": str(data.get("created") or ""),
        "packages": clean_packages,
        "kernel": clean_kernel,
        "config_version": str(data.get("config_version") or ""),
        "min_omnipm_version": str(min_ver).strip() if min_ver else None,
        "previous_generation": data.get("previous_generation"),
    }


_GITHUB_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+?)(?:\.git)?(?:/tree/([^/]+))?$"
)
_GITHUB_RAW = "https://raw.githubusercontent.com/{owner}/{repo}/{ref}"
_KEY_SUFFIX_HINT = ", ".join(sorted(omnios.KEY_SUFFIXES))


_GITHUB_RELEASE_TAG_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/releases/tag/([^/]+)$"
)
_GITHUB_RELEASE_LATEST_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/releases/latest$"
)
_GITHUB_RELEASE_DOWNLOAD = "https://github.com/{owner}/{repo}/releases/download/{tag}"


def normalize_repo_url(url: str) -> str:
    """Turn a GitHub page URL into a base URL that actually serves manifest.json.

    - ``github.com/<owner>/<repo>[/tree/<ref>]`` -> raw.githubusercontent.com
    - ``github.com/<owner>/<repo>/releases/tag/<tag>`` (a release *page*,
      which 404s for asset paths) -> ``.../releases/download/<tag>``
    - ``github.com/<owner>/<repo>/releases/latest`` -> the latest tag's
      download base (via the GitHub API when it can be reached)
    """
    text = (url or "").strip().rstrip("/")
    m = _GITHUB_RE.match(text)
    if m:
        owner, repo, ref = m.group(1), m.group(2), m.group(3) or "HEAD"
        # A published release usually carries manifest.json; a checkout does not.
        if ref == "HEAD":
            tag = _release_with_manifest_tag(owner, repo)
            if tag:
                return _GITHUB_RELEASE_DOWNLOAD.format(owner=owner, repo=repo, tag=tag)
        return _GITHUB_RAW.format(owner=owner, repo=repo, ref=ref)
    m = _GITHUB_RELEASE_TAG_RE.match(text)
    if m:
        owner, repo, tag = m.groups()
        return _GITHUB_RELEASE_DOWNLOAD.format(owner=owner, repo=repo, tag=tag)
    m = _GITHUB_RELEASE_LATEST_RE.match(text)
    if m:
        owner, repo = m.groups()
        tag = _latest_release_tag(owner, repo)
        if tag:
            return _GITHUB_RELEASE_DOWNLOAD.format(owner=owner, repo=repo, tag=tag)
    return text


def _release_with_manifest_tag(owner: str, repo: str) -> Optional[str]:
    """Tag of the newest release asset set that contains manifest.json, or None."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=10",
        headers={"User-Agent": f"OmniPM/{__version__}", "Accept": "application/vnd.github+json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    if not isinstance(data, list):
        return None
    for release in data:
        if not isinstance(release, dict):
            continue
        assets = release.get("assets") or []
        if any(a.get("name") == "manifest.json" for a in assets if isinstance(a, dict)):
            tag = str(release.get("tag_name") or "").strip()
            if tag:
                return tag
    return None


def _latest_release_tag(owner: str, repo: str) -> Optional[str]:
    """Tag name of the newest GitHub release for a repository, or None."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{owner}/{repo}/releases/latest",
        headers={"User-Agent": f"OmniPM/{__version__}", "Accept": "application/vnd.github+json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    tag = str(data.get("tag_name") or "").strip() if isinstance(data, dict) else ""
    return tag or None


def install_trusted_key(root: Path, key_file: Path) -> Path:
    """Install a release public key into <root>/etc/omni/keys for manifest checks."""
    src = Path(key_file)
    if not src.is_file():
        raise ValueError(f"omni: signing key file not found: {src}")
    if src.suffix.lower() not in omnios.KEY_SUFFIXES:
        raise ValueError(
            f"omni: unsupported signing key suffix {src.suffix!r} "
            f"(accepted: {_KEY_SUFFIX_HINT})"
        )
    data = src.read_bytes()
    if not data.strip():
        raise ValueError(f"omni: signing key file is empty: {src}")
    key_dir = Path(root) / omnios.KEYS_REL
    key_dir.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        try:
            os.chown(key_dir, 0, 0)
            os.chmod(key_dir, 0o755)
        except OSError:
            pass
    dest = key_dir / src.name
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o644)
    if os.geteuid() == 0:
        try:
            os.chown(tmp, 0, 0)
        except OSError:
            pass
    os.replace(tmp, dest)
    return dest


def _public_key_path(priv: Path) -> Path:
    return priv.with_name(priv.name[: -len(priv.suffix)] + ".pub" if priv.suffix else priv.name + ".pub")


def generate_release_key(
    root: Path, *, bits: int = 4096, private_path: Optional[Path] = None,
    reuse_existing: bool = True,
) -> Tuple[Path, Path]:
    """Generate a release signing keypair and trust the public half.

    The private key is written to ``private_path`` (default
    ``./omnios-release.pem``, mode 0600) and the public key is
    installed under ``<root>/etc/omni/keys/``. An existing private key is
    reused: its public half is re-derived and trusted again, so re-running
    the command is idempotent.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("omni: openssl is required to generate a signing key")
    priv = Path(private_path) if private_path else Path.cwd() / "omnios-release.pem"
    if priv.exists():
        if not reuse_existing:
            raise ValueError(f"omni: refusing to overwrite existing private key: {priv}")
        pub = _public_key_path(priv)
        proc = subprocess.run(
            [openssl, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"omni: {priv} exists but is not a usable private key "
                f"({proc.stderr.strip() or proc.returncode}); remove it or pass "
                "--key <public-key-file> to trust an existing key"
            )
        os.chmod(priv, 0o600)
        return priv, install_trusted_key(root, pub)
    proc = subprocess.run(
        [openssl, "genpkey", "-algorithm", "RSA",
         "-pkeyopt", f"rsa_keygen_bits:{int(bits)}", "-out", str(priv)],
        capture_output=True, text=True, timeout=600, check=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            f"omni: openssl key generation failed: {proc.stderr.strip() or proc.returncode}"
        )
    os.chmod(priv, 0o600)
    pub = _public_key_path(priv)
    proc = subprocess.run(
        [openssl, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if proc.returncode != 0:
        try:
            priv.unlink()
        except OSError:
            pass
        raise ValueError(
            f"omni: openssl could not derive the public key: {proc.stderr.strip() or proc.returncode}"
        )
    dest = install_trusted_key(root, pub)
    return priv, dest


def _fetch_verified_manifest(root: Path, repo_url: str) -> Tuple[bytes, Dict[str, Any], str]:
    """Fetch manifest.json over HTTPS and verify its detached signature."""
    repo_url = normalize_repo_url(repo_url)
    if not repo_url.lower().startswith("https://"):
        raise ValueError(f"omni: refusing insecure upgrade repo URL (use https://): {repo_url}")
    keys = omnios._trusted_keys(root)
    if not keys:
        key_dir = Path(root) / omnios.KEYS_REL
        raise ValueError(
            f"omni: refusing unverified manifest: no trusted signing keys in {key_dir}\n"
            f"  Install the release public key there ({_KEY_SUFFIX_HINT}; root-owned "
            "and not group/world writable), or run `omni upgrade --key release.pub`.\n"
            "  (`omni upgrade --key` with no path generates a new keypair for you.)\n"
            f"  The repo must also serve manifest.json plus one of: {', '.join(_MANIFEST_SIG_NAMES)}."
        )
    base_url = repo_url.rstrip("/")
    manifest_url = f"{base_url}/manifest.json"
    req = urllib.request.Request(
        manifest_url, headers={"User-Agent": f"OmniPM/{__version__}"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            manifest_bytes = omnios._read_limited(r, omnios._MAX_INDEX_BYTES, "manifest.json")
    except urllib.error.HTTPError as e:
        hint = ""
        if "/releases/tag/" in manifest_url:
            hint = (
                " A release *page* (…/releases/tag/<tag>) does not serve assets; use "
                "…/releases/download/<tag> or …/releases/latest."
            )
        elif manifest_url.startswith("https://raw.githubusercontent.com/"):
            parts = manifest_url.split("/")
            if len(parts) > 5:
                hint = (
                    " A repository checkout has no release manifest; use the published asset "
                    f"base: https://github.com/{parts[3]}/{parts[4]}/releases/download/<tag>."
                )
        raise ValueError(
            f"omni: {manifest_url} returned HTTP {e.code} {e.reason}. The --repo URL must be a "
            "release directory that serves manifest.json and a detached signature "
            f"({', '.join(_MANIFEST_SIG_NAMES)}).{hint}"
        ) from e
    except OSError as e:
        raise ValueError(f"omni: could not fetch {manifest_url}: {e}") from e
    with tempfile.TemporaryDirectory(prefix="omni-manifest-sig-") as td:
        mpath = Path(td) / "manifest.json"
        mpath.write_bytes(manifest_bytes)
        saw_sig = False
        verified = False
        for sig_name in _MANIFEST_SIG_NAMES:
            try:
                sreq = urllib.request.Request(
                    f"{base_url}/{sig_name}", headers={"User-Agent": f"OmniPM/{__version__}"}
                )
                with urllib.request.urlopen(sreq, timeout=15) as r:
                    sig_bytes = omnios._read_limited(r, omnios._MAX_INDEX_BYTES, sig_name)
            except Exception:
                continue
            saw_sig = True
            spath = Path(td) / sig_name
            spath.write_bytes(sig_bytes)
            if omnios._verify_sig_with_keys(mpath, spath, sig_name, keys):
                verified = True
                break
        if not saw_sig:
            raise ValueError("omni: manifest.json is missing a detached signature")
        if not verified:
            raise ValueError("omni: manifest.json signature verification failed")
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    try:
        parsed = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"omni: invalid manifest.json: {e}") from e
    return manifest_bytes, parsed, digest


def scan_repos_conf(root: Path = Path("/")) -> Dict[str, List[str]]:
    """Classify <root>/etc/omni/repos.conf entries for signed upgrades.

    Trailing inline comments are stripped; an entry is an HTTPS repo, an
    insecure remote, or a local repo directory.
    """
    conf = Path(root) / omnios.REPOS_CONF
    found: Dict[str, List[str]] = {"https": [], "insecure": [], "local": []}
    if not conf.is_file():
        return found
    for line in conf.read_text(encoding="utf-8", errors="ignore").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        # URLs never contain whitespace, so the first token is the entry.
        token = text.split()[0]
        if token.lower().startswith("https://"):
            found["https"].append(token)
        elif "://" in token:
            found["insecure"].append(token)
        else:
            found["local"].append(token)
    return found


def default_remote_repo(root: Path = Path("/")) -> Optional[str]:
    entries = scan_repos_conf(root)
    return entries["https"][0] if entries["https"] else None


def remote_repo_problem(root: Path = Path("/")) -> str:
    """Explain why no HTTPS upgrade repo could be determined for this root."""
    conf = Path(root) / omnios.REPOS_CONF
    if not conf.is_file():
        return (
            f"{conf} does not exist, so `omni upgrade` has no signed release repo "
            "to read a manifest from."
        )
    entries = scan_repos_conf(root)
    if entries["insecure"]:
        return (
            f"{conf} only has an insecure remote ({entries['insecure'][0]}); "
            "generation upgrades require https://."
        )
    if entries["local"]:
        return (
            f"{conf} only lists local repo directories ({entries['local'][0]}), "
            "which cannot carry a signed release manifest."
        )
    return f"{conf} has no repo entries."


def _boot_free_bytes(root: Path) -> Optional[int]:
    boot = Path(root) / "boot"
    if not boot.exists():
        return None
    try:
        st = os.statvfs(boot)
        return int(st.f_bavail) * int(st.f_frsize)
    except OSError:
        return None


def plan_upgrade(
    root: Path,
    manifest: Dict[str, Any],
    *,
    manifest_sha256: str,
    repo_url: str,
    force: bool = False,
) -> UpgradePlan:
    root = Path(root)
    current = load_generation(root)
    current_gen = int(current["generation"]) if current and "generation" in current else None
    current_commit = str(current.get("omnios_commit") or "unknown") if current else "unadopted"
    valid = validate_manifest(manifest, current_generation=current_gen, force=force)
    db = omnios.load_db(root)
    upgrades: List[Tuple[str, str, str, str, str]] = []
    installs: List[Tuple[str, str, str, str]] = []
    reboot_reasons: List[str] = []

    for pkg in valid["packages"]:
        name = pkg["name"]
        new_ver = pkg["version"]
        entry = db.get(name)
        if not isinstance(entry, dict):
            installs.append((name, new_ver, pkg["file"], pkg["sha256"]))
            continue
        old_ver = str(entry.get("version") or "")
        if old_ver != new_ver:
            upgrades.append((name, old_ver, new_ver, pkg["file"], pkg["sha256"]))
            if name in _REBOOT_PACKAGES and name not in reboot_reasons:
                reboot_reasons.append(name)

    kernel_change: Optional[Tuple[str, str]] = None
    m_kernel = valid.get("kernel")
    if m_kernel:
        old_k = str((current or {}).get("kernel") or "")
        new_k = m_kernel["version"]
        if old_k != new_k:
            kernel_change = (old_k or "unknown", new_k)
            if "kernel" not in reboot_reasons:
                reboot_reasons.append("kernel")

    return UpgradePlan(
        current_generation=current_gen,
        target_generation=valid["generation"],
        current_commit=current_commit,
        target_commit=valid["omnios_commit"],
        manifest_sha256=manifest_sha256,
        repo_url=repo_url,
        upgrades=upgrades,
        installs=installs,
        kernel_change=kernel_change,
        reboot_reasons=reboot_reasons,
        min_omnipm_version=valid.get("min_omnipm_version"),
        omnipm_pin=valid.get("omnipm_pin") or "",
        download_count=len(upgrades) + len(installs),
        boot_free_bytes=_boot_free_bytes(root),
    )


def format_upgrade_plan(plan: UpgradePlan) -> List[str]:
    cur_gen = "unadopted" if plan.current_generation is None else str(plan.current_generation)
    lines = [
        f"OmniOS Upgrade: generation {cur_gen} ({plan.current_commit}) -> "
        f"{plan.target_generation} ({plan.target_commit})",
        f"Manifest SHA256: {plan.manifest_sha256}",
        f"Repo: {plan.repo_url}",
    ]
    if plan.omnipm_pin:
        lines.append(
            f"OmniPM pin: {plan.omnipm_pin[:12]} (this generation expects that OmniPM commit)"
        )
    if plan.upgrades:
        lines.append(f"Package upgrades ({len(plan.upgrades)}):")
        for name, old_ver, new_ver, _f, _s in plan.upgrades[:30]:
            lines.append(f"  {name}: {old_ver} -> {new_ver}")
        if len(plan.upgrades) > 30:
            lines.append(f"  ... and {len(plan.upgrades) - 30} more")
    if plan.installs:
        lines.append(f"New packages ({len(plan.installs)}):")
        for name, new_ver, _f, _s in plan.installs[:30]:
            lines.append(f"  {name}: {new_ver}")
        if len(plan.installs) > 30:
            lines.append(f"  ... and {len(plan.installs) - 30} more")
    if plan.kernel_change:
        lines.append(f"Kernel: {plan.kernel_change[0]} -> {plan.kernel_change[1]}")
    if plan.boot_free_bytes is not None:
        mib = plan.boot_free_bytes / (1024 * 1024)
        lines.append(f"/boot free space: {mib:.1f} MiB")
    if plan.reboot_reasons:
        lines.append("Reboot recommended after upgrade: " + ", ".join(plan.reboot_reasons))
    if not plan.upgrades and not plan.installs and not plan.kernel_change:
        lines.append("System is already at this generation.")
    return lines


def _backup_state(root: Path, current_gen: Optional[Dict[str, Any]]) -> Path:
    """Create a state backup before applying a generation upgrade."""
    gen_label = str((current_gen or {}).get("generation", "pre"))
    bdir = root / STATE_BACKUP_REL / f"gen-{gen_label}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    bdir.mkdir(parents=True, exist_ok=True)
    db_file = root / omnios.DB_REL
    if db_file.is_file():
        shutil.copy2(db_file, bdir / "installed.json")
    gen_file = generation_path(root)
    if gen_file.is_file():
        shutil.copy2(gen_file, bdir / "generation.json")
    # Best-effort Btrfs snapshot when upgrading the real root on Btrfs.
    if root.resolve() == Path("/").resolve() and shutil.which("btrfs"):
        snap_dir = root / ".snapshots"
        try:
            snap_dir.mkdir(parents=True, exist_ok=True)
            snap_path = snap_dir / bdir.name
            proc = subprocess.run(
                ["btrfs", "subvolume", "snapshot", "-r", "/", str(snap_path)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            if proc.returncode == 0:
                (bdir / "btrfs-snapshot").write_text(str(snap_path) + "\n", encoding="utf-8")
        except (OSError, subprocess.SubprocessError):
            pass
    return bdir


def _download_manifest_packages(
    root: Path, repo_url: str, items: List[Tuple[str, str, str]]
) -> Dict[str, Path]:
    """Download and SHA256-verify every needed package BEFORE modifying /."""
    cache = root / omnios.CACHE_REL / omnios._url_key(repo_url)
    cache.mkdir(parents=True, exist_ok=True)
    base_url = repo_url.rstrip("/")
    downloaded: Dict[str, Path] = {}
    pending: List[Tuple[str, Path, Optional[str], Dict[str, str]]] = []
    for name, fname, expected_sha in items:
        dest = cache / fname
        if dest.is_file():
            try:
                if omnios._cached_sha256(dest) == expected_sha:
                    downloaded[name] = dest
                    continue
            except OSError:
                pass
        pending.append((fname, dest, expected_sha, {"User-Agent": f"OmniPM/{__version__}"}))
    failures = omnios._download_packages(base_url, pending)
    if failures:
        fname, err = failures[0]
        raise ValueError(
            err if "SHA256 mismatch" in err else f"omni: could not download {fname}: {err}"
        )
    by_filename = {fname: name for name, fname, _sha in items}
    for fname, _dest, _sha, _headers in pending:
        name = by_filename.get(fname)
        if name is not None:
            downloaded[name] = cache / fname
    return downloaded


def execute_upgrade(
    root: Path,
    plan: UpgradePlan,
    manifest: Dict[str, Any],
    *,
    force: bool = False,
) -> Dict[str, Any]:
    """Download, verify, snapshot, apply packages, and atomically record generation."""
    root = Path(root)
    # Re-validate the manifest so a swapped or edited manifest can never be
    # applied against a plan the user already reviewed.
    validated = validate_manifest(manifest, force=True)
    if (
        validated["generation"] != plan.target_generation
        or validated["omnios_commit"] != plan.target_commit
    ):
        raise ValueError(
            "omni: manifest does not match the reviewed upgrade plan "
            f"(plan: generation {plan.target_generation} {plan.target_commit}, "
            f"manifest: generation {validated['generation']} {validated['omnios_commit']})"
        )
    manifest_pkgs = {p["name"]: p for p in validated["packages"]}
    planned_pkgs = [
        (name, new, fname, sha) for name, _old, new, fname, sha in plan.upgrades
    ] + [(name, new, fname, sha) for name, new, fname, sha in plan.installs]
    for name, new, fname, sha in planned_pkgs:
        item = manifest_pkgs.get(name)
        if item is None or (item["version"], item["file"], item["sha256"]) != (new, fname, sha):
            raise ValueError(
                "omni: manifest does not match the reviewed upgrade plan "
                f"(package list changed for {name})"
            )
    if plan.kernel_change:
        kernel = validated.get("kernel") or {}
        if kernel.get("version") != plan.kernel_change[1]:
            raise ValueError(
                "omni: manifest does not match the reviewed upgrade plan "
                "(kernel changed)"
            )
    if plan.min_omnipm_version and omnios._ver_key(__version__) < omnios._ver_key(plan.min_omnipm_version):
        raise ValueError(
            f"omni: manifest requires OmniPM >= {plan.min_omnipm_version} (running {__version__})"
        )
    needed: List[Tuple[str, str, str]] = [
        (name, fname, sha) for name, _old, _new, fname, sha in plan.upgrades
    ] + [
        (name, fname, sha) for name, _new, fname, sha in plan.installs
    ]
    downloaded = _download_manifest_packages(root, plan.repo_url, needed)
    current = load_generation(root)
    backup_dir = _backup_state(root, current)

    # Apply packages in manifest order; base packages only come from the
    # signed manifest itself (never via converted foreign packages).
    pkg_paths = [downloaded[name] for name, _f, _s in needed]
    for path in pkg_paths:
        rc = omnios.install_local_package(
            path, root=root, force=False, allow_replace=True, allow_base=True
        )
        if rc != 0:
            raise RuntimeError(f"omni: failed installing {path.name} (backup saved at {backup_dir})")

    new_kernel = (
        manifest["kernel"]["version"]
        if isinstance(manifest.get("kernel"), dict) and manifest["kernel"].get("version")
        else str((current or {}).get("kernel") or "")
    )
    new_state: Dict[str, Any] = {
        "generation": plan.target_generation,
        "omnios_commit": plan.target_commit,
        "omnipm_version": __version__,
        "manifest_sha256": plan.manifest_sha256,
        "installed_at": _now_iso(),
        "kernel": new_kernel,
        "previous_generation": (current or {}).get("generation"),
        "backup": str(backup_dir),
    }
    save_generation(root, new_state)
    return new_state


def rollback_generation(root: Path = Path("/")) -> Dict[str, Any]:
    """Restore DB and generation marker from the previous upgrade backup."""
    root = Path(root)
    current = load_generation(root)
    if not current:
        raise ValueError("omni: no generation.json found; nothing to roll back")
    backup = current.get("backup")
    if not backup:
        raise ValueError("omni: current generation has no recorded backup to roll back to")
    bdir = Path(str(backup))
    allowed_root = (root / STATE_BACKUP_REL).resolve()
    bdir_resolved = bdir.resolve()
    if bdir_resolved != allowed_root and allowed_root not in bdir_resolved.parents:
        raise ValueError(
            f"omni: refusing backup outside {allowed_root}: {bdir}"
        )
    if not bdir_resolved.is_dir():
        raise ValueError(f"omni: recorded backup directory does not exist: {bdir}")
    prev_gen = bdir / "generation.json"
    prev_db = bdir / "installed.json"
    if not prev_gen.is_file():
        raise ValueError(f"omni: backup is missing generation.json: {bdir}")
    if prev_db.is_file():
        db_target = root / omnios.DB_REL
        db_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(prev_db, db_target)
    state = json.loads(prev_gen.read_text(encoding="utf-8"))
    save_generation(root, state)
    return state
