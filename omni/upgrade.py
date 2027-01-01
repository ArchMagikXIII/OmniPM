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
import posixpath
import re
import shutil
import subprocess
import sys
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
    tmp: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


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
    for kname in ("kernel-cachyos-rc", "kernel-cachyos", "linux-omnios", "linux-cachyos", "linux-cachyos-rc", "linux"):
        entry = db.get(kname)
        if isinstance(entry, dict) and entry.get("version"):
            kernel = str(entry["version"])
            break
    if not kernel and root.resolve() == Path("/").resolve():
        kernel = platform.release()
    omnipm_commit = ""
    pin_file = root / "etc/omni/omnipm-commit"
    try:
        if pin_file.is_file():
            omnipm_commit = pin_file.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        omnipm_commit = ""
    state: Dict[str, Any] = {
        "generation": 0,
        "omnios_commit": "adopted",
        "omnipm_version": __version__,
        "omnipm_commit": omnipm_commit,
        "manifest_sha256": None,
        "installed_at": _now_iso(),
        "kernel": kernel,
        "previous_generation": None,
        "backup": None,
    }
    save_generation(root, state)
    return state


def _manifest_name_list(data: Dict[str, Any], field: str) -> List[str]:
    """Parse an optional manifest package-name list (``install``/``remove``)."""
    raw = data.get(field)
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"omni: manifest '{field}' must be a list of package names")
    out: List[str] = []
    seen: set = set()
    for item in raw:
        name = str(item or "").strip()
        if not name or not omnios._PKGNAME_RE.match(name):
            raise ValueError(f"omni: invalid package name in manifest '{field}': {name!r}")
        if name in seen:
            raise ValueError(f"omni: duplicate package name in manifest '{field}': {name}")
        seen.add(name)
        out.append(name)
    return out


def validate_manifest(
    data: Any,
    *,
    current_generation: Optional[int] = None,
    current_commit: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Validate an OmniOS release manifest strictly.

    The manifest ``packages`` list is the release *catalog*. A generation
    upgrade must not install the whole catalog: it upgrades only packages
    already installed, plus the explicit ``install`` adds listed in the
    manifest, and removes the explicit ``remove`` list. Equal generations are
    a replay and are refused unless forced; when the manifest records a
    ``previous_generation`` it must chain from the current generation
    (adopted generation-0 baselines have no manifest lineage and skip the
    chain check).
    """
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
    if current_generation is not None and gen == current_generation and not force:
        raise ValueError(
            f"omni: refusing to re-apply generation {gen}: the system is already "
            "at this generation (replay refused; use --force to override)"
        )
    prev_gen_raw = data.get("previous_generation")
    if (
        current_generation is not None
        and prev_gen_raw is None
        and not force
        and current_commit != "adopted"
        and current_generation > 0
    ):
        # Block 5: an absent previous_generation must not skip the chain
        # check (1->99 was allowed). A lineage generation (>=1) requires
        # the manifest to name its predecessor; adopted gen-0 baselines
        # have no manifest lineage and may adopt any first generation.
        raise ValueError(
            "omni: refusing generation upgrade: manifest is missing "
            "'previous_generation' (broken generation chain; use --force to override)"
        )
    if (
        current_generation is not None
        and prev_gen_raw is not None
        and not force
        and current_commit != "adopted"
    ):
        try:
            prev_gen = int(prev_gen_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            raise ValueError("omni: manifest 'previous_generation' must be an integer")
        if prev_gen != current_generation:
            raise ValueError(
                "omni: refusing generation upgrade: manifest generation "
                f"{gen} follows generation {prev_gen}, but this system is at "
                f"generation {current_generation} (broken generation chain; "
                "use --force to override)"
            )
    commit = str(data.get("omnios_commit") or "").strip()
    if not commit:
        raise ValueError("omni: manifest is missing 'omnios_commit'")
    packages_raw = data.get("packages")
    if not isinstance(packages_raw, list):
        raise ValueError("omni: manifest 'packages' must be a list")
    clean_packages: List[Dict[str, str]] = []
    seen_names: set = set()
    seen_files: Dict[str, str] = {}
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
        if fname in seen_files:
            raise ValueError(
                f"omni: duplicate package file in manifest: {fname} "
                f"(already listed for {seen_files[fname]})"
            )
        seen_files[fname] = name
        if not omnios._SHA256_RE.match(sha):
            raise ValueError(f"omni: manifest package {name} has invalid SHA256: {sha!r}")
        clean_packages.append({
            "name": name,
            "version": version,
            "file": fname,
            "sha256": sha,
            # Only manifest-listed *base* packages may replace files owned by
            # other packages or replace base-system files during an upgrade.
            "base": bool(item.get("base")),
        })
    install_names = _manifest_name_list(data, "install")
    remove_names = _manifest_name_list(data, "remove")
    for name in install_names:
        if name not in seen_names:
            raise ValueError(
                f"omni: manifest 'install' lists {name}, which is not in the "
                "manifest package catalog"
            )
    overlap = sorted(set(install_names) & set(remove_names))
    if overlap:
        raise ValueError(
            f"omni: manifest lists {overlap[0]} in both 'install' and 'remove'"
        )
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
        if not omnios._PKGNAME_RE.match(kpkg):
            raise ValueError(f"omni: manifest kernel has invalid package name: {kpkg!r}")
        if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in kver):
            raise ValueError(f"omni: manifest kernel has invalid version: {kver!r}")
        if not ksha or not omnios._SHA256_RE.match(ksha):
            raise ValueError(f"omni: manifest kernel has invalid SHA256: {ksha!r}")
        # The kernel block is an identity claim about a catalog package:
        # it must name a package the signed catalog actually contains,
        # and its digest must match that catalog entry. A kernel block
        # pointing outside the catalog (or at a different payload) would
        # let generation state record a kernel the manifest never
        # proved. (2026-12-30 audit follow-up.)
        _kcat = next((p for p in clean_packages if p["name"] == kpkg), None)
        if _kcat is None:
            raise ValueError(
                f"omni: manifest kernel package {kpkg!r} is not in the "
                "signed package catalog"
            )
        if _kcat["sha256"] != ksha:
            raise ValueError(
                f"omni: manifest kernel SHA256 does not match catalog "
                f"entry for {kpkg}: {ksha} != {_kcat['sha256']}"
            )
        clean_kernel = {"version": kver, "package": kpkg, "sha256": ksha}
    min_ver = data.get("min_omnipm_version")
    if min_ver is not None and str(min_ver).strip():
        if not re.fullmatch(r"\d+(\.\d+)*", str(min_ver).strip()):
            raise ValueError(
                f"omni: manifest min_omnipm_version is not a numeric "
                f"version: {str(min_ver).strip()!r}"
            )
    return {
        "generation": gen,
        "omnios_commit": commit,
        "omnipm_pin": str(data.get("omnipm_pin") or ""),
        "created": str(data.get("created") or ""),
        "packages": clean_packages,
        "install": install_names,
        "remove": remove_names,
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
    if b"PRIVATE KEY" in data:
        raise ValueError(
            f"omni: refusing to install {src} as a trusted key: it contains "
            "private key material. Only the public half may be trusted; keep "
            "the private key secret and offline."
        )
    key_dir = Path(root) / omnios.KEYS_REL
    key_dir.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        try:
            os.chown(key_dir, 0, 0)
            os.chmod(key_dir, 0o755)
        except OSError:
            pass
    dest = key_dir / src.name
    tmp: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=dest.name + ".", suffix=".tmp", dir=str(key_dir)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        tmp.write_bytes(data)
        os.chmod(tmp, 0o644)
        if os.geteuid() == 0:
            try:
                os.chown(tmp, 0, 0)
            except OSError:
                pass
        os.replace(tmp, dest)
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise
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
    valid = validate_manifest(
        manifest,
        current_generation=current_gen,
        current_commit=str(current.get("omnios_commit") or "") if current else None,
        force=force,
    )
    db = omnios.load_db(root)
    upgrades: List[Tuple[str, str, str, str, str]] = []
    installs: List[Tuple[str, str, str, str]] = []
    reboot_reasons: List[str] = []
    explicit_adds = set(valid.get("install") or [])
    explicit_removes = set(valid.get("remove") or [])

    for pkg in valid["packages"]:
        name = pkg["name"]
        new_ver = pkg["version"]
        entry = db.get(name)
        if not isinstance(entry, dict):
            # The catalog is not the generation set: uninstalled catalog
            # packages are only installed when the manifest explicitly adds
            # them for this generation.
            if name in explicit_adds:
                installs.append((name, new_ver, pkg["file"], pkg["sha256"]))
            continue
        if name in explicit_removes:
            continue
        old_ver = str(entry.get("version") or "")
        if old_ver != new_ver:
            # Refuse downgrades in the plan, before anything is downloaded
            # or applied, instead of failing mid-transaction.
            if omnios._ver_key(new_ver) < omnios._ver_key(old_ver) and not force:
                raise ValueError(
                    f"omni: refusing to downgrade {name} from {old_ver} to "
                    f"{new_ver} as part of a generation upgrade (use --force to override)"
                )
            upgrades.append((name, old_ver, new_ver, pkg["file"], pkg["sha256"]))
            if name in _REBOOT_PACKAGES and name not in reboot_reasons:
                reboot_reasons.append(name)
        elif str(entry.get("sha256") or "").lower() not in ("", pkg["sha256"]):
            # Same version, different signed payload: a rebuild. Apply it
            # (old == new in the tuple marks a rebuild to execute_upgrade).
            upgrades.append((name, old_ver, new_ver, pkg["file"], pkg["sha256"]))

    removals: List[str] = [
        name for name in valid.get("remove") or []
        if isinstance(db.get(name), dict)
    ]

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
        removals=removals,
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
    # Block 5: dry-run/plan output never silently truncates. Every
    # upgrade/install/removal is listed (counts in headers, full rows).
    if plan.upgrades:
        lines.append(f"Package upgrades ({len(plan.upgrades)}):")
        for name, old_ver, new_ver, _f, _s in plan.upgrades:
            lines.append(f"  {name}: {old_ver} -> {new_ver}")
    if plan.installs:
        lines.append(f"New packages ({len(plan.installs)}):")
        for name, new_ver, _f, _s in plan.installs:
            lines.append(f"  {name}: {new_ver}")
    if plan.removals:
        lines.append(f"Removed packages ({len(plan.removals)}):")
        for name in plan.removals:
            lines.append(f"  {name}")
    if plan.kernel_change:
        lines.append(f"Kernel: {plan.kernel_change[0]} -> {plan.kernel_change[1]}")
    if plan.boot_free_bytes is not None:
        mib = plan.boot_free_bytes / (1024 * 1024)
        lines.append(f"/boot free space: {mib:.1f} MiB")
    if plan.reboot_reasons:
        lines.append("Reboot recommended after upgrade: " + ", ".join(plan.reboot_reasons))
    if not plan.upgrades and not plan.installs and not plan.removals and not plan.kernel_change:
        if plan.current_generation is not None and plan.target_generation == plan.current_generation:
            lines.append("System is already at this generation.")
        elif plan.current_generation is not None and plan.target_generation is not None and plan.target_generation > plan.current_generation:
            lines.append(
                f"No package changes needed: installed packages already match "
                f"generation {plan.target_generation}; applying advances the "
                f"generation state {plan.current_generation} -> {plan.target_generation}."
            )
        else:
            lines.append("No package changes needed.")
    return lines


UPDATE_SNAPSHOT_PREFIX = "omni-update-"
UPDATE_SNAPSHOT_MAX = 3
UPDATE_SNAPSHOT_DELETE_BATCH = 2


def _run_btrfs(args: List[str], timeout: int = 120):
    """Run a btrfs command, using sudo when not root. Returns None on failure."""
    btrfs = shutil.which("btrfs")
    if not btrfs:
        return None
    cmd = [btrfs, *args]
    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if not sudo:
            print(
                "[omni] Warning: sudo is required to manage Btrfs snapshots.",
                file=sys.stderr,
            )
            return None
        cmd = [sudo, *cmd]
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[omni] Warning: btrfs command failed to run: {e}", file=sys.stderr)
        return None


def prune_update_snapshots(
    root: Path = Path("/"),
    *,
    max_keep: int = UPDATE_SNAPSHOT_MAX,
    delete_batch: int = UPDATE_SNAPSHOT_DELETE_BATCH,
) -> List[Path]:
    """Prune old ``omni-update-*`` snapshots in ``<root>/.snapshots``.

    When the count reaches ``max_keep`` (3), the oldest ``delete_batch`` (2)
    snapshots are removed. This keeps the 2 newest and holds at most 3.
    Each snapshot is roughly the size of the root filesystem changes since
    it was taken, so keeping many of them wastes tens of GB.
    Other directories in ``.snapshots`` are left untouched.
    """
    snap_dir = Path(root) / ".snapshots"
    snap_dirs = [snap_dir]
    alt = Path(root) / "snapshots"
    if alt.is_dir():
        snap_dirs.append(alt)
    if not snap_dir.is_dir() and not any(d.is_dir() for d in snap_dirs):
        return []
    snaps = []
    for _d in snap_dirs:
        if _d.is_dir():
            snaps.extend(
                p for p in _d.iterdir()
                if p.name.startswith(UPDATE_SNAPSHOT_PREFIX)
                and p.is_dir()
                and not p.is_symlink()
            )
    snaps = sorted(snaps, key=lambda p: p.name)
    removed: List[Path] = []

    def _delete_batch(batch: List[Path]) -> None:
        for snap in batch:
            proc = _run_btrfs(["subvolume", "delete", str(snap)])
            if proc is not None and proc.returncode == 0:
                removed.append(snap)
                print(f"[omni] Removed old Btrfs snapshot: {snap}")
            else:
                detail = ""
                if proc is not None:
                    detail = (proc.stderr or proc.stdout or "").strip()
                print(
                    f"[omni] Warning: could not remove old Btrfs snapshot {snap}"
                    + (f": {detail}" if detail else ""),
                    file=sys.stderr,
                )

    if len(snaps) >= max_keep:
        batch = snaps[:delete_batch]
        _delete_batch(batch)
        snaps = snaps[delete_batch:]
    while len(snaps) > max_keep:
        batch = snaps[:delete_batch]
        _delete_batch(batch)
        snaps = snaps[delete_batch:]
    return removed


def create_update_snapshot(
    root: Path = Path("/"),
    *,
    max_keep: int = UPDATE_SNAPSHOT_MAX,
    delete_batch: int = UPDATE_SNAPSHOT_DELETE_BATCH,
) -> Optional[Path]:
    """Create a read-only Btrfs snapshot of ``root`` before ``omni update``.

    Snapshots live in ``<root>/.snapshots/omni-update-<timestamp>``. If
    ``btrfs`` is not available or the snapshot fails, this returns None and
    prints a warning; the update can still continue.
    """
    root = Path(root)
    btrfs = shutil.which("btrfs")
    if not btrfs:
        return None
    snap_dir = root / ".snapshots"
    try:
        snap_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"[omni] Warning: cannot create {snap_dir}: {e}", file=sys.stderr)
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"{UPDATE_SNAPSHOT_PREFIX}{stamp}"
    target = snap_dir / name
    suffix = 1
    while target.exists() or target.is_symlink():
        name = f"{UPDATE_SNAPSHOT_PREFIX}{stamp}-{suffix}"
        target = snap_dir / name
        suffix += 1
    proc = _run_btrfs(["subvolume", "snapshot", "-r", str(root), str(target)])
    if proc is None or proc.returncode != 0:
        detail = ""
        if proc is not None:
            detail = (proc.stderr or proc.stdout or "").strip()
        print(
            "[omni] Warning: could not create Btrfs snapshot"
            + (f": {detail}" if detail else ""),
            file=sys.stderr,
        )
        return None
    prune_update_snapshots(root, max_keep=max_keep, delete_batch=delete_batch)
    return target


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
                # Strong hash, not the size/mtime memo: a cache write must
                # never be able to make a substituted file look verified.
                if omnios._sha256_file(dest) == expected_sha:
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


_PROTECTED_PREFIXES = ("etc/omni/keys/",)
_PROTECTED_FILES = frozenset({
    "etc/omni/generation.json",
    "etc/omni/repos.conf",
    "etc/omni/omnipm-commit",
})
_OMNIPM_OWNED_FILES = frozenset({"etc/omni/omnipm-commit"})


def _is_protected_path(rel: str, pkgname: str) -> bool:
    """Paths a generation upgrade may never overwrite, whatever the package.

    Trusted signing keys and the upgrade state itself are off limits to every
    package; ``/usr/bin/omni`` may only be shipped by the OmniPM package
    itself.
    """
    rel = omnios._norm(rel)
    if rel.startswith(_PROTECTED_PREFIXES):
        return True
    if rel in _OMNIPM_OWNED_FILES and pkgname in ("omni", "omnipm"):
        return False
    if rel in _PROTECTED_FILES:
        return True
    if rel == "usr/bin/omni" and pkgname not in ("omni", "omnipm"):
        return True
    return False


def _topo_order_planned(
    items: List[Tuple[str, str, str, str]],
    infos: Dict[str, Dict[str, Any]],
) -> List[Tuple[str, str, str, str]]:
    """Order planned packages dependencies-first (graph from .PKGINFO)."""
    planned = {name for name, _v, _f, _s in items}
    by_name = {name: item for item in items for name, *_rest in [item]}
    ordered: List[Tuple[str, str, str, str]] = []
    state: Dict[str, int] = {}

    def visit(name: str, chain: List[str]) -> None:
        if state.get(name) == 2:
            return
        if state.get(name) == 1:
            raise ValueError(
                "omni: dependency cycle in upgrade manifest: "
                + " -> ".join(chain + [name])
            )
        state[name] = 1
        for dep in infos.get(name, {}).get("depends") or []:
            base = omnios._dep_base(dep)
            if base in planned and base != name:
                visit(base, chain + [name])
        state[name] = 2
        ordered.append(by_name[name])

    for name, _v, _f, _s in items:
        visit(name, [])
    return ordered


def _preflight_upgrade_apply(
    root: Path,
    items: List[Tuple[str, str, str, str]],
    downloaded: Dict[str, Path],
    manifest_pkgs: Dict[str, Dict[str, Any]],
    removals: List[str],
    *,
    force: bool = False,
) -> List[Tuple[str, str, str, str]]:
    """Verify the whole transaction before modifying the root.

    Re-hashes every downloaded package against the signed manifest, confines
    dependencies to the manifest set plus already-installed packages,
    refuses protected paths and file-ownership conflicts, and checks that
    removals do not strand installed dependents. Returns the apply order
    (dependencies first). Raises ValueError listing the problems; the root
    is untouched when this raises.
    """
    root = Path(root)
    db = omnios.load_db(root)
    planned = {name for name, _v, _f, _s in items}
    errors: List[str] = []
    infos: Dict[str, Dict[str, Any]] = {}

    def dep_satisfied(base: str) -> bool:
        if base in omnios.BASE_PACKAGES:
            return True
        entry = db.get(base)
        if isinstance(entry, dict):
            return True
        for other_name, other in db.items():
            if not isinstance(other, dict):
                continue
            if base in {omnios._dep_base(p) for p in other.get("provides") or []}:
                return True
        return False

    for name, _ver, _fname, sha in items:
        path = downloaded.get(name)
        if path is None or not path.is_file():
            errors.append(f"{name}: package file missing after download")
            continue
        try:
            if omnios._sha256_file(path) != sha:
                errors.append(f"{name}: SHA256 mismatch against signed manifest")
                continue
        except OSError as exc:
            errors.append(f"{name}: cannot hash package file: {exc}")
            continue
        info = omnios.read_pkginfo(path)
        if not info or not info.get("pkgname"):
            errors.append(f"{name}: unreadable .PKGINFO in downloaded package")
            continue
        # Block 5: .PKGINFO identity must match the signed manifest entry
        # (name, version, arch from the payload itself checked at apply).
        _mpkg = manifest_pkgs.get(name) or {}
        if str(info.get("pkgname")) != name or (
            _mpkg.get("version") and str(info.get("pkgver") or "") != str(_mpkg.get("version"))
        ):
            errors.append(
                f"{name}: .PKGINFO identity {info.get('pkgname')}-{info.get('pkgver')} "
                f"does not match signed manifest {name}-{_mpkg.get('version') or '?'}; refusing"
            )
            continue
        infos[name] = info
        for dep in info.get("depends") or []:
            base, dep_op, dep_ver = omnios._parse_dep_constraint(dep)
            if not base:
                continue
            if base in planned:
                # Versioned dep inside the plan: the planned manifest
                # version (or its provides) must satisfy the constraint.
                _target = manifest_pkgs.get(base) or {}
                _tentry = {"pkgver": _target.get("version"),
                           "provides": (infos.get(base) or {}).get("provides") or []}
                if dep_op and dep_ver and not omnios._provides_satisfies(_tentry, dep_op, dep_ver):
                    errors.append(
                        f"{name}: dependency {dep} is not satisfied by planned "
                        f"{base}-{_target.get('version') or '?'}"
                    )
                continue
            if base in omnios.BASE_PACKAGES:
                continue
            _db_entry = db.get(base)
            if isinstance(_db_entry, dict) and (
                not (dep_op and dep_ver) or omnios._provides_satisfies(_db_entry, dep_op, dep_ver)
            ):
                continue
            if dep_satisfied(base) and not (dep_op and dep_ver):
                continue
            errors.append(
                f"{name}: dependency {dep} is neither in the signed manifest "
                "set nor already installed at a satisfying version; refusing "
                "to fetch it from an unpinned repo during a generation upgrade"
            )

    try:
        ordered = _topo_order_planned(items, infos) if not errors else items
    except ValueError as exc:
        errors.append(str(exc))
        ordered = items

    # Simulated ownership over DB + planned packages, in apply order.
    owners: Dict[str, List[str]] = {}
    for owner, entry in db.items():
        if isinstance(entry, dict):
            for rel in entry.get("files") or []:
                key = omnios._norm(str(rel))
                lst = owners.setdefault(key, [])
                if owner not in lst:
                    lst.append(owner)
    old_files: Dict[str, set] = {
        name: {omnios._norm(str(r)) for r in (db.get(name) or {}).get("files") or []}
        if isinstance(db.get(name), dict) else set()
        for name, _v, _f, _s in items
    }
    removing = set(removals)
    for name, _ver, _f, _s in ordered:
        path = downloaded.get(name)
        if path is None or name not in infos:
            continue
        may_replace = bool(force or (manifest_pkgs.get(name) or {}).get("base"))
        new_files: List[str] = []
        try:
            with omnios._tar_open(path) as tf:
                members = [
                    m for m in omnios._safe_members(tf, root)
                    if omnios._norm(m.name) not in (".PKGINFO", ".INSTALL")
                ]
        except Exception as exc:  # unreadable archive must fail preflight
            errors.append(f"{name}: cannot read package archive: {exc}")
            continue
        for m in members:
            if m.isdir():
                continue
            rel = omnios._norm(m.name)
            new_files.append(rel)
            if _is_protected_path(rel, name):
                errors.append(f"{name}: refusing to overwrite protected path /{rel}")
                continue
            conflicting = [o for o in owners.get(rel, []) if o != name]
            if conflicting and not may_replace:
                errors.append(
                    f"{name}: would overwrite /{rel} owned by {conflicting[0]}"
                )
            dest = root / rel
            if (
                (dest.is_symlink() or dest.exists())
                and rel not in old_files.get(name, set())
                and not conflicting
                and not may_replace
                and not any(
                    rel in {omnios._norm(x) for x in infos[p].get("_preflight_files", [])}
                    for p in planned
                    if p != name and "_preflight_files" in infos[p]
                )
            ):
                errors.append(
                    f"{name}: would overwrite unowned existing file /{rel}"
                )
        infos[name]["_preflight_files"] = new_files
        # Apply ownership changes to the simulation.
        for key in list(owners):
            if name in owners[key]:
                owners[key] = [o for o in owners[key] if o != name]
                if not owners[key]:
                    del owners[key]
        for rel in new_files:
            if may_replace:
                owners[rel] = [name]
            else:
                lst = owners.setdefault(rel, [])
                if name not in lst:
                    lst.append(name)

    # Removals must not strand a remaining installed package. Block 5:
    # check dependents by their POST-upgrade depends (infos for planned
    # packages) as well as the old DB depends, and never count a
    # removal-slated name as satisfying anything.
    if removals:
        removing = set(removals)
        remaining_provides: set = set()
        for other, oentry in db.items():
            if other in removing or not isinstance(oentry, dict):
                continue
            if other in infos:
                # Upgraded this run: its post-upgrade provides are what stays.
                remaining_provides.add(omnios._dep_base(other))
                for prov in infos[other].get("provides") or []:
                    remaining_provides.add(omnios._dep_base(prov))
            else:
                remaining_provides.add(omnios._dep_base(other))
                for prov in oentry.get("provides") or []:
                    remaining_provides.add(omnios._dep_base(prov))
        remaining_provides.update(planned - removing)
        for other, oentry in db.items():
            if other in removing or not isinstance(oentry, dict):
                continue
            deps_to_check = (infos.get(other) or oentry).get("depends") or []
            for dep in deps_to_check:
                base = omnios._dep_base(dep)
                if base in removing and base not in remaining_provides:
                    who = "upgraded package " if other in infos else ""
                    errors.append(
                        f"removing {base} would strand {who}installed package {other}, "
                        "which depends on it (post-upgrade state)"
                    )

    if errors:
        shown = "\n".join(f"omni: preflight: {e}" for e in errors[:10])
        raise ValueError(
            "omni: generation upgrade refused before modifying the system:\n" + shown
        )
    return ordered


def execute_upgrade(
    root: Path,
    plan: UpgradePlan,
    manifest: Dict[str, Any],
    *,
    force: bool = False,
    manifest_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Download, verify, snapshot, apply packages, and atomically record generation.

    Pass the raw signed ``manifest_bytes`` so the digest is checked again
    here; callers that omit it still get the field-by-field plan check.
    """
    root = Path(root)
    if manifest_bytes is not None:
        actual_digest = hashlib.sha256(manifest_bytes).hexdigest()
        if actual_digest != str(plan.manifest_sha256 or "").lower():
            raise ValueError(
                "omni: manifest digest does not match the reviewed upgrade plan"
            )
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
    # Block 5: never replay a stale plan. Re-check the CURRENT generation
    # (and its chain) at apply time, not just at plan time: the system may
    # have moved (or a concurrent upgrade landed) since the user reviewed.
    _now = load_generation(root)
    _now_gen = None
    if _now is not None and _now.get("generation") is not None:
        try:
            _now_gen = int(_now["generation"])
        except (TypeError, ValueError):
            _now_gen = None
    if _now_gen is not None and plan.current_generation is not None and _now_gen != plan.current_generation and not force:
        raise ValueError(
            f"omni: refusing stale generation plan: system is now at generation {_now_gen}, "
            f"but the reviewed plan started from generation {plan.current_generation}; "
            "re-run `omni upgrade` to re-plan (use --force to override)"
        )
    if _now_gen is not None and plan.target_generation is not None and plan.target_generation <= _now_gen and not force:
        raise ValueError(
            f"omni: refusing generation replay/downgrade at apply time: target {plan.target_generation} "
            f"<= current {_now_gen} (use --force to override)"
        )
    # Block 5: kernel identity — the manifest kernel package must be in
    # the planned set (upgraded/installed) or already installed at the
    # manifest version; never record a kernel that is not installed.
    _mk = validated.get("kernel")
    if _mk:
        _kname = _mk["package"]
        _kval = _mk["version"]
        _planned_names = {n for n, _v, _f, _s in planned_pkgs}
        _db_now = omnios.load_db(root)
        _kinstalled = _db_now.get(_kname)
        _kupgrading = _kname in _planned_names
        if not _kupgrading and not isinstance(_kinstalled, dict):
            raise ValueError(
                f"omni: manifest kernel package {_kname} is not installed and not "
                "in the upgrade set; refusing to record an uninstalled kernel"
            )
        if isinstance(_kinstalled, dict) and not _kupgrading:
            _have = str(_kinstalled.get("version") or "")
            if _have and _have != _kval and not force:
                raise ValueError(
                    f"omni: manifest kernel version {_kval} != installed {_kname} {_have}; "
                    "upgrade the kernel package first (use --force to override)"
                )
        _old_k = str((_now or {}).get("kernel") or "")
        if _old_k and _kval and omnios._ver_key(_kval) < omnios._ver_key(_old_k) and not force:
            raise ValueError(
                f"omni: refusing kernel downgrade {_old_k} -> {_kval} (use --force to override)"
            )
    planned_items: List[Tuple[str, str, str, str]] = [
        (name, new, fname, sha) for name, _old, new, fname, sha in plan.upgrades
    ] + [
        (name, new, fname, sha) for name, new, fname, sha in plan.installs
    ]
    download_items: List[Tuple[str, str, str]] = [
        (name, fname, sha) for name, _ver, fname, sha in planned_items
    ]
    downloaded = _download_manifest_packages(root, plan.repo_url, download_items)
    # Verify the whole transaction (hashes, protected paths, ownership
    # conflicts, dependency confinement, removal safety) and obtain a
    # dependencies-first apply order BEFORE touching the root.
    ordered = _preflight_upgrade_apply(
        root, planned_items, downloaded, manifest_pkgs, list(plan.removals), force=force
    )
    rebuilds = {
        name for name, old, new, _f, _s in plan.upgrades if old == new
    }
    current = load_generation(root)
    backup_dir = _backup_state(root, current)

    # Apply packages dependencies-first. Only manifest-listed base packages
    # get blanket replace/base rights; dependencies are confined to the
    # signed set + already-installed packages (only_local_deps).
    for name, _new_ver, fname, sha in ordered:
        path = downloaded[name]
        is_base = bool((manifest_pkgs.get(name) or {}).get("base"))
        rc = omnios.install_local_package(
            path,
            root=root,
            force=bool(force or name in rebuilds),
            allow_replace=is_base,
            allow_base=is_base,
            only_local_deps=True,
            expected_sha256=sha,
        )
        if rc != 0:
            raise RuntimeError(f"omni: failed installing {path.name} (backup saved at {backup_dir})")

    if plan.removals:
        rc = omnios.remove_packages(list(plan.removals), root=root, force=force)
        if rc != 0:
            raise RuntimeError(
                "omni: failed removing manifest packages "
                f"{', '.join(plan.removals)} (backup saved at {backup_dir})"
            )

    new_kernel = (
        manifest["kernel"]["version"]
        if isinstance(manifest.get("kernel"), dict) and manifest["kernel"].get("version")
        else str((current or {}).get("kernel") or "")
    )
    new_state: Dict[str, Any] = {
        "generation": plan.target_generation,
        "omnios_commit": plan.target_commit,
        "omnipm_version": __version__,
        "omnipm_commit": plan.omnipm_pin or str((current or {}).get("omnipm_commit") or ""),
        "manifest_sha256": plan.manifest_sha256,
        "installed_at": _now_iso(),
        "kernel": new_kernel,
        "previous_generation": (current or {}).get("generation"),
        "backup": str(backup_dir),
    }
    save_generation(root, new_state)
    return new_state


def _rollback_snapshot_path(root: Path, bdir: Path) -> Optional[Path]:
    """Path of the read-only Btrfs snapshot recorded for a backup, if any."""
    snap_file = bdir / "btrfs-snapshot"
    if not snap_file.is_file():
        return None
    recorded = snap_file.read_text(encoding="utf-8", errors="ignore").strip()
    if not recorded:
        return None
    recorded_path = Path(recorded)
    candidates = [recorded_path]
    if not recorded_path.is_absolute():
        candidates.append(root / recorded_path)
    else:
        # Recorded paths were written for the real root ("/"); re-root them
        # under an explicit --root prefix when needed (e.g. in tests).
        candidates.append(root / recorded_path.relative_to("/"))
    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def _restore_file_from_snapshot(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink() or dest.exists():
        if dest.is_dir() and not dest.is_symlink():
            raise ValueError(f"omni: rollback: refusing to replace directory: {dest}")
        dest.unlink()
    if src.is_symlink():
        os.symlink(os.readlink(src), dest)
    else:
        shutil.copy2(src, dest, follow_symlinks=False)


def rollback_generation(root: Path = Path("/")) -> Dict[str, Any]:
    """Restore files, DB and generation marker from the previous backup.

    Rollback is only honest with the pre-upgrade Btrfs snapshot recorded in
    the backup: files owned by the previous generation are copied back from
    the snapshot, files added by the upgrade are deleted (per the two DB
    file lists), and only then are the DB and generation marker restored.
    Restoring just the DB/marker while leaving upgraded files in place would
    make the DB lie about what is installed, so without a snapshot rollback
    refuses and changes nothing.
    """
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
    if not prev_db.is_file():
        raise ValueError(f"omni: backup is missing installed.json: {bdir}")

    snapshot = _rollback_snapshot_path(root, bdir_resolved)
    if snapshot is None:
        raise ValueError(
            "omni: refusing rollback without a Btrfs snapshot: restoring only "
            "the DB and generation marker would leave upgraded files in place "
            "and make the package DB lie. Boot the snapshot (or restore it "
            "manually), or reinstall the previous generation from media."
        )

    prev_db_data = json.loads(prev_db.read_text(encoding="utf-8"))
    if not isinstance(prev_db_data, dict):
        raise ValueError(f"omni: backup installed.json is not a package DB: {prev_db}")
    current_db = omnios.load_db(root)

    def db_files(db: Dict[str, Any]) -> set:
        out: set = set()
        if isinstance(db, dict):
            for entry in db.values():
                if isinstance(entry, dict):
                    for rel in entry.get("files") or []:
                        out.add(omnios._norm(str(rel)))
        return out

    prev_files = db_files(prev_db_data)
    cur_files = db_files(current_db)
    root_resolved = root.resolve()
    snapshot_resolved = snapshot.resolve()
    backup_rel = omnios._norm(str(STATE_BACKUP_REL))

    def safe_rel(rel: str) -> Optional[str]:
        text = str(rel or "")
        if not text or "\x00" in text or os.path.isabs(text):
            return None
        norm = posixpath.normpath(omnios._norm(text))
        if (
            not norm
            or norm in (".", "..")
            or norm.startswith("../")
            or norm.startswith("/")
        ):
            return None
        return norm

    # Files the upgrade added: delete them (never touch the backups tree or
    # the snapshots directory itself).
    for rel in sorted(cur_files - prev_files):
        if rel == backup_rel or rel.startswith(backup_rel + "/"):
            continue
        if rel.startswith(".snapshots/"):
            continue
        dest = root / rel
        parent_resolved = dest.parent.resolve()
        if parent_resolved != root_resolved and root_resolved not in parent_resolved.parents:
            raise ValueError(f"omni: rollback: refusing escaping path: {rel}")
        if dest.is_symlink() or dest.is_file():
            dest.unlink()
    # Files the previous generation owned: restore content from the snapshot.
    for rel in sorted(prev_files):
        if rel == backup_rel or rel.startswith(backup_rel + "/"):
            continue
        norm = safe_rel(rel)
        if norm is None:
            raise ValueError(f"omni: rollback: refusing unsafe path in backup DB: {rel!r}")
        src = snapshot / norm
        dest = root / norm
        parent_resolved = dest.parent.resolve()
        if (
            parent_resolved != root_resolved
            and root_resolved not in parent_resolved.parents
        ):
            raise ValueError(f"omni: rollback: refusing escaping path: {rel!r}")
        src_parent_resolved = src.parent.resolve()
        if (
            src_parent_resolved != snapshot_resolved
            and snapshot_resolved not in src_parent_resolved.parents
        ):
            raise ValueError(f"omni: rollback: refusing escaping snapshot path: {rel!r}")
        if src.is_symlink() or src.is_file():
            _restore_file_from_snapshot(src, dest)
        elif dest.is_symlink() or dest.is_file():
            dest.unlink()

    db_target = root / omnios.DB_REL
    db_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(prev_db, db_target)
    state = json.loads(prev_gen.read_text(encoding="utf-8"))
    save_generation(root, state)
    return state
