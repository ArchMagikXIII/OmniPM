"""Update planning for `omni update`.

Goals:
- Packages installed from the default host repo (Arch) update from that repo.
- Packages installed from another repo/source (converted Debian/RPM/Void/Arch
  packages, AUR, tracked provenance) update from that same source.
- `omni update` checks every installed package, finds the newest candidate from
  the package's source, checks conflicts/dependencies, and blocks unsafe
  candidates instead of breaking the system.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


def version_key(version: str) -> tuple:
    """Tolerant version ordering key with epoch and prerelease handling.

    Epoch (``1:2.0``) is the most significant component and never dropped:
    ``1:0.1`` sorts above ``2.0``. A ``~`` suffix marks a prerelease and
    sorts *below* the plain release (``1.0~rc1 < 1.0``), matching Debian/
    RPM conventions instead of treating ``rc`` as a newer segment.
    """
    v = (version or "").strip()
    epoch = 0
    if ":" in v and v.split(":", 1)[0].isdigit():
        epoch_s, v = v.split(":", 1)
        epoch = int(epoch_s)
    tilde = "~" in v
    # The epoch tuple (2, epoch) sorts above every (0/1, ...) segment.
    # A "~" prerelease marker must sit BEFORE the release segments so
    # 1.0~rc1 < 1.0 (segments differ at the marker position); appending
    # it after the segments would make it a mere suffix and 1.0~rc1 > 1.0
    # by tuple length. Marker (0, -1) sorts below any real segment.
    key: List[tuple] = [(2, epoch, "")]
    if tilde:
        key.append((0, -1, ""))
    for part in re.split(r"[^0-9A-Za-z]+", v):
        if not part:
            continue
        key.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return tuple(key)


def _run(cmd: List[str], timeout: int = 30) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except Exception as e:
        return 1, "", str(e)


def _which(name: str) -> bool:
    return shutil.which(name) is not None


@dataclass
class InstalledPackage:
    name: str
    version: str
    source_kind: str = "unknown"  # arch, aur, deb, rpm, xbps, debian, fedora, void, omni
    repo: Optional[str] = None
    manager: Optional[str] = None
    source_url: Optional[str] = None
    foreign: bool = False
    provenance: bool = False
    converted: Optional[Dict[str, Any]] = None


@dataclass
class Candidate:
    version: str
    source_kind: str
    repo: Optional[str] = None
    manager: Optional[str] = None
    conflicts: List[str] = field(default_factory=list)
    depends: List[str] = field(default_factory=list)
    provides: List[str] = field(default_factory=list)
    url: Optional[str] = None
    release: Optional[str] = None
    sha256: Optional[str] = None


@dataclass
class UpdateDecision:
    name: str
    installed_version: str
    action: str  # upgrade, current, blocked, managed
    candidate_version: Optional[str] = None
    source_kind: str = ""
    repo: Optional[str] = None
    reason: str = ""
    candidate: Optional[Candidate] = None


def _dep_name(spec: str) -> str:
    text = str(spec or "").strip()
    if not text or text.lower() == "none":
        return ""
    return re.split(r"[<>=:]", text, maxsplit=1)[0].strip()


def _split_field_names(value: str) -> List[str]:
    text = (value or "").strip()
    if not text or text.lower() == "none":
        return []
    names: List[str] = []
    for token in text.split():
        name = _dep_name(token)
        if name and name not in names:
            names.append(name)
    return names


def _parse_pacman_si(text: str) -> List[Dict[str, str]]:
    blocks: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    last_key: Optional[str] = None
    for line in (text or "").splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
                last_key = None
            continue
        if line[:1] in (" ", "\t"):
            if last_key and line.strip():
                current[last_key] = (current.get(last_key, "") + " " + line.strip()).strip()
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            key = key.strip()
            current[key] = val.strip()
            last_key = key
    if current:
        blocks.append(current)
    return blocks


def parse_pacman_upgrades(text: str) -> Dict[str, str]:
    """Parse `pacman -Qu` output: ``name old -> new`` -> {name: new}."""
    out: Dict[str, str] = {}
    for line in (text or "").splitlines():
        m = re.match(r"^(\S+)\s+(\S+)\s+->\s+(\S+)", line.strip())
        if m:
            out[m.group(1)] = m.group(3)
    return out


def _converted_map(converted: Optional[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    mapping: Dict[str, Dict[str, Any]] = {}
    for entry in converted or []:
        if not isinstance(entry, dict) or entry.get("type") != "converted":
            continue
        keys = [
            entry.get("pacman_name"),
            entry.get("package_name"),
            entry.get("project"),
        ]
        for key in keys:
            if key and str(key) not in mapping:
                mapping[str(key)] = entry
    return mapping


def _recorded_origins(origins: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    if not isinstance(origins, dict):
        return {}
    return {str(k): v for k, v in origins.items() if isinstance(v, dict)}


def collect_installed(
    info: Any,
    converted: Optional[List[Dict[str, Any]]] = None,
    origins: Optional[Dict[str, Any]] = None,
) -> List[InstalledPackage]:
    """List installed packages with their best-known origin source."""
    family = str(getattr(info, "distro_family", "unknown") or "unknown")
    managers = list(getattr(info, "package_managers", []) or [])
    conv = _converted_map(converted)
    orig = _recorded_origins(origins)
    packages: List[InstalledPackage] = []

    def build(name: str, version: str, foreign: bool, default_kind: str) -> InstalledPackage:
        entry = conv.get(name)
        if entry is not None:
            kind = str(entry.get("source_kind") or default_kind)
            repo = (
                entry.get("debian_url")
                or entry.get("fedora_url")
                or entry.get("xbps_url")
                or entry.get("arch_url")
                or entry.get("source_url")
            )
            return InstalledPackage(
                name=name,
                version=version,
                source_kind=kind,
                repo=str(repo) if repo else kind,
                manager=str(entry.get("manager") or ""),
                source_url=str(entry.get("source_url") or "") or None,
                foreign=foreign,
                provenance=True,
                converted=entry,
            )
        prov = orig.get(name)
        if prov is not None:
            kind = str(prov.get("source_kind") or default_kind)
            return InstalledPackage(
                name=name,
                version=version,
                source_kind=kind,
                repo=str(prov.get("repo")) if prov.get("repo") else kind,
                manager=str(prov.get("manager") or ""),
                source_url=str(prov.get("source_url") or "") or None,
                foreign=foreign,
                provenance=True,
            )
        return InstalledPackage(
            name=name,
            version=version,
            source_kind=default_kind,
            repo="aur" if (foreign and default_kind == "aur") else None,
            foreign=foreign,
        )

    # Family wins over binary presence: a Debian host with a stray pacman on
    # PATH must collect via dpkg, not pacman. Only when the family is
    # unknown do manager binaries (in _family_from preference order) decide.
    _FAMILY_MANAGERS = {
        "arch": ("pacman",),
        "debian": ("dpkg-query", "apt"),
        "fedora": ("rpm", "dnf"),
        "void": ("xbps-query", "xbps-install"),
        "suse": ("rpm",),
        "omnios": ("omni",),
    }
    _want = _FAMILY_MANAGERS.get(family)
    def _has(*names: str) -> bool:
        return any(n in managers or _which(n) for n in names)
    if family == "arch" or (family == "unknown" and _want is None and _has("pacman")) or (family == "unknown" and "pacman" in managers):
        code, out, _err = _run(["pacman", "-Q"])
        if code != 0 and not out.strip():
            return packages
        foreign: Set[str] = set()
        if _which("pacman"):
            qm_code, qm_out, _ = _run(["pacman", "-Qm"])
            if qm_code == 0:
                for line in qm_out.splitlines():
                    parts = line.split()
                    if parts:
                        foreign.add(parts[0])
        has_helper = any(_which(h) for h in ("yay", "paru"))
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            name, version = parts[0], parts[1]
            is_foreign = name in foreign
            default_kind = "arch"
            if is_foreign and name not in conv and name not in orig:
                default_kind = "aur" if has_helper else "local"
            packages.append(build(name, version, is_foreign, default_kind))
        return packages

    if family == "debian" or (family == "unknown" and _has("dpkg-query", "apt")):
        if not _which("dpkg-query"):
            return packages
        code, out, _err = _run(
            ["dpkg-query", "-W", "-f=${Package} ${Version}\n"], timeout=60
        )
        if code != 0 and not out.strip():
            return packages
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                packages.append(build(parts[0], parts[1], False, "debian"))
        return packages

    if family == "fedora" or (family == "unknown" and _has("rpm", "dnf")):
        if not _which("rpm"):
            return packages
        code, out, _err = _run(["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"], timeout=60)
        if code != 0 and not out.strip():
            return packages
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                packages.append(build(parts[0], parts[1], False, "fedora"))
        return packages

    if family == "void" or (family == "unknown" and _has("xbps-query", "xbps-install")):
        if not _which("xbps-query"):
            return packages
        code, out, _err = _run(["xbps-query", "-l"], timeout=60)
        if code != 0 and not out.strip():
            return packages
        for line in out.splitlines():
            m = re.match(r"^ii\s+(\S+)-([^-]+_\d+)\s*", line.strip())
            if m:
                packages.append(build(m.group(1), m.group(2), False, "void"))
        return packages

    if family == "omnios":
        try:
            from pathlib import Path as _P
            from . import omnios

            db = omnios.load_db(_P("/"))
            for name, entry in db.items():
                if not isinstance(entry, dict):
                    continue
                version = str(entry.get("version") or "")
                pkg_name = str(name)
                conv_entry = conv.get(pkg_name)
                if conv_entry is not None:
                    kind = str(conv_entry.get("source_kind") or "omni")
                    repo = (
                        conv_entry.get("debian_url")
                        or conv_entry.get("fedora_url")
                        or conv_entry.get("xbps_url")
                        or conv_entry.get("arch_url")
                        or conv_entry.get("source_url")
                        or entry.get("repo")
                        or kind
                    )
                    packages.append(
                        InstalledPackage(
                            name=pkg_name,
                            version=version,
                            source_kind=kind,
                            repo=str(repo),
                            manager=str(conv_entry.get("manager") or "omni"),
                            source_url=str(conv_entry.get("source_url") or "") or None,
                            provenance=True,
                            converted=conv_entry,
                        )
                    )
                    continue
                packages.append(
                    InstalledPackage(
                        name=pkg_name,
                        version=version,
                        source_kind="omni",
                        repo=str(entry.get("repo") or "omni"),
                        manager="omni",
                        provenance=True,
                    )
                )
        except Exception:
            pass
        # omni itself is the system `omnipm` package. It may predate being
        # tracked in the omni DB (seeded base installs), so synthesize it
        # from the running copy's version whenever the DB lacks it -- this
        # is what lets `omni update`/`omni upgrade`/`omni self-update` see
        # a newer omnipm in the signed repos from the system copy alone.
        if "omnipm" not in {p.name for p in packages}:
            try:
                from pathlib import Path as _P2
                from . import __version__ as _running_ver
                from . import omnios as _omnios2

                _idx = _omnios2._repo_package_index(_P2("/"), refresh_remote=True)
                if "omnipm" in _idx:
                    packages.append(
                        InstalledPackage(
                            name="omnipm",
                            version=_running_ver,
                            source_kind="omni",
                            repo="omni",
                            manager="omni",
                            provenance=True,
                        )
                    )
            except Exception:
                pass
        return packages

    return packages


def _arch_helper() -> Optional[str]:
    for helper in ("yay", "paru"):
        if _which(helper):
            return helper
    return None


def _arch_candidate_from_pacman(name: str) -> Optional[Candidate]:
    code, out, _ = _run(["pacman", "-Si", name])
    if code != 0 or not out.strip():
        return None
    best: Optional[Candidate] = None
    for fields in _parse_pacman_si(out):
        version = (fields.get("Version") or "").strip()
        if not version:
            continue
        cand = Candidate(
            version=version,
            source_kind="arch",
            repo=(fields.get("Repository") or "arch").strip(),
            manager="pacman",
            conflicts=_split_field_names(fields.get("Conflicts With", "")),
            depends=_split_field_names(fields.get("Depends On", "")),
            provides=_split_field_names(fields.get("Provides", "")),
        )
        if best is None or version_key(cand.version) > version_key(best.version):
            best = cand
    return best


def _arch_helper_candidate(name: str, helper: str) -> Optional[Candidate]:
    code, out, _ = _run([helper, "-Si", name])
    if code != 0 or not out.strip():
        return None
    for fields in _parse_pacman_si(out):
        version = (fields.get("Version") or "").strip()
        if not version:
            continue
        return Candidate(
            version=version,
            source_kind="aur",
            repo=(fields.get("Repository") or "aur").strip(),
            manager=helper,
            conflicts=_split_field_names(fields.get("Conflicts With", "")),
            depends=_split_field_names(fields.get("Depends On", "")),
            provides=_split_field_names(fields.get("Provides", "")),
        )
    return None


def _converted_candidate(entry: Dict[str, Any], installed: InstalledPackage) -> Optional[Candidate]:
    """Find the newest upstream version in the converted package's source repo."""
    try:
        from .convert import (
            find_debian_package,
            find_fedora_package,
            find_xbps_package,
            is_newer_debian_version,
            is_newer_rpm_version,
        )
    except Exception:
        return None

    kind = str(entry.get("source_kind") or installed.source_kind or "deb")
    try:
        if kind == "deb":
            deb_name = entry.get("debian_name")
            if not deb_name and str(entry.get("source_url") or "").lower().split("?", 1)[0].endswith(".deb"):
                deb_name = entry.get("pacman_name") or installed.name
            if not deb_name:
                return None
            found = find_debian_package(str(deb_name))
            if not found:
                return None
            url, version, _used = found
            if not is_newer_debian_version(version, installed.version):
                return None
            return Candidate(version=version, source_kind="deb", repo="debian", url=url)
        if kind == "rpm":
            fedora_name = entry.get("fedora_name")
            if not fedora_name:
                return None
            found = find_fedora_package(str(fedora_name))
            if not found:
                return None
            url, ver_rel, _used, release = found
            if not is_newer_rpm_version(ver_rel, installed.version):
                return None
            return Candidate(
                version=ver_rel, source_kind="rpm", repo=f"fedora_{release}", url=url, release=release
            )
        if kind == "xbps":
            xbps_name = entry.get("xbps_name")
            if not xbps_name and str(entry.get("source_url") or "").lower().split("?", 1)[0].endswith(".xbps"):
                xbps_name = entry.get("pacman_name") or installed.name
            if not xbps_name:
                return None
            found = find_xbps_package(str(xbps_name))
            if not found:
                return None
            url, version, _used = found
            if version_key(version) <= version_key(installed.version):
                return None
            return Candidate(version=version, source_kind="xbps", repo="void", url=url)
        if kind == "arch":
            arch_name = entry.get("arch_name")
            if not arch_name:
                return None
            from .convert import find_arch_package_by_name

            found = find_arch_package_by_name(str(arch_name))
            if not found:
                return None
            arch_url, version, _used, _filename, _sha = found
            if not version or version_key(version) <= version_key(installed.version):
                return None
            return Candidate(version=version, source_kind="arch", repo="arch", url=arch_url)
    except Exception:
        return None
    return None


def _apt_candidate(name: str) -> Optional[Candidate]:
    if not _which("apt-cache"):
        return None
    code, out, _ = _run(["apt-cache", "policy", name])
    if code != 0:
        return None
    m = re.search(r"^\s*Candidate:\s*(\S+)", out, re.MULTILINE)
    if not m or m.group(1) in ("(none)", "none"):
        return None
    return Candidate(version=m.group(1), source_kind="debian", repo="apt", manager="apt")


_APT_BULK_CHUNK = 200


def _apt_candidates(names: List[str], chunk_size: int = _APT_BULK_CHUNK) -> Dict[str, Candidate]:
    """Look up apt candidates for many packages with few apt-cache calls."""
    found: Dict[str, Candidate] = {}
    if not _which("apt-cache"):
        return found
    unique = list(dict.fromkeys(n for n in names if n))
    for start in range(0, len(unique), max(1, chunk_size)):
        chunk = unique[start:start + max(1, chunk_size)]
        code, out, _err = _run(["apt-cache", "policy", *chunk], timeout=120)
        if code != 0 and not out.strip():
            # Batch call failed: fall back to single lookups for this chunk.
            for name in chunk:
                cand = _apt_candidate(name)
                if cand is not None:
                    found[name] = cand
            continue
        current: Optional[str] = None
        for line in out.splitlines():
            stripped = line.strip()
            if line and not line[0].isspace() and stripped.endswith(":") and " " not in stripped:
                header = stripped[:-1]
                # apt may print architecture-qualified headers (pkg:amd64:).
                if header.count(":") == 1:
                    header = header.split(":", 1)[0]
                current = header
                continue
            m = re.match(r"^\s+Candidate:\s*(\S+)", line)
            if m and current and current not in found:
                version = m.group(1)
                if version not in ("(none)", "none"):
                    found[current] = Candidate(
                        version=version, source_kind="debian", repo="apt", manager="apt"
                    )
    return found


def assess_candidate(
    pkg: InstalledPackage,
    candidate: Candidate,
    installed_names: Set[str],
    repo_has_dep: Optional[Callable[[str], bool]] = None,
) -> Tuple[bool, str]:
    """Return (safe, reason). Blocks candidates that could break the system."""
    if version_key(candidate.version) <= version_key(pkg.version):
        return False, "already up to date"
    for conflict in candidate.conflicts:
        if conflict and conflict != pkg.name and conflict in installed_names:
            return False, f"conflicts with installed package {conflict}"
    missing: List[str] = []
    for dep in candidate.depends:
        if not dep or dep == pkg.name:
            continue
        if ".so" in dep:
            continue
        if dep in installed_names or dep in candidate.provides:
            continue
        missing.append(dep)
    if missing and repo_has_dep is not None:
        missing = [d for d in missing if not repo_has_dep(d)]
    if missing:
        return False, "missing dependency " + ", ".join(missing[:3])
    return True, "newer version available"


def plan_updates(
    info: Any,
    converted: Optional[List[Dict[str, Any]]] = None,
    origins: Optional[Dict[str, Any]] = None,
) -> List[UpdateDecision]:
    """Check all installed packages and return safe update decisions."""
    family = str(getattr(info, "distro_family", "unknown") or "unknown")
    installed = collect_installed(info, converted=converted, origins=origins)
    if not installed:
        return []

    decisions: List[UpdateDecision] = []
    installed_names = {p.name for p in installed}
    helpers = _arch_helper()

    arch_branch = family == "arch" or (
        family not in ("debian", "fedora", "void")
        and any(p.source_kind in ("arch", "aur", "local") for p in installed)
    )
    if arch_branch:
        upgrade_map: Dict[str, str] = {}
        if family == "arch":
            ucode, uout, _ = _run(["pacman", "-Qu"])
            if ucode == 0 or uout.strip():
                upgrade_map = parse_pacman_upgrades(uout)
        dep_cache: Dict[str, bool] = {}

        def repo_has_dep(dep: str) -> bool:
            if dep in dep_cache:
                return dep_cache[dep]
            if _which("pacman"):
                code, _out, _err = _run(["pacman", "-Si", dep])
                ok = code == 0
            else:
                ok = False
            dep_cache[dep] = ok
            return ok

        for pkg in installed:
            if pkg.source_kind in ("deb", "rpm", "xbps"):
                entry = pkg.converted
                candidate = _converted_candidate(entry, pkg) if entry else None
                if candidate is None:
                    decisions.append(
                        UpdateDecision(
                            name=pkg.name,
                            installed_version=pkg.version,
                            action="current",
                            source_kind=pkg.source_kind,
                            repo=pkg.repo,
                            reason=f"no newer version in {pkg.source_kind} source",
                        )
                    )
                    continue
                ok, reason = assess_candidate(pkg, candidate, installed_names)
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="upgrade" if ok else "blocked",
                        candidate_version=candidate.version,
                        source_kind=candidate.source_kind,
                        repo=candidate.repo,
                        reason=reason,
                        candidate=candidate,
                    )
                )
                continue

            if pkg.source_kind == "aur" or (pkg.foreign and helpers):
                if helpers:
                    candidate = _arch_helper_candidate(pkg.name, helpers)
                    if candidate is None:
                        decisions.append(
                            UpdateDecision(
                                name=pkg.name,
                                installed_version=pkg.version,
                                action="current",
                                source_kind="aur",
                                repo="aur",
                                reason=f"no newer version found via {helpers}",
                            )
                        )
                        continue
                else:
                    decisions.append(
                        UpdateDecision(
                            name=pkg.name,
                            installed_version=pkg.version,
                            action="blocked",
                            source_kind="aur",
                            repo="aur",
                            reason="AUR package has no AUR helper (install yay or paru)",
                        )
                    )
                    continue
                ok, reason = assess_candidate(pkg, candidate, installed_names, repo_has_dep)
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="upgrade" if ok else "blocked",
                        candidate_version=candidate.version,
                        source_kind=candidate.source_kind,
                        repo=candidate.repo,
                        reason=reason,
                        candidate=candidate,
                    )
                )
                continue

            # Default source: Arch Linux repo (or the configured pacman repo the
            # package came from, e.g. CachyOS, which pacman tracks itself).
            new_version = upgrade_map.get(pkg.name)
            candidate: Optional[Candidate] = None
            if new_version:
                candidate = _arch_candidate_from_pacman(pkg.name)
                if candidate is None:
                    candidate = Candidate(
                        version=new_version,
                        source_kind="arch",
                        repo=pkg.repo or "arch",
                        manager="pacman",
                    )
                elif version_key(new_version) > version_key(candidate.version):
                    candidate.version = new_version
            if candidate is None:
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="current",
                        source_kind=pkg.source_kind,
                        repo=pkg.repo or "arch",
                        reason="no newer version in Arch repo",
                    )
                )
                continue
            ok, reason = assess_candidate(pkg, candidate, installed_names, repo_has_dep)
            decisions.append(
                UpdateDecision(
                    name=pkg.name,
                    installed_version=pkg.version,
                    action="upgrade" if ok else "blocked",
                    candidate_version=candidate.version,
                    source_kind="arch",
                    repo=candidate.repo,
                    reason=reason,
                    candidate=candidate,
                )
            )
        return decisions

    # Debian: check apt candidates in bulk (one apt-cache call per chunk).
    if family == "debian":
        candidates = _apt_candidates([pkg.name for pkg in installed])
        for pkg in installed:
            candidate = candidates.get(pkg.name)
            if candidate is None or version_key(candidate.version) <= version_key(pkg.version):
                if pkg.provenance and pkg.source_kind not in ("debian", "unknown"):
                    # Converted package from another distro: `omni update`
                    # already checks its upstream source in the converted step.
                    decisions.append(
                        UpdateDecision(
                            name=pkg.name,
                            installed_version=pkg.version,
                            action="managed",
                            source_kind=pkg.source_kind,
                            repo=pkg.repo,
                            reason="handled by the converted package upgrade step",
                        )
                    )
                    continue
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="current",
                        source_kind="debian",
                        repo="apt",
                        reason="no newer version in apt repo",
                    )
                )
                continue
            ok, reason = assess_candidate(pkg, candidate, installed_names)
            decisions.append(
                UpdateDecision(
                    name=pkg.name,
                    installed_version=pkg.version,
                    action="upgrade" if ok else "blocked",
                    candidate_version=candidate.version,
                    source_kind="debian",
                    repo="apt",
                    reason=reason,
                    candidate=candidate,
                )
            )
        return decisions

    # OmniOS: one repo scan gives every candidate; compare with the same
    # version order the OmniOS backend uses.
    if family == "omnios":
        from pathlib import Path as _P
        try:
            from . import omnios

            index = omnios._repo_package_index(_P("/"), refresh_remote=True)
            repo_errors = omnios.last_repo_errors()
            base_name = omnios._dep_base
            newer = lambda new, old: omnios._ver_key(new) > omnios._ver_key(old)
            sha256_file = omnios._sha256_file
        except Exception as e:
            index = {}
            repo_errors = {"omnios-repo": str(e)}
            base_name = _dep_name
            newer = lambda new, old: version_key(str(new)) > version_key(str(old))
            sha256_file = None
        for repo_url, err_msg in repo_errors.items():
            decisions.append(
                UpdateDecision(
                    name=repo_url,
                    installed_version="",
                    action="blocked",
                    source_kind="omni",
                    repo=repo_url,
                    reason=f"repo verification failed: {err_msg}",
                )
            )
        available = set(installed_names) | {str(n) for n in index}
        for pkg in installed:
            conv_entry = pkg.converted
            if conv_entry is not None and str(conv_entry.get("target") or "arch") != "omnios":
                # A package converted on OmniOS targets the `.omni` format and
                # updates from the OmniOS repos. Any other converted record is
                # owned by the converted-package upgrade step.
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="managed",
                        source_kind=pkg.source_kind,
                        repo=pkg.repo,
                        reason="handled by the converted package upgrade step",
                    )
                )
                continue
            info = index.get(pkg.name)
            if not info:
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="current",
                        source_kind="omni",
                        repo=pkg.repo,
                        reason="no package in OmniOS repos",
                    )
                )
                continue
            candidate_version = str(info.get("pkgver") or "")
            if not candidate_version or not newer(candidate_version, pkg.version):
                decisions.append(
                    UpdateDecision(
                        name=pkg.name,
                        installed_version=pkg.version,
                        action="current",
                        source_kind="omni",
                        repo=str(info.get("repo") or pkg.repo or "omni"),
                        reason="no newer version in OmniOS repos",
                    )
                )
                continue
            depends: List[str] = []
            for dep in info.get("depends") or []:
                name = base_name(dep)
                if name and name not in depends:
                    depends.append(name)
            provides: List[str] = []
            for prov in info.get("provides") or []:
                name = base_name(prov)
                if name and name not in provides:
                    provides.append(name)
            cand_sha: Optional[str] = None
            pkg_file = info.get("file")
            if sha256_file is not None and pkg_file:
                try:
                    cand_sha = sha256_file(_P(str(pkg_file)))
                except OSError:
                    cand_sha = None
            candidate = Candidate(
                version=candidate_version,
                source_kind="omni",
                repo=str(info.get("repo") or pkg.repo or "omni"),
                manager="omni",
                depends=depends,
                provides=provides,
                sha256=cand_sha,
            )
            missing = [
                d for d in depends
                if d != pkg.name and d not in provides and d not in available
            ]
            if missing:
                action = "blocked"
                reason = "missing dependency " + ", ".join(missing[:3])
            else:
                action = "upgrade"
                reason = "newer version available"
            decisions.append(
                UpdateDecision(
                    name=pkg.name,
                    installed_version=pkg.version,
                    action=action,
                    candidate_version=candidate_version,
                    source_kind="omni",
                    repo=candidate.repo,
                    reason=reason,
                    candidate=candidate,
                )
            )
        return decisions

    # Other families: the native package manager's update step handles these
    # from its own configured repos.
    for pkg in installed:
        decisions.append(
            UpdateDecision(
                name=pkg.name,
                installed_version=pkg.version,
                action="managed",
                source_kind=pkg.source_kind,
                repo=pkg.repo,
                reason="handled by the system package manager update step",
            )
        )
    return decisions


def format_plan(decisions: List[UpdateDecision], limit: int = 40) -> List[str]:
    """Render a compact human-readable update plan."""
    if not decisions:
        return []
    upgrades = [d for d in decisions if d.action == "upgrade"]
    blocked = [d for d in decisions if d.action == "blocked"]
    current = [d for d in decisions if d.action == "current"]
    managed = [d for d in decisions if d.action == "managed"]
    lines = ["Update plan:"]
    shown = 0
    for d in upgrades:
        if shown >= limit:
            lines.append(f"  ... and {len(upgrades) - shown} more upgrades")
            break
        src = f"{d.source_kind}/{d.repo}" if d.repo else d.source_kind
        lines.append(
            f"  {d.name}: {d.installed_version} -> {d.candidate_version} [{src}] upgrade"
        )
        shown += 1
    for d in blocked:
        src = f"{d.source_kind}/{d.repo}" if d.repo else d.source_kind
        target = f" -> {d.candidate_version}" if d.candidate_version else ""
        lines.append(f"  {d.name}: {d.installed_version}{target} [{src}] blocked: {d.reason}")
    if managed:
        lines.append(
            f"  {len(managed)} package(s) handled by the system package manager update step"
        )
    if current:
        lines.append(f"  {len(current)} package(s) already current")
    lines.append(
        f"Plan: {len(upgrades)} upgrade(s), {len(blocked)} blocked, "
        f"{len(current)} current, {len(managed)} system-managed"
    )
    return lines
