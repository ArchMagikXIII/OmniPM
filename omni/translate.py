from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .detect import is_repo_in_family, repo_preference_key
from .mappings import load_mappings, translate_with_mappings_detailed
from .repology import get_project, search_projects, summarize_packages


# Map package manager / user-facing ecosystem names to distro family
ECOSYSTEM_TO_FAMILY = {
    "apt": "debian",
    "apt-get": "debian",
    "deb": "debian",
    "debian": "debian",
    "ubuntu": "debian",
    "pacman": "arch",
    "yay": "arch",
    "paru": "arch",
    "aur": "arch",
    "arch": "arch",
    "dnf": "fedora",
    "yum": "fedora",
    "rpm": "fedora",
    "fedora": "fedora",
    "xbps": "void",
    "xbps-install": "void",
    "void": "void",
    "zypper": "suse",
    "suse": "suse",
    "opensuse": "suse",
}

SUPPORTED_FAMILIES = ("debian", "arch", "fedora", "void", "suse")


@dataclass
class ResolvedPackage:
    query: str
    source_family: Optional[str]
    target_family: str
    canonical: Optional[str] = None
    target_names: List[str] = field(default_factory=list)
    description: Optional[str] = None
    source: str = "unknown"  # mappings, repology, heuristic
    repology_project: Optional[str] = None
    alternatives: List[Dict[str, Any]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    profile: str = "default"  # default, dev, runtime
    confidence: str = "unknown"  # high, medium, low, unknown


KNOWN_FAMILIES = {"debian", "arch", "fedora", "void", "suse"}


def normalize_family(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    v = value.strip().lower()
    if v in ECOSYSTEM_TO_FAMILY:
        return ECOSYSTEM_TO_FAMILY[v]
    if v in KNOWN_FAMILIES:
        return v
    return None


def _is_dev_package(name: str) -> bool:
    n = name.lower()
    return (
        n.endswith("-dev")
        or n.endswith("-devel")
        or n.endswith("-headers")
        or n.endswith("-dbg")
        or n.endswith("-debug")
        or "-devel-" in n
        or n.startswith("lib") and n.endswith("-dev")
    )


def _apply_profile(names: List[str], profile: str) -> List[str]:
    if not names or profile not in ("dev", "runtime"):
        return names
    dev = [n for n in names if _is_dev_package(n)]
    runtime = [n for n in names if not _is_dev_package(n)]
    if profile == "dev":
        ordered = dev + runtime
    else:
        ordered = runtime + dev
    # preserve uniqueness
    out: List[str] = []
    for n in ordered:
        if n not in out:
            out.append(n)
    return out


def _pick_best_package_name(packages: List[Dict[str, Any]], family: str, profile: str = "default") -> List[str]:
    filtered = [p for p in packages if is_repo_in_family(p.get("repo"), family)]
    if not filtered:
        return []
    # Stable/release repos first; unstable/rawhide/backports are discovery fallback.
    filtered.sort(key=lambda p: repo_preference_key(p.get("repo"), family))

    names: List[str] = []
    for p in filtered:
        n = p.get("binname") or p.get("visiblename") or p.get("srcname")
        if n and str(n) not in names:
            names.append(str(n))

    names = _apply_profile(names, profile)
    return names[:5]


def _score_project_match(project_name: str, query: str, packages: List[Dict[str, Any]], source_family: Optional[str]) -> int:
    q = query.lower().strip()
    pn = project_name.lower().strip()
    score = 0
    if pn == q:
        score += 100
    elif pn.startswith(q) or q.startswith(pn):
        score += 40
    elif q in pn:
        score += 15

    # boost if any package name matches exactly (any family)
    for p in packages:
        for field in ("binname", "visiblename", "srcname", "projectname_seed"):
            v = str(p.get(field) or "").lower()
            if not v:
                continue
            if v == q:
                score += 80
                if source_family and is_repo_in_family(p.get("repo"), source_family):
                    score += 20
            elif v.replace("-dev", "").replace("-devel", "") == q:
                score += 25
    return score


def resolve_package(
    query: str,
    target_family: str,
    source_family: Optional[str] = None,
    use_repology: bool = True,
    profile: str = "default",
) -> ResolvedPackage:
    mappings = load_mappings()
    result = ResolvedPackage(
        query=query,
        source_family=source_family,
        target_family=target_family,
        profile=profile,
    )

    # 1) Local mappings
    canonical, candidates, desc, quality = translate_with_mappings_detailed(
        mappings, query, source_family, target_family, profile=profile
    )
    if canonical and candidates:
        result.canonical = canonical
        result.target_names = _apply_profile(list(candidates), profile)
        result.description = desc
        result.source = "mappings"
        if quality == "exact":
            result.confidence = "high"
        else:
            result.confidence = "medium"
            result.notes.append(f"Mapping matched by {quality}; verify the result before installing.")
        return result

    if not use_repology:
        result.notes.append("Repology lookup disabled; no local mapping found.")
        # Fall through to heuristic fallback below.
    else:
        # 2) Repology: try exact project first, then search
        try:
            # Try exact project name (lowercased)
            exact = None
            try:
                exact = get_project(query.lower().strip())
            except Exception:
                exact = None

            project_name = None
            packages: List[Dict[str, Any]] = []
            if exact:
                project_name = query.lower().strip()
                packages = exact
            else:
                search = search_projects(query, limit=25)
                # also try alternate names if no results
                if not search:
                    alt_q = query.lower().strip()
                    for prefix in ("rust-", "python-", "python3-", "lib", "go-", "node-"):
                        if alt_q.startswith(prefix) and len(alt_q) > len(prefix) + 2:
                            try:
                                search = search_projects(alt_q[len(prefix):], limit=25)
                            except Exception:
                                search = {}
                            if search:
                                break
                if search:
                    # pick best project
                    best_name = None
                    best_score = -1
                    best_pkgs: List[Dict[str, Any]] = []
                    for pn, pkgs in search.items():
                        score = _score_project_match(pn, query, pkgs, source_family)
                        if score > best_score:
                            best_score = score
                            best_name = pn
                            best_pkgs = pkgs
                    # if weak match, also try alternate query scoring
                    if best_score < 40:
                        alt_q = query.lower().strip()
                        for prefix in ("rust-", "python-", "python3-", "lib", "go-", "node-"):
                            if alt_q.startswith(prefix) and len(alt_q) > len(prefix) + 2:
                                q2 = alt_q[len(prefix):]
                                try:
                                    search2 = search_projects(q2, limit=25)
                                except Exception:
                                    search2 = {}
                                for pn, pkgs in (search2 or {}).items():
                                    score = _score_project_match(pn, q2, pkgs, source_family) + 10
                                    if score > best_score:
                                        best_score = score
                                        best_name = pn
                                        best_pkgs = pkgs
                    project_name = best_name
                    packages = best_pkgs or []

            if project_name and packages:
                result.canonical = project_name
                result.repology_project = project_name
                result.source = "repology"
                target_names = _pick_best_package_name(packages, target_family, profile=profile)
                result.target_names = target_names
                result.confidence = "medium" if target_names else "low"
                # also collect alternatives summary
                result.alternatives = summarize_packages(
                    [p for p in packages if is_repo_in_family(p.get("repo"), target_family)]
                )[:10]
                # description
                for p in packages:
                    if p.get("summary"):
                        result.description = str(p.get("summary"))
                        break
                if not target_names:
                    result.notes.append(
                        f"Found Repology project '{project_name}' but no package for target family '{target_family}'."
                    )
                    # Show where it exists and suggest bridge options
                    available = []
                    for fam in SUPPORTED_FAMILIES:
                        if fam == target_family:
                            continue
                        if any(is_repo_in_family(p.get("repo"), fam) for p in packages):
                            available.append(fam)
                    if available:
                        result.notes.append(f"Available in other ecosystems: {', '.join(available)}.")
                        if target_family == "arch":
                            result.notes.append("Bridge options on Arch: check AUR name variants, use debtap on a .deb, or build from source.")
                        elif target_family == "debian":
                            result.notes.append("Bridge options on Debian/Ubuntu: use alien on an .rpm, a Flatpak/AppImage, or build from source.")
                        elif target_family == "fedora":
                            result.notes.append("Bridge options on Fedora: use alien on a .deb, a Flatpak/AppImage, or build from source.")
                        elif target_family == "void":
                            result.notes.append("Bridge options on Void: use xdeb on a .deb, a Flatpak/AppImage, or build from source.")
            else:
                    result.notes.append("No Repology project match found.")
        except Exception as e:
                result.notes.append(f"Repology lookup failed: {e}")

    # 3) Heuristic fallback: if source and target are same-ish or name looks generic
    if not result.target_names:
        if result.repology_project:
                # We found the project but no native target package. Don't guess.
                result.source = "repology"
                result.confidence = "low"
                result.notes.append(
                    "No native package name found for the target system. Use a bridge option or build from source."
                )
        else:
                # Last resort: use the query as-is
                result.source = "heuristic"
                result.target_names = [query]
                result.confidence = "low"
                result.notes.append(
                    "Using the input name as-is (no confirmed mapping). Verify before installing."
                )

    return result


def search(query: str, target_family: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
    """Search Repology and return compact results, optionally filtered to target family."""
    results = search_projects(query, limit=limit)
    out = []
    for project_name, packages in results.items():
        entry: Dict[str, Any] = {"project": project_name, "packages": []}
        filtered = packages
        if target_family:
                filtered = [p for p in packages if is_repo_in_family(p.get("repo"), target_family)]
        # show a small cross-section, preferring installable binary names
        seen = set()
        for p in (filtered or packages):
                display_name = p.get("binname") or p.get("visiblename") or p.get("srcname")
                key = (p.get("repo"), display_name)
                if key in seen:
                    continue
                seen.add(key)
                entry["packages"].append(
                    {
                        "repo": p.get("repo"),
                        "name": display_name,
                        "binname": p.get("binname"),
                        "visiblename": p.get("visiblename"),
                        "srcname": p.get("srcname"),
                        "version": p.get("version"),
                        "summary": p.get("summary"),
                    }
                )
                if len(entry["packages"]) >= 8:
                    break
        entry["total_matches"] = len(packages)
        out.append(entry)
    return out
