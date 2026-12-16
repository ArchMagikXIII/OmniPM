from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

API_BASE = "https://repology.org/api/v1"
USER_AGENT = "OmniPackageManager/0.1 (+https://github.com/ArchMagikXIII/OmniPM)"
CACHE_TTL_SECONDS = 300


class RepologyError(RuntimeError):
    pass


def _cache_path() -> str:
    return os.path.expanduser("~/.cache/omnipkg/repology-cache.json")


def _load_cache() -> dict[str, Any]:
    p = _cache_path()
    if not os.path.exists(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_cache(cache: dict[str, Any]) -> None:
    p = _cache_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    # keep cache bounded
    if len(cache) > 200:
        items = sorted(cache.items(), key=lambda kv: kv[1].get("ts", 0), reverse=True)[:200]
        cache = dict(items)
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False)
    except Exception:
        pass


def _get_json(url: str, timeout: int = 10) -> Any:
    cache = _load_cache()
    now = time.time()
    entry = cache.get(url)
    if isinstance(entry, dict) and now - float(entry.get("ts", 0)) < CACHE_TTL_SECONDS:
        return entry.get("data")

    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            charset = resp.headers.get_content_charset() or "utf-8"
            data = resp.read().decode(charset, errors="replace")
    except Exception as e:
        # stale cache fallback
        if isinstance(entry, dict) and "data" in entry:
            return entry.get("data")
        raise RepologyError(f"Repology request failed: {e}") from e
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError as e:
        raise RepologyError(f"Invalid JSON from Repology: {e}") from e

    cache[url] = {"ts": now, "data": parsed}
    _save_cache(cache)
    return parsed


def get_project(project: str) -> List[Dict[str, Any]]:
    """Return list of package entries for an exact Repology project name."""
    # project name is case-sensitive in path; repology uses lowercase usually
    name = project.strip()
    url = f"{API_BASE}/project/{urllib.parse.quote(name)}"
    data = _get_json(url)
    if not isinstance(data, list):
        raise RepologyError("Unexpected Repology response for project")
    return data


def search_projects(term: str, limit: int = 50) -> Dict[str, List[Dict[str, Any]]]:
    """
    Search projects by term. Returns dict of project_name -> list of package entries.
    Uses /projects/?search=... endpoint (paginated by name, but search gives a slice).
    """
    term = term.strip()
    if not term:
        return {}
    # /projects/{term}?search={term} is a common pattern; also /projects/?search=
    # The API: /projects/?search=<term>&maintainer=&category=&inrepo=&notinrepo=&repos=&families=&repos_newest=&families_newest=&newest=
    # It returns up to 200 projects starting at the suffix. For simplicity use /projects/:bound/?search=
    # But easier: use /projects/{term}/?search={term} to anchor near term.
    anchor = urllib.parse.quote(term.lower())
    q = urllib.parse.quote(term)
    url = f"{API_BASE}/projects/{anchor}/?search={q}"
    data = _get_json(url)
    if not isinstance(data, dict):
        # Sometimes empty or unexpected
        if isinstance(data, list):
            # shouldn't happen
            return {}
        raise RepologyError("Unexpected Repology response for project search")
    # limit results
    out: Dict[str, List[Dict[str, Any]]] = {}
    for i, (k, v) in enumerate(data.items()):
        if i >= limit:
            break
        if isinstance(v, list):
            out[k] = v
    return out


def project_packages_by_repo(
    packages: List[Dict[str, Any]],
    repos: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    if not repos:
        return packages
    repo_set = set(repos)
    return [p for p in packages if p.get("repo") in repo_set]


def summarize_packages(packages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return a compact summary of package entries."""
    out = []
    for p in packages:
        out.append(
            {
                "repo": p.get("repo"),
                "subrepo": p.get("subrepo"),
                "name": p.get("binname") or p.get("visiblename") or p.get("srcname"),
                "srcname": p.get("srcname"),
                "binname": p.get("binname"),
                "version": p.get("version"),
                "status": p.get("status"),
                "licenses": p.get("licenses"),
                "summary": p.get("summary"),
            }
        )
    return out
