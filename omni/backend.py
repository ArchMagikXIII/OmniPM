from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional


def _run(cmd: List[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except Exception as e:
        return 1, "", str(e)


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def search_pacman(query: str, limit: int = 30) -> List[Dict[str, str]]:
    if not _which("pacman"):
        return []
    code, out, _ = _run(["pacman", "-Ss", query])
    if code != 0 and not out.strip():
        return []
    results: List[Dict[str, str]] = []
    lines = out.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)(?:\s+.*)?$", line)
        if m:
            repo, name, version = m.group(1), m.group(2), m.group(3)
            desc = ""
            if i + 1 < len(lines) and lines[i + 1].startswith("    "):
                desc = lines[i + 1].strip()
                i += 2
            else:
                i += 1
            results.append({"manager": "pacman", "repo": repo, "name": name, "version": version, "description": desc})
            if len(results) >= limit:
                break
        else:
            i += 1
    return results


def search_aur_helper(query: str, helper: str, limit: int = 30) -> List[Dict[str, str]]:
    if helper not in ("yay", "paru") or not _which(helper):
        return []
    # -Ssa searches aur+repos for yay/paru; use -Ss for simplicity
    code, out, _ = _run([helper, "-Ss", "--topdown", query]) if helper == "yay" else _run([helper, "-Ss", query])
    if code != 0 and not out.strip():
        return []
    results: List[Dict[str, str]] = []
    lines = out.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)(?:\s+.*)?$", line)
        if m:
            repo, name, version = m.group(1), m.group(2), m.group(3)
            desc = ""
            if i + 1 < len(lines) and lines[i + 1].startswith("    "):
                desc = lines[i + 1].strip()
                i += 2
            else:
                i += 1
            results.append({"manager": helper, "repo": repo, "name": name, "version": version, "description": desc})
            if len(results) >= limit:
                break
        else:
            i += 1
    return results


def search_apt(query: str, limit: int = 30) -> List[Dict[str, str]]:
    if not _which("apt-cache"):
        return []
    code, out, _ = _run(["apt-cache", "search", query])
    if code != 0 and not out.strip():
        return []
    results = []
    for line in out.splitlines():
        # name - description
        m = re.match(r"^(\S+)\s+-\s+(.*)$", line.strip())
        if not m:
            continue
        results.append({"manager": "apt", "repo": "apt", "name": m.group(1), "version": "", "description": m.group(2)})
        if len(results) >= limit:
            break
    return results


def search_dnf(query: str, limit: int = 30) -> List[Dict[str, str]]:
    if not _which("dnf"):
        return []
    code, out, _ = _run(["dnf", "-q", "search", query])
    if code != 0 and not out.strip():
        return []
    results = []
    for line in out.splitlines():
        line = line.rstrip()
        if not line or line.startswith("=") or line.lower().startswith("last metadata"):
            continue
        # name.arch : summary -- strip only the final .arch suffix so dotted
        # package names (e.g. python3.11.x86_64) stay intact.
        m = re.match(r"^(.+)\.([^\s:]+)\s*:\s*(.*)$", line)
        if m:
            name = m.group(1).strip()
            results.append({"manager": "dnf", "repo": "dnf", "name": name, "version": "", "description": m.group(3)})
            if len(results) >= limit:
                break
    return results


def search_xbps(query: str, limit: int = 30) -> List[Dict[str, str]]:
    if not _which("xbps-query"):
        return []
    code, out, _ = _run(["xbps-query", "-Rs", query])
    if code != 0 and not out.strip():
        return []
    results = []
    for line in out.splitlines():
        # [*] pkgname-version  description
        m = re.match(r"^...?\s+(\S+)-([^-]+_\d+)\s+(.*)$", line.strip())
        if m:
            results.append({"manager": "xbps", "repo": "xbps", "name": m.group(1), "version": m.group(2), "description": m.group(3)})
        else:
            # fallback
            m2 = re.match(r"^...?\s+(\S+)\s+(.*)$", line.strip())
            if m2:
                results.append({"manager": "xbps", "repo": "xbps", "name": m2.group(1), "version": "", "description": m2.group(2)})
        if len(results) >= limit:
            break
    return results


def search_native(query: str, manager: Optional[str], limit: int = 30) -> List[Dict[str, str]]:
    if not manager:
        return []
    if manager == "omni":
        from .omnios import search_omnios
        return search_omnios(query, limit=limit)
    if manager == "pacman":
        return search_pacman(query, limit=limit)
    if manager in ("yay", "paru"):
        # prefer helper results (includes AUR)
        return search_aur_helper(query, manager, limit=limit)
    if manager in ("apt", "apt-get"):
        return search_apt(query, limit=limit)
    if manager == "dnf":
        return search_dnf(query, limit=limit)
    if manager == "xbps-install":
        return search_xbps(query, limit=limit)
    return []


def is_installed(package: str, manager: Optional[str]) -> Optional[bool]:
    """Return True/False if known, None if cannot determine."""
    if not manager or not package:
        return None
    try:
        if manager == "omni":
            from .omnios import is_installed_omnios
            return is_installed_omnios(package)
        if manager in ("pacman", "yay", "paru"):
            if not _which("pacman"):
                return None
            p = subprocess.run(["pacman", "-Qi", package], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
        if manager in ("apt", "apt-get"):
            if not _which("dpkg-query"):
                return None
            p = subprocess.run(["dpkg-query", "-W", "-f=${Status}", package], capture_output=True, text=True, timeout=20)
            return p.returncode == 0 and "installed" in (p.stdout or "")
        if manager in ("dnf", "yum"):
            if not _which("rpm"):
                return None
            p = subprocess.run(["rpm", "-q", package], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
        if manager == "xbps-install":
            if not _which("xbps-query"):
                return None
            p = subprocess.run(["xbps-query", "-S", package], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
    except Exception:
        return None
    return None


def local_package_exists(package: str, manager: Optional[str]) -> Optional[bool]:
    """Check if package exists in local/native repos (best-effort)."""
    if not manager or not package:
        return None
    try:
        if manager in ("pacman", "yay", "paru"):
            # check sync db / AUR helper
            if _which("pacman"):
                p = subprocess.run(["pacman", "-Si", package], capture_output=True, text=True, timeout=20)
                if p.returncode == 0:
                    return True
            if manager in ("yay", "paru") and _which(manager):
                p2 = subprocess.run([manager, "-Si", package], capture_output=True, text=True, timeout=20)
                if p2.returncode == 0:
                    return True
            # if pacman said not found, return False (best-effort)
            if _which("pacman"):
                return False
            return None
        if manager in ("apt", "apt-get"):
            if not _which("apt-cache"):
                return None
            p = subprocess.run(["apt-cache", "show", package], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
        if manager == "dnf":
            if not _which("dnf"):
                return None
            p = subprocess.run(["dnf", "-q", "info", package], capture_output=True, text=True, timeout=30)
            return p.returncode == 0
        if manager == "xbps-install":
            if not _which("xbps-query"):
                return None
            p = subprocess.run(["xbps-query", "-R", package], capture_output=True, text=True, timeout=20)
            return p.returncode == 0
    except Exception:
        return None
    return None


def local_package_info(package: str, manager: Optional[str]) -> Dict[str, Any]:
    """Exact native-repo lookup returning existence plus repo/manager when known.

    This is preferred over search ranking for exact-name install fast paths:
    search results can bury an exact package below fuzzy matches.
    """
    result: Dict[str, Any] = {"name": package, "exists": None, "repo": None, "manager": manager}
    if not manager or not package:
        return result
    if manager == "omni":
        from .omnios import local_package_info_omnios
        info = local_package_info_omnios(package)
        result.update(exists=info.get("exists"), repo=info.get("repo"))
        return result
    try:
        if manager in ("pacman", "yay", "paru"):
            if _which("pacman"):
                p = subprocess.run(["pacman", "-Si", package], capture_output=True, text=True, timeout=20)
                if p.returncode == 0:
                    m = re.search(r"^Repository\s*:\s*(\S+)", p.stdout or "", re.MULTILINE)
                    result.update(exists=True, repo=m.group(1) if m else "arch", manager="pacman")
                    return result
            if manager in ("yay", "paru") and _which(manager):
                p = subprocess.run([manager, "-Si", package], capture_output=True, text=True, timeout=20)
                if p.returncode == 0:
                    m = re.search(r"^Repository\s*:\s*(\S+)", p.stdout or "", re.MULTILINE)
                    result.update(exists=True, repo=m.group(1) if m else "aur", manager=manager)
                    return result
            if _which("pacman"):
                result["exists"] = False
            return result

        exists = local_package_exists(package, manager)
        result["exists"] = exists
        if exists:
            result["repo"] = manager
        return result
    except Exception:
        return result
