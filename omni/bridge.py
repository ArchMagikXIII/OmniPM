from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, List, Optional


@dataclass
class BuildResult:
    ok: bool
    project: str
    source_url: Optional[str] = None
    build_dir: Optional[str] = None
    steps: List[str] = field(default_factory=list)
    error: Optional[str] = None
    install_prefix: Optional[str] = None


def _run(cmd: List[str], cwd: Optional[str] = None, timeout: int = 900, stream: bool = False) -> tuple[int, str, str]:
    if stream:
        p = subprocess.run(cmd, cwd=cwd, text=True, timeout=timeout)
        return p.returncode, "", ""
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout or "", p.stderr or ""


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def _detect_manager() -> Optional[str]:
    for m in ("pacman", "apt", "dnf", "xbps-install"):
        if _which(m):
            return m
    return None


def _ensure_tool(tool: str) -> tuple[bool, str]:
    if _which(tool):
        # If cargo exists but rustup exists without default toolchain, ensure stable
        if tool == "cargo" and _which("rustup"):
            return True, "cargo already present"
        return True, f"{tool} already present"
    mgr = _detect_manager()
    if not mgr:
        return False, f"{tool} missing and no supported package manager found"

    # Prefer rustup for Rust toolchain when cargo is missing
    if tool == "cargo":
        if not _which("rustup"):
            rustup_pkg = {
                "pacman": "rustup",
                "apt": "rustup",
                "dnf": "rustup",
                "xbps-install": "rustup",
            }.get(mgr, "rustup")
            if mgr == "pacman":
                cmd = ["sudo", "pacman", "-S", "--needed", "--noconfirm", rustup_pkg]
            elif mgr == "apt":
                cmd = ["sudo", "apt", "install", "-y", rustup_pkg]
            elif mgr == "dnf":
                cmd = ["sudo", "dnf", "install", "-y", rustup_pkg]
            elif mgr == "xbps-install":
                cmd = ["sudo", "xbps-install", "-Sy", rustup_pkg]
            else:
                cmd = None
            if cmd:
                print("[omni] Installing rustup...")
                _run(cmd, timeout=900, stream=True)
        if _which("rustup"):
            print("[omni] Setting Rust toolchain: rustup default stable")
            _run(["rustup", "toolchain", "install", "stable", "--profile", "minimal"], timeout=1200, stream=True)
            code, _, _ = _run(["rustup", "default", "stable"], timeout=300, stream=True)
            if _which("cargo") or code == 0:
                return True, "rustup stable toolchain ready"
        pkg = {"apt": "cargo", "dnf": "cargo", "xbps-install": "cargo", "pacman": "rust"}.get(mgr, "cargo")
    else:
        pkg = {
            "cmake": "cmake",
            "meson": "meson",
            "ninja": "ninja",
            "make": "make",
            "go": "go",
            "python3": "python",
            "git": "git",
        }.get(tool, tool)
        pkg_map = {
            ("apt", "go"): "golang-go",
            ("dnf", "go"): "golang",
            ("xbps-install", "go"): "go",
            ("pacman", "go"): "go",
        }
        pkg = pkg_map.get((mgr, pkg), pkg)

    if mgr == "pacman":
        cmd = ["sudo", "pacman", "-S", "--needed", "--noconfirm", pkg]
    elif mgr == "apt":
        cmd = ["sudo", "apt", "install", "-y", pkg]
    elif mgr == "dnf":
        cmd = ["sudo", "dnf", "install", "-y", pkg]
    elif mgr == "xbps-install":
        cmd = ["sudo", "xbps-install", "-Sy", pkg]
    else:
        return False, f"Unsupported manager for auto-install: {mgr}"
    print(f"[omni] Installing build tool: {pkg}")
    code, out, err = _run(cmd, timeout=900, stream=True)
    if code == 0:
        return True, f"installed {pkg} via {mgr}"
    return False, f"failed to install {pkg} via {mgr}"


def _normalize_source_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return u
    if u.startswith("github.com/") or u.startswith("gitlab.com/"):
        u = "https://" + u
    # allow shorthand owner/repo
    if u.count("/") == 1 and not u.startswith("http") and not u.startswith("git@"):
        u = "https://github.com/" + u
    if u.startswith("https://github.com/") and not u.endswith(".git"):
        # keep as-is; git clone works either way
        pass
    return u


def build_from_source(
    project: str,
    source_url: Optional[str] = None,
    execute: bool = False,
    system_install: bool = False,
    prefix: Optional[str] = None,
) -> BuildResult:
    result = BuildResult(ok=False, project=project)
    if not prefix:
        prefix = "/usr/local" if system_install else os.path.expanduser("~/.local")
    result.install_prefix = prefix

    tried: List[str] = []
    if source_url:
        source_url = _normalize_source_url(source_url)
    candidates = [source_url] if source_url else _guess_source_urls(project)
    candidates = [c for c in candidates if c]
    if not candidates:
        result.error = "No source URL found (best-effort lookup failed)."
        return result

    if not _which("git"):
        result.error = "git is required to clone source."
        return result

    base = os.path.expanduser("~/.cache/omnipkg/builds")
    os.makedirs(base, exist_ok=True)
    safe = "".join(c for c in project if c.isalnum() or c in "._-") or "project"
    src_dir = os.path.join(base, safe)
    if os.path.exists(src_dir):
        shutil.rmtree(src_dir, ignore_errors=True)
    result.build_dir = src_dir

    # plan mode: pick first candidate and show generic plan
    if not execute:
        result.source_url = candidates[0]
        result.steps.append(f"git clone --depth 1 {candidates[0]} {src_dir}")
        result.steps.append("# detect build system (cmake/meson/cargo/go/python/make) and build/install")
        result.steps.append(f"# install prefix: {prefix} (system_install={system_install})")
        result.ok = True
        return result

    clone_ok = False
    last_err = None
    for url in candidates:
        tried.append(url)
        clone_cmd = ["git", "clone", "--depth", "1", url, src_dir]
        result.steps.append(" ".join(clone_cmd))
        print(f"[omni] Cloning source: {url}")
        code, out, err = _run(clone_cmd, timeout=300, stream=True)
        if code == 0:
            result.source_url = url
            clone_ok = True
            break
        last_err = (err or out).strip()[-800:] or "clone failed"
        # cleanup for next attempt
        shutil.rmtree(src_dir, ignore_errors=True)
    if not clone_ok:
        result.error = f"Could not clone source. Tried: {', '.join(tried)}. Last error: {last_err}"
        return result

    # Auto-install missing build tools (best-effort)
    needed = []
    if os.path.exists(os.path.join(src_dir, "CMakeLists.txt")):
        needed += ["cmake", "make"]
    if os.path.exists(os.path.join(src_dir, "meson.build")):
        needed += ["meson", "ninja"]
    if os.path.exists(os.path.join(src_dir, "Cargo.toml")):
        needed += ["cargo"]
    if os.path.exists(os.path.join(src_dir, "go.mod")):
        needed += ["go"]
    if os.path.exists(os.path.join(src_dir, "pyproject.toml")) or os.path.exists(os.path.join(src_dir, "setup.py")):
        needed += ["python3"]
    if os.path.exists(os.path.join(src_dir, "Makefile")) or os.path.exists(os.path.join(src_dir, "configure")):
        needed += ["make"]
    for tool in dict.fromkeys(needed):
        ok, msg = _ensure_tool(tool)
        result.steps.append(f"[deps] {tool}: {msg}")
        if not ok and tool in ("cmake", "meson", "cargo", "go", "python3", "make"):
            # continue; detect may still fail with clear error
            pass

    cmds = _detect_build_commands(src_dir, prefix=prefix, system_install=system_install)
    if not cmds:
        result.error = "Source cloned, but no supported build system detected."
        return result

    total = len(cmds)
    for i, cmd in enumerate(cmds, 1):
        result.steps.append(" ".join(cmd))
        print(f"[omni] Building/installing ({i}/{total}): {' '.join(cmd)}")
        code, out, err = _run(cmd, cwd=src_dir, timeout=1200, stream=True)
        if code != 0:
            result.error = ((err or out).strip()[-1500:]) or f"Command failed: {' '.join(cmd)}"
            return result

    result.ok = True
    try:
        record_install(result, system_install=system_install)
    except Exception:
        pass
    return result
