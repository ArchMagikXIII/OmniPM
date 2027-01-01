from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from contextlib import contextmanager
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


def _path_within_roots(path: str, roots: List[str]) -> bool:
    """True when ``path`` is an absolute path that resolves inside a root."""
    if not path or not os.path.isabs(path):
        return False
    try:
        real_path = os.path.realpath(path)
        for root in roots:
            if not root:
                continue
            real_root = os.path.realpath(root)
            try:
                if os.path.commonpath([real_root, real_path]) == real_root:
                    return True
            except ValueError:
                continue
    except OSError:
        return False
    return False


def _path_strictly_within(path: str, root: str) -> bool:
    """True when ``path`` resolves inside ``root`` and is not ``root`` itself."""
    try:
        real_path = os.path.realpath(path)
        real_root = os.path.realpath(root)
        if real_path == real_root:
            return False
        return os.path.commonpath([real_root, real_path]) == real_root
    except (OSError, ValueError):
        return False


def _quick_run(cmd: List[str], timeout: int = 30):
    """Run a short query command; return None on timeout or launch error."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def _confirm_sudo_paths(
    paths: List[tuple], *, assume_yes: bool = False
) -> bool:
    """Allow sudo deletion only with --yes or an explicit interactive answer."""
    if not paths:
        return False
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print(
            "[omni] Warning: refusing sudo deletion in a non-interactive shell; "
            "re-run with --yes to delete root-owned paths.",
            file=sys.stderr,
        )
        return False
    print("omni remove will delete these paths with sudo:")
    for path, _recursive in paths:
        print(f"  - {path}")
    try:
        answer = input("Delete them? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


def _is_omnios_host() -> bool:
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                key, sep, value = line.strip().partition("=")
                if sep and key.strip() == "ID":
                    if value.strip().strip('"').strip("'").lower() == "omnios":
                        return True
    except OSError:
        pass
    try:
        return any(
            os.path.exists(p)
            for p in (
                "/etc/omni/repos.conf",
                "/etc/omni/generation.json",
                "/var/lib/omni/installed.json",
            )
        )
    except OSError:
        return False


def _detect_manager() -> Optional[str]:
    if _is_omnios_host():
        return "omni" if _which("omni") else None
    for m in ("pacman", "apt", "dnf", "xbps-install"):
        if _which(m):
            return m
    return None


# Minimum tool versions checked by _ensure_tool (tool -> (major, minor)).
_TOOL_MIN_VERSIONS = {
    "rustc": (1, 95),
    "cargo": (1, 95),
    "go": (1, 22),
    "node": (18, 0),
}


def _parse_tool_version(text: str) -> Optional[tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _format_tool_version(ver: tuple[int, int, int]) -> str:
    if ver[2]:
        return f"{ver[0]}.{ver[1]}.{ver[2]}"
    return f"{ver[0]}.{ver[1]}"


def _tool_version(tool: str) -> Optional[tuple[int, int, int]]:
    cmd = ["go", "version"] if tool == "go" else [tool, "--version"]
    try:
        code, out, err = _run(cmd, timeout=15)
    except Exception:
        return None
    if code != 0:
        return None
    text = (out or err or "").strip().splitlines()[0] if (out or err or "").strip() else ""
    if tool == "go":
        m = re.search(r"go(\d+\.\d+(?:\.\d+)?)", text)
        if m:
            return _parse_tool_version(m.group(1))
    return _parse_tool_version(text)


def _mgr_install_cmd(mgr: str, pkg: str) -> Optional[List[str]]:
    if mgr == "omni":
        cmd = ["omni", "install", "-y", pkg]
        return cmd if os.geteuid() == 0 else ["sudo", *cmd]
    if mgr == "pacman":
        return ["sudo", "pacman", "-S", "--needed", "--noconfirm", pkg]
    if mgr == "apt":
        return ["sudo", "apt", "install", "-y", pkg]
    if mgr == "dnf":
        return ["sudo", "dnf", "install", "-y", pkg]
    if mgr == "xbps-install":
        return ["sudo", "xbps-install", "-Sy", pkg]
    return None


def _cargo_bin_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".cargo", "bin")


def _prepend_cargo_bin() -> None:
    bin_dir = _cargo_bin_dir()
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    if bin_dir not in parts:
        os.environ["PATH"] = os.pathsep.join([bin_dir, *parts])


def _find_rustup() -> Optional[str]:
    if _which("rustup"):
        return "rustup"
    _prepend_cargo_bin()
    if _which("rustup"):
        return "rustup"
    candidate = os.path.join(_cargo_bin_dir(), "rustup")
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return candidate
    return None


def _rustup_auto_allowed() -> bool:
    """Block 7: never auto-run `curl | sh` (or switch the default
    toolchain) without explicit consent."""
    v = (os.environ.get("OMNI_ALLOW_RUSTUP_INSTALL") or "").strip().lower()
    return v in ("1", "true", "yes", "on")


_TOOLCHAIN_NOTES: List[str] = []


def _install_rustup_official() -> bool:
    if not _rustup_auto_allowed():
        print("[omni] Refusing to auto-install rustup via `curl | sh` (set OMNI_ALLOW_RUSTUP_INSTALL=1 to allow).")
        return False
    if _which("curl"):
        download = "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs"
    elif _which("wget"):
        download = "wget -qO- https://sh.rustup.rs"
    else:
        print("[omni] Cannot install rustup: curl and wget are missing")
        return False
    print("[omni] Installing rustup with the official installer...")
    cmd = [
        "sh",
        "-c",
        f"{download} | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path",
    ]
    code, _, _ = _run(cmd, timeout=1200, stream=True)
    return code == 0


def _install_rustup_stable(mgr: Optional[str]) -> tuple[bool, str]:
    rustup = _find_rustup()
    if not rustup and mgr and mgr != "omni":
        cmd = _mgr_install_cmd(mgr, "rustup")
        if cmd:
            print("[omni] Installing rustup...")
            _run(cmd, timeout=900, stream=True)
        rustup = _find_rustup()
    if not rustup and _install_rustup_official():
        rustup = _find_rustup()
    if rustup:
        _prepend_cargo_bin()
        _run([rustup, "toolchain", "install", "stable", "--profile", "minimal"], timeout=1200, stream=True)
        # Block 7: do not silently switch an existing default toolchain.
        try:
            _cur_code, _cur_out, _ = _run([rustup, "show", "active-toolchain"], timeout=60)
            _cur = (_cur_out or "").strip()
        except Exception:
            _cur = ""
        if _cur and "stable" not in _cur and not _rustup_auto_allowed():
            return False, (
                f"rustup active toolchain is {_cur!r}; refusing to switch the default "
                "to stable without OMNI_ALLOW_RUSTUP_INSTALL=1"
            )
        print("[omni] Setting Rust toolchain: rustup default stable")
        code, _, _ = _run([rustup, "default", "stable"], timeout=300, stream=True)
        if code == 0:
            return True, "rustup stable toolchain ready"
    return False, "could not install rustup stable toolchain"


def _ensure_tool(tool: str) -> tuple[bool, str]:
    min_ver = _TOOL_MIN_VERSIONS.get(tool)
    if _which(tool):
        if not min_ver:
            return True, f"{tool} already present"
        ver = _tool_version(tool)
        if ver is None:
            # A rustup proxy `/usr/bin/{cargo,rustc} -> rustup` with no
            # toolchain installed prints an error instead of a version
            # (Ladybird regression: system rustup shim, empty
            # ~/.rustup). That is not an old tool -- it is no tool.
            # Try to install the stable toolchain (which sets a usable
            # default only when none exists) and re-check; still fail
            # closed if unreadable afterwards, with an actionable hint.
            if tool in ("rustc", "cargo"):
                ok, msg = _install_rustup_stable(_detect_manager())
                if ok:
                    new_ver = _tool_version(tool)
                    if new_ver and new_ver >= (min_ver[0], min_ver[1], 0):
                        return True, f"{tool} version could not be read (rustup shim?); {msg} ({_format_tool_version(new_ver)})"
                    return False, (
                        f"{tool} present but version could not be read; {msg}, but `{tool}` is still "
                        f"{_format_tool_version(new_ver) if new_ver else 'unreadable'}. "
                        "If `cargo` is a rustup shim, run `rustup toolchain install stable && rustup default stable`, "
                        "or put a real cargo (e.g. ~/.cargo/bin) first in PATH."
                    )
                return False, (
                    f"{tool} present but version could not be read; cannot verify >="
                    f"{_format_tool_version((min_ver[0], min_ver[1], 0))}; rustup stable install failed: {msg}. "
                    "If `cargo` is a rustup shim with no toolchain, run `rustup toolchain install stable && rustup default stable`."
                )
            return False, f"{tool} present but version could not be read; cannot verify >={_format_tool_version((min_ver[0], min_ver[1], 0))} (Block 7: fail closed)"
        if ver >= (min_ver[0], min_ver[1], 0):
            return True, f"{tool} already present ({_format_tool_version(ver)})"
        old_msg = (
            f"{tool} {_format_tool_version(ver)} present, "
            f"need >={_format_tool_version((min_ver[0], min_ver[1], 0))}"
        )
        print(f"[omni] {old_msg}; trying to update...")
        if tool in ("rustc", "cargo"):
            ok, msg = _install_rustup_stable(_detect_manager())
            if ok:
                new_ver = _tool_version(tool)
                if new_ver and new_ver >= (min_ver[0], min_ver[1], 0):
                    return True, f"{old_msg}; {msg} ({_format_tool_version(new_ver)})"
                return False, (
                    f"{old_msg}; {msg}, but `{tool}` on PATH is still "
                    f"{_format_tool_version(new_ver) if new_ver else 'unknown'}. "
                    "Put ~/.cargo/bin before /usr/bin in PATH."
                )
            return False, f"{old_msg}; {msg}"
        mgr = _detect_manager()
        if not mgr:
            return False, f"{old_msg} and no supported package manager found"
        # Other tools: try the host package manager, then re-check the version.
        pkg = {
            "go": {"apt": "golang-go", "dnf": "golang", "pacman": "go", "xbps-install": "go"}.get(mgr, "go"),
            "node": {"apt": "nodejs", "dnf": "nodejs", "pacman": "nodejs", "xbps-install": "nodejs"}.get(mgr, "nodejs"),
        }.get(tool, tool)
        cmd = _mgr_install_cmd(mgr, pkg)
        if not cmd:
            return False, f"{old_msg}; unsupported manager {mgr}"
        print(f"[omni] Upgrading build tool: {pkg}")
        code, _out, _err = _run(cmd, timeout=900, stream=True)
        new_ver = _tool_version(tool) if _which(tool) else None
        if code == 0 and new_ver and new_ver >= (min_ver[0], min_ver[1], 0):
            return True, f"{old_msg}; installed {pkg} via {mgr} ({_format_tool_version(new_ver)})"
        return False, f"{old_msg}; could not upgrade it via {mgr}"

    mgr = _detect_manager()
    # Prefer rustup for Rust toolchain when cargo is missing
    if tool == "cargo":
        ok, msg = _install_rustup_stable(mgr)
        if ok and _which("cargo"):
            ver = _tool_version("cargo")
            if min_ver and (ver is None or ver >= (min_ver[0], min_ver[1], 0)):
                return True, msg
            if min_ver:
                return False, (
                    f"cargo {_format_tool_version(ver) if ver else 'unknown'} present, "
                    f"need >={_format_tool_version((min_ver[0], min_ver[1], 0))}"
                )
            return True, msg
        if not mgr:
            return False, f"{tool} missing; {msg}"
        pkg = {"apt": "cargo", "dnf": "cargo", "xbps-install": "cargo", "pacman": "rust", "omni": "cargo"}.get(mgr, "cargo")
    elif not mgr:
        return False, f"{tool} missing and no supported package manager found"
    else:
        pkg = {
            "cmake": "cmake",
            "meson": "meson",
            "ninja": "ninja",
            "make": "make",
            "go": "go",
            "python3": "python",
            "git": "git",
            "npm": "npm",
            "node": "nodejs",
        }.get(tool, tool)
        pkg_map = {
            ("apt", "go"): "golang-go",
            ("dnf", "go"): "golang",
            ("xbps-install", "go"): "go",
            ("pacman", "go"): "go",
            ("apt", "nodejs"): "nodejs",
            ("apt", "npm"): "npm",
            ("dnf", "nodejs"): "nodejs",
            ("dnf", "npm"): "npm",
            ("pacman", "nodejs"): "nodejs",
            ("pacman", "npm"): "npm",
            ("xbps-install", "nodejs"): "nodejs",
            ("xbps-install", "npm"): "nodejs",
        }
        pkg = pkg_map.get((mgr, pkg), pkg)

    cmd = _mgr_install_cmd(mgr, pkg)
    if not cmd:
        return False, f"Unsupported manager for auto-install: {mgr}"
    print(f"[omni] Installing build tool: {pkg}")
    code, out, err = _run(cmd, timeout=900, stream=True)
    if code == 0:
        # Block 7: re-check the floor after a fresh install.
        if min_ver and _which(tool):
            _nv = _tool_version(tool)
            if _nv is None:
                return False, f"installed {pkg} via {mgr} but {tool} version could not be read"
            if _nv < (min_ver[0], min_ver[1], 0):
                return False, f"installed {pkg} via {mgr} but {tool} {_format_tool_version(_nv)} < required {_format_tool_version((min_ver[0], min_ver[1], 0))}"
        return True, f"installed {pkg} via {mgr}"
    return False, f"failed to install {pkg} via {mgr}"


def _http_json(url: str, timeout: int = 15):
    req = urllib.request.Request(url, headers={"User-Agent": "OmniPackageManager/0.1", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _github_repo_guess(name: str) -> Optional[str]:
    # Best-effort GitHub repo search (unauthenticated, rate-limited).
    candidates = [name, name.replace("-", "_"), name.replace("_", "-")]
    seen = set()
    for cand in candidates:
        cand = cand.strip()
        if not cand or cand.lower() in seen:
            continue
        seen.add(cand.lower())
        q = urllib.parse.quote(cand)
        url = f"https://api.github.com/search/repositories?q={q}+in:name&sort=stars&order=desc&per_page=5"
        try:
            data = _http_json(url)
        except Exception:
            continue
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, list):
            continue
        name_l = cand.lower()
        for it in items:
            if isinstance(it, dict) and str(it.get("name", "")).lower() == name_l and it.get("clone_url"):
                return str(it["clone_url"])
        for it in items:
            if isinstance(it, dict) and it.get("clone_url"):
                full = str(it.get("full_name", "")).lower()
                if name_l in full:
                    return str(it["clone_url"])
    return None


def _guess_source_urls(project: str) -> List[str]:
    urls = []
    gh = _github_repo_guess(project)
    if gh:
        urls.append(gh)
    # common guess patterns (may or may not exist)
    base = project.strip().lower()
    for owner_guess in (base, f"{base}-project", "project"):
        urls.append(f"https://github.com/{owner_guess}/{base}.git")
    # de-dupe
    out = []
    seen = set()
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _cargo_manifest_is_virtual_workspace(src_dir: str) -> bool:
    path = os.path.join(src_dir, "Cargo.toml")
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return False
    has_workspace = False
    has_package = False
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not (line.startswith("[") and line.endswith("]")):
            continue
        section = line[1:-1].strip()
        if section == "workspace":
            has_workspace = True
        elif section == "package":
            has_package = True
    return has_workspace and not has_package


def _makefile_has_install_target(src_dir: str) -> bool:
    path = ""
    for name in ("GNUmakefile", "makefile", "Makefile"):
        candidate = os.path.join(src_dir, name)
        if os.path.exists(candidate):
            path = candidate
            break
    if not path:
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.split("#", 1)[0]
                if line.startswith((" ", "\t")):
                    continue
                if re.match(r"^install\s*::?(?!=)", line):
                    return True
    except OSError:
        return False
    return False


def _detect_build_commands(src_dir: str, prefix: str, system_install: bool) -> List[List[str]]:
    # Best-effort command plans. Prefer user prefix unless system_install requested.
    bin_dir = os.path.join(prefix, "bin")
    os.makedirs(bin_dir, exist_ok=True)

    if os.path.exists(os.path.join(src_dir, "CMakeLists.txt")) and _which("cmake"):
        build_dir = os.path.join(src_dir, "build")
        os.makedirs(build_dir, exist_ok=True)
        cmds = [
            ["cmake", "-S", src_dir, "-B", build_dir, "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={prefix}"],
            ["cmake", "--build", build_dir, "-j"],
        ]
        install_cmd = ["cmake", "--install", build_dir]
        if system_install and _which("sudo"):
            install_cmd = ["sudo"] + install_cmd
        cmds.append(install_cmd)
        return cmds

    if os.path.exists(os.path.join(src_dir, "meson.build")) and _which("meson"):
        build_dir = os.path.join(src_dir, "builddir")
        setup = ["meson", "setup", build_dir, src_dir, "--buildtype=release", f"--prefix={prefix}"]
        cmds = [setup, ["meson", "compile", "-C", build_dir]]
        install_cmd = ["meson", "install", "-C", build_dir]
        if system_install and _which("sudo"):
            install_cmd = ["sudo"] + install_cmd
        cmds.append(install_cmd)
        return cmds

    if (
        os.path.exists(os.path.join(src_dir, "Cargo.toml"))
        and _which("cargo")
        and not _cargo_manifest_is_virtual_workspace(src_dir)
    ):
        if system_install:
            # install to /usr/local/bin via cargo build + install binary
            return [
                ["cargo", "build", "--release"],
                # best-effort: install first executable-like artifact name matching project
                ["sh", "-lc", f"BIN={os.path.basename(src_dir)!s}; if [ -x target/release/$BIN ]; then sudo install -Dm755 target/release/$BIN /usr/local/bin/$BIN; else echo 'omni: cargo build produced no binary named '$BIN; failing' >&2; exit 1; fi"],
            ]
        return [["cargo", "install", "--path", ".", "--root", prefix]]

    if os.path.exists(os.path.join(src_dir, "go.mod")) and _which("go"):
        # build main packages to prefix/bin when possible
        if system_install:
            base = os.path.basename(src_dir)
            priv = tempfile.mkdtemp(prefix="omni-go-" + base + "-")
            out_path = os.path.join(priv, base)
            return [["sh", "-lc", f"GOBIN=/usr/local/bin go install ./... || (go build -o {shlex_quote(out_path)} ./...)"]]
        return [["sh", "-lc", f"mkdir -p {shlex_quote(bin_dir)} && GOBIN={shlex_quote(bin_dir)} go install ./..."]]

    if os.path.exists(os.path.join(src_dir, "pyproject.toml")) and _which("python3"):
        if system_install:
            return [["sudo", "python3", "-m", "pip", "install", "."]]
        return [["python3", "-m", "pip", "install", "--user", "."]]

    if os.path.exists(os.path.join(src_dir, "setup.py")) and _which("python3"):
        if system_install:
            return [["sudo", "python3", "setup.py", "install"]]
        return [["python3", "setup.py", "install", "--user"]]

    if os.path.exists(os.path.join(src_dir, "configure")) and _which("make"):
        cmds = [["./configure", f"--prefix={prefix}"], ["make", "-j"]]
        install_cmd = ["make", "install"]
        if system_install and _which("sudo"):
            install_cmd = ["sudo"] + install_cmd
        cmds.append(install_cmd)
        return cmds

    if (
        os.path.exists(os.path.join(src_dir, "Makefile"))
        and _which("make")
        and _makefile_has_install_target(src_dir)
    ):
        cmds = [["make", "-j"]]
        install_cmd = ["make", f"PREFIX={prefix}", "install"]
        if system_install and _which("sudo"):
            install_cmd = ["sudo"] + install_cmd
        cmds.append(install_cmd)
        return cmds

    # Node CLI packages (package.json `bin`) with no build script: helper
    # scripts such as build.sh may need arguments (or be only part of the
    # tool), so install the package's CLI into the prefix instead.
    pkg_json = os.path.join(src_dir, "package.json")
    if os.path.exists(pkg_json):
        try:
            with open(pkg_json, "r", encoding="utf-8", errors="replace") as f:
                pkg = json.load(f)
        except Exception:
            pkg = {}
        scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
        has_build_script = isinstance(scripts, dict) and bool(scripts.get("build"))
        if isinstance(pkg, dict) and pkg.get("bin") and not has_build_script:
            if not _which("npm"):
                _ensure_tool("npm")
            if _which("npm"):
                install_cmd = [
                    "npm", "install", "-g", "--prefix", prefix,
                    "--install-links", "--omit=dev", "--no-audit", "--no-fund", ".",
                ]
                if system_install and hasattr(os, "geteuid") and os.geteuid() != 0 and _which("sudo"):
                    install_cmd = ["sudo"] + install_cmd
                return [install_cmd]

    # Common script-based projects
    for script in ("setup.sh", "install.sh", "build.sh", "compile.sh"):
        p = os.path.join(src_dir, script)
        if os.path.exists(p):
            return [["bash", p] if script.endswith(".sh") else ["sh", p]]

    if os.path.exists(os.path.join(src_dir, "package.json")):
        # ensure node/npm
        if not _which("npm") and not _which("yarn") and not _which("pnpm"):
            # try to install npm via host manager
            _ensure_tool("npm")
        if os.path.exists(os.path.join(src_dir, "pnpm-lock.yaml")) and _which("pnpm"):
            return [["pnpm", "install"], ["pnpm", "run", "build"]]
        if os.path.exists(os.path.join(src_dir, "yarn.lock")) and _which("yarn"):
            return [["yarn", "install"], ["yarn", "build"]]
        if _which("npm"):
            if os.path.exists(os.path.join(src_dir, "package-lock.json")):
                return [["npm", "ci"], ["npm", "run", "build"]]
            return [["npm", "install"], ["npm", "run", "build"]]
        if _which("yarn"):
            return [["yarn", "install"], ["yarn", "build"]]

    if os.path.exists(os.path.join(src_dir, "autogen.sh")):
        return [["sh", "./autogen.sh"], ["./configure", f"--prefix={prefix}"], ["make", "-j"], ["sudo", "make", "install"] if system_install else ["make", "install"]]

    return []


def shlex_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"

def _manifest_path() -> str:
    return os.path.expanduser("~/.local/share/omnipkg/installs.json")


def _load_manifest() -> dict[str, Any]:
    p = _manifest_path()
    if not os.path.exists(p):
        return {"installs": []}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        raise RuntimeError(
            f"Could not read install manifest {p}: {e}. Fix or move the file and retry."
        ) from e
    if not (isinstance(data, dict) and isinstance(data.get("installs"), list)):
        raise RuntimeError(
            f"Install manifest {p} has an unexpected format; refusing to overwrite it."
        )
    return data


@contextmanager
def _manifest_lock():
    """Serialize install-manifest changes across processes."""
    p = _manifest_path()
    lock_file = p + ".lock"
    try:
        os.makedirs(os.path.dirname(lock_file), exist_ok=True)
        fh = open(lock_file, "a+")
    except OSError:
        yield
        return
    try:
        raw = os.environ.get("OMNI_DB_LOCK_TIMEOUT", "").strip()
        try:
            timeout = float(raw) if raw else 60.0
        except ValueError:
            timeout = 60.0
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "omni: timed out waiting for the install manifest lock "
                        f"{lock_file}; is another omni process running?"
                    )
                time.sleep(0.05)
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


def _save_manifest(data: dict[str, Any]) -> None:
    p = _manifest_path()
    parent = os.path.dirname(p) or "."
    os.makedirs(parent, exist_ok=True)
    tmp: Optional[str] = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix=os.path.basename(p) + ".", suffix=".tmp", dir=parent
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, p)
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


def record_package_origin(
    name: str,
    source_kind: str,
    repo: Optional[str] = None,
    manager: Optional[str] = None,
    version: Optional[str] = None,
    source_url: Optional[str] = None,
) -> None:
    """Remember which repo/source a package was installed from.

    Used by `omni update` so a package installed from another repo keeps
    getting updates from that repo instead of the default Arch repo.
    """
    if not name:
        return
    with _manifest_lock():
        data = _load_manifest()
        origins = data.get("package_origins")
        if not isinstance(origins, dict):
            origins = {}
        origins[str(name)] = {
            "source_kind": str(source_kind or ""),
            "repo": repo,
            "manager": manager,
            "version": version,
            "source_url": source_url,
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        if len(origins) > 1000:
            ordered = sorted(
                origins.items(),
                key=lambda kv: str((kv[1] or {}).get("installed_at") or ""),
            )[-1000:]
            origins = dict(ordered)
        data["package_origins"] = origins
        _save_manifest(data)


def get_package_origins() -> dict[str, dict[str, Any]]:
    try:
        data = _load_manifest()
    except RuntimeError:
        return {}
    origins = data.get("package_origins")
    return origins if isinstance(origins, dict) else {}


def remove_package_origin(name: str) -> None:
    if not name:
        return
    with _manifest_lock():
        try:
            data = _load_manifest()
        except RuntimeError:
            return
        origins = data.get("package_origins")
        if not isinstance(origins, dict) or name not in origins:
            return
        del origins[name]
        data["package_origins"] = origins
        _save_manifest(data)


def _collect_installed_files(result: BuildResult) -> list[str]:
    files: list[str] = []
    # CMake install manifest
    if result.build_dir:
        manifest = os.path.join(result.build_dir, "build", "install_manifest.txt")
        if os.path.exists(manifest):
            try:
                for line in open(manifest, "r", encoding="utf-8", errors="ignore"):
                    p = line.strip()
                    if p:
                        files.append(p)
            except Exception:
                pass
    # Common binary locations
    prefixes = []
    if result.install_prefix:
        prefixes.append(result.install_prefix)
    prefixes.extend([os.path.expanduser("~/.local"), "/usr/local"])
    names = {result.project, os.path.basename((result.source_url or "").rstrip('/').replace('.git',''))}
    for prefix in prefixes:
        bindir = os.path.join(prefix, "bin")
        for name in names:
            if not name:
                continue
            p = os.path.join(bindir, name)
            if os.path.exists(p) and p not in files:
                files.append(p)
    # dedupe
    out=[]
    seen=set()
    for f in files:
        if f not in seen:
            seen.add(f); out.append(f)
    return out


def _record_entry(entry: dict[str, Any]) -> None:
    with _manifest_lock():
        data = _load_manifest()

        def _same(a: dict[str, Any]) -> bool:
            if a.get("type") == "converted" and entry.get("type") == "converted":
                target = entry.get("target") or "arch"
                if (a.get("target") or "arch") != target:
                    return False
                if target != "arch":
                    return bool(entry.get("package_name")) and a.get("package_name") == entry.get("package_name")
                # A converted package may be re-converted from a newer upstream
                # source; it still represents the same installed pacman package.
                return bool(entry.get("pacman_name")) and a.get("pacman_name") == entry.get("pacman_name")
            return (
                a.get("type") == entry.get("type")
                and a.get("project") == entry.get("project")
                and a.get("source_url") == entry.get("source_url")
                and a.get("pacman_name") == entry.get("pacman_name")
            )

        installs = [e for e in data.get("installs", []) if not _same(e)]
        installs.append(entry)
        data["installs"] = installs[-100:]
        _save_manifest(data)


def record_install(result: BuildResult, system_install: bool = False) -> None:
    entry = {
        "type": "source",
        "project": result.project,
        "source_url": result.source_url,
        "build_dir": result.build_dir,
        "install_prefix": result.install_prefix,
        "system_install": system_install,
        "installed_at": datetime.now(timezone.utc).isoformat(),
        "steps": result.steps[-10:],
        "installed_files": _collect_installed_files(result),
    }
    _record_entry(entry)


def record_converted_install(
    pkgname: str,
    pkgver: Optional[str],
    source: str,
    package_file: Optional[str],
    installed_files: Optional[List[str]] = None,
    debian_name: Optional[str] = None,
    debian_url: Optional[str] = None,
    source_kind: str = "deb",
    fedora_name: Optional[str] = None,
    fedora_url: Optional[str] = None,
    fedora_release: Optional[str] = None,
    xbps_name: Optional[str] = None,
    xbps_url: Optional[str] = None,
    target: str = "arch",
    package_name: Optional[str] = None,
    arch_name: Optional[str] = None,
    arch_url: Optional[str] = None,
) -> None:
    entry = {
        "type": "converted",
        "source_kind": source_kind,
        "target": target,
        "project": pkgname,
        "pacman_name": pkgname if target == "arch" else None,
        "package_name": package_name or pkgname,
        "arch_name": arch_name,
        "arch_url": arch_url,
        "pkgver": pkgver,
        "source_url": source,
        "debian_name": debian_name,
        "debian_url": debian_url,
        "fedora_name": fedora_name,
        "fedora_url": fedora_url,
        "fedora_release": fedora_release,
        "xbps_name": xbps_name,
        "xbps_url": xbps_url,
        "package_file": package_file,
        "build_dir": os.path.dirname(package_file) if package_file else None,
        "install_prefix": "/",
        "system_install": True,
        "installed_at": datetime.now(timezone.utc).isoformat(),
        "installed_files": installed_files or [],
    }
    _record_entry(entry)


def list_installs() -> list[dict[str, Any]]:
    try:
        data = _load_manifest()
    except RuntimeError as e:
        print(f"[omni] Warning: {e}", file=sys.stderr)
        return []
    installs = data.get("installs", [])
    return installs if isinstance(installs, list) else []


def _entry_matches(a: dict[str, Any], b: dict[str, Any]) -> bool:
    fields = (
        "type", "target", "project", "pacman_name", "package_name",
        "source_url", "package_file", "installed_at",
    )
    return all(a.get(f) == b.get(f) for f in fields)


def _remove_manifest_entry(
    target: dict[str, Any], origin_name: Optional[str] = None
) -> None:
    with _manifest_lock():
        data = _load_manifest()
        installs = data.get("installs", [])
        data["installs"] = [
            e for e in installs
            if not (isinstance(e, dict) and _entry_matches(e, target))
        ]
        origins = data.get("package_origins")
        if isinstance(origins, dict):
            for key in {
                origin_name,
                target.get("project"),
                target.get("pacman_name"),
                target.get("package_name"),
            }:
                if key:
                    origins.pop(str(key), None)
        _save_manifest(data)


def remove_install(
    name_or_url: str = "", recent: bool = False, yes: bool = False
) -> tuple[bool, str]:
    data = _load_manifest()
    installs = list(data.get("installs", []))
    if not installs:
        return False, "No tracked source installs found."

    target = None
    if recent:
        target = installs[-1]
    else:
        key = (name_or_url or "").strip().lower()
        # match by project name, pacman name, or source url
        for e in reversed(installs):
            if (
                str(e.get("project", "")).lower() == key
                or str(e.get("pacman_name", "")).lower() == key
                or str(e.get("source_url", "")).lower() == key
                or str(e.get("package_file", "")).lower() == key
            ):
                target = e
                break
        if target is None:
            # try basename of url / package file
            for e in reversed(installs):
                su = str(e.get("source_url", "") or e.get("package_file", ""))
                base = su.rstrip("/").split("/")[-1].replace('.git', '')
                if base.lower() == key:
                    target = e
                    break
    if not target:
        return False, f"No tracked install found for '{name_or_url}'."

    # Converted packages target a native manager. Remove through that manager
    # so the local database stays consistent instead of deleting files.
    entry_target = str(target.get("target") or "arch")
    if target.get("type") == "converted" and entry_target in ("deb", "rpm", "xbps"):
        pkg_name = str(target.get("package_name") or target.get("project") or "")
        queries = {
            "deb": ["dpkg-query", "-W", pkg_name],
            "rpm": ["rpm", "-q", pkg_name],
            "xbps": ["xbps-query", "-S", pkg_name],
        }
        removers = {
            "deb": ["dpkg", "-r", pkg_name],
            "rpm": ["rpm", "-e", pkg_name],
            "xbps": ["xbps-remove", "-y", pkg_name],
        }
        query_tools = {"deb": "dpkg-query", "rpm": "rpm", "xbps": "xbps-query"}
        if pkg_name and _which(query_tools[entry_target]):
            q = _quick_run(queries[entry_target], timeout=30)
            if q is not None and q.returncode == 0:
                rm_cmd = removers[entry_target]
                if shutil.which("sudo"):
                    rm_cmd = ["sudo"] + rm_cmd
                print(f"[omni] Removing {entry_target} package: {pkg_name}")
                try:
                    p = subprocess.run(rm_cmd, timeout=300)
                except (OSError, subprocess.SubprocessError) as e:
                    return False, f"{removers[entry_target][0]} failed for '{pkg_name}': {e}"
                if p.returncode != 0:
                    return False, f"{removers[entry_target][0]} failed for '{pkg_name}' (exit {p.returncode})."
                _remove_manifest_entry(target)
                kept = target.get("package_file")
                msg = f"Removed {entry_target} package '{pkg_name}'."
                if kept:
                    msg += f" Converted package file kept at: {kept}"
                return True, msg
        # Not registered with the native manager (or the manager is missing).
        _remove_manifest_entry(target)
        return True, (
            f"'{pkg_name}' is not registered in the {entry_target} package database; "
            "cleared Omni tracking without deleting any files."
        )

    pacman_name = str(target.get("pacman_name") or "")
    if target.get("type") == "converted" and pacman_name and _which("pacman"):
        q = _quick_run(["pacman", "-Q", pacman_name], timeout=30)
        if q is not None and q.returncode == 0:
            print(f"[omni] Removing pacman package: {pacman_name}")
            try:
                _rm = ["sudo", "pacman", "-R"] + (["--noconfirm"] if yes else []) + [pacman_name]
                p = subprocess.run(_rm, timeout=600)
            except (OSError, subprocess.SubprocessError) as e:
                return False, f"pacman -R failed for '{pacman_name}': {e}"
            if p.returncode != 0:
                return False, f"pacman -R failed for '{pacman_name}' (exit {p.returncode})."
            _remove_manifest_entry(target)
            kept = target.get("package_file")
            msg = f"Removed pacman package '{pacman_name}'."
            if kept:
                msg += f" Converted package file kept at: {kept}"
            return True, msg

    if target.get("type") == "converted":
        # Not registered with pacman (already removed manually, or pacman is
        # unavailable). Never manually delete recorded system paths: they may
        # now belong to a different package. Just clear Omni's tracking entry.
        _remove_manifest_entry(target)
        return True, (
            f"'{pacman_name or target.get('project')}' is not registered in the pacman "
            "database; cleared Omni tracking without deleting any files."
        )

    project = str(target.get("project") or "")
    prefix = str(target.get("install_prefix") or os.path.expanduser("~/.local"))
    build_dir = str(target.get("build_dir") or "")
    # Never allow the filesystem root itself as a deletion root, even when a
    # record claims install_prefix="/".
    allowed_roots = [r for r in (prefix, "/usr/local") if r and r != "/"]
    removed = []
    sudo_pending: List[tuple] = []

    def _sudo_rm(path: str, recursive: bool = False) -> None:
        cmd = ["sudo", "rm"] + (["-rf"] if recursive else ["-f"]) + [path]
        try:
            subprocess.run(cmd, check=False, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass

    # recorded installed files (preferred)
    recorded = target.get("installed_files")
    if isinstance(recorded, list):
        for p in recorded:
            if not isinstance(p, str) or not p.strip():
                continue
            p = p.strip()
            if not any(_path_strictly_within(p, r) for r in allowed_roots):
                print(
                    f"[omni] Warning: refusing to delete recorded path outside "
                    f"the install prefix: {p}",
                    file=sys.stderr,
                )
                continue
            if not os.path.exists(p) and not os.path.islink(p):
                continue
            # Never recursively delete an existing directory from a tracking
            # record: it can contain unrelated files. Only delete files and
            # symlinks listed in the record.
            if os.path.isdir(p) and not os.path.islink(p):
                print(
                    f"[omni] Warning: refusing to recursively delete directory: {p}",
                    file=sys.stderr,
                )
                continue
            try:
                if os.access(p, os.W_OK) or os.access(os.path.dirname(p) or ".", os.W_OK):
                    os.remove(p)
                    removed.append(p)
                else:
                    sudo_pending.append((p, False))
            except Exception:
                pass

    # cmake install manifest fallback
    manifest = os.path.join(build_dir, "build", "install_manifest.txt") if build_dir else ""
    if manifest and os.path.exists(manifest):
        try:
            for line in open(manifest, "r", encoding="utf-8", errors="ignore"):
                p = line.strip()
                if not p or p in removed:
                    continue
                if not any(_path_strictly_within(p, r) for r in allowed_roots):
                    print(
                        f"[omni] Warning: refusing to delete manifest path outside "
                        f"the install prefix: {p}",
                        file=sys.stderr,
                    )
                    continue
                if os.path.isdir(p) and not os.path.islink(p):
                    continue
                if os.path.exists(p) or os.path.islink(p):
                    try:
                        if os.access(p, os.W_OK):
                            os.remove(p)
                            removed.append(p)
                        else:
                            sudo_pending.append((p, False))
                    except Exception:
                        pass
        except Exception:
            pass

    # best-effort common binary removal fallback
    safe_project = (
        bool(project)
        and os.path.basename(project) == project
        and project not in (".", "..")
    )
    if safe_project:
        for bindir in (os.path.join(prefix, "bin"), "/usr/local/bin"):
            cand = os.path.join(bindir, project)
            if not _path_within_roots(cand, [bindir]):
                continue
            if (os.path.exists(cand) or os.path.islink(cand)) and cand not in removed:
                try:
                    if os.access(cand, os.W_OK):
                        os.remove(cand)
                        removed.append(cand)
                    else:
                        sudo_pending.append((cand, False))
                except Exception:
                    pass

    if sudo_pending:
        if _confirm_sudo_paths(sudo_pending, assume_yes=yes):
            for path, recursive in sudo_pending:
                if os.path.exists(path) or os.path.islink(path):
                    _sudo_rm(path, recursive=recursive)
                    if path not in removed:
                        removed.append(path)

    # remove build dir only when it is a real directory inside the build cache
    build_cache = os.path.expanduser("~/.cache/omnipkg/builds")
    if build_dir and os.path.exists(build_dir):
        if os.path.islink(build_dir) or not _path_strictly_within(build_dir, build_cache):
            print(
                "[omni] Warning: refusing to delete build directory outside "
                f"the build cache: {build_dir}",
                file=sys.stderr,
            )
        else:
            shutil.rmtree(build_dir, ignore_errors=True)
            removed.append(build_dir)

    # update manifest
    _remove_manifest_entry(target, project or None)

    msg = f"Removed tracked install '{project}'."
    if removed:
        msg += " Deleted: " + ", ".join(removed[:6])
        if len(removed) > 6:
            msg += f" (+{len(removed)-6} more)"
    else:
        msg += " No files removed automatically (but tracking entry was cleared)."
    return True, msg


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
    candidates = [
        c for c in candidates
        if c and not c.startswith("-") and "\x00" not in c
    ]
    if not candidates:
        result.error = "No valid source URL found (best-effort lookup failed)."
        return result

    if not _which("git"):
        result.error = "git is required to clone source."
        return result

    base = os.path.expanduser("~/.cache/omnipkg/builds")
    safe = "".join(
        c for c in str(project or "") if c.isalnum() or c in "._-"
    ).lstrip(".")
    if not safe or safe in (".", ".."):
        safe = "project"
    src_dir = os.path.join(base, safe)
    if not _path_strictly_within(src_dir, base):
        result.error = f"Invalid project name for source build: {project!r}"
        return result
    result.build_dir = src_dir
    if execute:
        os.makedirs(base, exist_ok=True)
        if os.path.islink(src_dir) or not _path_strictly_within(src_dir, base):
            result.error = f"Refusing unsafe build directory: {src_dir}"
            return result
        if os.path.exists(src_dir):
            shutil.rmtree(src_dir, ignore_errors=True)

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
        clone_cmd = ["git", "clone", "--depth", "1", "--", url, src_dir]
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
    if os.path.exists(os.path.join(src_dir, "package.json")):
        needed += ["node"]
    if os.path.exists(os.path.join(src_dir, "Makefile")) or os.path.exists(os.path.join(src_dir, "configure")):
        needed += ["make"]
    tool_errors: List[str] = []
    for tool in dict.fromkeys(needed):
        ok, msg = _ensure_tool(tool)
        result.steps.append(f"[deps] {tool}: {msg}")
        if not ok:
            tool_errors.append(msg)
    if tool_errors:
        result.error = "Required build tool unavailable: " + "; ".join(tool_errors)
        return result

    cmds = _detect_build_commands(src_dir, prefix=prefix, system_install=system_install)
    if not cmds:
        # Built-in known install fallbacks
        lname = project.lower().strip()
        if lname in ("brave-origin", "brave_origin", "braveorigin"):
            cmds = [["sh", "-lc", "curl -fsS https://dl.brave.com/install.sh | FLAVOR=origin sh"]]
            result.steps.append("[builtin] using Brave Origin install script")

    if not cmds:
        # template fallback
        tpl_path = os.path.expanduser("~/.config/omnipkg/build-templates.json")
        if os.path.exists(tpl_path):
            try:
                tpls = json.load(open(tpl_path, "r", encoding="utf-8"))
                tpl = (tpls.get(project) or tpls.get(os.path.basename(src_dir))) if isinstance(tpls, dict) else None
                if isinstance(tpl, dict) and isinstance(tpl.get("commands"), list):
                    cmds = [c if isinstance(c, list) else ["sh","-lc",str(c)] for c in tpl["commands"]]
                    result.steps.append(f"[template] using build template for {project}")
            except Exception:
                pass
    if not cmds:
        # show hints
        top = []
        try:
            top = sorted(os.listdir(src_dir))[:20]
        except Exception:
            pass
        hint = "Source cloned, but no supported build system detected."
        if top:
            hint += f" Top-level files: {', '.join(top[:12])}"
        hint += " Add a template in ~/.config/omnipkg/build-templates.json or install a prebuilt package."
        result.error = hint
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
