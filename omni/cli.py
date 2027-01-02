from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .backend import is_installed, local_package_exists, local_package_info, search_native
from .detect import detect_system, family_to_manager, is_repo_in_family
from .mappings import _iter_family_names, load_mappings
from .translate import SUPPORTED_FAMILIES, normalize_family, resolve_package, search as search_projects


def _print_kv(key: str, value: str, indent: int = 0) -> None:
    pad = " " * indent
    print(f"{pad}{key}: {value}")


def _require_package_arg(value: Optional[str], action: str) -> str:
    if value and value.strip():
        return value.strip()
    if not sys.stdin.isatty():
        raise SystemExit(f"Missing package name. Usage: omni {action} <package>")
    try:
        entered = input(f"Package name to {action}: ").strip()
    except EOFError:
        entered = ""
    if not entered:
        raise SystemExit("No package name provided.")
    return entered


def _infer_project_from_url(url: str) -> str:
    u = (url or "").strip().rstrip("/")
    if not u:
        return "project"
    name = u.split("/")[-1]
    if name.endswith(".git"):
        name = name[:-4]
    return name or "project"


def _fetch_aur_git_url(name: str) -> Optional[str]:
    """Query the AUR RPC API and return the package's AUR Git clone URL."""
    encoded = urllib.parse.quote(name.strip())
    url = f"https://aur.archlinux.org/rpc/?v=5&type=info&arg={encoded}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception:
        return None
    results = data.get("results") or []
    if not results:
        return None
    chosen = None
    for entry in results:
        base = str(entry.get("PackageBase") or "")
        if base.strip().lower() == name.strip().lower():
            chosen = entry
            break
        if str(entry.get("Name") or "").strip().lower() == name.strip().lower():
            chosen = entry
            break
    if chosen is None:
        # Never guess: results[0] may be a different project entirely.
        # The user asked for `name`; only an exact Name/PackageBase hit
        # is safe to clone and review.
        return None
    base = str(chosen.get("PackageBase") or chosen.get("Name") or name).strip()
    if not base or "/" in base or base in (".", ".."):
        return None
    return f"https://aur.archlinux.org/{urllib.parse.quote(base)}.git"


def _fetch_aur_file(base: str, filename: str) -> Optional[str]:
    """Fetch a single plain file (e.g. PKGBUILD or .install) from the AUR web UI."""
    clean = filename.strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        return None
    encoded_base = urllib.parse.quote(base.strip(), safe="")
    encoded_file = urllib.parse.quote(clean, safe="")
    url = f"https://aur.archlinux.org/cgit/aur.git/plain/{encoded_file}?h={encoded_base}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


def _fetch_aur_pkgbuild(base: str) -> Optional[str]:
    """Fetch the PKGBUILD text from the AUR web interface."""
    return _fetch_aur_file(base, "PKGBUILD")


def _clean_aur_install_raw(raw: str, pkgname: str, base: str) -> Optional[str]:
    raw = raw.replace("${pkgname}", pkgname).replace("$pkgname", pkgname)
    raw = raw.replace("${pkgbase}", base).replace("$pkgbase", base)
    if not raw or "/" in raw or "\\" in raw or ".." in raw or "$" in raw:
        return None
    return raw


def _extract_aur_install_file(pkgbuild: str, base: str) -> Optional[str]:
    """Extract the `install=` scriptlet filename from a PKGBUILD, if any."""
    pkgname = base
    for line in pkgbuild.splitlines():
        m_name = re.match(r"^\s*pkgname\s*=\s*['\"]?([A-Za-z0-9@._+-]+)['\"]?\s*$", line)
        if m_name:
            pkgname = m_name.group(1)
            break
    # Inline install= (scriptlet defined in the PKGBUILD itself, e.g.
    # install="post_install() {...}") is not a file: refuse the build
    # unless the caller handles it (review-or-refuse, Block 7).
    names = _aur_install_files(pkgbuild, base)
    return names[0] if names else None


def _aur_install_files(pkgbuild: str, base: str) -> List[str]:
    """All simple `install=` filenames declared in a PKGBUILD.

    Covers the scalar form and the split-package array form
    (install=("a.install" "b.install")). Returns [] when there is no
    simple file form; use _aur_install_inline to detect the inline form
    that must be refused.
    """
    pkgname = base
    for line in pkgbuild.splitlines():
        m_name = re.match(r"^\s*pkgname\s*=\s*['\"]?([A-Za-z0-9@._+-]+)['\"]?\s*$", line)
        if m_name:
            pkgname = m_name.group(1)
            break
    out: List[str] = []
    for line in pkgbuild.splitlines():
        m_arr = re.match(r"^\s*install\s*=\s*\((.*)\)\s*(?:#.*)?$", line)
        if m_arr:
            for tok in re.findall(r"['\"]?([^\s'\"(),;]+)['\"]?", m_arr.group(1)):
                clean = _clean_aur_install_raw(tok, pkgname, base)
                if clean and clean not in out:
                    out.append(clean)
            continue
        m = re.match(r"^\s*install\s*=\s*['\"]?([^\s'\";#]+)['\"]?\s*(?:#.*)?$", line)
        if m:
            clean = _clean_aur_install_raw(m.group(1), pkgname, base)
            if clean and clean not in out:
                out.append(clean)
    return out


def _aur_install_inline(pkgbuild: str) -> bool:
    """True when a PKGBUILD defines install= inline (not a plain filename).

    Such scriptlets run from the PKGBUILD text itself, which IS reviewed
    as part of the PKGBUILD scan, but the plain file fetch/compare path
    cannot byte-verify them separately; callers refuse rather than build
    them unreviewed in the file path.
    """
    for line in (pkgbuild or "").splitlines():
        s = line.strip()
        if not s.startswith("install"):
            continue
        m = re.match(r"^install\s*=\s*(.*)$", s)
        if not m:
            continue
        rhs = m.group(1).strip()
        if rhs.startswith("("):
            continue  # array form handled by _aur_install_files
        val = rhs.strip("'\"")
        # ${pkgname}.install / $pkgbase-style filenames are simple forms
        # (handled by _aur_install_files); anything with a path, paren or
        # space is an inline-definition / unparseable scriptlet.
        _stripped = re.sub(r"\$\{?pkg(?:name|base)\}?|\$pkgbase|\$pkgname", "PKG", val)
        if val and ("/" in val or "(" in val or " " in val.strip() or "$" in _stripped):
            return True
    return False


def _aur_helper_files(pkgbuild: str) -> List[str]:
    """Local files a PKGBUILD may run during build (patches, helper scripts).

    Parsed from source=() entries that are bare local filenames (no URL,
    no scheme). These run unreviewed today; the AUR flow must review or
    refuse them (Block 7)."""

    out: List[str] = []
    for m in re.finditer(r"source\s*=\s*\((.*?)\)", pkgbuild or "", re.S):
        body = m.group(1)
        for tok in re.findall(r"['\"]?([^\s'\"(),;]+)['\"]?", body):
            if "::" in tok or "://" in tok or tok.startswith(("git+", "http")):
                # name::url form: the part before :: is the saved filename.
                tok = tok.split("::", 1)[0]
                if "/" in tok or "://" in tok:
                    continue
            if "/" in tok or "\\" in tok or ".." in tok or tok.startswith("-"):
                continue
            # Only treat patch/helper-looking names as build-time files;
            # data files are still shown by the caller when present.
            if tok not in out:
                out.append(tok)
    return out

def _emit_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


_AUR_REQUIRED_TOOLS = ("makepkg", "git", "fakeroot", "gcc", "make", "sudo")


def _aur_install_argv(args: argparse.Namespace) -> list:
    argv = ["sudo", "pacman", "-S", "--needed"]
    if getattr(args, "yes", False):
        argv.append("--noconfirm")
    argv.extend(["base-devel", "git"])
    return argv


def _aur_install_cmd(args: argparse.Namespace) -> str:
    return " ".join(_aur_install_argv(args))


def _aur_error(args: argparse.Namespace, message: str, git_url: Optional[str] = None) -> int:
    if getattr(args, "json", False):
        data = {
            "mode": "aur",
            "source_kind": "aur",
            "source": args.package,
            "ok": False,
            "error": message,
            "installed": False,
        }
        if git_url:
            data["git_url"] = git_url
        _emit_json(data)
    else:
        print(message)
    return 1


def _aur_use_native_build() -> bool:
    return shutil.which("pacman") is None and shutil.which("makepkg") is None


def _ensure_aur_prerequisites(args: argparse.Namespace) -> int:
    """Check (and offer to install) the tools needed to build AUR packages."""
    if _aur_use_native_build():
        return _ensure_aur_native_prerequisites(args)
    if os.geteuid() == 0:
        return _aur_error(
            args,
            "makepkg refuses to run as root; re-run as your normal user "
            "(it will sudo for the install step).",
        )
    missing = [tool for tool in _AUR_REQUIRED_TOOLS if shutil.which(tool) is None]
    if not missing:
        return 0
    missing_text = ", ".join(missing)
    install_cmd = _aur_install_cmd(args)
    if getattr(args, "json", False):
        return _aur_error(
            args,
            f"Missing AUR build tools: {missing_text}. Install them with: {install_cmd}",
        )
    if getattr(args, "yes", False):
        proceed = True
    else:
        proceed = _confirm(
            f"Missing AUR build tools ({missing_text}). "
            f"Install them with `{install_cmd}`? [y/N] "
        )
    if not proceed:
        return _aur_error(
            args,
            f"Missing AUR build tools: {missing_text}. Install them with: {install_cmd}",
        )
    print(f"[omni] Installing AUR build tools: {install_cmd}")
    installed = subprocess.run(_aur_install_argv(args), timeout=1800)
    if installed.returncode != 0:
        return _aur_error(
            args,
            f"Could not install AUR build tools. Run: {install_cmd}",
        )
    still_missing = [tool for tool in _AUR_REQUIRED_TOOLS if shutil.which(tool) is None]
    if still_missing:
        return _aur_error(
            args,
            f"Missing AUR build tools after install: {', '.join(still_missing)}. "
            f"Run: {install_cmd}",
        )
    return 0


_AUR_NATIVE_TOOLS = ("bash", "gcc", "g++", "make", "cmake", "ninja", "git", "curl", "tar", "zstd")

# Arch build-prerequisite names that are satisfied by an existing native
# toolchain under a different package/binary name on OmniOS. Values are
# (required commands, native package alternatives). In particular Arch
# `rustup` must not be converted and installed over an OmniOS `cargo`
# package: its payload owns /usr/bin/cargo and would steal rustc/cargo.
_AUR_NATIVE_PREREQ_ALIASES: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "rustup": (("cargo", "rustc"), ("cargo", "rust", "rustc")),
    "rust": (("cargo", "rustc"), ("cargo", "rustc", "rustup")),
    "cargo": (("cargo",), ("rust", "rustc", "rustup")),
    "rustc": (("rustc",), ("rust", "cargo", "rustup")),
}


def _aur_native_prereq_available(name: str) -> bool:
    """True when an Arch prereq is already satisfied by host commands."""
    if shutil.which(name):
        return True
    aliases = _AUR_NATIVE_PREREQ_ALIASES.get(name)
    if not aliases:
        return False
    cmds, _pkgs = aliases
    return bool(cmds) and all(shutil.which(cmd) for cmd in cmds)


def _aur_native_prereq_provider(
    name: str,
    db: Dict[str, Any],
    idx: Dict[str, Any],
) -> Tuple[bool, Optional[str]]:
    """Return (satisfied, native repo package) for an Arch prereq alias."""
    aliases = _AUR_NATIVE_PREREQ_ALIASES.get(name)
    if not aliases:
        return False, None
    _cmds, pkgs = aliases
    installed_provides = set()
    for entry in db.values():
        if isinstance(entry, dict):
            for prov in entry.get("provides") or []:
                installed_provides.add(str(prov).split(">")[0].split("<")[0].split("=")[0].strip())
    for pkg in pkgs:
        if pkg in db or pkg in installed_provides:
            return True, None
    for pkg in pkgs:
        info = idx.get(pkg)
        if isinstance(info, dict):
            return False, str(info.get("pkgname") or pkg)
    return False, None


def _omnios_package_file_conflict(
    pkg_path: str,
    root: str = "/",
) -> Optional[Tuple[str, str]]:
    """Return (rel, owner) if a .omni payload overwrites another package's file."""
    from pathlib import Path as _P
    from . import omnios

    db = omnios.load_db(_P(root or "/"))
    info = omnios.read_pkginfo(_P(pkg_path)) or {}
    name = str(info.get("pkgname") or "")
    owners: Dict[str, str] = {}
    for owner, entry in db.items():
        if not isinstance(entry, dict) or owner == name:
            continue
        for rel in entry.get("files") or []:
            owners[omnios._canon_rel(str(rel))] = str(owner)
    try:
        with omnios._tar_open(_P(pkg_path)) as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                rel = omnios._canon_rel(member.name)
                if rel in (".PKGINFO", ".INSTALL"):
                    continue
                owner = owners.get(rel)
                if owner and owner != name:
                    return rel, owner
    except Exception:
        return None
    return None


def _ensure_aur_native_prerequisites(args: argparse.Namespace) -> int:
    if os.geteuid() == 0:
        return _aur_error(args, "Running an AUR PKGBUILD as root is unsafe; re-run as your normal user (omni will elevate only for the install step).")
    missing = [t for t in _AUR_NATIVE_TOOLS if shutil.which(t) is None]
    if not missing:
        return 0
    return _aur_error(args, f"Missing AUR build tools on this system: {', '.join(missing)}. Install them first (e.g. `omni install <tool>`), then retry.")



def _aur_native_build(args, build_dir: str, base: str, pkgbuild: str) -> int:
    """Build an AUR package natively on an OmniOS host (no makepkg).

    Emulates makepkg: source the PKGBUILD in bash, run prepare()/build()
    once, then package_<name>() (or package()) per split product into
    per-package staging trees, harvest metadata, pack each as .omni,
    and install through omni's own installer. Missing makedepends are
    reported, never guessed."""
    import tempfile as _tf
    from pathlib import Path as _P
    harvest = (
        "source ./PKGBUILD 2>/dev/null\n"
        "p(){ printf '%s=' \"$1\"; eval \"printf '%s ' \\\"\\${$2[@]}\\\"\"; printf '\\n'; }\n"
        "p pkgbase pkgbase\n"
        "p pkgname pkgname\n"
        "p arch arch\n"
        "p depends depends\n"
        "p makedepends makedepends\n"
        "p source source\n"
        "p sha256sums sha256sums\n"
        "printf 'pkgver=%s\\n' \"$pkgver\"\n"
        "printf 'pkgrel=%s\\n' \"${pkgrel:-1}\"\n"
        "printf 'pkgdesc=%s\\n' \"${pkgdesc:-}\"\n"
    )
    driver = os.path.join(build_dir, ".omni-aur-harvest.sh")
    with open(driver, "w", encoding="utf-8") as f:
        f.write(harvest)
    try:
        out = subprocess.run(["bash", driver], cwd=build_dir, capture_output=True, text=True, timeout=120)
    except Exception as e:
        print(f"Could not read PKGBUILD metadata: {e}")
        return 1
    meta: dict = {}
    for line in (out.stdout or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()
    names = (meta.get("pkgname") or "").split()
    if not names:
        print(f"Could not determine package name(s) from PKGBUILD for {base}; refusing to build.")
        return 1
    pkgver = (meta.get("pkgver") or "").strip()
    pkgrel = (meta.get("pkgrel") or "1").strip() or "1"
    if not pkgver:
        print(f"PKGBUILD for {base} has no pkgver; refusing to build.")
        return 1
    archs = (meta.get("arch") or "x86_64").split()
    arch = "x86_64" if "x86_64" in archs else (archs[0] if archs else "x86_64")
    missing = [t for t in (meta.get("makedepends") or "").split() if not _aur_native_prereq_available(t)]
    # Auto-install build prerequisites (makedepends + runtime depends
    # whose -dev files CGO/pkg-config builds need, e.g. cliamp needs
    # flac.pc/libmpg123.pc). Refusing with "install them yourself" made
    # native AUR builds dead-end on packages whose deps are plain
    # converted .omni packages. Arch names map through OmniOS repo
    # provides; unresolvable names are reported by name, never guessed.
    _want = list(dict.fromkeys(
        [(d.split(">")[0].split("<")[0].split("=")[0].strip()) for d in (meta.get("makedepends") or "").split()]
        + [(d.split(">")[0].split("<")[0].split("=")[0].strip()) for d in (meta.get("depends") or "").split()]
    ))
    _want = [w for w in _want if w and w not in ("glibc", "gcc-libs", "libstdc++")]
    _satisfied_prereqs = set()
    if _want and not getattr(args, "dry_run", False):
        try:
            from .omnios import load_db as _ldb, _repo_package_index as _rpi, _dep_base
        except Exception:
            _ldb = None
        _todo = []
        if _ldb is not None:
            _dbnow = _ldb(_P("/"))
            _idx = _rpi(_P("/"))
            for _w in _want:
                if _aur_native_prereq_available(_w):
                    continue
                _ent = _dbnow.get(_w)
                if isinstance(_ent, dict):
                    _satisfied_prereqs.add(_w)
                    continue
                if any(_w in {_dep_base(_pr) for _pr in (e.get("provides") or [])} for e in _dbnow.values() if isinstance(e, dict)):
                    _satisfied_prereqs.add(_w)
                    continue
                _alias_ok, _alias_pkg = _aur_native_prereq_provider(_w, _dbnow, _idx)
                if _alias_ok:
                    _satisfied_prereqs.add(_w)
                    continue
                if _alias_pkg:
                    _satisfied_prereqs.add(_w)
                    if _alias_pkg not in _todo:
                        _todo.append(_alias_pkg)
                    continue
                if _w in _idx:
                    _todo.append(_w)
                else:
                    # Not an OmniOS repo package name (Arch "flac" /
                    # "mpg123" live in canonical as converted
                    # libflac14/libmpg123-0t64, runtime-only): fetch the
                    # Arch package, convert and install it so its -dev
                    # files (flac.pc/libmpg123.pc) land for the build.
                    try:
                        import tempfile as _tf2
                        from .convert import fetch_arch_package_by_name as _farch, convert_to_omnios as _c2o
                        _dl = _tf2.mkdtemp(prefix=f"omni-aur-prereq-{_w}-")
                        _fetched = _farch(_w, out_dir=_dl)
                        _srcpath = _fetched[0] if isinstance(_fetched, (tuple, list)) else _fetched
                        if _srcpath:
                            _res = _c2o(str(_srcpath), out_dir=_dl)
                            if _res.ok and _res.target_package:
                                _conflict = _omnios_package_file_conflict(str(_res.target_package), root="/")
                                if _conflict:
                                    print(
                                        f"[omni] Skipping converted {_w} for {base}: "
                                        f"/{_conflict[0]} is owned by {_conflict[1]}; "
                                        "keeping the existing package."
                                    )
                                    continue
                                print(f"[omni] Installing {_w} (converted from Arch) for {base}...")
                                # Convert the package's OWN missing deps
                                # too (yt-dlp -> yt-dlp-ejs -> deno):
                                # installing it bare fails resolution.
                                _dep_pkgs = []
                                try:
                                    from .cli import _prepare_omnios_converted_deps as _prep
                                except Exception:
                                    _prep = None
                                if _prep is not None:
                                    try:
                                        _dep_pkgs, _miss = _prep(str(_res.target_package), out_dir=_dl, root=_P("/"))
                                    except Exception:
                                        _dep_pkgs = []
                                if _omnios_install_local_files_command(list(_dep_pkgs) + [str(_res.target_package)], root="/", force=False) == 0:
                                    continue
                                print(f"[omni] Note: converted {_w} installed but rc!=0; continuing.")
                            else:
                                print(f"[omni] Note: could not convert Arch {_w} ({_res.error}); continuing -- build may fail if it needs its files.")
                        else:
                            print(f"[omni] Note: {_w} not available from Arch either (needed by {base}); continuing -- build may fail if it needs its files.")
                    except Exception as _e:
                        print(f"[omni] Note: {_w} prerequisite fetch failed ({_e}); continuing -- build may fail if it needs its files.")
        if _todo:
            print(f"[omni] Installing build prerequisites for {base}: {', '.join(_todo)}")
            try:
                _confirm_omnios_install(yes=bool(getattr(args, "yes", False)), dry_run=False)
            except Exception:
                pass
            _rc = _omnios_install_command(_todo, root="/", force=False)
            if _rc != 0:
                print(f"[omni] Could not install build prerequisites for {base}; refusing to guess. Install them (e.g. `omni install <name>`) and retry.")
                return 1
    if missing:
        _still = [t for t in missing if not _aur_native_prereq_available(t) and t not in _satisfied_prereqs]
        if _still:
            print(f"[omni] Missing makedepends for {base}: {', '.join(_still)}. Install them (e.g. `omni install <name>`) and retry. Refusing to guess.")
            return 1
    work = _tf.mkdtemp(prefix=f"omni-aur-native-{base}-")
    srcdir = os.path.join(work, "src")
    pkgdir_root = os.path.join(work, "pkg")
    os.makedirs(srcdir, exist_ok=True)
    os.makedirs(pkgdir_root, exist_ok=True)
    env = dict(os.environ)
    env.update({"srcdir": srcdir, "pkgdir": pkgdir_root, "startdir": build_dir, "CARCH": arch})
    # --- stage sources (makepkg: download remote, extract into $srcdir) ---
    from .convert import _http_download_to_file as _dl_to_file, _safe_extract_archive as _safe_extract
    _sums = (meta.get("sha256sums") or "").split()
    for _i, _src in enumerate((meta.get("source") or "").split()):
        _expected = _sums[_i] if _i < len(_sums) else ""
        # makepkg rename syntax: "localname::URL" downloads URL and
        # saves it under localname (cliamp-3.1.0.tar.gz::https://...).
        _url = _src
        _rename = ""
        if "::" in _src:
            _rename, _url = _src.split("::", 1)
        if "://" in _url or _url.startswith("git+"):
            _fname = os.path.basename(_rename) if _rename else (_url.rsplit("/", 1)[-1].split("#")[0] or f"source{_i}")
            _dest = os.path.join(srcdir, _fname)
            try:
                if _url.startswith("git+"):
                    _giturl = _url[4:].split("#")[0]
                    _r = subprocess.run(["git", "clone", "--depth", "1", _giturl, _dest], capture_output=True, text=True, timeout=600)
                    if _r.returncode != 0:
                        raise RuntimeError((_r.stderr or "").strip()[-300:])
                else:
                    _dl_to_file(_url, _dest, 2 * 1024 * 1024 * 1024, timeout=600)
            except Exception as _e:
                print(f"[omni] Failed to download source {_url}: {_e}")
                return 1
            if _expected and _expected != "SKIP":
                import hashlib as _hl
                _h = _hl.sha256(open(_dest, "rb").read()).hexdigest()
                if _h.lower() != _expected.lower():
                    print(f"[omni] SHA256 mismatch for {_fname}: expected {_expected}, got {_h}. Refusing.")
                    return 1
            _src_path = _dest
        else:
            _src_path = os.path.join(build_dir, _src)
            if not os.path.isfile(_src_path):
                print(f"[omni] Source file not in AUR clone: {_src}. Refusing to build.")
                return 1
            import shutil as _sh
            _sh.copy2(_src_path, os.path.join(srcdir, os.path.basename(_src)))
        if _src_path.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".zip", ".tar.zst", ".txz")):
            _code, _o, _err = _safe_extract(os.path.abspath(_src_path), srcdir, label=f"AUR source {os.path.basename(_src_path)}")
            if _code != 0:
                print(f"[omni] Failed to extract {_src}: {_err.decode('utf-8','ignore').strip()[-300:]}")
                return 1

    phase = "set -e\nsource ./PKGBUILD\ncd \"$srcdir\"\nif declare -F prepare >/dev/null; then prepare; fi\nif declare -F build >/dev/null; then build; fi\n"
    phase_path = os.path.join(build_dir, ".omni-aur-build.sh")
    with open(phase_path, "w", encoding="utf-8") as f:
        f.write(phase)
    # makepkg semantics: run optional verify() after staging sources.
    _verify_phase = os.path.join(build_dir, ".omni-aur-verify.sh")
    with open(_verify_phase, "w", encoding="utf-8") as _vf:
        _vf.write("set -e\nsource ./PKGBUILD\ncd \"$srcdir\"\nif declare -F verify >/dev/null; then verify; fi\n")
    _vr = subprocess.run(["bash", _verify_phase], cwd=build_dir, env=env, timeout=600)
    if _vr.returncode != 0:
        print(f"AUR verify() failed for {base} (exit {_vr.returncode}); refusing to build.")
        return _vr.returncode or 1
    built = subprocess.run(["bash", phase_path], cwd=build_dir, env=env, timeout=3600)
    if built.returncode != 0:
        print(f"AUR build phase failed for {base} (exit {built.returncode}).")
        return built.returncode or 1
    from . import omnios as _omnios
    from .convert import _arch_install_to_omnios_script, _parse_arch_install_script
    packed: list = []
    for name in names:
        pkgdir = os.path.join(pkgdir_root, name)
        os.makedirs(pkgdir, exist_ok=True)
        pkg_env = dict(env)
        pkg_env.update({"pkgdir": pkgdir, "pkgname": name})
        fn = f"package_{name}"
        # makepkg runs package() from $srcdir; PKGBUILDs do relative
        # `cd "${pkgname}-${pkgver}"` at function start. Our driver
        # runs from the clone dir, so cd to $srcdir first (cliamp
        # regression: "cd: cliamp-3.1.0: No such file or directory"
        # even though build() had succeeded in $srcdir).
        script = (
            "set -e\n"
            f"cd {srcdir}\n"
            'source "$startdir"/PKGBUILD\n'
            f"pkgname={name}\n"
            f"pkgdir={pkgdir}\n"
            f"srcdir={srcdir}\n"
            f"if declare -F {fn} >/dev/null; then {fn}; else package; fi\n"
        )
        pkg_path = os.path.join(build_dir, f".omni-aur-package-{name}.sh")
        with open(pkg_path, "w", encoding="utf-8") as f:
            f.write(script)
        r = subprocess.run(["bash", pkg_path], cwd=build_dir, env=pkg_env, timeout=3600)
        if r.returncode != 0:
            print(f"AUR package() failed for {name} (exit {r.returncode}).")
            return r.returncode or 1
        dep_script = (
            f"cd {srcdir}\n"
            'source "$startdir"/PKGBUILD\n'
            f"pkgname={name}\n"
            f"fn=package_{name}\n"
            "declare -F $fn >/dev/null && $fn >/dev/null 2>&1 || true\n"
            "printf 'DEPENDS:'; printf '%s ' \"${depends[@]}\"; echo\n"
            "printf 'PROVIDES:'; printf '%s ' \"${provides[@]}\"; echo\n"
            "printf 'PKGDESC:%s\\n' \"${pkgdesc:-}\"\n"
        )
        dep_path = os.path.join(build_dir, f".omni-aur-meta-{name}.sh")
        with open(dep_path, "w", encoding="utf-8") as f:
            f.write(dep_script)
        dout = subprocess.run(["bash", dep_path], cwd=build_dir, env=pkg_env, capture_output=True, text=True, timeout=300)
        depends: list = []
        provides: list = []
        desc = (meta.get("pkgdesc") or "").strip()
        for line in (dout.stdout or "").splitlines():
            if line.startswith("DEPENDS:"):
                depends = line[len("DEPENDS:"):].split()
            elif line.startswith("PROVIDES:"):
                provides = line[len("PROVIDES:"):].split()
            elif line.startswith("PKGDESC:"):
                desc = line[len("PKGDESC:"):].strip() or desc
        if not depends:
            depends = (meta.get("depends") or "").split()
        install_script = None
        inst_file = None
        for cand in _aur_install_files(pkgbuild, base):
            cand_path = os.path.join(build_dir, cand)
            if os.path.isfile(cand_path):
                inst_file = cand_path
                break
        if inst_file:
            try:
                bodies = _parse_arch_install_script(_P(inst_file).read_text(errors="replace"))
                install_script = _arch_install_to_omnios_script(bodies)
            except Exception:
                install_script = None
        version = f"{pkgver}-{pkgrel}"
        try:
            out_pkg = _omnios.build_omnios_package(_P(pkgdir), _P(work), name=name, version=version, arch=arch, description=desc, depends=depends, provides=provides, install_script=install_script)
        except Exception as e:
            print(f"Could not pack {name}: {e}")
            return 1
        packed.append(str(out_pkg))
        try:
            from .repo_harvest import stage_converted_package as _stage_harvest
            _stage_harvest(out_pkg, reason="aur-native")
        except Exception:
            pass
        print(f"[omni] Packed {name} {version} -> {out_pkg}")
    rc = _omnios_install_local_files_command(packed, root="/", force=bool(getattr(args, "force", False)), allow_missing_deps=False, allow_base=False)
    return rc


def cmd_detect(args: argparse.Namespace) -> int:
    info = detect_system()
    data = {
        "os": info.name,
        "id": info.os_id,
        "id_like": info.os_id_like,
        "version": info.version,
        "arch": info.arch,
        "distro_family": info.distro_family,
        "release_model": getattr(info, "release_model", "") or ("rolling" if getattr(info, "distro_family", "") == "omnios" else ""),
        "primary_manager": info.primary_manager,
        "package_managers": info.package_managers,
    }
    if args.json:
        _emit_json(data)
        return 0
    print("OmniPackageManager - System Detection")
    print("=" * 40)
    _print_kv("OS", info.name)
    _print_kv("ID", info.os_id)
    _print_kv("ID_LIKE", " ".join(info.os_id_like) or "(none)")
    _print_kv("Version", info.version or "(unknown)")
    _print_kv("Arch", info.arch)
    _print_kv("Distro family", info.distro_family)
    if getattr(info, "release_model", "") == "rolling" or info.distro_family == "omnios":
        _print_kv("Release model", "rolling (continuous newest-in-repo updates)")
    _print_kv("Primary package manager", info.primary_manager or "(none found)")
    _print_kv("Available managers", ", ".join(info.package_managers) or "(none found)")
    print()
    print("Supported translation targets: debian/apt, arch/pacman+aur, fedora/dnf, void/xbps")
    return 0


def _target_family_from_args(args: argparse.Namespace, system_family: str) -> str:
    target = getattr(args, "to", None)
    if target:
        fam = normalize_family(target)
        if not fam:
            raise SystemExit(f"Unknown target ecosystem: {target}")
        return fam
    return system_family


def _source_family_from_args(args: argparse.Namespace) -> Optional[str]:
    src = getattr(args, "from_", None) or getattr(args, "source", None)
    if src:
        fam = normalize_family(src)
        if not fam:
            raise SystemExit(f"Unknown source ecosystem: {src}")
        return fam
    return None


def _resolution_to_dict(res) -> dict:
    return {
        "query": res.query,
        "source_family": res.source_family,
        "target_family": res.target_family,
        "canonical": res.canonical,
        "description": res.description,
        "source": res.source,
        "confidence": getattr(res, "confidence", "unknown"),
        "target_names": res.target_names,
        "repology_project": res.repology_project,
        "profile": res.profile,
        "alternatives": res.alternatives,
        "notes": res.notes,
    }


def _print_resolution(res) -> None:
    print(f"Query:           {res.query}")
    print(f"Source family:   {res.source_family or '(auto/unknown)'}")
    print(f"Target family:   {res.target_family}")
    print(f"Profile:         {res.profile}")
    print(f"Canonical:       {res.canonical or '(unknown)'}")
    if res.description:
        print(f"Description:     {res.description}")
    print(f"Source:          {res.source}")
    print(f"Confidence:      {getattr(res, 'confidence', 'unknown')}")
    if res.target_names:
        print("Target package(s):")
        for name in res.target_names:
            print(f"  - {name}")
    else:
        print("Target package(s): (none found)")
    if res.repology_project:
        print(f"Repology:        https://repology.org/project/{res.repology_project}/versions")
    if res.alternatives:
        print("Alternatives (target repos):")
        for alt in res.alternatives[:8]:
            repo = alt.get("repo") or "?"
            name = alt.get("name") or "?"
            ver = alt.get("version") or "?"
            print(f"  - [{repo}] {name} {ver}")
    if res.notes:
        print("Notes:")
        for note in res.notes:
            print(f"  - {note}")


def cmd_search(args: argparse.Namespace) -> int:
    args.query = _require_package_arg(args.query, "search")
    info = detect_system()
    target_family = None
    if args.to:
        target_family = normalize_family(args.to)
        if not target_family:
            raise SystemExit(f"Unknown target ecosystem: {args.to}")
    elif args.native:
        target_family = info.distro_family

    if args.local:
        if info.distro_family == "omnios" and not args.manager:
            from .omnios import search_omnios as _search_omni_local

            _local_results = _search_omni_local(args.query, limit=args.limit)
            if args.json:
                _emit_json({"query": args.query, "mode": "local", "manager": "omni", "results": _local_results})
                return 0 if _local_results else 1
            if not _local_results:
                print(f"No local results found (manager: omni).")
                return 1
            print(f"Local search results for: {args.query}")
            print("Manager: omni")
            print("=" * 60)
            for _p in _local_results:
                _line = f"  - {_p.get('repo') or '?'} {_p.get('name') or '?'}"
                if _p.get("version"):
                    _line += f" ({_p['version']})"
                if _p.get("description"):
                    _line += f" — {_p['description']}"
                print(_line)
            return 0
        manager = args.manager or info.primary_manager
        # For arch users with yay/paru, prefer them for local search to include AUR when requested
        if not args.manager and info.distro_family == "arch":
            if "yay" in info.package_managers:
                manager = "yay"
            elif "paru" in info.package_managers:
                manager = "paru"
        results = search_native(args.query, manager=manager, limit=args.limit)
        if args.json:
            _emit_json({"query": args.query, "mode": "local", "manager": manager, "results": results})
            return 0 if results else 1
        if not results:
            print(f"No local results found (manager: {manager or 'none'}).")
            return 1
        print(f"Local search results for: {args.query}")
        print(f"Manager: {manager}")
        print("=" * 60)
        for p in results:
            repo = p.get("repo") or p.get("manager") or "?"
            name = p.get("name") or "?"
            ver = p.get("version") or ""
            desc = p.get("description") or ""
            line = f"  - [{repo}] {name}"
            if ver:
                line += f" ({ver})"
            if desc:
                line += f" — {desc}"
            print(line)
        return 0

    results = search_projects(args.query, target_family=target_family, limit=args.limit)

    # Ensure exact project match is included (common case for `omni search <name>`)
    exact_project = None
    if not target_family:
        try:
            from .repology import get_project
            exact_name = args.query.lower().strip()
            pkgs = get_project(exact_name)
            if pkgs:
                exact_project = {"project": exact_name, "packages": []}
                # build compact package list in same shape as search() output
                seen = set()
                for p in pkgs:
                    display_name = p.get("binname") or p.get("visiblename") or p.get("srcname")
                    key = (p.get("repo"), display_name)
                    if key in seen:
                        continue
                    seen.add(key)
                    exact_project["packages"].append({
                        "repo": p.get("repo"),
                        "name": display_name,
                        "binname": p.get("binname"),
                        "visiblename": p.get("visiblename"),
                        "srcname": p.get("srcname"),
                        "version": p.get("version"),
                        "summary": p.get("summary"),
                    })
        except Exception:
            exact_project = None

    if exact_project:
        # remove duplicate project if present
        results = [r for r in results if r.get("project") != exact_project["project"]]
        results.insert(0, exact_project)

    if args.json:
        _emit_json({"query": args.query, "mode": "repology", "target_family": target_family, "results": results})
        return 0 if results else 1
    if not results:
        print("No results found.")
        return 1

    # Simple default view: focus on the 4 main families unless a specific target was requested.
    families = [target_family] if target_family else ["debian", "arch", "fedora", "void"]
    print(f"Search: {args.query}")
    print("Repos: " + ", ".join(families))
    print("=" * 60)

    # Pick the most relevant project first (exact-ish name match)
    def proj_score(name: str) -> int:
        q = args.query.lower().strip()
        n = name.lower().strip()
        if n == q:
            return 100
        if n.startswith(q) or q.startswith(n):
            return 50
        if q in n:
            return 20
        return 0

    sorted_results = sorted(results, key=lambda r: proj_score(r.get("project", "")), reverse=True)

    shown = 0
    for r in sorted_results:
        project = r.get("project", "?")
        pkgs = r.get("packages", [])
        # collect per-family best names
        family_hits: dict[str, list[str]] = {}
        for fam in families:
            names = []
            for p in pkgs:
                if not is_repo_in_family(p.get("repo"), fam):
                    continue
                nm = p.get("binname") or p.get("name") or p.get("visiblename") or p.get("srcname")
                if nm and nm not in names:
                    names.append(str(nm))
            if names:
                family_hits[fam] = names[:3]

        if not family_hits and not target_family:
            # skip unrelated projects in default simple view
            continue

        print(f"\n{project}")
        if family_hits:
            for fam in families:
                names = family_hits.get(fam)
                if names:
                    print(f"  {fam:7} -> {', '.join(names)}")
                else:
                    print(f"  {fam:7} -> (not found)")
        else:
            # target-filtered case with no family hits but project matched
            for p in pkgs[:5]:
                repo = p.get("repo") or "?"
                name = p.get("name") or "?"
                ver = p.get("version") or "?"
                print(f"  - [{repo}] {name} ({ver})")

        shown += 1
        if shown >= min(args.limit, 10):
            break

    if shown == 0:
        print("\nNo matching packages found for the selected repos.")
        return 1
    return 0


def _fast_local_resolve(query: str, manager: Optional[str], info) -> Optional[dict[str, Any]]:
    "Fast path: exact local/native package match before network lookups."
    search_manager = manager
    if info.distro_family == "arch":
        if "yay" in info.package_managers:
            search_manager = "yay"
        elif "paru" in info.package_managers:
            search_manager = "paru"
    queries = [query]
    ql = query.lower().strip()
    if ql != query:
        queries.append(ql)
    for prefix in ("rust-", "python-", "python3-", "lib", "go-", "node-"):
        if ql.startswith(prefix) and len(ql) > len(prefix) + 2:
            queries.append(ql[len(prefix):])

    # Exact repo lookup first; search ranking should not decide exact matches.
    seen = set()
    for q in queries:
        if q in seen:
            continue
        seen.add(q)
        exact = local_package_info(q, search_manager)
        if exact.get("exists"):
            return {
                "name": q,
                "manager": exact.get("manager") or search_manager,
                "repo": exact.get("repo"),
                "via": q,
            }

    for q in queries:
        hits = search_native(q, manager=search_manager, limit=30)
        for h in hits:
            name = str(h.get("name", ""))
            if name.lower() == q.lower():
                return {"name": name, "manager": search_manager, "repo": h.get("repo"), "via": q}
    return None


def _native_manager_chain(manager: Optional[str], info: Any) -> List[str]:
    """Managers to check for a native repo package, official repo first."""
    if not manager:
        return []
    if getattr(info, "distro_family", None) == "arch" and manager in ("pacman", "yay", "paru"):
        mgrs = list(getattr(info, "package_managers", []) or [])
        chain: List[str] = []
        if "pacman" in mgrs or manager == "pacman":
            chain.append("pacman")
        for helper in ("yay", "paru"):
            if helper in mgrs and helper not in chain:
                chain.append(helper)
        if manager not in chain:
            chain.append(manager)
        return chain
    return [manager]


def _lookup_native_package(
    names: List[str], manager: Optional[str], info: Any
) -> Tuple[str, Optional[dict[str, Any]]]:
    """Check whether a package exists in the native repo.

    Returns ("found", info), ("missing", None), or ("unknown", None) when
    the package manager cannot be queried.
    """
    chain = _native_manager_chain(manager, info)
    if not names or not chain:
        return "unknown", None
    saw_check = False
    for name in names[:5]:
        if not name:
            continue
        for mgr in chain:
            exact = local_package_info(name, mgr)
            exists = exact.get("exists")
            if exists is True:
                repo = exact.get("repo") or ("aur" if mgr in ("yay", "paru") else mgr)
                return "found", {
                    "name": name,
                    "manager": exact.get("manager") or mgr,
                    "repo": repo,
                }
            if exists is False:
                saw_check = True
    return ("missing" if saw_check else "unknown"), None


def _local_status(names: List[str], manager: Optional[str]) -> List[dict[str, Any]]:
    out = []
    for name in names[:5]:
        out.append(
            {
                "name": name,
                "installed": is_installed(name, manager),
                "exists_in_repos": local_package_exists(name, manager),
            }
        )
    return out


def cmd_translate(args: argparse.Namespace) -> int:
    args.package = _require_package_arg(args.package, "translate")
    info = detect_system()
    target_family = _target_family_from_args(args, info.distro_family)
    source_family = _source_family_from_args(args)
    res = resolve_package(
        args.package,
        target_family=target_family,
        source_family=source_family,
        use_repology=not args.offline,
        profile=args.profile,
    )

    manager = family_to_manager(target_family)
    if target_family == info.distro_family and info.primary_manager:
        manager = info.primary_manager

    # Native local fallback: if unresolved/heuristic on local target, try local search suggestions.
    local_suggestions = []
    needs_native_help = (
        target_family == info.distro_family
        and (
            (res.source in ("heuristic", "unknown") and bool(res.target_names))
            or (res.source == "repology" and not res.target_names)  # found project but no host-native pkg
        )
    )
    if needs_native_help:
        search_manager = manager
        if info.distro_family == "arch":
            if "yay" in info.package_managers:
                search_manager = "yay"
            elif "paru" in info.package_managers:
                search_manager = "paru"
        hits = search_native(res.query, manager=search_manager, limit=8)
        # also try canonical/query-derived names
        if not hits and res.query != res.query.lower():
            hits = search_native(res.query.lower(), manager=search_manager, limit=8)
        if not hits and res.canonical and res.canonical != res.query.lower():
            hits = search_native(res.canonical, manager=search_manager, limit=8)
        # try stripping common foreign prefixes (rust-ripgrep -> ripgrep)
        stripped_query = None
        if not hits:
            ql = res.query.lower().strip()
            for prefix in ("rust-", "python-", "python3-", "lib", "go-", "node-"):
                if ql.startswith(prefix) and len(ql) > len(prefix) + 2:
                    stripped_query = ql[len(prefix):]
                    hits = search_native(stripped_query, manager=search_manager, limit=8)
                    if hits:
                        break
        # try common source/build package variants
        if not hits:
            for variant in (f"{res.query}-git", f"{res.query}-bin", res.query.replace("-", "")):
                if variant and variant != res.query:
                    hits = search_native(variant, manager=search_manager, limit=8)
                    if hits:
                        break
        seen = set()
        for h in hits:
            name = h.get("name")
            if not name or name in seen:
                continue
            seen.add(name)
            local_suggestions.append(h)
        if local_suggestions:
            # Prefer exact package name match if present
            exact = [h for h in local_suggestions if h.get("name", "").lower() in (res.query.lower(), (res.canonical or "").lower(), (stripped_query or "").lower())]
            if exact:
                chosen = exact[0]
                res.target_names = [chosen["name"]]
                res.source = "native-search"
                res.confidence = "medium"
                res.notes = [n for n in res.notes if "Using the input name as-is" not in n and "No native package name found" not in n]
                res.notes.append(f"Found exact local/native package match via {search_manager}.")
                if chosen.get("repo") == "aur" and search_manager in ("yay", "paru"):
                    if getattr(args, "manager", None) in (None, "", "pacman"):
                        manager = search_manager
                elif chosen.get("repo") and "pacman" in info.package_managers:
                    if getattr(args, "manager", None) in (None, "", "yay", "paru"):
                        manager = "pacman"
            else:
                res.notes.append(f"Local/native search suggestions found via {search_manager} (not exact match).")
    install_names = res.target_names if res.source == "mappings" else res.target_names[:1]
    try:
        suggested = install_command(manager, install_names, yes=bool(getattr(args, "yes", False))) if (install_names and manager) else None
    except ValueError:
        suggested = None
    if not suggested and not res.target_names and target_family == "omnios" and getattr(info, "distro_family", None) == "omnios":
        # Not in OmniOS repos, but `omni install` will convert it from
        # another distro repo. Say so instead of dead-ending.
        res.notes.append(f"Not in OmniOS repos; `omni install {res.query}` will convert it from another distro.")
        suggested = f"omni install {res.query}"

    status = []
    if target_family == info.distro_family and res.target_names:
        status = _local_status(res.target_names, manager)

    verification = None
    if args.verify and res.target_names:
        # Verify against local/native repo metadata when possible
        if target_family == info.distro_family:
            exists_any = False
            checked = []
            for name in res.target_names[:5]:
                exists = local_package_exists(name, manager)
                checked.append({"name": name, "exists_in_repos": exists})
                if exists is True:
                    exists_any = True
            verification = {"mode": "local-repo", "manager": manager, "checked": checked, "any_exists": exists_any}
            if exists_any:
                if res.confidence == "low":
                    res.confidence = "medium"
                res.notes.append("Verification: at least one candidate exists in local/native repos.")
            else:
                if any(c["exists_in_repos"] is False for c in checked):
                    res.notes.append("Verification: candidate(s) were not found in local/native repos.")
                    if res.confidence == "high":
                        res.confidence = "medium"
                    elif res.confidence == "medium":
                        res.confidence = "low"
        else:
            verification = {"mode": "unsupported-target", "reason": "verify currently supports local target system only"}
            res.notes.append("Verification skipped: --verify currently supports only the detected local target system.")

    if args.json:
        data = _resolution_to_dict(res)
        data["suggested_install_command"] = suggested
        data["local_status"] = status
        data["verification"] = verification
        data["local_suggestions"] = local_suggestions
        _emit_json(data)
        return 0 if res.target_names else 2

    _print_resolution(res)
    if status:
        print("Local status:")
        for s in status:
            inst = s["installed"]
            exists = s["exists_in_repos"]
            inst_s = "unknown" if inst is None else ("yes" if inst else "no")
            exists_s = "unknown" if exists is None else ("yes" if exists else "no")
            print(f"  - {s['name']}: installed={inst_s}, exists_in_repos={exists_s}")
    if verification:
        print("Verification:")
        print(f"  - mode: {verification.get('mode')}")
        if verification.get("manager"):
            print(f"  - manager: {verification.get('manager')}")
        for c in verification.get("checked", []):
            v = c["exists_in_repos"]
            vs = "unknown" if v is None else ("yes" if v else "no")
            print(f"  - {c['name']}: exists_in_repos={vs}")
        if "any_exists" in verification:
            print(f"  - any_exists: {'yes' if verification['any_exists'] else 'no'}")
    if local_suggestions and res.source != "native-search":
        print("Local/native suggestions:")
        for h in local_suggestions[:8]:
            name = h.get("name", "?")
            repo = h.get("repo") or h.get("manager") or "?"
            desc = h.get("description") or ""
            line = f"  - [{repo}] {name}"
            if desc:
                line += f" — {desc}"
            print(line)
    if suggested:
        print()
        print("Suggested install command:")
        print(f"  {suggested}")
    return 0 if res.target_names else 2


def install_argv(manager: str, packages: List[str], yes: bool = False) -> List[str]:
    """Return a native install command as an argv list (no shell involved).

    Block 7: `yes` propagates the non-interactive flag to the native
    manager so `omni install -y` does not stall on apt/pacman prompts.
    """
    if not manager or not str(manager).strip():
        raise ValueError("No package manager selected")
    pkgs = [str(p) for p in packages]
    if not pkgs or any(not p or p.startswith("-") or "/" in p or "\\" in p for p in pkgs):
        raise ValueError(f"Invalid package name(s): {packages!r}")
    if manager == "apt":
        return ["sudo", "apt", "install", *(["-y"] if yes else []), *pkgs]
    if manager == "apt-get":
        return ["sudo", "apt-get", "install", *(["-y"] if yes else []), *pkgs]
    if manager == "pacman":
        return ["sudo", "pacman", "-S", *(["--noconfirm"] if yes else []), *pkgs]
    if manager == "yay":
        return ["yay", "-S", *(["--noconfirm"] if yes else []), *pkgs]
    if manager == "paru":
        return ["paru", "-S", *(["--noconfirm"] if yes else []), *pkgs]
    if manager == "dnf":
        return ["sudo", "dnf", "install", *(["-y"] if yes else []), *pkgs]
    if manager == "yum":
        return ["sudo", "yum", "install", *(["-y"] if yes else []), *pkgs]
    if manager == "xbps-install":
        return ["sudo", "xbps-install", "-S", *(["-y"] if yes else []), *pkgs]
    if manager == "zypper":
        return ["sudo", "zypper", *(["--non-interactive"] if yes else []), "install", *pkgs]
    return [manager, "install", *(["-y"] if yes else []), *pkgs]


def install_command(manager: str, packages: List[str], include_aur: bool = False, yes: bool = False) -> str:
    """Human-readable install command; execution should use install_argv()."""
    return shlex.join(install_argv(manager, packages, yes=yes))


def _confirm(prompt: str) -> bool:
    try:
        ans = input(prompt).strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


def _convert_scan_input(out) -> object:
    """Scan payload for a conversion result: all named texts if present,
    else the legacy single install_text (Block 6)."""
    texts = getattr(out, "scan_texts", None) or {}
    clean = {k: v for k, v in texts.items() if v and str(v).strip()}
    if clean:
        return clean
    return getattr(out, "install_text", "") or ""


def _convert_payload_extra(out) -> dict:
    return {
        "trust": getattr(out, "trust", "") or "",
        "scan_texts": sorted((getattr(out, "scan_texts", {}) or {}).keys()),
        "has_install_text": bool(getattr(out, "install_text", "")),
    }


def _scan_gate(target: str, text_or_files, *, yes: bool) -> bool:
    """Scan outside-source scripts before they run.

    Clean scans pass silently. Findings are printed; interactively the
    user decides (recorded for learning), with --yes the scan is recorded
    as bypassed and install proceeds. Non-interactive shells without
    --yes are left to the caller's existing refusal path. Never raises:
    a broken scanner must not brick installs (the report is advisory).
    """
    try:
        from .scan import format_report, record_decision, scan_files, scan_text
    except Exception:
        return bool(yes)
    try:
        if isinstance(text_or_files, dict):
            files = {k: v for k, v in text_or_files.items() if v}
            if not files:
                return True
            report = scan_files(files, target=target)
        else:
            if not text_or_files:
                return True
            report = scan_text(text_or_files, target=target)
    except Exception:
        return bool(yes)
    try:
        for line in format_report(report):
            print(line)
    except Exception:
        pass
    if report.clean:
        return True
    if yes:
        record_decision(target, report, "bypassed")
        return True
    try:
        interactive = sys.stdin.isatty()
    except Exception:
        interactive = False
    if not interactive:
        return True
    if _confirm("Install despite scan findings? [y/N] "):
        record_decision(target, report, "proceed")
        return True
    record_decision(target, report, "abort")
    print("Aborted.")
    return False


def _aur_editor() -> str:
    """Editor for the AUR review popup: $EDITOR, then $VISUAL, then nano/vim/vi."""
    for var in ("EDITOR", "VISUAL"):
        v = (os.environ.get(var) or "").strip()
        if v:
            return v
    for cand in ("nano", "vim", "vi", "nvim"):
        if shutil.which(cand):
            return cand
    return "vi"


def _aur_review_prompt() -> str:
    """Ask what to do with the reviewed AUR files. Returns view|edit|build|abort.

    yay-style: [v]iew fully, [e]dit PKGBUILD, [C]ontinue build, [A]bort.
    Bare Enter continues (uppercase defaults, like yay). Non-interactive
    stdin defaults to abort-safe 'view' listing only via caller handling.
    """
    try:
        ans = input(
            "[omni] AUR review: [v]iew PKGBUILD, [e]dit PKGBUILD, "
            "[C]ontinue build, [A]bort (Enter = continue): "
        ).strip().lower()
    except EOFError:
        return "abort"
    if ans in ("", "c", "continue", "y", "yes"):
        return "build"
    if ans in ("v", "view"):
        return "view"
    if ans in ("e", "edit"):
        return "edit"
    return "abort"


def _aur_review_files(
    args: Any,
    *,
    git_url: str,
    pkgbuild: Optional[str],
    install_name: Optional[str],
    install_script: Optional[str],
) -> Tuple[bool, Optional[str], Optional[str]]:
    """yay-style review popup for AUR files before building.

    Returns (proceed, pkgbuild, install_script). Honours:
    - args.yes (--yes/--noconfirm): build immediately, no prompt (scripts).
    - args.edit (--edit): open the PKGBUILD in $EDITOR first.
    - args.review (--review): force the popup even with --yes.
    - non-interactive stdin without --yes: refuse to build (print + abort).
    Block 7: edited text is written into the clone by the caller (not
    byte-compared against it); unedited files are still byte-compared.
    """
    want_popup = bool(getattr(args, "review", False)) or not bool(getattr(args, "yes", False))
    if getattr(args, "edit", False) and sys.stdin.isatty():
        pkgbuild = _aur_edit_text("PKGBUILD", pkgbuild or "")
    if not want_popup:
        return True, pkgbuild, install_script
    if not sys.stdin.isatty():
        print(
            "[omni] Non-interactive shell: refusing to build an AUR package "
            "without review. Re-run interactively, or pass --yes to build "
            "the reviewed files as-is.",
            file=sys.stderr,
        )
        return False, pkgbuild, install_script
    while True:
        choice = _aur_review_prompt()
        if choice == "view":
            print("--- PKGBUILD ---")
            print(pkgbuild if pkgbuild else "(could not fetch PKGBUILD)")
            print("--- end PKGBUILD ---")
            if install_name:
                print(f"--- {install_name} ---")
                print(install_script if install_script is not None else f"(could not fetch {install_name})")
                print(f"--- end {install_name} ---")
            continue
        if choice == "edit":
            pkgbuild = _aur_edit_text("PKGBUILD", pkgbuild or "")
            if install_name and install_script is not None:
                install_script = _aur_edit_text(install_name, install_script)
            continue
        if choice == "build":
            return True, pkgbuild, install_script
        print("Aborted.")
        return False, pkgbuild, install_script


def _aur_edit_text(label: str, text: str) -> str:
    """Open text in $EDITOR (via a private temp file) and return the result."""
    import tempfile as _tf
    editor = _aur_editor()
    fd, path = _tf.mkstemp(prefix="omni-aur-", suffix="-" + label)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        try:
            argv = shlex.split(editor) + [path]
        except ValueError:
            argv = [editor, path]
        rc = subprocess.run(argv, timeout=3600).returncode
        if rc != 0:
            print(f"[omni] Editor exited with status {rc}; keeping original {label}.", file=sys.stderr)
            return text
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[omni] Could not open editor for {label}: {e}; keeping original.", file=sys.stderr)
        return text
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _record_installed_origins(
    names: List[str],
    manager: str,
    target_family: str,
    source_family: Optional[str],
    res: Any = None,
) -> None:
    """Remember which repo/source each installed package came from for updates."""
    if not names:
        return
    try:
        from .bridge import record_package_origin
    except Exception:
        return
    for name in names:
        if not name:
            continue
        try:
            source_kind = source_family or target_family
            repo: Optional[str] = None
            if manager in ("yay", "paru"):
                source_kind = "aur"
                repo = "aur"
            elif manager == "pacman":
                source_kind = "arch"
                local = local_package_info(name, "pacman")
                repo = str(local.get("repo") or "arch")
            elif manager in ("apt", "apt-get"):
                source_kind = source_family or "debian"
                repo = "apt"
            elif manager in ("dnf", "yum"):
                source_kind = source_family or "fedora"
                repo = "dnf"
            elif manager == "xbps-install":
                source_kind = source_family or "void"
                repo = "xbps"
            res_source = getattr(res, "source", None) if res is not None else None
            source_url = (
                res_source
                if isinstance(res_source, str)
                and res_source.startswith(("http://", "https://"))
                else None
            )
            record_package_origin(
                name,
                source_kind,
                repo=repo,
                manager=manager,
                source_url=source_url,
            )
        except Exception:
            continue


def cmd_install(args: argparse.Namespace) -> int:
    source_url = getattr(args, "source_url", None)
    if not source_url and _is_source_repo_url(args.package):
        # `omni install <repo URL>` builds from source, like `omni install -U <url>`.
        source_url = args.package
        args.package = None
    direct_source_mode = bool(source_url and not args.package)
    if not args.package and source_url:
        args.package = _infer_project_from_url(source_url)

    args.package = _require_package_arg(args.package, "install")
    info = detect_system()
    target_family = _target_family_from_args(args, info.distro_family)
    source_family = _source_family_from_args(args)

    _omnios_host = _is_omnios_host(info) or args.manager == "omni"
    install_root = getattr(args, "root", None) or "/"

    # Explicit OmniOS `.omni` package file (local or https URL).
    omnios_file_input = next(
        (cand for cand in (source_url, args.package) if _is_omnios_package_input(cand)),
        None,
    )
    if omnios_file_input:
        return _install_omnios_package_file(
            omnios_file_input,
            root=install_root,
            dry_run=bool(args.dry_run),
            force=bool(getattr(args, "force", False)),
            yes=bool(args.yes),
            allow_base=bool(getattr(args, "allow_base", False)),
        )

    # OmniOS native install: omni itself is the package manager there
    # (.omni packages from /etc/omni/repos.conf). --root lets Calamares
    # install into the target system from the live environment.
    _omnios_mode = _omnios_host and not (
        source_url or args.deb or args.rpm or args.xbps or args.arch or args.aur
        or _is_deb_input(args.package) or _is_rpm_input(args.package)
        or _is_xbps_input(args.package) or _is_arch_input(args.package)
        or _is_omnios_package_input(args.package))
    if _omnios_mode:
        if not _omnios_install_target_allowed(install_root):
            return 1
        from pathlib import Path as _P
        from .omnios import is_installed_omnios, local_package_info_omnios

        root_path = _P(install_root)
        installed = is_installed_omnios(args.package, root_path)
        local = local_package_info_omnios(args.package, root_path, fetch_remote=False)
        in_remote = False
        if not installed and not local.get("exists"):
            conf = root_path / "etc/omni/repos.conf"
            if conf.is_file():
                in_remote = any(
                    "://" in line.strip() and not line.strip().startswith("#")
                    for line in conf.read_text(encoding="utf-8", errors="ignore").splitlines()
                )
        if installed or local.get("exists") or in_remote:
            if in_remote and not installed and not local.get("exists"):
                local = local_package_info_omnios(args.package, root_path)
            if installed or local.get("exists"):
                rc = _confirm_omnios_install(
                    yes=bool(args.yes), dry_run=bool(args.dry_run)
                )
                if rc is not None:
                    return rc
                return _omnios_install_command(
                    [args.package],
                    root=install_root,
                    dry_run=bool(args.dry_run),
                    force=bool(getattr(args, "force", False)),
                    allow_base=bool(getattr(args, "allow_base", False)),
                )
        # Not in OmniOS repos: warn when repo files exist but cannot be read.
        try:
            from .omnios import unreadable_repo_packages as _unreadable_omni

            _bad_omni = _unreadable_omni(root_path)
            if _bad_omni:
                print(
                    f"omni: warning: {_bad_omni} package file(s) in the OmniOS repos "
                    "could not be read (if they are owned by root with mode 0600, run: sudo chmod 0644 <repo>/*.omni; zstd is also required)",
                    file=sys.stderr,
                )
        except Exception:
            pass
        # Not in OmniOS repos: try translating from another distro repo.
        if not getattr(args, "json", False):
            print(f"[omni] {args.package} is not in OmniOS repos; trying cross-distro conversion...")
        conv_kwargs = dict(
            out_dir=getattr(args, "out", None),
            install=True,
            yes=bool(args.yes),
            dry_run=bool(getattr(args, "dry_run", False)),
            json_out=bool(getattr(args, "json", False)),
            auto=True,
            target="omnios",
            force=bool(getattr(args, "force", False)),
            root=install_root,
            allow_base=bool(getattr(args, "allow_base", False)),
        )
        for fetcher in (_fetch_and_convert_deb, _fetch_and_convert_rpm, _fetch_and_convert_xbps):
            rc = fetcher(args.package, **conv_kwargs)
            if rc is not None:
                return rc
        from .convert import fetch_arch_package_by_name

        dl_dir = getattr(args, "out", None) or os.path.expanduser("~/.cache/omnipkg/arch-downloads")
        os.makedirs(dl_dir, exist_ok=True)
        fetched = fetch_arch_package_by_name(args.package, out_dir=dl_dir)
        if not fetched:
            if getattr(args, "json", False):
                _emit_json(
                    {
                        "mode": "converted-omnios",
                        "source_kind": "arch",
                        "source": args.package,
                        "ok": False,
                        "error": f"Package not found: {args.package}",
                        "installed": False,
                    }
                )
            else:
                print(f"Package not found: {args.package}")
            return 1
        arch_path, arch_url, _used = fetched
        return _convert_arch_input(
            arch_path,
            out_dir=getattr(args, "out", None),
            target="omnios",
            install=True,
            yes=bool(args.yes),
            dry_run=bool(getattr(args, "dry_run", False)),
            json_out=bool(getattr(args, "json", False)),
            arch_name=args.package,
            arch_url=arch_url,
            record_source=arch_url,
            force=bool(getattr(args, "force", False)),
            root=install_root,
            allow_base=bool(getattr(args, "allow_base", False)),
        )

    # Foreign package input (.deb/.rpm/.xbps): convert to the host format
    # (OmniOS .omni on OmniOS, a native Arch package on Arch hosts).
    foreign_input = None
    for cand in (source_url, args.package):
        if _is_deb_input(cand) or _is_rpm_input(cand) or _is_xbps_input(cand):
            foreign_input = cand
            break
    if foreign_input:
        if _omnios_host:
            return _convert_to_omnios_and_maybe_install(
                foreign_input,
                out_dir=getattr(args, "out", None),
                install=True,
                yes=bool(args.yes or direct_source_mode),
                dry_run=bool(getattr(args, "dry_run", False)),
                json_out=bool(getattr(args, "json", False)),
                force=bool(getattr(args, "force", False)),
                root=install_root,
                allow_base=bool(getattr(args, "allow_base", False)),
            )
        return _convert_and_maybe_install(
            foreign_input,
            out_dir=getattr(args, "out", None),
            install=True,
            yes=bool(args.yes or direct_source_mode),
            dry_run=bool(getattr(args, "dry_run", False)),
            json_out=bool(getattr(args, "json", False)),
            force=bool(getattr(args, "force", False)),
        )

    if _is_arch_input(source_url) or _is_arch_input(args.package):
        arch_file = source_url if _is_arch_input(source_url) else args.package
        if _omnios_host:
            return _convert_to_omnios_and_maybe_install(
                arch_file,
                out_dir=getattr(args, "out", None),
                install=True,
                yes=bool(args.yes or direct_source_mode),
                dry_run=bool(getattr(args, "dry_run", False)),
                json_out=bool(getattr(args, "json", False)),
                force=bool(getattr(args, "force", False)),
                root=install_root,
                allow_base=bool(getattr(args, "allow_base", False)),
            )
        print("Arch package file: use `omni convert <file.pkg.tar.zst>` to convert it to a .deb,")
        print("or install it natively with `pacman -U <file>`.")
        return 2

    if getattr(args, "deb", False):
        return (
            _fetch_and_convert_deb(
                args.package,
                out_dir=getattr(args, "out", None),
                install=True,
                yes=bool(args.yes or direct_source_mode),
                dry_run=bool(getattr(args, "dry_run", False)),
                json_out=bool(getattr(args, "json", False)),
                auto=False,
                target="omnios" if _omnios_host else "arch",
                force=bool(getattr(args, "force", False)),
                root=install_root,
                allow_base=bool(getattr(args, "allow_base", False)),
            )
            or 0
        )

    if getattr(args, "rpm", False):
        return (
            _fetch_and_convert_rpm(
                args.package,
                out_dir=getattr(args, "out", None),
                install=True,
                yes=bool(args.yes or direct_source_mode),
                dry_run=bool(getattr(args, "dry_run", False)),
                json_out=bool(getattr(args, "json", False)),
                auto=False,
                target="omnios" if _omnios_host else "arch",
                force=bool(getattr(args, "force", False)),
                root=install_root,
                allow_base=bool(getattr(args, "allow_base", False)),
            )
            or 0
        )

    if getattr(args, "xbps", False):
        return (
            _fetch_and_convert_xbps(
                args.package,
                out_dir=getattr(args, "out", None),
                install=True,
                yes=bool(args.yes or direct_source_mode),
                dry_run=bool(getattr(args, "dry_run", False)),
                json_out=bool(getattr(args, "json", False)),
                auto=False,
                target="omnios" if _omnios_host else "arch",
                force=bool(getattr(args, "force", False)),
                root=install_root,
                allow_base=bool(getattr(args, "allow_base", False)),
            )
            or 0
        )

    if getattr(args, "arch", False):
        from .convert import fetch_arch_package_by_name

        dl_dir = getattr(args, "out", None) or os.path.expanduser("~/.cache/omnipkg/arch-downloads")
        os.makedirs(dl_dir, exist_ok=True)
        if not getattr(args, "json", False):
            print(f"[omni] Looking up Arch package: {args.package}")
        fetched = fetch_arch_package_by_name(args.package, out_dir=dl_dir)
        if not fetched:
            if getattr(args, "json", False):
                _emit_json(
                    {
                        "mode": "converted-arch-deb",
                        "source_kind": "arch",
                        "source": args.package,
                        "ok": False,
                        "error": f"Arch package not found: {args.package}",
                        "installed": False,
                    }
                )
            else:
                print(f"Arch package not found: {args.package}")
            return 1
        arch_path, arch_url, _used = fetched
        target = "omnios" if _omnios_host else ("rpm" if info.distro_family == "fedora" else "deb")
        return _convert_arch_input(
            arch_path,
            out_dir=getattr(args, "out", None),
            target=target,
            install=True,
            yes=bool(args.yes or direct_source_mode),
            dry_run=bool(getattr(args, "dry_run", False)),
            json_out=bool(getattr(args, "json", False)),
            arch_name=args.package,
            arch_url=arch_url,
            record_source=arch_url,
            force=bool(getattr(args, "force", False)),
            root=install_root,
            allow_base=bool(getattr(args, "allow_base", False)),
        )

    if getattr(args, "aur", False):
        import tempfile

        if not (getattr(args, "dry_run", False) or getattr(args, "json", False)):
            prereq_rc = _ensure_aur_prerequisites(args)
            if prereq_rc:
                return prereq_rc
        git_url = _fetch_aur_git_url(args.package)
        if not git_url:
            if getattr(args, "json", False):
                _emit_json(
                    {
                        "mode": "aur",
                        "source_kind": "aur",
                        "source": args.package,
                        "ok": False,
                        "error": f"AUR package not found: {args.package}",
                        "installed": False,
                    }
                )
            else:
                print(f"AUR package not found: {args.package}")
            return 1
        base = git_url.rsplit("/", 1)[-1]
        if base.endswith(".git"):
            base = base[:-4]
        pkgbuild = _fetch_aur_pkgbuild(base)
        install_files = _aur_install_files(pkgbuild, base) if pkgbuild else []
        install_name = install_files[0] if install_files else None
        install_script = _fetch_aur_file(base, install_name) if install_name else None
        _install_inline = _aur_install_inline(pkgbuild) if pkgbuild else False
        if not getattr(args, "json", False):
            print(f"[omni] Found AUR package: {args.package} -> {git_url}")
        if getattr(args, "dry_run", False) or getattr(args, "json", False):
            ok = pkgbuild is not None and (install_name is None or install_script is not None) and not _install_inline
            err_msg = None
            if pkgbuild is None:
                err_msg = "Could not fetch PKGBUILD"
            elif install_name is not None and install_script is None:
                err_msg = f"Could not fetch install script {install_name}"
            elif _install_inline:
                err_msg = "Inline install= scriptlet in PKGBUILD; refusing to build (review-or-refuse)"
            elif len(install_files) > 1:
                err_msg = "Split-package install= files present (" + ", ".join(install_files) + "); only the first is fetchable in preview"
                ok = False
            data = {
                "mode": "aur",
                "source_kind": "aur",
                "source": args.package,
                "git_url": git_url,
                "pkgbuild": pkgbuild,
                "install_file": install_name,
                "install_script": install_script,
                "install_files": install_files,
                "install_inline": _install_inline,
                "ok": ok,
                "error": err_msg,
                "dry_run": bool(getattr(args, "dry_run", False)),
                "installed": False,
            }
            if getattr(args, "json", False):
                _emit_json(data)
            else:
                print("Dry run: no changes made.")
            return 0 if ok else 1
        if pkgbuild is None:
            print("Could not fetch the PKGBUILD; refusing to build an unverified AUR package.")
            return 1
        if _install_inline:
            print("Inline install= scriptlet in PKGBUILD; refusing to build (review-or-refuse).")
            return 1
        if len(install_files) > 1:
            print(
                "Split-package install= files present ("
                + ", ".join(install_files)
                + "); refusing to build with only the first reviewed."
            )
            return 1
        if install_name is not None and install_script is None:
            print(
                f"Could not fetch {install_name}; refusing to build an unverified AUR package."
            )
            return 1
        _fetched_pkgbuild = pkgbuild
        _fetched_install = install_script
        proceed, pkgbuild, install_script = _aur_review_files(
            args,
            git_url=git_url,
            pkgbuild=pkgbuild,
            install_name=install_name,
            install_script=install_script,
        )
        if not proceed:
            return 1
        _scan_files = {"PKGBUILD": pkgbuild or "", (install_name or "install"): install_script or ""}
        for _hf in _aur_helper_files(pkgbuild):
            if _hf in _scan_files:
                continue
            try:
                _ht = _fetch_aur_file(base, _hf)
            except Exception:
                _ht = None
            if _ht is not None:
                _scan_files[_hf] = _ht
        if not _scan_gate(
            f"AUR {base}",
            _scan_files,
            yes=bool(getattr(args, "yes", False)),
        ):
            return 1
        build_dir = tempfile.mkdtemp(prefix=f"omni-aur-{base}-")
        clone = subprocess.run(["git", "clone", "--depth", "1", git_url, build_dir], timeout=600)
        if clone.returncode != 0:
            print(f"Failed to clone AUR repository: {git_url}")
            return clone.returncode or 1
        # Block 7: record the exact commit built (clone is unpinned HEAD).
        clone_commit = ""
        try:
            _rev = subprocess.run(
                ["git", "-C", build_dir, "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=60,
            )
            clone_commit = (_rev.stdout or "").strip()
        except Exception:
            clone_commit = ""
        if clone_commit:
            print(f"[omni] AUR clone commit: {clone_commit}")
        try:
            with open(
                os.path.join(build_dir, "PKGBUILD"), "r", encoding="utf-8", errors="replace"
            ) as f:
                cloned_pkgbuild = f.read()
        except OSError as e:
            print(f"Could not read the cloned PKGBUILD: {e}")
            return 1
        # Block 7: --edit writes the edited text INTO the clone instead of
        # guaranteeing a byte-compare refusal. Unedited files must still
        # match the fetched/reviewed text exactly.
        if cloned_pkgbuild != pkgbuild:
            if pkgbuild == _fetched_pkgbuild:
                print("The cloned PKGBUILD differs from the reviewed PKGBUILD; refusing to build.")
                return 1
            try:
                with open(os.path.join(build_dir, "PKGBUILD"), "w", encoding="utf-8") as f:
                    f.write(pkgbuild)
                print("[omni] Wrote edited PKGBUILD into the build clone.")
            except OSError as e:
                print(f"Could not write edited PKGBUILD into clone: {e}; refusing to build.")
                return 1
        if install_name is not None:
            try:
                with open(
                    os.path.join(build_dir, install_name), "r", encoding="utf-8", errors="replace"
                ) as f:
                    cloned_install = f.read()
            except OSError as e:
                print(f"Could not read the cloned {install_name}: {e}")
                return 1
            if cloned_install != install_script:
                if install_script == _fetched_install:
                    print(
                        f"The cloned {install_name} differs from the reviewed {install_name}; "
                        "refusing to build."
                    )
                    return 1
                try:
                    with open(os.path.join(build_dir, install_name), "w", encoding="utf-8") as f:
                        f.write(install_script or "")
                    print(f"[omni] Wrote edited {install_name} into the build clone.")
                except OSError as e:
                    print(f"Could not write edited {install_name} into clone: {e}; refusing to build.")
                    return 1
        # Block 7: helper/patch files in the clone that were not fetched
        # for review must not run unreviewed. Files we scanned above are
        # in _scan_files; any source=() local file present in the clone
        # but not scanned => refuse.
        for _hf in _aur_helper_files(pkgbuild):
            _hp = os.path.join(build_dir, _hf)
            if os.path.isfile(_hp) and _hf not in _scan_files:
                print(f"Unreviewed helper file {_hf} in AUR clone; refusing to build.")
                return 1
        if _aur_use_native_build():
            print(f"[omni] Building AUR package {base} natively (no makepkg on this host)...")
            rc = _aur_native_build(args, build_dir, base, pkgbuild)
            if rc == 0:
                try:
                    from .bridge import record_package_origin
                    record_package_origin(args.package or base, "aur", repo="aur", manager="aur-native", source_url=git_url, version=clone_commit or None)
                except Exception:
                    pass
                print(f"AUR package {base} installed.")
            return rc
        print(f"[omni] Building AUR package {base} with makepkg...")
        makepkg_cmd = ["makepkg", "-si"]
        if args.yes:
            makepkg_cmd.append("--noconfirm")
        built = subprocess.run(makepkg_cmd, cwd=build_dir, timeout=3600)
        if built.returncode != 0:
            print(f"makepkg failed for {base} (exit {built.returncode}).")
            return built.returncode or 1
        try:
            from .bridge import record_package_origin

            record_package_origin(args.package or base, "aur", repo="aur", manager="aur", source_url=git_url, version=clone_commit or None)
        except Exception:
            pass
        print(f"AUR package {base} installed.")
        return 0

    # Direct source URL mode: skip package-manager resolution and go straight to build/install.
    if direct_source_mode:
        from .bridge import build_from_source
        if not getattr(args, "json", False):
            print(f"Source install mode (-U): {source_url}")
            print(f"Project: {args.package}")
        system_install = bool(getattr(args, "system", False))
        prefix = getattr(args, "prefix", None)
        if getattr(args, "dry_run", False) or getattr(args, "json", False):
            plan = build_from_source(
                args.package,
                source_url=source_url,
                execute=False,
                system_install=system_install,
                prefix=prefix,
            )
            data = {
                "mode": "source-build",
                "project": args.package,
                "source_url": plan.source_url,
                "build_dir": plan.build_dir,
                "install_prefix": plan.install_prefix,
                "steps": plan.steps,
                "ok": plan.ok,
                "error": plan.error,
                "dry_run": bool(getattr(args, "dry_run", False)),
            }
            if getattr(args, "json", False):
                _emit_json(data)
            else:
                print("Dry run: no changes made.")
                for s in plan.steps:
                    print(f"  - {s}")
            return 0 if plan.ok else 2
        if not getattr(args, "yes", False):
            if not sys.stdin.isatty():
                print("Non-interactive shell: re-run with --yes to execute source build/install.")
                return 1
            if not _confirm("Proceed with source build/install? [y/N] "):
                print("Aborted.")
                return 1
        print("Auto-detecting build system (CMake/Meson/Make/Cargo/Go/Python)...")
        built = build_from_source(args.package, source_url=source_url, execute=True, system_install=system_install, prefix=prefix)
        if built.source_url:
            print(f"Source: {built.source_url}")
        if built.build_dir:
            print(f"Build dir: {built.build_dir}")
        if built.install_prefix:
            print(f"Install prefix: {built.install_prefix}")
        for s in built.steps:
            print(f"> {s}")
        if not built.ok:
            print(f"Build/install failed: {built.error}")
            return 2
        print("Build/install completed.")
        return 0

    manager = args.manager or (info.primary_manager if target_family == info.distro_family else None) or family_to_manager(target_family)

    # Fast path for local installs: exact local package match (no network)
    res = None
    if target_family == info.distro_family and not source_family:
        fast = _fast_local_resolve(args.package, manager, info)
        if fast:
            from .translate import ResolvedPackage
            res = ResolvedPackage(
                query=args.package,
                source_family=None,
                target_family=target_family,
                canonical=fast["name"],
                target_names=[fast["name"]],
                source="native-search",
                confidence="high",
                profile=args.profile,
                notes=[f"Found exact local package match via {fast['manager']}."],
            )
            # switch manager for AUR
            if fast.get("manager") in ("yay","paru") and fast.get("repo") == "aur":
                if args.manager in (None, "", "pacman"):
                    manager = fast["manager"]
            elif fast.get("repo") and fast.get("repo") != "aur":
                # repo package - prefer pacman if available
                if args.manager in (None, "", "yay", "paru") and "pacman" in info.package_managers:
                    manager = "pacman"

    if res is None:
        res = resolve_package(
            args.package,
            target_family=target_family,
            source_family=source_family,
            use_repology=not args.offline,
            profile=args.profile,
        )

    # Native local fallback for unresolved names on local system
    needs_native_help = (
        target_family == info.distro_family
        and (
            (res.source in ("heuristic", "unknown") and bool(res.target_names))
            or (res.source == "repology" and not res.target_names)
        )
    )
    if needs_native_help:
        search_manager = manager
        if info.distro_family == "arch":
            if "yay" in info.package_managers:
                search_manager = "yay"
            elif "paru" in info.package_managers:
                search_manager = "paru"
        hits = search_native(res.query, manager=search_manager, limit=8)
        if not hits and res.canonical and res.canonical != res.query.lower():
            hits = search_native(res.canonical, manager=search_manager, limit=8)
        stripped_query = None
        if not hits:
            ql = res.query.lower().strip()
            for prefix in ("rust-", "python-", "python3-", "lib", "go-", "node-"):
                if ql.startswith(prefix) and len(ql) > len(prefix) + 2:
                    stripped_query = ql[len(prefix):]
                    hits = search_native(stripped_query, manager=search_manager, limit=8)
                    if hits:
                        break
        if not hits:
            for variant in (f"{res.query}-git", f"{res.query}-bin", res.query.replace("-", "")):
                if variant and variant != res.query:
                    hits = search_native(variant, manager=search_manager, limit=8)
                    if hits:
                        break
        exact = [h for h in hits if h.get("name", "").lower() in (res.query.lower(), (res.canonical or "").lower(), (stripped_query or "").lower())]
        if exact:
            chosen = exact[0]
            res.target_names = [chosen["name"]]
            res.source = "native-search"
            res.confidence = "medium"
            res.notes = [n for n in res.notes if "Using the input name as-is" not in n and "No native package name found" not in n]
            res.notes.append(f"Found exact local/native package match via {search_manager}.")
            # Use the helper only for AUR; official repo packages use pacman.
            if chosen.get("repo") == "aur" and search_manager in ("yay", "paru"):
                if args.manager in (None, "", "pacman"):
                    manager = search_manager
            elif chosen.get("repo") and "pacman" in info.package_managers:
                if args.manager in (None, "", "yay", "paru"):
                    manager = "pacman"

    # Native-first guard: a resolved name must exist in the native repo
    # before Omni installs it. If the native repo does not have it, fall back
    # to conversion or a source build instead of running a failing install.
    native_status = "unknown"
    native_missing = False
    if (
        target_family == info.distro_family
        and res.target_names
        and res.source not in ("heuristic", "native-search")
        and manager
    ):
        native_status, found_native = _lookup_native_package(res.target_names, manager, info)
        if native_status == "found" and found_native:
            res.target_names = [found_native["name"]]
            chosen_mgr = found_native.get("manager")
            if not args.manager and chosen_mgr:
                manager = chosen_mgr
            elif (
                args.manager in (None, "", "pacman")
                and found_native.get("repo") == "aur"
                and chosen_mgr in ("yay", "paru")
            ):
                manager = chosen_mgr
            res.notes.append(
                f"Verified in native repo ({found_native.get('repo') or manager})."
            )
        elif native_status == "missing":
            native_missing = True
            res.notes.append(
                "Not found in the native package repo; trying conversion/source-build fallback."
            )

    if res.source == "heuristic":
        res.notes.append("No verified native equivalent was found; Omni will try conversion/source-build fallbacks instead of installing a guessed name.")

    if args.json:
        # In JSON mode, don't execute; just return resolution + command.
        install_names = res.target_names if res.source == "mappings" else res.target_names[:1]
        try:
            cmd_str = install_command(manager, install_names, yes=bool(getattr(args, 'yes', False))) if (manager and install_names and not native_missing) else None
        except ValueError:
            cmd_str = None
        data = _resolution_to_dict(res)
        data["manager"] = manager
        data["install_command"] = cmd_str
        data["native_repo_found"] = (
            True if native_status == "found" else (False if native_missing else None)
        )
        data["executable"] = (
            target_family == info.distro_family
            and res.source != "heuristic"
            and not native_missing
        )
        data["unresolved_heuristic"] = res.source == "heuristic" or native_missing
        _emit_json(data)
        return 0 if (res.target_names and res.source != "heuristic" and not native_missing) else 2
    _print_resolution(res)

    if target_family != info.distro_family:
        print(f"\nTarget '{target_family}' is not this host ({info.distro_family}).")
        print("Use `omni translate ...` to preview that translation; `omni install` only installs for the host system.")
        return 0 if args.dry_run else 2

    if not res.target_names or res.source == "heuristic" or native_missing:
        # Not available natively: check other distro repos, convert, then build.
        if target_family == "arch":
            print("\nNo native Arch equivalent found. Trying Debian conversion...")
            rc = _fetch_and_convert_deb(
                res.canonical or res.query,
                out_dir=getattr(args, "out", None),
                install=True,
                yes=bool(args.yes),
                dry_run=bool(getattr(args, "dry_run", False)),
                json_out=False,
                auto=True,
                force=bool(getattr(args, "force", False)),
            )
            if rc is None:
                print("Trying Fedora RPM conversion...")
                rc = _fetch_and_convert_rpm(
                    res.canonical or res.query,
                    out_dir=getattr(args, "out", None),
                    install=True,
                    yes=bool(args.yes),
                    dry_run=bool(getattr(args, "dry_run", False)),
                    json_out=False,
                    auto=True,
                    force=bool(getattr(args, "force", False)),
                )
            if rc is None and res.repology_project:
                # Void repo index is large; only consult it when Repology
                # confirmed the project exists somewhere.
                print("Trying Void xbps conversion...")
                rc = _fetch_and_convert_xbps(
                    res.canonical or res.query,
                    out_dir=getattr(args, "out", None),
                    install=True,
                    yes=bool(args.yes),
                    dry_run=bool(getattr(args, "dry_run", False)),
                    json_out=False,
                    auto=True,
                    force=bool(getattr(args, "force", False)),
                )
            if rc is not None:
                return rc
            print("No convertible Debian/RPM/Void package found; falling back to source build...")
        else:
            host_target = {"debian": "deb", "fedora": "rpm", "void": "xbps"}.get(target_family)
            if host_target:
                from .convert import fetch_arch_package_by_name

                dl_dir = getattr(args, "out", None) or os.path.expanduser(
                    "~/.cache/omnipkg/arch-downloads"
                )
                os.makedirs(dl_dir, exist_ok=True)
                pkg_name = res.canonical or res.query
                print(f"\nNo native {target_family} package found. Trying Arch package conversion...")
                fetched = None
                try:
                    fetched = fetch_arch_package_by_name(pkg_name, out_dir=dl_dir)
                except Exception as e:
                    print(f"[omni] Warning: Arch package lookup failed: {e}")
                if fetched:
                    arch_path, arch_url, arch_name = fetched
                    return _convert_arch_input(
                        arch_path,
                        out_dir=getattr(args, "out", None),
                        target=host_target,
                        install=True,
                        yes=bool(args.yes),
                        dry_run=bool(getattr(args, "dry_run", False)),
                        json_out=False,
                        arch_name=arch_name,
                        arch_url=arch_url,
                        record_source=arch_url,
                        force=bool(getattr(args, "force", False)),
                    )
                print("No convertible Arch package found; falling back to source build...")

        # Best-effort fallback: build from source for host system
        from .bridge import build_from_source
        print("\nNo native package equivalent found. Attempting host source-build fallback...")
        source_url = getattr(args, "source_url", None)
        system_install = bool(getattr(args, "system", False))
        prefix = getattr(args, "prefix", None)
        plan = build_from_source(res.canonical or res.query, source_url=source_url, execute=False, system_install=system_install, prefix=prefix)
        if plan.source_url:
            print(f"Source: {plan.source_url}")
        if plan.build_dir:
            print(f"Build dir: {plan.build_dir}")
        if plan.install_prefix:
            print(f"Install prefix: {plan.install_prefix}")
        print("Planned steps:")
        for s in plan.steps:
            print(f"  - {s}")
        if not plan.ok:
            print(f"Build fallback unavailable: {plan.error}")
            return 2
        if args.dry_run:
            print("Dry run: no changes made.")
            return 0
        if not args.yes:
            if not sys.stdin.isatty():
                print("Non-interactive shell: re-run with --yes to execute source build/install.")
                return 1
            ok = _confirm("Proceed with source build/install? [y/N] ")
            if not ok:
                print("Aborted.")
                return 1
        print()
        print("Running source build/install...")
        built = build_from_source(res.canonical or res.query, source_url=plan.source_url, execute=True, system_install=system_install, prefix=prefix)
        for s in built.steps:
            print(f"> {s}")
        if not built.ok:
            print(f"Build/install failed: {built.error}")
            return 2
        print("Build/install completed.")
        return 0

    # Choose manager (preserve earlier auto-switch, e.g. AUR helper)
    if not args.manager:
        # keep manager if already selected by fallback; otherwise default
        if not manager:
            manager = info.primary_manager or family_to_manager(target_family)
    else:
        manager = args.manager
    if not manager:
        print("\nNo package manager detected/selected. Cannot install automatically.")
        return 2

    # If target is arch and package may be AUR-only, prefer yay/paru when available.
    if target_family == "arch" and manager == "pacman":
        # If repology indicates AUR only (no arch repo alternative), use helper if present.
        repos = {a.get("repo") for a in res.alternatives if isinstance(a, dict)}
        if repos and repos == {"aur"}:
            if "yay" in info.package_managers:
                manager = "yay"
            elif "paru" in info.package_managers:
                manager = "paru"
            else:
                print("\nPackage appears to be AUR-only, but no AUR helper (yay/paru) was found.")
                print("Install an AUR helper or install manually from AUR.")
                return 2

    install_names = res.target_names if res.source == "mappings" else res.target_names[:1]
    try:
        cmd_argv = install_argv(manager, install_names, yes=bool(getattr(args, 'yes', False)))
    except ValueError as e:
        print(f"\nCannot install: {e}")
        return 2
    cmd_str = shlex.join(cmd_argv)
    print()
    print("Install command:")
    print(f"  {cmd_str}")

    if args.dry_run:
        print("Dry run: no changes made.")
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            print("Non-interactive shell: re-run with --yes to execute.")
            return 1
        ok = _confirm("Proceed? [y/N] ")
        if not ok:
            print("Aborted.")
            return 1

    print()
    print(f"Running: {cmd_str}")
    proc = subprocess.run(cmd_argv, timeout=3600)
    if proc.returncode == 0:
        _record_installed_origins(
            install_names, manager, target_family, source_family, res=res
        )
    return proc.returncode


def cmd_info(args: argparse.Namespace) -> int:
    # Show raw-ish project info from repology
    res = resolve_package(
        args.package,
        target_family=normalize_family(args.to) or detect_system().distro_family,
        source_family=_source_family_from_args(args),
        use_repology=not args.offline,
        profile=args.profile,
    )
    # For info, also show broader view by searching and printing per-family candidates
    from .repology import get_project, search_projects

    query = args.package
    project_name = res.repology_project or res.canonical or query.lower().strip()
    packages = []
    try:
        try:
            packages = get_project(project_name)
        except Exception:
            sr = search_projects(query, limit=10)
            if sr:
                # pick exact or first
                if project_name in sr:
                    packages = sr[project_name]
                else:
                    project_name, packages = next(iter(sr.items()))
    except Exception as e:
        if args.json:
            _emit_json({"error": str(e), "query": query})
        else:
            print(f"Failed to fetch Repology info: {e}")
        return 1

    if not packages:
        if args.json:
            _emit_json({"query": query, "project": project_name, "packages": []})
        else:
            print("No project information found.")
        return 1

    summary = None
    for p in packages:
        if p.get("summary"):
            summary = p.get("summary")
            break

    grouped: dict[str, list[dict[str, Any]]] = {}
    for fam in SUPPORTED_FAMILIES:
        fam_pkgs = [p for p in packages if is_repo_in_family(p.get("repo"), fam)]
        if not fam_pkgs:
            continue
        items = []
        seen = set()
        for p in fam_pkgs:
            name = p.get("binname") or p.get("visiblename") or p.get("srcname")
            repo = p.get("repo")
            ver = p.get("version")
            key = (repo, name, ver)
            if key in seen:
                continue
            seen.add(key)
            items.append({"name": name, "version": ver, "repo": repo})
        grouped[fam] = items

    if args.json:
        _emit_json({"query": query, "project": project_name, "summary": summary, "families": grouped})
        return 0

    print(f"Project: {project_name}")
    print(f"Repology: https://repology.org/project/{project_name}/versions")
    if summary:
        print(f"Summary: {summary}")
    print()
    for fam, items in grouped.items():
        print(f"[{fam}]")
        for it in items:
            print(f"  - {it['name']} ({it['version']}) [{it['repo']}]")
    return 0


def _flatpak_has_remotes(scope_flag: str) -> bool:
    """True when flatpak has at least one remote in the given scope."""
    try:
        p = subprocess.run(
            ["flatpak", "remotes", scope_flag],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception:
        return False
    return p.returncode == 0 and bool((p.stdout or "").strip())


def _ollama_models() -> List[str]:
    """Installed Ollama model names (best-effort, for pull updates)."""
    if not shutil.which("ollama"):
        return []
    try:
        p = subprocess.run(
            ["ollama", "list"], capture_output=True, text=True, timeout=30
        )
    except Exception:
        return []
    if p.returncode != 0:
        return []
    models: List[str] = []
    for line in (p.stdout or "").splitlines()[1:]:
        parts = line.split()
        if parts and parts[0] not in models:
            models.append(parts[0])
    return models


def _npm_update_cmd() -> List[str]:
    """npm global-update argv, using sudo when the global prefix isn't writable.

    A system prefix (e.g. /usr) is root-owned, so plain ``npm update -g``
    fails with EACCES there; an explicit ``--prefix`` keeps sudo targeting
    the probed prefix instead of /root's npm config. A user-owned prefix
    (e.g. ~/.npm-global) is updated as the current user.
    """
    plain = ["npm", "update", "-g"]
    try:
        p = subprocess.run(
            ["npm", "config", "get", "prefix"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        prefix = (p.stdout or "").strip()
    except Exception:
        return plain
    if p.returncode != 0 or not prefix:
        return plain
    if os.access(prefix, os.W_OK):
        return plain
    home = os.path.expanduser("~")
    try:
        under_home = os.path.commonpath([prefix, home]) == home
    except ValueError:
        under_home = False
    if under_home or not shutil.which("sudo"):
        return plain
    return ["sudo", "npm", "update", "-g", "--prefix", prefix]


# Block 3: update-step opt-outs. Keys are canonical step ids; each may be
# skipped via --skip-<id> on `omni update` or OMNI_UPDATE_SKIP_<ID>=1.
# The system update step itself is never skippable (it is the point).
_UPDATE_STEP_IDS = ("aur", "fwupd", "ollama", "npm", "snap", "pipx",
                    "flatpak", "self", "converted", "repo-publish")


def _update_skip_set(explicit=()) -> set:
    """Canonical ids of update steps to skip: explicit plus env opt-outs."""
    skip = {str(s).strip().lower().replace("-", "_") for s in (explicit or ())}
    for sid in _UPDATE_STEP_IDS:
        if _env_truthy("OMNI_UPDATE_SKIP_" + sid.upper()):
            skip.add(sid)
    return skip - {"system"}


def _update_steps(info, yes: bool = False, skip=(), blocked_names=()) -> List[tuple[str, List[List[str]]]]:
    """Whole-system update steps as (label, [argv, ...]) in topgrade order.

    Only ecosystems actually present on the host are included: native system
    packages, pacdiff configuration merge (Arch), Flatpak user/system (when
    remotes exist), Snap, pipx, global npm packages, tldr cache, and Ollama
    model pulls. Self-update and converted-package upgrades are internal
    steps handled by cmd_update.
    """
    steps: List[tuple[str, List[List[str]]]] = []
    mgrs = set(info.package_managers)
    family = info.distro_family
    skip_set = _update_skip_set(skip)
    blocked_names = tuple(blocked_names or ())

    if family == "arch" or (family == "unknown" and ("pacman" in mgrs or "yay" in mgrs or "paru" in mgrs)):
        yes_flag = ["--noconfirm"] if yes else []
        # Block 3: a blanket yay/paru -Syu would upgrade plan-blocked
        # packages anyway. When anything is blocked, fall back to pacman
        # for official repos and leave AUR alone this run; --skip-aur
        # does the same without blocked packages.
        use_helper = (("yay" in mgrs or "paru" in mgrs)
                      and "aur" not in skip_set and not blocked_names)
        if use_helper:
            helper = "yay" if "yay" in mgrs else "paru"
            steps.append(("System update", [[helper, "-Syu", *yes_flag]]))
        elif "pacman" in mgrs:
            steps.append(("System update", [["sudo", "pacman", "-Syu", *yes_flag]]))
    elif family == "debian" and ("apt" in mgrs or "apt-get" in mgrs):
        steps.append(
            (
                "System update",
                [["sudo", "apt", "update"], ["sudo", "apt", "upgrade", *(["-y"] if yes else [])]],
            )
        )
    elif family == "fedora" and ("dnf" in mgrs or "yum" in mgrs):
        steps.append(("System update", [["sudo", "dnf", "upgrade", *(["-y"] if yes else [])]]))
    elif family == "void" and "xbps-install" in mgrs:
        steps.append(("System update", [["sudo", "xbps-install", "-Su", *(["-y"] if yes else [])]]))
    elif family == "suse" and "zypper" in mgrs:
        zi = ["--non-interactive"] if yes else []
        steps.append(
            ("System update", [["sudo", "zypper", *zi, "refresh"], ["sudo", "zypper", *zi, "update"]])
        )

    if shutil.which("pacdiff") and not yes:
        # pacdiff is always interactive; skip it in -y/automated updates.
        steps.append(("Configuration update", [["pacdiff"]]))
    flatpak_yes = ["--noninteractive"] if yes else []
    if shutil.which("flatpak") and "flatpak" not in skip_set:
        if _flatpak_has_remotes("--user"):
            steps.append(
                ("Flatpak User Packages", [["flatpak", "update", *flatpak_yes, "--user"]])
            )
        if _flatpak_has_remotes("--system"):
            steps.append(
                ("Flatpak System Packages", [["flatpak", "update", *flatpak_yes, "--system"]])
            )
    if shutil.which("snap") and "snap" not in skip_set:
        steps.append(("Snap", [["sudo", "snap", "refresh"]]))
    if shutil.which("pipx") and "pipx" not in skip_set:
        steps.append(("pipx", [["pipx", "upgrade-all"]]))
    if shutil.which("npm") and "npm" not in skip_set:
        steps.append(("Node Package Manager", [_npm_update_cmd()]))
    if shutil.which("tldr"):
        steps.append(("tldr", [["tldr", "--update"]]))
    if shutil.which("fwupdmgr") and "fwupd" not in skip_set:
        fwupd_update = ["fwupdmgr", "update"] + (["-y"] if yes else [])
        steps.append(
            ("fwupd", [["fwupdmgr", "refresh", "--force"], fwupd_update])
        )
    if shutil.which("micro"):
        steps.append(("micro", [["micro", "-plugin", "update"]]))
    if shutil.which("opencode"):
        steps.append(("OpenCode", [["opencode", "plugin", "update"]]))
    models = [] if "ollama" in skip_set else _ollama_models()
    if models:
        steps.append(("Ollama", [["ollama", "pull", model] for model in models]))
    return steps


def _source_checkout() -> Optional[str]:
    """Repo path when running from a git checkout (editable/source), else None."""
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(here)
    if os.path.exists(os.path.join(repo, ".git")) and os.path.abspath(__file__).startswith(
        repo + os.sep
    ):
        return repo
    return None


def _pipx_manages_omnipkg() -> bool:
    if not shutil.which("pipx"):
        return False
    try:
        cp = subprocess.run(
            ["pipx", "list", "--short"], capture_output=True, text=True, timeout=15
        )
        return "omnipkg" in (cp.stdout or "")
    except Exception:
        return False


def _pipx_editable_repo() -> Optional[str]:
    """Repo path pipx's omnipkg venv is editable-installed from, or None."""
    pipx_home = os.environ.get("PIPX_HOME") or os.path.expanduser("~/.local/share/pipx")
    venv = os.path.join(pipx_home, "venvs", "omnipkg")
    for lib in ("lib", "lib64"):
        lib_dir = os.path.join(venv, lib)
        if not os.path.isdir(lib_dir):
            continue
        for py_entry in sorted(os.listdir(lib_dir)):
            site_pkg = os.path.join(lib_dir, py_entry, "site-packages")
            if not os.path.isdir(site_pkg):
                continue
            for entry in sorted(os.listdir(site_pkg)):
                if not (entry.startswith("omnipkg-") and entry.endswith(".dist-info")):
                    continue
                direct_url_path = os.path.join(site_pkg, entry, "direct_url.json")
                if not os.path.exists(direct_url_path):
                    continue
                try:
                    with open(direct_url_path, "r", encoding="utf-8") as fh:
                        data = json.load(fh)
                except Exception:
                    continue
                if not (data.get("dir_info") or {}).get("editable"):
                    continue
                url = str(data.get("url") or "")
                if url.startswith("file://"):
                    return urllib.parse.unquote(url[len("file://") :])
    return None


def _pip_distribution_exists() -> bool:
    try:
        from importlib import metadata

        metadata.distribution("omnipkg")
        return True
    except Exception:
        return False


def _version_key(version: str) -> Tuple[int, ...]:
    parts: List[int] = []
    for piece in version.strip().lstrip("v").split("."):
        m = re.match(r"(\d+)", piece)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts)


def _is_newer_version(latest: str, current: str) -> bool:
    a, b = _version_key(latest), _version_key(current)
    width = max(len(a), len(b))
    a += (0,) * (width - len(a))
    b += (0,) * (width - len(b))
    return a > b


_SELF_UPDATE_REPO = "ArchMagikXIII/OmniPM"
_MAX_RELEASE_WHEEL_BYTES = 2 * 1024 * 1024 * 1024


def _env_truthy(name: str) -> bool:
    """True when env *name* is a truthy value (1/true/yes/on)."""
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _remote_main_version() -> Optional[str]:
    """__version__ on GitHub main (diagnostics only; never an install source)."""
    url = (
        f"https://raw.githubusercontent.com/{_SELF_UPDATE_REPO}/main/omni/__init__.py"
    )
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read().decode("utf-8", "replace")
    except Exception:
        return None
    m = re.search(r"__version__\s*=\s*[\"']([0-9][^\"']*)[\"']", text)
    return m.group(1).strip() if m else None


def _omnipm_commit() -> Optional[str]:
    """Current OmniPM git commit when running from a checkout, else None."""
    repo = _source_checkout()
    if not repo:
        return None
    try:
        cp = subprocess.run(
            ["git", "-C", repo, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        return None
    return cp.stdout.strip() if cp.returncode == 0 else None


def _omnipm_pin_satisfied(pin: str, min_version: str = "") -> bool:
    """True when the running OmniPM satisfies the manifest's pin.

    Running from a git checkout, the commit must match the pin. Installed
    systems have no checkout: there the pin is satisfied when the running
    version meets the manifest's ``min_omnipm_version`` (the shipped omni
    package is updated through the signed repo like everything else, never
    by pip-installing from git as the invoking user).
    """
    pin = (pin or "").strip().lower()
    if not pin:
        return True
    commit = (_omnipm_commit() or "").lower()
    if commit:
        return commit == pin or commit.startswith(pin)
    if min_version:
        try:
            from . import omnios as _omnios_mod

            return _omnios_mod._ver_key(__version__) >= _omnios_mod._ver_key(min_version)
        except Exception:
            return False
    return False


def _git_pull_env(repo: str) -> Dict[str, str]:
    env = dict(os.environ)
    env.setdefault('GIT_TERMINAL_PROMPT', '0')
    env.setdefault('GIT_CONFIG_COUNT', '1')
    env.setdefault('GIT_CONFIG_KEY_0', 'safe.directory')
    env.setdefault('GIT_CONFIG_VALUE_0', repo)
    if os.geteuid() != 0:
        return env
    homes: List[str] = []
    for cand in (os.environ.get('SUDO_HOME'), os.environ.get('HOME')):
        if cand and cand not in homes:
            homes.append(cand)
    pkexec_uid = os.environ.get('PKEXEC_UID')
    if pkexec_uid:
        try:
            import pwd as _pwd
            home = _pwd.getpwuid(int(pkexec_uid)).pw_dir
            if home not in homes:
                homes.append(home)
        except Exception:
            pass
    try:
        import pwd as _pwd
        home = _pwd.getpwuid(os.stat(repo).st_uid).pw_dir
        if home not in homes:
            homes.append(home)
    except Exception:
        pass
    for home in homes:
        ssh_dir = os.path.join(home, '.ssh')
        if home == '/root' or not os.path.isdir(ssh_dir):
            continue
        opts = '-o StrictHostKeyChecking=accept-new'
        key = os.path.join(ssh_dir, 'id_ed25519')
        if not os.path.isfile(key):
            key = os.path.join(ssh_dir, 'id_rsa')
        if os.path.isfile(key):
            opts += ' -i ' + key + ' -o IdentitiesOnly=yes'
        known = os.path.join(ssh_dir, 'known_hosts')
        if os.path.isfile(known):
            opts += ' -o GlobalKnownHostsFile=' + known
            opts += ' -o UserKnownHostsFile=' + known
        env['GIT_SSH_COMMAND'] = 'ssh ' + opts
        break
    return env


def _self_update_run(cmd: List[str], *, timeout: int = 600, env=None):
    """Run a self-update command with a timeout; return None on failure."""
    try:
        return subprocess.run(cmd, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        print(
            f"[omni] self-update command failed: {shlex.join(cmd)}: {e}",
            file=sys.stderr,
        )
        return None


def _tree_digest(root: str) -> Dict[str, str]:
    """Content hashes of package files, ignoring bytecode caches."""
    result: Dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for filename in sorted(filenames):
            if filename.endswith((".pyc", ".pyo")):
                continue
            path = os.path.join(dirpath, filename)
            rel = os.path.relpath(path, root)
            try:
                with open(path, "rb") as fh:
                    result[rel] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                result[rel] = ""
    return result


def _system_omni_copy_dirs(repo: str) -> List[str]:
    """System-wide omni package directories that differ from the checkout."""
    src = os.path.realpath(os.path.join(repo, "omni"))
    found: List[str] = []
    patterns = (
        "/usr/lib/python*/site-packages/omni",
        "/usr/lib/python*/dist-packages/omni",
        "/usr/local/lib/python*/site-packages/omni",
        "/usr/local/lib/python*/dist-packages/omni",
    )
    for pattern in patterns:
        for dest in glob.glob(pattern):
            if not os.path.isdir(dest) or os.path.islink(dest):
                continue
            if os.path.realpath(dest) == src:
                continue
            if dest not in found:
                found.append(dest)
    return sorted(found)


def _checkout_dirty_files(repo: str) -> List[str]:
    """Uncommitted paths in *repo* (empty when clean or not a git tree)."""
    try:
        p = subprocess.run(
            ["git", "-C", repo, "status", "--porcelain"],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if p.returncode != 0:
        return []
    return [ln[3:] for ln in (p.stdout or "").splitlines() if len(ln) > 3]


def _sync_system_omni_copy(
    repo: str, dests: Optional[Sequence[str]] = None
) -> int:
    """Bring root-owned system-wide omni copies in line with a checkout.

    Running `omni` from an editable checkout updates the checkout itself, but
    `sudo omni` resolves the system Python copy. Keep that copy in sync so
    fixed code is used for root installs too. Uses sudo when not root.
    """
    src = os.path.join(repo, "omni")
    if not os.path.isdir(src):
        return 0
    targets = list(dests) if dests is not None else _system_omni_copy_dirs(repo)
    if not targets:
        return 0
    src_digest = _tree_digest(src)
    failed = False
    for dest in targets:
        if not os.path.isdir(dest):
            continue
        if _tree_digest(dest) == src_digest:
            print(f"[omni] system-wide omni copy is up to date: {dest}")
            continue
        prefix = [] if os.geteuid() == 0 else ["sudo"]
        if prefix and shutil.which("sudo") is None:
            print(
                f"[omni] cannot update system-wide omni copy {dest}: sudo not found",
                file=sys.stderr,
            )
            failed = True
            continue
        print(f"[omni] Updating system-wide omni copy: {dest}")
        # Atomic swap (audit Block 4): stage beside the target, verify the
        # staged tree digest matches the checkout, then rename. The old
        # copy survives until the new one is proven; never rm -rf first.
        stage = dest + ".omni-new-" + str(os.getpid())
        backup = dest + ".omni-old-" + str(os.getpid())
        commands = [
            [*prefix, "cp", "-a", src, stage],
            [*prefix, "chown", "-R", "root:root", stage],
            [*prefix, "chmod", "-R", "go-w", stage],
        ]
        ok = True
        for cmd in commands:
            try:
                p = subprocess.run(cmd, check=False, timeout=1800)
            except OSError as e:
                print(
                    f"[omni] system-wide omni copy update failed: {e}",
                    file=sys.stderr,
                )
                ok = False
                break
            if p.returncode != 0:
                print(
                    f"[omni] system-wide omni copy update failed: {shlex.join(cmd)}",
                    file=sys.stderr,
                )
                ok = False
                break
        if ok:
            # Verify staged content (root can read it; fall back to the
            # cp/chown/chmod exit success when the digest cannot be read).
            try:
                if _tree_digest(stage) != src_digest:
                    print(
                        f"[omni] staged system copy {stage} does not match "
                        "the checkout digest; aborting swap",
                        file=sys.stderr,
                    )
                    ok = False
            except OSError:
                pass
        if ok:
            swap = [
                [*prefix, "mv", dest, backup],
                [*prefix, "mv", stage, dest],
            ]
            for cmd in swap:
                try:
                    p = subprocess.run(cmd, check=False, timeout=300)
                except OSError as e:
                    print(f"[omni] system copy swap failed: {e}", file=sys.stderr)
                    ok = False
                    break
                if p.returncode != 0:
                    print(
                        f"[omni] system copy swap failed: {shlex.join(cmd)}",
                        file=sys.stderr,
                    )
                    ok = False
                    break
            if ok:
                subprocess.run([*prefix, "rm", "-rf", backup],
                               check=False, timeout=300)
        if not ok:
            failed = True
            # Clean staging; try to restore backup if the swap half-applied.
            subprocess.run([*prefix, "rm", "-rf", stage], check=False, timeout=300)
            try:
                if os.path.isdir(backup) and not os.path.isdir(dest):
                    subprocess.run([*prefix, "mv", backup, dest],
                                   check=False, timeout=300)
            except OSError:
                pass
        else:
            print(f"[omni] Updated system-wide omni copy: {dest}")
    return 1 if failed else 0


def _latest_github_release() -> Optional[Tuple[str, str, str]]:
    """(version, wheel_url, sha256_hex) of the newest GitHub release, or None."""
    req = urllib.request.Request(
        "https://api.github.com/repos/ArchMagikXIII/OmniPM/releases/latest",
        headers={
            "User-Agent": f"OmniPM/{__version__}",
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.load(resp)
    except Exception:
        return None
    tag = str(data.get("tag_name") or "").strip()
    version = tag[1:] if tag.startswith("v") else tag
    if not version:
        return None
    for asset in data.get("assets") or []:
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if not (name.endswith(".whl") and url):
            continue
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.hostname not in (
            "github.com",
            "objects.githubusercontent.com",
            "github-releases.githubusercontent.com",
        ):
            return None
        digest = str(asset.get("digest") or "").strip()
        sha = ""
        if digest.lower().startswith("sha256:"):
            sha = digest.split(":", 1)[1].strip().lower()
        if sha and (len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha)):
            return None
        return version, url, sha
    return None


def _download_github_wheel(url: str, expected_sha256: Optional[str] = None) -> Optional[str]:
    """Download a release wheel to a temp file and verify its SHA256 digest."""
    import hashlib
    import tempfile

    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme != "https" or parsed.hostname not in (
        "github.com",
        "objects.githubusercontent.com",
        "github-releases.githubusercontent.com",
    ):
        print(f"Refusing release wheel from untrusted host: {url}")
        return None
    if not expected_sha256:
        print("Release asset has no SHA256 digest; refusing unverified wheel.")
        return None
    path = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"OmniPM/{__version__}"})
        fd, path = tempfile.mkstemp(suffix=".whl", prefix="omnipkg-")
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=120) as resp:
            total = 0
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_RELEASE_WHEEL_BYTES:
                    raise RuntimeError(
                        f"Release wheel download exceeds {_MAX_RELEASE_WHEEL_BYTES} bytes"
                    )
                out.write(chunk)
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        actual = h.hexdigest()
        if actual.lower() != expected_sha256.strip().lower():
            print(
                f"Checksum mismatch for release wheel: expected {expected_sha256}, got {actual}."
            )
            os.remove(path)
            return None
        return path
    except Exception:
        if path:
            try:
                os.remove(path)
            except OSError:
                pass
        return None


def _is_omnios_system_install() -> bool:
    """True on a live OmniOS system where omni is the system .omni package.

    OmniOS is rolling-release: omni itself is upgraded like every other
    package from the signed repos by `omni update`. Pip/pipx self-update
    must never overwrite the system copy on OmniOS.
    """
    try:
        info = detect_system()
    except Exception:
        return False
    if getattr(info, "distro_family", "") != "omnios":
        return False
    # A source checkout run explicitly still manages itself via git pull;
    # the pip path is the dangerous one (foreign wheel over system omni).
    return _source_checkout() is None


_OMNIPM_PACKAGE = "omnipm"


def _system_omni_version() -> str:
    """Version of this live system omni (DB record, else __version__)."""
    try:
        from pathlib import Path as _P
        from . import omnios as _omnios

        entry = _omnios.load_db(_P("/")).get(_OMNIPM_PACKAGE)
        if isinstance(entry, dict) and entry.get("version"):
            return str(entry["version"])
    except Exception:
        pass
    return str(__version__)


def _omnios_omnipm_candidate():
    """Newest omnipm package entry from the signed OmniOS repos, or None.

    Returns the repo index entry (pkgver/sha256/file). Remote indexes are
    re-fetched (rolling), so a just-published omnipm is seen immediately.
    This is what makes `omni self-update` work from the installed system
    copy on OmniOS, not only from a local OmniPM checkout.
    """
    try:
        from pathlib import Path as _P
        from . import omnios as _omnios

        index = _omnios._repo_package_index(_P("/"), refresh_remote=True)
        entry = index.get(_OMNIPM_PACKAGE)
        if entry and entry.get("pkgname") == _OMNIPM_PACKAGE and entry.get("pkgver"):
            return dict(entry)
    except Exception as e:
        print(f"[omni] could not read OmniOS repos for omnipm: {e}", file=sys.stderr)
    return None


def _self_update_available() -> bool:
    """True when cmd_self_update has something to update.

    On a live OmniOS system install this means the signed rolling repos
    carry a newer `omnipm` package (checked lazily by cmd_self_update);
    the local DB record may be missing on freshly seeded systems, so
    availability there is decided by the repo lookup itself.
    """
    if _is_omnios_system_install():
        return True
    return bool(
        _source_checkout() or _pipx_manages_omnipkg() or _pip_distribution_exists()
    )


def _has_converted_installs() -> bool:
    """True when any omni-converted package install is tracked."""
    try:
        from .bridge import list_installs

        return any(entry.get("type") == "converted" for entry in list_installs())
    except Exception:
        return False


def _upgrade_converted_installs(failures: Optional[List[str]] = None) -> List[str]:
    """Re-fetch/re-convert converted packages whose upstream advanced.

    Debian entries are tracked by Debian binary name; RPM entries by Fedora
    binary name (``fedora_name``). Returns pacman names that were upgraded.
    Failed upgrades are appended to ``failures`` when given.
    Best-effort: entries without a known upstream binary name are skipped.
    """
    failed = failures if failures is not None else []
    try:
        from .bridge import list_installs
        from .convert import (
            _deb_version_key,
            _download_deb,
            _download_file,
            fetch_arch_package_by_name,
            find_debian_package,
            find_fedora_package,
            find_xbps_package,
            is_newer_debian_version,
            is_newer_rpm_version,
        )
    except Exception:
        return []

    upgraded: List[str] = []
    for entry in list_installs():
        if entry.get("type") != "converted":
            continue
        pacman_name = str(entry.get("pacman_name") or entry.get("project") or "")
        source_kind = str(entry.get("source_kind") or "deb")
        target = str(entry.get("target") or "arch")
        if not pacman_name:
            continue
        try:
            if target != "arch":
                if target == "omnios":
                    # OmniOS `.omni` packages are upgraded by the OmniOS repo
                    # update plan, not by the converted-package step.
                    continue
                arch_name = str(entry.get("arch_name") or "")
                if target in ("deb", "rpm", "xbps") and arch_name:
                    from .convert import find_arch_package_by_name

                    upstream = find_arch_package_by_name(arch_name)
                    if not upstream:
                        print(f"\n[converted:{pacman_name}] Arch package {arch_name} not found for upgrade check.")
                        continue
                    _upstream_url, new_ver, _upstream_used, _upstream_file, _upstream_sha = upstream
                    old_ver = str(entry.get("pkgver") or "")
                    if not new_ver or _deb_version_key(new_ver) <= _deb_version_key(old_ver):
                        continue
                    print(
                        f"\n[converted:{pacman_name}] upstream Arch {arch_name} {new_ver} is newer; rebuilding {target} package..."
                    )
                    dl_dir = os.path.expanduser("~/.cache/omnipkg/arch-downloads")
                    os.makedirs(dl_dir, exist_ok=True)
                    fetched = fetch_arch_package_by_name(arch_name, out_dir=dl_dir)
                    if not fetched:
                        print(f"\n[converted:{pacman_name}] Arch package {arch_name} download failed.")
                        failed.append(pacman_name)
                        continue
                    arch_path, arch_url, _used = fetched
                    rc = _convert_arch_input(
                        arch_path,
                        out_dir=dl_dir,
                        target=target,
                        install=True,
                        yes=True,
                        arch_name=arch_name,
                        arch_url=arch_url,
                        record_source=arch_url,
                    )
                    if rc == 0:
                        upgraded.append(pacman_name)
                    else:
                        failed.append(pacman_name)
                    continue
                print(
                    f"\n[converted:{pacman_name}] tracked {target} install has no automatic "
                    "upstream check; remove with `omni remove` or upgrade manually."
                )
                continue
            if source_kind == "xbps":
                xbps_name = str(entry.get("xbps_name") or "")
                if not xbps_name and str(entry.get("source_url") or "").lower().split("?", 1)[0].endswith(".xbps"):
                    xbps_name = pacman_name
                if not xbps_name:
                    continue
                found_x = find_xbps_package(xbps_name)
                if not found_x:
                    continue
                x_url, x_version, x_used = found_x
                if not is_newer_debian_version(x_version, str(entry.get("pkgver") or "")):
                    continue
                print(
                    f"\n[converted:{pacman_name}] upstream Void {x_used} {x_version} is newer; upgrading..."
                )
                dl_dir = os.path.expanduser("~/.cache/omnipkg/xbps-downloads")
                os.makedirs(dl_dir, exist_ok=True)
                try:
                    x_path = _download_file(x_url, dl_dir, require_sha256=True)
                    rc = _convert_and_maybe_install(
                        x_path,
                        out_dir=dl_dir,
                        install=True,
                        yes=True,  # user already confirmed `omni update`
                        record_source=x_url,
                        xbps_name=x_used,
                        xbps_url=x_url,
                    )
                except Exception as e:
                    print(f"[converted:{pacman_name}] upgrade failed: {e}")
                    failed.append(pacman_name)
                    continue
                if rc == 0:
                    upgraded.append(pacman_name)
                else:
                    failed.append(pacman_name)
                continue

            if source_kind == "rpm":
                fedora_name = str(entry.get("fedora_name") or "")
                if not fedora_name:
                    continue
                found = find_fedora_package(fedora_name)
                if not found:
                    continue
                url, version_release, _used_name, _release = found
                if not is_newer_rpm_version(version_release, str(entry.get("pkgver") or "")):
                    continue
                print(
                    f"\n[converted:{pacman_name}] upstream Fedora {fedora_name} {version_release} is newer; upgrading..."
                )
                dl_dir = os.path.expanduser("~/.cache/omnipkg/rpm-downloads")
                os.makedirs(dl_dir, exist_ok=True)
                try:
                    rpm_path = _download_file(url, dl_dir, require_sha256=True)
                    rc = _convert_and_maybe_install(
                        rpm_path,
                        out_dir=dl_dir,
                        install=True,
                        yes=True,  # user already confirmed `omni update`
                        record_source=url,
                        fedora_name=fedora_name,
                        fedora_url=url,
                        fedora_release=str(entry.get("fedora_release") or _release),
                    )
                except Exception as e:
                    print(f"[converted:{pacman_name}] upgrade failed: {e}")
                    failed.append(pacman_name)
                    continue
                if rc == 0:
                    upgraded.append(pacman_name)
                else:
                    failed.append(pacman_name)
                continue

            # Debian path (existing behavior).
            source_url = str(entry.get("source_url") or "")
            deb_name = str(entry.get("debian_name") or "")
            if not deb_name and source_url.lower().split("?", 1)[0].endswith(".deb"):
                deb_name = pacman_name
            if not deb_name:
                continue
            found = find_debian_package(deb_name)
            if not found:
                continue
            url, version, used_name = found
            if not is_newer_debian_version(version, str(entry.get("pkgver") or "")):
                continue
            print(f"\n[converted:{pacman_name}] upstream Debian {used_name} {version} is newer; upgrading...")
            dl_dir = os.path.expanduser("~/.cache/omnipkg/deb-downloads")
            os.makedirs(dl_dir, exist_ok=True)
            try:
                deb_path = _download_deb(url, dl_dir, require_sha256=True)
                rc = _convert_and_maybe_install(
                    deb_path,
                    out_dir=dl_dir,
                    install=True,
                    yes=True,  # user already confirmed `omni update`
                    record_source=url,
                    debian_name=used_name,
                    debian_url=url,
                )
            except Exception as e:
                print(f"[converted:{pacman_name}] upgrade failed: {e}")
                failed.append(pacman_name)
                continue
            if rc == 0:
                upgraded.append(pacman_name)
            else:
                failed.append(pacman_name)
        except Exception as e:
            print(f"[converted:{pacman_name}] upgrade check failed: {e}")
            failed.append(pacman_name)
            continue
    return upgraded


def _native_installed_packages() -> List[Tuple[str, str]]:
    """Return (name, version) pairs from Omni-native installed databases."""
    from . import native

    found: Dict[str, Tuple[str, str]] = {}
    paths: List[str] = []
    for path in (native.db_path(), native.system_db_path()):
        if path not in paths:
            paths.append(path)
    for path in paths:
        try:
            data = native.load_db(path)
        except (OSError, RuntimeError, ValueError) as e:
            if os.path.exists(path):
                print(
                    f"Warning: could not read native database {path}: {e}",
                    file=sys.stderr,
                )
            continue
        for name, meta in (data.get("packages") or {}).items():
            if not isinstance(meta, dict):
                print(
                    f"Warning: skipping malformed native package record {name!r} in {path}.",
                    file=sys.stderr,
                )
                continue
            version = str(meta.get("version") or "")
            key = str(name)
            if key in found and found[key][0] != version:
                prev_version, prev_path = found[key]
                print(
                    f"Warning: native package {key!r} exists in both {prev_path} "
                    f"({prev_version}) and {path} ({version}); using {version} from {path}.",
                    file=sys.stderr,
                )
            found[key] = (version, path)
    return sorted((name, version) for name, (version, _path) in found.items())


def _build_update_plan(info: Any) -> Tuple[List[Any], List[str]]:
    """Build the per-package update plan (newest source + conflict checks).

    Block 3: a plan-build failure is reported on stderr and returned as
    a sentinel line so cmd_update can mark the plan as failed/blind
    instead of silently proceeding with an empty plan."""
    try:
        from .bridge import get_package_origins, list_installs
        from .updates import format_plan, plan_updates

        converted = list_installs()
        origins = get_package_origins()
        decisions = plan_updates(info, converted=converted, origins=origins)
        return decisions, format_plan(decisions)
    except Exception as e:
        print(f"[omni] warning: update plan could not be built: {e}", file=sys.stderr)
        return [], [f"[omni] plan unavailable: {e}"]


def _snapshot_before_update() -> Optional[str]:
    """Save a Btrfs snapshot of the live root before applying updates."""
    try:
        from pathlib import Path as _P
        from . import upgrade as _upgrade

        snap = _upgrade.create_update_snapshot(_P("/"))
    except Exception as e:
        print(
            f"[omni] Warning: could not create Btrfs snapshot: {e}",
            file=sys.stderr,
        )
        return None
    return str(snap) if snap else None


def _publish_harvested_before_snapshot(args) -> bool:
    """Publish harvested converted packages before the Btrfs snapshot.

    Opt-in maintainer step (OMNI_REPO_PUBLISH=1, --skip-repo-publish /
    OMNI_UPDATE_SKIP_REPO_PUBLISH=1 to skip). Runs BEFORE
    _snapshot_before_update so the snapshot captures the post-publish
    system state. Never aborts the update; returns True when the
    publish step itself succeeded or was skipped/disabled."""
    try:
        from .repo_publish import publish_enabled, publish_pending
        if not publish_enabled():
            return True
        if getattr(args, "skip_repo_publish", False) or "repo_publish" in _update_skip_set(()):
            print("[omni] Repo publish skipped (--skip-repo-publish)")
            return True
        rec = publish_pending(plan_only=bool(getattr(args, "plan", False)))
        return rec.get("status") in ("published", "none", "plan", "disabled", "unavailable")
    except Exception as e:
        print(f"[omni] Warning: repo publish check failed (continuing update): {e}", file=sys.stderr)
        return False


def cmd_update(args: argparse.Namespace) -> int:
    """Whole-system update, topgrade-style: self, system, config, Flatpak,
    Snap, pipx, npm globals, tldr, Ollama models, converted packages, and
    Omni-native package listing — then a summary of every step."""
    info = detect_system()
    _plan_decisions, plan_lines = _build_update_plan(info)
    plan_unavailable = bool(plan_lines) and plan_lines[0].startswith("[omni] plan unavailable")
    blocked_decisions = [d for d in (_plan_decisions or []) if getattr(d, "action", "") == "blocked"]
    blocked_names = tuple(str(getattr(d, "name", "")) for d in blocked_decisions if getattr(d, "name", None))
    skip_flags = tuple(sid for sid in _UPDATE_STEP_IDS if getattr(args, "skip_" + sid.replace("-", "_"), False))
    skip_set = _update_skip_set(skip_flags)

    if getattr(args, "plan", False):
        # Block 3 honesty: --plan shows EVERY step that would run (nothing
        # silently omitted) and exits 1 when decisions are blocked or the
        # plan could not be built, instead of a cheerful 0.
        if plan_lines:
            for line in plan_lines:
                print(line)
        else:
            print("No installed packages found to plan updates for.")
        steps = _update_steps(info, yes=bool(args.yes), skip=skip_set, blocked_names=blocked_names)
        print("Steps that would run:")
        any_step = False
        if _self_update_available() and "self" not in skip_set:
            print("  Self update")
            any_step = True
        for lbl, cmds in steps:
            any_step = True
            rendered = "; ".join(shlex.join(c) for c in cmds)
            print(f"  {lbl}: {rendered}")
        if _has_converted_installs() and "converted" not in skip_set:
            print("  Converted packages: rebuild/reinstall converted installs")
            any_step = True
        try:
            from .repo_publish import publish_enabled as _rp_enabled, publish_pending as _rp_plan
            if _rp_enabled() and "repo_publish" not in skip_set:
                print("  Repo publish: publish harvested converted packages (before snapshot)")
                any_step = True
        except Exception:
            pass
        if not any_step:
            print("  (no steps)")
        if blocked_names:
            print(f"Blocked (will not be upgraded by the plan step): {', '.join(blocked_names)}")
        return 1 if (plan_unavailable or blocked_names) else 0

    steps = _update_steps(info, yes=bool(args.yes), skip=skip_set, blocked_names=blocked_names)
    self_available = _self_update_available() and "self" not in skip_set
    has_converted = _has_converted_installs() and "converted" not in skip_set
    native_packages = _native_installed_packages()
    omnios_upgrade_decisions = [
        d for d in _plan_decisions
        if getattr(d, "source_kind", "") == "omni"
        and getattr(d, "action", "") == "upgrade"
    ] if getattr(info, "distro_family", "") == "omnios" else []
    omnios_upgrades = [d.name for d in omnios_upgrade_decisions]
    omnios_expected_versions = {
        d.name: str(d.candidate_version)
        for d in omnios_upgrade_decisions
        if getattr(d, "candidate_version", None)
    }
    omnios_expected_hashes = {
        d.name: str(d.candidate.sha256)
        for d in omnios_upgrade_decisions
        if getattr(d, "candidate", None) is not None
        and getattr(d.candidate, "sha256", None)
    }

    if (
        not steps and not self_available and not has_converted
        and not native_packages and not omnios_upgrades
        and getattr(info, "distro_family", "") != "omnios"
    ):
        print("No supported package managers detected to update.")
        return 1

    print("Omni Update")
    if plan_lines:
        print()
        for line in plan_lines:
            print(line)
    if native_packages:
        print("\n[Omni-native packages]")
        for pkg_name, version in native_packages:
            print(f"  {pkg_name} {version}".rstrip())
        print("Omni-native packages are listed here only; `omni update` does not upgrade them (no native rolling updater yet).")
    if blocked_names:
        print(f"\nBlocked packages (not upgraded by omni): {', '.join(blocked_names)}")
    # Block 3: show the exact steps about to run before confirming.
    print("\nSteps that will run:")
    _shown = False
    if self_available:
        print("  Self update")
        _shown = True
    for _lbl, _cmds in steps:
        _shown = True
        print(f"  {_lbl}: {'; '.join(shlex.join(c) for c in _cmds)}")
    if omnios_upgrades:
        print(f"  OmniOS packages: {', '.join(omnios_upgrades)}")
        _shown = True
    if has_converted:
        print("  Converted packages: rebuild/reinstall converted installs")
        _shown = True
    if not _shown:
        print("  (none)")
    if not args.yes:
        if not sys.stdin.isatty():
            # still run in non-interactive contexts only when explicitly confirmed by flag
            print("Run `omni update -y` to proceed non-interactively.")
            return 0
        ok = _confirm("Update your system now? [y/N] ")
        if not ok:
            print("Aborted.")
            return 0

    # Publish harvested conversions BEFORE the snapshot (maintainer repos).
    _publish_harvested_before_snapshot(args)

    snap_path = _snapshot_before_update()
    if snap_path:
        print(f"\n[Snapshot] Btrfs snapshot saved: {snap_path}")

    results: List[Tuple[str, bool]] = []

    if self_available:
        print("\n[Self update]")
        try:
            rc = cmd_self_update(args)
        except Exception as e:
            print(f"Self update failed: {e}")
            rc = 1
        results.append(("Self update", rc == 0))

    update_env = None
    if args.yes:
        update_env = dict(os.environ)
        update_env.setdefault("DEBIAN_FRONTEND", "noninteractive")
    # Block 3: per-step timeout (env-overridable) so one hung tool cannot
    # hang the whole update forever.
    try:
        _step_timeout = int(os.environ.get("OMNI_UPDATE_STEP_TIMEOUT", "1800"))
    except ValueError:
        _step_timeout = 1800
    if _step_timeout <= 0:
        _step_timeout = 1800
    for name, cmds in steps:
        print(f"\n[{name}]")
        step_ok = True
        for cmd in cmds:
            run_kwargs: dict[str, Any] = {"timeout": _step_timeout}
            if args.yes:
                run_kwargs["stdin"] = subprocess.DEVNULL
                run_kwargs["env"] = update_env
            try:
                p = subprocess.run(cmd, **run_kwargs)
            except subprocess.TimeoutExpired:
                print(f"[omni] {name} step timed out after {_step_timeout}s: {shlex.join(cmd)}")
                step_ok = False
                continue
            except (OSError, subprocess.SubprocessError) as e:
                print(f"[omni] {name} step failed to run: {e}")
                step_ok = False
                continue
            if p.returncode != 0:
                step_ok = False
        results.append((name, step_ok))

    if omnios_upgrades:
        print("\n[OmniOS packages]")
        extra_kwargs: dict[str, Any] = {}
        if omnios_expected_hashes:
            extra_kwargs["expected_hashes"] = omnios_expected_hashes
        rc = _omnios_install_command(
            omnios_upgrades,
            root="/",
            dry_run=False,
            force=False,
            expected_versions=omnios_expected_versions or None,
            **extra_kwargs,
        )
        results.append(("OmniOS packages", rc == 0))
        if rc == 0:
            try:
                from pathlib import Path as _RP
                from . import rolling as _rolling
                _rolling.record_rolling_update(
                    _RP("/"), packages=len(omnios_upgrades))
            except Exception:
                pass

    if has_converted:
        print("\n[Converted packages]")
        converted_ok = True
        upgraded: List[str] = []
        converted_failures: List[str] = []
        try:
            upgraded = _upgrade_converted_installs(failures=converted_failures)
        except Exception as e:
            print(f"Converted package upgrade check failed: {e}")
            converted_ok = False
        if upgraded:
            print(f"Upgraded converted packages: {', '.join(upgraded)}")
        if converted_failures:
            converted_ok = False
            print(f"Failed converted package upgrades: {', '.join(converted_failures)}")
        results.append(("Converted packages", converted_ok))

    print("\nSummary")
    for name, ok in results:
        print(f"{name}: {'OK' if ok else 'FAILED'}")
    if native_packages:
        listed = ", ".join(f"{n} {v}".rstrip() for n, v in native_packages)
        # Block 3: native packages are listed, never upgraded by update —
        # say so once, honestly (no contradictory "upgraded" claim).
        print(f"Omni-native packages (listed, not upgraded by update): {listed}")
    if blocked_names:
        print(f"Blocked packages (not upgraded): {', '.join(blocked_names)}")
    _summary_ok = all(ok for _name, ok in results)
    return 0 if (_summary_ok and not plan_unavailable) else 1


def cmd_upgrade(args: argparse.Namespace) -> int:
    """Rolling system upgrade for OmniOS.

    OmniOS is rolling-release: there is no next fixed generation. This
    command updates every installed package to the newest version in the
    signed repos (the same plan `omni update` applies), takes a Btrfs
    snapshot first, and records the run in /etc/omni/rolling.json. The
    legacy signed-manifest generation flow remains available with
    --manifest for offline/installer use.
    """
    from pathlib import Path as _P
    from . import upgrade as _upgrade

    root_arg = getattr(args, "root", None)
    root = _P(root_arg or "/")
    info = detect_system()
    if not _is_omnios_host(info) and not root_arg:
        print(
            "`omni upgrade` performs the OmniOS rolling system upgrade.\n"
            "On this host, use `omni update` instead."
        )
        return 1

    needs_root = _omnios_needs_root(root)
    # Legacy escape hatches (key trust / rollback / adopt / signed manifest)
    # stay available through the privileged helper exactly as before.
    try:
        key_file = getattr(args, "key", None)
        if key_file:
            if needs_root:
                rc = _run_omnios_privileged("upgrade_key", {
                    "root": str(root), "path": str(_P(key_file).resolve()),
                })
                if rc != 0:
                    return rc
            else:
                dest = _upgrade.install_trusted_key(root, _P(key_file))
                print(f"Installed trusted signing key: {dest}")
        if getattr(args, "rollback", False):
            if needs_root:
                return _run_omnios_privileged("upgrade_rollback", {"root": str(root)})
            state = _upgrade.rollback_generation(root)
            print(f"Rolled back to generation {state.get('generation')}.")
            return 0
        if getattr(args, "adopt", False):
            if needs_root:
                return _run_omnios_privileged("upgrade_adopt", {"root": str(root)})
            state = _upgrade.adopt_current_generation(root)
            print(
                f"Adopted current OmniOS system as generation {state['generation']} "
                f"(kernel: {state.get('kernel') or 'unknown'})."
            )
            return 0
    except (ValueError, RuntimeError, OSError) as e:
        print(str(e))
        return 1

    manifest_mode = bool(getattr(args, "manifest", False))
    if manifest_mode:
        return _cmd_upgrade_manifest(args, root, needs_root)

    # --- Rolling upgrade (default) ---
    # Build the same newest-in-repo plan `omni update` uses.
    try:
        from .updates import plan_updates
        decisions = plan_updates(info)
    except Exception as e:
        print(f"omni: could not build rolling upgrade plan: {e}")
        return 1
    upgrades = [
        d for d in decisions
        if getattr(d, "source_kind", "") == "omni" and getattr(d, "action", "") == "upgrade"
    ]
    blocked = [d for d in decisions if getattr(d, "action", "") == "blocked"]
    print("OmniOS rolling upgrade")
    print("  Release model: rolling (newest version in repos, no fixed generations)")
    if upgrades:
        print(f"  {len(upgrades)} package(s) to upgrade:")
        for d in upgrades:
            print(f"    {d.name}: {d.installed_version} -> {d.candidate_version}")
    else:
        print("  System is up to date (no newer package versions in repos).")
    for d in blocked:
        print(f"  blocked: {d.name}: {getattr(d, 'reason', '')}")
    if getattr(args, "plan", False):
        return 0
    if not upgrades:
        return 0
    if not getattr(args, "yes", False):
        if not sys.stdin.isatty():
            print("Run `omni upgrade -y` to proceed non-interactively.")
            return 1
        if not _confirm("Apply this rolling upgrade now? [y/N] "):
            print("Aborted.")
            return 0
    _publish_harvested_before_snapshot(args)
    snap_path = _snapshot_before_update()
    if snap_path:
        print(f"\n[Snapshot] Btrfs snapshot saved: {snap_path}")
    names = [d.name for d in upgrades]
    expected_versions = {d.name: str(d.candidate_version) for d in upgrades if d.candidate_version}
    expected_hashes = {
        d.name: str(d.candidate.sha256) for d in upgrades
        if getattr(d, "candidate", None) is not None
        and getattr(d.candidate, "sha256", None)
    }
    extra = {"expected_hashes": expected_hashes} if expected_hashes else {}
    rc = _omnios_install_command(
        names, root=str(root), dry_run=False, force=False,
        expected_versions=expected_versions or None, **extra,
    )
    if rc == 0:
        try:
            from . import rolling as _rolling
            _rolling.record_rolling_update(root, packages=len(names))
            print(f"Rolling upgrade complete: {len(names)} package(s) updated.")
        except Exception:
            print(f"Rolling upgrade complete: {len(names)} package(s) updated.")
        reboot_names = [n for n in names if n in ("glibc", "systemd", "linux", "linux-omnios", "linux-cachyos")]
        if reboot_names:
            print("Reboot recommended: " + ", ".join(reboot_names))
    return rc


def _cmd_upgrade_manifest(args, root, needs_root) -> int:
    """Legacy signed-manifest generation upgrade (explicit --manifest only)."""
    from . import upgrade as _upgrade
    try:
        current = _upgrade.load_generation(root)
        if current is None:
            print(
                "No /etc/omni/generation.json found. Run `omni upgrade --adopt` to "
                "record the current system as generation 0."
            )
            if not getattr(args, "plan", False):
                return 1
        repo_url = getattr(args, "repo", None) or _upgrade.default_remote_repo(root)
        if not repo_url:
            print(_upgrade.remote_repo_problem(root))
            print(
                f"Add one https:// URL per line to {root / _upgrade.omnios.REPOS_CONF}, "
                "or pass --repo https://..."
            )
            return 1
        normalized = _upgrade.normalize_repo_url(repo_url)
        if normalized != repo_url:
            print(f"[omni] Using GitHub URL: {normalized}")
            repo_url = normalized
        _raw, manifest, digest = _upgrade._fetch_verified_manifest(root, repo_url)
        plan = _upgrade.plan_upgrade(
            root, manifest, manifest_sha256=digest, repo_url=repo_url,
            force=bool(getattr(args, "force", False)),
        )
    except (ValueError, RuntimeError, OSError) as e:
        print(str(e))
        return 1
    for line in _upgrade.format_upgrade_plan(plan):
        print(line)
    pin = getattr(plan, "omnipm_pin", "") or ""
    pin_satisfied = _omnipm_pin_satisfied(
        pin, getattr(plan, "min_omnipm_version", "") or ""
    )
    if getattr(args, "plan", False):
        if pin and not pin_satisfied:
            print(
                f"[omni] OmniPM pin {pin[:12]} is not satisfied by this "
                f"OmniPM {__version__}; a real upgrade would refuse until "
                "OmniPM is updated (via `omni update` from the signed repo)."
            )
        return 0
    if not plan.upgrades and not plan.installs and not plan.removals and not plan.kernel_change:
        # Nothing to change on disk. If the target generation is ahead of
        # the current one, still fall through: applying records the new
        # generation state (state-only advance). Only a true
        # already-at-target plan is a no-op here.
        if plan.current_generation is None or plan.target_generation is None or plan.target_generation <= plan.current_generation:
            return 0
    if not getattr(args, "yes", False):
        if not sys.stdin.isatty():
            print("Run `omni upgrade -y` to proceed non-interactively.")
            return 1
        if not _confirm("Apply this OmniOS generation upgrade now? [y/N] "):
            print("Aborted.")
            return 0
    if pin and not pin_satisfied:
        print(
            f"omni: refusing generation upgrade: this OmniPM {__version__} does "
            f"not satisfy the manifest pin ({pin[:12]}). Update OmniPM first "
            "(e.g. `omni update` from the same signed repo), then re-run."
        )
        return 1
    try:
        if needs_root:
            return _run_omnios_privileged("upgrade_apply", {
                "root": str(root),
                "repo_url": repo_url,
                "manifest_sha256": plan.manifest_sha256,
                "force": bool(getattr(args, "force", False)),
            })
        state = _upgrade.execute_upgrade(
            root, plan, manifest, force=bool(getattr(args, "force", False)),
            manifest_bytes=_raw,
        )
    except (ValueError, RuntimeError, OSError) as e:
        print(str(e))
        return 1
    print(f"Upgraded to OmniOS generation {state['generation']} ({state['omnios_commit']}).")
    if plan.reboot_reasons:
        print("Reboot recommended: " + ", ".join(plan.reboot_reasons))
    return 0

def cmd_repo(args: argparse.Namespace) -> int:
    """Manage OmniOS package repositories in <root>/etc/omni/repos.conf."""
    from pathlib import Path as _P
    from . import omnios as _omnios

    root = _P(getattr(args, "root", None) or "/")
    action = getattr(args, "repo_action", None) or "list"
    conf = root / _omnios.REPOS_CONF
    if action == "list":
        entries = _omnios.repo_conf_entries(root)
        if not entries:
            print(f"No OmniOS repos configured in {conf}.")
            return 0
        for entry in entries:
            if entry.lower().startswith("https://"):
                kind = "https"
            elif "://" in entry:
                kind = "insecure"
            else:
                kind = "local"
            print(f"{kind:<8} {entry}")
        return 0
    target = getattr(args, "target", None)
    if not target:
        print(f"omni repo {action} needs a directory or https:// URL")
        return 1
    try:
        needs_root = _omnios_needs_root(root)
        if action == "add":
            if needs_root:
                return _run_omnios_privileged(
                    "repo_add", {"root": str(root), "target": target}
                )
            entry, added = _omnios.add_repo(root, target)
            print(f"Added repo: {entry}" if added else f"Repo already configured: {entry}")
            if not entry.lower().startswith("https://") and not _P(entry).is_dir():
                print(f"omni: warning: {entry} is not a directory on this host", file=sys.stderr)
            return 0
        if action == "remove":
            if needs_root:
                return _run_omnios_privileged(
                    "repo_remove", {"root": str(root), "target": target}
                )
            if not _omnios.remove_repo(root, target):
                print(f"Repo not found in {conf}: {target}")
                return 1
            print(f"Removed repo: {target}")
            return 0
    except (ValueError, OSError) as e:
        print(str(e))
        return 1
    print(f"Unknown repo action: {action}")
    return 1


def _cmd_self_update_omnios(args: argparse.Namespace) -> int:
    """Self-update on a live OmniOS system: install `omnipm` from repos.

    OmniOS is rolling-release and omni is the system `omnipm` package, so
    self-update installs that package from the signed rolling repos via
    the same privileged path as `omni update` -- never pip/pipx over the
    system copy. Works from the installed system copy alone; a local
    OmniPM checkout is not required (and checkout git-pull stays the path
    when run from a checkout).
    """
    current = _system_omni_version()
    entry = _omnios_omnipm_candidate()
    if entry is None:
        print(
            "[omni] No `omnipm` package found in the configured OmniOS "
            "repos (/etc/omni/repos.conf). Publish/build the omnipm "
            "package (OmniOS packages/recipes/omnipm.recipe), then re-run "
            "`omni self-update`."
        )
        return 1
    candidate = str(entry.get("pkgver") or "")
    if not candidate or not _is_newer_version(candidate, current):
        print(f"Omni is up to date ({current}).")
        return 0
    print(f"[omni] Updating omni {current} -> {candidate} from the signed OmniOS repos...")
    if not getattr(args, "yes", False):
        if not sys.stdin.isatty():
            print("Run `omni self-update -y` to proceed non-interactively.")
            return 1
        if not _confirm(f"Install omnipm {candidate} now? [y/N] "):
            print("Aborted.")
            return 0
    snap_path = _snapshot_before_update()
    if snap_path:
        print(f"[omni] Btrfs snapshot saved: {snap_path}")
    expected_versions = {_OMNIPM_PACKAGE: candidate}
    sha = str(entry.get("sha256") or "")
    if not sha and entry.get("file"):
        try:
            from pathlib import Path as _P
            from . import omnios as _omnios

            sha = _omnios._sha256_file(_P(str(entry["file"]))) or ""
        except Exception:
            sha = ""
    extra = {_OMNIPM_PACKAGE: sha} if sha else {}
    return _omnios_install_command(
        [_OMNIPM_PACKAGE], root="/", dry_run=False, force=False,
        expected_versions=expected_versions,
        expected_hashes=extra or None,
        allow_replace=True,
    )


def cmd_self_update(args: argparse.Namespace) -> int:
    """Update Omni itself.

    Source checkouts are updated with ``git pull`` (plus an editable pipx
    refresh when pipx manages the install). Other installs (pipx wheel or
    pip) are updated from the newest GitHub release wheel.
    """
    if _is_omnios_system_install():
        return _cmd_self_update_omnios(args)
    repo = _source_checkout()
    if repo is not None:
        dirty = _checkout_dirty_files(repo)
        if dirty:
            lines = "\n  ".join(dirty[:20])
            print(
                "[omni] refusing self-update: checkout has uncommitted changes:\n  "
                + lines
                + "\nCommit or stash them first; `omni self-update` never "
                "installs a dirty checkout into the system copy.",
                file=sys.stderr,
            )
            return 1
        print("[omni] Updating source repo (git pull)...")
        p = _self_update_run(["git", "-C", repo, "pull", "--ff-only"], timeout=300, env=_git_pull_env(repo))
        if p is None or p.returncode != 0:
            return p.returncode if p is not None else 1
        if _pipx_manages_omnipkg():
            editable_repo = _pipx_editable_repo()
            if editable_repo and os.path.realpath(editable_repo) == os.path.realpath(repo):
                # Editable installs track the checkout live; no reinstall
                # needed (and pipx --force can fail on older venv metadata).
                print("[omni] pipx editable install already tracks this checkout.")
            else:
                print("[omni] Installing editable checkout into pipx...")
                p = _self_update_run(["pipx", "install", "-e", repo, "--force"])
                if p is None or p.returncode != 0:
                    print("[omni] pipx refresh failed; recreating pipx venv...")
                    _self_update_run(["pipx", "uninstall", "omnipkg"], timeout=120)
                    p = _self_update_run(["pipx", "install", "-e", repo])
                if p is None or p.returncode != 0:
                    return p.returncode if p is not None else 1
        sync_rc = _sync_system_omni_copy(repo)
        if sync_rc != 0:
            print(
                "[omni] system-wide omni copy was not updated; "
                "run `sudo omni` after fixing the copy.",
                file=sys.stderr,
            )
            return sync_rc
        print("Omni updated.")
        return 0

    pipx_managed = _pipx_manages_omnipkg()
    if not pipx_managed and not _pip_distribution_exists():
        print("No git checkout, pipx, or pip install detected.")
        print(
            "Update manually: git clone https://github.com/ArchMagikXIII/OmniPM.git"
            " && pipx install -e OmniPM"
        )
        return 1

    latest = _latest_github_release()
    version, wheel_url, wheel_sha = latest if latest else (None, None, None)
    if latest is None:
        # No verified release wheel: refuse rather than install unpinned
        # branch code (audit Block 4). The signed-release channel is the
        # only self-update source for non-checkout installs.
        if _env_truthy("OMNI_SELF_UPDATE_ALLOW_UNPINNED"):
            print(
                "[omni] no verified GitHub release; OMNI_SELF_UPDATE_ALLOW_"
                "UNPINNED is set but main-branch installs are no longer "
                "supported — publish a signed release wheel instead.",
                file=sys.stderr,
            )
        else:
            print(
                "Could not check for the latest Omni release on GitHub; "
                "refusing unverified self-update.",
                file=sys.stderr,
            )
        return 1
    if not _is_newer_version(version or "", __version__):
        print(f"Omni is up to date ({__version__}).")
        return 0
    if not wheel_sha:
        print("Release asset has no SHA256 digest; refusing unverified wheel.")
        return 1
    print(f"[omni] Updating to {version} from GitHub release...")
    wheel_path = _download_github_wheel(wheel_url, wheel_sha)
    if wheel_path is None:
        print("Failed to download the Omni release wheel from GitHub.")
        return 1
    try:
        if pipx_managed:
            p = _self_update_run(["pipx", "install", wheel_path, "--force"])
        else:
            p = _self_update_run(
                [sys.executable, "-m", "pip", "install", "--upgrade", wheel_path]
            )
    finally:
        try:
            os.remove(wheel_path)
        except OSError:
            pass
    if p is None or p.returncode != 0:
        return p.returncode if p is not None else 1
    print("Omni updated.")
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    info = detect_system()
    mgr = info.primary_manager or ("pacman" if info.distro_family=="arch" else "dnf" if info.distro_family=="fedora" else "apt" if info.distro_family=="debian" else "xbps-install" if info.distro_family=="void" else None)
    if not mgr:
        print("No supported package manager detected.")
        return 1
    common = ["git", "cmake", "meson", "ninja", "make", "gcc", "cargo", "go", "python3-pip"]
    # map package names per family
    pkgs = {
        "debian": ["git","cmake","meson","ninja-build","make","gcc","g++","cargo","golang-go","python3-pip","patch","pkg-config","nodejs","npm","libasound2-dev","libmpg123-dev","libflac-dev","libogg-dev","libvorbis-dev","libglib2.0-dev","libgtk-4-dev","libadwaita-1-dev","libudev-dev","libdrm-dev","libgbm-dev","libdbus-1-dev","gettext","desktop-file-utils","appstream"],
        "arch":   ["base-devel","git","cmake","meson","ninja","make","gcc","rust","go","python-pip","patch","pkgconf","nodejs","npm","alsa-lib","mpg123","flac","libogg","libvorbis","glib2","gtk4","libadwaita","systemd-libs","libdrm","mesa","dbus","gettext","desktop-file-utils","appstream"],
        "fedora": ["git","cmake","meson","ninja-build","make","gcc","gcc-c++","cargo","golang","python3-pip","patch","pkgconf-pkg-config","nodejs","npm","alsa-lib-devel","mpg123-devel","flac-devel","libogg-devel","libvorbis-devel","glib2-devel","gtk4-devel","libadwaita-devel","libudev-devel","libdrm-devel","mesa-libgbm-devel","dbus-devel","gettext-devel","desktop-file-utils","appstream"],
        "void":   ["git","cmake","meson","ninja","make","gcc","cargo","go","python3-pip","patch","pkg-config","nodejs","alsa-lib-devel","mpg123-devel","flac","libogg-devel","libvorbis-devel","glib-devel","gtk4-devel","libadwaita-devel","eudev-libudev-devel","libdrm-devel","libgbm-devel","dbus-devel","gettext-devel","desktop-file-utils","AppStream-devel"],
    }.get(info.distro_family, common)
    prefixes = {
        "pacman": ["sudo", "pacman", "-S", "--needed"],
        "yay": ["sudo", "pacman", "-S", "--needed"],
        "paru": ["sudo", "pacman", "-S", "--needed"],
        "apt": ["sudo", "apt", "install", "-y"],
        "apt-get": ["sudo", "apt-get", "install", "-y"],
        "dnf": ["sudo", "dnf", "install", "-y"],
        "xbps-install": ["sudo", "xbps-install", "-Sy"],
    }
    prefix = prefixes.get(mgr)
    if not prefix:
        print(f"No setup command for manager: {mgr}")
        return 1
    cmd = [*prefix, *pkgs]
    print("Omni setup (build tools)")
    print(f"Installing: {' '.join(pkgs)}")
    if not args.yes:
        if not sys.stdin.isatty():
            print("Run `omni setup -y` to proceed non-interactively.")
            return 0
        ok = _confirm("Install build tools now? [y/N] ")
        if not ok:
            print("Aborted.")
            return 0
    print()
    p = subprocess.run(cmd, timeout=3600)
    return p.returncode


def _is_deb_input(value: Optional[str]) -> bool:
    if not value:
        return False
    clean = value.split("?", 1)[0].split("#", 1)[0].strip().lower()
    return clean.endswith(".deb")


def _is_rpm_input(value: Optional[str]) -> bool:
    if not value:
        return False
    clean = value.split("?", 1)[0].split("#", 1)[0].strip().lower()
    return clean.endswith(".rpm")


def _is_xbps_input(value: Optional[str]) -> bool:
    if not value:
        return False
    clean = value.split("?", 1)[0].split("#", 1)[0].strip().lower()
    return clean.endswith(".xbps")


def _is_arch_input(value: Optional[str]) -> bool:
    if not value:
        return False
    clean = value.split("?", 1)[0].split("#", 1)[0].strip().lower()
    return clean.endswith(".pkg.tar.zst") or clean.endswith(".pkg.tar")


def _pacman_file_list(pkgname: str) -> List[str]:
    if not pkgname or shutil.which("pacman") is None:
        return []
    try:
        p = subprocess.run(
            ["pacman", "-Ql", pkgname], capture_output=True, text=True, timeout=30
        )
    except Exception:
        return []
    files: List[str] = []
    for line in (p.stdout or "").splitlines():
        parts = line.split(None, 1)
        path = parts[1].strip() if len(parts) == 2 else ""
        if path.startswith("/") and path not in files:
            files.append(path)
    return files


def _is_omnios_package_input(value: Optional[str]) -> bool:
    if not value:
        return False
    clean = value.split("?", 1)[0].split("#", 1)[0].strip().lower()
    return clean.endswith(".omni")


def _is_source_repo_url(value: Optional[str]) -> bool:
    """True for a git/source repo URL, such as a GitHub repo link."""
    text = (value or "").strip()
    if not text:
        return False
    low = text.lower()
    if not low.startswith(("https://", "http://", "ssh://", "git@")):
        return False
    clean = low.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    if clean.endswith((".deb", ".rpm", ".xbps", ".pkg.tar.zst", ".pkg.tar", ".omni")):
        return False
    if clean.endswith(".git"):
        return True
    parsed = urllib.parse.urlparse(clean)
    parts = [p for p in parsed.path.split("/") if p]
    if parsed.netloc in ("github.com", "www.github.com"):
        return len(parts) == 2
    return False


def _is_omnios_host(info=None) -> bool:
    explicit = info is not None
    try:
        info = info or detect_system()
    except Exception:
        info = None
    if info is not None and (
        getattr(info, "distro_family", "") == "omnios"
        or getattr(info, "primary_manager", "") == "omni"
        or getattr(info, "os_id", "") == "omnios"
    ):
        return True
    if explicit:
        # Respect the caller's system info (tests and cross-host installs).
        return False
    # Fall back to OmniOS install markers only when no info was passed.
    try:
        from pathlib import Path as _P

        return (
            _P("/var/lib/omni/installed.json").exists()
            or _P("/etc/omni/repos.conf").exists()
            or _P("/etc/omni/generation.json").exists()
        )
    except OSError:
        return False


def _omni_native_host() -> bool:
    """True when this host has no native package manager (Omni-native mode)."""
    try:
        from .native import install_mode

        return install_mode(detect_system().primary_manager) == "omni-native"
    except Exception:
        return False


def _omni_package_parent() -> str:
    """Return the directory that contains the importable ``omni`` package."""
    import omni as _omni_pkg

    return os.path.dirname(os.path.dirname(os.path.abspath(_omni_pkg.__file__)))


def _root_helper_package_path() -> Optional[str]:
    """Return the package parent only when root can safely import from it.

    The sudo helper runs Python as root and imports ``omni`` from this
    directory. A user-writable checkout or user install must never be used
    for that, because another process could change the code and gain root.
    """
    parent = os.path.realpath(_omni_package_parent())
    # Only the package directory itself and its immediate container
    # (e.g. site-packages) must be root-owned/non-writable. Ancestors
    # above that (/, /usr, /usr/lib) are outside the import path's
    # trust boundary for this check: requiring them root-owned made
    # the helper refuse on OmniOS images where /usr is user-owned,
    # even with a perfectly safe root-owned package. A user-writable
    # checkout still fails here because its own dirs are user-owned.
    pkg_dir = os.path.join(parent, "omni")
    for check_dir in (parent, pkg_dir):
        try:
            st = os.stat(check_dir)
        except OSError:
            return None
        if st.st_uid != 0 or (st.st_mode & 0o022):
            return None
    try:
        entries = list(os.scandir(pkg_dir))
    except OSError:
        return None
    for entry in entries:
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            return None
        if st.st_uid != 0 or (st.st_mode & 0o022):
            return None
    return parent


def _require_root_helper_path() -> Optional[str]:
    parent = _root_helper_package_path()
    if parent is None:
        print(
            "omni: refusing to run the sudo helper: the omni package is not in a "
            "root-owned, non-writable location. Install omni system-wide as root "
            "and run that copy.",
            file=sys.stderr,
        )
    return parent


def _install_omni_native(
    pkg_path: str, *, root: str = "/", db: Optional[str] = None, force: bool = False
) -> int:
    """Install an Omni package with the native database (uses sudo if needed)."""
    from . import native

    if root != "/" or os.geteuid() == 0:
        try:
            files = native.install_omni_package(
                pkg_path, root=root, db=db, force=force, execute_scriptlets=True
            )
        except Exception as e:
            print(f"Omni-native install failed: {e}")
            return 1
        print(f"Installed {len(files)} file(s) with the Omni-native database.")
        _verify_installed_libraries(
            package_paths=[str(pkg_path)],
            root=root,
            package_format="omni-native",
            install_fn=lambda paths: _install_omni_native(
                paths[0], root=root, db=db, force=force
            ),
        )
        return 0
    if shutil.which("sudo") is None:
        print("Root privileges or sudo are needed to install an Omni package.")
        return 1
    package_parent = _require_root_helper_path()
    if package_parent is None:
        return 1
    code = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[4])\n"
        "from omni.native import install_omni_package\n"
        "files = install_omni_package(sys.argv[1], root=sys.argv[2], "
        "db=sys.argv[3] or None, force=sys.argv[5] == '1', execute_scriptlets=True)\n"
        "print(f'Installed {len(files)} file(s) with the Omni-native database.')\n"
    )
    print(f"Installing {os.path.basename(pkg_path)} with sudo (Omni-native mode)...")
    p = subprocess.run(
        [
            "sudo",
            sys.executable,
            "-c",
            code,
            pkg_path,
            root,
            db or "",
            package_parent,
            "1" if force else "0",
        ]
    )
    if p.returncode == 0:
        _verify_installed_libraries(
            package_paths=[str(pkg_path)],
            root=root,
            package_format="omni-native",
            install_fn=lambda paths: _install_omni_native(
                paths[0], root=root, db=db, force=force
            ),
        )
    return p.returncode


def _remove_omni_native_package(name: str) -> Optional[int]:
    """Remove an Omni-native package from the user or system database."""
    from . import native

    for db_file in dict.fromkeys([native.db_path(), native.system_db_path()]):
        is_system = db_file == native.system_db_path()
        found = False
        try:
            data = native.load_db(db_file)
            found = name in (data.get("packages") or {})
        except PermissionError:
            if not is_system:
                continue
            # Re-check under sudo below; it may still not be installed there.
            found = True
        except Exception:
            continue
        if not found:
            continue
        if os.geteuid() == 0 or not is_system:
            try:
                removed = native.remove_omni_package(
                    name, db=db_file, execute_scriptlets=True
                )
            except Exception as e:
                print(f"Failed to remove Omni-native package {name}: {e}")
                return 1
            print(f"Removed Omni-native package {name} ({len(removed)} path(s)).")
            return 0
        if shutil.which("sudo") is None:
            print("Root privileges or sudo are needed to remove a system Omni package.")
            return 1
        package_parent = _require_root_helper_path()
        if package_parent is None:
            return 1
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[4])\n"
            "from omni.native import load_db, remove_omni_package\n"
            "data = load_db(sys.argv[2])\n"
            "if sys.argv[1] not in (data.get('packages') or {}):\n"
            "    print('NOTFOUND'); sys.exit(4)\n"
            "removed = remove_omni_package(sys.argv[1], db=sys.argv[2], execute_scriptlets=True)\n"
            "print(f'Removed Omni-native package {sys.argv[1]} ({len(removed)} path(s)).')\n"
        )
        p = subprocess.run(
            [
                "sudo",
                sys.executable,
                "-c",
                code,
                name,
                db_file,
                "",
                package_parent,
            ]
        )
        if p.returncode == 4:
            # Not in the system DB after all; let converted-install removal run.
            return None
        return p.returncode
    return None


def _confirm_omnios_install(
    *, yes: bool, dry_run: bool, prompt: str = "Install OmniOS package? [y/N] "
) -> Optional[int]:
    """Return an exit code when a confirmation is needed and not satisfied."""
    if dry_run or yes:
        return None
    if not sys.stdin.isatty():
        print("Non-interactive shell: re-run with --yes to install.")
        return 1
    if not _confirm(prompt):
        print("Aborted.")
        return 1
    return None


def _omnios_needs_root(root: Optional[str]) -> bool:
    """True when an OmniOS package change must run as root on the live system."""
    return str(root or "/").strip() in ("", "/") and os.geteuid() != 0


def _warn_commands_not_in_path(
    package_paths: Sequence[str] = (),
    installed_names: Sequence[str] = (),
    root: Optional[str] = "/",
) -> None:
    """Warn when a just-installed command directory is not in PATH."""
    root_text = str(root or "/").strip() or "/"
    if root_text != "/":
        return
    from . import omnios, sonamefix

    files: List[str] = []
    for pkg in package_paths:
        text = str(pkg or "")
        if not text or not os.path.isfile(text):
            continue
        try:
            files.extend(rel for rel, _is_bin in sonamefix.package_members(text))
        except Exception:
            continue
    if installed_names:
        from pathlib import Path as _P

        db = omnios.load_db(_P("/"))
        for name in installed_names:
            entry = db.get(name)
            if isinstance(entry, dict):
                files.extend(entry.get("files") or [])
    path_dirs = {
        os.path.normpath(p)
        for p in os.environ.get("PATH", "").split(":")
        if p
    }
    if not path_dirs:
        return
    warned: set = set()
    for rel in files:
        text = str(rel or "")
        if text.startswith("./"):
            text = text[2:]
        text = text.lstrip("/")
        if not text.startswith(sonamefix._BIN_PREFIXES):
            continue
        full = "/" + text
        if not os.path.isfile(full) or not os.access(full, os.X_OK):
            continue
        directory = os.path.dirname(full)
        if directory in path_dirs or directory in warned:
            continue
        warned.add(directory)
        print(
            f"[omni] Warning: {directory} is not in PATH; run commands "
            "there by full path or add the directory to PATH.",
            file=sys.stderr,
        )


def _verify_installed_libraries(
    package_paths: Sequence[str] = (),
    *,
    installed_names: Sequence[str] = (),
    root: Optional[str] = "/",
    package_format: str = "omnios",
    install_fn: Optional[Any] = None,
) -> None:
    """Soft launch newly installed binaries and auto-fix missing libraries."""
    if os.environ.get("OMNI_SKIP_LAUNCH_CHECK"):
        return
    from . import sonamefix

    root_path = root or "/"

    def default_install(paths: List[str]) -> int:
        rc = 0
        for path in paths:
            rc = _omnios_install_local_command(path, root=root_path, force=False)
            if rc != 0:
                break
        return rc

    install = install_fn or default_install
    try:
        _warn_commands_not_in_path(package_paths, installed_names, root_path)
    except Exception:
        pass
    try:
        seen: set = set()
        for pkg in package_paths:
            text = str(pkg or "")
            if not text or text in seen or not os.path.isfile(text):
                continue
            seen.add(text)
            sonamefix.verify_and_repair_package(
                text,
                root=root_path,
                install_fn=install,
                package_format=package_format,
            )
        if installed_names:
            from pathlib import Path as _P
            from . import omnios

            db = omnios.load_db(_P(root_path))
            files: List[str] = []
            for name in installed_names:
                entry = db.get(name)
                if isinstance(entry, dict):
                    files.extend(entry.get("files") or [])
            if files:
                sonamefix.verify_and_repair_package(
                    None,
                    files=files,
                    root=root_path,
                    install_fn=install,
                    package_format=package_format,
                )
    except Exception as e:
        print(
            f"[omni] Warning: post-install library check failed: {e}",
            file=sys.stderr,
        )


_OMNIOS_PRIVILEGED_CODE = r'''
import json, os, sys, tarfile
from pathlib import Path
sys.path.insert(0, sys.argv[3])
payload = json.loads(sys.argv[1])
for env_key, env_val in (payload.get("strict_env") or {}).items():
    if env_key in ("OMNI_REQUIRE_SIGNATURE", "OMNI_REQUIRE_SHA256"):
        os.environ[env_key] = str(env_val)
from omni import omnios
action = sys.argv[2]
root = Path(payload.get("root") or "/")
rc = 0
try:
    if action == "packages":
        rc = omnios.install_packages(
            payload["names"], root=root,
            dry_run=payload.get("dry_run", False),
            force=payload.get("force", False),
            expected_versions=payload.get("expected_versions"),
            expected_hashes=payload.get("expected_hashes"),
            allow_replace=payload.get("allow_replace", False),
            allow_base=payload.get("allow_base", False),
        )
    elif action == "local":
        rc = omnios.install_local_package(
            Path(payload["path"]), root=root,
            dry_run=payload.get("dry_run", False),
            force=payload.get("force", False),
            allow_replace=payload.get("allow_replace", False),
            allow_base=payload.get("allow_base", False),
        )
    elif action == "locals":
        rc = omnios.install_local_packages(
            [Path(p) for p in payload["paths"]], root=root,
            dry_run=payload.get("dry_run", False),
            force=payload.get("force", False),
            allow_missing_deps=payload.get("allow_missing_deps", False),
            allow_replace=payload.get("allow_replace", False),
            allow_base=payload.get("allow_base", False),
        )
    elif action == "remove":
        rc = omnios.remove_packages(
            payload["names"], root=root,
            dry_run=payload.get("dry_run", False),
            force=payload.get("force", False),
        )
    elif action == "upgrade_key":
        from omni import upgrade
        dest = upgrade.install_trusted_key(root, Path(payload["path"]))
        print(f"Installed trusted signing key: {dest}")
    elif action == "upgrade_adopt":
        from omni import upgrade
        state = upgrade.adopt_current_generation(root)
        print(
            f"Adopted current OmniOS system as generation {state['generation']} "
            f"(kernel: {state.get('kernel') or 'unknown'})."
        )
    elif action == "upgrade_rollback":
        from omni import upgrade
        state = upgrade.rollback_generation(root)
        print(f"Rolled back to generation {state.get('generation')}.")
    elif action == "upgrade_apply":
        from omni import upgrade
        _raw, manifest, digest = upgrade._fetch_verified_manifest(root, payload["repo_url"])
        if digest != payload["manifest_sha256"]:
            raise ValueError("omni: manifest changed since the plan; re-run omni upgrade")
        plan = upgrade.plan_upgrade(
            root, manifest, manifest_sha256=digest,
            repo_url=payload["repo_url"], force=payload.get("force", False),
        )
        state = upgrade.execute_upgrade(
            root, plan, manifest, force=payload.get("force", False),
            manifest_bytes=_raw,
        )
        print(f"Upgraded to OmniOS generation {state['generation']} ({state['omnios_commit']}).")
        if plan.reboot_reasons:
            print("Reboot recommended: " + ", ".join(plan.reboot_reasons))
    elif action == "repo_add":
        entry, added = omnios.add_repo(root, payload["target"])
        print(f"Added repo: {entry}" if added else f"Repo already configured: {entry}")
        if not entry.lower().startswith("https://") and not (root / entry.lstrip("/")).is_dir():
            print(f"omni: warning: {entry} is not a directory on this host", file=sys.stderr)
    elif action == "repo_remove":
        if not omnios.remove_repo(root, payload["target"]):
            raise ValueError(f"Repo not found in {root / omnios.REPOS_CONF}: {payload['target']}")
        print(f"Removed repo: {payload['target']}")
    else:
        raise SystemExit(2)
except (ValueError, RuntimeError, OSError, KeyError, tarfile.TarError) as e:
    msg = str(e)
    print(msg if msg.startswith("omni:") else f"omni: {msg}", file=sys.stderr)
    rc = 1
try:
    omnios.flush_pkginfo_cache()
except Exception as e:
    print(f"omni: warning: could not save pkginfo cache: {e}", file=sys.stderr)
raise SystemExit(rc)
'''


def _run_omnios_privileged(action: str, payload: dict[str, Any]) -> int:
    """Run an OmniOS system action under sudo on the real root."""
    if shutil.which("sudo") is None:
        print("Root privileges or sudo are needed to change the OmniOS system.")
        return 1
    package_parent = _require_root_helper_path()
    if package_parent is None:
        return 1
    # Forward strict verification flags across sudo (which strips env vars).
    # Never forward OMNI_ALLOW_UNSIGNED_REPOS or user-writable pkginfo cache paths.
    strict_env = {
        key: os.environ[key]
        for key in ("OMNI_REQUIRE_SIGNATURE", "OMNI_REQUIRE_SHA256")
        if key in os.environ
    }
    if strict_env:
        payload = {**payload, "strict_env": strict_env}
    proc = subprocess.run(
        [
            "sudo",
            sys.executable,
            "-c",
            _OMNIOS_PRIVILEGED_CODE,
            json.dumps(payload),
            action,
            package_parent,
        ]
    )
    return proc.returncode


def _omnios_install_command(
    names: List[str], *, root: Optional[str] = "/", dry_run: bool = False,
    force: bool = False, expected_versions: Optional[dict[str, str]] = None,
    expected_hashes: Optional[dict[str, str]] = None, allow_replace: bool = False,
    allow_base: bool = False,
) -> int:
    """Install OmniOS repo packages, using sudo when the live root needs it."""
    if not dry_run and _omnios_needs_root(root):
        payload: dict[str, Any] = {
            "names": list(names), "root": root or "/",
            "dry_run": dry_run, "force": force,
            "allow_replace": allow_replace, "allow_base": allow_base,
        }
        if expected_versions:
            payload["expected_versions"] = dict(expected_versions)
        if expected_hashes:
            payload["expected_hashes"] = dict(expected_hashes)
        rc = _run_omnios_privileged("packages", payload)
    else:
        from pathlib import Path as _P
        from . import omnios

        try:
            rc = omnios.install_packages(
                list(names), root=_P(root or "/"), dry_run=dry_run, force=force,
                expected_versions=expected_versions,
                expected_hashes=expected_hashes,
                allow_replace=allow_replace, allow_base=allow_base,
            )
        except (ValueError, RuntimeError, OSError) as e:
            print(str(e))
            rc = 1
    if rc == 0 and not dry_run:
        _verify_installed_libraries(installed_names=list(names), root=root)
    return rc


def _omnios_install_local_command(
    pkg_path: str, *, root: Optional[str] = "/", dry_run: bool = False, force: bool = False,
    allow_base: bool = False,
) -> int:
    """Install one .omni file, using sudo when the live root needs it."""
    if not dry_run and _omnios_needs_root(root):
        rc = _run_omnios_privileged(
            "local",
            {"path": str(pkg_path), "root": root or "/", "dry_run": dry_run,
             "force": force, "allow_base": allow_base},
        )
    else:
        from pathlib import Path as _P
        from . import omnios

        try:
            rc = omnios.install_local_package(
                _P(pkg_path), root=_P(root or "/"), dry_run=dry_run, force=force,
                allow_base=allow_base,
            )
        except (ValueError, RuntimeError, OSError) as e:
            print(str(e))
            rc = 1
    if rc == 0 and not dry_run:
        _verify_installed_libraries(package_paths=[str(pkg_path)], root=root)
    return rc


def _omnios_install_local_files_command(
    pkg_paths: List[str], *, root: Optional[str] = "/", dry_run: bool = False,
    force: bool = False, allow_missing_deps: bool = False,
    allow_base: bool = False,
) -> int:
    """Install several .omni files in order, using sudo when the live root needs it."""
    paths = [str(p) for p in pkg_paths]
    if not dry_run and _omnios_needs_root(root):
        rc = _run_omnios_privileged(
            "locals",
            {
                "paths": paths, "root": root or "/", "dry_run": dry_run,
                "force": force, "allow_missing_deps": allow_missing_deps,
                "allow_base": allow_base,
            },
        )
    else:
        from pathlib import Path as _P
        from . import omnios

        try:
            rc = omnios.install_local_packages(
                [_P(p) for p in paths], root=_P(root or "/"), dry_run=dry_run,
                force=force, allow_missing_deps=allow_missing_deps,
                allow_base=allow_base,
            )
        except (ValueError, RuntimeError, OSError) as e:
            print(str(e))
            rc = 1
    if rc == 0 and not dry_run:
        _verify_installed_libraries(package_paths=paths, root=root)
    return rc


def _omnios_remove_command(
    names: List[str], *, root: Optional[str] = "/", dry_run: bool = False,
    force: bool = False,
) -> int:
    """Remove OmniOS repo packages, using sudo when the live root needs it."""
    if not dry_run and _omnios_needs_root(root):
        return _run_omnios_privileged(
            "remove",
            {
                "names": list(names), "root": root or "/",
                "dry_run": dry_run, "force": force,
            },
        )
    from pathlib import Path as _P
    from . import omnios

    try:
        return omnios.remove_packages(
            list(names), root=_P(root or "/"), dry_run=dry_run, force=force
        )
    except (ValueError, RuntimeError, OSError) as e:
        print(str(e))
        return 1


def _omnios_install_target_allowed(root: Optional[str]) -> bool:
    """Allow `.omni` installs only on OmniOS or into an explicit --root."""
    if _is_omnios_host():
        return True
    root_text = (root or "/").strip() or "/"
    if root_text == "/":
        print(
            "Refusing to install an OmniOS .omni package on a non-OmniOS host; "
            "run on OmniOS or pass --root <dir> for an OmniOS target root."
        )
        return False
    return True


def _install_omnios_package_file(
    src: str,
    *,
    root: Optional[str] = "/",
    dry_run: bool = False,
    force: bool = False,
    yes: bool = False,
    allow_base: bool = False,
) -> int:
    """Install a local (or https) OmniOS `.omni` file with the OmniOS DB."""
    if not _omnios_install_target_allowed(root):
        return 1
    rc = _confirm_omnios_install(yes=yes, dry_run=dry_run)
    if rc is not None:
        return rc
    pkg_path = src
    if src.startswith(("http://", "https://")):
        if src.lower().startswith("http://"):
            print("Refusing insecure http:// URL; use https://")
            return 1
        from .convert import _download_file

        try:
            dl_dir = tempfile.mkdtemp(prefix="omni-omnios-dl-")
            print(
                "[omni] Warning: installing a .omni package directly from a URL. "
                "There is no repo index SHA256 for arbitrary URLs, so integrity "
                "relies on TLS only. Prefer installing from a signed OmniOS repo.",
                file=sys.stderr,
            )
            pkg_path = _download_file(src, dl_dir)  # TLS-verified; warns if no digest
        except Exception as e:
            print(f"Download failed: {e}")
            return 1
    if not dry_run:
        from pathlib import Path as _P

        dep_cache = os.path.expanduser("~/.cache/omnipkg/omnios-deps")
        try:
            os.makedirs(dep_cache, exist_ok=True)
        except OSError as e:
            print(f"[omni] Warning: cannot prepare dependency cache: {e}", file=sys.stderr)
        dep_pkgs: List[str] = []
        missing_deps: List[str] = []
        try:
            dep_pkgs, missing_deps = _prepare_omnios_converted_deps(
                str(pkg_path), out_dir=dep_cache, root=_P(root or "/")
            )
        except Exception as e:
            print(
                f"[omni] Warning: could not convert missing dependencies: {e}",
                file=sys.stderr,
            )
        for dep in missing_deps:
            print(
                f"[omni] Warning: dependency not available in OmniOS repos or "
                f"other distro repos: {dep}",
                file=sys.stderr,
            )
        if dep_pkgs or missing_deps:
            return _omnios_install_local_files_command(
                dep_pkgs + [str(pkg_path)],
                root=root or "/",
                dry_run=False,
                force=force,
                allow_missing_deps=bool(missing_deps),
                allow_base=allow_base,
            )
    return _omnios_install_local_command(
        str(pkg_path), root=root or "/", dry_run=dry_run, force=force,
        allow_base=allow_base,
    )


def _cached_omnios_dependency(name: str, out_dir: str, root: object = "/") -> Optional[str]:
    """Return an already converted dependency .omni from the cache dir."""
    from pathlib import Path as _P
    from . import omnios

    cache = _P(out_dir)
    if not cache.is_dir():
        return None
    # Converted deps are stamped convertedby=<converter version>. Entries missing/
    # older predate converter fixes (e.g. sgml-base .INSTALL mkdir); re-convert them.
    current_ver = str(__version__ or "")
    have = omnios._target_arch(_P(str(root or "/")))
    best: Optional[str] = None
    best_ver = ""
    for pkg in sorted(cache.glob("*.omni")):
        info = omnios.read_pkginfo(pkg)
        if not info or omnios._dep_base(info.get("pkgname")) != name:
            continue
        if have and not omnios._arch_matches(info.get("arch"), have):
            continue
        stamp = str(info.get("convertedby") or "").strip()
        if current_ver and (not stamp or omnios._ver_key(stamp) < omnios._ver_key(current_ver)):
            continue
        ver = str(info.get("pkgver") or "")
        if best is None or omnios._ver_key(ver) > omnios._ver_key(best_ver):
            best = str(pkg)
            best_ver = ver
    return best


def _fetch_foreign_package_for_omnios(name: str, dl_dir: str) -> Optional[str]:
    """Download a package by name from another distro's repo for conversion."""
    from .convert import (
        fetch_arch_package_by_name,
        fetch_debian_package_by_name,
        fetch_fedora_package_by_name,
        fetch_xbps_package_by_name,
    )

    os.makedirs(dl_dir, exist_ok=True)
    for fetcher in (
        fetch_arch_package_by_name,
        fetch_debian_package_by_name,
        fetch_fedora_package_by_name,
        fetch_xbps_package_by_name,
    ):
        try:
            fetched = fetcher(name, out_dir=dl_dir)
        except Exception:
            fetched = None
        if fetched:
            return str(fetched[0])
    return None


def _prepare_omnios_converted_deps(
    pkg_path: str,
    *,
    out_dir: str,
    root: "object",
    seen: Optional[set] = None,
    depth: int = 0,
    available: Optional[set] = None,
) -> Tuple[List[str], List[str]]:
    """Convert missing dependencies of a converted .omni package to .omni files."""
    from pathlib import Path as _P
    from . import omnios
    from .convert import convert_to_omnios

    if depth > 12:
        return [], []
    if seen is None:
        seen = set()
    if available is None:
        available = omnios.available_package_names(root)
    info = omnios.read_pkginfo(_P(pkg_path))
    own = str((info or {}).get("pkgname") or "")
    if own and own not in seen:
        seen.add(own)
    deps: List[str] = []
    for raw in (info or {}).get("depends") or []:
        base = omnios._dep_base(raw)
        if base and base not in deps:
            deps.append(base)
    local_pkgs: List[str] = []
    missing: List[str] = []
    for dep in deps:
        if dep in seen:
            continue
        seen.add(dep)
        if dep in available:
            continue
        if dep in omnios.BASE_PACKAGES:
            # Part of the OmniOS base system; never convert it from another
            # distro (Arch "filesystem" would replace /usr/lib64 with a link).
            continue
        cached_pkg = _cached_omnios_dependency(dep, out_dir, root)
        if cached_pkg:
            converted = cached_pkg
        else:
            try:
                _stale_names = {str((omnios.read_pkginfo(_f) or {}).get("pkgname") or "") for _f in _P(out_dir).glob("*.omni")}
            except Exception:
                _stale_names = set()
            if dep in _stale_names:
                print(f"omni: cached conversion for {dep} predates OmniPM {__version__}; re-converting")
            dl_dir = os.path.expanduser("~/.cache/omnipkg/omnios-deps")
            source = _fetch_foreign_package_for_omnios(dep, dl_dir)
            if not source:
                missing.append(dep)
                continue
            res = convert_to_omnios(source, out_dir=out_dir)
            if not res.ok or not res.target_package:
                missing.append(dep)
                continue
            converted = str(res.target_package)
            print(
                f"omni: converted missing dependency {dep}: "
                f"{os.path.basename(converted)}"
            )
        sub_pkgs, sub_missing = _prepare_omnios_converted_deps(
            converted, out_dir=out_dir, root=root, seen=seen,
            depth=depth + 1, available=available,
        )
        local_pkgs.extend(sub_pkgs)
        local_pkgs.append(converted)
        missing.extend(sub_missing)
    return local_pkgs, missing


def _convert_to_omnios_and_maybe_install(
    src: str,
    *,
    out_dir: Optional[str],
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    force: bool = False,
    root: Optional[str] = "/",
    allow_base: bool = False,
) -> int:
    """Convert a foreign package to OmniOS `.omni` format and optionally install it."""
    from .convert import convert_to_omnios

    will_install = bool(install and not dry_run and not json_out)
    if will_install and not _omnios_install_target_allowed(root):
        return 1
    out = convert_to_omnios(src, out_dir=out_dir)
    payload = {
        "mode": "converted-omnios",
        "source_kind": out.source_kind,
        "source": src,
        "ok": out.ok,
        "error": out.error,
        "package_file": out.target_package,
        "pkgname": out.pkgname,
        "pkgver": out.pkgver,
        "arch": out.arch,
        "depends": out.depends,
        "optdepends": out.optdepends,
        "provides": out.provides,
        "notes": out.notes,
        "installed": False,
    }
    payload.update(_convert_payload_extra(out))
    if not out.ok:
        if json_out:
            _emit_json(payload)
        else:
            print(f"Convert failed: {out.error}")
        return 1
    if not install or json_out or dry_run:
        if json_out:
            _emit_json(payload)
            return 0
        print(f"Converted package: {out.target_package}")
        for n in out.notes:
            print(f"- {n}")
        if install:
            print("Dry run: converted package was not installed.")
        return 0
    print(f"Converted package: {out.target_package}")
    for n in out.notes:
        print(f"- {n}")
    if not _scan_gate(
        out.pkgname or src, _convert_scan_input(out), yes=yes
    ):
        return 1
    if not yes:
        if not sys.stdin.isatty():
            print("Non-interactive shell: re-run with --yes to install.")
            return 1
        if not _confirm("Install OmniOS package? [y/N] "):
            print("Aborted.")
            return 1
    from pathlib import Path as _P

    dep_out = out_dir or os.path.dirname(str(out.target_package)) or "/tmp"
    try:
        dep_pkgs, missing_deps = _prepare_omnios_converted_deps(
            str(out.target_package), out_dir=dep_out, root=_P(root or "/")
        )
    except Exception as e:
        print(
            f"[omni] Warning: could not convert missing dependencies: {e}",
            file=sys.stderr,
        )
        dep_pkgs, missing_deps = [], []
    for dep in missing_deps:
        print(
            f"[omni] Warning: dependency not available in OmniOS repos or "
            f"other distro repos: {dep}",
            file=sys.stderr,
        )
    rc = _omnios_install_local_files_command(
        dep_pkgs + [str(out.target_package)], root=root or "/", force=force,
        allow_missing_deps=bool(missing_deps), allow_base=allow_base,
    )
    if rc == 0:
        payload["installed"] = True
    return rc


def _convert_to_omni_and_maybe_install(
    src: str,
    *,
    out_dir: Optional[str],
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    force: bool = False,
) -> int:
    """Convert a foreign package to the Omni-native format and optionally install it."""
    from .convert import convert_to_omni

    out = convert_to_omni(src, out_dir=out_dir)
    payload = {
        "mode": "converted-omni",
        "source_kind": out.source_kind,
        "source": src,
        "ok": out.ok,
        "error": out.error,
        "package_file": out.target_package,
        "pkgname": out.pkgname,
        "pkgver": out.pkgver,
        "arch": out.arch,
        "depends": out.depends,
        "optdepends": out.optdepends,
        "provides": out.provides,
        "notes": out.notes,
        "installed": False,
    }
    payload.update(_convert_payload_extra(out))
    if not out.ok:
        if json_out:
            _emit_json(payload)
        else:
            print(f"Convert failed: {out.error}")
        return 1
    if not install or json_out or dry_run:
        if json_out:
            _emit_json(payload)
            return 0
        print(f"Converted package: {out.target_package}")
        for n in out.notes:
            print(f"- {n}")
        if install:
            print("Dry run: converted package was not installed.")
        return 0
    print(f"Converted package: {out.target_package}")
    for n in out.notes:
        print(f"- {n}")
    if not _scan_gate(
        out.pkgname or src, _convert_scan_input(out), yes=yes
    ):
        return 1
    if not yes:
        if not sys.stdin.isatty():
            print("Non-interactive shell: re-run with --yes to install.")
            return 1
        if not _confirm("Install Omni-native package? [y/N] "):
            print("Aborted.")
            return 1
    rc = _install_omni_native(out.target_package, force=force)
    if rc == 0:
        payload["installed"] = True
    if json_out:
        _emit_json(payload)
    return rc


def _convert_and_maybe_install(
    src: str,
    *,
    out_dir: Optional[str],
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    record_source: Optional[str] = None,
    debian_name: Optional[str] = None,
    debian_url: Optional[str] = None,
    fedora_name: Optional[str] = None,
    fedora_url: Optional[str] = None,
    fedora_release: Optional[str] = None,
    xbps_name: Optional[str] = None,
    xbps_url: Optional[str] = None,
    force: bool = False,
) -> int:
    from .convert import (
        convert_deb_to_arch_package,
        convert_rpm_to_arch_package,
        convert_xbps_to_arch_package,
    )

    if install and not json_out and not dry_run and _omni_native_host():
        return _convert_to_omni_and_maybe_install(
            src, out_dir=out_dir, install=True, yes=yes, force=force
        )

    if _is_xbps_input(src):
        converter = convert_xbps_to_arch_package
    elif _is_rpm_input(src):
        converter = convert_rpm_to_arch_package
    else:
        converter = convert_deb_to_arch_package
    out = converter(src, out_dir=out_dir)
    payload = {
        "mode": f"converted-{out.source_kind}-arch",
        "source_kind": out.source_kind,
        "source": src,
        "ok": out.ok,
        "error": out.error,
        "package_file": out.target_package,
        "pkgname": out.pkgname,
        "pkgver": out.pkgver,
        "arch": out.arch,
        "depends": out.depends,
        "optdepends": out.optdepends,
        "provides": out.provides,
        "scripts": out.scripts,
        "notes": out.notes,
        "installed": False,
    }
    payload.update(_convert_payload_extra(out))
    if not out.ok:
        if json_out:
            _emit_json(payload)
        else:
            print(f"Convert failed: {out.error}")
        return 1

    if not install or json_out or dry_run:
        if json_out:
            _emit_json(payload)
            return 0
        print(f"Converted package: {out.target_package}")
        for n in out.notes:
            print(f"- {n}")
        if install:
            print("Dry run: converted package was not installed.")
        return 0

    if shutil.which("pacman") is None:
        print("pacman not found; cannot install converted Arch package on this host.")
        return 1
    print(f"Converted package: {out.target_package}")
    for n in out.notes:
        print(f"- {n}")
    cmd = ["sudo", "pacman", "-U"] + (["--noconfirm"] if yes else []) + [out.target_package]
    print()
    print("Install command:", shlex.join(cmd))
    if not _scan_gate(
        out.pkgname or src, _convert_scan_input(out), yes=yes
    ):
        return 1
    if not yes:
        if not sys.stdin.isatty():
            print("Non-interactive shell: re-run with --yes to install.")
            return 1
        if not _confirm("Install converted package? [y/N] "):
            print("Aborted.")
            return 1
    p = subprocess.run(cmd, timeout=3600)
    if p.returncode != 0:
        return p.returncode
    try:
        from .bridge import record_converted_install

        record_converted_install(
            out.pkgname or "",
            out.pkgver,
            record_source or src,
            out.target_package,
            _pacman_file_list(out.pkgname or ""),
            debian_name=debian_name,
            debian_url=debian_url,
            source_kind=out.source_kind,
            fedora_name=fedora_name,
            fedora_url=fedora_url,
            fedora_release=fedora_release,
            xbps_name=xbps_name,
            xbps_url=xbps_url,
        )
        print("Recorded converted install for `omni remove`.")
    except Exception as e:
        print(
            f"[omni] Warning: installed package was not recorded for `omni remove`: {e}",
            file=sys.stderr,
        )
    return 0


def _fetch_and_convert_deb(
    name: str,
    *,
    out_dir: Optional[str],
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    auto: bool = False,
    target: str = "arch",
    force: bool = False,
    root: str = "/",
    allow_base: bool = False,
) -> Optional[int]:
    """Fetch a Debian package by name, convert it, and optionally install it.

    Returns None only in auto mode when no Debian package was found (caller
    may fall through to the source-build fallback).
    """
    from .convert import fetch_debian_package_by_name

    dl_dir = out_dir or (
        os.path.expanduser("~/.cache/omnipkg/deb-downloads") if auto else os.getcwd()
    )
    os.makedirs(dl_dir, exist_ok=True)
    if not json_out:
        print(f"[omni] Looking up Debian package: {name}")
    fetched = fetch_debian_package_by_name(name, out_dir=dl_dir)
    if not fetched:
        msg = f"Debian package not found: {name}"
        if json_out:
            _emit_json(
                {
                    "mode": "converted-deb-arch",
                    "source": name,
                    "ok": False,
                    "error": msg,
                    "installed": False,
                }
            )
            return 1
        print(msg)
        return None if auto else 1
    deb_path, deb_url, used_name = fetched
    if not json_out:
        print(f"[omni] Found Debian package {used_name}: {deb_url}")
    if target == "omnios":
        return _convert_to_omnios_and_maybe_install(
            deb_path,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
            root=root,
            allow_base=allow_base,
        )
    if target == "omni":
        return _convert_to_omni_and_maybe_install(
            deb_path,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
        )
    return _convert_and_maybe_install(
        deb_path,
        out_dir=out_dir,
        install=install,
        yes=yes,
        dry_run=dry_run,
        json_out=json_out,
        record_source=deb_url,
        debian_name=used_name,
        debian_url=deb_url,
        force=force,
    )


def _fetch_and_convert_rpm(
    name: str,
    *,
    out_dir: Optional[str],
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    auto: bool = False,
    target: str = "arch",
    force: bool = False,
    root: str = "/",
    allow_base: bool = False,
) -> Optional[int]:
    """Fetch a Fedora RPM by name, convert it, and optionally install it.

    Returns None only in auto mode when no Fedora package was found.
    """
    from .convert import fetch_fedora_package_by_name

    dl_dir = out_dir or (
        os.path.expanduser("~/.cache/omnipkg/rpm-downloads") if auto else os.getcwd()
    )
    os.makedirs(dl_dir, exist_ok=True)
    if not json_out:
        print(f"[omni] Looking up Fedora package: {name}")
    fetched = fetch_fedora_package_by_name(name, out_dir=dl_dir)
    if not fetched:
        msg = f"Fedora package not found: {name}"
        if json_out:
            _emit_json(
                {
                    "mode": "converted-rpm-arch",
                    "source_kind": "rpm",
                    "source": name,
                    "ok": False,
                    "error": msg,
                    "installed": False,
                }
            )
            return 1
        print(msg)
        return None if auto else 1
    rpm_path, rpm_url, used_name, fedora_release = fetched
    if not json_out:
        print(f"[omni] Found Fedora package {used_name} (Fedora {fedora_release}): {rpm_url}")
    if target == "omnios":
        return _convert_to_omnios_and_maybe_install(
            rpm_path,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
            root=root,
            allow_base=allow_base,
        )
    if target == "omni":
        return _convert_to_omni_and_maybe_install(
            rpm_path,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
        )
    return _convert_and_maybe_install(
        rpm_path,
        out_dir=out_dir,
        install=install,
        yes=yes,
        dry_run=dry_run,
        json_out=json_out,
        record_source=rpm_url,
        fedora_name=used_name,
        fedora_url=rpm_url,
        fedora_release=fedora_release,
        force=force,
    )


def _fetch_and_convert_xbps(
    name: str,
    *,
    out_dir: Optional[str],
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    auto: bool = False,
    target: str = "arch",
    force: bool = False,
    root: str = "/",
    allow_base: bool = False,
) -> Optional[int]:
    """Fetch a Void package by name, convert it to Arch, and optionally install it."""
    from .convert import fetch_xbps_package_by_name

    dl_dir = out_dir or (
        os.path.expanduser("~/.cache/omnipkg/xbps-downloads") if auto else os.getcwd()
    )
    os.makedirs(dl_dir, exist_ok=True)
    if not json_out:
        print(f"[omni] Looking up Void package: {name}")
    fetched = fetch_xbps_package_by_name(name, out_dir=dl_dir)
    if not fetched:
        msg = f"Void package not found: {name}"
        if json_out:
            _emit_json(
                {
                    "mode": "converted-xbps-arch",
                    "source_kind": "xbps",
                    "source": name,
                    "ok": False,
                    "error": msg,
                    "installed": False,
                }
            )
            return 1
        print(msg)
        return None if auto else 1
    xbps_path, xbps_url, used_name = fetched
    if not json_out:
        print(f"[omni] Found Void package {used_name}: {xbps_url}")
    if target == "omnios":
        return _convert_to_omnios_and_maybe_install(
            xbps_path,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
            root=root,
            allow_base=allow_base,
        )
    if target == "omni":
        return _convert_to_omni_and_maybe_install(
            xbps_path,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
        )
    return _convert_and_maybe_install(
        xbps_path,
        out_dir=out_dir,
        install=install,
        yes=yes,
        dry_run=dry_run,
        json_out=json_out,
        record_source=xbps_url,
        xbps_name=used_name,
        xbps_url=xbps_url,
        force=force,
    )


def _converted_install_command(target: str, package_path: str, yes: bool = True) -> Tuple[str, List[str]]:
    """Pick an installer that also pulls the package's dependencies.

    Block 7: `yes` controls the unattended flag. Callers that have not
    confirmed must pass yes=False so no prompt is silently bypassed
    (converted installs used to bake -y/--noconfirm regardless).
    """
    y = ["-y"] if yes else []
    if target == "deb":
        for tool in ("apt-get", "apt"):
            if shutil.which(tool):
                return tool, [tool, "install", *y, package_path]
        return "dpkg", ["dpkg", "-i", package_path]
    if target == "rpm":
        for tool in ("dnf", "yum"):
            if shutil.which(tool):
                return tool, [tool, "install", *y, package_path]
        print(
            "[omni] Warning: dnf/yum not found; falling back to "
            "`rpm -i --nosignature` (package signature will NOT be checked).",
            file=sys.stderr,
        )
        return "rpm", ["rpm", "-i", "--nosignature", package_path]
    if target == "xbps":
        return "xbps-install", ["xbps-install", *(["-y"] if yes else []), package_path]
    return "dpkg", ["dpkg", "-i", package_path]


def _convert_arch_input(
    src: str,
    *,
    out_dir: Optional[str],
    target: str,
    install: bool,
    yes: bool,
    dry_run: bool = False,
    json_out: bool = False,
    arch_name: Optional[str] = None,
    arch_url: Optional[str] = None,
    record_source: Optional[str] = None,
    force: bool = False,
    root: str = "/",
    allow_base: bool = False,
) -> int:
    """Convert an Arch package file to .deb/.rpm/.xbps/omni/omnios format."""
    from .convert import (
        convert_arch_to_deb_package,
        convert_arch_to_rpm_package,
        convert_arch_to_xbps_package,
    )

    if target == "omnios":
        return _convert_to_omnios_and_maybe_install(
            src,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
            root=root,
            allow_base=allow_base,
        )
    if target == "omni":
        return _convert_to_omni_and_maybe_install(
            src,
            out_dir=out_dir,
            install=install,
            yes=yes,
            dry_run=dry_run,
            json_out=json_out,
            force=force,
        )
    if install and not json_out and not dry_run and _omni_native_host():
        return _convert_to_omni_and_maybe_install(
            src, out_dir=out_dir, install=True, yes=yes, force=force
        )

    if target == "rpm":
        converter = convert_arch_to_rpm_package
    elif target == "xbps":
        converter = convert_arch_to_xbps_package
    else:
        converter = convert_arch_to_deb_package
    out = converter(src, out_dir=out_dir)
    payload = {
        "mode": f"converted-{out.source_kind}-{target}",
        "source_kind": out.source_kind,
        "source": src,
        "ok": out.ok,
        "error": out.error,
        "package_file": out.target_package,
        "pkgname": out.pkgname,
        "pkgver": out.pkgver,
        "arch": out.arch,
        "depends": out.depends,
        "optdepends": out.optdepends,
        "provides": out.provides,
        "notes": out.notes,
        "installed": False,
    }
    payload.update(_convert_payload_extra(out))
    if not out.ok:
        if json_out:
            _emit_json(payload)
        else:
            print(f"Convert failed: {out.error}")
        return 1
    if json_out:
        _emit_json(payload)
        return 0
    print(f"Converted package: {out.target_package}")
    for n in out.notes:
        print(f"- {n}")
    if not install:
        return 0
    if dry_run:
        print("Dry run: converted package was not installed.")
        return 0
    tool, install_cmd = _converted_install_command(target, out.target_package, yes=yes)
    if shutil.which(tool) is None:
        print(
            f"Note: {tool} not found on this host; install the converted package "
            f"on the target system with `{shlex.join(install_cmd)}`."
        )
        return 0
    cmd = (["sudo"] if shutil.which("sudo") else []) + install_cmd
    print()
    print("Install command:", shlex.join(cmd))
    if not _scan_gate(
        out.pkgname or src, _convert_scan_input(out), yes=yes
    ):
        return 1
    if not yes:
        if not sys.stdin.isatty():
            print("Non-interactive shell: re-run with --yes to install.")
            return 1
        if not _confirm("Install converted package? [y/N] "):
            print("Aborted.")
            return 1
    rc = subprocess.run(cmd, timeout=3600).returncode
    if rc == 0:
        try:
            from .bridge import record_converted_install

            record_converted_install(
                out.pkgname or "",
                out.pkgver,
                record_source or arch_url or src,
                out.target_package,
                [],
                source_kind="arch",
                target=target,
                package_name=out.pkgname,
                arch_name=arch_name,
                arch_url=arch_url,
            )
            print("Recorded converted install for `omni remove`.")
        except Exception as e:
            print(
                f"[omni] Warning: installed package was not recorded for `omni remove`: {e}",
                file=sys.stderr,
            )
    return rc


def cmd_convert(args: argparse.Namespace) -> int:
    src = args.file
    if not src:
        raise SystemExit("Usage: omni convert <file.deb|file.rpm|file.pkg.tar.zst|file.omni|https://...|--deb package-name|--rpm package-name>")
    omnios_host = _is_omnios_host()
    default_target = "omnios" if omnios_host else "arch"
    install_root = getattr(args, "root", None) or "/"
    if getattr(args, "deb", False):
        return (
            _fetch_and_convert_deb(
                src,
                out_dir=args.out,
                install=bool(args.install),
                yes=bool(args.yes),
                auto=False,
                target=getattr(args, "target", None) or default_target,
                force=bool(getattr(args, "force", False)),
                root=install_root,
            )
            or 0
        )
    if getattr(args, "rpm", False):
        return (
            _fetch_and_convert_rpm(
                src,
                out_dir=args.out,
                install=bool(args.install),
                yes=bool(args.yes),
                auto=False,
                target=getattr(args, "target", None) or default_target,
                force=bool(getattr(args, "force", False)),
                root=install_root,
            )
            or 0
        )
    if getattr(args, "xbps", False):
        return (
            _fetch_and_convert_xbps(
                src,
                out_dir=args.out,
                install=bool(args.install),
                yes=bool(args.yes),
                auto=False,
                target=getattr(args, "target", None) or default_target,
                force=bool(getattr(args, "force", False)),
                root=install_root,
            )
            or 0
        )
    if getattr(args, "arch", False):
        from .convert import fetch_arch_package_by_name

        dl_dir = args.out or os.getcwd()
        print(f"[omni] Looking up Arch package: {src}")
        fetched = fetch_arch_package_by_name(src, out_dir=dl_dir)
        if not fetched:
            print(f"Arch package not found: {src}")
            return 1
        arch_path, arch_url, _used = fetched
        print(f"[omni] Found Arch package: {arch_url}")
        arch_target = getattr(args, "target", None) or ("omnios" if omnios_host else "deb")
        if arch_target == "arch":
            print(f"Downloaded Arch package: {arch_path}")
            return 0
        return _convert_arch_input(
            arch_path,
            out_dir=args.out,
            target=arch_target,
            install=bool(args.install),
            yes=bool(getattr(args, "yes", False)),
            arch_name=src,
            arch_url=arch_url,
            record_source=arch_url,
            force=bool(getattr(args, "force", False)),
            root=install_root,
        )
    # File/URL input: dispatch by source kind and requested target format.
    # Defaults: Arch inputs -> deb, Deb/RPM inputs -> arch (or omnios on OmniOS).
    kind = None
    clean_src = src.split("?", 1)[0].split("#", 1)[0].strip().lower()
    if clean_src.endswith((".omni.tar.zst", ".omni.tar")):
        kind = "omni"
    elif clean_src.endswith(".omni"):
        kind = "omnios"
    elif _is_arch_input(src):
        kind = "arch"
    elif _is_xbps_input(src):
        kind = "xbps"
    elif _is_rpm_input(src):
        kind = "rpm"
    elif _is_deb_input(src):
        kind = "deb"
    if kind:
        requested_target = getattr(args, "target", None)
        if kind == "omni":
            if requested_target and requested_target != "omni":
                print(f"Convert failed: Converting Omni packages to {requested_target} is not supported.")
                return 1
            print("Source is already an Omni package; no conversion needed.")
            return 0
        if kind == "omnios":
            if requested_target and requested_target != "omnios":
                print(f"Convert failed: Converting OmniOS packages to {requested_target} is not supported.")
                return 1
            if args.install:
                if not getattr(args, "yes", False):
                    if not sys.stdin.isatty():
                        print("Non-interactive shell: re-run with --yes to install.")
                        return 1
                    if not _confirm("Install OmniOS package? [y/N] "):
                        print("Aborted.")
                        return 1
                return _install_omnios_package_file(
                    src,
                    root=install_root,
                    dry_run=False,
                    force=bool(getattr(args, "force", False)),
                    yes=True,
                    allow_base=bool(getattr(args, "allow_base", False)),
                )
            print("Source is already an OmniOS package; no conversion needed.")
            return 0
        target = requested_target or (
            "omnios" if omnios_host else ("deb" if kind == "arch" else "arch")
        )
        if target == kind:
            print(f"Source is already a {target} package; no conversion needed.")
            return 0
        if target == "omnios":
            return _convert_to_omnios_and_maybe_install(
                src,
                out_dir=args.out,
                install=bool(args.install),
                yes=bool(getattr(args, "yes", False)),
                force=bool(getattr(args, "force", False)),
                root=install_root,
                allow_base=bool(getattr(args, "allow_base", False)),
            )
        if target == "omni":
            return _convert_to_omni_and_maybe_install(
                src,
                out_dir=args.out,
                install=bool(args.install),
                yes=bool(getattr(args, "yes", False)),
                force=bool(getattr(args, "force", False)),
            )
        if bool(args.install) and _omni_native_host():
            return _convert_to_omni_and_maybe_install(
                src,
                out_dir=args.out,
                install=True,
                yes=bool(getattr(args, "yes", False)),
                force=bool(getattr(args, "force", False)),
            )
        if target == "arch":
            return _convert_and_maybe_install(
                src,
                out_dir=args.out,
                install=bool(args.install),
                yes=bool(args.yes),
                dry_run=False,
                json_out=False,
                force=bool(getattr(args, "force", False)),
            )
        if kind == "arch":
            return _convert_arch_input(
                src,
                out_dir=args.out,
                target=target,
                install=bool(args.install),
                yes=bool(getattr(args, "yes", False)),
                force=bool(getattr(args, "force", False)),
                root=install_root,
            )
        from .convert import convert_package

        out = convert_package(src, target, out_dir=args.out)
        if not out.ok:
            print(f"Convert failed: {out.error}")
            return 1
        print(f"Converted package: {out.target_package}")
        for n in out.notes:
            print(f"- {n}")
        if args.install:
            host_family = detect_system().distro_family
            target_family = {"deb": "debian", "rpm": "fedora", "xbps": "void"}.get(target)
            if target_family and host_family != target_family:
                print(
                    f"Target '{target_family}' is not this host ({host_family}); "
                    "install the converted package on the matching system."
                )
                return 1
            tool, install_cmd = _converted_install_command(
                target, out.target_package, yes=bool(getattr(args, "yes", False))
            )
            if shutil.which(tool) is None:
                print(
                    f"Note: {tool} not found on this host; install the converted package "
                    f"on the target system with `{shlex.join(install_cmd)}`."
                )
                return 0
            cmd = (["sudo"] if shutil.which("sudo") else []) + install_cmd
            print()
            print("Install command:", shlex.join(cmd))
            if not _scan_gate(
                out.pkgname or src,
                _convert_scan_input(out),
                yes=bool(getattr(args, "yes", False)),
            ):
                return 1
            if not getattr(args, "yes", False):
                if not sys.stdin.isatty():
                    print("Non-interactive shell: re-run with --yes to install.")
                    return 1
                if not _confirm("Install converted package? [y/N] "):
                    print("Aborted.")
                    return 1
            rc = subprocess.run(cmd, timeout=3600).returncode
            if rc == 0:
                try:
                    from .bridge import record_converted_install

                    record_converted_install(
                        out.pkgname or "",
                        out.pkgver,
                        src,
                        out.target_package,
                        [],
                        source_kind=kind or "deb",
                        target=target,
                        package_name=out.pkgname,
                    )
                    print("Recorded converted install for `omni remove`.")
                except Exception as e:
                    print(
                        f"[omni] Warning: installed package was not recorded for `omni remove`: {e}",
                        file=sys.stderr,
                    )
            return rc
        return 0
    return _convert_and_maybe_install(
        src,
        out_dir=args.out,
        install=bool(args.install),
        yes=bool(args.yes),
        dry_run=False,
        json_out=False,
        force=bool(getattr(args, "force", False)),
    )


def _native_remove_argv(manager: str, name: str, yes: bool = False) -> List[str]:
    """Argv to remove a package via the host native manager (Block 7)."""
    if manager in ("apt", "apt-get"):
        return ["sudo", manager, "remove", *(["-y"] if yes else []), name]
    if manager == "pacman":
        return ["sudo", "pacman", "-R", *(["--noconfirm"] if yes else []), name]
    if manager in ("yay", "paru"):
        return [manager, "-R", *(["--noconfirm"] if yes else []), name]
    if manager in ("dnf", "yum"):
        return ["sudo", manager, "remove", *(["-y"] if yes else []), name]
    if manager == "xbps-remove":
        return ["sudo", "xbps-remove", "-y", name]
    if manager == "zypper":
        return ["sudo", "zypper", *(["--non-interactive"] if yes else []), "remove", name]
    return [manager, "remove", name]


def _remove_via_native_manager(name: str, *, yes: bool = False, dry_run: bool = False) -> Optional[int]:
    """Remove a natively-installed package. Returns None when the package
    is not installed via a host manager (caller falls through)."""
    if not name or name.startswith("-") or "/" in name:
        return None
    try:
        info = detect_system()
    except Exception:
        return None
    # Only when installed per the native DB (is_installed) - do not guess.
    for mgr in (info.primary_manager, *(info.package_managers or [])):
        if not mgr:
            continue
        try:
            installed = is_installed(name, mgr)
        except Exception:
            continue
        if not installed:
            continue
        argv = _native_remove_argv(mgr, name, yes=yes)
        print("Remove command:")
        print("  " + shlex.join(argv))
        if dry_run:
            print(f"Dry run: would remove {name} via {mgr} (no changes made).")
            return 0
        if not yes:
            if not sys.stdin.isatty():
                print("Non-interactive shell: re-run with --yes to remove.")
                return 1
            if not _confirm(f"Remove {name} via {mgr}? [y/N] "):
                print("Aborted.")
                return 1
        p = subprocess.run(argv, timeout=3600)
        return p.returncode
    return None


def cmd_remove(args: argparse.Namespace) -> int:
    from .bridge import list_installs, remove_install
    target = args.name
    recent = False
    if args.url == "recent" or (args.recent):
        recent = True
        target = target or "recent"
    elif args.url:
        target = args.url

    if not target and not recent:
        # show tracked installs
        installs = list_installs()
        from . import native as native_module

        native_pkgs: List[tuple[str, str]] = []
        for db_file in dict.fromkeys([native_module.db_path(), native_module.system_db_path()]):
            try:
                data = native_module.load_db(db_file)
            except Exception:
                continue
            for pkg_name, rec in (data.get("packages") or {}).items():
                native_pkgs.append((str(pkg_name), str(rec.get("version") or "")))
        omnios_pkgs: List[tuple[str, str]] = []
        list_root = getattr(args, "root", None)
        if _is_omnios_host() or list_root:
            try:
                from pathlib import Path as _P
                from . import omnios as _omnios

                omnios_pkgs = [
                    (str(n), str((e or {}).get("version", "")))
                    for n, e in _omnios.load_db(_P(list_root or "/")).items()
                ]
            except Exception:
                omnios_pkgs = []
        if not installs and not native_pkgs and not omnios_pkgs:
            print("No tracked source installs.")
            return 1
        print("Tracked installs:")
        for e in installs[-10:]:
            label = e.get("pacman_name") or e.get("project")
            kind = e.get("type") or "source"
            print(f"- {label} [{kind}]  ({e.get('source_url')})")
        for pkg_name, version in native_pkgs:
            print(f"- {pkg_name} {version} [omni-native]")
        for pkg_name, version in omnios_pkgs:
            print(f"- {pkg_name} {version} [omni]")
        print("\nUse: omni remove <name>  or  omni remove -U recent")
        return 0

    remove_root = getattr(args, "root", None)
    if target and not recent and (_is_omnios_host() or remove_root):
        try:
            from pathlib import Path as _P
            from . import omnios as _omnios

            target_root = _P(remove_root or "/")
            if _omnios.is_installed_omnios(target, target_root):
                return _omnios_remove_command(
                    [target],
                    root=str(target_root),
                    dry_run=bool(getattr(args, "dry_run", False)),
                    force=bool(getattr(args, "force", False)),
                )
            if not getattr(args, "dry_run", False):
                # Not OmniOS-installed: still give the honest OmniOS answer
                # shadowed by source-install fallback below only when a
                # converted/source record actually exists. Fall through so
                # converted packages tracked by the bridge can be removed.
                pass
            else:
                print(f"omni: {target}: not installed")
                return 1
        except Exception:
            pass

    if getattr(args, "dry_run", False):
        wanted = target or "recent"
        key = wanted.strip().lower()
        found = False
        from . import native as native_module

        for db_file in dict.fromkeys(
            [native_module.db_path(), native_module.system_db_path()]
        ):
            try:
                data = native_module.load_db(db_file)
                if wanted in (data.get("packages") or {}):
                    found = True
                    break
            except Exception:
                continue
        if not found and target and not recent:
            try:
                _info = detect_system()
                for _mgr in (_info.primary_manager, *(_info.package_managers or [])):
                    if _mgr and is_installed(target, _mgr):
                        found = True
                        break
            except Exception:
                pass
        if not found and recent:
            found = bool(list_installs())
        elif not found:
            for e in list_installs():
                fields = [
                    str(e.get("project", "")).lower(),
                    str(e.get("pacman_name", "")).lower(),
                    str(e.get("source_url", "")).lower(),
                    str(e.get("package_file", "")).lower(),
                    str(e.get("package_name", "")).lower(),
                ]
                su = str(e.get("source_url", "") or e.get("package_file", ""))
                fields.append(
                    su.rstrip("/").split("/")[-1].replace(".git", "").lower()
                )
                if key in fields:
                    found = True
                    break
        if not found:
            print(f"No tracked install found for '{wanted}'.")
            return 1
        print(f"Dry run: would remove {wanted} (no changes made).")
        return 0

    native_rc: Optional[int] = None
    if target and not recent:
        native_rc = _remove_omni_native_package(target)
        if native_rc is None:
            # Block 7: packages installed by the host native manager
            # (apt/pacman/...) are removable too.
            _nat = _remove_via_native_manager(
                target, yes=bool(getattr(args, "yes", False)),
                dry_run=bool(getattr(args, "dry_run", False)),
            )
            if _nat is not None:
                return _nat

    try:
        remove_kwargs = {"yes": True} if getattr(args, "yes", False) else {}
        ok, msg = remove_install(target or "", recent=recent, **remove_kwargs)
    except RuntimeError as e:
        if native_rc == 0:
            print(f"[omni] Warning: {e}", file=sys.stderr)
            return 0
        print(e)
        return 1
    if ok:
        print(msg)
        return 0
    if native_rc == 0 and msg.startswith("No tracked"):
        # Native removal succeeded and there was no converted record.
        return 0
    if native_rc is not None and native_rc != 0:
        if msg and not msg.startswith("No tracked"):
            print(msg)
        return native_rc
    if msg and msg.startswith("No tracked"):
        # On an OmniOS host with no bridge record, the honest answer is
        # simply "not installed" rather than a source-tracker message.
        try:
            if _is_omnios_host() or remove_root:
                print(f"omni: {target}: not installed")
                return 1
        except Exception:
            pass
    print(msg)
    return 1


def cmd_mappings(args: argparse.Namespace) -> int:
    mappings = load_mappings()
    query = (args.query or "").lower().strip()
    rows = []
    for canonical, entry in sorted(mappings.items()):
        desc = entry.get("description") if isinstance(entry.get("description"), str) else ""
        families = {k: v for k, v in entry.items() if k in ("debian", "arch", "fedora", "void", "suse")}
        blob = json.dumps(families, ensure_ascii=False).lower()
        if query and query not in canonical.lower() and query not in desc.lower() and query not in blob:
            continue
        rows.append({"canonical": canonical, "description": desc, "families": families})

    if args.json:
        _emit_json({"count": len(rows), "mappings": rows})
        return 0

    print(f"Known mappings: {len(rows)}")
    for r in rows:
        print(f"\n- {r['canonical']}")
        if r["description"]:
            print(f"  description: {r['description']}")
        for fam in ("debian", "arch", "fedora", "void", "suse"):
            vals = r["families"].get(fam)
            if not vals:
                continue
            if isinstance(vals, dict):
                for prof in ("default", "runtime", "dev"):
                    names = _iter_family_names(vals.get(prof))
                    if names:
                        print(f"  {fam} ({prof}): {', '.join(names)}")
                for key, value in vals.items():
                    if key not in ("default", "runtime", "dev"):
                        names = _iter_family_names(value)
                        if names:
                            print(f"  {fam} ({key}): {', '.join(names)}")
            else:
                names = _iter_family_names(vals)
                if names:
                    print(f"  {fam}: {', '.join(names)}")
    return 0


def _version_sort_key(v: str):
    # Best-effort version key for sorting (not perfect across all distro schemes).
    import re
    parts = re.split(r"[^0-9A-Za-z]+", v or "")
    key = []
    for p in parts:
        if not p:
            continue
        if p.isdigit():
            key.append((0, int(p), ""))
        else:
            key.append((1, 0, p))
    return tuple(key)


def cmd_versions(args: argparse.Namespace) -> int:
    from .repology import get_project, search_projects
    # Bare `omni list` on an OmniOS host lists installed packages from
    # the OmniOS DB (the versions query needs a package argument;
    # prompting for one made `omni list` look like a hang).
    if not (args.package and args.package.strip()) and _is_omnios_host():
        from pathlib import Path as _P

        from . import omnios as _omnios

        _root = _P(getattr(args, "root", None) or "/")
        try:
            _db = _omnios.load_db(_root)
        except PermissionError as e:
            print(f"Failed to read installed database: {e}")
            print("Hint: re-run with pkexec/sudo.")
            return 1
        except Exception as e:
            print(f"Failed to read installed database: {e}")
            return 1
        if not _db:
            print("No packages installed.")
            return 0
        for _name in sorted(_db):
            _entry = _db[_name] or {}
            print(f"{_name} {_entry.get('version', '?')}")
        return 0
    query = _require_package_arg(args.package, "versions")
    info = detect_system()
    families = ["debian", "arch", "fedora", "void"]
    # resolve project name
    project_name = query.lower().strip()
    packages = []
    try:
        try:
            packages = get_project(project_name)
        except Exception:
            sr = search_projects(query, limit=10)
            if sr:
                # prefer exact
                for k, v in sr.items():
                    if k.lower() == query.lower():
                        project_name, packages = k, v
                        break
                else:
                    project_name, packages = next(iter(sr.items()))
    except Exception as e:
        print(f"Failed to fetch versions: {e}")
        return 1

    if not packages:
        print("No package/project found.")
        return 1

    grouped = {}
    for fam in families:
        rows = []
        seen = set()
        for p in packages:
            if not is_repo_in_family(p.get("repo"), fam):
                continue
            name = p.get("binname") or p.get("visiblename") or p.get("srcname") or "?"
            ver = str(p.get("version") or "?")
            repo = p.get("repo") or "?"
            key = (repo, name, ver)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"name": name, "version": ver, "repo": repo, "status": p.get("status")})
        # pick "latest" by rough version key
        rows_sorted = sorted(rows, key=lambda r: _version_sort_key(r["version"]), reverse=True)
        grouped[fam] = rows_sorted

    # determine overall newest across all families (rough)
    all_rows = []
    for fam, rows in grouped.items():
        for r in rows:
            all_rows.append({"family": fam, **r})
    all_rows_sorted = sorted(all_rows, key=lambda r: _version_sort_key(r["version"]), reverse=True)
    newest = all_rows_sorted[0] if all_rows_sorted else None

    if args.json:
        _emit_json({"project": project_name, "families": grouped, "newest_overall": newest, "host_family": info.distro_family})
        return 0

    print(f"Project: {project_name}")
    print(f"Host system: {info.distro_family} ({info.primary_manager or 'no manager detected'})")
    print("Rule: translation targets host system; versions list shows latest available across repos.")
    print("=" * 60)
    for fam in families:
        rows = grouped.get(fam, [])
        marker = "*" if fam == info.distro_family else " "
        print(f"\n{marker} [{fam}]")
        if not rows:
            print("  - (not found)")
            continue
        for r in rows[:5]:
            star = " (newest overall)" if newest and r["name"] == newest["name"] and r["version"] == newest["version"] and r["repo"] == newest["repo"] else ""
            print(f"  - {r['name']} {r['version']} [{r['repo']}]{star}")
    if newest:
        print(f"\nNewest overall (rough): {newest['family']} -> {newest['name']} {newest['version']} [{newest['repo']}]")
        print("Note: 'newest overall' is informational. Install uses the host-native package (translated) for compatibility.")
    return 0


def cmd_base_provides(args: argparse.Namespace) -> int:
    """Show or write base-system package names for native dependency checks."""
    from . import native

    root = getattr(args, "root", None) or None
    names = native._host_installed_packages(
        getattr(args, "manager", None) or None, root=root
    )
    if not names:
        print(
            "No installed packages found (is a supported package manager or --root database available?).",
            file=sys.stderr,
        )
        return 1
    target = getattr(args, "output", None)
    if not target and getattr(args, "db", None):
        target = native.base_provides_path(args.db)
    if target:
        try:
            native.write_base_provides(names, target)
        except OSError as e:
            print(f"Could not write base-provides file: {e}", file=sys.stderr)
            return 1
        print(f"Wrote {len(names)} base package name(s) to {target}.")
        return 0
    _emit_json({"provides": names})
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="omni",
        description="OmniPackageManager - translate and resolve packages across Linux distros (Debian/Arch/AUR/Fedora/Void).",
    )
    p.add_argument("--version", action="version", version=f"omni {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("detect", help="Detect the current system and package manager")
    d.add_argument("--json", action="store_true", help="Output JSON")
    d.set_defaults(func=cmd_detect)

    s = sub.add_parser("search", help="Search for a package across repos (Repology) or locally (--local)")
    s.add_argument("query", nargs="?", help="Package name or search term")
    s.add_argument("--to", help="Filter to target ecosystem/family (debian, arch, fedora, void, apt, pacman, dnf, xbps)")
    s.add_argument("--native", action="store_true", help="Filter to the detected native distro family")
    s.add_argument("--local", action="store_true", help="Search using the local/native package manager instead of Repology")
    s.add_argument("--manager", help="Package manager to use for --local (pacman/yay/paru/apt/dnf/xbps-install)")
    s.add_argument("--limit", type=int, default=20, help="Max results to show")
    s.add_argument("--json", action="store_true", help="Output JSON")
    s.set_defaults(func=cmd_search)

    t = sub.add_parser("translate", help="Translate a package name to the target system's package name")
    t.add_argument("package", nargs="?", help="Package name to translate")
    t.add_argument("--from", dest="from_", help="Source ecosystem (deb/apt, pacman/aur/arch, dnf/fedora, xbps/void)")
    t.add_argument("--to", help="Target ecosystem/family (defaults to detected system)")
    t.add_argument("--profile", choices=["default", "dev", "runtime"], default="default", help="Prefer dev/runtime package variants when available")
    t.add_argument("--offline", action="store_true", help="Do not query Repology; use local mappings only")
    t.add_argument("--verify", action="store_true", help="Verify candidate existence in local/native repos (local target only)")
    t.add_argument("--json", action="store_true", help="Output JSON")
    t.set_defaults(func=cmd_translate)

    i = sub.add_parser("install", help="Resolve and install a package using the native package manager")
    i.add_argument("package", nargs="?", help="Package name to install")
    i.add_argument("--from", dest="from_", help="Source ecosystem (deb/apt, pacman/aur/arch, dnf/fedora, xbps/void)")
    i.add_argument("--to", help="Target ecosystem/family (defaults to detected system)")
    i.add_argument("--manager", help="Override package manager (apt, pacman, yay, dnf, xbps-install, etc.)")
    i.add_argument("--profile", choices=["default", "dev", "runtime"], default="default", help="Prefer dev/runtime package variants when available")
    i.add_argument("--offline", action="store_true", help="Do not query Repology; use local mappings only")
    i.add_argument("-U", "--source-url", help="Source git URL (or repo URL) to build/install from directly")
    i.add_argument("--deb", action="store_true", help="Fetch this package from Debian by name, convert it to Arch, and install it")
    i.add_argument("--rpm", action="store_true", help="Fetch this package from Fedora by name, convert it to Arch, and install it")
    i.add_argument("--xbps", action="store_true", help="Fetch this package from Void by name, convert it to Arch, and install it")
    i.add_argument("--arch", action="store_true", help="Fetch this Arch package by name, convert it to the host format (.deb/.rpm), and install it")
    i.add_argument("--aur", action="store_true", help="Fetch this package from the AUR by name and build/install it from source")
    i.add_argument("--review", action="store_true", help="Show the yay-style AUR review popup (view/edit/continue/abort) even with --yes")
    i.add_argument("--edit", action="store_true", help="Open the AUR PKGBUILD in $EDITOR for review before building (implies review)")
    i.add_argument("--out", help="Output directory for converted .deb packages")
    i.add_argument("--root", help="Install into this root prefix (OmniOS native backend, e.g. Calamares target)")
    i.add_argument("--prefix", help="Install prefix for source-build fallback (default: ~/.local, or /usr/local with --system)")
    i.add_argument("--system", action="store_true", help="Use system-wide install for source-build fallback (may use sudo)")
    i.add_argument("--json", action="store_true", help="Output JSON (does not execute install)")
    i.add_argument("--dry-run", action="store_true", help="Show what would be installed without executing")
    i.add_argument("-y", "--yes", action="store_true", help="Do not prompt before installing")
    i.add_argument("--force", action="store_true", help="Reinstall on OmniOS (replacing unowned/owned files and breaking dep cycles), or install Omni-native packages even when dependencies are missing")
    i.add_argument("--allow-base", action="store_true", help="Allow an explicit install to replace or update an OmniOS base package (glibc, glibc-common, filesystem)")
    i.set_defaults(func=cmd_install)

    info = sub.add_parser("info", help="Show cross-distro package info for a project")
    info.add_argument("package", help="Package/project name")
    info.add_argument("--from", dest="from_", help="Source ecosystem hint")
    info.add_argument("--to", help="Target ecosystem/family (defaults to detected system)")
    info.add_argument("--profile", choices=["default", "dev", "runtime"], default="default", help="Profile hint for resolution")
    info.add_argument("--offline", action="store_true", help="Do not query Repology")
    info.add_argument("--json", action="store_true", help="Output JSON")
    info.set_defaults(func=cmd_info)

    m = sub.add_parser("mappings", help="List/search built-in and user package name mappings")
    m.add_argument("query", nargs="?", help="Optional filter text")
    m.add_argument("--json", action="store_true", help="Output JSON")
    m.set_defaults(func=cmd_mappings)

    u = sub.add_parser("update", help="Show and run every update step (opt out per step with --skip-*, or OMNI_UPDATE_SKIP_*=1)")
    u.add_argument("-y", "--yes", action="store_true", help="Do not prompt / pass non-interactive flags where supported")
    u.add_argument("--plan", action="store_true", help="Show the full update plan (steps + packages) without updating; exits 1 when packages are blocked or the plan could not be built")
    for _sid in _UPDATE_STEP_IDS:
        u.add_argument("--skip-" + _sid.replace("_", "-"), action="store_true",
                       help=f"Skip the {_sid} update step (or set OMNI_UPDATE_SKIP_{_sid.upper()}=1)")
    u.set_defaults(func=cmd_update)

    ug = sub.add_parser("upgrade", help="Rolling system upgrade: update OmniOS to the newest package versions in the signed repos (alias of `omni update` on OmniOS; --manifest keeps signed-manifest mode)")
    ug.add_argument("--plan", action="store_true", help="Show the rolling upgrade plan without modifying the system")
    ug.add_argument("-y", "--yes", action="store_true", help="Do not prompt before upgrading")
    ug.add_argument("--root", help="Target OmniOS root prefix")
    ug.add_argument("--repo", help="HTTPS repo URL hosting signed manifest.json")
    ug.add_argument("--adopt", action="store_true", help="(legacy) Record the current install as generation 0 for signed-manifest mode; not needed for rolling")
    ug.add_argument(
        "--key", metavar="FILE",
        help="Trust this release PUBLIC key file (a keypair is never generated or auto-trusted)",
    )
    ug.add_argument("--rollback", action="store_true", help="Restore DB and generation marker from the previous backup")
    ug.add_argument("--force", action="store_true", help="Allow downgrade (signed-manifest mode)")
    ug.add_argument("--manifest", action="store_true", help="Legacy signed-manifest generation mode (offline/installer); default is rolling")
    ug.set_defaults(func=cmd_upgrade)

    rp = sub.add_parser("repo", help="Manage OmniOS package repositories (/etc/omni/repos.conf)")
    rp.add_argument(
        "repo_action", nargs="?", choices=("list", "add", "remove"), default="list",
        help="list (default), add or remove a repo entry",
    )
    rp.add_argument("target", nargs="?", help="Local repo directory (absolute) or https:// URL")
    rp.add_argument("--root", help="OmniOS root prefix holding etc/omni/repos.conf")
    rp.set_defaults(func=cmd_repo)

    r = sub.add_parser("remove", help="Remove a package: OmniOS DB entry, Omni-native record, tracked source/converted install, or host-native (apt/pacman/dnf) package")
    r.add_argument("name", nargs="?", help="Project or converted package name to remove (or omit to list tracked installs)")
    r.add_argument("-U", "--url", help="Source URL or package name to remove, or 'recent' for the last tracked install")
    r.add_argument("--recent", action="store_true", help="Remove the most recent tracked source install")
    r.add_argument("--force", action="store_true", help="Override OmniOS reverse-dependency removal checks")
    r.add_argument("--root", help="OmniOS root prefix holding var/lib/omni/installed.json")
    r.add_argument("--dry-run", action="store_true", help="Show what would be removed without changing anything")
    r.add_argument("-y", "--yes", action="store_true", help="Allow sudo deletion of root-owned tracked files without a prompt")
    r.set_defaults(func=cmd_remove)

    st = sub.add_parser("setup", help="Install common build tools for source builds (cmake/meson/make/cargo/go/python)")
    st.add_argument("-y", "--yes", action="store_true", help="Run without prompt")
    st.set_defaults(func=cmd_setup)

    su = sub.add_parser("self-update", help="Update Omni itself (git pull in a checkout; on OmniOS, the omnipm package from the signed repos)")
    su.add_argument("-y", "--yes", action="store_true", help="Do not prompt before updating")
    su.set_defaults(func=cmd_self_update)

    cv = sub.add_parser("convert", help="Convert a foreign package (.deb or .rpm -> Arch) into a host-native package")
    cv.add_argument("file", help="Path or URL of package file (e.g. package.deb, package.rpm, or https://.../package.rpm)")
    cv.add_argument("--out", help="Output directory")
    cv.add_argument("--deb", action="store_true", help="Treat the argument as a Debian package name to fetch and convert")
    cv.add_argument("--rpm", action="store_true", help="Treat the argument as a Fedora package name to fetch and convert")
    cv.add_argument("--xbps", action="store_true", help="Treat the argument as a Void package name to fetch and convert")
    cv.add_argument("--arch", action="store_true", help="Treat the argument as an Arch package name to fetch and convert")
    cv.add_argument("--target", choices=["arch", "deb", "rpm", "xbps", "omni", "omnios"], default=None, help="Target format (default: arch for .deb/.rpm/.xbps inputs, deb for Arch inputs; omni builds an Omni-native package, omnios builds an OmniOS .omni with .PKGINFO; defaults to omnios on OmniOS)")
    cv.add_argument("--install", action="store_true", help="Install converted package (Arch/pacman, OmniOS .omni, or Omni-native when the host has no native manager)")
    cv.add_argument("--root", help="Install into this root prefix (OmniOS backend, e.g. Calamares target)")
    cv.add_argument("-y", "--yes", action="store_true", help="Do not prompt before install")
    cv.add_argument("--force", action="store_true", help="Install Omni-native/OmniOS packages even when dependencies are missing or the same version is present (on OmniOS also replaces unowned files and breaks dep cycles)")
    cv.set_defaults(func=cmd_convert)

    ver = sub.add_parser("version", help="Show Omni version")
    ver.set_defaults(func=lambda args: print(f"omni {__version__}") or 0)

    v = sub.add_parser("versions", help="List package versions across Debian/Arch/Fedora/Void and show newest")
    v.add_argument("package", nargs="?", help="Package/project name")
    v.add_argument("--root", help="OmniOS target root (bare 'omni list' on an OmniOS host lists installed packages from this root)")
    v.add_argument("--json", action="store_true", help="Output JSON")
    v.set_defaults(func=cmd_versions)

    bp = sub.add_parser("base-provides", help="Seed base-system package names for Omni-native dependency checks")
    bp.add_argument("--manager", help="Host package manager to query (default: detected)")
    bp.add_argument("--root", help="Read installed package databases under this root directory instead of the host")
    bp.add_argument("--output", help="Write the base-provides JSON file to this path")
    bp.add_argument("--db", help="Write base-provides.json beside this installed database")
    bp.set_defaults(func=cmd_base_provides)

    return p


def _normalize_argv(argv: List[str]) -> List[str]:
    if not argv:
        return argv
    args = list(argv)
    aliases = {
        "s": "search",
        "search": "search",
        "find": "search",
        "i": "install",
        "install": "install",
        "add": "install",
        "t": "translate",
        "translate": "translate",
        "d": "detect",
        "detect": "detect",
        "info": "info",
        "mappings": "mappings",
        "map": "mappings",
        "versions": "versions",
        "v": "versions",
        "list": "versions",
        "update": "update",
        "upgrade": "upgrade",
        "repo": "repo",
        "repos": "repo",
        "u": "update",
        "remove": "remove",
        "uninstall": "remove",
        "rm": "remove",
        "setup": "setup",
        "doctor": "setup",
        "version": "version",
        "--version": "--version",
        "self-update": "self-update",
        "selfupdate": "self-update",
        "convert": "convert",
        "base-provides": "base-provides",
    }
    # normalize first positional token if it's a command/alias
    first = args[0].lower()
    if first in aliases:
        args[0] = aliases[first]
        return args
    # If user typed `omni <package>` (no subcommand), default to search.
    if not first.startswith("-"):
        known = set(aliases.keys())
        if first not in known:
            args = ["search"] + args
    return args


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(argv) if argv is not None else sys.argv[1:]
    raw = _normalize_argv(raw)
    parser = build_parser()
    args = parser.parse_args(raw)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except BrokenPipeError:
        return 0
    except urllib.error.HTTPError as e:
        print(f"Error: download failed: HTTP {e.code} ({e.reason})", file=sys.stderr)
        return 1
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        print(
            f"Error: network request failed: {reason}. "
            "Check your internet connection and DNS, then try again.",
            file=sys.stderr,
        )
        return 1
    except TimeoutError as e:
        print(f"Error: network request timed out: {e}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as e:
        print(f"Error: command timed out: {e.cmd if e.cmd else ''} after {e.timeout}s", file=sys.stderr)
        return 124
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except (RuntimeError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
