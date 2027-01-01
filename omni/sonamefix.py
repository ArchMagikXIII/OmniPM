"""Find and repair missing shared libraries after installing a package.

A converted foreign package can install cleanly but fail to start when one
of its ELF NEEDED sonames is not provided by the host (for example a newer
``libxml2.so.16`` when OmniOS ships ``libxml2.so.2``). This module detects
those sonames, captures the loader error with a short soft launch, fetches a
provider package from another distro repo, and installs a small side-by-side
compatibility package that contains only the missing shared library files.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import omnios

_LOADER_ERROR_RE = re.compile(
    r"error while loading shared libraries:\s*([^:\s]+):\s*"
    r"cannot open shared object file",
    re.IGNORECASE,
)

_LIB_DIRS = ("usr/lib", "usr/lib64", "lib", "lib64", "usr/local/lib")
_BIN_PREFIXES = ("usr/bin/", "bin/", "usr/sbin/", "sbin/", "usr/local/bin/")

_LDCONFIG_CACHE: Optional[set] = None


def _find_ldconfig() -> Optional[str]:
    found = shutil.which("ldconfig")
    if found:
        return found
    for cand in ("/sbin/ldconfig", "/usr/sbin/ldconfig"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _ldconfig_sonames() -> set:
    global _LDCONFIG_CACHE
    if _LDCONFIG_CACHE is not None:
        return _LDCONFIG_CACHE
    names: set = set()
    tool = _find_ldconfig()
    if tool:
        try:
            out = subprocess.run(
                [tool, "-p"], capture_output=True, text=True, timeout=30, check=False
            ).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        for line in out.splitlines():
            line = line.strip()
            if not line or "=>" not in line:
                continue
            token = line.split("=>", 1)[0].strip().split()[0]
            if token:
                names.add(token)
    _LDCONFIG_CACHE = names
    return names


def _resolves_inside(root_abs: Path, cand: Path) -> bool:
    """True when ``cand`` resolves to an existing file inside ``root_abs``.

    Symlinks are followed inside the target root, so absolute link targets
    are interpreted relative to ``root_abs`` and links that escape the root
    or point to a missing file are rejected.
    """
    cur = Path(os.path.normpath(str(cand)))
    for _ in range(40):
        try:
            rel = cur.relative_to(root_abs)
        except ValueError:
            return False
        if not cur.is_symlink():
            try:
                return cur.exists() and cur.is_file()
            except OSError:
                return False
        try:
            target = os.readlink(cur)
        except OSError:
            return False
        if os.path.isabs(target):
            cur = root_abs / target.lstrip("/")
        else:
            cur = cur.parent / target
        cur = Path(os.path.normpath(str(cur)))
    return False


def soname_present(soname: str, root: object = "/") -> bool:
    """True when the target root (or live loader cache) can resolve soname.

    A dangling symlink does not count as present.
    """
    if not soname:
        return False
    root_abs = Path(os.path.abspath(str(Path(str(root or "/")))))
    for rel in _LIB_DIRS:
        cand = root_abs / rel / soname
        if _resolves_inside(root_abs, cand):
            return True
    if Path(str(root or "/")).resolve() == Path("/").resolve():
        return soname in _ldconfig_sonames()
    return False


def missing_from_loader_error(stderr: str) -> List[str]:
    """Extract missing soname names from a dynamic-loader error message."""
    found: List[str] = []
    for match in _LOADER_ERROR_RE.finditer(stderr or ""):
        name = match.group(1).strip()
        if name and name not in found:
            found.append(name)
    return found


def _expand_runpath_dirs(runpaths, origin_dir: str, root_abs: Path) -> List[Path]:
    """Expand DT_RUNPATH/DT_RPATH entries ($ORIGIN-aware) to real dirs."""
    dirs: List[Path] = []
    for entry in runpaths or []:
        val = str(entry)
        val = val.replace("${ORIGIN}", origin_dir).replace("$ORIGIN", origin_dir)
        val = val.replace("${LIB}", "lib").replace("$LIB", "lib")
        val = val.replace("${PLATFORM}", "x86_64").replace("$PLATFORM", "x86_64")
        if os.path.isabs(val):
            cand = root_abs / val.lstrip("/")
        else:
            cand = Path(os.path.normpath(os.path.join(origin_dir, val)))
        cand = Path(os.path.normpath(str(cand)))
        if cand not in dirs:
            dirs.append(cand)
    return dirs


def missing_sonames_for_files(files: Iterable[object], root: object = "/", provided: Optional[Iterable[str]] = None) -> List[str]:
    """Return DT_NEEDED sonames of ELF files that the target root lacks.

    A soname counts as satisfied when the dynamic loader itself would
    find it: system lib dirs / ldconfig cache, another file in the
    scanned set, a sibling library next to a scanned file, or anywhere
    under the scanned file's DT_RUNPATH/DT_RPATH (with $ORIGIN expanded
    against the file's own directory). Bundled-app libraries (Flutter
    plugins, Electron helpers, flatpak-style trees) therefore stop
    being reported as missing just because they are not in /usr/lib.
    """
    from .convert import _elf_dynamic

    root_abs = Path(os.path.abspath(str(Path(str(root or "/")))))
    missing: List[str] = []
    provided_names = set(provided or ())
    provided: set = set()
    # (soname, [dirs the loader would search for that consumer]) pairs
    needed: List[Tuple[str, List[Path]]] = []
    needed_names: set = set()
    scanned_dirs: List[Path] = []
    for path_obj in files:
        path = str(path_obj)
        try:
            if not os.path.isfile(path):
                continue
        except OSError:
            continue
        try:
            shlibs, own, runpaths = _elf_dynamic(path)
        except Exception:
            continue
        origin_dir = os.path.dirname(os.path.abspath(path))
        if Path(origin_dir) not in scanned_dirs:
            scanned_dirs.append(Path(origin_dir))
        search_dirs = _expand_runpath_dirs(runpaths, origin_dir, root_abs)
        search_dirs.append(Path(origin_dir))
        if own:
            provided.add(own)
        # Any library file sitting beside a scanned file is resolvable
        # via that file's $ORIGIN-adjacent layout in bundled apps.
        try:
            for entry in os.listdir(origin_dir):
                if entry.endswith(".so") or ".so." in entry:
                    provided.add(entry)
        except OSError:
            pass
        for soname in shlibs:
            if soname not in needed_names:
                needed_names.add(soname)
                needed.append((soname, list(search_dirs)))
            else:
                for name, dirs in needed:
                    if name == soname:
                        for d in search_dirs:
                            if d not in dirs:
                                dirs.append(d)
                        break
    for soname, dirs in needed:
        if soname in provided or soname in provided_names or soname_present(soname, root):
            continue
        # RUNPATH / bundled-dir resolution (loader semantics).
        hit = False
        for d in dirs:
            cand = d / soname
            try:
                if _resolves_inside(root_abs, cand):
                    hit = True
                    break
            except Exception:
                continue
        if hit:
            continue
        missing.append(soname)
    return missing


def _ldd_missing_sonames(target: object) -> Optional[List[str]]:
    ldd = shutil.which("ldd")
    if not ldd:
        return None
    try:
        proc = subprocess.run([ldd, str(target)], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or "") + (proc.stderr or "")
    if "not a dynamic executable" in out or "not a dynamic object" in out:
        return None
    found = []
    for line in out.splitlines():
        m = re.match(r"\s*(\S+)\s+=>\s+not found\s*$", line)
        if not m:
            continue
        name = m.group(1).strip()
        if name and name not in found:
            found.append(name)
    return found


def package_members(pkg_path: object) -> List[Tuple[str, bool]]:
    """Return (relative path, is_executable_path) for payload files in .omni."""
    result: List[Tuple[str, bool]] = []
    with omnios._tar_open(Path(str(pkg_path))) as tf:
        for member in tf.getmembers():
            if member.isdir() or member.name.lstrip("./") in (
                ".PKGINFO", ".INSTALL"
            ):
                continue
            rel = omnios._norm(member.name)
            if not rel or rel in (".PKGINFO", ".INSTALL"):
                continue
            result.append((rel, rel.startswith(_BIN_PREFIXES)))
    return result


def launch_targets_from_files(
    files: Iterable[object], root: object = "/", limit: int = 5
) -> List[Path]:
    """Return installed executable paths from relative path list (max limit)."""
    root_path = Path(str(root or "/"))
    targets: List[Path] = []
    for path_obj in files:
        rel = omnios._norm(str(path_obj))
        if not rel or not rel.startswith(_BIN_PREFIXES):
            continue
        if rel.endswith("/"):
            continue
        dest = root_path / rel
        if not dest.exists() or not os.access(dest, os.X_OK):
            continue
        try:
            with open(dest, "rb") as fh:
                magic = fh.read(4)
        except OSError:
            continue
        if magic != b"\x7fELF":
            continue
        targets.append(dest)
        if len(targets) >= limit:
            break
    return targets


def package_launch_targets(pkg_path: object, root: object = "/", limit: int = 5) -> List[Path]:
    """Return installed executable paths from a package payload (max limit)."""
    rels = [rel for rel, is_bin in package_members(pkg_path) if is_bin]
    return launch_targets_from_files(rels, root, limit=limit)


def elf_targets_from_paths(paths, root="/", limit=400):
    """Every installed ELF file (binaries AND libraries/plugins).

    Repair must scan bundled libraries too: FDM's libQt6XcbQpa.so
    needs libxcb-cursor/image/keysyms even though `fdm` itself loads
    fine until the xcb platform plugin is dlopen()ed. Scanning only
    launch binaries missed exactly those.
    """
    root_path = Path(str(root or "/"))
    out = []
    for p in paths:
        text = str(p)
        dest = Path(text) if text.startswith("/") else root_path / text
        try:
            if not dest.is_file():
                continue
            with open(dest, "rb") as fh:
                if fh.read(4) != b"\x7fELF":
                    continue
        except OSError:
            continue
        # Resolve symlinks so $ORIGIN/RUNPATH math uses the real dir
        # (e.g. /usr/bin/fdm -> /opt/freedownloadmanager/fdm).
        try:
            out.append(dest.resolve())
        except OSError:
            out.append(dest)
        if len(out) >= limit:
            break
    return out


def soft_launch_error(
    binary: Path,
    *,
    arg: str = "--version",
    timeout: float = 2.5,
) -> Dict[str, object]:
    """Start a binary briefly, capture loader errors, then stop it.

    The binary is started with ``--version`` so that GUI apps do not stay
    open. A missing shared library fails in the ELF loader before the app
    runs. A timeout means the loader accepted the binary.
    """
    timed_out = False
    stderr = ""
    returncode: Optional[int] = None
    try:
        proc = subprocess.Popen(
            [str(binary), arg],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        return {
            "returncode": None,
            "stderr": str(exc),
            "missing": [],
            "timed_out": False,
            "error": str(exc),
        }
    try:
        _out, stderr = proc.communicate(timeout=timeout)
        returncode = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            _out, stderr = proc.communicate(timeout=1.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            try:
                _out, stderr = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                stderr = ""
    return {
        "returncode": returncode,
        "stderr": stderr,
        "missing": missing_from_loader_error(stderr),
        "timed_out": timed_out,
    }


def _compat_name(soname: str) -> str:
    libbase = soname.split(".so", 1)[0].strip().lower()
    majors = re.findall(r"\.so\.(\d+)", soname)
    suffix = f"-soname{majors[0]}" if majors else "-compat"
    name = f"{libbase}{suffix}"
    name = re.sub(r"[^A-Za-z0-9@._+-]+", "-", name).strip("-")
    return name or "soname-compat"


# Sonames shipped inside a differently-named provider package. Arch's
# libva package ships libva/libva-drm/libva-x11/libva-wayland/libva-glx;
# Debian's libva2 does the same. Without this, libva-drm.so.2 only ever
# tried nonexistent libva-drm/va-drm packages and repair gave up.
# Sonames needed only by OPTIONAL plugins (Qt sqldrivers load lazily
# via dlopen per-database-driver). Absence must not trigger repair or
# skew warnings -- FDM ships ibase/mimer/mysql/oci/odbc/psql plugins
# whose backends most users never have.
_OPTIONAL_PLUGIN_SONAMES = {
    "libfbclient.so.2", "libmimerapi.so", "libmysqlclient.so.21",
    "libclntsh.so.23.1", "libodbc.so.2", "libodbcinst.so.2",
    "libpq.so.5", "libsqlite3.so.0",
}

# Optional output backends of converted libraries (mpg123 ships
# output_jack/output_sdl/output_oss plugins loaded on demand by audio
# backend selection). Their deps (libjack/libSDL2/libcelt) cascade:
# jack -> celt + db-5.3 + samplerate. Installing all of JACK just so
# an optional mpg123 output plugin resolves is wrong -- cliamp uses
# alsa-lib/ffmpeg, not mpg123's jack output. Treat these sonames as
# optional so repair/skew skip them (same class as sqldrivers).
_OPTIONAL_PLUGIN_SONAMES.update({
    "libjack.so.0", "libjackserver.so.0", "libcelt0.so.2",
    "libSDL2-2.0.so.0", "libSDL-1.2.so.0", "libopus.so.0",
    "libsamplerate.so.0", "libdb-5.3.so",
})

_OPTIONAL_PLUGIN_PATH_HINTS = (
    "sqldrivers", "output_jack", "output_sdl", "output_oss",
    "output_pulse", "/mpg123/output_",
)


_SONAME_PROVIDER_MAP = {
    "libva-drm": "libva",
    "libva-x11": "libva",
    "libva-wayland": "libva",
    "libva-glx": "libva",
    "libva-egl": "libva",
    "libva": "libva",
    "libdrm": "libdrm",
    "libgbm": "libgbm",
    "libegl": "libglvnd",
    "libglesv2": "libglvnd",
    "libopengl": "libglvnd",
    "libwayland-egl": "wayland",
    "libxcb-cursor": "xcb-util-cursor",
    "libxcb-image": "xcb-util-image",
    "libxcb-keysyms": "xcb-util-keysyms",
    "libxcb-icccm": "xcb-util-wm",
    "libxcb-util": "xcb-util",
    "libxcb-render-util": "xcb-util-renderutil",
    "libxcb-ewmh": "xcb-util-wm",
    "libxkbcommon": "libxkbcommon",
    "libinput": "libinput",
}


def _provider_candidates(soname: str) -> List[str]:
    libbase = soname.split(".so", 1)[0].strip()
    candidates: List[str] = []

    def add(name: str) -> None:
        text = (name or "").strip()
        if text and text not in candidates:
            candidates.append(text)

    mapped = _SONAME_PROVIDER_MAP.get(libbase.lower())
    if mapped:
        add(mapped)
    add(libbase)
    if libbase.startswith("lib") and len(libbase) > 3:
        add(libbase[3:])
    if libbase.startswith("libicu"):
        add("icu")
    # Parent-prefix families: libva-drm -> libva, libQt6Core -> (none),
    # libfoo-bar-baz -> libfoo-bar -> libfoo. Many distros ship several
    # sonames from one source package named after the parent.
    _parts = libbase.rsplit("-", 1)
    while len(_parts) == 2 and _parts[0]:
        add(_parts[0])
        if _parts[0].startswith("lib") and len(_parts[0]) > 3:
            add(_parts[0][3:])
        _parts = _parts[0].rsplit("-", 1)
    majors = re.findall(r"\.so\.(\d+)", soname)
    if majors:
        add(f"{libbase}{majors[0]}")
    try:
        from . import convert

        # Soname map helpers use lower-case libbase keys.
        for mapping_name in ("SONAME_TO_VOID_DEP", "_RPM_SONAME_DEP"):
            mapping = getattr(convert, mapping_name, None)
            if isinstance(mapping, dict):
                mapped = mapping.get(libbase.lower()) or mapping.get(libbase)
                if isinstance(mapped, str):
                    add(mapped)
        for mapping_name in ("ARCH_TO_DEB_DEP", "ARCH_TO_RPM_DEP"):
            mapping = getattr(convert, mapping_name, None)
            if isinstance(mapping, dict):
                mapped = mapping.get(libbase.lower()) or mapping.get(libbase)
                if isinstance(mapped, str):
                    add(mapped)
    except Exception:
        pass
    return candidates


def _package_ships_soname(pkg_path: str, soname: str) -> bool:
    """True when the archive has a lib dir entry for soname (raw check)."""
    try:
        members = _library_family_members(pkg_path, soname)
    except Exception:
        return False
    return bool(members)


def _fetch_provider(soname: str, dl_dir: str) -> Optional[str]:
    """Fetch a foreign package that actually ships soname.

    Candidates are tried in order, but a downloaded package is only
    accepted when its archive really contains the library -- guessing
    the package name (e.g. `va` for libva-drm.so.2 resolving to an
    unrelated package) used to poison repair with the wrong payload.
    """
    from .convert import (
        fetch_arch_package_by_name,
        fetch_debian_package_by_name,
        fetch_fedora_package_by_name,
        fetch_xbps_package_by_name,
    )

    os.makedirs(dl_dir, exist_ok=True)
    fetchers = (
        fetch_arch_package_by_name,
        fetch_debian_package_by_name,
        fetch_fedora_package_by_name,
        fetch_xbps_package_by_name,
    )
    for name in _provider_candidates(soname):
        for fetcher in fetchers:
            try:
                fetched = fetcher(name, out_dir=dl_dir)
            except Exception:
                fetched = None
            if fetched:
                path = fetched[0] if isinstance(fetched, (tuple, list)) else fetched
                if path and _package_ships_soname(str(path), soname):
                    return str(path)
    return None


def _library_family_members(pkg_path: str, soname: str) -> Dict[str, Tuple[str, object]]:
    """Map staged basename -> (kind, value) for members of soname's family."""
    found: Dict[str, Tuple[str, object]] = {}
    with omnios._tar_open(Path(pkg_path)) as tf:
        for member in tf.getmembers():
            if member.isdir():
                continue
            rel = omnios._norm(member.name)
            if not rel.startswith(
                ("usr/lib/", "usr/lib64/", "lib/", "lib64/", "usr/local/lib/")
            ):
                continue
            base = rel.rsplit("/", 1)[-1]
            if not base:
                continue
            if base != soname and not base.startswith(soname + "."):
                continue
            if base in found:
                continue
            if member.issym():
                target = os.path.basename(member.linkname.rstrip("/"))
                found[base] = ("symlink", target)
            elif member.isfile():
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                found[base] = ("file", fh.read())
    return found


def build_compat_package(
    source_pkg: str,
    soname: str,
    out_dir: str,
    *,
    package_format: str = "omnios",
) -> Optional[str]:
    """Build a small .omni containing only soname's library files.

    ``package_format`` is ``omnios`` (`.PKGINFO`) or ``omni-native``
    (`.omni-meta.json`).
    """
    converted = None
    try:
        from .convert import convert_to_omni, convert_to_omnios

        if package_format == "omni-native":
            res = convert_to_omni(source_pkg, out_dir=out_dir)
        else:
            res = convert_to_omnios(source_pkg, out_dir=out_dir)
        if not res.ok or not res.target_package:
            return None
        converted = str(res.target_package)
        members = _library_family_members(converted, soname)
        if not members:
            return None
        if package_format == "omni-native":
            from . import native

            meta = native.read_omni_package(converted) or {}
            provider_name = str(meta.get("name") or "package")
            version = str(meta.get("version") or "1.0")
            arch = str(meta.get("arch") or "any")
        else:
            info = omnios.read_pkginfo(Path(converted)) or {}
            provider_name = str(info.get("pkgname") or "package")
            version = str(info.get("pkgver") or "1.0")
            arch = str(info.get("arch") or "x86_64")
        with tempfile.TemporaryDirectory(prefix="omni-soname-stage-") as td:
            stage = Path(td) / "stage"
            libdir = stage / "usr" / "lib"
            libdir.mkdir(parents=True, exist_ok=True)
            for base, (kind, value) in sorted(members.items()):
                dest = libdir / base
                if kind == "symlink":
                    os.symlink(str(value), dest)
                else:
                    dest.write_bytes(bytes(value))
                    try:
                        os.chmod(dest, 0o755)
                    except OSError:
                        pass
            # If the archive omitted the SONAME symlink, add it when a real
            # member carries the requested DT_SONAME.
            soname_path = libdir / soname
            if not soname_path.exists():
                from .convert import _elf_soname

                for base, (kind, _value) in sorted(members.items()):
                    if kind != "file" or base == soname:
                        continue
                    cand = libdir / base
                    if _elf_soname(str(cand)) == soname:
                        os.symlink(base, soname_path)
                        break
            # The required library must resolve to a real file, not a
            # dangling symlink from the provider package.
            if not soname_path.exists() or not soname_path.is_file():
                return None
            compat_name = _compat_name(soname)
            if package_format == "omni-native":
                from . import native

                return native.build_omni_package(
                    str(stage),
                    out_dir,
                    name=compat_name,
                    version=version,
                    arch=arch,
                    source={
                        "kind": "soname-compat",
                        "provider": provider_name,
                        "soname": soname,
                    },
                )
            return omnios.build_omnios_package(
                stage,
                Path(out_dir),
                name=compat_name,
                version=version,
                arch=arch,
                description=(
                    f"Side-by-side shared library {soname} "
                    f"(from {provider_name} {version})"
                ),
            )
    except Exception:
        return None


def repair_missing_sonames(
    sonames: Sequence[str],
    *,
    root: object = "/",
    install_fn: Callable[[List[str]], int],
    work_dir: Optional[str] = None,
    cache_dir: Optional[str] = None,
    package_format: str = "omnios",
    log: Callable[[str], None] = print,
) -> Tuple[List[str], List[str]]:
    """Fetch, build and install compatibility packages for missing sonames.

    Returns (fixed, unresolved). ``install_fn`` receives a list of .omni paths
    and must return 0 on success.
    """
    fixed: List[str] = []
    unresolved: List[str] = []
    if work_dir is None:
        work_dir = tempfile.mkdtemp(prefix="omni-soname-fix-")
    if cache_dir is None:
        cache_dir = os.path.expanduser("~/.cache/omnipkg/omnios-deps")
    for soname in sonames:
        if soname_present(soname, root):
            fixed.append(soname)
            continue
        log(f"[omni] Trying to find a provider for missing {soname}...")
        source = _fetch_provider(soname, cache_dir)
        if not source:
            log(f"[omni] Warning: no package provider found for {soname}.")
            unresolved.append(soname)
            continue
        compat = build_compat_package(
            source, soname, work_dir, package_format=package_format
        )
        if not compat:
            log(f"[omni] Warning: provider package has no {soname} library.")
            unresolved.append(soname)
            continue
        if install_fn([compat]) != 0:
            log(f"[omni] Warning: could not install {soname} compatibility package.")
            unresolved.append(soname)
            continue
        global _LDCONFIG_CACHE
        _LDCONFIG_CACHE = None
        if soname_present(soname, root):
            fixed.append(soname)
            log(
                f"[omni] Installed missing library {soname} "
                f"({os.path.basename(compat)})."
            )
        else:
            log(f"[omni] Warning: installed provider, but {soname} is still missing.")
            unresolved.append(soname)
    # Second pass: a freshly installed compat lib can itself need
    # sonames that were not in the original missing list (its provider
    # package's deps). Re-queue anything still unresolved once.
    if unresolved and len(fixed) < len(sonames):
        retry = [x for x in unresolved if not soname_present(x, root)]
        still = []
        for soname in retry:
            log(f"[omni] Retrying provider lookup for {soname}...")
            source = _fetch_provider(soname, cache_dir)
            if not source:
                still.append(soname)
                continue
            compat = build_compat_package(source, soname, work_dir, package_format=package_format)
            if not compat or install_fn([compat]) != 0:
                still.append(soname)
                continue
            globals()["_LDCONFIG_CACHE"] = None
            if soname_present(soname, root):
                fixed.append(soname)
                log(f"[omni] Installed missing library {soname} ({os.path.basename(compat)}).")
            else:
                still.append(soname)
        unresolved = still
    return fixed, unresolved


def _elf_undefined_symbols(path: object) -> set:
    """Undefined dynamic symbols of an ELF file via nm -D (empty if unavailable)."""
    nm = shutil.which("nm")
    if not nm:
        return set()
    try:
        proc = subprocess.run([nm, "-D", "--undefined-only", str(path)], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return set()
    out = set()
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if parts:
            name = parts[-1].split("@")[0].strip()
            if name:
                out.add(name)
    return out


def _elf_defined_symbols(path: object) -> set:
    """Defined dynamic symbols of an ELF library via nm -D (empty if unavailable)."""
    nm = shutil.which("nm")
    if not nm:
        return set()
    try:
        proc = subprocess.run([nm, "-D", "--defined-only", str(path)], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return set()
    out = set()
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            name = parts[2].split("@")[0].strip()
            if name:
                out.add(name)
    return out


def _resolve_soname_file(soname: str, root: object = "/") -> Optional[Path]:
    """Resolve soname to a real installed file path following ldconfig dirs."""
    root_abs = Path(os.path.abspath(str(Path(str(root or "/")))))
    for rel in _LIB_DIRS:
        cand = root_abs / rel / soname
        if _resolves_inside(root_abs, cand):
            return cand
    return None


def symbol_skew_warnings(files, root="/", provided=None, limit=10, runpaths=None):
    from .convert import _elf_dynamic
    warnings = []
    cache = {}
    for path_obj in files:
        if len(warnings) >= limit:
            break
        path = str(path_obj)
        if not os.path.isfile(path):
            continue
        try:
            shlibs, _own, _runpaths = _elf_dynamic(path)
        except Exception:
            continue
        # Bundled-app trees (e.g. Free Download Manager ships its own
        # Qt in /opt/.../lib via $ORIGIN/lib RUNPATH): the loader binds
        # against the sibling copies, NOT /usr/lib. Checking symbols
        # against system providers produces a wall of false warnings
        # for every bundled lib. Resolve providers through the file's
        # own RUNPATH first (already how missing_sonames works).
        origin_dir = os.path.dirname(os.path.abspath(path))
        search_dirs = _expand_runpath_dirs(_runpaths, origin_dir, Path(os.path.abspath(str(root or "/"))))
        search_dirs.append(Path(origin_dir))
        sibling_names = set()
        for _d in search_dirs:
            try:
                for _e in os.listdir(str(_d)):
                    if _e.endswith(".so") or ".so." in _e:
                        sibling_names.add(_e)
            except OSError:
                pass
        if not shlibs:
            continue
        needed = _elf_undefined_symbols(path)
        if not needed:
            continue
        needed -= _elf_defined_symbols(path)
        if not needed:
            continue
        available = set()
        providers = []
        for soname in shlibs:
            # Prefer the bundled copy the loader would actually bind.
            provider = None
            for _d in search_dirs:
                cand = _d / soname
                if cand.is_file():
                    provider = cand
                    break
            if provider is None and soname in sibling_names:
                continue  # bundled but unreadable here; not skew we can judge
            if provider is None:
                provider = _resolve_soname_file(soname, root)
            if provider is None:
                continue
            providers.append(soname)
            key = str(provider)
            if key not in cache:
                cache[key] = _elf_defined_symbols(provider)
            available |= cache[key]
        if not providers or not available:
            continue
        # Self-contained bundled tree: every NEEDED lib resolved to a
        # sibling in this file's RUNPATH/origin dirs. Symbol diffs
        # against those copies are the app vendor's own business
        # (they ship matched sets); warning per-file is pure noise.
        _bundled = [soname for soname in shlibs if soname in sibling_names]
        # App-local libs (Qt etc. bundled under $ORIGIN/lib) dominate:
        # the vendor ships a matched set, and skew vs system copies of
        # libc/libstdc++/libcrypto is not actionable at install time.
        _local = [x for x in _bundled if not x.startswith(("libc.", "libm.", "libdl.", "libpthread", "librt.", "libutil"))]
        if shlibs and len(_local) >= max(1, len(shlibs) // 2):
            continue
        missing = sorted(needed - available)
        missing = [m for m in missing if not m.startswith('_ITM_') and m != '__gmon_start__' and not m.startswith('__cxa_finalize') and not m.startswith('__interceptor_')]
        if missing:
            examples = chr(44).join(missing[:3])
            prov = chr(44).join(providers[:3])
            warnings.append("[omni] Warning: " + path + " needs symbols not provided by " + prov + " (e.g. " + examples + "); a newer provider may be required")
    return warnings

def verify_and_repair_package(
    pkg_path: object = None,
    *,
    files: Optional[Iterable[object]] = None,
    root: object = "/",
    install_fn: Callable[[List[str]], int],
    work_dir: Optional[str] = None,
    cache_dir: Optional[str] = None,
    package_format: str = "omnios",
    log: Callable[[str], None] = print,
    soft_launch: bool = True,
    timeout: float = 2.5,
) -> Dict[str, object]:
    """Check a freshly installed package for missing sonames and repair them.

    Give either ``pkg_path`` (a package archive) or ``files`` (installed
    relative paths from the package database).

    By default only the ELF headers are scanned. Soft launching installed
    binaries (running them with ``--version``) is off unless the user sets
    ``OMNI_ALLOW_SOFT_LAUNCH=1``.
    """
    result: Dict[str, object] = {
        "missing": [],
        "fixed": [],
        "unresolved": [],
        "launches": [],
    }
    local_names: set = set()
    scan_targets: List[Path] = []
    if files is not None:
        targets = launch_targets_from_files(files, root)
        scan_targets = elf_targets_from_paths(list(files), root)
    elif pkg_path is not None:
        members = package_members(pkg_path)
        local_names = {rel.rsplit("/", 1)[-1] for rel, _is_bin in members if rel}
        targets = package_launch_targets(pkg_path, root)
        rels = [rel for rel, _is_bin in members if rel]
        scan_targets = elf_targets_from_paths(rels, root)
    else:
        targets = []
    local_names.discard("")
    if not targets and not scan_targets:
        return result
    live_root = Path(str(root or "/")).resolve() == Path("/").resolve()
    missing: List[str] = []
    launch_results = []
    if not live_root:
        for target in targets:
            for soname in missing_sonames_for_files([target], root, provided=local_names):
                if soname not in missing:
                    missing.append(soname)
    elif (
        soft_launch
        and not os.environ.get("OMNI_SKIP_LAUNCH_CHECK")
        and os.environ.get("OMNI_ALLOW_SOFT_LAUNCH", "").strip().lower()
        in ("1", "true", "yes", "on")
    ):
        log(
            "[omni] Warning: soft launching installed binaries "
            "(OMNI_ALLOW_SOFT_LAUNCH=1)."
        )
        for target in targets:
            pre_missing = missing_sonames_for_files([target], root, provided=local_names)
            launch = soft_launch_error(target, timeout=timeout)
            launch_results.append(
                {
                    "binary": str(target),
                    "returncode": launch.get("returncode"),
                    "timed_out": launch.get("timed_out"),
                    "missing": launch.get("missing") or pre_missing,
                    "stderr": str(launch.get("stderr") or "").strip(),
                }
            )
            for soname in list(pre_missing) + list(launch.get("missing") or []):
                if soname not in missing:
                    missing.append(soname)
            if launch.get("missing"):
                first_line = str(launch.get("stderr") or "").strip().splitlines()
                detail = first_line[-1] if first_line else ""
                log(f"[omni] Soft launch of {target} failed: {detail}")
    else:
        # No launch possible/desired: use ldd on the live root (follows
        # RPATH and transitive deps), falling back to the ELF scan.
        for target in targets:
            ldd_missing = _ldd_missing_sonames(target) if live_root else None
            if ldd_missing is not None:
                target_missing = [x for x in ldd_missing if x not in local_names]
            else:
                target_missing = missing_sonames_for_files([target], root, provided=local_names)
            for soname in target_missing:
                if soname not in missing:
                    missing.append(soname)
    # Merge the full-package ELF scan: bundled libraries/plugins can
    # need sonames the launch binaries never touch directly (FDM's
    # libQt6XcbQpa needs libxcb-cursor/image/keysyms at plugin load).
    if scan_targets:
        for soname in missing_sonames_for_files(scan_targets, root, provided=local_names):
            if soname in _OPTIONAL_PLUGIN_SONAMES:
                continue
            if soname not in missing:
                missing.append(soname)
    missing = [x for x in missing if x not in _OPTIONAL_PLUGIN_SONAMES]
    root_path = Path(str(root or "/"))
    try:
        skew_files: List[object] = list(scan_targets) if scan_targets else list(targets)
        # Symlinked launchers (/usr/bin/fdm -> /opt/.../fdm) were
        # skew-checked via their link dir, missing $ORIGIN/lib RUNPATH
        # resolution -- elf_targets_from_paths resolves symlinks.
        skew_files = [f for f in skew_files if not any(h in str(f) for h in _OPTIONAL_PLUGIN_PATH_HINTS)]
        for _w in symbol_skew_warnings(skew_files, root, provided=local_names):
            log(_w)
    except Exception:
        pass
    result["launches"] = launch_results
    result["missing"] = missing
    if not missing:
        return result
    fixed, unresolved = repair_missing_sonames(
        missing,
        root=root,
        install_fn=install_fn,
        work_dir=work_dir,
        cache_dir=cache_dir,
        package_format=package_format,
        log=log,
    )
    result["fixed"] = fixed
    result["unresolved"] = unresolved
    if unresolved:
        log(
            "[omni] Warning: missing libraries remain: "
            + ", ".join(unresolved)
        )
    return result
