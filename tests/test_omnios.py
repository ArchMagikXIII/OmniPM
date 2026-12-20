"""OmniOS native backend: .omni packaging, repo scan, dep-ordered install."""
import io
import json
import tarfile
from pathlib import Path

from omni import omnios


def _make_pkg(repo: Path, name: str, version: str, depends=(), files=None, desc=""):
    pkginfo = [f"pkgname={name}", f"pkgver={version}", "arch=x86_64",
               f"description={desc}"]
    pkginfo += [f"depends={d}" for d in depends]
    path = repo / f"{name}-{version}.omni"
    with tarfile.open(path, "w:gz") as tf:
        data = ("\n".join(pkginfo) + "\n").encode()
        ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
        for rel, content in (files or {}).items():
            ti = tarfile.TarInfo(rel); ti.size = len(content); ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(content))
    return path


def _root_with_repo(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    repo = tmp_path / "repo"
    (root / "etc/omni").mkdir(parents=True)
    repo.mkdir()
    (root / "etc/omni/repos.conf").write_text(f"{repo}\n")
    return root


def test_search_and_deps_install_to_root(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libfoo", "1.0", files={"usr/lib/libfoo.so": b"x"})
    _make_pkg(repo, "app", "2.0", depends=["libfoo"],
              files={"usr/bin/app": b"#!/bin/sh\n"})

    assert [r["name"] for r in omnios.search_omnios("libfoo", root)] == ["libfoo"]
    assert omnios.local_package_info_omnios("app", root)["exists"] is True
    assert omnios.local_package_info_omnios("nope", root)["exists"] is False

    assert omnios.install_packages(["app"], root=root) == 0
    assert (root / "usr/bin/app").exists()
    assert (root / "usr/lib/libfoo.so").exists()
    db = json.loads((root / "var/lib/omni/installed.json").read_text())
    assert set(db) == {"app", "libfoo"}
    assert omnios.is_installed_omnios("app", root) is True
    # idempotent re-install
    assert omnios.install_packages(["app"], root=root) == 0


def test_missing_and_unsafe(tmp_path):
    root = _root_with_repo(tmp_path)
    assert omnios.install_packages(["ghost"], root=root) == 1

    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    evil = repo / "evil-1.omni"
    with tarfile.open(evil, "w:gz") as tf:
        data = b"pkgname=evil\npkgver=1\n"
        ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        ti = tarfile.TarInfo("../escape"); ti.size = 4
        tf.addfile(ti, io.BytesIO(b"boom"))
    try:
        omnios.install_packages(["evil"], root=root)
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_remove(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "tiny", "1.0", files={"usr/bin/tiny": b"x"})
    assert omnios.install_packages(["tiny"], root=root) == 0
    assert omnios.remove_packages(["tiny"], root=root) == 0
    assert not (root / "usr/bin/tiny").exists()
    assert omnios.is_installed_omnios("tiny", root) is False


def test_zstd_package_readable(tmp_path):
    """OmniOS ships Python 3.13 (no native tarfile zstd): .omni packages
    packed with zstd must still be readable via the zstd-binary fallback."""
    import shutil as _sh
    import subprocess
    if not _sh.which("zstd"):
        import pytest
        pytest.skip("zstd binary not available")
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    # Build a zstd tarball by hand (tarfile w:zstd may not exist on 3.13).
    staging = tmp_path / "staging"
    (staging / "usr/bin").mkdir(parents=True)
    (staging / ".PKGINFO").write_text("pkgname=zt\npkgver=1\n")
    (staging / "usr/bin/zt").write_bytes(b"x")
    with tarfile.open(repo / "zt-1.omni", "w") as tf:
        tf.add(str(staging / ".PKGINFO"), arcname=".PKGINFO")
        tf.add(str(staging / "usr/bin/zt"), arcname="usr/bin/zt")
    # Re-compress to zstd on disk.
    subprocess.run(["zstd", "-q", "-f", str(repo / "zt-1.omni"), "-o", str(repo / "ztz.omni")], check=True)
    (repo / "zt-1.omni").unlink()
    (repo / "ztz.omni").rename(repo / "zt-1.omni")
    assert omnios.install_packages(["zt"], root=root) == 0
    assert (root / "usr/bin/zt").exists()


def test_hardlink_install(tmp_path):
    """Meson installs files as hardlinks; omni must copy link targets."""
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    path = repo / "hl-1.omni"
    with tarfile.open(path, "w:gz") as tf:
        data = b"pkgname=hl\npkgver=1\n"
        ti = tarfile.TarInfo(".PKGINFO"); ti.size = len(data); ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
        ti = tarfile.TarInfo("usr/share/data/file"); ti.size = 3; ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(b"abc"))
        ti = tarfile.TarInfo("usr/share/X11/file")
        ti.type = tarfile.LNKTYPE; ti.linkname = "./usr/share/data/file"
        tf.addfile(ti)
    assert omnios.install_packages(["hl"], root=root) == 0
    assert (root / "usr/share/X11/file").read_bytes() == b"abc"


def test_seeded_base_entry_upgrades(tmp_path):
    """Base-seeded DB entries (version 'base') must not block installing
    a rebuilt .omni of the same name (dogfood chroot builds rely on it)."""
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libx", "2.0", files={"usr/lib/libx.so": b"new"})
    (root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
    (root / "var/lib/omni/installed.json").write_text(
        json.dumps({"libx": {"version": "base", "files": [], "base": True}}))
    assert omnios.install_packages(["libx"], root=root) == 0
    assert (root / "usr/lib/libx.so").read_bytes() == b"new"
    db = json.loads((root / "var/lib/omni/installed.json").read_text())
    assert db["libx"]["version"] == "2.0"


def test_newest_version_wins(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "liby", "1.0", files={"usr/lib/liby.so": b"old"})
    _make_pkg(repo, "liby", "2.0", files={"usr/lib/liby.so": b"new"})
    assert omnios.install_packages(["liby"], root=root) == 0
    assert (root / "usr/lib/liby.so").read_bytes() == b"new"


def test_force_reinstall_same_version(tmp_path):
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "libz", "1.0", files={"usr/lib/libz.so": b"x"})
    assert omnios.install_packages(["libz"], root=root) == 0
    # Same version again: no-op without force, reinstalls with force.
    assert omnios.install_packages(["libz"], root=root) == 0
    (root / "usr/lib/libz.so").write_bytes(b"corrupt")
    assert omnios.install_packages(["libz"], root=root, force=True) == 0
    assert (root / "usr/lib/libz.so").read_bytes() == b"x"


def test_force_with_base_only_dep(tmp_path):
    """--force on a top package must not break deps satisfied by the base
    system (in DB but not in repo, e.g. openssl)."""
    root = _root_with_repo(tmp_path)
    repo = Path((root / "etc/omni/repos.conf").read_text().strip())
    _make_pkg(repo, "top", "1.0", depends=["openssl"], files={"usr/bin/top": b"x"})
    (root / "var/lib/omni").mkdir(parents=True, exist_ok=True)
    (root / "var/lib/omni/installed.json").write_text(
        json.dumps({"openssl": {"version": "base", "files": [], "base": True}}))
    assert omnios.install_packages(["top"], root=root, force=True) == 0
    assert (root / "usr/bin/top").exists()


def test_detect_omnios(monkeypatch):
    from omni import detect
    info = detect._family_from("omnios", ["arch"], ["omni"])
    assert info == "omnios"
    assert detect.family_to_manager("omnios") == "omni"
    assert detect._primary_manager("omnios", ["omni"]) == "omni"
