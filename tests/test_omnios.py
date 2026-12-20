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


def test_detect_omnios(monkeypatch):
    from omni import detect
    info = detect._family_from("omnios", ["arch"], ["omni"])
    assert info == "omnios"
    assert detect.family_to_manager("omnios") == "omni"
    assert detect._primary_manager("omnios", ["omni"]) == "omni"
