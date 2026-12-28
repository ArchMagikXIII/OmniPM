#!/usr/bin/env python3
"""Build a signed OmniOS repo index for a directory of .omni packages.

Writes ``index.txt`` with inline ``<sha256>  <name>.omni`` digests and a
detached OpenSSL signature ``index.txt.sig`` that ``omni`` verifies against
the public key installed in ``/etc/omni/keys`` (see ``omni upgrade --key``).

Usage:
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out release.pem
    openssl pkey -in release.pem -pubout -out release.pub
    scripts/sign-repo.py work/repo --key release.pem

Upload the resulting index.txt, index.txt.sig and the .omni files together,
then trust release.pub on each system:

    omni upgrade --key release.pub
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_pkginfo_text(text: str) -> dict:
    """Parse .PKGINFO text into a dict (depends/provides are repeated keys)."""
    info: dict = {}
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key in ("depends", "provides"):
            info.setdefault(key, []).extend(value.split())
        else:
            info[key] = value
    return info


def _pkginfo_from_tar(tf) -> dict:
    for member in tf:
        if member.name not in (".PKGINFO", "./.PKGINFO"):
            continue
        f = tf.extractfile(member)
        if f is None:
            return {}
        return parse_pkginfo_text(f.read().decode("utf-8", "replace"))
    return {}


def read_pkginfo(pkg: Path) -> dict:
    """Best-effort .PKGINFO read from a .omni (gzip/zstd/plain tar)."""
    try:
        with tarfile.open(pkg, "r|*") as tf:
            return _pkginfo_from_tar(tf)
    except (tarfile.TarError, OSError, EOFError):
        return {}


def _zstd_pkginfo(pkg: Path) -> dict:
    """Fallback .PKGINFO read through the zstd binary when tarfile cannot."""
    tool = shutil.which("zstdcat") or shutil.which("zstd")
    if not tool:
        return {}
    cmd = [tool, str(pkg)] if tool.endswith("zstdcat") else [tool, "-dc", str(pkg)]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return {}
    timer = threading.Timer(60.0, lambda: proc.kill() if proc.poll() is None else None)
    timer.start()
    try:
        if proc.stdout is None:
            return {}
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            return _pkginfo_from_tar(tf)
    except (tarfile.TarError, OSError, EOFError):
        return {}
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.terminate()
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def build_index(repo: Path, with_meta: bool = True) -> int:
    packages = sorted(p for p in repo.glob("*.omni") if p.is_file())
    if not packages:
        print(f"error: no .omni packages in {repo}", file=sys.stderr)
        return 1
    lines: list[str] = []
    meta_lines: list[str] = []
    for pkg in packages:
        digest = sha256_file(pkg)
        lines.append(f"{digest}  {pkg.name}\n")
        if not with_meta:
            continue
        info = read_pkginfo(pkg) or _zstd_pkginfo(pkg)
        name = str(info.get("pkgname") or "").strip()
        if not name:
            meta_lines = []
            with_meta = False
            continue
        record = {
            "file": pkg.name,
            "sha256": digest,
            "name": name,
            "version": str(info.get("pkgver") or "").strip(),
            "depends": [str(d) for d in (info.get("depends") or [])],
            "provides": [str(p) for p in (info.get("provides") or [])],
        }
        if info.get("description"):
            record["description"] = str(info["description"])
        if info.get("arch"):
            record["arch"] = str(info["arch"])
        meta_lines.append(json.dumps(record, separators=(",", ":")) + "\n")
    index = repo / "index.txt"
    tmp_name = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".index.txt.", suffix=".tmp", dir=str(repo))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("".join(lines) + ("".join(meta_lines) if meta_lines else ""))
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, index)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    suffix = f" + {len(meta_lines)} metadata lines" if meta_lines else ""
    print(f"wrote {index} ({len(packages)} packages{suffix})")
    return 0


def sign_index(repo: Path, key: Path) -> int:
    if not shutil.which("openssl"):
        print("error: openssl is required to sign the index", file=sys.stderr)
        return 1
    index = repo / "index.txt"
    sig = repo / "index.txt.sig"
    sig_tmp: Path
    fd, sig_tmp_name = tempfile.mkstemp(prefix=".index.txt.sig.", suffix=".tmp", dir=str(repo))
    os.close(fd)
    sig_tmp = Path(sig_tmp_name)
    try:
        try:
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(key), "-out", str(sig_tmp), str(index)],
                capture_output=True, text=True, check=False, timeout=120,
            )
        except (OSError, subprocess.SubprocessError) as e:
            print(f"error: openssl signing failed: {e}", file=sys.stderr)
            return 1
        if proc.returncode != 0:
            print(f"error: openssl signing failed: {proc.stderr.strip()}", file=sys.stderr)
            return 1
        os.chmod(sig_tmp, 0o644)
        os.replace(sig_tmp, sig)
        sig_tmp = None
        print(f"wrote {sig}")
        return 0
    finally:
        if sig_tmp is not None:
            try:
                sig_tmp.unlink()
            except OSError:
                pass


def verify_index(repo: Path, pubkey: Path) -> int:
    if not shutil.which("openssl"):
        print("error: openssl is required to verify the index", file=sys.stderr)
        return 1
    try:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pubkey),
             "-signature", str(repo / "index.txt.sig"), str(repo / "index.txt")],
            capture_output=True, text=True, check=False, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(f"error: signature verification failed to run: {e}", file=sys.stderr)
        return 1
    if proc.returncode != 0:
        print(f"error: signature does not verify: {proc.stdout.strip()}", file=sys.stderr)
        return 1
    print(f"verified {repo / 'index.txt'} with {pubkey}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo", type=Path, help="directory holding the .omni packages")
    ap.add_argument("--key", type=Path, required=True, help="OpenSSL private key (PEM)")
    ap.add_argument("--pubkey", type=Path, help="public key to verify the signature with")
    ap.add_argument(
        "--no-meta", action="store_true",
        help="omit the JSON metadata lines (clients then download every package)",
    )
    args = ap.parse_args()

    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"error: not a directory: {repo}", file=sys.stderr)
        return 1
    if not args.key.is_file():
        print(f"error: private key not found: {args.key}", file=sys.stderr)
        return 1
    index = repo / "index.txt"
    sig = repo / "index.txt.sig"
    old_index = index.read_bytes() if index.is_file() else None
    old_sig = sig.read_bytes() if sig.is_file() else None

    def restore_previous() -> None:
        try:
            if old_index is None:
                index.unlink(missing_ok=True)
            else:
                index.write_bytes(old_index)
            if old_sig is None:
                sig.unlink(missing_ok=True)
            else:
                sig.write_bytes(old_sig)
            print("restored previous index.txt and signature", file=sys.stderr)
        except OSError as e:
            print(f"warning: could not restore previous repo index: {e}", file=sys.stderr)

    rc = build_index(repo, with_meta=not args.no_meta)
    if rc:
        return rc
    rc = sign_index(repo, args.key)
    if rc:
        # Keep the repo consistent: restore the previous index and signature
        # if signing fails.
        restore_previous()
        return rc
    if args.pubkey:
        rc = verify_index(repo, args.pubkey)
        if rc:
            restore_previous()
        return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
