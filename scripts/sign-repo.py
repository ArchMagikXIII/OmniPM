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
import shutil
import subprocess
import sys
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


def build_index(repo: Path) -> int:
    packages = sorted(p for p in repo.glob("*.omni") if p.is_file())
    if not packages:
        print(f"error: no .omni packages in {repo}", file=sys.stderr)
        return 1
    lines = [f"{sha256_file(p)}  {p.name}\n" for p in packages]
    index = repo / "index.txt"
    tmp = repo / ".index.txt.tmp"
    tmp.write_text("".join(lines), encoding="utf-8")
    tmp.replace(index)
    print(f"wrote {index} ({len(packages)} packages)")
    return 0


def sign_index(repo: Path, key: Path) -> int:
    if not shutil.which("openssl"):
        print("error: openssl is required to sign the index", file=sys.stderr)
        return 1
    index = repo / "index.txt"
    sig = repo / "index.txt.sig"
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key), "-out", str(sig), str(index)],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        print(f"error: openssl signing failed: {proc.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"wrote {sig}")
    return 0


def verify_index(repo: Path, pubkey: Path) -> int:
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(pubkey),
         "-signature", str(repo / "index.txt.sig"), str(repo / "index.txt")],
        capture_output=True, text=True, check=False,
    )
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
    args = ap.parse_args()

    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"error: not a directory: {repo}", file=sys.stderr)
        return 1
    if not args.key.is_file():
        print(f"error: private key not found: {args.key}", file=sys.stderr)
        return 1
    rc = build_index(repo)
    if rc:
        return rc
    rc = sign_index(repo, args.key)
    if rc:
        return rc
    if args.pubkey:
        return verify_index(repo, args.pubkey)
    return 0


if __name__ == "__main__":
    sys.exit(main())
