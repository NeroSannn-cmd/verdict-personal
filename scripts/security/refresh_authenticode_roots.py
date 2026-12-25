#!/usr/bin/env python3
"""Refresh the vendored Authenticode root-CA bundle from `mscerts`.

What this is
------------
``apps/api/src/verdict_api/analyzers/_authenticode_roots.pem`` is a byte-identical
copy of ``cacert.pem`` from the `mscerts` package — Ralph Broenink's published
mirror of Microsoft's Authenticode trust list (the same root set Windows uses to
validate code-signing chains). ``analyzers.cert_chain`` path-validates a
verified signature's leaf cert up to one of these roots to produce the GENERAL
"reputably signed" (Tier-1) trust signal.

We vendor the bundle (rather than taking `mscerts` as a runtime dependency) so
that (a) the analyzer has no network dependency, (b) the exact trust anchors are
reviewable in-tree, and (c) ``cert_chain`` can pin the bundle's sha256 and fail
closed if it ever drifts. This script is the sanctioned way to update it.

Provenance of the CURRENT vendored bundle
-----------------------------------------
    source package : mscerts (PyPI) — https://github.com/ralphje/mscerts
    package version: 2026.4.30
    file           : mscerts/cacert.pem
    bytes          : 1023090
    certificates   : 515
    sha256         : da30fb36244bc5163bcf2be26343d2ac1a268a568058001a97c965c512f03a17
    license        : MPL-2.0 (the upstream package; the certs themselves are
                     public CA roots and not copyrightable)
    vendored on    : 2026-06-27

Usage
-----
    # Refresh to the latest mscerts on PyPI (downloads into a temp dir, writes
    # the PEM, prints the new sha256 to paste into cert_chain._ROOTS_SHA256):
    python -m uv run python scripts/security/refresh_authenticode_roots.py

    # Pin a specific version:
    python -m uv run python scripts/security/refresh_authenticode_roots.py --version 2026.4.30

    # Verify-only: confirm the vendored file still matches what mscerts ships
    # for the pinned version, without writing (CI / audit use). Exit 0 = match.
    python -m uv run python scripts/security/refresh_authenticode_roots.py --check

After refreshing you MUST:
  1. Update ``_ROOTS_SHA256`` in
     ``apps/api/src/verdict_api/analyzers/cert_chain.py`` to the printed value.
  2. Update the "Provenance of the CURRENT vendored bundle" block above.
  3. Update the sha256 pin asserted in
     ``apps/api/tests/analyzers/test_cert_chain.py``.
  4. Re-run the API test suite + the 4-agent push audit (a new root bundle is a
     trust-store change and must be diffed deliberately).

This script shells out to ``pip download`` for a single, hash-checkable wheel; it
performs NO install and runs no package code.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_VENDORED_PEM = (
    _REPO_ROOT
    / "apps"
    / "api"
    / "src"
    / "verdict_api"
    / "analyzers"
    / "_authenticode_roots.pem"
)
_MEMBER = "mscerts/cacert.pem"


def _download_cacert_pem(version: str | None) -> bytes:
    """Download the mscerts wheel into a temp dir and extract cacert.pem bytes.

    No install, no package code executed — just ``pip download --no-deps`` of a
    single wheel, then a zip read.
    """
    spec = f"mscerts=={version}" if version else "mscerts"
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cmd = [
            sys.executable, "-m", "pip", "download",
            "--no-deps", "--only-binary=:all:",
            "--dest", str(tmp), spec,
        ]
        print(f"$ {' '.join(cmd)}", file=sys.stderr)
        subprocess.run(cmd, check=True)
        wheels = sorted(tmp.glob("mscerts-*.whl"))
        if not wheels:
            raise SystemExit("error: no mscerts wheel was downloaded")
        wheel = wheels[-1]
        print(f"extracted from: {wheel.name}", file=sys.stderr)
        with zipfile.ZipFile(wheel) as zf:
            return zf.read(_MEMBER)


def _summarise(pem: bytes) -> str:
    return (
        f"  bytes        : {len(pem)}\n"
        f"  certificates : {pem.count(b'BEGIN CERTIFICATE')}\n"
        f"  sha256       : {hashlib.sha256(pem).hexdigest()}"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", default=None, help="pin a specific mscerts version")
    ap.add_argument(
        "--check",
        action="store_true",
        help="verify-only: compare upstream to the vendored file, write nothing",
    )
    args = ap.parse_args()

    pem = _download_cacert_pem(args.version)
    upstream_sha = hashlib.sha256(pem).hexdigest()
    print("upstream mscerts/cacert.pem:", file=sys.stderr)
    print(_summarise(pem), file=sys.stderr)

    if args.check:
        if not _VENDORED_PEM.exists():
            print("CHECK FAILED: vendored bundle is missing", file=sys.stderr)
            return 1
        vendored = _VENDORED_PEM.read_bytes()
        vendored_sha = hashlib.sha256(vendored).hexdigest()
        if vendored_sha == upstream_sha:
            print(f"CHECK OK: vendored bundle matches upstream ({upstream_sha})")
            return 0
        print(
            "CHECK FAILED: vendored bundle differs from upstream\n"
            f"  vendored: {vendored_sha}\n  upstream: {upstream_sha}",
            file=sys.stderr,
        )
        return 1

    _VENDORED_PEM.write_bytes(pem)
    print(f"\nwrote {_VENDORED_PEM.relative_to(_REPO_ROOT)}")
    print(
        "\nNEXT: update _ROOTS_SHA256 in analyzers/cert_chain.py and the sha256\n"
        f"pin in tests/analyzers/test_cert_chain.py to:\n  {upstream_sha}\n"
        "then update the provenance block in this script and re-run the audit."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
