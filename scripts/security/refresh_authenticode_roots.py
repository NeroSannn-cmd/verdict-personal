# /// script
# requires-python = ">=3.12"
# ///
"""Fetch the Authenticode root-CA list that signature trust is checked against.

The list is Microsoft's, published in the `mscerts` package on PyPI
(https://github.com/ralphje/mscerts). That package grants no right to
redistribute it, so it is not part of this repository: run this once to put a
copy on your own machine.

    uv run scripts/security/refresh_authenticode_roots.py          # fetch the pinned version
    uv run scripts/security/refresh_authenticode_roots.py --check  # check the local copy, offline

The file is written only if its sha256 matches `_ROOTS_SHA256` in
`analyzers/cert_chain.py`. Without it, signatures are still verified but no file
counts as chaining to a trusted root, and the report says so.

Moving to a newer list is a trust-store change: run with `--version X`, which
prints the new sha256 and writes nothing, compare the certificates, then update
the pin in `cert_chain.py` and `VERSION` here and run again.

Only the standard library is used. Nothing is installed and no package code runs.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

VERSION = "2026.4.30"

_ANALYZERS = (
    Path(__file__).resolve().parents[2] / "apps" / "api" / "src" / "verdict_api" / "analyzers"
)
_TARGET = _ANALYZERS / "_authenticode_roots.pem"
_PIN_SOURCE = _ANALYZERS / "cert_chain.py"
_MEMBER = "mscerts/cacert.pem"
_MAX_BYTES = 8 * 1024 * 1024


def pinned_sha256() -> str:
    found = re.search(r'^_ROOTS_SHA256 = "([0-9a-f]{64})"', _PIN_SOURCE.read_text("utf-8"), re.M)
    if not found:
        raise SystemExit(f"error: no sha256 pin found in {_PIN_SOURCE}")
    return found.group(1)


def _get(url: str) -> bytes:
    if not url.startswith(("https://pypi.org/", "https://files.pythonhosted.org/")):
        raise SystemExit(f"error: refusing to fetch {url}")
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - https checked above
        body = response.read(_MAX_BYTES + 1)
    if len(body) > _MAX_BYTES:
        raise SystemExit(f"error: response over {_MAX_BYTES} bytes")
    return body


def fetch_pem(version: str) -> bytes:
    """Return cacert.pem from the mscerts wheel of ``version``."""
    if not re.fullmatch(r"[0-9][0-9A-Za-z.]{0,31}", version):
        raise SystemExit("error: not a version number")
    files = json.loads(_get(f"https://pypi.org/pypi/mscerts/{version}/json"))["urls"]
    wheels = [f for f in files if f["packagetype"] == "bdist_wheel"]
    if not wheels:
        raise SystemExit(f"error: mscerts {version} has no wheel")
    wheel = _get(wheels[0]["url"])
    if hashlib.sha256(wheel).hexdigest() != wheels[0]["digests"]["sha256"]:
        raise SystemExit("error: the wheel does not match the sha256 PyPI lists for it")
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        if archive.getinfo(_MEMBER).file_size > _MAX_BYTES:
            raise SystemExit(f"error: {_MEMBER} is over {_MAX_BYTES} bytes")
        return archive.read(_MEMBER)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", default=VERSION, help=f"mscerts version (default {VERSION})")
    ap.add_argument("--check", action="store_true", help="check the local copy; no network")
    args = ap.parse_args(argv)
    pin = pinned_sha256()

    if args.check:
        if not _TARGET.is_file():
            print("CHECK FAILED: no local root list", file=sys.stderr)
            return 1
        actual = hashlib.sha256(_TARGET.read_bytes()).hexdigest()
        if actual != pin:
            print(f"CHECK FAILED: sha256 {actual}, pinned {pin}", file=sys.stderr)
            return 1
        print(f"CHECK OK: {pin}")
        return 0

    pem = fetch_pem(args.version)
    actual = hashlib.sha256(pem).hexdigest()
    if actual != pin:
        print(
            f"not written: mscerts {args.version} has sha256 {actual}, pinned {pin}",
            file=sys.stderr,
        )
        return 1
    _TARGET.write_bytes(pem)
    print(f"wrote {_TARGET} ({pem.count(b'BEGIN CERTIFICATE')} certificates)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
