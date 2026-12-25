"""Seed the known-good OS-binary allowlist from a clean Windows reference box.

Generates the entries spliced into
``apps/api/src/verdict_api/enrichment/known_good.py`` between the
``# <<< SEED_START >>>`` / ``# <<< SEED_END >>>`` markers.

Trust gates applied to every candidate before it is allowed into the seed:

  1. **Canonical path** — read only from ``C:\\Windows\\System32`` (or the
     ``%SystemRoot%`` equivalent). We never hash an arbitrary file.
  2. **Absent from the CTI malicious mirror** — the candidate's
     sha256 is looked up against ``cti.iocs`` using the SAME code path the live
     analyzer uses (``enrichment.cti.lookup_iocs``). A hash that is known-bad is
     refused — never whitelisted.
  3. **Provenance recorded** — OS build + embedded Authenticode signer CN (None
     for catalog-signed binaries, which is normal and expected).

This is a DEV SEED. The authoritative production source is the NIST NSRL RDS;
this script exists so the beta has correct positive trust for the handful of
binaries that actually come up (e.g. the real ``cmd.exe``), with zero false
trust for anything else.

Run (from repo root), with the api venv so deps + DATABASE_URL resolve:

    PYTHONUTF8=1 PYTHONIOENCODING=utf-8 \\
      apps/api/.venv/Scripts/python.exe scripts/ops/seed_known_good.py

Add ``--write`` to splice the result into known_good.py; without it the script
prints the generated block and a per-candidate report to stdout only (dry run).
Read-only against the DB either way.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
API_SRC = REPO_ROOT / "apps" / "api" / "src"
API_ENV = REPO_ROOT / "apps" / "api" / ".env"
KNOWN_GOOD_PY = API_SRC / "verdict_api" / "enrichment" / "known_good.py"

SEED_START = "    # <<< SEED_START >>>"
SEED_END = "    # <<< SEED_END >>>"

# Curated set of well-known System32 binaries. Names only — the script reads
# each from the canonical System32 directory, so a name like "cmd.exe" can
# never be redirected to an attacker-chosen path. Files that don't exist or
# can't be read are skipped with a note (some vary by Windows edition).
CANDIDATE_NAMES = [
    "cmd.exe",
    "conhost.exe",
    "powershell.exe",
    "notepad.exe",
    "explorer.exe",          # actually in %SystemRoot%, handled below
    "svchost.exe",
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "advapi32.dll",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "reg.exe",
    "net.exe",
    "ipconfig.exe",
    "tasklist.exe",
    "whoami.exe",
    "taskmgr.exe",
    "calc.exe",
]


def _load_env() -> None:
    """Load apps/api/.env into the environment so DATABASE_URL resolves the
    same way the running API does. Never prints any value."""
    try:
        from dotenv import load_dotenv
    except Exception:  # noqa: BLE001
        return
    if API_ENV.exists():
        load_dotenv(API_ENV)


def _candidate_paths() -> list[Path]:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    system32 = system_root / "System32"
    paths: list[Path] = []
    for name in CANDIDATE_NAMES:
        # explorer.exe lives in %SystemRoot% itself, not System32.
        base = system_root if name == "explorer.exe" else system32
        paths.append(base / name)
    return paths


async def _absent_from_cti(sha256: str) -> bool | None:
    """True if sha256 is NOT in the CTI malicious mirror; False if it IS;
    None if the DB is unreachable (treated as a HARD skip — we won't seed a
    hash we couldn't clear)."""
    from verdict_api.db.pool import get_pool
    from verdict_api.enrichment.cti import lookup_iocs

    pool = await get_pool()
    if pool is None:
        return None
    try:
        matches = await lookup_iocs({"hashes": [sha256]})
    except Exception:  # noqa: BLE001
        return None
    return len(matches) == 0


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--write",
        action="store_true",
        help="splice the generated block into known_good.py (default: dry run)",
    )
    args = ap.parse_args()

    _load_env()
    sys.path.insert(0, str(API_SRC))

    from verdict_api.analyzers import authenticode as ac

    # OS build provenance, e.g. "Windows 11 26200".
    os_build = _detect_os_build()

    entries: dict[str, dict[str, str | None]] = {}
    report: list[str] = []

    for path in _candidate_paths():
        name = path.name
        if not path.exists():
            report.append(f"  SKIP  {name:18s} not present at {path}")
            continue
        try:
            data = path.read_bytes()
        except Exception as e:  # noqa: BLE001
            report.append(f"  SKIP  {name:18s} unreadable ({e.__class__.__name__})")
            continue

        sha = hashlib.sha256(data).hexdigest()
        sig = ac.inspect_bytes(data)

        cti_clear = await _absent_from_cti(sha)
        if cti_clear is None:
            report.append(
                f"  SKIP  {name:18s} CTI unreachable — refusing to seed "
                "(cannot clear hash)"
            )
            continue
        if cti_clear is False:
            report.append(
                f"  REFUSE {name:17s} sha256 IS IN the CTI malicious mirror — "
                "NOT whitelisting"
            )
            continue

        entries[sha] = {
            "name": name,
            "os_build": os_build,
            "signer": sig.signer_common_name,
        }
        signer_note = sig.signer_common_name or "(catalog-signed, no embedded sig)"
        report.append(f"  OK    {name:18s} {sha[:16]}…  signer={signer_note}")

    print(f"OS build: {os_build}")
    print(f"Candidates scanned: {len(CANDIDATE_NAMES)}  seeded: {len(entries)}\n")
    print("\n".join(report))

    block = _render_block(entries)
    print("\n--- generated seed block ---\n")
    print(block)

    if args.write:
        _splice(block)
        print(f"\nWrote {len(entries)} entries into {KNOWN_GOOD_PY}")
    else:
        print("\n(dry run — re-run with --write to splice into known_good.py)")
    return 0


def _detect_os_build() -> str:
    try:
        import platform

        rel = platform.release()  # e.g. "11"
        ver = platform.version()  # e.g. "10.0.26200"
        build = ver.split(".")[-1] if ver else "?"
        return f"Windows {rel} {build}"
    except Exception:  # noqa: BLE001
        return "Windows (unknown build)"


def _render_block(entries: dict[str, dict[str, str | None]]) -> str:
    lines = [SEED_START]
    for sha, meta in sorted(entries.items(), key=lambda kv: str(kv[1]["name"])):
        name = _pylit(meta["name"])
        os_build = _pylit(meta["os_build"])
        signer = _pylit(meta["signer"])
        lines.append(
            f'    "{sha}": KnownGoodEntry('
            f"name={name}, os_build={os_build}, signer={signer}),"
        )
    lines.append(SEED_END)
    return "\n".join(lines)


def _pylit(v: str | None) -> str:
    if v is None:
        return "None"
    # Names/signers are OS-derived constants; still escape defensively.
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _splice(block: str) -> None:
    text = KNOWN_GOOD_PY.read_text(encoding="utf-8")
    start = text.index(SEED_START)
    end = text.index(SEED_END) + len(SEED_END)
    new_text = text[:start] + block + text[end:]
    KNOWN_GOOD_PY.write_text(new_text, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
