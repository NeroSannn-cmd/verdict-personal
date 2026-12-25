"""ReferenceSync — keep Verdict's vendored detection-rule corpus honest over time.

The detection pack grounds every behavioral rule on a real upstream community
rule vendored under a permissive licence (see
``apps/api/src/verdict_api/detections/reference/``). Upstream rules are not
static: they get improved, deleted, or **relicensed** (Elastic relicensed its
whole stack — exactly the failure mode that would silently poison us). A
product can't let that rot. This tool is the permanent freshness + integrity
guard.

Three modes
-----------
* ``--verify`` (offline, fast). For every active index entry: the vendored file
  exists, is non-empty, and its SHA-256 matches the ``content_sha256`` pinned in
  the index. Catches tamper / bad merge / un-reviewed edits. Exit 2 on any
  mismatch, 1 on unpinned entries, 0 if clean. Safe to run in CI / pre-push.

* ``--check`` (online, read-only). Fetches each entry's ``source_url`` and
  compares it to the pinned hash:
    - ``UNCHANGED`` — upstream identical to our pin.
    - ``DRIFTED``   — upstream changed; our copy is stale (improved logic
                      available, or upstream regressed — a human must decide).
    - ``GONE``      — upstream 404 (rule deleted / repo moved).
    - ``RELICENSED``— the source repo's LICENSE no longer matches the licence we
                      vendor under (the Elastic scenario).
  Read-only: touches no files. Exit 2 on GONE/RELICENSED, 1 on DRIFT, 0 clean,
  and (if ``DISCORD_WEBHOOK_URL`` is set) posts an alert on any breach. This is
  the scheduled job.

* ``--apply`` (online, writes LOCAL files only — never git). Bootstraps/pins
  unpinned entries (download → write → record ``content_sha256`` +
  ``fetched_utc`` + ``upstream_commit``), refreshes ``DRIFTED`` entries (and
  prints a unified diff so the human reviews the change in the commit), and
  ``quarantine``s ``GONE``/``RELICENSED`` entries (kept in the index for the
  audit trail; the loader skips them). It deliberately does **not** commit:
  every corpus change must go through the normal review + 4-gate audit, per the
  repo's supply-chain rule (never silently pull external content into a build).

Scheduling
----------
Wired daily via ``scripts/detections/run-reference-sync.cmd`` +
``verdict-reference-sync-task.xml`` (Windows Task Scheduler), mirroring the CTI
freshness watchdog. The scheduled run is ``--check`` only — it alerts, it does
not mutate. A human runs ``--apply`` deliberately and reviews the diff.

Usage
-----
    python scripts/detections/sync_references.py --verify
    python scripts/detections/sync_references.py --check
    python scripts/detections/sync_references.py --apply
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import logging
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("verdict.detections.sync")

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REF_DIR = _REPO_ROOT / "apps" / "api" / "src" / "verdict_api" / "detections" / "reference"
_INDEX_PATH = _REF_DIR / "index.json"

# Mirror the loader's allowlist so apply/check can't introduce a bad licence.
_ALLOWED_LICENSES = frozenset({"DRL-1.1", "Apache-2.0", "MIT"})

_FETCH_TIMEOUT = 20         # seconds
_MAX_FETCH_BYTES = 1_000_000  # 1 MB — a single rule file is never close to this
# Every approved source (SigmaHQ, Splunk, Azure-Sentinel, ReversingLabs) and
# every relicense probe is a canonical GitHub raw URL. Pinning the fetch host to
# this one name is the SSRF / local-file-read guard: a file://, http://, or
# internal-host URL smuggled into index.json can never reach urlopen.
_ALLOWED_FETCH_HOST = "raw.githubusercontent.com"
# Cloudflare in front of github/discord rejects the default urllib UA; spoof a
# normal one (same fix the CTI watchdog uses for discord).
_UA = "Mozilla/5.0 (compatible; VerdictReferenceSync/1.0; +http://localhost:3000)"

# Per-source LICENSE probes for relicense detection: (license_url, marker,
# expected_spdx). Every vendored source has a single repo LICENSE, so all four
# are probed — a marker that no longer appears (or a 404) is treated as a
# relicense that must STOP shipping until a human re-reviews.
_RELICENSE_PROBES: dict[str, tuple[str, str, str]] = {
    "SigmaHQ": (
        "https://raw.githubusercontent.com/SigmaHQ/sigma/master/LICENSE",
        "Detection Rule License",
        "DRL-1.1",
    ),
    "Splunk ESCU": (
        "https://raw.githubusercontent.com/splunk/security_content/develop/LICENSE",
        "Apache License",
        "Apache-2.0",
    ),
    "Microsoft Sentinel": (
        "https://raw.githubusercontent.com/Azure/Azure-Sentinel/master/LICENSE",
        "MIT License",
        "MIT",
    ),
    "reversinglabs/reversinglabs-yara-rules": (
        "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/LICENSE",
        # Repo LICENSE is MIT but has no "MIT License" header — match the
        # distinctive MIT permission-grant clause instead.
        "Permission is hereby granted",
        "MIT",
    ),
    "Neo23x0/signature-base": (
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/LICENSE",
        "Detection Rule License",
        "DRL-1.1",
    ),
}


def _canon_hash(data: bytes | str) -> str:
    """SHA-256 over newline-canonical (LF) content.

    Git's ``autocrlf`` on Windows can rewrite line endings on checkout, and the
    Python loader reads vendored files in text mode (universal newlines → LF).
    Hashing raw bytes would therefore be platform-dependent. We normalise
    CRLF/CR → LF before hashing so the pin is stable across OSes and matches the
    loader's integrity check exactly.
    """
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    canon = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _allowed_fetch_url(url: str) -> bool:
    """True only for ``https://raw.githubusercontent.com/...`` URLs.

    Enforced BEFORE the request is opened so a non-https scheme (``file://``,
    ``http://``) or an internal/attacker host smuggled into index.json can never
    reach urlopen. The host compare is exact (``hostname`` is already lowercased
    and port-stripped by urlsplit), so ``raw.githubusercontent.com.evil.test``
    or ``user@raw...@evil`` userinfo tricks don't slip through.
    """
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and parsed.hostname == _ALLOWED_FETCH_HOST


def _fetch(url: str) -> tuple[int, bytes | None]:
    """GET ``url``. Returns (status, body) or (status, None) on error/oversize.

    Refuses anything outside the https + raw.githubusercontent.com allowlist
    *before* opening the connection — the scheme/host guard must run pre-fetch
    or it protects nothing.
    """
    if not _allowed_fetch_url(url):
        logger.error("  refusing non-allowlisted url: %s", url)
        return 0, None
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=_FETCH_TIMEOUT) as resp:  # noqa: S310 — scheme+host allowlisted above
            body = resp.read(_MAX_FETCH_BYTES + 1)
            if len(body) > _MAX_FETCH_BYTES:
                logger.error("  oversize response (>1MB): %s", url)
                return 0, None
            return resp.status, body
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        logger.error("  fetch error for %s: %s", url, e)
        return 0, None


def _load_index() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    data = json.loads(_INDEX_PATH.read_text(encoding="utf-8"))
    refs = data.get("references", [])
    if not isinstance(refs, list):
        refs = []
    return data, refs


def _save_index(data: dict[str, Any]) -> None:
    _INDEX_PATH.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _active(refs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in refs if isinstance(r, dict) and not r.get("quarantined")]


def _safe_ref_path(rel: str) -> Path | None:
    """Resolve ``rel`` under the corpus dir, or None if it escapes it.

    Mirrors the loader's path-traversal guard
    (``reference/__init__.py``) so a tampered index.json ``file`` value —
    ``../../…`` or an absolute path — can never make the writer create, or the
    reader hash, a file outside the vendored corpus.
    """
    # Normalise Windows-style separators before resolving so the guard is
    # platform-independent. On Linux a backslash is a literal filename char,
    # so a value like ``..\..\..\x`` would otherwise resolve to one in-corpus
    # component and slip past containment — yet the same index.json traverses
    # on Windows. Fold ``\`` to ``/`` so such a value is rejected everywhere.
    rel = rel.replace("\\", "/")
    ref_root = _REF_DIR.resolve()
    path = (ref_root / rel).resolve()
    if path != ref_root and ref_root not in path.parents:
        return None
    return path


# --------------------------------------------------------------------------- #
# verify (offline)                                                            #
# --------------------------------------------------------------------------- #
def cmd_verify(refs: list[dict[str, Any]]) -> int:
    worst = 0
    for r in _active(refs):
        rel = str(r.get("file", "?"))
        path = _safe_ref_path(rel)
        if path is None:
            logger.error("ESCAPES   %s — path escapes corpus dir", rel)
            worst = max(worst, 2)
            continue
        if not path.is_file():
            logger.error("MISSING   %s — vendored file not found", rel)
            worst = max(worst, 2)
            continue
        content = path.read_bytes()
        if not content.strip():
            logger.error("EMPTY     %s", rel)
            worst = max(worst, 2)
            continue
        pinned = str(r.get("content_sha256", ""))
        if not pinned:
            logger.warning("UNPINNED  %s — no content_sha256 (run --apply to pin)", rel)
            worst = max(worst, 1)
            continue
        actual = _canon_hash(content)
        if actual != pinned:
            logger.error("MISMATCH  %s — file %s != index %s", rel, actual[:12], pinned[:12])
            worst = max(worst, 2)
        else:
            logger.info("OK        %s", rel)
        if str(r.get("license", "")) not in _ALLOWED_LICENSES:
            logger.error("BADLICENSE %s — %r not in allowlist", rel, r.get("license"))
            worst = max(worst, 2)
    logger.info("verify: %s", "CLEAN" if worst == 0 else f"issues (exit {worst})")
    return worst


# --------------------------------------------------------------------------- #
# check (online, read-only)                                                   #
# --------------------------------------------------------------------------- #
def _relicense_status(source: str, cache: dict[str, str]) -> str | None:
    """Return 'RELICENSED' if a source's repo LICENSE no longer matches, else None."""
    probe = _RELICENSE_PROBES.get(source)
    if probe is None:
        return None  # no probe for this source — manual review at vendor time
    if source in cache:
        return cache[source]
    url, marker, _spdx = probe
    status, body = _fetch(url)
    verdict = None
    if status == 200 and body is not None:
        if marker.lower() not in body.decode("utf-8", "replace").lower():
            verdict = "RELICENSED"
    elif status == 404:
        verdict = "RELICENSED"  # LICENSE moved/removed — treat as needs-review
    cache[source] = verdict or ""
    return verdict


def cmd_check(refs: list[dict[str, Any]]) -> tuple[int, list[str]]:
    worst = 0
    breaches: list[str] = []
    lic_cache: dict[str, str] = {}
    for r in _active(refs):
        rel = str(r.get("file", "?"))
        src = str(r.get("source", ""))
        src_url = str(r.get("source_url", ""))
        pinned = str(r.get("content_sha256", ""))

        # Relicense probe (per source, cached).
        if _relicense_status(src, lic_cache) == "RELICENSED":
            logger.error("RELICENSED %s — %s LICENSE changed; STOP shipping", rel, src)
            breaches.append(f"RELICENSED {rel} ({src})")
            worst = max(worst, 2)

        if not src_url:
            logger.warning("NO-URL    %s — no source_url to check", rel)
            worst = max(worst, 1)
            continue
        status, body = _fetch(src_url)
        if status == 404:
            logger.error("GONE      %s — upstream 404 (%s)", rel, src_url)
            breaches.append(f"GONE {rel}")
            worst = max(worst, 2)
            continue
        if status != 200 or body is None:
            logger.warning("UNREACHABLE %s — status %s", rel, status)
            worst = max(worst, 1)
            continue
        remote = _canon_hash(body)
        if not pinned:
            logger.warning("UNPINNED  %s — run --apply to pin", rel)
            worst = max(worst, 1)
        elif remote != pinned:
            logger.warning("DRIFTED   %s — upstream changed (run --apply to review)", rel)
            breaches.append(f"DRIFTED {rel}")
            worst = max(worst, 1)
        else:
            logger.info("UNCHANGED %s", rel)
    logger.info("check: %s", "CLEAN" if worst == 0 else f"breaches (exit {worst})")
    return worst, breaches


# --------------------------------------------------------------------------- #
# apply (online, writes local files only)                                     #
# --------------------------------------------------------------------------- #
def cmd_apply(data: dict[str, Any], refs: list[dict[str, Any]]) -> int:
    changed = False
    worst = 0
    lic_cache: dict[str, str] = {}
    now = datetime.now(UTC).isoformat(timespec="seconds")
    for r in _active(refs):
        rel = str(r.get("file", "?"))
        src = str(r.get("source", ""))
        src_url = str(r.get("source_url", ""))
        path = _safe_ref_path(rel)
        pinned = str(r.get("content_sha256", ""))

        if path is None:
            logger.error("REFUSE    %s — path escapes corpus dir", rel)
            worst = max(worst, 2)
            continue

        if str(r.get("license", "")) not in _ALLOWED_LICENSES:
            logger.error("REFUSE    %s — licence %r not in allowlist", rel, r.get("license"))
            worst = max(worst, 2)
            continue

        if _relicense_status(src, lic_cache) == "RELICENSED":
            r["quarantined"] = "relicensed-upstream"
            r["quarantined_utc"] = now
            logger.error("QUARANTINE %s — %s relicensed", rel, src)
            changed = True
            worst = max(worst, 2)
            continue

        if not src_url:
            logger.warning("SKIP      %s — no source_url", rel)
            worst = max(worst, 1)
            continue

        status, body = _fetch(src_url)
        if status == 404:
            r["quarantined"] = "upstream-gone"
            r["quarantined_utc"] = now
            logger.error("QUARANTINE %s — upstream 404", rel)
            changed = True
            worst = max(worst, 2)
            continue
        if status != 200 or body is None:
            logger.warning("SKIP      %s — unreachable (%s)", rel, status)
            worst = max(worst, 1)
            continue

        text = body.decode("utf-8", "replace")
        remote_hash = _canon_hash(text)

        if not path.is_file() or not pinned:
            # Bootstrap / pin.
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            r["content_sha256"] = remote_hash
            r["fetched_utc"] = now
            logger.info("PINNED    %s (%s)", rel, remote_hash[:12])
            changed = True
        elif remote_hash != pinned:
            old = path.read_text(encoding="utf-8")
            diff = "".join(
                difflib.unified_diff(
                    old.splitlines(keepends=True),
                    text.splitlines(keepends=True),
                    fromfile=f"a/{rel} (pinned)",
                    tofile=f"b/{rel} (upstream)",
                )
            )
            logger.warning("REFRESHED %s — REVIEW THIS DIFF before committing:\n%s", rel, diff)
            path.write_text(text, encoding="utf-8", newline="\n")
            r["content_sha256"] = remote_hash
            r["fetched_utc"] = now
            changed = True
            worst = max(worst, 1)
        else:
            logger.info("CURRENT   %s", rel)

    if changed:
        _save_index(data)
        logger.info("apply: index updated. REVIEW `git diff`, run tests, then commit through the 4-gate audit.")
    else:
        logger.info("apply: nothing to change.")
    return worst


# --------------------------------------------------------------------------- #
# Discord alert (scheduled --check breach)                                     #
# --------------------------------------------------------------------------- #
def _webhook_url() -> str | None:
    url = os.environ.get("DISCORD_WEBHOOK_URL")
    if url:
        return url
    api_env = _REPO_ROOT / "apps" / "api" / ".env"
    if api_env.is_file():
        for line in api_env.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("DISCORD_WEBHOOK_URL="):
                return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


def _alert(breaches: list[str], exit_code: int) -> None:
    url = _webhook_url()
    if not url or not breaches:
        return
    color = 0xE74C3C if exit_code >= 2 else 0xE67E22
    payload = {
        "embeds": [
            {
                "title": "Detection reference corpus needs attention",
                "description": (
                    "`sync_references.py --check` found upstream changes:\n"
                    + "\n".join(f"• {b}" for b in breaches[:20])
                    + "\n\nRun `python scripts/detections/sync_references.py --apply`, "
                    "review the diff, run tests, and push through the 4-gate audit."
                ),
                "color": color,
            }
        ]
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"User-Agent": _UA, "Content-Type": "application/json"}
    )
    try:
        urllib.request.urlopen(req, timeout=_FETCH_TIMEOUT)  # noqa: S310 — webhook is https
    except (urllib.error.URLError, OSError) as e:
        logger.error("discord alert failed: %s", e)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sync the vendored detection-reference corpus.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--verify", action="store_true", help="offline integrity check")
    g.add_argument("--check", action="store_true", help="online drift/takedown/relicense check (read-only)")
    g.add_argument("--apply", action="store_true", help="pin/refresh/quarantine local files (no commit)")
    args = ap.parse_args(argv)

    if not _INDEX_PATH.is_file():
        logger.error("index.json not found at %s", _INDEX_PATH)
        return 2
    data, refs = _load_index()

    if args.verify:
        return cmd_verify(refs)
    if args.check:
        code, breaches = cmd_check(refs)
        _alert(breaches, code)
        return code
    if args.apply:
        return cmd_apply(data, refs)
    return 2


if __name__ == "__main__":
    sys.exit(main())
