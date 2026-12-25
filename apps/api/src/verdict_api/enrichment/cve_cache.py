"""Bounded in-memory cache of CVE grounding results, keyed by CVE id.

Avoids asking OSV and NVD again for an id seen earlier in this run. Confirmed
ids are kept longer than unconfirmed ones, which are re-checked sooner.
"""

from __future__ import annotations

import re
import time
from collections import OrderedDict

from verdict_api.schemas.analysis import CveFinding

FOUND_TTL_SECONDS = 30 * 24 * 3600
NOT_FOUND_TTL_SECONDS = 6 * 3600
MAX_ENTRIES = 512

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_items: OrderedDict[str, tuple[float, CveFinding]] = OrderedDict()
_now = time.monotonic


def clear() -> None:
    _items.clear()


async def get_cached_cves(cve_ids: list[str]) -> dict[str, CveFinding]:
    """The fresh cached findings among ``cve_ids``, keyed by uppercased id."""
    out: dict[str, CveFinding] = {}
    for cve_id in cve_ids:
        key = (cve_id or "").upper()
        entry = _items.get(key)
        if entry is None:
            continue
        stored_at, finding = entry
        ttl = FOUND_TTL_SECONDS if finding.found else NOT_FOUND_TTL_SECONDS
        if _now() - stored_at > ttl:
            del _items[key]
            continue
        out[key] = finding.model_copy(deep=True)
    return out


async def put_cached_cves(findings: list[CveFinding]) -> None:
    """Remember freshly grounded findings; the oldest are dropped past the cap."""
    for finding in findings:
        if not _CVE_RE.match(finding.cve_id or ""):
            continue
        key = finding.cve_id.upper()
        _items.pop(key, None)
        _items[key] = (_now(), finding.model_copy(deep=True))
        while len(_items) > MAX_ENTRIES:
            _items.popitem(last=False)
