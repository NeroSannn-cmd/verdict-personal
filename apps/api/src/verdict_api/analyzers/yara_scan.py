"""YARA scanner for /v1/analyze.

Design:
- Rules compiled ONCE at module import (cached). Compilation is the expensive
  step (~5–20 ms per rule); we don't want to pay it on every analyze request.
- Graceful skip if ``yara`` import fails — Alpine's default ``apk`` doesn't
  ship libyara, and we'd rather ship YARA-disabled than block the deploy on
  Dockerfile churn. Operators who want YARA enable it by ensuring yara-python
  installs cleanly in the deployment image; the module otherwise no-ops.
- Match results stripped of per-string offsets / match strings before
  serialisation. Two reasons:
    1. Bloats the response (a single rule with $a = /./ can return MB).
    2. Per-string match positions leak rule internals — an adversarial sample
       could be probed against the API to bisect rule conditions. We expose
       rule name + meta + tags only.

A UTF-16 file with a byte order mark is also scanned as the UTF-8 it decodes to,
so that rules written for single-byte strings read its text too.

Resource bounds:
- Scan timeout (5 s) — defends against pathological rules with catastrophic
  backtracking against a 25 MB sample.
- Max hits in response (16) — same rationale as the strings/imports caps.

Rule loading: walks `apps/api/rules/*.yar` at module import. A future commit
can add a `rules/yaraforge/` subdir loaded the same way once we have a
supply-chain process for vetting external rule packs.
"""

from __future__ import annotations

import logging
import pathlib
from typing import Any

from verdict_api.schemas.analysis import YaraHit

logger = logging.getLogger("verdict.analyzers.yara_scan")

# Where to find .yar files. Resolved relative to the apps/api package root so
# the path is stable whether we're running tests, dev server, or in-container.
_RULES_DIR = pathlib.Path(__file__).parent.parent.parent.parent / "rules"

# Per-scan limits
_SCAN_TIMEOUT_SEC = 5
_MAX_HITS = 16
_MAX_SCAN_BYTES = 32 * 1024 * 1024  # defence-in-depth on 25 MB route cap
_UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")


class _RuleSet:
    """Module-singleton holder for the compiled YARA ruleset.

    Lazy-init: we don't try to compile rules until first call to ``scan()``.
    A test that doesn't exercise YARA shouldn't pay the compile cost OR be
    forced to install yara-python.
    """

    _compiled: Any = None       # one yara.Rules per rule file, once loaded
    _load_error: str | None = None
    _loaded: bool = False

    @classmethod
    def get(cls):
        if cls._loaded:
            return cls._compiled, cls._load_error
        cls._loaded = True

        try:
            import yara  # type: ignore[import-untyped]
        except ImportError as e:
            cls._load_error = f"yara: import failed ({e.__class__.__name__})"
            logger.info(
                "YARA scanning DISABLED — yara-python not installed. "
                "Install it with: uv sync --extra yara"
            )
            return None, cls._load_error

        if not _RULES_DIR.is_dir():
            cls._load_error = f"yara: rules dir not found at {_RULES_DIR}"
            logger.warning(cls._load_error)
            return None, cls._load_error

        rule_files = sorted(_RULES_DIR.glob("*.yar")) + sorted(_RULES_DIR.glob("*.yara"))
        if not rule_files:
            cls._load_error = "yara: no .yar files in rules dir"
            return None, cls._load_error

        try:
            # Compiled apart, so that a file which hits the time limit does not
            # take the hits of the others with it.
            cls._compiled = [yara.compile(filepaths={p.stem: str(p)}) for p in rule_files]
            logger.info("YARA compiled %d rule file(s) from %s", len(rule_files), _RULES_DIR)
        except Exception as e:  # noqa: BLE001
            # yara.SyntaxError / yara.Error — don't leak rule text in the
            # message, the exception class name is enough.
            cls._load_error = f"yara: compile failed ({e.__class__.__name__})"
            logger.warning(cls._load_error)
            cls._compiled = None

        return cls._compiled, cls._load_error


def is_enabled() -> bool:
    """Whether the YARA pipeline is wired and rules loaded.

    The route uses this to surface 'yara_skipped: <reason>' in the response
    errors[] list — visible to operators without spamming the dashboard.
    """
    compiled, err = _RuleSet.get()
    return compiled is not None and err is None


def get_load_error() -> str | None:
    """Reason YARA is disabled, if it is. Used by the route to populate the
    errors[] field with a stable diagnostic string."""
    _RuleSet.get()
    return _RuleSet._load_error


def scan(data: bytes) -> tuple[list[YaraHit], list[str]]:
    """Run the compiled ruleset against ``data``.

    Args:
        data: full file contents.

    Returns:
        (hits, errors). Empty hits with no errors means "scanner ran, nothing
        matched". Empty hits with an error means "scanner couldn't run".
    """
    if not data:
        return [], []
    if len(data) > _MAX_SCAN_BYTES:
        return [], [f"yara: skipped, size {len(data)} > {_MAX_SCAN_BYTES}"]

    compiled, load_err = _RuleSet.get()
    if compiled is None:
        # Surface the load error once per scan — caller decides whether to
        # propagate it. Tests for "yara not installed" hinge on this string.
        return [], [load_err or "yara: not loaded"]

    matches: list[Any] = []
    errors: list[str] = []
    views = [data]
    if data.startswith(_UTF16_MARKS):
        decoded = data.decode("utf-16", errors="replace").encode("utf-8")
        if len(decoded) > _MAX_SCAN_BYTES:
            errors.append("yara: the decoded text is too large to scan")
        else:
            views.append(decoded)
    for rules in compiled:
        for view in views:
            try:
                matches.extend(rules.match(data=view, timeout=_SCAN_TIMEOUT_SEC))
            except Exception as e:  # noqa: BLE001
                # yara.TimeoutError, yara.Error — absorb, don't blow the request.
                errors.append(f"yara.match: {e.__class__.__name__}")

    hits: list[YaraHit] = []
    seen: set[str] = set()
    for m in matches:
        if len(hits) >= _MAX_HITS:
            break
        try:
            # A rule split over two files (see verdict_downloader.yar) is one finding.
            if str(m.rule) in seen:
                continue
            # Stringify meta values — YARA returns int / bytes / str depending
            # on the rule. Pydantic field wants str:str. Bound each value to
            # 256 chars to defend a `meta: description = "<huge string>"` rule
            # from bloating the response.
            meta = {k: str(v)[:256] for k, v in (m.meta or {}).items()}
            tags = [str(t)[:64] for t in (m.tags or [])][:8]
            hits.append(
                YaraHit(
                    rule=str(m.rule),
                    namespace=str(getattr(m, "namespace", "default") or "default"),
                    tags=tags,
                    meta=meta,
                )
            )
            seen.add(str(m.rule))
        except Exception as e:  # noqa: BLE001
            # One malformed match shouldn't drop the whole response — skip it.
            logger.debug("yara hit shape error: %s", e)
            continue

    return hits, errors
