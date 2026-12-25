"""Shared IOC extraction for both alert and analysis pipelines.

Two callers need the same regex set:

1. **/v1/alerts/ingest** — flattens a Wazuh alert JSON into a string and pulls
   out IPv4 / URL / hash / domain candidates for Haiku triage + correlation.
2. **/v1/analyze** (M2) — pulls IOCs from the analyzer outputs: extracted
   strings, PE imports/sections, PDF embedded URIs, Office external
   relationships. Feeds the bundle into the same ``cti.lookup_iocs`` for
   enrichment against the curated CTI feed.

Both must agree on what an IOC *is* — otherwise a domain that lights up the
alert pipeline won't light up the analyse pipeline, and the analyst sees
inconsistent verdicts for the same indicator. One regex set, one private
walker, two public surfaces.

Design contract:
- **Never raises.** Garbage input returns an empty bundle. Defensive because
  the alert payload is attacker-controlled and the analyser inputs are
  attacker-derived.
- **Bounded outputs.** Every IOC list is capped — defends both the response
  envelope size and the downstream LLM prompt budget. Caps mirror what
  ``routes/alerts.py`` shipped before this refactor (16 / 32) so existing
  behaviour is preserved exactly.
- **Private IPs / RFC1918 dropped.** Matches the alerts route's prior
  behaviour. Internal lateral-movement IOCs live in the agent metadata, not
  in the IP soup.
- **Domain noise filter.** Same blocklist as the alerts route — wazuh.*
  internal hostnames slip through the loose domain regex otherwise.
- **Hash lowercased.** The CTI feed stores hashes lowercase; we normalise at
  extraction time so the cti.lookup_iocs join works without per-call .lower().

Why not a third surface for the LLM prompt? The bundle IS the prompt context —
the route passes it through ``IocBundle.model_dump_json()`` directly. The
output cap doubles as the prompt-token cap.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from verdict_api.enrichment._os_artifacts import (
    DOMAIN_SHAPED_OS_ARTIFACTS,
    is_shared_library,
    shared_library_bases,
)
from verdict_api.enrichment._tlds import IANA_TLDS
from verdict_api.schemas.analysis import IocBundle, OleInfo, PdfInfo, PeInfo, StringHit

logger = logging.getLogger("verdict.enrichment.ioc_extract")

# --------------------------------------------------------------------------- #
# Regex set — single source of truth                                          #
# --------------------------------------------------------------------------- #
# These mirror the patterns previously in routes/alerts.py. Loose-but-bounded:
# we'd rather miss the occasional exotic indicator than ship a regex with
# catastrophic backtracking on a 25 MB analyse payload.

_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# IPv6: require at least 2 colon-separated hex groups so we don't false-match
# random `ab:cd` two-byte hex sequences. Covers ::-shortened forms via the
# alternation; mixed (IPv4-mapped) forms aren't worth the regex complexity for
# our use cases.
_RE_IPV6 = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b|"
    r"\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b"
)
_RE_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_RE_HASH = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
# Label count and TLD length are bounded: unbounded repetition is quadratic on
# long dotted junk from an attacker-controlled file.
_RE_DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,32}[a-z]{2,63}\b",
    re.IGNORECASE,
)
# Email — strict enough to avoid matching `co@host` in a log line. Local part
# must have at least one char, TLD at least 2 chars.
_RE_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)

# Private / loopback / link-local — dropped at IP extraction time. Same set
# the alerts route shipped previously.
_PRIVATE_IPV4_PREFIXES = ("0.", "127.", "10.", "192.168.")
_PRIVATE_IPV4_172 = tuple(f"172.{i}." for i in range(16, 32))
# IPv6 noise — loopback / unspecified / link-local. Light filter; the CTI
# feed has no IPv6 enrichment anyway so this is mostly cosmetic.
_PRIVATE_IPV6_PREFIXES = ("::1", "::", "fe80:", "fc00:", "fd")

# 2026-05-21 (analysis hardening — layer 1):
# Network / broadcast IPv4 false-positives. The regex happily matches
# `147.0.0.0` (a netblock prefix, not a host), `10.20.0.0` (network
# address), `192.168.1.255` (broadcast). These show up in PDF / doc text
# layers as fragments of CIDR notations, version strings (`1.0.0.0`),
# page coordinates rounded to integers, chart axis labels. Real network
# IOCs almost never have `.0`-or-`.255` in the host octet. We drop them
# at extraction time so the LLM doesn't waste tokens reasoning about
# version-string noise being a C2.
#
# We DO NOT drop them when the last octet is genuinely non-zero (e.g.
# `147.0.0.42` survives — that's a real Akamai host in 147/8). Only the
# pure network/broadcast shapes die here.
#
# Surfaced 2026-05-21 by the verdict-technical-deck.pdf false-positive
# (`147.0.0.0` extracted from page-coordinate text), proven false-positive
# under analyst review. See CHANGELOG.
def _is_network_or_broadcast_ipv4(ip: str) -> bool:
    try:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        a, b, c, d = (int(p) for p in parts)
        # Reject if octets are out of range — the regex doesn't enforce
        # 0-255 per octet, so we get this guard for free here.
        if not all(0 <= o <= 255 for o in (a, b, c, d)):
            return True  # invalid IP → drop
        # Network shapes: X.0.0.0, X.X.0.0, X.X.X.0
        # Broadcast shapes: X.X.X.255 (limited broadcast) only if the
        # leading octets are all-zero too is a separate case — but in
        # extraction-from-text context any `.0` or `.255` host octet is
        # ~always a netblock / broadcast / wildcard reference, not a host.
        return d == 0 or d == 255
    except (ValueError, TypeError):
        # Anything weird → drop. Regex shouldn't produce this but belt-and-braces.
        return True


# Domain noise — internal Wazuh hostnames + localhost. Matches what the
# alerts route filtered. Lowercased compare on the right side.
_DOMAIN_NOISE = frozenset(
    {
        "wazuh.manager",
        "wazuh.indexer",
        "wazuh.dashboard",
        "localhost.localdomain",
    }
)

# 2026-05-21 (analysis hardening — layer 1):
# Common-abuse TLD set. We use this to gate single-character-first-label
# domains (e.g. `yz.fa`, `q.tk`): they're allowed through ONLY if the
# rightmost TLD is one that's known for abuse / common in real malware
# infrastructure. A `yz.fa` (Faroe Islands ccTLD with a 2-char first
# label) is almost certainly text fragment noise from a PDF text layer
# (hyphenated word break, chart label, citation marker). A `q.tk` is
# also noise-shaped but Tokelau (`.tk`) is one of the top free-TLD
# abuse vectors so we'd rather false-positive than false-negative there.
#
# This is a heuristic, not a guarantee — a sophisticated attacker can
# absolutely register `ab.fa` and use it. The argument is statistical:
# in the bulk of real benign documents, 2-char-first-label + obscure
# TLD is text noise. In the bulk of real malware, the first label is
# longer (`evil-c2`, `update-server`, etc.) OR the TLD is in the abuse
# set. We accept missing the long-tail attacker who picks `ab.fa`
# specifically to evade this filter — the CTI feed catches them.
#
# Surfaced 2026-05-21 by the verdict-technical-deck.pdf false-positive
# (`yz.fa` extracted from PDF text fragment). See CHANGELOG.
_COMMON_ABUSE_TLDS = frozenset(
    {
        # Top free / cheap TLDs frequently abused in phishing / malware infra
        "tk", "ml", "ga", "cf", "gq",  # Freenom set
        "xyz", "top", "club", "site", "online", "icu", "live", "buzz",
        "work", "wtf", "rest", "zip", "mov", "loan", "win", "stream",
        # The big 4 + common business — always allowed regardless of label shape
        "com", "net", "org", "io",
        # Country codes commonly abused
        "ru", "cn", "su", "cc", "ws", "to", "pw", "biz", "info",
        # Dev-shop TLDs commonly seen in legitimate use; not abuse-heavy but
        # we keep them through to avoid false-negatives on real services
        "dev", "app", "tech", "ai", "co",
    }
)


def _is_likely_noise_domain(domain: str) -> bool:
    """Domain heuristic: drop single-char-first-label domains on obscure TLDs.

    See ``_COMMON_ABUSE_TLDS`` rationale block above. Lowercase input.

    Examples that DIE here (return True):
        yz.fa, q.no, ab.li, x.museum
    Examples that PASS (return False):
        ab.com, q.tk, evil.io, x.xyz, mail.google.com
    """
    parts = domain.split(".")
    if len(parts) < 2:
        return True
    first = parts[0]
    tld = parts[-1].lower()
    # Multi-label domains (≥3 labels) are almost always real subdomain
    # paths — let them through regardless of first-label length.
    if len(parts) >= 3:
        return False
    # Two-label domain: enforce the heuristic.
    return len(first) <= 2 and tld not in _COMMON_ABUSE_TLDS

# Rightmost-label denylist — the regex pattern `host.tld` happily matches
# filenames like `simbox.log` or `payload.exe`. The TLD-ish set covers common
# file extensions (logs, archives, binaries, configs, source files) that have
# appeared as false-positive "domains" in Wazuh-forwarded syslog blobs.
_DOMAIN_FILE_EXTENSIONS = frozenset(
    {
        "log", "txt", "csv", "json", "xml", "yml", "yaml", "toml", "ini",
        "cfg", "conf", "env", "sample", "lock", "pid", "dat", "db", "bak",
        "tmp", "old", "swp",
        "exe", "dll", "sys", "bat", "cmd", "ps1", "sh", "py", "rb", "go",
        "java", "ts", "js", "css", "html", "htm",
        "key", "pem", "crt", "pub", "cer", "p12",
        "gz", "zip", "tar", "rar", "7z", "iso",
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "png", "jpg", "jpeg", "gif", "svg", "bmp", "ico",
        "mp3", "mp4", "wav", "avi", "mov",
        "md", "rst",
    }
)

# Caps. Match what routes/alerts.py shipped pre-refactor — bumping any of
# these is a deliberate, separate decision (it widens the prompt + response
# surface for both pipelines).
_CAP_IPV4 = 32
_CAP_IPV6 = 16
_CAP_URL = 16
_CAP_HASH = 16
_CAP_DOMAIN = 32
_CAP_EMAIL = 16

# Defence-in-depth: the corpus the regexes scan over is bounded. A 25 MB PE
# is fine for the analysers but if we asked the regex engine to walk 25 MB
# of text we'd be pushing CPU time. The route hands us strings extracted by
# the strings analyser (already capped at 2048 hits × 512 chars ≈ 1 MB) plus
# small structured fields, so this cap is normally not hit — it's the
# pathological-caller floor.
_MAX_BLOB_BYTES = 4 * 1024 * 1024


# --------------------------------------------------------------------------- #
# Private helpers                                                             #
# --------------------------------------------------------------------------- #


def _is_private_ipv4(ip: str) -> bool:
    return ip.startswith(_PRIVATE_IPV4_PREFIXES) or ip.startswith(_PRIVATE_IPV4_172)


def _is_noise_ipv6(ip: str) -> bool:
    low = ip.lower()
    return any(low.startswith(p) for p in _PRIVATE_IPV6_PREFIXES)


def _flatten(payload: Any) -> str:
    """Walk an arbitrary JSON-like payload to a flat space-joined string for
    regex scanning. Bounded by _MAX_BLOB_BYTES to defend the regex engine
    against pathological 25 MB JSON blobs."""
    parts: list[str] = []
    budget = _MAX_BLOB_BYTES

    def walk(node: Any) -> None:
        nonlocal budget
        if budget <= 0:
            return
        if isinstance(node, str):
            # +1 for the space separator that join() will add.
            n = len(node) + 1
            if n > budget:
                parts.append(node[:budget])
                budget = 0
                return
            parts.append(node)
            budget -= n
        elif isinstance(node, dict):
            for v in node.values():
                if budget <= 0:
                    return
                walk(v)
        elif isinstance(node, list):
            for v in node:
                if budget <= 0:
                    return
                walk(v)
        # else: int/float/bool/None — not a string, can't carry an IOC.

    try:
        walk(payload)
    except Exception as e:  # noqa: BLE001
        # Pathological input (recursive structure, custom __iter__). Don't
        # crash the request — return what we have.
        logger.debug("ioc_extract.flatten: %s", e.__class__.__name__)
    return " ".join(parts)


def _bundle_from_blob(blob: str) -> IocBundle:
    """Run the regex set against a flat string blob and assemble an
    ``IocBundle``. Applies private/noise filters + per-category caps +
    hash-lowercase normalisation."""

    if not blob:
        return IocBundle()

    try:
        ipv4 = sorted(
            {
                m for m in _RE_IPV4.findall(blob)
                if not _is_private_ipv4(m)
                and not _is_network_or_broadcast_ipv4(m)
            }
        )[:_CAP_IPV4]
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.ipv4: %s", e.__class__.__name__)
        ipv4 = []

    try:
        ipv6 = sorted(
            {m for m in _RE_IPV6.findall(blob) if ":" in m and not _is_noise_ipv6(m)}
        )[:_CAP_IPV6]
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.ipv6: %s", e.__class__.__name__)
        ipv6 = []

    try:
        urls = sorted(set(_RE_URL.findall(blob)))[:_CAP_URL]
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.url: %s", e.__class__.__name__)
        urls = []

    try:
        hashes = sorted({h.lower() for h in _RE_HASH.findall(blob)})[:_CAP_HASH]
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.hash: %s", e.__class__.__name__)
        hashes = []

    try:
        raw_domains = {d.lower() for d in _RE_DOMAIN.findall(blob)}
        # OS-artifact discriminator: recover versioned `.so` bases (`libc.so.6`
        # → `libc.so`) once for the whole blob, then drop shared-library /
        # known-loader shapes that collide with real ccTLDs (`.so` Somalia,
        # `.ko`, etc.). See enrichment._os_artifacts for the full rationale —
        # this only ever REMOVES a false-positive "domain", never a real one.
        lib_bases = shared_library_bases(blob)
        cleaned: set[str] = set()
        for d in raw_domains:
            if _RE_IPV4.fullmatch(d) or d in _DOMAIN_NOISE:
                continue
            # Unambiguous shared library / kernel module shape (`libc.so`,
            # `foo.dylib`, `nf_tables.ko`), a base seen versioned elsewhere in
            # the blob (`libc.so` when `libc.so.6` appears), or a known
            # non-`lib` loader (`ld-linux-x86-64.so`) — not a network domain.
            if (
                is_shared_library(d)
                or d in lib_bases
                or d in DOMAIN_SHAPED_OS_ARTIFACTS
            ):
                continue
            # Peel rightmost file-extension labels: `simbox.log` → drop,
            # `payload-evil.example.com.exe` → `payload-evil.example.com`.
            # Preserves smuggled-domain-in-filename indicators while killing
            # plain `name.ext` false positives.
            parts = d.split(".")
            while len(parts) >= 2 and parts[-1] in _DOMAIN_FILE_EXTENSIONS:
                parts.pop()
            if len(parts) < 2:
                continue
            # The rightmost label MUST be a real IANA-registered TLD. This is
            # the principled definition of a "domain" IOC and the single most
            # important false-positive filter: ZIP/Office part names
            # (`presentation.xml.rels`, `slide1.xmlpk` — the `pk` is the
            # PK\x03\x04 ZIP local-file-header signature glued onto the member
            # name by the strings extractor), file fragments
            # (`printersettings1.bin`), and random dotted tokens (`7if.qj`) all
            # have a non-TLD rightmost label, so they are dropped here instead
            # of being mislabelled as domains. See enrichment._tlds for the
            # snapshot + maintenance contract. A stale snapshot can only cause a
            # rare false-negative (a brand-new gTLD), never a false-positive.
            if parts[-1] not in IANA_TLDS:
                continue
            stripped = ".".join(parts)
            if stripped in _DOMAIN_NOISE:
                continue
            # 2026-05-21 layer-1: drop single-char-first-label domains on
            # obscure TLDs (`yz.fa`, `q.no`). See _is_likely_noise_domain
            # rationale block.
            if _is_likely_noise_domain(stripped):
                continue
            cleaned.add(stripped)
        domains = sorted(cleaned)[:_CAP_DOMAIN]
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.domain: %s", e.__class__.__name__)
        domains = []

    try:
        emails = sorted({e.lower() for e in _RE_EMAIL.findall(blob)})[:_CAP_EMAIL]
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.email: %s", e.__class__.__name__)
        emails = []

    return IocBundle(
        ipv4=ipv4,
        ipv6=ipv6,
        domains=domains,
        urls=urls,
        hashes=hashes,
        emails=emails,
    )


# --------------------------------------------------------------------------- #
# Public surface — alert pipeline                                             #
# --------------------------------------------------------------------------- #


def extract_from_alert(payload: Any) -> IocBundle:
    """IOCs from a Wazuh alert JSON payload.

    Flattens the (potentially deeply nested) JSON into a string corpus and
    runs the regex set. Same behaviour as the previous
    ``routes/alerts.py::_extract_iocs`` for ipv4/url/hash/domain — adds
    ipv6/email surfaces that the bundle schema carries.
    """
    blob = _flatten(payload)
    return _bundle_from_blob(blob)


def bundle_to_legacy_dict(bundle: IocBundle) -> dict[str, list[str]]:
    """Adapter for callers that still expect the old four-key dict shape.

    ``routes/alerts.py`` ships ``IngestResponse.iocs: dict[str, list[str]]``
    and external consumers (Wazuh integration, downstream dashboard) parse
    that exact shape. Don't widen it in commit 5 — that's a separate API
    change with its own coordination cost.

    ``enrichment/cti.py::lookup_iocs`` also takes this dict shape. Keeping
    the adapter means cti.py doesn't need to change in this commit.
    """
    return {
        "ipv4": list(bundle.ipv4),
        "urls": list(bundle.urls),
        "hashes": list(bundle.hashes),
        "domains": list(bundle.domains),
    }


# --------------------------------------------------------------------------- #
# Public surface — analyse pipeline                                           #
# --------------------------------------------------------------------------- #


def extract_from_analysis(
    *,
    raw_strings: list[StringHit] | None = None,
    pe: PeInfo | None = None,
    ole: OleInfo | None = None,
    pdf: PdfInfo | None = None,
) -> IocBundle:
    """IOCs from the analyser outputs.

    Sources (in priority order — earlier wins on dedup):
      1. Extracted printable strings (the strings analyser's StringHit list)
      2. PE import DLL names — domain-like ones can sneak in here (rare
         but seen with .dll names like ``api.evil.com``)
      3. Office external relationships (remote template-injection URLs)
      4. PDF embedded filenames + the structured URI list (if pypdf got
         that far)

    We deliberately do NOT re-scan the raw file bytes here. That would
    duplicate the strings analyser and double-cap the cost. The strings
    analyser is the canonical "what printable content was in this file"
    pass; this function is the "turn those strings into typed IOCs" pass.
    """
    parts: list[str] = []

    # 1. Extracted strings — the bulk of the IOC signal in practice.
    if raw_strings:
        for s in raw_strings:
            try:
                parts.append(s.value)
            except Exception:  # noqa: BLE001
                # Pydantic should make this impossible, but the analysers
                # are user-input-driven and we'd rather be paranoid here.
                continue

    # 2. PE imports — DLL names + suspicious-import surface. Imports are
    # mostly Windows API names (CreateProcess, VirtualAlloc) — no IOCs
    # there directly — but DLL names occasionally carry a remote shape.
    if pe is not None:
        if pe.imports:
            parts.extend(pe.imports)
        if pe.suspicious_imports:
            parts.extend(pe.suspicious_imports)

    # 3. Office external relationships — remote template URLs.
    if ole is not None:
        if ole.external_relationships:
            parts.extend(ole.external_relationships)
        # The suspicious-pattern strings rarely carry IOCs but they DO carry
        # base64-encoded blobs which can decode into URLs / hashes. We don't
        # decode here — that's an LLM-prompt-layer job — but feeding the raw
        # string in is safe: regexes won't accidentally match base64 noise.
        if ole.suspicious_patterns:
            parts.extend(ole.suspicious_patterns)

    # 4. PDF embedded filenames + structured embedded info. The /URI list
    # itself isn't carried on PdfInfo in the current schema (pypdf walk
    # only flags presence via has_* booleans); URIs flow through the
    # extracted-strings path instead.
    if pdf is not None and pdf.embedded_filenames:
        parts.extend(pdf.embedded_filenames)

    if not parts:
        return IocBundle()

    # Bound the joined corpus the regex engine sees — extracted strings can
    # be up to ~1 MB combined; chaining other sources rarely adds much, but
    # belt-and-braces.
    blob = " ".join(parts)
    if len(blob) > _MAX_BLOB_BYTES:
        blob = blob[:_MAX_BLOB_BYTES]
    return _bundle_from_blob(blob)


# --------------------------------------------------------------------------- #
# Public surface — IOC context classifier (layer-2 LLM signal)                #
# --------------------------------------------------------------------------- #
#
# 2026-05-21: surfaced by the verdict-technical-deck.pdf false-positive — the
# uploader's own contact details (`analyst@example.org`, `example.org`)
# were extracted as IOCs and the LLM weighted them as threat indicators
# alongside genuinely-noisy features. A security analyst reading the same
# evidence would have classified those as contact information (their context
# in the source text is "Contact us at..." or "Email: ..."), not C2
# infrastructure (which would appear next to "callback", "beacon", "exfil",
# "powershell -enc", etc.).
#
# We can't make that distinction at extraction time because the regex set
# operates on a flattened blob. But we CAN re-scan the original string list
# AFTER extraction to classify each IOC's surrounding context. The result is
# passed to the LLM as a side-channel signal: the IocBundle response shape
# (sent to the dashboard) stays identical, but the triage prompt sees each
# IOC paired with a context tag.
#
# This is a heuristic and deliberately conservative: when in doubt, return
# "neutral" and let the LLM make the call. Hard-coded "contact" is only
# returned when the IOC sits within 64 chars of an unambiguous contact-info
# token; "malware" is only returned when it sits near a clearly-bad token
# (C2, beacon, exfil, payload, shellcode, encoded-powershell signature).

# Contact-info context tokens. Case-insensitive substring match in ±64 char
# window around the IOC value in the source strings.
_CONTACT_TOKENS = frozenset({
    "contact", "email", "e-mail", "phone", "tel:", "tel ", "mailto:",
    "address", "office", "headquarters", "hq", "team", "founder",
    "co-founder", "ceo", "cto", "cfo", "coo", "vp ", "vp,", "director",
    "support@", "info@", "hello@", "sales@", "billing@", "admin@",
    "follow us", "find us", "reach us", "get in touch", "say hello",
    "linkedin.com/in/", "linkedin.com/company/",
    "website:", "site:", "homepage", "press:", "media:",
    # Business / org card shape
    "founded", "incorporated", "registered", "abn ", "uen ",
    # Slide-deck / pitch-deck context indicators (the verdict-deck case)
    "thank you", "questions?", "q&a", "appendix",
})

# Malware-context tokens. Same window. Substring match.
_MALWARE_TOKENS = frozenset({
    "c2", "c&c", "command-and-control", "command and control",
    "callback", "beacon", "exfil", "exfiltrat", "drop server", "dropper",
    "payload", "stager", "loader", "shellcode", "rop chain", "rop gadget",
    "powershell -enc", "powershell -e ", "cmd.exe /c", "rundll32",
    "regsvr32 /s", "mshta", "wmic process call create",
    "downloadstring", "iex(", "invoke-expression",
    "createremotethread", "virtualallocex", "writeprocessmemory",
    "ntcreatethreadex", "queueuserapc",
    "schtasks /create", "at.exe ",
    "/bin/sh -c", "/bin/bash -c", "curl http", "wget http", "bash -i",
    "reverse shell", "bind shell", "msfvenom",
    "encoded command", "base64 -d", "powershell.exe",
})


def classify_ioc_contexts(
    bundle: IocBundle,
    raw_strings: list[Any] | None,
) -> dict[str, str]:
    """For each IOC value in ``bundle``, return its surrounding-text context.

    Returns a dict mapping IOC value → one of:
      - ``"contact"``  — adjacent text strongly suggests contact information
      - ``"malware"``  — adjacent text strongly suggests malicious operation
      - ``"neutral"``  — neither signal won (LLM decides)

    The classification uses a ±64-char window around the IOC value in each
    source string. Earliest decisive match wins per IOC; if both a contact
    and a malware token appear in the same window, ``"malware"`` takes
    precedence (a contact section referencing "powershell" is suspicious;
    the inverse — malware analysis discussing "contact us for support" —
    is rare in real samples).

    Caller contract: pass ``result.strings`` (the StringHit list). The IOC
    bundle is unchanged. The classifier is read-only — for the LLM prompt
    builder ONLY. Frontend / dashboard / cache do not see this output.

    Robustness: never raises. Garbage input returns ``{}``.
    """
    if not raw_strings:
        return {}

    # Lowercase string corpus once for substring scans. We keep position
    # info implicit via .find() per-IOC — building an index is overkill
    # for the bundle sizes we cap at (128 IOCs * ~30 strings ≈ 4k probes).
    corpus_parts: list[str] = []
    for s in raw_strings:
        try:
            v = getattr(s, "value", None)
            if isinstance(v, str):
                corpus_parts.append(v.lower())
        except Exception:  # noqa: BLE001
            continue
    if not corpus_parts:
        return {}

    all_ioc_values: list[str] = []
    for collection in (bundle.ipv4, bundle.ipv6, bundle.domains,
                       bundle.urls, bundle.hashes, bundle.emails):
        all_ioc_values.extend(collection)

    classifications: dict[str, str] = {}
    for ioc in all_ioc_values:
        ioc_low = ioc.lower()
        classification = "neutral"
        for s_low in corpus_parts:
            idx = s_low.find(ioc_low)
            if idx < 0:
                continue
            window_start = max(0, idx - 64)
            window_end = min(len(s_low), idx + len(ioc_low) + 64)
            window = s_low[window_start:window_end]
            # Malware wins over contact — see docstring rationale.
            if any(t in window for t in _MALWARE_TOKENS):
                classification = "malware"
                break
            if any(t in window for t in _CONTACT_TOKENS):
                classification = "contact"
                # Don't break — keep scanning in case a later string puts
                # this same IOC near malware context. Only break on malware.
        classifications[ioc] = classification

    return classifications


__all__ = [
    "IocBundle",  # re-export for convenience
    "extract_from_alert",
    "extract_from_analysis",
    "bundle_to_legacy_dict",
    "classify_ioc_contexts",
]
