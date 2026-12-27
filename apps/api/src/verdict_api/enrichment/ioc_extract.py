"""IOC extraction: one regex set over text taken from a sample.

``extract_from_analysis`` turns analyzer outputs (strings, PE imports, PDF
names, Office external relationships) into an ``IocBundle``.

Design contract:
- **Never raises.** Input is attacker-derived; garbage returns an empty bundle.
- **Bounded outputs.** Every IOC list is capped.
- **Private IPs / RFC1918 dropped.**
- **Domain noise filter** for names the loose domain regex would otherwise take.
- **Hashes lowercased.**
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from typing import Any

from verdict_api.enrichment._os_artifacts import (
    DOMAIN_SHAPED_OS_ARTIFACTS,
    is_shared_library,
    shared_library_bases,
)
from verdict_api.enrichment._tlds import IANA_TLDS
from verdict_api.enrichment.outbound import url_secrets
from verdict_api.enrichment.redact import strip_urls
from verdict_api.schemas.analysis import IocBundle, OleInfo, PdfInfo, PeInfo, StringHit

logger = logging.getLogger("verdict.enrichment.ioc_extract")

# --------------------------------------------------------------------------- #
# Regex set — single source of truth                                          #
# --------------------------------------------------------------------------- #
# Loose-but-bounded:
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
# The scan over a token. It finds what _RE_DOMAIN finds, in group 1, but also
# consumes stretches where no domain can start, instead of trying each position:
# a label run is otherwise re-read from every hyphen and dot in it.
_LABEL = r"[a-z0-9][a-z0-9-]{0,62}+(?<!-)\."
# A label that cannot be the last part of a domain.
_INNER_LABEL = rf"(?![a-z]{{2,63}}+\b){_LABEL}"
_RE_DOMAIN_SCAN = re.compile(
    rf"\b(?:((?:{_LABEL}){{1,32}}[a-z]{{2,63}}+\b)"
    # a label run that ends in "-", or that no dot follows, starts no domain
    r"|[a-z0-9][a-z0-9-]*+(?:(?<=-)|(?!\.))"
    # no domain starts in 16 labels if neither they nor the next 32 can end one
    rf"|(?:{_INNER_LABEL}){{16}}+(?=(?:{_INNER_LABEL}){{32}})"
    # a label is at most 63 characters, so none starts 64 or more before a dot
    r"|(?=[a-z0-9-]{126})[a-z0-9-]*(?=[a-z0-9-]{63})"
    # (the same, one step at a time for a short excess, where backing up is slow)
    r"|(?:(?=[a-z0-9-]{64})[a-z0-9-])++"
    # a chain that stops within 31 labels and held no end
    rf"|(?:{_LABEL}){{1,31}}+(?!{_LABEL})"
    r"|[a-z0-9][a-z0-9-]{0,62}+(?![a-z0-9-]))",
    re.IGNORECASE,
)
# Every domain holds a dot followed by two letters.
_RE_TLD_SHAPE = re.compile(r"\.[a-z]{2}", re.IGNORECASE)
_RE_DOTTED_TOKEN = re.compile(r"[\w.\-]+")
# Email — strict enough to avoid matching `co@host` in a log line. Local part
# must have at least one char, TLD at least 2 chars. A domain name has at most
# 127 labels; unbounded repetition keeps state for every label, gigabytes of it.
_RE_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,126}"
    r"[A-Za-z]{2,24}\b"
)

# The same addresses are found from each "@" outwards (see _find_emails): the
# pattern above reads the whole domain again from every place a local part could
# start, which took over 30 s for a crafted 25 MB.
_RE_AT = re.compile(r"@(?=[A-Za-z0-9][A-Za-z0-9-]{0,62}\.[A-Za-z0-9])")
_RE_EMAIL_LOCAL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@")
_RE_EMAIL_DOMAIN = re.compile(_RE_EMAIL.pattern.split("@", 1)[1])

_RE_USERINFO = re.compile(r"(?<=://)[^/?#\s\"'<>]{0,512}@")

# Private / loopback / link-local: dropped at IP extraction time.
_PRIVATE_IPV4_PREFIXES = ("0.", "127.", "10.", "192.168.")
_PRIVATE_IPV4_172 = tuple(f"172.{i}." for i in range(16, 32))
# IPv6 noise: loopback / unspecified / link-local. A light filter.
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


# Domain noise that is never an indicator.
_DOMAIN_NOISE = frozenset({"localhost.localdomain"})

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
# specifically to evade this filter.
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
# appeared as false-positive "domains" in syslog text.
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

# Caps on what a report lists. A cut is recorded as a warning, because decoys
# that sort first can push a real indicator out of any fixed cap.
_CAP_IPV4 = 64
_CAP_IPV6 = 32
_CAP_URL = 64
_CAP_HASH = 64
_CAP_DOMAIN = 128
_CAP_EMAIL = 32

# XML namespace names found in every Office document. They are identifiers,
# not addresses, and only their owners can serve them.
_NAMESPACE_PREFIXES = (
    "http://schemas.openxmlformats.org/",
    "http://schemas.microsoft.com/",
    "http://www.w3.org/",
    "http://purl.org/dc/",
)
_NAMESPACE_HOSTS = frozenset({"schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org"})


# --------------------------------------------------------------------------- #
# Private helpers                                                             #
# --------------------------------------------------------------------------- #


def _is_private_ipv4(ip: str) -> bool:
    return ip.startswith(_PRIVATE_IPV4_PREFIXES) or ip.startswith(_PRIVATE_IPV4_172)


def _is_noise_ipv6(ip: str) -> bool:
    low = ip.lower()
    return any(low.startswith(p) for p in _PRIVATE_IPV6_PREFIXES)


# A regex call holds the interpreter lock until it returns, which stalls every
# other request, so the text is scanned in windows.
_CHUNK = 256 * 1024
# How far past its window a match may run before it is read again without a limit.
_MARGIN = 4096
_MAX_VALUE_LEN = 2048
# Anything written like an address, long enough to hold a hash: after "scheme:",
# or, with no scheme, after exactly two slashes. And the scheme in front of one.
_RE_ADDRESS = re.compile(r"//(?:(?<=://)|(?<![/:]//)(?!/))[^\s\"'<>]{32,}")
_RE_SCHEME_END = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{0,31}:$")


def _matches(pattern: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
    """``pattern.finditer(text)``, one window at a time.

    The text is never sliced, so a window edge cannot turn part of an indicator
    into a match of its own.
    """
    pos = 0
    while pos < len(text):
        end = min(pos + _CHUNK, len(text))
        stop = min(end + _MARGIN, len(text))
        resume = end
        for m in pattern.finditer(text, pos, stop):
            if m.start() >= end:
                break
            if m.end() == stop < len(text):
                whole = pattern.match(text, m.start())
                if whole is None:
                    continue
                resume = max(end, whole.end())
                yield whole
                break
            resume = max(end, m.end())
            yield m
        pos = resume


def _find(pattern: re.Pattern[str], blob: str) -> Iterator[str]:
    return (m.group(0) for m in _matches(pattern, blob))


def _addresses(blob: str) -> Iterator[str]:
    """Each address in ``blob`` at its full length, with its scheme if any."""
    for m in _matches(_RE_ADDRESS, blob):
        start = m.start()
        scheme = _RE_SCHEME_END.search(blob, max(0, start - 33), start)
        yield blob[scheme.start() if scheme else start : m.end()]


def _find_emails(blob: str) -> Iterator[str]:
    """What ``_RE_EMAIL.finditer`` finds, reading each domain once."""
    end = 0
    for m in _matches(_RE_AT, blob):
        at = m.start()
        domain = _RE_EMAIL_DOMAIN.match(blob, at + 1)
        if not domain:
            continue
        # No further back than the last match, the longest local part, or an
        # earlier "@".
        start = max(end, at - 64)
        start = max(start, blob.rfind("@", start, at) + 1)
        local = _RE_EMAIL_LOCAL.search(blob, start, at + 1)
        if local:
            end = domain.end()
            yield blob[local.start() : end]


def _domain_candidates(blob: str) -> set[str]:
    """Lower-cased domain-shaped matches, found one token at a time.

    Running the plain domain pattern over the whole blob costs up to 32 label
    attempts at every position, over 30 s for 25 MB of ``a.a.a.``. Tokens with
    no possible ending are skipped, and the scan pattern skips the stretches of
    the others where no domain can start.
    """
    found: set[str] = set()
    for m in _RE_DOTTED_TOKEN.finditer(blob):
        token = m.group(0)
        if _RE_TLD_SHAPE.search(token):
            found.update(
                d.group(1).lower() for d in _RE_DOMAIN_SCAN.finditer(token) if d.group(1)
            )
    return found


def _domains(blob: str) -> set[str]:
    """The domains in ``blob``, noise left out."""
    raw_domains = _domain_candidates(blob)
    # OS-artifact discriminator: recover versioned `.so` bases (`libc.so.6`
    # → `libc.so`) once for the whole blob, then drop shared-library /
    # known-loader shapes that collide with real ccTLDs (`.so` Somalia,
    # `.ko`, etc.). See enrichment._os_artifacts for the full rationale —
    # this only ever REMOVES a false-positive "domain", never a real one.
    lib_bases = shared_library_bases(blob)
    cleaned: set[str] = set()
    for d in raw_domains:
        if _RE_IPV4.fullmatch(d) or d in _DOMAIN_NOISE or d in _NAMESPACE_HOSTS:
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
    return cleaned


def _credential_only(blob: str, domains: list[str], hashes: list[str]) -> list[str]:
    """Those of ``domains`` and ``hashes`` that are written only in the part of
    an address that stripping removes."""
    if not (domains or hashes) or "://" not in blob:
        return []
    rest = strip_urls(blob)
    if rest == blob:
        return []
    visible = _domains(rest) if domains else set()
    visible.update(h.lower() for h in _find(_RE_HASH, rest))
    return [v for v in (*domains, *hashes) if v not in visible]


def _bundle_from_blob(blob: str, warnings: list[str] | None = None) -> IocBundle:
    """Run the regex set against a flat string blob and assemble an
    ``IocBundle``. Applies private/noise filters + per-category caps +
    hash-lowercase normalisation."""

    if not blob:
        return IocBundle()

    def capped(name: str, values: set[str], cap: int) -> list[str]:
        if len(values) > cap and warnings is not None:
            warnings.append(f"ioc_extract: {name} cut to {cap} of {len(values)}")
        return sorted({v[:_MAX_VALUE_LEN] for v in values})[:cap]

    try:
        ipv4 = capped(
            "ipv4",
            {
                m for m in _find(_RE_IPV4, blob)
                if not _is_private_ipv4(m)
                and not _is_network_or_broadcast_ipv4(m)
            },
            _CAP_IPV4,
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.ipv4: %s", e.__class__.__name__)
        ipv4 = []

    try:
        ipv6 = capped(
            "ipv6",
            {m for m in _find(_RE_IPV6, blob) if ":" in m and not _is_noise_ipv6(m)},
            _CAP_IPV6,
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.ipv6: %s", e.__class__.__name__)
        ipv6 = []

    try:
        urls = capped(
            "urls",
            {
                u for u in _find(_RE_URL, blob)
                if not u.lower().startswith(_NAMESPACE_PREFIXES)
            },
            _CAP_URL,
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.url: %s", e.__class__.__name__)
        urls = []

    try:
        hashes = capped("hashes", {h.lower() for h in _find(_RE_HASH, blob)}, _CAP_HASH)
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.hash: %s", e.__class__.__name__)
        hashes = []

    try:
        domains = capped("domains", _domains(blob), _CAP_DOMAIN)
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.domain: %s", e.__class__.__name__)
        domains = []
    try:
        # "//user:password@host" is a URL's userinfo, not somebody's address.
        searched = _RE_USERINFO.sub("", blob)
        emails = capped("emails", {e.lower() for e in _find_emails(searched)}, _CAP_EMAIL)
    except Exception as e:  # noqa: BLE001
        logger.debug("ioc_extract.email: %s", e.__class__.__name__)
        emails = []

    bundle = IocBundle(
        ipv4=ipv4,
        ipv6=ipv6,
        domains=domains,
        urls=urls,
        hashes=hashes,
        emails=emails,
    )
    try:
        bundle.keep_local(frozenset(_credential_only(blob, domains, hashes)))
    except Exception as e:  # noqa: BLE001 — share none rather than guess
        logger.debug("ioc_extract.credential_only: %s", e.__class__.__name__)
        bundle.keep_local(frozenset((*domains, *hashes)))
    # Read from the text, not from ``urls``: that list is http(s) only, capped
    # and cut short.
    if hashes:
        try:
            secrets = url_secrets(_addresses(blob))
            bundle.hold_back(frozenset(h for h in hashes if h in secrets))
        except Exception as e:  # noqa: BLE001 — send none rather than guess
            logger.debug("ioc_extract.held: %s", e.__class__.__name__)
            bundle.hold_back(frozenset(hashes))
    return bundle


# --------------------------------------------------------------------------- #
# Public surface — analyse pipeline                                           #
# --------------------------------------------------------------------------- #


def extract_from_analysis(
    *,
    raw_strings: list[StringHit] | None = None,
    pe: PeInfo | None = None,
    ole: OleInfo | None = None,
    pdf: PdfInfo | None = None,
    text: str | None = None,
    warnings: list[str] | None = None,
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
    if text:
        parts.append(text)

    # 1. Extracted strings — the bulk of the IOC signal in practice.
    if raw_strings and not text:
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

    # Not truncated: ``text`` is already bounded by the upload size cap, and
    # cutting it would let padding hide whatever follows.
    return _bundle_from_blob(" ".join(parts), warnings)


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
    "extract_from_analysis",
    "classify_ioc_contexts",
]
