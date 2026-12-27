"""Take credentials and personal addresses out of what leaves the report.

The local report keeps every value as found. The model prompts and the detection
rules get a URL without userinfo, query or fragment, and an email address without
its local part. A secret written any other way in a file's text is still sent.

A browser ends the host of a web address at a backslash; other software does not.
Where that changes which host is named, both hosts are kept.
"""

from __future__ import annotations

import re
import urllib.parse

from verdict_api.schemas.analysis import AnalysisResult

REDACTED = "[redacted]"
_URL = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,20}://)([^\s\"'<>]*)")
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}"
    r"@((?:[A-Za-z0-9-]{1,63}\.){1,16}[A-Za-z]{2,24})"
)
_AUTHORITY_END = re.compile(r"[/?#]")
_HOSTPORT = re.compile(r"(\[[^\[\]]*\]|[^\[\]:]*)(:[0-9]*)?")


# The schemes whose addresses a browser reads with "\\" as "/".
_BROWSER_SCHEMES = frozenset({"http://", "https://", "ftp://", "ws://", "wss://"})
_BROWSER_END = re.compile(r"[/?#\\]")


def _browser_authority(scheme: str, rest: str) -> str | None:
    """The authority a browser reads, when it names another host than the plain
    reading does. None when there is only one host to see."""
    if scheme.lower() not in _BROWSER_SCHEMES or "\\" not in rest:
        return None
    end = _AUTHORITY_END.search(rest)
    other = (rest[: end.start()] if end else rest).rpartition("@")[2].split("\\")[0]
    # A browser also passes over any slashes before the host.
    authority = _BROWSER_END.split(rest.lstrip("\\/"), maxsplit=1)[0]
    host = authority.rpartition("@")[2]
    if not (host and _HOSTPORT.fullmatch(host)) or host.lower() == other.lower():
        return None
    # With no plain host to compare, ask for a dot: "https://\\w+" is a pattern.
    if not other and "." not in host:
        return None
    return authority


def has_two_readings(text: str) -> bool:
    """Whether some address in ``text`` names one host to a browser and another
    to other software."""
    return "\\" in text and "://" in text and any(
        _browser_authority(m.group(1), m.group(2)) is not None for m in _URL.finditer(text)
    )


def _url_parts(scheme: str, rest: str) -> tuple[str, str, str]:
    """(userinfo, host and path, what follows) of a URL without its scheme."""
    end = _AUTHORITY_END.search(rest)
    authority = rest[: end.start()] if end else rest
    userinfo, _, address = authority.rpartition("@")
    # "user:pa/ss@host": an unencoded mark in a password ends the host early.
    if not userinfo and "@" in rest[len(authority):] and not _HOSTPORT.fullmatch(address):
        return rest, "", ""
    tail = rest[len(userinfo) + 1:] if userinfo else rest
    for mark in "?#":
        tail = tail.split(mark, 1)[0]
    after = rest[len(userinfo) + bool(userinfo) + len(tail):]
    if (seen := _browser_authority(scheme, rest)) is not None:
        # Both hosts, and nothing of either reading's credential.
        first_userinfo, _, host = seen.rpartition("@")
        between = userinfo[userinfo.find(seen) + len(seen):]
        return f"{first_userinfo} {between}".strip(), f"{host}\\@{tail}", after
    return userinfo, tail, after


def strip_url(url: str) -> str:
    """The URL without userinfo, query or fragment."""
    match = _URL.match(url)
    if match is None:
        return url
    _userinfo, kept, _after = _url_parts(*match.groups())
    return match.group(1) + (kept or REDACTED)


def strip_urls(text: str) -> str:
    """``text`` with every URL in it stripped."""
    return _URL.sub(lambda m: m.group(1) + (_url_parts(*m.groups())[1] or REDACTED), text)


def mask_emails(text: str) -> str:
    """``text`` without the local part of any email address."""
    return _EMAIL.sub(r"***@\1", text)


def scrub_text(text: str) -> str:
    """Strip every URL in ``text``, then mask the local part of email addresses."""
    return mask_emails(strip_urls(text))


def userinfo_of(urls: list[str]) -> str:
    """Lower-cased text of every userinfo part. A host name or hash found only
    there is part of a credential, not an indicator."""
    found = []
    for url in urls:
        match = _URL.match(url)
        if match:
            found.append(_url_parts(*match.groups())[0])
    return " ".join(found).lower()


def secret_parts(urls: list[str]) -> str:
    """Lower-cased text of everything stripped from ``urls``."""
    found = []
    for url in urls:
        match = _URL.match(url)
        if match:
            userinfo, _kept, after = _url_parts(*match.groups())
            found += (userinfo, after)
    return urllib.parse.unquote(" ".join(found)).lower()


def shareable(result: AnalysisResult) -> tuple[list[str], list[str]]:
    """The domains and hashes that are not part of a credential or token."""
    iocs = result.iocs
    if result.credential_only is not None:
        held = set(result.credential_only)
        return (
            [d for d in iocs.domains if d not in held],
            [h for h in iocs.hashes if h not in held],
        )
    # A stored report without the record: leave out whatever an address holds.
    credentials, secret = userinfo_of(iocs.urls), secret_parts(iocs.urls)
    return (
        [d for d in iocs.domains if d.lower() not in credentials],
        [h for h in iocs.hashes if h.lower() not in secret],
    )


def redacted_view(result: AnalysisResult) -> AnalysisResult:
    """A copy of ``result`` fit to build a prompt from."""
    iocs, ole = result.iocs, result.ole
    domains, hashes = shareable(result)

    def each(values: list[str]) -> list[str]:
        return list(dict.fromkeys(scrub_text(v) for v in values))

    update: dict = {
        "filename": scrub_text(result.filename) if result.filename else result.filename,
        "iocs": iocs.model_copy(update={
            "urls": each(iocs.urls),
            "emails": each(iocs.emails),
            "domains": domains,
            "hashes": hashes,
        }),
        "strings": [s.model_copy(update={"value": scrub_text(s.value)}) for s in result.strings],
        "ioc_reputation": [
            r.model_copy(update={"value": scrub_text(r.value)}) for r in result.ioc_reputation
        ],
        "cti_hits": [c.model_copy(update={"value": scrub_text(c.value)}) for c in result.cti_hits],
    }
    if ole is not None:
        update["ole"] = ole.model_copy(update={
            "external_loading": each(ole.external_loading),
            "external_relationships": each(ole.external_relationships),
            "suspicious_patterns": each(ole.suspicious_patterns),
        })
    return result.model_copy(update=update)
