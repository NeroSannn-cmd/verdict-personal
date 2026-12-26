"""What may be sent from a sample to a reputation service.

Indicators come from the uploaded file, so they can hold the user's own
credentials and internal names. A URL is sent without userinfo, query or
fragment, and only for a host on the public internet. Anything that cannot be
read one way only is not sent.

Limits: names are not resolved, so a public-looking name that points inside a
network is still sent; URL paths are sent as they are; and any hex string the
length of a hash is taken for one unless it sits in an address's stripped parts.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections.abc import Iterable

from verdict_api.enrichment._tlds import IANA_TLDS

_HOSTPORT = re.compile(r"(\[[^\[\]]*\]|[^\[\]:]*)(?::([0-9]{0,5}))?")
_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
# Longer than any address worth looking up; it is not taken apart.
_MAX_URL = 8192
# A last label like this makes a host an address, however it is written.
_NUMBER = re.compile(r"0x[0-9a-f]*|[0-9]+")
_HEX_DIGEST = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
# Four numbers inside a name, as wildcard DNS services spell an address.
_SPELLED_IPV4 = re.compile(
    r"(?<![0-9])(?=([0-9]{1,3}([.-])[0-9]{1,3}\2[0-9]{1,3}\2[0-9]{1,3})(?![0-9]))"
)
# Names that mean something only inside a network, or are reserved.
_INTERNAL_SUFFIXES = (
    "arpa", "corp", "example", "home", "internal", "intranet", "invalid", "lan",
    "local", "localdomain", "localhost", "private", "test",
)
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")


def _public_ipv4(text: str) -> bool:
    """True for a dotted quad on the public internet. Other spellings of an
    address (integer, hex, octal, shortened) do not parse, so they are False."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def _public_ipv6(text: str) -> bool:
    """True for a global unicast address that carries no IPv4 address inside
    it. Mapped, compatible and NAT64 forms fall outside 2000::/3."""
    if "%" in text:  # a zone id only means something on this machine
        return False
    try:
        ip = ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return (
        ip in _GLOBAL_UNICAST_V6
        and ip.is_global
        and ip.sixtofour is None
        and ip.teredo is None
    )


def _public_host(host: str) -> str | None:
    """``host`` in its plain form if it is on the public internet, else None."""
    if host.startswith("["):
        return host if _public_ipv6(host[1:-1]) else None
    try:
        # Folds full-width digits and ideographic full stops to ASCII.
        name = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return None
    labels = name.split(".")
    if _NUMBER.fullmatch(labels[-1]):
        return name if _public_ipv4(name) else None
    if len(labels) < 2 or len(name) > 253 or not all(map(_LABEL.fullmatch, labels)):
        return None
    # A name that no public registry holds, such as ``.svc`` or ``.intra``, can
    # only mean something inside a network.
    last = labels[-1]
    if last not in IANA_TLDS or last in _INTERNAL_SUFFIXES or name.endswith(".home.arpa"):
        return None
    for match in _SPELLED_IPV4.finditer(name):
        spelled = match.group(1).replace("-", ".")
        try:
            ipaddress.IPv4Address(spelled)
        except ValueError:
            continue
        if not _public_ipv4(spelled):
            return None
    return name


def _public_url(url: str) -> str | None:
    """``scheme://host[:port]/path`` for a public host, else None."""
    if len(url) > _MAX_URL or any(c.isspace() or not c.isprintable() for c in url):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    # Parsers disagree on where a host ends when a backslash is involved.
    if parts.scheme not in ("http", "https") or "\\" in parts.netloc:
        return None
    userinfo, _, address = parts.netloc.rpartition("@")
    hostport = _HOSTPORT.fullmatch(address)
    if hostport is None:
        return None
    # An unencoded "/", "?" or "#" in a password ends the host early, so that
    # "user:12/rest@host" reads as a port and a path. Such a URL is not sent.
    later = parts.path + parts.query + parts.fragment
    if not userinfo and hostport.group(2) is not None and "@" in later:
        return None
    host, port = _public_host(hostport.group(1)), hostport.group(2)
    if host is None or (port and int(port) > 65535):
        return None
    return f"{parts.scheme}://{host}{f':{port}' if port else ''}{parts.path}"


def outbound_value(ioc_type: str, value: str) -> str | None:
    """The form of an indicator that may be sent, or None to send nothing."""
    if ioc_type == "hash":
        return value if _HEX_DIGEST.fullmatch(value) else None
    if ioc_type == "ipv4":
        return value if _public_ipv4(value) else None
    if ioc_type == "ipv6":
        return value if _public_ipv6(value) else None
    if ioc_type == "domain":
        return _public_host(value)
    if ioc_type == "url":
        return _public_url(value)
    return None


def url_secrets(urls: Iterable[str]) -> str:
    """Lower-cased text of everything that is stripped from ``urls``, and the
    whole of any URL that is not sent. A hash-shaped string found in here is
    likely a token, so it must not go out as a hash."""
    found: list[str] = []
    for url in urls:
        if _public_url(url) is None:
            found.append(url)
            continue
        parts = urllib.parse.urlsplit(url)
        found += (parts.netloc.rpartition("@")[0], parts.query, parts.fragment)
    return " ".join(found).lower()
