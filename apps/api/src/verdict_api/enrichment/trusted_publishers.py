"""Trusted-publisher allowlist — cert-thumbprint-keyed exoneration anchor.

Purpose
-------
A second, cert-based exoneration path alongside the known-good *hash* allowlist
(``enrichment.known_good``). Where the hash anchor recognises a byte-for-byte
known OS binary, this recognises a file *cryptographically signed* by a publisher
we trust (e.g. Valve for SteamSetup.exe, Microsoft, Google).

The unforgeable key: a certificate THUMBPRINT, never a name
-----------------------------------------------------------
This allowlist is keyed **strictly on the SHA-256 thumbprint of the signer leaf
certificate's DER bytes** — NEVER on the claimed signer common-name. The claimed
name is forgeable (anyone can embed Microsoft's *public* code-signing cert into a
PKCS#7 blob; only the private key is secret). The thumbprint is not: to match,
the file must be signed by the cert whose public key — paired with the private
key the attacker does not have — produced a signature that
``analyzers.authenticode.verify`` cryptographically validated.

So trust is granted ONLY when BOTH hold (enforced by the caller, ``analyzers.pe``):
  1. ``authenticode.verify`` returned ``verified=True`` (the signature's
     integrity + authenticity-to-the-leaf-cert checks passed against THIS file's
     bytes), AND
  2. that verified leaf cert's thumbprint is present in this allowlist.

A claimed-but-unverified signature, or a verified signature from an unknown
publisher, grants NOTHING here.

Caveat on what ``verify`` proves (so this allowlist isn't over-trusted)
----------------------------------------------------------------------
``authenticode.verify`` (with only the in-tree ``cryptography`` dep) proves
integrity + authenticity to the leaf cert, but does NOT build a chain to a root
CA or check revocation. The thumbprint pin here is what supplies the *trust*
decision the chain check would otherwise: we are asserting "we have audited THIS
exact leaf certificate and vouch for it". That makes a correct, real thumbprint
load-bearing — a wrong/fabricated entry is the only way this grants a bad
"trusted". Hence the hard rule below.

Thumbprint format (documented contract)
---------------------------------------
Keys are the leaf cert's SHA-256 fingerprint as **uppercase hex, no colons, no
``0x``** — exactly what ``analyzers.authenticode.cert_thumbprint_sha256`` emits
(``cert.fingerprint(hashes.SHA256()).hex().upper()``). Lookup normalises input to
this form, so callers may pass colon- or lowercase-formatted thumbprints.

Seeding policy (IMPORTANT)
--------------------------
**Never invent a thumbprint.** An entry is added ONLY when its SHA-256 has been
derived from a real, in-hand signing certificate (extracted from a known-good
signed binary on a trusted machine, or from the vendor's published cert). Until
each candidate is verified against a real source, the table stays EMPTY — an
empty allowlist is safe (it grants no trust); a fabricated entry is a security
hole. The mechanism ships complete and tested; the seed is intentionally empty
pending real-source verification (see TODO below).

API
---
``is_trusted_publisher(thumbprint_sha256) -> (trusted, publisher_name)`` — the
caller passes the VERIFIED leaf thumbprint. Pure dict lookup, never raises.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrustedPublisher:
    """One curated trusted code-signing publisher.

    Attributes:
        name: Human-readable publisher name for the report/UI
            (e.g. "Valve Corp."). Display only — matching is on the thumbprint.
        note: Free-text provenance: where the thumbprint came from + when it was
            audited. Lets a future reviewer re-derive / revoke it.
    """

    name: str
    note: str = ""


# --------------------------------------------------------------------------- #
# ALLOWLIST — keyed on UPPERCASE-HEX (no colons) SHA-256 leaf-cert thumbprint.
#
# TODO(verify-thumbprint): seed real publisher leaf-cert thumbprints here, each
# derived from a real signing cert (extracted from a known-good signed binary on
# a trusted machine via ``authenticode.cert_thumbprint_sha256``, or from the
# vendor's published code-signing certificate) and recorded in ``note`` with its
# source. Candidates to verify before adding: Valve Corp. (SteamSetup.exe — the
# false-positive that motivated this), Microsoft Corporation, Google LLC,
# Mozilla. DO NOT add a thumbprint that has not been derived from a real cert in
# hand — an empty allowlist is safe; a fabricated entry is a trust hole.
# --------------------------------------------------------------------------- #
_TRUSTED: dict[str, TrustedPublisher] = {
    # <<< SEED_START >>>
    # (empty — see TODO(verify-thumbprint) above. Add only real, audited entries.)
    # <<< SEED_END >>>
}


def _normalise(thumbprint: str) -> str | None:
    """Canonicalise a thumbprint to uppercase hex (no colons/spaces), or None.

    Accepts the emitted form plus common variants (colon-separated, lowercase,
    ``0x``-prefixed, internal whitespace). Returns None for anything that isn't a
    plausible hex thumbprint, so a malformed key can never accidentally match.
    """
    if not isinstance(thumbprint, str):
        return None
    cleaned = thumbprint.strip().replace(":", "").replace(" ", "")
    if cleaned[:2].lower() == "0x":
        cleaned = cleaned[2:]
    if not cleaned:
        return None
    cleaned = cleaned.upper()
    # Hex-only guard. A SHA-256 thumbprint is 64 hex chars; we don't hard-require
    # the length (defence vs. a future SHA-1 variant) but we DO require hex so a
    # name string can never be used as a key.
    if any(c not in "0123456789ABCDEF" for c in cleaned):
        return None
    return cleaned


def is_trusted_publisher(thumbprint_sha256: str | None) -> tuple[bool, str | None]:
    """Return ``(trusted, publisher_name)`` for a VERIFIED leaf-cert thumbprint.

    The caller MUST pass a thumbprint that came from a signature
    ``analyzers.authenticode.verify`` actually validated — this function does no
    verification itself, it only answers "is this audited cert on the allowlist".
    Keyed strictly on the thumbprint; the claimed signer name is never consulted.

    Pure, allocation-light dict lookup. Never raises. Returns ``(False, None)``
    for an unknown / malformed thumbprint.
    """
    key = _normalise(thumbprint_sha256) if thumbprint_sha256 is not None else None
    if key is None:
        return False, None
    entry = _TRUSTED.get(key)
    if entry is None:
        return False, None
    return True, entry.name


def entry_count() -> int:
    """Number of curated trusted publishers — for tests / ops visibility."""
    return len(_TRUSTED)


# --------------------------------------------------------------------------- #
# P1 #7 (stretch) — prevalence / known-good feed hook (NO-OP stub, no network).
# --------------------------------------------------------------------------- #


def prevalence_lookup(thumbprint_sha256: str | None) -> dict[str, object] | None:
    """Documented no-op hook where a prevalence / known-good feed plugs in later.

    Intent: a future build can wire a *first-party* prevalence feed (how widely
    seen / how long established this signing cert is — e.g. an internal mirror of
    a known-good corpus, or a self-hosted prevalence index) behind this single
    seam, so the verdict layer can weight a verified-but-not-allowlisted
    publisher by reputation instead of a hard allow/deny.

    Contract for any future implementation:
      * NO outbound network call and NO new dependency from THIS module — the
        analyzer hot path must stay offline + deterministic. A real feed lives
        behind its own enrichment module + explicit feature flag + timeout, the
        same posture as ``enrichment.reputation``; this hook only forwards.
      * Pure / side-effect-free and MUST NOT raise — return ``None`` on any
        miss so callers can treat "no prevalence data" uniformly.

    Today it is a deliberate no-op: always returns ``None`` ("no prevalence data
    on file"), which the caller must read as absence-of-data, never as a trust
    or distrust signal. It exists so the call site + tests are in place before a
    real feed lands.
    """
    return None
