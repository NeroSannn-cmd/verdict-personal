"""Authenticode certificate-chain trust — path validation to vendored public
code-signing root CAs (P1 follow-up, 2026-06-27).

Why this module exists
----------------------
``authenticode.verify()`` proves integrity + authenticity *to the leaf cert*:
the holder of the signing cert's private key signed THIS file's bytes. It does
NOT prove the signer is anyone reputable — a self-signed or attacker-rooted cert
reaches ``verified=True`` just the same (see that module's "does NOT prove"
caveats). This module adds the missing half: does the verified leaf cert chain
up to a *publicly recognised* code-signing root CA?

A positive result here is the GENERAL "reputably signed" signal (Tier-1) that
lets the verdict engine stop convicting legitimately-signed software on weak,
suppressible signals — for ANY vendor (Valve, Microsoft, Google, a small indie
game studio, an enterprise ISV), not a hand-maintained allowlist of names. That
was the real generality gap behind the SteamSetup.exe false positive: the curated
trusted-publisher allowlist (Tier-2) is whack-a-mole and was empty in prod, so
nothing protected the long tail of legitimately-signed software.

What the verdict engine does with it:

* With NO contrary static evidence (no YARA hit, injection import pair, packed
  or unmeasured section, macro auto-exec, execution-capable PDF, LOLBAS
  reference, driver or suspicious kernel import), no curated known-bad hash and
  fewer than two community sources calling something malicious, this signal
  turns a "suspicious" or "likely_malicious" model verdict into "clean".
* Otherwise it only caps "likely_malicious" at "suspicious", and does not even
  do that against a curated known-bad hash or a STRONG flag (YARA, injection
  pair, macro auto-exec, execution-capable PDF).

See ``llm.analyze_chain._clamp_for_signed_software`` for the exact conditions.

What ``trusted=True`` proves / does NOT prove (read before trusting it)
----------------------------------------------------------------------
PROVES: there is a cryptographically valid issuance path
``leaf → [intermediates…] → root`` where every link's signature verifies under
its issuer's public key (``Certificate.verify_directly_issued_by``), the leaf
carries the code-signing Extended Key Usage, and the terminal root is one we
vendor from Microsoft's published Authenticode trust list
(``_authenticode_roots.pem``). An attacker cannot fabricate such a path without a
trusted root CA's private key.

Does NOT prove (documented non-guarantees, all intentional for v1):
  * **Validity dates are NOT enforced.** Legitimately-signed-but-old software has
    an expired leaf cert whose signing instant was anchored by an RFC-3161
    timestamp counter-signature we do not parse yet. Enforcing ``notAfter`` here
    would false-negative exactly the legit-old-installer case we are protecting.
    The cost: a file signed with an expired cert can be set "clean" when no
    static evidence speaks against it.
  * **Revocation (CRL / OCSP) is NOT checked** — the analyzer has no network.
    A stolen, since-revoked cert is trusted the same way.
  * **The timestamp counter-signature is NOT validated.**
  * **Per-root EKU constraints** encoded in Microsoft's ``authroot.stl`` are NOT
    applied; we accept a code-signing-EKU leaf chaining to ANY root in the
    bundle. (The bundle is Microsoft's curated trust store, so every entry is a
    real, publicly-trusted CA — but we do not distinguish "trusted for code
    signing" from "trusted for TLS" at the root level.)

Fail-closed contract: **never raises.** Any parse / lookup / crypto failure,
missing bundle, or sha256-pin mismatch ⇒ ``ChainResult(trusted=False, …)``.
Trust is never granted on ambiguity.
"""

from __future__ import annotations

import functools
import hashlib
import logging
import os
import warnings
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("verdict.analyzers.cert_chain")

# Microsoft Authenticode root list, byte-identical to cacert.pem in the `mscerts`
# package. It may not be redistributed, so it is not in the repository: each
# user fetches it with scripts/security/refresh_authenticode_roots.py. The pin
# below makes a tampered or truncated file fail closed; without the file no
# chain is trusted.
_ROOTS_PEM = os.path.join(os.path.dirname(__file__), "_authenticode_roots.pem")
_ROOTS_SHA256 = "da30fb36244bc5163bcf2be26343d2ac1a268a568058001a97c965c512f03a17"

# Extended Key Usage OIDs. A code-signing leaf asserts CODE_SIGNING (or the
# wildcard anyExtendedKeyUsage). Absence of an EKU extension ⇒ not a code-signing
# cert ⇒ fail closed (genuine signing leaves always assert it).
_CODE_SIGNING_EKU = "1.3.6.1.5.5.7.3.3"
_ANY_EKU = "2.5.29.37.0"

# A sane code-signing chain is leaf → intermediate → root (2–3 links). Cap hard
# to bound work and to break any cycle a hostile sample's embedded certs could
# form. Real chains never approach this.
_MAX_CHAIN_DEPTH = 8


@dataclass(frozen=True)
class ChainResult:
    """Outcome of validating a leaf's issuance path to a vendored root.

    Attributes:
        trusted: True ONLY when a cryptographically valid path leaf→…→vendored
            root exists AND the leaf carries the code-signing EKU. NOT a
            statement about validity dates / revocation (see module docstring).
        status: Short machine/human reason. One of:
            "chain-trusted", "no-leaf", "roots-unavailable",
            "leaf-not-code-signing", "no-path-to-root", "max-depth", "error".
        anchor_common_name: CN of the trusted root the path terminated at, or
            None. Display/audit only.
        depth: Number of links walked (leaf-issued-by-root = 1).
    """

    trusted: bool
    status: str
    anchor_common_name: str | None = None
    depth: int = 0


# --------------------------------------------------------------------------- #
# Trusted-root store (loaded + indexed once)
# --------------------------------------------------------------------------- #


@functools.lru_cache(maxsize=1)
def _trusted_roots_by_subject() -> dict[bytes, tuple[Any, ...]]:
    """Load the vendored root bundle, indexed by subject-name DER for O(1)
    issuer lookup. Cached for the process lifetime.

    Returns ``{}`` (⇒ nothing can be trusted) if the bundle is missing,
    unreadable, fails its sha256 pin, or won't parse — fail-closed.
    """
    try:
        from cryptography import x509
    except Exception:  # noqa: BLE001 — cryptography missing ⇒ no trust
        return {}
    try:
        with open(_ROOTS_PEM, "rb") as fh:
            pem = fh.read()
    except Exception:  # noqa: BLE001
        logger.warning("authenticode roots bundle unreadable at %s", _ROOTS_PEM)
        return {}
    actual = hashlib.sha256(pem).hexdigest()
    if actual != _ROOTS_SHA256:
        # A drifted bundle is a supply-chain red flag, not a soft warning:
        # refuse to load rather than trust unknown roots.
        logger.error(
            "authenticode roots bundle sha256 mismatch (got %s, want %s) — "
            "refusing to load; chain trust disabled",
            actual,
            _ROOTS_SHA256,
        )
        return {}
    index: dict[bytes, list[Any]] = {}
    try:
        with warnings.catch_warnings():
            # The Microsoft trust list contains a handful of legacy roots with
            # non-RFC-5280 serials / over-long name attributes. cryptography
            # parses them but warns — both at load AND when we re-encode a
            # subject Name via public_bytes() below. The warnings are benign for
            # our use (we only ever use these as issuer public keys), so suppress
            # across the whole load+index, not just the parse.
            warnings.simplefilter("ignore")
            certs = x509.load_pem_x509_certificates(pem)
            for cert in certs:
                try:
                    key = cert.subject.public_bytes()
                except Exception:  # noqa: BLE001
                    continue
                index.setdefault(key, []).append(cert)
    except Exception:  # noqa: BLE001
        logger.warning("authenticode roots bundle failed to parse; chain trust disabled")
        return {}
    return {k: tuple(v) for k, v in index.items()}


# --------------------------------------------------------------------------- #
# Small cert helpers (kept local so this module never imports authenticode —
# authenticode imports US, lazily, to avoid an import cycle)
# --------------------------------------------------------------------------- #


def _fingerprint(cert: Any) -> bytes | None:
    try:
        from cryptography.hazmat.primitives import hashes

        return cert.fingerprint(hashes.SHA256())
    except Exception:  # noqa: BLE001
        return None


def _common_name(cert: Any) -> str | None:
    try:
        from cryptography.x509.oid import NameOID

        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except Exception:  # noqa: BLE001
        return None
    if not attrs:
        return None
    val = attrs[0].value
    if not isinstance(val, str):
        return None
    return val.strip()[:128] or None


def _is_ca(cert: Any) -> bool:
    try:
        from cryptography.x509.oid import ExtensionOID

        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        return bool(bc.ca)
    except Exception:  # noqa: BLE001 (ExtensionNotFound + anything else)
        return False


def _subject_der(cert: Any) -> bytes | None:
    try:
        return cert.subject.public_bytes()
    except Exception:  # noqa: BLE001
        return None


def _issuer_der(cert: Any) -> bytes | None:
    try:
        return cert.issuer.public_bytes()
    except Exception:  # noqa: BLE001
        return None


def _leaf_is_code_signing(leaf: Any) -> bool:
    """True iff the leaf asserts the code-signing EKU (or anyExtendedKeyUsage).

    Fail-closed: a missing EKU extension returns False. Genuine code-signing
    leaves always carry the EKU, so its absence means this is not a code-signing
    certificate and must not anchor a Tier-1 "reputably signed" signal.
    """
    try:
        from cryptography.x509.oid import ExtensionOID

        eku = leaf.extensions.get_extension_for_oid(
            ExtensionOID.EXTENDED_KEY_USAGE
        ).value
        oids = {o.dotted_string for o in eku}
    except Exception:  # noqa: BLE001
        return False
    return _CODE_SIGNING_EKU in oids or _ANY_EKU in oids


# A real signature embeds under ten certificates. Each one tried costs a
# signature check, and thousands sharing a name took over 10 s per chain step.
_MAX_EMBEDDED_CERTS = 64


def _issued_by_any(child: Any, candidates: tuple[Any, ...]) -> Any | None:
    """Return the first candidate that cryptographically issued ``child``.

    ``Certificate.verify_directly_issued_by`` checks issuer/subject name match
    AND that ``child``'s signature verifies under the candidate's public key. It
    raises on any mismatch / bad signature / unsupported algorithm — all of which
    we treat as "not the issuer" and move on. (Note: the algorithm that matters
    is the *child's* signature algorithm, which is modern in real chains; a
    legacy self-signature on a root never blocks us because we verify children
    against the root's public key, not the root against itself.)
    """
    for cand in candidates:
        try:
            child.verify_directly_issued_by(cand)
            return cand
        except Exception:  # noqa: BLE001 — ValueError / InvalidSignature / TypeError
            continue
    return None


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


def validate_chain(leaf: Any, embedded_certs: list[Any] | tuple[Any, ...] = ()) -> ChainResult:
    """Validate that ``leaf`` chains to a vendored trusted root.

    Args:
        leaf: the end-entity signer cert (``cryptography.x509.Certificate``).
        embedded_certs: every cert embedded in the PKCS#7 SignedData (the leaf
            plus candidate intermediates). The leaf is excluded from the
            intermediate pool by fingerprint; non-CA embedded certs are ignored
            as issuers.

    Returns a :class:`ChainResult`. Never raises.
    """
    if leaf is None:
        return ChainResult(False, "no-leaf")
    roots = _trusted_roots_by_subject()
    if not roots:
        return ChainResult(False, "roots-unavailable")
    if not _leaf_is_code_signing(leaf):
        return ChainResult(False, "leaf-not-code-signing")

    # Build the intermediate pool indexed by subject DER. Only CA certs are
    # eligible issuers; the leaf itself is excluded.
    leaf_fp = _fingerprint(leaf)
    inter_by_subject: dict[bytes, list[Any]] = {}
    for cert in embedded_certs[:_MAX_EMBEDDED_CERTS]:
        if _fingerprint(cert) == leaf_fp:
            continue
        if not _is_ca(cert):
            continue
        key = _subject_der(cert)
        if key is None:
            continue
        inter_by_subject.setdefault(key, []).append(cert)

    current = leaf
    visited: set[bytes] = set()
    for depth in range(1, _MAX_CHAIN_DEPTH + 1):
        fp = _fingerprint(current)
        if fp is None:
            return ChainResult(False, "error", depth=depth)
        if fp in visited:
            # Cycle in the embedded certs — fail closed.
            return ChainResult(False, "no-path-to-root", depth=depth)
        visited.add(fp)

        issuer_key = _issuer_der(current)
        if issuer_key is None:
            return ChainResult(False, "error", depth=depth)

        # (1) Terminal: is ``current`` issued directly by a trusted root?
        anchor = _issued_by_any(current, roots.get(issuer_key, ()))
        if anchor is not None:
            return ChainResult(True, "chain-trusted", _common_name(anchor), depth)

        # (2) Climb one intermediate toward a root.
        nxt = _issued_by_any(
            current, tuple(inter_by_subject.get(issuer_key, ()))
        )
        if nxt is None:
            return ChainResult(False, "no-path-to-root", depth=depth)
        current = nxt

    return ChainResult(False, "max-depth", depth=_MAX_CHAIN_DEPTH)
