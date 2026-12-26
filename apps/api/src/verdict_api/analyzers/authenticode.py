"""Authenticode signature inspection **and cryptographic verification**.

History / what changed (P1, 2026-06-26)
---------------------------------------
This module used to *only* read the embedded WIN_CERTIFICATE blob and pull the
**claimed** signer common-name — it verified nothing. That gap is what let a
legitimately-signed installer (SteamSetup.exe) score "Likely Malicious 95%": a
real signature earned no trust, because we never checked it.

It now does two distinct jobs:

1. ``inspect()`` — the legacy, never-trust *presence + claimed name* read. Kept
   verbatim so the old ``signed`` / ``signer`` fields are unchanged. Anyone can
   embed Microsoft's *public* code-signing cert, so the claimed name is still an
   **unverified claim** and never grants trust on its own.

2. ``verify()`` — NEW. Cryptographically verifies what it can with ONLY the
   in-tree deps (``cryptography`` + ``pefile``; no ``signify`` / ``oscrypto`` /
   ``asn1crypto`` — those are banned here), and reports honestly what it could
   and could not establish.

What ``verify()`` actually proves (read before trusting ``verified=True``)
--------------------------------------------------------------------------
``cryptography`` exposes PKCS#7 *certificate extraction* but NOT SignerInfo /
SignedData verification, so we hand-parse the (BER/DER) ASN.1 of the
PKCS#7 SignedData to reach the SignerInfo. ``verified=True`` is set ONLY when
**all** of the following hold:

  (a) the SignerInfo signature validates — i.e. the signer leaf cert's public
      key verifies the signature over the DER-encoded set of *authenticated
      attributes* (signedAttrs). This is the cryptographic core: it proves the
      holder of the leaf cert's private key signed these attributes.
  (b) the ``messageDigest`` authenticated attribute equals the hash of the
      SignedData ``contentInfo`` content (the SpcIndirectDataContent), so the
      signed attributes are bound to the actual signed content blob.
  (c) the Authenticode PE hash we recompute from the file (per the PE/COFF
      spec: hash everything except the OptionalHeader checksum field, the
      security data-directory entry, and the trailing certificate table) equals
      the digest embedded inside that SpcIndirectDataContent — so the signature
      is bound to *this file's bytes*, not some other file's.

What ``verified=True`` does NOT prove (the honest caveats)
----------------------------------------------------------
  * It does **not** build or validate the certificate chain to a trusted root,
    and does **not** check revocation, validity dates, or the timestamp
    counter-signature. ``cryptography``'s ``x509.verification`` builds *server*
    (TLS) chains against an EKU we can't repurpose for code-signing here, and we
    may not add a path-validation lib. So a self-signed or attacker-rooted
    signature can still reach ``verified=True`` — it proves *integrity +
    authenticity-to-the-leaf-cert*, NOT *trust*.
  * TRUST is layered ON TOP, separately: a verified signature only EXONERATES a
    sample when its leaf-cert thumbprint is ALSO on the curated trusted-publisher
    allowlist (``enrichment.trusted_publishers``). The allowlist is keyed on the
    cert thumbprint — unforgeable without the private key, given (a). So the
    end-to-end exoneration path is: signature integrity (a,b,c) verified locally
    + leaf thumbprint pinned in the allowlist ⇒ trusted publisher. An attacker
    who embeds a public Microsoft cert fails (a) (no private key) and is not
    exonerated.

Fail-closed contract: **never raises.** Any missing blob, parse error, digest
mismatch, unsupported algorithm, or signature failure collapses to
``verified=False`` with a specific ``status`` string. We never grant trust on
ambiguity.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("verdict.analyzers.authenticode")

# WIN_CERT_TYPE_PKCS_SIGNED_DATA — the only certificate type Authenticode uses
# in practice (PKCS#7 SignedData). Other values (X.509, reserved) are not
# Authenticode and we ignore them.
_WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002

# WIN_CERTIFICATE header is 8 bytes: dwLength(4) + wRevision(2) + wType(2),
# followed by the DER certificate blob of (dwLength - 8) bytes.
_WIN_CERT_HEADER_LEN = 8

# Defence-in-depth cap: a sane Authenticode blob is a few KB. Refuse to slice
# anything absurd out of a hostile sample even if the header claims it.
_MAX_CERT_BLOB = 4 * 1024 * 1024


@dataclass(frozen=True)
class SignatureInfo:
    """Result of inspecting a PE's embedded Authenticode signature.

    Attributes:
        present: True iff a non-empty WIN_CERTIFICATE PKCS#7 blob was found.
            This is signature PRESENCE, not validity — an unverified claim.
        signer_common_name: The leaf certificate's subject CN, or None.
            **Unverified.** Display/context only; never a trust grant.
    """

    present: bool
    signer_common_name: str | None = None


@dataclass(frozen=True)
class VerificationResult:
    """Result of CRYPTOGRAPHICALLY verifying a PE's Authenticode signature.

    Distinct from :class:`SignatureInfo` (presence + claimed name only).

    Attributes:
        verified: True ONLY when the signer-info signature validated, the
            messageDigest bound to the signed content, AND the recomputed
            Authenticode PE hash matched the embedded digest. Proves
            integrity + authenticity-to-the-leaf-cert — NOT chain trust. See the
            module docstring for the exact guarantee.
        status: A short machine/human reason. One of:
            "verified", "unsigned", "parse-error", "digest-mismatch",
            "chain-untrusted", "unsupported", "malformed-layout".
        chain_trusted: True ONLY when ``verified`` is True AND the leaf cert's
            issuance path validates up to a vendored public code-signing root CA
            (see :mod:`verdict_api.analyzers.cert_chain`). This is the GENERAL
            "reputably signed" (Tier-1) signal — distinct from the curated
            thumbprint allowlist (Tier-2). With no contrary static evidence it
            can set a verdict to clean (``llm.analyze_chain``). False whenever
            the signature didn't verify or the chain doesn't reach a trusted root
            (self-signed / attacker-rooted).
        chain_status: Short reason from the chain walk ("chain-trusted",
            "no-path-to-root", "leaf-not-code-signing", "roots-unavailable",
            "not-checked" when the signature itself didn't verify, …).
        thumbprint_sha256: Uppercase hex (no colons) SHA-256 fingerprint of the
            signer leaf certificate's DER bytes, or None. This is the key the
            trusted-publisher allowlist matches on. Present whenever we could
            isolate a leaf cert, even if verification later failed — so a future
            audit can see *which* cert was offered.
        signer_common_name: Leaf cert subject CN (claimed; same value as
            :class:`SignatureInfo`). Display/context only.
    """

    verified: bool
    status: str
    thumbprint_sha256: str | None = None
    signer_common_name: str | None = None
    chain_trusted: bool = False
    chain_status: str = "not-checked"


_ABSENT = SignatureInfo(present=False, signer_common_name=None)
_UNSIGNED = VerificationResult(
    verified=False, status="unsigned", thumbprint_sha256=None, signer_common_name=None
)


# --------------------------------------------------------------------------- #
# Security-directory location (shared by inspect + verify)
# --------------------------------------------------------------------------- #


def _security_dir_bounds(pe: Any) -> tuple[int, int] | None:
    """Return (file_offset, size) of the security directory, or None.

    NOTE: unlike every other PE data directory, the security directory's
    ``VirtualAddress`` is a *file offset*, not an RVA (PE/COFF spec) — so we
    slice ``data`` directly with it, never via ``get_data``.
    """
    try:
        import pefile  # type: ignore[import-untyped]

        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
        off = int(sec.VirtualAddress)
        size = int(sec.Size)
    except Exception:  # noqa: BLE001
        return None
    if off <= 0 or size <= 0:
        return None
    return off, size


def _pkcs7_der_from_pe(pe: Any, data: bytes) -> tuple[bool, bytes | None]:
    """Locate the embedded WIN_CERTIFICATE and return (present, pkcs7_der).

    ``present`` is True iff a non-empty security-directory blob exists at all.
    ``pkcs7_der`` is the inner DER PKCS#7 SignedData bytes, or None if the entry
    is absent / non-PKCS#7 / malformed. Never raises.
    """
    bounds = _security_dir_bounds(pe)
    if bounds is None:
        return False, None
    off, size = bounds

    if off + size > len(data) or size <= _WIN_CERT_HEADER_LEN:
        return False, None

    blob = data[off : off + size]
    try:
        dw_length = int.from_bytes(blob[0:4], "little")
        w_type = int.from_bytes(blob[6:8], "little")
    except Exception:  # noqa: BLE001
        return False, None

    if w_type != _WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        # A blob exists (present) but it isn't PKCS#7 — no signer to extract.
        return True, None

    der_len = dw_length - _WIN_CERT_HEADER_LEN
    if (
        der_len <= 0
        or der_len > _MAX_CERT_BLOB
        or der_len > len(blob) - _WIN_CERT_HEADER_LEN
    ):
        return True, None

    der = blob[_WIN_CERT_HEADER_LEN : _WIN_CERT_HEADER_LEN + der_len]
    return True, der


def _signature_layout_ok(pe: Any, data: bytes, der: bytes) -> bool:
    """True only if the certificate table hides nothing.

    The table is excluded from the signed digest, so it must start after the
    headers and every section, end exactly at end of file, and contain only the
    certificate plus alignment padding (under 8 zero bytes). Otherwise unsigned
    bytes can ride inside a file that still "verifies" (the CVE-2013-3900
    class, or a table moved into the image).
    """
    bounds = _security_dir_bounds(pe)
    if bounds is None:
        return False
    off, size = bounds
    if off + size != len(data):
        return False
    image_end = max(
        [int(pe.OPTIONAL_HEADER.SizeOfHeaders)]
        + [s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData]
    )
    if off < image_end:
        return False

    dw_length = int.from_bytes(data[off : off + 4], "little")
    padding = data[off + dw_length : off + size]
    if dw_length > size or len(padding) >= 8 or any(padding):
        return False

    _, der_end = _read_tlv(der, 0)
    slack = der[der_end:]
    return len(slack) < 8 and not any(slack)


# --------------------------------------------------------------------------- #
# Legacy inspect() — presence + CLAIMED signer name only. NEVER trusts.
# --------------------------------------------------------------------------- #


def _leaf_cert_common_name(der: bytes) -> str | None:
    """Parse a PKCS#7 SignedData DER blob and return the leaf cert's CN.

    The "leaf" is the end-entity signer cert (Basic Constraints CA=False);
    PKCS#7 also embeds intermediate CA certs we must skip. Falls back to the
    first cert if no clear end-entity is found. Never raises.
    """
    leaf = _leaf_certificate(der)
    if leaf is None:
        return None
    return _common_name(leaf)


def inspect(pe: Any, data: bytes) -> SignatureInfo:
    """Inspect an already-parsed ``pefile.PE`` + its raw bytes.

    ``pe`` is the object ``analyzers.pe`` already constructed; ``data`` is the
    full file (needed because the security directory is sliced from the raw
    file, not from a mapped section). Never raises.

    Returns presence + the CLAIMED (unverified) signer CN. For cryptographic
    verification call :func:`verify`.
    """
    present, der = _pkcs7_der_from_pe(pe, data)
    if not present:
        return _ABSENT
    if der is None:
        return SignatureInfo(present=True, signer_common_name=None)
    cn = _leaf_cert_common_name(der)
    return SignatureInfo(present=True, signer_common_name=cn)


def inspect_bytes(data: bytes) -> SignatureInfo:
    """Convenience for callers that only hold raw bytes (e.g. the seed script).

    Constructs a throwaway ``pefile.PE`` and delegates to ``inspect``. Never
    raises — a non-PE or unparseable input returns ``SignatureInfo(present=False)``.
    """
    if not data:
        return _ABSENT
    try:
        import pefile  # type: ignore[import-untyped]

        pe = pefile.PE(data=data, fast_load=True)
    except Exception:  # noqa: BLE001
        return _ABSENT
    try:
        return inspect(pe, data)
    finally:
        with contextlib.suppress(Exception):
            pe.close()


# --------------------------------------------------------------------------- #
# Certificate helpers (shared)
# --------------------------------------------------------------------------- #


def _load_certs(der: bytes) -> list[Any]:
    """Load every X.509 cert embedded in a PKCS#7 SignedData DER blob.

    Never raises; returns [] on any failure / missing ``cryptography``.
    """
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
    except Exception:  # noqa: BLE001
        return []
    try:
        # Authenticode PKCS#7 is routinely BER-encoded (indefinite-length),
        # not strict DER, so cryptography emits a "falling back to BER"
        # UserWarning per signed PE. The fallback parse succeeds; silence it.
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return list(pkcs7.load_der_pkcs7_certificates(der))
    except Exception:  # noqa: BLE001
        return []


def _is_ca(cert: Any) -> bool:
    try:
        from cryptography.x509.oid import ExtensionOID
    except Exception:  # noqa: BLE001
        return False
    try:
        bc = cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        return bool(bc.ca)
    except Exception:  # noqa: BLE001 (covers ExtensionNotFound + anything else)
        return False


def _signer_info_sid(der: bytes) -> tuple[bytes, int] | None:
    """Return (issuer-Name DER, serialNumber int) of the PRIMARY SignerInfo.

    This is the ``issuerAndSerialNumber`` that names the code-signing leaf.
    Returns None if the blob can't be walked or the sid uses the
    ``[0] subjectKeyIdentifier`` choice (CMS v3) rather than
    issuerAndSerialNumber (Authenticode uses the latter). Never raises — the
    caller falls back to a heuristic when this returns None.
    """
    try:
        content_info, _ = _read_tlv(der, 0)
        ci = _children(content_info)
        if len(ci) < 2:
            return None
        signed_data_wrap = _children(ci[1])
        if not signed_data_wrap:
            return None
        sd = _children(signed_data_wrap[0])
        signer_infos = next((c for c in reversed(sd) if c.tag == _TAG_SET), None)
        if signer_infos is None:
            return None
        si_list = _children(signer_infos)
        if not si_list:
            return None
        si = _children(si_list[0])
        if len(si) < 2:
            return None
        sid = si[1]
        # issuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber INTEGER }
        # The [0] subjectKeyIdentifier alternative is a context tag (0x80), not a
        # SEQUENCE — in that case we can't match by serial, so bail to fallback.
        if sid.tag != _TAG_SEQUENCE:
            return None
        sid_children = _children(sid)
        if len(sid_children) < 2:
            return None
        issuer, serial = sid_children[0], sid_children[1]
        if serial.tag != _TAG_INTEGER:
            return None
        serial_int = int.from_bytes(serial.content, "big")
        return issuer.full, serial_int
    except _DerError:
        return None
    except Exception:  # noqa: BLE001
        return None


def _leaf_certificate(der: bytes) -> Any | None:
    """Return the code-signing leaf cert from a PKCS#7 blob, or None.

    Authenticode PKCS#7 embeds MULTIPLE end-entity certs: the code-signing leaf
    (e.g. "Valve Corp.") AND the RFC-3161 timestamp countersignature's signing
    cert (e.g. "DigiCert Timestamp 2023"). The correct leaf is the one NAMED by
    the primary SignerInfo's ``issuerAndSerialNumber`` (sid) — selecting "first
    non-CA cert" silently grabs the timestamp signer on any DigiCert-timestamped
    binary, which then fails signature verification (digest-mismatch) because the
    file was never signed with the timestamp cert's key.

    Falls back to the first-non-CA heuristic only when the sid can't be resolved
    (e.g. a subjectKeyIdentifier-style sid we don't match by serial).
    """
    certs = _load_certs(der)
    if not certs:
        return None
    sid = _signer_info_sid(der)
    if sid is not None:
        issuer_full, serial_int = sid
        for c in certs:
            try:
                if c.serial_number != serial_int:
                    continue
            except Exception:  # noqa: BLE001
                continue
            # Serial is unique per issuer; confirm the issuer DER when we can
            # derive it, but accept a serial-only match if we can't (fail-open
            # toward the sid-named cert, never toward the timestamp signer).
            try:
                issuer_der = c.issuer.public_bytes()
            except Exception:  # noqa: BLE001
                issuer_der = None
            if issuer_der is None or issuer_der == issuer_full:
                return c
    # Fallback: first non-CA cert, else the first cert (legacy heuristic).
    return next((c for c in certs if not _is_ca(c)), certs[0])


def _common_name(cert: Any) -> str | None:
    try:
        from cryptography.x509.oid import NameOID

        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except Exception:  # noqa: BLE001
        return None
    if not attrs:
        return None
    cn = attrs[0].value
    if not isinstance(cn, str):
        return None
    cn = cn.strip()
    return cn[:128] or None


def cert_thumbprint_sha256(cert: Any) -> str | None:
    """Uppercase-hex (no colons) SHA-256 fingerprint of a cert's DER, or None.

    This is the canonical key format the trusted-publisher allowlist matches on.
    Never raises.
    """
    try:
        from cryptography.hazmat.primitives import hashes

        fp = cert.fingerprint(hashes.SHA256())
    except Exception:  # noqa: BLE001
        return None
    return fp.hex().upper()


# --------------------------------------------------------------------------- #
# Minimal DER reader — just enough to walk PKCS#7 SignedData → SignerInfo.
# We may NOT add asn1crypto/pyasn1, and `cryptography` doesn't expose
# SignerInfo, so we hand-parse. This is a *reader* only (no decoding of values
# beyond what we need), and it is bounds-checked + fail-closed at every step.
# --------------------------------------------------------------------------- #


class _DerError(Exception):
    """Internal — any structural problem while walking the DER tree."""


@dataclass(frozen=True)
class _Tlv:
    """One ASN.1 TLV. ``tag`` is the raw first byte; ``content`` is the value
    bytes (constructed children if constructed); ``full`` is the entire
    tag+len+value slice (needed to re-serialise SET OF for the signed-attrs
    digest); ``content_off`` is where content starts within the original buffer.
    """

    tag: int
    content: bytes
    full: bytes
    content_off: int


def _read_tlv(buf: bytes, pos: int) -> tuple[_Tlv, int]:
    """Read one TLV at ``pos``. Returns (tlv, next_pos). Raises _DerError.

    Supports definite-length only at the points we traverse. Authenticode PKCS#7
    can be BER (indefinite) at the outer ContentInfo, but the SignedData and the
    structures we descend into are DER definite-length in practice. If we hit an
    indefinite length we cannot walk, we raise and the caller falls closed.
    """
    if pos >= len(buf):
        raise _DerError("eof at tag")
    start = pos
    tag = buf[pos]
    pos += 1
    # Multi-byte tags (tag number 0x1f) — we never need them in the path we walk.
    if (tag & 0x1F) == 0x1F:
        raise _DerError("multi-byte tag unsupported")
    if pos >= len(buf):
        raise _DerError("eof at length")
    length_byte = buf[pos]
    pos += 1
    if length_byte == 0x80:
        raise _DerError("indefinite length unsupported")
    if length_byte & 0x80:
        num = length_byte & 0x7F
        if num == 0 or num > 4:
            raise _DerError("bad long-form length")
        if pos + num > len(buf):
            raise _DerError("eof in length octets")
        length = int.from_bytes(buf[pos : pos + num], "big")
        pos += num
    else:
        length = length_byte
    if length < 0 or pos + length > len(buf):
        raise _DerError("length exceeds buffer")
    content = buf[pos : pos + length]
    full = buf[start : pos + length]
    tlv = _Tlv(tag=tag, content=content, full=full, content_off=pos)
    return tlv, pos + length


# Far above any real signature. A blob can hold two million elements, and the
# decimal value of a long OID takes quadratic time to build.
_MAX_DER_CHILDREN = 4096
_MAX_OID_BYTES = 64


def _children(tlv: _Tlv) -> list[_Tlv]:
    """Parse all immediate child TLVs of a constructed TLV."""
    out: list[_Tlv] = []
    pos = 0
    content = tlv.content
    while pos < len(content):
        if len(out) >= _MAX_DER_CHILDREN:
            raise _DerError("too many elements")
        child, pos = _read_tlv(content, pos)
        out.append(child)
    return out


# ASN.1 universal tags we test against.
_TAG_INTEGER = 0x02
_TAG_OID = 0x06
_TAG_OCTET_STRING = 0x04
_TAG_SEQUENCE = 0x30
_TAG_SET = 0x31

# OIDs (as dotted strings) we care about.
_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
# digestAlgorithm OIDs → cryptography hash name
_OID_TO_HASH = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    # RSA-with-hash signatureAlgorithm OIDs also resolve to their digest:
    "1.2.840.113549.1.1.5": "sha1",  # sha1WithRSAEncryption
    "1.2.840.113549.1.1.11": "sha256",  # sha256WithRSAEncryption
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
    "1.2.840.113549.1.1.1": None,  # rsaEncryption — digest taken from digestAlgorithm
    # ECDSA-with-hash
    "1.2.840.10045.4.3.1": "sha224",
    "1.2.840.10045.4.3.2": "sha256",
    "1.2.840.10045.4.3.3": "sha384",
    "1.2.840.10045.4.3.4": "sha512",
}


def _oid_str(tlv: _Tlv) -> str:
    """Decode an OID TLV to its dotted-decimal string. Raises _DerError."""
    if tlv.tag != _TAG_OID:
        raise _DerError("not an OID")
    b = tlv.content
    if not b:
        raise _DerError("empty OID")
    if len(b) > _MAX_OID_BYTES:
        raise _DerError("OID too long")
    first = b[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _hash_name_for(name: str):
    """Map a hash name to a cryptography hash instance. Raises _DerError."""
    try:
        from cryptography.hazmat.primitives import hashes
    except Exception as e:  # noqa: BLE001
        raise _DerError("cryptography unavailable") from e
    # Map to concrete instances (not types): a hash *algorithm* instance is
    # stateless config handed to ``hashes.Hash(...)``, so sharing one is safe and
    # it sidesteps instantiating via ``type[HashAlgorithm]`` (mypy treats the ABC
    # as non-instantiable through the type object).
    mapping = {
        "sha1": hashes.SHA1(),
        "sha224": hashes.SHA224(),
        "sha256": hashes.SHA256(),
        "sha384": hashes.SHA384(),
        "sha512": hashes.SHA512(),
    }
    inst = mapping.get(name)
    if inst is None:
        raise _DerError(f"unsupported hash {name}")
    return inst


# --------------------------------------------------------------------------- #
# Authenticode PE hash — recompute the file's own digest per PE/COFF spec.
# --------------------------------------------------------------------------- #


def _authenticode_pe_hash(pe: Any, data: bytes, hash_name: str) -> bytes | None:
    """Recompute the Authenticode hash of ``data`` for ``hash_name``.

    Per the Authenticode/PE-COFF spec, the hash covers the whole file EXCEPT:
      * the 4-byte OptionalHeader CheckSum field,
      * the 8-byte security (certificate-table) data-directory entry, and
      * the trailing certificate-table bytes referenced by that entry.

    Returns the raw digest bytes, or None on any failure. Never raises.
    """
    try:
        import pefile  # type: ignore[import-untyped]

        # Offset of the OptionalHeader.CheckSum field within the file.
        # pefile exposes the absolute file offset of OPTIONAL_HEADER; CheckSum
        # sits at +0x40 in both PE32 and PE32+ optional headers.
        opt_hdr_off = pe.OPTIONAL_HEADER.get_file_offset()
        checksum_off = opt_hdr_off + 0x40

        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
        # File offset of the 8-byte security data-directory ENTRY itself.
        sec_dir_entry_off = sec_dir.get_file_offset()
        cert_table_off = int(sec_dir.VirtualAddress)
        cert_table_size = int(sec_dir.Size)
    except Exception:  # noqa: BLE001
        return None

    if checksum_off + 4 > len(data) or sec_dir_entry_off + 8 > len(data):
        return None

    try:
        h = hashlib.new(hash_name)
    except Exception:  # noqa: BLE001
        return None

    try:
        # 1. start of file → CheckSum field
        h.update(data[:checksum_off])
        # 2. skip 4-byte CheckSum, resume after it → security dir entry
        if sec_dir_entry_off < checksum_off + 4:
            return None  # overlapping / corrupt layout — fail closed
        h.update(data[checksum_off + 4 : sec_dir_entry_off])
        # 3. skip the 8-byte security data-directory entry, resume after it
        after_secdir = sec_dir_entry_off + 8
        if cert_table_off and cert_table_size:
            # 4. hash from after the security dir entry up to the cert table,
            #    then everything after the cert table (usually nothing).
            if cert_table_off < after_secdir or cert_table_off + cert_table_size > len(
                data
            ):
                return None
            h.update(data[after_secdir:cert_table_off])
            h.update(data[cert_table_off + cert_table_size :])
        else:
            # No cert table — hash the rest of the file.
            h.update(data[after_secdir:])
    except Exception:  # noqa: BLE001
        return None

    return h.digest()


# --------------------------------------------------------------------------- #
# PKCS#7 SignedData verification
# --------------------------------------------------------------------------- #


def _verify_signed_data(pe: Any, data: bytes, der: bytes, leaf: Any) -> str:
    """Verify the PKCS#7 SignedData in ``der`` against the file ``data``.

    Returns a status string: "verified" on full success, else the specific
    failure reason ("parse-error" / "digest-mismatch" / "unsupported").
    Never raises (wraps _DerError + everything else).
    """
    try:
        return _verify_signed_data_inner(pe, data, der, leaf)
    except _DerError:
        return "parse-error"
    except Exception:  # noqa: BLE001
        return "parse-error"


def _verify_signed_data_inner(pe: Any, data: bytes, der: bytes, leaf: Any) -> str:
    # ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
    content_info, _ = _read_tlv(der, 0)
    if content_info.tag != _TAG_SEQUENCE:
        raise _DerError("ContentInfo not a SEQUENCE")
    ci_children = _children(content_info)
    if len(ci_children) < 2:
        raise _DerError("ContentInfo too short")
    if _oid_str(ci_children[0]) != _OID_SIGNED_DATA:
        return "unsupported"
    # [0] EXPLICIT wrapper around SignedData
    explicit0 = ci_children[1]
    sd_children_wrap = _children(explicit0)
    if not sd_children_wrap:
        raise _DerError("empty [0] SignedData wrapper")
    signed_data = sd_children_wrap[0]
    if signed_data.tag != _TAG_SEQUENCE:
        raise _DerError("SignedData not a SEQUENCE")

    # SignedData ::= SEQUENCE {
    #   version INTEGER,
    #   digestAlgorithms SET,
    #   contentInfo SEQUENCE { contentType OID, [0] EXPLICIT content },
    #   [0] certificates (optional), [1] crls (optional),
    #   signerInfos SET OF SignerInfo }
    sd = _children(signed_data)
    if len(sd) < 4:
        raise _DerError("SignedData too short")

    encap_content_info = sd[2]
    if encap_content_info.tag != _TAG_SEQUENCE:
        raise _DerError("encapContentInfo not SEQUENCE")
    eci = _children(encap_content_info)
    if len(eci) < 2:
        raise _DerError("encapContentInfo too short")
    if _oid_str(eci[0]) != _OID_SPC_INDIRECT_DATA:
        return "unsupported"
    # eci[1] is [0] EXPLICIT containing the SpcIndirectDataContent SEQUENCE.
    spc_wrap = _children(eci[1])
    if not spc_wrap:
        raise _DerError("empty SpcIndirectData wrapper")
    spc_indirect = spc_wrap[0]  # the SpcIndirectDataContent SEQUENCE TLV

    # signerInfos is the LAST top-level SET in SignedData.
    signer_infos = next(
        (c for c in reversed(sd) if c.tag == _TAG_SET), None
    )
    if signer_infos is None:
        raise _DerError("no signerInfos SET")
    si_list = _children(signer_infos)
    if not si_list:
        raise _DerError("empty signerInfos")
    signer_info = si_list[0]
    if signer_info.tag != _TAG_SEQUENCE:
        raise _DerError("SignerInfo not SEQUENCE")

    # SignerInfo ::= SEQUENCE {
    #   version INTEGER,
    #   sid (issuerAndSerialNumber SEQUENCE | [0] subjectKeyId),
    #   digestAlgorithm AlgorithmIdentifier,
    #   [0] IMPLICIT signedAttrs (optional),
    #   signatureAlgorithm AlgorithmIdentifier,
    #   signature OCTET STRING,
    #   [1] unsignedAttrs (optional) }
    si = _children(signer_info)
    if len(si) < 5:
        raise _DerError("SignerInfo too short")

    # digestAlgorithm = si[2] (SEQUENCE of OID + params)
    dig_alg_children = _children(si[2])
    if not dig_alg_children:
        raise _DerError("no digestAlgorithm OID")
    digest_oid = _oid_str(dig_alg_children[0])
    digest_name = _OID_TO_HASH.get(digest_oid)
    if not digest_name:
        return "unsupported"

    # Locate signedAttrs: the context-tag-[0] constructed element (0xA0).
    signed_attrs = next((c for c in si if c.tag == 0xA0), None)
    if signed_attrs is None:
        # No authenticated attributes — Authenticode always uses them; without
        # them we cannot bind messageDigest. Treat as unsupported (fail closed).
        return "unsupported"

    # --- (b) messageDigest attr must equal H(SpcIndirectDataContent content) ---
    msg_digest = _extract_message_digest(signed_attrs)
    if msg_digest is None:
        raise _DerError("no messageDigest attribute")
    # The signed "content" is the SpcIndirectDataContent value WITHOUT its outer
    # SEQUENCE tag+len (PKCS#7 signs the content octets of the encapContentInfo).
    spc_content_octets = spc_indirect.content
    computed_content_digest = _digest(digest_name, spc_content_octets)
    if computed_content_digest != msg_digest:
        return "digest-mismatch"

    # --- (c) Authenticode PE hash inside SpcIndirectData must match the file ---
    embedded_pe_hash, embedded_pe_hash_name = _spc_message_digest(spc_indirect)
    if embedded_pe_hash is None or embedded_pe_hash_name is None:
        raise _DerError("no embedded PE digest in SpcIndirectData")
    recomputed = _authenticode_pe_hash(pe, data, embedded_pe_hash_name)
    if recomputed is None:
        return "parse-error"
    if recomputed != embedded_pe_hash:
        return "digest-mismatch"

    # --- (a) the SignerInfo signature over signedAttrs must verify ---
    # signatureAlgorithm = the SEQUENCE after signedAttrs; signature = the
    # OCTET STRING after that. Find them by position after signed_attrs.
    si_after = si[si.index(signed_attrs) + 1 :]
    sig_alg = next((c for c in si_after if c.tag == _TAG_SEQUENCE), None)
    signature_octets = next((c for c in si_after if c.tag == _TAG_OCTET_STRING), None)
    if sig_alg is None or signature_octets is None:
        raise _DerError("missing signatureAlgorithm/signature")
    sig_alg_children = _children(sig_alg)
    if not sig_alg_children:
        raise _DerError("no signatureAlgorithm OID")
    sig_oid = _oid_str(sig_alg_children[0])

    # PKCS#7: the signature is computed over the DER encoding of the signedAttrs
    # SET OF, but with the IMPLICIT [0] tag (0xA0) replaced by the universal
    # SET tag (0x31). Rebuild that exact encoding.
    to_verify = b"\x31" + signed_attrs.full[1:]

    ok = _verify_signature(
        leaf, sig_oid, digest_name, to_verify, signature_octets.content
    )
    if not ok:
        return "digest-mismatch"
    return "verified"


def _extract_message_digest(signed_attrs: _Tlv) -> bytes | None:
    """Pull the messageDigest (1.2.840.113549.1.9.4) value out of signedAttrs.

    signedAttrs content is a sequence of Attribute ::= SEQUENCE { type OID,
    values SET }. Returns the OCTET STRING inside the messageDigest attr's SET.
    """
    for attr in _children(signed_attrs):
        if attr.tag != _TAG_SEQUENCE:
            continue
        ac = _children(attr)
        if len(ac) < 2:
            continue
        try:
            if _oid_str(ac[0]) != _OID_MESSAGE_DIGEST:
                continue
        except _DerError:
            continue
        # ac[1] is a SET containing one OCTET STRING.
        set_children = _children(ac[1])
        if not set_children:
            return None
        if set_children[0].tag != _TAG_OCTET_STRING:
            return None
        return set_children[0].content
    return None


def _spc_message_digest(spc_indirect: _Tlv) -> tuple[bytes | None, str | None]:
    """Extract the (digest, hash_name) the SpcIndirectDataContent commits to.

    SpcIndirectDataContent ::= SEQUENCE {
        data SpcAttributeTypeAndOptionalValue,
        messageDigest DigestInfo }
    DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier,
                              digest OCTET STRING }
    """
    children = _children(spc_indirect)
    if len(children) < 2:
        return None, None
    digest_info = children[1]
    if digest_info.tag != _TAG_SEQUENCE:
        return None, None
    di = _children(digest_info)
    if len(di) < 2:
        return None, None
    alg_children = _children(di[0])
    if not alg_children:
        return None, None
    try:
        oid = _oid_str(alg_children[0])
    except _DerError:
        return None, None
    name = _OID_TO_HASH.get(oid)
    if not name:
        return None, None
    if di[1].tag != _TAG_OCTET_STRING:
        return None, None
    return di[1].content, name


def _digest(hash_name: str, blob: bytes) -> bytes:
    return hashlib.new(hash_name, blob).digest()


def _verify_signature(
    leaf: Any,
    sig_oid: str,
    digest_name: str,
    signed: bytes,
    signature: bytes,
) -> bool:
    """Verify ``signature`` over ``signed`` using ``leaf``'s public key.

    Supports RSA (PKCS#1 v1.5) and ECDSA. The hash is taken from the
    signatureAlgorithm OID when it pins one, else from the digestAlgorithm.
    Returns False on any failure (bad signature, unsupported key). Never raises.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    except Exception:  # noqa: BLE001
        return False

    # Resolve the hash: prefer the one the signatureAlgorithm OID names.
    sig_hash_name = _OID_TO_HASH.get(sig_oid)
    chosen = sig_hash_name or digest_name
    try:
        hash_alg = _hash_name_for(chosen)
    except _DerError:
        return False

    try:
        pub = leaf.public_key()
    except Exception:  # noqa: BLE001
        return False

    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, signed, padding.PKCS1v15(), hash_alg)
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, signed, ec.ECDSA(hash_alg))
            return True
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001
        return False
    return False


# --------------------------------------------------------------------------- #
# Public verify() entry point
# --------------------------------------------------------------------------- #


def verify(pe: Any, data: bytes) -> VerificationResult:
    """Cryptographically verify a PE's embedded Authenticode signature.

    See the module docstring for the precise guarantee of ``verified=True``
    (integrity + authenticity-to-the-leaf-cert; NOT chain trust). Fail-closed
    and never raises.

    ``pe`` is the already-parsed ``pefile.PE``; ``data`` is the full raw file.
    """
    try:
        present, der = _pkcs7_der_from_pe(pe, data)
    except Exception:  # noqa: BLE001
        return VerificationResult(False, "parse-error")

    if not present:
        return _UNSIGNED
    if der is None:
        # A blob is present but it's not PKCS#7 (or malformed header) — there is
        # nothing we can cryptographically verify.
        return VerificationResult(False, "parse-error")

    try:
        leaf = _leaf_certificate(der)
    except Exception:  # noqa: BLE001
        leaf = None
    if leaf is None:
        return VerificationResult(False, "parse-error")

    thumbprint = cert_thumbprint_sha256(leaf)
    cn = _common_name(leaf)

    try:
        layout_ok = _signature_layout_ok(pe, data, der)
    except Exception:  # noqa: BLE001 — an unreadable layout is not a safe one
        layout_ok = False
    if not layout_ok:
        return VerificationResult(
            False, "malformed-layout", thumbprint_sha256=thumbprint, signer_common_name=cn
        )

    status = _verify_signed_data(pe, data, der, leaf)
    verified = status == "verified"

    # Chain trust is only meaningful once integrity+authenticity-to-leaf holds:
    # validating a path for a file whose signature didn't verify proves nothing
    # about THIS file. So we only walk the chain when verified=True; otherwise
    # chain_trusted stays False / "not-checked" (fail-closed default).
    chain_trusted = False
    chain_status = "not-checked"
    if verified:
        try:
            from verdict_api.analyzers import cert_chain

            cr = cert_chain.validate_chain(leaf, _load_certs(der))
            chain_trusted = cr.trusted
            chain_status = cr.status
        except Exception:  # noqa: BLE001 — chain check must never fail the verify
            chain_trusted = False
            chain_status = "error"

    return VerificationResult(
        verified=verified,
        status=status,
        thumbprint_sha256=thumbprint,
        signer_common_name=cn,
        chain_trusted=chain_trusted,
        chain_status=chain_status,
    )
