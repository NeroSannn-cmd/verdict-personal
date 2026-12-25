"""Tests for Authenticode inspection + cryptographic verification.

Coverage map:
  * inspect()/verify() on UNSIGNED input  → present=False / status="unsigned".
  * garbage / truncated cert blob          → fail-closed, never raises.
  * thumbprint + claimed-CN extraction     → built from an in-memory self-signed
                                             cert wrapped in a real WIN_CERTIFICATE
                                             on a real PE host (no fixture files).
  * a degenerate (cert-only) PKCS#7 has no SignerInfo → verify() fails closed
                                             with "parse-error" but still extracts
                                             the thumbprint (audit visibility).
  * end-to-end TRUE verification against real OS-signed binaries, when present
    on this machine (skipped on hosts without them, e.g. Linux CI).

Why we don't synthesise a *fully verifying* signature here: a real Authenticode
signature requires an SpcIndirectDataContent committing to the file's recomputed
PE hash plus a SignerInfo over the signed attributes. ``cryptography`` (our only
allowed crypto dep — no ``signify`` / ``asn1crypto``) cannot emit that structure.
So the positive end-to-end path is asserted against genuine OS binaries, and the
synthetic fixture exercises everything up to (but not including) the SignerInfo
math, which is exactly the boundary ``cryptography`` lets us build in-memory.
"""

from __future__ import annotations

import datetime
import struct
from pathlib import Path

import pytest

from verdict_api.analyzers import authenticode

# --------------------------------------------------------------------------- #
# Minimal PE host (a real catalog-signed system binary, no embedded sig) for
# building synthetic signed samples. Falls back to skip if unavailable.
# --------------------------------------------------------------------------- #

# cmd.exe is catalog-signed on Win11 → NO embedded WIN_CERTIFICATE, so it's a
# clean host to graft a synthetic cert table onto.
_HOST_CANDIDATES = [
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\System32\whoami.exe",
    r"C:\Windows\System32\ipconfig.exe",
]

# Embedded-signed binaries for the genuine end-to-end verification path.
_SIGNED_CANDIDATES = [
    r"C:\Windows\explorer.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\ntdll.dll",
    r"C:\Windows\System32\svchost.exe",
]


def _first_existing(paths: list[str]) -> bytes | None:
    for p in paths:
        fp = Path(p)
        if fp.is_file():
            try:
                return fp.read_bytes()
            except OSError:
                continue
    return None


def _make_self_signed_p7(cn: str) -> tuple[bytes, str]:
    """Return (cert_only_pkcs7_der, expected_uppercase_thumbprint)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2040, 1, 1))
        .sign(key, hashes.SHA256())
    )
    der = pkcs7.serialize_certificates([cert], Encoding.DER)
    thumb = cert.fingerprint(hashes.SHA256()).hex().upper()
    return der, thumb


def _graft_cert_table(host: bytes, p7der: bytes) -> bytes:
    """Append a WIN_CERTIFICATE wrapping ``p7der`` and point the host PE's
    security data-directory at it. Returns the new file bytes.
    """
    import pefile

    dwlen = authenticode._WIN_CERT_HEADER_LEN + len(p7der)
    # dwLength(4) + wRevision(2)=0x0200 + wType(2)=PKCS_SIGNED_DATA + blob
    wincert = struct.pack("<IHH", dwlen, 0x0200, 0x0002) + p7der
    while len(wincert) % 8:
        wincert += b"\x00"

    data = bytearray(host)
    cert_off = len(data)
    data += wincert

    pe = pefile.PE(data=bytes(data), fast_load=True)
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    entry_off = sec.get_file_offset()
    pe.close()
    # Patch the 8-byte security directory entry (VA = file offset, Size).
    struct.pack_into("<II", data, entry_off, cert_off, len(wincert))
    return bytes(data)


# --------------------------------------------------------------------------- #
# inspect() / verify() — unsigned + garbage (always run, no fixtures needed)
# --------------------------------------------------------------------------- #


def test_inspect_bytes_non_pe_is_absent() -> None:
    info = authenticode.inspect_bytes(b"this is not a PE file")
    assert info.present is False
    assert info.signer_common_name is None


def test_inspect_bytes_empty_is_absent() -> None:
    info = authenticode.inspect_bytes(b"")
    assert info.present is False


def test_verify_unsigned_catalog_binary() -> None:
    """A catalog-signed binary (no embedded blob) must verify→unsigned."""
    host = _first_existing(_HOST_CANDIDATES)
    if host is None:
        pytest.skip("no unsigned PE host available on this machine")
    import pefile

    pe = pefile.PE(data=host, fast_load=True)
    try:
        ver = authenticode.verify(pe, host)
    finally:
        pe.close()
    assert ver.verified is False
    assert ver.status == "unsigned"
    assert ver.thumbprint_sha256 is None


def test_verify_non_pe_bytes_is_unsigned_or_parse_error() -> None:
    """verify() over a constructed throwaway PE from junk must fail closed."""
    import pefile

    # A non-PE can't even be opened — emulate the analyzer's own guard by
    # asserting inspect_bytes is absent (verify is only called with a real pe).
    assert authenticode.inspect_bytes(b"\x00" * 4096).present is False

    # And a real-PE host with a *garbage* security directory must not crash:
    host = _first_existing(_HOST_CANDIDATES)
    if host is None:
        pytest.skip("no PE host available")
    data = bytearray(host)
    pe = pefile.PE(data=bytes(data), fast_load=True)
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    entry_off = sec.get_file_offset()
    pe.close()
    # Point security dir past EOF — must be treated as "no usable signature".
    struct.pack_into("<II", data, entry_off, len(data) + 10_000, 1024)
    data = bytes(data)
    pe = pefile.PE(data=data, fast_load=True)
    try:
        ver = authenticode.verify(pe, data)
    finally:
        pe.close()
    assert ver.verified is False
    # Past-EOF blob reads as absent → unsigned.
    assert ver.status in {"unsigned", "parse-error"}


def test_verify_truncated_cert_blob_fails_closed() -> None:
    """A WIN_CERTIFICATE whose dwLength claims more than is present must not
    crash and must not verify."""
    host = _first_existing(_HOST_CANDIDATES)
    if host is None:
        pytest.skip("no PE host available")
    import pefile

    # Graft a tiny truncated PKCS#7 (garbage), with a header claiming PKCS#7.
    junk = b"\x30\x82\x10\x00" + b"\xab" * 16  # SEQUENCE claiming huge length
    dwlen = authenticode._WIN_CERT_HEADER_LEN + len(junk)
    wincert = struct.pack("<IHH", dwlen, 0x0200, 0x0002) + junk
    while len(wincert) % 8:
        wincert += b"\x00"
    data = bytearray(host)
    cert_off = len(data)
    data += wincert
    pe = pefile.PE(data=bytes(data), fast_load=True)
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    entry_off = sec.get_file_offset()
    pe.close()
    struct.pack_into("<II", data, entry_off, cert_off, len(wincert))
    data = bytes(data)

    pe = pefile.PE(data=data, fast_load=True)
    try:
        ver = authenticode.verify(pe, data)
        info = authenticode.inspect(pe, data)
    finally:
        pe.close()
    assert ver.verified is False
    assert ver.status == "parse-error"
    # inspect() still reports presence but extracts no signer from the garbage.
    assert info.present is True
    assert info.signer_common_name is None


# --------------------------------------------------------------------------- #
# Thumbprint + claimed-CN extraction (synthetic self-signed cert)
# --------------------------------------------------------------------------- #


def test_thumbprint_and_cn_extracted_from_synthetic_cert() -> None:
    """A real self-signed cert wrapped in a real WIN_CERTIFICATE: inspect()
    extracts the claimed CN, verify() extracts the correct thumbprint, and —
    because a cert-only PKCS#7 carries no SignerInfo — verify() fails closed.
    """
    host = _first_existing(_HOST_CANDIDATES)
    if host is None:
        pytest.skip("no PE host available to graft a cert onto")

    p7der, expected_thumb = _make_self_signed_p7("Verdict Test Signer")
    data = _graft_cert_table(host, p7der)

    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        info = authenticode.inspect(pe, data)
        ver = authenticode.verify(pe, data)
    finally:
        pe.close()

    # Claimed CN extraction (presence + name).
    assert info.present is True
    assert info.signer_common_name == "Verdict Test Signer"

    # Thumbprint is derived from the leaf cert's DER — must match cryptography's
    # own fingerprint, uppercase hex, no colons.
    assert ver.thumbprint_sha256 == expected_thumb
    assert ver.signer_common_name == "Verdict Test Signer"
    assert ":" not in (ver.thumbprint_sha256 or "")
    assert (ver.thumbprint_sha256 or "").isupper() or (
        ver.thumbprint_sha256 or ""
    ).isdigit() or all(
        c in "0123456789ABCDEF" for c in (ver.thumbprint_sha256 or "")
    )

    # A cert-only (degenerate) PKCS#7 has NO SignerInfo SET to verify, so verify
    # must fail closed — never claim a self-signed cert-only blob is verified.
    assert ver.verified is False
    assert ver.status in {"parse-error", "unsupported", "digest-mismatch"}


def test_thumbprint_format_is_allowlist_key_compatible() -> None:
    """The thumbprint verify() emits must be directly usable as a
    trusted-publisher allowlist key (uppercase hex, no colons)."""
    host = _first_existing(_HOST_CANDIDATES)
    if host is None:
        pytest.skip("no PE host available")
    p7der, expected_thumb = _make_self_signed_p7("Format Test")
    data = _graft_cert_table(host, p7der)
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        ver = authenticode.verify(pe, data)
    finally:
        pe.close()

    from verdict_api.enrichment import trusted_publishers

    # Round-trip: seed the allowlist with the emitted thumbprint, confirm the
    # exact emitted string resolves. (Proves the analyzer→allowlist key contract.)
    tp = ver.thumbprint_sha256
    assert tp == expected_thumb
    trusted_publishers._TRUSTED[tp] = trusted_publishers.TrustedPublisher(
        name="RoundTrip", note="test"
    )
    try:
        assert trusted_publishers.is_trusted_publisher(tp) == (True, "RoundTrip")
    finally:
        trusted_publishers._TRUSTED.pop(tp, None)


# --------------------------------------------------------------------------- #
# Genuine end-to-end verification against real OS-signed binaries.
# --------------------------------------------------------------------------- #


def test_real_signed_binary_verifies_true() -> None:
    """A genuinely embedded-signed OS binary must verify=True with status
    'verified' and yield a 64-hex-char thumbprint. Skipped where no such binary
    exists (non-Windows CI)."""
    signed = _first_existing(_SIGNED_CANDIDATES)
    if signed is None:
        pytest.skip("no embedded-signed OS binary available on this host")
    import pefile

    pe = pefile.PE(data=signed, fast_load=True)
    try:
        ver = authenticode.verify(pe, signed)
    finally:
        pe.close()

    assert ver.verified is True, f"expected verified, got status={ver.status}"
    assert ver.status == "verified"
    assert ver.thumbprint_sha256 is not None
    assert len(ver.thumbprint_sha256) == 64
    assert all(c in "0123456789ABCDEF" for c in ver.thumbprint_sha256)


# --------------------------------------------------------------------------- #
# Leaf-cert SELECTION — the code-signing leaf must be chosen by the primary
# SignerInfo's issuerAndSerialNumber, NOT "first non-CA cert". Real Authenticode
# PKCS#7 embeds the RFC-3161 *timestamp* countersignature's signing cert too
# (e.g. "DigiCert Timestamp 2023"), which is also a non-CA end-entity cert and
# often sorts BEFORE the actual code-signing leaf. Picking first-non-CA grabs the
# timestamp signer → signature verification fails with a misleading digest
# mismatch (regression that shipped 2026-06-27 and over-convicted SteamSetup.exe).
# --------------------------------------------------------------------------- #


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _make_leaf_cert(cn: str):
    """A real non-CA end-entity cert (so authenticode._is_ca() returns False)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2040, 1, 1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def _signeddata_naming(leaf) -> bytes:
    """Build a minimal PKCS#7 SignedData DER whose single SignerInfo's
    issuerAndSerialNumber names ``leaf`` (issuer Name + serialNumber). Only the
    fields authenticode._signer_info_sid walks are populated; this is NOT a
    verifiable signature — it exercises leaf SELECTION only.
    """
    _TAG_INT = 0x02
    _TAG_SEQ = 0x30
    _TAG_SET = 0x31
    _OID_SIGNED_DATA = bytes([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])

    issuer_der = leaf.issuer.public_bytes()
    serial = leaf.serial_number
    serial_body = serial.to_bytes((serial.bit_length() + 7) // 8 or 1, "big")
    # Keep the INTEGER positive (prepend 0x00 if the high bit is set).
    if serial_body[0] & 0x80:
        serial_body = b"\x00" + serial_body
    sid = _tlv(_TAG_SEQ, issuer_der + _tlv(_TAG_INT, serial_body))
    signer_info = _tlv(_TAG_SEQ, _tlv(_TAG_INT, b"\x01") + sid)
    signer_infos = _tlv(_TAG_SET, signer_info)
    signed_data = _tlv(_TAG_SEQ, _tlv(_TAG_INT, b"\x01") + signer_infos)
    explicit0 = _tlv(0xA0, signed_data)
    return _tlv(_TAG_SEQ, _OID_SIGNED_DATA + explicit0)


def test_leaf_selected_by_signerinfo_not_first_non_ca(monkeypatch) -> None:
    """When the cert bag holds a timestamp signer BEFORE the code-signing leaf
    (both non-CA), _leaf_certificate must return the SignerInfo-named leaf."""
    timestamp_signer = _make_leaf_cert("DigiCert Timestamp 2023")
    code_leaf = _make_leaf_cert("Valve Corp.")

    # Mimic the real on-disk ordering: timestamp signer sorts first.
    monkeypatch.setattr(
        authenticode, "_load_certs", lambda _der: [timestamp_signer, code_leaf]
    )
    der = _signeddata_naming(code_leaf)

    # sid resolves to the code-signing leaf's (issuer, serial).
    sid = authenticode._signer_info_sid(der)
    assert sid is not None
    assert sid[1] == code_leaf.serial_number

    chosen = authenticode._leaf_certificate(der)
    assert chosen is code_leaf, "must pick the SignerInfo-named leaf, not the timestamp signer"
    assert authenticode._common_name(chosen) == "Valve Corp."

    # Guard against silent regression: the naive heuristic would have returned
    # the timestamp signer (first non-CA), so prove they actually differ.
    assert authenticode._common_name(timestamp_signer) != authenticode._common_name(code_leaf)


def test_leaf_falls_back_to_first_non_ca_when_sid_unresolvable(monkeypatch) -> None:
    """If the sid can't be parsed (garbage DER), _leaf_certificate falls back to
    the first non-CA cert rather than returning None."""
    only = _make_leaf_cert("Fallback Signer")
    monkeypatch.setattr(authenticode, "_load_certs", lambda _der: [only])
    # Garbage DER → _signer_info_sid returns None → fallback path.
    chosen = authenticode._leaf_certificate(b"\x30\x03\x02\x01\x00")
    assert chosen is only


def test_tampered_signed_binary_fails_digest_mismatch() -> None:
    """Flipping a byte in a signed binary's body must break the recomputed
    Authenticode PE hash → digest-mismatch, never a false 'verified'."""
    signed = _first_existing(_SIGNED_CANDIDATES)
    if signed is None:
        pytest.skip("no embedded-signed OS binary available on this host")
    data = bytearray(signed)
    # Flip a byte well past the headers (in the code body, before the cert table).
    flip_at = min(0x2000, len(data) - 1)
    data[flip_at] ^= 0xFF
    data = bytes(data)
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        ver = authenticode.verify(pe, data)
    finally:
        pe.close()
    assert ver.verified is False
    assert ver.status in {"digest-mismatch", "parse-error"}
