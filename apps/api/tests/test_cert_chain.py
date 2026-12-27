"""Tests for the Authenticode certificate-chain trust layer (cert_chain.py).

This is the GENERAL "reputably signed" (Tier-1) signal: a verified leaf cert is
path-validated up to a vendored PUBLIC code-signing root CA. It is what stops the
engine convicting legitimately-signed software (any vendor, no allowlist) on weak
signals — the real fix for the SteamSetup-class false positive.

Coverage:
  * Synthetic PKI (leaf → intermediate → root, all built in-memory) — the only
    way to exercise the path-walk hermetically. We monkeypatch the trusted-root
    store so the synthetic root is the anchor; the crypto (verify_directly_issued
    _by) is REAL, not mocked.
  * Positive: full 2-link chain trusts; a leaf issued directly by the root
    trusts at depth 1; anyExtendedKeyUsage is accepted.
  * Negative (the security cases): an attacker-rooted leaf (self-signed root NOT
    in the store) does NOT trust; a leaf with no code-signing EKU does not trust
    even with a valid chain; a missing intermediate breaks the path; a non-CA
    "intermediate" is rejected as an issuer; an empty root store trusts nothing.
  * Bundle integrity: the vendored PEM matches its pinned sha256 and parses.
  * Real-binary integration (Windows only, skipped elsewhere): a genuine
    OS-signed binary that ``authenticode.verify()`` verifies must also be
    chain_trusted=True against the vendored Microsoft roots — proving the
    vendored bundle validates real Microsoft chains end-to-end.
"""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path

import pytest

from verdict_api.analyzers import authenticode, cert_chain

# --------------------------------------------------------------------------- #
# Synthetic PKI helpers — REAL keys + REAL signatures, built in-memory.
# --------------------------------------------------------------------------- #

_NOT_BEFORE = datetime.datetime(2021, 1, 1, tzinfo=datetime.UTC)
_NOT_AFTER = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)


def _gen_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(cn: str, issuer_cert=None, issuer_key=None):
    """Build a CA cert. Self-signed root if issuer_* are None, else issued by
    the given parent. Returns (cert, private_key)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    key = _gen_key()
    subject = _name(cn)
    issuer_name = issuer_cert.subject if issuer_cert is not None else subject
    signing_key = issuer_key if issuer_key is not None else key
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(signing_key, hashes.SHA256())
    )
    return cert, key


def _make_leaf(cn: str, issuer_cert, issuer_key, *, eku: str = "code"):
    """Build an end-entity leaf signed by issuer. ``eku`` ∈ {"code","any","none","tls"}."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtendedKeyUsageOID

    key = _gen_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if eku == "code":
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False
        )
    elif eku == "any":
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE]),
            critical=False,
        )
    elif eku == "tls":
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    # eku == "none": no EKU extension at all.
    cert = builder.sign(issuer_key, hashes.SHA256())
    return cert, key


def _index(roots) -> dict[bytes, tuple]:
    idx: dict[bytes, list] = {}
    for c in roots:
        idx.setdefault(c.subject.public_bytes(), []).append(c)
    return {k: tuple(v) for k, v in idx.items()}


@pytest.fixture
def patch_roots(monkeypatch):
    """Return a function that installs a synthetic trusted-root store."""

    def _install(*roots):
        monkeypatch.setattr(
            cert_chain, "_trusted_roots_by_subject", lambda: _index(roots)
        )

    return _install


# --------------------------------------------------------------------------- #
# Positive path validation
# --------------------------------------------------------------------------- #


def test_full_chain_leaf_intermediate_root_trusts(patch_roots):
    root, root_key = _make_ca("Synthetic Code Signing Root")
    inter, inter_key = _make_ca("Synthetic Issuing CA", root, root_key)
    leaf, _ = _make_leaf("Acme Game Studio", inter, inter_key)
    patch_roots(root)

    res = cert_chain.validate_chain(leaf, [leaf, inter])
    assert res.trusted is True
    assert res.status == "chain-trusted"
    assert res.depth == 2
    assert res.anchor_common_name == "Synthetic Code Signing Root"


def test_leaf_issued_directly_by_root_trusts_at_depth_1(patch_roots):
    root, root_key = _make_ca("Synthetic Root Direct")
    leaf, _ = _make_leaf("Indie Dev", root, root_key)
    patch_roots(root)

    res = cert_chain.validate_chain(leaf, [leaf])
    assert res.trusted is True
    assert res.depth == 1
    assert res.anchor_common_name == "Synthetic Root Direct"


def test_any_extended_key_usage_is_accepted(patch_roots):
    root, root_key = _make_ca("Root For AnyEKU")
    leaf, _ = _make_leaf("AnyEKU Vendor", root, root_key, eku="any")
    patch_roots(root)

    res = cert_chain.validate_chain(leaf, [leaf])
    assert res.trusted is True


# --------------------------------------------------------------------------- #
# Negative path validation — the security cases
# --------------------------------------------------------------------------- #


def test_attacker_rooted_leaf_is_not_trusted(patch_roots):
    """A leaf chaining to a self-signed root NOT in the trusted store must fail —
    this is the whole point: a valid signature to an UNtrusted root is not trust.
    """
    attacker_root, attacker_key = _make_ca("Evil Root CA")
    leaf, _ = _make_leaf("Malware Vendor", attacker_root, attacker_key)
    # Trusted store contains a DIFFERENT, unrelated root.
    good_root, _ = _make_ca("Some Unrelated Trusted Root")
    patch_roots(good_root)

    res = cert_chain.validate_chain(leaf, [leaf, attacker_root])
    assert res.trusted is False
    assert res.status == "no-path-to-root"


def test_leaf_without_code_signing_eku_is_rejected(patch_roots):
    root, root_key = _make_ca("Root No EKU Leaf")
    leaf, _ = _make_leaf("No-EKU Leaf", root, root_key, eku="none")
    patch_roots(root)

    res = cert_chain.validate_chain(leaf, [leaf])
    assert res.trusted is False
    assert res.status == "leaf-not-code-signing"


def test_leaf_with_only_tls_eku_is_rejected(patch_roots):
    root, root_key = _make_ca("Root TLS Leaf")
    leaf, _ = _make_leaf("TLS-Only Leaf", root, root_key, eku="tls")
    patch_roots(root)

    res = cert_chain.validate_chain(leaf, [leaf])
    assert res.trusted is False
    assert res.status == "leaf-not-code-signing"


def test_missing_intermediate_breaks_the_path(patch_roots):
    root, root_key = _make_ca("Root Missing Inter")
    inter, inter_key = _make_ca("Absent Issuing CA", root, root_key)
    leaf, _ = _make_leaf("Vendor", inter, inter_key)
    patch_roots(root)

    # Intermediate is NOT supplied among the embedded certs → no path.
    res = cert_chain.validate_chain(leaf, [leaf])
    assert res.trusted is False
    assert res.status == "no-path-to-root"


def test_non_ca_intermediate_is_rejected_as_issuer(patch_roots):
    """An embedded cert with BasicConstraints CA=False cannot serve as an issuer
    even if it nominally 'signed' the leaf — we only climb through CA certs."""
    root, root_key = _make_ca("Root NonCA Inter")
    # A non-CA cert that (improperly) issues the leaf.
    fake_inter, fake_inter_key = _make_leaf("Not A CA", root, root_key)
    leaf, _ = _make_leaf("Vendor Behind NonCA", fake_inter, fake_inter_key)
    patch_roots(root)

    res = cert_chain.validate_chain(leaf, [leaf, fake_inter])
    assert res.trusted is False
    assert res.status == "no-path-to-root"


def test_empty_root_store_trusts_nothing(patch_roots):
    root, root_key = _make_ca("Orphan Root")
    leaf, _ = _make_leaf("Vendor", root, root_key)
    patch_roots()  # no roots installed

    res = cert_chain.validate_chain(leaf, [leaf])
    assert res.trusted is False
    assert res.status == "roots-unavailable"


def test_none_leaf_fails_closed(patch_roots):
    root, _ = _make_ca("Root For None Test")
    patch_roots(root)
    res = cert_chain.validate_chain(None, [])
    assert res.trusted is False
    assert res.status == "no-leaf"


# --------------------------------------------------------------------------- #
# Vendored bundle integrity
# --------------------------------------------------------------------------- #

_BUNDLE = (
    Path(authenticode.__file__).parent / "_authenticode_roots.pem"
)


_needs_bundle = pytest.mark.skipif(
    not _BUNDLE.is_file(),
    reason="root list not fetched (scripts/security/refresh_authenticode_roots.py)",
)


@_needs_bundle
def test_vendored_bundle_matches_pinned_sha256():
    """The vendored root bundle must be byte-identical to its pin. A drift is a
    trust-store change and must be a deliberate, reviewed update (run
    scripts/security/refresh_authenticode_roots.py)."""
    data = _BUNDLE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == cert_chain._ROOTS_SHA256


@_needs_bundle
def test_vendored_bundle_parses_into_many_roots():
    """The real bundle loads + indexes a large root set (sanity that the loader
    works against the genuine Microsoft trust list, not just synthetic certs)."""
    # Force a fresh load (the lru_cache may hold a monkeypatched value from
    # another test in -p no:randomly ordering; clear it first).
    cert_chain._trusted_roots_by_subject.cache_clear()
    roots = cert_chain._trusted_roots_by_subject()
    assert len(roots) > 300  # ~500 distinct subjects in the Microsoft CTL


def test_bundle_sha256_mismatch_disables_trust(monkeypatch, tmp_path):
    """A tampered/truncated bundle (sha mismatch) must fail closed: no roots."""
    bad = tmp_path / "bad_roots.pem"
    bad.write_bytes(b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(cert_chain, "_ROOTS_PEM", str(bad))
    cert_chain._trusted_roots_by_subject.cache_clear()
    try:
        assert cert_chain._trusted_roots_by_subject() == {}
    finally:
        cert_chain._trusted_roots_by_subject.cache_clear()


# --------------------------------------------------------------------------- #
# Real-binary integration (Windows only) — proves the vendored Microsoft roots
# validate genuine Microsoft code-signing chains end-to-end.
# --------------------------------------------------------------------------- #

_SIGNED_CANDIDATES = [
    r"C:\Windows\explorer.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\ntdll.dll",
    r"C:\Windows\System32\svchost.exe",
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
]


def _first_embedded_signed() -> tuple[bytes, str] | None:
    """Return (data, path) for the first binary that actually has a verifying
    embedded Authenticode signature (many System32 DLLs are catalog-signed with
    no embedded blob — those are skipped)."""
    try:
        import pefile  # noqa: F401
    except Exception:
        return None
    for p in _SIGNED_CANDIDATES:
        fp = Path(p)
        if not fp.is_file():
            continue
        try:
            data = fp.read_bytes()
        except Exception:
            continue
        import pefile

        try:
            pe = pefile.PE(data=data, fast_load=True)
        except Exception:
            continue
        try:
            res = authenticode.verify(pe, data)
        finally:
            pe.close()
        if res.verified:
            return data, p
    return None


@_needs_bundle
def test_real_signed_binary_chains_to_vendored_microsoft_root():
    """A genuine OS-signed binary whose signature verifies must ALSO chain to a
    vendored Microsoft root → chain_trusted=True. Skipped where no such binary
    exists (e.g. Linux CI)."""
    cert_chain._trusted_roots_by_subject.cache_clear()
    found = _first_embedded_signed()
    if found is None:
        pytest.skip("no embedded-signed binary with a verifying signature on this host")
    data, path = found
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        res = authenticode.verify(pe, data)
    finally:
        pe.close()
    assert res.verified is True, f"{path} expected to verify"
    assert res.chain_trusted is True, (
        f"{path} verified but did not chain to a vendored root "
        f"(chain_status={res.chain_status}) — the Microsoft root bundle should "
        f"anchor a genuine OS binary"
    )
    assert res.chain_status == "chain-trusted"
