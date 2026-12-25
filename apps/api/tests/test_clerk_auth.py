"""Coverage for ``verdict_api.clerk_auth.verify_clerk_jwt``.

We mock the JWKS HTTP fetch by monkeypatching ``httpx.AsyncClient`` to
return a canned response holding a JWK we control. JWTs are signed with
a freshly-generated 2048-bit RSA key (cryptography lib) so the
verification path runs end-to-end — no mocking of pyjwt internals.

Scenarios (per locked plan acceptance list):
  1. Valid JWT → claims dict returned.
  2. Expired JWT → 401 "jwt: expired".
  3. Wrong issuer → 401 "jwt: wrong issuer".
  4. HS256-forged with public key as secret → 401 "jwt: unsupported alg".
  5. JWKS endpoint unreachable → 401 "jwt: jwks unreachable".
  6. Missing kid in JWT header → 401 "jwt: missing kid".
  7. Cache hit: two verifies, one JWKS fetch.
"""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from verdict_api import clerk_auth
from verdict_api.clerk_auth import _reset_key_cache_for_tests, verify_clerk_jwt
from verdict_api.config import settings

# --------------------------------------------------------------------------- #
# Test rig — RSA keypair + mock JWKS endpoint                                 #
# --------------------------------------------------------------------------- #


_TEST_ISSUER = "https://test-clerk.example.com"
_TEST_JWKS_URL = "https://test-clerk.example.com/.well-known/jwks.json"
_TEST_KID = "test-kid-1"


@pytest.fixture(scope="module")
def rsa_keypair():
    """Generate one RSA-2048 keypair for the module. Keypair generation is
    expensive (~200ms); module scope keeps the suite fast while keeping
    each test stateless via cache resets."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def _jwk_from_public(public_key: Any, kid: str = _TEST_KID) -> dict[str, Any]:
    """Convert a cryptography RSAPublicKey to a JWK dict."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # pyjwt's algorithms.RSAAlgorithm.to_jwk gives us a JSON string of the JWK
    from jwt.algorithms import RSAAlgorithm

    jwk_json = RSAAlgorithm.to_jwk(public_key)
    import json

    jwk = json.loads(jwk_json)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    _ = pem  # silence linter; PEM not actually needed here
    return jwk


def _sign(
    private_key: Any,
    *,
    kid: str | None = _TEST_KID,
    iss: str = _TEST_ISSUER,
    sub: str = "user_test_123",
    email: str | None = "user@example.com",
    exp_offset: int = 60,
    algorithm: str = "RS256",
    extra_headers: dict[str, Any] | None = None,
) -> str:
    """Sign a JWT with the given private key. exp_offset is seconds from now."""
    now = int(time.time())
    payload = {
        "iss": iss,
        "sub": sub,
        "iat": now - 1,
        "exp": now + exp_offset,
    }
    if email is not None:
        payload["email"] = email
    headers: dict[str, Any] = {}
    if kid is not None:
        headers["kid"] = kid
    if extra_headers:
        headers.update(extra_headers)
    return jwt.encode(payload, private_key, algorithm=algorithm, headers=headers)


class _MockJWKSTransport:
    """Drop-in for httpx.AsyncClient — records fetches, returns canned JSON.

    Supports:
      - `fail=True` → every fetch raises a connect error (simulates DNS
        failure / network down).
      - `body=...`  → callable returning the JWKS document; lets a test
        switch the payload mid-run.
    """

    def __init__(self, body: dict[str, Any] | None = None, fail: bool = False):
        self._body = body
        self._fail = fail
        self.fetch_count = 0

    def __call__(self, *args: Any, **kwargs: Any) -> _MockJWKSTransport:
        # httpx.AsyncClient(...) returns a context manager; we are that.
        return self

    async def __aenter__(self) -> _MockJWKSTransport:
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        return None

    async def get(self, url: str) -> Any:
        self.fetch_count += 1
        if self._fail:
            import httpx

            raise httpx.ConnectError(f"mock: refused {url}")

        class _Resp:
            def __init__(self, body: dict[str, Any]) -> None:
                self._body = body

            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return self._body

        assert self._body is not None
        return _Resp(self._body)


@pytest.fixture
def configured_settings(monkeypatch):
    """Set CLERK_JWKS_URL + CLERK_ISSUER on the live Settings instance."""
    monkeypatch.setattr(settings, "clerk_jwks_url", _TEST_JWKS_URL)
    monkeypatch.setattr(settings, "clerk_issuer", _TEST_ISSUER)
    yield


@pytest.fixture
def reset_cache():
    _reset_key_cache_for_tests()
    yield
    _reset_key_cache_for_tests()


@pytest.fixture
def mock_jwks(monkeypatch, rsa_keypair):
    """Install a mock httpx.AsyncClient returning a JWKS with our test key.

    Returns the mock object so tests can assert fetch_count.
    """
    _, public = rsa_keypair
    body = {"keys": [_jwk_from_public(public)]}
    mock = _MockJWKSTransport(body=body)
    monkeypatch.setattr(clerk_auth.httpx, "AsyncClient", mock)
    return mock


@pytest.fixture
def mock_jwks_broken(monkeypatch):
    """Install a mock httpx.AsyncClient that always fails to connect."""
    mock = _MockJWKSTransport(fail=True)
    monkeypatch.setattr(clerk_auth.httpx, "AsyncClient", mock)
    return mock


# --------------------------------------------------------------------------- #
# Tests                                                                       #
# --------------------------------------------------------------------------- #


async def test_valid_jwt_verifies(configured_settings, reset_cache, mock_jwks, rsa_keypair):
    private, _ = rsa_keypair
    token = _sign(private)
    claims = await verify_clerk_jwt(token)
    assert claims["sub"] == "user_test_123"
    assert claims["email"] == "user@example.com"
    assert claims["iss"] == _TEST_ISSUER


async def test_expired_jwt_returns_401_expired(
    configured_settings, reset_cache, mock_jwks, rsa_keypair
):
    private, _ = rsa_keypair
    # exp 60s in the past, well past the 10s leeway.
    token = _sign(private, exp_offset=-60)
    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: expired"


async def test_wrong_issuer_returns_401_wrong_issuer(
    configured_settings, reset_cache, mock_jwks, rsa_keypair
):
    private, _ = rsa_keypair
    token = _sign(private, iss="https://evil.example.com")
    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: wrong issuer"


async def test_hs256_forgery_rejected_as_unsupported_alg(
    configured_settings, reset_cache, mock_jwks, rsa_keypair
):
    """Classic JWT confusion: an attacker hand-crafts a JWT with header
    {alg: HS256, kid: <our-kid>}, then HMAC-signs the body with the
    server's RSA *public* key bytes as the shared secret. Modern pyjwt
    refuses to sign-with-PEM defensively, so we craft the token by hand
    (mirroring what a malicious client would do anyway). Our verifier
    must reject this at the alg-check step BEFORE the signing-key
    lookup."""
    import base64
    import hashlib as _hashlib
    import hmac as _hmac
    import json as _json

    _, public = rsa_keypair
    pem = public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    def b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    header = b64u(_json.dumps({"alg": "HS256", "kid": _TEST_KID, "typ": "JWT"}).encode())
    body = b64u(
        _json.dumps(
            {
                "iss": _TEST_ISSUER,
                "sub": "user_attacker",
                "iat": int(time.time()) - 1,
                "exp": int(time.time()) + 60,
            }
        ).encode()
    )
    signing_input = f"{header}.{body}".encode()
    sig = _hmac.new(pem, signing_input, _hashlib.sha256).digest()
    token = f"{header}.{body}.{b64u(sig)}"

    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: unsupported alg"


async def test_jwks_unreachable_returns_401(
    configured_settings, reset_cache, mock_jwks_broken, rsa_keypair
):
    private, _ = rsa_keypair
    token = _sign(private)
    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: jwks unreachable"


async def test_missing_kid_returns_401(
    configured_settings, reset_cache, mock_jwks, rsa_keypair
):
    private, _ = rsa_keypair
    token = _sign(private, kid=None)
    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: missing kid"


async def test_unknown_kid_returns_401(
    configured_settings, reset_cache, mock_jwks, rsa_keypair
):
    """A kid not in the JWKS should fall through to 'missing kid'
    after the refetch."""
    private, _ = rsa_keypair
    token = _sign(private, kid="unknown-kid-xyz")
    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: missing kid"


async def test_cache_hit_on_second_verify(
    configured_settings, reset_cache, mock_jwks, rsa_keypair
):
    """Verify two JWTs back-to-back; expect exactly one JWKS fetch."""
    private, _ = rsa_keypair
    token1 = _sign(private)
    token2 = _sign(private, sub="user_second")

    await verify_clerk_jwt(token1)
    fetch_after_first = mock_jwks.fetch_count
    assert fetch_after_first == 1

    claims2 = await verify_clerk_jwt(token2)
    assert claims2["sub"] == "user_second"
    # No additional fetch — kid was cached.
    assert mock_jwks.fetch_count == fetch_after_first


async def test_misconfigured_issuer_returns_401(monkeypatch, reset_cache, rsa_keypair):
    """If CLERK_ISSUER is unset, verify_clerk_jwt should refuse rather
    than silently accept any issuer."""
    monkeypatch.setattr(settings, "clerk_jwks_url", _TEST_JWKS_URL)
    monkeypatch.setattr(settings, "clerk_issuer", None)
    private, _ = rsa_keypair
    token = _sign(private)
    with pytest.raises(HTTPException) as ei:
        await verify_clerk_jwt(token)
    assert ei.value.status_code == 401
    assert ei.value.detail == "jwt: misconfigured"
