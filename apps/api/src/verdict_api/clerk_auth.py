"""Clerk-issued JWT verifier (JWKS-backed, RS256-only).

The web client calls `auth().getToken({template:"verdict-api"})` (Clerk SDK)
and forwards the result as `Authorization: Bearer <jwt>` to the FastAPI
backend. The backend MUST verify that JWT before trusting the `sub`/`email`
claims that identify the user. We never see Clerk's secret key — verification
is public-key-only via the JWKS endpoint that Clerk publishes per frontend
instance.

Threats this module defends against
-----------------------------------

1. **Forged JWT signed with a different key.** Defeated by matching `kid`
   against Clerk's published JWKS and verifying the RSA signature.

2. **"HS256 with the public key as the shared secret"** — the classic JWT
   confusion attack. Defeated by hard-coding the accepted algorithm to
   RS256 in `jwt.decode(..., algorithms=["RS256"])` AND by re-checking
   the header `alg` ourselves before handing the token to pyjwt. Anything
   that isn't RS256 — including HS256, "none", ES256, RS384 — is rejected
   with `"jwt: unsupported alg"`.

3. **JWT signed by a *different* Clerk tenant.** Defeated by verifying
   `iss == settings.clerk_issuer`. A JWT minted by another Clerk
   application would fail this even if it carried a kid we'd cached.

4. **Replay of an expired JWT.** Defeated by pyjwt's standard `exp` check
   (with `leeway=10` for Fly Singapore vs Cloudflare edge clock skew —
   see verdant-cobalt-uplink.md Risk 2).

5. **Missing `kid`.** A JWT with no `kid` header could match the first
   key in the JWKS by accident — but Clerk always sets `kid`. We reject
   header-without-kid with `"jwt: missing kid"`.

6. **JWKS endpoint hostile / unreachable.** A network-level adversary
   could refuse our JWKS fetch to force the fallback path. There IS no
   fallback path — JWKS unavailable means we 401 (`"jwt: jwks
   unreachable"`), never "allow anyway".

Caching
-------

JWKs are cached in-process via `cachetools.TTLCache`:

  - 1-hour TTL: matches Clerk's documented JWKS cache header. Beyond
    that we re-fetch to pick up rotations.
  - Max 16 entries: bounded so a tenant churn or odd `kid` flood can't
    leak memory. Eviction is LRU within TTL.
  - Cache miss on `kid` triggers a single refetch BEFORE failing — this
    handles the legitimate "Clerk just rotated keys" case without
    silently letting bad signatures through.

The cache is keyed by `kid` to keep the lookup O(1). The full JWK set is
re-cached on every fetch (cheap — JWKS payloads are a few hundred bytes).
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
import jwt
from cachetools import TTLCache
from fastapi import HTTPException, status
from jwt import (
    ExpiredSignatureError,
    InvalidAlgorithmError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidTokenError,
    PyJWKClient,  # noqa: F401  # imported for completeness; we hand-roll the cache
)

from verdict_api.config import settings

logger = logging.getLogger("verdict.clerk_auth")


# 1-hour TTL × max 16 keys. JWKS-by-kid lookup is O(1) and the cache size is
# bounded so a rotated-keys flood can't grow without limit. See module
# docstring for the threat-model rationale.
_KEY_CACHE: TTLCache[str, Any] = TTLCache(maxsize=16, ttl=3600.0)

# Hard-coded algorithm allowlist. RS256 is what Clerk issues. Adding more
# algorithms here without thinking through their attack surface is a footgun
# (HS256-with-public-key-as-secret is the canonical example). pyjwt's
# `algorithms=` arg also gates this; we keep the explicit check first so the
# error message is specific.
_ACCEPTED_ALGS = frozenset({"RS256"})

# JWKS fetch timeout. Clerk's JWKS endpoint is CDN-fronted and typically
# answers in <100ms. 3s gives generous headroom for a cold edge POP without
# stalling a user request long enough to feel like a hang.
_JWKS_TIMEOUT_SECONDS = 3.0


def _unauthorized(detail: str) -> HTTPException:
    """Build a 401 with `WWW-Authenticate: Bearer` per RFC 6750."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
    )


async def _fetch_jwks(url: str) -> dict[str, Any]:
    """Fetch the JWKS document from `url`.

    Raises HTTPException(401, "jwt: jwks unreachable") on any network or
    HTTP error. We never fall back to "allow anyway" — JWKS unavailable
    is treated as auth failure, not auth bypass.
    """
    try:
        async with httpx.AsyncClient(timeout=_JWKS_TIMEOUT_SECONDS) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            return resp.json()
    except Exception as e:  # noqa: BLE001
        logger.warning("jwks fetch failed for %s: %s", url, e.__class__.__name__)
        raise _unauthorized("jwt: jwks unreachable") from e


def _index_jwks(jwks_doc: dict[str, Any]) -> dict[str, Any]:
    """Map kid → JWK dict from a fetched JWKS document."""
    keys = jwks_doc.get("keys") or []
    return {k["kid"]: k for k in keys if isinstance(k, dict) and k.get("kid")}


async def _get_signing_key(kid: str) -> Any:
    """Return the cryptography `RSAPublicKey` for `kid`.

    Behaviour:
      - Cache hit (within TTL): return cached key, zero network calls.
      - Cache miss: fetch JWKS, populate cache for every kid present,
        then return the matching key. Single refetch on miss handles
        Clerk's documented key-rotation event.
      - Still missing after refetch: raise 401 "jwt: missing kid".
    """
    cached = _KEY_CACHE.get(kid)
    if cached is not None:
        return cached

    if not settings.clerk_jwks_url:
        # Mis-config: clerk_auth shouldn't be reached without a URL set;
        # surfaced as a 401 to keep the caller path simple.
        raise _unauthorized("jwt: jwks unreachable")

    jwks_doc = await _fetch_jwks(settings.clerk_jwks_url)
    keys_by_kid = _index_jwks(jwks_doc)
    if not keys_by_kid:
        raise _unauthorized("jwt: jwks unreachable")

    # Populate cache for every kid we just saw. Cheap and amortises future
    # lookups; LRU eviction keeps the size bounded.
    for k_id, jwk in keys_by_kid.items():
        try:
            _KEY_CACHE[k_id] = jwt.PyJWK(jwk).key
        except Exception as e:  # noqa: BLE001
            # A malformed JWK in the set shouldn't poison the others.
            logger.warning("jwks entry kid=%s failed to parse: %s", k_id, e.__class__.__name__)

    key = _KEY_CACHE.get(kid)
    if key is None:
        raise _unauthorized("jwt: missing kid")
    return key


async def verify_clerk_jwt(token: str) -> dict[str, Any]:
    """Verify a Clerk-issued JWT and return the decoded claims dict.

    Raises HTTPException(401) on any failure with a specific detail string:
      - "jwt: expired"             — token's `exp` claim has passed
      - "jwt: bad signature"       — signature doesn't verify
      - "jwt: wrong issuer"        — `iss` ≠ settings.clerk_issuer
      - "jwt: jwks unreachable"    — couldn't fetch keys from Clerk
      - "jwt: missing kid"         — header lacks kid, or kid not in JWKS
      - "jwt: unsupported alg"     — header alg ≠ RS256 (HS256/none/etc)
      - "jwt: malformed"           — token isn't a valid JWT shape
      - "jwt: misconfigured"       — server-side: clerk_issuer not set

    The detail strings are stable — tests assert on them and the proxy
    surfaces them to the frontend's auth-failure UX. Don't rename without
    grepping callers + tests.
    """
    if not settings.clerk_issuer:
        # Sanity guard: production assert in config.py should prevent this
        # state, but we double-check at the call boundary so dev configs
        # that set the JWKS URL but forget the issuer fail loudly.
        raise _unauthorized("jwt: misconfigured")

    # Peek at the unverified header BEFORE asking pyjwt to verify. This lets
    # us reject HS256/none/etc. with a specific error string, AND it gives
    # us the `kid` to pull the right key from the cache.
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as e:
        raise _unauthorized("jwt: malformed") from e
    except Exception as e:  # noqa: BLE001
        raise _unauthorized("jwt: malformed") from e

    alg = header.get("alg")
    if alg not in _ACCEPTED_ALGS:
        # Explicit pre-check: even if pyjwt would also reject this via
        # algorithms=["RS256"], we want a stable "jwt: unsupported alg"
        # message AND we want to refuse BEFORE the signing-key lookup so
        # an HS256-forged token that "happens to match" a cached kid
        # can't even reach the verification step.
        raise _unauthorized("jwt: unsupported alg")

    kid = header.get("kid")
    if not kid:
        raise _unauthorized("jwt: missing kid")

    signing_key = await _get_signing_key(kid)

    try:
        claims = jwt.decode(
            token,
            key=signing_key,
            algorithms=["RS256"],  # belt-and-braces; pre-check already gated this
            issuer=settings.clerk_issuer,
            leeway=10,  # Fly Singapore <-> CF edge clock skew tolerance
            options={
                "require": ["exp", "iss", "sub"],
                "verify_aud": False,  # Clerk's template doesn't always include aud
            },
        )
    except ExpiredSignatureError as e:
        raise _unauthorized("jwt: expired") from e
    except InvalidIssuerError as e:
        raise _unauthorized("jwt: wrong issuer") from e
    except InvalidAlgorithmError as e:
        raise _unauthorized("jwt: unsupported alg") from e
    except InvalidSignatureError as e:
        raise _unauthorized("jwt: bad signature") from e
    except InvalidTokenError as e:
        # Catch-all for the residual pyjwt errors (missing claims, bad
        # base64, etc.). The pre-checks above handle the common shapes
        # with specific messages, so anything that lands here is unusual
        # enough that "malformed" is the right user-facing description.
        raise _unauthorized("jwt: malformed") from e

    return claims


# Test hook: lets tests clear the in-process key cache between scenarios
# without reaching into the module's private state.
def _reset_key_cache_for_tests() -> None:
    """Wipe the JWKS key cache. Intended for use by tests only."""
    _KEY_CACHE.clear()


__all__ = ["verify_clerk_jwt"]
