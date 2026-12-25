"""Shared auth dependencies for Verdict API routes.

Two dependencies live here:

1. ``verify_alerts_token`` — legacy single-secret gate used by
   ``POST /v1/alerts/ingest`` (Wazuh integrator path) and historically by
   ``GET /v1/reports``. One token, one env var (``ALERTS_INGEST_TOKEN``),
   one header (``X-Verdict-Token``). Kept untouched: the testbed +
   Wazuh paths continue to call it directly.

2. ``verify_user_or_token`` — dual-auth dependency for the new
   user-facing endpoints (``/v1/analyze``, ``/v1/me``, ``/v1/reports``
   after M2-UI). Accepts EITHER the legacy service token OR a Clerk
   Bearer JWT, and returns a :class:`Principal` describing the caller.
   The service token wins when both are present so existing testbed +
   Wazuh callers stay on the service code path.

Designed to degrade gracefully in the testbed (no token set ⇒ allow all +
log a one-time warning) while becoming strict the moment a token is
configured — so we can't forget to enable it before a public deploy.
"""
from __future__ import annotations

import hmac
import logging
from dataclasses import dataclass
from typing import Literal

from fastapi import Header, HTTPException, status

from verdict_api.clerk_auth import verify_clerk_jwt
from verdict_api.config import settings

logger = logging.getLogger("verdict.auth")

# Module-level flag so the "no token set" warning fires only once per
# process lifetime, not on every request.
_no_token_warned = False

# Same one-shot pattern for the dual-auth permissive-dev path.
_no_dual_auth_warned = False


@dataclass(frozen=True)
class Principal:
    """The identity behind an authenticated request.

    Two kinds:

    * ``kind="service"`` — the legacy shared-secret service token. Used by
      the testbed, the Wazuh integrator, and (in development) the
      permissive "no token configured" fallback. ``user_id`` and
      ``email`` are always ``None``.

    * ``kind="user"`` — a verified Clerk-issued JWT. ``user_id`` carries
      the Clerk ``sub`` claim (stable, opaque, e.g. ``user_2pK...``);
      ``email`` carries the JWT's email claim when present (Clerk's
      ``verdict-api`` JWT template includes it, but it's not load-bearing
      — DB rows key on ``user_id`` only).

    Frozen so a Principal handed to downstream code can't be mutated mid-
    request (defence in depth against an accidental "promote service to
    user" line). Routes should pattern-match on ``principal.kind`` rather
    than inspecting field truthiness — a future tier might add ``None``
    to a user principal's ``email`` legitimately.
    """

    kind: Literal["service", "user"]
    user_id: str | None
    email: str | None


def verify_alerts_token(
    x_verdict_token: str | None = Header(default=None, alias="X-Verdict-Token"),
) -> None:
    """FastAPI dependency gating the alert-ingest endpoint.

    Behaviour:
      - If ``settings.alerts_ingest_token`` is unset (None or empty),
        every request is allowed and a one-time WARNING is logged.
        This keeps the local testbed usable where Wazuh's integrator
        script POSTs without a token.
      - Otherwise the ``X-Verdict-Token`` header MUST be present and MUST
        match the configured token via :func:`hmac.compare_digest` (the
        comparison is constant-time to remove a timing-side-channel on
        the secret).

    Raises 401 Unauthorized when:
      - A token is configured but the header is missing.
      - A token is configured and the header does not match.
    """
    global _no_token_warned
    expected = settings.alerts_ingest_token
    if not expected:
        if not _no_token_warned:
            logger.warning(
                "ALERTS_INGEST_TOKEN not set — /v1/alerts/ingest is unauthenticated. "
                "Set it before any non-localhost exposure (Fly.io, public tunnel, etc.)."
            )
            _no_token_warned = True
        return

    if not x_verdict_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing X-Verdict-Token",
        )

    # hmac.compare_digest requires equal-type inputs; encode both as bytes.
    if not hmac.compare_digest(expected.encode("utf-8"), x_verdict_token.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid X-Verdict-Token",
        )


def _service_token_matches(x_verdict_token: str | None) -> bool:
    """Constant-time check that `x_verdict_token` matches the configured
    service token. Returns False if either side is empty (so an unset
    server-side token never matches an unset client header — that's the
    permissive-dev path's job, not this comparator's)."""
    expected = settings.alerts_ingest_token
    if not expected or not x_verdict_token:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), x_verdict_token.encode("utf-8"))


async def verify_user_or_token(
    x_verdict_token: str | None = Header(default=None, alias="X-Verdict-Token"),
    authorization: str | None = Header(default=None),
) -> Principal:
    """FastAPI dependency: accept either the legacy service token OR a
    Clerk-issued Bearer JWT, return a :class:`Principal` for the caller.

    Resolution order (locked in verdant-cobalt-uplink.md):

    1. **Service token wins.** If ``X-Verdict-Token`` is set AND matches
       ``settings.alerts_ingest_token`` via :func:`hmac.compare_digest`,
       return ``Principal(kind="service", ...)``. This preserves the
       Wazuh integrator + testbed code paths — they were sending the
       service header before Clerk existed and they'll keep sending it
       after.

    2. **Bearer JWT.** Else if ``Authorization`` starts with ``Bearer ``,
       strip the prefix and call :func:`verify_clerk_jwt`. On success,
       return ``Principal(kind="user", user_id=claims["sub"],
       email=claims.get("email"))``.

    3. **Production strict.** If neither header is present and
       ``settings.environment == "production"``, raise 401. Never allow
       anonymous access on the deployed surface — the SaaS UI requires
       a logged-in Clerk session before the proxy adds the Bearer
       header.

    4. **Development permissive.** If neither header is present, the
       environment is not production, AND ``settings.alerts_ingest_token``
       is unset, return a service Principal with a one-time warning.
       This mirrors :func:`verify_alerts_token`'s testbed behaviour so a
       fresh clone "just works" for local dev.

    5. **Otherwise 401.** Bad service token, malformed Authorization,
       JWT verification failure (re-raised from :func:`verify_clerk_jwt`
       with its specific ``"jwt: …"`` detail string).
    """
    global _no_dual_auth_warned

    # 1. Service-token path — checked FIRST so a Wazuh / testbed caller
    # never accidentally hits the Clerk verifier (which would require
    # network reachability to the JWKS endpoint).
    if x_verdict_token:
        if _service_token_matches(x_verdict_token):
            return Principal(kind="service", user_id=None, email=None)
        # Header present but wrong: 401 with a service-flavour message.
        # Don't fall through to Bearer — sending both headers is unusual
        # enough that the right answer is "you got the service token
        # wrong" rather than silently re-trying as a user.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid X-Verdict-Token",
        )

    # 2. Bearer JWT path.
    if authorization:
        # Be strict about the scheme. RFC 6750 says "Bearer", case-insensitive.
        parts = authorization.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="malformed Authorization header",
                headers={"WWW-Authenticate": 'Bearer error="invalid_request"'},
            )
        token = parts[1].strip()
        claims = await verify_clerk_jwt(token)  # raises 401 on any verify failure
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            # `require=["sub"]` in clerk_auth.py should make this unreachable,
            # but the type contract is "str | None" and downstream callers
            # rely on it — assert it explicitly.
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="jwt: missing sub",
            )
        email = claims.get("email")
        if email is not None and not isinstance(email, str):
            email = None  # ignore non-string email claim rather than 401
        return Principal(kind="user", user_id=sub, email=email)

    # 3. Production strict — no headers, no entry.
    if settings.environment == "production":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 4. Development permissive — only when no token is configured at all.
    # If a service token IS configured (even on dev) we should require it,
    # to keep dev behaviour close to prod for anyone testing against a
    # Fly-like setup.
    if not settings.alerts_ingest_token:
        if not _no_dual_auth_warned:
            logger.warning(
                "verify_user_or_token: no auth headers AND no ALERTS_INGEST_TOKEN "
                "configured AND environment=%r — allowing as service principal "
                "(testbed default). Set ALERTS_INGEST_TOKEN or ENVIRONMENT=production "
                "to disable this fallback.",
                settings.environment,
            )
            _no_dual_auth_warned = True
        return Principal(kind="service", user_id=None, email=None)

    # 5. Otherwise 401.
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )
