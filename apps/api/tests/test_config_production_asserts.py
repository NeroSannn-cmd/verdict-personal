"""Tests for `assert_safe_for_production`.

The function is a startup gate called from `main.py` — it raises
`RuntimeError` if `ENVIRONMENT=production` is set with insecure config.
We exercise it directly here rather than through app construction so the
checks can be cleanly isolated from FastAPI startup side-effects.

See docs/security/2026-05-06-pentest-audit.md finding H2 for context.
"""

from __future__ import annotations

import logging

import pytest

from verdict_api.config import (
    _TESTBED_OPENSEARCH_PASSWORDS,
    Settings,
    assert_safe_for_production,
)


def _prod_settings(**overrides) -> Settings:
    """Build a Settings with production-safe defaults that the caller can
    poke holes in — keeps each test focused on the one field it cares about.
    """
    base = dict(
        environment="production",
        alerts_ingest_token="a-real-long-random-token",
        opensearch_url="https://prod-indexer.example.com:9200",
        opensearch_password="a-real-prod-password",
        # H3 (sanity audit 2026-05-10): a non-local OPENSEARCH_URL in prod
        # MUST verify TLS. Tests that override this to False expect to raise.
        opensearch_verify_tls=True,
        # M2-UI: production-strict requires BOTH the JWKS URL (to fetch
        # public keys) and the issuer (to bind a JWT to our Clerk
        # instance). Tests that omit them expect to raise.
        clerk_jwks_url="https://example.clerk.accounts.dev/.well-known/jwks.json",
        clerk_issuer="https://example.clerk.accounts.dev",
    )
    base.update(overrides)
    return Settings(**base)


# --------------------------------------------------------------------------- #
# Positive — happy path passes
# --------------------------------------------------------------------------- #

def test_production_with_all_secrets_passes():
    # The raises-or-doesn't-raise contract is the whole API surface;
    # if this throws, the rest of the test file is moot.
    assert_safe_for_production(_prod_settings())


def test_production_without_opensearch_url_skips_password_check():
    # Production deploys that don't run correlation against an indexer
    # (e.g. early Fly.io rollout) shouldn't be forced to set a password.
    s = _prod_settings(opensearch_url="", opensearch_password="")
    assert_safe_for_production(s)


# --------------------------------------------------------------------------- #
# Negative — production with each insecure config raises
# --------------------------------------------------------------------------- #

def test_production_missing_alerts_ingest_token_raises():
    s = _prod_settings(alerts_ingest_token=None)
    with pytest.raises(RuntimeError, match="ALERTS_INGEST_TOKEN"):
        assert_safe_for_production(s)


def test_production_missing_alerts_ingest_token_empty_string_also_raises():
    # Pydantic-Settings will populate an empty-string env var as "" rather
    # than None — both must trip the gate.
    s = _prod_settings(alerts_ingest_token="")
    with pytest.raises(RuntimeError, match="ALERTS_INGEST_TOKEN"):
        assert_safe_for_production(s)


@pytest.mark.parametrize("testbed_password", _TESTBED_OPENSEARCH_PASSWORDS)
def test_production_with_testbed_opensearch_password_raises(testbed_password):
    # Both the legacy `SecretPassword` (originally documented via
    # OPENSEARCH_INITIAL_ADMIN_PASSWORD but never effective with the custom
    # opensearch.yml mount) and the current `admin` (in-image default that
    # the testbed standardised on in commit 38e6dbc) must trip the gate —
    # an operator might copy-paste from either era's `.env`.
    s = _prod_settings(opensearch_password=testbed_password)
    with pytest.raises(RuntimeError, match="testbed default"):
        assert_safe_for_production(s)


def test_production_missing_clerk_jwks_url_alone_raises():
    """Missing CLERK_JWKS_URL (with issuer set) trips the gate. The error
    message names the JWKS url so a deploy operator knows what to set.
    """
    s = _prod_settings(clerk_jwks_url=None)
    with pytest.raises(RuntimeError, match="(?i)jwks"):
        assert_safe_for_production(s)


def test_production_missing_clerk_issuer_alone_raises():
    """Missing CLERK_ISSUER (with jwks_url set) trips the gate. The error
    message names the issuer so a deploy operator knows what to set.
    """
    s = _prod_settings(clerk_issuer=None)
    with pytest.raises(RuntimeError, match="(?i)issuer"):
        assert_safe_for_production(s)


def test_production_with_opensearch_url_but_empty_password_raises():
    s = _prod_settings(
        opensearch_url="https://prod-indexer.example.com:9200",
        opensearch_password="",
    )
    with pytest.raises(RuntimeError, match="OPENSEARCH_PASSWORD is empty"):
        assert_safe_for_production(s)


def test_production_collects_all_problems_in_one_raise():
    # The function gathers every misconfig before raising so a deploy
    # operator sees the full punch list, not one-error-at-a-time whack-a-mole.
    s = _prod_settings(
        alerts_ingest_token=None,
        opensearch_password=_TESTBED_OPENSEARCH_PASSWORDS[0],
    )
    with pytest.raises(RuntimeError) as exc_info:
        assert_safe_for_production(s)
    msg = str(exc_info.value)
    assert "ALERTS_INGEST_TOKEN" in msg
    assert "testbed default" in msg
    assert "pentest-audit" in msg  # audit-doc reference for future grep


# --------------------------------------------------------------------------- #
# Boundary — non-production environments skip checks
# --------------------------------------------------------------------------- #

def test_development_skips_checks_even_with_insecure_config():
    # Default `development` mode should never throw — testbed UX requires
    # a fresh clone to "just work" without secrets.
    s = Settings(
        environment="development",
        alerts_ingest_token=None,
        opensearch_password=_TESTBED_OPENSEARCH_PASSWORDS[0],
    )
    assert_safe_for_production(s)


def test_test_environment_skips_checks():
    s = Settings(environment="test", alerts_ingest_token=None)
    assert_safe_for_production(s)


def test_staging_environment_skips_checks():
    s = Settings(environment="staging", alerts_ingest_token=None)
    assert_safe_for_production(s)


def test_unknown_environment_logs_warning_but_does_not_raise():
    # An unrecognised value is treated as fail-safe (skip strict checks)
    # but emits a warning so the operator notices the typo.
    #
    # Note on capture mechanics: pytest's `caplog` attaches a handler at
    # the root logger, but main.py sets `verdict.propagate = False` to
    # route Verdict logs through uvicorn's stream handler — so caplog
    # records are empty whenever main has been imported earlier in the
    # session (e.g. by FastAPI test fixtures). Attach our own handler to
    # the specific child logger to make the assertion robust to import
    # order.
    records: list[logging.LogRecord] = []
    handler = logging.Handler()
    handler.emit = records.append  # type: ignore[method-assign]
    handler.setLevel(logging.WARNING)
    cfg_logger = logging.getLogger("verdict.config")
    cfg_logger.addHandler(handler)
    try:
        s = Settings(environment="prodcution")  # typo
        assert_safe_for_production(s)
    finally:
        cfg_logger.removeHandler(handler)
    assert any("not one of" in r.getMessage() for r in records)
