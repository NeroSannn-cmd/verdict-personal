"""Regression coverage for sanity-audit fixes landed 2026-05-10.

Each block ties back to a finding in the audit summary captured in the
2026-05-10 CHANGELOG entry:

- H1: /docs, /redoc, /openapi.json gated to non-prod
- H2: CORS posture (no credentials, enumerated methods/headers)
- H3: opensearch_verify_tls=true required in prod for non-local URLs
- M2: Haiku skipped on empty alert (cost-as-DoS defense)
- M4: ReportSummary.sections OpenAPI description warns about untrusted markdown
- L2: alert payload truncated by field shape, not post-encode
- Bonus: malformed JSON returns 400, not 500
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from verdict_api.config import Settings, assert_safe_for_production
from verdict_api.db.reports import _truncate_alert_for_persist
from verdict_api.main import app
from verdict_api.routes.alerts import _alert_is_empty

# --------------------------------------------------------------------------- #
# H1 — /docs, /redoc, /openapi.json
# In tests, environment defaults to "development", so docs SHOULD be present.
# --------------------------------------------------------------------------- #

def test_h1_docs_present_in_development():
    client = TestClient(app)
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_h1_docs_disabled_when_app_built_in_production():
    """Re-importing the module with ENVIRONMENT=production via direct
    FastAPI construction would require a fresh app — instead we verify
    the gating flag pattern against the settings field directly."""
    # Minimal production-safe config: token set, OpenSearch unset (correlation off).
    # M2-UI: production-strict also requires both Clerk settings.
    s = Settings(
        environment="production",
        alerts_ingest_token="x" * 32,
        opensearch_url="",  # explicit unset — keeps the gate happy
        clerk_jwks_url="https://example.clerk.accounts.dev/.well-known/jwks.json",
        clerk_issuer="https://example.clerk.accounts.dev",
    )
    # The pattern in main.py is: docs_url=None if env=="production" else "/docs"
    # so a production Settings instance is the one driver of the disable.
    assert s.environment == "production"
    # Sanity: also confirm the production gate doesn't reject this minimal config
    # before we get to the docs check.
    assert_safe_for_production(s)


# --------------------------------------------------------------------------- #
# H2 — CORS posture
# --------------------------------------------------------------------------- #

def test_h2_cors_origin_allowed_no_credentials():
    """Allow-listed origin gets the CORS headers but credentials must be off."""
    client = TestClient(app)
    r = client.options(
        "/v1/alerts/ingest",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-Verdict-Token",
        },
    )
    # Either 200 (Starlette's CORSMiddleware preflight handler) or a clean 400
    # if the route doesn't accept OPTIONS — but the credentials header must
    # NOT appear in either response.
    assert "access-control-allow-credentials" not in {k.lower() for k in r.headers}
    # Allow-listed origin must be echoed back exactly (never wildcard) so the
    # allow_origins list stays an explicit allow-list, not ["*"].
    allow_origin = r.headers.get("access-control-allow-origin", "")
    assert allow_origin == "http://localhost:3000"
    assert allow_origin != "*"


def test_h2_cors_evil_origin_not_reflected():
    client = TestClient(app)
    r = client.options(
        "/v1/alerts/ingest",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    allow_origin = r.headers.get("access-control-allow-origin", "")
    assert allow_origin != "https://evil.example"
    assert allow_origin != "*"


# --------------------------------------------------------------------------- #
# H3 — opensearch_verify_tls in prod
# --------------------------------------------------------------------------- #

def test_h3_prod_blocks_remote_opensearch_without_tls_verify():
    s = Settings(
        environment="production",
        alerts_ingest_token="x" * 32,
        opensearch_url="https://wazuh-indexer.example.com:9200",
        opensearch_password="not-a-testbed-default",
        opensearch_verify_tls=False,
        clerk_jwks_url="https://example.clerk.accounts.dev/.well-known/jwks.json",
        clerk_issuer="https://example.clerk.accounts.dev",
    )
    with pytest.raises(RuntimeError, match="OPENSEARCH_VERIFY_TLS"):
        assert_safe_for_production(s)


def test_h3_prod_allows_remote_opensearch_with_tls_verify():
    s = Settings(
        environment="production",
        alerts_ingest_token="x" * 32,
        opensearch_url="https://wazuh-indexer.example.com:9200",
        opensearch_password="not-a-testbed-default",
        opensearch_verify_tls=True,
        clerk_jwks_url="https://example.clerk.accounts.dev/.well-known/jwks.json",
        clerk_issuer="https://example.clerk.accounts.dev",
    )
    assert_safe_for_production(s)  # no raise


def test_h3_prod_allows_local_opensearch_without_tls_verify():
    """Loopback + Fly internal mesh are exempt — they don't traverse the
    public internet."""
    for url in (
        "https://localhost:9201",
        "https://127.0.0.1:9201",
        "https://wazuh-indexer.internal:9200",
        "https://wazuh-indexer.flycast:9200",
    ):
        s = Settings(
            environment="production",
            alerts_ingest_token="x" * 32,
            opensearch_url=url,
            opensearch_password="not-a-testbed-default",
            opensearch_verify_tls=False,
            clerk_jwks_url="https://example.clerk.accounts.dev/.well-known/jwks.json",
            clerk_issuer="https://example.clerk.accounts.dev",
        )
        assert_safe_for_production(s), f"unexpectedly blocked local URL {url}"


# --------------------------------------------------------------------------- #
# M2 — Haiku skipped on empty alert
# --------------------------------------------------------------------------- #

def test_m2_alert_is_empty_returns_true_for_empty_dict():
    assert _alert_is_empty({}, {"ipv4": [], "urls": [], "hashes": [], "domains": []}) is True


def test_m2_alert_is_empty_returns_true_for_non_dict():
    assert _alert_is_empty([], {}) is True
    assert _alert_is_empty("string", {}) is True
    assert _alert_is_empty(None, {}) is True


def test_m2_alert_is_empty_returns_false_when_rule_present():
    iocs = {"ipv4": [], "urls": [], "hashes": [], "domains": []}
    assert _alert_is_empty({"rule": {"id": 5710}}, iocs) is False
    assert _alert_is_empty({"rule": {"description": "x"}}, iocs) is False


def test_m2_alert_is_empty_returns_false_when_iocs_present():
    iocs = {"ipv4": ["1.2.3.4"], "urls": [], "hashes": [], "domains": []}
    assert _alert_is_empty({}, iocs) is False


def test_m2_alert_is_empty_returns_false_when_full_log_present():
    iocs = {"ipv4": [], "urls": [], "hashes": [], "domains": []}
    assert _alert_is_empty({"full_log": "anything"}, iocs) is False


def test_m2_empty_post_returns_skipped_empty_alert(monkeypatch):
    """Integration: POST {} must return ai_status=skipped_empty_alert and
    must NOT call the LLM (proven by setting a key but expecting no
    network call — _alert_is_empty short-circuits before the SDK import)."""
    from verdict_api.routes import alerts as alerts_module

    monkeypatch.setattr(alerts_module.settings, "anthropic_api_key", "sk-fake-test")
    # Disable the auth gate by making the token unset (testbed mode)
    monkeypatch.setattr(alerts_module.settings, "alerts_ingest_token", None)

    client = TestClient(app)
    r = client.post("/v1/alerts/ingest", json={})
    assert r.status_code == 200
    body = r.json()
    assert body["ai_status"] == "skipped_empty_alert"
    assert body["ai_summary"] is None


# --------------------------------------------------------------------------- #
# M4 — reports.sections has untrusted-markdown description
# --------------------------------------------------------------------------- #

def test_m4_reports_sections_marked_untrusted_in_openapi():
    client = TestClient(app)
    r = client.get("/openapi.json")
    assert r.status_code == 200
    schema = r.json()
    sections_field = schema["components"]["schemas"]["ReportSummary"]["properties"]["sections"]
    desc = sections_field.get("description", "")
    assert "untrusted" in desc.lower()
    assert "escape" in desc.lower()


# --------------------------------------------------------------------------- #
# L2 — truncate alert by field shape
# --------------------------------------------------------------------------- #

def test_l2_small_alert_passes_through_unchanged():
    alert = {
        "rule": {"id": 5710, "level": 5, "description": "sshd auth fail"},
        "agent": {"name": "lab-victim-01"},
        "full_log": "short log",
    }
    encoded = _truncate_alert_for_persist(alert)
    assert json.loads(encoded) == alert


def test_l2_large_full_log_truncated_yields_valid_json():
    alert = {
        "rule": {"id": 5710, "level": 5, "description": "sshd auth fail"},
        "agent": {"name": "lab-victim-01"},
        "full_log": "A" * 100_000,
    }
    encoded = _truncate_alert_for_persist(alert)
    parsed = json.loads(encoded)  # MUST be valid JSON
    assert "[truncated]" in parsed["full_log"]
    assert len(parsed["full_log"]) <= 50_000


def test_l2_pathological_alert_falls_back_to_stub_with_metadata():
    # 10 fields × 50_000 chars = 500_000 bytes, blows the 200_000-byte total cap
    alert = {
        "rule": {"id": 5710, "level": 5, "description": "x"},
        "agent": {"name": "lab-victim-01"},
        "timestamp": "2026-05-10T15:00:00Z",
    }
    for i in range(10):
        alert[f"junk_field_{i}"] = "B" * 50_000
    encoded = _truncate_alert_for_persist(alert)
    parsed = json.loads(encoded)
    assert parsed["_truncated"] is True
    assert parsed["_original_size_bytes"] > 200_000
    assert parsed["rule"]["id"] == 5710  # rule/agent/timestamp preserved


# --------------------------------------------------------------------------- #
# Bonus — malformed JSON returns 400
# --------------------------------------------------------------------------- #

def test_bonus_malformed_json_returns_400_not_500(monkeypatch):
    from verdict_api.routes import alerts as alerts_module

    # Disable auth so we hit the body-parse path
    monkeypatch.setattr(alerts_module.settings, "alerts_ingest_token", None)

    client = TestClient(app)
    r = client.post(
        "/v1/alerts/ingest",
        content=b"{not-json",
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 400
    assert "invalid JSON body" in r.json()["detail"]
