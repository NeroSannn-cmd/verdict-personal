import logging

from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

# Load .env into os.environ *with override* before Settings is constructed.
# Without override, a pre-existing empty process env var (common on Windows where
# global env is pre-populated) shadows the .env value.
load_dotenv(override=True)

logger = logging.getLogger("verdict.config")

# Sentinel values matching testbed default indexer passwords. We refuse
# to start in production mode if any is still configured — cross-environment
# cred reuse is the textbook way credentials leak from dev to prod.
# See docs/security/2026-05-06-pentest-audit.md finding H2.
#
# History: `SecretPassword` was the originally-documented value (set via
# `OPENSEARCH_INITIAL_ADMIN_PASSWORD`), but the testbed bring-up
# (commit 38e6dbc, 2026-05-06) found that env var is ignored when a custom
# `opensearch.yml` is mounted, and standardised on the in-image default
# `admin/admin`. Both are kept in the gate so an operator copy-pasting
# from either era of the testbed `.env` is caught.
_TESTBED_OPENSEARCH_PASSWORDS = ("SecretPassword", "admin")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # `environment` is intentionally `development` by default so a fresh
    # clone "just works" for testbed use. Production deploys MUST set
    # `ENVIRONMENT=production`; that flips on the strict checks in
    # `assert_safe_for_production()` (called from main.py at app
    # construction). A misconfigured Fly.io deploy that forgets this env
    # var stays in development mode — annoying but fail-safe rather than
    # fail-silent.
    environment: str = "development"
    cors_origins: list[str] = ["http://localhost:3000"]
    anthropic_api_key: str | None = None

    # Email notifier — optional. If any of host/user/password/to are unset,
    # the notifier silently skips. Default threshold matches Wazuh's
    # "medium or above" convention (level >= 6).
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None  # defaults to smtp_user if unset
    email_to: str | None = None
    email_min_level: int = 6

    # Discord webhook notifier — optional. If DISCORD_WEBHOOK_URL is unset,
    # the notifier silently skips.
    discord_webhook_url: str | None = None
    discord_min_level: int = 6

    # Shuffle SOAR webhook — optional. If SHUFFLE_WEBHOOK_URL is unset,
    # the notifier silently skips.
    shuffle_webhook_url: str | None = None
    shuffle_min_level: int = 6

    # Neon Postgres — for persisting correlation reports.
    database_url: str | None = None

    # OpenSearch (Wazuh indexer) — for correlating an alert with other recent
    # alerts. Defaults match the local testbed; override via .env for prod.
    # Password defaults to empty (NOT the testbed sentinel) so a missing
    # secret in production fails fast at startup rather than silently
    # auth-attempting with the testbed cred. See pentest audit H2.
    opensearch_url: str = "https://localhost:9201"
    opensearch_user: str = "admin"
    opensearch_password: str = ""
    opensearch_verify_tls: bool = False  # self-signed in testbed
    opensearch_index: str = "wazuh-alerts-*"

    # Correlation + LLM report
    correlation_window_minutes: int = 60       # look back this far for related alerts
    correlation_max_alerts: int = 30           # cap tokens spent on context
    correlation_dedup_minutes: int = 10        # suppress repeats per (agent, srcip)
    correlation_min_level: int = 6             # only run Sonnet at/above this level
    correlation_model: str = "claude-sonnet-4-5"

    # /v1/alerts/ingest shared-secret auth. If unset, the endpoint accepts
    # all requests and logs a one-time startup warning (testbed only). Set
    # before any non-localhost exposure. Use a long random token, e.g.
    # `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
    alerts_ingest_token: str | None = None

    # Clerk JWT verification. The backend never sees Clerk's secret key —
    # verification is public-key only via the JWKS endpoint. Both MUST be
    # set in production (assert_safe_for_production gates this); in dev /
    # testbed they may be None and the dual-auth dependency falls back to
    # the legacy service-token path.
    #
    # CLERK_JWKS_URL example:
    #   https://<frontend-api>.clerk.accounts.dev/.well-known/jwks.json
    # CLERK_ISSUER example:
    #   https://<frontend-api>.clerk.accounts.dev
    clerk_jwks_url: str | None = None
    clerk_issuer: str | None = None

    # Pentest F2 backstop: max fresh (cache-miss) analyses per source IP per
    # UTC day for SERVICE-token callers (the shared X-Verdict-Token path, which
    # has no per-user quota). Defence-in-depth UNDER the Anthropic workspace
    # spend cap — a coarse ceiling that stops a leaked token farming unbounded
    # LLM spend, not a precise fairness limit. Generous for a legit SIEM
    # integrator; raise via env (ANALYZE_SERVICE_DAILY_IP_CAP) if a real
    # integrator needs more. 0 disables the ceiling (testbed escape hatch).
    analyze_service_daily_ip_cap: int = 500

    # Agentic read-only investigation layer on /v1/analyze (llm.investigate).
    # When True, paid-tier scans run a bounded tool loop between triage and the
    # report so the model can pull on a thread (e.g. pivot one IOC through the
    # CTI feed) instead of reasoning once over a fixed summary. Default False:
    # it adds LLM round-trips, so it stays off until the feature is proven and
    # the per-tier unit economics are confirmed. Flip via
    # ANALYZE_AGENTIC_TOOLS_ENABLED. Community tier never reaches it (triage-only).
    analyze_agentic_tools_enabled: bool = False

    # External IOC reputation enrichment (enrichment.reputation). When True,
    # extracted IOCs are looked up against third-party reputation feeds
    # (AbuseIPDB, AlienVault OTX, abuse.ch ThreatFox/URLhaus) and the verdicts
    # are folded into the report. Default False: it egresses sample-derived IOC
    # values to third parties (disclosed in the privacy policy / ToS) and adds
    # network round-trips, so it stays off until keys are provisioned. Flip via
    # ANALYZE_REPUTATION_ENABLED. Per-source: a feed with no key is skipped
    # silently (found=False), so the flag can be on with only some keys set.
    analyze_reputation_enabled: bool = False

    # Per-source reputation keys (all free-tier). Unset ⇒ that source skips
    # gracefully — never raises, never blocks a scan. Stored in 1Password and
    # injected via `fly secrets set`; never committed.
    #   AbuseIPDB:  https://www.abuseipdb.com/account/api  (1k checks/day free)
    #   OTX:        https://otx.alienvault.com/api          (X-OTX-API-KEY)
    #   abuse.ch:   https://auth.abuse.ch/                  (one key for
    #               ThreatFox + URLhaus, sent as the Auth-Key header)
    abuseipdb_api_key: str | None = None
    otx_api_key: str | None = None
    abuse_ch_api_key: str | None = None

    # NVD (NIST) CVE-grounding API key (enrichment.nvd). Free, requested at
    # https://nvd.nist.gov/developers/request-an-api-key. Optional — keyless
    # works but NIST throttles anonymous callers HARD (~5 req/30s, shared
    # across every tenant on a cloud egress IP → 403/429 storms that abort the
    # second-pass grounding and leave real CVEs like CVE-2017-0144 stuck at
    # "unverified"). With a key the budget is ~50 req/30s and per-key, which
    # removes both the false "unverified" and the throttle-induced latency.
    # Stored in 1Password as NVD_API_KEY; injected via `fly secrets set`.
    nvd_api_key: str | None = None


settings = Settings()


def assert_safe_for_production(s: Settings = settings) -> None:
    """Fail-fast checks that ONLY run when ``ENVIRONMENT=production``.

    Called from ``main.py`` at app construction. Raises ``RuntimeError``
    on misconfiguration so the container exits at startup with a clear
    message rather than silently serving with insecure defaults.

    Why a function and not a Pydantic ``@model_validator``: tests
    construct ``Settings`` with arbitrary monkeypatched values and
    shouldn't have to satisfy production-mode invariants. Keeping the
    check explicit means tests instantiate Settings cheaply, while
    production deploys still get the strict gate.

    Triggered checks (production only):

    * ``ALERTS_INGEST_TOKEN`` MUST be set. Otherwise ``/v1/alerts/ingest``
      and ``/v1/reports`` and ``/metrics`` and ``/v1/analyze`` accept all
      requests with a one-time WARNING — fine for testbed, catastrophic
      on Fly.io.
    * ``OPENSEARCH_PASSWORD`` MUST NOT equal any known testbed sentinel
      (``"SecretPassword"`` legacy, ``"admin"`` current) — cross-env cred reuse.
    * If ``OPENSEARCH_URL`` is set, ``OPENSEARCH_PASSWORD`` MUST be set
      (otherwise we'd silently auth with empty cred).
    """
    if s.environment != "production":
        if s.environment not in ("development", "test", "staging"):
            logger.warning(
                "ENVIRONMENT=%r is not one of {development, test, staging, "
                "production}. Continuing in non-strict (development-equivalent) "
                "mode. If this is a production deploy, set ENVIRONMENT=production "
                "to enable startup safety checks.",
                s.environment,
            )
        return

    problems: list[str] = []

    if not s.alerts_ingest_token:
        problems.append(
            "ALERTS_INGEST_TOKEN must be set in production — without it, "
            "/v1/alerts/ingest, /v1/reports, /metrics, and /v1/analyze "
            "accept all requests."
        )

    if s.opensearch_password in _TESTBED_OPENSEARCH_PASSWORDS:
        problems.append(
            f"OPENSEARCH_PASSWORD is a testbed default "
            f"({s.opensearch_password!r}). Set a real value via Fly.io "
            "secrets — credential reuse with the testbed is forbidden in "
            "production."
        )

    if s.opensearch_url and not s.opensearch_password:
        problems.append(
            "OPENSEARCH_URL is set but OPENSEARCH_PASSWORD is empty. "
            "Either set both (production correlation against the indexer) "
            "or unset OPENSEARCH_URL (skip correlation)."
        )

    # TLS verify gate: a remote OpenSearch URL with verify_tls=False silently
    # accepts any cert → MITM intercepts credentials AND alert content. Local
    # testbed targets (loopback, Fly internal mesh) keep the testbed-friendly
    # default. Sanity audit 2026-05-10 finding H3.
    _local_hosts = ("localhost", "127.0.0.1", ".internal", ".flycast")
    if (
        s.opensearch_url
        and not s.opensearch_verify_tls
        and not any(h in s.opensearch_url for h in _local_hosts)
    ):
        problems.append(
            "OPENSEARCH_VERIFY_TLS must be true in production when "
            f"OPENSEARCH_URL is non-local ({s.opensearch_url!r}). "
            "Otherwise we accept any TLS cert and credentials + alert "
            "content can be MITM-intercepted."
        )

    # Clerk dual-auth requires BOTH the JWKS URL (to fetch the public keys
    # we verify against) and the issuer (so a forged JWT with a different
    # `iss` doesn't pass even if signed by a key whose JWK happens to be
    # cached). Without either, /v1/analyze + /v1/me would silently fall
    # back to the legacy service-token-only path, locking real users out.
    if (s.clerk_jwks_url and not s.clerk_issuer) or (s.clerk_issuer and not s.clerk_jwks_url):
        problems.append(
            f"CLERK_JWKS_URL and CLERK_ISSUER must both be set in production "
            f"(received jwks_url={s.clerk_jwks_url!r}, issuer={s.clerk_issuer!r}). "
            f"Verification needs both: the JWKS URL to fetch the public keys, "
            f"the issuer to bind the JWT to *our* Clerk frontend instance."
        )
    elif not s.clerk_jwks_url and not s.clerk_issuer:
        problems.append(
            "CLERK_JWKS_URL and CLERK_ISSUER must be set in production — "
            "without them, /v1/analyze and /v1/me cannot verify Clerk-issued "
            "Bearer JWTs and the dual-auth dependency falls back to "
            "service-token-only, locking real users out of the UI."
        )

    if problems:
        raise RuntimeError(
            "Refusing to start in production with insecure config:\n  - "
            + "\n  - ".join(problems)
            + "\nSee docs/security/2026-05-06-pentest-audit.md finding H2."
        )
