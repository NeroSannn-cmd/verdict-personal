from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

# Load .env into os.environ *with override* before Settings is constructed.
# Without override, a pre-existing empty process env var (common on Windows where
# global env is pre-populated) shadows the .env value.
load_dotenv(override=True)


class Settings(BaseSettings):
    """Everything is optional: the app works with no .env at all."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Browser origins allowed to call the API, and the Host names it answers to.
    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "::1"]

    # Model verdict and report. Without a key the analysis is static only.
    anthropic_api_key: str | None = None
    report_model: str = "claude-sonnet-4-5"

    # Read-only tool loop between triage and report. Off by default: it adds
    # model round-trips.
    analyze_agentic_tools_enabled: bool = False

    # Third-party IOC reputation lookups (AbuseIPDB, OTX, abuse.ch). Off by
    # default: it sends values extracted from the sample to those services. A
    # source with no key is skipped.
    analyze_reputation_enabled: bool = False
    abuseipdb_api_key: str | None = None
    otx_api_key: str | None = None
    abuse_ch_api_key: str | None = None

    # Optional NVD key for CVE grounding; keyless works but is throttled.
    nvd_api_key: str | None = None


settings = Settings()
