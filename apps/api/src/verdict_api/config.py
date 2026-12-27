import re
from pathlib import Path

from dotenv import load_dotenv
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# The one .env that is read: the repo root's. A search through parent folders
# would let a file outside the repo set keys, and so switch on paid calls.
_ENV_FILE = Path(__file__).resolve().parents[4] / ".env"


def load_env(path: Path = _ENV_FILE) -> None:
    """Load ``path`` over the process environment: an empty variable set
    system-wide (common on Windows) would otherwise shadow the file."""
    load_dotenv(path, override=True)


load_env()

# apps/api/data/, which git ignores.
_DEFAULT_REPORT_DB = str(Path(__file__).resolve().parents[2] / "data" / "reports.sqlite3")


class Settings(BaseSettings):
    """Everything is optional: the app works with no .env at all."""

    model_config = SettingsConfigDict(env_file=_ENV_FILE, extra="ignore")

    # Origins a browser request may carry (the web app forwards the page's own),
    # and the Host names the API answers to. Both are exact matches.
    allowed_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]

    # Where the web app is; generated rules link to the report there.
    verdict_web_url: str = "http://127.0.0.1:3000"

    # SQLite file holding finished reports. A relative path is taken from the
    # directory the API is started in.
    report_db_path: str = _DEFAULT_REPORT_DB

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

    @field_validator("allowed_hosts")
    @classmethod
    def _lower_case_hosts(cls, value: list[str]) -> list[str]:
        return [host.lower() for host in value]

    @field_validator("allowed_origins")
    @classmethod
    def _web_origins_only(cls, value: list[str]) -> list[str]:
        # "null" is what sandboxed frames and local files send: never allow it.
        for origin in value:
            if not origin.startswith(("http://", "https://")):
                raise ValueError("each allowed origin must start with http:// or https://")
        return value

    @field_validator("verdict_web_url")
    @classmethod
    def _local_web_url(cls, value: str) -> str:
        # Written into rule files, so nothing but a local origin.
        match = re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):([0-9]{1,5})", value)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise ValueError("verdict_web_url must be a local http origin with a port")
        return value

    @field_validator("report_db_path")
    @classmethod
    def _usable_db_path(cls, value: str) -> str:
        if not value.strip():
            return _DEFAULT_REPORT_DB
        if value.strip() == ":memory:":
            raise ValueError("report_db_path must be a file, not ':memory:'")
        return value


settings = Settings()
