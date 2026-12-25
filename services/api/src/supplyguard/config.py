from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All runtime configuration. Values come from environment variables (SG_ prefix)."""

    model_config = SettingsConfigDict(env_prefix="SG_", env_file=".env", extra="ignore")

    environment: str = "development"  # "production" refuses unsafe settings, see below
    log_level: str = "INFO"

    database_url: str = "postgresql+psycopg://supplyguard:supplyguard@localhost:5432/supplyguard"
    redis_url: str = "redis://localhost:6379/0"

    # Browser origins allowed to make state-changing, cookie-authenticated requests.
    allowed_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    session_cookie_name: str = "sg_session"
    session_ttl_hours: int = 24 * 7
    session_cookie_secure: bool = False  # True whenever served over HTTPS
    # Only enable when the API is reachable exclusively through a proxy we control
    # (the Next.js server), so X-Forwarded-For cannot be spoofed by clients.
    trust_proxy_headers: bool = False

    # Whether anybody who can open the site may create an account.
    allow_registration: bool = True

    storage_root: Path = Path("/data/storage")
    workspace_root: Path = Path("/data/workspaces")
    scanjobs_root: Path = Path("/data/scanjobs")

    # Ingestion limits (bytes unless noted).
    max_upload_bytes: int = 200 * 1024 * 1024
    max_image_bytes: int = 1024 * 1024 * 1024  # an exported container image
    max_extracted_bytes: int = 1024 * 1024 * 1024
    max_file_bytes: int = 100 * 1024 * 1024
    max_archive_entries: int = 50_000
    max_compression_ratio: int = 200
    max_path_depth: int = 64

    # GitHub. A token is optional; it raises the API rate limit for public imports.
    github_token: str | None = None
    github_api_base: str = "https://api.github.com"
    github_max_repo_kb: int = 500 * 1024

    scan_time_limit_seconds: int = 900
    # Longest wait for one scanner tool, including time queued behind another scan. Must
    # exceed SCANNER_TOOL_TIMEOUT_SECONDS in the scanner container.
    scanner_wait_seconds: int = 300

    # Vulnerability intelligence. Only package names and versions are sent to OSV.dev.
    osv_api_url: str = "https://api.osv.dev"
    osv_timeout_seconds: float = 30.0
    osv_cache_ttl_seconds: int = 6 * 3600
    # Lockfiles larger than this are reported and skipped rather than parsed.
    max_lockfile_bytes: int = 50 * 1024 * 1024

    # AI analyst. Off until a provider is chosen; see .env.example.
    llm_provider: str = ""  # "" (off) | groq | openai_compatible
    llm_api_key: SecretStr | None = None
    llm_model: str | None = None
    llm_base_url: str | None = None
    llm_timeout_seconds: float = 60.0
    # Size of the scan facts sent with a question. About 4 characters are one token.
    llm_evidence_chars: int = 12_000

    # Rate limits: (requests, window seconds)
    rate_login: tuple[int, int] = (10, 300)
    rate_register: tuple[int, int] = (5, 3600)
    rate_scan_create: tuple[int, int] = (30, 3600)
    rate_webhook: tuple[int, int] = (60, 3600)
    rate_analyst: tuple[int, int] = (40, 3600)
    rate_simulation: tuple[int, int] = (60, 3600)
    rate_registry_lookup: tuple[int, int] = (300, 3600)

    @model_validator(mode="after")
    def _safe_in_production(self) -> "Settings":
        if self.environment != "production":
            return self
        problems = []
        if not self.session_cookie_secure:
            problems.append("SG_SESSION_COOKIE_SECURE must be true (serve the site over HTTPS)")
        if "supplyguard:supplyguard@" in self.database_url:
            problems.append("POSTGRES_PASSWORD must not be the default")
        if not self.allowed_origins or not all(
            o.startswith("https://") for o in self.allowed_origins
        ):
            problems.append("SG_ALLOWED_ORIGINS must list the https:// address of the site")
        if problems:
            raise ValueError("unsafe production settings: " + "; ".join(problems))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
