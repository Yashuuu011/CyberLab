"""Application configuration loaded from environment variables (.env)."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Typed CyberLab runtime settings with safe, low-RAM defaults."""

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Core App
    app_name: str = "CyberLab"
    app_version: str = "0.3.0"
    app_env: str = "development"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 8000

    # Security / JWT Auth
    jwt_secret_key: str = "insecure-dev-override-required-in-env"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False

    # Bootstrap Admin (used only once when users table is empty)
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = "CHANGE_ME_STRONG_PASSWORD_12!"

    # Database (SQLite WAL default; PostgreSQL opt-in via DATABASE_URL)
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'db' / 'cyberlab.sqlite3').as_posix()}"
    db_pool_size: int = 5
    db_max_overflow: int = 5
    db_pool_recycle_seconds: int = 1800
    db_connect_timeout_seconds: int = 5
    db_echo: bool = False

    # CORS (comma-separated string in .env)
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Rate Limiting (lightweight in-memory sliding window — zero Redis RAM)
    rate_limit_enabled: bool = True
    rate_limit_default_requests: int = 120
    rate_limit_auth_requests: int = 15
    rate_limit_window_seconds: int = 60

    # Storage paths
    data_dir: Path = Field(default=PROJECT_ROOT / "data")
    rules_dir: Path = Field(default=PROJECT_ROOT / "rules")

    # Resource caps (8 GB RAM target)
    max_workers: int = 2
    max_sample_size_mb: int = 25
    max_pcap_size_mb: int = 50
    max_apk_size_mb: int = 50
    netwatch_buffer_size: int = 2000

    # Ethical & Safety Controls
    strict_scope_enforcement: bool = True
    enable_simulated_data_endpoint: bool = True
    outbound_http_timeout_seconds: int = 8
    max_redirect_hops: int = 5

    # Optional External Tool Overrides
    nmap_path: str = ""
    tshark_path: str = ""
    adb_path: str = ""
    jadx_path: str = ""
    wsl_distro: str = "kali-linux"
    mobsf_url: str = "http://127.0.0.1:8001"

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins cleanly (strip trailing slashes)."""
        return [
            origin.strip().rstrip("/")
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def database_engine(self) -> str:
        if self.database_url.startswith("sqlite"):
            return "sqlite"
        if self.database_url.startswith("postgresql"):
            return "postgresql"
        return self.database_url.split(":", 1)[0]

    def ensure_directories(self) -> None:
        """Ensure runtime subdirectories exist."""
        for name in ("db", "vault", "evidence", "pcaps", "reports", "logs"):
            (self.data_dir / name).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    settings = Settings()
    settings.ensure_directories()
    return settings
