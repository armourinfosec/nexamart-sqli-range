"""Runtime configuration, read once from environment variables.

Every value has a safe local default so the preview mode (``python app.py``) works without Docker.
Inside Docker Compose the values come from ``docker-compose.yml``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    # "docker" (all engines in containers) or "preview" (SQLite only, single process)
    mode: str = field(default_factory=lambda: _env("NEXAMART_MODE", "preview"))
    data_dir: Path = field(default_factory=lambda: Path(_env("NEXAMART_DATA_DIR", str(APP_ROOT / "var"))))

    # Training state store. sqlite:///path or mysql://user:pass@host:port/db
    state_dsn: str = field(default_factory=lambda: _env("STATE_DSN", ""))

    # Engines (academy uses the admin accounts to provision; the shop only gets per-lab accounts)
    mysql_host: str = field(default_factory=lambda: _env("MYSQL_HOST", ""))
    mysql_port: int = field(default_factory=lambda: _int("MYSQL_PORT", 3306))
    mysql_admin_user: str = field(default_factory=lambda: _env("MYSQL_ADMIN_USER", "root"))
    mysql_admin_password: str = field(default_factory=lambda: _env("MYSQL_ADMIN_PASSWORD", ""))
    # The live (non-lab) store database and its least-privilege account
    live_dsn: str = field(default_factory=lambda: _env("LIVE_STORE_DSN", ""))

    pg_host: str = field(default_factory=lambda: _env("PG_HOST", ""))
    pg_port: int = field(default_factory=lambda: _int("PG_PORT", 5432))
    pg_admin_user: str = field(default_factory=lambda: _env("PG_ADMIN_USER", "postgres"))
    pg_admin_password: str = field(default_factory=lambda: _env("PG_ADMIN_PASSWORD", ""))

    mssql_host: str = field(default_factory=lambda: _env("MSSQL_HOST", ""))
    mssql_port: int = field(default_factory=lambda: _int("MSSQL_PORT", 1433))
    mssql_admin_user: str = field(default_factory=lambda: _env("MSSQL_ADMIN_USER", "sa"))
    mssql_admin_password: str = field(default_factory=lambda: _env("MSSQL_ADMIN_PASSWORD", ""))

    # Address the gateway publishes the shop and the academy on (127.0.0.1 unless `./nexamart up <address>`)
    bind_address: str = field(default_factory=lambda: _env("BIND_ADDRESS", "127.0.0.1"))

    # Public URLs as seen from the learner's browser
    storefront_url: str = field(default_factory=lambda: _env("STOREFRONT_PUBLIC_URL", "http://127.0.0.1:8380"))
    academy_url: str = field(default_factory=lambda: _env("ACADEMY_PUBLIC_URL", "http://127.0.0.1:8390"))

    # Local out-of-band collaborator
    oast_api_url: str = field(default_factory=lambda: _env("OAST_API_URL", ""))
    oast_domain: str = field(default_factory=lambda: _env("OAST_DOMAIN", "oast.nexamart.internal"))

    # Prefix for template / lab database names (lets the test-suite run beside a live academy)
    lab_prefix: str = field(default_factory=lambda: _env("LAB_DB_PREFIX", ""))

    # Safety bounds for injected statements
    time_threshold_s: float = field(default_factory=lambda: _float("LAB_TIME_THRESHOLD_SECONDS", 5.0))
    max_query_s: float = field(default_factory=lambda: _float("LAB_MAX_QUERY_SECONDS", 12.0))
    max_concurrent_queries: int = field(default_factory=lambda: _int("LAB_MAX_CONCURRENT_QUERIES", 4))
    export_job_delay_s: float = field(default_factory=lambda: _float("LAB_EXPORT_JOB_DELAY_SECONDS", 1.5))

    def __post_init__(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.state_dsn:
            self.state_dsn = f"sqlite:///{self.data_dir / 'academy-state.db'}"
        if not self.live_dsn:
            self.live_dsn = f"sqlite:///{self.data_dir / 'live-store.db'}"

    @property
    def docker(self) -> bool:
        return self.mode == "docker"


_settings: Settings | None = None


def settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reload_settings() -> Settings:
    global _settings
    _settings = Settings()
    return _settings
