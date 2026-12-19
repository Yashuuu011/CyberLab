"""SQLAlchemy 2.0 database engine, session lifecycle, and health diagnostics.

Supports both PostgreSQL (via psycopg v3) and SQLite (WAL mode for low-RAM dev).
Never logs or exposes database credentials.
"""

import logging
import time
from collections.abc import Generator
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

logger = logging.getLogger("cyberlab.database")


class Base(DeclarativeBase):
    """Shared declarative base for all CyberLab ORM models."""


def sanitize_database_url(raw_url: str) -> str:
    """Mask password credentials in a database URL before logging or reporting."""
    if not raw_url or raw_url.startswith("sqlite"):
        return raw_url
    try:
        parts = urlsplit(raw_url)
        if parts.password:
            user = parts.username or ""
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port else ""
            netloc = f"{user}:***@{host}{port}"
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        return "<masked-database-url>"
    return raw_url


def build_engine(
    database_url: str,
    *,
    pool_size: int = 5,
    max_overflow: int = 5,
    pool_recycle: int = 1800,
    connect_timeout: int = 5,
    echo: bool = False,
) -> Engine:
    """Construct a resilient, low-footprint SQLAlchemy 2.0 engine."""
    is_sqlite = database_url.startswith("sqlite")
    kwargs: dict[str, Any] = {
        "future": True,
        "echo": echo,
    }

    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": connect_timeout}
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_size"] = pool_size
        kwargs["max_overflow"] = max_overflow
        kwargs["pool_recycle"] = pool_recycle
        if database_url.startswith("postgresql"):
            kwargs["connect_args"] = {"connect_timeout": connect_timeout}

    eng = create_engine(database_url, **kwargs)

    if is_sqlite:

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute(f"PRAGMA busy_timeout={int(connect_timeout * 1000)};")
            cursor.close()

    logger.info("Database engine configured for %s", sanitize_database_url(database_url))
    return eng


_settings = get_settings()
engine = build_engine(
    _settings.database_url,
    pool_size=_settings.db_pool_size,
    max_overflow=_settings.db_max_overflow,
    pool_recycle=_settings.db_pool_recycle_seconds,
    connect_timeout=_settings.db_connect_timeout_seconds,
    echo=_settings.db_echo,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session.

    Guarantees rollback on unhandled SQLAlchemy errors and always closes the session.
    """
    db = SessionLocal()
    try:
        yield db
    except SQLAlchemyError:
        db.rollback()
        raise
    finally:
        db.close()


def check_database_connection(db: Session) -> dict[str, Any]:
    """Execute a lightweight connectivity probe without leaking credentials."""
    started = time.perf_counter()
    dialect = db.bind.dialect.name if db.bind is not None else _settings.database_engine
    try:
        db.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "status": "connected",
            "engine": dialect,
            "latency_ms": latency_ms,
            "target": sanitize_database_url(_settings.database_url)
            if dialect != "sqlite"
            else "sqlite-local-wal",
        }
    except SQLAlchemyError as exc:
        logger.error("Database health check failed (%s): %s", dialect, exc.__class__.__name__)
        return {
            "status": "disconnected",
            "engine": dialect,
            "latency_ms": None,
            "error_type": exc.__class__.__name__,
            "message": "Database connectivity check failed. Verify service status and credentials.",
        }
