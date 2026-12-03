"""SQLAlchemy 2.x engine management, FastAPI session dependency, and health checking."""

from contextlib import contextmanager
import logging
from threading import Lock
from typing import Any, Dict, Generator, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.exceptions import GCPInventoryError

logger = logging.getLogger(__name__)

_ENGINE_LOCK = Lock()
_CACHED_URL: Optional[str] = None
_CACHED_ECHO: Optional[bool] = None
_ENGINE: Optional[Engine] = None
_SESSION_FACTORY: Optional[sessionmaker[Session]] = None


def mask_database_url(database_url: str) -> str:
    """Return a log-safe PostgreSQL URL with password stripped."""
    if not database_url:
        return ""
    try:
        parts = urlsplit(database_url)
        if parts.password is None:
            return database_url
        user = parts.username or ""
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        netloc = f"{user}:***@{host}{port}" if user else f"{host}{port}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        return "<invalid-database-url>"


def is_database_configured(settings: Settings) -> bool:
    """Return True when DATABASE_URL is configured."""
    return bool(settings.database_url and settings.database_url.strip())


def reset_database_engine() -> None:
    """Dispose the cached SQLAlchemy engine and session factory (for restarts/tests)."""
    global _CACHED_URL, _CACHED_ECHO, _ENGINE, _SESSION_FACTORY
    with _ENGINE_LOCK:
        if _ENGINE is not None:
            _ENGINE.dispose()
        _ENGINE = None
        _SESSION_FACTORY = None
        _CACHED_URL = None
        _CACHED_ECHO = None


def get_engine_and_sessionmaker(
    settings: Settings,
) -> Tuple[Engine, sessionmaker[Session]]:
    """Return a cached SQLAlchemy Engine and sessionmaker for the configured DATABASE_URL."""
    url = settings.database_url.strip()
    if not url:
        raise GCPInventoryError(
            status_code=503,
            error_code="database_not_configured",
            detail="DATABASE_URL is not configured in backend environment settings.",
        )

    global _CACHED_URL, _CACHED_ECHO, _ENGINE, _SESSION_FACTORY
    with _ENGINE_LOCK:
        if (
            _ENGINE is None
            or _SESSION_FACTORY is None
            or _CACHED_URL != url
            or _CACHED_ECHO != settings.db_echo
        ):
            if _ENGINE is not None:
                _ENGINE.dispose()
            _ENGINE = create_engine(
                url,
                echo=settings.db_echo,
                pool_pre_ping=True,
                future=True,
            )
            _SESSION_FACTORY = sessionmaker(
                bind=_ENGINE,
                autoflush=False,
                autocommit=False,
                expire_on_commit=False,
                class_=Session,
            )
            _CACHED_URL = url
            _CACHED_ECHO = settings.db_echo
            logger.info(
                "Initialized SQLAlchemy engine for %s.",
                mask_database_url(url),
            )
        return _ENGINE, _SESSION_FACTORY


@contextmanager
def database_session(settings: Settings) -> Generator[Session, None, None]:
    """Provide a transactional SQLAlchemy session that rolls back on error and always closes."""
    _, factory = get_engine_and_sessionmaker(settings)
    session = factory()
    try:
        yield session
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "PostgreSQL transaction failed for %s: %s",
            mask_database_url(settings.database_url),
            type(exc).__name__,
        )
        raise GCPInventoryError(
            status_code=503,
            error_code="database_error",
            detail=f"PostgreSQL database operation failed ({type(exc).__name__}).",
        ) from exc
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session for the current request."""
    settings = get_settings()
    with database_session(settings) as session:
        yield session


def check_database_health(settings: Settings) -> Dict[str, Any]:
    """Execute SELECT 1 against PostgreSQL without exposing credentials."""
    if not is_database_configured(settings):
        return {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "detail": "DATABASE_URL is not configured.",
        }

    try:
        engine, _ = get_engine_and_sessionmaker(settings)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "configured": True,
            "connected": True,
            "status": "connected",
            "detail": f"Connected to {mask_database_url(settings.database_url)}.",
        }
    except SQLAlchemyError as exc:
        logger.warning(
            "PostgreSQL health check failed for %s: %s",
            mask_database_url(settings.database_url),
            type(exc).__name__,
        )
        return {
            "configured": True,
            "connected": False,
            "status": "error",
            "detail": f"PostgreSQL connection failed ({type(exc).__name__}).",
        }
