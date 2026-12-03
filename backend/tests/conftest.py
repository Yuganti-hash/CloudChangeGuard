"""Pytest configuration ensuring unit tests never touch the production PostgreSQL DB."""

import os
from typing import Iterator

import pytest

from app.core.config import get_settings
from app.db.session import reset_database_engine

# Read .env once to capture TEST_DATABASE_URL, then blank DATABASE_URL in process env
# so existing mocked unit tests never accidentally write to the production database.
_INITIAL_SETTINGS = get_settings()
TEST_DB_URL = (
    os.environ.get("TEST_DATABASE_URL", "").strip()
    or _INITIAL_SETTINGS.test_database_url.strip()
)
os.environ["DATABASE_URL"] = ""
os.environ["PUBSUB_ENABLED"] = "false"
get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _isolate_unit_tests_from_prod_db(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep production DATABASE_URL and background Pub/Sub disabled during automated tests."""
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("PUBSUB_ENABLED", "false")
    get_settings.cache_clear()
    yield
    reset_database_engine()
    get_settings.cache_clear()
