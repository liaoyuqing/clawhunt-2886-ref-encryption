"""Shared pytest fixtures.

Tests run against a real database. Point TEST_DATABASE_URL (or DATABASE_URL) at
PostgreSQL 16 and the full suite runs; with neither set a throwaway SQLite file
is used, so a bare `pytest` still runs the portable tests and skips the few
cases that need PostgreSQL semantics. All keys are generated at runtime, so no
key literal lives in the repo.
"""
from __future__ import annotations

import base64
import os
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.models import Base  # noqa: E402


def _b64key() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


@pytest.fixture()
def db_url(tmp_path):
    explicit = _resolve_db_url()
    if explicit:
        yield explicit
        return
    yield "sqlite+pysqlite:///" + str(tmp_path / "test.sqlite3")


def _resolve_db_url() -> str | None:
    """TEST_DATABASE_URL wins; DATABASE_URL is the fallback; None means SQLite."""
    return os.environ.get("TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")


def pytest_collection_modifyitems(config, items):
    """Skip PostgreSQL-only cases when the suite is running on SQLite."""
    url = _resolve_db_url() or ""
    if url.startswith("postgresql"):
        return
    skip_pg = pytest.mark.skip(
        reason="needs PostgreSQL 16 (UUID binding / native SQL semantics); set TEST_DATABASE_URL to run it"
    )
    for item in items:
        if item.get_closest_marker("pg_only"):
            item.add_marker(skip_pg)


@pytest.fixture()
def engine(db_url):
    eng = create_engine(db_url, future=True, pool_pre_ping=True)
    Base.metadata.create_all(eng)
    yield eng
    Base.metadata.drop_all(eng)
    eng.dispose()


@pytest.fixture()
def session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


@pytest.fixture()
def settings():
    return Settings(
        master_keys={1: os.urandom(32), 2: os.urandom(32)},
        active_key_version=1,
        phone_hmac_key=os.urandom(32),
    )


@pytest.fixture()
def settings_v2(settings):
    return Settings(
        master_keys=dict(settings.master_keys),
        active_key_version=2,
        phone_hmac_key=settings.phone_hmac_key,
    )


@pytest.fixture()
def settings_v2_only(settings):
    """Only the new KEK is configured: proves a token really is sealed by v2."""
    return Settings(
        master_keys={2: settings.master_keys[2]},
        active_key_version=2,
        phone_hmac_key=settings.phone_hmac_key,
    )


@pytest.fixture()
def settings_v1_only(settings):
    """Only the old KEK is configured: it must not be able to open rotated rows."""
    return Settings(
        master_keys={1: settings.master_keys[1]},
        active_key_version=1,
        phone_hmac_key=settings.phone_hmac_key,
    )


@pytest.fixture()
def ids():
    return {"org_id": uuid.uuid4(), "site_id": uuid.uuid4(), "user_id": uuid.uuid4()}
