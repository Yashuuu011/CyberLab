"""Pytest fixtures using an isolated temporary SQLite database per session."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import models  # noqa: F401
from app.core.models import User
from app.core.rate_limiter import rate_limiter
from app.core.security import hash_password
from app.core.seed import seed_database
from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def test_db_session():
    """Fresh isolated in-memory SQLite session for each test."""
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(test_engine, "connect")
    def _enable_sqlite_fks(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()

    Base.metadata.create_all(bind=test_engine)
    TestingSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = TestingSession()
    seed_database(session, include_demo_data=True)
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture()
def client(test_db_session):
    """FastAPI TestClient wired to the isolated test DB with clean rate limiter."""
    rate_limiter.reset()

    def _override_get_db():
        try:
            yield test_db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()
    rate_limiter.reset()


@pytest.fixture()
def user_factory(test_db_session):
    """Helper to create users with specific roles directly in the test DB."""

    def _create(username: str, password: str, role: str) -> User:
        user = User(
            username=username,
            email=f"{username}@cyberlab.test",
            hashed_password=hash_password(password),
            role=role,
            is_active=True,
        )
        test_db_session.add(user)
        test_db_session.commit()
        test_db_session.refresh(user)
        return user

    return _create

