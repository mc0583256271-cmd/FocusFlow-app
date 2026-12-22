"""Test setup: an in-memory MongoDB (mongomock-motor) and a fresh app for every test.

No real database or network is needed. The fake database is installed before any app module is
imported, because the models bind `database.db` at import time.
"""

import asyncio
import os

os.environ["JWT_SECRET_KEY"] = "test-only-secret-key-with-at-least-32-characters"
os.environ.pop("APP_ENV", None)
os.environ.pop("CORS_ORIGINS", None)
os.environ.pop("FORWARDED_CLIENT_IP_POSITION", None)

import database  # noqa: E402
from mongomock_motor import AsyncMongoMockClient  # noqa: E402

database.client = AsyncMongoMockClient()
database.db = database.client.focusflow_db

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from main import create_app  # noqa: E402
from rate_limit import limiter  # noqa: E402
from settings import Settings  # noqa: E402

PASSWORD = "Password123"


async def _drop_all() -> None:
    for name in await database.db.list_collection_names():
        await database.db.drop_collection(name)


@pytest.fixture(autouse=True)
def clean_state():
    asyncio.run(_drop_all())
    limiter.reset()
    yield
    limiter.reset()


def make_client(settings: Settings | None = None, **kwargs) -> TestClient:
    app = create_app(settings or Settings.from_env({}))
    return TestClient(app, **kwargs)


@pytest.fixture
def client():
    with make_client() as test_client:
        yield test_client


def register(client: TestClient, email: str = "user@example.com", password: str = PASSWORD):
    return client.post(
        "/api/auth/register",
        json={"email": email, "password": password, "display_name": "User"},
    )


def login(client: TestClient, email: str = "user@example.com", password: str = PASSWORD, **kwargs):
    return client.post("/api/auth/login", json={"email": email, "password": password}, **kwargs)


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def token(client: TestClient) -> str:
    assert register(client).status_code == 201
    response = login(client)
    assert response.status_code == 200
    return response.json()["access_token"]
