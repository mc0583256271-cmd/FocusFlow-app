"""Input validation: NoSQL operator injection, ownership checks and the JWT secret rules."""

import pytest

import security
from tests.conftest import PASSWORD, auth_header, login, register

OPERATOR = {"$ne": ""}


@pytest.mark.parametrize(
    "payload",
    [
        {"email": OPERATOR, "password": OPERATOR},
        {"email": "user@example.com", "password": OPERATOR},
        {"email": {"$regex": ".*"}, "password": PASSWORD},
        {"email": ["user@example.com"], "password": PASSWORD},
    ],
)
def test_login_rejects_query_operators(client, payload):
    register(client)
    response = client.post("/api/auth/login", json=payload)
    assert response.status_code == 422
    assert "access_token" not in response.text


def test_register_rejects_query_operators(client):
    response = client.post(
        "/api/auth/register",
        json={"email": {"$gt": ""}, "password": PASSWORD, "display_name": "x"},
    )
    assert response.status_code == 422


def test_session_rejects_operator_as_content_id(client, token):
    response = client.post("/api/sessions", headers=auth_header(token), json={"content_id": {"$ne": None}})
    assert response.status_code == 422


@pytest.mark.parametrize("path_id", ["$ne", "{\"$ne\":1}", "not-an-id", "0" * 23])
def test_operator_like_path_ids_are_not_found(client, token, path_id):
    assert client.get(f"/api/content/{path_id}", headers=auth_header(token)).status_code == 404
    assert client.get(f"/api/sessions/{path_id}", headers=auth_header(token)).status_code == 404


def test_users_cannot_access_each_others_content(client, token):
    created = client.post(
        "/api/content", headers=auth_header(token), json={"type": "text", "title": "Mine", "source": "secret notes"}
    )
    content_id = created.json()["id"]
    register(client, email="other@example.com")
    other = auth_header(login(client, email="other@example.com").json()["access_token"])
    assert client.get(f"/api/content/{content_id}", headers=other).status_code == 404
    assert client.delete(f"/api/content/{content_id}", headers=other).status_code == 404
    assert client.post("/api/sessions", headers=other, json={"content_id": content_id}).status_code == 404
    assert client.get("/api/content", headers=other).json() == []


@pytest.mark.parametrize("url", ["javascript:alert(1)", "data:text/html,<script>", "ftp://x.example/a"])
def test_links_must_be_http(client, token, url):
    response = client.post("/api/content", headers=auth_header(token), json={"type": "link", "title": "t", "source": url})
    assert response.status_code == 422


def test_oversized_text_is_rejected(client, token):
    response = client.post(
        "/api/content", headers=auth_header(token), json={"type": "text", "title": "t", "source": "a" * 50_001}
    )
    assert response.status_code == 422


# ---------- JWT secret ----------


def test_production_requires_a_jwt_secret():
    with pytest.raises(RuntimeError, match="required"):
        security.load_jwt_secret({}, production=True)


def test_production_rejects_a_short_jwt_secret():
    with pytest.raises(RuntimeError, match="at least 32"):
        security.load_jwt_secret({"JWT_SECRET_KEY": "too-short"}, production=True)


def test_production_accepts_a_strong_jwt_secret():
    secret = "x" * 32
    assert security.load_jwt_secret({"JWT_SECRET_KEY": secret}, production=True) == secret


def test_development_without_secret_uses_a_random_one():
    first = security.load_jwt_secret({}, production=False)
    second = security.load_jwt_secret({}, production=False)
    assert first != second
    assert len(first) >= 32
