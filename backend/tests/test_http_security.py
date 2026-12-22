"""CORS, security headers, docs exposure and error responses (no stack traces)."""

import pytest

from settings import Settings
from tests.conftest import auth_header, make_client

ALLOWED = "http://localhost:3000"
EVIL = "https://evil.example"


def _preflight(client, origin: str):
    return client.options(
        "/api/auth/login",
        headers={"Origin": origin, "Access-Control-Request-Method": "POST",
                 "Access-Control-Request-Headers": "content-type"},
    )


def test_cors_allows_the_configured_origin(client):
    response = _preflight(client, ALLOWED)
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == ALLOWED
    assert "access-control-allow-credentials" not in response.headers


def test_cors_rejects_other_origins(client):
    response = _preflight(client, EVIL)
    assert "access-control-allow-origin" not in response.headers
    simple = client.get("/health", headers={"Origin": EVIL})
    assert "access-control-allow-origin" not in simple.headers


def test_cors_is_closed_by_default_in_production():
    with make_client(Settings.from_env({"APP_ENV": "production"})) as client:
        assert "access-control-allow-origin" not in _preflight(client, ALLOWED).headers


def test_cors_origins_come_from_the_environment():
    settings = Settings.from_env({"APP_ENV": "production", "CORS_ORIGINS": "https://focus.example/ , https://b.example"})
    assert settings.cors_origins == ("https://focus.example", "https://b.example")
    with make_client(settings) as client:
        assert _preflight(client, "https://focus.example").headers["access-control-allow-origin"] == "https://focus.example"


@pytest.mark.parametrize("value", ["*", "https://ok.example,*", "focus.example"])
def test_wildcard_or_invalid_cors_origin_is_refused(value):
    with pytest.raises(ValueError):
        Settings.from_env({"CORS_ORIGINS": value})


@pytest.mark.parametrize("path", ["/health", "/api/content", "/api/does-not-exist"])
def test_security_headers_on_every_response(client, path):
    headers = client.get(path).headers
    assert headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert headers["strict-transport-security"].startswith("max-age=31536000")
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"


def test_api_responses_are_not_cached(client, token):
    assert client.get("/api/content", headers=auth_header(token)).headers["cache-control"] == "no-store"


def test_docs_are_available_in_development_without_csp(client):
    response = client.get("/docs")
    assert response.status_code == 200
    assert "content-security-policy" not in response.headers


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_are_disabled_in_production(path):
    with make_client(Settings.from_env({"APP_ENV": "production"})) as client:
        assert client.get(path).status_code == 404
        assert client.get("/health").status_code == 200


def test_unexpected_errors_do_not_leak_details():
    client = make_client(raise_server_exceptions=False)

    @client.app.get("/api/boom")
    async def boom():
        raise RuntimeError("secret connection string mongodb://user:pass@db")

    response = client.get("/api/boom")
    assert response.status_code == 500
    assert response.json() == {"message": "Internal server error"}
    assert "mongodb" not in response.text
    assert "Traceback" not in response.text


def test_http_error_headers_are_kept(client):
    # e.g. WWW-Authenticate on 401 and Retry-After on 429 must reach the client.
    assert client.get("/api/content").headers["www-authenticate"] == "Bearer"
