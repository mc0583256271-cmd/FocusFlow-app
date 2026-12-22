"""JWT: valid, missing, tampered, expired and wrongly-signed tokens; revocation; password hashing."""

import asyncio
import base64
import json
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest

import database
import security
from tests.conftest import PASSWORD, auth_header, login, register


def _encode(payload: dict, key: str = security.JWT_SECRET_KEY, algorithm: str = "HS256") -> str:
    return jwt.encode(payload, key, algorithm=algorithm)


def _claims(user_id: str, **overrides) -> dict:
    now = datetime.now(timezone.utc)
    claims = {"sub": user_id, "iat": now, "exp": now + timedelta(minutes=5), "jti": uuid.uuid4().hex, "tv": 0}
    claims.update(overrides)
    return {key: value for key, value in claims.items() if value is not None}


def _user_id(token: str) -> str:
    return jwt.decode(token, security.JWT_SECRET_KEY, algorithms=["HS256"])["sub"]


def test_valid_token_is_accepted(client, token):
    assert client.get("/api/content", headers=auth_header(token)).status_code == 200


def test_token_is_short_lived_and_pinned_to_hs256(token):
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, security.JWT_SECRET_KEY, algorithms=["HS256"])
    assert header["alg"] == "HS256"
    assert claims["exp"] - claims["iat"] == 3600
    assert {"sub", "iat", "exp", "jti", "tv"} <= claims.keys()


def test_missing_token_is_rejected(client):
    response = client.get("/api/content")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize("value", ["not-a-jwt", "a.b.c", ""])
def test_malformed_token_is_rejected(client, value):
    assert client.get("/api/content", headers=auth_header(value)).status_code in (401, 403)


def test_tampered_signature_is_rejected(client, token):
    head, payload, signature = token.split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    assert client.get("/api/content", headers=auth_header(f"{head}.{payload}.{flipped}")).status_code == 401


def test_tampered_payload_is_rejected(client, token):
    head, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["sub"] = "0" * 24  # try to become another user
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    assert client.get("/api/content", headers=auth_header(f"{head}.{forged}.{signature}")).status_code == 401


def test_expired_token_is_rejected(client, token):
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    expired = _encode(_claims(_user_id(token), iat=past, exp=past + timedelta(hours=1)))
    response = client.get("/api/content", headers=auth_header(expired))
    assert response.status_code == 401
    assert response.json()["message"] == "Invalid or expired token"


def test_token_signed_with_another_key_is_rejected(client, token):
    forged = _encode(_claims(_user_id(token)), key="attacker-key-attacker-key-attacker-key")
    assert client.get("/api/content", headers=auth_header(forged)).status_code == 401


def test_other_algorithm_is_rejected(client, token):
    # Same secret, different algorithm: decoding is pinned to HS256.
    other = _encode(_claims(_user_id(token)), algorithm="HS512")
    assert client.get("/api/content", headers=auth_header(other)).status_code == 401


def test_unsigned_alg_none_token_is_rejected(client, token):
    unsigned = jwt.encode(_claims(_user_id(token)), None, algorithm="none")
    assert client.get("/api/content", headers=auth_header(unsigned)).status_code == 401


@pytest.mark.parametrize("missing", ["sub", "exp", "iat", "jti"])
def test_token_without_required_claim_is_rejected(client, token, missing):
    incomplete = _encode(_claims(_user_id(token), **{missing: None}))
    assert client.get("/api/content", headers=auth_header(incomplete)).status_code == 401


def test_logout_revokes_the_token(client, token):
    assert client.post("/api/auth/logout", headers=auth_header(token)).status_code == 204
    response = client.get("/api/content", headers=auth_header(token))
    assert response.status_code == 401
    assert response.json()["message"] == "Token has been revoked"


def test_password_change_invalidates_older_tokens(client, token):
    other_device = login(client).json()["access_token"]
    response = client.post(
        "/api/auth/password",
        headers=auth_header(token),
        json={"current_password": PASSWORD, "new_password": "NewPassword456"},
    )
    assert response.status_code == 200
    new_token = response.json()["access_token"]
    for old in (token, other_device):
        assert client.get("/api/content", headers=auth_header(old)).status_code == 401
    assert client.get("/api/content", headers=auth_header(new_token)).status_code == 200


def test_token_of_deleted_account_is_rejected(client, token):
    copy = login(client).json()["access_token"]
    response = client.request("DELETE", "/api/auth/me", headers=auth_header(token), json={"password": PASSWORD})
    assert response.status_code == 204
    assert client.get("/api/content", headers=auth_header(copy)).status_code == 401


def test_passwords_are_stored_as_bcrypt_hashes(client):
    assert register(client).status_code == 201
    user = asyncio.run(database.db.users.find_one({"email": "user@example.com"}))
    assert user["password"] != PASSWORD
    assert user["password"].startswith("$2b$")


def test_login_response_does_not_reveal_whether_email_exists(client):
    register(client)
    unknown = login(client, email="nobody@example.com")
    wrong = login(client, password="WrongPassword1")
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()
