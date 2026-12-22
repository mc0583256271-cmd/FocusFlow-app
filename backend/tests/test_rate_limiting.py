"""Rate limiting (slowapi, per client IP) and the per-email brute-force lockout."""

from datetime import timedelta

from models.authModels import LoginFailureModel
from settings import Settings
from tests.conftest import login, make_client, register


def test_login_is_rate_limited_per_ip(client):
    register(client)
    statuses = [login(client, password="WrongPassword1", email=f"u{i}@example.com").status_code for i in range(10)]
    assert set(statuses) == {401}
    response = login(client)  # 11th request in a minute, even with the right password
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    assert "message" in response.json()


def test_register_is_rate_limited_per_ip(client):
    statuses = [register(client, email=f"new{i}@example.com").status_code for i in range(5)]
    assert statuses == [201] * 5
    assert register(client, email="sixth@example.com").status_code == 429


def test_forwarded_header_is_ignored_unless_configured(client):
    register(client)
    for i in range(10):
        login(client, email=f"u{i}@example.com", headers={"X-Forwarded-For": f"10.0.0.{i}"})
    # Spoofed X-Forwarded-For values do not give a fresh limit.
    assert login(client, headers={"X-Forwarded-For": "10.9.9.9"}).status_code == 429


def test_forwarded_client_ip_is_used_when_configured():
    settings = Settings.from_env({"FORWARDED_CLIENT_IP_POSITION": "2"})
    with make_client(settings) as client:
        register(client)
        # Load balancer format: "<client-supplied>, <client ip>, <load balancer ip>".
        for i in range(10):
            login(client, email=f"u{i}@example.com", headers={"X-Forwarded-For": "1.1.1.1, 203.0.113.7, 35.1.1.1"})
        blocked = login(client, headers={"X-Forwarded-For": "6.6.6.6, 203.0.113.7, 35.1.1.1"})
        assert blocked.status_code == 429  # the client-supplied first entry cannot dodge the limit
        other_client = login(client, headers={"X-Forwarded-For": "203.0.113.8, 35.1.1.1"})
        assert other_client.status_code == 200


def test_brute_force_lockout_after_five_failures(client):
    register(client)
    for _ in range(LoginFailureModel.MAX_FAILURES):
        assert login(client, password="WrongPassword1").status_code == 401
    locked = login(client)  # right password, but the account is locked
    assert locked.status_code == 429
    assert 0 < int(locked.headers["Retry-After"]) <= int(LoginFailureModel.WINDOW.total_seconds())


def test_lockout_is_per_email(client):
    register(client)
    register(client, email="other@example.com")
    for _ in range(LoginFailureModel.MAX_FAILURES):
        login(client, password="WrongPassword1")
    assert login(client, email="other@example.com").status_code == 200


def test_lockout_ends_after_the_window(client, monkeypatch):
    register(client)
    for _ in range(LoginFailureModel.MAX_FAILURES):
        login(client, password="WrongPassword1")
    assert login(client).status_code == 429
    real_now = LoginFailureModel._now
    later = real_now() + LoginFailureModel.WINDOW + timedelta(seconds=1)
    monkeypatch.setattr(LoginFailureModel, "_now", staticmethod(lambda: later))
    assert login(client).status_code == 200


def test_successful_login_resets_the_failure_count(client):
    register(client)
    for _ in range(LoginFailureModel.MAX_FAILURES - 1):
        login(client, password="WrongPassword1")
    assert login(client).status_code == 200
    for _ in range(LoginFailureModel.MAX_FAILURES - 1):
        assert login(client, password="WrongPassword1").status_code == 401
