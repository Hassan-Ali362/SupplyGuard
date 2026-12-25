"""Settings and commands for a server that others can reach."""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from supplyguard import admin
from supplyguard.config import Settings, get_settings
from tests.conftest import register

SAFE = {
    "environment": "production",
    "session_cookie_secure": True,
    "database_url": "postgresql+psycopg://supplyguard:0f3a9c@postgres:5432/supplyguard",
    "allowed_origins": ["https://sg.example.test"],
}


def test_production_refuses_unsafe_settings() -> None:
    Settings(**SAFE)
    default = "postgresql+psycopg://supplyguard:supplyguard@postgres:5432/supplyguard"
    for change in (
        {"session_cookie_secure": False},
        {"database_url": default},
        {"allowed_origins": ["http://sg.example.test"]},
        {"allowed_origins": []},
    ):
        with pytest.raises(ValidationError):
            Settings(**SAFE | change)


def test_registration_can_be_closed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "allow_registration", False)
    body = {"email": "a@example.com", "password": "correct-horse-battery", "display_name": "A"}
    resp = client.post("/api/v1/auth/register", json=body)
    assert (resp.status_code, resp.json()["error"]["code"]) == (403, "registration_closed")


def test_large_bodies_need_credentials(client: TestClient) -> None:
    url = "/api/v1/orgs/00000000-0000-0000-0000-000000000000/repositories/image/upload"
    big = {"file": ("i.tar", b"x" * (2 * 1024 * 1024))}
    assert client.post(url, files=big, data={"name": "x"}).status_code == 413
    register(client)
    assert client.post(url, files=big, data={"name": "x"}).status_code == 404


def test_password_reset_ends_sessions(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    register(client)
    assert client.get("/api/v1/auth/me").status_code == 200
    monkeypatch.setattr(admin.getpass, "getpass", lambda _prompt: "short")
    with pytest.raises(SystemExit):
        admin.reset_password("dev@example.com")
    monkeypatch.setattr(admin.getpass, "getpass", lambda _prompt: "another-long-password")
    admin.reset_password("dev@example.com")
    assert client.get("/api/v1/auth/me").status_code == 401
    body = {"email": "dev@example.com", "password": "another-long-password"}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200


def test_admin_can_create_a_user(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admin.getpass, "getpass", lambda _prompt: "another-long-password")
    admin.create_user("new@example.com")
    body = {"email": "new@example.com", "password": "another-long-password"}
    resp = client.post("/api/v1/auth/login", json=body)
    assert resp.json()["memberships"][0]["role"] == "owner"
    admin.cleanup()
    assert client.get("/api/v1/auth/me").status_code == 200
