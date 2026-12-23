from fastapi.testclient import TestClient

from tests.conftest import register


def test_register_creates_personal_org_and_session(client: TestClient) -> None:
    me = register(client)
    assert me["user"]["email"] == "dev@example.com"
    assert len(me["memberships"]) == 1 and me["memberships"][0]["role"] == "owner"
    cookie = client.cookies.get("sg_session")
    assert cookie and len(cookie) > 30
    assert client.get("/api/v1/auth/me").status_code == 200


def test_session_cookie_flags(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "a@example.com", "password": "correct-horse-battery", "display_name": "A"},
    )
    header = resp.headers["set-cookie"].lower()
    assert "httponly" in header and "samesite=lax" in header


def test_duplicate_email_case_insensitive(client: TestClient) -> None:
    register(client, "Dev@Example.com")
    client.cookies.clear()
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "dev@example.COM", "password": "correct-horse-battery", "display_name": "X"},
    )
    assert resp.status_code == 409


def test_short_password_rejected_without_echo(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "a@example.com", "password": "short-pw", "display_name": "A"},
    )
    assert resp.status_code == 422
    assert "short-pw" not in resp.text


def test_login_logout_flow(client: TestClient) -> None:
    register(client)
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/auth/me").status_code == 401

    bad = client.post(
        "/api/v1/auth/login", json={"email": "dev@example.com", "password": "wrong-password"}
    )
    assert bad.status_code == 401
    assert bad.json()["error"]["message"] == "Invalid email or password"
    unknown = client.post(
        "/api/v1/auth/login", json={"email": "nobody@example.com", "password": "x"}
    )
    assert unknown.json() == bad.json()  # no account enumeration via login

    ok = client.post(
        "/api/v1/auth/login", json={"email": "dev@example.com", "password": "correct-horse-battery"}
    )
    assert ok.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 200


def test_revoked_session_cannot_be_reused(client: TestClient) -> None:
    register(client)
    token = client.cookies.get("sg_session")
    client.post("/api/v1/auth/logout")
    client.cookies.set("sg_session", token)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_rate_limited(client: TestClient) -> None:
    register(client)
    client.cookies.clear()
    codes = [
        client.post(
            "/api/v1/auth/login", json={"email": "dev@example.com", "password": "nope"}
        ).status_code
        for _ in range(12)
    ]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429


def test_cross_origin_post_with_cookie_rejected(client: TestClient) -> None:
    register(client)
    resp = client.post("/api/v1/auth/logout", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    # Still logged in: the forged request did nothing.
    assert client.get("/api/v1/auth/me").status_code == 200


def test_post_with_cookie_and_no_origin_rejected(client: TestClient) -> None:
    register(client)
    del client.headers["Origin"]
    assert client.post("/api/v1/auth/logout").status_code == 403
