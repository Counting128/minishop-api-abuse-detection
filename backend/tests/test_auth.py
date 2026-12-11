"""Test auth profile Before (CLAUDE.md §7, §15.2–§15.4, §15.6, §15.7): login, refresh, logout, get_current_user."""

import json
import time
from functools import lru_cache
from pathlib import Path

import fakeredis
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import logging_json, security
from app.auth import REFRESH_COOKIE, CurrentUser
from app.config import get_settings
from app.db import get_db, init_db
from app.main import create_app
from app.models import User
from app.security import get_redis

ALICE_PASSWORD = "Alice-Str0ng-Passw0rd!"
BOB_PASSWORD = "Bob-Str0ng-Passw0rd!"


@lru_cache
def _hash(password: str) -> str:
    return security.hash_password(password)


@pytest.fixture
def log_file(tmp_path: Path):
    path = logging_json.setup(tmp_path / "logs")
    yield path
    logging_json.close()


@pytest.fixture
def fake_redis():
    return fakeredis.FakeRedis(decode_responses=True)


@pytest.fixture
def users(env):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    init_db(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as s:
        alice = User(username="alice", password_hash=_hash(ALICE_PASSWORD), full_name="Alice", email="alice@minishop.lab")
        bob = User(username="bob", password_hash=_hash(BOB_PASSWORD), full_name="Bob", email="bob@minishop.lab")
        s.add_all([alice, bob])
        s.commit()
    yield {"alice": alice, "bob": bob, "session_factory": session_factory}
    engine.dispose()


@pytest.fixture
def client(env, log_file, users, fake_redis):
    app = create_app()

    @app.get("/api/whoami")
    def whoami(user: CurrentUser) -> dict:
        return {"id": user.id, "username": user.username}

    def override_db():
        with users["session_factory"]() as s:
            yield s

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = lambda: fake_redis
    # https: cookie Secure mới được gửi lại
    return TestClient(app, base_url="https://testserver")


def read_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def auth_lines(path: Path) -> list[dict]:
    return [r for r in read_lines(path) if r["log_type"] == "auth"]


def request_lines(path: Path, route: str) -> list[dict]:
    return [r for r in read_lines(path) if r["log_type"] == "request" and r["route"] == route]


def login(client: TestClient, username: str = "alice", password: str = ALICE_PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def unverified(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def cookie_attributes(set_cookie: str) -> set[str]:
    return {part.strip().lower() for part in set_cookie.split(";")[1:]}


# --- Login ---


def test_login_success_returns_token_and_logs(client, log_file, users):
    response = login(client)

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == get_settings().access_token_ttl_s

    (record,) = auth_lines(log_file)
    assert (record["action"], record["login_result"], record["user_id"]) == ("login", "success", users["alice"].id)
    (req,) = request_lines(log_file, "/auth/login")
    assert req["user_id"] == users["alice"].id
    assert req["token_id"] == unverified(body["access_token"])["jti"]


def test_login_failures_are_identical_but_logged_precisely(client, log_file, users, fake_redis):
    wrong = login(client, password="sai-mat-khau")
    unknown = login(client, username="khong-ton-tai", password="x")
    fake_redis.set(security.key_locked(users["bob"].id), "1")
    locked = login(client, username="bob", password="sai-mat-khau")  # đang khóa + sai mật khẩu: vẫn 401 chung

    for response in (wrong, unknown, locked):
        assert response.status_code == 401
        assert response.content == wrong.content
        assert response.headers["www-authenticate"] == "Bearer"
        assert "set-cookie" not in response.headers

    results = [(r["username"], r["login_result"], r["user_id"]) for r in auth_lines(log_file)]
    assert results == [
        ("alice", "wrong_password", users["alice"].id),
        ("khong-ton-tai", "unknown_user", None),
        ("bob", "locked", users["bob"].id),
    ]


def test_refresh_cookie_attributes(client):
    response = login(client)

    set_cookie = response.headers["set-cookie"]
    assert set_cookie.startswith(f"{REFRESH_COOKIE}=")
    attributes = cookie_attributes(set_cookie)
    assert {"httponly", "secure", "samesite=strict", "path=/auth"} <= attributes
    assert f"max-age={get_settings().refresh_token_ttl_s}" in attributes


def test_access_token_claims(client, keys, users):
    token = login(client).json()["access_token"]

    public_key = serialization.load_pem_public_key(keys["a"][1].read_bytes())
    claims = jwt.decode(token, public_key, algorithms=["ES256"])
    assert set(claims) == {"sub", "jti", "iat", "exp"}  # Before: không có cnf
    assert claims["sub"] == str(users["alice"].id)
    assert claims["exp"] - claims["iat"] == get_settings().access_token_ttl_s
    assert jwt.get_unverified_header(token)["alg"] == "ES256"


# --- Refresh (Before: không rotation) ---


def test_refresh_before_issues_new_access_and_keeps_cookie(client, log_file, users):
    first = login(client).json()["access_token"]
    raw_refresh = client.cookies.get(REFRESH_COOKIE)

    r1 = client.post("/auth/refresh")
    r2 = client.post("/auth/refresh")  # dùng lại refresh cũ vẫn được (§15.6)

    assert r1.status_code == r2.status_code == 200
    assert "set-cookie" not in r1.headers and "set-cookie" not in r2.headers
    assert client.cookies.get(REFRESH_COOKIE) == raw_refresh
    jtis = {unverified(t)["jti"] for t in (first, r1.json()["access_token"], r2.json()["access_token"])}
    assert len(jtis) == 3
    assert client.get("/api/whoami", headers=bearer(r2.json()["access_token"])).status_code == 200

    refresh_logs = [r for r in auth_lines(log_file) if r["action"] == "refresh"]
    assert len(refresh_logs) == 2
    assert all(r["login_result"] is None and r["user_id"] == users["alice"].id for r in refresh_logs)


def test_refresh_without_or_with_bad_cookie_is_401_and_not_logged(client, log_file):
    assert client.post("/auth/refresh").status_code == 401
    client.cookies.set(REFRESH_COOKIE, "khong-hop-le", domain="testserver", path="/auth")
    assert client.post("/auth/refresh").status_code == 401

    assert auth_lines(log_file) == []  # thất bại chỉ thấy qua log request
    assert [r["status"] for r in request_lines(log_file, "/auth/refresh")] == [401, 401]


def test_refresh_rejected_when_user_locked_or_revoked(client, fake_redis, users):
    login(client)
    uid = users["alice"].id

    fake_redis.set(security.key_locked(uid), "1")
    assert client.post("/auth/refresh").status_code == 401
    fake_redis.delete(security.key_locked(uid))

    fake_redis.set(security.key_revoke_after(uid), int(time.time()))
    assert client.post("/auth/refresh").status_code == 401


# --- Logout ---


def test_logout_revokes_whole_family(client, log_file, users):
    access = login(client).json()["access_token"]
    raw_refresh = client.cookies.get(REFRESH_COOKIE)
    refreshed = client.post("/auth/refresh").json()["access_token"]

    response = client.post("/auth/logout")

    assert response.status_code == 204
    attributes = cookie_attributes(response.headers["set-cookie"])
    assert "max-age=0" in attributes and "path=/auth" in attributes
    assert client.cookies.get(REFRESH_COOKIE) is None

    client.cookies.set(REFRESH_COOKIE, raw_refresh, domain="testserver", path="/auth")
    assert client.post("/auth/refresh").status_code == 401
    # Cả access token của family cũng bị denylist
    assert client.get("/api/whoami", headers=bearer(access)).status_code == 401
    assert client.get("/api/whoami", headers=bearer(refreshed)).status_code == 401

    logout_logs = [r for r in auth_lines(log_file) if r["action"] == "logout"]
    assert [(r["user_id"], r["login_result"]) for r in logout_logs] == [(users["alice"].id, None)]


def test_logout_other_family_is_untouched(client):
    login(client)
    other = TestClient(client.app, base_url="https://testserver")
    other_access = login(other).json()["access_token"]

    client.post("/auth/logout")

    assert other.post("/auth/refresh").status_code == 200
    assert other.get("/api/whoami", headers=bearer(other_access)).status_code == 200


def test_logout_without_cookie_is_204_and_not_logged(client, log_file):
    assert client.post("/auth/logout").status_code == 204
    assert auth_lines(log_file) == []


# --- get_current_user ---


def test_bearer_header_accepted_and_state_logged(client, log_file, users):
    token = login(client).json()["access_token"]

    response = client.get("/api/whoami", headers=bearer(token))

    assert response.json() == {"id": users["alice"].id, "username": "alice"}
    (record,) = request_lines(log_file, "/api/whoami")
    assert record["user_id"] == users["alice"].id
    assert record["token_id"] == unverified(token)["jti"]


def test_token_in_query_accepted_when_flag_on(client):
    token = login(client).json()["access_token"]

    assert client.get(f"/api/whoami?access_token={token}").status_code == 200


def test_token_in_query_rejected_when_flag_off(client, env, log_file):
    token = login(client).json()["access_token"]
    env(TOKEN_IN_URL="off")

    assert client.get(f"/api/whoami?access_token={token}").status_code == 401
    (record,) = request_lines(log_file, "/api/whoami")
    assert record["user_id"] is None and record["token_id"] is None
    assert client.get("/api/whoami", headers=bearer(token)).status_code == 200


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer "}])
def test_missing_or_malformed_header_is_401(client, headers):
    assert client.get("/api/whoami", headers=headers).status_code == 401


def test_forged_token_is_401_and_claims_not_logged(client, keys, log_file, users):
    other_key = serialization.load_pem_private_key(keys["b"][0].read_bytes(), password=None)
    now = int(time.time())
    forged = jwt.encode(
        {"sub": str(users["bob"].id), "jti": "forged-jti", "iat": now, "exp": now + 300}, other_key, algorithm="ES256"
    )

    assert client.get("/api/whoami", headers=bearer(forged)).status_code == 401
    (record,) = request_lines(log_file, "/api/whoami")
    # Claims của token giả không được ghi: tránh đổ tội cho bob
    assert record["user_id"] is None and record["token_id"] is None


def test_expired_token_is_401(client, keys, users):
    private_key = serialization.load_pem_private_key(keys["a"][0].read_bytes(), password=None)
    past = int(time.time()) - 1000
    expired = jwt.encode(
        {"sub": str(users["alice"].id), "jti": "old", "iat": past, "exp": past + 300}, private_key, algorithm="ES256"
    )

    assert client.get("/api/whoami", headers=bearer(expired)).status_code == 401


@pytest.mark.parametrize("revocation", ["denylist", "revoke_after", "locked"])
def test_revoked_token_is_401_but_token_id_logged(client, fake_redis, log_file, users, revocation):
    token = login(client).json()["access_token"]
    claims = unverified(token)
    uid = users["alice"].id
    if revocation == "denylist":
        fake_redis.set(security.key_denylist(claims["jti"]), "1")
    elif revocation == "revoke_after":
        fake_redis.set(security.key_revoke_after(uid), claims["iat"])  # cùng giây cũng bị chặn
    else:
        fake_redis.set(security.key_locked(uid), "1")

    assert client.get("/api/whoami", headers=bearer(token)).status_code == 401
    (record,) = request_lines(log_file, "/api/whoami")
    assert record["status"] == 401
    assert (record["user_id"], record["token_id"]) == (uid, claims["jti"])


def test_revoke_after_older_than_token_is_still_valid(client, fake_redis, users):
    token = login(client).json()["access_token"]
    fake_redis.set(security.key_revoke_after(users["alice"].id), unverified(token)["iat"] - 1)

    assert client.get("/api/whoami", headers=bearer(token)).status_code == 200


# --- Không lộ bí mật, Referrer-Policy ---


def test_logs_never_contain_secrets(client, log_file):
    token = login(client).json()["access_token"]
    raw_refresh = client.cookies.get(REFRESH_COOKIE)
    client.post("/auth/refresh")
    client.get(f"/api/whoami?access_token={token}")
    login(client, password="mat-khau-sai-123")
    client.post("/auth/logout")

    text = log_file.read_text(encoding="utf-8")
    for secret in (ALICE_PASSWORD, "mat-khau-sai-123", raw_refresh, token, security._sha256(raw_refresh)):
        assert secret not in text
    for record in read_lines(log_file):
        assert not {"password", "cookie", "access_token", "refresh_token"} & set(record)


def test_referrer_policy_follows_token_in_url_flag(client, env):
    assert client.get("/health").headers["referrer-policy"] == "unsafe-url"

    env(TOKEN_IN_URL="off")
    assert "referrer-policy" not in client.get("/health").headers


def test_locked_with_correct_password_gets_423_contact_support(client, log_file, users, fake_redis):
    # Tuần 9: chỉ chủ tài khoản (đúng mật khẩu) mới được biết là bị khóa; vẫn ghi login_result=locked.
    fake_redis.set(security.key_locked(users["bob"].id), "1")

    response = login(client, username="bob", password=BOB_PASSWORD)

    assert response.status_code == 423
    assert "CSKH" in response.json()["detail"]
    assert "set-cookie" not in response.headers
    (record,) = auth_lines(log_file)
    assert (record["username"], record["login_result"]) == ("bob", "locked")
