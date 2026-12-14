"""Test endpoint internal (CLAUDE.md §6, §15.4, §15.5): revoke theo token_id/user_id, lock, chặn thiếu key."""

import json
import time
from pathlib import Path

import jwt

from app import security
from conftest import INTERNAL_KEY, bearer, login
from app.main import create_internal_app


def unverified(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def whoami_status(api_client, token: str) -> int:
    return api_client.get("/api/me", headers=bearer(token)).status_code


# --- revoke theo token_id ---


def test_revoke_by_token_id_kills_family(api_client, internal_client, seeded):
    token = login(api_client, "alice")
    jti = unverified(token)["jti"]

    response = internal_client.post("/internal/revoke", json={"token_id": jti})

    assert response.status_code == 200
    assert response.json()["revoked"] is True
    # Access token cùng family → 401 (denylist); refresh của family → 401
    assert whoami_status(api_client, token) == 401
    assert api_client.post("/auth/refresh").status_code == 401


def test_revoke_by_unknown_token_id_is_idempotent(api_client, internal_client):
    login(api_client, "alice")

    response = internal_client.post("/internal/revoke", json={"token_id": "khong-ton-tai"})

    assert response.status_code == 200
    assert response.json()["revoked"] is False


# --- revoke theo user_id (watermark) ---


def test_revoke_by_user_id_blocks_old_tokens_but_not_new_login(api_client, internal_client, seeded):
    old_token = login(api_client, "alice")

    response = internal_client.post("/internal/revoke", json={"user_id": seeded.users["alice"].id})

    assert response.status_code == 200 and response.json()["revoked"] is True
    # Token cũ (iat ≤ revoke_after) và refresh cũ đều bị chặn
    assert whoami_status(api_client, old_token) == 401
    assert api_client.post("/auth/refresh").status_code == 401

    # Đăng nhập MỚI sau revoke vẫn dùng được: iat > revoke_after, không brick tài khoản
    time.sleep(1)  # đảm bảo iat của token mới > mốc revoke (giây)
    new_token = login(api_client, "alice")
    assert whoami_status(api_client, new_token) == 200


def test_revoke_requires_exactly_one_field(internal_client, seeded):
    both = internal_client.post("/internal/revoke", json={"token_id": "x", "user_id": seeded.users["alice"].id})
    neither = internal_client.post("/internal/revoke", json={})

    assert both.status_code == 400
    assert neither.status_code == 400


# --- lock ---


def test_lock_sets_locked_and_revoke_after(api_client, internal_client, fake_redis, seeded):
    token = login(api_client, "alice")
    uid = seeded.users["alice"].id

    response = internal_client.post("/internal/lock", json={"user_id": uid, "seconds": 120})

    assert response.status_code == 200
    assert response.json() == {"user_id": uid, "locked_seconds": 120, "permanent": False, "reason": "unspecified"}
    assert fake_redis.exists(security.key_locked(uid))
    assert 0 < fake_redis.ttl(security.key_locked(uid)) <= 120
    assert fake_redis.get(security.key_revoke_after(uid)) is not None
    # User bị khóa: access token hiện có và refresh đều bị chặn
    assert whoami_status(api_client, token) == 401
    assert api_client.post("/auth/refresh").status_code == 401


def test_lock_default_seconds(api_client, internal_client, fake_redis, seeded):
    from app.config import get_settings

    uid = seeded.users["bob"].id
    response = internal_client.post("/internal/lock", json={"user_id": uid})

    default = get_settings().lock_default_s
    assert response.json()["locked_seconds"] == default
    assert 0 < fake_redis.ttl(security.key_locked(uid)) <= default


def test_permanent_lock_has_no_ttl_and_keeps_reason(api_client, internal_client, fake_redis, seeded):
    """Tuần 9 (mục 1): tài khoản đã bị chiếm / đã leo quyền -> khóa đến khi admin mở, không tự hết hạn."""
    token = login(api_client, "alice")
    uid = seeded.users["alice"].id

    response = internal_client.post(
        "/internal/lock",
        json={"user_id": uid, "permanent": True, "reason": "account_compromise", "rule_id": "100212"},
    )

    assert response.status_code == 200
    assert response.json() == {"user_id": uid, "locked_seconds": None, "permanent": True, "reason": "account_compromise"}
    assert fake_redis.ttl(security.key_locked(uid)) == -1  # tồn tại, không TTL
    (info,) = security.get_lock_infos(fake_redis, [uid])
    assert (info.reason, info.rule_id, info.expires_in_s) == ("account_compromise", "100212", None)
    assert whoami_status(api_client, token) == 401


def test_lock_rejects_permanent_with_seconds_and_bad_reason(internal_client, seeded):
    uid = seeded.users["alice"].id

    assert internal_client.post("/internal/lock", json={"user_id": uid, "permanent": True, "seconds": 60}).status_code == 400
    assert internal_client.post("/internal/lock", json={"user_id": uid, "reason": "<script>"}).status_code == 422
    assert internal_client.post("/internal/lock", json={"user_id": uid, "rule_id": "1; rm"}).status_code == 422


def test_legacy_lock_value_still_locked(fake_redis):
    """Khóa ghi trước tuần 9 (giá trị "1") vẫn là đang khóa, lý do không rõ."""
    fake_redis.set(security.key_locked(5), "1", ex=100)
    (info,) = security.get_lock_infos(fake_redis, [5])
    assert info.reason == "unspecified" and info.rule_id is None and 0 < info.expires_in_s <= 100


def test_lock_rejects_non_positive_seconds(internal_client, seeded):
    response = internal_client.post("/internal/lock", json={"user_id": seeded.users["alice"].id, "seconds": 0})

    assert response.status_code == 422


# --- middleware key và không lộ bí mật ---


def test_internal_requires_key(env, fake_redis):
    # Client KHÔNG set X-Internal-Key: middleware chặn trước khi tới route.
    from app.security import get_redis
    from fastapi.testclient import TestClient

    app = create_internal_app()
    app.dependency_overrides[get_redis] = lambda: fake_redis
    client = TestClient(app, base_url="https://testserver")

    assert client.post("/internal/revoke", json={"user_id": 1}).status_code == 401
    assert client.post("/internal/revoke", json={"user_id": 1}, headers={"X-Internal-Key": "sai"}).status_code == 401
    assert client.post("/internal/revoke", json={"user_id": 1}, headers={"X-Internal-Key": INTERNAL_KEY}).status_code == 200


def test_internal_actions_leak_no_secrets(api_client, internal_client, log_file, seeded):
    token = login(api_client, "alice")
    internal_client.post("/internal/revoke", json={"token_id": unverified(token)["jti"]})
    internal_client.post("/internal/lock", json={"user_id": seeded.users["bob"].id})

    text = log_file.read_text(encoding="utf-8")
    assert INTERNAL_KEY not in text
    assert token not in text
    for record in (json.loads(line) for line in text.splitlines()):
        # App internal không phát log_type:request (§15.5)
        assert record["log_type"] != "request" or not record["path"].startswith("/internal")
