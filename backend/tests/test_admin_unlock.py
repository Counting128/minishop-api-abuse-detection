"""Admin mở khóa tài khoản (tuần 9, nhận xét demo KB2): POST /api/admin/users/{id}/unlock."""

import json

from app import security
from conftest import PASSWORDS, bearer, login


def audit_lines(path):
    return [r for r in map(json.loads, path.read_text(encoding="utf-8").splitlines()) if r["log_type"] == "audit"]


def test_list_users_shows_locked(api_client, seeded, fake_redis):
    bob = seeded.users["bob"]
    fake_redis.set(security.key_locked(bob.id), "1")
    token = login(api_client, "admin")

    users = {u["username"]: u for u in api_client.get("/api/admin/users", headers=bearer(token)).json()}

    assert users["bob"]["locked"] is True
    assert users["alice"]["locked"] is False


def test_admin_unlock_lets_user_login_again_but_old_tokens_stay_dead(api_client, internal_client, seeded, log_file):
    bob = seeded.users["bob"]
    old_token = login(api_client, "bob")
    internal_client.post("/internal/lock", json={"user_id": bob.id})  # active response KB2
    bob_login = {"username": "bob", "password": PASSWORDS["bob"]}
    assert api_client.post("/auth/login", json=bob_login).status_code == 423

    admin_token = login(api_client, "admin")
    response = api_client.post(f"/api/admin/users/{bob.id}/unlock", headers=bearer(admin_token))

    assert response.status_code == 200 and response.json()["locked"] is False
    assert api_client.post("/auth/login", json=bob_login).status_code == 200
    # Token cấp trước lúc khóa vẫn bị revoke_after chặn.
    assert api_client.get("/api/me", headers=bearer(old_token)).status_code == 401
    (audit,) = audit_lines(log_file)
    assert audit["event_type"] == "account_unlock"
    assert (audit["actor_user_id"], audit["target_user_id"]) == (seeded.users["admin"].id, bob.id)
    assert audit["route"] == "/api/admin/users/{id}/unlock"


def test_unlock_not_locked_is_noop_without_audit(api_client, seeded, log_file):
    token = login(api_client, "admin")

    response = api_client.post(f"/api/admin/users/{seeded.users['bob'].id}/unlock", headers=bearer(token))

    assert response.status_code == 200
    assert audit_lines(log_file) == []


def test_unlock_requires_admin(api_client, seeded):
    for name in ("alice", "sam", "mia"):
        token = login(api_client, name)
        response = api_client.post(f"/api/admin/users/{seeded.users['bob'].id}/unlock", headers=bearer(token))
        assert response.status_code == 403


def test_unlock_unknown_user_404(api_client):
    token = login(api_client, "admin")
    assert api_client.post("/api/admin/users/9999/unlock", headers=bearer(token)).status_code == 404
