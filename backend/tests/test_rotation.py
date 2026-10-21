"""Khung test rotation + phát hiện tái sử dụng refresh token — KB3b (docs/token-design.md §3, RFC 9700 §4.14.2).

Tuần 2 chỉ chuẩn bị: TOKEN_ROTATION=on hiện còn NotImplementedError nên mọi test ở đây là xfail(strict=True).
Tuần 3 cài xong rotation thì các test này chuyển XPASS -> pytest báo lỗi -> nhớ bỏ marker `xfail` (và xóa
test_refresh_with_rotation_on_is_not_implemented_yet trong test_auth.py).

Kịch bản KB3b: refresh token bị lộ (giả định qua log/bản sao lưu), chạy với TOKEN_ROTATION=on, DPOP=off.
Kẻ tấn công và nạn nhân giữ CÙNG một refresh token; ai dùng sau thì token đó đã bị xoay -> tái sử dụng ->
API thu hồi cả family NGAY (không chờ Wazuh) và ghi sự kiện refresh_reuse.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import security
from app.auth import REFRESH_COOKIE
from conftest import bearer, login

pytestmark = pytest.mark.xfail(
    raises=NotImplementedError, strict=True, reason="tuần 3: TOKEN_ROTATION=on chưa cài (auth.refresh)"
)


def read_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def behavior_lines(path: Path, event_type: str) -> list[dict]:
    return [r for r in read_lines(path) if r["log_type"] == "behavior" and r["event_type"] == event_type]


@pytest.fixture
def rotation_on(env):
    # Trạng thái trung gian KB3b (CLAUDE.md §4).
    env(TOKEN_ROTATION="on", DPOP="off")


def steal_refresh(victim: TestClient) -> TestClient:
    """Client của kẻ tấn công mang bản sao refresh cookie hiện tại của nạn nhân."""
    attacker = TestClient(victim.app, base_url="https://testserver")
    attacker.cookies.set(REFRESH_COOKIE, victim.cookies.get(REFRESH_COOKIE), domain="testserver", path="/auth")
    return attacker


# --- Rotation bình thường (không có tấn công) ---


def test_refresh_rotates_cookie_and_keeps_attributes(api_client, rotation_on):
    login(api_client, "alice")
    old = api_client.cookies.get(REFRESH_COOKIE)

    response = api_client.post("/auth/refresh")

    assert response.status_code == 200
    new = api_client.cookies.get(REFRESH_COOKIE)
    assert new and new != old
    attributes = {p.strip().lower() for p in response.headers["set-cookie"].split(";")[1:]}
    assert {"httponly", "secure", "samesite=strict", "path=/auth"} <= attributes


def test_rotated_token_stays_in_same_family(api_client, fake_redis, rotation_on):
    login(api_client, "alice")
    family = security.lookup_refresh_token(fake_redis, api_client.cookies.get(REFRESH_COOKIE)).family_id

    api_client.post("/auth/refresh")

    record = security.lookup_refresh_token(fake_redis, api_client.cookies.get(REFRESH_COOKIE))
    assert record is not None and record.family_id == family


def test_legit_chain_of_refreshes_is_not_reuse(api_client, log_file, rotation_on):
    login(api_client, "alice")

    for _ in range(3):
        assert api_client.post("/auth/refresh").status_code == 200

    assert behavior_lines(log_file, "refresh_reuse") == []


# --- KB3b: tái sử dụng -> thu hồi cả family ---


def test_kb3b_attacker_replays_after_victim_rotated(api_client, fake_redis, log_file, seeded, rotation_on):
    login(api_client, "alice")
    family = security.lookup_refresh_token(fake_redis, api_client.cookies.get(REFRESH_COOKIE)).family_id
    attacker = steal_refresh(api_client)

    victim_access = api_client.post("/auth/refresh").json()["access_token"]  # nạn nhân xoay trước
    replay = attacker.post("/auth/refresh")  # kẻ tấn công dùng token đã vô hiệu

    assert replay.status_code == 401
    # Cả family bị thu hồi: refresh mới của nạn nhân và access token đã cấp đều chết.
    assert api_client.post("/auth/refresh").status_code == 401
    assert api_client.get("/api/me", headers=bearer(victim_access)).status_code == 401

    (event,) = behavior_lines(log_file, "refresh_reuse")
    assert event["family_id"] == family
    assert event["user_id"] == seeded.users["alice"].id


def test_kb3b_victim_reuse_kills_attacker_tokens(api_client, log_file, rotation_on):
    # Thứ tự ngược lại: kẻ tấn công xoay trước, nạn nhân (vẫn giữ token cũ) refresh -> phát hiện reuse,
    # và token kẻ tấn công vừa nhận cũng chết theo family. Đây là lý do rotation chặn được KB3b.
    login(api_client, "alice")
    attacker = steal_refresh(api_client)

    attacker_access = attacker.post("/auth/refresh").json()["access_token"]
    assert api_client.post("/auth/refresh").status_code == 401

    assert attacker.post("/auth/refresh").status_code == 401
    assert attacker.get("/api/me", headers=bearer(attacker_access)).status_code == 401
    assert len(behavior_lines(log_file, "refresh_reuse")) == 1


def test_reuse_does_not_touch_other_families(api_client, rotation_on):
    login(api_client, "alice")
    other = TestClient(api_client.app, base_url="https://testserver")
    login(other, "alice")  # phiên thứ hai (thiết bị khác) = family khác
    attacker = steal_refresh(api_client)
    api_client.post("/auth/refresh")

    attacker.post("/auth/refresh")

    assert other.post("/auth/refresh").status_code == 200


def test_reuse_log_has_no_secrets(api_client, log_file, rotation_on):
    login(api_client, "alice")
    stolen = api_client.cookies.get(REFRESH_COOKIE)
    attacker = steal_refresh(api_client)
    api_client.post("/auth/refresh")
    attacker.post("/auth/refresh")

    text = log_file.read_text(encoding="utf-8")
    assert stolen not in text
    assert security._sha256(stolen) not in text  # cả hash refresh token cũng không được ghi (CLAUDE.md §6)
    assert behavior_lines(log_file, "refresh_reuse")
