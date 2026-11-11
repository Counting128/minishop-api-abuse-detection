"""Test module phân tích hành vi (docs/behavior-module.md, CLAUDE.md §9, §15.2, §15.9): ngưỡng KB1/KB2,
mỗi khóa phát tối đa 1 lần mỗi cửa sổ, KB2 vẫn đếm ở After và với ID không tồn tại, Redis lỗi không làm
hỏng request.
"""

import json
from pathlib import Path

import pytest
import redis
from conftest import bearer, login

from app import behavior

MISSING_IDS = (999991, 999992, 999993)


def behavior_lines(path: Path, event_type: str) -> list[dict]:
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in lines if r["log_type"] == "behavior" and r["event_type"] == event_type]


def foreign_ids(seeded) -> list[int]:
    """ID lạ với alice: 4 đơn của bob/admin + 3 ID không tồn tại = 7 ID khác nhau."""
    return [o.id for name in ("bob", "admin") for o in seeded.orders[name]] + list(MISSING_IDS)


def login_fail(client, username: str) -> int:
    return client.post("/auth/login", json={"username": username, "password": "sai-mat-khau"}).status_code


# --- KB2: bola_suspect ---


def test_kb2_after_still_counts_and_emits_once(api_client, env, seeded, log_file):
    env(BEHAVIOR_MODULE="on", OBJECT_AUTHZ="on")
    token = login(api_client, "alice")

    for order_id in foreign_ids(seeded):
        # After chặn bằng 404, nhưng việc dò vẫn phải được đếm (§15.9).
        assert api_client.get(f"/api/orders/{order_id}", headers=bearer(token)).status_code == 404

    [event] = behavior_lines(log_file, "bola_suspect")
    assert event["user_id"] == seeded.users["alice"].id
    assert event["token_id"]
    assert event["count"] == 5
    assert event["threshold"] == 5
    assert event["window_s"] == 300
    assert event["owned_count"] == len(seeded.orders["alice"])


def test_kb2_before_counts_order_and_invoice_together(api_client, env, seeded, log_file):
    env(BEHAVIOR_MODULE="on")
    token = login(api_client, "alice")
    ids = foreign_ids(seeded)

    # Cùng một ID qua cả hai endpoint chỉ tính 1; 4 ID khác nhau chưa tới ngưỡng 5.
    for order_id in ids[:4]:
        api_client.get(f"/api/orders/{order_id}", headers=bearer(token))
        api_client.get(f"/api/orders/{order_id}/invoice", headers=bearer(token))
    assert behavior_lines(log_file, "bola_suspect") == []

    api_client.get(f"/api/orders/{ids[4]}/invoice", headers=bearer(token))

    [event] = behavior_lines(log_file, "bola_suspect")
    assert event["count"] == 5


def test_kb2_own_orders_and_staff_are_not_counted(api_client, env, seeded, log_file):
    env(BEHAVIOR_MODULE="on")
    alice = login(api_client, "alice")
    sam = login(api_client, "sam")

    for _ in range(3):
        for order in seeded.orders["alice"]:
            api_client.get(f"/api/orders/{order.id}", headers=bearer(alice))
    for order_id in foreign_ids(seeded):
        api_client.get(f"/api/orders/{order_id}", headers=bearer(sam))

    assert behavior_lines(log_file, "bola_suspect") == []


# --- KB1: stuffing_suspect ---


def test_kb1_distinct_usernames_emits_once_per_window(api_client, env, log_file):
    env(BEHAVIOR_MODULE="on")  # ngưỡng lấy từ .env.example: 8 username / 600 s

    for i in range(7):
        assert login_fail(api_client, f"khong-ton-tai-{i}") == 401
    assert behavior_lines(log_file, "stuffing_suspect") == []

    for i in range(7, 11):
        assert login_fail(api_client, f"khong-ton-tai-{i}") == 401

    [event] = behavior_lines(log_file, "stuffing_suspect")
    assert event["count"] == 8
    assert event["window_s"] == 600
    assert event["threshold"] == 8
    assert event["user_id"] is None and event["token_id"] is None


def test_kb1_wrong_password_not_counted_as_distinct_username(api_client, env, seeded, log_file, fake_redis):
    """Chốt tuần 5: nhiều người thật (username CÓ tồn tại) sau cùng một NAT gõ nhầm mật khẩu không phải stuffing."""
    env(BEHAVIOR_MODULE="on", KB1_FAILED_USERNAMES_THRESHOLD="3")

    for username in seeded.users:
        assert login_fail(api_client, username) == 401

    assert len(seeded.users) >= 3
    assert behavior_lines(log_file, "stuffing_suspect") == []
    assert list(fake_redis.scan_iter("behavior:kb1:*")) == []


def test_kb1_wrong_password_does_not_top_up_unknown_count(api_client, env, seeded, log_file):
    env(BEHAVIOR_MODULE="on", KB1_FAILED_USERNAMES_THRESHOLD="5")

    for i in range(4):
        login_fail(api_client, f"khong-ton-tai-{i}")
    for username in seeded.users:
        login_fail(api_client, username)
    assert behavior_lines(log_file, "stuffing_suspect") == []

    login_fail(api_client, "khong-ton-tai-4")
    [event] = behavior_lines(log_file, "stuffing_suspect")
    assert event["count"] == 5


def test_record_login_failure_rejects_uncounted_result(fake_redis, env):
    env(BEHAVIOR_MODULE="on")
    for result in ("locked", "invalid_dpop", "success"):
        with pytest.raises(ValueError):
            behavior.record_login_failure(
                fake_redis, src_ip="10.0.0.1", username="u", request_id="r", login_result=result
            )


def test_global_signal_is_separate_event(api_client, env, log_file):
    env(BEHAVIOR_MODULE="on", GLOBAL_LOGIN_FAIL_THRESHOLD="3")

    # Một username, nhiều mật khẩu: không vượt ngưỡng distinct, chỉ vượt ngưỡng tổng.
    for _ in range(6):
        assert login_fail(api_client, "alice") == 401

    assert behavior_lines(log_file, "stuffing_suspect") == []
    [event] = behavior_lines(log_file, "login_fail_global")
    assert event["count"] == 3
    assert event["window_s"] == 60
    assert event["threshold"] == 3
    assert event["user_id"] is None and event["token_id"] is None


def test_global_signal_counts_across_ips(fake_redis, env, log_file):
    # Rải IP: mỗi IP chỉ 2 username (dưới ngưỡng distinct) nhưng tổng toàn hệ thống vượt ngưỡng.
    env(BEHAVIOR_MODULE="on", GLOBAL_LOGIN_FAIL_THRESHOLD="6")
    for ip in range(4):
        for u in range(2):
            behavior.record_login_failure(
                fake_redis, src_ip=f"10.0.1.{ip}", username=f"u{ip}-{u}", request_id=f"r{ip}-{u}",
                login_result="unknown_user",
            )

    assert behavior_lines(log_file, "stuffing_suspect") == []
    [event] = behavior_lines(log_file, "login_fail_global")
    assert event["count"] == 6


def test_both_kb1_signals_emit_separately(api_client, env, log_file):
    # Hai tín hiệu KB1 dùng chung cơ chế chống lặp nhưng khóa và event_type riêng → cùng vượt ngưỡng
    # thì mỗi loại ra 1 dòng, không đè nhau.
    env(BEHAVIOR_MODULE="on", KB1_FAILED_USERNAMES_THRESHOLD="5", GLOBAL_LOGIN_FAIL_THRESHOLD="5")

    for i in range(5):
        assert login_fail(api_client, f"khong-ton-tai-{i}") == 401

    [stuffing] = behavior_lines(log_file, "stuffing_suspect")
    [global_] = behavior_lines(log_file, "login_fail_global")
    assert (stuffing["window_s"], global_["window_s"]) == (600, 60)


def test_emits_again_after_window_expires(fake_redis, env, log_file):
    env(BEHAVIOR_MODULE="on", KB1_FAILED_USERNAMES_THRESHOLD="5")
    for i in range(6):
        behavior.record_login_failure(
            fake_redis, src_ip="10.0.0.9", username=f"u{i}", request_id=f"r{i}", login_result="unknown_user"
        )
    assert len(behavior_lines(log_file, "stuffing_suspect")) == 1

    # Hết cửa sổ: cờ "đã phát" hết hạn → lần vượt ngưỡng tiếp theo được ghi lại.
    fake_redis.delete("behavior:emitted:behavior:kb1:10.0.0.9")
    behavior.record_login_failure(
        fake_redis, src_ip="10.0.0.9", username="u9", request_id="r9", login_result="unknown_user"
    )

    assert len(behavior_lines(log_file, "stuffing_suspect")) == 2


# --- Cờ tắt và Redis lỗi ---


def test_flag_off_counts_nothing(api_client, seeded, fake_redis, log_file):
    token = login(api_client, "alice")  # profile Before: BEHAVIOR_MODULE=off

    for order_id in foreign_ids(seeded):
        api_client.get(f"/api/orders/{order_id}", headers=bearer(token))
    for i in range(8):
        login_fail(api_client, f"khong-ton-tai-{i}")

    assert behavior_lines(log_file, "bola_suspect") == []
    assert behavior_lines(log_file, "stuffing_suspect") == []
    assert behavior_lines(log_file, "login_fail_global") == []
    assert list(fake_redis.scan_iter("behavior:*")) == []


@pytest.fixture
def broken_behavior_redis(monkeypatch):
    def fail(*_args, **_kwargs):
        raise redis.ConnectionError("redis down")

    monkeypatch.setattr(behavior, "_count", fail)


def test_redis_error_does_not_break_requests(api_client, env, seeded, log_file, broken_behavior_redis):
    env(BEHAVIOR_MODULE="on")
    token = login(api_client, "alice")
    bob_order = seeded.orders["bob"][0]

    # Tầng hành vi lỗi thì bỏ qua lần đếm, request vẫn ra kết quả như khi tắt module.
    assert login_fail(api_client, "khong-ton-tai") == 401
    assert api_client.get(f"/api/orders/{bob_order.id}", headers=bearer(token)).status_code == 200
    assert api_client.get(f"/api/orders/{bob_order.id}/invoice", headers=bearer(token)).status_code == 200
    assert api_client.get(f"/api/orders/{MISSING_IDS[0]}", headers=bearer(token)).status_code == 404
