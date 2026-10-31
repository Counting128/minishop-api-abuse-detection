"""Module phân tích hành vi — phát hiện bất thường theo cửa sổ trượt (CLAUDE.md §9).

Hai loại sự kiện, chỉ ghi khi BEHAVIOR_MODULE=on (caller kiểm tra cờ):

KB1  credential stuffing  — stuffing_suspect
    Cùng IP gửi login sai với NHIỀU username khác nhau trong cửa sổ.
    Redis sorted set member = username, score = epoch  →  ZCARD = distinct count.
    Ngưỡng: kb1_failed_usernames_threshold / kb1_window_s.

    Thêm global_login_fail: cùng IP gửi login sai TỔNG quá nhiều (đếm mọi lần, không
    distinct).  Cũng ghi stuffing_suspect nhưng dùng cặp ngưỡng riêng.

KB2  BOLA scanning  — bola_suspect
    Cùng user truy cập nhiều đơn hàng KHÔNG phải của mình trong cửa sổ.
    Redis sorted set member = order_id (string), score = epoch  →  ZCARD = foreign count.
    Ngưỡng: kb2_foreign_orders_threshold / kb2_window_s.

refresh_reuse (KB3) không xử lý ở đây; security.mark_refresh_used() phát hiện bằng SET NX
và auth.py ghi log trực tiếp (CLAUDE.md §15.4).

Thread-safe: mọi đếm dùng Redis pipeline transaction, không có state Python nào ngoài hằng.
Key tự hết hạn: EXPIRE = window, không cần cron dọn.
Không phụ thuộc FastAPI: auth.py và orders.py gọi trực tiếp.
"""

from __future__ import annotations

import time

import redis

from app import logging_json
from app.config import get_settings

# ---------------------------------------------------------------------------
# Redis key (namespace "behavior:", không trùng security.py "rt:/family:/...")
# ---------------------------------------------------------------------------


def _key_kb1(src_ip: str) -> str:
    """Sorted set {username: epoch}. Đếm distinct username login sai từ IP."""
    return f"behavior:kb1:{src_ip}"


def _key_global_login(src_ip: str) -> str:
    """Sorted set {request_id: epoch}. Đếm tổng login sai từ IP."""
    return f"behavior:global_login:{src_ip}"


def _key_kb2(user_id: int) -> str:
    """Sorted set {order_id: epoch}. Đếm đơn hàng lạ user truy cập."""
    return f"behavior:kb2:{user_id}"


# ---------------------------------------------------------------------------
# KB1: credential stuffing
# ---------------------------------------------------------------------------


def record_login_failure(
    r: redis.Redis,
    *,
    src_ip: str,
    username: str,
    request_id: str,
) -> None:
    """Ghi nhận một lần login sai. Kiểm tra CẢ HAI ngưỡng KB1:

    1) Distinct username threshold  (credential stuffing chính thống: bot thử
       nhiều tài khoản khác nhau từ cùng IP).
    2) Global login fail threshold  (cùng IP fail quá nhiều dù chỉ vài username;
       phòng trường hợp bot dùng 1-2 username nhưng thử rất nhiều mật khẩu).

    Gọi SAU khi đã xác nhận login sai (wrong_password hoặc unknown_user).
    KHÔNG gọi cho login_result = "locked" (user bị khóa không phải lỗi đoán mật khẩu).
    """
    settings = get_settings()
    now = time.time()

    # --- 1. Distinct usernames từ cùng IP ---
    key1 = _key_kb1(src_ip)
    window1 = settings.kb1_window_s
    with r.pipeline(transaction=True) as pipe:
        pipe.zremrangebyscore(key1, "-inf", now - window1)
        # ZADD với member = username: cùng username chỉ update score, ZCARD vẫn đếm 1
        pipe.zadd(key1, {username: now})
        pipe.zcard(key1)
        pipe.expire(key1, window1)
        _, _, distinct_count, _ = pipe.execute()

    if distinct_count >= settings.kb1_failed_usernames_threshold:
        logging_json.log_behavior(
            request_id=request_id,
            src_ip=src_ip,
            event_type="stuffing_suspect",
            user_id=None,
            token_id=None,
            count=distinct_count,
            window_s=window1,
            threshold=settings.kb1_failed_usernames_threshold,
        )

    # --- 2. Tổng login fail từ cùng IP ---
    key_g = _key_global_login(src_ip)
    window_g = settings.global_login_fail_window_s
    with r.pipeline(transaction=True) as pipe:
        pipe.zremrangebyscore(key_g, "-inf", now - window_g)
        # member = request_id (uuid4, unique per request): mỗi lần fail đếm 1
        pipe.zadd(key_g, {request_id: now})
        pipe.zcard(key_g)
        pipe.expire(key_g, window_g)
        _, _, total_count, _ = pipe.execute()

    if total_count >= settings.global_login_fail_threshold:
        logging_json.log_behavior(
            request_id=request_id,
            src_ip=src_ip,
            event_type="stuffing_suspect",
            user_id=None,
            token_id=None,
            count=total_count,
            window_s=window_g,
            threshold=settings.global_login_fail_threshold,
        )


# ---------------------------------------------------------------------------
# KB2: BOLA scanning
# ---------------------------------------------------------------------------


def record_foreign_order_access(
    r: redis.Redis,
    *,
    src_ip: str | None,
    user_id: int,
    token_id: str | None,
    order_id: int,
    request_id: str,
    owned_count: int,
) -> None:
    """Ghi nhận truy cập đơn hàng KHÔNG thuộc user. Kiểm tra KB2 threshold.

    owned_count: tổng đơn hàng user thực sự sở hữu (Wazuh rule dùng để đánh giá mức
    nghiêm trọng: user có 2 đơn mà quét 50 ID lạ khác hẳn user có 500 đơn quét 5 ID).

    Gọi SAU khi đã xác nhận:
      - order tồn tại nhưng KHÔNG thuộc user
      - OBJECT_AUTHZ = off (Before profile: trả data bình thường, chỉ ghi behavior)
    KHÔNG gọi khi OBJECT_AUTHZ = on (After profile: đã chặn 403, không có data leak).
    """
    settings = get_settings()
    now = time.time()

    key = _key_kb2(user_id)
    window = settings.kb2_window_s
    member = str(order_id)
    with r.pipeline(transaction=True) as pipe:
        pipe.zremrangebyscore(key, "-inf", now - window)
        # ZADD member = order_id: cùng order truy cập nhiều lần chỉ đếm 1 ID lạ
        pipe.zadd(key, {member: now})
        pipe.zcard(key)
        pipe.expire(key, window)
        _, _, foreign_count, _ = pipe.execute()

    if foreign_count >= settings.kb2_foreign_orders_threshold:
        logging_json.log_behavior(
            request_id=request_id,
            src_ip=src_ip,
            event_type="bola_suspect",
            user_id=user_id,
            token_id=token_id,
            count=foreign_count,
            window_s=window,
            threshold=settings.kb2_foreign_orders_threshold,
            owned_count=owned_count,
        )
