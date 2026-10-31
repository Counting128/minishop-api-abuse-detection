"""Module phân tích hành vi — phát hiện bất thường theo cửa sổ trượt (CLAUDE.md §9).

Hai loại sự kiện, chỉ ghi khi BEHAVIOR_MODULE=on (caller kiểm tra cờ):

KB1  credential stuffing  — stuffing_suspect
    Cùng IP gửi login sai với NHIỀU username khác nhau trong cửa sổ.
    Redis sorted set member = username, score = epoch  →  ZCARD = distinct count.
    Ngưỡng: kb1_failed_usernames_threshold / kb1_window_s.

    Thêm global_login_fail: cùng IP gửi login sai TỔNG quá nhiều (đếm mọi lần, không
    distinct).  Cũng ghi stuffing_suspect nhưng dùng cặp ngưỡng riêng.

KB2  BOLA scanning  — bola_suspect
    Cùng user truy cập nhiều đơn hàng KHÔNG phải của mình trong cửa sổ (§15.9: gộp /{id} và
    /{id}/invoice, kể cả ID không tồn tại, ở CẢ HAI trạng thái cờ OBJECT_AUTHZ).
    Redis sorted set member = order_id (string), score = epoch  →  ZCARD = foreign count.
    Ngưỡng: kb2_foreign_orders_threshold / kb2_window_s.

refresh_reuse (KB3) không xử lý ở đây; security.mark_refresh_used() phát hiện bằng SET NX
và auth.py ghi log trực tiếp (CLAUDE.md §15.4).

Mỗi khóa phát cùng một sự kiện tối đa 1 lần mỗi cửa sổ (docs/behavior-module.md §1): vượt ngưỡng
rồi thì các lần sau trong cửa sổ chỉ đếm, không ghi thêm — tránh làm ngập log và Wazuh.

Chỉ đếm và ghi log, KHÔNG chặn. Redis lỗi thì bỏ qua lần đếm đó (ghi cảnh báo) chứ không làm hỏng
request: tầng hành vi là defense-in-depth, không được kéo sập login hay xem đơn.

Thread-safe: mọi đếm dùng Redis pipeline transaction, không có state Python nào ngoài hằng.
Key tự hết hạn: EXPIRE = window, không cần cron dọn.
Không phụ thuộc FastAPI: auth.py và orders.py gọi trực tiếp.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

import redis

from app import logging_json
from app.config import get_settings

logger = logging.getLogger(__name__)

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


def _key_emitted(counter_key: str) -> str:
    """Cờ "đã phát sự kiện" cho một bộ đếm; tự hết hạn sau một cửa sổ."""
    return f"behavior:emitted:{counter_key}"


# ---------------------------------------------------------------------------
# Đếm chung
# ---------------------------------------------------------------------------


def _count(r: redis.Redis, key: str, member: str, now: float, window: int) -> int:
    """Thêm member vào cửa sổ trượt của key, trả số member còn trong cửa sổ."""
    with r.pipeline(transaction=True) as pipe:
        pipe.zremrangebyscore(key, "-inf", now - window)
        pipe.zadd(key, {member: now})
        pipe.zcard(key)
        pipe.expire(key, window)
        _, _, count, _ = pipe.execute()
    return count


def _first_in_window(r: redis.Redis, counter_key: str, window: int) -> bool:
    """True đúng một lần mỗi cửa sổ cho counter_key (SET NX EX), các lần sau False."""
    return bool(r.set(_key_emitted(counter_key), "1", nx=True, ex=window))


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
    try:
        _record_login_failure(r, src_ip=src_ip, username=username, request_id=request_id)
    except redis.RedisError:
        logger.warning("behavior: Redis lỗi, bỏ qua lần đếm login sai", exc_info=True)


def _record_login_failure(r: redis.Redis, *, src_ip: str, username: str, request_id: str) -> None:
    settings = get_settings()
    now = time.time()

    # --- 1. Distinct usernames từ cùng IP ---
    key1 = _key_kb1(src_ip)
    window1 = settings.kb1_window_s
    # ZADD với member = username: cùng username chỉ update score, ZCARD vẫn đếm 1
    distinct_count = _count(r, key1, username, now, window1)

    if distinct_count >= settings.kb1_failed_usernames_threshold and _first_in_window(r, key1, window1):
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
    # member = request_id (uuid4, unique per request): mỗi lần fail đếm 1
    total_count = _count(r, key_g, request_id, now, window_g)

    if total_count >= settings.global_login_fail_threshold and _first_in_window(r, key_g, window_g):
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
    owned_count: Callable[[], int],
) -> None:
    """Ghi nhận truy cập đơn hàng KHÔNG thuộc user (kể cả ID không tồn tại). Kiểm tra KB2 threshold.

    owned_count: hàm trả tổng đơn hàng user thực sự sở hữu (Wazuh rule dùng để đánh giá mức
    nghiêm trọng: user có 2 đơn mà quét 50 ID lạ khác hẳn user có 500 đơn quét 5 ID). Truyền
    hàm để chỉ query DB khi thật sự ghi log.

    Gọi TRƯỚC khi kiểm quyền và kiểm tồn tại, ở CẢ HAI trạng thái cờ OBJECT_AUTHZ: After chặn
    bằng 404 nhưng việc token dò đơn của người khác vẫn là tín hiệu cần báo cho Wazuh (§15.9).
    """
    try:
        _record_foreign_order_access(
            r, src_ip=src_ip, user_id=user_id, token_id=token_id, order_id=order_id,
            request_id=request_id, owned_count=owned_count,
        )
    except redis.RedisError:
        logger.warning("behavior: Redis lỗi, bỏ qua lần đếm truy cập đơn lạ", exc_info=True)


def _record_foreign_order_access(
    r: redis.Redis,
    *,
    src_ip: str | None,
    user_id: int,
    token_id: str | None,
    order_id: int,
    request_id: str,
    owned_count: Callable[[], int],
) -> None:
    settings = get_settings()
    now = time.time()

    key = _key_kb2(user_id)
    window = settings.kb2_window_s
    # ZADD member = order_id: cùng order truy cập nhiều lần chỉ đếm 1 ID lạ
    foreign_count = _count(r, key, str(order_id), now, window)

    if foreign_count >= settings.kb2_foreign_orders_threshold and _first_in_window(r, key, window):
        logging_json.log_behavior(
            request_id=request_id,
            src_ip=src_ip,
            event_type="bola_suspect",
            user_id=user_id,
            token_id=token_id,
            count=foreign_count,
            window_s=window,
            threshold=settings.kb2_foreign_orders_threshold,
            owned_count=owned_count(),
        )
