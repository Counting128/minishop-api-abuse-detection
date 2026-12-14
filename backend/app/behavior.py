"""Module phân tích hành vi — phát hiện bất thường theo cửa sổ trượt (CLAUDE.md §9).

Các sự kiện dưới đây chỉ ghi khi BEHAVIOR_MODULE=on (caller kiểm tra cờ):

KB1  credential stuffing  — stuffing_suspect
    Cùng IP gửi login với NHIỀU username KHÔNG TỒN TẠI khác nhau trong cửa sổ (chỉ unknown_user, chốt tuần 5:
    wrong_password không tính, vì 5 người thật sau cùng một NAT gõ nhầm mật khẩu là đủ báo nhầm).
    Redis sorted set member = username, score = epoch  →  ZCARD = distinct count.
    Ngưỡng: kb1_failed_usernames_threshold / kb1_window_s.

KB1  tài khoản đã bị chiếm  — stuffing_compromise (tuần 9, nhận xét GVHD)
    Login THÀNH CÔNG từ một IP bị gắn cờ stuffing_suspect trong cùng cửa sổ KB1. Hai hướng: lúc IP bị gắn cờ thì
    truy ngược các lần login thành công trước đó từ IP này (tài khoản lộ TRƯỚC ngưỡng), và login thành công từ IP
    đã bị gắn cờ (trước khi Wazuh kịp chặn) thì ghi ngay. Mỗi (IP, user) một sự kiện mỗi cửa sổ.
    Redis sorted set behavior:kb1_ok:{ip}, member = user_id, score = epoch.

KB1  tín hiệu phụ  — login_fail_global (chốt điểm 3, tuần 4)
    TỔNG số login sai TOÀN HỆ THỐNG (mọi IP, mọi username) trong cửa sổ — bắt kiểu rải IP mà
    bộ đếm theo IP ở trên bỏ sót. Chỉ để cảnh báo: không có IP cụ thể nên không dùng chặn IP.
    Ngưỡng: global_login_fail_threshold / global_login_fail_window_s.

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
    """Sorted set {username: epoch}. Đếm distinct username KHÔNG TỒN TẠI mà IP thử đăng nhập."""
    return f"behavior:kb1:{src_ip}"


def _key_kb1_ok(src_ip: str) -> str:
    """Sorted set {user_id: epoch}. Các user login THÀNH CÔNG từ IP trong cửa sổ KB1 (stuffing_compromise)."""
    return f"behavior:kb1_ok:{src_ip}"


# Sorted set {request_id: epoch}. Đếm tổng login sai toàn hệ thống (một khóa duy nhất, không theo IP).
_KEY_GLOBAL_LOGIN = "behavior:global_login"


def _key_kb2(user_id: int) -> str:
    """Sorted set {order_id: epoch}. Đếm đơn hàng lạ user truy cập.

    Khóa theo user_id, không theo token_id (chốt điểm 3, tuần 4): với TOKEN_ROTATION mỗi lần refresh/login
    sinh jti mới, khóa theo token thì kẻ dò chỉ cần refresh là bộ đếm về 0. Log vẫn ghi token_id.
    """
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
    login_result: str,
) -> None:
    """Ghi nhận một lần login sai. Kiểm tra CẢ HAI ngưỡng KB1:

    1) stuffing_suspect: ≥ ngưỡng username KHÔNG TỒN TẠI khác nhau từ cùng IP — chỉ login_result
       "unknown_user" được đếm (chốt tuần 5, docs/behavior-module.md §3). Giới hạn đã biết: kẻ tấn công
       có sẵn danh sách username thật (password spraying) không bị tín hiệu này bắt, chỉ còn (2).
    2) login_fail_global: ≥ ngưỡng lần login sai trên toàn hệ thống (mọi IP cộng lại, cả unknown_user
       lẫn wrong_password) — vẫn thấy khi kẻ tấn công rải IP để mỗi IP ở dưới ngưỡng (1).

    Gọi SAU khi đã xác nhận login sai (wrong_password hoặc unknown_user).
    KHÔNG gọi cho "locked" (user bị khóa không phải lỗi đoán mật khẩu) hay "invalid_dpop" (chưa tới bước
    kiểm mật khẩu).
    """
    if login_result not in ("unknown_user", "wrong_password"):
        raise ValueError(f"login_result không được đếm: {login_result!r}")
    try:
        _record_login_failure(
            r, src_ip=src_ip, username=username, request_id=request_id, login_result=login_result
        )
    except redis.RedisError:
        logger.warning("behavior: Redis lỗi, bỏ qua lần đếm login sai", exc_info=True)


def _record_login_failure(
    r: redis.Redis, *, src_ip: str, username: str, request_id: str, login_result: str
) -> None:
    settings = get_settings()
    now = time.time()

    # --- 1. Distinct username KHÔNG TỒN TẠI từ cùng IP (wrong_password không vào bộ đếm này) ---
    if login_result == "unknown_user":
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
            # Tài khoản đã đăng nhập thành công từ IP này TRƯỚC khi vượt ngưỡng = đã bị chiếm.
            for member in r.zrangebyscore(_key_kb1_ok(src_ip), now - window1, "+inf"):
                _emit_compromise(r, src_ip=src_ip, user_id=int(member), request_id=request_id, window=window1)

    # --- 2. Tổng login fail toàn hệ thống ---
    key_g = _KEY_GLOBAL_LOGIN
    window_g = settings.global_login_fail_window_s
    # member = request_id (uuid4, unique per request): mỗi lần fail đếm 1
    total_count = _count(r, key_g, request_id, now, window_g)

    if total_count >= settings.global_login_fail_threshold and _first_in_window(r, key_g, window_g):
        # src_ip = IP của lần login sai làm vượt ngưỡng, KHÔNG phải khóa đếm (đừng chặn IP theo nó).
        logging_json.log_behavior(
            request_id=request_id,
            src_ip=src_ip,
            event_type="login_fail_global",
            user_id=None,
            token_id=None,
            count=total_count,
            window_s=window_g,
            threshold=settings.global_login_fail_threshold,
        )


def record_login_success(r: redis.Redis, *, src_ip: str, user_id: int, request_id: str) -> None:
    """Ghi nhận một lần login thành công cho stuffing_compromise. Gọi SAU khi login thành công.

    IP đang bị gắn cờ stuffing_suspect (cờ "đã phát" còn hạn) thì ghi stuffing_compromise ngay; nếu chưa, lưu lại
    để _record_login_failure truy ngược khi IP vượt ngưỡng sau đó."""
    try:
        settings = get_settings()
        window = settings.kb1_window_s
        _count(r, _key_kb1_ok(src_ip), str(user_id), time.time(), window)
        if r.exists(_key_emitted(_key_kb1(src_ip))):
            _emit_compromise(r, src_ip=src_ip, user_id=user_id, request_id=request_id, window=window)
    except redis.RedisError:
        logger.warning("behavior: Redis lỗi, bỏ qua lần ghi login thành công", exc_info=True)


def _emit_compromise(r: redis.Redis, *, src_ip: str, user_id: int, request_id: str, window: int) -> None:
    """stuffing_compromise: một sự kiện cho mỗi (IP, user) mỗi cửa sổ. count/threshold = 1: một lần đăng nhập thành
    công từ IP đang dò stuffing đã là bằng chứng; window_s = cửa sổ truy ngược."""
    if not _first_in_window(r, f"{_key_kb1_ok(src_ip)}:{user_id}", window):
        return
    logging_json.log_behavior(
        request_id=request_id,
        src_ip=src_ip,
        event_type="stuffing_compromise",
        user_id=user_id,
        token_id=None,
        count=1,
        window_s=window,
        threshold=1,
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
