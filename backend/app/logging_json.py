"""Ghi log JSON cho Wazuh (CLAUDE.md §8, §15.8).

- File: <LOG_DIR>/app.json, mỗi sự kiện MỘT dòng JSON. Wazuh agent đọc bằng log_format json.
- Trường chung, luôn đứng đầu: timestamp (UTC, ISO 8601), log_type, request_id, src_ip.
- KHÔNG BAO GIỜ ghi mật khẩu, token đầy đủ, cookie, hash refresh token. Chỉ ghi token_id (jti).
  Vì vậy các hàm log_* chỉ nhận keyword cố định, không có **kwargs: không có đường nào để
  truyền nhầm một giá trị bí mật vào log.

Ghi thread-safe và không xen dòng: mỗi dòng ghi bằng một lần os.write trên fd mở O_APPEND
(kèm lock trong process). Với dòng ngắn hơn 4096 byte, O_APPEND cũng giữ dòng nguyên vẹn khi
process khác (ví dụ scripts/seed.py) ghi cùng file; các trường dài đều bị cắt bớt bên dưới.
"""

import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LOG_FILENAME = "app.json"

AUTH_ACTIONS = frozenset({"login", "refresh", "logout", "register"})
LOGIN_RESULTS = frozenset({"success", "wrong_password", "unknown_user", "locked", "invalid_dpop"})
BEHAVIOR_EVENTS = frozenset(
    {"stuffing_suspect", "stuffing_compromise", "login_fail_global", "bola_suspect", "foreign_object_read",
     "refresh_reuse", "refresh_key_mismatch", "access_key_mismatch", "mass_assignment_attempt"}
)
# Sự kiện gắn với một family refresh token (bắt buộc có family_id).
FAMILY_EVENTS = frozenset({"refresh_reuse", "refresh_key_mismatch"})
AUDIT_EVENTS = frozenset({"role_change", "account_unlock"})

# Cắt các trường do client điều khiển: chặn làm ngập log và giữ mỗi dòng < 4096 byte.
MAX_USER_AGENT_LEN = 512
MAX_USERNAME_LEN = 128

_lock = threading.Lock()
_fd: int | None = None


def setup(log_dir: Path) -> Path:
    """Mở (hoặc mở lại) file log. Gọi một lần lúc khởi động, trước khi nhận request."""
    global _fd
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / LOG_FILENAME
    # O_BINARY (chỉ có trên Windows): không đổi "\n" thành "\r\n" khi chạy test trên máy dev.
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o644)
    with _lock:
        old, _fd = _fd, fd
    if old is not None:
        os.close(old)
    return path


def close() -> None:
    global _fd
    with _lock:
        old, _fd = _fd, None
    if old is not None:
        os.close(old)


def _timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _write(log_type: str, request_id: str | None, src_ip: str | None, fields: dict[str, Any]) -> None:
    record = {"timestamp": _timestamp(), "log_type": log_type, "request_id": request_id, "src_ip": src_ip, **fields}
    line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    with _lock:
        if _fd is None:
            raise RuntimeError("logging_json.setup() chưa được gọi")
        os.write(_fd, line)


def _truncate(value: str | None, limit: int) -> str | None:
    return value[:limit] if value is not None else None


def log_request(
    *,
    request_id: str,
    src_ip: str | None,
    user_id: int | None,
    token_id: str | None,
    method: str,
    path: str,
    route: str | None,
    object_id: int | str | None,
    status: int,
    latency_ms: float,
    user_agent: str | None,
) -> None:
    _write(
        "request",
        request_id,
        src_ip,
        {
            "user_id": user_id,
            "token_id": token_id,
            "method": method,
            # Phòng hờ: không bao giờ ghi query string (?access_token=..., CLAUDE.md §15.8)
            "path": path.split("?", 1)[0],
            "route": route,
            "object_id": object_id,
            "status": status,
            "latency_ms": latency_ms,
            "user_agent": _truncate(user_agent, MAX_USER_AGENT_LEN),
        },
    )


def log_auth(
    *,
    request_id: str,
    src_ip: str | None,
    action: str,
    username: str | None,
    login_result: str | None = None,
    user_id: int | None = None,
) -> None:
    """login_result chỉ dùng cho action=login (bắt buộc); refresh/logout/register để None."""
    if action not in AUTH_ACTIONS:
        raise ValueError(f"action không hợp lệ: {action!r}")
    if action == "login":
        if login_result not in LOGIN_RESULTS:
            raise ValueError(f"login_result không hợp lệ cho login: {login_result!r}")
    elif login_result is not None:
        raise ValueError(f"login_result chỉ dùng cho action=login, không dùng cho {action!r}")
    _write(
        "auth",
        request_id,
        src_ip,
        {
            "action": action,
            "username": _truncate(username, MAX_USERNAME_LEN),
            "login_result": login_result,
            "user_id": user_id,
        },
    )


def log_behavior(
    *,
    request_id: str | None,
    src_ip: str | None,
    event_type: str,
    user_id: int | None,
    token_id: str | None,
    count: int,
    window_s: int,
    threshold: int,
    owned_count: int | None = None,
    family_id: str | None = None,
    rejected_fields: list[str] | None = None,
    object_id: int | None = None,
    owner_user_id: int | None = None,
    route: str | None = None,
) -> None:
    """owned_count bắt buộc với bola_suspect, family_id bắt buộc với refresh_reuse / refresh_key_mismatch,
    rejected_fields bắt buộc với mass_assignment_attempt, object_id + owner_user_id + route bắt buộc với
    foreign_object_read (CLAUDE.md §8, docs/log-format.md)."""
    if event_type not in BEHAVIOR_EVENTS:
        raise ValueError(f"event_type không hợp lệ: {event_type!r}")
    if (owned_count is not None) != (event_type == "bola_suspect"):
        raise ValueError("owned_count bắt buộc với bola_suspect và chỉ dùng cho bola_suspect")
    if (family_id is not None) != (event_type in FAMILY_EVENTS):
        raise ValueError("family_id bắt buộc với refresh_reuse/refresh_key_mismatch và chỉ dùng cho hai loại này")
    if (rejected_fields is not None) != (event_type == "mass_assignment_attempt"):
        raise ValueError("rejected_fields bắt buộc với mass_assignment_attempt và chỉ dùng cho mass_assignment_attempt")
    object_fields = (object_id, owner_user_id, route)
    if event_type == "foreign_object_read":
        if any(v is None for v in object_fields):
            raise ValueError("object_id, owner_user_id, route bắt buộc với foreign_object_read")
    elif any(v is not None for v in object_fields):
        raise ValueError("object_id, owner_user_id, route chỉ dùng cho foreign_object_read")

    fields: dict[str, Any] = {
        "event_type": event_type,
        "user_id": user_id,
        "token_id": token_id,
        "count": count,
        "window_s": window_s,
        "threshold": threshold,
    }
    if owned_count is not None:
        fields["owned_count"] = owned_count
    if family_id is not None:
        fields["family_id"] = family_id
    if rejected_fields is not None:
        # Chuỗi "a,b" thay vì mảng JSON: luật Wazuh so field dạng chuỗi. Chỉ là tên cột (tập hữu hạn của
        # model User), không phải giá trị client gửi, nên không cần cắt.
        fields["rejected_fields"] = ",".join(sorted(rejected_fields))
    if event_type == "foreign_object_read":
        # route là MẪU route của FastAPI (vd "/api/orders/{id}/invoice"), không phải path thật.
        fields.update(object_id=object_id, owner_user_id=owner_user_id, route=route)
    _write("behavior", request_id, src_ip, fields)


def log_audit(
    *,
    request_id: str,
    src_ip: str | None,
    event_type: str,
    actor_user_id: int,
    target_user_id: int,
    old_role: str,
    new_role: str,
    route: str,
) -> None:
    """Sự kiện thay đổi quyền (docs/authz.md §16.6). Ghi ở MỌI trạng thái cờ, không phụ thuộc BEHAVIOR_MODULE.

    route là mẫu route gây ra thay đổi: khác "/api/admin/users/{id}/role" nghĩa là leo quyền (KB4).
    """
    if event_type not in AUDIT_EVENTS:
        raise ValueError(f"event_type không hợp lệ: {event_type!r}")
    _write(
        "audit",
        request_id,
        src_ip,
        {
            "event_type": event_type,
            "actor_user_id": actor_user_id,
            "target_user_id": target_user_id,
            "old_role": old_role,
            "new_role": new_role,
            "route": route,
        },
    )


def log_account_unlock(*, request_id: str, src_ip: str | None, actor_user_id: int, target_user_id: int, route: str) -> None:
    """Admin mở khóa tài khoản (POST /api/admin/users/{id}/unlock, tuần 9). Cùng log_type=audit với role_change
    nhưng không có old_role/new_role. Wazuh 100270 cảnh báo level thấp để thấy ai mở khóa ai."""
    _write(
        "audit",
        request_id,
        src_ip,
        {
            "event_type": "account_unlock",
            "actor_user_id": actor_user_id,
            "target_user_id": target_user_id,
            "route": route,
        },
    )
