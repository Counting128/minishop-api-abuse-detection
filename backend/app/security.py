"""Mật khẩu, access token JWT và kho Redis cho refresh token / thu hồi (CLAUDE.md §7, §15.3, §15.4).

Không phụ thuộc FastAPI: auth.py (endpoint), internal router và seed.py cùng dùng.
KHÔNG ghi log ở đây; giá trị trả về là bí mật (refresh token thô, access token) thì chỉ
được đặt vào cookie/body, không bao giờ vào log.
"""

import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from functools import lru_cache

import jwt
import redis
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.config import get_settings

JWT_ALG = "ES256"

# --- Redis ---------------------------------------------------------------------------
# Toàn bộ tên key nằm ở đây. internal router (prompt sau) ghi revoke_after / locked.
#   rt:{sha256}              hash   user_id, family_id, iat         TTL refresh
#   rt_used:{sha256}         string "1": token đã bị xoay (rotation) TTL refresh
#   family:{fid}             set    sha256 các refresh token        TTL refresh
#   family:{fid}:jti         set    jti các access token đã cấp     TTL refresh
#   jti_family:{jti}         string family_id (§15.4)               TTL access
#   denylist:jti:{jti}       string "1"                             TTL access
#   user:revoke_after:{uid}  string epoch giây
#   user:locked:{uid}        string JSON {reason, rule_id, since} (tồn tại = đang khóa); TTL = khóa tạm,
#                            không TTL = khóa đến khi admin mở (tuần 9). Bản cũ ghi "1" vẫn đọc được.


def key_refresh(token_hash: str) -> str:
    return f"rt:{token_hash}"


def key_refresh_used(token_hash: str) -> str:
    return f"rt_used:{token_hash}"


def key_family(family_id: str) -> str:
    return f"family:{family_id}"


def key_family_jtis(family_id: str) -> str:
    return f"family:{family_id}:jti"


def key_jti_family(jti: str) -> str:
    return f"jti_family:{jti}"


def key_denylist(jti: str) -> str:
    return f"denylist:jti:{jti}"


def key_revoke_after(user_id: int) -> str:
    return f"user:revoke_after:{user_id}"


def key_locked(user_id: int) -> str:
    return f"user:locked:{user_id}"


@lru_cache
def get_redis() -> redis.Redis:
    """Client đồng bộ (endpoint đồng bộ chạy trong threadpool, giống SQLAlchemy). Test override bằng fakeredis."""
    return redis.Redis.from_url(get_settings().redis_url, decode_responses=True)


# --- Mật khẩu (Argon2) ----------------------------------------------------------------

_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


@lru_cache
def dummy_password_hash() -> str:
    """Hash giả để verify khi username không tồn tại: thời gian phản hồi của unknown_user và
    wrong_password như nhau, không dò được tài khoản nào tồn tại qua thời gian (§15.2)."""
    return _hasher.hash(secrets.token_urlsafe(16))


# --- Access token (JWT ES256) -------------------------------------------------------------


class InvalidToken(Exception):
    """Access token sai chữ ký, hết hạn, thiếu claim hoặc sai định dạng."""


@dataclass(frozen=True)
class AccessClaims:
    user_id: int
    jti: str
    iat: int
    exp: int
    # Thumbprint khóa DPoP mà token gắn với (claim cnf.jkt); None = token Bearer thường.
    jkt: str | None = None


def issue_access_token(user_id: int, jkt: str | None = None) -> tuple[str, str]:
    """Trả (token, jti). Claims: sub, jti, iat, exp; thêm cnf.jkt khi gắn với khóa DPoP (RFC 9449 §6)."""
    settings = get_settings()
    iat = int(time.time())
    jti = str(uuid.uuid4())
    # PyJWT kiểm sub phải là chuỗi.
    claims: dict[str, object] = {"sub": str(user_id), "jti": jti, "iat": iat, "exp": iat + settings.access_token_ttl_s}
    if jkt is not None:
        claims["cnf"] = {"jkt": jkt}
    return jwt.encode(claims, settings.jwt_private_key, algorithm=JWT_ALG), jti


def verify_access_token(raw: str) -> AccessClaims:
    try:
        claims = jwt.decode(
            raw,
            get_settings().jwt_public_key,
            algorithms=[JWT_ALG],
            options={"require": ["sub", "jti", "iat", "exp"]},
        )
        cnf = claims.get("cnf")
        return AccessClaims(
            user_id=int(claims["sub"]),
            jti=str(claims["jti"]),
            iat=int(claims["iat"]),
            exp=int(claims["exp"]),
            jkt=str(cnf["jkt"]) if isinstance(cnf, dict) and "jkt" in cnf else None,
        )
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise InvalidToken from exc


# --- Refresh token và thu hồi -------------------------------------------------------------


@dataclass(frozen=True)
class RefreshRecord:
    token_hash: str
    user_id: int
    family_id: str
    iat: int
    # Thumbprint khóa DPoP mà refresh token gắn với; None = cấp khi DPOP=off.
    jkt: str | None = None


def _sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_family_id() -> str:
    return str(uuid.uuid4())


def create_refresh_token(r: redis.Redis, user_id: int, family_id: str, jkt: str | None = None) -> str:
    """Sinh refresh token (chuỗi ngẫu nhiên, không phải JWT), chỉ lưu hash. Trả chuỗi thô để đặt cookie.

    jkt: gắn token với khóa DPoP của client (§4); refresh sau đó phải kèm proof ký bằng đúng khóa này.
    """
    ttl = get_settings().refresh_token_ttl_s
    raw = secrets.token_urlsafe(32)
    token_hash = _sha256(raw)
    mapping: dict[str, str | int] = {"user_id": user_id, "family_id": family_id, "iat": int(time.time())}
    if jkt is not None:
        mapping["jkt"] = jkt
    with r.pipeline(transaction=True) as pipe:
        pipe.hset(key_refresh(token_hash), mapping=mapping)
        pipe.expire(key_refresh(token_hash), ttl)
        pipe.sadd(key_family(family_id), token_hash)
        pipe.expire(key_family(family_id), ttl)
        pipe.execute()
    return raw


def lookup_refresh_token(r: redis.Redis, raw: str) -> RefreshRecord | None:
    token_hash = _sha256(raw)
    data = r.hgetall(key_refresh(token_hash))
    if not data:
        return None
    return RefreshRecord(
        token_hash=token_hash,
        user_id=int(data["user_id"]),
        family_id=data["family_id"],
        iat=int(data["iat"]),
        jkt=data.get("jkt"),
    )


def mark_refresh_used(r: redis.Redis, record: RefreshRecord) -> bool:
    """Đánh dấu refresh token đã bị xoay. True = lần dùng đầu; False = đã dùng rồi → TÁI SỬ DỤNG.

    SET NX nguyên tử: hai request refresh song song với cùng token thì đúng một request thắng, request
    còn lại bị coi là tái sử dụng. Token cũ (rt:{sha256}) KHÔNG bị xóa ở đây: phải giữ để lần dùng lại
    sau này còn tra được family mà thu hồi (RFC 9700 §4.14.2). Key riêng thay vì thêm field vào rt:{...}
    để không bao giờ tạo hash mồ côi nếu token vừa bị thu hồi giữa chừng.
    """
    ttl = get_settings().refresh_token_ttl_s
    return bool(r.set(key_refresh_used(record.token_hash), "1", nx=True, ex=ttl))


def link_access_token(r: redis.Redis, family_id: str, jti: str) -> None:
    """Nhớ access token thuộc family nào: thu hồi family thì denylist được cả access token."""
    settings = get_settings()
    with r.pipeline(transaction=True) as pipe:
        pipe.set(key_jti_family(jti), family_id, ex=settings.access_token_ttl_s)
        pipe.sadd(key_family_jtis(family_id), jti)
        pipe.expire(key_family_jtis(family_id), settings.refresh_token_ttl_s)
        pipe.execute()


def revoke_family(r: redis.Redis, family_id: str) -> None:
    """Xóa mọi refresh token của family và denylist mọi access token đã cấp từ family."""
    access_ttl = get_settings().access_token_ttl_s
    token_hashes = r.smembers(key_family(family_id))
    jtis = r.smembers(key_family_jtis(family_id))
    with r.pipeline(transaction=True) as pipe:
        for token_hash in token_hashes:
            pipe.delete(key_refresh(token_hash))
        # Access token sống tối đa access_ttl kể từ lúc cấp, nên giữ denylist chừng đó là đủ.
        for jti in jtis:
            pipe.set(key_denylist(jti), "1", ex=access_ttl)
        pipe.delete(key_family(family_id), key_family_jtis(family_id))
        pipe.execute()


def _revoked_by_time(issued_at: int, revoke_after: str | None) -> bool:
    # iat ≤ revoke_after → từ chối (CLAUDE.md §15.4). So sánh theo giây: token cấp trong cùng
    # giây với lệnh thu hồi cũng bị chặn.
    return revoke_after is not None and issued_at <= int(float(revoke_after))


def is_access_revoked(r: redis.Redis, claims: AccessClaims) -> bool:
    """3 kiểm tra §15.4: jti trong denylist, iat ≤ revoke_after của user, user đang bị khóa."""
    with r.pipeline(transaction=False) as pipe:
        pipe.exists(key_denylist(claims.jti))
        pipe.get(key_revoke_after(claims.user_id))
        pipe.exists(key_locked(claims.user_id))
        denied, revoke_after, locked = pipe.execute()
    return bool(denied) or bool(locked) or _revoked_by_time(claims.iat, revoke_after)


def is_user_locked(r: redis.Redis, user_id: int) -> bool:
    return bool(r.exists(key_locked(user_id)))


# Lý do khóa (tuần 9, mục 3): admin cần biết vì sao tài khoản bị khóa để xử lý đúng (bị chiếm thì bắt đổi mật khẩu,
# leo quyền thì hạ role, dò BOLA thì cảnh cáo). Tập cố định: không có chuỗi tự do nào từ alert vào Redis/UI.
LOCK_REASONS = frozenset({"account_compromise", "bola", "privilege_escalation", "unspecified"})


@dataclass(frozen=True)
class LockInfo:
    reason: str
    rule_id: str | None
    since: int | None
    # None = khóa đến khi admin mở (không TTL); số = giây còn lại của khóa tạm.
    expires_in_s: int | None


def lock_user(r: redis.Redis, user_id: int, *, ttl_s: int | None, reason: str, rule_id: str | None) -> int:
    """Khóa đăng nhập + vô hiệu mọi token hiện có (revoke_after, không TTL, §15.5). ttl_s=None: khóa đến khi admin mở.
    Trả mốc thời gian khóa (epoch giây)."""
    if reason not in LOCK_REASONS:
        raise ValueError(f"lý do khóa không hợp lệ: {reason!r}")
    now = int(time.time())
    value = json.dumps({"reason": reason, "rule_id": rule_id, "since": now})
    with r.pipeline(transaction=True) as pipe:
        pipe.set(key_locked(user_id), value, ex=ttl_s)
        pipe.set(key_revoke_after(user_id), now)
        pipe.execute()
    return now


def _parse_lock(raw: str | None, ttl: int) -> LockInfo | None:
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        reason = data["reason"] if data.get("reason") in LOCK_REASONS else "unspecified"
        rule_id, since = data.get("rule_id"), data.get("since")
    except (ValueError, TypeError, KeyError, AttributeError):
        # Giá trị cũ "1" (trước tuần 9) hoặc hỏng: vẫn là đang khóa, chỉ không rõ lý do.
        reason, rule_id, since = "unspecified", None, None
    return LockInfo(reason=reason, rule_id=rule_id, since=since, expires_in_s=ttl if ttl > 0 else None)


def get_lock_infos(r: redis.Redis, user_ids: list[int]) -> list[LockInfo | None]:
    """Trạng thái khóa của nhiều user trong một lượt Redis (trang quản lý user của admin)."""
    with r.pipeline(transaction=False) as pipe:
        for uid in user_ids:
            pipe.get(key_locked(uid))
            pipe.ttl(key_locked(uid))
        results = pipe.execute()
    return [_parse_lock(results[i], results[i + 1]) for i in range(0, len(results), 2)]


def is_refresh_revoked(r: redis.Redis, record: RefreshRecord) -> bool:
    """Refresh token còn trong Redis nhưng user đang khóa hoặc bị thu hồi sau lúc cấp token."""
    with r.pipeline(transaction=False) as pipe:
        pipe.exists(key_locked(record.user_id))
        pipe.get(key_revoke_after(record.user_id))
        locked, revoke_after = pipe.execute()
    return bool(locked) or _revoked_by_time(record.iat, revoke_after)
