"""Đăng nhập, refresh, logout và dependency get_current_user (CLAUDE.md §6, §7, §15.2–§15.4, §15.6).

TOKEN_ROTATION: refresh token dùng một lần, dùng lại → khai tử family (RFC 9700).
DPOP: login/refresh/mọi API phải kèm proof; access và refresh token gắn với khóa của client (RFC 9449, app/dpop.py).
Log: chỉ ghi token_id (jti); không bao giờ ghi mật khẩu, access/refresh token, cookie.
Dòng auth action refresh/logout chỉ ghi khi thao tác thành công (docs/log-format.md).
"""

from collections.abc import Callable
from typing import Annotated

import redis
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import behavior, dpop, logging_json, security
from app.config import get_settings
from app.db import get_db
from app.models import ROLES, User
from app.routers.schemas import EMAIL_PATTERN, MeOut
from app.security import get_redis

REFRESH_COOKIE = "refresh_token"
# §15.3: Path=/auth để cookie đến được cả /auth/refresh và /auth/logout.
REFRESH_COOKIE_PATH = "/auth"

router = APIRouter(prefix="/auth", tags=["auth"])

DbSession = Annotated[Session, Depends(get_db)]
Redis = Annotated[redis.Redis, Depends(get_redis)]
RefreshCookie = Annotated[str | None, Cookie(alias=REFRESH_COOKIE)]


class LoginBody(BaseModel):
    username: str = Field(max_length=128)
    password: str = Field(max_length=1024)


class RegisterBody(BaseModel):
    # Nghiêm ở CẢ HAI trạng thái cờ (§16.4): trường lạ như "role" → 422. Mass assignment chỉ để ở
    # PATCH /api/me (KB4), không để ở đây.
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=1024)
    full_name: str = Field(min_length=1, max_length=128)
    email: str = Field(max_length=255, pattern=EMAIL_PATTERN)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int


LOCKED_DETAIL = (
    "Tài khoản của bạn đã bị tạm khóa do phát hiện hoạt động bất thường. "
    "Vui lòng liên hệ CSKH để được hỗ trợ mở khóa."
)


def _unauthorized() -> HTTPException:
    # Cùng một body/header cho mọi lý do: không lộ tài khoản có tồn tại, bị khóa, sai mật khẩu hay sai proof (§15.2).
    scheme = f'DPoP algs="{dpop.PROOF_ALG}"' if get_settings().dpop else "Bearer"
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="invalid credentials",
        headers={"WWW-Authenticate": scheme},
    )


def _proof_jkt(request: Request, r: redis.Redis, access_token: str | None = None) -> str | None:
    """DPOP=on: kiểm header DPoP của request, trả jkt của khóa client. DPOP=off: bỏ qua header, trả None."""
    if not get_settings().dpop:
        return None
    try:
        return dpop.verify_proof(
            r, request.headers.get("dpop"), method=request.method, path=request.url.path, access_token=access_token
        )
    except dpop.InvalidProof:
        raise _unauthorized() from None


def _src_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _request_id(request: Request) -> str:
    return request.state.request_id


def log_role_change(request: Request, *, actor_user_id: int, target_user_id: int, old_role: str, new_role: str) -> None:
    """Ghi audit role_change kèm route gây ra (docs/authz.md §16.6). Dùng chung cho /api/me và trang admin."""
    logging_json.log_audit(
        request_id=_request_id(request),
        src_ip=_src_ip(request),
        event_type="role_change",
        actor_user_id=actor_user_id,
        target_user_id=target_user_id,
        old_role=old_role,
        new_role=new_role,
        route=request.scope["route"].path,
    )


def _log_refresh_reuse(request: Request, record: security.RefreshRecord) -> None:
    """Sự kiện refresh_reuse (docs/log-format.md). Ghi ở mọi trạng thái BEHAVIOR_MODULE: phát hiện là một
    phần của rotation, không phải của module đếm. count/threshold = 1, window_s = 0: một lần dùng lại đã
    là bằng chứng chắc chắn, không cần ngưỡng. Không ghi token hay hash của nó, chỉ family_id."""
    request.state.user_id = record.user_id
    logging_json.log_behavior(
        request_id=_request_id(request),
        src_ip=_src_ip(request),
        event_type="refresh_reuse",
        user_id=record.user_id,
        token_id=None,
        count=1,
        window_s=0,
        threshold=1,
        family_id=record.family_id,
    )


def _log_refresh_key_mismatch(request: Request, record: security.RefreshRecord) -> None:
    """Sự kiện refresh_key_mismatch (H6, tuần 8): refresh token đã gắn khóa được gửi KHÔNG kèm proof, hoặc kèm proof
    ký bằng khóa KHÁC khóa đã gắn lúc đăng nhập. Trình duyệt thật luôn giữ khóa của nó (WebCrypto, không xuất được)
    và luôn gửi proof, nên đây là cookie bị đánh cắp đem dùng từ máy khác (KB3b ở After). DPoP đã chặn (401) nên không khai tử family: nạn nhân giữ
    phiên. Ghi ở mọi trạng thái BEHAVIOR_MODULE, như refresh_reuse; count/threshold = 1, window_s = 0."""
    request.state.user_id = record.user_id
    logging_json.log_behavior(
        request_id=_request_id(request),
        src_ip=_src_ip(request),
        event_type="refresh_key_mismatch",
        user_id=record.user_id,
        token_id=None,
        count=1,
        window_s=0,
        threshold=1,
        family_id=record.family_id,
    )


def _issue_access(request: Request, r: redis.Redis, user_id: int, family_id: str, jkt: str | None) -> TokenResponse:
    token, jti = security.issue_access_token(user_id, jkt)
    security.link_access_token(r, family_id, jti)
    request.state.user_id = user_id
    request.state.token_id = jti
    # token_type "DPoP" báo client phải gửi "Authorization: DPoP" kèm proof (RFC 9449 §5).
    return TokenResponse(
        access_token=token, token_type="DPoP" if jkt else "Bearer", expires_in=get_settings().access_token_ttl_s
    )


def _set_refresh_cookie(response: Response, raw: str) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        raw,
        max_age=get_settings().refresh_token_ttl_s,
        path=REFRESH_COOKIE_PATH,
        # Luôn Secure: lab luôn chạy HTTPS qua Nginx, không có cờ tắt.
        secure=True,
        httponly=True,
        samesite="strict",
    )


@router.post("/login")
def login(body: LoginBody, request: Request, response: Response, db: DbSession, r: Redis) -> TokenResponse:
    def fail(result: str, user_id: int | None = None) -> HTTPException:
        logging_json.log_auth(
            request_id=_request_id(request),
            src_ip=_src_ip(request),
            action="login",
            username=body.username,
            login_result=result,
            user_id=user_id,
        )
        # KB1: đếm login sai cho behavior module (chỉ wrong_password/unknown_user,
        # KHÔNG đếm locked — user bị khóa không phải lỗi đoán mật khẩu).
        if result in ("wrong_password", "unknown_user") and get_settings().behavior_module:
            src = _src_ip(request)
            if src is not None:
                behavior.record_login_failure(
                    r, src_ip=src, username=body.username, request_id=_request_id(request), login_result=result,
                )
        return _unauthorized()

    # DPoP: kiểm proof trước cả mật khẩu; refresh và access token cấp ra đều gắn với khóa này.
    try:
        jkt = _proof_jkt(request, r)
    except HTTPException:
        # Thiếu/sai proof (chốt tuần 5): CHỈ ghi log để đợt dò ở After không vô hình. Không đưa vào bộ đếm
        # hành vi — chưa tới bước kiểm mật khẩu nên không có rủi ro chiếm tài khoản, và user_id luôn null
        # (không tra DB, không lộ username có tồn tại hay không).
        fail("invalid_dpop")
        raise
    user = db.scalar(select(User).where(User.username == body.username))
    if user is None:
        security.verify_password(security.dummy_password_hash(), body.password)
        raise fail("unknown_user")

    # Luôn verify (kể cả khi đang khóa) để thời gian phản hồi như nhau.
    password_ok = security.verify_password(user.password_hash, body.password)
    # Khóa xét trước kết quả mật khẩu: locked không tính vào stuffing_suspect (§15.2).
    if security.is_user_locked(r, user.id):
        exc = fail("locked", user.id)
        # Tuần 9 (nhận xét demo KB2): chỉ khi mật khẩu ĐÚNG mới báo rõ "bị khóa" để chủ tài khoản biết liên hệ
        # CSKH. Sai mật khẩu vẫn 401 chung -> kẻ đoán mật khẩu không phân biệt được tài khoản bị khóa (§15.2).
        if password_ok:
            raise HTTPException(status_code=status.HTTP_423_LOCKED, detail=LOCKED_DETAIL)
        raise exc
    if not password_ok:
        raise fail("wrong_password", user.id)

    family_id = security.new_family_id()
    _set_refresh_cookie(response, security.create_refresh_token(r, user.id, family_id, jkt))
    token = _issue_access(request, r, user.id, family_id, jkt)
    logging_json.log_auth(
        request_id=_request_id(request),
        src_ip=_src_ip(request),
        action="login",
        username=user.username,
        login_result="success",
        user_id=user.id,
    )
    # KB1 (tuần 9): login thành công từ IP đang dò stuffing = tài khoản đã bị chiếm (stuffing_compromise).
    src = _src_ip(request)
    if get_settings().behavior_module and src is not None:
        behavior.record_login_success(r, src_ip=src, user_id=user.id, request_id=_request_id(request))
    return token


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterBody, request: Request, db: DbSession) -> MeOut:
    # Server ép role customer (§16.4); staff/manager/admin chỉ từ seed hoặc admin nâng quyền.
    user = User(
        username=body.username,
        password_hash=security.hash_password(body.password),
        role="customer",
        full_name=body.full_name,
        email=body.email,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        # Giới hạn đã biết (§16.7): username/email phải duy nhất nên 409 lộ "đã tồn tại". Gộp chung
        # một thông báo cho cả hai trường để không chỉ rõ trường nào trùng.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="username hoặc email đã được dùng"
        ) from None

    request.state.user_id = user.id
    # Chỉ ghi khi thành công (như refresh/logout); đăng ký trùng thấy qua dòng request status 409.
    logging_json.log_auth(
        request_id=_request_id(request), src_ip=_src_ip(request), action="register", username=user.username, user_id=user.id
    )
    return MeOut.model_validate(user)


@router.post("/refresh")
def refresh(
    request: Request, response: Response, db: DbSession, r: Redis, refresh_token: RefreshCookie = None
) -> TokenResponse:
    record = security.lookup_refresh_token(r, refresh_token) if refresh_token else None
    if record is None:
        raise _unauthorized()
    user = db.get(User, record.user_id)
    if user is None or security.is_refresh_revoked(r, record):
        raise _unauthorized()

    # DPoP: refresh token chỉ đổi được bởi đúng khóa đã đăng nhập. Kiểm TRƯỚC rotation: kẻ có cookie bị lộ
    # mà không có khóa riêng thì không đụng được tới token (không đốt được nó, không kích được khai tử family).
    # H6 (tuần 8): token ĐÃ gắn khóa mà không được chứng minh bằng đúng khóa đó -> ghi refresh_key_mismatch. Hai
    # trường hợp: KHÔNG có header DPoP (frontend thật luôn gửi) hoặc proof hợp lệ nhưng ký bằng khóa KHÁC. Proof có
    # mặt nhưng hỏng (iat lệch giờ, jti lặp khi gửi lại) không ghi: có thể là lỗi của client thật. Token cấp lúc
    # DPOP=off (record.jkt None) rồi bật DPOP cũng không ghi.
    key_bound = record.jkt is not None
    if key_bound and get_settings().dpop and request.headers.get("dpop") is None:
        _log_refresh_key_mismatch(request, record)
        raise _unauthorized()
    jkt = _proof_jkt(request, r)
    if jkt is not None and jkt != record.jkt:
        if key_bound:
            _log_refresh_key_mismatch(request, record)
        raise _unauthorized()

    if get_settings().token_rotation:
        # After (RFC 9700 §4.14.2): mỗi refresh token chỉ dùng được MỘT lần, rồi đổi lấy token mới cùng family.
        if not security.mark_refresh_used(r, record):
            # Token đã bị xoay mà vẫn có người dùng lại: nạn nhân và kẻ cắp đang giữ cùng một token, không biết
            # ai là ai → khai tử cả family NGAY (không chờ Wazuh), cả bên vừa nhận token mới (KB3b).
            security.revoke_family(r, record.family_id)
            _log_refresh_reuse(request, record)
            raise _unauthorized()
        _set_refresh_cookie(response, security.create_refresh_token(r, user.id, record.family_id, jkt))
    # INTENTIONAL-VULN (Before): TOKEN_ROTATION=off – không xoay vòng, refresh token dùng lại được
    # tới hết TTL và không phát hiện tái sử dụng (§15.6). Cookie giữ nguyên.

    token = _issue_access(request, r, user.id, record.family_id, jkt)
    logging_json.log_auth(
        request_id=_request_id(request), src_ip=_src_ip(request), action="refresh", username=user.username, user_id=user.id
    )
    return token


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, db: DbSession, r: Redis, refresh_token: RefreshCookie = None) -> Response:
    record = security.lookup_refresh_token(r, refresh_token) if refresh_token else None
    if record is not None:
        # Luôn thu hồi cả family, bất kể TOKEN_ROTATION (§15.3).
        security.revoke_family(r, record.family_id)
        user = db.get(User, record.user_id)
        logging_json.log_auth(
            request_id=_request_id(request),
            src_ip=_src_ip(request),
            action="logout",
            username=user.username if user else None,
            user_id=record.user_id,
        )

    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_COOKIE_PATH, secure=True, httponly=True, samesite="strict")
    return response


def _extract_access_token(request: Request) -> tuple[str, str] | None:
    """Trả (scheme viết thường, token) từ header Authorization, hoặc None.

    Access token CHỈ nhận qua header Authorization; KHÔNG bao giờ đọc từ query (?access_token=):
    token trên URL rò qua Referer/lịch sử/log nên app không hỗ trợ cách đó ở mọi trạng thái cờ."""
    header = request.headers.get("authorization")
    if header is None:
        return None
    scheme, _, value = header.partition(" ")
    value = value.strip()
    return (scheme.lower(), value) if value else None


def _log_access_key_mismatch(request: Request, claims: security.AccessClaims) -> None:
    """Sự kiện access_key_mismatch (tuần 9, đối xứng refresh_key_mismatch): access token ĐÃ gắn khóa (cnf.jkt) được
    dùng không kèm proof, dùng như Bearer, hoặc kèm proof hợp lệ nhưng ký bằng khóa KHÁC. Trình duyệt thật luôn ký
    proof bằng khóa của nó, nên đây là token bị trộm đem phát lại từ máy khác (KB3a After). DPoP đã chặn (401):
    chỉ ghi để Wazuh cảnh báo (100232), không thu hồi phiên của nạn nhân. Ghi ở mọi trạng thái BEHAVIOR_MODULE."""
    logging_json.log_behavior(
        request_id=_request_id(request),
        src_ip=_src_ip(request),
        event_type="access_key_mismatch",
        user_id=claims.user_id,
        token_id=claims.jti,
        count=1,
        window_s=0,
        threshold=1,
    )


def get_current_user(request: Request, db: DbSession, r: Redis) -> User:
    settings = get_settings()
    parsed = _extract_access_token(request)
    # DPOP=on chỉ nhận scheme DPoP: token gắn khóa không được dùng như Bearer (RFC 9449 §7.1). Scheme Bearer vẫn được
    # kiểm chữ ký bên dưới, CHỈ để ghi access_key_mismatch nếu đó là token đã gắn khóa; kết quả vẫn là 401.
    allowed = ("dpop", "bearer") if settings.dpop else ("bearer",)
    if parsed is None or parsed[0] not in allowed:
        raise _unauthorized()
    scheme, raw = parsed
    try:
        claims = security.verify_access_token(raw)
    except security.InvalidToken:
        # Không đặt request.state: claims của token giả do kẻ tấn công tự viết, ghi vào log sẽ đổ tội cho user khác.
        raise _unauthorized() from None

    # Chữ ký và exp đã hợp lệ: ghi user_id/token_id vào log request kể cả khi bị từ chối bên dưới,
    # để Wazuh thấy ai đang phát lại token đã bị thu hồi.
    request.state.user_id = claims.user_id
    request.state.token_id = claims.jti

    if security.is_access_revoked(r, claims):
        raise _unauthorized()
    if settings.dpop:
        # Token phải gắn khóa (cnf.jkt) và proof phải ký bằng đúng khóa đó, cho đúng token này (ath).
        # Token cấp lúc DPOP=off (không có jkt) bị từ chối nhưng không phải bằng chứng bị trộm: không ghi sự kiện.
        if claims.jkt is None:
            raise _unauthorized()
        # Token gắn khóa mà dùng như Bearer hoặc thiếu header DPoP: máy phát lại không có khóa (KB3a After).
        if scheme != "dpop" or request.headers.get("dpop") is None:
            _log_access_key_mismatch(request, claims)
            raise _unauthorized()
        # Proof có mặt nhưng hỏng (lệch giờ, jti lặp) -> _proof_jkt ném 401, không ghi: có thể là lỗi client thật.
        if _proof_jkt(request, r, access_token=raw) != claims.jkt:
            _log_access_key_mismatch(request, claims)
            raise _unauthorized()
    user = db.get(User, claims.user_id)
    if user is None:
        raise _unauthorized()
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*roles: str) -> Callable[[User], User]:
    """Dependency kiểm quyền chức năng (§16.2): gắn trên route, liệt kê TƯỜNG MINH role được phép.

    Role đọc từ DB qua get_current_user (KHÔNG nằm trong JWT): hạ quyền có hiệu lực ngay request sau.
    Sai role → 403 (endpoint tồn tại không phải bí mật); khác với quyền đối tượng trả 404.
    """
    unknown = set(roles) - set(ROLES)
    if not roles or unknown:
        raise ValueError(f"require_role cần role hợp lệ, nhận {roles!r}")

    def dependency(user: CurrentUser) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return user

    return dependency
