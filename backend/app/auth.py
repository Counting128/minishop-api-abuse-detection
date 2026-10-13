"""Đăng nhập, refresh, logout và dependency get_current_user (CLAUDE.md §6, §7, §15.2–§15.4, §15.6).

Profile Before: rotation và DPoP chưa cài (để khung + TODO); bật cờ thì báo lỗi rõ ràng
thay vì âm thầm chạy như Before.
Log: chỉ ghi token_id (jti); không bao giờ ghi mật khẩu, access/refresh token, cookie.
Dòng auth action refresh/logout chỉ ghi khi thao tác thành công (docs/log-format.md).
"""

from typing import Annotated

import redis
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import logging_json, security
from app.config import Settings, get_settings
from app.db import get_db
from app.models import User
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


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int


def _unauthorized() -> HTTPException:
    # Cùng một body/header cho mọi lý do: không lộ tài khoản có tồn tại, bị khóa hay sai mật khẩu (§15.2).
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="invalid credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _src_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _request_id(request: Request) -> str:
    return request.state.request_id


def _issue_access(request: Request, r: redis.Redis, user_id: int, family_id: str) -> TokenResponse:
    token, jti = security.issue_access_token(user_id)
    security.link_access_token(r, family_id, jti)
    request.state.user_id = user_id
    request.state.token_id = jti
    return TokenResponse(access_token=token, expires_in=get_settings().access_token_ttl_s)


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
        return _unauthorized()

    user = db.scalar(select(User).where(User.username == body.username))
    if user is None:
        security.verify_password(security.dummy_password_hash(), body.password)
        raise fail("unknown_user")

    # Luôn verify (kể cả khi đang khóa) để thời gian phản hồi như nhau.
    password_ok = security.verify_password(user.password_hash, body.password)
    # Khóa xét trước kết quả mật khẩu: locked không tính vào stuffing_suspect (§15.2).
    if security.is_user_locked(r, user.id):
        raise fail("locked", user.id)
    if not password_ok:
        raise fail("wrong_password", user.id)

    family_id = security.new_family_id()
    _set_refresh_cookie(response, security.create_refresh_token(r, user.id, family_id))
    token = _issue_access(request, r, user.id, family_id)
    logging_json.log_auth(
        request_id=_request_id(request),
        src_ip=_src_ip(request),
        action="login",
        username=user.username,
        login_result="success",
        user_id=user.id,
    )
    return token


@router.post("/refresh")
def refresh(request: Request, db: DbSession, r: Redis, refresh_token: RefreshCookie = None) -> TokenResponse:
    if get_settings().token_rotation:
        # TODO(rotation): RFC 9700 §4.14.2 – cấp refresh mới, vô hiệu token cũ nhưng nhớ quan hệ;
        # token đã vô hiệu bị dùng lại → revoke_family ngay + log_behavior(refresh_reuse). Prompt riêng.
        raise NotImplementedError("TOKEN_ROTATION=on chưa được cài")

    record = security.lookup_refresh_token(r, refresh_token) if refresh_token else None
    if record is None:
        raise _unauthorized()
    user = db.get(User, record.user_id)
    if user is None or security.is_refresh_revoked(r, record):
        raise _unauthorized()

    # INTENTIONAL-VULN (Before): TOKEN_ROTATION=off – không xoay vòng, refresh token dùng lại được
    # tới hết TTL và không phát hiện tái sử dụng (§15.6). Cookie giữ nguyên.
    token = _issue_access(request, r, user.id, record.family_id)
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


def _extract_access_token(request: Request, settings: Settings) -> str | None:
    header = request.headers.get("authorization")
    if header is not None:
        scheme, _, value = header.partition(" ")
        if scheme.lower() != "bearer":
            return None
        return value.strip() or None
    if settings.token_in_url:
        # INTENTIONAL-VULN (Before): TOKEN_IN_URL=on – nhận access token qua ?access_token=,
        # token lộ qua Referer/lịch sử trình duyệt (KB3a). Cờ off thì không bao giờ đọc query.
        return request.query_params.get("access_token")
    return None


def get_current_user(request: Request, db: DbSession, r: Redis) -> User:
    settings = get_settings()
    if settings.dpop:
        # TODO(DPoP): yêu cầu scheme DPoP + header DPoP, kiểm proof đủ các bước §7, khớp cnf.jkt.
        raise NotImplementedError("DPOP=on chưa được cài")

    raw = _extract_access_token(request, settings)
    if not raw:
        raise _unauthorized()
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
    user = db.get(User, claims.user_id)
    if user is None:
        raise _unauthorized()
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
