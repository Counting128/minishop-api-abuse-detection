"""Tạo 2 app FastAPI chạy trong cùng một process (xem app/run.py, CLAUDE.md §6).

- create_app(): app chính, cổng 8000, sau Nginx.
- create_internal_app(): app internal, cổng 8081, chỉ cho script active response.

Hiện có: /health, router /auth, middleware log request, Referrer-Policy theo cờ TOKEN_IN_URL.
Router tài nguyên và module hành vi sẽ mount ở đây.
"""

import secrets
import time
import uuid
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import auth, logging_json
from app.routers import admin, internal, me, orders, products
from app.config import get_settings

# Không ghi log_type:request cho các path này (so khớp nguyên path): HEALTHCHECK của Docker
# gọi /health mỗi 10 giây, còn trang tài liệu không thuộc kịch bản nào; ghi vào chỉ làm Wazuh
# phải lọc rác. Mọi path khác (kể cả path lạ trả 404) đều được ghi.
UNLOGGED_PATHS = frozenset({"/health", "/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"})

MAX_OBJECT_ID_LEN = 64


def _object_id(scope: Scope) -> int | str | None:
    """Path param 'id' (ID đơn hàng). Không phải số (ffuf gửi rác) thì giữ chuỗi, cắt bớt."""
    value = scope.get("path_params", {}).get("id")
    if value is None or isinstance(value, int):
        return value
    if value.isascii() and value.isdigit() and len(value) <= 18:
        return int(value)
    return value[:MAX_OBJECT_ID_LEN]


def _user_agent(scope: Scope) -> str | None:
    # Chỉ đọc đúng header User-Agent; KHÔNG đụng Authorization/Cookie (CLAUDE.md §8).
    for name, value in scope["headers"]:
        if name == b"user-agent":
            return value.decode("latin-1")
    return None


class RequestLogMiddleware:
    """Ghi một dòng log_type:request cho mỗi request HTTP (CLAUDE.md §8).

    Viết dạng ASGI thuần thay vì BaseHTTPMiddleware: bọc send để lấy status thật gửi về
    client, và handler ném lỗi thì vẫn ghi status 500 rồi để lỗi đi tiếp.

    Sinh request_id (uuid4) và đặt vào request.state.request_id trước khi gọi handler;
    auth đặt request.state.user_id / token_id, middleware đọc lại sau khi xử lý xong.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in UNLOGGED_PATHS:
            await self.app(scope, receive, send)
            return

        state: dict[str, Any] = scope.setdefault("state", {})
        request_id = str(uuid.uuid4())
        state["request_id"] = request_id
        response_status = 500  # handler ném lỗi trước khi gửi response -> ServerErrorMiddleware trả 500
        start = time.perf_counter()

        async def send_with_status(message: Message) -> None:
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_with_status)
        finally:
            route = scope.get("route")
            logging_json.log_request(
                request_id=request_id,
                # uvicorn chạy proxy_headers nên client là IP Nginx forward lên (CLAUDE.md §8)
                src_ip=scope["client"][0] if scope.get("client") else None,
                user_id=state.get("user_id"),
                token_id=state.get("token_id"),
                method=scope["method"],
                # scope["path"] không chứa query string (?access_token=..., CLAUDE.md §15.8)
                path=scope["path"],
                route=getattr(route, "path", None),
                object_id=_object_id(scope),
                status=response_status,
                latency_ms=round((time.perf_counter() - start) * 1000, 2),
                user_agent=_user_agent(scope),
            )


class ReferrerPolicyMiddleware:
    """Khi TOKEN_IN_URL=on, thêm Referrer-Policy: unsafe-url vào mọi response (CLAUDE.md §15.7).

    Đọc cờ theo từng request (không đọc lúc tạo app) để create_app() không cần Settings.
    Lưu ý: trình duyệt áp policy theo TRANG HTML đang mở; header này chỉ có tác dụng với trang
    do API phục vụ (xem docs/report-week1.md, mục KB3a).
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_policy(message: Message) -> None:
            if message["type"] == "http.response.start" and get_settings().token_in_url:
                # INTENTIONAL-VULN (Before): TOKEN_IN_URL=on – Referer gửi nguyên URL kèm
                # ?access_token= sang trang khác nguồn (ảnh tải từ Kali), token rò rỉ (KB3a).
                MutableHeaders(scope=message)["Referrer-Policy"] = "unsafe-url"
            await send(message)

        await self.app(scope, receive, send_with_policy)


def create_app() -> FastAPI:
    app = FastAPI(title="minishop")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(auth.router)
    app.include_router(products.router)
    app.include_router(orders.router)
    app.include_router(me.router)
    app.include_router(admin.router)

    app.add_middleware(ReferrerPolicyMiddleware)
    # Thêm middleware log SAU CÙNG để nó nằm ngoài cùng (add_middleware chèn lên đầu chồng),
    # đo trọn latency của mọi middleware khác.
    app.add_middleware(RequestLogMiddleware)
    return app


def _is_valid_internal_key(provided: str | None) -> bool:
    if provided is None:
        return False
    expected = get_settings().internal_api_key.get_secret_value()
    # So sánh hằng thời gian; encode vì compare_digest không nhận str có ký tự ngoài ASCII
    return secrets.compare_digest(provided.encode(), expected.encode())


def create_internal_app() -> FastAPI:
    app = FastAPI(title="minishop-internal", docs_url=None, redoc_url=None, openapi_url=None)

    # KHÔNG gắn RequestLogMiddleware: server internal không phát log_type:request để không lẫn
    # với traffic người dùng (CLAUDE.md §15.5).

    # Kiểm key bằng middleware, không bằng dependency: dependency chỉ chạy khi URL khớp route,
    # nên thiếu key sẽ ra 404 với route lạ và 401 với route thật -> dò được route nào tồn tại.
    # Middleware chặn MỌI request thiếu/sai key bằng 401 trước khi định tuyến.
    @app.middleware("http")
    async def require_internal_key(request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not _is_valid_internal_key(request.headers.get("x-internal-key")):
            return JSONResponse({"detail": "invalid internal key"}, status_code=status.HTTP_401_UNAUTHORIZED)
        return await call_next(request)

    app.include_router(internal.router)
    return app
