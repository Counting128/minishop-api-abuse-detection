"""Tạo 2 app FastAPI chạy trong cùng một process (xem app/run.py, CLAUDE.md §6).

- create_app(): app chính, cổng 8000, sau Nginx.
- create_internal_app(): app internal, cổng 8081, chỉ cho script active response.

Khung tuần 1: mới có /health. Router, middleware log và module hành vi sẽ mount ở đây.
"""

import secrets

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint

from app.config import get_settings


def create_app() -> FastAPI:
    app = FastAPI(title="minishop")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # TODO: middleware log JSON; include_router products, orders, me, auth
    return app


def _is_valid_internal_key(provided: str | None) -> bool:
    if provided is None:
        return False
    expected = get_settings().internal_api_key.get_secret_value()
    # So sánh hằng thời gian; encode vì compare_digest không nhận str có ký tự ngoài ASCII
    return secrets.compare_digest(provided.encode(), expected.encode())


def create_internal_app() -> FastAPI:
    app = FastAPI(title="minishop-internal", docs_url=None, redoc_url=None, openapi_url=None)

    # Kiểm key bằng middleware, không bằng dependency: dependency chỉ chạy khi URL khớp route,
    # nên thiếu key sẽ ra 404 với route lạ và 401 với route thật -> dò được route nào tồn tại.
    # Middleware chặn MỌI request thiếu/sai key bằng 401 trước khi định tuyến.
    @app.middleware("http")
    async def require_internal_key(request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not _is_valid_internal_key(request.headers.get("x-internal-key")):
            return JSONResponse({"detail": "invalid internal key"}, status_code=status.HTTP_401_UNAUTHORIZED)
        return await call_next(request)

    # TODO: include_router(internal.router) – POST /internal/revoke, POST /internal/lock
    return app
