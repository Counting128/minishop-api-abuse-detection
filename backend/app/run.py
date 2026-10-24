"""Chạy 2 server uvicorn trong một process (CLAUDE.md §6): chính ở 8000, internal ở 8081.

Chạy bằng `python -m app.run` (qua docker-entrypoint.sh), nên cấu hình uvicorn đặt bằng
uvicorn.Config chứ không bằng cờ CLI.
"""

import asyncio
import contextlib
import json
import logging
import os
import signal
from collections.abc import Iterator

import uvicorn

from app import logging_json
from app.config import get_settings
from app.main import create_app, create_internal_app

PUBLIC_PORT = 8000
INTERNAL_PORT = 8081

logger = logging.getLogger("uvicorn.error")


class _Server(uvicorn.Server):
    """uvicorn.Server không tự bắt tín hiệu.

    Mặc định mỗi Server.serve() tự gắn handler SIGINT/SIGTERM bằng signal.signal rồi khôi phục
    handler cũ khi dừng; hai server cùng làm vậy thì đè handler của nhau. _serve_all() bắt tín
    hiệu một lần cho cả hai.
    """

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


async def _serve_all(servers: list[uvicorn.Server]) -> None:
    def handle_exit(sig: int, frame: object) -> None:
        # Lần đầu: dừng êm. Lần thứ hai (ví dụ Ctrl+C hai lần): dừng ngay.
        force = all(server.should_exit for server in servers)
        for server in servers:
            server.should_exit = True
            server.force_exit = server.force_exit or force

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, handle_exit)

    async def serve(server: uvicorn.Server) -> None:
        try:
            await server.serve()
        finally:
            # Một server dừng (lỗi bind cổng, tín hiệu, ...) thì dừng cả process,
            # không để container chạy "nửa vời" mà healthcheck vẫn báo ổn.
            for other in servers:
                other.should_exit = True

    await asyncio.gather(*(serve(server) for server in servers))


def main() -> None:
    # Đọc cấu hình trước khi mở cổng: thiếu cờ, secret mẫu, khóa sai -> dừng ngay tại đây.
    settings = get_settings()
    # Mở file log trước khi mở cổng: thư mục log không ghi được -> dừng ngay, không mất log lúc đo.
    logging_json.setup(settings.log_dir)

    forwarded_allow_ips = os.environ.get("FORWARDED_ALLOW_IPS")
    if not forwarded_allow_ips:
        raise SystemExit("FORWARDED_ALLOW_IPS chưa được đặt: hãy chạy qua docker-entrypoint.sh")

    public = _Server(
        uvicorn.Config(
            create_app(),
            host="0.0.0.0",
            port=PUBLIC_PORT,
            proxy_headers=True,
            forwarded_allow_ips=forwarded_allow_ips,
            server_header=False,
            # Access log của uvicorn in cả query string ra stdout: ở Before (TOKEN_IN_URL=on)
            # ?access_token= sẽ lọt vào docker logs (CLAUDE.md §8). app.json thay vai trò này.
            access_log=False,
        )
    )
    internal = _Server(
        uvicorn.Config(
            create_internal_app(),
            host="0.0.0.0",
            port=INTERNAL_PORT,
            # Script active response gọi thẳng từ Web Server, không qua proxy nào.
            proxy_headers=False,
            server_header=False,
            access_log=False,
        )
    )

    # Snapshot đi qua logger của uvicorn (docker logs), không vào app.json: app.json chỉ có
    # 3 log_type của CLAUDE.md §8.
    logger.info("Cấu hình khởi động: %s", json.dumps(settings.startup_snapshot(), ensure_ascii=False))
    logger.info("forwarded_allow_ips=%s", forwarded_allow_ips)

    asyncio.run(_serve_all([public, internal]))


if __name__ == "__main__":
    main()
