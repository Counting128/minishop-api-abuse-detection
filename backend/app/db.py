"""Kết nối PostgreSQL (SQLAlchemy 2, đồng bộ, driver psycopg 3).

Engine tạo lười: import app.db / app.models không cần .env hay khóa JWT, nên test
không đụng DB (log, model trên SQLite) chạy được mà không dựng Settings.
Tạo bảng bằng Base.metadata.create_all, không dùng Alembic (CLAUDE.md §15.10).
"""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


@lru_cache
def get_engine() -> Engine:
    # Không bật echo: URL và câu lệnh có thể chứa dữ liệu nhạy cảm (CLAUDE.md §8).
    settings = get_settings()
    # Pool >= số thread của FastAPI (kiểm ở config.py), tránh tắc khi nhiều request đồng thời.
    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
    )


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """Dependency FastAPI: một Session cho mỗi request, tự đóng khi xong."""
    with get_sessionmaker()() as session:
        yield session


def init_db(engine: Engine | None = None) -> None:
    """Tạo bảng còn thiếu (không sửa bảng đã có). scripts/seed.py gọi hàm này."""
    import app.models  # noqa: F401  # đăng ký các bảng vào Base.metadata

    Base.metadata.create_all(engine or get_engine())
