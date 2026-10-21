"""GET /api/me và /api/me/orders — dữ liệu của chính user đang đăng nhập (CLAUDE.md §5)."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import CurrentUser
from app.db import get_db
from app.models import Order
from app.routers.schemas import MeOut, OrderSummaryOut

router = APIRouter(prefix="/api", tags=["me"])

DbSession = Annotated[Session, Depends(get_db)]


@router.get("/me")
def get_me(user: CurrentUser) -> MeOut:
    # MeOut không khai báo password_hash nên trường này không bao giờ ra ngoài.
    return MeOut.model_validate(user)


@router.get("/me/orders")
def list_my_orders(user: CurrentUser, db: DbSession) -> list[OrderSummaryOut]:
    # Luôn lọc theo user hiện tại ở CẢ HAI trạng thái cờ (không phải lỗ hổng, không thuộc kịch bản):
    # frontend cần danh sách đơn của mình mà không phải dò /api/orders/{id} (sẽ giống hệt KB2).
    orders = db.scalars(select(Order).where(Order.user_id == user.id).order_by(Order.id.desc())).all()
    return [OrderSummaryOut.model_validate(o) for o in orders]
