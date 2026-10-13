"""GET /api/orders/{id} và /invoice (CLAUDE.md §6, §15.9).

Việc ĐẾM bola_suspect là của behavior.py (Thiện); ở đây chỉ phục vụ request. Middleware log đã lấy
object_id = path_params['id'] cho cả hai route, đủ cho module đếm sau.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth import CurrentUser
from app.config import get_settings
from app.db import get_db
from app.models import Order
from app.routers.schemas import InvoiceOut, OrderItemOut, OrderOut

router = APIRouter(prefix="/api/orders", tags=["orders"])

DbSession = Annotated[Session, Depends(get_db)]


def _get_order_or_404(db: Session, order_id: int) -> Order:
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="order not found")
    return order


@router.get("/{id}")
def get_order(id: int, user: CurrentUser, db: DbSession) -> OrderOut:
    order = _get_order_or_404(db, id)

    # After (OBJECT_AUTHZ=on): chỉ chủ đơn hoặc admin được xem; người khác nhận 404 để không lộ
    # đơn có tồn tại. Admin bỏ qua kiểm quyền (§15.9).
    if get_settings().object_authz and user.role != "admin" and order.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="order not found")
    # INTENTIONAL-VULN (Before): OBJECT_AUTHZ=off → user đã đăng nhập đọc được đơn của người khác
    # chỉ bằng cách đổi {id} (BOLA, KB2). Module hành vi phát hiện, không phải code này.

    return OrderOut.model_validate(order)


@router.get("/{id}/invoice")
def get_invoice(id: int, user: CurrentUser, db: DbSession) -> InvoiceOut:
    # INTENTIONAL-VULN (KB2 variant): CỐ Ý không kiểm quyền sở hữu ở CẢ HAI trạng thái cờ (kể cả
    # OBJECT_AUTHZ=on) — mô phỏng lập trình viên quên kiểm quyền ở một endpoint. Module hành vi
    # vẫn phát hiện truy cập BOLA dựa trên hành vi của token, không dựa vào việc endpoint có kiểm quyền.
    order = _get_order_or_404(db, id)
    return InvoiceOut(
        order_id=order.id,
        status=order.status,
        total=order.total,
        shipping_address=order.shipping_address,
        created_at=order.created_at,
        items=[OrderItemOut.model_validate(item) for item in order.items],
    )
