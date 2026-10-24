"""Đơn hàng (CLAUDE.md §5, §15.9, docs/authz.md §16.3, §16.5).

Việc ĐẾM bola_suspect là của behavior.py (Thiện); ở đây chỉ phục vụ request. Middleware log đã lấy
object_id = path_params['id'] cho mọi route có {id}; trường route phân biệt xem/invoice/cancel/status.

Lỗ hổng cố ý chỉ ở GET /{id} (theo cờ OBJECT_AUTHZ) và /{id}/invoice (luôn mở). Đặt/hủy đơn và đổi
trạng thái kiểm quyền đúng ở CẢ HAI trạng thái cờ để kịch bản không lẫn (§16.3).
"""

from decimal import Decimal
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import CurrentUser, require_role
from app.config import get_settings
from app.db import get_db
from app.models import ORDER_STAFF_ROLES, Order, OrderItem, Product, User
from app.routers.schemas import (
    InvoiceOut,
    OrderCreate,
    OrderItemOut,
    OrderOut,
    OrderStatus,
    OrderStatusUpdate,
    StaffOrderSummaryOut,
)

router = APIRouter(prefix="/api/orders", tags=["orders"])

DbSession = Annotated[Session, Depends(get_db)]
Customer = Annotated[User, Depends(require_role("customer"))]
OrderStaff = Depends(require_role(*ORDER_STAFF_ROLES))

# Trạng thái đi tiến duy nhất được phép (§16.5); cancelled/shipped là trạng thái cuối.
NEXT_STATUS = {"pending": "paid", "paid": "shipped"}


def _get_order_or_404(db: Session, order_id: int) -> Order:
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="order not found")
    return order


def _conflict(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_order(body: OrderCreate, user: Customer, db: DbSession) -> OrderOut:
    ids = [item.product_id for item in body.items]
    products = {
        p.id: p for p in db.scalars(select(Product).where(Product.id.in_(ids), Product.is_active)).all()
    }
    missing = sorted(set(ids) - products.keys())
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"sản phẩm không tồn tại hoặc đã ngừng bán: {missing}",
        )

    order = Order(user_id=user.id, status="pending", total=Decimal(0), shipping_address=body.shipping_address)
    total = Decimal(0)
    for item in body.items:
        product = products[item.product_id]
        # Đơn giá lấy từ DB, KHÔNG từ client (§16.5); schema cũng không có trường giá để gửi.
        order.items.append(OrderItem(product=product, quantity=item.quantity, unit_price=product.price))
        total += Decimal(item.quantity) * product.price
    order.total = total
    db.add(order)
    db.commit()
    return OrderOut.model_validate(order)


@router.get("", dependencies=[OrderStaff])
def list_orders(
    db: DbSession,
    status_: Annotated[OrderStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[StaffOrderSummaryOut]:
    query = select(Order).order_by(Order.id.desc()).limit(limit).offset(offset)
    if status_ is not None:
        query = query.where(Order.status == status_)
    return [StaffOrderSummaryOut.model_validate(o) for o in db.scalars(query).all()]


@router.get("/{id}")
def get_order(id: int, user: CurrentUser, db: DbSession) -> OrderOut:
    order = _get_order_or_404(db, id)

    # After (OBJECT_AUTHZ=on): chỉ chủ đơn hoặc staff/manager/admin được xem; người khác nhận 404 để
    # không lộ đơn có tồn tại. Role xử lý đơn bỏ qua kiểm sở hữu (§15.9, §16.3).
    if get_settings().object_authz and user.role not in ORDER_STAFF_ROLES and order.user_id != user.id:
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


@router.post("/{id}/cancel")
def cancel_order(id: int, user: Customer, db: DbSession) -> OrderOut:
    order = _get_order_or_404(db, id)
    # Kiểm chủ đơn ở CẢ HAI trạng thái cờ (không thuộc kịch bản); sai chủ → 404 như GET /{id} After.
    if order.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="order not found")
    if order.status != "pending":
        raise _conflict(f"chỉ hủy được đơn pending, đơn đang {order.status}")
    order.status = "cancelled"
    db.commit()
    return OrderOut.model_validate(order)


@router.patch("/{id}/status", dependencies=[OrderStaff])
def update_order_status(id: int, body: OrderStatusUpdate, db: DbSession) -> OrderOut:
    order = _get_order_or_404(db, id)
    if NEXT_STATUS.get(order.status) != body.status:
        raise _conflict(f"không chuyển được {order.status} → {body.status}")
    order.status = body.status
    db.commit()
    return OrderOut.model_validate(order)
