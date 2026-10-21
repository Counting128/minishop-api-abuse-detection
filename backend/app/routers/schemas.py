"""Response model cho các router tài nguyên (CLAUDE.md §6).

Dùng Pydantic from_attributes: chỉ các field khai báo ở đây mới ra ngoài API, nên password_hash
của User KHÔNG BAO GIỜ bị serialize dù vô tình trả nguyên object.
"""

from datetime import datetime
from decimal import Decimal

from pydantic import BaseModel, ConfigDict, computed_field


class ProductOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    price: Decimal


class OrderItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    product: ProductOut
    quantity: int
    unit_price: Decimal

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total(self) -> Decimal:
        # Nhân theo Decimal để không lọt float (sai số tiền).
        return Decimal(self.quantity) * self.unit_price


class OrderOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    status: str
    total: Decimal
    shipping_address: str
    created_at: datetime
    items: list[OrderItemOut]


class OrderSummaryOut(BaseModel):
    """Một dòng trong GET /api/me/orders; chi tiết món hàng lấy qua GET /api/orders/{id}."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    status: str
    total: Decimal
    created_at: datetime


class InvoiceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    order_id: int
    status: str
    total: Decimal
    shipping_address: str
    created_at: datetime
    items: list[OrderItemOut]


class MeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    full_name: str
    email: str
    role: str
