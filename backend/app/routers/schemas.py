"""Request/response model cho các router tài nguyên (CLAUDE.md §6, docs/authz.md §16).

Response: Pydantic from_attributes, chỉ các field khai báo ở đây mới ra ngoài API, nên password_hash
của User KHÔNG BAO GIỜ bị serialize dù vô tình trả nguyên object.
Request: extra="forbid" → trường lạ trả 422, không âm thầm bỏ qua (ví dụ client gửi unit_price).
"""

from datetime import datetime
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator

# Kiểm hình dạng tối thiểu, không xác minh hộp thư (không thêm thư viện email-validator).
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

MAX_ITEMS_PER_ORDER = 20

Price = Annotated[Decimal, Field(gt=0, max_digits=10, decimal_places=2)]

# Phải khớp models.ROLES / models.ORDER_STATUSES (Literal cần giá trị viết tay; test_models kiểm khớp).
Role = Literal["customer", "staff", "manager", "admin"]
OrderStatus = Literal["pending", "paid", "shipped", "cancelled"]


class StrictBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- Request ---


class ProductIn(StrictBody):
    name: str = Field(min_length=1, max_length=128)
    price: Price


class OrderItemIn(StrictBody):
    product_id: int
    quantity: int = Field(ge=1, le=100)


class OrderCreate(StrictBody):
    # Chỉ product_id + quantity: đơn giá và tổng tiền do server lấy từ DB (§16.5).
    items: list[OrderItemIn] = Field(min_length=1, max_length=MAX_ITEMS_PER_ORDER)
    shipping_address: str = Field(min_length=1, max_length=255)

    @field_validator("items")
    @classmethod
    def _no_duplicate_products(cls, items: list[OrderItemIn]) -> list[OrderItemIn]:
        if len({i.product_id for i in items}) != len(items):
            raise ValueError("mỗi sản phẩm chỉ xuất hiện một lần, gộp số lượng lại")
        return items


class OrderStatusUpdate(StrictBody):
    # Chỉ trạng thái đi tiến; cancelled là việc của customer qua /cancel (§16.5).
    status: Literal["paid", "shipped"]


class MeUpdate(StrictBody):
    """PATCH /api/me khi PROPERTY_AUTHZ=on: whitelist đúng 2 trường (KB4, §16.6)."""

    full_name: str | None = Field(default=None, min_length=1, max_length=128)
    email: str | None = Field(default=None, max_length=255, pattern=EMAIL_PATTERN)


class RoleUpdate(StrictBody):
    role: Role


# --- Response ---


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


class StaffOrderSummaryOut(OrderSummaryOut):
    """Một dòng trong GET /api/orders (staff trở lên): thêm chủ đơn."""

    user_id: int


class InvoiceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    order_id: int
    status: str
    total: Decimal
    shipping_address: str
    created_at: datetime
    items: list[OrderItemOut]


class MeOut(BaseModel):
    """Hồ sơ user: dùng cho /api/me, /auth/register và danh sách user của admin."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    full_name: str
    email: str
    role: str


class LockOut(BaseModel):
    """Vì sao và khóa tới bao giờ (tuần 9, mục 3). expires_in_s None = khóa đến khi admin mở."""

    reason: str
    rule_id: str | None
    since: datetime | None
    expires_in_s: int | None


class AdminUserOut(MeOut):
    """Một dòng trong trang quản lý user của admin: hồ sơ + đang bị khóa đăng nhập hay không (Redis user:locked)."""

    locked: bool
    lock: LockOut | None = None
