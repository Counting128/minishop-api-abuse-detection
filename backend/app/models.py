"""SQLAlchemy models của mini shop (CLAUDE.md §1, §12).

Dữ liệu mẫu do scripts/seed.py sinh; file này chỉ định nghĩa bảng.
"""

from datetime import datetime
from decimal import Decimal

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Identity, Numeric, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base

Money = Numeric(10, 2)

# 4 role phẳng, không kế thừa ngầm (docs/authz.md §16.1).
ROLES = ("customer", "staff", "manager", "admin")
# Role được xem/xử lý đơn của mọi người (docs/authz.md §16.3).
ORDER_STAFF_ROLES = ("staff", "manager", "admin")
# Role được thêm/sửa/xóa sản phẩm.
PRODUCT_ADMIN_ROLES = ("manager", "admin")

ORDER_STATUSES = ("pending", "paid", "shipped", "cancelled")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(f"role IN ({', '.join(repr(r) for r in ROLES)})", name="ck_users_role"),
    )

    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    # Chuỗi Argon2 (argon2-cffi) đã gồm salt và tham số. KHÔNG bao giờ lưu mật khẩu rõ.
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="customer", server_default="customer")
    # Chỉ đánh dấu dữ liệu lab KB1 (5 user mật khẩu yếu, CLAUDE.md §12); logic app không dựa vào cờ này.
    is_weak: Mapped[bool] = mapped_column(default=False, server_default="false")
    full_name: Mapped[str] = mapped_column(String(128))
    email: Mapped[str] = mapped_column(String(255), unique=True)

    orders: Mapped[list["Order"]] = relationship(back_populates="user")


class Product(Base):
    __tablename__ = "products"

    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    price: Mapped[Decimal] = mapped_column(Money)
    # Soft delete: order_items tham chiếu products, xóa thật làm gãy FK và hỏng hóa đơn cũ (§16.5).
    is_active: Mapped[bool] = mapped_column(default=True, server_default="true")


class Order(Base):
    __tablename__ = "orders"
    __table_args__ = (
        CheckConstraint(f"status IN ({', '.join(repr(s) for s in ORDER_STATUSES)})", name="ck_orders_status"),
    )

    # ID số nguyên tăng dần, KHÔNG dùng UUID: KB2 (BOLA) cần dò được ID (CLAUDE.md §12).
    # Việc ID đan xen giữa các user là do seed.py chèn đơn theo thứ tự xáo trộn.
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    total: Mapped[Decimal] = mapped_column(Money)
    shipping_address: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped[User] = relationship(back_populates="orders")
    items: Mapped[list["OrderItem"]] = relationship(back_populates="order", cascade="all, delete-orphan")


class OrderItem(Base):
    __tablename__ = "order_items"
    __table_args__ = (CheckConstraint("quantity > 0", name="ck_order_items_quantity"),)

    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("orders.id"), index=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id"))
    quantity: Mapped[int]
    # Giá tại thời điểm đặt hàng (giá sản phẩm có thể đổi sau)
    unit_price: Mapped[Decimal] = mapped_column(Money)

    order: Mapped[Order] = relationship(back_populates="items")
    product: Mapped[Product] = relationship()
