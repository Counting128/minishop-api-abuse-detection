"""Sản phẩm (CLAUDE.md §5, docs/authz.md §16.3).

GET công khai; thêm/sửa/xóa chỉ manager, admin. Xóa là soft delete (is_active=false, §16.5).
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import require_role
from app.db import get_db
from app.models import PRODUCT_ADMIN_ROLES, Product
from app.routers.schemas import ProductIn, ProductOut

router = APIRouter(prefix="/api", tags=["products"])

DbSession = Annotated[Session, Depends(get_db)]
ProductAdmin = Depends(require_role(*PRODUCT_ADMIN_ROLES))


def _get_active_or_404(db: Session, product_id: int) -> Product:
    product = db.get(Product, product_id)
    if product is None or not product.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="product not found")
    return product


@router.get("/products")
def list_products(db: DbSession) -> list[ProductOut]:
    # Công khai: không Depends(get_current_user). Sản phẩm đã xóa (soft) không hiện.
    products = db.scalars(select(Product).where(Product.is_active).order_by(Product.id)).all()
    return [ProductOut.model_validate(p) for p in products]


@router.post("/products", status_code=status.HTTP_201_CREATED, dependencies=[ProductAdmin])
def create_product(body: ProductIn, db: DbSession) -> ProductOut:
    product = Product(name=body.name, price=body.price)
    db.add(product)
    db.commit()
    return ProductOut.model_validate(product)


@router.put("/products/{id}", dependencies=[ProductAdmin])
def update_product(id: int, body: ProductIn, db: DbSession) -> ProductOut:
    product = _get_active_or_404(db, id)
    # Đơn cũ giữ unit_price lúc đặt (OrderItem), đổi giá ở đây không làm sai hóa đơn cũ.
    product.name = body.name
    product.price = body.price
    db.commit()
    return ProductOut.model_validate(product)


@router.delete("/products/{id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[ProductAdmin])
def delete_product(id: int, db: DbSession) -> Response:
    product = _get_active_or_404(db, id)
    product.is_active = False
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
