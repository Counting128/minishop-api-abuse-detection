"""GET /api/products — danh sách sản phẩm, CÔNG KHAI (CLAUDE.md §6)."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Product
from app.routers.schemas import ProductOut

router = APIRouter(prefix="/api", tags=["products"])

DbSession = Annotated[Session, Depends(get_db)]


@router.get("/products")
def list_products(db: DbSession) -> list[ProductOut]:
    # Công khai: không Depends(get_current_user).
    products = db.scalars(select(Product).order_by(Product.id)).all()
    return [ProductOut.model_validate(p) for p in products]
