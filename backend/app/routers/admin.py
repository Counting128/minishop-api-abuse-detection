"""Quản lý user và role — chỉ admin (docs/authz.md §16.3, §16.5).

PATCH /api/admin/users/{id}/role là đường HỢP LỆ DUY NHẤT để đổi role; mọi role_change ghi từ route
khác (KB4) là leo quyền.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import log_role_change, require_role
from app.db import get_db
from app.models import User
from app.routers.schemas import MeOut, RoleUpdate

router = APIRouter(prefix="/api/admin", tags=["admin"])

DbSession = Annotated[Session, Depends(get_db)]
Admin = Annotated[User, Depends(require_role("admin"))]


@router.get("/users")
def list_users(_: Admin, db: DbSession) -> list[MeOut]:
    users = db.scalars(select(User).order_by(User.id)).all()
    return [MeOut.model_validate(u) for u in users]


@router.patch("/users/{id}/role")
def change_role(id: int, body: RoleUpdate, admin: Admin, db: DbSession, request: Request) -> MeOut:
    # Không tự đổi role của mình: chặn luôn trường hợp hạ quyền admin cuối cùng (người gọi là admin,
    # nên admin cuối cùng chỉ có thể bị hạ bởi chính mình).
    if id == admin.id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="không tự đổi role của chính mình")
    target = db.get(User, id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")

    old_role = target.role
    if body.role != old_role:
        target.role = body.role
        db.commit()
        log_role_change(request, actor_user_id=admin.id, target_user_id=target.id, old_role=old_role, new_role=target.role)
    return MeOut.model_validate(target)
