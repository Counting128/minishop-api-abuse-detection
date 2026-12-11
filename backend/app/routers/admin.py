"""Quản lý user và role — chỉ admin (docs/authz.md §16.3, §16.5).

PATCH /api/admin/users/{id}/role là đường HỢP LỆ DUY NHẤT để đổi role; mọi role_change ghi từ route
khác (KB4) là leo quyền.

Tuần 9 (nhận xét demo KB2): danh sách user kèm trạng thái khóa + POST /api/admin/users/{id}/unlock để admin
mở khóa tài khoản bị active response khóa (thay vì chờ hết LOCK_DEFAULT_S).
"""

from typing import Annotated

import redis
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import logging_json, security
from app.auth import _request_id, _src_ip, log_role_change, require_role
from app.db import get_db
from app.models import User
from app.routers.schemas import AdminUserOut, MeOut, RoleUpdate
from app.security import get_redis

router = APIRouter(prefix="/api/admin", tags=["admin"])

DbSession = Annotated[Session, Depends(get_db)]
Admin = Annotated[User, Depends(require_role("admin"))]
Redis = Annotated[redis.Redis, Depends(get_redis)]


def _admin_view(user: User, locked: bool) -> AdminUserOut:
    return AdminUserOut(**MeOut.model_validate(user).model_dump(), locked=locked)


@router.get("/users")
def list_users(_: Admin, db: DbSession, r: Redis) -> list[AdminUserOut]:
    users = db.scalars(select(User).order_by(User.id)).all()
    with r.pipeline() as pipe:
        for u in users:
            pipe.exists(security.key_locked(u.id))
        locked = pipe.execute()
    return [_admin_view(u, bool(lk)) for u, lk in zip(users, locked, strict=True)]


@router.post("/users/{id}/unlock")
def unlock_user(id: int, admin: Admin, db: DbSession, r: Redis, request: Request) -> AdminUserOut:
    target = db.get(User, id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")
    # Chỉ xóa cờ locked. KHÔNG xóa revoke_after: token cấp trước lúc khóa (có thể đang nằm trong tay kẻ tấn công)
    # vẫn chết vĩnh viễn; chủ tài khoản đăng nhập lại để lấy token mới (iat > mốc revoke_after).
    if r.delete(security.key_locked(target.id)):
        logging_json.log_account_unlock(
            request_id=_request_id(request),
            src_ip=_src_ip(request),
            actor_user_id=admin.id,
            target_user_id=target.id,
            route=request.scope["route"].path,
        )
    return _admin_view(target, False)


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
