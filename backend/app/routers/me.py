"""GET/PATCH /api/me và GET /api/me/orders — dữ liệu của chính user đang đăng nhập (CLAUDE.md §5).

PATCH /api/me là KB4 (mass assignment, docs/authz.md §16.6), theo cờ PROPERTY_AUTHZ.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

from app import logging_json
from app.auth import CurrentUser, log_role_change
from app.config import get_settings
from app.db import get_db
from app.models import Order, User
from app.routers.schemas import MeOut, MeUpdate, OrderSummaryOut

router = APIRouter(prefix="/api", tags=["me"])

DbSession = Annotated[Session, Depends(get_db)]

# Before: mọi cột của User trừ khóa chính và mật khẩu — mô phỏng code "cập nhật chung" kiểu
# for k, v in body: setattr(user, k, v) mà lập trình viên hay viết.
LOOSE_UPDATE_FIELDS = frozenset(c.key for c in User.__table__.columns) - {"id", "password_hash"}
# After: cột của User mà người dùng KHÔNG được tự sửa. Frontend chỉ gửi full_name/email, nên request có một trong
# các trường này là cố ý thử mass assignment (H6, tuần 8). Trường lạ không phải cột (gõ nhầm, rác) không tính.
PROTECTED_FIELDS = frozenset(c.key for c in User.__table__.columns) - set(MeUpdate.model_fields)


@router.get("/me")
def get_me(user: CurrentUser) -> MeOut:
    # MeOut không khai báo password_hash nên trường này không bao giờ ra ngoài.
    return MeOut.model_validate(user)


@router.patch("/me")
def update_me(user: CurrentUser, db: DbSession, request: Request, body: Annotated[dict[str, Any], Body()]) -> MeOut:
    if get_settings().property_authz:
        # After: whitelist full_name, email; trường lạ (role, username, ...) → 422.
        try:
            changes = MeUpdate.model_validate(body).model_dump(exclude_unset=True)
        except ValidationError as exc:
            rejected = sorted(PROTECTED_FIELDS.intersection(body))
            if rejected:
                _log_mass_assignment_attempt(request, user.id, rejected)
            # Trả 422 cùng dạng với lỗi validate body thông thường của FastAPI.
            errors = [{**e, "loc": ("body", *e["loc"])} for e in exc.errors(include_url=False)]
            raise RequestValidationError(errors) from None
    else:
        # INTENTIONAL-VULN (Before): PROPERTY_AUTHZ=off – gán MỌI trường khớp cột User, kể cả role →
        # customer gửi {"role": "admin"} là leo quyền bằng một request (KB4, OWASP API3:2023).
        changes = {k: v for k, v in body.items() if k in LOOSE_UPDATE_FIELDS}

    old_role = user.role
    for field, value in changes.items():
        setattr(user, field, value)
    try:
        db.commit()
    except IntegrityError:
        # Email/username trùng, hoặc (Before) giá trị vi phạm CHECK như role="root".
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="giá trị không hợp lệ hoặc đã được dùng") from None
    except StatementError:
        # Before: kiểu sai (ví dụ is_weak="x") làm DB driver từ chối.
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="giá trị không hợp lệ") from None

    if user.role != old_role:
        # Role đổi qua route khác PATCH /api/admin/users/{id}/role = leo quyền (rule Wazuh mức cao).
        log_role_change(request, actor_user_id=user.id, target_user_id=user.id, old_role=old_role, new_role=user.role)
    return MeOut.model_validate(user)


def _log_mass_assignment_attempt(request: Request, user_id: int, rejected: list[str]) -> None:
    """Sự kiện mass_assignment_attempt (H6, tuần 8): PROPERTY_AUTHZ=on đã chặn (422) nhưng vẫn ghi để Wazuh cảnh
    báo người đang thử leo quyền (rule 100262). Ghi ở mọi trạng thái BEHAVIOR_MODULE; count = số trường bị cấm."""
    request.state.user_id = user_id
    logging_json.log_behavior(
        request_id=request.state.request_id,
        src_ip=request.client.host if request.client else None,
        event_type="mass_assignment_attempt",
        user_id=user_id,
        token_id=getattr(request.state, "token_id", None),
        count=len(rejected),
        window_s=0,
        threshold=1,
        rejected_fields=rejected,
    )


@router.get("/me/orders")
def list_my_orders(user: CurrentUser, db: DbSession) -> list[OrderSummaryOut]:
    # Luôn lọc theo user hiện tại ở CẢ HAI trạng thái cờ (không phải lỗ hổng, không thuộc kịch bản):
    # frontend cần danh sách đơn của mình mà không phải dò /api/orders/{id} (sẽ giống hệt KB2).
    orders = db.scalars(select(Order).where(Order.user_id == user.id).order_by(Order.id.desc())).all()
    return [OrderSummaryOut.model_validate(o) for o in orders]
