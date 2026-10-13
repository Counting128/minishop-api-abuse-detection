"""GET /api/me — hồ sơ của chính user đang đăng nhập (CLAUDE.md §6)."""

from fastapi import APIRouter

from app.auth import CurrentUser
from app.routers.schemas import MeOut

router = APIRouter(prefix="/api", tags=["me"])


@router.get("/me")
def get_me(user: CurrentUser) -> MeOut:
    # MeOut không khai báo password_hash nên trường này không bao giờ ra ngoài.
    return MeOut.model_validate(user)
