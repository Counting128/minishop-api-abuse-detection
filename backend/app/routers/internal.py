"""Endpoint internal cho Wazuh active response (cổng 8081, CLAUDE.md §6, §15.5).

App internal đã có middleware kiểm X-Internal-Key (app/main.py), nên tới đây coi như key hợp lệ.
App internal KHÔNG phát log_type:request (§15.5); router này cũng không tự log.
# Audit riêng cho internal để sau, phối hợp Thiện (§15.5).
"""

import time
from typing import Annotated

import redis
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app import security
from app.config import get_settings
from app.security import get_redis

router = APIRouter(prefix="/internal", tags=["internal"])

Redis = Annotated[redis.Redis, Depends(get_redis)]


class RevokeBody(BaseModel):
    token_id: str | None = None
    user_id: int | None = None


class LockBody(BaseModel):
    user_id: int
    seconds: int | None = Field(default=None, gt=0)


@router.post("/revoke")
def revoke(body: RevokeBody, r: Redis) -> dict:
    # Đúng một trong hai: cả hai hoặc không có → 400 (kiểm ở đây để ra 400 thay vì 422 của Pydantic).
    if (body.token_id is None) == (body.user_id is None):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="cần đúng một trong hai: token_id hoặc user_id"
        )

    if body.token_id is not None:
        # §15.5: thu hồi theo token_id kéo theo cả family (xóa refresh + denylist mọi jti đã cấp).
        family_id = r.get(security.key_jti_family(body.token_id))
        if family_id is None:
            # Idempotent: token_id không tra được family (đã hết hạn jti_family hoặc chưa từng cấp).
            return {"revoked": False, "reason": "token_id không tra được family"}
        security.revoke_family(r, family_id)
        return {"revoked": True, "family_id": family_id}

    # user_id: nâng watermark revoke_after, KHÔNG đặt TTL (token cấp trước mốc này chết vĩnh viễn;
    # chỉ đăng nhập mới cấp token có iat > mốc mới sống). Chặn cả access (get_current_user) lẫn
    # refresh (/auth/refresh), không cần index user→families.
    now = int(time.time())
    r.set(security.key_revoke_after(body.user_id), now)
    return {"revoked": True, "revoke_after": now}


@router.post("/lock")
def lock(body: LockBody, r: Redis) -> dict:
    ttl = body.seconds or get_settings().lock_default_s
    now = int(time.time())
    # locked có TTL: hết hạn thì tự mở khóa. revoke_after KHÔNG TTL: vô hiệu vĩnh viễn token hiện có (§15.5).
    r.set(security.key_locked(body.user_id), "1", ex=ttl)
    r.set(security.key_revoke_after(body.user_id), now)
    return {"user_id": body.user_id, "locked_seconds": ttl}
