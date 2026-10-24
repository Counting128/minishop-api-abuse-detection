"""Cấu hình ứng dụng, đọc từ biến môi trường (Compose nạp .env qua env_file).

Quy ước (CLAUDE.md §5, §13):
- Mọi giá trị đều BẮT BUỘC, không có mặc định trong code: .env.example là nguồn
  giá trị duy nhất. Thiếu biến nào (nhất là 7 cờ Before/After) thì app không khởi động.
- Ngưỡng, thời gian sống token, khóa bí mật không hard-code.
- Lỗi cấu hình phải làm app dừng ngay lúc khởi động, không để lộ ra lúc đang đo.
"""

import logging
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import Field, PrivateAttr, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

# 7 cờ Before/After (CLAUDE.md §4). Giá trị trong .env: on | off.
FLAG_NAMES = (
    "OBJECT_AUTHZ",
    "PROPERTY_AUTHZ",
    "TOKEN_ROTATION",
    "DPOP",
    "BEHAVIOR_MODULE",
    "TRUST_ANY_XFF",
    "TOKEN_IN_URL",
)

PLACEHOLDER_PREFIX = "CHANGE_ME_"
MIN_SECRET_LEN = 32
# Số thread mặc định của AnyIO, nơi FastAPI chạy endpoint/dependency đồng bộ (cả bước đóng get_db).
# Pool DB nhỏ hơn số này thì dưới tải các thread chờ kết nối, còn kết nối chờ thread rảnh để trả
# về pool -> tắc, request ra 500 (QueuePool timeout) / 504 ở Nginx. Đo thật trên Web Server tuần 2.
THREADPOOL_SIZE = 40

PositiveInt = Annotated[int, Field(gt=0)]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=False, extra="ignore")

    # --- 1. Cờ Before/After (bool của pydantic nhận on/off) ---
    object_authz: bool
    property_authz: bool
    token_rotation: bool
    dpop: bool
    behavior_module: bool
    trust_any_xff: bool
    token_in_url: bool

    # --- 2. Ngưỡng module hành vi (CLAUDE.md §9) ---
    kb1_failed_usernames_threshold: PositiveInt
    kb1_window_s: PositiveInt
    kb2_foreign_orders_threshold: PositiveInt
    kb2_window_s: PositiveInt
    global_login_fail_threshold: PositiveInt
    global_login_fail_window_s: PositiveInt

    # --- 3. Token (CLAUDE.md §7). Access token ký ES256 (P-256). ---
    jwt_private_key_path: Path
    jwt_public_key_path: Path
    access_token_ttl_s: PositiveInt
    refresh_token_ttl_s: PositiveInt
    dpop_iat_window_s: PositiveInt
    # Địa chỉ người dùng gõ vào trình duyệt (https://host[:port], không path). htu của DPoP proof phải
    # bắt đầu bằng giá trị này (§15.1); không lấy từ Host của request vì client tự đặt được.
    public_base_url: str

    # --- 4. Endpoint internal (CLAUDE.md §6) ---
    internal_api_key: SecretStr
    lock_default_s: PositiveInt

    # --- 5. PostgreSQL ---
    postgres_host: str
    postgres_port: Annotated[int, Field(gt=0, le=65535)]
    postgres_db: str
    postgres_user: str
    postgres_password: SecretStr
    db_pool_size: PositiveInt
    db_max_overflow: Annotated[int, Field(ge=0)]

    # --- 6. Redis ---
    redis_url: str

    # --- 7. Log JSON (CLAUDE.md §8) ---
    log_dir: Path

    # Khóa EC đã nạp và kiểm tra lúc khởi động (xem model_post_init)
    _jwt_private_key: ec.EllipticCurvePrivateKey = PrivateAttr()
    _jwt_public_key: ec.EllipticCurvePublicKey = PrivateAttr()

    @field_validator("internal_api_key", "postgres_password")
    @classmethod
    def _reject_weak_secret(cls, value: SecretStr, info: ValidationInfo) -> SecretStr:
        raw = value.get_secret_value()
        name = info.field_name.upper()
        if raw.startswith(PLACEHOLDER_PREFIX):
            raise ValueError(f"{name} vẫn là giá trị mẫu {PLACEHOLDER_PREFIX}...; hãy sinh giá trị thật")
        if len(raw) < MIN_SECRET_LEN:
            raise ValueError(f"{name} phải dài ít nhất {MIN_SECRET_LEN} ký tự")
        return value

    @field_validator("public_base_url")
    @classmethod
    def _check_public_base_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.netloc or parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("PUBLIC_BASE_URL phải dạng https://host[:port], không có path/query (ví dụ https://192.168.50.30)")
        # Bỏ "/" cuối để ghép thẳng với path của request.
        return f"https://{parts.netloc}"

    @model_validator(mode="after")
    def _pool_covers_threadpool(self) -> "Settings":
        if self.db_pool_size + self.db_max_overflow < THREADPOOL_SIZE:
            raise ValueError(
                f"DB_POOL_SIZE + DB_MAX_OVERFLOW phải >= {THREADPOOL_SIZE} (số thread của FastAPI), "
                "nếu không API tắc dưới tải đồng thời"
            )
        return self

    @model_validator(mode="after")
    def _warn_unusual_combinations(self) -> "Settings":
        # Không chặn: KB3b cố ý chạy TOKEN_ROTATION=on, DPOP=off. Chiều ngược lại
        # (DPOP=on, TOKEN_ROTATION=off) không thuộc kịch bản nào nên chỉ cảnh báo.
        if self.dpop and not self.token_rotation:
            logger.warning("DPOP=on nhưng TOKEN_ROTATION=off: tổ hợp không thuộc kịch bản nào trong CLAUDE.md §11")
        return self

    def model_post_init(self, context: Any) -> None:
        private_key = _load_p256_private_key(self.jwt_private_key_path)
        public_key = _load_p256_public_key(self.jwt_public_key_path)
        if private_key.public_key().public_numbers() != public_key.public_numbers():
            raise ValueError(
                f"Khóa công khai {self.jwt_public_key_path} không khớp khóa riêng {self.jwt_private_key_path}"
            )
        self._jwt_private_key = private_key
        self._jwt_public_key = public_key

    @property
    def jwt_private_key(self) -> ec.EllipticCurvePrivateKey:
        return self._jwt_private_key

    @property
    def jwt_public_key(self) -> ec.EllipticCurvePublicKey:
        return self._jwt_public_key

    @property
    def database_url(self) -> str:
        """URL SQLAlchemy cho psycopg 3. Chứa mật khẩu: KHÔNG ghi ra log.

        Dùng quote(safe="") chứ không dùng quote_plus: quote_plus đổi dấu cách thành "+",
        mà SQLAlchemy giải mã mật khẩu bằng unquote nên "+" giữ nguyên và sai mật khẩu.
        quote(safe="") mã hóa cả @ : / + và dấu cách, giải mã đúng với cả hai hàm.
        """
        user = quote(self.postgres_user, safe="")
        password = quote(self.postgres_password.get_secret_value(), safe="")
        db = quote(self.postgres_db, safe="")
        return f"postgresql+psycopg://{user}:{password}@{self.postgres_host}:{self.postgres_port}/{db}"

    def startup_snapshot(self) -> dict[str, dict[str, Any]]:
        """Trạng thái cờ và ngưỡng (không có bí mật), để ghi 1 dòng log mỗi lần khởi động.

        Dòng log này là bằng chứng mỗi lần đo đang chạy profile nào (Before/After/KB3b).
        """
        return {
            "flags": {name: "on" if getattr(self, name.lower()) else "off" for name in FLAG_NAMES},
            "thresholds": {
                "kb1_failed_usernames_threshold": self.kb1_failed_usernames_threshold,
                "kb1_window_s": self.kb1_window_s,
                "kb2_foreign_orders_threshold": self.kb2_foreign_orders_threshold,
                "kb2_window_s": self.kb2_window_s,
                "global_login_fail_threshold": self.global_login_fail_threshold,
                "global_login_fail_window_s": self.global_login_fail_window_s,
                "access_token_ttl_s": self.access_token_ttl_s,
                "refresh_token_ttl_s": self.refresh_token_ttl_s,
                "dpop_iat_window_s": self.dpop_iat_window_s,
                "lock_default_s": self.lock_default_s,
                "db_pool_size": self.db_pool_size,
                "db_max_overflow": self.db_max_overflow,
            },
        }


def _read_pem(path: Path, kind: str) -> bytes:
    try:
        return path.read_bytes()
    except PermissionError as exc:
        raise ValueError(
            f"Không có quyền đọc {kind} JWT tại {path}: trên Web Server chạy "
            f"'sudo deploy/gen-keys.sh --force' để chown cho UID 10001 (xem docs/lab-setup.md)"
        ) from exc
    except OSError as exc:
        raise ValueError(f"Không đọc được {kind} JWT tại {path} (đã chạy deploy/gen-keys.sh chưa?): {exc}") from exc


def _require_p256(key: object, expected: type, path: Path) -> None:
    if not isinstance(key, expected) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError(f"{path} không phải khóa EC P-256 (ES256 yêu cầu đường cong P-256)")


def _load_p256_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    data = _read_pem(path, "khóa riêng")
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{path} không phải khóa riêng PEM hợp lệ (không mật khẩu): {exc}") from exc
    _require_p256(key, ec.EllipticCurvePrivateKey, path)
    return key


def _load_p256_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    data = _read_pem(path, "khóa công khai")
    try:
        key = serialization.load_pem_public_key(data)
    except ValueError as exc:
        raise ValueError(f"{path} không phải khóa công khai PEM hợp lệ: {exc}") from exc
    _require_p256(key, ec.EllipticCurvePublicKey, path)
    return key


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # giá trị đến từ biến môi trường
