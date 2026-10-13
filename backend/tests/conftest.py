"""Fixture dùng chung: cặp khóa thử và biến môi trường = .env.example (profile Before)."""

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.config import get_settings

ENV_EXAMPLE = Path(__file__).resolve().parents[2] / ".env.example"

# Mật khẩu có đủ ký tự hay làm hỏng URL: @ : / dấu cách + %
TRICKY_PASSWORD = "p@ss:w/rd +x%" + "z" * 30


def _read_env_example() -> dict[str, str]:
    values = {}
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            values[key] = value
    return values


def _write_key_pair(directory: Path, name: str, private_key) -> tuple[Path, Path]:
    private_path = directory / f"{name}_private.pem"
    public_path = directory / f"{name}_public.pem"
    private_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_path, public_path


@pytest.fixture
def keys(tmp_path: Path) -> dict[str, tuple[Path, Path]]:
    return {
        "a": _write_key_pair(tmp_path, "a", ec.generate_private_key(ec.SECP256R1())),
        "b": _write_key_pair(tmp_path, "b", ec.generate_private_key(ec.SECP256R1())),
        "p384": _write_key_pair(tmp_path, "p384", ec.generate_private_key(ec.SECP384R1())),
        "rsa": _write_key_pair(tmp_path, "rsa", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
    }


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, keys):
    """Đặt biến môi trường = .env.example (profile Before) + khóa thật + secret hợp lệ.

    Trả về hàm set_env(**override); override = None nghĩa là xóa biến đó. Mỗi lần gọi đều xóa
    cache của get_settings() để code dùng get_settings() thấy giá trị mới.
    """
    base = _read_env_example()
    private_path, public_path = keys["a"]
    base.update(
        JWT_PRIVATE_KEY_PATH=str(private_path),
        JWT_PUBLIC_KEY_PATH=str(public_path),
        INTERNAL_API_KEY="k" * 40,
        POSTGRES_PASSWORD=TRICKY_PASSWORD,
    )

    def set_env(**override: str | None) -> None:
        for key, value in {**base, **override}.items():
            if value is None:
                monkeypatch.delenv(key, raising=False)
            else:
                monkeypatch.setenv(key, value)
        get_settings.cache_clear()

    set_env()
    yield set_env
    get_settings.cache_clear()
