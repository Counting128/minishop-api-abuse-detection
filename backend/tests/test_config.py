"""Test app.config: thiếu/sai biến thì app không khởi động; khóa ES256 được kiểm tra đúng."""

import logging
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from pydantic import ValidationError
from sqlalchemy.engine import make_url

from app.config import FLAG_NAMES, Settings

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

    Trả về hàm set_env(**override); override = None nghĩa là xóa biến đó.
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

    set_env()
    return set_env


def test_env_example_is_before_profile(env):
    settings = Settings()

    assert settings.startup_snapshot()["flags"] == {
        "OBJECT_AUTHZ": "off",
        "TOKEN_ROTATION": "off",
        "DPOP": "off",
        "BEHAVIOR_MODULE": "off",
        "TRUST_ANY_XFF": "on",
        "TOKEN_IN_URL": "on",
    }


def test_database_url_encodes_password(env):
    url = make_url(Settings().database_url)

    assert url.password == TRICKY_PASSWORD
    assert (url.username, url.host, url.port, url.database) == ("minishop", "db", 5432, "minishop")


def test_snapshot_has_no_secrets(env):
    snapshot = str(Settings().startup_snapshot())

    assert TRICKY_PASSWORD not in snapshot
    assert "k" * 40 not in snapshot


@pytest.mark.parametrize("flag", FLAG_NAMES)
def test_missing_flag_fails(env, flag):
    env(**{flag: None})

    with pytest.raises(ValidationError, match=flag.lower()):
        Settings()


def test_invalid_flag_value_fails(env):
    env(DPOP="maybe")

    with pytest.raises(ValidationError, match="dpop"):
        Settings()


def test_placeholder_secret_fails(env):
    env(INTERNAL_API_KEY="CHANGE_ME_" + "x" * 40)

    with pytest.raises(ValidationError, match="CHANGE_ME_"):
        Settings()


def test_short_secret_fails(env):
    env(POSTGRES_PASSWORD="short")

    with pytest.raises(ValidationError, match="ít nhất 32 ký tự"):
        Settings()


def test_zero_threshold_fails(env):
    env(KB1_WINDOW_S="0")

    with pytest.raises(ValidationError, match="kb1_window_s"):
        Settings()


def test_missing_key_file_fails(env, tmp_path):
    env(JWT_PRIVATE_KEY_PATH=str(tmp_path / "nope.pem"))

    with pytest.raises(ValidationError, match="gen-keys.sh"):
        Settings()


def test_unreadable_key_file_points_to_uid_fix(env, monkeypatch):
    # Giả lập thay vì chmod: root (pytest trong container) vẫn đọc được file 000, Windows không có mode Unix.
    def deny(self: Path) -> bytes:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "read_bytes", deny)

    with pytest.raises(ValidationError, match="Không có quyền đọc.*sudo deploy/gen-keys.sh"):
        Settings()


def test_mismatched_key_pair_fails(env, keys):
    env(JWT_PUBLIC_KEY_PATH=str(keys["b"][1]))

    with pytest.raises(ValidationError, match="không khớp"):
        Settings()


@pytest.mark.parametrize("name", ["p384", "rsa"])
def test_non_p256_key_fails(env, keys, name):
    private_path, public_path = keys[name]
    env(JWT_PRIVATE_KEY_PATH=str(private_path), JWT_PUBLIC_KEY_PATH=str(public_path))

    with pytest.raises(ValidationError, match="P-256"):
        Settings()


def test_dpop_without_rotation_only_warns(env, caplog):
    env(DPOP="on", TOKEN_ROTATION="off")

    with caplog.at_level(logging.WARNING, logger="app.config"):
        settings = Settings()

    assert settings.dpop and not settings.token_rotation
    assert "DPOP=on nhưng TOKEN_ROTATION=off" in caplog.text
