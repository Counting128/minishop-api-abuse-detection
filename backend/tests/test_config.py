"""Test app.config: thiếu/sai biến thì app không khởi động; khóa ES256 được kiểm tra đúng."""

import logging
from pathlib import Path

import pytest
from conftest import TRICKY_PASSWORD
from pydantic import ValidationError
from sqlalchemy.engine import make_url

from app.config import FLAG_NAMES, Settings


def test_env_example_is_before_profile(env):
    settings = Settings()

    assert settings.startup_snapshot()["flags"] == {
        "OBJECT_AUTHZ": "off",
        "PROPERTY_AUTHZ": "off",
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


def test_db_pool_smaller_than_threadpool_fails(env):
    # Pool 5+10 (mặc định SQLAlchemy) làm API tắc dưới tải: 500 QueuePool timeout / 504 (tuần 2).
    env(DB_POOL_SIZE="5", DB_MAX_OVERFLOW="10")
    with pytest.raises(ValidationError, match="DB_POOL_SIZE"):
        Settings()


def test_db_pool_in_snapshot(env):
    thresholds = Settings().startup_snapshot()["thresholds"]
    assert thresholds["db_pool_size"] + thresholds["db_max_overflow"] >= 40


@pytest.mark.parametrize("value", ["http://192.168.50.30", "https://192.168.50.30/shop", "https://x?a=1", "192.168.50.30"])
def test_public_base_url_rejects_non_origin(env, value):
    env(PUBLIC_BASE_URL=value)

    with pytest.raises(ValidationError, match="PUBLIC_BASE_URL"):
        Settings()


def test_public_base_url_trailing_slash_normalized(env):
    env(PUBLIC_BASE_URL="https://192.168.50.30:8443/")

    assert Settings().public_base_url == "https://192.168.50.30:8443"
