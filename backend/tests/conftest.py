"""Fixture dùng chung: khóa thử, biến môi trường (profile Before), DB có dữ liệu, client API + internal."""

from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import fakeredis
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import logging_json, security
from app.config import get_settings
from app.db import get_db, init_db
from app.main import create_app, create_internal_app
from app.models import Order, OrderItem, Product, User
from app.security import get_redis

ENV_EXAMPLE = Path(__file__).resolve().parents[2] / ".env.example"

# Mật khẩu có đủ ký tự hay làm hỏng URL: @ : / dấu cách + %
TRICKY_PASSWORD = "p@ss:w/rd +x%" + "z" * 30

PASSWORDS = {
    "admin": "Admin-Str0ng-Pw!",
    "alice": "Alice-Str0ng-Passw0rd!",
    "bob": "Bob-Str0ng-Passw0rd!",
    "sam": "Sam-Str0ng-Passw0rd!",
    "mia": "Mia-Str0ng-Passw0rd!",
}
# Role của user trong fixture seeded (docs/authz.md §16.1); alice, bob là customer mặc định.
ROLE_OF = {"admin": "admin", "alice": "customer", "bob": "customer", "sam": "staff", "mia": "manager"}
# Chỉ 3 user này có đơn (giữ nguyên thứ tự ID như trước §16).
USERS_WITH_ORDERS = ("admin", "alice", "bob")
INTERNAL_KEY = "k" * 40
PUBLIC_BASE_URL = "https://testserver"  # khớp INTERNAL_API_KEY mà fixture env đặt


@lru_cache
def cached_hash(password: str) -> str:
    """Băm Argon2 chậm; cache để nhiều test dùng lại cùng một hash."""
    return security.hash_password(password)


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
        # Khớp base_url của TestClient: htu trong DPoP proof phải bắt đầu bằng giá trị này.
        PUBLIC_BASE_URL=PUBLIC_BASE_URL,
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


@pytest.fixture
def log_file(tmp_path: Path):
    path = logging_json.setup(tmp_path / "logs")
    yield path
    logging_json.close()


@pytest.fixture
def fake_redis():
    return fakeredis.FakeRedis(decode_responses=True)


@pytest.fixture
def seeded(env):
    """SQLite in-memory + admin/alice/bob (mỗi người 2 đơn có order_item) + sam (staff), mia (manager).

    seeded.users[name] -> User; seeded.orders[name] -> list[Order]; seeded.products; seeded.session_factory.
    """
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    init_db(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as s:
        products = [
            Product(name="Áo thun", price=Decimal("199000.00")),
            Product(name="Quần jean", price=Decimal("499000.00")),
            Product(name="Nón", price=Decimal("89000.00")),
        ]
        s.add_all(products)
        users = {
            "admin": User(
                username="admin", password_hash=cached_hash(PASSWORDS["admin"]), role="admin",
                full_name="Quản trị", email="admin@minishop.lab",
            ),
            "alice": User(
                username="alice", password_hash=cached_hash(PASSWORDS["alice"]),
                full_name="Alice", email="alice@minishop.lab",
            ),
            "bob": User(
                username="bob", password_hash=cached_hash(PASSWORDS["bob"]),
                full_name="Bob", email="bob@minishop.lab",
            ),
            "sam": User(
                username="sam", password_hash=cached_hash(PASSWORDS["sam"]), role="staff",
                full_name="Sam", email="sam@minishop.lab",
            ),
            "mia": User(
                username="mia", password_hash=cached_hash(PASSWORDS["mia"]), role="manager",
                full_name="Mia", email="mia@minishop.lab",
            ),
        }
        s.add_all(users.values())
        s.flush()

        orders: dict[str, list[Order]] = {name: [] for name in users}
        # Đan xen đơn giữa các user để ID không gom theo user (CLAUDE.md §12).
        for round_ in range(2):
            for name in USERS_WITH_ORDERS:
                user = users[name]
                order = Order(
                    user_id=user.id, status="paid", total=Decimal("0.00"), shipping_address=f"{name}-{round_}"
                )
                product = products[(round_ + len(name)) % len(products)]
                qty = round_ + 1
                order.items.append(OrderItem(product=product, quantity=qty, unit_price=product.price))
                order.total = Decimal(qty) * product.price
                s.add(order)
                s.flush()
                orders[name].append(order)
        s.commit()

    yield SimpleNamespace(session_factory=session_factory, users=users, orders=orders, products=products)
    engine.dispose()


@pytest.fixture
def api_client(seeded, log_file, fake_redis):
    """Client cho app chính 8000, override DB + Redis bằng SQLite/fakeredis của test."""
    app = create_app()

    def override_db():
        with seeded.session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = lambda: fake_redis
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def internal_client(env, fake_redis):
    """Client cho app internal 8081, kèm X-Internal-Key hợp lệ; chia sẻ fake_redis với api_client."""
    app = create_internal_app()
    app.dependency_overrides[get_redis] = lambda: fake_redis
    client = TestClient(app, base_url="https://testserver")
    client.headers["X-Internal-Key"] = INTERNAL_KEY
    return client


def login(client: TestClient, username: str) -> str:
    """Đăng nhập, trả access token (cookie refresh được lưu trong client.cookies)."""
    response = client.post("/auth/login", json={"username": username, "password": PASSWORDS[username]})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
