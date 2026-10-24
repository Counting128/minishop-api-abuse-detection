"""Test định nghĩa model trên SQLite in-memory. Hành vi thật (identity, kiểu cột) kiểm trên PostgreSQL khi seed."""

from decimal import Decimal

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import init_db
from app.models import Order, OrderItem, Product, User


@pytest.fixture
def session():
    engine = create_engine("sqlite://")
    init_db(engine)
    with Session(engine) as s:
        yield s
    engine.dispose()


def make_user(username: str, **extra) -> User:
    return User(
        username=username,
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$placeholder",
        full_name=username.title(),
        email=f"{username}@minishop.lab",
        **extra,
    )


def test_init_db_creates_tables(session):
    assert set(inspect(session.get_bind()).get_table_names()) == {"users", "products", "orders", "order_items"}


def test_user_defaults_and_no_plaintext_password_column(session):
    user = make_user("alice")
    session.add(user)
    session.commit()

    assert (user.role, user.is_weak) == ("customer", False)
    assert "password" not in User.__table__.columns


def test_order_ids_are_increasing_integers(session):
    alice, bob = make_user("alice"), make_user("bob")
    session.add_all([alice, bob])
    session.flush()

    ids = []
    for owner in (alice, bob, alice):
        order = Order(user_id=owner.id, total=Decimal("10.00"), shipping_address="HCM")
        session.add(order)
        session.flush()
        ids.append(order.id)

    assert all(isinstance(i, int) for i in ids)
    assert ids == sorted(ids) and len(set(ids)) == 3


def test_order_items_relationship(session):
    user = make_user("alice")
    product = Product(name="Áo thun", price=Decimal("199000.00"))
    order = Order(user=user, total=Decimal("398000.00"), shipping_address="HCM", status="paid")
    order.items.append(OrderItem(product=product, quantity=2, unit_price=Decimal("199000.00")))
    session.add(order)
    session.commit()

    assert user.orders == [order]
    assert order.items[0].product.name == "Áo thun"
    assert order.created_at is not None


@pytest.mark.parametrize(
    "build",
    [
        lambda: make_user("x", role="root"),
        lambda: Order(user=make_user("y"), total=Decimal("1"), shipping_address="a", status="lost"),
    ],
)
def test_check_constraints(session, build):
    session.add(build())
    with pytest.raises(IntegrityError):
        session.commit()


def test_username_and_email_unique(session):
    session.add_all([make_user("alice"), make_user("alice")])
    with pytest.raises(IntegrityError):
        session.commit()


def test_product_active_by_default(session):
    product = Product(name="Áo thun", price=Decimal("199000.00"))
    session.add(product)
    session.commit()

    assert product.is_active is True


@pytest.mark.parametrize("role", ["customer", "staff", "manager", "admin"])
def test_all_four_roles_accepted(session, role):
    session.add(make_user(f"u_{role}", role=role))
    session.commit()


def test_schema_literals_match_model_constants():
    # schemas.py phải viết tay giá trị Literal; test này giữ chúng khớp hằng số trong models.py.
    from typing import get_args

    from app.models import ORDER_STATUSES, ROLES
    from app.routers.schemas import OrderStatus, Role

    assert get_args(Role) == ROLES
    assert get_args(OrderStatus) == ORDER_STATUSES
