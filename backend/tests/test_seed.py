"""Test seed.py (CLAUDE.md §12): số lượng, ràng buộc, ID đan xen, tổng đơn, kb1/csv, tái lập."""

from collections import Counter
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import init_db
from app.models import Order, User
from app.security import verify_password
from scripts import seed


@pytest.fixture
def session():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    init_db(engine)
    with Session(engine) as s:
        yield s
    engine.dispose()


@pytest.fixture
def dataset():
    return seed.build_dataset()


@pytest.fixture
def seeded(session, dataset):
    seed.persist(session, dataset)
    return session


# --- Users / products ---


def test_user_counts(dataset):
    users = dataset.users
    assert len(users) == 29
    assert sum(1 for u in users if u.is_weak) == 5
    assert sum(1 for u in users if u.role == "admin") == 1
    assert sum(1 for u in users if u.role == "customer" and not u.is_weak) == 20
    # docs/seed-data.md (§16): 2 staff + 1 manager, không ai trong số này mật khẩu yếu
    assert sum(1 for u in users if u.role == "staff") == 2
    assert sum(1 for u in users if u.role == "manager") == 1
    assert all(u.role == "customer" for u in users if u.is_weak)


def test_products_count(seeded):
    assert seeded.scalar(select(Order).limit(1)) is not None  # đã persist
    from app.models import Product

    assert seeded.scalar(select(Product.id).order_by(Product.id.desc()).limit(1)) == 50


def test_username_and_email_unique(dataset):
    assert len({u.username for u in dataset.users}) == 29
    assert len({u.email for u in dataset.users}) == 29


def test_password_hashed_not_plaintext(seeded, dataset):
    sample = dataset.users[0]
    user = seeded.scalar(select(User).where(User.username == sample.username))
    assert user.password_hash != sample.password
    assert user.password_hash.startswith("$argon2")
    assert verify_password(user.password_hash, sample.password)


# --- Orders ---


def test_orders_per_user_in_range(seeded):
    counts = Counter(uid for (uid,) in seeded.execute(select(Order.user_id)).all())
    assert len(counts) == 25  # mọi customer đều có đơn, staff/manager/admin thì không
    customer_ids = set(seeded.scalars(select(User.id).where(User.role == "customer")).all())
    assert set(counts) == customer_ids
    assert all(3 <= n <= 15 for n in counts.values())
    assert 78 <= sum(counts.values()) <= 390


def test_order_ids_interleave_across_users(seeded):
    rows = seeded.execute(select(Order.user_id).order_by(Order.id)).all()
    user_ids = [uid for (uid,) in rows]
    adjacent_different = sum(1 for a, b in zip(user_ids, user_ids[1:]) if a != b)
    # Nếu gom theo user thì gần như mọi cặp liền kề cùng user; đan xen thì phần lớn khác user.
    assert adjacent_different > 0.7 * (len(user_ids) - 1)


def test_order_total_matches_items(seeded):
    orders = seeded.scalars(select(Order)).all()
    for order in orders:
        expected = sum((Decimal(item.quantity) * item.unit_price for item in order.items), Decimal(0))
        assert order.total == expected
        assert isinstance(order.total, Decimal)


# --- kb1_combos.txt ---


@pytest.fixture
def files(dataset, tmp_path: Path):
    combos = tmp_path / "attacks" / "kb1_combos.txt"
    users_csv = tmp_path / "locust" / "users.csv"
    staff_csv = tmp_path / "locust" / "staff_users.csv"
    seed.write_files(dataset, combos, users_csv, staff_csv)
    return combos, users_csv, staff_csv


def test_kb1_combos_composition(dataset, files):
    combos, _, _ = files
    lines = combos.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 500

    real = {u.username: u.password for u in dataset.users}
    correct = wrong_password = nonexistent = 0
    for line in lines:
        username, _, password = line.partition(":")
        if username not in real:
            nonexistent += 1
        elif password == real[username]:
            correct += 1
        else:
            wrong_password += 1

    assert correct == 5
    assert wrong_password == 15
    assert nonexistent == 480


def test_kb1_correct_lines_map_to_weak_users(dataset, files, session):
    combos, _, _ = files
    seed.persist(session, dataset)
    weak_usernames = {u.username for u in dataset.users if u.is_weak}

    verified = set()
    for line in combos.read_text(encoding="utf-8").splitlines():
        username, _, password = line.partition(":")
        user = session.scalar(select(User).where(User.username == username))
        if user is not None and verify_password(user.password_hash, password):
            verified.add(username)

    assert verified == weak_usernames


# --- users.csv ---


def test_users_csv(dataset, files, session):
    _, users_csv, _ = files
    seed.persist(session, dataset)
    lines = [ln for ln in users_csv.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
    assert lines[0] == "username,password"
    rows = [ln.split(",", 1) for ln in lines[1:]]

    assert len(rows) == 20
    weak_or_admin = {u.username for u in dataset.users if u.is_weak or u.role == "admin"}
    for username, password in rows:
        assert username not in weak_or_admin
        user = session.scalar(select(User).where(User.username == username))
        assert user.role == "customer" and not user.is_weak
        assert verify_password(user.password_hash, password)


def test_staff_users_csv(dataset, files, session):
    _, _, staff_csv = files
    seed.persist(session, dataset)
    lines = [ln for ln in staff_csv.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
    assert lines[0] == "username,password,role"
    rows = [ln.split(",") for ln in lines[1:]]

    assert sorted(role for _, _, role in rows) == ["admin", "manager", "staff", "staff"]
    for username, password, role in rows:
        user = session.scalar(select(User).where(User.username == username))
        assert user.role == role
        assert verify_password(user.password_hash, password)


# --- --reset ---


def test_reset_schema_recreates_tables(session, dataset):
    seed.persist(session, dataset)
    engine = session.get_bind()
    session.close()

    seed.reset_schema(engine)

    with Session(engine) as fresh:
        assert fresh.scalar(select(User.id).limit(1)) is None
        seed.persist(fresh, dataset)
        assert fresh.scalar(select(User.id).order_by(User.id).limit(1)) == 1  # ID về 1


# --- Tái lập ---


def test_build_dataset_is_reproducible():
    a, b = seed.build_dataset(), seed.build_dataset()
    assert [u.username for u in a.users] == [u.username for u in b.users]
    assert [u.password for u in a.users] == [u.password for u in b.users]
    assert [o.owner_username for o in a.orders] == [o.owner_username for o in b.orders]
    assert a.kb1_lines == b.kb1_lines
    assert a.csv_rows == b.csv_rows


def test_persist_order_id_mapping_is_reproducible(dataset):
    def mapping() -> dict[int, int]:
        engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
        init_db(engine)
        with Session(engine) as s:
            seed.persist(s, seed.build_dataset())
            rows = s.execute(select(Order.id, Order.user_id)).all()
        engine.dispose()
        return {oid: uid for oid, uid in rows}

    assert mapping() == mapping()
