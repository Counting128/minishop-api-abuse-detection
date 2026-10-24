"""Sinh dữ liệu mẫu tái lập được (CLAUDE.md §12, §15.10).

Mọi lựa chọn ngẫu nhiên bắt nguồn từ random.seed(2026) → username/password/thứ tự ID giống hệt mỗi lần chạy.
Argon2 có salt ngẫu nhiên nên password_hash KHÁC nhau mỗi lần — bình thường, không ép salt cố định.

Chạy trong container (đã qua docker-entrypoint.sh để có FORWARDED_ALLOW_IPS... không cần, nhưng dùng .env):
    docker compose ... exec api python -m scripts.seed          # tạo mới (dừng nếu DB đã có dữ liệu)
    docker compose ... exec api python -m scripts.seed --reset   # xóa sạch rồi tạo lại (ID về 1)

Sinh kèm:
- attacks/kb1_combos.txt   (500 dòng username:password cho KB1)
- locust/users.csv         (20 customer mạnh cho Locust)
- locust/staff_users.csv   (staff/manager/admin để đăng nhập thử web theo role, docs/authz.md §16)
Ba file này CHỨA MẬT KHẨU RÕ, chỉ dùng trong lab, đã nằm trong .gitignore.
"""

import argparse
import os
import random
import string
import sys
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.db import Base, get_engine, get_sessionmaker, init_db
from app.models import Order, OrderItem, Product, User
from app.security import hash_password

SEED = 2026
REPO_ROOT = Path(__file__).resolve().parents[2]
# Thư mục ghi 2 file mẫu. Mặc định = gốc repo (chạy trên host: attacks/ và locust/ có sẵn).
# Trong container WORKDIR=/srv nên parents[2] thành "/" (ghi /attacks → lỗi quyền UID 10001):
# compose đặt SEED_OUT_DIR=/srv và bind mount ../attacks, ../locust vào /srv để file ra tới host.
SEED_OUT_DIR = Path(os.getenv("SEED_OUT_DIR") or REPO_ROOT)
KB1_COMBOS_PATH = SEED_OUT_DIR / "attacks" / "kb1_combos.txt"
USERS_CSV_PATH = SEED_OUT_DIR / "locust" / "users.csv"
STAFF_CSV_PATH = SEED_OUT_DIR / "locust" / "staff_users.csv"

N_STRONG = 20
N_WEAK = 5
# Tài khoản nội bộ (docs/seed-data.md, §16): (username, role, họ tên). Không có đơn hàng.
STAFF_ACCOUNTS = (
    ("staff1", "staff", "Nhân viên 1"),
    ("staff2", "staff", "Nhân viên 2"),
    ("manager", "manager", "Quản lý cửa hàng"),
)
N_PRODUCTS = 50
ORDERS_PER_USER = (3, 15)
ITEMS_PER_ORDER = (1, 4)
QTY_PER_ITEM = (1, 5)
KB1_TOTAL = 500
KB1_WRONG_PASSWORD = 15  # dòng username thật nhưng sai mật khẩu

# Mật khẩu yếu phổ biến cho 5 user KB1 — ai cũng biết, không phải bí mật nên hardcode được.
WEAK_PASSWORDS = ("123456", "password", "qwerty", "12345678", "iloveyou")

# 25 username không trùng cho customer (20 mạnh + 5 yếu); admin và staff/manager thêm riêng.
BASE_USERNAMES = (
    "an", "binh", "chi", "dung", "giang", "ha", "hoa", "hung", "khanh", "lan",
    "linh", "mai", "nam", "nga", "phuc", "quan", "quynh", "son", "tam", "thao",
    "trang", "tuan", "vy", "yen", "bao",
)
STREETS = ("Lê Lợi", "Nguyễn Huệ", "Trần Hưng Đạo", "Hai Bà Trưng", "Pasteur", "Cách Mạng Tháng Tám")

WARNING_HEADER = "CHỈ DÙNG TRONG LAB — chứa mật khẩu rõ, KHÔNG commit (đã gitignore)."


@dataclass(frozen=True)
class UserSpec:
    username: str
    password: str
    role: str
    is_weak: bool
    full_name: str
    email: str


@dataclass(frozen=True)
class OrderSpec:
    owner_username: str
    shipping_address: str
    items: tuple[tuple[int, int], ...]  # (product_index, quantity)


@dataclass
class Dataset:
    users: list[UserSpec]
    products: list[tuple[str, Decimal]]
    orders: list[OrderSpec]
    kb1_lines: list[str]
    csv_rows: list[tuple[str, str]]
    staff_rows: list[tuple[str, str, str]]
    _by_username: dict[str, UserSpec] = field(default_factory=dict)


def _strong_password(rng: random.Random) -> str:
    # Sinh bằng rng đã seed (KHÔNG dùng secrets) để tái lập được; đủ 4 nhóm ký tự, >= 12 ký tự.
    pools = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#$%^&*")
    chars = [rng.choice(pool) for pool in pools]
    alphabet = "".join(pools)
    chars += [rng.choice(alphabet) for _ in range(8)]
    rng.shuffle(chars)
    return "".join(chars)


def _fake_username(rng: random.Random, taken: set[str]) -> str:
    # Username KHÔNG tồn tại cho các combo KB1 không khớp: trùng tập thật thì sinh lại.
    while True:
        name = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(5, 10)))
        suffix = rng.randint(1, 9999)
        candidate = f"{name}{suffix}"
        if candidate not in taken:
            return candidate


def _build_users(rng: random.Random) -> list[UserSpec]:
    users: list[UserSpec] = []
    for i in range(N_STRONG):
        username = BASE_USERNAMES[i]
        users.append(
            UserSpec(username, _strong_password(rng), "customer", False, username.title(), f"{username}@minishop.lab")
        )
    for i in range(N_WEAK):
        username = BASE_USERNAMES[N_STRONG + i]
        users.append(
            UserSpec(username, WEAK_PASSWORDS[i], "customer", True, username.title(), f"{username}@minishop.lab")
        )
    users.append(UserSpec("admin", _strong_password(rng), "admin", False, "Quản trị viên", "admin@minishop.lab"))
    for username, role, full_name in STAFF_ACCOUNTS:
        users.append(UserSpec(username, _strong_password(rng), role, False, full_name, f"{username}@minishop.lab"))
    return users


def _build_products(rng: random.Random) -> list[tuple[str, Decimal]]:
    products = []
    for i in range(N_PRODUCTS):
        # Giá bội của 1000, từ 50k đến 2tr.
        price = Decimal(rng.randint(50, 2000)) * Decimal(1000)
        products.append((f"Sản phẩm {i + 1:02d}", price))
    return products


def _build_orders(rng: random.Random, users: list[UserSpec]) -> list[OrderSpec]:
    orders: list[OrderSpec] = []
    # Chỉ customer đặt đơn (docs/authz.md §16.3).
    for user in (u for u in users if u.role == "customer"):
        for _ in range(rng.randint(*ORDERS_PER_USER)):
            items = tuple(
                (rng.randrange(N_PRODUCTS), rng.randint(*QTY_PER_ITEM))
                for _ in range(rng.randint(*ITEMS_PER_ORDER))
            )
            address = f"{rng.randint(1, 500)} {rng.choice(STREETS)}, Quận {rng.randint(1, 12)}, TP.HCM"
            orders.append(OrderSpec(user.username, address, items))
    # Xáo trộn thứ tự chèn: ID tự tăng rơi xen kẽ giữa các user (KB2 phải dò thật — CLAUDE.md §12).
    rng.shuffle(orders)
    return orders


def _build_kb1_lines(rng: random.Random, users: list[UserSpec]) -> list[str]:
    real_usernames = {u.username for u in users}
    weak_users = [u for u in users if u.is_weak]
    strong_users = [u for u in users if not u.is_weak and u.role == "customer"]

    lines = [f"{u.username}:{u.password}" for u in weak_users]  # 5 dòng đúng hoàn toàn
    for u in rng.sample(strong_users, KB1_WRONG_PASSWORD):  # 15 dòng username thật, sai mật khẩu
        lines.append(f"{u.username}:{_strong_password(rng)}wrong")
    n_fake = KB1_TOTAL - len(lines)  # 480 dòng username không tồn tại
    for _ in range(n_fake):
        username = _fake_username(rng, real_usernames)
        lines.append(f"{username}:{_strong_password(rng)}")

    rng.shuffle(lines)
    return lines


def build_dataset() -> Dataset:
    """Toàn bộ dữ liệu dạng plain (không DB, không hash) → tái lập tuyệt đối. Reseed RNG mỗi lần gọi."""
    rng = random.Random(SEED)
    users = _build_users(rng)
    products = _build_products(rng)
    orders = _build_orders(rng, users)
    kb1_lines = _build_kb1_lines(rng, users)
    # Locust chỉ đóng vai khách mua hàng: staff/manager/admin không vào users.csv (lệch baseline).
    csv_rows = [(u.username, u.password) for u in users if not u.is_weak and u.role == "customer"]
    staff_rows = [(u.username, u.password, u.role) for u in users if u.role != "customer"]
    return Dataset(
        users=users,
        products=products,
        orders=orders,
        kb1_lines=kb1_lines,
        csv_rows=csv_rows,
        staff_rows=staff_rows,
        _by_username={u.username: u for u in users},
    )


def persist(session: Session, dataset: Dataset) -> None:
    """Ghi dataset vào DB: băm mật khẩu Argon2, chèn order theo đúng thứ tự dataset → ID đan xen."""
    users = {
        spec.username: User(
            username=spec.username,
            password_hash=hash_password(spec.password),
            role=spec.role,
            is_weak=spec.is_weak,
            full_name=spec.full_name,
            email=spec.email,
        )
        for spec in dataset.users
    }
    session.add_all(users.values())

    products = [Product(name=name, price=price) for name, price in dataset.products]
    session.add_all(products)
    session.flush()

    for spec in dataset.orders:
        order = Order(user_id=users[spec.owner_username].id, status="paid", total=Decimal(0), shipping_address=spec.shipping_address)
        total = Decimal(0)
        for product_index, quantity in spec.items:
            product = products[product_index]
            order.items.append(OrderItem(product=product, quantity=quantity, unit_price=product.price))
            total += Decimal(quantity) * product.price
        order.total = total
        session.add(order)
        session.flush()  # lấy id tăng dần ngay, theo thứ tự đã xáo
    session.commit()


def write_files(dataset: Dataset, combos_path: Path, users_csv_path: Path, staff_csv_path: Path) -> None:
    combos_path.parent.mkdir(parents=True, exist_ok=True)
    users_csv_path.parent.mkdir(parents=True, exist_ok=True)
    staff_csv_path.parent.mkdir(parents=True, exist_ok=True)

    combos_path.write_text("\n".join(dataset.kb1_lines) + "\n", encoding="utf-8")

    csv_lines = [f"# {WARNING_HEADER}", "username,password"]
    csv_lines += [f"{username},{password}" for username, password in dataset.csv_rows]
    users_csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

    staff_lines = [f"# {WARNING_HEADER}", "username,password,role"]
    staff_lines += [f"{username},{password},{role}" for username, password, role in dataset.staff_rows]
    staff_csv_path.write_text("\n".join(staff_lines) + "\n", encoding="utf-8")


def reset_schema(engine: Engine) -> None:
    """Xóa hẳn các bảng rồi tạo lại theo models.py (ID về 1).

    DROP chứ không TRUNCATE: create_all không sửa bảng đã có, nên đổi schema (như §16: CHECK role mới,
    cột products.is_active) chỉ áp dụng được khi tạo lại bảng. Không dùng Alembic (§15.10).
    """
    Base.metadata.drop_all(engine)
    init_db(engine)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sinh dữ liệu mẫu mini shop (seed 2026).")
    parser.add_argument(
        "--reset", action="store_true", help="Xóa bảng cũ, tạo lại theo schema hiện tại rồi seed (ID về 1)."
    )
    args = parser.parse_args(argv)

    init_db()
    dataset = build_dataset()
    with get_sessionmaker()() as session:
        # Chỉ đọc users.id: bảng cũ (trước §16) vẫn đọc được, chưa đụng tới cột mới.
        has_data = session.scalar(select(User.id).limit(1)) is not None
    # Phiên kiểm tra đã đóng: DROP TABLE trên PostgreSQL sẽ chờ mãi nếu còn transaction giữ khóa bảng.
    if has_data:
        if not args.reset:
            print("DB đã có dữ liệu. Dùng --reset để xóa và tạo lại.", file=sys.stderr)
            return 1
        reset_schema(get_engine())
    with get_sessionmaker()() as session:
        persist(session, dataset)

    write_files(dataset, KB1_COMBOS_PATH, USERS_CSV_PATH, STAFF_CSV_PATH)
    print(
        f"Seed xong: {len(dataset.users)} user, {len(dataset.products)} sản phẩm, {len(dataset.orders)} đơn.\n"
        f"  {KB1_COMBOS_PATH} ({len(dataset.kb1_lines)} dòng)\n"
        f"  {USERS_CSV_PATH} ({len(dataset.csv_rows)} customer mạnh)\n"
        f"  {STAFF_CSV_PATH} ({len(dataset.staff_rows)} tài khoản staff/manager/admin)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
