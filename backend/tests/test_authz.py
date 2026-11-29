"""Test phân quyền §16 (docs/authz.md): ma trận role, đăng ký, CRUD sản phẩm, đặt/hủy/đổi trạng thái đơn,
KB4 mass assignment theo cờ PROPERTY_AUTHZ, admin đổi role và log audit role_change.
"""

import json
from decimal import Decimal
from pathlib import Path

import pytest
from conftest import ROLE_OF, bearer, login

from app.auth import require_role

ADMIN_ROLE_ROUTE = "/api/admin/users/{id}/role"


def read_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def audit_lines(path: Path) -> list[dict]:
    return [r for r in read_lines(path) if r["log_type"] == "audit"]


def order_body(product_id: int, quantity: int = 1, **extra) -> dict:
    return {"items": [{"product_id": product_id, "quantity": quantity, **extra}], "shipping_address": "1 Lê Lợi"}


# --- Ma trận role × endpoint (docs/authz.md §16.3) ---
# Mỗi dòng: (method, path theo seeded, body theo seeded, role được phép). Seed: đơn đều "paid".
MATRIX = [
    ("POST", lambda s: "/api/products", lambda s: {"name": "Mới", "price": "1000.00"}, {"manager", "admin"}),
    ("PUT", lambda s: f"/api/products/{s.products[0].id}", lambda s: {"name": "Sửa", "price": "2000.00"}, {"manager", "admin"}),
    ("DELETE", lambda s: f"/api/products/{s.products[2].id}", lambda s: None, {"manager", "admin"}),
    ("POST", lambda s: "/api/orders", lambda s: order_body(s.products[0].id), {"customer"}),
    ("GET", lambda s: "/api/orders", lambda s: None, {"staff", "manager", "admin"}),
    (
        "PATCH",
        lambda s: f"/api/orders/{s.orders['alice'][0].id}/status",
        lambda s: {"status": "shipped"},
        {"staff", "manager", "admin"},
    ),
    ("POST", lambda s: f"/api/orders/{s.orders['alice'][0].id}/cancel", lambda s: None, {"customer"}),
    ("GET", lambda s: "/api/admin/users", lambda s: None, {"admin"}),
    ("PATCH", lambda s: f"/api/admin/users/{s.users['bob'].id}/role", lambda s: {"role": "staff"}, {"admin"}),
]
MATRIX_IDS = [f"{m} {i}" for i, (m, *_rest) in enumerate(MATRIX)]


@pytest.mark.parametrize("name", ["admin", "alice", "sam", "mia"])
@pytest.mark.parametrize(("method", "path", "body", "allowed"), MATRIX, ids=MATRIX_IDS)
def test_role_matrix(api_client, seeded, name, method, path, body, allowed):
    token = login(api_client, name)

    response = api_client.request(method, path(seeded), json=body(seeded), headers=bearer(token))

    if ROLE_OF[name] in allowed:
        # Được qua lớp quyền chức năng; kết quả nghiệp vụ (200/201/204/404/409) tùy tình huống.
        assert response.status_code not in (401, 403), response.text
    else:
        assert response.status_code == 403, response.text


@pytest.mark.parametrize(("method", "path", "body", "allowed"), MATRIX, ids=MATRIX_IDS)
def test_role_matrix_requires_token(api_client, seeded, method, path, body, allowed):
    assert api_client.request(method, path(seeded), json=body(seeded)).status_code == 401


def test_require_role_rejects_unknown_role():
    with pytest.raises(ValueError):
        require_role("root")
    with pytest.raises(ValueError):
        require_role()


# --- Đăng ký (§16.4) ---


def register(client, **override):
    body = {"username": "newbie", "password": "Newbie-Passw0rd", "full_name": "Người mới", "email": "newbie@minishop.lab"}
    return client.post("/auth/register", json={**body, **override})


def test_register_creates_customer_and_can_login(api_client, log_file):
    response = register(api_client)

    assert response.status_code == 201
    assert response.json()["role"] == "customer"
    assert "password" not in json.dumps(response.json())
    login_response = api_client.post("/auth/login", json={"username": "newbie", "password": "Newbie-Passw0rd"})
    assert login_response.status_code == 200
    (auth,) = [r for r in read_lines(log_file) if r["log_type"] == "auth" and r["action"] == "register"]
    assert auth["username"] == "newbie" and auth["user_id"] == response.json()["id"]
    assert "Newbie-Passw0rd" not in log_file.read_text(encoding="utf-8")


@pytest.mark.parametrize("env_flag", ["off", "on"])
def test_register_rejects_role_field_in_both_states(api_client, env, env_flag):
    # Mass assignment KHÔNG để ở đăng ký, kể cả Before (§16.4).
    env(PROPERTY_AUTHZ=env_flag)

    assert register(api_client, role="admin").status_code == 422


@pytest.mark.parametrize(
    "override",
    [{"password": "short"}, {"username": "a b"}, {"email": "not-an-email"}, {"full_name": ""}],
)
def test_register_validates_input(api_client, override):
    assert register(api_client, **override).status_code == 422


@pytest.mark.parametrize("override", [{"username": "alice"}, {"email": "alice@minishop.lab"}])
def test_register_duplicate_is_conflict(api_client, override):
    response = register(api_client, **override)

    assert response.status_code == 409
    # Cùng một thông báo cho username hay email trùng: không chỉ rõ trường nào.
    assert response.json()["detail"] == "username hoặc email đã được dùng"


# --- Sản phẩm (§16.3, §16.5) ---


def test_product_crud_and_soft_delete(api_client, seeded):
    token = login(api_client, "mia")
    headers = bearer(token)

    created = api_client.post("/api/products", json={"name": "Giày", "price": "350000.00"}, headers=headers)
    assert created.status_code == 201
    product_id = created.json()["id"]

    updated = api_client.put(f"/api/products/{product_id}", json={"name": "Giày da", "price": "399000"}, headers=headers)
    assert updated.status_code == 200
    assert (updated.json()["name"], Decimal(updated.json()["price"])) == ("Giày da", Decimal("399000"))

    assert api_client.delete(f"/api/products/{product_id}", headers=headers).status_code == 204
    # Soft delete: biến khỏi danh sách công khai, xóa/sửa lần nữa → 404.
    assert product_id not in {p["id"] for p in api_client.get("/api/products").json()}
    assert api_client.delete(f"/api/products/{product_id}", headers=headers).status_code == 404
    assert api_client.put(f"/api/products/{product_id}", json={"name": "x", "price": "1"}, headers=headers).status_code == 404


def test_delete_product_keeps_old_invoices(api_client, seeded):
    alice_order = seeded.orders["alice"][0]
    product_id = alice_order.items[0].product_id
    api_client.delete(f"/api/products/{product_id}", headers=bearer(login(api_client, "mia")))

    invoice = api_client.get(f"/api/orders/{alice_order.id}/invoice", headers=bearer(login(api_client, "alice")))

    assert invoice.status_code == 200
    assert invoice.json()["items"][0]["product"]["id"] == product_id


@pytest.mark.parametrize("price", ["0", "-1", "1.001", "100000000"])
def test_product_price_validated(api_client, price):
    token = login(api_client, "mia")

    assert api_client.post("/api/products", json={"name": "X", "price": price}, headers=bearer(token)).status_code == 422


# --- Đặt đơn (§16.5) ---


def test_create_order_uses_server_price(api_client, seeded):
    token = login(api_client, "alice")
    product = seeded.products[1]

    response = api_client.post("/api/orders", json=order_body(product.id, quantity=3), headers=bearer(token))

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "pending"
    assert body["user_id"] == seeded.users["alice"].id
    assert Decimal(body["total"]) == 3 * product.price
    assert Decimal(body["items"][0]["unit_price"]) == product.price
    my_ids = {o["id"] for o in api_client.get("/api/me/orders", headers=bearer(token)).json()}
    assert body["id"] in my_ids


@pytest.mark.parametrize(
    "items",
    [
        [{"product_id": 1, "quantity": 1, "unit_price": "1.00"}],  # client không được gửi giá
        [{"product_id": 1, "quantity": 0}],
        [{"product_id": 1, "quantity": 101}],
        [{"product_id": 1, "quantity": 1}, {"product_id": 1, "quantity": 2}],
        [],
        [{"product_id": 999999, "quantity": 1}],
    ],
)
def test_create_order_rejects_bad_items(api_client, seeded, items):
    token = login(api_client, "alice")

    response = api_client.post("/api/orders", json={"items": items, "shipping_address": "HCM"}, headers=bearer(token))

    assert response.status_code == 422


def test_create_order_rejects_deleted_product(api_client, seeded):
    product_id = seeded.products[0].id
    api_client.delete(f"/api/products/{product_id}", headers=bearer(login(api_client, "mia")))

    response = api_client.post("/api/orders", json=order_body(product_id), headers=bearer(login(api_client, "alice")))

    assert response.status_code == 422


# --- Hủy đơn, đổi trạng thái (§16.5) ---


def new_order(client, seeded, name: str = "alice") -> int:
    response = client.post("/api/orders", json=order_body(seeded.products[0].id), headers=bearer(login(client, name)))
    assert response.status_code == 201
    return response.json()["id"]


def test_cancel_own_pending_order(api_client, seeded):
    order_id = new_order(api_client, seeded)
    token = login(api_client, "alice")

    response = api_client.post(f"/api/orders/{order_id}/cancel", headers=bearer(token))

    assert response.status_code == 200 and response.json()["status"] == "cancelled"
    assert api_client.post(f"/api/orders/{order_id}/cancel", headers=bearer(token)).status_code == 409


def test_cancel_paid_order_conflict(api_client, seeded):
    token = login(api_client, "alice")

    assert api_client.post(f"/api/orders/{seeded.orders['alice'][0].id}/cancel", headers=bearer(token)).status_code == 409


def test_cancel_other_users_order_is_404_even_before(api_client, seeded):
    # Không thuộc kịch bản: kiểm chủ đơn ở CẢ HAI trạng thái (OBJECT_AUTHZ đang off).
    order_id = new_order(api_client, seeded, "bob")

    response = api_client.post(f"/api/orders/{order_id}/cancel", headers=bearer(login(api_client, "alice")))

    assert response.status_code == 404


def test_status_moves_forward_only(api_client, seeded):
    order_id = new_order(api_client, seeded)
    staff = bearer(login(api_client, "sam"))

    def set_status(value: str) -> int:
        return api_client.patch(f"/api/orders/{order_id}/status", json={"status": value}, headers=staff).status_code

    assert set_status("shipped") == 409  # bỏ qua paid
    assert set_status("paid") == 200
    assert set_status("paid") == 409
    assert set_status("shipped") == 200
    assert set_status("paid") == 409  # shipped là trạng thái cuối
    assert api_client.patch(f"/api/orders/{order_id}/status", json={"status": "cancelled"}, headers=staff).status_code == 422


def test_cancelled_order_cannot_be_advanced(api_client, seeded):
    order_id = new_order(api_client, seeded)
    api_client.post(f"/api/orders/{order_id}/cancel", headers=bearer(login(api_client, "alice")))

    response = api_client.patch(
        f"/api/orders/{order_id}/status", json={"status": "paid"}, headers=bearer(login(api_client, "sam"))
    )

    assert response.status_code == 409


def test_staff_lists_all_orders_with_filter(api_client, seeded):
    pending_id = new_order(api_client, seeded)
    staff = bearer(login(api_client, "sam"))

    everything = api_client.get("/api/orders", headers=staff).json()
    pending = api_client.get("/api/orders", params={"status": "pending"}, headers=staff).json()

    assert len(everything) == 7  # 6 đơn seed + 1 đơn mới
    assert {"id", "user_id", "status", "total", "created_at"} == set(everything[0])
    assert [o["id"] for o in pending] == [pending_id]
    assert api_client.get("/api/orders", params={"status": "lost"}, headers=staff).status_code == 422


def test_staff_reads_any_order_with_authz_on(api_client, env, seeded):
    env(OBJECT_AUTHZ="on")

    response = api_client.get(f"/api/orders/{seeded.orders['bob'][0].id}", headers=bearer(login(api_client, "sam")))

    assert response.status_code == 200


# --- KB4: mass assignment ở PATCH /api/me (§16.6) ---


def test_kb4_before_customer_escalates_to_admin(api_client, log_file, seeded):
    token = login(api_client, "alice")

    response = api_client.patch("/api/me", json={"full_name": "Alice", "role": "admin"}, headers=bearer(token))

    # INTENTIONAL-VULN (Before): một request là thành admin.
    assert response.status_code == 200
    assert response.json()["role"] == "admin"
    # Role đọc từ DB, không nằm trong JWT: CÙNG token cũ có quyền admin ngay.
    assert api_client.get("/api/admin/users", headers=bearer(token)).status_code == 200

    (audit,) = audit_lines(log_file)
    alice_id = seeded.users["alice"].id
    assert audit["event_type"] == "role_change"
    assert (audit["actor_user_id"], audit["target_user_id"]) == (alice_id, alice_id)
    assert (audit["old_role"], audit["new_role"], audit["route"]) == ("customer", "admin", "/api/me")


def test_kb4_before_ignores_non_column_fields_and_protects_password(api_client, seeded):
    token = login(api_client, "alice")

    response = api_client.patch(
        "/api/me", json={"password_hash": "x", "id": 999, "nonsense": 1, "full_name": "A"}, headers=bearer(token)
    )

    assert response.status_code == 200
    assert response.json()["id"] == seeded.users["alice"].id
    # Mật khẩu cũ vẫn đăng nhập được: password_hash không nằm trong tập trường Before cho sửa.
    login(api_client, "alice")


def test_kb4_before_invalid_role_is_conflict(api_client):
    token = login(api_client, "alice")

    assert api_client.patch("/api/me", json={"role": "root"}, headers=bearer(token)).status_code == 409


def test_kb4_after_rejects_role_field(api_client, env, log_file):
    env(PROPERTY_AUTHZ="on")
    token = login(api_client, "alice")

    response = api_client.patch("/api/me", json={"full_name": "Alice", "role": "admin"}, headers=bearer(token))

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "role"]
    assert api_client.get("/api/me", headers=bearer(token)).json()["role"] == "customer"
    assert audit_lines(log_file) == []
    # H6 (tuần 8): bị chặn nhưng vẫn để lại sự kiện cho Wazuh (rule 100262).
    (event,) = mass_assignment_lines(log_file)
    assert event["rejected_fields"] == "role" and event["count"] == 1
    assert event["user_id"] == api_client.get("/api/me", headers=bearer(token)).json()["id"]


def mass_assignment_lines(path: Path) -> list[dict]:
    return [r for r in read_lines(path) if r.get("event_type") == "mass_assignment_attempt"]


@pytest.mark.parametrize(
    ("flag", "body", "expected"),
    [
        ("on", {"nonsense": 1}, []),  # trường lạ không phải cột: gõ nhầm/rác, không phải leo quyền
        ("on", {"full_name": ""}, []),  # sai giá trị trường được phép: lỗi nhập liệu bình thường
        ("on", {"username": "x", "is_weak": False}, ["is_weak,username"]),
        ("off", {"full_name": "A"}, []),  # Before: không qua whitelist, leo quyền thấy qua audit role_change
    ],
)
def test_kb4_attempt_event_only_for_protected_columns(api_client, env, log_file, flag, body, expected):
    env(PROPERTY_AUTHZ=flag)
    token = login(api_client, "alice")

    api_client.patch("/api/me", json=body, headers=bearer(token))

    assert [r["rejected_fields"] for r in mass_assignment_lines(log_file)] == expected


@pytest.mark.parametrize("flag", ["off", "on"])
def test_me_update_allowed_fields(api_client, env, flag):
    env(PROPERTY_AUTHZ=flag)
    token = login(api_client, "alice")

    response = api_client.patch("/api/me", json={"full_name": "Alice Nguyễn", "email": "alice2@minishop.lab"}, headers=bearer(token))

    assert response.status_code == 200
    assert (response.json()["full_name"], response.json()["email"]) == ("Alice Nguyễn", "alice2@minishop.lab")


@pytest.mark.parametrize("flag", ["off", "on"])
def test_me_update_duplicate_email_conflict(api_client, env, flag):
    env(PROPERTY_AUTHZ=flag)
    token = login(api_client, "alice")

    assert api_client.patch("/api/me", json={"email": "bob@minishop.lab"}, headers=bearer(token)).status_code == 409


# --- Admin đổi role (§16.5) ---


def test_admin_changes_role_and_logs_audit(api_client, log_file, seeded):
    token = login(api_client, "admin")
    bob = seeded.users["bob"]

    response = api_client.patch(f"/api/admin/users/{bob.id}/role", json={"role": "staff"}, headers=bearer(token))

    assert response.status_code == 200 and response.json()["role"] == "staff"
    (audit,) = audit_lines(log_file)
    assert (audit["actor_user_id"], audit["target_user_id"]) == (seeded.users["admin"].id, bob.id)
    assert (audit["old_role"], audit["new_role"], audit["route"]) == ("customer", "staff", ADMIN_ROLE_ROUTE)


def test_admin_same_role_no_audit(api_client, log_file, seeded):
    token = login(api_client, "admin")

    response = api_client.patch(
        f"/api/admin/users/{seeded.users['bob'].id}/role", json={"role": "customer"}, headers=bearer(token)
    )

    assert response.status_code == 200
    assert audit_lines(log_file) == []


def test_admin_cannot_change_own_role(api_client, seeded):
    token = login(api_client, "admin")

    response = api_client.patch(
        f"/api/admin/users/{seeded.users['admin'].id}/role", json={"role": "customer"}, headers=bearer(token)
    )

    assert response.status_code == 409


def test_admin_role_change_validation(api_client, seeded):
    token = login(api_client, "admin")

    assert api_client.patch("/api/admin/users/999999/role", json={"role": "staff"}, headers=bearer(token)).status_code == 404
    bob_path = f"/api/admin/users/{seeded.users['bob'].id}/role"
    assert api_client.patch(bob_path, json={"role": "root"}, headers=bearer(token)).status_code == 422


def test_demotion_takes_effect_on_next_request(api_client, seeded):
    mia_token = login(api_client, "mia")
    new_product = {"name": "X", "price": "1000"}
    assert api_client.post("/api/products", json=new_product, headers=bearer(mia_token)).status_code == 201

    api_client.patch(
        f"/api/admin/users/{seeded.users['mia'].id}/role",
        json={"role": "customer"},
        headers=bearer(login(api_client, "admin")),
    )

    # Token cũ của mia vẫn hợp lệ nhưng role đọc từ DB → mất quyền ngay (§16.2).
    assert api_client.post("/api/products", json=new_product, headers=bearer(mia_token)).status_code == 403


def test_admin_list_users_hides_password_hash(api_client):
    response = api_client.get("/api/admin/users", headers=bearer(login(api_client, "admin")))

    assert response.status_code == 200
    assert {u["role"] for u in response.json()} == set(ROLE_OF.values())
    assert "password_hash" not in json.dumps(response.json())
