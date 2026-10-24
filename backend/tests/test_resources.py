"""Test router tài nguyên (CLAUDE.md §6, §15.9): products công khai, BOLA ở orders, invoice luôn mở, /api/me."""

import json
from decimal import Decimal
from pathlib import Path

from conftest import bearer, login


def read_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def request_lines(path: Path, route: str) -> list[dict]:
    return [r for r in read_lines(path) if r["log_type"] == "request" and r["route"] == route]


def assert_no_password_hash(payload) -> None:
    assert "password_hash" not in json.dumps(payload)


# --- products (công khai) ---


def test_products_public_no_token(api_client):
    response = api_client.get("/api/products")

    assert response.status_code == 200
    products = response.json()
    assert len(products) == 3
    assert {"id", "name", "price"} == set(products[0])
    assert_no_password_hash(products)


# --- orders: BOLA theo cờ OBJECT_AUTHZ ---


def test_orders_before_allows_cross_user_bola(api_client, seeded):
    token = login(api_client, "alice")
    bob_order = seeded.orders["bob"][0]

    response = api_client.get(f"/api/orders/{bob_order.id}", headers=bearer(token))

    # INTENTIONAL-VULN (Before): alice đọc được đơn của bob
    assert response.status_code == 200
    assert response.json()["id"] == bob_order.id
    assert_no_password_hash(response.json())


def test_orders_after_blocks_cross_user(api_client, env, seeded):
    env(OBJECT_AUTHZ="on")
    token = login(api_client, "alice")

    bob_order = seeded.orders["bob"][0]
    alice_order = seeded.orders["alice"][0]

    assert api_client.get(f"/api/orders/{bob_order.id}", headers=bearer(token)).status_code == 404
    assert api_client.get(f"/api/orders/{alice_order.id}", headers=bearer(token)).status_code == 200


def test_orders_after_admin_bypasses_authz(api_client, env, seeded):
    env(OBJECT_AUTHZ="on")
    token = login(api_client, "admin")

    for name in ("alice", "bob", "admin"):
        order = seeded.orders[name][0]
        assert api_client.get(f"/api/orders/{order.id}", headers=bearer(token)).status_code == 200


def test_order_not_found(api_client):
    token = login(api_client, "alice")

    assert api_client.get("/api/orders/999999", headers=bearer(token)).status_code == 404
    assert api_client.get("/api/orders/999999/invoice", headers=bearer(token)).status_code == 404


# --- invoice: cố ý mở kể cả OBJECT_AUTHZ=on (KB2 variant) ---


def test_invoice_open_even_with_authz_on(api_client, env, seeded):
    env(OBJECT_AUTHZ="on")
    token = login(api_client, "alice")
    bob_order = seeded.orders["bob"][0]

    response = api_client.get(f"/api/orders/{bob_order.id}/invoice", headers=bearer(token))

    assert response.status_code == 200
    body = response.json()
    assert body["order_id"] == bob_order.id
    assert body["items"]
    for item in body["items"]:
        expected = Decimal(str(item["quantity"])) * Decimal(item["unit_price"])
        assert Decimal(item["total"]) == expected
    assert_no_password_hash(body)


# --- /api/me ---


def test_me_returns_own_profile_without_password_hash(api_client, seeded):
    token = login(api_client, "alice")

    response = api_client.get("/api/me", headers=bearer(token))

    assert response.status_code == 200
    assert response.json() == {
        "id": seeded.users["alice"].id,
        "username": "alice",
        "full_name": "Alice",
        "email": "alice@minishop.lab",
        "role": "customer",
    }
    assert_no_password_hash(response.json())


def test_my_orders_lists_only_own_orders_newest_first(api_client, seeded):
    token = login(api_client, "alice")

    response = api_client.get("/api/me/orders", headers=bearer(token))

    assert response.status_code == 200
    body = response.json()
    expected_ids = sorted((o.id for o in seeded.orders["alice"]), reverse=True)
    assert [o["id"] for o in body] == expected_ids
    assert {"id", "status", "total", "created_at"} == set(body[0])
    assert_no_password_hash(body)


def test_my_orders_scoped_even_with_authz_off(api_client, seeded):
    # OBJECT_AUTHZ chỉ áp cho /api/orders/{id}; /api/me/orders lọc theo user ở cả hai trạng thái.
    token = login(api_client, "bob")

    ids = {o["id"] for o in api_client.get("/api/me/orders", headers=bearer(token)).json()}

    assert ids == {o.id for o in seeded.orders["bob"]}


def test_my_orders_requires_token(api_client):
    assert api_client.get("/api/me/orders").status_code == 401


# --- log request có object_id ---


def test_order_request_logs_object_id(api_client, log_file, seeded):
    token = login(api_client, "alice")
    order = seeded.orders["alice"][0]

    api_client.get(f"/api/orders/{order.id}", headers=bearer(token))

    (record,) = request_lines(log_file, "/api/orders/{id}")
    assert record["object_id"] == order.id
