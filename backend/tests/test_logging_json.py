"""Test log JSON (CLAUDE.md §8, §15.8): đúng định dạng, không lộ bí mật, ghi đồng thời không xen dòng."""

import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app import logging_json
from app.main import create_app, create_internal_app

COMMON_FIELDS = ["timestamp", "log_type", "request_id", "src_ip"]
REQUEST_FIELDS = ["user_id", "token_id", "method", "path", "route", "object_id", "status", "latency_ms", "user_agent"]
AUTH_FIELDS = ["action", "username", "login_result", "user_id"]
BEHAVIOR_FIELDS = ["event_type", "user_id", "token_id", "count", "window_s", "threshold"]
AUDIT_FIELDS = ["event_type", "actor_user_id", "target_user_id", "old_role", "new_role", "route"]

FORBIDDEN_KEYS = {"password", "password_hash", "cookie", "authorization", "access_token", "refresh_token", "token"}


@pytest.fixture
def log_file(tmp_path: Path):
    path = logging_json.setup(tmp_path / "minishop")  # thư mục chưa có: setup phải tự tạo
    yield path
    logging_json.close()


def read_lines(path: Path) -> list[dict]:
    raw = path.read_bytes()
    assert raw == b"" or raw.endswith(b"\n")
    assert b"\r" not in raw
    return [json.loads(line) for line in raw.decode("utf-8").splitlines()]


def assert_common(record: dict, log_type: str) -> None:
    assert list(record)[:4] == COMMON_FIELDS
    assert record["log_type"] == log_type
    assert record["timestamp"].endswith("Z")
    parsed = datetime.fromisoformat(record["timestamp"])
    assert parsed.utcoffset() == UTC.utcoffset(None)


def write_bola(**override) -> None:
    fields = dict(
        request_id="r-3",
        src_ip="192.168.50.10",
        event_type="bola_suspect",
        user_id=7,
        token_id="jti-1",
        count=5,
        window_s=300,
        threshold=5,
        owned_count=2,
    )
    logging_json.log_behavior(**{**fields, **override})


# --- 3 hàm log_* ---


def test_each_log_type_writes_one_json_line(log_file):
    logging_json.log_request(
        request_id="r-1",
        src_ip="192.168.50.20",
        user_id=None,
        token_id=None,
        method="GET",
        path="/api/products",
        route="/api/products",
        object_id=None,
        status=200,
        latency_ms=1.5,
        user_agent="locust",
    )
    logging_json.log_auth(
        request_id="r-2", src_ip="192.168.50.101", action="login", username="nguyễn", login_result="unknown_user"
    )
    write_bola()

    request, auth, behavior = read_lines(log_file)

    assert_common(request, "request")
    assert list(request)[4:] == REQUEST_FIELDS
    assert_common(auth, "auth")
    assert list(auth)[4:] == AUTH_FIELDS
    assert auth["username"] == "nguyễn"  # ensure_ascii=False: giữ nguyên tiếng Việt
    assert "nguyễn" in log_file.read_text(encoding="utf-8")
    assert_common(behavior, "behavior")
    assert list(behavior)[4:] == BEHAVIOR_FIELDS + ["owned_count"]


def test_refresh_and_logout_have_null_login_result(log_file):
    logging_json.log_auth(request_id="r", src_ip=None, action="refresh", username=None, user_id=3)
    logging_json.log_auth(request_id="r", src_ip=None, action="logout", username=None, user_id=3)

    assert [r["login_result"] for r in read_lines(log_file)] == [None, None]


def test_register_has_null_login_result(log_file):
    logging_json.log_auth(request_id="r", src_ip="10.0.0.1", action="register", username="newbie", user_id=9)

    (record,) = read_lines(log_file)
    assert_common(record, "auth")
    assert (record["action"], record["login_result"], record["user_id"]) == ("register", None, 9)


def test_audit_role_change_fields(log_file):
    logging_json.log_audit(
        request_id="r",
        src_ip="10.0.0.1",
        event_type="role_change",
        actor_user_id=3,
        target_user_id=3,
        old_role="customer",
        new_role="admin",
        route="/api/me",
    )

    (record,) = read_lines(log_file)
    assert_common(record, "audit")
    assert list(record)[4:] == AUDIT_FIELDS
    assert (record["old_role"], record["new_role"], record["route"]) == ("customer", "admin", "/api/me")


def test_behavior_type_specific_fields(log_file):
    common = dict(request_id="r", src_ip="10.0.0.1", count=5, window_s=600, threshold=5)
    logging_json.log_behavior(event_type="stuffing_suspect", user_id=None, token_id=None, **common)
    logging_json.log_behavior(event_type="refresh_reuse", user_id=3, token_id=None, family_id="fam-1", **common)
    logging_json.log_behavior(
        event_type="refresh_key_mismatch", user_id=3, token_id=None, family_id="fam-2", **common
    )
    logging_json.log_behavior(
        event_type="mass_assignment_attempt", user_id=3, token_id="j", rejected_fields=["username", "role"], **common
    )

    logging_json.log_behavior(
        event_type="foreign_object_read", user_id=3, token_id="j", object_id=7, owner_user_id=4,
        route="/api/orders/{id}/invoice", **common,
    )

    stuffing, reuse, mismatch, mass, leak = read_lines(log_file)

    assert list(stuffing)[4:] == BEHAVIOR_FIELDS
    assert list(reuse)[4:] == BEHAVIOR_FIELDS + ["family_id"]
    assert reuse["family_id"] == "fam-1"
    assert list(mismatch)[4:] == BEHAVIOR_FIELDS + ["family_id"]
    assert list(mass)[4:] == BEHAVIOR_FIELDS + ["rejected_fields"]
    assert mass["rejected_fields"] == "role,username"
    assert list(leak)[4:] == BEHAVIOR_FIELDS + ["object_id", "owner_user_id", "route"]
    assert (leak["object_id"], leak["owner_user_id"], leak["route"]) == (7, 4, "/api/orders/{id}/invoice")


def test_request_path_strips_query_defensively(log_file):
    logging_json.log_request(
        request_id="r",
        src_ip=None,
        user_id=None,
        token_id=None,
        method="GET",
        path="/api/x?access_token=abc",
        route=None,
        object_id=None,
        status=404,
        latency_ms=0.1,
        user_agent="x" * 5000,
    )

    (record,) = read_lines(log_file)
    assert record["path"] == "/api/x"
    assert "abc" not in log_file.read_text(encoding="utf-8")
    assert len(record["user_agent"]) == logging_json.MAX_USER_AGENT_LEN


@pytest.mark.parametrize(
    "call",
    [
        lambda: logging_json.log_auth(request_id="r", src_ip=None, action="foo", username="u", login_result="success"),
        lambda: logging_json.log_auth(request_id="r", src_ip=None, action="login", username="u"),
        lambda: logging_json.log_auth(request_id="r", src_ip=None, action="login", username="u", login_result="ok"),
        lambda: logging_json.log_auth(
            request_id="r", src_ip=None, action="refresh", username="u", login_result="success"
        ),
        lambda: write_bola(event_type="x"),
        lambda: logging_json.log_audit(
            request_id="r", src_ip=None, event_type="x", actor_user_id=1, target_user_id=1,
            old_role="customer", new_role="admin", route="/api/me",
        ),
        lambda: write_bola(owned_count=None),
        lambda: write_bola(family_id="fam-1"),
        lambda: write_bola(event_type="refresh_reuse", owned_count=None),
        lambda: write_bola(event_type="refresh_key_mismatch", owned_count=None),
        lambda: write_bola(event_type="mass_assignment_attempt", owned_count=None),
        lambda: write_bola(rejected_fields=["role"]),
        lambda: write_bola(object_id=1, owner_user_id=2, route="/api/orders/{id}"),
        lambda: write_bola(event_type="foreign_object_read", owned_count=None, object_id=1, owner_user_id=2),
    ],
)
def test_invalid_values_raise(log_file, call):
    with pytest.raises(ValueError):
        call()
    assert read_lines(log_file) == []


def test_log_without_setup_raises():
    logging_json.close()

    with pytest.raises(RuntimeError, match="setup"):
        write_bola()


def test_concurrent_writes_do_not_interleave(log_file):
    threads_n, per_thread = 16, 200

    def worker(n: int) -> None:
        for i in range(per_thread):
            write_bola(request_id=f"{n}-{i}", token_id="j" * 300)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(threads_n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    records = read_lines(log_file)
    assert len(records) == threads_n * per_thread
    assert {r["request_id"] for r in records} == {f"{n}-{i}" for n in range(threads_n) for i in range(per_thread)}


# --- Middleware log request ---


@pytest.fixture
def client(env, log_file):  # env: create_app() cần get_settings() sẵn sàng
    app = create_app()

    @app.get("/api/x")
    def plain() -> dict:
        return {}

    @app.get("/api/orders/{id}")
    def order(id: str) -> dict:
        return {"id": id}

    @app.get("/api/authed")
    def authed(request: Request) -> dict:
        # Mô phỏng việc auth sẽ làm: đặt user_id/token_id vào request.state
        request.state.user_id = 7
        request.state.token_id = "jti-abc"
        return {"request_id": request.state.request_id}

    @app.get("/api/boom")
    def boom() -> dict:
        raise RuntimeError("boom")

    return TestClient(app, raise_server_exceptions=False)


def test_request_log_strips_query_and_never_logs_secrets(client, log_file):
    response = client.get(
        "/api/x?access_token=abc",
        headers={"Authorization": "Bearer SECRET_TOKEN", "Cookie": "refresh=SECRET_COOKIE", "User-Agent": "ffuf/2.1"},
    )
    assert response.status_code == 200

    (record,) = read_lines(log_file)
    assert_common(record, "request")
    assert list(record)[4:] == REQUEST_FIELDS
    assert record["path"] == "/api/x"
    assert record["route"] == "/api/x"
    assert record["method"] == "GET"
    assert record["status"] == 200
    assert record["user_agent"] == "ffuf/2.1"
    assert record["user_id"] is None and record["token_id"] is None
    assert isinstance(record["latency_ms"], float)
    assert record["src_ip"] == "testclient"

    text = log_file.read_text(encoding="utf-8")
    for secret in ("abc", "SECRET_TOKEN", "SECRET_COOKIE"):
        assert secret not in text
    assert not FORBIDDEN_KEYS & set(record)


def test_request_log_route_template_and_object_id(client, log_file):
    client.get("/api/orders/42")
    client.get("/api/orders/FUZZ'--")
    client.get("/khong-ton-tai")

    numeric, junk, missing = read_lines(log_file)
    assert numeric["route"] == "/api/orders/{id}"
    assert numeric["path"] == "/api/orders/42"
    assert numeric["object_id"] == 42
    assert junk["object_id"] == "FUZZ'--"
    assert missing["status"] == 404
    assert missing["route"] is None
    assert missing["object_id"] is None


def test_request_log_reads_user_from_state(client, log_file):
    first = client.get("/api/authed").json()["request_id"]
    client.get("/api/authed")

    a, b = read_lines(log_file)
    assert (a["user_id"], a["token_id"]) == (7, "jti-abc")
    assert a["request_id"] == first  # handler thấy đúng request_id mà middleware ghi
    assert uuid.UUID(a["request_id"]).version == 4
    assert a["request_id"] != b["request_id"]


def test_request_log_records_500_on_handler_error(client, log_file):
    assert client.get("/api/boom").status_code == 500

    (record,) = read_lines(log_file)
    assert record["status"] == 500
    assert record["route"] == "/api/boom"


@pytest.mark.parametrize("path", sorted({"/health", "/docs", "/redoc", "/openapi.json"}))
def test_health_and_docs_are_not_logged(client, log_file, path):
    assert client.get(path).status_code == 200
    assert read_lines(log_file) == []


def test_unlogged_paths_match_exactly(client, log_file):
    client.get("/health/x")

    (record,) = read_lines(log_file)
    assert record["path"] == "/health/x"


def test_internal_app_does_not_log_requests(log_file):
    response = TestClient(create_internal_app()).post("/internal/revoke")

    assert response.status_code == 401
    assert read_lines(log_file) == []
