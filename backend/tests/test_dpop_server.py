"""Test DPoP phía server (RFC 9449 §4.3, docs/token-design.md §4): login/refresh/API phải kèm proof,
token gắn với khóa client, token bị lộ dùng ở máy khác vô dụng (KB3 After).

Proof hợp lệ tạo bằng common/dpop.py (cùng hàm Locust và script tấn công dùng). Proof sai tạo tay.
"""

import base64
import json
import time
import uuid
from pathlib import Path

import jwt
import pytest
from conftest import PASSWORDS, PUBLIC_BASE_URL
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app import dpop
from app.auth import REFRESH_COOKIE
from common.dpop import DPoPKey


class Client:
    """Một client DPoP: giữ khóa riêng (để tạo cả proof sai) và ký proof theo PUBLIC_BASE_URL."""

    def __init__(self) -> None:
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.key = DPoPKey(self.private_key)

    def proof(self, method: str, path: str, token: str | None = None, **kw) -> str:
        return self.key.make_proof(method, PUBLIC_BASE_URL + path, access_token=token, **kw)

    def claims(self, method: str, path: str, token: str | None = None) -> dict:
        claims = {"jti": uuid.uuid4().hex, "htm": method, "htu": PUBLIC_BASE_URL + path, "iat": int(time.time())}
        if token is not None:
            claims["ath"] = dpop.access_token_hash(token)
        return claims


@pytest.fixture
def dpop_on(env):
    env(DPOP="on", TOKEN_ROTATION="on")


@pytest.fixture
def alice() -> Client:
    return Client()


def read_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def login(client: TestClient, c: Client, user: str = "alice"):
    return client.post(
        "/auth/login",
        json={"username": user, "password": PASSWORDS[user]},
        headers={"DPoP": c.proof("POST", "/auth/login")},
    )


def get_me(client: TestClient, token: str, proof: str | None, scheme: str = "DPoP"):
    headers = {"Authorization": f"{scheme} {token}"}
    if proof is not None:
        headers["DPoP"] = proof
    return client.get("/api/me", headers=headers)


def logged_in(client: TestClient, c: Client) -> str:
    response = login(client, c)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


# --- Thumbprint ---


def test_server_thumbprint_matches_client_library(alice):
    assert dpop.jwk_thumbprint(alice.key.public_jwk) == alice.key.jkt


# --- Đăng nhập ---


def test_login_without_proof_rejected(api_client, dpop_on):
    response = api_client.post("/auth/login", json={"username": "alice", "password": PASSWORDS["alice"]})

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("DPoP")


def test_login_bad_proof_logged_as_invalid_dpop_and_not_counted(api_client, env, log_file, fake_redis):
    """Chốt tuần 5: login thiếu proof để lại dòng auth invalid_dpop (user_id null kể cả khi username có thật),
    nhưng không vào bộ đếm hành vi — dù gửi tới 8 username khác nhau."""
    env(DPOP="on", TOKEN_ROTATION="on", BEHAVIOR_MODULE="on")

    for i in range(8):
        username = "alice" if i == 0 else f"khong-ton-tai-{i}"
        assert api_client.post("/auth/login", json={"username": username, "password": "x"}).status_code == 401

    auth = [r for r in read_lines(log_file) if r["log_type"] == "auth"]
    assert [(r["action"], r["login_result"], r["user_id"]) for r in auth] == [("login", "invalid_dpop", None)] * 8
    assert auth[0]["username"] == "alice"
    assert [r for r in read_lines(log_file) if r["log_type"] == "behavior"] == []
    assert list(fake_redis.scan_iter("behavior:*")) == []


def test_login_binds_access_token_to_client_key(api_client, dpop_on, alice):
    response = login(api_client, alice)

    assert response.status_code == 200
    assert response.json()["token_type"] == "DPoP"
    claims = jwt.decode(response.json()["access_token"], options={"verify_signature": False})
    assert claims["cnf"] == {"jkt": alice.key.jkt}


# --- Gọi API ---


def test_valid_proof_accepted(api_client, dpop_on, alice):
    token = logged_in(api_client, alice)

    assert get_me(api_client, token, alice.proof("GET", "/api/me", token)).status_code == 200


def test_bearer_scheme_rejected_when_dpop_on(api_client, dpop_on, alice):
    token = logged_in(api_client, alice)

    assert get_me(api_client, token, alice.proof("GET", "/api/me", token), scheme="Bearer").status_code == 401


def test_token_in_url_ignored_when_dpop_on(api_client, dpop_on, alice):
    # Access token trên URL (?access_token=) không bao giờ được nhận; ở đây có thêm DPOP=on.
    token = logged_in(api_client, alice)

    assert api_client.get("/api/me", params={"access_token": token}).status_code == 401


def sign(c: Client, claims: dict, headers: dict, alg: str = "ES256", key=None) -> str:
    return jwt.encode(claims, key if key is not None else c.private_key, algorithm=alg, headers=headers)


def jwk_with_private_part(c: Client) -> dict:
    d = c.private_key.private_numbers().private_value.to_bytes(32, "big")
    return {**c.key.public_jwk, "d": base64.urlsafe_b64encode(d).rstrip(b"=").decode()}


BAD_PROOFS = {
    "thiếu proof": lambda c, t, other: None,
    "khóa khác": lambda c, t, other: other.proof("GET", "/api/me", t),
    "sai method": lambda c, t, other: c.proof("POST", "/api/me", t),
    "sai path": lambda c, t, other: c.proof("GET", "/api/me/orders", t),
    "sai origin": lambda c, t, other: c.key.make_proof("GET", "https://evil.example/api/me", access_token=t),
    "iat quá cũ": lambda c, t, other: c.proof("GET", "/api/me", t, iat=int(time.time()) - 600),
    "iat tương lai": lambda c, t, other: c.proof("GET", "/api/me", t, iat=int(time.time()) + 600),
    "ath của token khác": lambda c, t, other: c.proof("GET", "/api/me", "token-khac"),
    "thiếu ath": lambda c, t, other: c.proof("GET", "/api/me"),
    "typ JWT": lambda c, t, other: sign(c, c.claims("GET", "/api/me", t), {"typ": "JWT", "jwk": c.key.public_jwk}),
    "alg HS256": lambda c, t, other: sign(
        c, c.claims("GET", "/api/me", t), {"typ": "dpop+jwt", "jwk": c.key.public_jwk}, alg="HS256", key="secret" * 6
    ),
    "jwk lộ khóa riêng": lambda c, t, other: sign(
        c, c.claims("GET", "/api/me", t), {"typ": "dpop+jwt", "jwk": jwk_with_private_part(c)}
    ),
    "không phải JWT": lambda c, t, other: "abc.def",
}


@pytest.mark.parametrize("make_proof", BAD_PROOFS.values(), ids=BAD_PROOFS.keys())
def test_bad_proof_rejected(api_client, dpop_on, alice, make_proof):
    token = logged_in(api_client, alice)

    assert get_me(api_client, token, make_proof(alice, token, Client())).status_code == 401


def test_replayed_proof_rejected(api_client, dpop_on, alice):
    token = logged_in(api_client, alice)
    proof = alice.proof("GET", "/api/me", token)

    assert get_me(api_client, token, proof).status_code == 200
    assert get_me(api_client, token, proof).status_code == 401


def test_token_issued_without_dpop_rejected_after_turning_on(api_client, env, alice):
    token = logged_in(api_client, alice)  # DPOP=off: token Bearer, không có cnf
    env(DPOP="on")

    assert get_me(api_client, token, alice.proof("GET", "/api/me", token)).status_code == 401


# --- KB3 After: token bị lộ dùng ở máy kẻ tấn công ---


def test_stolen_access_token_useless_without_key(api_client, dpop_on, alice, log_file, seeded):
    token = logged_in(api_client, alice)
    attacker = Client()

    response = get_me(api_client, token, attacker.proof("GET", "/api/me", token))

    assert response.status_code == 401
    # Token có chữ ký hợp lệ nên dòng log 401 vẫn ghi ai bị dùng trộm token → Wazuh thấy được.
    (line,) = [r for r in read_lines(log_file) if r["log_type"] == "request" and r["status"] == 401]
    assert line["user_id"] == seeded.users["alice"].id and line["token_id"]
    assert token not in log_file.read_text(encoding="utf-8")


def test_refresh_requires_same_key(api_client, dpop_on, alice):
    logged_in(api_client, alice)

    response = api_client.post("/auth/refresh", headers={"DPoP": alice.proof("POST", "/auth/refresh")})

    assert response.status_code == 200
    claims = jwt.decode(response.json()["access_token"], options={"verify_signature": False})
    assert claims["cnf"] == {"jkt": alice.key.jkt}


def test_stolen_refresh_cookie_useless_and_cannot_burn_token(api_client, dpop_on, alice, log_file):
    # KB3b sau khi bật DPoP: kẻ tấn công có cookie nhưng không có khóa riêng của nạn nhân.
    alice_id = int(jwt.decode(logged_in(api_client, alice), options={"verify_signature": False})["sub"])
    attacker_client = TestClient(api_client.app, base_url="https://testserver")
    (cookie,) = [c for c in api_client.cookies.jar if c.name == REFRESH_COOKIE]
    attacker_client.cookies.set(cookie.name, cookie.value, domain=cookie.domain, path=cookie.path)
    attacker = Client()

    stolen = attacker_client.post("/auth/refresh", headers={"DPoP": attacker.proof("POST", "/auth/refresh")})

    assert stolen.status_code == 401
    # Proof kiểm trước rotation: token chưa bị đốt, nạn nhân vẫn refresh bình thường, không có refresh_reuse.
    victim = api_client.post("/auth/refresh", headers={"DPoP": alice.proof("POST", "/auth/refresh")})
    assert victim.status_code == 200
    assert not [r for r in read_lines(log_file) if r.get("event_type") == "refresh_reuse"]
    # H6 (tuần 8): lần dùng trộm bị chặn vẫn để lại đúng một sự kiện cho Wazuh (rule 100231).
    (event,) = [r for r in read_lines(log_file) if r.get("event_type") == "refresh_key_mismatch"]
    assert event["log_type"] == "behavior" and event["user_id"] == alice_id
    assert event["family_id"] and (event["count"], event["window_s"], event["threshold"]) == (1, 0, 1)
    assert cookie.value not in log_file.read_text(encoding="utf-8")


def test_refresh_token_without_key_binding_not_flagged(api_client, env, alice, log_file):
    # Token cấp lúc DPOP=off (không gắn khóa) rồi bật DPOP: bị từ chối nhưng KHÔNG phải dấu hiệu đánh cắp.
    env(DPOP="off", TOKEN_ROTATION="on")
    assert api_client.post("/auth/login", json={"username": "alice", "password": PASSWORDS["alice"]}).status_code == 200
    env(DPOP="on", TOKEN_ROTATION="on")

    assert api_client.post("/auth/refresh", headers={"DPoP": alice.proof("POST", "/auth/refresh")}).status_code == 401
    assert not [r for r in read_lines(log_file) if r.get("event_type") == "refresh_key_mismatch"]


def test_refresh_without_proof_rejected(api_client, dpop_on, alice, log_file):
    logged_in(api_client, alice)

    assert api_client.post("/auth/refresh").status_code == 401
    # Đúng cách script KB3b --dpop làm (kẻ tấn công không có khóa nên không gửi proof): vẫn là sự kiện 100231.
    assert len([r for r in read_lines(log_file) if r.get("event_type") == "refresh_key_mismatch"]) == 1


def test_refresh_with_broken_proof_not_flagged(api_client, dpop_on, alice, log_file):
    # Proof có mặt nhưng hỏng (vd iat lệch giờ): có thể là client thật lỗi đồng hồ -> 401 nhưng không cảnh báo.
    logged_in(api_client, alice)
    stale = alice.proof("POST", "/auth/refresh", iat=int(time.time()) - 3600)

    assert api_client.post("/auth/refresh", headers={"DPoP": stale}).status_code == 401
    assert not [r for r in read_lines(log_file) if r.get("event_type") == "refresh_key_mismatch"]


# --- DPOP=off (Before) ---


def test_dpop_off_issues_bearer_and_ignores_proof_header(api_client, alice):
    token = logged_in(api_client, alice)  # có gửi proof, server bỏ qua

    claims = jwt.decode(token, options={"verify_signature": False})
    assert "cnf" not in claims
    assert get_me(api_client, token, None, scheme="Bearer").status_code == 200


# --- Tuần 9: access_key_mismatch (100232) — access token bị trộm phát lại ở máy khác ---


def mismatch_events(log_file: Path) -> list[dict]:
    return [r for r in read_lines(log_file) if r.get("event_type") == "access_key_mismatch"]


@pytest.mark.parametrize(
    ("scheme", "attacker_signs"),
    [
        ("Bearer", False),  # KB3a collector: phát lại bằng Bearer, không proof
        ("DPoP", False),  # đúng scheme nhưng không có khóa nên không gửi proof
        ("DPoP", True),  # kẻ tấn công ký proof bằng khóa của chính mình
    ],
    ids=["bearer", "khong-proof", "khoa-khac"],
)
def test_stolen_access_token_replay_is_reported(api_client, dpop_on, alice, log_file, seeded, scheme, attacker_signs):
    token = logged_in(api_client, alice)
    proof = Client().proof("GET", "/api/me", token) if attacker_signs else None

    assert get_me(api_client, token, proof, scheme=scheme).status_code == 401

    (event,) = mismatch_events(log_file)
    assert event["log_type"] == "behavior" and event["user_id"] == seeded.users["alice"].id
    assert event["token_id"] and (event["count"], event["window_s"], event["threshold"]) == (1, 0, 1)
    assert token not in log_file.read_text(encoding="utf-8")


def test_legit_and_broken_proofs_not_reported(api_client, dpop_on, alice, log_file):
    token = logged_in(api_client, alice)

    assert get_me(api_client, token, alice.proof("GET", "/api/me", token)).status_code == 200
    # Proof của chủ token nhưng hỏng (lệch giờ): có thể là client thật lỗi đồng hồ -> 401, không cảnh báo.
    stale = alice.proof("GET", "/api/me", token, iat=int(time.time()) - 3600)
    assert get_me(api_client, token, stale).status_code == 401

    assert mismatch_events(log_file) == []


def test_unbound_token_after_turning_dpop_on_not_reported(api_client, env, alice, log_file):
    token = logged_in(api_client, alice)  # DPOP=off: token không gắn khóa
    env(DPOP="on")

    assert get_me(api_client, token, None, scheme="Bearer").status_code == 401
    assert mismatch_events(log_file) == []


def test_bearer_replay_when_dpop_off_succeeds_without_event(api_client, alice, log_file):
    """Before (DPOP=off): token trộm phát lại thành công và KHÔNG có tín hiệu — giới hạn đã nêu của KB3a."""
    token = logged_in(api_client, alice)

    assert get_me(api_client, token, None, scheme="Bearer").status_code == 200
    assert mismatch_events(log_file) == []
