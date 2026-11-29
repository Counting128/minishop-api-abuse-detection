"""Test script tấn công attacks/kb3b_refresh_reuse.py ở chế độ --dpop (DPOP=on).

Không gọi script qua mạng (nó dùng urllib + server thật); thay vào đó nạp hàm dựng header DPoP của script
(`_dpop_header`) rồi bắn qua TestClient của app. Mục đích: chứng minh request mà script tạo được app chấp
nhận cho nạn nhân (có khóa) và bị từ chối cho kẻ tấn công (không khóa), đúng kịch bản KB3b After + DPoP.

Hợp đồng phía server (chặn ở bước kiểm proof TRƯỚC rotation, không đốt token nạn nhân) đã được
test_dpop_server.py::test_stolen_refresh_cookie_useless_and_cannot_burn_token phủ; test này phủ phía script.
"""

import importlib.util
import json
from pathlib import Path

import pytest
from conftest import PASSWORDS, PUBLIC_BASE_URL

from app.auth import REFRESH_COOKIE
from common.dpop import DPoPKey

_SCRIPT = Path(__file__).resolve().parents[2] / "attacks" / "kb3b_refresh_reuse.py"


def load_script():
    spec = importlib.util.spec_from_file_location("kb3b_refresh_reuse", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def kb3b():
    return load_script()


@pytest.fixture
def dpop_on(env):
    env(DPOP="on", TOKEN_ROTATION="on")


def _login(api_client, kb3b, key, user="alice"):
    headers = {"Content-Type": "application/json", **kb3b._dpop_header(key, "POST", f"{PUBLIC_BASE_URL}/auth/login")}
    resp = api_client.post("/auth/login", json={"username": user, "password": PASSWORDS[user]}, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"], resp.cookies[REFRESH_COOKIE]


def _refresh(api_client, kb3b, cookie, key):
    api_client.cookies.clear()
    headers = kb3b._dpop_header(key, "POST", f"{PUBLIC_BASE_URL}/auth/refresh")
    return api_client.post("/auth/refresh", cookies={REFRESH_COOKIE: cookie}, headers=headers)


def test_dpop_header_empty_without_key(kb3b):
    assert kb3b._dpop_header(None, "POST", "https://x/auth/refresh") == {}
    hdr = kb3b._dpop_header(DPoPKey.generate(), "POST", "https://x/auth/refresh")
    assert set(hdr) == {"DPoP"} and hdr["DPoP"].count(".") == 2  # JWT 3 phần


def test_victim_login_and_refresh_with_key(api_client, dpop_on, kb3b):
    victim = DPoPKey.generate()
    _, refresh_cookie = _login(api_client, kb3b, victim)

    resp = _refresh(api_client, kb3b, refresh_cookie, victim)

    assert resp.status_code == 200, resp.text
    assert resp.cookies[REFRESH_COOKIE] != refresh_cookie  # rotation đổi cookie


def test_attacker_without_key_blocked_victim_unaffected(api_client, dpop_on, kb3b, log_file):
    victim = DPoPKey.generate()
    _, original = _login(api_client, kb3b, victim)

    # Nạn nhân refresh bình thường (có khóa) → cookie xoay vòng.
    rotated = _refresh(api_client, kb3b, original, victim)
    assert rotated.status_code == 200
    victim_new = rotated.cookies[REFRESH_COOKIE]

    # Kẻ tấn công phát lại cookie CŨ nhưng KHÔNG có khóa (key=None → không header DPoP) → 401.
    attacker = _refresh(api_client, kb3b, original, None)
    assert attacker.status_code == 401

    # Family KHÔNG bị khai tử: nạn nhân vẫn refresh được bằng cookie mới của mình.
    again = _refresh(api_client, kb3b, victim_new, victim)
    assert again.status_code == 200, again.text

    # Không có sự kiện refresh_reuse (proof chặn trước khi tới nhánh đốt token).
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert not [r for r in lines if r.get("event_type") == "refresh_reuse"]
    # H6 (tuần 8): nhưng lần dùng trộm bị chặn vẫn ra đúng một sự kiện refresh_key_mismatch (rule 100231),
    # nên KB3b ở After không còn "vô hình" với Wazuh.
    assert len([r for r in lines if r.get("event_type") == "refresh_key_mismatch"]) == 1


def test_attacker_with_wrong_key_also_blocked(api_client, dpop_on, kb3b):
    victim = DPoPKey.generate()
    _, original = _login(api_client, kb3b, victim)

    # Kẻ tấn công có khóa riêng khác → proof hợp lệ nhưng jkt không khớp token → 401.
    attacker_key = DPoPKey.generate()
    resp = _refresh(api_client, kb3b, original, attacker_key)

    assert resp.status_code == 401
