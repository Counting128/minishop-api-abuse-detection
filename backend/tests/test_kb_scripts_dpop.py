"""Test cờ --dpop của các script tấn công KB1, KB2, KB4 (attacks/) khi server DPOP=on.

Ở After đầy đủ, login thiếu DPoP proof bị từ chối TRƯỚC bước kiểm mật khẩu, nên script không có --dpop không chạy
được kịch bản (và module hành vi không đếm gì). --dpop cho kẻ tấn công tự sinh khóa, ký proof cho phiên của chính
mình. Các test dưới chứng minh hai điều: (1) request script tạo ra được app chấp nhận; (2) DPoP KHÔNG phải control
của KB1/KB2/KB4 — chặn được là nhờ OBJECT_AUTHZ / PROPERTY_AUTHZ.

Script dùng urllib gọi server thật; ở đây trỏ urllib.request.urlopen sang TestClient (như test_kb4_script.py).
"""

import importlib.util
import io
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from conftest import PASSWORDS, PUBLIC_BASE_URL

_ATTACKS = Path(__file__).resolve().parents[2] / "attacks"


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, _ATTACKS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def via_testclient(monkeypatch, api_client):
    """Trỏ urllib.request.urlopen (script dùng) vào TestClient của app."""

    class _Resp:
        def __init__(self, r):
            self._content = r.content
            self.status = r.status_code

        def read(self):
            return self._content

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, context=None, timeout=None):
        headers = {k: v for k, v in req.header_items()}
        r = api_client.request(req.get_method(), urlsplit(req.full_url).path, content=req.data, headers=headers)
        if r.status_code >= 400:
            raise urllib.error.HTTPError(req.full_url, r.status_code, "err", r.headers, io.BytesIO(r.content))
        return _Resp(r)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return api_client


@pytest.fixture
def combos(tmp_path):
    path = tmp_path / "combos.txt"
    path.write_text(f"alice:{PASSWORDS['alice']}\nbob:sai-mat-khau\nkhong_ton_tai:x\n", encoding="utf-8")
    return str(path)


def test_auth_headers_bearer_without_key_dpop_with_key():
    kb1 = load_script("kb1_stuffing")
    assert kb1.auth_headers(None, "GET", "https://x/api/me") == {}
    assert kb1.auth_headers(None, "GET", "https://x/api/me", "tok") == {"Authorization": "Bearer tok"}
    headers = kb1.auth_headers(kb1.load_dpop_key(), "GET", "https://x/api/me", "tok")
    assert headers["Authorization"] == "DPoP tok" and headers["DPoP"].count(".") == 2


def test_kb1_without_dpop_never_reaches_password_check(via_testclient, env, combos, capsys):
    env(DPOP="on")
    load_script("kb1_stuffing").attack(PUBLIC_BASE_URL, combos, delay=0, insecure=False)
    out = capsys.readouterr().out
    assert "Thành công : 0" in out and "Thất bại   : 3" in out


def test_kb1_with_dpop_still_takes_weak_account(via_testclient, env, combos, capsys):
    """DPoP không chặn credential stuffing: kẻ tấn công tự sinh khóa, mật khẩu đúng vẫn đăng nhập được."""
    env(DPOP="on")
    load_script("kb1_stuffing").attack(PUBLIC_BASE_URL, combos, delay=0, insecure=False, dpop=True)
    out = capsys.readouterr().out
    assert "Thành công : 1" in out and "Thất bại   : 2" in out


def _kb2_login(client, kb2, key, user="alice"):
    headers = kb2.auth_headers(key, "POST", f"{PUBLIC_BASE_URL}/auth/login")
    resp = client.post("/auth/login", json={"username": user, "password": PASSWORDS[user]}, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_kb2_with_dpop_blocked_by_object_authz_not_by_dpop(via_testclient, seeded, env, capsys):
    env(DPOP="on", OBJECT_AUTHZ="on")
    kb2 = load_script("kb2_bola")
    key = kb2.load_dpop_key()
    token = _kb2_login(via_testclient, kb2, key)
    foreign = sorted(o.id for o in seeded.orders["bob"])

    kb2.scan_orders(PUBLIC_BASE_URL, token, foreign[0], foreign[0], 0, None, True, key)

    out = capsys.readouterr().out
    assert "Tìm thấy: 0" in out  # /{id}: 404 nhờ OBJECT_AUTHZ
    assert "Invoice lấy được: 1" in out  # /invoice: cố ý không kiểm quyền (biến thể KB2)


def test_kb2_with_dpop_reads_foreign_order_when_object_authz_off(via_testclient, seeded, env, capsys):
    env(DPOP="on")
    kb2 = load_script("kb2_bola")
    key = kb2.load_dpop_key()
    token = _kb2_login(via_testclient, kb2, key)
    foreign = sorted(o.id for o in seeded.orders["bob"])

    kb2.scan_orders(PUBLIC_BASE_URL, token, foreign[0], foreign[0], 0, None, False, key)

    assert "Tìm thấy: 1" in capsys.readouterr().out


def test_kb4_with_dpop_blocked_by_property_authz(via_testclient, env, capsys):
    env(DPOP="on", PROPERTY_AUTHZ="on")
    load_script("kb4_mass_assignment").attack(PUBLIC_BASE_URL, "alice", PASSWORDS["alice"], insecure=False, dpop=True)
    out = capsys.readouterr().out
    assert "BỊ CHẶN" in out and "không đổi" in out


def test_kb4_with_dpop_escalates_when_property_authz_off(via_testclient, env, capsys):
    """DPoP không chặn mass assignment: chỉ bật DPOP mà PROPERTY_AUTHZ=off thì vẫn leo quyền."""
    env(DPOP="on")
    load_script("kb4_mass_assignment").attack(PUBLIC_BASE_URL, "alice", PASSWORDS["alice"], insecure=False, dpop=True)
    assert "LEO QUYỀN THÀNH CÔNG" in capsys.readouterr().out
