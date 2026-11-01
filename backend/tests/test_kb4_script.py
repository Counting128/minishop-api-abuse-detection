"""Test script tấn công attacks/kb4_mass_assignment.py.

Script dùng urllib gọi server thật. Ở đây chuyển urllib.request.urlopen của script sang TestClient (shim),
nên chạy đúng code script (_request, do_login, attack) trên app thật mà không cần mạng. Hợp đồng phía server
(Before 200 lên admin + audit, After 422) đã được test_authz.py phủ; test này phủ phía script.
"""

import importlib.util
import io
import urllib.error
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from conftest import PASSWORDS

_SCRIPT = Path(__file__).resolve().parents[2] / "attacks" / "kb4_mass_assignment.py"


def load_script():
    spec = importlib.util.spec_from_file_location("kb4_mass_assignment", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def kb4(monkeypatch, api_client):
    """Nạp script và trỏ urllib.request.urlopen của nó vào TestClient."""
    mod = load_script()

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
        path = urlsplit(req.full_url).path
        headers = {k: v for k, v in req.header_items()}
        r = api_client.request(req.get_method(), path, content=req.data, headers=headers)
        if r.status_code >= 400:
            raise urllib.error.HTTPError(req.full_url, r.status_code, "err", r.headers, io.BytesIO(r.content))
        return _Resp(r)

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)
    return mod


def test_do_login_and_me(kb4):
    token = kb4.do_login("https://testserver", "alice", PASSWORDS["alice"], None)
    status, me = kb4._request("GET", "https://testserver/api/me", None, token=token)
    assert status == 200 and me["role"] == "customer"


def test_kb4_before_escalates(kb4, capsys):
    kb4.attack("https://testserver", "alice", PASSWORDS["alice"], insecure=False)
    out = capsys.readouterr().out
    assert "LEO QUYỀN THÀNH CÔNG" in out
    assert "customer → admin" in out
    # Chuỗi demo đọc được đơn người khác bằng quyền admin
    assert "đơn hàng của người khác" in out


def test_kb4_after_blocked(kb4, env, capsys):
    env(PROPERTY_AUTHZ="on")
    kb4.attack("https://testserver", "alice", PASSWORDS["alice"], insecure=False)
    out = capsys.readouterr().out
    assert "BỊ CHẶN" in out
    assert "422" in out
    assert "không đổi" in out


def test_kb4_patch_payload_contains_role(kb4):
    """PATCH /api/me mà script gửi đúng là {full_name, role} — payload leo quyền."""
    token = kb4.do_login("https://testserver", "alice", PASSWORDS["alice"], None)
    status, body = kb4._request(
        "PATCH", "https://testserver/api/me", None, token=token,
        payload={"full_name": "x", "role": "admin"},
    )
    assert status == 200 and body["role"] == "admin"
