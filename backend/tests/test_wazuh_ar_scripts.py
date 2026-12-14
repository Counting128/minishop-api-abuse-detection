"""Kiểm cú pháp các script active response (deploy/wazuh/*.sh).

Lý do có test này: bản revoke_session.sh đầu tiên bị cắt cụt giữa một chuỗi (tuần 7), bash từ chối chạy nên
Wazuh gọi mà không có gì xảy ra và cũng không có dòng log nào. `bash -n` bắt đúng loại lỗi đó.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = sorted((Path(__file__).resolve().parents[2] / "deploy" / "wazuh").glob("*.sh"))
# Gọi theo đường dẫn đầy đủ: trên Windows, "bash" trần bị CreateProcess đưa về stub WSL trong System32.
BASH = shutil.which("bash")


def test_active_response_scripts_exist():
    assert {p.name for p in SCRIPTS} >= {"block_ip.sh", "revoke_session.sh"}


@pytest.mark.skipif(BASH is None, reason="cần bash để kiểm cú pháp")
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_active_response_script_parses(script: Path):
    result = subprocess.run([BASH, "-n", script.name], cwd=script.parent, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_active_response_script_uses_lf(script: Path):
    # CRLF làm hỏng shebang trên Linux (.gitattributes ép eol=lf cho *.sh).
    assert b"\r\n" not in script.read_bytes()


# --- Chạy thật revoke_session.sh với một API internal giả (tuần 8: 100220 đổi từ revoke sang lock) ---

CURL = shutil.which("curl")
PYTHON = shutil.which("python3")


def _run_revoke(tmp_path, rule_id: str, data: dict) -> tuple[list[tuple[str, dict, str | None]], str]:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    calls: list[tuple[str, dict, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            calls.append((self.path, json.loads(body or b"{}"), self.headers.get("X-Internal-Key")))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env_file = tmp_path / ".env"
    env_file.write_text("INTERNAL_API_KEY=test-key\n", encoding="utf-8")
    log = tmp_path / "ar.log"
    alert = {"command": "add", "parameters": {"alert": {"rule": {"id": rule_id}, "data": data}}}
    script = next(p for p in SCRIPTS if p.name == "revoke_session.sh")
    try:
        subprocess.run([BASH, str(script)], input=json.dumps(alert) + "\n", text=True, timeout=20, check=True,
                       env={"PATH": __import__("os").environ["PATH"], "MINISHOP_ENV_FILE": str(env_file),
                            "MINISHOP_AR_LOG": str(log),
                            "MINISHOP_INTERNAL_URL": f"http://127.0.0.1:{srv.server_address[1]}"})
    finally:
        srv.shutdown()
    return calls, log.read_text(encoding="utf-8")


@pytest.mark.skipif(None in (BASH, CURL, PYTHON), reason="cần bash, curl, python3")
def test_revoke_session_100220_locks_account(tmp_path):
    # KB2: kẻ dò BOLA có mật khẩu của chính mình; chỉ thu hồi token thì đăng nhập lại được -> phải khóa.
    calls, log = _run_revoke(tmp_path, "100220", {"user_id": "21"})
    # Tín hiệu theo ngưỡng: khóa TẠM (không permanent), tự mở sau LOCK_DEFAULT_S.
    assert calls == [("/internal/lock", {"user_id": 21, "reason": "bola", "rule_id": "100220"}, "test-key")]
    assert "LOCK: rule 100220 (bola_suspect) — khóa tài khoản user=21 thành công" in log
    assert "test-key" not in log


@pytest.mark.skipif(None in (BASH, CURL, PYTHON), reason="cần bash, curl, python3")
def test_revoke_session_100261_locks_target(tmp_path):
    calls, log = _run_revoke(tmp_path, "100261", {"user_id": "21", "target_user_id": "22"})
    assert calls == [("/internal/lock", {"user_id": 22, "permanent": True, "reason": "privilege_escalation",
                                         "rule_id": "100261"}, "test-key")]
    assert "LOCK: rule 100261 (role_change) — khóa tài khoản user=22 đến khi admin mở" in log


@pytest.mark.skipif(None in (BASH, CURL, PYTHON), reason="cần bash, curl, python3")
def test_revoke_session_100212_locks_compromised_account(tmp_path):
    # KB1 tuần 9: tài khoản đăng nhập thành công từ IP đang dò stuffing -> khóa (kẻ tấn công có mật khẩu).
    calls, log = _run_revoke(tmp_path, "100212", {"user_id": "31"})
    assert calls == [("/internal/lock", {"user_id": 31, "permanent": True, "reason": "account_compromise",
                                         "rule_id": "100212"}, "test-key")]
    assert "LOCK: rule 100212 (stuffing_compromise) — khóa tài khoản user=31 đến khi admin mở" in log
