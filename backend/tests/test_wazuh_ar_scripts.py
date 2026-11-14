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
