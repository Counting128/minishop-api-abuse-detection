#!/usr/bin/env python3
"""Đo định lượng KB1–KB4: tự chạy N lượt mỗi kịch bản × trạng thái, thu mốc thời gian (D1/D2, report-week6.md §2.D).

Thay cho việc chạy tay + chụp ảnh từng lượt: lặp mỗi kịch bản N lần, đo thời gian mỗi lượt (mốc "request đầu
→ lượt chạy xong" của attack script), đọc lại kết quả (số tài khoản chiếm được / đơn lộ / bị chặn hay không),
rồi in trung vị kèm min/max (đề cương mục 7: 10 lần mỗi ô, báo trung vị + min/max).

Chạy TỪ KALI, cùng chỗ với attacks/kb*.py:

    python3 attacks/measure.py --target https://192.168.50.30 --insecure --runs 10 --kb all --state both

Vì active response (block_ip.sh) chặn IP Kali giữa chừng, mỗi lượt cần GỠ chặn trước khi chạy, nếu không các
lượt sau nhận 403 và số đo sai. Truyền --web-ssh để script tự gỡ qua SSH (đồng thời đọc được mốc log hành vi
và mốc active-response để tính độ trễ phát hiện):

    python3 attacks/measure.py ... --web-ssh mini-shop-vm@192.168.2.181

Không có --web-ssh thì script vẫn chạy nhưng in nhắc gỡ chặn tay giữa các lượt (lệnh trong docs/lab-setup.md).

Chỉ dùng thư viện chuẩn để chạy được trên Kali không cần cài thêm. Mốc cảnh báo Wazuh chính xác (alerts.json
trên Wazuh Server) đọc ở tuần 8–9; ở đây lấy mốc active-responses.log trên Web Server làm xấp xỉ "đã phản ứng".
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

ANSI = re.compile(r"\x1b\[[0-9;]*m")
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Lệnh gỡ chặn IP Kali trên Web Server (docs/lab-setup.md; huong-dan tuần 7).
UNBLOCK_CMD = (
    'echo "" > ~/DoAnCN/deploy/nginx/blocklist.map '
    "&& docker exec minishop-nginx-1 nginx -s reload"
)
BEHAVIOR_LOG = "/var/log/minishop/app.json"
AR_LOG = "/var/ossec/logs/active-responses.log"

# Xoá state module hành vi trong Redis — CHỈ behavior:* (KHÔNG đụng token rt:/family:/dpop_jti:). Dùng với
# --reset-behavior để mỗi lượt KB1-After kích hoạt lại phát hiện từ đầu: stuffing_suspect phát tối đa 1
# lần/cửa sổ 600s/khóa, nên nếu không reset thì các lượt lặp trong cùng cửa sổ không bị chặn lại.
RESET_BEHAVIOR_CMD = (
    "docker exec minishop-redis-1 sh -c "
    "'redis-cli --scan --pattern \"behavior:*\" | xargs -r redis-cli del >/dev/null; echo reset-ok'"
)

# Reset tài khoản thử KB4 (user 'trang'): mở khoá (xoá user:locked:<id> trong Redis) + hạ role về customer.
# Cần cho KB4-Before đo lặp: mỗi lần privesc thành công, audit role_change -> Wazuh 100261 -> revoke_session.sh
# KHOÁ trang (TTL 900s) và đổi role; nếu không reset thì chỉ lượt đầu leo quyền được, các lượt sau login 401.
RESET_ACCOUNT_CMD = (
    "TRANG_ID=$(docker exec minishop-db-1 psql -U minishop -d minishop -t -A -c "
    "\"select id from users where username='trang'\"); "
    "docker exec minishop-redis-1 redis-cli del user:locked:$TRANG_ID >/dev/null; "
    "docker exec minishop-db-1 psql -U minishop -d minishop -c "
    "\"update users set role='customer' where username='trang'\" >/dev/null 2>&1; "
    "echo reset-acct-ok"
)


def strip_ansi(s: str) -> str:
    return ANSI.sub("", s)


# --- Trích số liệu kết quả từ stdout mỗi kịch bản (sau khi strip màu) ---

def _search_int(pattern: str, text: str) -> int | None:
    m = re.search(pattern, text)
    return int(m.group(1)) if m else None


def parse_kb1(out: str) -> dict:
    return {
        "accounts_compromised": _search_int(r"Thành công\s*:\s*(\d+)", out),
        "failures": _search_int(r"Thất bại\s*:\s*(\d+)", out),
        "req_per_s": (lambda m: float(m.group(1).replace(",", ".")) if m else None)(
            re.search(r"\(([\d.,]+)\s*req/s\)", out)
        ),
    }


def parse_kb2(out: str) -> dict:
    return {
        "foreign_orders_read": _search_int(r"Tìm thấy:\s*(\d+)", out),
        "invoices_leaked": _search_int(r"Invoice lấy được:\s*(\d+)", out),
    }


def parse_kb3b(out: str) -> dict:
    return {"attacker_blocked": ("BỊ CHẶN" in out) or ("401 Unauthorized" in out)}


def parse_kb4(out: str) -> dict:
    return {
        "privesc_succeeded": ("LEO QUYỀN THÀNH CÔNG" in out) or ("Leo quyền THÀNH CÔNG" in out),
        "blocked_422": "422" in out and "BỊ CHẶN" in out,
    }


# Mỗi KB: script + args riêng cho before/after + parser. after thêm --dpop (theo huong-dan tuần 7).
KB_REGISTRY = {
    "kb1": {"script": "kb1_stuffing.py", "before": [], "after": ["--dpop"], "parse": parse_kb1},
    "kb2": {"script": "kb2_bola.py", "before": [], "after": ["--dpop"], "parse": parse_kb2},
    "kb3b": {"script": "kb3b_refresh_reuse.py", "before": [], "after": ["--dpop"], "parse": parse_kb3b},
    "kb4": {"script": "kb4_mass_assignment.py", "before": [], "after": ["--dpop"], "parse": parse_kb4},
}
# KB3a (rò token qua Referer) cần trình duyệt thật, không tự động hóa bằng script → không đo ở đây.


try:
    import paramiko  # tùy chọn: cho phép unblock bằng mật khẩu (MEASURE_WEB_PASS) khi không có khóa SSH
except ImportError:
    paramiko = None

WEB_PASS = os.environ.get("MEASURE_WEB_PASS")


def _ssh_exec(web_ssh: str, remote_cmd: str, timeout: int = 30) -> tuple[int, str, str]:
    """Chạy remote_cmd trên web_ssh (user@host), trả (returncode, stdout, stderr).

    Dùng paramiko với mật khẩu từ env MEASURE_WEB_PASS nếu có (không cần khóa SSH); nếu không thì
    gọi ssh hệ thống (dựa vào khóa). Nhờ vậy unblock chạy được mà không phải thêm authorized_keys.
    """
    if WEB_PASS and paramiko is not None:
        user, _, host = web_ssh.partition("@")
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cli.connect(host, username=user, password=WEB_PASS, timeout=timeout,
                    allow_agent=False, look_for_keys=False)
        try:
            _in, out, err = cli.exec_command(remote_cmd, timeout=timeout)
            so = out.read().decode("utf-8", "replace")
            se = err.read().decode("utf-8", "replace")
            rc = out.channel.recv_exit_status()
        finally:
            cli.close()
        return rc, so, se
    cp = subprocess.run(
        ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", f"ConnectTimeout={timeout}",
         web_ssh, remote_cmd],
        capture_output=True, text=True, timeout=timeout + 5,
    )
    return cp.returncode, cp.stdout, cp.stderr


def unblock_ip(web_ssh: str | None) -> None:
    if not web_ssh:
        print("    [!] Chưa cấu hình --web-ssh: tự gỡ chặn IP Kali trước lượt sau (xem docs/lab-setup.md).")
        return
    try:
        rc, _out, err = _ssh_exec(web_ssh, UNBLOCK_CMD)
        if rc != 0:
            print(f"    [!] Gỡ chặn qua SSH lỗi (rc={rc}): {err.strip()[:200]}")
    except Exception as exc:  # paramiko/OSError — fail-soft, không làm hỏng lượt đo
        print(f"    [!] Không gỡ chặn được qua SSH: {exc}")


def reset_behavior_state(web_ssh: str | None) -> None:
    if not web_ssh:
        print("    [!] Chưa cấu hình --web-ssh: không reset được state hành vi.")
        return
    try:
        rc, _out, err = _ssh_exec(web_ssh, RESET_BEHAVIOR_CMD)
        if rc != 0:
            print(f"    [!] Reset behavior lỗi (rc={rc}): {err.strip()[:200]}")
    except Exception as exc:
        print(f"    [!] Không reset được behavior: {exc}")


def reset_account_state(web_ssh: str | None) -> None:
    if not web_ssh:
        print("    [!] Chưa cấu hình --web-ssh: không reset được tài khoản thử.")
        return
    try:
        rc, out, err = _ssh_exec(web_ssh, RESET_ACCOUNT_CMD)
        if rc != 0 or "reset-acct-ok" not in out:
            print(f"    [!] Reset account lỗi (rc={rc}): {(err or out).strip()[:200]}")
    except Exception as exc:
        print(f"    [!] Không reset được account: {exc}")


def latest_behavior_ts(web_ssh: str | None, event_type: str, since_epoch: float) -> str | None:
    """Mốc dòng log hành vi gần nhất khớp event_type sau thời điểm bắt đầu lượt (ISO UTC trong log)."""
    if not web_ssh:
        return None
    try:
        cmd = f"grep -h {shlex.quote(event_type)} {BEHAVIOR_LOG} 2>/dev/null | tail -1"
        _rc, out, _err = _ssh_exec(web_ssh, cmd)
        line = out.strip()
        if not line:
            return None
        rec = json.loads(line)
        return rec.get("ts") or rec.get("timestamp") or rec.get("time")
    except Exception:
        return None


def summarize(values: list[float]) -> dict | None:
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return {
        "n": len(vals),
        "median": round(statistics.median(vals), 2),
        "min": round(min(vals), 2),
        "max": round(max(vals), 2),
    }


def run_one(kb: str, state: str, base_args: list[str], web_ssh: str | None, idx: int, total: int,
            do_reset: bool = False, do_reset_account: bool = False) -> dict:
    spec = KB_REGISTRY[kb]
    script = os.path.join(SCRIPT_DIR, spec["script"])
    args = [sys.executable, script] + base_args + spec[state]
    if kb == "kb1":
        # kb1_combos.txt mở theo cwd; truyền đường dẫn tuyệt đối (cạnh script) để không phụ thuộc cwd.
        args += ["--combo", os.path.join(SCRIPT_DIR, "kb1_combos.txt")]
    print(f"  [{kb}/{state}] lượt {idx}/{total}: {' '.join(shlex.quote(a) for a in args[1:])}")

    unblock_ip(web_ssh)
    if do_reset:
        reset_behavior_state(web_ssh)
    if do_reset_account:
        reset_account_state(web_ssh)
    time.sleep(1)  # cho nginx reload xong

    t0 = time.time()
    t0_wall = datetime.now(timezone.utc).isoformat()
    try:
        cp = subprocess.run(args, capture_output=True, text=True, timeout=1800)
        duration = time.time() - t0
        out = strip_ansi(cp.stdout + cp.stderr)
        metrics = spec["parse"](out)
        rc = cp.returncode
    except subprocess.TimeoutExpired:
        duration = time.time() - t0
        out, metrics, rc = "(timeout)", {}, -1

    event = {"kb1": "stuffing_suspect", "kb2": "bola_suspect"}.get(kb)
    behavior_ts = latest_behavior_ts(web_ssh, event, t0) if event and state == "after" else None

    return {
        "run": idx, "started_utc": t0_wall, "duration_s": round(duration, 2),
        "returncode": rc, "metrics": metrics, "behavior_log_ts": behavior_ts,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Đo định lượng KB1–KB4 (lab đồ án).")
    p.add_argument("--target", default="https://192.168.50.30")
    p.add_argument("--insecure", action="store_true", help="bỏ qua cert tự ký (truyền xuống kb*.py)")
    p.add_argument("--runs", type=int, default=10, help="số lượt mỗi kịch bản × trạng thái (đề cương: 10)")
    p.add_argument("--kb", default="all", help="all | kb1,kb2,... (bỏ qua KB3a — cần trình duyệt)")
    p.add_argument("--state", default="both", choices=["before", "after", "both"])
    p.add_argument("--web-ssh", default=None, help="user@host Web Server để tự gỡ chặn IP + đọc mốc log")
    p.add_argument("--reset-behavior", action="store_true",
                   help="flush behavior:* trong Redis trước MỖI lượt (đo control khi phát hiện được kích "
                        "hoạt lại mỗi lượt; cần cho KB1-After vì stuffing_suspect chỉ phát 1 lần/cửa sổ)")
    p.add_argument("--reset-account", action="store_true",
                   help="mở khoá + hạ role 'trang' về customer trước MỖI lượt (cần cho KB4-Before: mỗi lần "
                        "privesc làm Wazuh khoá tài khoản, không reset thì chỉ lượt đầu leo quyền được)")
    p.add_argument("--out", default=None, help="file JSON kết quả (mặc định: measure_<ts>.json)")
    a = p.parse_args(argv)

    kbs = list(KB_REGISTRY) if a.kb == "all" else [k.strip() for k in a.kb.split(",")]
    bad = [k for k in kbs if k not in KB_REGISTRY]
    if bad:
        print(f"KB không hợp lệ: {bad}. Hợp lệ: {list(KB_REGISTRY)}")
        return 2
    states = ["before", "after"] if a.state == "both" else [a.state]
    base_args = ["--target", a.target] + (["--insecure"] if a.insecure else [])

    print("=" * 64)
    print(f"Đo định lượng — {a.runs} lượt × {len(kbs)} KB × {len(states)} trạng thái")
    print(f"Target: {a.target}   Web SSH: {a.web_ssh or '(không — gỡ chặn tay)'}")
    print("NHẮC: đổi .env Before/After trên Web Server TRƯỚC khi đo mỗi trạng thái (huong-dan tuần 7).")
    print("=" * 64)

    results: dict = {
        "meta": {"target": a.target, "runs": a.runs, "reset_behavior": a.reset_behavior,
                 "reset_account": a.reset_account,
                 "generated_utc": datetime.now(timezone.utc).isoformat()},
        "data": {},
    }
    for kb in kbs:
        results["data"][kb] = {}
        for state in states:
            print(f"\n### {kb.upper()} — {state} ###")
            runs = [run_one(kb, state, base_args, a.web_ssh, i, a.runs, a.reset_behavior, a.reset_account)
                    for i in range(1, a.runs + 1)]
            durations = [r["duration_s"] for r in runs]
            results["data"][kb][state] = {"runs": runs, "duration_summary": summarize(durations)}

    out_path = a.out or os.path.join(os.getcwd(), f"measure_{int(time.time())}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    # Bảng tóm tắt
    print("\n" + "=" * 64)
    print(f"{'KB':<6}{'State':<8}{'n':>3}  {'median':>8}{'min':>8}{'max':>8}  (giây/lượt)")
    print("-" * 64)
    for kb in kbs:
        for state in states:
            s = results["data"][kb][state]["duration_summary"]
            if s:
                print(f"{kb:<6}{state:<8}{s['n']:>3}  {s['median']:>8}{s['min']:>8}{s['max']:>8}")
    print("=" * 64)
    print(f"Chi tiết (gồm số tài khoản/đơn/chặn + mốc log) đã ghi: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
