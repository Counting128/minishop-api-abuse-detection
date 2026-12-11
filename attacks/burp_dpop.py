#!/usr/bin/env python3
"""Sinh DPoP proof để dán vào Burp Repeater khi demo After (DPOP=on) — tuần 9, nhận xét demo.

Ở After mỗi request phải kèm header DPoP: proof ký bằng khóa của client, gắn với đúng method + URL (htu)
+ access token (ath), dùng MỘT lần (jti) và chỉ sống DPOP_IAT_WINDOW_S giây (60 s). Burp không tự ký được,
nên sửa ID trong Repeater là proof cũ hết khớp. Script này đóng vai "client của kẻ tấn công": kẻ tấn công là
user hợp lệ (TK1) nên CÓ khóa của chính mình — DPoP không chặn chủ token tự tấn công (KB2, KB4); thứ chặn là
OBJECT_AUTHZ / PROPERTY_AUTHZ + module hành vi. Khóa lưu ở attacks/.burp_dpop_key.pem (gitignore) để login
và các request sau dùng cùng một khóa (token gắn cnf.jkt của khóa này).

    # 1) Proof cho login (chưa có token):
    python3 attacks/burp_dpop.py POST https://192.168.50.30/auth/login
    # 2) Proof cho request có token (dán access_token lấy từ response login):
    python3 attacks/burp_dpop.py GET https://192.168.50.30/api/orders/7/invoice --token eyJ...
    # Khóa mới (phiên tấn công mới):
    python3 attacks/burp_dpop.py --new-key POST https://192.168.50.30/auth/login

Mỗi lần gửi trong Repeater phải chạy lại để lấy proof mới (proof dùng lại -> 401 invalid_dpop).
"""

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
KEY_FILE = Path(__file__).resolve().parent / ".burp_dpop_key.pem"


def load_key(new: bool):
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from common.dpop import DPoPKey

    if new or not KEY_FILE.exists():
        key = DPoPKey.generate()
        KEY_FILE.write_bytes(key.to_private_pem())
        print(f"# Tạo khóa mới: {KEY_FILE.name} (jkt={key.jkt})", file=sys.stderr)
        return key
    return DPoPKey.from_private_pem(KEY_FILE.read_bytes())


def main() -> None:
    parser = argparse.ArgumentParser(description="Sinh DPoP proof cho Burp Repeater (lab đồ án).")
    parser.add_argument("method", help="GET / POST / PATCH ...")
    parser.add_argument("url", help="URL đầy đủ, đúng PUBLIC_BASE_URL của server (vd https://192.168.50.30/api/me)")
    parser.add_argument("--token", help="access token (bỏ Bearer/DPoP ở đầu); có thì proof kèm ath")
    parser.add_argument("--new-key", action="store_true", help="sinh khóa mới thay cho khóa đang lưu")
    args = parser.parse_args()

    token = args.token
    if token:
        for prefix in ("DPoP ", "Bearer "):
            if token.startswith(prefix):
                token = token[len(prefix):]
    key = load_key(args.new_key)
    proof = key.make_proof(args.method, args.url, access_token=token or None)
    # Dòng duy nhất ra stdout: dán thẳng vào Repeater (thay header DPoP cũ).
    print(f"DPoP: {proof}")


if __name__ == "__main__":
    main()
