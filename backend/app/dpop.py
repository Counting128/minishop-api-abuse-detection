"""Kiểm DPoP proof phía server (RFC 9449 §4.3, docs/token-design.md §4).

Client (trình duyệt, Locust, script) tự giữ một khóa EC P-256 và ký một proof JWT ngắn cho MỖI request.
Access token và refresh token được gắn với thumbprint (jkt) của khóa đó, nên token bị lộ mà không có khóa
riêng thì vô dụng. Phía tạo proof: common/dpop.py (Python) và frontend/src/api/dpop.ts (trình duyệt).

Không phụ thuộc FastAPI. Mọi lỗi đều ném InvalidProof; auth.py đổi thành cùng một 401 như các lỗi khác (§15.2).
"""

import base64
import hashlib
import json
import time

import jwt
import redis

from app.config import get_settings

PROOF_TYP = "dpop+jwt"
PROOF_ALG = "ES256"
# jti do client sinh: giới hạn độ dài để không làm phình key Redis.
MAX_JTI_LEN = 128


class InvalidProof(Exception):
    """Proof thiếu, sai định dạng, sai chữ ký, không khớp request/token, hết hạn hoặc bị dùng lại."""


def key_proof_jti(jkt: str, jti: str) -> str:
    # Theo từng khóa: client này không thể chiếm trước jti của client khác.
    return f"dpop_jti:{jkt}:{jti}"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwk_thumbprint(jwk: dict) -> str:
    """Thumbprint RFC 7638 của khóa EC công khai: sha256 của JSON chuẩn hóa {crv, kty, x, y}.

    Viết lại ở đây (không import common/dpop.py) vì image backend chỉ chứa thư mục backend/;
    test_dpop_server kiểm hai bản cho cùng một kết quả.
    """
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}, sort_keys=True, separators=(",", ":")
    )
    return _b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def access_token_hash(access_token: str) -> str:
    """Giá trị claim ath: base64url(sha256(access token))."""
    return _b64url(hashlib.sha256(access_token.encode("ascii")).digest())


def expected_htu(path: str) -> str:
    """htu mà client phải ký: PUBLIC_BASE_URL + path, không query (§15.1).

    Không dựng từ Host/scheme của request: sau Nginx, uvicorn thấy http://api:8000, và Host do client
    tự đặt được. PUBLIC_BASE_URL là địa chỉ thật người dùng gõ vào trình duyệt.
    """
    return get_settings().public_base_url + path


def verify_proof(r: redis.Redis, proof: str | None, *, method: str, path: str, access_token: str | None = None) -> str:
    """Kiểm đủ các bước RFC 9449 §4.3, trả jkt của khóa đã ký proof.

    access_token: có thì bắt buộc claim ath khớp (proof gắn với đúng token đó); None cho /auth/login và
    /auth/refresh (chưa có access token). Việc so jkt với token (cnf.jkt / refresh) là của bên gọi.
    """
    if not proof:
        raise InvalidProof("thiếu header DPoP")
    try:
        header = jwt.get_unverified_header(proof)
    except jwt.PyJWTError as exc:
        raise InvalidProof("proof không phải JWT") from exc

    # 1–2. typ và alg cố định. Chặn "none" và HS256 (khóa đối xứng dùng jwk làm secret). alg được kiểm
    # thêm lần nữa ở jwt.decode(algorithms=[ES256]) bên dưới; kiểm sớm ở đây cho rõ thứ tự các bước RFC.
    if header.get("typ") != PROOF_TYP or header.get("alg") != PROOF_ALG:
        raise InvalidProof("typ/alg không hợp lệ")

    # 3. jwk: khóa EC P-256 công khai. Có "d" nghĩa là client gửi cả khóa riêng.
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or "d" in jwk or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise InvalidProof("jwk không hợp lệ")
    try:
        public_key = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))
        jkt = jwk_thumbprint(jwk)
    except (jwt.PyJWTError, KeyError, ValueError, TypeError) as exc:
        raise InvalidProof("jwk không hợp lệ") from exc

    # 4. Chữ ký khớp jwk trong chính header. iat kiểm riêng ở bước 6 (cho phép lệch giờ hai chiều).
    window = get_settings().dpop_iat_window_s
    try:
        claims = jwt.decode(
            proof, public_key, algorithms=[PROOF_ALG], leeway=window, options={"require": ["jti", "htm", "htu", "iat"]}
        )
    except jwt.PyJWTError as exc:
        raise InvalidProof("chữ ký hoặc claim không hợp lệ") from exc

    # 5. Proof dành cho đúng request này.
    if claims["htm"] != method.upper() or claims["htu"] != expected_htu(path):
        raise InvalidProof("htm/htu không khớp request")

    # 6. Còn mới: |now - iat| ≤ cửa sổ.
    iat = claims["iat"]
    if not isinstance(iat, int) or abs(int(time.time()) - iat) > window:
        raise InvalidProof("iat ngoài cửa sổ")

    # 7. Gắn với đúng access token.
    if access_token is not None and claims.get("ath") != access_token_hash(access_token):
        raise InvalidProof("ath không khớp access token")

    # 8. Mỗi proof dùng một lần. Proof còn hợp lệ tới iat + window, iat có thể sớm hơn now tới window,
    # nên giữ jti 2 × window là đủ phủ.
    jti = claims["jti"]
    if not isinstance(jti, str) or not jti or len(jti) > MAX_JTI_LEN:
        raise InvalidProof("jti không hợp lệ")
    if not r.set(key_proof_jti(jkt, jti), "1", nx=True, ex=2 * window):
        raise InvalidProof("proof đã được dùng")

    return jkt
