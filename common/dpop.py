"""Tạo DPoP proof (RFC 9449) dùng chung cho Locust và script attacks (CLAUDE.md §7, §15.11).

Đặt ở common/ gốc repo để "pull về chạy luôn": chỉ cần PyJWT + cryptography (đã ghim), không cài gì thêm.
Khóa DPoP là EC P-256 (ES256) do client giữ. Verify phía server và gắn cnf.jkt vào access token là việc backend.
"""

import base64
import hashlib
import json
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ALG = "ES256"
TYP = "dpop+jwt"
_COORD_BYTES = 32  # P-256: x, y mỗi tọa độ 32 byte big-endian


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class DPoPKey:
    """Giữ một khóa riêng EC P-256 và tạo proof gắn với khóa đó."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("DPoP yêu cầu khóa EC P-256 (SECP256R1)")
        self._private_key = private_key

    @classmethod
    def generate(cls) -> "DPoPKey":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_private_pem(cls, pem: bytes | str) -> "DPoPKey":
        if isinstance(pem, str):
            pem = pem.encode("ascii")
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("PEM không phải khóa riêng EC")
        return cls(key)

    def to_private_pem(self) -> bytes:
        """PKCS#8 PEM không mật khẩu — để Locust tái dùng cùng khóa qua nhiều request."""
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @property
    def public_jwk(self) -> dict[str, str]:
        """JWK công khai. TUYỆT ĐỐI không chứa 'd' (khóa riêng)."""
        numbers = self._private_key.public_key().public_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(numbers.x.to_bytes(_COORD_BYTES, "big")),
            "y": _b64url(numbers.y.to_bytes(_COORD_BYTES, "big")),
        }

    @property
    def jkt(self) -> str:
        """Thumbprint RFC 7638 = base64url(sha256(JSON canonical của jwk)).

        Canonical: đúng 4 key {crv, kty, x, y}, thứ tự từ điển, không khoảng trắng, UTF-8.
        Đây là giá trị gắn vào cnf.jkt của access token khi bật DPoP (backend làm sau).
        """
        jwk = self.public_jwk
        canonical = json.dumps(
            {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return _b64url(hashlib.sha256(canonical).digest())

    def make_proof(
        self,
        method: str,
        url: str,
        access_token: str | None = None,
        nonce: str | None = None,
        iat: int | None = None,
        jti: str | None = None,
    ) -> str:
        """Tạo DPoP proof JWT ký ES256 (RFC 9449 §4.2).

        iat/jti cho phép truyền tay để test cửa sổ thời gian và trùng jti.
        """
        # htu: URL không có query và fragment (RFC 9449 §4.2).
        parts = urlsplit(url)
        htu = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))

        claims: dict[str, object] = {
            "jti": jti if jti is not None else uuid.uuid4().hex,
            "htm": method.upper(),
            "htu": htu,
            "iat": iat if iat is not None else int(time.time()),
        }
        if access_token is not None:
            # ath = hash của access token, buộc proof gắn với đúng token đó (RFC 9449 §4.2).
            claims["ath"] = _b64url(hashlib.sha256(access_token.encode("ascii")).digest())
        if nonce is not None:
            claims["nonce"] = nonce

        # headers= để GHI ĐÈ typ mặc định "JWT" của PyJWT thành "dpop+jwt".
        header = {"typ": TYP, "alg": ALG, "jwk": self.public_jwk}
        return jwt.encode(claims, self._private_key, algorithm=ALG, headers=header)


def make_dpop_proof(
    key: DPoPKey,
    method: str,
    url: str,
    access_token: str | None = None,
    nonce: str | None = None,
) -> str:
    """Tiện dụng: delegate sang key.make_proof. Proof luôn phải gắn với một khóa (CLAUDE.md §7)."""
    return key.make_proof(method, url, access_token=access_token, nonce=nonce)
