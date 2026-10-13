"""Test common/dpop.py (RFC 9449): header, chữ ký, htm/htu, jti, ath, nonce, jkt, PEM, iat."""

import base64
import hashlib
import json

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from common.dpop import DPoPKey, make_dpop_proof

URL = "https://minishop.lab/api/orders/1?x=1"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def public_key_from_jwk(jwk: dict):
    return jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))


@pytest.fixture
def key() -> DPoPKey:
    return DPoPKey.generate()


def decode(proof: str):
    jwk = jwt.get_unverified_header(proof)["jwk"]
    return jwt.decode(proof, public_key_from_jwk(jwk), algorithms=["ES256"])


def test_header_typ_alg_and_public_jwk(key):
    header = jwt.get_unverified_header(key.make_proof("get", URL))

    assert header["typ"] == "dpop+jwt"  # KHÔNG phải "JWT" mặc định của PyJWT
    assert header["alg"] == "ES256"
    jwk = header["jwk"]
    assert {"kty", "crv", "x", "y"} == set(jwk)
    assert (jwk["kty"], jwk["crv"]) == ("EC", "P-256")
    assert "d" not in jwk  # không lộ khóa riêng


def test_signature_verifies_and_htm_htu(key):
    claims = decode(key.make_proof("get", URL))

    assert claims["htm"] == "GET"  # đã upper
    assert claims["htu"] == "https://minishop.lab/api/orders/1"  # bỏ ?x=1


def test_jti_present_and_unique(key):
    a = decode(key.make_proof("get", URL))
    b = decode(key.make_proof("get", URL))

    assert a["jti"] and b["jti"]
    assert a["jti"] != b["jti"]


def test_ath_present_only_with_access_token(key):
    token = "access-token-xyz"
    with_token = decode(key.make_proof("get", URL, access_token=token))
    without = decode(key.make_proof("get", URL))

    assert with_token["ath"] == b64url(hashlib.sha256(token.encode("ascii")).digest())
    assert "ath" not in without


def test_nonce_present_only_when_given(key):
    assert decode(key.make_proof("get", URL, nonce="n-123"))["nonce"] == "n-123"
    assert "nonce" not in decode(key.make_proof("get", URL))


def test_jkt_matches_independent_thumbprint_and_is_stable(key):
    jwk = key.public_jwk
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    expected = b64url(hashlib.sha256(canonical).digest())

    assert key.jkt == expected
    assert key.jkt == key.jkt  # ổn định qua nhiều lần gọi


def test_pem_roundtrip_keeps_jkt_and_verifies(key):
    reloaded = DPoPKey.from_private_pem(key.to_private_pem())

    assert reloaded.jkt == key.jkt
    assert decode(reloaded.make_proof("post", URL))["htm"] == "POST"


def test_explicit_iat_is_used(key):
    assert decode(key.make_proof("get", URL, iat=1700000000))["iat"] == 1700000000


def test_module_level_helper_delegates(key):
    proof = make_dpop_proof(key, "delete", URL, access_token="t", nonce="n")
    claims = decode(proof)

    assert claims["htm"] == "DELETE"
    assert claims["nonce"] == "n"
    assert claims["ath"] == b64url(hashlib.sha256(b"t").digest())


def test_non_p256_key_rejected():
    p384 = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(ValueError, match="P-256"):
        DPoPKey(p384)
