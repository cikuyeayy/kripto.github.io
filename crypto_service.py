"""Layanan kriptografi murni: tanpa akses berkas atau basis data.

Format token: base64url(JSON kanonis) + "." + HMAC-SHA256 heksadesimal.
Kunci HMAC diterima sebagai parameter dari pemanggil.
"""
import base64
import binascii
import json
import re

from Crypto.Hash import HMAC, SHA256

ISSUER = "DepotAirBiru"
FIELDS = ("expiry_at", "issued_at", "issuer", "nominal_liter", "voucher_id")
MAX_TOKEN_LEN = 700
_B64U = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[0-9a-f]{32}$")


class TokenError(Exception):
    """code: MALFORMED (struktur), HMAC (keaslian), PAYLOAD (skema)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical_json(payload: dict) -> str:
    return json.dumps({k: payload[k] for k in FIELDS}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)


def compute_tag(key: bytes, message: bytes) -> str:
    return HMAC.new(key, message, SHA256).hexdigest()


def make_token(key: bytes, payload: dict) -> str:
    kanonis = canonical_json(payload).encode("utf-8")
    return b64u_encode(kanonis) + "." + compute_tag(key, kanonis)


def fingerprint(token: str) -> str:
    return SHA256.new(token.encode("utf-8")).hexdigest()


def verify_token(key: bytes, token) -> dict:
    """Tiga tahap: struktur, HMAC, skema. Mengembalikan payload atau melempar TokenError."""
    # Tahap 1: struktur
    if not isinstance(token, str) or len(token) > MAX_TOKEN_LEN:
        raise TokenError("MALFORMED")
    bagian = token.split(".")
    if len(bagian) != 2 or not _B64U.match(bagian[0]) or not _HEX64.match(bagian[1]):
        raise TokenError("MALFORMED")
    try:
        mentah = b64u_decode(bagian[0])
        kanonis = mentah.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        raise TokenError("MALFORMED")
    if b64u_encode(mentah) != bagian[0]:
        raise TokenError("MALFORMED")
    # Tahap 2: keaslian (pembandingan waktu-konstan oleh hexverify)
    try:
        HMAC.new(key, mentah, SHA256).hexverify(bagian[1])
    except ValueError:
        raise TokenError("HMAC")
    # Tahap 3: skema
    try:
        payload = json.loads(kanonis)
    except (ValueError, RecursionError):
        raise TokenError("PAYLOAD")
    if not isinstance(payload, dict) or set(payload) != set(FIELDS):
        raise TokenError("PAYLOAD")
    for k in ("expiry_at", "issued_at", "nominal_liter"):
        if type(payload[k]) is not int:
            raise TokenError("PAYLOAD")
    vid = payload["voucher_id"]
    if (payload["issuer"] != ISSUER or not isinstance(vid, str) or not _ID.match(vid)
            or not 1 <= payload["nominal_liter"] <= 1000
            or payload["expiry_at"] <= payload["issued_at"]
            or canonical_json(payload) != kanonis):
        raise TokenError("PAYLOAD")
    return payload


def with_modified_nominal(token: str, nominal: int) -> str:
    """Untuk simulasi modifikasi: ubah nominal tetapi pertahankan tag HMAC lama."""
    badan, tag = token.split(".")
    payload = json.loads(b64u_decode(badan).decode("utf-8"))
    payload["nominal_liter"] = nominal
    return b64u_encode(canonical_json(payload).encode("utf-8")) + "." + tag
