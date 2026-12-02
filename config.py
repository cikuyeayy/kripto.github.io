"""Memuat (atau membangkitkan) konfigurasi dari berkas .env."""
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"


def _buat_env():
    isi = (
        f"HMAC_SECRET_KEY={secrets.token_hex(32)}\n"
        f"FLASK_SECRET_KEY={secrets.token_hex(32)}\n"
        "ADMIN_PASSWORD=admin123\n"
        "DEMO_LOGIN_HINT=1\n"
    )
    fd = os.open(ENV_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(isi)
    print(f"[config] {ENV_PATH.name} dibuat (izin 0600). ADMIN_PASSWORD demo = admin123 (ganti untuk penggunaan nyata).")


def load_config():
    if not ENV_PATH.exists():
        _buat_env()
    load_dotenv(ENV_PATH)
    try:
        hmac_key = bytes.fromhex(os.environ["HMAC_SECRET_KEY"])
    except (KeyError, ValueError):
        raise SystemExit("HMAC_SECRET_KEY harus heksadesimal (64 karakter).")
    if len(hmac_key) < 32:
        raise SystemExit("HMAC_SECRET_KEY minimal 32 byte (64 karakter heksadesimal).")
    secret_key = os.environ.get("FLASK_SECRET_KEY", "")
    admin_pw = os.environ.get("ADMIN_PASSWORD", "")
    if len(secret_key) < 32 or len(admin_pw) < 8:
        raise SystemExit("FLASK_SECRET_KEY minimal 32 karakter dan ADMIN_PASSWORD minimal 8 karakter.")
    return {
        "HMAC_KEY": hmac_key,
        "SECRET_KEY": secret_key,
        "ADMIN_PASSWORD": admin_pw,
        "PORT_PELANGGAN": int(os.environ.get("PORT_PELANGGAN", "5000")),
        "PORT_STAF": int(os.environ.get("PORT_STAF", "5001")),
        "DEMO_LOGIN_HINT": os.environ.get("DEMO_LOGIN_HINT", "1") == "1",
        "DB_PATH": os.environ.get("DB_PATH", str(BASE_DIR / "voucher.db")),
    }
