import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import database as db  # noqa: E402

KEY = b"k" * 32


@pytest.fixture
def key():
    return KEY


@pytest.fixture
def dbpath(tmp_path):
    p = str(tmp_path / "uji.db")
    db.init_db(p)
    return p


@pytest.fixture
def conn(dbpath):
    c = db.connect(dbpath)
    yield c
    c.close()


@pytest.fixture
def buat_app(tmp_path):
    from app import create_app

    def f(mode="semua", hint=False):
        a = create_app({"SECRET_KEY": "s" * 32, "HMAC_KEY": KEY, "ADMIN_PASSWORD": "pw-uji-123",
                        "DB_PATH": str(tmp_path / "app.db"),
                        "SEED_ON_START": False, "DEMO_LOGIN_HINT": hint}, mode=mode)
        a.config["TESTING"] = True
        return a
    return f


@pytest.fixture
def app(buat_app):
    return buat_app()
