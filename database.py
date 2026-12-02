"""Modul data: SQLite (WAL), penerbitan, penebusan atomik, pencabutan, sinkronisasi kedaluwarsa.

Basis data hanya menyimpan fingerprint SHA-256 token, tidak pernah token utuh.
Semua query memakai parameter (tanpa penggabungan string).
"""
import secrets
import sqlite3
import time
from contextlib import contextmanager

import crypto_service as cs

SCHEMA = """
CREATE TABLE IF NOT EXISTS vouchers(
  id TEXT PRIMARY KEY,
  nominal_liter INTEGER NOT NULL CHECK(nominal_liter BETWEEN 1 AND 1000),
  issued_at INTEGER NOT NULL,
  expiry_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('issued','redeemed','revoked','expired')),
  fingerprint TEXT NOT NULL UNIQUE,
  redeemed_at INTEGER,
  redeemed_by TEXT
);
CREATE TABLE IF NOT EXISTS transaction_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  voucher_id TEXT,
  fingerprint TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_action ON transaction_logs(action);
"""


def now() -> int:
    return int(time.time())


def connect(path):
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)  # transaksi dikelola manual
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.close()


@contextmanager
def immediate(conn):
    """BEGIN IMMEDIATE: kunci tulis diambil di awal sehingga penulis serentak diserialkan."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def _log(conn, action, actor, voucher_id=None, fp=None, detail=""):
    conn.execute(
        "INSERT INTO transaction_logs(ts,action,actor,voucher_id,fingerprint,detail) VALUES(?,?,?,?,?,?)",
        (now(), action, actor, voucher_id, fp, detail))


def record_event(conn, action, actor, detail=""):
    with immediate(conn):
        _log(conn, action, actor, None, None, detail)


def issue_voucher(conn, key, nominal, ttl_seconds, actor, issued_at=None):
    if type(nominal) is not int or not 1 <= nominal <= 1000:
        raise ValueError("Volume harus bilangan bulat 1 sampai 1000 liter.")
    if type(ttl_seconds) is not int or ttl_seconds <= 0:
        raise ValueError("Masa berlaku tidak valid.")
    t0 = now() if issued_at is None else issued_at
    payload = {"voucher_id": secrets.token_hex(16), "nominal_liter": nominal,
               "issued_at": t0, "expiry_at": t0 + ttl_seconds, "issuer": cs.ISSUER}
    token = cs.make_token(key, payload)
    fp = cs.fingerprint(token)
    with immediate(conn):
        conn.execute(
            "INSERT INTO vouchers(id,nominal_liter,issued_at,expiry_at,status,fingerprint) VALUES(?,?,?,?,'issued',?)",
            (payload["voucher_id"], nominal, t0, payload["expiry_at"], fp))
        _log(conn, "ISSUE", actor, payload["voucher_id"], fp, f"nominal {nominal} L")
    return token, payload, fp


def redeem_voucher(conn, key, token, actor):
    """Verifikasi tiga tahap, lalu perubahan status dalam satu UPDATE bersyarat (atomik)."""
    fp = cs.fingerprint(str(token))
    try:
        payload = cs.verify_token(key, token)
    except cs.TokenError as e:
        with immediate(conn):
            _log(conn, "REDEEM_FAIL_" + e.code, actor, None, fp, "ditolak")
        return {"code": e.code, "fingerprint": fp, "voucher": None}
    t = now()
    vid = payload["voucher_id"]
    with immediate(conn):
        cur = conn.execute(
            "UPDATE vouchers SET status='redeemed', redeemed_at=?, redeemed_by=? "
            "WHERE id=? AND status='issued' AND expiry_at>?", (t, actor, vid, t))
        if cur.rowcount == 1:
            code = "SUCCESS"
        else:
            row = conn.execute("SELECT status FROM vouchers WHERE id=?", (vid,)).fetchone()
            if row is None:
                code = "NOT_FOUND"
            elif row["status"] == "redeemed":
                code = "DOUBLE_SPEND"
            elif row["status"] == "revoked":
                code = "REVOKED"
            else:
                code = "EXPIRED"
                if conn.execute("UPDATE vouchers SET status='expired' WHERE id=? AND status='issued'",
                                (vid,)).rowcount == 1:
                    _log(conn, "EXPIRE", "sistem", vid, fp, "masa berlaku habis")
        _log(conn, "REDEEM_SUCCESS" if code == "SUCCESS" else "REDEEM_FAIL_" + code,
             actor, vid, fp, f"{payload['nominal_liter']} L")
    return {"code": code, "fingerprint": fp, "voucher": payload}


def revoke_voucher(conn, voucher_id, actor):
    t = now()
    with immediate(conn):
        cur = conn.execute("UPDATE vouchers SET status='revoked' WHERE id=? AND status='issued' AND expiry_at>?",
                           (voucher_id, t))
        ok = cur.rowcount == 1
        row = conn.execute("SELECT fingerprint FROM vouchers WHERE id=?", (voucher_id,)).fetchone()
        _log(conn, "REVOKE" if ok else "REVOKE_FAIL_NOT_ACTIVE", actor, voucher_id,
             row["fingerprint"] if row else None, "dibatalkan admin" if ok else "tidak aktif")
    return ok


def sync_expired(conn):
    t = now()
    with immediate(conn):
        rows = conn.execute("SELECT id, fingerprint FROM vouchers WHERE status='issued' AND expiry_at<=?", (t,)).fetchall()
        for r in rows:
            conn.execute("UPDATE vouchers SET status='expired' WHERE id=? AND status='issued'", (r["id"],))
            _log(conn, "EXPIRE", "sistem", r["id"], r["fingerprint"], "masa berlaku habis")
    return len(rows)


def check_voucher(conn, key, token):
    """Pemeriksaan hanya-baca untuk pelanggan dan petugas (tidak mengubah status)."""
    try:
        payload = cs.verify_token(key, token)
    except cs.TokenError as e:
        return {"ok": False, "code": e.code, "payload": None, "status": None}
    row = conn.execute("SELECT status, expiry_at FROM vouchers WHERE id=?", (payload["voucher_id"],)).fetchone()
    if row is None:
        return {"ok": True, "code": "NOT_FOUND", "payload": payload, "status": None}
    status = row["status"]
    if status == "issued" and row["expiry_at"] <= now():
        status = "expired"
    return {"ok": True, "code": "OK", "payload": payload, "status": status}


def list_vouchers(conn):
    return conn.execute("SELECT * FROM vouchers ORDER BY issued_at DESC, rowid DESC").fetchall()


def counts(conn):
    hasil = {"issued": 0, "redeemed": 0, "expired": 0, "revoked": 0}
    for r in conn.execute("SELECT status, COUNT(*) AS n FROM vouchers GROUP BY status"):
        hasil[r["status"]] = r["n"]
    return hasil


def list_logs(conn, action=None, limit=500):
    if action:
        return conn.execute("SELECT * FROM transaction_logs WHERE action=? ORDER BY id DESC LIMIT ?", (action, limit)).fetchall()
    return conn.execute("SELECT * FROM transaction_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def count_logs(conn):
    return conn.execute("SELECT COUNT(*) FROM transaction_logs").fetchone()[0]


def log_actions(conn):
    return [r["action"] for r in conn.execute("SELECT DISTINCT action FROM transaction_logs ORDER BY action")]
