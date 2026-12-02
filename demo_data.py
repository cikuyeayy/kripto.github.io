"""Data uji: 10 voucher dibuat lewat fungsi penerbitan dan penebusan yang asli."""
import database as db

D = 86400
# (liter, masa berlaku, geser waktu terbit, keadaan akhir)
SPEC = [(40, 7 * D, 0, "issued"), (20, 7 * D, 0, "issued"), (100, 3 * D, 0, "issued"),
        (60, 5 * D, 0, "issued"), (30, 2 * D, 0, "issued"), (10, 30 * D, 0, "issued"),
        (50, 7 * D, 0, "issued"), (20, 7 * D, 0, "redeemed"), (40, 7 * D, 0, "revoked"),
        (15, 7 * D, -8 * D, "expired")]


def seed(conn, key):
    hasil = []
    for nominal, ttl, geser, keadaan in SPEC:
        token, payload, _ = db.issue_voucher(conn, key, nominal, ttl, "seed", issued_at=db.now() + geser)
        if keadaan == "redeemed":
            db.redeem_voucher(conn, key, token, "Budi")
        elif keadaan == "revoked":
            db.revoke_voucher(conn, payload["voucher_id"], "admin")
        hasil.append({"token": token, "nominal": nominal, "rencana": keadaan, "id": payload["voucher_id"]})
    db.sync_expired(conn)  # voucher 'expired' ditandai lewat sinkronisasi
    return hasil


if __name__ == "__main__":
    import config
    c = config.load_config()
    db.init_db(c["DB_PATH"])
    conn = db.connect(c["DB_PATH"])
    for i, v in enumerate(seed(conn, c["HMAC_KEY"]), 1):
        print(f"{i:>2}. {v['nominal']:>3} L  [{v['rencana']}]  {v['token']}")
