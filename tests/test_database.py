import threading

import database as db
import demo_data


def terbit(conn, key, nominal=10, ttl=3600, **kw):
    return db.issue_voucher(conn, key, nominal, ttl, "uji", **kw)


def test_penebusan_berhasil_lalu_double_spend(conn, key):
    token, _, _ = terbit(conn, key)
    assert db.redeem_voucher(conn, key, token, "A")["code"] == "SUCCESS"
    assert db.redeem_voucher(conn, key, token, "B")["code"] == "DOUBLE_SPEND"


def test_voucher_dicabut_dan_kedaluwarsa(conn, key):
    t1, p1, _ = terbit(conn, key)
    assert db.revoke_voucher(conn, p1["voucher_id"], "admin")
    assert db.redeem_voucher(conn, key, t1, "A")["code"] == "REVOKED"
    t2, p2, _ = terbit(conn, key, ttl=10, issued_at=db.now() - 100)
    assert db.redeem_voucher(conn, key, t2, "A")["code"] == "EXPIRED"
    assert db.check_voucher(conn, key, t2)["status"] == "expired"


def test_token_tidak_ada_di_basis_data(conn, key):
    token, _, fp = terbit(conn, key)
    dump = "\n".join(conn.iterdump())
    assert token not in dump and fp in dump


def test_masukan_tidak_valid(conn, key):
    for nominal in (0, 1001, -5, "40", True):
        try:
            terbit(conn, key, nominal=nominal)
            assert False, nominal
        except ValueError:
            pass


def test_penebusan_serentak_hanya_satu_berhasil(dbpath, key):
    c = db.connect(dbpath)
    token, _, _ = terbit(c, key)
    c.close()
    palang, hasil = threading.Barrier(10), []

    def kerja(i):
        k = db.connect(dbpath)  # satu koneksi per thread
        palang.wait()
        hasil.append(db.redeem_voucher(k, key, token, f"p{i}")["code"])
        k.close()

    ts = [threading.Thread(target=kerja, args=(i,)) for i in range(10)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert hasil.count("SUCCESS") == 1 and hasil.count("DOUBLE_SPEND") == 9


def test_data_uji_minimal_sepuluh(conn, key):
    hasil = demo_data.seed(conn, key)
    assert len(hasil) >= 10
    assert sum(db.counts(conn).values()) == len(hasil)
    assert db.counts(conn)["redeemed"] == 1 and db.counts(conn)["revoked"] == 1 and db.counts(conn)["expired"] == 1
