import re

import pytest

import crypto_service as cs

KEY = b"k" * 32


def klien_baru(app):
    c = app.test_client()
    with c.session_transaction() as s:
        s["csrf"] = "tok-uji"
    return c


def kirim(c, url, data=None):
    return c.post(url, data={**(data or {}), "csrf_token": "tok-uji"}, follow_redirects=True)


def masuk_admin(c):
    assert "Daftar voucher" in kirim(c, "/admin/login", {"password": "pw-uji-123"}).get_data(as_text=True)
    with c.session_transaction() as s:  # login membersihkan session, jadi token CSRF diganti
        s["csrf"] = "tok-uji"


def terbitkan(c, nominal=25):
    r = kirim(c, "/admin/terbitkan", {"nominal": str(nominal), "ttl": "604800"})
    return re.search(r'id="token-out">([^<]+)<', r.get_data(as_text=True)).group(1)


def tebus(c, token, volume, nama="Budi"):
    return kirim(c, "/petugas", {"nama": nama, "token": token, "volume": str(volume)}).get_data(as_text=True)


@pytest.fixture
def adm(app):
    c = klien_baru(app)
    masuk_admin(c)
    return c


@pytest.fixture
def ptg(app):
    return klien_baru(app)


@pytest.fixture
def pel(app):
    return klien_baru(app)


def test_post_tanpa_csrf_ditolak(app):
    assert app.test_client().post("/pelanggan", data={"token": "x"}).status_code == 400


def test_admin_perlu_login_petugas_tidak(pel):
    r = pel.get("/admin/vouchers")
    assert r.status_code == 302 and "/admin/login" in r.headers["Location"]
    assert pel.get("/petugas").status_code == 200
    assert pel.get("/petugas/login").status_code == 404


def test_login_admin_salah_dan_benar(pel):
    assert "salah" in kirim(pel, "/admin/login", {"password": "salah"}).get_data(as_text=True)
    masuk_admin(pel)


def test_alur_terbit_cek_tebus(adm, ptg, pel):
    token = terbitkan(adm, 25)
    assert "issued" in kirim(pel, "/pelanggan", {"token": token}).get_data(as_text=True)
    ok = tebus(ptg, token, 25)
    assert "Berhasil" in ok and "25 liter" in ok
    assert "DOUBLE_SPEND" in tebus(ptg, token, 25)
    audit = adm.get("/admin/audit").get_data(as_text=True)
    assert "REDEEM_SUCCESS" in audit and "Budi" in audit


def test_nama_petugas_wajib_dan_dibatasi(adm, ptg):
    token = terbitkan(adm)
    r = kirim(ptg, "/petugas", {"nama": "", "token": token, "volume": "25"}).get_data(as_text=True)
    assert "Berhasil" in r and "Petugas" in adm.get("/admin/audit").get_data(as_text=True)


def test_volume_diubah_ditolak_dan_voucher_utuh(adm, ptg, pel):
    token = terbitkan(adm, 25)
    r = tebus(ptg, token, 99)
    assert "REDEEM_FAIL_HMAC" in r and "diubah dari 25 ke 99" in r
    assert "issued" in kirim(pel, "/pelanggan", {"token": token}).get_data(as_text=True)


def test_endpoint_baca_volume(adm, ptg):
    token = terbitkan(adm, 60)
    h = {"X-CSRF-Token": "tok-uji"}
    assert ptg.post("/petugas/baca", json={"token": token}, headers=h).get_json()["nominal"] == 60
    assert ptg.post("/petugas/baca", json={"token": "ngawur"}, headers=h).get_json()["ok"] is False
    assert ptg.post("/petugas/baca", json={"token": token}).status_code == 400


def test_batalkan_dari_admin(adm, ptg):
    token = terbitkan(adm, 30)
    html = adm.get("/admin/vouchers").get_data(as_text=True)
    assert "Batalkan" in html and "Cabut" not in html and "Isi ulang data uji" not in html
    vid = cs.verify_token(KEY, token)["voucher_id"]
    assert "Voucher dibatalkan" in kirim(adm, f"/admin/vouchers/{vid}/revoke").get_data(as_text=True)
    assert "REDEEM_FAIL_REVOKED" in tebus(ptg, token, 30)


def test_audit_log_tercatat(adm):
    terbitkan(adm)
    html = adm.get("/admin/audit").get_data(as_text=True)
    assert "ISSUE" in html and "LOGIN_OK" in html


def test_saran_demo_hanya_bila_diaktifkan(buat_app):
    for hint in (False, True):
        html = klien_baru(buat_app(hint=hint)).get("/admin/login").get_data(as_text=True)
        assert ('data-saran="pw-uji-123"' in html) is hint


def test_tanpa_atribut_style_inline(adm, ptg, pel):
    """CSP memblokir style inline, jadi tidak boleh ada di template mana pun."""
    for c, urls in ((pel, ["/", "/pelanggan", "/petugas", "/admin/login", "/tidak-ada"]),
                    (adm, ["/admin/vouchers", "/admin/terbitkan", "/admin/audit"])):
        for url in urls:
            assert 'style="' not in c.get(url).get_data(as_text=True), url
    hasil = kirim(adm, "/admin/terbitkan", {"nominal": "20", "ttl": "604800"}).get_data(as_text=True)
    assert 'style="' not in hasil and "Terbitkan lagi" in hasil and "Ke daftar voucher" in hasil


def test_server_pelanggan_tidak_punya_jalur_petugas_dan_admin(buat_app):
    c = klien_baru(buat_app("pelanggan"))
    assert c.get("/pelanggan").status_code == 200
    assert c.get("/").status_code == 302
    for url in ("/petugas", "/admin/login", "/admin/vouchers"):
        assert c.get(url).status_code == 404, url
    assert c.post("/petugas", data={"csrf_token": "tok-uji", "nama": "x", "token": "x", "volume": "1"}).status_code == 404


def test_pelanggan_tidak_bisa_menebus_lewat_server_pelanggan(buat_app):
    """Dua server memakai satu basis data: voucher dari staf tidak bisa ditebus lewat server pelanggan."""
    staf, pelanggan = buat_app("staf"), buat_app("pelanggan")
    adm = klien_baru(staf)
    masuk_admin(adm)
    token = terbitkan(adm)
    pel = klien_baru(pelanggan)
    r = pel.post("/petugas", data={"csrf_token": "tok-uji", "nama": "Saya", "token": token, "volume": "25"})
    assert r.status_code == 404
    assert "issued" in kirim(pel, "/pelanggan", {"token": token}).get_data(as_text=True)


def test_server_staf_tidak_punya_halaman_pelanggan(buat_app):
    c = klien_baru(buat_app("staf"))
    assert c.get("/pelanggan").status_code == 404
    assert c.get("/petugas").status_code == 200 and c.get("/admin/login").status_code == 200
    beranda = c.get("/").get_data(as_text=True)
    assert "<b>Petugas</b>" in beranda and "<b>Admin</b>" in beranda and "<b>Pelanggan</b>" not in beranda
