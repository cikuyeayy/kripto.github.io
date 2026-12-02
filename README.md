# Voucher Air Sekali Pakai (Flask + PyCryptodome + SQLite)

Sistem Secure Digital Transaction, Kelompok 7. Voucher berupa token yang ditandatangani HMAC-SHA256,
hanya bisa ditebus satu kali, dan penebusannya atomik di SQLite.

## Menjalankan
```bash
python -m venv .venv               # opsional
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Windows dengan Python install manager: `py -V:3.14 -m pip install -r requirements.txt`, lalu `py -V:3.14 app.py`.

`python app.py` menjalankan **dua server terpisah** (mode `pisah`, bawaan):

| Server | Alamat | Isi |
|---|---|---|
| Pelanggan | http://127.0.0.1:5000 | Hanya halaman cek voucher dan QR |
| Staf | http://127.0.0.1:5001 | Petugas (`/petugas`, tanpa login) dan Admin (`/admin`, wajib login) |

Untuk satu server saja (pengembangan): `python app.py --mode semua` (semua halaman di port 5000).

Pada run pertama, `config.py` membuat `.env` (izin 0600) berisi `HMAC_SECRET_KEY` dan `FLASK_SECRET_KEY` acak,
`ADMIN_PASSWORD=admin123` (nilai demo) dan `DEMO_LOGIN_HINT=1` (kotak saran di halaman login admin).
Untuk penggunaan nyata, ganti `ADMIN_PASSWORD` dan set `DEMO_LOGIN_HINT=0`.
Jika basis data kosong, 10 voucher uji dibuat dan tokennya dicetak di terminal (hanya sekali);
token uji baru bisa dibuat dengan `python demo_data.py`.

## Peran dan pemisahannya
| Peran | Halaman | Akses | Fungsi |
|---|---|---|---|
| Pelanggan | `/pelanggan` (server pelanggan) | Tanpa login | Periksa voucher dan lihat QR (hanya-baca) |
| Petugas | `/petugas` (server staf) | Tanpa login | Tebus voucher: nama petugas (label pencatatan), kode, volume terisi otomatis dari kode |
| Admin | `/admin/...` (server staf) | Login admin | Daftar voucher, terbitkan, batalkan, audit log |

Hanya admin yang memakai login. Supaya pelanggan tidak bisa menebus vouchernya sendiri, pemisahannya dibuat di tingkat server:
1. **Server terpisah:** server pelanggan tidak memiliki jalur `/petugas` maupun `/admin` (dijawab 404), dan server staf tidak memiliki halaman pelanggan.
2. **Login admin** memiliki sesi sendiri, dengan pembatasan percobaan (5 kali per 5 menit per IP).
3. **Cookie sesi terpisah** per server (`sesi_pelanggan`, `sesi_staf`).

Karena `/petugas` tidak memakai login, server staf (port 5001) harus dijangkau hanya dari komputer atau jaringan depot.
Untuk produksi, ikat ke jaringan internal (atau firewall) dan hanya buka server pelanggan ke publik.
Mode `--mode semua` menyatukan semua halaman di satu server dan hanya untuk pengembangan.

Mengubah volume di halaman petugas membuat payload berbeda dari yang ditandatangani, sehingga ditolak
`REDEEM_FAIL_HMAC` dan voucher tetap utuh (skenario "nominal dimodifikasi").

## Struktur
```
app.py             route, login, session, CSRF, header keamanan, mode server
config.py          muat atau bangkitkan .env
crypto_service.py  kanonisasi JSON, HMAC-SHA256, fingerprint SHA-256 (murni, tanpa file/DB)
database.py        SQLite WAL, terbit, redeem atomik, revoke (batalkan), sinkronisasi expired
demo_data.py       10 voucher uji lewat fungsi asli
templates/ static/ tampilan
tests/             uji kripto, database (termasuk penebusan serentak), aplikasi, dan pemisahan peran
```

## Keamanan yang diterapkan
- Token = `base64url(JSON kanonis).HMAC-SHA256`; verifikasi 3 tahap (struktur, HMAC dengan `hexverify` waktu-konstan, skema).
- Kunci HMAC hanya di server (`.env`, di-ignore Git). Basis data hanya menyimpan fingerprint SHA-256 token, bukan token.
- Penebusan: satu `UPDATE ... WHERE status='issued' AND expiry_at>now` di dalam `BEGIN IMMEDIATE`; `rowcount==1` berarti berhasil.
- Query berparameter, CSRF pada semua POST, cookie `HttpOnly` dan `SameSite=Lax`, CSP dan header keamanan,
  `Cache-Control: no-store`, `debug=False`. Token dikirim lewat POST (tidak masuk URL atau log akses).

## Catatan dan batasan
- Berjalan di `127.0.0.1` tanpa TLS. Untuk produksi: HTTPS (`SESSION_COOKIE_SECURE=True`) dan server WSGI (misalnya gunicorn).
- Pembatas login disimpan di memori proses (hilang saat restart).
- Nama petugas hanya label pencatatan (bukan bukti identitas); keamanan penebusan bergantung pada pemisahan server staf dari pelanggan.

## Pengujian
```bash
pip install -r requirements-dev.txt
pytest -q
```
