"""Lapisan route: routing, session admin, CSRF, template.

Tidak berisi implementasi kriptografi; semua operasi token memanggil crypto_service,
dan semua akses data memanggil database.
"""
import base64
import hmac
import io
import re
import secrets
import time
from datetime import datetime
from functools import wraps

import qrcode
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from qrcode.constants import ERROR_CORRECT_L

import config as cfg
import crypto_service as cs
import database as db
import demo_data

MSG = {"SUCCESS": "Penebusan berhasil.", "MALFORMED": "Format token tidak valid.",
       "HMAC": "Tanda keaslian (HMAC) tidak cocok.", "PAYLOAD": "Isi token tidak sah.",
       "NOT_FOUND": "Voucher tidak ditemukan.", "DOUBLE_SPEND": "Voucher sudah ditebus.",
       "REVOKED": "Voucher sudah dibatalkan.", "EXPIRED": "Voucher sudah kedaluwarsa."}
DURASI = {"86400": "1 hari", "604800": "7 hari", "2592000": "30 hari", "20": "20 detik (uji kedaluwarsa)"}
BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]
_ID = re.compile(r"^[0-9a-f]{32}$")


def fmt_dt(ts):
    d = datetime.fromtimestamp(ts)
    return f"{d.day} {BULAN[d.month - 1]} {d.year}, {d:%H.%M}"

_gagal = {}  # IP -> waktu percobaan login gagal


def qr_data_uri(teks):
    img = qrcode.make(teks, error_correction=ERROR_CORRECT_L, box_size=5, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _terkunci(ip):
    t = time.time()
    _gagal[ip] = [x for x in _gagal.get(ip, []) if t - x < 300]
    return len(_gagal[ip]) >= 5


def create_app(test_config=None, mode="semua"):
    """mode: pelanggan (hanya halaman pelanggan), staf (petugas dan admin), atau semua."""
    app = Flask(__name__)
    c = test_config or cfg.load_config()
    app.config.update(
        SECRET_KEY=c["SECRET_KEY"], HMAC_KEY=c["HMAC_KEY"], ADMIN_PASSWORD=c["ADMIN_PASSWORD"],
        MODE=mode,
        SESSION_COOKIE_NAME={"pelanggan": "sesi_pelanggan", "staf": "sesi_staf"}.get(mode, "session"),
        DB_PATH=c["DB_PATH"], DEMO_LOGIN_HINT=bool(c.get("DEMO_LOGIN_HINT", False)), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=16 * 1024)
    db.init_db(app.config["DB_PATH"])

    if c.get("SEED_ON_START", True):
        conn = db.connect(app.config["DB_PATH"])
        if conn.execute("SELECT COUNT(*) FROM vouchers").fetchone()[0] == 0:
            print("[demo_data] Basis data kosong, membuat 10 voucher uji. Token (hanya tampil sekali):")
            for i, v in enumerate(demo_data.seed(conn, app.config["HMAC_KEY"]), 1):
                print(f"  {i:>2}. {v['nominal']:>3} L [{v['rencana']}] {v['token']}")
        conn.close()

    def get_db():
        if "db" not in g:
            g.db = db.connect(app.config["DB_PATH"])
        return g.db

    @app.teardown_appcontext
    def tutup_db(_):
        d = g.pop("db", None)
        if d is not None:
            d.close()

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["dt"] = fmt_dt

    @app.before_request
    def batasi_mode():
        """Pemisahan: server pelanggan tidak punya jalur petugas/admin, dan sebaliknya."""
        if mode == "pelanggan" and request.path.startswith(("/petugas", "/admin")):
            abort(404)
        if mode == "staf" and request.path.startswith("/pelanggan"):
            abort(404)

    @app.before_request
    def periksa_csrf():
        if request.method == "POST":
            dikirim = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
            harapan = session.get("csrf")
            if not harapan or not hmac.compare_digest(dikirim, harapan):
                abort(400)

    @app.after_request
    def header_aman(r):
        r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; "
                                                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith(("/admin", "/petugas", "/pelanggan")):
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def galat(e):
        pesan = {400: "Permintaan tidak valid atau token CSRF salah.", 404: "Halaman tidak ditemukan.",
                 413: "Permintaan terlalu besar."}[e.code]
        return render_template("error.html", kode=e.code, pesan=pesan), e.code

    def admin_required(f):
        @wraps(f)
        def bungkus(*a, **kw):
            if not session.get("admin"):
                return redirect(url_for("admin_login"))
            return f(*a, **kw)
        return bungkus

    # ---------- publik ----------
    @app.get("/")
    def index():
        if mode == "pelanggan":
            return redirect(url_for("pelanggan"))
        return render_template("index.html", ada_pelanggan=(mode == "semua"))

    @app.route("/pelanggan", methods=["GET", "POST"])
    def pelanggan():
        hasil, token = None, ""
        if request.method == "POST":
            token = request.form.get("token", "").strip()
            hasil = db.check_voucher(get_db(), app.config["HMAC_KEY"], token)
            if hasil["ok"]:
                hasil["qr"] = qr_data_uri(token)
        return render_template("pelanggan.html", hasil=hasil, token=token)

    # ---------- petugas (tanpa login; dipisahkan dari pelanggan lewat server terpisah) ----------
    @app.route("/petugas", methods=["GET", "POST"])
    def petugas():
        form = {"nama": "Petugas 01", "token": "", "volume": ""}
        hasil = galat_volume = None
        if request.method == "POST":
            form = {k: request.form.get(k, "").strip() for k in form}
            nama = form["nama"][:40] or "Petugas"
            key, kirim, catatan = app.config["HMAC_KEY"], form["token"], ""
            try:
                p0 = cs.verify_token(key, kirim)
            except cs.TokenError:
                p0 = None
            if p0 is not None:
                try:
                    vol = int(form["volume"])
                except ValueError:
                    vol = 0
                if not 1 <= vol <= 1000:
                    galat_volume = "Volume harus bilangan bulat 1 sampai 1000 liter."
                elif vol != p0["nominal_liter"]:
                    kirim = cs.with_modified_nominal(kirim, vol)
                    catatan = f"Volume diubah dari {p0['nominal_liter']} ke {vol} liter. "
            if galat_volume is None:
                hasil = db.redeem_voucher(get_db(), key, kirim, nama)
                hasil.update(catatan=catatan, pesan=MSG[hasil["code"]])
        return render_template("petugas.html", form=form, hasil=hasil, galat=galat_volume)

    @app.post("/petugas/baca")
    def petugas_baca():
        token = (request.get_json(silent=True) or {}).get("token", "")
        r = db.check_voucher(get_db(), app.config["HMAC_KEY"], token if isinstance(token, str) else "")
        if not r["ok"]:
            return jsonify(ok=False)
        p = r["payload"]
        return jsonify(ok=True, nominal=p["nominal_liter"], berlaku=fmt_dt(p["expiry_at"]),
                       status=r["status"] or "tidak ditemukan")

    # ---------- admin ----------
    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if request.method == "POST":
            ip = ("admin", request.remote_addr or "-")
            if _terkunci(ip):
                flash("Terlalu banyak percobaan. Coba lagi beberapa menit.", "bad")
            elif hmac.compare_digest(request.form.get("password", "").encode(), app.config["ADMIN_PASSWORD"].encode()):
                session.clear()
                session["admin"] = True
                db.record_event(get_db(), "LOGIN_OK", "admin")
                return redirect(url_for("admin_vouchers"))
            else:
                _gagal.setdefault(ip, []).append(time.time())
                db.record_event(get_db(), "LOGIN_FAIL", "tidak dikenal")
                flash("Nama pengguna atau kata sandi salah.", "bad")
        saran = app.config["ADMIN_PASSWORD"] if app.config["DEMO_LOGIN_HINT"] else ""
        return render_template("login.html", saran=saran)

    @app.post("/admin/logout")
    def admin_logout():
        session.clear()
        return redirect(url_for("index"))

    @app.get("/admin")
    @admin_required
    def admin_home():
        return redirect(url_for("admin_vouchers"))

    @app.get("/admin/vouchers")
    @admin_required
    def admin_vouchers():
        conn = get_db()
        db.sync_expired(conn)
        return render_template("admin_vouchers.html", rows=db.list_vouchers(conn), counts=db.counts(conn))

    @app.post("/admin/vouchers/<vid>/revoke")
    @admin_required
    def admin_revoke(vid):
        if not _ID.match(vid):
            abort(404)
        ok = db.revoke_voucher(get_db(), vid, "admin")
        flash("Voucher dibatalkan." if ok else "Voucher tidak aktif, tidak bisa dibatalkan.", "ok" if ok else "bad")
        return redirect(url_for("admin_vouchers"))

    @app.route("/admin/terbitkan", methods=["GET", "POST"])
    @admin_required
    def admin_terbitkan():
        if request.method == "POST":
            ttl = request.form.get("ttl", "")
            try:
                nominal = int(request.form.get("nominal", ""))
                if ttl not in DURASI:
                    raise ValueError("Masa berlaku tidak valid.")
                token, payload, fp = db.issue_voucher(get_db(), app.config["HMAC_KEY"], nominal, int(ttl), "admin")
            except ValueError as e:
                flash(str(e) if "bilangan" in str(e) or "Masa" in str(e) else "Volume harus bilangan bulat 1 sampai 1000 liter.", "bad")
            else:  # token hanya ditampilkan di respons ini
                return render_template("admin_hasil.html", token=token, payload=payload, fp=fp,
                                       qr=qr_data_uri(token), kanonis=cs.canonical_json(payload))
        return render_template("admin_terbitkan.html", durasi=DURASI)

    @app.get("/admin/audit")
    @admin_required
    def admin_audit():
        conn = get_db()
        aksi = request.args.get("aksi", "")
        semua = db.log_actions(conn)
        return render_template("admin_audit.html", rows=db.list_logs(conn, aksi if aksi in semua else None),
                               aksi=aksi, semua=semua, total=db.count_logs(conn))

    return app


def main():
    import argparse
    import threading

    ap = argparse.ArgumentParser(description="Voucher Air (Flask)")
    ap.add_argument("--mode", choices=["pisah", "semua"], default="pisah",
                    help="pisah: server pelanggan dan server staf terpisah (disarankan); semua: satu server")
    args = ap.parse_args()
    c = cfg.load_config()
    if args.mode == "semua":
        create_app(c, "semua").run(host="127.0.0.1", port=c["PORT_PELANGGAN"], debug=False)
        return
    staf = create_app(c, "staf")
    pelanggan = create_app(c, "pelanggan")
    print(f"[server] Pelanggan : http://127.0.0.1:{c['PORT_PELANGGAN']}")
    print(f"[server] Staf      : http://127.0.0.1:{c['PORT_STAF']}  (petugas dan admin)")
    threading.Thread(target=lambda: pelanggan.run(host="127.0.0.1", port=c["PORT_PELANGGAN"], debug=False,
                                                  use_reloader=False), daemon=True).start()
    staf.run(host="127.0.0.1", port=c["PORT_STAF"], debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
