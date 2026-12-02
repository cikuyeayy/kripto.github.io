(function () {
  var meta = document.querySelector('meta[name=csrf]');
  var csrf = meta ? meta.content : '';

  document.querySelectorAll('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      var el = document.getElementById(b.dataset.copy);
      var teks = el.textContent.trim();
      var cadangan = function () {
        var r = document.createRange(); r.selectNodeContents(el);
        var s = getSelection(); s.removeAllRanges(); s.addRange(r);
        b.textContent = 'Tidak bisa otomatis: tekan Ctrl+C';
      };
      if (navigator.clipboard) {
        navigator.clipboard.writeText(teks).then(function () { b.textContent = 'Tersalin'; }, cadangan);
      } else { cadangan(); }
    });
  });

  // Halaman petugas: volume terisi otomatis dari kode voucher.
  var form = document.querySelector('[data-baca]');
  var tk = document.getElementById('token'), vol = document.getElementById('volume'), info = document.getElementById('info');
  if (form && tk && vol && info) {
    var awal = info.textContent, timer;
    tk.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () {
        var v = tk.value.trim();
        if (!v) { vol.value = ''; info.textContent = awal; return; }
        fetch(form.dataset.baca, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify({ token: v })
        }).then(function (r) { return r.json(); }).then(function (d) {
          if (d.ok) {
            vol.value = d.nominal;
            info.textContent = 'Terbaca dari kode: ' + d.nominal + ' liter, berlaku sampai ' + d.berlaku +
              ', status ' + d.status + '. Jika volume diubah, kode dianggap dimodifikasi dan akan ditolak (tanda HMAC tidak cocok).';
          } else { vol.value = ''; info.textContent = 'Kode belum terbaca atau tidak valid.'; }
        }).catch(function () { info.textContent = 'Gagal menghubungi server.'; });
      }, 250);
    });
  }

  // Kotak saran akun demo di halaman login (hanya bila DEMO_LOGIN_HINT aktif).
  var inp = document.querySelector('input[data-saran]');
  if (inp) {
    var sg = document.getElementById('sg'), it = document.getElementById('sgi'), saran = inp.dataset.saran;
    var tampil = function () { sg.hidden = false; }, sembunyi = function () { sg.hidden = true; };
    inp.addEventListener('focus', tampil);
    inp.addEventListener('click', tampil);
    inp.addEventListener('blur', function () { setTimeout(sembunyi, 200); });
    inp.addEventListener('keydown', function (e) { if (e.key === 'Escape') sembunyi(); });
    inp.addEventListener('input', function () {
      var v = inp.value.trim().toLowerCase(), t = saran.toLowerCase();
      sg.hidden = !(t.indexOf(v) === 0 && v !== t);
    });
    sg.addEventListener('mousedown', function (e) { e.preventDefault(); });
    it.addEventListener('click', function () { inp.value = saran; sembunyi(); });
  }

  document.querySelectorAll('form[data-konfirmasi]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!confirm(f.dataset.konfirmasi)) e.preventDefault(); });
  });
  document.querySelectorAll('select[data-auto]').forEach(function (sel) {
    sel.addEventListener('change', function () { sel.form.submit(); });
  });
})();
