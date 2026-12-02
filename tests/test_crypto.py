import pytest

import crypto_service as cs

KEY = b"k" * 32
PAYLOAD = {"voucher_id": "a" * 32, "nominal_liter": 40, "issued_at": 1000, "expiry_at": 2000, "issuer": cs.ISSUER}


def test_token_bolak_balik():
    token = cs.make_token(KEY, PAYLOAD)
    assert cs.verify_token(KEY, token) == PAYLOAD


def test_nominal_dimodifikasi_ditolak_hmac():
    token = cs.with_modified_nominal(cs.make_token(KEY, PAYLOAD), 100)
    with pytest.raises(cs.TokenError) as e:
        cs.verify_token(KEY, token)
    assert e.value.code == "HMAC"


def test_kunci_berbeda_ditolak():
    token = cs.make_token(b"x" * 32, PAYLOAD)
    with pytest.raises(cs.TokenError) as e:
        cs.verify_token(KEY, token)
    assert e.value.code == "HMAC"


@pytest.mark.parametrize("bad", ["", "abc", "a.b", "a.b.c", None, 123, "x" * 800, "!!!." + "0" * 64])
def test_struktur_salah(bad):
    with pytest.raises(cs.TokenError) as e:
        cs.verify_token(KEY, bad)
    assert e.value.code == "MALFORMED"


def test_skema_salah_walau_tertanda():
    for ubah in ({"nominal_liter": 5000}, {"issuer": "lain"}, {"expiry_at": 500}, {"voucher_id": "zz"}):
        token = cs.make_token(KEY, {**PAYLOAD, **ubah})
        with pytest.raises(cs.TokenError) as e:
            cs.verify_token(KEY, token)
        assert e.value.code == "PAYLOAD"


def test_fingerprint_stabil_dan_berbeda():
    t1, t2 = cs.make_token(KEY, PAYLOAD), cs.make_token(KEY, {**PAYLOAD, "nominal_liter": 41})
    assert cs.fingerprint(t1) == cs.fingerprint(t1) != cs.fingerprint(t2)
    assert len(cs.fingerprint(t1)) == 64
