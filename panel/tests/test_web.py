"""Uji web: login, CSRF, peran viewer/admin, semua halaman tampil. Aksi root diganti skrip palsu."""
import json
import os
import re
import sys
import tempfile

TMP = tempfile.mkdtemp()
FAKE = os.path.join(TMP, "fake-action")
with open(FAKE, "w") as fh:
    fh.write("#!/bin/sh\necho \"$@\" >> %s/calls\n"
             "printf '{\"ok\": true, \"message\": \"palsu %%s\", \"jails\": {}}\\n' \"$1\"\n" % TMP)
os.chmod(FAKE, 0o755)
os.environ.update(RELAY_PANEL_DB=os.path.join(TMP, "t.db"), RELAY_PANEL_ACTION_CMD=FAKE,
                  RELAY_PANEL_SECURE_COOKIE="0", RELAY_PANEL_MAIL_LOG=os.path.join(TMP, "mail.log"),
                  RELAY_PANEL_POSTFIX_DIR=TMP, RELAY_PANEL_PASSWORD="rahasia-panjang-1")
open(os.path.join(TMP, "recipient_blocklist"), "w").write("# grup\nmati.tld REJECT 5.1.2 x\n")
open(os.path.join(TMP, "sender_hold"), "w").write("bobol@x.com HOLD akun dibobol\n")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient  # noqa: E402

from relay_panel import cli, ingest, db, web  # noqa: E402
from relay_panel import config  # noqa: E402

# config dibaca saat import; set ulang bila modul sudah diimpor tes lain lebih dulu.
config.DB_PATH = os.environ["RELAY_PANEL_DB"]
config.ACTION_CMD = [FAKE]
config.SECURE_COOKIE = False
config.MAIL_LOG = os.environ["RELAY_PANEL_MAIL_LOG"]
config.POSTFIX_DIR = TMP

PAGES = ["/", "/gagal", "/antrian", "/log", "/pengirim", "/blocklist", "/rspamd", "/riwayat", "/pengguna",
         "/gagal?status=semua&kategori=akun_tidak_ada&pengirim=depa&q=gmail&page=2",
         "/log?q=gmail&status=sent&ip=out3", "/log?q=9B3D440723", "/rspamd?periode=7", "/blocklist?cekdns=0&q=mati"]


def setup_module():
    cli.main(["add", "admin1", "admin"])
    cli.main(["add", "lihat1", "viewer"])
    # isi data dari baris log contoh
    c = db.connect()
    st = ingest.Store(c)
    from relay_panel import parser
    lines = open(os.path.join(os.path.dirname(__file__), "sample_mail.log")).read().splitlines()
    for l in lines:
        ev = parser.parse_mail_line(l)
        if ev:
            st.apply(ev)
    c.commit()


def login(client, user):
    r = client.post("/login", data={"username": user, "password": "rahasia-panjang-1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    page = client.get("/pengguna").text
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def test_requires_login():
    c = TestClient(web.app)
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert c.get("/gagal.csv", follow_redirects=False).status_code == 303


def test_bad_password_and_lockout_counter():
    c = TestClient(web.app)
    r = c.post("/login", data={"username": "admin1", "password": "salah"}, follow_redirects=False)
    assert r.headers["location"] == "/login?err=gagal"


def test_all_pages_admin():
    c = TestClient(web.app)
    login(c, "admin1")
    for p in PAGES:
        r = c.get(p)
        assert r.status_code == 200, (p, r.text[:500])
        assert "Content-Security-Policy" in r.headers
    mid = db.connect().execute("SELECT id FROM messages LIMIT 1").fetchone()[0]
    r = c.get("/log/%d" % mid)
    assert r.status_code == 200
    r = c.get("/gagal.csv?dari=2026-11-01&sampai=2026-12-31")
    assert r.status_code == 200 and r.text.startswith("waktu,pengirim")


def test_csrf_required():
    c = TestClient(web.app)
    login(c, "admin1")
    r = c.post("/blocklist/aksi", data={"aksi": "add", "domain": "a.tld", "csrf": "salah"}, follow_redirects=False)
    assert r.status_code == 303 and "err=csrf" in r.headers["location"]


def test_viewer_cannot_act():
    c = TestClient(web.app)
    tok = login(c, "lihat1")
    r = c.post("/antrian/aksi", data={"aksi": "delete", "qid": "9B3D440723", "csrf": tok}, follow_redirects=False)
    assert "err=role" in r.headers["location"]
    r = c.post("/pengguna/aksi", data={"aksi": "tambah", "username": "baru1", "password": "x" * 12,
                                       "csrf": tok}, follow_redirects=False)
    assert "err=role" in r.headers["location"]
    assert "Hapus dari blocklist" not in c.get("/blocklist").text


def test_admin_actions_call_wrapper():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    r = c.post("/antrian/aksi", data={"aksi": "delete", "qid": ["9B3D440723", "EB8D5426A6"], "csrf": tok},
               follow_redirects=False)
    assert "msg=" in r.headers["location"]
    r = c.post("/blocklist/aksi", data={"aksi": "add", "domain": "mati1.tld mati2.tld", "csrf": tok},
               follow_redirects=False)
    r = c.post("/pengirim/aksi", data={"aksi": "HOLD", "alamat": "x@y.com", "alasan": "akun dibobol",
                                       "csrf": tok}, follow_redirects=False)
    calls = open(os.path.join(TMP, "calls")).read()
    assert "queue delete 9B3D440723 EB8D5426A6" in calls
    assert "blocklist add mati1.tld mati2.tld" in calls
    assert "sender add x@y.com HOLD akun dibobol" in calls
    audit = db.connect().execute("SELECT action FROM audit").fetchall()
    assert {"antrian_delete", "blocklist_add", "pengirim_hold"} <= {a[0] for a in audit}


def test_user_management_and_logout():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    r = c.post("/pengguna/aksi", data={"aksi": "tambah", "username": "tim.depa", "password": "pw-panjang-123",
                                       "role": "viewer", "csrf": tok}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    c2 = TestClient(web.app)
    r = c2.post("/login", data={"username": "tim.depa", "password": "pw-panjang-123"}, follow_redirects=False)
    assert r.headers["location"] == "/"
    r = c.post("/logout", data={"csrf": tok}, follow_redirects=False)
    assert r.headers["location"] == "/login"
    assert c.get("/", follow_redirects=False).status_code == 303


def test_csv_formula_injection_escaped():
    assert web.csv_safe("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert web.csv_safe("@SUM(1)") == "'@SUM(1)" and web.csv_safe("-1+1") == "'-1+1"
    assert web.csv_safe("biasa@gmail.com") == "biasa@gmail.com" and web.csv_safe(None) == ""


def test_forged_flash_not_shown():
    c = TestClient(web.app)
    login(c, "admin1")
    assert "teks-palsu-xyz" not in c.get("/?msg=teks-palsu-xyz&sig=000").text
    assert "teks-palsu-xyz" not in c.get("/?err=teks-palsu-xyz").text
    assert "Aksi ini hanya untuk admin" in c.get("/?err=role").text
    assert "palsu-login" not in c.get("/login?err=palsu-login").text


def test_signed_flash_shown_after_action():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    r = c.post("/blocklist/aksi", data={"aksi": "add", "domain": "mati3.tld", "csrf": tok})
    assert "palsu blocklist" in r.text


def test_per_username_lockout_across_ips():
    from relay_panel import auth
    c = db.connect()
    for i in range(10):
        auth.record_fail(c, "10.0.0.%d" % i, "korban")
    assert auth.too_many_fails(c, "10.9.9.9", "korban")
    assert not auth.too_many_fails(c, "10.9.9.9", "lainnya")


def test_dns_name_validation():
    from relay_panel import sysinfo
    for bad in ["-f/var/log/auth.log", "+short", "a b.com", "x", "../x.com"]:
        assert sysinfo.dns_status(bad) == "INVALID"


def _calls():
    p = os.path.join(TMP, "calls")
    return open(p).read() if os.path.exists(p) else ""


def test_gagal_block_selected_addresses_and_domains():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    before = len(_calls())
    r = c.post("/gagal/aksi", data={"aksi": "blok_alamat", "pilih": ["Nobody@Gmail.com", "x@zzz-no-domain.tld"],
                                    "csrf": tok, "qs": "status=final"}, follow_redirects=False)
    assert r.headers["location"].startswith("/gagal?status=final&msg=")
    r = c.post("/gagal/aksi", data={"aksi": "blok_domain", "pilih": ["a@mati9.tld", "b@mati9.tld"],
                                    "csrf": tok}, follow_redirects=False)
    new = _calls()[before:]
    assert "blocklist add nobody@gmail.com x@zzz-no-domain.tld" in new
    assert "blocklist add mati9.tld\n" in new


def test_gagal_bulk_filter_requires_category_and_admin():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    r = c.post("/gagal/aksi", data={"aksi": "blok_alamat_filter", "csrf": tok, "qs": "status=final"},
               follow_redirects=False)
    assert "err=" in r.headers["location"]
    before = len(_calls())
    r = c.post("/gagal/aksi", data={"aksi": "blok_alamat_filter", "csrf": tok,
                                    "qs": "dari=2020-01-01&sampai=2030-01-01&kategori=akun_tidak_ada"},
               follow_redirects=False)
    assert "blocklist add nobody@gmail.com" in _calls()[before:]
    v = TestClient(web.app)
    vt = login(v, "lihat1")
    r = v.post("/gagal/aksi", data={"aksi": "blok_alamat", "pilih": ["a@b.com"], "csrf": vt}, follow_redirects=False)
    assert "err=role" in r.headers["location"]


def test_gagal_page_has_bulk_controls_for_admin_only():
    c = TestClient(web.app)
    login(c, "admin1")
    html = c.get("/gagal?dari=2020-01-01&sampai=2030-01-01&kategori=akun_tidak_ada").text
    assert "Blokir semua hasil filter" in html and 'name="pilih"' in html
    v = TestClient(web.app)
    login(v, "lihat1")
    assert 'name="pilih"' not in v.get("/gagal?dari=2020-01-01&sampai=2030-01-01").text


def test_ratelimit_actions_call_wrapper():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    before = len(_calls())
    for data in ({"aksi": "batas_set", "alamat": "cs@x.com", "batas": "500"},
                 {"aksi": "batas_bebas", "alamat": "blast@x.com"},
                 {"aksi": "batas_unset", "alamat": "cs@x.com"},
                 {"aksi": "batas_default", "batas": "250"}):
        r = c.post("/pengirim/aksi", data=dict(data, csrf=tok), follow_redirects=False)
        assert r.headers["location"].startswith("/pengirim")
    new = _calls()[before:]
    for line in ("ratelimit set cs@x.com 500", "ratelimit exempt blast@x.com", "ratelimit unset cs@x.com",
                 "ratelimit default 250"):
        assert line in new, line


def test_fail2ban_search_and_ban():
    c = TestClient(web.app)
    tok = login(c, "admin1")
    assert c.get("/pengirim?ip=1.2.3").status_code == 200
    before = len(_calls())
    r = c.post("/pengirim/aksi", data={"aksi": "ban", "jail": "sshd", "ip": "203.0.113.9", "csrf": tok},
               follow_redirects=False)
    assert r.headers["location"].startswith("/pengirim?ip=203.0.113.9&msg=")
    assert "f2b ban sshd 203.0.113.9" in _calls()[before:]
    v = TestClient(web.app)
    vt = login(v, "lihat1")
    r = v.post("/pengirim/aksi", data={"aksi": "batas_default", "batas": "1", "csrf": vt}, follow_redirects=False)
    assert "err=role" in r.headers["location"]


def test_flash_redirect_keeps_anchor_last():
    r = web.flash_redirect("/pengirim?ip=1.2.3.4#fail2ban", {"ok": True, "message": "ok"})
    loc = r.headers["location"]
    assert loc.startswith("/pengirim?ip=1.2.3.4&msg=ok&sig=") and loc.endswith("#fail2ban")


def test_theme_switch_and_single_rspamd_menu():
    c = TestClient(web.app)
    login(c, "admin1")
    html = c.get("/").text
    assert 'src="/static/theme.js"' in html and 'data-set-theme="dark"' in html
    assert ">Rspamd UI<" not in html                      # menu sidebar Rspamd UI dihapus
    assert 'href="/rspamd/"' in c.get("/rspamd").text      # tombol Buka Rspamd UI di halaman Rspamd
    assert c.get("/static/theme.js").status_code == 200
    assert 'data-set-theme="light"' in TestClient(web.app).get("/login").text


def test_build_test_mail():
    m = web.build_test_mail({"dari": "a@app.example.com", "ke": "b@gmail.com", "subject": "Tagihan", "isi": "<b>hai</b>",
                             "html": "1"})
    assert b"Subject: Tagihan" in m and b"text/html" in m and b"From: a@app.example.com" in m


def test_rspamd_uji_renders_result(monkeypatch):
    seen = {}

    def fake(raw, mail_from="", rcpt=""):
        seen.update(raw=raw, mail_from=mail_from, rcpt=rcpt)
        return {"score": 7.5, "required": 15, "action": "no action", "subject": "",
                "symbols": [{"name": "TEST_MAIL_ONLY", "score": 3.0, "desc": "uji", "options": ""},
                            {"name": "MIME_GOOD", "score": -0.1, "desc": "", "options": ""}]}
    monkeypatch.setattr(web, "rspamd_check", fake)
    c = TestClient(web.app)
    tok = login(c, "lihat1")                                 # viewer boleh menguji (tidak mengubah server)
    r = c.post("/rspamd/uji", data={"csrf": tok, "mode": "cepat", "dari": "a@app.example.com", "ke": "b@gmail.com",
                                     "subject": "test", "isi": "test"})
    assert r.status_code == 200 and "7.50" in r.text and "TEST_MAIL_ONLY" in r.text
    assert seen["mail_from"] == "a@app.example.com" and b"Subject: test" in seen["raw"]
    r = c.post("/rspamd/uji", data={"csrf": tok, "mode": "mentah", "mentah": "Subject: x\n\nhalo"})
    assert r.status_code == 200 and b"\r\n" in seen["raw"]
    r = c.post("/rspamd/uji", data={"csrf": "salah", "mode": "cepat"}, follow_redirects=False)
    assert "err=csrf" in r.headers["location"]


def test_sso_endpoint_for_nginx():
    c = TestClient(web.app)
    assert c.get("/auth/sso").status_code == 401
    login(c, "admin1")
    r = c.get("/auth/sso")
    assert r.status_code == 204 and r.headers["x-panel-user"] == "admin1" and r.headers["x-panel-role"] == "admin"
    v = TestClient(web.app)
    login(v, "lihat1")
    assert v.get("/auth/sso").headers["x-panel-role"] == "viewer"


def test_login_next_redirect_and_open_redirect_blocked():
    assert web.safe_next("/grafana/") == "/grafana/"
    for bad in ["https://evil.com", "//evil.com", "/\\\\evil.com", "javascript:alert(1)", "/a\nb", ""]:
        assert web.safe_next(bad) == "/", bad
    c = TestClient(web.app)
    assert 'name="next" value="/rspamd/"' in c.get("/login?next=/rspamd/").text
    r = c.post("/login", data={"username": "admin1", "password": "rahasia-panjang-1", "next": "/grafana/"},
               follow_redirects=False)
    assert r.headers["location"] == "/grafana/"
    r = c.get("/login?next=/rspamd/", follow_redirects=False)          # sudah login -> langsung lanjut
    assert r.status_code == 303 and r.headers["location"] == "/rspamd/"
    c2 = TestClient(web.app)
    r = c2.post("/login", data={"username": "admin1", "password": "salah", "next": "/grafana/"}, follow_redirects=False)
    assert r.headers["location"] == "/login?err=gagal&next=/grafana/"
    r = c2.post("/login", data={"username": "admin1", "password": "rahasia-panjang-1", "next": "https://evil.com"},
                follow_redirects=False)
    assert r.headers["location"] == "/"


def test_ditolak_page_and_csv_and_pengirim_card():
    c = TestClient(web.app)
    login(c, "lihat1")                                     # viewer boleh melihat dan unduh
    html = c.get("/ditolak?dari=2026-11-01&sampai=2026-12-31").text
    assert "u@mati.tld" in html and "Tujuan diblokir" in html
    assert "u@mati.tld" in c.get("/ditolak?dari=2026-11-01&sampai=2026-12-31&jenis=blocklist&q=mati.tld").text
    assert "u@mati.tld" not in c.get("/ditolak?dari=2026-11-01&sampai=2026-12-31&jenis=rspamd").text
    r = c.get("/ditolak.csv?dari=2026-11-01&sampai=2026-12-31")
    assert r.status_code == 200 and r.text.startswith("waktu,jenis,pengirim") and "u@mati.tld" in r.text
    assert 'href="/ditolak"' in c.get("/").text            # menu sidebar
