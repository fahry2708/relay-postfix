"""Panel relay: FastAPI + Jinja2 (server-rendered, tanpa JS eksternal)."""
import csv
import email.header
from urllib.parse import quote
import hashlib
import hmac
import io
import os
import re
import secrets
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import actions, auth, config, db, parser, sysinfo

HERE = os.path.dirname(__file__)
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=os.path.join(HERE, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(HERE, "templates"))
COOKIE = "rp_session"
PAGE = 100

_local = threading.local()
_init_done = False


def conn():
    """Satu koneksi SQLite per thread (handler sync FastAPI berjalan di thread pool)."""
    global _init_done
    c = getattr(_local, "conn", None)
    if c is None:
        c = db.connect()
        if not _init_done:
            db.init(c)
            _init_done = True
        _local.conn = c
    return c


# ---------- format ----------
def fmt_ts(ts, with_date=True):
    if not ts:
        return "-"
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


def fmt_age(sec):
    sec = int(sec or 0)
    if sec < 60:
        return "%dd" % sec
    if sec < 3600:
        return "%dm" % (sec // 60)
    if sec < 86400:
        return "%dj %dm" % (sec // 3600, sec % 3600 // 60)
    return "%dh %dj" % (sec // 86400, sec % 86400 // 3600)


def decode_subject(s):
    if not s:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(s)))
    except Exception:  # noqa: BLE001 - subject rusak tetap ditampilkan apa adanya
        return s


def fmt_size(n):
    n = n or 0
    return "%.1f MB" % (n / 1048576) if n >= 1048576 else "%d KB" % max(1, n // 1024)


STATUS_LABEL = {"sent": "Terkirim", "deferred": "Ditunda", "bounced": "Bounce", "expired": "Kedaluwarsa",
                "deleted": "Dihapus"}
KIND_LABEL = {"blocklist": "Tujuan diblokir", "rbl": "RBL", "relay_ditolak": "Relay ditolak",
              "header_check": "Header check", "pengirim_diblokir": "Pengirim diblokir",
              "rspamd": "Spam (rspamd)", "ratelimit": "Ratelimit", "hold": "Ditahan (HOLD)",
              "lainnya": "Lainnya"}

def page_url(qs, n):
    from urllib.parse import parse_qsl, urlencode
    items = [(k, v) for k, v in parse_qsl(qs or "", keep_blank_values=True) if k not in ("page", "msg", "err")]
    items.append(("page", str(n)))
    return "?" + urlencode(items)


def query_with(qs, **kw):
    from urllib.parse import parse_qsl, urlencode
    items = [(k, v) for k, v in parse_qsl(qs or "", keep_blank_values=True)
             if k not in kw and k not in ("page", "msg", "err")]
    items += [(k, str(v)) for k, v in kw.items() if v not in (None, "")]
    return "?" + urlencode(items)


templates.env.filters.update(ts=fmt_ts, age=fmt_age, subject=decode_subject, size=fmt_size)
templates.env.globals.update(CATEGORY_LABELS=parser.CATEGORY_LABELS, STATUS_LABEL=STATUS_LABEL,
                             KIND_LABEL=KIND_LABEL, page_url=page_url, query_with=query_with)


# ---------- sesi ----------
class Redirect(Exception):
    def __init__(self, url):
        self.url = url


@app.exception_handler(Redirect)
async def _redir(request, exc):
    return RedirectResponse(exc.url, status_code=303)


def client_ip(request):
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "")


def session(request):
    s = auth.get_session(conn(), request.cookies.get(COOKIE))
    if not s:
        raise Redirect("/login")
    return s


async def form_checked(request, s, admin=True):
    form = await request.form()
    if not secrets.compare_digest(form.get("csrf", ""), s["csrf"]):
        raise Redirect("/?err=csrf")
    if admin and s["role"] != "admin":
        raise Redirect("/?err=role")
    return form


# Pesan flash di URL ditandatangani supaya tautan buatan orang lain tidak bisa menampilkan teks palsu.
FLASH_KEY = secrets.token_bytes(32)
ERR_CODES = {"csrf": "Sesi formulir kedaluwarsa, ulangi lagi.", "role": "Aksi ini hanya untuk admin.",
             "notfound": "Email tidak ditemukan."}


def _flash_sig(key, text):
    return hmac.new(FLASH_KEY, ("%s:%s" % (key, text)).encode(), hashlib.sha256).hexdigest()[:20]


def flashes(request):
    q = request.query_params
    msg = err = ""
    for key in ("msg", "err"):
        text = q.get(key, "")
        if not text:
            continue
        if key == "err" and text in ERR_CODES:
            err = ERR_CODES[text]
        elif hmac.compare_digest(q.get("sig", ""), _flash_sig(key, text)):
            if key == "msg":
                msg = text
            else:
                err = text
    return msg, err


def render(request, name, s, **ctx):
    msg, err = flashes(request)
    ctx.update(request=request, s=s, now=time.time(), flash=msg, err=err, path=request.url.path)
    return templates.TemplateResponse(request, name, ctx)


def flash_redirect(url, res):
    from urllib.parse import urlencode
    key = "msg" if res.get("ok") else "err"
    text = str(res.get("message", ""))[:300]
    url, _, frag = url.partition("#")          # parameter harus sebelum #anchor
    sep = "&" if "?" in url else "?"
    return RedirectResponse(url + sep + urlencode({key: text, "sig": _flash_sig(key, text)}) +
                            ("#" + frag if frag else ""), status_code=303)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- login ----------
LOGIN_ERR = {"gagal": "Username atau password salah.",
             "kunci": "Terlalu banyak percobaan gagal, coba lagi 15 menit lagi."}


def safe_next(v):
    """Tujuan setelah login: hanya path lokal (cegah open redirect)."""
    v = (v or "").strip()
    if not v.startswith("/") or v.startswith("//") or "\\" in v or len(v) > 300 or any(ord(ch) < 33 for ch in v):
        return "/"
    return v


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    nxt = safe_next(request.query_params.get("next"))
    if auth.get_session(conn(), request.cookies.get(COOKIE)):
        return RedirectResponse(nxt, 303)                 # sudah login (mis. datang dari /grafana/)
    return templates.TemplateResponse(request, "login.html",
                                      {"err": LOGIN_ERR.get(request.query_params.get("err", ""), ""),
                                       "next": nxt if nxt != "/" else ""})


@app.get("/auth/sso")
def auth_sso(request: Request):
    """Dipanggil nginx (auth_request) sebelum meneruskan ke Grafana / Rspamd UI."""
    s = auth.get_session(conn(), request.cookies.get(COOKIE))
    if not s:
        return Response(status_code=401)
    return Response(status_code=204, headers={"X-Panel-User": s["username"], "X-Panel-Role": s["role"]})


@app.post("/login")
async def login(request: Request):
    form = await request.form()
    ip = client_ip(request)
    c = conn()
    uname = form.get("username", "").strip().lower()[:64]
    nxt = safe_next(form.get("next"))
    if auth.too_many_fails(c, ip, uname):
        return RedirectResponse("/login?err=kunci" + ("&next=" + quote(nxt) if nxt != "/" else ""), 303)
    user = auth.check_login(c, uname, form.get("password", "")[:200])
    if not user:
        auth.record_fail(c, ip, uname)
        actions.audit(c, uname, ip, "login", "", {"ok": False, "message": "gagal"})
        return RedirectResponse("/login?err=gagal" + ("&next=" + quote(nxt) if nxt != "/" else ""), 303)
    token = auth.create_session(c, user["id"], ip)
    actions.audit(c, user["username"], ip, "login", "", {"ok": True, "message": "berhasil"})
    resp = RedirectResponse(nxt, 303)
    resp.set_cookie(COOKIE, token, httponly=True, secure=config.SECURE_COOKIE, samesite="strict",
                    max_age=config.SESSION_HOURS * 3600, path="/")
    return resp


@app.post("/logout")
async def logout(request: Request):
    s = session(request)
    await form_checked(request, s, admin=False)
    auth.delete_session(conn(), request.cookies.get(COOKIE))
    resp = RedirectResponse("/login", 303)
    resp.delete_cookie(COOKIE, path="/")
    return resp


# ---------- util waktu ----------
def day_start(ts=None):
    d = datetime.fromtimestamp(ts or time.time())
    return int(datetime(d.year, d.month, d.day).timestamp())


def parse_range(request, default_days=1):
    q = getattr(request, "query_params", request)   # Request atau QueryParams

    def p(v):
        try:
            return int(datetime.strptime(v, "%Y-%m-%d").timestamp())
        except (TypeError, ValueError):
            return None
    start = p(q.get("dari")) or day_start() - (default_days - 1) * 86400
    end = (p(q.get("sampai")) or day_start()) + 86400
    return start, end, datetime.fromtimestamp(start).strftime("%Y-%m-%d"), \
        datetime.fromtimestamp(end - 86400).strftime("%Y-%m-%d")


def like(v):
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def page_no(request):
    try:
        return max(1, int(request.query_params.get("page", "1")))
    except ValueError:
        return 1


# ---------- Ringkasan ----------
CHART_BASE, CHART_H = 220, 200   # grafik ringkasan: garis dasar dan tinggi area (koordinat SVG)
PROVIDERS = {"gmail": ("gmail.com", "googlemail.com"), "yahoo": ("yahoo.com", "yahoo.co.id", "ymail.com"),
             "microsoft": ("outlook.com", "hotmail.com", "live.com", "msn.com", "outlook.co.id")}


@app.get("/", response_class=HTMLResponse)
def ringkasan(request: Request):
    s = session(request)
    c = conn()
    now = int(time.time())
    t0 = day_start()
    counts = dict(c.execute("SELECT status, COUNT(*) FROM deliveries WHERE ts>=? GROUP BY status",
                            (t0,)).fetchall())
    rejects = dict(c.execute("SELECT kind, COUNT(*) FROM rejects WHERE ts>=? GROUP BY kind", (t0,)).fetchall())
    final = counts.get("sent", 0) + counts.get("bounced", 0) + counts.get("expired", 0)
    bounce_pct = 100.0 * (counts.get("bounced", 0) + counts.get("expired", 0)) / final if final else 0

    # grafik per jam 24 jam terakhir
    h0 = (now // 3600) * 3600 - 23 * 3600
    hourly = defaultdict(Counter)
    for h, st, n in c.execute("SELECT (ts/3600)*3600 h, status, COUNT(*) FROM deliveries WHERE ts>=? "
                              "GROUP BY h, status", (h0,)):
        hourly[h][st] = n
    for h, n in c.execute("SELECT (ts/3600)*3600 h, COUNT(*) FROM rejects WHERE ts>=? GROUP BY h", (h0,)):
        hourly[h]["rejected"] = n
    bars, peak = [], 1
    for i in range(24):
        h = h0 + i * 3600
        hc = hourly.get(h, Counter())
        peak = max(peak, sum(hc[k] for k in ("sent", "deferred", "bounced", "rejected")))
        bars.append((h, hc))
    chart = []
    for i, (h, hc) in enumerate(bars):
        y = CHART_BASE
        segs = []
        for k in ("sent", "deferred", "bounced", "rejected"):
            hh = round(CHART_H * hc[k] / peak, 1)
            if hh > 0:
                y -= hh
                segs.append((k, y, hh))
        chart.append({"x": 40 + i * 30, "segs": segs, "label": datetime.fromtimestamp(h).strftime("%H"),
                      "tip": "%s  terkirim %d, ditunda %d, bounce %d, ditolak %d" % (
                          datetime.fromtimestamp(h).strftime("%H:00"), hc["sent"], hc["deferred"],
                          hc["bounced"], hc["rejected"])})

    # per IP keluar (24 jam)
    m = sysinfo.metrics()
    per_ip = {}
    for tr, st, dom, n in c.execute(
            "SELECT transport, status, rdomain, COUNT(*) FROM deliveries WHERE ts>=? AND transport LIKE 'out%' "
            "GROUP BY transport, status, rdomain", (now - 86400,)):
        row = per_ip.setdefault(tr, {"sent": 0, "deferred": 0, "bounced": 0,
                                     "prov": {p: Counter() for p in PROVIDERS}})
        if st in row:
            row[st] += n
        for p, doms in PROVIDERS.items():
            if dom in doms:
                row["prov"][p][st] += n
    ip_rows = []
    for tr in sorted(set(m["transports"]) | set(per_ip), key=lambda x: int(re.sub(r"\D", "", x) or 0)):
        r = per_ip.get(tr, {"sent": 0, "deferred": 0, "bounced": 0, "prov": {p: Counter() for p in PROVIDERS}})
        ip = m["transports"].get(tr, "")
        prov = {}
        for p in PROVIDERS:
            pc = r["prov"][p]
            tot = sum(pc.values())
            prov[p] = (100.0 * pc["deferred"] / tot if tot else None, tot)
        ip_rows.append({"transport": tr, "ip": ip, "sent": r["sent"], "deferred": r["deferred"],
                        "bounced": r["bounced"], "prov": prov, "listed": m["dnsbl"].get(ip, []),
                        "current": tr == m["current"]})

    q = sysinfo.queue()
    qcount = Counter(i["queue"] for i in q["items"])
    oldest = max((i["age"] for i in q["items"]), default=0)
    rl = sysinfo.ratelimit_info()
    top = c.execute("SELECT sender, COUNT(*) n FROM messages WHERE ts>=? AND sender IS NOT NULL AND sender!='' "
                    "GROUP BY sender ORDER BY n DESC LIMIT 8", (now - 3600,)).fetchall()
    alerts = list(reversed(sysinfo.tail(config.ALERT_LOG, 8)))
    return render(request, "ringkasan.html", s, counts=counts, rejects=rejects, bounce_pct=bounce_pct,
                  chart=chart, peak=peak, ip_rows=ip_rows, qcount=qcount, qtotal=len(q["items"]),
                  oldest=oldest, services=sysinfo.services(), metrics=m, rl=rl, top=top, alerts=alerts,
                  last_ingest=c.execute("SELECT MAX(ts) FROM deliveries").fetchone()[0])


# ---------- Tidak terkirim ----------
def gagal_query(request):
    q = getattr(request, "query_params", request)
    start, end, dari, sampai = parse_range(request)
    where = ["d.ts>=?", "d.ts<?"]
    args = [start, end]
    status = q.get("status", "final")
    if status == "final":
        where.append("d.status IN ('bounced','expired')")
    elif status in ("bounced", "expired", "deleted", "deferred"):
        where.append("d.status=?")
        args.append(status)
    else:
        where.append("d.status IN ('bounced','expired','deleted')")
    if q.get("kategori") in parser.CATEGORY_LABELS:
        where.append("d.category=?")
        args.append(q["kategori"])
    if q.get("pengirim"):
        where.append("m.sender LIKE ? ESCAPE '\\'")
        args.append(like(q["pengirim"].strip().lower()))
    if q.get("q"):
        where.append("d.rcpt LIKE ? ESCAPE '\\'")
        args.append(like(q["q"].strip().lower()))
    return " AND ".join(where), args, {"dari": dari, "sampai": sampai, "status": status,
                                       "kategori": q.get("kategori", ""), "pengirim": q.get("pengirim", ""),
                                       "q": q.get("q", "")}


@app.get("/gagal", response_class=HTMLResponse)
def gagal(request: Request):
    s = session(request)
    c = conn()
    where, args, f = gagal_query(request)
    base = "FROM deliveries d LEFT JOIN messages m ON m.id=d.msg_id WHERE " + where
    total = c.execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    pg = page_no(request)
    rows = c.execute("SELECT d.*, m.sender, m.subject, m.qid, m.id AS mid " + base +
                     " ORDER BY d.ts DESC LIMIT ? OFFSET ?", args + [PAGE, (pg - 1) * PAGE]).fetchall()
    by_cat = c.execute("SELECT d.category, COUNT(*) n " + base + " GROUP BY d.category ORDER BY n DESC",
                       args).fetchall()
    by_dom = c.execute("SELECT d.rdomain, COUNT(*) n " + base + " GROUP BY d.rdomain ORDER BY n DESC LIMIT 10",
                       args).fetchall()
    by_snd = c.execute("SELECT m.sender, COUNT(*) n " + base + " GROUP BY m.sender ORDER BY n DESC LIMIT 10",
                       args).fetchall()
    blocked = {e["key"].lower() for e in sysinfo.read_map("recipient_blocklist")}
    return render(request, "gagal.html", s, rows=rows, total=total, page=pg, pages=(total + PAGE - 1) // PAGE,
                  f=f, by_cat=by_cat, by_dom=by_dom, by_snd=by_snd, qs=request.url.query, blocked=blocked,
                  can_bulk=f["kategori"] in BULK_CATEGORIES)


# Kategori yang aman diblokir massal: alamat/domain yang memang tidak bisa menerima email.
BULK_CATEGORIES = ("akun_tidak_ada", "akun_nonaktif", "domain_tidak_ada")
BULK_MAX = 2000


@app.post("/gagal/aksi")
async def gagal_aksi(request: Request):
    """Blokir alamat/domain penerima yang gagal supaya relay tidak terus mengirim ke sana."""
    from starlette.datastructures import QueryParams
    s = session(request)
    form = await form_checked(request, s)
    act = form.get("aksi", "")
    qs = form.get("qs", "")
    back = "/gagal" + ("?" + qs if qs else "")
    pilih = [r.strip().lower() for r in form.getlist("pilih") if r.strip()]
    if act == "blok_alamat_filter":
        params = QueryParams(qs)
        if params.get("kategori") not in BULK_CATEGORIES:
            return flash_redirect(back, {"ok": False, "message": "pilih filter kategori akun/domain tidak ada dulu"})
        where, args, f = gagal_query(params)
        pilih = [r[0] for r in conn().execute(
            "SELECT DISTINCT d.rcpt FROM deliveries d LEFT JOIN messages m ON m.id=d.msg_id WHERE " + where +
            " LIMIT ?", args + [BULK_MAX + 1])]
        if len(pilih) > BULK_MAX:
            return flash_redirect(back, {"ok": False, "message": "lebih dari %d alamat, persempit filter tanggal" % BULK_MAX})
        act = "blok_domain" if params.get("kategori") == "domain_tidak_ada" else "blok_alamat"
    if act == "blok_domain":
        targets = sorted({r.rsplit("@", 1)[-1] for r in pilih})
    elif act == "blok_alamat":
        targets = sorted({r for r in pilih if "@" in r})
    else:
        return flash_redirect(back, {"ok": False, "message": "aksi tidak dikenal"})
    if not targets:
        return flash_redirect(back, {"ok": False, "message": "pilih penerima dulu"})
    res = actions.run(["blocklist", "add"] + targets[:BULK_MAX])
    actions.audit(conn(), s["username"], client_ip(request), "gagal_" + act,
                  "%d target: %s" % (len(targets), " ".join(targets[:40])), res)
    return flash_redirect(back, res)


def csv_safe(v):
    """Cegah formula injection saat CSV dibuka di Excel/LibreOffice (isi berasal dari lalu lintas email)."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


# ---------- Ditolak relay (tidak pernah masuk antrian / ditahan) ----------
def ditolak_query(request):
    q = getattr(request, "query_params", request)
    start, end, dari, sampai = parse_range(request, default_days=7)
    where, args = ["r.ts>=?", "r.ts<?"], [start, end]
    if q.get("jenis") in KIND_LABEL:
        where.append("r.kind=?")
        args.append(q["jenis"])
    if q.get("pengirim"):
        where.append("r.sender LIKE ? ESCAPE '\\'")
        args.append(like(q["pengirim"].strip().lower()))
    if q.get("q"):
        where.append("(r.rcpt LIKE ? ESCAPE '\\' OR r.client_ip=?)")
        args += [like(q["q"].strip().lower()), q["q"].strip()]
    return " AND ".join(where), args, {"dari": dari, "sampai": sampai, "jenis": q.get("jenis", ""),
                                       "pengirim": q.get("pengirim", ""), "q": q.get("q", "")}


@app.get("/ditolak", response_class=HTMLResponse)
def ditolak(request: Request):
    s = session(request)
    c = conn()
    where, args, f = ditolak_query(request)
    base = "FROM rejects r WHERE " + where
    total = c.execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    pg = page_no(request)
    rows = c.execute("SELECT r.* " + base + " ORDER BY r.ts DESC LIMIT ? OFFSET ?",
                     args + [PAGE, (pg - 1) * PAGE]).fetchall()
    by_kind = c.execute("SELECT r.kind, COUNT(*) n " + base + " GROUP BY r.kind ORDER BY n DESC", args).fetchall()
    by_snd = c.execute("SELECT r.sender, COUNT(*) n " + base + " GROUP BY r.sender ORDER BY n DESC LIMIT 10",
                       args).fetchall()
    by_dom = c.execute("SELECT substr(r.rcpt, instr(r.rcpt,'@')+1) dom, COUNT(*) n " + base +
                       " AND r.rcpt != '' GROUP BY dom ORDER BY n DESC LIMIT 10", args).fetchall()
    return render(request, "ditolak.html", s, rows=rows, total=total, page=pg, pages=(total + PAGE - 1) // PAGE,
                  f=f, by_kind=by_kind, by_snd=by_snd, by_dom=by_dom, qs=request.url.query)


@app.get("/ditolak.csv")
def ditolak_csv(request: Request):
    s = session(request)
    c = conn()
    where, args, f = ditolak_query(request)
    rows = c.execute("SELECT r.ts, r.kind, r.sender, r.rcpt, r.code, r.client_ip, r.reason, r.qid FROM rejects r "
                     "WHERE " + where + " ORDER BY r.ts LIMIT 200000", args)
    actions.audit(c, s["username"], client_ip(request), "unduh_csv", "ditolak relay %s..%s" % (f["dari"], f["sampai"]),
                  {"ok": True, "message": ""})

    def gen():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["waktu", "jenis", "pengirim", "penerima", "kode", "ip_klien", "alasan", "queue_id"])
        yield buf.getvalue()
        for r in rows:
            buf.seek(0)
            buf.truncate()
            w.writerow([csv_safe(v) for v in (fmt_ts(r[0]), KIND_LABEL.get(r[1], r[1]), r[2], r[3], r[4], r[5],
                                              r[6], r[7] or "")])
            yield buf.getvalue()
    name = "ditolak-relay-%s_%s.csv" % (f["dari"], f["sampai"])
    return StreamingResponse(gen(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="%s"' % name})


@app.get("/gagal.csv")
def gagal_csv(request: Request):
    s = session(request)
    c = conn()
    where, args, f = gagal_query(request)
    rows = c.execute("SELECT d.ts, m.sender, d.rcpt, d.status, d.category, d.dsn, d.reason, m.subject, m.qid "
                     "FROM deliveries d LEFT JOIN messages m ON m.id=d.msg_id WHERE " + where +
                     " ORDER BY d.ts LIMIT 200000", args)
    actions.audit(c, s["username"], client_ip(request), "unduh_csv", "tidak terkirim %s..%s" % (f["dari"], f["sampai"]),
                  {"ok": True, "message": ""})

    def gen():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["waktu", "pengirim", "penerima", "status", "kategori", "dsn", "alasan", "subject", "queue_id"])
        yield buf.getvalue()
        for r in rows:
            buf.seek(0)
            buf.truncate()
            w.writerow([csv_safe(v) for v in (
                fmt_ts(r[0]), r[1] or "", r[2], r[3], parser.CATEGORY_LABELS.get(r[4], r[4] or ""),
                r[5], r[6], decode_subject(r[7]), r[8] or "")])
            yield buf.getvalue()
    name = "tidak-terkirim-%s_%s.csv" % (f["dari"], f["sampai"])
    return StreamingResponse(gen(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="%s"' % name})


# ---------- Antrian ----------
@app.get("/antrian", response_class=HTMLResponse)
def antrian(request: Request):
    s = session(request)
    qp = request.query_params
    q = sysinfo.queue(fresh=qp.get("refresh") == "1")
    items = q["items"]
    fq, fs, fr = qp.get("queue", ""), qp.get("q", "").strip().lower(), qp.get("alasan", "").strip().lower()
    if fq:
        items = [i for i in items if i["queue"] == fq]
    if fs:
        items = [i for i in items if fs in i["sender"] or any(fs in r["address"].lower() for r in i["rcpts"])]
    if fr:
        items = [i for i in items if any(fr in r["reason"].lower() for r in i["rcpts"])]
    reasons = Counter(r["cat"] for i in q["items"] for r in i["rcpts"] if r["cat"])
    return render(request, "antrian.html", s, q=q, items=items[:1000], shown=len(items),
                  counts=Counter(i["queue"] for i in q["items"]), reasons=reasons,
                  f={"queue": fq, "q": qp.get("q", ""), "alasan": qp.get("alasan", "")})


@app.post("/antrian/aksi")
async def antrian_aksi(request: Request):
    s = session(request)
    form = await form_checked(request, s)
    act = form.get("aksi", "")
    ids = form.getlist("qid")
    back = form.get("back", "/antrian")
    if not back.startswith("/antrian"):
        back = "/antrian"
    if act == "flush":
        res = actions.run(["queue", "flush"])
        target = "semua"
    elif act in ("hold", "release", "delete", "retry") and ids:
        res = actions.run(["queue", act] + ids)
        target = "%d email: %s" % (len(ids), " ".join(ids[:50]))
    else:
        res = {"ok": False, "message": "pilih email dulu"}
        target = ""
    if target:
        actions.audit(conn(), s["username"], client_ip(request), "antrian_" + act, target, res)
    sysinfo.queue(fresh=True)
    return flash_redirect(back, res)


# ---------- Log email ----------
RE_QIDQ = re.compile(r"^[0-9A-F]{6,20}\Z")


@app.get("/log", response_class=HTMLResponse)
def log_email(request: Request):
    s = session(request)
    c = conn()
    qp = request.query_params
    start, end, dari, sampai = parse_range(request)
    where, args = ["m.ts>=?", "m.ts<?"], [start, end]
    term = qp.get("q", "").strip()
    if term:
        if RE_QIDQ.match(term):
            where = ["m.qid=?"]
            args = [term]
        else:
            lt = like(term.lower())
            where.append("(m.sender LIKE ? ESCAPE '\\' OR m.subject LIKE ? ESCAPE '\\' OR m.message_id LIKE ? "
                         "ESCAPE '\\' OR m.auth_ip=? OR EXISTS(SELECT 1 FROM deliveries d WHERE d.msg_id=m.id "
                         "AND d.rcpt LIKE ? ESCAPE '\\'))")
            args += [lt, like(term), lt, term, lt]
    st = qp.get("status", "")
    if st in ("sent", "deferred", "bounced", "expired", "deleted"):
        where.append("EXISTS(SELECT 1 FROM deliveries d WHERE d.msg_id=m.id AND d.status=?)")
        args.append(st)
    elif st in ("ditolak", "hold"):
        where.append("m.status=?")
        args.append(st)
    tr = qp.get("ip", "")
    if re.match(r"^out\d+$", tr):
        where.append("EXISTS(SELECT 1 FROM deliveries d WHERE d.msg_id=m.id AND d.transport=?)")
        args.append(tr)
    pengirim = qp.get("pengirim", "").strip().lower()
    if pengirim:
        where.append("m.sender LIKE ? ESCAPE '\\'")
        args.append(like(pengirim))
    base = "FROM messages m WHERE " + " AND ".join(where)
    total = c.execute("SELECT COUNT(*) " + base, args).fetchone()[0]
    pg = page_no(request)
    msgs = c.execute("SELECT m.* " + base + " ORDER BY m.ts DESC LIMIT ? OFFSET ?",
                     args + [PAGE, (pg - 1) * PAGE]).fetchall()
    dl = defaultdict(list)
    if msgs:
        ids = [m["id"] for m in msgs]
        for d in c.execute("SELECT * FROM deliveries WHERE msg_id IN (%s) AND id IN (SELECT MAX(id) FROM deliveries "
                           "WHERE msg_id IN (%s) GROUP BY msg_id, rcpt)" % (",".join("?" * len(ids)),
                                                                            ",".join("?" * len(ids))), ids + ids):
            dl[d["msg_id"]].append(d)
    transports = sorted(sysinfo.metrics()["transports"], key=lambda x: int(re.sub(r"\D", "", x) or 0))
    return render(request, "log.html", s, msgs=msgs, dl=dl, total=total, page=pg,
                  pages=(total + PAGE - 1) // PAGE, transports=transports, qs=request.url.query,
                  f={"q": term, "status": st, "ip": tr, "pengirim": qp.get("pengirim", ""), "dari": dari,
                     "sampai": sampai})


@app.get("/log/{mid}", response_class=HTMLResponse)
def log_detail(request: Request, mid: int):
    s = session(request)
    c = conn()
    m = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m:
        raise Redirect("/log?err=notfound")
    dels = c.execute("SELECT * FROM deliveries WHERE msg_id=? ORDER BY ts, id", (mid,)).fetchall()
    rej = c.execute("SELECT * FROM rejects WHERE msg_id=? ORDER BY ts", (mid,)).fetchall()
    rsp = c.execute("SELECT * FROM rspamd WHERE qid=? AND ts BETWEEN ? AND ? ORDER BY ts",
                    (m["qid"], m["ts"] - 120, m["ts"] + 86400)).fetchall()
    syms = []
    for r in rsp:
        for sym in (r["symbols"] or "").split(","):
            mm = re.match(r"(\w+)\((-?[\d.]+)\)", sym)
            if mm and float(mm.group(2)) != 0:
                syms.append((mm.group(1), float(mm.group(2))))
    syms.sort(key=lambda x: -abs(x[1]))
    raw = sysinfo.raw_lines(m["qid"], m["ts"]) if request.query_params.get("raw") == "1" else None
    inq = [i for i in sysinfo.queue()["items"] if i["qid"] == m["qid"] and not m["removed_ts"]]
    return render(request, "log_detail.html", s, m=m, dels=dels, rej=rej, rsp=rsp, syms=syms, raw=raw,
                  inq=inq[0] if inq else None)


# ---------- Pengirim & blokir ----------
@app.get("/pengirim", response_class=HTMLResponse)
def pengirim(request: Request):
    s = session(request)
    c = conn()
    now = int(time.time())
    rl = sysinfo.ratelimit_info()
    vol = c.execute(
        "SELECT sender, SUM(ts>=?) h1, COUNT(*) h24 FROM messages WHERE ts>=? AND sender IS NOT NULL AND sender!='' "
        "GROUP BY sender ORDER BY h1 DESC, h24 DESC LIMIT 30", (now - 3600, now - 86400)).fetchall()
    vol_rows = []
    for v in vol:
        lim = None if v["sender"] in rl["exempt"] else rl["overrides"].get(v["sender"], rl["limit"])
        jenis = "bebas" if v["sender"] in rl["exempt"] else ("khusus" if v["sender"] in rl["overrides"] else "bawaan")
        vol_rows.append({"sender": v["sender"], "h1": v["h1"], "h24": v["h24"], "limit": lim, "jenis": jenis,
                         "pct": (100.0 * v["h1"] / lim) if lim else None})
    multi = c.execute(
        "SELECT sender, COUNT(DISTINCT auth_ip) n, GROUP_CONCAT(DISTINCT auth_ip) ips, COUNT(*) msgs FROM messages "
        "WHERE ts>=? AND auth_ip IS NOT NULL GROUP BY sender ORDER BY n DESC, msgs DESC LIMIT 20",
        (now - 86400,)).fetchall()
    rl_hits = c.execute(
        "SELECT sender, COUNT(*) n, MAX(ts) last FROM rejects WHERE kind='ratelimit' AND ts>=? GROUP BY sender "
        "ORDER BY n DESC LIMIT 20", (now - 7 * 86400,)).fetchall()
    rl_marks = c.execute(
        "SELECT sender, COUNT(*) n, MAX(ts) last FROM rspamd WHERE ts>=? AND symbols LIKE '%RATELIMIT%' "
        "GROUP BY sender ORDER BY n DESC LIMIT 20", (now - 7 * 86400,)).fetchall()
    blocked = c.execute(
        "SELECT kind, sender, COUNT(*) n, COUNT(DISTINCT rcpt) u, MAX(ts) last, MAX(reason) reason FROM rejects "
        "WHERE ts>=? GROUP BY kind, sender ORDER BY n DESC LIMIT 50", (now - 7 * 86400,)).fetchall()
    held = Counter(i["sender"] for i in sysinfo.queue()["items"] if i["queue"] == "hold")
    f2b = sysinfo.cached("f2b", 30, lambda: actions.run(["f2b", "status"]))
    if not f2b.get("ok"):
        with sysinfo._lock:              # jangan simpan kegagalan di cache
            sysinfo._cache.pop("f2b", None)
        if "socket" in str(f2b.get("message", "")).lower():
            f2b = dict(f2b, message="fail2ban sedang restart atau tidak berjalan. Muat ulang halaman sebentar lagi.")
    ipq = request.query_params.get("ip", "").strip()
    f2b_view = {}
    for jail, info in (f2b.get("jails") or {}).items():
        banned = info.get("banned", [])
        hits = [x for x in banned if ipq in x] if ipq else banned
        f2b_view[jail] = {"total": info.get("total", 0), "count": len(banned), "shown": hits[:30],
                          "matches": len(hits)}
    return render(request, "pengirim.html", s, rl=rl, vol_rows=vol_rows, multi=multi, rl_hits=rl_hits,
                  ipq=ipq, f2b_view=f2b_view,
                  rl_marks=rl_marks, blocked=blocked, held=held, hold_map=sysinfo.read_map("sender_hold"),
                  access_map=sysinfo.read_map("sender_access"), f2b=f2b)


@app.post("/pengirim/aksi")
async def pengirim_aksi(request: Request):
    s = session(request)
    form = await form_checked(request, s)
    act = form.get("aksi", "")
    addr = form.get("alamat", "").strip()
    if act in ("HOLD", "REJECT"):
        res = actions.run(["sender", "add", addr, act] + form.get("alasan", "").split()[:12])
    elif act == "hapus":
        res = actions.run(["sender", "del", addr])
    elif act in ("unban", "ban"):
        ip = form.get("ip", "").strip()
        res = actions.run(["f2b", act, form.get("jail", ""), ip])
        addr = "%s %s" % (form.get("jail", ""), ip)
        with sysinfo._lock:
            sysinfo._cache.pop("f2b", None)
        actions.audit(conn(), s["username"], client_ip(request), "fail2ban_" + act, addr, res)
        return flash_redirect("/pengirim?ip=%s#fail2ban" % quote(ip), res)
    elif act in ("batas_set", "batas_unset", "batas_bebas", "batas_default"):
        n = form.get("batas", "").strip()
        cmd = {"batas_set": ["set", addr, n], "batas_unset": ["unset", addr],
               "batas_bebas": ["exempt", addr], "batas_default": ["default", n]}[act]
        res = actions.run(["ratelimit"] + cmd)
        if act == "batas_default":
            addr = "bawaan"
        addr = "%s %s" % (addr, n) if n and act != "batas_unset" else addr
        with sysinfo._lock:
            sysinfo._cache.pop("ratelimit", None)
        actions.audit(conn(), s["username"], client_ip(request), "ratelimit_" + cmd[0], addr, res)
        return flash_redirect("/pengirim#batas", res)
    else:
        res = {"ok": False, "message": "aksi tidak dikenal"}
    actions.audit(conn(), s["username"], client_ip(request), "pengirim_" + act.lower(), addr, res)
    return flash_redirect("/pengirim", res)


# ---------- Blocklist domain ----------
@app.get("/blocklist", response_class=HTMLResponse)
def blocklist(request: Request):
    s = session(request)
    c = conn()
    entries = sysinfo.read_map("recipient_blocklist")
    have = {e["key"].lower() for e in entries}
    now = int(time.time())
    hits = dict(c.execute("SELECT substr(rcpt, instr(rcpt,'@')+1) dom, COUNT(*) FROM rejects WHERE kind='blocklist' "
                          "AND ts>=? GROUP BY dom", (now - 30 * 86400,)).fetchall())
    hits.update(c.execute("SELECT rcpt, COUNT(*) FROM rejects WHERE kind='blocklist' AND ts>=? GROUP BY rcpt",
                          (now - 30 * 86400,)).fetchall())
    cand = [r for r in c.execute(
        "SELECT rdomain, COUNT(*) n, COUNT(DISTINCT rcpt) u, MAX(ts) last FROM deliveries WHERE ts>=? AND "
        "category='domain_tidak_ada' AND rdomain!='' GROUP BY rdomain ORDER BY n DESC LIMIT 60",
        (now - 7 * 86400,)).fetchall() if r["rdomain"] not in have]
    dns = sysinfo.dns_status_many([r["rdomain"] for r in cand[:40]]) if cand and \
        request.query_params.get("cekdns") == "1" and s["role"] == "admin" else {}
    filt = request.query_params.get("q", "").strip().lower()
    shown = [e for e in entries if filt in e["key"].lower()] if filt else entries
    return render(request, "blocklist.html", s, entries=shown, total=len(entries), hits=hits, cand=cand, dns=dns,
                  filt=filt)


@app.post("/blocklist/aksi")
async def blocklist_aksi(request: Request):
    s = session(request)
    form = await form_checked(request, s)
    act = form.get("aksi", "")
    doms = [d.strip().lower() for d in re.split(r"[\s,;]+", form.get("domain", "")) if d.strip()]
    doms += [d.lower() for d in form.getlist("pilih")]
    doms = list(dict.fromkeys(doms))[:500]
    if act in ("add", "del") and doms:
        res = actions.run(["blocklist", act] + doms)
    else:
        res = {"ok": False, "message": "isi domain dulu"}
    actions.audit(conn(), s["username"], client_ip(request), "blocklist_" + act, " ".join(doms), res)
    return flash_redirect("/blocklist", res)


# ---------- Rspamd ----------
@app.get("/rspamd", response_class=HTMLResponse)
def rspamd(request: Request):
    s = session(request)
    return render(request, "rspamd.html", s, **rspamd_context(request))


RSPAMD_CHECK_URL = "http://127.0.0.1:11333/checkv2"
UJI_MAX = 5 * 1024 * 1024


def build_test_mail(form):
    """Email uji dari form 'tulis cepat' (From/To/Subject/isi) memakai pustaka email Python."""
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    msg = EmailMessage()
    sender = (form.get("dari") or "uji@example.com").strip()[:200]
    msg["From"] = sender
    msg["To"] = (form.get("ke") or "penerima@example.com").strip()[:200]
    msg["Subject"] = (form.get("subject") or "").strip()[:500]
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1] if "@" in sender else "example.com")
    body = (form.get("isi") or "")[:UJI_MAX]
    if form.get("html") == "1":
        msg.set_content("Versi teks: buka email ini di aplikasi yang mendukung HTML.")
        msg.add_alternative(body, subtype="html")
    else:
        msg.set_content(body)
    return msg.as_bytes()


def rspamd_check(raw, mail_from="", rcpt=""):
    """Kirim email ke rspamd lokal. Ratelimit dimatikan supaya uji tidak memakan kuota pengirim."""
    import json as _json
    import urllib.request
    # IP 127.0.0.1 termasuk local_addrs rspamd, jadi diperlakukan sama seperti email keluar dari upstream.
    headers = {"Queue-Id": "PANEL-UJI", "IP": "127.0.0.1",
               "Settings": '{"symbols_disabled": ["RATELIMIT_CHECK", "RATELIMIT_UPDATE"]}'}
    if mail_from:
        headers["From"] = mail_from
    if rcpt:
        headers["Rcpt"] = rcpt
    req = urllib.request.Request(RSPAMD_CHECK_URL, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            res = _json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001 - tampilkan apa pun yang salah ke admin
        return {"error": "rspamd tidak bisa dihubungi: %s" % e}
    syms = []
    for name, v in (res.get("symbols") or {}).items():
        syms.append({"name": name, "score": float(v.get("score", 0)), "desc": v.get("description", ""),
                     "options": ", ".join(v.get("options", []))[:300]})
    syms.sort(key=lambda x: (-x["score"], x["name"]))
    return {"score": float(res.get("score", 0)), "required": res.get("required_score"),
            "action": res.get("action", ""), "symbols": syms, "subject": res.get("subject", "")}


@app.post("/rspamd/uji", response_class=HTMLResponse)
async def rspamd_uji(request: Request):
    s = session(request)
    form = await form_checked(request, s, admin=False)
    mode = form.get("mode", "cepat")
    if mode == "mentah":
        up = form.get("file")
        raw = (await up.read(UJI_MAX + 1)) if up is not None and getattr(up, "filename", "") else \
            (form.get("mentah") or "").encode("utf-8", "replace")
        raw = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    else:
        raw = build_test_mail(form)
    if not raw.strip() or len(raw) > UJI_MAX:
        uji = {"error": "isi email kosong atau lebih dari 5 MB"}
    else:
        uji = rspamd_check(raw, form.get("dari", "").strip() if mode == "cepat" else "",
                           form.get("ke", "").strip() if mode == "cepat" else "")
    actions.audit(conn(), s["username"], client_ip(request), "rspamd_uji",
                  "%s, %d byte" % (mode, len(raw)), {"ok": "error" not in uji,
                                                     "message": uji.get("error") or "skor %.2f" % uji["score"]})
    ctx = rspamd_context(request)
    ctx.update(uji=uji, uji_form={k: form.get(k, "") for k in ("mode", "dari", "ke", "subject", "isi", "html", "mentah")})
    return render(request, "rspamd.html", s, **ctx)


def rspamd_context(request):
    c = conn()
    days = 7 if request.query_params.get("periode") == "7" else 1
    since = int(time.time()) - days * 86400
    act = c.execute("SELECT action, COUNT(*) n FROM rspamd WHERE ts>=? GROUP BY action ORDER BY n DESC",
                    (since,)).fetchall()
    total = sum(a["n"] for a in act)
    top = c.execute("SELECT * FROM rspamd WHERE ts>=? ORDER BY score DESC LIMIT 40", (since,)).fetchall()
    test = c.execute("SELECT * FROM rspamd WHERE ts>=? AND symbols LIKE '%TEST_MAIL_ONLY%' ORDER BY ts DESC LIMIT 100",
                     (since,)).fetchall()
    rejected = c.execute("SELECT * FROM rejects WHERE ts>=? AND kind IN ('rspamd','ratelimit') ORDER BY ts DESC "
                         "LIMIT 100", (since,)).fetchall()
    freq = Counter()
    for (sy,) in c.execute("SELECT symbols FROM rspamd WHERE ts>=? ORDER BY ts DESC LIMIT 30000", (since,)):
        for part in (sy or "").split(","):
            mm = re.match(r"(\w+)\((-?[\d.]+)\)", part)
            if mm and float(mm.group(2)) > 0:
                freq[mm.group(1)] += 1
    buckets = Counter()
    for (sc,) in c.execute("SELECT score FROM rspamd WHERE ts>=?", (since,)):
        b = "< 0" if sc < 0 else "0-3" if sc < 3 else "3-6" if sc < 6 else "6-10" if sc < 10 else \
            "10-15" if sc < 15 else ">= 15"
        buckets[b] += 1
    msgmap = {}
    qids = list({r["qid"] for r in list(top) + list(test) if r["qid"]})
    if qids:
        for row in c.execute("SELECT id, qid, subject FROM messages WHERE qid IN (%s) ORDER BY id" %
                             ",".join("?" * len(qids)), qids):
            msgmap[row["qid"]] = row
    return dict(days=days, act=act, total=total, top=top, test=test, rejected=rejected, freq=freq.most_common(20),
                buckets=buckets, rl=sysinfo.ratelimit_info(), msgmap=msgmap, uji=None, uji_form={})


# ---------- Riwayat aksi ----------
@app.get("/riwayat", response_class=HTMLResponse)
def riwayat(request: Request):
    s = session(request)
    rows = conn().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500").fetchall()
    purge = list(reversed(sysinfo.tail(config.PURGE_LOG, 50)))
    alerts = list(reversed(sysinfo.tail(config.ALERT_LOG, 50)))
    return render(request, "riwayat.html", s, rows=rows, purge=purge, alerts=alerts)


# ---------- Pengguna ----------
@app.get("/pengguna", response_class=HTMLResponse)
def pengguna(request: Request):
    s = session(request)
    users = conn().execute("SELECT id, username, role, disabled, created, last_login FROM users ORDER BY username"
                           ).fetchall() if s["role"] == "admin" else []
    return render(request, "pengguna.html", s, users=users)


RE_USER = re.compile(r"^[a-z0-9._-]{3,32}$")


@app.post("/pengguna/aksi")
async def pengguna_aksi(request: Request):
    s = session(request)
    form = await request.form()
    if not secrets.compare_digest(form.get("csrf", ""), s["csrf"]):
        raise Redirect("/pengguna?err=csrf")
    c = conn()
    act = form.get("aksi", "")
    ip = client_ip(request)
    if act == "password_saya":
        row = c.execute("SELECT * FROM users WHERE id=?", (s["user_id"],)).fetchone()
        if not auth.verify_password(form.get("lama", ""), row["pw_hash"]):
            res = {"ok": False, "message": "password lama salah"}
        elif not auth.password_ok(form.get("baru", "")) or form.get("baru") != form.get("ulang"):
            res = {"ok": False, "message": "password baru minimal 10 karakter dan harus sama"}
        else:
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(form["baru"]), s["user_id"]))
            c.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (s["user_id"], s["token_hash"]))
            c.commit()
            res = {"ok": True, "message": "password diganti"}
        actions.audit(c, s["username"], ip, "ganti_password", s["username"], res)
        return flash_redirect("/pengguna", res)
    if s["role"] != "admin":
        raise Redirect("/pengguna?err=role")
    uname = form.get("username", "").strip().lower()
    if not RE_USER.match(uname):
        return flash_redirect("/pengguna", {"ok": False, "message": "username 3-32 karakter: a-z 0-9 . _ -"})
    row = c.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
    if act == "tambah":
        role = form.get("role") if form.get("role") in ("admin", "viewer") else "viewer"
        if row:
            res = {"ok": False, "message": "username sudah ada"}
        elif not auth.password_ok(form.get("password", "")):
            res = {"ok": False, "message": "password minimal 10 karakter"}
        else:
            c.execute("INSERT INTO users(username,pw_hash,role,created) VALUES(?,?,?,?)",
                      (uname, auth.hash_password(form["password"]), role, int(time.time())))
            res = {"ok": True, "message": "user %s (%s) dibuat" % (uname, role)}
    elif not row:
        res = {"ok": False, "message": "user tidak ditemukan"}
    elif row["id"] == s["user_id"] and act in ("nonaktif", "hapus", "role"):
        res = {"ok": False, "message": "tidak bisa mengubah akun sendiri dari sini"}
    elif act == "reset":
        if not auth.password_ok(form.get("password", "")):
            res = {"ok": False, "message": "password minimal 10 karakter"}
        else:
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(form["password"]), row["id"]))
            auth.delete_user_sessions(c, row["id"])
            res = {"ok": True, "message": "password %s direset" % uname}
    elif act == "role":
        role = "admin" if row["role"] == "viewer" else "viewer"
        c.execute("UPDATE users SET role=? WHERE id=?", (role, row["id"]))
        auth.delete_user_sessions(c, row["id"])
        res = {"ok": True, "message": "%s sekarang %s" % (uname, role)}
    elif act == "nonaktif":
        c.execute("UPDATE users SET disabled=1-disabled WHERE id=?", (row["id"],))
        auth.delete_user_sessions(c, row["id"])
        res = {"ok": True, "message": "status %s diubah" % uname}
    elif act == "hapus":
        c.execute("DELETE FROM users WHERE id=?", (row["id"],))
        auth.delete_user_sessions(c, row["id"])
        res = {"ok": True, "message": "user %s dihapus" % uname}
    else:
        res = {"ok": False, "message": "aksi tidak dikenal"}
    c.commit()
    actions.audit(c, s["username"], ip, "user_" + act, uname, res)
    return flash_redirect("/pengguna", res)


@app.get("/healthz")
def healthz():
    conn().execute("SELECT 1").fetchone()
    return Response("ok", media_type="text/plain")
