"""Parser baris log Postfix (mail.log) dan rspamd (rspamd.log) menjadi event dict."""
import re
import time
from datetime import datetime

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

RE_TRAD = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) \S+ (postfix[\w/.-]*)\[\d+\]: (.*)$")
RE_ISO = re.compile(
    r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\S* \S+ (postfix[\w/.-]*)\[\d+\]: (.*)$")

# Queue ID pendek (hex) atau panjang (base52 tanpa huruf vokal).
RE_QID = re.compile(r"^([0-9A-F]{6,20}|[0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-z]{12,20}): (.*)$")

RE_CLIENT = re.compile(r"^client=([^\[,]+)\[([^\]]*)\](?:.*?sasl_username=([^,\s]+))?")
RE_MSGID = re.compile(r"^message-id=<?([^>]*)>?")
RE_PICKUP = re.compile(r"^uid=\d+ from=<([^>]*)>")
RE_SUBJECT = re.compile(r"^warning: header Subject: ?(.*) from [^ \[]+\[[^\]]*\]; from=<([^>]*)>")
RE_AUTH = re.compile(r"^warning: header Received: .*; from=<([^>]*)>.*: auth-origin (\S+)$")
RE_QFROM = re.compile(r"^from=<([^>]*)>, size=(\d+), nrcpt=(\d+)")
RE_EXPIRED = re.compile(r"^from=<([^>]*)>, status=expired")
RE_DELIV = re.compile(
    r"^to=<([^>]*)>,(?: orig_to=<[^>]*>,)? relay=([^,]+),.*? dsn=([^,]+), status=(\w+) \((.*)\)$")
RE_ACTION = re.compile(r"^(reject|milter-reject|hold|discard|reject_warning): (.*)$")
RE_FROMTO = re.compile(r"; from=<([^>]*)>(?: to=<([^>]*)>)?")
RE_HOSTIP = re.compile(r" from [^\s\[]+\[([^\]]*)\]")
RE_TRAIL = re.compile(r"(?:proto=\S+|helo=<[^>]*>): (.+)$")
RE_CODE = re.compile(r"\b([245]\.\d{1,3}\.\d{1,3})\b")

RE_RSPAMD = re.compile(
    r"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) .*?rspamd_task_write_log: (.*)$")
RE_RSP_QID = re.compile(r"\bqid: <([^>]*)>")
RE_RSP_IP = re.compile(r"\bip: ([0-9a-fA-F.:]+)")
RE_RSP_FROM = re.compile(r"\bfrom: <([^>]*)>")
RE_RSP_RES = re.compile(r"\(default: [FT] \(([a-z ]+)\): \[(-?[\d.]+)/(-?[\d.]+|nan|-?inf)\] \[(.*)\]\), len:")
RE_RSP_RCPT = re.compile(r"\brcpts: <([^>]*)>")
RE_RSP_SYM = re.compile(r"([A-Z][A-Z0-9_]+)\((-?[\d.]+)\)")


def _year_fix(dt, now):
    # Log tradisional tidak punya tahun: tanggal di masa depan berarti tahun lalu.
    if dt.timestamp() > now + 86400:
        dt = dt.replace(year=dt.year - 1)
    return dt


def parse_header(line, now=None):
    """Kembalikan (ts, program, pesan) atau None bila bukan baris postfix."""
    m = RE_TRAD.match(line)
    if m:
        now = now or time.time()
        year = datetime.fromtimestamp(now).year
        try:
            dt = datetime(year, MONTHS[m.group(1)], int(m.group(2)),
                          int(m.group(3)), int(m.group(4)), int(m.group(5)))
        except (KeyError, ValueError):
            return None
        return int(_year_fix(dt, now).timestamp()), m.group(6), m.group(7)
    m = RE_ISO.match(line)
    if m:
        try:
            dt = datetime(*[int(x) for x in m.group(1, 2, 3, 4, 5, 6)])
        except ValueError:
            return None
        return int(dt.timestamp()), m.group(7), m.group(8)
    return None


def transport_of(prog):
    # postfix/out13/smtp -> out13 ; postfix/smtp -> smtp ; postfix/error -> error
    parts = prog.split("/")
    if len(parts) >= 3:
        return parts[1]
    return parts[-1]


def reject_kind(action, text):
    t = text.lower()
    if action == "hold":
        return "hold"
    if action == "milter-reject":
        if re.search(r"\b4\.\d\.\d", t) or "ratelimit" in t or "rate limit" in t or "try again" in t:
            return "ratelimit"
        return "rspamd"
    if "recipient domain blocked" in t or "recipient address blocked" in t:
        return "blocklist"
    if "blocked using" in t:
        return "rbl"
    if "relay access denied" in t:
        return "relay_ditolak"
    if t.startswith("header ") or t.startswith("body "):
        return "header_check"
    if "sender address" in t or "sender blocked" in t or "sending temporarily disabled" in t:
        return "pengirim_diblokir"
    return "lainnya"


def _parse_action(action, rest):
    ft = RE_FROMTO.search(rest)
    sender = rcpt = ""
    head = rest
    if ft:
        sender, rcpt = ft.group(1), ft.group(2) or ""
        head = rest[:ft.start()]
    hip = RE_HOSTIP.search(rest)
    client_ip = hip.group(1) if hip else ""
    trail = RE_TRAIL.search(rest[ft.end():]) if ft else None
    if trail:
        reason = trail.group(1)
    else:
        # "RCPT from host[ip]: 554 5.1.2 <x>: Recipient address rejected: ..."
        idx = head.find("]: ")
        reason = head[idx + 3:] if idx >= 0 else head
    if action == "reject" and (head.startswith("header ") or head.startswith("body ")):
        # header_checks: "header From: x from host[ip]; ... : 5.7.1 alasan"
        reason = head.split(" from ", 1)[0] + (" -> " + trail.group(1) if trail else "")
    code = RE_CODE.search(reason)
    return {
        "action": action, "kind": reject_kind(action, reason if action != "reject" else head + " " + reason),
        "code": code.group(1) if code else "", "sender": sender.lower(), "rcpt": rcpt.lower(),
        "client_ip": client_ip, "reason": reason[:500],
    }


def parse_mail_line(line, now=None):
    """Satu baris mail.log -> event dict atau None."""
    hdr = parse_header(line.rstrip("\n"), now)
    if not hdr:
        return None
    ts, prog, msg = hdr
    if msg.startswith("NOQUEUE: "):
        m = RE_ACTION.match(msg[9:])
        if m:
            ev = _parse_action(m.group(1), m.group(2))
            ev.update(type="reject", qid=None, ts=ts)
            return ev
        return None
    m = RE_QID.match(msg)
    if not m:
        return None
    qid, rest = m.group(1), m.group(2)
    base = {"qid": qid, "ts": ts}

    if rest.startswith("to=<"):
        d = RE_DELIV.match(rest)
        if not d:
            return None
        rcpt = d.group(1).lower()
        return dict(base, type="delivery", rcpt=rcpt,
                    rdomain=rcpt.rsplit("@", 1)[-1] if "@" in rcpt else "",
                    transport=transport_of(prog), relay=d.group(2), dsn=d.group(3),
                    status=d.group(4), reason=d.group(5)[:500])
    if rest.startswith("client="):
        c = RE_CLIENT.match(rest)
        if c:
            return dict(base, type="client", client=c.group(1), client_ip=c.group(2),
                        sasl_user=c.group(3) or None)
        return None
    if rest.startswith("from=<"):
        e = RE_EXPIRED.match(rest)
        if e:
            return dict(base, type="expired", sender=e.group(1).lower())
        f = RE_QFROM.match(rest)
        if f:
            return dict(base, type="qfrom", sender=f.group(1).lower(), size=int(f.group(2)),
                        nrcpt=int(f.group(3)))
        return None
    if rest.startswith("message-id="):
        mi = RE_MSGID.match(rest)
        return dict(base, type="msgid", message_id=mi.group(1)[:300]) if mi else None
    if rest == "removed":
        return dict(base, type="removed", by_admin=prog.endswith("postsuper"))
    if rest.startswith("warning: header Subject:"):
        s = RE_SUBJECT.match(rest)
        if s:
            return dict(base, type="subject", subject=s.group(1)[:500], sender=s.group(2).lower())
        return None
    if "auth-origin" in rest:
        a = RE_AUTH.match(rest)
        if a:
            return dict(base, type="auth", sender=a.group(1).lower(), auth_ip=a.group(2))
        return None
    if rest.startswith("uid="):
        p = RE_PICKUP.match(rest)
        return dict(base, type="pickup", sender=p.group(1).lower()) if p else None
    a = RE_ACTION.match(rest)
    if a:
        ev = _parse_action(a.group(1), a.group(2))
        ev.update(base, type="reject")
        return ev
    return None


def parse_rspamd_line(line):
    m = RE_RSPAMD.match(line)
    if not m:
        return None
    body = m.group(7)
    res = RE_RSP_RES.search(body)
    if not res:
        return None
    try:
        ts = int(datetime(*[int(x) for x in m.group(1, 2, 3, 4, 5, 6)]).timestamp())
    except ValueError:
        return None
    q = RE_RSP_QID.search(body)
    ip = RE_RSP_IP.search(body)
    fr = RE_RSP_FROM.search(body)
    rc = RE_RSP_RCPT.search(body)
    syms = RE_RSP_SYM.findall(res.group(4))
    return {
        "type": "rspamd", "ts": ts, "qid": q.group(1) if q else None,
        "ip": ip.group(1) if ip else "", "sender": (fr.group(1) if fr else "").lower(),
        "action": res.group(1), "score": float(res.group(2)),
        # mode observe (reject = null) mencatat batas sebagai "nan"
        "required": float(res.group(3)) if res.group(3)[-1].isdigit() else None,
        "symbols": ",".join("%s(%s)" % s for s in syms)[:4000],
        "rcpts": (rc.group(1) if rc else "").lower()[:2000],
    }


CATEGORY_LABELS = {
    "domain_tidak_ada": "Domain tidak ada",
    "akun_tidak_ada": "Akun tidak ada",
    "akun_nonaktif": "Akun nonaktif",
    "inbox_penuh": "Kotak masuk penuh",
    "ditolak_kebijakan": "Ditolak (spam/kebijakan)",
    "tidak_bisa_dihubungi": "Server tujuan tidak bisa dihubungi",
    "dihapus_admin": "Dihapus dari antrian",
    "lainnya": "Lainnya",
}


def classify(status, dsn, reason):
    """Kategori kegagalan untuk status bounced/expired/deferred/deleted."""
    if status in ("sent", None):
        return None
    if status == "deleted":
        return "dihapus_admin"
    r = (reason or "").lower()
    dsn = dsn or ""
    if ("host or domain name not found" in r or "nullmx" in r
            or "does not accept mail" in r or "domain not found" in r):
        return "domain_tidak_ada"
    if dsn.startswith("5.7.") or dsn.startswith("4.7.") or any(w in r for w in (
            "spam", "policy", "blacklist", "blocklist", "listed", "reputation", "unsolicited",
            "dmarc", "spf ", "dkim", "fakemail", "blocked")):
        return "ditolak_kebijakan"
    if dsn == "5.2.1" or "inactive" in r or "disabled" in r:
        return "akun_nonaktif"
    if dsn.endswith(".2.2") or "storage" in r or "quota" in r or "mailbox is full" in r \
            or "mailbox full" in r:
        return "inbox_penuh"
    if dsn.startswith("5.1.") or any(w in r for w in (
            "does not exist", "user unknown", "no such user", "mailbox not found",
            "unknown recipient", "mailbox unavailable", "address rejected", "not registered",
            "recipient rejected", "invalid recipient")):
        return "akun_tidak_ada"
    if any(w in r for w in ("timed out", "connection refused", "no route", "unreachable",
                            "lost connection", "network is", "temporary failure")):
        return "tidak_bisa_dihubungi"
    return "lainnya"
