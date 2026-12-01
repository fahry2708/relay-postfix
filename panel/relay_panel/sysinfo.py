"""Membaca status server: antrian, layanan, metrik, file map Postfix, setelan rspamd."""
import json
import os
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import config, parser

_cache = {}
_lock = threading.Lock()


def cached(key, ttl, fn):
    with _lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
    val = fn()
    with _lock:
        _cache[key] = (time.time(), val)
    return val


def _run(cmd, timeout=20, input_text=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)


# ---------- antrian ----------
def _queue():
    rc, out, err = _run(["postqueue", "-j"], timeout=60)
    items = []
    now = time.time()
    for line in out.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        rcpts = j.get("recipients", [])
        items.append({
            "qid": j.get("queue_id", ""), "queue": j.get("queue_name", ""),
            "arrival": j.get("arrival_time", 0), "age": now - j.get("arrival_time", now),
            "size": j.get("message_size", 0), "sender": (j.get("sender") or "").lower(),
            "rcpts": [{"address": r.get("address", ""), "reason": r.get("delay_reason", ""),
                       "cat": parser.classify("deferred", "", r.get("delay_reason", ""))
                       if r.get("delay_reason") else None}
                      for r in rcpts],
            "forced": j.get("forced_expire", False),
        })
    items.sort(key=lambda x: x["arrival"])
    return {"ok": rc == 0, "error": err.strip()[:300] if rc else "", "items": items}


def queue(fresh=False):
    if fresh:
        with _lock:
            _cache.pop("queue", None)
    return cached("queue", 5, _queue)


# ---------- layanan ----------
def services():
    def f():
        rc, out, _ = _run(["systemctl", "is-active"] + config.SERVICES, timeout=10)
        st = out.split()
        return [(s, st[i] if i < len(st) else "unknown") for i, s in enumerate(config.SERVICES)]
    return cached("services", 15, f)


# ---------- metrik relay-metrics.sh ----------
RE_PROM = re.compile(r'^(\w+)(?:\{([^}]*)\})? (\S+)')
RE_LBL = re.compile(r'(\w+)="([^"]*)"')


def metrics():
    def f():
        res = {"transports": {}, "current": "", "dnsbl": {}, "dnsbl_error": {}, "dnsbl_ts": 0}
        try:
            with open(config.METRICS_PROM) as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
        for line in lines:
            m = RE_PROM.match(line)
            if not m:
                continue
            name, lbl, val = m.group(1), dict(RE_LBL.findall(m.group(2) or "")), m.group(3)
            if name == "relay_transport_info":
                res["transports"][lbl.get("transport")] = lbl.get("ip")
            elif name == "relay_transport_current":
                res["current"] = lbl.get("transport", "")
            elif name == "relay_dnsbl_listed":
                res["dnsbl"].setdefault(lbl.get("ip"), [])
                if val not in ("0", "0.0"):
                    res["dnsbl"][lbl.get("ip")].append(lbl.get("list"))
            elif name == "relay_dnsbl_error" and val not in ("0", "0.0"):
                res["dnsbl_error"].setdefault(lbl.get("ip"), []).append(lbl.get("list"))
            elif name == "relay_dnsbl_last_check_timestamp_seconds":
                res["dnsbl_ts"] = int(float(val))
        if not res["transports"]:
            res["transports"] = master_cf_transports()
        return res
    return cached("metrics", 30, f)


def master_cf_transports():
    out = {}
    try:
        with open(os.path.join(config.POSTFIX_DIR, "master.cf")) as fh:
            cur = None
            for line in fh:
                m = re.match(r"^(out\d+)\s+unix", line)
                if m:
                    cur = m.group(1)
                    continue
                b = re.search(r"smtp_bind_address=([0-9.]+)", line)
                if cur and b:
                    out[cur] = b.group(1)
                    cur = None
    except OSError:
        pass
    return out


# ---------- file map Postfix ----------
def read_map(name):
    """[(key, value, comment_sebelumnya)] dari /etc/postfix/<name>."""
    entries, last_comment = [], ""
    try:
        with open(os.path.join(config.POSTFIX_DIR, name)) as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                if s.startswith("#"):
                    last_comment = s.lstrip("# ")
                    continue
                parts = s.split(None, 1)
                entries.append({"key": parts[0], "value": parts[1] if len(parts) > 1 else "",
                                "section": last_comment})
    except OSError:
        pass
    return entries


# ---------- rspamd ratelimit ----------
def ratelimit_info():
    def f():
        info = {"limit": config.DEFAULT_RATE_LIMIT, "enforce": False, "exempt": [], "overrides": {}}
        try:
            txt = open(os.path.join(config.RSPAMD_LOCAL_DIR, "ratelimit.conf")).read()
            m = re.search(r'sender_default\s*=\s*\{[^}]*?rate\s*=\s*"(\d+)\s*/\s*1h"', txt, re.S)
            if m:
                info["limit"] = int(m.group(1))
            body = "\n".join(l for l in txt.splitlines() if not l.strip().startswith("#"))
            info["enforce"] = "symbol" not in body
            # override: selector = "from:addr.lower.in('a@b')"; bucket = { ... rate = "N / 1h"; }
            for addr, rate in re.findall(r"\.in\('([^']+)'\)\";\s*bucket\s*=\s*\{[^}]*?rate\s*=\s*\"(\d+)\s*/\s*1h\"",
                                         body, re.S):
                info["overrides"][addr.lower()] = int(rate)
        except OSError:
            pass
        try:
            txt = open(os.path.join(config.RSPAMD_LOCAL_DIR, "settings.conf")).read()
            m = re.search(r"ratelimit_exempt\s*\{.*?from\s*=\s*\[([^\]]*)\]", txt, re.S)
            if m:
                info["exempt"] = [a.lower() for a in re.findall(r'"([^"]+)"', m.group(1))]
        except OSError:
            pass
        try:
            txt = open(os.path.join(config.RSPAMD_LOCAL_DIR, "actions.conf")).read()
            m = re.search(r"^\s*reject\s*=\s*([\d.]+|null)", txt, re.M)
            info["reject"] = m.group(1) if m else "?"
        except OSError:
            info["reject"] = "?"
        return info
    return cached("ratelimit", 60, f)


# ---------- log teks ----------
def tail(path, n=30):
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 64 * 1024))
            lines = fh.read().decode("utf-8", "replace").splitlines()
        return lines[-n:]
    except OSError:
        return []


def raw_lines(qid, ts, limit=300):
    """Baris log asli untuk satu queue ID (dari file log yang mungkin memuatnya)."""
    if not re.match(r"^[0-9A-Za-z]{6,20}$", qid or ""):
        return []
    files = [config.MAIL_LOG]
    base = config.MAIL_LOG
    i = 1
    while True:
        cand = [base + ".%d" % i, base + ".%d.gz" % i]
        found = [c for c in cand if os.path.exists(c)]
        if not found:
            break
        files.extend(found)
        i += 1
    # Hanya file yang ditulis setelah pesan masuk.
    files = [f for f in files if os.path.getmtime(f) >= ts - 60][:4]
    out = []
    for f in reversed(files):
        cmd = ["zgrep", "-a", "-h", "-F", "--", qid + ": ", f] if f.endswith(".gz") else \
              ["grep", "-a", "-h", "-F", "--", qid + ": ", f]
        rc, so, _ = _run(cmd, timeout=60)
        out.extend(so.splitlines())
    return out[:limit]


# ---------- DNS ----------
RE_DNS_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}\.[a-z]{2,63}\Z")


def dns_status(domain):
    # Nama domain berasal dari log (input luar): tolak apa pun yang bisa dibaca dig sebagai opsi.
    if not RE_DNS_NAME.match(domain or ""):
        return "INVALID"
    rc, out, _ = _run(["dig", "+time=3", "+tries=1", "-q", domain, "-t", "MX"], timeout=8)
    m = re.search(r"status: ([A-Z]+)", out)
    return m.group(1) if m else "TIMEOUT"


def dns_status_many(domains):
    def f(d):
        return d, cached("dns:" + d, 600, lambda: dns_status(d))
    with ThreadPoolExecutor(max_workers=10) as ex:
        return dict(ex.map(f, domains))
