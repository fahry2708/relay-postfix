"""Uji relay-autopurge (script di root repo) dengan postqueue/dig/postsuper palsu."""
import datetime
import json
import os
import tempfile
import time
import types

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "..", "relay-autopurge")
NOW = time.time()
OLD = NOW - 7 * 3600
NEW = NOW - 1 * 3600


def load(tmp, queue, dns):
    os.environ.update(BLOCKLIST=os.path.join(tmp, "bl"), LOG=os.path.join(tmp, "log"),
                      LOCK=os.path.join(tmp, "lock"), MAX_BLOCK_DOMAINS="3", MAX_BLOCK_ADDRS="3")
    os.environ.pop("DRY_RUN", None)
    m = types.ModuleType("ap")
    exec(compile(open(SCRIPT).read(), "relay-autopurge", "exec"), m.__dict__)
    calls = []

    def run(cmd, input_text=None, timeout=120):
        calls.append((cmd, input_text))
        if cmd[0] == "postqueue":
            return 0, "\n".join(json.dumps(q) for q in queue)
        if cmd[0] == "dig":
            dom = cmd[-2] if not cmd[-1].startswith("+") else cmd[-1]
            st = dns.get(dom, "NOERROR")
            if "+short" in cmd:
                return 0, "" if st != "ALIVE" else "10 mx.%s." % dom
            return 0, ";; ->>HEADER<<- opcode: QUERY, status: %s, id: 1" % ("NOERROR" if st == "ALIVE" else st)
        return 0, ""
    m.run = run
    return m, calls


def q(qid, age, rcpts):
    return {"queue_name": "deferred", "queue_id": qid, "arrival_time": age, "sender": "admin@app.example.com",
            "recipients": [{"address": a, "delay_reason": r} for a, r in rcpts]}


DNS_FAIL = "Host or domain name not found. Name service error for name=%s type=MX: Host not found"
TIMEOUT = "connect to %s[1.2.3.4]:25: Connection timed out"
FULLBOX = "host x said: 452-4.2.2 The recipient's inbox is out of storage space"
REPUT = "host gmail-smtp-in said: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail"


def test_rules_and_safety():
    tmp = tempfile.mkdtemp()
    open(os.path.join(tmp, "bl"), "w").write("# lama\nsudah.tld REJECT x\n")
    queue = [
        q("A00001", OLD, [("u@mati.tld", DNS_FAIL % "mati.tld")]),            # domain mati -> hapus + blok domain
        q("A00002", OLD, [("v@hidup.tld", DNS_FAIL % "hidup.tld")]),          # DNS ternyata hidup -> biarkan
        q("A00003", OLD, [("w@down.tld", TIMEOUT % "down.tld")]),             # tak terhubung -> hapus + blok alamat
        q("A00004", OLD, [("x@gmail.com", FULLBOX)]),                          # penuh -> hapus saja
        q("A00005", OLD, [("y@gmail.com", REPUT)]),                            # reputasi -> jangan disentuh
        q("A00006", NEW, [("z@mati2.tld", DNS_FAIL % "mati2.tld")]),          # belum 6 jam -> biarkan
        q("A00007", OLD, [("a@mati.tld", DNS_FAIL % "mati.tld"), ("b@gmail.com", REPUT)]),  # campuran -> biarkan
        q("A00008", OLD, [("c@gmail.com", DNS_FAIL % "gmail.com")]),          # domain dilindungi -> biarkan
    ]
    dns = {"mati.tld": "NXDOMAIN", "hidup.tld": "ALIVE", "gmail.com": "NXDOMAIN"}
    m, calls = load(tmp, queue, dns)
    assert m.main() == 0
    deleted = [c[1] for c in calls if c[0][0] == "postsuper"]
    assert deleted == ["A00001\nA00003\nA00004\n"]
    bl = open(os.path.join(tmp, "bl")).read()
    assert "mati.tld " in bl and "w@down.tld " in bl and "REJECT 5.1.1" in bl
    assert "hidup.tld" not in bl and "gmail.com" not in bl and "x@gmail.com" not in bl
    assert "sudah.tld REJECT x" in bl and "# auto-purge " in bl and " expire=" in bl
    assert any(c[0][0] == "postmap" for c in calls)


def test_guard_blocks_mass_blocking():
    tmp = tempfile.mkdtemp()
    open(os.path.join(tmp, "bl"), "w").write("")
    queue = [q("B0000%d" % i, OLD, [("u@d%d.tld" % i, DNS_FAIL % ("d%d.tld" % i))]) for i in range(5)]
    queue.append(q("B00009", OLD, [("x@gmail.com", FULLBOX)]))
    m, calls = load(tmp, queue, {"d%d.tld" % i: "NXDOMAIN" for i in range(5)})
    m.main()
    assert open(os.path.join(tmp, "bl")).read().strip() == ""        # tidak ada yang diblokir
    assert [c[1] for c in calls if c[0][0] == "postsuper"] == ["B00009\n"]   # kotak penuh tetap dihapus
    assert "PENGAMAN" in open(os.path.join(tmp, "log")).read()


def test_expired_auto_blocks_removed_manual_kept():
    tmp = tempfile.mkdtemp()
    old = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
    fut = (datetime.date.today() + datetime.timedelta(days=5)).isoformat()
    open(os.path.join(tmp, "bl"), "w").write(
        "# grup manual\nmanual.tld REJECT x\n"
        "# auto-purge 2026-11-01 expire=%s (relay-autopurge)\nlama1.tld REJECT x\nlama@x.tld REJECT x\n"
        "# auto-purge 2026-11-30 expire=%s (relay-autopurge)\nbaru.tld REJECT x\n" % (old, fut))
    m, calls = load(tmp, [], {})
    m.main()
    bl = open(os.path.join(tmp, "bl")).read()
    assert "lama1.tld" not in bl and "lama@x.tld" not in bl and "expire=%s" % old not in bl
    assert "manual.tld" in bl and "baru.tld" in bl
    assert "cabut blokir otomatis kedaluwarsa: lama1.tld" in open(os.path.join(tmp, "log")).read()
