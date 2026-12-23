"""Daemon pembaca log: mail.log + rspamd.log -> SQLite.

Membaca log rotasi (.1, .N.gz) saat pertama jalan (backfill sesuai RETENTION_DAYS),
lalu mengikuti file aktif seperti `tail -F` (tahan rotasi logrotate) dan menyimpan
posisi baca supaya restart tidak menggandakan data.
"""
import glob
import gzip
import logging
import os
import re
import signal
import sys
import time

from . import config, db, parser

log = logging.getLogger("relay-panel-ingest")
STOP = False


def _stop(*_):
    global STOP
    STOP = True


class Store:
    """Menerapkan event ke database; qid -> id pesan disimpan di cache."""

    def __init__(self, conn):
        self.c = conn
        self.cache = {}

    def _new(self, qid, ts):
        cur = self.c.execute("INSERT INTO messages(qid, ts) VALUES(?,?)", (qid, ts))
        self.cache[qid] = cur.lastrowid
        return cur.lastrowid

    def msg_id(self, qid, ts, create=True):
        mid = self.cache.get(qid)
        if mid:
            return mid
        row = self.c.execute(
            "SELECT id, removed_ts, ts FROM messages WHERE qid=? ORDER BY id DESC LIMIT 1",
            (qid,)).fetchone()
        # Queue ID bisa dipakai ulang; anggap pesan lama bila sudah lama dihapus dari antrian.
        if row and (row["removed_ts"] is None or ts - row["removed_ts"] < 120) \
                and ts - row["ts"] < 8 * 86400:
            self.cache[qid] = row["id"]
            return row["id"]
        return self._new(qid, ts) if create else None

    def apply(self, ev):
        t = ev["type"]
        c = self.c
        if t == "rspamd":
            if ev.get("qid") == "PANEL-UJI":     # uji skor dari panel, bukan email sungguhan
                return
            c.execute("INSERT INTO rspamd(ts,qid,sender,ip,score,required,action,symbols,rcpts) "
                      "VALUES(?,?,?,?,?,?,?,?,?)",
                      (ev["ts"], ev["qid"], ev["sender"], ev["ip"], ev["score"], ev["required"],
                       ev["action"], ev["symbols"], ev["rcpts"]))
            return
        if t == "reject":
            mid = self.msg_id(ev["qid"], ev["ts"]) if ev["qid"] else None
            c.execute("INSERT INTO rejects(ts,msg_id,qid,action,kind,code,sender,rcpt,client_ip,reason) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (ev["ts"], mid, ev["qid"], ev["action"], ev["kind"], ev["code"], ev["sender"],
                       ev["rcpt"], ev["client_ip"], ev["reason"]))
            if mid:
                if ev["action"] == "hold":
                    c.execute("UPDATE messages SET status='hold' WHERE id=?", (mid,))
                elif ev["action"] in ("reject", "milter-reject", "discard"):
                    c.execute("UPDATE messages SET status='ditolak', sender=COALESCE(sender, ?) "
                              "WHERE id=?", (ev["sender"], mid))
            return
        qid, ts = ev["qid"], ev["ts"]
        if t == "client":
            if qid in self.cache:          # baris client= selalu awal pesan baru
                del self.cache[qid]
            mid = self._new(qid, ts)
            c.execute("UPDATE messages SET client=?, client_ip=?, sasl_user=? WHERE id=?",
                      (ev["client"], ev["client_ip"], ev["sasl_user"], mid))
        elif t == "pickup":
            self.cache.pop(qid, None)
            mid = self._new(qid, ts)
            c.execute("UPDATE messages SET client='local', sender=? WHERE id=?", (ev["sender"], mid))
        elif t == "msgid":
            c.execute("UPDATE messages SET message_id=? WHERE id=?",
                      (ev["message_id"], self.msg_id(qid, ts)))
        elif t == "subject":
            c.execute("UPDATE messages SET subject=?, sender=COALESCE(sender, ?) WHERE id=?",
                      (ev["subject"], ev["sender"], self.msg_id(qid, ts)))
        elif t == "auth":
            c.execute("UPDATE messages SET auth_ip=?, sender=COALESCE(sender, ?) WHERE id=?",
                      (ev["auth_ip"], ev["sender"], self.msg_id(qid, ts)))
        elif t == "qfrom":
            c.execute("UPDATE messages SET sender=?, size=?, nrcpt=? WHERE id=?",
                      (ev["sender"], ev["size"], ev["nrcpt"], self.msg_id(qid, ts)))
        elif t == "delivery":
            mid = self.msg_id(qid, ts)
            c.execute("INSERT INTO deliveries(msg_id,ts,rcpt,rdomain,transport,relay,dsn,status,reason,category) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (mid, ts, ev["rcpt"], ev["rdomain"], ev["transport"], ev["relay"], ev["dsn"],
                       ev["status"], ev["reason"],
                       parser.classify(ev["status"], ev["dsn"], ev["reason"])))
        elif t == "expired":
            mid = self.msg_id(qid, ts)
            c.execute("UPDATE messages SET status='expired' WHERE id=?", (mid,))
            self._close_pending(mid, ts, "expired")
        elif t == "removed":
            mid = self.msg_id(qid, ts, create=False)
            if mid:
                c.execute("UPDATE messages SET removed_ts=? WHERE id=?", (ts, mid))
                if ev["by_admin"]:
                    c.execute("UPDATE messages SET status=COALESCE(status,'dihapus') WHERE id=?", (mid,))
                    self._close_pending(mid, ts, "deleted")
            self.cache.pop(qid, None)

    def _close_pending(self, mid, ts, status):
        """Penerima yang status terakhirnya deferred -> expired/deleted (alasan terakhir ikut)."""
        rows = self.c.execute(
            "SELECT d.rcpt, d.rdomain, d.transport, d.relay, d.dsn, d.reason FROM deliveries d "
            "WHERE d.msg_id=? AND d.id IN (SELECT MAX(id) FROM deliveries WHERE msg_id=? GROUP BY rcpt) "
            "AND d.status='deferred'", (mid, mid)).fetchall()
        for r in rows:
            cat = "dihapus_admin" if status == "deleted" else parser.classify("expired", r["dsn"], r["reason"])
            self.c.execute(
                "INSERT INTO deliveries(msg_id,ts,rcpt,rdomain,transport,relay,dsn,status,reason,category) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (mid, ts, r["rcpt"], r["rdomain"], r["transport"], r["relay"], r["dsn"], status,
                 r["reason"], cat))

    def prune_cache(self):
        if len(self.cache) > 200000:
            self.cache.clear()


def _open(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def _rotated(path):
    """File rotasi dari yang paling lama: path.N.gz ... path.2.gz, path.1"""
    files = []
    for f in glob.glob(path + ".*"):
        m = re.match(re.escape(path) + r"\.(\d+)(\.gz)?$", f)
        if m:
            files.append((int(m.group(1)), f))
    return [f for _, f in sorted(files, reverse=True)]


class Follower:
    def __init__(self, conn, key, path, handler, on_rollback=None):
        self.conn, self.key, self.path, self.handler = conn, key, path, handler
        self.on_rollback = on_rollback
        self.f = None
        self.buf = b""

    def _save(self):
        if self.f:
            db.set_state(self.conn, self.key, "%d:%d" % (os.fstat(self.f.fileno()).st_ino, self.f.tell()))

    def _feed_file(self, path, start=0, done_key=None):
        """Satu file = satu transaksi: bila terhenti di tengah, di-rollback supaya tidak ada data ganda."""
        try:
            with _open(path) as fh:
                if start:
                    fh.seek(start)
                n = 0
                for raw in fh:
                    self.handler(raw.decode("utf-8", "replace"))
                    n += 1
                    if STOP:
                        self.conn.rollback()
                        if self.on_rollback:
                            self.on_rollback()
                        return False
            if done_key:
                done = set(filter(None, (db.get_state(self.conn, done_key) or "").split(",")))
                done.add(str(os.stat(path).st_ino))
                db.set_state(self.conn, done_key, ",".join(sorted(done)))
            self.conn.commit()
            log.info("%s: %d baris dari %s", self.key, n, path)
            return True
        except OSError as e:
            log.warning("gagal membaca %s: %s", path, e)
            return True

    def start(self):
        st = db.get_state(self.conn, self.key)
        if st:
            ino, off = [int(x) for x in st.split(":")]
            try:
                cur = os.stat(self.path)
            except OSError:
                cur = None
            if cur and cur.st_ino == ino:
                self._open_current(off if off <= cur.st_size else 0)
                return
            # Dirotasi saat daemon mati: habiskan sisa file .1 lalu mulai file baru dari awal.
            old = self.path + ".1"
            if os.path.exists(old) and os.stat(old).st_ino == ino:
                self._feed_file(old, off)
            self._open_current(0, backlog=True)
            return
        # Pertama kali: backfill file rotasi yang masih dalam masa simpan. File yang sudah selesai
        # dicatat per inode, jadi backfill yang terhenti dilanjutkan tanpa menggandakan data.
        cutoff = time.time() - config.RETENTION_DAYS * 86400
        done_key = self.key + ":backfill"
        done = set((db.get_state(self.conn, done_key) or "").split(","))
        for f in _rotated(self.path):
            if STOP:
                return
            if os.path.getmtime(f) >= cutoff and str(os.stat(f).st_ino) not in done:
                if not self._feed_file(f, done_key=done_key):
                    return
        if not STOP:
            self._open_current(0, backlog=True)

    def _open_current(self, off, backlog=False):
        try:
            self.f = open(self.path, "rb")
        except OSError as e:
            log.warning("belum bisa membuka %s: %s", self.path, e)
            self.f = None
            return
        self.f.seek(off)
        self.buf = b""
        if backlog:
            self.poll()
            self._save()
            self.conn.commit()

    def poll(self):
        """Baca baris baru; kembalikan jumlah baris."""
        if self.f is None:
            self._open_current(0)
            if self.f is None:
                return 0
        n = 0
        while True:
            chunk = self.f.read(1 << 20)
            if not chunk:
                break
            data = self.buf + chunk
            lines = data.split(b"\n")
            self.buf = lines.pop()
            for raw in lines:
                self.handler(raw.decode("utf-8", "replace"))
                n += 1
        # Deteksi rotasi (inode berubah) atau truncate.
        try:
            st = os.stat(self.path)
            fst = os.fstat(self.f.fileno())
            if st.st_ino != fst.st_ino:
                self.f.close()
                if self.buf:
                    self.handler(self.buf.decode("utf-8", "replace"))
                self._open_current(0)
                n += self.poll()
            elif st.st_size < self.f.tell():
                self.f.seek(0)
                self.buf = b""
        except OSError:
            pass
        if n:
            self._save()
        return n


def retention(conn):
    cutoff = int(time.time()) - config.RETENTION_DAYS * 86400
    for tbl in ("deliveries", "rejects", "rspamd", "messages"):
        conn.execute("DELETE FROM %s WHERE ts < ?" % tbl, (cutoff,))
    conn.execute("DELETE FROM audit WHERE ts < ?", (int(time.time()) - 365 * 86400,))
    conn.execute("DELETE FROM login_fail WHERE ts < ?", (int(time.time()) - 86400,))
    conn.execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
    conn.commit()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    conn = db.connect()
    db.init(conn)
    store = Store(conn)

    def on_mail(line):
        ev = parser.parse_mail_line(line)
        if ev:
            store.apply(ev)

    def on_rspamd(line):
        ev = parser.parse_rspamd_line(line)
        if ev:
            store.apply(ev)

    followers = [Follower(conn, "mail", config.MAIL_LOG, on_mail, store.cache.clear)]
    if os.path.exists(config.RSPAMD_LOG) or glob.glob(config.RSPAMD_LOG + ".*"):
        followers.append(Follower(conn, "rspamd", config.RSPAMD_LOG, on_rspamd, store.cache.clear))
    for f in followers:
        f.start()
        if STOP:
            break
    log.info("backfill selesai, mengikuti log")
    if "--once" in sys.argv:          # untuk uji / impor manual
        for f in followers:
            f.poll()
            f._save()
        conn.commit()
        return 0
    last_ret = 0
    while not STOP:
        n = sum(f.poll() for f in followers)
        conn.commit()
        store.prune_cache()
        if time.time() - last_ret > 3600:
            retention(conn)
            last_ret = time.time()
        if not n:
            time.sleep(1)
    for f in followers:
        f._save()
    conn.commit()
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
