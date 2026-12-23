"""SQLite: skema dan koneksi."""
import sqlite3

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY,
  qid TEXT NOT NULL,
  ts INTEGER NOT NULL,
  client TEXT, client_ip TEXT, sasl_user TEXT,
  sender TEXT, message_id TEXT, subject TEXT, auth_ip TEXT,
  size INTEGER, nrcpt INTEGER,
  status TEXT,
  removed_ts INTEGER
);
CREATE INDEX IF NOT EXISTS i_msg_qid ON messages(qid);
CREATE INDEX IF NOT EXISTS i_msg_ts ON messages(ts);
CREATE INDEX IF NOT EXISTS i_msg_sender ON messages(sender, ts);

CREATE TABLE IF NOT EXISTS deliveries(
  id INTEGER PRIMARY KEY,
  msg_id INTEGER,
  ts INTEGER NOT NULL,
  rcpt TEXT, rdomain TEXT,
  transport TEXT, relay TEXT, dsn TEXT, status TEXT, reason TEXT, category TEXT
);
CREATE INDEX IF NOT EXISTS i_del_ts ON deliveries(ts);
CREATE INDEX IF NOT EXISTS i_del_msg ON deliveries(msg_id);
CREATE INDEX IF NOT EXISTS i_del_rcpt ON deliveries(rcpt);
CREATE INDEX IF NOT EXISTS i_del_status_ts ON deliveries(status, ts);

CREATE TABLE IF NOT EXISTS rejects(
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  msg_id INTEGER, qid TEXT,
  action TEXT, kind TEXT, code TEXT,
  sender TEXT, rcpt TEXT, client_ip TEXT, reason TEXT
);
CREATE INDEX IF NOT EXISTS i_rej_ts ON rejects(ts);
CREATE INDEX IF NOT EXISTS i_rej_sender ON rejects(sender, ts);
CREATE INDEX IF NOT EXISTS i_rej_msg ON rejects(msg_id);

CREATE TABLE IF NOT EXISTS rspamd(
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  qid TEXT, sender TEXT, ip TEXT,
  score REAL, required REAL, action TEXT, symbols TEXT, rcpts TEXT
);
CREATE INDEX IF NOT EXISTS i_rsp_ts ON rspamd(ts);
CREATE INDEX IF NOT EXISTS i_rsp_qid ON rspamd(qid);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
  disabled INTEGER NOT NULL DEFAULT 0,
  created INTEGER, last_login INTEGER
);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  csrf TEXT NOT NULL,
  created INTEGER, expires INTEGER, ip TEXT
);
CREATE TABLE IF NOT EXISTS login_fail(ip TEXT, ts INTEGER);
CREATE INDEX IF NOT EXISTS i_lf ON login_fail(ip, ts);

CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  username TEXT, ip TEXT, action TEXT, target TEXT, result TEXT
);
CREATE INDEX IF NOT EXISTS i_audit_ts ON audit(ts);

CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
"""


def connect(path=None, readonly=False):
    path = path or config.DB_PATH
    if readonly:
        conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=30,
                               check_same_thread=False)
    else:
        conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    if not readonly:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def get_state(conn, key, default=None):
    row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_state(conn, key, value):
    conn.execute("INSERT INTO state(key,value) VALUES(?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
