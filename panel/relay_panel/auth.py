"""Password (scrypt), sesi, dan pembatasan percobaan login."""
import base64
import hashlib
import hmac
import secrets
import time

from . import config

N, R, P = 2 ** 14, 8, 1
PBKDF2_ITER = 600000
HAS_SCRYPT = hasattr(hashlib, "scrypt")   # tidak ada di Python yang dibangun dengan LibreSSL


def _b64(b):
    return base64.b64encode(b).decode()


def hash_password(pw):
    salt = secrets.token_bytes(16)
    if HAS_SCRYPT:
        h = hashlib.scrypt(pw.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
        return "scrypt$%d$%d$%d$%s$%s" % (N, R, P, _b64(salt), _b64(h))
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ITER)
    return "pbkdf2$%d$%s$%s" % (PBKDF2_ITER, _b64(salt), _b64(h))


def verify_password(pw, stored):
    try:
        parts = stored.split("$")
        if parts[0] == "scrypt" and HAS_SCRYPT:
            _, n, r, p, salt, h = parts
            calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r),
                                  p=int(p), dklen=32)
        elif parts[0] == "pbkdf2":
            _, it, salt, h = parts
            calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(it))
        else:
            return False
        return hmac.compare_digest(calc, base64.b64decode(h))
    except (ValueError, TypeError):
        return False


# Hash dummy supaya waktu respons sama untuk user yang tidak ada.
_DUMMY = hash_password(secrets.token_hex(8))


def check_login(conn, username, pw):
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        verify_password(pw, _DUMMY)
        return None
    if not verify_password(pw, row["pw_hash"]) or row["disabled"]:
        return None
    return row


def password_ok(pw):
    return isinstance(pw, str) and 10 <= len(pw) <= 200


def _th(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(conn, user_id, ip):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    conn.execute("INSERT INTO sessions(token_hash,user_id,csrf,created,expires,ip) VALUES(?,?,?,?,?,?)",
                 (_th(token), user_id, secrets.token_urlsafe(24), now,
                  now + config.SESSION_HOURS * 3600, ip))
    conn.execute("UPDATE users SET last_login=? WHERE id=?", (now, user_id))
    conn.commit()
    return token


def get_session(conn, token):
    if not token or len(token) > 100:
        return None
    return conn.execute(
        "SELECT s.csrf, s.token_hash, u.id AS user_id, u.username, u.role FROM sessions s "
        "JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
        (_th(token), int(time.time()))).fetchone()


def delete_session(conn, token):
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (_th(token),))
        conn.commit()


def delete_user_sessions(conn, user_id):
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


USER_MAX_FAIL = 10   # per username per 15 menit (lintas IP; mencegah tebak password dari banyak IP)


def too_many_fails(conn, ip, username=""):
    since = int(time.time()) - 900
    n_ip = conn.execute("SELECT COUNT(*) FROM login_fail WHERE ip=? AND ts>?", (ip, since)).fetchone()[0]
    if n_ip >= config.LOGIN_MAX_FAIL:
        return True
    if username:
        n_u = conn.execute("SELECT COUNT(*) FROM login_fail WHERE ip=? AND ts>?",
                           ("user:" + username, since)).fetchone()[0]
        return n_u >= USER_MAX_FAIL
    return False


def record_fail(conn, ip, username=""):
    now = int(time.time())
    conn.execute("INSERT INTO login_fail(ip,ts) VALUES(?,?)", (ip, now))
    if username:
        conn.execute("INSERT INTO login_fail(ip,ts) VALUES(?,?)", ("user:" + username, now))
    conn.commit()
