"""relay-panel-user: kelola akun panel dari shell.

  relay-panel-user add USERNAME [admin|viewer]   (password ditanya, atau env RELAY_PANEL_PASSWORD)
  relay-panel-user passwd USERNAME
  relay-panel-user list
  relay-panel-user disable|enable|delete USERNAME
"""
import getpass
import os
import re
import sys
import time

from . import auth, db


def _pw():
    pw = os.environ.get("RELAY_PANEL_PASSWORD")
    if pw:
        return pw
    pw = getpass.getpass("Password (min. 10 karakter): ")
    if pw != getpass.getpass("Ulangi password: "):
        sys.exit("password tidak sama")
    return pw


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print(__doc__.strip())
        return 1
    c = db.connect()
    db.init(c)
    cmd = argv[0]
    if cmd == "list":
        for u in c.execute("SELECT username, role, disabled, last_login FROM users ORDER BY username"):
            last = time.strftime("%Y-%m-%d %H:%M", time.localtime(u["last_login"])) if u["last_login"] else "-"
            print("%-24s %-7s %-9s login terakhir %s" % (u["username"], u["role"],
                                                        "nonaktif" if u["disabled"] else "aktif", last))
        return 0
    if len(argv) < 2 or not re.match(r"^[a-z0-9._-]{3,32}$", argv[1]):
        sys.exit("username 3-32 karakter: a-z 0-9 . _ -")
    name = argv[1]
    row = c.execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()
    if cmd == "add":
        role = argv[2] if len(argv) > 2 else "admin"
        if role not in ("admin", "viewer"):
            sys.exit("peran harus admin atau viewer")
        if row:
            sys.exit("user sudah ada")
        pw = _pw()
        if not auth.password_ok(pw):
            sys.exit("password minimal 10 karakter")
        c.execute("INSERT INTO users(username,pw_hash,role,created) VALUES(?,?,?,?)",
                  (name, auth.hash_password(pw), role, int(time.time())))
        print("user %s (%s) dibuat" % (name, role))
    elif not row:
        sys.exit("user tidak ditemukan")
    elif cmd == "passwd":
        pw = _pw()
        if not auth.password_ok(pw):
            sys.exit("password minimal 10 karakter")
        c.execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(pw), row["id"]))
        auth.delete_user_sessions(c, row["id"])
        print("password %s diganti" % name)
    elif cmd in ("disable", "enable"):
        c.execute("UPDATE users SET disabled=? WHERE id=?", (1 if cmd == "disable" else 0, row["id"]))
        auth.delete_user_sessions(c, row["id"])
        print("%s %s" % (name, "dinonaktifkan" if cmd == "disable" else "diaktifkan"))
    elif cmd == "delete":
        c.execute("DELETE FROM users WHERE id=?", (row["id"],))
        auth.delete_user_sessions(c, row["id"])
        print("%s dihapus" % name)
    else:
        print(__doc__.strip())
        return 1
    c.commit()
    return 0


if __name__ == "__main__":
    sys.exit(main())
