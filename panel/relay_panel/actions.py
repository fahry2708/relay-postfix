"""Menjalankan relay-panel-action lewat sudo dan mencatat audit."""
import json
import subprocess
import time

from . import config


def run(args, timeout=180):
    try:
        r = subprocess.run(config.ACTION_CMD + list(args), capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"ok": False, "message": "gagal menjalankan aksi: %s" % e}
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "message": (r.stderr or r.stdout or "tidak ada keluaran").strip()[:300]}


def audit(conn, user, ip, action, target, result):
    conn.execute("INSERT INTO audit(ts,username,ip,action,target,result) VALUES(?,?,?,?,?,?)",
                 (int(time.time()), user, ip, action, target[:1000],
                  ("OK: " if result.get("ok") else "GAGAL: ") + str(result.get("message", ""))[:500]))
    conn.commit()
