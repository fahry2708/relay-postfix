"""Konfigurasi panel; semua bisa di-override lewat environment (lihat systemd/*.service)."""
import os


def _env(name, default):
    return os.environ.get("RELAY_PANEL_" + name, default)


DB_PATH = _env("DB", "/var/lib/relay-panel/panel.db")
MAIL_LOG = _env("MAIL_LOG", "/var/log/mail.log")
RSPAMD_LOG = _env("RSPAMD_LOG", "/var/log/rspamd/rspamd.log")
RETENTION_DAYS = int(_env("RETENTION_DAYS", "30"))

# Aksi yang butuh root dijalankan lewat wrapper tervalidasi (sudoers hanya mengizinkan file ini).
ACTION_CMD = _env("ACTION_CMD", "sudo -n /usr/local/sbin/relay-panel-action").split()

POSTFIX_DIR = _env("POSTFIX_DIR", "/etc/postfix")
RSPAMD_LOCAL_DIR = _env("RSPAMD_LOCAL_DIR", "/etc/rspamd/local.d")
METRICS_PROM = _env("METRICS_PROM", "/var/lib/prometheus/node-exporter/relay.prom")
ALERT_LOG = _env("ALERT_LOG", "/var/log/relay-alert.log")
PURGE_LOG = _env("PURGE_LOG", "/var/log/relay-fullbox-purge.log")

SESSION_HOURS = int(_env("SESSION_HOURS", "12"))
SECURE_COOKIE = _env("SECURE_COOKIE", "1") == "1"
LOGIN_MAX_FAIL = int(_env("LOGIN_MAX_FAIL", "8"))      # per IP per 15 menit
DEFAULT_RATE_LIMIT = int(_env("DEFAULT_RATE_LIMIT", "300"))

SERVICES = _env(
    "SERVICES",
    "postfix rspamd redis-server fail2ban nginx grafana-server prometheus relay-panel-ingest",
).split()
