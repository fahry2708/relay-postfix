#!/bin/bash
# install_panel.sh: pasang / perbarui Panel Relay (monitoring + aksi) di server relay.
#
#   sudo bash panel/install_panel.sh
#   sudo PUBLIC_DOMAIN=relay.domain.tld PANEL_ADMIN=admin bash panel/install_panel.sh
#
# Yang dilakukan (idempotent, aman dijalankan ulang untuk update):
#  - user sistem relaypanel (grup adm untuk membaca mail.log), /opt/relay-panel + venv Python
#  - /usr/local/sbin/relay-panel-action (aksi root tervalidasi) + /etc/sudoers.d/relay-panel
#  - header_checks: subject dicatat di mail.log (untuk pencarian di Log Email)
#  - systemd: relay-panel-ingest (baca log) + relay-panel (web 127.0.0.1:8088)
#  - nginx (monitoring/nginx-site.sh): https://DOMAIN/ = panel, Grafana pindah ke /grafana/
#  - akun admin pertama bila belum ada (password acak di /root/.relay_panel_admin_password)
#
# Env: PUBLIC_DOMAIN (default: server_name nginx yang sudah ada), PANEL_ADMIN (default admin),
#      RSPAMD_UI_PUBLIC (default: otomatis dari konfigurasi nginx lama), RETENTION_DAYS (default 30),
#      SKIP_NGINX=1 (panel hanya di 127.0.0.1:8088, akses lewat SSH tunnel).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "ERROR: jalankan sebagai root." >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
for f in requirements.txt relay-panel-action relay_panel/web.py systemd/relay-panel.service \
         systemd/relay-panel-ingest.service; do
  [ -f "$HERE/$f" ] || { echo "ERROR: $HERE/$f tidak ada." >&2; exit 1; }
done

APP=/opt/relay-panel
DATA=/var/lib/relay-panel
NG_OLD=/etc/nginx/sites-available/relay-grafana.conf
PANEL_ADMIN=${PANEL_ADMIN:-admin}
RETENTION_DAYS=${RETENTION_DAYS:-30}
if [ -z "${PUBLIC_DOMAIN:-}" ] && [ -f "$NG_OLD" ]; then
  PUBLIC_DOMAIN=$(awk '/listen 443/{f=1} f&&/server_name/{gsub(";","",$2); print $2; exit}' "$NG_OLD")
fi
if [ -z "${RSPAMD_UI_PUBLIC:-}" ]; then
  RSPAMD_UI_PUBLIC=0
  [ -f "$NG_OLD" ] && grep -q 'location /rspamd/' "$NG_OLD" && RSPAMD_UI_PUBLIC=1
fi

echo ">> Paket"
apt-get install -y python3-venv dnsutils sudo >/dev/null

echo ">> User relaypanel"
id relaypanel >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin relaypanel
usermod -aG adm relaypanel
# /var/log/rspamd hanya bisa dibaca grup _rspamd
getent group _rspamd >/dev/null && usermod -aG _rspamd relaypanel
install -d -o relaypanel -g relaypanel -m 750 "$DATA"
install -d -m 755 /etc/relay-panel
[ -f /etc/relay-panel/env ] || cat > /etc/relay-panel/env <<EOF
# Setelan Panel Relay (lihat relay_panel/config.py untuk semua variabel)
RELAY_PANEL_RETENTION_DAYS=$RETENTION_DAYS
EOF

echo ">> Kode + venv di $APP"
install -d -m 755 "$APP"
rm -rf "$APP/relay_panel.new"
cp -r "$HERE/relay_panel" "$APP/relay_panel.new"
find "$APP/relay_panel.new" -name '__pycache__' -prune -exec rm -rf {} +
rm -rf "$APP/relay_panel"
mv "$APP/relay_panel.new" "$APP/relay_panel"
install -m 644 "$HERE/requirements.txt" "$APP/requirements.txt"
[ -x "$APP/venv/bin/python" ] || python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -q --disable-pip-version-check -r "$APP/requirements.txt"
chown -R root:root "$APP"

echo ">> Aksi root (sudo terbatas)"
install -m 755 -o root -g root "$HERE/relay-panel-action" /usr/local/sbin/relay-panel-action
SUDO_TMP=$(mktemp)
cat > "$SUDO_TMP" <<'EOF'
# Panel Relay: user relaypanel hanya boleh menjalankan wrapper tervalidasi ini sebagai root.
Defaults:relaypanel !requiretty
relaypanel ALL=(root) NOPASSWD: /usr/local/sbin/relay-panel-action
EOF
visudo -cf "$SUDO_TMP" >/dev/null
install -m 440 -o root -g root "$SUDO_TMP" /etc/sudoers.d/relay-panel
rm -f "$SUDO_TMP"
cat > /usr/local/bin/relay-panel-user <<EOF
#!/bin/bash
# Kelola akun Panel Relay: relay-panel-user add|passwd|list|disable|enable|delete ...
cd $APP && exec runuser -u relaypanel -- env RELAY_PANEL_PASSWORD="\${RELAY_PANEL_PASSWORD:-}" \\
  $APP/venv/bin/python -m relay_panel.cli "\$@"
EOF
chmod 755 /usr/local/bin/relay-panel-user

echo ">> Postfix: catat subject di mail.log"
HC=/etc/postfix/header_checks
touch "$HC"
if ! grep -q '^/\^Subject:/ WARN' "$HC"; then
  printf '%s\n' '# Panel Relay: catat subject (warning: header Subject: ...) untuk pencarian di Log Email' \
    '/^Subject:/ WARN' >> "$HC"
  postconf header_checks | grep -q "$HC" || postconf -e "header_checks = regexp:$HC"
  postfix reload
fi

echo ">> systemd"
install -m 644 "$HERE/systemd/relay-panel-ingest.service" /etc/systemd/system/relay-panel-ingest.service
install -m 644 "$HERE/systemd/relay-panel.service" /etc/systemd/system/relay-panel.service
systemctl daemon-reload
systemctl enable relay-panel-ingest relay-panel >/dev/null 2>&1
systemctl restart relay-panel-ingest
systemctl restart relay-panel

echo ">> Akun admin"
NUSERS=$(cd "$APP" && runuser -u relaypanel -- "$APP/venv/bin/python" -c \
  "import sys; sys.path.insert(0, '$APP'); from relay_panel import db; c=db.connect(); db.init(c); print(c.execute('SELECT COUNT(*) FROM users').fetchone()[0])")
if [ "$NUSERS" = "0" ]; then
  PW=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
  RELAY_PANEL_PASSWORD="$PW" /usr/local/bin/relay-panel-user add "$PANEL_ADMIN" admin
  umask 077; echo "$PW" > /root/.relay_panel_admin_password
  echo "   user: $PANEL_ADMIN  password: lihat /root/.relay_panel_admin_password"
fi

for i in $(seq 1 20); do curl -sf http://127.0.0.1:8088/healthz >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:8088/healthz >/dev/null || { echo "ERROR: panel tidak merespons, cek: journalctl -u relay-panel" >&2; exit 1; }

if [ "${SKIP_NGINX:-0}" != "1" ] && [ -n "${PUBLIC_DOMAIN:-}" ]; then
  echo ">> nginx"
  PUBLIC_DOMAIN="$PUBLIC_DOMAIN" RSPAMD_UI_PUBLIC="$RSPAMD_UI_PUBLIC" PANEL=1 bash "$REPO/monitoring/nginx-site.sh"
  echo
  echo "Panel Relay : https://$PUBLIC_DOMAIN/"
  echo "Grafana     : https://$PUBLIC_DOMAIN/grafana/"
else
  echo
  echo "Panel Relay hanya di 127.0.0.1:8088: ssh -L 8088:127.0.0.1:8088 root@<relay>, buka http://127.0.0.1:8088"
  echo "(cookie Secure: set RELAY_PANEL_SECURE_COOKIE=0 di /etc/relay-panel/env untuk akses http lewat tunnel)"
fi
echo "Impor log pertama berjalan di latar (journalctl -u relay-panel-ingest -f)."
