#!/bin/bash
# nginx-site.sh: konfigurasi nginx HTTPS publik untuk relay (dipanggil install_monitoring.sh dan panel/install_panel.sh).
#
#   PUBLIC_DOMAIN=relay.domain.tld [RSPAMD_UI_PUBLIC=1] [PANEL=1|0] [PROMETHEUS_ALLOW="IP ..."|none] bash monitoring/nginx-site.sh
#
# PROMETHEUS_ALLOW: buka https://DOMAIN/prometheus/ (password) hanya untuk IP tersebut, agar Grafana
#   di server lain bisa membaca data relay. Disimpan, jadi run berikutnya tanpa variabel ini tetap memakainya.
#
# PANEL (default: otomatis, 1 bila /opt/relay-panel ada):
#   1 -> https://DOMAIN/ = Panel Relay (127.0.0.1:8088), Grafana di https://DOMAIN/grafana/
#   0 -> https://DOMAIN/ = Grafana (layout lama)
# Grafana root_url/serve_from_sub_path disesuaikan otomatis. Konfigurasi lama di-backup;
# bila `nginx -t` gagal, konfigurasi lama dikembalikan.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "ERROR: jalankan sebagai root." >&2; exit 1; }
D=${PUBLIC_DOMAIN:?PUBLIC_DOMAIN wajib diisi}
RSPAMD_UI_PUBLIC=${RSPAMD_UI_PUBLIC:-0}
if [ -z "${PANEL:-}" ]; then [ -d /opt/relay-panel ] && PANEL=1 || PANEL=0; fi
PANEL_PORT=${PANEL_PORT:-8088}
# PANEL_SSO=1 (default bila PANEL=1): login panel juga berlaku untuk Grafana dan Rspamd UI (nginx auth_request).
PANEL_SSO=${PANEL_SSO:-1}
[ "$PANEL" = "1" ] || PANEL_SSO=0
SSO_CONF=/etc/nginx/conf.d/relay-panel-sso.conf
[ -f "/etc/letsencrypt/live/$D/fullchain.pem" ] || {
  echo "ERROR: sertifikat untuk $D tidak ada. Buat dulu: certbot certonly --nginx -d $D" >&2; exit 1; }

apt-get install -y nginx >/dev/null
NG=/etc/nginx/sites-available/relay-grafana.conf
HARD=/etc/nginx/conf.d/relay-hardening.conf
TS=$(date +%Y%m%d-%H%M%S)
[ -f "$NG" ] && cp -a "$NG" "$NG.bak-$TS"
[ -f "$HARD" ] && cp -a "$HARD" "$HARD.bak-$TS"

cat > "$HARD" <<'EOF'
server_tokens off;
# Batasi percobaan login per IP (Grafana juga mengunci akun; panel juga membatasi per IP)
limit_req_zone $binary_remote_addr zone=grafana_login:10m rate=10r/m;
limit_req_zone $binary_remote_addr zone=panel_login:10m rate=10r/m;
limit_req_status 429;
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
EOF

# SSO panel: peran panel -> peran Grafana dan password rspamd (file root 600, dibaca master nginx).
if [ "$PANEL_SSO" = "1" ]; then
  rd() { [ -s "$1" ] && tr -d '\r\n' < "$1" | grep -E '^[A-Za-z0-9._~+/=-]{8,128}$' || true; }
  RS_VIEW=$(rd /root/.rspamd_ui_password)
  RS_ADMIN=$(rd /root/.rspamd_ui_enable_password)
  RS_ADMIN=${RS_ADMIN:-$RS_VIEW}
  [ -f "$SSO_CONF" ] && cp -a "$SSO_CONF" "$SSO_CONF.bak-$TS"
  ( umask 077; cat > "$SSO_CONF" <<EOF
# Dibuat monitoring/nginx-site.sh: peran panel (auth_request /_panel_auth) -> Grafana & rspamd.
map \$panel_role \$panel_grafana_role { admin Admin; default Viewer; }
map \$panel_role \$panel_rspamd_pw { admin "$RS_ADMIN"; viewer "$RS_VIEW"; default ""; }
EOF
  )
  chmod 600 "$SSO_CONF"
else
  rm -f "$SSO_CONF"
fi

# Potongan bersama untuk SSO panel
PROXY_HDR='        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;'
SSO_AUTH='        auth_request /_panel_auth;
        auth_request_set $panel_user $upstream_http_x_panel_user;
        auth_request_set $panel_role $upstream_http_x_panel_role;'

if [ "$RSPAMD_UI_PUBLIC" = "1" ] && [ "$PANEL_SSO" = "1" ]; then
  RSPAMD_BLOCK='    # Web UI rspamd: login lewat panel (SSO). Password rspamd disisipkan nginx sesuai peran panel
    # (map di '"$SSO_CONF"', root 600); browser tidak pernah melihat password-nya.
    location = /rspamd { return 301 /rspamd/; }
    location /rspamd/ {
'"$SSO_AUTH"'
        error_page 401 = @login_rspamd;
        proxy_pass http://127.0.0.1:11334/;
'"$PROXY_HDR"'
        proxy_set_header Password          $panel_rspamd_pw;
        client_max_body_size 20m;
    }
    location @login_rspamd { return 302 /login?next=/rspamd/; }'
elif [ "$RSPAMD_UI_PUBLIC" = "1" ]; then
  RSPAMD_BLOCK='    # Web UI rspamd (password wajib). Gagal login berulang -> fail2ban jail rspamd-ui.
    location = /rspamd { return 301 /rspamd/; }
    location /rspamd/ {
        proxy_pass http://127.0.0.1:11334/;
        proxy_set_header Host            $host;
        proxy_set_header X-Real-IP       $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        client_max_body_size 20m;
    }'
else
  RSPAMD_BLOCK=''
fi

# Prometheus untuk Grafana di server lain (opsional): https://DOMAIN/prometheus/
# Hanya IP di PROMETHEUS_ALLOW (atau yang tersimpan di $PROM_ALLOW_FILE dari run sebelumnya) + password.
# Password acak di $PROM_PW_FILE (root 600), user $PROM_USER. Isi PROMETHEUS_ALLOW=none untuk mematikan.
PROM_ALLOW_FILE=/etc/nginx/prometheus-relay.allow
PROM_HTPASSWD=/etc/nginx/prometheus-relay.htpasswd
PROM_PW_FILE=/root/.prometheus_relay_password
PROM_USER=${PROM_USER:-grafana-monitoring}
if [ "${PROMETHEUS_ALLOW:-}" = "none" ]; then
  rm -f "$PROM_ALLOW_FILE"
elif [ -n "${PROMETHEUS_ALLOW:-}" ]; then
  printf '%s\n' ${PROMETHEUS_ALLOW//,/ } > "$PROM_ALLOW_FILE"
fi
PROM_BLOCK=''
if [ -s "$PROM_ALLOW_FILE" ]; then
  grep -vE '^[0-9A-Fa-f.:/]+$' "$PROM_ALLOW_FILE" && { echo "ERROR: isi $PROM_ALLOW_FILE harus IP/CIDR." >&2; exit 1; }
  command -v htpasswd >/dev/null || apt-get install -y apache2-utils >/dev/null
  [ -s "$PROM_PW_FILE" ] || ( umask 077; openssl rand -base64 24 | tr -d '/+=' | cut -c1-24 > "$PROM_PW_FILE" )
  htpasswd -iBc "$PROM_HTPASSWD" "$PROM_USER" < "$PROM_PW_FILE" 2>/dev/null
  chown root:www-data "$PROM_HTPASSWD"; chmod 640 "$PROM_HTPASSWD"
  PROM_BLOCK="    # Prometheus relay untuk Grafana di server lain (hanya IP di $PROM_ALLOW_FILE + password)
    location = /prometheus { return 301 /prometheus/; }
    location /prometheus/ {
$(sed 's/^/        allow /; s/$/;/' "$PROM_ALLOW_FILE")
        deny all;
        auth_basic \"Prometheus relay\";
        auth_basic_user_file $PROM_HTPASSWD;
        proxy_pass http://127.0.0.1:9090/;
        proxy_set_header Host \$host;
        proxy_read_timeout 120s;
    }"
fi

if [ "$PANEL" = "1" ]; then
  if [ "$PANEL_SSO" = "1" ]; then
    GRAFANA_BLOCK='    # Grafana di /grafana/, login lewat panel (SSO, [auth.proxy] di grafana.ini).
    # X-WEBAUTH-* selalu ditimpa nginx sehingga tidak bisa dipalsukan dari browser.
    location = /_panel_auth {
        internal;
        proxy_pass http://127.0.0.1:'"$PANEL_PORT"'/auth/sso;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
    }
    location = /grafana { return 301 /grafana/; }
    location /grafana/api/live/ {
'"$SSO_AUTH"'
        error_page 401 = @login_grafana;
        proxy_http_version 1.1;
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $connection_upgrade;
'"$PROXY_HDR"'
        proxy_set_header X-WEBAUTH-USER    $panel_user;
        proxy_set_header X-WEBAUTH-ROLE    $panel_grafana_role;
        proxy_pass http://127.0.0.1:3000;
    }
    location /grafana/ {
'"$SSO_AUTH"'
        error_page 401 = @login_grafana;
'"$PROXY_HDR"'
        proxy_set_header X-WEBAUTH-USER    $panel_user;
        proxy_set_header X-WEBAUTH-ROLE    $panel_grafana_role;
        proxy_pass http://127.0.0.1:3000;
    }
    location @login_grafana { return 302 /login?next=/grafana/; }'
  else
    GRAFANA_BLOCK='    # Grafana di /grafana/ (root_url + serve_from_sub_path di grafana.ini)
    location = /grafana { return 301 /grafana/; }
    location = /grafana/login {
        limit_req zone=grafana_login burst=5 nodelay;
'"$PROXY_HDR"'
        proxy_set_header X-WEBAUTH-USER    "";
        proxy_pass http://127.0.0.1:3000;
    }
    location /grafana/api/live/ {
        proxy_http_version 1.1;
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $connection_upgrade;
'"$PROXY_HDR"'
        proxy_set_header X-WEBAUTH-USER    "";
        proxy_pass http://127.0.0.1:3000;
    }
    location /grafana/ {
'"$PROXY_HDR"'
        proxy_set_header X-WEBAUTH-USER    "";
        proxy_pass http://127.0.0.1:3000;
    }'
  fi
  APP_BLOCK="$GRAFANA_BLOCK"'
    # Panel Relay (halaman utama)
    location = /login {
        limit_req zone=panel_login burst=5 nodelay;
        proxy_pass http://127.0.0.1:'"$PANEL_PORT"';
    }
    location / {
        proxy_pass http://127.0.0.1:'"$PANEL_PORT"';
    }'
  TITLE="Panel Relay di /, Grafana di /grafana/"
else
  APP_BLOCK='    location = /login {
        limit_req zone=grafana_login burst=5 nodelay;
        proxy_pass http://127.0.0.1:3000;
    }
    location /api/live/ {
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host       $host;
        proxy_pass http://127.0.0.1:3000;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;
    }'
  TITLE="Grafana di /"
fi

cat > "$NG" <<EOF
# Relay $D: $TITLE. Prometheus/mtail tetap hanya 127.0.0.1.
# Dibuat oleh monitoring/nginx-site.sh ($TS) - jangan edit manual, jalankan ulang script.
server {
    listen 80;
    server_name $D;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://$D\$request_uri; }
}

server {
    listen 443 ssl http2;
    server_name $D;

    ssl_certificate     /etc/letsencrypt/live/$D/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$D/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "same-origin" always;

    client_max_body_size 5m;

    proxy_set_header Host              \$host;
    proxy_set_header X-Real-IP         \$remote_addr;
    proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto \$scheme;

$RSPAMD_BLOCK
$PROM_BLOCK
$APP_BLOCK
}
EOF
ln -sf "$NG" /etc/nginx/sites-enabled/relay-grafana.conf
rm -f /etc/nginx/sites-enabled/relay-acme.conf

# fail2ban hanya di-reload bila file filter/jail berubah. JANGAN restart: dengan puluhan ribu ban,
# stop fail2ban bisa 90 detik (socket hilang, ban dilepas lalu dipasang ulang).
F2B_CHANGED=0
f2b_put() {   # f2b_put <tujuan>  (isi dari stdin)
  local tmp; tmp=$(mktemp)
  cat > "$tmp"
  if ! cmp -s "$tmp" "$1"; then install -m 644 "$tmp" "$1"; F2B_CHANGED=1; fi
  rm -f "$tmp"
}
if [ "$RSPAMD_UI_PUBLIC" = "1" ]; then
  f2b_put /etc/fail2ban/filter.d/nginx-rspamd-auth.conf <<'EOF'
[Definition]
# 403 dari web UI rspamd = password salah / tanpa password
# (fail2ban membuang bagian tanggal [..] sebelum pencocokan, jadi jangan cocokkan \[...\])
failregex = ^<HOST> .*"(GET|POST) /rspamd/\S* HTTP/[0-9.]+" 403
ignoreregex =
EOF
  f2b_put /etc/fail2ban/jail.d/rspamd-ui.conf <<'EOF'
[rspamd-ui]
enabled  = true
port     = 80,443
filter   = nginx-rspamd-auth
logpath  = /var/log/nginx/access.log
maxretry = 10
findtime = 600
bantime  = 3600
action   = route
EOF
elif [ -f /etc/fail2ban/jail.d/rspamd-ui.conf ]; then
  rm -f /etc/fail2ban/jail.d/rspamd-ui.conf
  F2B_CHANGED=1
fi
if [ "$F2B_CHANGED" = "1" ] && systemctl is-active --quiet fail2ban; then
  fail2ban-client reload >/dev/null || systemctl restart fail2ban || true
fi

# Grafana: sub-path /grafana/ bila panel aktif, root bila tidak.
GINI=/etc/grafana/grafana.ini
if [ -f "$GINI" ]; then
  if [ "$PANEL" = "1" ]; then WANT="https://$D/grafana/"; SUB=true; else WANT="https://$D/"; SUB=false; fi
  GBEFORE=$(md5sum < "$GINI")
  python3 -I - "$GINI" "$WANT" "$SUB" "$PANEL_SSO" "https://$D/" <<'PY'
import re, sys
p, url, sub, sso, home = sys.argv[1:6]
s = open(p).read()
m = re.search(r"^\[server\][ \t]*\n(.*?)(?=^\[|\Z)", s, re.S | re.M)
body = m.group(1) if m else ""
nb = re.sub(r"^(root_url|serve_from_sub_path)\s*=.*(\n|\Z)", "", body, flags=re.M).rstrip("\n")
nb = (nb + "\n" if nb else "") + "root_url = %s\nserve_from_sub_path = %s\n\n" % (url, sub)
s = s[:m.start(1)] + nb + s[m.end(1):] if m else s.rstrip("\n") + "\n\n[server]\n" + nb
# Basic auth di /api/* melewati limit_req halaman login -> matikan (login lewat form saja).
if not re.search(r"^\[auth\.basic\]", s, re.M):
    s = s.rstrip("\n") + "\n\n[auth.basic]\nenabled = false\n"


def set_section(s, name, kv):
    """Set key=value di [name]; key lain di section itu dipertahankan."""
    m = re.search(r"^\[%s\][ \t]*\n(.*?)(?=^\[|\Z)" % re.escape(name), s, re.S | re.M)
    body = m.group(1) if m else ""
    for k in kv:
        body = re.sub(r"^%s\s*=.*(\n|\Z)" % re.escape(k), "", body, flags=re.M)
    body = body.rstrip("\n")
    body = (body + "\n" if body else "") + "".join("%s = %s\n" % (k, v) for k, v in kv.items()) + "\n"
    if m:
        return s[:m.start(1)] + body + s[m.end(1):]
    return s.rstrip("\n") + "\n\n[%s]\n" % name + body


# SSO panel: Grafana percaya header X-WEBAUTH-USER/ROLE dari nginx (hanya dari 127.0.0.1).
if sso == "1":
    s = set_section(s, "auth.proxy", {"enabled": "true", "header_name": "X-WEBAUTH-USER",
                                      "header_property": "username", "auto_sign_up": "true",
                                      "whitelist": "127.0.0.1", "headers": "Role:X-WEBAUTH-ROLE",
                                      "enable_login_token": "false", "sync_ttl": "15"})
    s = set_section(s, "auth", {"signout_redirect_url": home})
else:
    s = set_section(s, "auth.proxy", {"enabled": "false"})
open(p, "w").write(s)
PY
  if [ "$(md5sum < "$GINI")" != "$GBEFORE" ]; then
    systemctl restart grafana-server || true
  fi
fi

NGERR=$(mktemp)
if ! nginx -t 2>"$NGERR"; then
  cat "$NGERR" >&2; rm -f "$NGERR"
  echo "ERROR: konfigurasi nginx tidak valid, dikembalikan ke versi sebelumnya." >&2
  [ -f "$NG.bak-$TS" ] && cp -a "$NG.bak-$TS" "$NG"
  [ -f "$HARD.bak-$TS" ] && cp -a "$HARD.bak-$TS" "$HARD"
  exit 1
fi
rm -f "$NGERR"
systemctl reload nginx
command -v ufw >/dev/null && ufw allow 443/tcp comment "https dashboard" >/dev/null || true
echo ">> nginx: https://$D ($TITLE)"
