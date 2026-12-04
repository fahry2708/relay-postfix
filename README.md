# relay-postfix

Script deploy Postfix SMTP relay khusus kirim (outbound) dengan rotasi IP sumber,
dipakai di depan mailbox server sebagai smarthost.

## Arsitektur

```
mailbox server (mynetworks) --SMTP 25/587--> relay Postfix --out1..outN (bind IP berbeda)--> Internet
```

- Hanya host di `mynetworks` yang boleh relay; `mydestination` kosong (relay tidak menerima mail lokal).
- Setiap IP keluar punya transport sendiri (`outN` di `master.cf`, `smtp_bind_address`).
- `/usr/local/bin/rotate_postfix_transport.sh` dijalankan cron tiap menit dan memutar
  `transport_maps` (`* outN:`) secara round-robin ke IP berikutnya.
- RBL di `smtpd_recipient_restrictions`, blokir pengirim via `sender_access` dan `header_checks`.
- Blokir domain tujuan mati/bot via `recipient_blocklist` (dicek paling depan di port 25 dan 587;
  email ditolak `554 5.1.2` tanpa masuk antrian). Lihat [Blocklist domain tujuan](#blocklist-domain-tujuan).
- fail2ban jail `postfix` dan `sshd` dengan aksi `route`.
- DKIM opsional: default ditandatangani di mailbox server upstream; bila selector dan key
  diisi saat deploy, relay ikut menandatangani via OpenDKIM.

## Clone

Repo ini public, bisa di-clone tanpa login GitHub. Jalankan di server relay (Ubuntu 22.04) sebagai root:

```bash
apt-get install -y git
git clone https://github.com/fahry2708/relay-postfix.git /root/relay-postfix
cd /root/relay-postfix
```

Jalankan script **dari folder repo** (atau dengan path lengkapnya), karena `recipient_blocklist.txt`
dan `relay-autopurge` dibaca dari folder yang sama dengan `deploy_full_relay-update.sh`.
Kalau script disalin sendirian, kedua fitur itu dilewati.

Update ke versi terbaru lalu deploy ulang (aman, script idempotent):

```bash
cd /root/relay-postfix && git pull
sudo bash deploy_full_relay-update.sh
```

Tanpa git: `curl -L https://github.com/fahry2708/relay-postfix/archive/refs/heads/main.tar.gz | tar xz`
(folder hasilnya `relay-postfix-main`).

## Pemakaian

```bash
sudo bash deploy_full_relay-update.sh
# atau tanpa prompt, isi via env:
sudo NONINTERACTIVE=1 RELAY_IPS="192.0.2.10 192.0.2.11" \
  DKIM_SELECTOR="sel1" DKIM_KEY_PATH=/root/sel1.private \
  bash deploy_full_relay-update.sh
```

| Variabel        | Default                                                        |
|-----------------|----------------------------------------------------------------|
| `DOMAIN`        | `serverkencang.com`                                            |
| `RELAY_FQDN`    | `relay.serverkencang.com`                                      |
| `RELAY_IPS`     | **wajib diisi manual**, urutan menentukan `out1`, `out2`, ...  |
| `MYNETWORKS`    | `127.0.0.0/8, [::1]/128, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` |
| `RATE_DELAY`    | `1s`                                                           |
| `ROTATE_CRON`   | `* * * * *`                                                    |
| `DKIM_SELECTOR` | **diisi manual**; kosong = relay tidak menandatangani          |
| `DKIM_DOMAIN`   | sama dengan `DOMAIN`                                           |
| `DKIM_KEY_PATH` | **wajib diisi manual** bila `DKIM_SELECTOR` diisi (private key PEM) |
| `AUTOPURGE_MAX_AGE` | `6` jam; deferred selama ini dibersihkan (lihat Pembersihan otomatis), `0` = nonaktif |
| `AUTOPURGE_BLOCK_DAYS` | `30` hari; masa blokir otomatis sebelum dicabut |

`MYNETWORKS` default hanya berisi jaringan private. Bila mailbox server upstream memakai
IP publik, tambahkan IP-nya (`/32`) saat deploy, kalau tidak relay akan menolak mail darinya.

IP rotasi dan DKIM sengaja tidak punya nilai bawaan di repo. Private key DKIM jangan
pernah di-commit; simpan di server dan berikan path-nya saat script dijalankan.
Bila DKIM diisi, relay menandatangani lewat OpenDKIM (`inet:127.0.0.1:8891`) dan
script mencetak record TXT yang harus ada di DNS.

Script idempotent: `main.cf` dan `master.cf` di-backup (`*.bak-<timestamp>`), blok `outN`
dibuat ulang, sedangkan `sender_access`/`header_checks`/`sender_hold`/`recipient_blocklist` yang sudah ada tidak ditimpa
(`recipient_blocklist` hanya ditambah domain baru dari `recipient_blocklist.txt`).

## Blocklist domain tujuan

Domain tujuan yang mati (NXDOMAIN) atau domain bot (mis. dari signup palsu) ditolak di relay
dengan `554 5.1.2`, jadi tidak masuk antrian, tidak bounce, dan tidak merusak reputasi IP.

- **`recipient_blocklist.txt` (repo)**: daftar bersama, satu domain per baris (`#` = komentar).
  Saat deploy, domain yang **belum ada** ditambahkan ke `/etc/postfix/recipient_blocklist`.
  Isi yang sudah ada di server (termasuk entri khusus per relay) tidak ditimpa atau dihapus,
  sehingga relay baru otomatis dapat daftar ini dan relay lama tinggal deploy ulang.
- **`/etc/postfix/recipient_blocklist` (server)**: map yang dipakai Postfix. Entri khusus satu
  relay cukup ditambah di sini, lalu `postmap /etc/postfix/recipient_blocklist && postfix reload`.

Menambah domain ke daftar bersama:

```bash
dig +short example-mati.tld A; dig example-mati.tld A | grep status   # pastikan NXDOMAIN
echo "example-mati.tld" >> recipient_blocklist.txt                    # commit ke repo
sudo bash deploy_full_relay-update.sh                                 # atau tambah manual di server
```

Mencari kandidat dari bounce hari ini:

```bash
grep "$(date '+%b %e')" /var/log/mail.log | grep status=bounced \
  | grep 'Host or domain name not found' | sed -E 's/.*to=<[^@]*@([^>]*)>.*/\1/' | sort -u
```

Domain yang hidup lagi: hapus dari `recipient_blocklist.txt` **dan** dari
`/etc/postfix/recipient_blocklist` di tiap relay (deploy tidak pernah menghapus entri), lalu `postmap`.
Alamat Gmail/Yahoo yang tidak ada (`550 5.1.1`) jangan diblok per alamat di sini; laporkan ke
pemilik aplikasi pengirim supaya alamat itu ditandai tidak valid.

## Pembersihan otomatis deferred (relay-autopurge)

`relay-autopurge` (dipasang ke `/usr/local/bin`, cron `/etc/cron.d/relay-autopurge` tiap 15 menit) memeriksa
email deferred yang sudah antre lebih dari `AUTOPURGE_MAX_AGE` jam (default `6`). Per penerima:

| Alasan tertunda | Tindakan |
|---|---|
| Domain tidak ada / DNS gagal (`Host or domain name not found`, nullMX) | hapus + **blokir domain** (DNS dicek ulang; bila ternyata hidup, tidak disentuh) |
| Server tujuan tidak bisa dihubungi (timeout, refused, no route) | hapus + **blokir alamat** |
| Kotak masuk penuh (`452 4.2.2`, quota) | hapus saja |
| Reputasi IP relay (`4.7.x`), rate limit, alasan lain | tidak disentuh |

- Email hanya dihapus bila **semua** penerimanya masuk tiga kategori pertama; pengirim tidak menerima bounce.
- Blokir otomatis ditulis ke `recipient_blocklist` di bawah `# auto-purge <tgl> expire=<tgl>` dan **dicabut sendiri
  setelah `AUTOPURGE_BLOCK_DAYS` hari** (default 30). Blokir manual tidak pernah dicabut otomatis.
- Pengaman: Gmail/Yahoo/Outlook dkk. tidak pernah diblokir; bila satu putaran ingin memblokir > 25 domain atau
  > 100 alamat, pemblokiran dibatalkan (tanda DNS/jaringan relay sendiri bermasalah) dan dicatat `PENGAMAN`.
- Log: `/var/log/relay-autopurge.log` (juga di panel, menu Riwayat Aksi). Coba tanpa mengubah apa pun:
  `DRY_RUN=1 relay-autopurge`.
- Ubah: deploy ulang dengan `AUTOPURGE_MAX_AGE=<jam>` / `AUTOPURGE_BLOCK_DAYS=<hari>`; `AUTOPURGE_MAX_AGE=0`
  mematikan. Menggantikan `relay-fullbox-purge.sh` (cron lama dihapus saat deploy).

## Filter spam keluar (Rspamd)

Rspamd dipasang sebagai milter (`inet:127.0.0.1:11332`). Bila rspamd mati, email tetap
lewat (`milter_default_action = accept`).

| Variabel        | Default   | Keterangan |
|-----------------|-----------|------------|
| `RSPAMD_MODE`   | `enforce` | `enforce`: skor ≥ `RSPAMD_REJECT` ditolak. `observe`: skor dan tanda saja, tidak ada yang ditolak. `off`: tanpa rspamd. |
| `RL_MODE`       | ikut `RSPAMD_MODE` | `observe`: kelebihan rate hanya ditandai `RATELIMITED`. `enforce`: kelebihan ditahan (4xx, upstream retry). Bisa `enforce` walau skor masih `observe`. |
| `RL_DEFAULT`    | `300`     | Batas email per jam per pengirim envelope |
| `RL_OVERRIDES`  | **diisi manual** | Batas khusus, mis. `"cs@domain.tld=500 marketing@domain.tld=100"` |
| `RL_EXEMPT`     | **diisi manual** | Pengirim tanpa batas kirim (mis. akun broadcast), pisah spasi. Untuk Telegram, isi juga `ALERT_SENDER_EXCLUDE` di `/etc/relay-alert.conf` |
| `RSPAMD_REJECT` | `10`      | Ambang skor reject pada mode `enforce` (skor email asli di produksi maks. sekitar 7) |

### Aturan kustom (`rspamd/rspamd.local.lua`)

Dipasang ke `/etc/rspamd/rspamd.local.lua` saat deploy (menimpa file di server; ubah di repo).

| Simbol | Skor | Kena bila |
|---|---|---|
| `TEST_MAIL_ONLY` | `+3.0` | Subject persis salah satu dari `test`, `test 123`, `test email`, `test kirim`, `test kirim email`, `testing email`, `tes`, `tes kirim`, `kirim email` **dan** isi kosong atau hanya `test`, tanpa lampiran. Huruf besar/kecil dan spasi diabaikan; subject atau isi lain tidak kena. |

Ubah daftar subject/isi di `TEST_SUBJECTS` / `TEST_BODIES`, lalu deploy ulang atau salin manual dan
`rspamadm configtest && systemctl reload rspamd`. Uji:
`curl -s -H "From: a@b" -H "IP: 10.0.0.5" --data-binary @mail.eml http://127.0.0.1:11333/checkv2 | grep TEST_MAIL_ONLY`.

Default `enforce` (reject skor ≥ 10; di produksi skor email asli maksimal sekitar 7). Untuk relay baru
dengan pola kirim yang belum dikenal, boleh mulai `RSPAMD_MODE=observe` beberapa hari, lihat skor di
web UI, lalu deploy ulang tanpa variabel itu. Kembali ke observasi tanpa deploy: ubah `reject = 10;`
menjadi `reject = null;` di `/etc/rspamd/local.d/actions.conf`, lalu `systemctl reload rspamd`.

- Semua port rspamd (11332/11333/11334) hanya di `127.0.0.1`; script berhenti bila tidak.
- Web UI: `ssh -L 11334:127.0.0.1:11334 root@<relay>` lalu buka `http://127.0.0.1:11334`.
  Password ada di `/root/.rspamd_ui_password` (dibuat acak, hanya root) dan **selalu wajib**,
  juga dari localhost (`secure_ip = []` di `override.d`).
- Rspamd dipasang dari repo resmi `rspamd.com/apt-stable` (produksi: 4.3.1) bila CPU punya SSSE3;
  tanpa SSSE3 jatuh ke paket Ubuntu 2.7. Semua worker `allow_file_and_shm_inputs = false`.
- String uji GTUBE selalu memaksa reject, juga pada mode `observe`.
- Ratelimit tidak menghitung pemindaian manual via `rspamc`; uji lewat HTTP
  `curl -H "From: a@b" -H "IP: x" --data-binary @mail.eml http://127.0.0.1:11333/checkv2`.

## Keamanan

- **Firewall ufw:** port 25/587 hanya terbuka untuk host di `MYNETWORKS` (selain loopback),
  SSH (22) dan HTTP (80, untuk perpanjangan certbot) terbuka. Saat ufw pertama kali
  diaktifkan, ada pengaman yang otomatis mematikannya setelah 5 menit; uji SSH dari terminal
  lain lalu jalankan `systemctl stop ufw-failsafe.timer`. Lewati dengan `SKIP_FIREWALL=1`.
- **Ganti IP upstream:** jalankan ulang script dengan `MYNETWORKS` baru; aturan
  `smtp upstream` di ufw dibuat ulang. Atau manual:
  `ufw allow proto tcp from <IP> to any port 25,587 comment "smtp upstream"` dan
  sesuaikan `postconf -e "mynetworks = ..."`.
- **Jangan pasang proxy (HAProxy dll.) di depan port 25.** Postfix akan melihat semua
  klien sebagai `127.0.0.1` (anggota `mynetworks`) dan relay menjadi open relay. Script
  berhenti bila haproxy aktif.
- **Kirim lewat IPv4 saja** (`inet_protocols = ipv4`): `smtp_bind_address` hanya IPv4,
  sehingga IPv6 lolos dari rotasi dan ditolak Gmail (`550 5.7.25`, tanpa PTR).
- Web UI apa pun (rspamd, Grafana) hanya di-bind ke `127.0.0.1`; akses lewat SSH tunnel
  atau reverse proxy dengan HTTPS + login.

## Akun upstream dibobol

Penyerang yang tahu password akun di server email upstream (mis. Zimbra) mengirim lewat SMTP
AUTH di upstream, lalu emailnya lolos SPF/DKIM/DMARC dan skor rspamd rendah. Relay hanya
melihat IP upstream. Pertahanannya:

- **Catat IP login asal.** `header_checks` mencatat IP dari header
  `Received: ... with ESMTPSA` sebagai `warning: header ... auth-origin <IP>` di `mail.log`.
  Satu akun yang login dari banyak IP berbeda = indikasi password bocor.
- **Alert** (`monitoring/relay-alert.sh`, cron 5 menit): akun login dari > 3 IP dalam 24 jam,
  pengirim > 150 email/jam, kena ratelimit, IP relay masuk blacklist, deferred menumpuk,
  layanan mati. Dikirim ke Telegram bila `/etc/relay-alert.conf` (chmod 600) diisi
  `TELEGRAM_BOT_TOKEN` dan `TELEGRAM_CHAT_ID`; selain itu ke `/var/log/relay-alert.log` dan syslog.
- **Tahan akun** tanpa menghapus email: tambahkan `alamat@domain.tld HOLD alasan` ke
  `/etc/postfix/sender_hold`, lalu `postmap hash:/etc/postfix/sender_hold && postfix reload`.
  Map ini dicek sebelum `permit_mynetworks`. Email tertahan: `postqueue -p | grep '!'`;
  lepas `postsuper -H <id>`, hapus `postsuper -d <id>`. Ganti password di upstream lebih dulu.

## Antrean 1 hari & daftar alamat mati

- Email yang tidak terkirim dalam 1 hari dibuang dari antrean
  (`maximal_queue_lifetime = 1d`, `bounce_queue_lifetime = 1d`); pengirim menerima notifikasi gagal.
- `monitoring/relay-deadlist.sh` (cron harian 05:30, dipasang `install_monitoring.sh`) membaca
  semua `mail.log*` dan menulis daftar penerima mati per pengirim ke `/root/deadlist/`:
  - `deadlist-all.csv`: `sender,recipient,last_date,kategori,dsn,reason`
  - `deadlist-<pengirim>.txt`: alamat saja, satu per baris, untuk dibuang dari list broadcast
- Kategori: `alamat_atau_domain_tidak_ada` (5.1.x, domain tanpa DNS), `mailbox_penuh`,
  `expired_tidak_bisa_dihubungi` (masih gagal setelah 1 hari).
- Tidak dimasukkan: bounce akibat relay sendiri (5.7.25 PTR, 5.7.1 blok IP, SPF/DKIM/DMARC)
  dan penolakan spam/policy, karena alamatnya masih hidup. Alamat yang belakangan berhasil
  terkirim otomatis keluar dari daftar.
- Jalankan manual: `/usr/local/bin/relay-deadlist.sh` (sekitar 1-2 menit).
- Email yang dihapus `relay-autopurge` setelah 6 jam tidak tercatat
  sebagai expired, jadi alamatnya hanya masuk daftar ini bila sebelumnya pernah bounce `mailbox_penuh`.
  Lihat [Pembersihan otomatis](#pembersihan-otomatis-deferred-relay-autopurge); yang dihapus ada di
  `/var/log/relay-autopurge.log`.

## Panel Relay (dashboard + aksi)

Aplikasi web di `panel/` (Python FastAPI + SQLite, tanpa Docker). Setelah dipasang,
`https://<domain>/` = Panel Relay dan Grafana pindah ke `https://<domain>/grafana/`.

```bash
cd /root/relay-postfix && git pull
sudo bash panel/install_panel.sh
# password admin pertama: cat /root/.relay_panel_admin_password
```

| Menu | Isi |
|---|---|
| Ringkasan | Terkirim/ditunda/bounce/ditolak hari ini, grafik 24 jam, antrian, status layanan, per IP keluar (`outN`) + % ditunda ke Gmail/Yahoo/Microsoft + status blacklist, pengirim terbanyak vs batas |
| Tidak Terkirim | Bounce/kedaluwarsa/dihapus per kategori (akun/domain tidak ada, kotak masuk penuh, ditolak spam, ...), filter tanggal/pengirim/domain, **unduh CSV**; admin: **blokir alamat/domain penerima** (terpilih atau semua hasil filter kategori akun/domain tidak ada) supaya relay berhenti mengirim ke alamat mati |
| Antrian | Isi `postqueue` + alasan; admin: kirim ulang, tahan, lepas, hapus, flush |
| Log Email | Cari alamat, queue ID, subject, message-id, IP login; detail per email (riwayat kirim, skor + simbol rspamd, baris `mail.log` asli) |
| Pengirim & Blokir | Akun di `sender_hold` (HOLD/REJECT, admin bisa tambah/hapus), volume per pengirim vs ratelimit, **atur batas kirim** (bawaan, per alamat, tanpa batas; ditulis ke `ratelimit.conf`/`settings.conf` lalu `rspamadm configtest` + reload), akun login dari banyak IP, kena ratelimit, **fail2ban: cari IP, blokir manual, buka blokir** (IP privat/mynetworks tidak bisa diblokir) |
| Blocklist Domain | Isi `recipient_blocklist` (domain `5.1.2` dan alamat `5.1.1`), kandidat dari bounce 7 hari + cek DNS, tambah/hapus |
| Rspamd | **Uji skor email** (tulis cepat atau unggah `.eml`, tanpa kirim dan tanpa memakai kuota ratelimit), sebaran skor, simbol teratas, email ditolak, skor tertinggi, `TEST_MAIL_ONLY`, tombol ke Rspamd UI |
| Riwayat | Semua aksi di panel (siapa, kapan, hasil), log hapus otomatis, alert lokal |
| Pengguna | Admin: tambah user `admin`/`viewer`, reset password, nonaktifkan. Semua: ganti password sendiri |

**Tema:** tombol Otomatis/Terang/Gelap di pojok kanan atas (disimpan per browser).

**Satu login (SSO) untuk Grafana dan Rspamd UI:** `/grafana/` dan `/rspamd/` dilindungi nginx `auth_request`
ke panel (`/auth/sso`). Tanpa login panel diarahkan ke `/login?next=...`; setelah login langsung masuk.

| Peran panel | Grafana (`[auth.proxy]`) | Rspamd UI |
|---|---|---|
| admin | Admin | `enable_password` (bisa ubah setelan) |
| viewer | Viewer | `password` (lihat saja) |

Password rspamd disisipkan nginx dari `/etc/nginx/conf.d/relay-panel-sso.conf` (root 600, dibuat
`monitoring/nginx-site.sh` dari `/root/.rspamd_ui_password` dan `/root/.rspamd_ui_enable_password`),
tidak pernah dikirim ke browser. Header `X-WEBAUTH-*` dari klien selalu ditimpa nginx. Matikan SSO:
`PANEL_SSO=0 PUBLIC_DOMAIN=... bash monitoring/nginx-site.sh` (Grafana/rspamd kembali pakai login sendiri).
Catatan: Grafana di `127.0.0.1:3000` mempercayai header `X-WEBAUTH-USER` dari proses lokal; jangan beri akses shell ke pihak lain.

**Peran:** `admin` = semua aksi; `viewer` = hanya melihat dan unduh CSV (cocok untuk tim aplikasi).
Dari shell: `relay-panel-user add NAMA viewer`, `relay-panel-user passwd NAMA`, `relay-panel-user list`.

Batas kirim yang diatur dari panel ikut terbaca saat `deploy_full_relay-update.sh` dijalankan ulang
(jadi nilai bawaan `RL_DEFAULT`, `RL_OVERRIDES`, `RL_EXEMPT`), kecuali env-nya diisi eksplisit.

**Cara kerja**
- `relay-panel-ingest` membaca `mail.log` + `rspamd.log` (termasuk file rotasi saat pertama jalan) ke
  `/var/lib/relay-panel/panel.db`, disimpan `RELAY_PANEL_RETENTION_DAYS` hari (default 30, `/etc/relay-panel/env`).
- Subject dicatat di `mail.log` lewat `header_checks` (`/^Subject:/ WARN`) supaya bisa dicari.
- Web berjalan sebagai user `relaypanel` di `127.0.0.1:8088`. Aksi root hanya lewat
  `/usr/local/sbin/relay-panel-action` (sudoers khusus file itu), dengan validasi queue ID, alamat, dan domain.
  Perubahan map di-backup ke `<map>.bak-panel`, lalu `postmap` + `postfix reload`.
- Keamanan: password scrypt, sesi 12 jam (cookie HttpOnly/Secure/SameSite=Strict), token CSRF di semua
  form, batas 8 login gagal per IP per 15 menit (plus `limit_req` nginx), CSP ketat tanpa skrip eksternal.
- Blok akun upstream memakai `sender_hold` (dicek **sebelum** `permit_mynetworks`); `sender_access` dicek
  sesudahnya sehingga tidak berlaku untuk email dari Zimbra/aplikasi di `mynetworks`.
- Tanpa domain publik: `SKIP_NGINX=1`, buka lewat `ssh -L 8088:127.0.0.1:8088 root@<relay>`.
- Log layanan: `journalctl -u relay-panel -u relay-panel-ingest`. Uji kode: `python3 -m pytest panel/tests`.

## Monitoring (Grafana)

```bash
sudo bash monitoring/install_monitoring.sh
```

Memasang Prometheus, Grafana, mtail, node_exporter, dan unbound. **Semua hanya listen di
`127.0.0.1`**; script berhenti bila ada port monitoring yang terbuka ke luar.

Buka dashboard:

- **Publik lewat domain** (opsional): `sudo PUBLIC_DOMAIN=relay.domain.tld bash monitoring/install_monitoring.sh`
  lalu buka `https://relay.domain.tld` (atau `https://relay.domain.tld/grafana/` bila Panel Relay terpasang;
  konfigurasi nginx dibuat `monitoring/nginx-site.sh`). Butuh sertifikat Let's Encrypt untuk domain itu.
  nginx hanya meneruskan Grafana (HTTPS wajib, HTTP dialihkan), login dibatasi 10/menit per IP,
  cookie hanya HTTPS. Prometheus, mtail, dan rspamd tetap hanya `127.0.0.1`.
- **Tanpa domain**: lewat SSH tunnel
  ```bash
  ssh -L 3000:127.0.0.1:3000 root@<relay>
  # lalu buka http://127.0.0.1:3000
  ```

User `admin`, password: `cat /root/.grafana_admin_password`. Dashboard: **Relay > Relay Postfix**.

| Komponen | Port | Isi |
|---|---|---|
| mtail (`monitoring/*.mtail`) | 3903 | sent/deferred/bounced per `outN` dan per penyedia (Gmail/Yahoo/Microsoft), email baru per pengirim, skor rspamd, `RATELIMITED`, reject |
| `relay-metrics.sh` (cron tiap menit) | textfile | antrian Postfix, peta `outN` -> IP (dari `master.cf`), DNSBL tiap 15 menit (Spamhaus, Barracuda, SpamCop, PSBL) |
| node_exporter | 9100 | CPU, RAM, disk |
| Prometheus | 9090 | retensi 30 hari (`RETENTION`) |
| Grafana | 3000 | dashboard `monitoring/grafana-relay-dashboard.json` (provisioned) |
| unbound | 53 | resolver lokal untuk rspamd dan DNSBL; Spamhaus menolak resolver publik |

Catatan:
- Log Postfix tidak boleh tercatat dua kali (mtail dan fail2ban menghitung per baris). Script
  memindahkan aturan rsyslog kustom yang menulis `mail.log` + `stop` ke urutan `10-`.
- Jangan uji login Grafana dengan password salah berulang kali: Grafana mengunci akun sekitar 5 menit.

Perintah cepat:

```bash
tail -f /var/log/mail.log
postqueue -p
grep -oE 'postfix/out[0-9]+' /var/log/mail.log | sort | uniq -c   # distribusi per IP
```
