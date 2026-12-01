#!/bin/bash
# relay-fullbox-purge.sh
# Hapus email deferred yang SEMUA penerimanya gagal karena kotak masuk penuh
# (mis. Gmail 452 4.2.2 "out of storage space") dan sudah antre >= MAX_AGE_HOURS.
# Kotak masuk penuh jarang pulih cepat; tanpa ini email dicoba ulang sampai
# maximal_queue_lifetime lalu bounce. Dijalankan cron (/etc/cron.d/relay-fullbox-purge).
#
# Env: MAX_AGE_HOURS (default 6), DRY_RUN=1 (hanya tampilkan), LOG (default /var/log/relay-fullbox-purge.log)
set -euo pipefail
MAX_AGE_HOURS="${MAX_AGE_HOURS:-6}"
LOG="${LOG:-/var/log/relay-fullbox-purge.log}"

ids=$(postqueue -j | MAX_AGE_HOURS="$MAX_AGE_HOURS" python3 -c '
import sys, json, os, re, time
pat = re.compile(r"4\.2\.2|out of storage|mailbox (is )?full|over ?quota|quota exceeded", re.I)
max_age = float(os.environ["MAX_AGE_HOURS"]) * 3600
now = time.time()
for line in sys.stdin:
    j = json.loads(line)
    if j.get("queue_name") != "deferred":
        continue
    rcpts = j.get("recipients", [])
    if not rcpts or now - j["arrival_time"] < max_age:
        continue
    if all(pat.search(r.get("delay_reason", "")) for r in rcpts):
        print(j["queue_id"], j.get("sender", ""), ",".join(r["address"] for r in rcpts))
')

[ -z "$ids" ] && exit 0
while read -r qid sender rcpts; do
  if [ "${DRY_RUN:-0}" = "1" ]; then
    echo "DRY_RUN $qid from=<$sender> to=<$rcpts>"
  elif postsuper -d "$qid" deferred 2>/dev/null; then
    echo "$(date '+%F %T') deleted $qid from=<$sender> to=<$rcpts> (mailbox full >= ${MAX_AGE_HOURS}h)" >> "$LOG"
  fi
done <<< "$ids"
