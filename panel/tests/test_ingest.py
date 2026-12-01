"""Uji backfill: terhenti di tengah lalu dilanjutkan tidak boleh menggandakan data."""
import gzip
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from relay_panel import db, ingest, parser  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(__file__), "sample_mail.log")


def _setup(tmp):
    lines = open(SAMPLE).read()
    with gzip.open(os.path.join(tmp, "mail.log.2.gz"), "wt") as fh:
        fh.write(lines)
    shutil.copy(SAMPLE, os.path.join(tmp, "mail.log.1"))
    shutil.copy(SAMPLE, os.path.join(tmp, "mail.log"))


def _run(tmp, stop_after=None):
    c = db.connect(os.path.join(tmp, "t.db"))
    db.init(c)
    store = ingest.Store(c)
    seen = [0]

    def h(line):
        ev = parser.parse_mail_line(line)
        if ev:
            store.apply(ev)
        seen[0] += 1
        if stop_after and seen[0] >= stop_after:
            ingest.STOP = True
    f = ingest.Follower(c, "mail", os.path.join(tmp, "mail.log"), h, store.cache.clear)
    f.start()
    c.commit()
    ingest.STOP = False
    return c


def test_interrupted_backfill_resumes_without_duplicates():
    tmp = tempfile.mkdtemp()
    _setup(tmp)
    n_lines = len(open(SAMPLE).read().splitlines())
    # terhenti di tengah file kedua (mail.log.1)
    c = _run(tmp, stop_after=n_lines + 5)
    assert db.get_state(c, "mail") is None
    assert c.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == 5   # hanya file pertama (4 kirim + 1 expired)
    c = _run(tmp)
    assert c.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == 15  # 3 file x 5
    assert db.get_state(c, "mail") is not None
    c = _run(tmp)                                                         # restart normal: tidak bertambah
    assert c.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0] == 15
