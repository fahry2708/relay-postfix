"""Uji parser dengan contoh baris log asli (alamat dianonimkan). Jalankan: python3 -m pytest panel/tests"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from relay_panel import parser  # noqa: E402

NOW = 1796140800  # 2026-12-01


def p(line):
    return parser.parse_mail_line(line, NOW)


def test_client():
    ev = p("Dec  2 00:40:16 relay postfix/smtpd[1683536]: 9B3D440723: client=email.example.com[10.0.0.25]")
    assert ev["type"] == "client" and ev["qid"] == "9B3D440723" and ev["client_ip"] == "10.0.0.25"


def test_delivery_sent():
    ev = p("Dec  2 00:40:18 relay postfix/out13/smtp[1683541]: 9B3D440723: to=<a@gmail.com>, "
           "relay=gmail-smtp-in.l.google.com[74.125.200.27]:25, delay=2.1, delays=0.26/0/1.1/0.8, "
           "dsn=2.0.0, status=sent (250 2.0.0 OK  1796146818 - gsmtp)")
    assert ev["type"] == "delivery" and ev["transport"] == "out13" and ev["status"] == "sent"
    assert ev["rdomain"] == "gmail.com" and ev["dsn"] == "2.0.0"


def test_delivery_bounced_category():
    ev = p("Dec  2 00:05:19 relay postfix/out4/smtp[1610040]: EB8D5426A6: to=<x@gmail.com>, "
           "relay=gmail-smtp-in.l.google.com[74.125.200.27]:25, delay=2.7, delays=1.2/0.03/1.3/0.22, "
           "dsn=5.1.1, status=bounced (host gmail-smtp-in.l.google.com[74.125.200.27] said: 550-5.1.1 "
           "The email account that you tried to reach does not exist.)")
    assert ev["status"] == "bounced"
    assert parser.classify(ev["status"], ev["dsn"], ev["reason"]) == "akun_tidak_ada"


def test_categories():
    c = parser.classify
    assert c("bounced", "5.4.4", "Host or domain name not found. Name service error") == "domain_tidak_ada"
    assert c("deferred", "4.2.2", "452-4.2.2 The recipient's inbox is out of storage space") == "inbox_penuh"
    assert c("bounced", "5.2.1", "550-5.2.1 The email account that you tried to reach is inactive") == "akun_nonaktif"
    assert c("deferred", "4.4.1", "connect to x.com[1.2.3.4]:25: Connection timed out") == "tidak_bisa_dihubungi"
    assert c("bounced", "5.7.1", "550 5.7.1 message rejected as spam") == "ditolak_kebijakan"
    assert c("deleted", "4.2.2", "x") == "dihapus_admin"
    assert c("sent", "2.0.0", "ok") is None


def test_noqueue_blocklist():
    ev = p("Dec  1 20:20:09 relay postfix/smtpd[1592602]: NOQUEUE: reject: RCPT from email.example.com"
           "[10.0.0.25]: 554 5.1.2 <u@bot.example.net>: Recipient address rejected: Recipient domain blocked "
           "(dead/bot domain); from=<admin@app.example.com> to=<u@bot.example.net> proto=ESMTP helo=<email.example.com>")
    assert ev["type"] == "reject" and ev["kind"] == "blocklist" and ev["code"] == "5.1.2"
    assert ev["sender"] == "admin@app.example.com" and ev["rcpt"] == "u@bot.example.net" and ev["qid"] is None


def test_noqueue_rbl():
    ev = p("Nov 20 10:00:00 relay postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[1.2.3.4]: 554 5.7.1 "
           "Service unavailable; Client host [1.2.3.4] blocked using zen.spamhaus.org; from=<a@b.c> "
           "to=<d@e.f> proto=ESMTP helo=<x>")
    assert ev["kind"] == "rbl" and ev["client_ip"] == "1.2.3.4"


def test_milter_reject_spam_and_ratelimit():
    ev = p("Nov 20 10:00:00 relay postfix/cleanup[1]: 4D5C940012: milter-reject: END-OF-MESSAGE from "
           "email.example.com[10.0.0.25]: 5.7.1 Spam message rejected; from=<a@app.example.com> to=<b@gmail.com> "
           "proto=ESMTP helo=<email.example.com>")
    assert ev["type"] == "reject" and ev["kind"] == "rspamd" and ev["qid"] == "4D5C940012"
    ev = p("Nov 20 10:00:00 relay postfix/cleanup[1]: 4D5C940013: milter-reject: END-OF-MESSAGE from "
           "email.example.com[10.0.0.25]: 4.7.1 Ratelimit exceeded; from=<a@app.example.com> to=<b@gmail.com> "
           "proto=ESMTP helo=<email.example.com>")
    assert ev["kind"] == "ratelimit"


def test_hold():
    ev = p("Nov 20 10:00:00 relay postfix/smtpd[1]: 4D5C940014: hold: RCPT from email.example.com"
           "[10.0.0.25]: <a@app.example.com>: Sender address triggers HOLD action; from=<a@app.example.com> "
           "to=<b@gmail.com> proto=ESMTP helo=<email.example.com>")
    assert ev["kind"] == "hold" and ev["sender"] == "a@app.example.com"


def test_header_reject():
    ev = p("Nov 20 10:00:00 relay postfix/cleanup[1]: 4D5C940015: reject: header From: x <fgarita@spam.example.net> "
           "from email.example.com[10.0.0.25]; from=<fgarita@spam.example.net> to=<b@gmail.com> proto=ESMTP "
           "helo=<email.example.com>: 5.7.1 sender blocked")
    assert ev["kind"] == "header_check" and "sender blocked" in ev["reason"]


def test_subject_and_auth():
    ev = p("Dec  2 00:40:16 relay postfix/cleanup[1]: 9B3D440723: warning: header Subject: Tagihan from bulan ini "
           "from email.example.com[10.0.0.25]; from=<a@b.c> to=<d@e.f> proto=ESMTP helo=<email.example.com>")
    assert ev["type"] == "subject" and ev["subject"] == "Tagihan from bulan ini"
    ev = p("Dec  2 00:40:16 relay postfix/cleanup[1]: 9B3D440723: warning: header Received: from [127.0.0.1] "
           "(x [203.0.113.23])??by email.example.com (Postfix) with ESMTPSA id 9F; Wed from "
           "email.example.com[10.0.0.25]; from=<registrar@example.org> to=<n@gmail.com> proto=ESMTP "
           "helo=<email.example.com>: auth-origin 203.0.113.23")
    assert ev["type"] == "auth" and ev["auth_ip"] == "203.0.113.23" and ev["sender"] == "registrar@example.org"


def test_expired_removed_qfrom():
    assert p("Nov 29 00:42:11 relay postfix/qmgr[1]: 9448642502: from=<r@d.com>, status=expired, "
             "returned to sender")["type"] == "expired"
    ev = p("Dec  2 00:40:16 relay postfix/qmgr[1]: 9B3D440723: from=<R@D.com>, size=10871, nrcpt=1 (queue active)")
    assert ev["type"] == "qfrom" and ev["sender"] == "r@d.com" and ev["nrcpt"] == 1
    ev = p("Dec  1 13:02:00 relay postfix/postsuper[1]: 9B3D440723: removed")
    assert ev["type"] == "removed" and ev["by_admin"] is True
    ev = p("Dec  1 13:02:00 relay postfix/qmgr[1]: 9B3D440723: removed")
    assert ev["by_admin"] is False


def test_year_rollover():
    # Log bulan Desember dibaca pada Januari -> tahun sebelumnya.
    jan = 1798761600  # 2027-01-01
    ev = parser.parse_mail_line("Dec 31 23:00:00 relay postfix/qmgr[1]: 9B3D440723: removed", jan)
    from datetime import datetime
    assert datetime.fromtimestamp(ev["ts"]).year == 2026


def test_not_postfix_and_warning():
    assert p("Dec  2 00:40:16 relay kernel: something") is None
    assert p("Dec  2 00:40:16 relay postfix/smtpd[1]: warning: hostname x does not resolve") is None


def test_rspamd():
    line = ("2026-12-02 00:15:14 #1616876(rspamd_proxy) <bd26d5>; proxy; rspamd_task_write_log: id: <m@x>, "
            "qid: <BB45740723>, ip: 10.0.0.25, from: <User@x.com>, (default: F (no action): "
            "[-0.09/15.00] [MIME_GOOD(-0.10){multipart/alternative;text/plain;},TEST_MAIL_ONLY(3.00){}]), "
            "len: 31260, time: 905.699ms, dns req: 12, digest: <5c>, rcpts: <a@gmail.com,b@gmail.com>, mime_rcpts: <a>")
    ev = parser.parse_rspamd_line(line)
    assert ev["qid"] == "BB45740723" and ev["action"] == "no action" and ev["score"] == -0.09
    assert "TEST_MAIL_ONLY(3.00)" in ev["symbols"] and ev["sender"] == "user@x.com"


def test_rspamd_observe_mode_nan_threshold():
    line = ("2026-12-01 00:02:56 #975783(rspamd_proxy) <ba53b5>; proxy; rspamd_task_write_log: id: <a@b>, "
            "qid: <DAAFD40038>, ip: 10.0.0.25, from: <info@x.com>, (default: F (no action): [-0.06/nan] "
            "[MIME_GOOD(-0.10){multipart/alternative;}]), len: 100, time: 1ms, rcpts: <a@yahoo.com>")
    ev = parser.parse_rspamd_line(line)
    assert ev["qid"] == "DAAFD40038" and ev["required"] is None and ev["score"] == -0.06
