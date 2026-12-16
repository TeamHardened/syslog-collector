#!/usr/bin/python3 -I
# Managed by Ansible — do not edit manually.
# Role: logging | File: host-alert-mail.py
# Deployed to: /usr/local/sbin/host-alert-mail (and used unchanged by the
# collector example, samples/syslog-collector/)
#
# §doc logging.alert-mailer — The alert mailer
# Emails the alerts syslog-ng collects in /var/log/host-alerts.log .
#
# Alert scripts raise alerts with host-alert (base role), which logs each
# one on facility local3 as a header, the report's lines and a trailer, all
# carrying the alert's id:
#
#   ALERT id=<id> to=<to> [mailed=yes] summary=<n> [saved=yes] subject="<subject>"
#   id=<id> | <report line>
#   ALERT-END id=<id> lines=<n>
#
# syslog-ng writes every such line to the alert log (on a host:
# conf.d/80-host-alerts.conf; on the collector: one file per day), one per
# line:
#
#   <ISO date> <host> <program>[<severity>]: <message>
#
# This program follows that log, puts each alert back together and emails
# its SUMMARY: the first <n> report lines and where the full report is
# (host-alert explains why the report itself is never emailed). An alert is
# sent when its trailer arrives, or after WAIT seconds without it (marked
# incomplete), so a lost line cannot hold an alert back for ever. An alert
# marked mailed=yes was already emailed by host-alert itself (--direct) and
# is not sent again.
#
# Sending: on a host, through sendmail (Postfix, mail_relay role). On the
# collector, which has no Postfix, straight to the SMTP provider (--smtp),
# over TLS with the provider's certificate verified, as Postfix does.
# An alert that cannot be sent is tried again every RETRY seconds until it
# goes through.
#
# Nothing is lost when this program stops: it records how far it has read
# (--state), never past the first line of an alert it has not sent yet, and
# continues from there. An alert that was being collected at that moment
# may be sent twice; none is skipped.
#
# Recipients: "security" and "ops" are looked up in --conf (on a host,
# /etc/host-alert.conf). Explicit addresses (project admins) must match
# ALERT_TO_ALLOWED when --conf sets it: the collector sets it, so a
# compromised host cannot use the collector to mail anyone it likes.
#
# --max-per-hour caps the email: a script that goes wrong, or an intruder
# trying to bury one alert under thousands, could otherwise flood the
# inboxes (and the provider's sending limit, which would then block the
# alerts that matter). Alerts over the cap are not mailed but stay in the
# log (and on the remote collector); one summary email lists them.

import argparse
import os
import re
import select
import shlex
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import datetime
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

SENDMAIL = "/usr/sbin/sendmail"
WAIT = 120          # seconds an alert waits for its remaining lines
RETRY = 60          # seconds between attempts at an alert that was not sent
POLL = 2            # seconds between checks of the log file
REPORT_DIR = "/var/lib/host-alert/reports"
SUMMARY_MAX = 10    # summary lines when the header did not say (lost header)

LINE = re.compile(r"^(\S+) (\S+) ([A-Za-z0-9._-]+)\[([a-z]+)\]: (.*)$")
HEADER = re.compile(r'^ALERT id=(\S+) to=(\S+)( mailed=yes)?(?: summary=(\d+))?'
                    r'( saved=yes)? subject="(.*)"$')
BODY = re.compile(r"^id=(\S+) \|(?: (.*))?$")
TRAILER = re.compile(r"^ALERT-END id=(\S+) lines=(\d+)$")
ADDRESS = re.compile(r"^[A-Za-z0-9._%+-]+(@[A-Za-z0-9.-]+)?$")

# Set from the command line in main().
ARGS = None



def shown_time(iso):
    """An alert's time as every alert shows one: 2026-11-05 00:39:40 MST, in
    this server's zone (on the collector, its own: one zone for all the
    hosts it mails for). The log's ISO time otherwise, unchanged."""
    try:
        when = datetime.datetime.fromisoformat(iso)
    except ValueError:
        return iso
    return when.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

def say(text):
    """Report to the journal (stderr of a systemd service or container)."""
    print(text, file=sys.stderr, flush=True)


def read_conf():
    """KEY=value lines, values in shell quoting (as host-alert.conf)."""
    conf = {}
    try:
        with open(ARGS.conf, encoding="utf-8") as f:
            for raw in f:
                raw = raw.strip()
                if not raw or raw.startswith("#") or "=" not in raw:
                    continue
                key, value = raw.split("=", 1)
                words = shlex.split(value)
                conf[key] = words[0] if words else ""
    except (OSError, ValueError) as e:
        say(f"cannot read {ARGS.conf}: {e}")
    return conf


def split_addresses(text):
    return [a.strip() for a in text.split(",") if a.strip()]


class Mailer:
    def __init__(self, max_per_hour):
        self.max_per_hour = max_per_hour
        self.sent = []          # send times within the last hour
        self.held = []          # subjects of alerts over the cap

    def recipients(self, conf, to):
        security = split_addresses(conf.get("ALERT_TO_SECURITY", "")) or ["root"]
        if to == "security":
            return security
        if to == "ops":
            return split_addresses(conf.get("ALERT_TO_OPS", "")) or security
        wanted = split_addresses(to)
        allowed = split_addresses(conf.get("ALERT_TO_ALLOWED", ""))
        good = []
        for addr in wanted:
            ok = ADDRESS.match(addr) and (
                not allowed
                or addr in allowed
                or any(a.startswith("@") and addr.endswith(a) for a in allowed))
            if ok:
                good.append(addr)
            else:
                say(f"refusing recipient {addr!r} (malformed or not in ALERT_TO_ALLOWED)")
        return good or security

    def send(self, to, subject, body, alert_id=None, capped=True):
        """Mail one alert. False only if sending failed and a retry may help."""
        now = time.time()
        self.sent = [t for t in self.sent if now - t < 3600]
        if capped and len(self.sent) >= self.max_per_hour:
            self.held.append(subject)
            return True
        conf = read_conf()
        prefix = conf.get("ALERT_SUBJECT_PREFIX", "")
        rcpts = self.recipients(conf, to)
        msg = EmailMessage()
        try:
            # EmailMessage refuses a newline in a header, so nothing in a
            # subject read from the log can add a header.
            msg["From"] = conf.get("ALERT_FROM") or "root"
            msg["To"] = ", ".join(rcpts)
            msg["Subject"] = (prefix + " " if prefix else "") + subject
            msg["Date"] = formatdate(localtime=True)
            msg["Message-ID"] = make_msgid(domain=socket.getfqdn())
            msg["Auto-Submitted"] = "auto-generated"
            if alert_id:
                msg["X-Host-Alert-Id"] = alert_id
            msg.set_content(body)
        except ValueError as e:
            say(f"refusing alert {alert_id or subject!r}: {e}")
            return True
        try:
            if ARGS.smtp:
                self._smtp(msg, conf)
            elif os.access(SENDMAIL, os.X_OK):
                self._sendmail(msg)
            else:
                # No mail relay on this host (mail_relay_enabled: false).
                say(f"no {SENDMAIL}; alert {alert_id or subject!r} is in the log only")
                return True
            self.sent.append(now)
            return True
        except (OSError, subprocess.SubprocessError, smtplib.SMTPException) as e:
            say(f"could not send alert {alert_id or subject!r}, "
                f"trying again in {RETRY}s: {e}")
            return False

    @staticmethod
    def _sendmail(msg):
        # In its own process group: Postfix's sendmail hands the message to
        # its postdrop helper, which keeps retrying while the queue cannot be
        # written. A timeout that ended only sendmail would leave postdrop
        # behind, one more for every retry of the alert; this ends both.
        proc = subprocess.Popen([SENDMAIL, "-t", "-i"], stdin=subprocess.PIPE,
                                start_new_session=True)
        try:
            proc.communicate(msg.as_bytes(), timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, SENDMAIL)

    def _smtp(self, msg, conf):
        host, _, port = ARGS.smtp.rpartition(":")
        # Certificate chain AND host name are checked (Python's default
        # context): without that, anyone able to redirect the connection
        # could collect the SMTP password. --smtp-cafile adds a private CA.
        context = ssl.create_default_context(cafile=ARGS.smtp_cafile)
        if ARGS.smtp_tls == "ssl":
            server = smtplib.SMTP_SSL(host, int(port), context=context, timeout=60)
        else:
            server = smtplib.SMTP(host, int(port), timeout=60)
            server.starttls(context=context)
        with server:
            if ARGS.smtp_user:
                with open(ARGS.smtp_password_file, encoding="utf-8") as f:
                    password = f.read().strip()
                server.login(ARGS.smtp_user, password)
            server.send_message(msg)

    def release_held(self):
        """Once the hour has room again, list what was held back."""
        if not self.held:
            return
        now = time.time()
        self.sent = [t for t in self.sent if now - t < 3600]
        if len(self.sent) >= self.max_per_hour:
            return
        held, self.held = self.held, []
        body = (f"{len(held)} alert(s) were not emailed because more than "
                f"{self.max_per_hour} were raised within an hour. They are in "
                f"the alert log ({ARGS.log_pattern}) and on the remote "
                "collector, if one is configured. Subjects:\n\n"
                + "\n".join(f"- {s}" for s in held[:100])
                + (f"\n- ... and {len(held) - 100} more" if len(held) > 100 else "")
                + "\n")
        if not self.send("security", f"{len(held)} alert(s) held back: too many alerts",
                         body, capped=False):
            self.held = held + self.held


class Collector:
    """Puts alerts back together from their lines."""

    def __init__(self, mailer):
        self.mailer = mailer
        self.pending = {}       # (host, id) -> alert being collected
        self.unsent = {}        # (host, id) -> alert that could not be sent

    def add(self, offset, line):
        m = LINE.match(line)
        if not m:
            return
        date, host, program, severity, message = m.groups()
        now = time.monotonic()
        if h := HEADER.match(message):
            key = (host, h.group(1))
            self.pending[key] = {
                "start": offset, "seen": now, "to": h.group(2),
                "mailed": bool(h.group(3)),
                "summary": int(h.group(4)) if h.group(4) else None,
                "saved": bool(h.group(5)),
                "subject": h.group(6), "program": program,
                "severity": severity, "date": date, "lines": [],
            }
        elif b := BODY.match(message):
            alert = self._alert((host, b.group(1)), offset, now, program, severity, date)
            alert["lines"].append(b.group(2) or "")
            alert["seen"] = now
        elif t := TRAILER.match(message):
            key = (host, t.group(1))
            alert = self._alert(key, offset, now, program, severity, date)
            self._finish(key, alert, int(t.group(2)))

    def _alert(self, key, offset, now, program, severity, date):
        # A line whose header was lost (or rotated away) still starts an
        # alert: better a report without its subject than no report.
        return self.pending.setdefault(key, {
            "start": offset, "seen": now, "to": "security", "mailed": False,
            "summary": None, "saved": False,
            "subject": f"alert from {program} (header line missing)",
            "program": program, "severity": severity, "date": date,
            "lines": [],
        })

    def _finish(self, key, alert, expected=None):
        del self.pending[key]
        if alert["mailed"]:
            return
        host, alert_id = key
        lines = alert["lines"]
        count = alert["summary"]
        if count is None:
            # Header lost: the first paragraph, as host-alert would choose.
            count = next((i for i, l in enumerate(lines) if not l.strip()), len(lines))
            count = min(count, SUMMARY_MAX)
        summary = lines[:count]
        total = expected if expected is not None else len(lines)
        body = "\n".join(summary) + "\n\n" if summary else ""
        if total > len(summary):
            body += (f"The full report ({total} lines) is not emailed. "
                     f"Read it on {host}:\n")
            if alert["saved"]:
                body += f"  sudo less {REPORT_DIR}/{alert_id}.txt\n"
            body += f'  sudo grep -F "id={alert_id}" /var/log/host-alerts.log\n'
        if expected is None:
            body += ("\n[Incomplete: the end of this alert did not reach the "
                     f"log within {WAIT}s.]\n")
        body += (f"\n-- \nAlert {alert_id} from {host} ({alert['program']}, "
                 f"{alert['severity']}), {shown_time(alert['date'])}.\n"
                 "Recorded in syslog (facility local3) and the alert log.\n")
        alert["body"] = body
        self._send(key, alert)

    def _send(self, key, alert):
        if self.mailer.send(alert["to"], alert["subject"], alert["body"], key[1]):
            self.unsent.pop(key, None)
        else:
            alert["retry"] = time.monotonic() + RETRY
            self.unsent[key] = alert

    def expire(self):
        now = time.monotonic()
        for key, alert in list(self.pending.items()):
            if now - alert["seen"] > WAIT:
                self._finish(key, alert)
        for key, alert in list(self.unsent.items()):
            if now >= alert["retry"]:
                self._send(key, alert)

    def restart_from_zero(self):
        """The log moved on to a new file: a restart can only re-read it."""
        for alert in list(self.pending.values()) + list(self.unsent.values()):
            alert["start"] = 0

    def safe_offset(self, offset):
        """Where to resume after a restart: no pending alert is skipped."""
        starts = [a["start"] for a in
                  list(self.pending.values()) + list(self.unsent.values())]
        return min(starts + [offset])


def current_path():
    """The log to follow now: --log-pattern may name today's file."""
    return time.strftime(ARGS.log_pattern)


def load_state():
    """(path, inode, offset) of the last saved position, or Nones."""
    try:
        with open(ARGS.state, encoding="utf-8") as f:
            fields = f.read().split()
        if len(fields) == 2:            # older format: no path
            return current_path(), int(fields[0]), int(fields[1])
        return fields[2], int(fields[0]), int(fields[1])
    except (OSError, ValueError, IndexError):
        return None, None, 0


def save_state(path, inode, offset):
    tmp = ARGS.state + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(f"{inode} {offset} {path}\n")
    os.replace(tmp, ARGS.state)


def open_log(path, inode=None, offset=0):
    """Open a log; resume at offset if it is still the same file."""
    while True:
        try:
            f = open(path, "rb")
            break
        except FileNotFoundError:
            time.sleep(POLL)
            path = current_path()
    st = os.fstat(f.fileno())
    if inode == st.st_ino and offset <= st.st_size:
        f.seek(offset)
    return f, path


def main():
    global ARGS
    parser = argparse.ArgumentParser(description="Email the alerts syslog-ng collects")
    parser.add_argument("--log-pattern", default="/var/log/host-alerts.log",
                        help="alert log; may contain strftime fields (one file per day)")
    parser.add_argument("--state", default="/var/lib/host-alert-mail/position")
    parser.add_argument("--conf", default="/etc/host-alert.conf")
    parser.add_argument("--max-per-hour", type=int, default=30)
    parser.add_argument("--smtp", metavar="HOST:PORT",
                        help="send straight to this SMTP server instead of sendmail")
    parser.add_argument("--smtp-tls", choices=["starttls", "ssl"], default="starttls")
    parser.add_argument("--smtp-user")
    parser.add_argument("--smtp-password-file")
    parser.add_argument("--smtp-cafile", help="extra CA for a relay with a private CA")
    ARGS = parser.parse_args()
    if ARGS.smtp and ARGS.smtp_user and not ARGS.smtp_password_file:
        parser.error("--smtp-user needs --smtp-password-file")

    mailer = Mailer(max(1, ARGS.max_per_hour))
    collector = Collector(mailer)
    saved_path, inode, offset = load_state()
    # Resume in the saved file if it is still there (yesterday's, say);
    # otherwise start today's from the beginning.
    if saved_path and os.path.exists(saved_path):
        f, path = open_log(saved_path, inode, offset)
    else:
        f, path = open_log(current_path())
    buf = b""
    saved = (path, inode, offset)
    say(f"following {path} (at most {mailer.max_per_hour} alert email(s) an hour, "
        f"sending {'to ' + ARGS.smtp if ARGS.smtp else 'through sendmail'})")

    while True:
        chunk = f.read(65536)
        if chunk:
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                start = f.tell() - len(buf) - len(raw) - 1
                collector.add(start, raw.decode("utf-8", "replace"))
        else:
            # At the end of the file: a new day's file, or a rotation?
            want = current_path()
            try:
                moved = (want != path and os.path.exists(want)) or (
                    want == path and os.stat(want).st_ino != os.fstat(f.fileno()).st_ino)
            except FileNotFoundError:
                moved = False
            if moved:
                f.close()
                f, path = open_log(want)
                buf = b""
                collector.restart_from_zero()
                continue
            collector.expire()
            mailer.release_held()
        # Saved before any pause: an alert just sent must not be sent again
        # if this program is stopped during the pause.
        position = (path, os.fstat(f.fileno()).st_ino,
                    collector.safe_offset(f.tell() - len(buf)))
        if position != saved:
            save_state(*position)
            saved = position
        if not chunk:
            select.select([], [], [], POLL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
