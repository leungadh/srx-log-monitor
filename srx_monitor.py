#!/usr/bin/env python3
"""
srx_monitor.py - On-box SRX security log monitor (demo)

Runs as a lightweight daemon on Junos OS (SRX). Tails /var/log/messages,
watches for RT_SCREEN (screen / DoS-protection) events, applies a simple
sliding-window threshold per attack source, and raises an alert via:

  1. syslog (jcs.syslog on-box, with fallbacks) -> visible in `show log messages`
  2. a dedicated alert log: /var/log/srx-monitor-alerts.log
  3. a custom Junos event (SRX_MONITOR_ALERT via `logger -e`) that can be
     wired to event-options policies for further action (SNMP trap, etc.)

Deployment: place in /var/db/scripts/event/ and start via event-options
(see junos-config.set). The script self-guards with a pidfile so the
periodic generate-event only ever starts one instance.

Off-box test mode:
  python3 srx_monitor.py --test --logfile sample.log --foreground
"""

import argparse
import os
import re
import signal
import subprocess
import sys
import time
from collections import defaultdict, deque

# ---------------------------------------------------------------- settings
LOG_FILE       = "/var/log/messages"
ALERT_LOG      = "/var/log/srx-monitor-alerts.log"
PID_FILE       = "/var/run/srx_monitor.pid"
POLL_INTERVAL  = 1.0     # seconds between tail polls
THRESHOLD      = 5       # events from same source ...
WINDOW         = 60      # ... within this many seconds -> alert
COOLDOWN       = 300     # suppress duplicate alerts per (source, attack)
EVENT_ID       = "SRX_MONITOR_ALERT"   # custom event for event-options

# RT_SCREEN message, e.g.:
# RT_SCREEN_TCP: SYN flood! source: 10.1.1.5:4321, destination: \
#   192.168.1.10:80, zone name: untrust, interface name: ge-0/0/0.0, action: drop
SCREEN_RE = re.compile(
    r"(?P<tag>RT_SCREEN_\w+):\s+"
    r"(?P<attack>[^!]+)!\s+"
    r"source:\s+(?P<src>[0-9a-fA-F.:]+?)(?::(?P<sport>\d+))?,\s+"
    r"destination:\s+(?P<dst>[0-9a-fA-F.:]+?)(?::(?P<dport>\d+))?,\s+"
    r"zone name:\s+(?P<zone>[\w.-]+)"
)

# ---------------------------------------------------------------- alerting
try:
    import jcs                      # available when run by Junos (cscript)
    _HAVE_JCS = True
except ImportError:
    _HAVE_JCS = False


def send_syslog(msg):
    """Best-effort syslog: jcs -> Junos `logger -e` -> Python syslog."""
    if _HAVE_JCS:
        try:
            jcs.syslog("external.crit", msg)
            return
        except Exception:
            pass
    # Junos shell logger; -e raises a named event usable in event-options
    try:
        subprocess.run(
            ["/usr/bin/logger", "-e", EVENT_ID, "-p", "daemon.crit", msg],
            timeout=5, check=False,
        )
        return
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        import syslog
        syslog.openlog("srx_monitor")
        syslog.syslog(syslog.LOG_CRIT, msg)
    except Exception:
        print(msg, file=sys.stderr)


def write_alert_log(msg, path=ALERT_LOG):
    try:
        with open(path, "a") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except OSError:
        pass


# ---------------------------------------------------------------- detector
class ScreenDetector:
    def __init__(self, threshold=THRESHOLD, window=WINDOW, cooldown=COOLDOWN,
                 alert_log=ALERT_LOG, quiet=False):
        self.threshold, self.window, self.cooldown = threshold, window, cooldown
        self.alert_log, self.quiet = alert_log, quiet
        self.events = defaultdict(deque)   # (src, attack) -> timestamps
        self.last_alert = {}               # (src, attack) -> timestamp

    def feed(self, line, now=None):
        m = SCREEN_RE.search(line)
        if not m:
            return None
        now = now or time.time()
        key = (m.group("src"), m.group("attack").strip())
        q = self.events[key]
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.threshold:
            last = self.last_alert.get(key)
            if last is None or now - last >= self.cooldown:
                self.last_alert[key] = now
                return self.alert(m, len(q))
        return None

    def alert(self, m, count):
        msg = ("%s: %s detected: %d %s events from %s -> %s (zone %s) "
               "within %ds - possible attack in progress" % (
                   EVENT_ID, m.group("attack").strip(), count, m.group("tag"),
                   m.group("src"), m.group("dst"), m.group("zone"), self.window))
        if not self.quiet:
            send_syslog(msg)
            write_alert_log(msg, self.alert_log)
        return msg


# ---------------------------------------------------------------- tailer
def tail(path, poll=POLL_INTERVAL):
    """Follow a file forever; survives rotation/truncation."""
    f, ino = None, None
    while True:
        if f is None:
            try:
                f = open(path, "r")
                ino = os.fstat(f.fileno()).st_ino
                f.seek(0, os.SEEK_END)      # start at end: only new events
            except OSError:
                time.sleep(poll)
                continue
        line = f.readline()
        if line:
            yield line
            continue
        try:
            st = os.stat(path)
            if st.st_ino != ino or st.st_size < f.tell():   # rotated/truncated
                f.close()
                f = None
                continue
        except OSError:
            f.close()
            f = None
            continue
        time.sleep(poll)


# ---------------------------------------------------------------- daemon
def already_running(pidfile=PID_FILE):
    try:
        with open(pidfile) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)                    # signal 0: existence check
        return True
    except (OSError, ValueError):
        return False


def daemonize(pidfile=PID_FILE):
    if os.fork() > 0:
        sys.exit(0)
    os.setsid()
    if os.fork() > 0:
        sys.exit(0)
    for fd in (0, 1, 2):
        try:
            os.close(fd)
        except OSError:
            pass
    devnull = os.open(os.devnull, os.O_RDWR)
    os.dup2(devnull, 0), os.dup2(devnull, 1), os.dup2(devnull, 2)
    with open(pidfile, "w") as f:
        f.write(str(os.getpid()))


def main():
    ap = argparse.ArgumentParser(description="SRX on-box screen-event monitor")
    ap.add_argument("--logfile", default=LOG_FILE)
    ap.add_argument("--threshold", type=int, default=THRESHOLD)
    ap.add_argument("--window", type=int, default=WINDOW)
    ap.add_argument("--foreground", action="store_true",
                    help="do not daemonize (for testing)")
    ap.add_argument("--test", action="store_true",
                    help="read logfile from the beginning, print alerts, exit")
    args = ap.parse_args()

    det = ScreenDetector(threshold=args.threshold, window=args.window,
                         quiet=args.test)

    if args.test:                          # off-box: replay a sample file
        hits = 0
        with open(args.logfile) as f:
            for i, line in enumerate(f):
                msg = det.feed(line, now=float(i))  # 1 line = 1 second
                if msg:
                    hits += 1
                    print("ALERT:", msg)
        print("done: %d alert(s)" % hits)
        return

    if already_running():
        sys.exit(0)                        # event-options re-fires; stay single
    if not args.foreground:
        daemonize()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    send_syslog("SRX_MONITOR_START: srx_monitor daemon started, watching %s "
                "(threshold %d/%ds)" % (args.logfile, det.threshold, det.window))
    for line in tail(args.logfile):
        det.feed(line)


if __name__ == "__main__":
    main()
