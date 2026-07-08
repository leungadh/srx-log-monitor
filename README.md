# SRX On-Box Log Monitor Demo

A Python daemon that runs **inside the SRX** (Junos OS on-box Python), tails
`/var/log/messages`, detects bursts of **RT_SCREEN** (screen / DoS-protection)
events, and raises a security alarm.

## Architecture

```
 attacker traffic ──> SRX flow engine ──> screen (ids-option) ──> RT_SCREEN syslog
                                                                       │
                                                    /var/log/messages ─┘
                                                            │  tail
                                                     srx_monitor.py (daemon)
                                                            │  ≥5 events / 60s per source
                              ┌─────────────────────────────┼──────────────────────────┐
                     jcs.syslog / logger -e          /var/log/srx-monitor-alerts.log   custom event
                     (show log messages)                                        SRX_MONITOR_ALERT
                                                                          (→ event-options: trap, etc.)
```

- **Detection**: sliding window, ≥5 screen events from the same source within
  60 s (tunable via `--threshold` / `--window`), 5-min per-source cooldown.
- **Actions**: critical syslog message, dedicated alert log, and a named Junos
  event (`SRX_MONITOR_ALERT`) that event-options policies can act on.
- **Lifecycle**: a 5-minute `generate-event` timer re-invokes the script; a
  pidfile check makes it a no-op if the daemon is already running, and
  restarts it if it ever died.

## Files

| File | Purpose |
|---|---|
| `srx_monitor.py` | The monitor daemon (also runs off-box in `--test` mode) |
| `junos-config.set` | All Junos set-commands: script registration, keepalive, screen profile |
| `sample.log` | Simulated RT_SCREEN log for off-box testing |

## Deploy (on SRX)

```
scp srx_monitor.py user@srx:/var/db/scripts/event/
```

Then on the SRX:

```
start shell user root
chown root /var/db/scripts/event/srx_monitor.py
exit
configure
load set junos-config.set
commit and-quit
```

The daemon starts within 5 minutes (first keepalive tick). To start it
immediately: `event-options generate-event` timers can't be forced, so run
once from shell: `python3 /var/db/scripts/event/srx_monitor.py`.

Verify:

```
show log messages | match SRX_MONITOR_START
```

## Live demo: trigger an alert

From a host in the untrust zone (screen profile uses `alarm-without-drop`,
so nothing is actually dropped):

```
# ICMP flood (exceeds 100 pps threshold)
ping -f <srx-untrust-ip>            # or: hping3 --icmp --flood <ip>

# or TCP SYN flood
hping3 -S -p 80 --flood <server-behind-srx>
```

Within ~60 s:

```
show log messages | match RT_SCREEN          # raw screen events
show log messages | match SRX_MONITOR_ALERT  # the app's alarm
file show /var/log/srx-monitor-alerts.log    # dedicated alert log
```

Sample alert:

```
SRX_MONITOR_ALERT: ICMP flood detected: 5 RT_SCREEN_ICMP events from
10.1.1.5 -> 192.168.1.10 (zone untrust) within 60s - possible attack in progress
```

## Off-box test (no SRX needed)

```
python3 srx_monitor.py --test --logfile sample.log
```

## Notes / extensions

- Junos releases from ~19.x support `python3` for op/event scripts
  (`set system scripts language python3`). Script must be owned by root
  (or use `set system scripts file ... checksum`).
- To auto-block offenders, extend `ScreenDetector.alert()` with PyEZ
  (`jnpr.junos.Device` over the internal `local` connection) to commit the
  source into a security policy / address-book — good "phase 2" demo.
- Watching other events is one regex away: add patterns for `RT_IDP`,
  `RT_FLOW_SESSION_DENY`, `SSHD_LOGIN_FAILED`, etc.
