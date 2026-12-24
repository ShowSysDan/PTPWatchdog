# PTPWatchdog — notes for Claude

PTP clock monitor for Dante VLANs on one Debian machine, and manager of that
machine's VLANs, management address and UFW. PortPatrol's conventions (layout,
`.env`, `install.sh`, gunicorn + systemd, CHANGELOG), but **stands alone**:
SQLite and its own accounts, no shared database. Read README.md first.

## Every change: bump the version + CHANGELOG
Before committing any code / template / config change (docs-only exempt): bump
`app/__version__.py` **and** `VERSION` in `netd/ptpwatchdog_netd.py` (a test
checks they match), the **Current version** line in README.md, and add a
CHANGELOG.md entry ending with what needs redeploying. Same commit.

## Rules that must hold
- UI, SSH, syslog and Kuma use the management (untagged) interface only. VLAN
  interfaces only listen. New outbound traffic goes through
  `services/egress.py`. VLAN addresses are always added `noprefixroute`.
- UFW must let **IGMP** in on listener interfaces, or IGMP snooping stops the
  multicast after a few minutes.
- `fence_sync` puts iptables chains in front of UFW's on the VLANs (UFW's
  before.rules accept ping and mDNS there), before the interface is created.
- This sits on live show networks: never take an address without `arp_probe`,
  never send anything on a VLAN beyond ARP probes and IGMP.
- The web app never runs as root. Root work goes in the helper, which
  validates everything itself, never uses a shell, and never touches an
  interface or UFW rule it did not make. It runs from a root-owned copy.
- A management address change is saved as `pending`, with its backup, before
  anything is touched, and is undone unless confirmed.
- Nothing may block the watcher thread: syslog, Kuma and the event log each
  have their own thread and a bounded queue.
- Packet contents are untrusted (`ptp.parse` cleans text; domains and senders
  are capped). Jinja autoescape only, no inline script (CSP).
- Never render or log Kuma push URLs or passwords.

## Database
`app/schema.sql` runs on every start: `IF NOT EXISTS` only. Times are Unix
seconds. VLANs are not in it: the helper owns them (`network.json`).

## Tests
`venv/bin/python -m pytest`. `test_ptp.py` engine, `test_netd.py` helper with
faked commands, `test_app.py` web app, `test_output.py` syslog and Kuma.
