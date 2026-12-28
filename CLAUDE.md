# PTPWatchdog — notes for Claude

PTP clock monitor for Dante VLANs on one Debian machine, and manager of that
machine's VLANs, management address and UFW. PortPatrol's conventions: layout,
`.env`, `install.sh`, gunicorn + systemd, CHANGELOG, the shared PostgreSQL
database (psycopg2, own schema) and 321Theater's accounts. Read README.md first.

## Every change: bump the version + CHANGELOG
Before committing any code / template / config change (docs-only exempt): bump
`app/__version__.py` **and** `VERSION` in `netd/ptpwatchdog_netd.py` (a test
checks they match), the **Current version** line in README.md, and add a
CHANGELOG.md entry ending with what needs redeploying. Same commit.

## Every text change: ASD-STE100 Simplified Technical English
All text people read (pages, hints, messages, `NetError` texts, installer output,
README.md, new CHANGELOG entries) follows ASD-STE100 Issue 9. `STE_STYLE.md` is the
house guide: scope, rules, this app's glossary and the word table. Before
committing, run the `tools/check_ste.py` command given there and fix what it
reports, except labels and technical nouns. Labels, log lines, event names and code
comments are out of scope.

## Every update: `git pull` and a restart, nothing else
Once installed, an update must never need `install.sh` or a hand-made step. Root
work goes in `update.sh`, which the service runs before every start (packages, the
helper's copy, both units). Schema changes apply themselves. No new apt package.
Root runs files from the checkout, so the web app must not be able to write there:
keep `ReadOnlyPaths` and `ProtectHome` in the unit.

## Rules that must hold
- UI, SSH, PostgreSQL, syslog and Kuma use the management (untagged) interface only. VLAN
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
  interface or UFW rule it did not make. It runs from a root-owned copy, made by
  `update.sh`.
- A management address change is saved as `pending`, with its backup, before
  anything is touched, and is undone unless confirmed.
- Nothing may block the watcher thread: syslog, Kuma, the event log and the
  database each have their own thread. The watcher takes its configuration from
  memory (`services/live.py`) and must start and run with PostgreSQL down.
- An ignored listener tells Uptime Kuma "up" and nothing else changes: pages, event
  log and syslog keep the true status.
- After changing listeners or settings call `live.refresh()`.
- Packet contents are untrusted (`ptp.parse` cleans text; domains and senders
  are capped). Jinja autoescape only, no inline script (CSP).
- Never render or log Kuma push URLs, passwords or `DATABASE_URL`.

## Sign-in
- `shared.users` is read only, `shared.app_sessions` rows are read and written;
  321Theater owns both. Never create or alter anything in that schema, and always
  write its name out (`db.ident()`).
  Exception: our own row in `shared.app_registry`.
- Who gets in and who is an admin: 321Theater's view `app_access_check`, read on every
  request (`services/access.py`). Never rebuild its rule, never put the answer in the
  session. `services/theater_access.py` is 321Theater's file: replace it, don't edit it.
- Until an admin switches the list on (Settings page, one way), the old rule applies:
  `is_app_user` = look, plus `is_app_admin` = change. Never trust flags in the session,
  another app may have written them: only our own verdict under
  `session["ptpwatchdog"]`. Shared tables unreadable = 503.
- Plain app users see no audit events (label NULL) and no Network page.

## Database
`app/schema.sql` runs at the first use after every start: `IF NOT EXISTS` only,
new columns also as an `ALTER TABLE` that runs only when the column is missing (it
locks the table, see `ignore_until`). Times are Unix
seconds, `DOUBLE PRECISION`. `vlans` is a record only: the helper acts on its own
`network.json`, never on the database.

## Tests
`venv/bin/python -m pytest`. `test_ptp.py` engine, `test_netd.py` helper with
faked commands, `test_app.py` web app and `test_import.py` against a
real PostgreSQL (`conftest.py` starts one), `test_access.py` the access list, `test_output.py` syslog and Kuma.
