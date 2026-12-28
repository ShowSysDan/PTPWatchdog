# Changelog — PTPWatchdog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

---

## [2.1.0] — 2026-12-28

### Added
- **Ignore a network in Uptime Kuma**, for example during tests. An admin selects a
  time from 1 hour to 7 days, or *Until I stop it*. The monitor of the network stays
  up, and the overall monitor does not include the network. The monitoring, the event
  log and syslog continue. New events: `kuma_ignored` and `kuma_ignore_ended`.
- **The access list of 321Theater** (version 3.110.0 and newer). PTPWatchdog adds its
  name to *Connected Apps*. When the list is on, 321Theater controls who can open
  PTPWatchdog and who is an admin. PTPWatchdog reads the list for each request and
  keeps an answer for 30 seconds.
- The Settings page shows the users who are not in the access list. An admin sets the
  list to on there. Before that, the sign-in does not change.
- `manage.py check` also shows the database rights for the access list.
- Optional items in `.env`: `PTPWATCHDOG_URL` and `THEATER_APP_KEY`.

### Changed
- When the access list is on, a user with a temporary password cannot use PTPWatchdog
  before they set a new password in 321Theater.
- When a user has no access, an open page shows this automatically.

Deploy: `git pull && sudo systemctl restart ptpwatchdog`. For the access list, add the
two new database rights (README, *Database role*). Then set the list to on (README,
*Sign-in*).

## [2.0.0] — 2026-12-24

### Changed
- **Users sign in with their 321Theater accounts.** The accounts of version 1.0.0
  are removed. An app user can look. An app user who is also an app admin can make
  changes. Only admins see the Network page, and the sign-ins and changes in the
  event log.
- **The listeners, VLAN records, settings and events are in PostgreSQL**, in the
  schema `ptpwatchdog`. SQLite is removed. The connection uses the management
  interface only.
- **An update is `git pull` and a restart of the service.** The restart also
  updates the Python packages, the root helper and the systemd units. The web
  application cannot write to its folder or to home folders.
- The application keeps events for 7 days, not 90. Admins can change this value.
- When the database is down, the monitoring, syslog and Uptime Kuma continue, also
  after a restart.
- All text for users obeys ASD-STE100 Issue 9. New files: `STE_STYLE.md` and
  `tools/check_ste.py`.

### Added
- *Test the Uptime Kuma alert*, for the overall monitor and for each network.
- `install.sh` and `manage.py import` move the listeners, settings and events of
  version 1.0.0 to PostgreSQL, and also the INI file of `ptp_watch.py`.
- On a replacement machine, admins can make the VLANs in the database again.
- `manage.py check` shows the database rights that are necessary.

### Removed
- The Account page, `manage.py create-admin` and `manage.py set-password`.
- The settings `DATABASE_PATH` and `SECRET_KEY` in `.env`.

Deploy: first, make the database role (README, *Database role*). Then do
`git pull && sudo bash install.sh`. This is the last update that uses the
installer. A restart alone is not sufficient, because `.env` has no database.

## [1.0.0] — 2026-12-24

### Added
- Web app around the `ptp_watch.py` script: overview, events, network,
  settings and accounts, with its own SQLite database.
- VLAN interfaces with a PTP listener, added and removed in the browser.
- The management address, changed in the browser and undone by itself unless
  confirmed within 3 minutes.
- UFW is required and kept in step: SSH and the web UI on the management
  interface only. On the VLANs PTP and IGMP get in and only IGMP gets out, ping included.
- Syslog and Uptime Kuma leave through the management interface only.
- `install.sh`, a systemd service for the web app and one for the root helper.

### Changed from `ptp_watch.py`
- Configuration is in the web UI instead of an INI file.
- A missing interface or a lost link marks the network down instead of ending
  the program, and it recovers by itself.
- An interface or link that is late at boot is only a fault once the startup
  grace is over.
- A PTPv2 domain with Announce but no Sync no longer counts as healthy.
- More than 10 lines of one kind per minute are held back and counted.
- PTPv1 and PTPv2 byte offsets checked against Wireshark's dissector (no change needed).
- Text from packets is cleaned before it is logged; the number of domains and
  senders tracked is capped.

Deploy: new install, see README.
