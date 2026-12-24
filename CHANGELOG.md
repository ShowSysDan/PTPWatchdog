# Changelog — PTPWatchdog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

---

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
