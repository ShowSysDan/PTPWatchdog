# PTPWatchdog — PTP clock monitor for Dante networks

PTPWatchdog is a Flask/Python application. It listens to PTP, the clock protocol
of Dante and AES67, on some VLANs. It records clock problems, sends them to
syslog, and tells Uptime Kuma when the clock of a network is not stable. It also
controls the VLAN interfaces, the fixed address and the firewall of its machine.

PTPWatchdog is in the same family as PortPatrol and Leash. Users sign in with
their 321Theater accounts. The settings and the history are in the shared
PostgreSQL database, in a schema for this application. When that database is
down, PTPWatchdog continues to monitor the networks.

Current version: **2.0.0**

---

## Functions

- **It only listens.** It does not send PTP, and it has no effect on the clocks.
  It reads PTPv1 (Dante) and PTPv2 (AES67, ST 2110) on UDP/IPv4.
- **It records changes, not traffic.** Examples are Sync packets that PTPWatchdog did not
  receive, a new leader, a new grandmaster, and two leaders at the same time.
- **It sets a network to down** after some incidents (3 in 60 seconds is the
  initial value), or immediately when there is no Sync. After 120 seconds
  without a problem, it sets the network to up.
- **It adds VLANs from the browser.** Type a VLAN ID and a name. PTPWatchdog then
  makes the interface, the PTP listener and the firewall rules.

| Page | Contents |
|---|---|
| **Overview** | One card for each network, with the worst first: status, leader, clock ID, Sync rate, and incidents in 24 hours. The page updates automatically |
| **Events** | The PTP events of the last 7 days, with filters. Admins also see sign-ins and changes. Syslog has the full record |
| **Network** (admins) | VLANs, listeners, the management address, UFW rules, and all interfaces |
| **Settings** (admins) | Limits, syslog, Uptime Kuma, and the time to keep events |

---

## Network connections

```
switch trunk port ──── enp1s0          untagged, fixed address: web UI, SSH, PostgreSQL, syslog, Uptime Kuma
                        ├─ enp1s0.10   tagged VLAN 10: PTP in, nothing else
                        ├─ enp1s0.20   tagged VLAN 20: PTP in, nothing else
                        └─ ...
```

More than one mechanism keeps the management traffic and the VLANs isolated:

| | Management (untagged) | VLAN interfaces |
|---|---|---|
| UFW, incoming | SSH and the web UI | PTP (UDP 319/320 to 224.0.1.128/29) and IGMP. The firewall blocks all other traffic, also ping |
| Outgoing | No limits | IGMP and ARP only |
| Web UI | It listens on this interface only | It does not listen |
| PostgreSQL, syslog, Uptime Kuma | Sent through this interface only | Not sent |
| Routes | Default gateway | No routes. IPv6 is off |

The firewall must let IGMP in. With IGMP, the switch finds which ports want the
PTP multicast. Without IGMP, a switch with IGMP snooping stops the PTP traffic
after some minutes.

UFW alone cannot fully close a VLAN. Its standard rules accept ping, mDNS and SSDP
before other rules. Thus, the helper also puts two iptables chains,
`ptpwatchdog-in` and `ptpwatchdog-out`, before the UFW chains for the VLANs.

If the system sets `net.ipv4.conf.all.rp_filter`, the kernel removes PTP packets
on the VLANs. The helper moves that value to each of the other interfaces. The
protection of those interfaces does not change.

**Addresses on a VLAN.** The address has only one function: to join the multicast
groups. There are three alternatives:

- *Automatic*: a 169.254.x.x address. The address is always the same. Use this for
  a VLAN that has only Dante devices.
- *Fixed address*: an address that you select.
- *None*: PTPWatchdog continues to receive PTP. But some switches ignore IGMP from
  a device without an address. Thus, one of the other two is better.

Before it uses an address, PTPWatchdog makes sure that no other device on the VLAN
has that address. It does this check again each minute. If a different device has
the address, PTPWatchdog removes the address and continues to listen without it.

---

## Install (Debian)

First, set the switch port as a trunk. Set the management network as untagged
(native) and each Dante VLAN as tagged.

### 1. Database role (on the PostgreSQL server)

As a PostgreSQL superuser, do these commands in the database of 321Theater:

```sql
CREATE ROLE ptpwatchdog LOGIN PASSWORD 'choose-one';
GRANT CONNECT, CREATE ON DATABASE <family_db> TO ptpwatchdog;   -- CREATE: its own schema
GRANT USAGE ON SCHEMA shared TO ptpwatchdog;
GRANT SELECT ON shared.users TO ptpwatchdog;
GRANT SELECT, INSERT, UPDATE, DELETE ON shared.app_sessions TO ptpwatchdog;
```

Add a line for this machine to `pg_hba.conf`. Then reload PostgreSQL.

```
host <family_db> ptpwatchdog <this-machine's-address>/32 scram-sha-256
```

### 2. This machine

Use your usual account, not root:

```bash
sudo apt install -y git
```

```bash
cd ~ && git clone https://github.com/ShowSysDan/PTPWatchdog.git
```

```bash
cd ~/PTPWatchdog && sudo bash install.sh
```

The installer shows questions about the management interface, the web port (5080)
and the database. It connects to the database and shows each GRANT that is
necessary. Then the installer does these steps:

1. It installs `python3-venv`, `ufw` and `iproute2`, if they are not installed.
2. It writes `.env` (chmod 600).
3. It installs the Python packages in `venv/`.
4. It copies the root helper to `/usr/local/lib/ptpwatchdog/`.
5. It adds the firewall rules for SSH and the web UI on the management interface.
   Then it sets UFW to on.
6. It starts the two services, `ptpwatchdog` and `ptpwatchdog-netd`.

If there is an SSH session through a different interface, the installer stops
before step 5. Thus, it does not close that session. To continue, use the
`--force-firewall` option.

### 3. First configuration

Open `http://<address>:5080` and sign in as an admin (refer to *Sign-in*).

1. If the management address comes from DHCP, open **Network** and set a fixed address.
2. On **Network**, add each Dante VLAN.
3. On **Settings**, set the syslog server and Uptime Kuma. Click *Save settings*.
4. Click *Send a test line to syslog* and *Test the Uptime Kuma alert*. Make sure
   that you receive the two messages.
5. Compare the leader of each network with the leader in Dante Controller.

### Update

```bash
cd ~/PTPWatchdog && git pull && sudo systemctl restart ptpwatchdog
```

The restart does the full update: Python packages, database tables, the root
helper and the systemd units. The installer is not necessary. It is only necessary
after you change the management interface or the web port in `.env`.

If a package update is not successful, for example without internet, PTPWatchdog
starts with the installed packages. The journal shows the cause.

### Update from version 1.0.0

This update is the one exception. The first restart alone does not start version
2.0.0, because `.env` has no database.

1. Make the database role (step 1 above).
2. Do this command:

```bash
cd ~/PTPWatchdog && git pull && sudo bash install.sh
```

The installer moves the listeners, the settings and the events from the SQLite
file to PostgreSQL. It does not move the accounts of version 1.0.0. Users sign in
with their 321Theater accounts.

### Change from the ptp_watch.py script

If the script operates as the `ptp-watch` service, the installer also moves the
settings and the listeners from its INI file. For an INI file in a different
folder, do this command:

```bash
cd ~/PTPWatchdog && venv/bin/python manage.py import /path/to/ptp_watch.ini
```

---

## Sign-in

PTPWatchdog uses the accounts and the sessions of 321Theater. Two boxes in
321Theater (Settings → Users → Edit) control the access:

| | App user | App user **and** app admin |
|---|---|---|
| Overview, the page of a network, PTP events | Yes | Yes |
| Sign-ins and changes in the event log | No | Yes |
| Network page, Settings page, all changes and tests | No | Yes |

- The two boxes are independent. An app admin who is not an app user cannot sign in.
- The role in 321Theater has no effect here.
- PTPWatchdog does not accept an account that is locked or that has no approval.
- PTPWatchdog reads the access again each 5 minutes, and before each change.
- When you sign out, you sign out of all the applications of the family.
- If all the applications use the same parent domain and the same
  `SESSION_COOKIE_DOMAIN`, one sign-in is sufficient for all of them.
- To change your password, use 321Theater.

---

## If the database is down

- PTPWatchdog, syslog and Uptime Kuma continue with the last configuration, also
  after a restart.
- Users cannot sign in or make changes. The pages show an error (503).
- PTPWatchdog keeps up to 20,000 event lines in memory, and writes them when the
  database is up again. If you restart PTPWatchdog before that, these lines are
  not in the database. Syslog has them.
- Syslog gets the lines `DATABASE_LOST` and `DATABASE_BACK`.

## Replacement machine

Install PTPWatchdog on the new machine with the same database and the same schema.
The listeners and the settings are then available. The Network page shows the VLANs
that are in the database but not on this machine. For each VLAN, click *Set it up
again*.

Do not use one schema for two machines at the same time. If you do, the two
machines use the same listeners. When the installer shows the question about the
schema, type a different name for the second machine.

---

## Change the management address

**Caution: Before you change the address, add the new address to `pg_hba.conf` on
the database server. If the database does not accept the new address, you cannot
sign in, and the initial address comes back.**

1. Open **Network**, find *Management*, and open *Set a fixed address*.
2. Type the new address and click *Change address*.
3. Open the web UI at the new address and sign in.
4. In less than 3 minutes, click *Keep the new address*.

If you do not click the button, or if the machine restarts, the initial settings
come back.

PTPWatchdog can change the address when `/etc/network/interfaces` or
NetworkManager sets it. With other systems, for example systemd-networkd, the page
only shows the address.

---

## Uptime Kuma

Use *Push* monitors. Each network can have a monitor. The Settings page has an
overall monitor, which is down when one or more networks are down.

- In Uptime Kuma, set the *Heartbeat Interval* to two times the value of *Heartbeat
  every*. For the initial value of 30 seconds, set 60 seconds. Uptime Kuma then
  also shows when this machine is down.
- When you pause a listener, its heartbeat stops. Thus, also pause its monitor in
  Uptime Kuma.
- If no listener operates, the overall heartbeat stops.
- A push URL contains a token. PTPWatchdog does not show or record the URL after
  you save it.

**Test.** The button *Test the Uptime Kuma alert* sets the monitor to down for 15
seconds. Uptime Kuma sends its usual notification. Then the monitor shows the true
status again. The button for the overall monitor is on the Settings page. The
button for one network is on the page of that network. If the monitor in Uptime Kuma
has *Retries*, the notification can be late or can stay out.

---

## Events

Syslog gets one line for each event: `vlan=NAME event=... key=value ...`. The
application name in the header is PTPWatchdog.

| Event | Level | Incident |
|---|---|---|
| `sync_missed` (a gap in the Sync numbers of the leader) | warning | Yes |
| `sequence_reset` (the Sync numbers changed, because the leader started again) | warning | Yes |
| `leader_change` | warning | Yes |
| `grandmaster_change` (same leader, new grandmaster) | warning | Yes |
| `sync_lost` | warning | Yes. The network is down immediately |
| `multiple_leaders` | warning | Yes. The network is down immediately |
| `status_down` | error | |
| `status_up`, `sync_resumed`, `single_leader_again`, `leader_detected`, `grandmaster_detected`, `domain_seen`, `started`, `stopped` | info | |
| `domain_forgotten`, `kuma_push_failed`, `kuma_push_recovered`, `limit_reached` | warning | |
| `repeats_held` (the number of lines that were not sent, after 10 lines of one type in one minute) | warning | PTPWatchdog counted them before |

A network is also down when there is no interface, no link, or no Sync.
This starts after the startup grace time.

Changes in the web UI are also events, for example `VLAN_ADD`, `LISTENER_CHANGE`,
`MGMT_CHANGE`, `SETTINGS_CHANGE`, `KUMA_TEST`, `LOGIN` and `LOGIN_FAIL`. The line
gives the name of the user.

If a network without problems records `sync_missed` continuously, set *Ignore Sync
sequence gaps* to on for that network.

---

## Files and data

| Location | Contents |
|---|---|
| PostgreSQL, schema `ptpwatchdog` | `listeners`, `vlans`, `settings`, `events` |
| PostgreSQL, schema `shared` | Accounts and sessions. 321Theater controls this schema |
| `.env` | Management interface, web port, and the database connection |
| `/var/lib/ptpwatchdog/config.json` | A copy of the last listeners and settings, for a start without the database |
| `/etc/ptpwatchdog/network.json` | The VLAN list of the root helper, for a start without the database |
| UFW rules with the comment `ptpwatchdog/...` | The helper controls these rules. It does not change your other rules, unless a rule is for the same interface and port. Then it replaces that rule |

To see the logs:

```bash
sudo journalctl -u ptpwatchdog -u ptpwatchdog-netd -f
```

`/healthz` gives the status 200 while the watcher operates. It gives no details, and a
sign-in is not necessary. `/api/status` gives the status of all networks as
JSON, after a sign-in.

```
PTPWatchdog/
├── netd/ptpwatchdog_netd.py     # Root helper: VLANs, management address, UFW
├── app/
│   ├── services/ptp.py          # PTP parsing and incident logic (from ptp_watch.py)
│   ├── services/watcher.py      # Sockets, one thread for all listeners
│   ├── services/live.py         # The configuration in use, settings.py
│   ├── services/kuma.py, syslog_service.py, egress.py, events.py
│   ├── services/netclient.py    # Talks to the root helper
│   ├── services/auth_service.py, session_service.py    # Shared accounts and sessions
│   ├── services/vlans.py, importer.py
│   ├── routes/                  # auth, main, network, settings
│   ├── db.py, schema.sql        # PostgreSQL
│   └── templates/, static/
├── config.py, run.py, gunicorn.conf.py, manage.py
├── install.sh                   # First install
├── update.sh                    # Operates as root at each start of the service
├── STE_STYLE.md, tools/check_ste.py    # Writing style
├── docs/HANDOFF.md              # The first description of the project
└── tests/
```

### Development

The tests use a PostgreSQL server. They start a temporary server when the PostgreSQL
programs are installed. As an alternative, set `TEST_DATABASE_URL`.

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt pytest
```

```bash
venv/bin/python -m pytest
```

```bash
FLASK_ENV=development RUN_WATCHER=0 venv/bin/python run.py
```

All text for users obeys ASD-STE100 Issue 9. Refer to `STE_STYLE.md`.
