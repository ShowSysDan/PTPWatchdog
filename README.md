# PTPWatchdog — PTP clock monitor for Dante networks

Flask/Python app that listens to PTP (the clock protocol Dante and AES67 run
on) on several VLANs, logs what goes wrong to syslog, and tells Uptime Kuma
when a network's clocking is unstable. It also manages the VLAN interfaces it
listens on, this machine's fixed address, and the firewall.

Same family as PortPatrol and Leash, but it stands alone: its own SQLite file
and its own accounts, so it keeps working when the shared database is down.

Current version: **1.0.0**

---

## What it does

- **Listens only.** It never sends PTP and never takes part in clocking. It
  handles PTPv1 (Dante) and PTPv2 (AES67, ST 2110) over UDP/IPv4.
- **Logs changes, not traffic**: missed Sync packets, a new leader or
  grandmaster, Sync stopping, two leaders at once.
- **Marks a network down** when incidents pile up (3 in 60 seconds by default)
  or at once on an active fault, and **up again** after 120 quiet seconds.
- **Adds VLANs from the browser**: VLAN ID, name, done. The interface, its PTP
  listener and the firewall rules are made in one step.

| Page | |
|---|---|
| **Overview** | A card per network, worst first: status, leader, clock ID, Sync rate, incidents over 24 hours. Updates itself |
| **Events** | Every PTP event, sign-in and change, with filters |
| **Network** | VLANs, listeners, the management address, UFW rules, all interfaces |
| **Settings** | Detection thresholds, syslog, Uptime Kuma, how long events are kept |
| **Account** | Your password; for admins, the users (admin or viewer) |

---

## How the network is set up

```
switch trunk port ──── enp1s0          untagged, fixed address: web UI, SSH, syslog, Uptime Kuma
                        ├─ enp1s0.10   tagged VLAN 10: PTP in, nothing else
                        ├─ enp1s0.20   tagged VLAN 20: PTP in, nothing else
                        └─ ...
```

The split is enforced in more than one place:

| | Management (untagged) | VLAN interfaces |
|---|---|---|
| UFW, incoming | SSH and the web UI | PTP (UDP 319/320 to 224.0.1.128/29) and IGMP. All else is dropped, ping included, ahead of any broad rule of your own |
| Outgoing | Normal | IGMP only (and ARP, see below) |
| Web UI | Listens on this interface only | No listener |
| Syslog, Uptime Kuma | Sent through this interface only | Never |
| Routes | Default gateway | None at all; IPv6 off |

IGMP has to be let in: it is how the switch asks whether anyone still wants the
PTP multicast. Without it, a switch with IGMP snooping stops sending PTP here
after a few minutes.

If the system sets `net.ipv4.conf.all.rp_filter`, the kernel would drop PTP on
the VLANs, so the helper moves that value to each of the other interfaces, which
stay as protected as before.

UFW alone can't close a VLAN completely: its stock rules accept ping, mDNS and
SSDP before any rule of yours. So the helper also keeps two iptables chains,
`ptpwatchdog-in` and `ptpwatchdog-out`, in front of UFW's for these interfaces.

**Addresses on a VLAN** are only used to join the multicast groups:

- *Automatic*: a 169.254.x.x address, the same one each time. Fine on a
  Dante-only VLAN.
- *Fixed*: one you choose.
- *None*: PTP is still received. Some switches ignore IGMP from a host with no
  address, so prefer one of the others.

Before taking an address it asks the VLAN whether a device already has it, and
again every minute. If one does, PTPWatchdog gives the address up and goes on
listening without.

---

## Install (Debian)

On the switch: make the port a trunk with the management network untagged
(native) and each Dante VLAN tagged.

On the machine, from your own account (not root):

```bash
sudo apt install -y git
cd ~
git clone https://github.com/ShowSysDan/PTPWatchdog.git
cd PTPWatchdog
sudo bash install.sh
```

It asks for the management interface (it suggests the one with the default
route), the web port (5080) and the first admin account. It then:

1. installs `python3-venv` and `ufw` if they are missing, and makes `venv/`;
2. writes `.env`;
3. copies the root helper to `/usr/local/lib/ptpwatchdog/`;
4. adds the SSH and web UI rules on the management interface, **then** switches
   UFW on. If someone is connected over SSH through another interface it stops
   instead of cutting them off (`--force-firewall` overrides that);
5. starts two services, `ptpwatchdog` and `ptpwatchdog-netd`.

Then open `http://<address>:5080` and:

1. **Network → Management**: if the address comes from DHCP, set a fixed one.
2. **Network → Add a VLAN**, for each Dante VLAN.
3. **Settings**: syslog server and Uptime Kuma. Save, then *Send a test line to
   syslog* and check that it arrives.

Compare the leader shown for each network with Dante Controller's.

### Update

```bash
cd ~/PTPWatchdog && git pull && sudo bash install.sh
```

Settings, VLANs and accounts are kept. The Network page says so when the root
helper is older than the web app.

### Forgotten password

```bash
cd ~/PTPWatchdog && venv/bin/python manage.py set-password NAME
```

---

## Changing the management address

Network → Management → *Set a fixed address*. You then have **3 minutes** to
open the web UI at the new address and choose *Keep the new address*. If you
don't, or the machine restarts first, the old settings come back.

This works when `/etc/network/interfaces` (Debian's default) or NetworkManager
sets the address. With anything else, such as systemd-networkd, the page shows
the address but can't change it.

---

## Uptime Kuma

Use *Push* monitors. Each network can have one (on its page, or when adding the
VLAN), and an overall one under Settings is down when any network is down.

Set the monitor's Heartbeat Interval to about twice *Heartbeat every* (so 60
seconds for the default 30). Kuma then also goes down when this machine does.
Pausing a listener stops its heartbeat, so pause its Kuma monitor too. With no
listener left running, the overall one stops as well.

Push URLs contain a token. They are never shown again or logged.

---

## Events

In syslog, one line per event: `vlan=NAME event=... key=value ...`, with the app
name PTPWatchdog in the header.

| Event | Level | Counts as an incident |
|---|---|---|
| `sync_missed` (gap in the leader's Sync numbers) | warning | yes |
| `sequence_reset` (numbers jumped: the leader restarted) | warning | yes |
| `leader_change` | warning | yes |
| `grandmaster_change` (same leader, new grandmaster) | warning | yes |
| `sync_lost` | warning | yes, and down at once |
| `multiple_leaders` | warning | yes, and down at once |
| `status_down` | error | |
| `status_up`, `sync_resumed`, `single_leader_again`, `leader_detected`, `grandmaster_detected`, `domain_seen`, `started`, `stopped` | info | |
| `domain_forgotten`, `kuma_push_failed`, `kuma_push_recovered`, `limit_reached` | warning | |
| `repeats_held` (more than 10 lines of one kind in a minute: how many were left out) | warning | they were counted |

A missing interface, no link, or no Sync at all also marks a network down, once
the startup grace is over.

Changes made in the web UI are logged as `VLAN_ADD`, `LISTENER_CHANGE`,
`MGMT_CHANGE`, `SETTINGS_CHANGE`, `LOGIN`, `LOGIN_FAIL` and so on, with who did it.

If a healthy network logs `sync_missed` all the time, turn on *Ignore Sync
sequence gaps* for it.

---

## Where things are

| | |
|---|---|
| `.env` | Management interface, web port, database path. Run `install.sh` after a change |
| `/var/lib/ptpwatchdog/ptpwatchdog.db` | Listeners, settings, accounts, events |
| `/etc/ptpwatchdog/network.json` | VLANs, owned by the root helper |
| UFW rules commented `ptpwatchdog/...` | Kept in step by the helper. Your other rules are left alone, unless one is for the same interface and port as one of these: then it is replaced |

```bash
sudo journalctl -u ptpwatchdog -u ptpwatchdog-netd -f
```

`/healthz` answers 200 while the watcher runs (no sign-in, no details).
`/api/status` gives the state of every network as JSON (sign-in needed).

```
PTPWatchdog/
├── netd/ptpwatchdog_netd.py     # Root helper: VLANs, management address, UFW
├── app/
│   ├── services/ptp.py          # PTP parsing and incident logic (from ptp_watch.py)
│   ├── services/watcher.py      # Sockets, one thread for all listeners
│   ├── services/kuma.py, syslog_service.py, egress.py, events.py
│   ├── services/netclient.py    # Talks to the root helper
│   ├── services/settings.py, auth_service.py
│   ├── routes/                  # auth, main, network, settings
│   ├── db.py, schema.sql        # SQLite
│   └── templates/, static/
├── config.py, run.py, gunicorn.conf.py, manage.py
├── install.sh
├── docs/HANDOFF.md              # The original brief
└── tests/
```

### Development

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt pytest
venv/bin/python -m pytest
FLASK_ENV=development RUN_WATCHER=0 venv/bin/python run.py
```
