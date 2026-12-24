# PTP watcher for Dante networks: handoff brief

## Goal

Monitor PTP clocking on Dante audio networks without Dante Controller, using Python.

The trigger: Dante Controller shows clocking issues and devices muting and unmuting. The owner does not want troubleshooting help. They want lightweight, always-on logging and alerting:

- Listen passively to PTPv1 and PTPv2 traffic.
- Log only notable events (missed packets, leader changes) to a syslog server, not everything.
- If events happen more often than a threshold, mark an Uptime Kuma monitor down until the network stabilises.

## Environment

- **Network:** unmanaged Dante, meaning no Dante Domain Manager or Dante Director. The official Dante Managed API (GraphQL) is therefore not available.
- **Host:** an old Intel Mac mini running Debian, with a VLAN-aware NIC.
- **Scope:** 5 VLANs, each carrying its own Dante network, all watched from the one host over a trunk port.
- **Outputs:** an existing syslog server and an existing Uptime Kuma instance.

## Files

| File | Purpose |
|---|---|
| `ptp_watch.py` | The watcher. Standard library only, Python 3.8+, about 650 lines. |
| `ptp_watch.example.ini` | Example config: `[settings]` plus one `[vlan NAME]` section per VLAN. |
| `ptp-watch.service` | systemd unit for Debian, with install steps in its header comments. |
| `test_ptp_watch.py` | 14 scenario tests using synthetic packets and a fake clock, plus a per-packet benchmark. Run with `python3 test_ptp_watch.py`. |

## How it works

### Protocol facts it relies on

- Dante PTP is UDP multicast on 224.0.1.129–132, port 319 (event messages: Sync, Delay_Req) and port 320 (general messages: Follow_Up, Announce).
- Dante uses PTPv1 (IEEE 1588-2002) by default. PTPv2 (IEEE 1588-2008) appears when AES67 or ST 2110 is enabled.
- PTPv1 has no Announce message: grandmaster details are carried in every Sync.
- PTPv2 carries grandmaster details in Announce.

### Structure of `ptp_watch.py`

- **`parse(data)`** returns a `Packet` for PTPv1 Sync, PTPv2 Sync and PTPv2 Announce, and `None` for everything else.
- **`Monitor`** (one per VLAN) holds `Domain` objects keyed by version and domain, such as `v1/_DFLT` or `v2/0`. Each `Domain` tracks its `Sender`s by source IP.
- **Leader** means the source IP currently sending Sync in a domain.
- **`KumaNotifier`** is a background thread per push URL, so HTTP calls never delay packet handling.
- **Sockets:** one pair (ports 319 and 320) per VLAN interface, tied to the interface with `SO_BINDTODEVICE` and joined to the multicast groups by interface index. This is why multi-VLAN mode is Linux-only and needs root.
- **Main loop:** `selectors`, draining all ready sockets, then a review tick every 0.25 seconds.

### Events written to syslog

Lines are `key=value` text, tagged `ptp-watch:` and prefixed with `vlan=LABEL`. Facility defaults to `local0`, transport to UDP 514.

| Event | Level | Counts as an incident |
|---|---|---|
| `sync_missed` (gap in the leader's Sync sequence numbers) | warning | yes |
| `sequence_reset` (sequence jumps by more than 200, or goes backwards by more than 8) | warning | yes |
| `leader_change` | warning | yes |
| `grandmaster_change` (same leader, new grandmaster ID) | warning | yes |
| `sync_lost` (no Sync from the leader for `sync_timeout`) | warning | yes, and it is an active fault |
| `multiple_leaders` (two Sync senders overlapping for more than 2 × `sync_timeout`) | warning | yes, and it is an active fault |
| `status_down` | error | n/a |
| `status_up`, `sync_resumed`, `single_leader_again`, `leader_detected`, `grandmaster_detected`, `domain_seen`, `started`, `stopped` | info | no |
| `domain_forgotten`, `kuma_push_failed` | warning | no |

### Up and down logic (per VLAN)

- **Down** when incidents within `window` reach `threshold` (defaults: 3 in 60 seconds).
- **Down immediately** on an active fault: Sync lost, multiple leaders, or no PTP traffic seen at all after `startup_grace` (15 seconds).
- **Up** again after `stable` seconds (default 120) with no incident and no active fault.
- A silent domain is dropped after `forget_after` (default 600 seconds).
- For slow PTPv2 profiles the Sync timeout stretches to 3 × the interval advertised in the packet.

### Uptime Kuma

- Uses push monitors: `GET <push-url>?status=up|down&msg=...&ping=`. The query string on the pasted URL is discarded and rebuilt.
- Each VLAN can have its own `kuma_url`. The `kuma_url` in `[settings]` is an overall monitor, down when any VLAN is down.
- A heartbeat is sent every `heartbeat` seconds (default 30), and immediately on any status change. Set Kuma's Heartbeat Interval to roughly twice that, so Kuma also reports down if the script or host dies.

### Configuration

- Config file via `--config`; command-line options override `[settings]`.
- Per-VLAN sections accept `interface` (required), `kuma_url`, `threshold`, `window`, `stable`, `sync_timeout`, `forget_after`, `startup_grace`, `ignore_seq`.
- Single-network use without a config file: `--iface [LABEL=]NAME`.
- Each VLAN interface needs an IPv4 address in its VLAN; link-local 169.254.x.x is fine on a Dante-only VLAN.

## What has been tested

- **Scenario tests:** all 14 pass (steady state, sequence wrap, single miss, threshold then recovery, leader change, leader reboot, reordering, Sync outage, two leaders, PTPv2 grandmaster change, slow PTPv2 profile, no traffic).
- **End-to-end on Linux:** five interfaces, simulated leaders in a separate network namespace, a fake syslog receiver and a fake Kuma HTTP server. Syslog lines and up/down pushes were correct, with no cross-talk between interfaces.
- **CPU:** about 2.5 microseconds per packet; 0.43% of one core for five interfaces at roughly 24 packets per second.

## Not yet verified

1. **Real Dante hardware.** Everything so far used synthetic packets.
2. **PTPv1 byte offsets.** Written from memory of the 1588-2002 layout. Check against a Wireshark or tshark capture:
   - version: bytes 0–1; subdomain: bytes 4–19; source UUID: bytes 22–27; sequence: bytes 30–31; control: byte 32 (0 = Sync)
   - grandmaster UUID: bytes 54–59; stratum: byte 67; preferred flag: byte 77
3. **PTPv2 offsets.** Message type: low nibble of byte 0; domain: byte 4; clock identity: bytes 20–27; sequence: bytes 30–31; log interval: byte 33. Announce: priority1 byte 47, clock class byte 48, priority2 byte 52, grandmaster identity bytes 53–60.
4. **Sequence numbering.** The script assumes a Dante leader numbers Sync packets consecutively. If a healthy network produces constant `sync_missed`, that assumption is wrong; `ignore_seq = true` turns the check off.
5. **Real 802.1Q subinterfaces.** The test kernel had no VLAN support, so the five "VLANs" were separate virtual interfaces. The socket code treats both the same, but real VLAN interfaces are unexercised.
6. **Uptime Kuma itself.** Pushes were checked against a fake server, not a real instance.
7. **Default thresholds.** 3 incidents in 60 seconds, 120 seconds to recover and a 3-second Sync timeout are starting guesses to tune against real traffic.

## Suggested next steps

1. Create the five VLAN interfaces on the Debian host (for example `enp1s0.10` … `enp1s0.50`), each with an address, on a trunk port.
2. Run `sudo python3 ptp_watch.py -c ptp_watch.ini -v` and compare the reported leader per VLAN with what Dante Controller shows.
3. Capture a few seconds with `tcpdump -i <iface> udp port 319 or udp port 320 -w ptp.pcap` and confirm the offsets in items 2 and 3 above.
4. Tune thresholds, then install the systemd unit.

## Ideas discussed but not built

- Raw capture of Dante's proprietary status multicast (224.0.0.230–233, UDP 8700–8708), which is where mute and sync-lock state travels. The format is undocumented; the open-source `netaudio` project is the main reverse-engineering effort.
- Capture of Dante's optional PTP logging multicast (239.254.3.3, UDP 9998).
- Tracking followers by their PTPv1 Delay_Req messages (appeared, went quiet).
- mDNS presence logging of Dante devices with the `zeroconf` library.
- A "flight recorder" that keeps recent PTP packets in memory and writes a pcap when an incident fires.
- Periodic metrics (Sync inter-arrival, jitter) to SQLite, InfluxDB or Prometheus.
- Kernel receive timestamps (`SO_TIMESTAMPNS`) for more accurate timing.
- Merging Dante Controller's exported XML event log into the same timeline.
