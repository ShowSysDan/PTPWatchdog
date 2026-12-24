#!/usr/bin/env python3
"""
ptp_watch.py - passive PTP watcher for Dante / AES67 networks.

Listens to PTPv1 and PTPv2 multicast on one or more interfaces (VLANs), and:
  * writes a syslog line when a Sync packet is missed, the leader or
    grandmaster changes, Sync stops, or two leaders are active at once
  * reports to Uptime Kuma push monitors: "down" when incidents pile up
    (or Sync is gone), "up" again once the network has been quiet for a while

Each VLAN is tracked separately and can have its own Kuma monitor; an
optional overall monitor is down whenever any VLAN is down.

Standard library only. Python 3.8+. Built for Linux (Debian); on other
systems it can watch a single interface.

Several VLANs, using a config file (see ptp_watch.example.ini):
  sudo python3 ptp_watch.py --config ptp_watch.ini

One network, from the command line:
  sudo python3 ptp_watch.py --iface enp1s0 --syslog 192.168.1.10:514 \
       --kuma-url "https://kuma.example.com/api/push/AbCdEf123?status=up&msg=OK&ping="

Notes:
  * --iface / interface= takes the OS interface name, e.g. enp1s0.20 for
    VLAN 20 on enp1s0. Each interface needs an IPv4 address in its VLAN;
    a 169.254.x.x link-local address is fine on a Dante-only VLAN.
  * Needs root: ports 319/320 are privileged and each socket is tied to
    its interface.
  * In Uptime Kuma, create "Push" monitors and set Heartbeat Interval to
    about twice the heartbeat setting (60 s for the default). Kuma then
    also goes down by itself if this script or its host dies.
  * This handles PTP over UDP/IPv4, which is what Dante and AES67 use.
    It does not capture raw-Ethernet PTP (ethertype 0x88F7, as in AVB).
"""

import argparse
import collections
import configparser
import ipaddress
import logging
import logging.handlers
import os
import selectors
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

PTP_GROUPS = ["224.0.1.129", "224.0.1.130", "224.0.1.131", "224.0.1.132"]
MAX_SEQ_GAP = 200          # larger jumps are treated as a sender restart
MAX_REORDER = 8            # packets this far behind are treated as reordered

Packet = collections.namedtuple(
    "Packet", "version domain kind seq clock_id gm detail log_interval")


# --------------------------------------------------------------------------
# Packet parsing
# --------------------------------------------------------------------------

def parse(data):
    """Return a Packet for PTPv1 Sync, PTPv2 Sync and PTPv2 Announce; else None."""
    if len(data) < 34:
        return None
    version = data[1] & 0x0F

    if version == 1:
        # IEEE 1588-2002: 40-byte header, control field 0 = Sync
        if len(data) < 80 or data[0] != 0 or data[32] != 0:
            return None
        domain = data[4:20].split(b"\0", 1)[0].decode("ascii", "replace")
        return Packet(
            version="v1",
            domain=domain or "?",
            kind="sync",
            seq=int.from_bytes(data[30:32], "big"),
            clock_id=data[22:28].hex(":"),
            gm=data[54:60].hex(":"),
            detail="stratum=%d preferred=%d" % (data[67], data[77]),
            log_interval=None,
        )

    if version == 2:
        # IEEE 1588-2008: 34-byte header
        msg_type = data[0] & 0x0F
        seq = int.from_bytes(data[30:32], "big")
        clock_id = data[20:28].hex(":")
        domain = str(data[4])
        if msg_type == 0x0:                                  # Sync
            log_iv = data[33] - 256 if data[33] > 127 else data[33]
            if not -7 <= log_iv <= 4:
                log_iv = None
            return Packet("v2", domain, "sync", seq, clock_id, None, "", log_iv)
        if msg_type == 0xB and len(data) >= 64:              # Announce
            return Packet(
                "v2", domain, "announce", seq, clock_id,
                data[53:61].hex(":"),
                "prio1=%d class=%d prio2=%d" % (data[47], data[48], data[52]),
                None,
            )
    return None


# --------------------------------------------------------------------------
# State tracking
# --------------------------------------------------------------------------

class Sender:
    __slots__ = ("seq", "last_seen", "gm", "detail")

    def __init__(self):
        self.seq = None
        self.last_seen = 0.0
        self.gm = None
        self.detail = ""


class Domain:
    def __init__(self, name):
        self.name = name            # e.g. "v1/_DFLT" or "v2/0"
        self.leader = None          # source IP of the device sending Sync
        self.gm = None              # grandmaster ID as last reported by the leader
        self.senders = {}           # ip -> Sender
        self.rival_since = None     # when a second Sync sender first overlapped
        self.conflict = False       # two leaders active for longer than a handover
        self.lost = False           # leader has stopped sending Sync
        self.lost_since = 0.0
        self.timeout = 0.0          # effective Sync timeout for this domain


class Monitor:
    def __init__(self, cfg, log):
        self.cfg = cfg
        self.log = log
        self.domains = {}
        self.incidents = collections.deque()    # times of recent incidents
        self.last_incident_msg = ""
        self.last_bad = None                    # last time anything was wrong
        self.down = False
        self.down_reason = ""
        self.started = None
        self.packets = 0

    # ---- helpers ---------------------------------------------------------

    def _incident(self, now, msg):
        self.incidents.append(now)
        self.last_bad = now
        self.last_incident_msg = msg
        self.log.warning(msg)

    def _timeout(self, pkt):
        t = self.cfg.sync_timeout
        if pkt.log_interval is not None:        # slow PTPv2 profiles need longer
            t = max(t, 3.0 * (2.0 ** pkt.log_interval))
        return t

    def _set_leader(self, d, ip, now, old=None):
        s = d.senders[ip]
        d.leader, d.gm = ip, s.gm
        d.rival_since, d.conflict = None, False
        if d.lost:
            d.lost = False
        gm = s.gm or "unknown"
        if old is None:
            self.log.info("event=leader_detected domain=%s leader=%s gm=%s %s",
                          d.name, ip, gm, s.detail)
        else:
            self._incident(now, "event=leader_change domain=%s old=%s new=%s gm=%s %s"
                           % (d.name, old, ip, gm, s.detail))

    # ---- packet input ----------------------------------------------------

    def on_packet(self, pkt, src, now):
        self.packets += 1
        name = "%s/%s" % (pkt.version, pkt.domain)
        d = self.domains.get(name)
        if d is None:
            d = self.domains[name] = Domain(name)
            d.timeout = self.cfg.sync_timeout
            self.log.info("event=domain_seen domain=%s", name)

        s = d.senders.get(src)
        if s is None:
            s = d.senders[src] = Sender()

        if pkt.kind == "announce":              # PTPv2: grandmaster info only
            s.gm, s.detail = pkt.gm, pkt.detail
            self._check_gm(d, src, now)
            return

        # ---- Sync ----
        d.timeout = max(d.timeout, self._timeout(pkt))
        resumed = d.lost and src == d.leader
        if resumed:
            d.lost = False
            self.log.info("event=sync_resumed domain=%s leader=%s gap=%.1fs",
                          d.name, src, now - s.last_seen)

        if s.seq is not None and not resumed:
            delta = (pkt.seq - s.seq) & 0xFFFF
            if delta == 0 or delta >= 0x10000 - MAX_REORDER:
                s.last_seen = now
                return                          # duplicate or slightly out of order
            if delta > 1 and src == d.leader and not self.cfg.ignore_seq:
                if delta <= MAX_SEQ_GAP:
                    self._incident(now, "event=sync_missed domain=%s leader=%s missed=%d"
                                   % (d.name, src, delta - 1))
                else:
                    self._incident(now, "event=sequence_reset domain=%s leader=%s"
                                   % (d.name, src))
        s.seq = pkt.seq
        s.last_seen = now
        if pkt.gm is not None:                  # PTPv1 carries it in Sync
            s.gm, s.detail = pkt.gm, pkt.detail
            self._check_gm(d, src, now)

        self._review(d, now)

    def _check_gm(self, d, src, now):
        if src != d.leader:
            return
        s = d.senders[src]
        if d.gm is None:
            d.gm = s.gm
            self.log.info("event=grandmaster_detected domain=%s leader=%s gm=%s %s",
                          d.name, src, s.gm, s.detail)
        elif s.gm != d.gm:
            self._incident(now, "event=grandmaster_change domain=%s leader=%s old=%s new=%s %s"
                           % (d.name, src, d.gm, s.gm, s.detail))
            d.gm = s.gm

    # ---- periodic review -------------------------------------------------

    def _review(self, d, now):
        """Work out who the leader is and whether the domain is healthy."""
        active = [ip for ip, s in d.senders.items()
                  if s.seq is not None and now - s.last_seen <= d.timeout]

        if d.leader is None:
            if active:
                self._set_leader(d, active[0], now)
            return

        leader_active = d.leader in active
        rivals = [ip for ip in active if ip != d.leader]

        if not leader_active and rivals:
            # old leader has gone quiet and someone else is sending Sync
            new = max(rivals, key=lambda ip: d.senders[ip].last_seen)
            self._set_leader(d, new, now, old=d.leader)
        elif leader_active and rivals:
            # overlap: normal for a moment during a handover, a fault if it lasts
            if d.rival_since is None:
                d.rival_since = now
            elif not d.conflict and now - d.rival_since > 2 * d.timeout:
                d.conflict = True
                self._incident(now, "event=multiple_leaders domain=%s leaders=%s"
                               % (d.name, ",".join(sorted(active))))
        else:
            if d.conflict:
                d.conflict = False
                self.log.info("event=single_leader_again domain=%s leader=%s",
                              d.name, d.leader)
            d.rival_since = None

        if not leader_active and not rivals and not d.lost:
            d.lost = True
            d.lost_since = d.senders[d.leader].last_seen
            self._incident(now, "event=sync_lost domain=%s leader=%s silent=%.1fs"
                           % (d.name, d.leader, now - d.lost_since))

    def tick(self, now):
        """Call a few times per second. Returns (status, message) for Kuma."""
        if self.started is None:
            self.started = now
        for name in list(self.domains):
            d = self.domains[name]
            self._review(d, now)
            for ip in [ip for ip, s in d.senders.items()
                       if ip != d.leader and now - s.last_seen > 10 * d.timeout]:
                del d.senders[ip]
            if d.lost and now - d.lost_since > self.cfg.forget_after:
                self.log.warning("event=domain_forgotten domain=%s silent=%.0fs",
                                 name, now - d.lost_since)
                del self.domains[name]
        return self._evaluate(now)

    def _evaluate(self, now):
        cfg = self.cfg
        while self.incidents and now - self.incidents[0] > cfg.window:
            self.incidents.popleft()

        faults = []
        for d in self.domains.values():
            if d.lost:
                faults.append("%s no Sync for %.0fs" % (d.name, now - d.lost_since))
            if d.conflict:
                faults.append("%s multiple leaders" % d.name)
        if not self.domains and now - self.started > cfg.startup_grace:
            faults.append("no PTP traffic seen")
        if faults:
            self.last_bad = now

        if not self.down:
            reason = None
            if faults:
                reason = "; ".join(faults)
            elif len(self.incidents) >= cfg.threshold:
                reason = "%d PTP incidents in %ds" % (len(self.incidents), cfg.window)
            if reason:
                self.down = True
                self.down_reason = reason
                self.log.error("event=status_down reason=\"%s\"", reason)
        else:
            if faults:
                self.down_reason = "; ".join(faults)
            quiet = now - (self.last_bad if self.last_bad is not None else self.started)
            if not faults and quiet >= cfg.stable:
                self.down = False
                self.incidents.clear()
                self.log.info("event=status_up quiet=%.0fs", quiet)

        if self.down:
            msg = "PTP unstable: " + self.down_reason
            if self.last_incident_msg:
                msg += " | last: " + self.last_incident_msg
            return "down", msg[:250]
        leaders = ", ".join("%s leader %s" % (d.name, d.leader)
                            for d in sorted(self.domains.values(), key=lambda d: d.name))
        return "up", ("PTP stable: " + leaders if leaders else "starting")[:250]


# --------------------------------------------------------------------------
# Uptime Kuma push (runs in its own thread so HTTP never delays packet handling)
# --------------------------------------------------------------------------

class KumaNotifier(threading.Thread):
    def __init__(self, push_url, heartbeat, log, insecure=False):
        super().__init__(daemon=True)
        parts = urllib.parse.urlsplit(push_url)
        self.base = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        self.heartbeat = heartbeat
        self.log = log
        self.ctx = ssl._create_unverified_context() if insecure else None
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._status = None
        self._msg = ""
        self._failing = False

    def update(self, status, msg):
        with self._lock:
            changed = status != self._status
            self._status, self._msg = status, msg
        if changed:
            self._wake.set()

    def _push(self, status, msg):
        url = self.base + "?" + urllib.parse.urlencode(
            {"status": status, "msg": msg, "ping": ""})
        try:
            with urllib.request.urlopen(url, timeout=10, context=self.ctx) as r:
                r.read()
            if self._failing:
                self.log.info("event=kuma_push_recovered")
                self._failing = False
            return True
        except Exception as e:                      # noqa: BLE001 - keep running
            if not self._failing:
                self.log.warning("event=kuma_push_failed error=\"%s\"", e)
                self._failing = True
            return False

    def run(self):
        sent_status, next_due = None, 0.0
        while True:
            self._wake.wait(timeout=1.0)
            self._wake.clear()
            with self._lock:
                status, msg = self._status, self._msg
            if status is None:
                continue
            now = time.monotonic()
            if status != sent_status or now >= next_due:
                if self._push(status, msg):
                    sent_status, next_due = status, now + self.heartbeat
                else:
                    next_due = now + 5.0            # retry soon


# --------------------------------------------------------------------------
# Sockets: one pair (ports 319 and 320) per interface. On Linux each socket
# is tied to its interface, so every VLAN's traffic stays separate.
# --------------------------------------------------------------------------

IS_LINUX = sys.platform.startswith("linux")
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def open_socket(port, vlan, groups):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if IS_LINUX:
        if vlan.ifindex:
            s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE,
                         vlan.interface.encode() + b"\0")
    elif hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.bind(("", port))
    for g in groups:
        if vlan.ifindex:        # struct ip_mreqn: join by interface index
            mreq = (socket.inet_aton(g) + socket.inet_aton("0.0.0.0")
                    + struct.pack("@i", vlan.ifindex))
        else:                   # struct ip_mreq: join by interface address
            mreq = socket.inet_aton(g) + socket.inet_aton(vlan.ip)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError as e:
            raise OSError("cannot join %s on %s: %s" % (g, vlan.interface, e)) from e
    s.setblocking(False)
    return s


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

DEFAULTS = dict(
    syslog=None, syslog_tcp=False, syslog_facility="local0",
    kuma_url=None, kuma_insecure=False, heartbeat=30.0,
    threshold=3, window=60, stable=120.0, sync_timeout=3.0,
    forget_after=600.0, startup_grace=15.0, ignore_seq=False,
)
PER_VLAN = ("threshold", "window", "stable", "sync_timeout", "forget_after",
            "startup_grace", "ignore_seq", "kuma_url")


def _cast(key, value):
    kind = type(DEFAULTS[key])
    if value is None or isinstance(value, kind) and kind is not int:
        return value
    if kind is bool:
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if DEFAULTS[key] is None:
        return str(value).strip() or None
    return kind(value)


class Vlan:
    def __init__(self, label, interface, cfg):
        self.label, self.interface, self.cfg = label, interface, cfg
        self.ifindex, self.ip = None, None
        try:
            self.ip = str(ipaddress.IPv4Address(interface))
        except ValueError:
            try:
                self.ifindex = socket.if_nametoindex(interface)
            except OSError:
                sys.exit("VLAN '%s': no interface named '%s' on this machine"
                         % (label, interface))
        self.monitor = None
        self.kuma = None


class VlanLog(logging.LoggerAdapter):
    def process(self, msg, kwargs):
        return "vlan=%s %s" % (self.extra["vlan"], msg), kwargs


def load_settings(args):
    cfg = dict(DEFAULTS)
    vlan_specs = []                                 # (label, interface, overrides)
    if args.config:
        ini = configparser.ConfigParser(interpolation=None)
        if not ini.read(args.config):
            sys.exit("Cannot read config file %s" % args.config)
        if ini.has_section("settings"):
            for k, v in ini["settings"].items():
                if k not in DEFAULTS:
                    sys.exit("Unknown setting '%s' in [settings]" % k)
                cfg[k] = _cast(k, v)
        for section in ini.sections():
            if not section.lower().startswith("vlan"):
                continue
            label = section[4:].strip() or section
            sec = dict(ini[section])
            iface = sec.pop("interface", None)
            if not iface:
                sys.exit("[%s] needs an 'interface =' line" % section)
            bad = [k for k in sec if k not in PER_VLAN]
            if bad:
                sys.exit("Unknown setting '%s' in [%s]" % (bad[0], section))
            vlan_specs.append((label, iface.strip(), {k: _cast(k, v) for k, v in sec.items()}))
    for k in DEFAULTS:                              # command line wins
        v = getattr(args, k, None)
        if v is not None and v is not False:
            cfg[k] = _cast(k, v)
    for spec in args.iface or []:
        label, sep, iface = spec.partition("=")
        if not sep:
            label, iface = spec, spec
        vlan_specs.append((label, iface, {}))
    if not vlan_specs:
        sys.exit("Nothing to watch: give --iface NAME or a config file with [vlan ...] sections")

    vlans = []
    for label, iface, over in vlan_specs:
        vcfg = dict(cfg)
        vcfg["kuma_url"] = None                     # the global URL is the overall monitor
        vcfg.update(over)
        vlans.append(Vlan(label, iface, argparse.Namespace(**vcfg)))
    if len(set(v.label for v in vlans)) != len(vlans):
        sys.exit("VLAN labels must be unique")
    if len(vlans) > 1:
        if not IS_LINUX:
            sys.exit("Watching several interfaces at once needs Linux")
        if any(v.ifindex is None for v in vlans):
            sys.exit("With more than one VLAN, give interface names (e.g. enp1s0.20), "
                     "not IP addresses")
    return argparse.Namespace(**cfg), vlans


def setup_logging(cfg, verbose):
    log = logging.getLogger("ptp-watch")
    log.setLevel(logging.INFO)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    console.setLevel(logging.INFO if verbose else logging.WARNING)
    log.addHandler(console)
    if cfg.syslog:
        host, _, port = cfg.syslog.partition(":")
        h = logging.handlers.SysLogHandler(
            address=(host, int(port or 514)),
            facility=cfg.syslog_facility,
            socktype=socket.SOCK_STREAM if cfg.syslog_tcp else socket.SOCK_DGRAM)
        h.append_nul = False
        h.setFormatter(logging.Formatter("ptp-watch: %(message)s"
                                         + ("\n" if cfg.syslog_tcp else "")))
        log.addHandler(h)
    return log


def build_parser():
    p = argparse.ArgumentParser(
        description="Watch PTPv1/v2 traffic on one or more VLANs; log incidents to "
                    "syslog and report stability to Uptime Kuma push monitors. "
                    "Command-line options override the config file.")
    p.add_argument("--config", "-c", help="config file (INI) with [settings] and [vlan NAME] sections")
    p.add_argument("--iface", action="append", metavar="[LABEL=]NAME",
                   help="interface to watch, e.g. enp1s0.20 or stage=enp1s0.20; repeatable")
    p.add_argument("--syslog", metavar="HOST[:PORT]",
                   help="syslog server (UDP 514 unless a port is given)")
    p.add_argument("--syslog-tcp", action="store_true", default=None, help="use TCP for syslog")
    p.add_argument("--syslog-facility", help="syslog facility (default local0)")
    p.add_argument("--kuma-url", default=os.environ.get("KUMA_PUSH_URL"),
                   help="push URL of the overall Uptime Kuma monitor (down if any VLAN is down)")
    p.add_argument("--kuma-insecure", action="store_true", default=None,
                   help="skip TLS certificate checks for Kuma (self-signed cert)")
    p.add_argument("--heartbeat", type=float, help="seconds between Kuma heartbeats (default 30)")
    p.add_argument("--threshold", type=int,
                   help="incidents within the window that mark PTP down (default 3)")
    p.add_argument("--window", type=int,
                   help="seconds over which incidents are counted (default 60)")
    p.add_argument("--stable", type=float,
                   help="quiet seconds needed before reporting up again (default 120)")
    p.add_argument("--sync-timeout", type=float,
                   help="seconds without Sync before a leader counts as gone (default 3)")
    p.add_argument("--forget-after", type=float,
                   help="drop a silent PTP domain after this many seconds (default 600)")
    p.add_argument("--startup-grace", type=float,
                   help="seconds to wait for first PTP traffic (default 15)")
    p.add_argument("--ignore-seq", action="store_true", default=None,
                   help="do not treat Sync sequence gaps as missed packets")
    p.add_argument("--ports", default="319,320", help=argparse.SUPPRESS)
    p.add_argument("-v", "--verbose", action="store_true",
                   help="also print informational events to the console")
    return p


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------

def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg, vlans = load_settings(args)
    log = setup_logging(cfg, args.verbose)

    sel = selectors.DefaultSelector()
    try:
        for v in vlans:
            for port in (int(x) for x in args.ports.split(",")):
                sel.register(open_socket(port, v, PTP_GROUPS), selectors.EVENT_READ, v)
    except PermissionError:
        sys.exit("Cannot open the PTP ports (319/320): run with sudo or as a root service.")
    except OSError as e:
        sys.exit("Cannot open PTP sockets: %s" % e)

    for v in vlans:
        v.monitor = Monitor(v.cfg, VlanLog(log, {"vlan": v.label}))
        if v.cfg.kuma_url:
            v.kuma = KumaNotifier(v.cfg.kuma_url, cfg.heartbeat, log, cfg.kuma_insecure)
            v.kuma.start()
    overall = None
    if cfg.kuma_url:
        overall = KumaNotifier(cfg.kuma_url, cfg.heartbeat, log, cfg.kuma_insecure)
        overall.start()

    log.info("event=started vlans=%s", ",".join("%s(%s)" % (v.label, v.interface) for v in vlans))
    started = time.monotonic()
    grace = max(v.cfg.startup_grace for v in vlans)
    next_tick = 0.0
    try:
        while True:
            ready = sel.select(timeout=0.25)
            now = time.monotonic()
            for key, _ in ready:
                sock, v = key.fileobj, key.data
                while True:
                    try:
                        data, addr = sock.recvfrom(2048)
                    except BlockingIOError:
                        break
                    pkt = parse(data)
                    if pkt:
                        v.monitor.on_packet(pkt, addr[0], now)
            if now >= next_tick:
                next_tick = now + 0.25
                down = []
                for v in vlans:
                    status, msg = v.monitor.tick(now)
                    if status == "down":
                        down.append(v.label)
                    if v.kuma and now - started >= v.cfg.startup_grace:
                        v.kuma.update(status, msg)
                if overall and now - started >= grace:
                    if down:
                        overall.update("down", "PTP unstable on: " + ", ".join(down))
                    else:
                        overall.update("up", "PTP stable on %d VLAN%s"
                                       % (len(vlans), "" if len(vlans) == 1 else "s"))
    except KeyboardInterrupt:
        log.info("event=stopped")


if __name__ == "__main__":
    main()
