"""
The PTP engine: packet parsing and per-network leader / incident tracking.

Pure logic, no sockets, no Flask, no database: feed it packets and a clock
(tests/test_ptp.py does so with synthetic ones). It started as ptp_watch.py,
see docs/HANDOFF.md for the protocol facts and the up / down rules.

The byte offsets were checked against Wireshark's PTP dissector
(epan/dissectors/packet-ptp.c).

Packets come from the network and are untrusted: text from them is cut to
safe characters, and the number of domains and senders tracked is capped.
"""
import collections
import re

PTP_GROUPS = ["224.0.1.129", "224.0.1.130", "224.0.1.131", "224.0.1.132"]
MAX_SEQ_GAP = 200          # larger jumps are treated as a sender restart
MAX_REORDER = 8            # packets this far behind are treated as reordered
MAX_DOMAINS = 16           # per network; anything beyond is ignored
MAX_SENDERS = 64           # per domain
MAX_INCIDENTS = 1000       # remembered per network; the threshold can't be set higher
RATE_S = 10.0              # Sync rate is measured over this long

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
        # Free text from the network: nothing that could forge a log line.
        domain = re.sub(r"[^A-Za-z0-9_.-]", "?",
                        data[4:20].split(b"\0", 1)[0].decode("latin-1"))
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
    __slots__ = ("seq", "last_seen", "gm", "detail", "log_interval")

    def __init__(self):
        self.seq = None
        self.last_seen = 0.0
        self.gm = None
        self.detail = ""
        self.log_interval = None    # PTPv2: how often it says it sends Sync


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
        self.leader_since = None
        self.syncs = 0              # leader Syncs since rate_from
        self.rate_from = None
        self.rate = None            # leader Syncs per second


class Monitor:
    def __init__(self, cfg, log):
        self.cfg = cfg
        self.log = log
        self.domains = {}
        self.incidents = collections.deque(maxlen=MAX_INCIDENTS)    # times of recent incidents
        self.last_incident_msg = ""
        self.last_bad = None                    # last time anything was wrong
        self.down = False
        self.down_reason = ""
        self.started = None
        self.packets = 0
        self.limit_logged = False

    # ---- helpers ---------------------------------------------------------

    def _incident(self, now, msg):
        self.incidents.append(now)
        self.last_bad = now
        self.last_incident_msg = msg
        self.log.warning(msg)

    def _limit(self, what, n):
        if not self.limit_logged:
            self.limit_logged = True
            self.log.warning("event=limit_reached what=%s max=%d", what, n)

    def _timeout(self, s):
        t = self.cfg.sync_timeout
        if s.log_interval is not None:          # slow PTPv2 profiles need longer
            t = max(t, 3.0 * (2.0 ** s.log_interval))
        return t

    def _set_leader(self, d, ip, now, old=None):
        s = d.senders[ip]
        d.leader, d.gm, d.leader_since = ip, s.gm, now
        d.syncs, d.rate_from, d.rate = 0, now, None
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
            if len(self.domains) >= MAX_DOMAINS:
                self._limit("domains", MAX_DOMAINS)
                return
            d = self.domains[name] = Domain(name)
            d.timeout = self.cfg.sync_timeout
            self.log.info("event=domain_seen domain=%s", name)

        s = d.senders.get(src)
        if s is None:
            if len(d.senders) >= MAX_SENDERS:
                self._limit("senders", MAX_SENDERS)
                return
            s = d.senders[src] = Sender()
            s.last_seen = now

        if pkt.kind == "announce":              # PTPv2: grandmaster info only
            s.gm, s.detail = pkt.gm, pkt.detail
            if s.seq is None:
                s.last_seen = now
            self._check_gm(d, src, now)
            return

        # ---- Sync ----
        s.log_interval = pkt.log_interval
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
        if src == d.leader:
            d.syncs += 1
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
                  if s.seq is not None and now - s.last_seen <= self._timeout(s)]
        d.timeout = max([self._timeout(d.senders[ip]) for ip in active
                         + ([d.leader] if d.leader in d.senders else [])]
                        or [self.cfg.sync_timeout])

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

    def tick(self, now, fault=None):
        """Call a few times per second. Returns (status, message); the status is
        "starting" until the startup grace is over, then "up" or "down".
        fault: something wrong outside PTP itself, such as a missing interface."""
        if self.started is None:
            self.started = now
        for name in list(self.domains):
            d = self.domains[name]
            self._review(d, now)
            if d.rate_from is not None and now - d.rate_from >= RATE_S:
                d.rate = d.syncs / (now - d.rate_from)
                d.syncs, d.rate_from = 0, now
            for ip in [ip for ip, s in d.senders.items()
                       if ip != d.leader and now - s.last_seen > 10 * d.timeout]:
                del d.senders[ip]
            if d.leader is None and not d.senders:  # announced itself, never sent Sync, gone
                del self.domains[name]
                continue
            if d.lost and now - d.lost_since > self.cfg.forget_after:
                self.log.warning("event=domain_forgotten domain=%s silent=%.0fs",
                                 name, now - d.lost_since)
                del self.domains[name]
        return self._evaluate(now, fault)

    def _evaluate(self, now, fault):
        cfg = self.cfg
        while self.incidents and now - self.incidents[0] > cfg.window:
            self.incidents.popleft()

        # At boot an interface or its link can be a little late: not a fault yet.
        starting = now - self.started <= cfg.startup_grace
        faults = [fault] if fault and not (starting and not self.down) else []
        for d in self.domains.values():
            if d.lost:
                faults.append("%s no Sync for %.0fs" % (d.name, now - d.lost_since))
            if d.conflict:
                faults.append("%s multiple leaders" % d.name)
        if not fault and not starting and not any(d.leader for d in self.domains.values()):
            faults.append("no PTP traffic seen" if not self.domains else
                          "no Sync seen, only Announce on " + ", ".join(sorted(self.domains)))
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
                            for d in sorted(self.domains.values(), key=lambda d: d.name) if d.leader)
        if starting:
            return "starting", (fault or leaders)[:250]
        return "up", ("PTP stable: " + leaders)[:250]

    # ---- for the web pages -------------------------------------------------

    def snapshot(self, now):
        """Plain data describing the current state (seconds ago, not clock times)."""
        return {
            "down": self.down,
            "reason": self.down_reason if self.down else "",
            "incidents": len(self.incidents),
            "last_incident": self.last_incident_msg,
            "quiet": None if self.last_bad is None else now - self.last_bad,
            "packets": self.packets,
            "domains": [{
                "name": d.name, "leader": d.leader, "gm": d.gm,
                "detail": d.senders[d.leader].detail if d.leader in d.senders else "",
                "lost": d.lost, "conflict": d.conflict, "rate": 0.0 if d.lost else d.rate,
                "leader_for": None if d.leader_since is None else now - d.leader_since,
                "senders": [{"ip": ip, "gm": s.gm, "detail": s.detail, "leader": ip == d.leader,
                             "syncing": s.seq is not None, "ago": now - s.last_seen}
                            for ip, s in sorted(d.senders.items())],
            } for d in sorted(self.domains.values(), key=lambda d: d.name)],
        }
