"""Scenario tests for the PTP engine using synthetic packets and a fake clock."""
import logging
import types

from app.services import ptp as pw


def v1_sync(seq, gm=b"\x00\x1d\xc1\x11\x22\x33", sub=b"_DFLT"):
    b = bytearray(124)
    b[0:2] = (1).to_bytes(2, "big")
    b[4:4 + len(sub)] = sub
    b[20] = 1
    b[22:28] = gm
    b[30:32] = (seq & 0xFFFF).to_bytes(2, "big")
    b[32] = 0
    b[54:60] = gm
    b[67] = 4
    b[77] = 1
    return bytes(b)


def v1_delay_req(seq):
    b = bytearray(v1_sync(seq)); b[32] = 1
    return bytes(b)


def v2_hdr(mtype, seq, length, domain=0, cid=b"\x00\x1d\xc1\xff\xfe\x11\x22\x33", logiv=0xFD):
    b = bytearray(length)
    b[0] = mtype; b[1] = 2; b[4] = domain
    b[20:28] = cid; b[28:30] = (1).to_bytes(2, "big")
    b[30:32] = (seq & 0xFFFF).to_bytes(2, "big"); b[33] = logiv
    return b


def v2_sync(seq, **k):
    return bytes(v2_hdr(0, seq, 44, **k))


def v2_announce(seq, gm=b"\x00\x1d\xc1\xff\xfe\xaa\xbb\xcc", **k):
    b = v2_hdr(0xB, seq, 64, **k)
    b[47] = 128; b[48] = 248; b[52] = 128; b[53:61] = gm
    return bytes(b)


class Capture(logging.Handler):
    def __init__(self): super().__init__(); self.lines = []
    def emit(self, r): self.lines.append((r.levelname, r.getMessage()))
    def events(self, name): return [m for _, m in self.lines if "event=" + name in m]


def make(**over):
    cfg = dict(sync_timeout=3.0, threshold=3, window=60, stable=120.0,
               forget_after=600.0, startup_grace=15.0, ignore_seq=False)
    cfg.update(over)
    log = logging.getLogger("t%d" % id(over)); log.handlers.clear()
    log.setLevel(logging.INFO); cap = Capture(); log.addHandler(cap); log.propagate = False
    return pw.Monitor(types.SimpleNamespace(**cfg), log), cap


def run(mon, t0, secs, feed, step=0.25):
    """Advance the fake clock; feed(i, t) returns list of (bytes, src)."""
    status = None
    n = int(secs / step)
    for i in range(n):
        t = t0 + i * step
        for data, src in feed(i, t):
            p = pw.parse(data)
            if p: mon.on_packet(p, src, t)
        status = mon.tick(t)
    return t0 + n * step, status


A, B = "10.0.0.11", "10.0.0.22"


def test_parse():
    p = pw.parse(v1_sync(7))
    assert (p.version, p.domain, p.kind, p.seq) == ("v1", "_DFLT", "sync", 7)
    assert p.gm == "00:1d:c1:11:22:33" and "preferred=1" in p.detail
    assert pw.parse(v1_delay_req(7)) is None
    p = pw.parse(v2_sync(9, domain=5))
    assert (p.version, p.domain, p.kind, p.seq, p.log_interval) == ("v2", "5", "sync", 9, -3)
    p = pw.parse(v2_announce(1))
    assert p.kind == "announce" and p.gm == "00:1d:c1:ff:fe:aa:bb:cc" and "class=248" in p.detail
    assert pw.parse(b"\x00" * 10) is None and pw.parse(b"\xff" * 200) is None


def test_steady_is_up():
    mon, cap = make()
    t, st = run(mon, 0, 300, lambda i, t: [(v1_sync(i), A), (v2_sync(i), A)]
                + ([(v2_announce(i), A)] if i % 8 == 0 else []))
    assert st[0] == "up" and "v1/_DFLT leader " + A in st[1] and "v2/0" in st[1], st
    assert not [l for l in cap.lines if l[0] in ("WARNING", "ERROR")], cap.lines
    assert cap.events("leader_detected") and cap.events("grandmaster_detected")


def test_seq_wrap_no_incident():
    mon, cap = make()
    t, st = run(mon, 0, 60, lambda i, t: [(v1_sync(65500 + i), A)])
    assert st[0] == "up" and not cap.events("sync_missed")


def test_single_miss_logs_but_stays_up():
    mon, cap = make()
    t, st = run(mon, 0, 60, lambda i, t: [] if i == 40 else [(v1_sync(i), A)])
    assert st[0] == "up"
    assert len(cap.events("sync_missed")) == 1 and "missed=1" in cap.events("sync_missed")[0]


def test_threshold_down_then_recovers():
    mon, cap = make()
    drops = {40, 60, 80}
    t, st = run(mon, 0, 30, lambda i, t: [] if i in drops else [(v1_sync(i), A)])
    assert st[0] == "down" and "3 PTP incidents" in st[1], st
    assert len(cap.events("status_down")) == 1
    t, st = run(mon, t, 100, lambda i, t: [(v1_sync(1000 + i), A)])   # seq reset counted
    # still inside the 120 s quiet period
    assert st[0] == "down"
    t, st = run(mon, t, 60, lambda i, t: [(v1_sync(1400 + i), A)])
    assert st[0] == "up" and cap.events("status_up"), st


def test_ignore_seq():
    mon, cap = make(ignore_seq=True)
    t, st = run(mon, 0, 30, lambda i, t: [] if i in (40, 60, 80) else [(v1_sync(i), A)])
    assert st[0] == "up" and not cap.events("sync_missed")


def test_leader_change_single_incident():
    mon, cap = make()
    # A leads 20 s, then B takes over (1 s overlap), no Sync gap
    def feed(i, t):
        out = []
        if t < 21: out.append((v1_sync(i), A))
        if t >= 20: out.append((v1_sync(5000 + i, gm=b"\x00\x1d\xc1\x99\x88\x77"), B))
        return out
    t, st = run(mon, 0, 60, feed)
    assert st[0] == "up", st
    lc = cap.events("leader_change")
    assert len(lc) == 1 and "old=" + A in lc[0] and "new=" + B in lc[0], lc
    assert not cap.events("multiple_leaders") and not cap.events("sync_lost")
    assert "leader " + B in st[1]


def test_sync_lost_goes_down_and_needs_quiet_period():
    mon, cap = make()
    def feed(i, t):
        if 20 <= t < 220: return []            # 200 s outage
        return [(v1_sync(int(t * 4)), A)]
    t, st = run(mon, 0, 30, feed)
    assert st[0] == "down" and "no Sync" in st[1], st
    assert len(cap.events("sync_lost")) == 1
    t, st = run(mon, t, 200, feed)             # t=230: resumed 10 s ago
    assert cap.events("sync_resumed")
    assert st[0] == "down", "must not report up straight after a long outage"
    assert not cap.events("sync_missed"), "resume must not also count as missed packets"
    t, st = run(mon, t, 120, feed)
    assert st[0] == "up", st


def test_leader_reboot_sequence_goes_backwards():
    mon, cap = make()
    # leader restarts its counter from 0 after 20 s, with no gap in Sync
    t, st = run(mon, 0, 60, lambda i, t: [(v1_sync(30000 + i if t < 20 else i), A)])
    assert len(cap.events("sequence_reset")) == 1 and not cap.events("sync_lost"), cap.lines
    assert st[0] == "up"


def test_reordered_packets_ignored():
    mon, cap = make()
    def feed(i, t):
        if i == 40: return [(v1_sync(41), A)]
        if i == 41: return [(v1_sync(40), A)]
        return [(v1_sync(i), A)]
    t, st = run(mon, 0, 30, feed)
    # one early arrival is reported as a miss; the late one must not add more
    assert len(cap.events("sync_missed")) == 1 and not cap.events("sequence_reset"), cap.lines


def test_two_leaders_conflict():
    mon, cap = make()
    def feed(i, t):
        out = [(v1_sync(i), A)]
        if 20 <= t < 60: out.append((v1_sync(9000 + i), B))
        return out
    t, st = run(mon, 0, 40, feed)
    assert st[0] == "down" and "multiple leaders" in st[1], st
    assert len(cap.events("multiple_leaders")) == 1
    t, st = run(mon, t, 40, feed)
    assert cap.events("single_leader_again") and not cap.events("leader_change")
    t, st = run(mon, t, 130, feed)
    assert st[0] == "up", st


def test_v2_grandmaster_change():
    mon, cap = make()
    def feed(i, t):
        out = [(v2_sync(i), A)]
        if i % 8 == 0:
            gm = b"\x00\x1d\xc1\xff\xfe\xaa\xbb\xcc" if t < 30 else b"\x00\x0c\xec\xff\xfe\x01\x02\x03"
            out.append((v2_announce(i, gm=gm), A))
        return out
    t, st = run(mon, 0, 60, feed)
    gc = cap.events("grandmaster_change")
    assert len(gc) == 1 and "00:0c:ec:ff:fe:01:02:03" in gc[0] and st[0] == "up"


def test_slow_v2_profile_not_flagged():
    mon, cap = make()
    # logSyncInterval = 1 (one Sync every 2 s)
    t, st = run(mon, 0, 120, lambda i, t: [(v2_sync(i // 8, logiv=1), A)] if i % 8 == 0 else [])
    assert st[0] == "up" and not cap.events("sync_lost"), cap.lines


def test_no_traffic_and_forget():
    mon, cap = make()
    t, st = run(mon, 0, 20, lambda i, t: [])
    assert st[0] == "down" and "no PTP traffic" in st[1]
    mon, cap = make(forget_after=30.0)
    t, st = run(mon, 0, 60, lambda i, t: [(v1_sync(i), A)] if t < 10 else [])
    assert cap.events("domain_forgotten") and st[0] == "down" and "no PTP traffic" in st[1]


def test_domain_text_is_safe():
    p = pw.parse(v1_sync(1, sub=b'x" \nevent=evil'))
    assert p.domain == "x???event?evil"


def test_domains_and_senders_are_capped():
    mon, cap = make()
    for i in range(40):
        mon.on_packet(pw.parse(v2_sync(1, domain=i)), A, 0)
    for i in range(200):
        mon.on_packet(pw.parse(v2_sync(1)), "10.0.1.%d" % i, 0)
    assert len(mon.domains) == pw.MAX_DOMAINS and len(mon.domains["v2/0"].senders) == pw.MAX_SENDERS
    assert len(cap.events("limit_reached")) == 1


def test_outside_fault_and_snapshot():
    mon, cap = make()
    t, st = run(mon, 0, 30, lambda i, t: [(v1_sync(i), A)])
    snap = mon.snapshot(t)
    d = snap["domains"][0]
    assert not snap["down"] and d["leader"] == A and 3.8 < d["rate"] < 4.2 and d["senders"][0]["leader"]
    assert mon.tick(t, fault="no link on eth0")[0] == "down"
    assert mon.snapshot(t)["reason"] == "no link on eth0"


def test_announce_without_sync_is_not_healthy():
    mon, cap = make(forget_after=30.0)
    def feed(i, t):
        out = [(v2_announce(i), A)] if i % 8 == 0 else []
        return out + ([(v2_sync(i), A)] if t < 10 else [])
    t, st = run(mon, 0, 300, feed)
    assert st[0] == "down" and "no Sync seen, only Announce on v2/0" in st[1], st
    assert not cap.events("status_up")


def test_late_interface_at_boot_is_no_fault():
    mon, cap = make()
    assert mon.tick(0, fault="no link on eth0") == ("starting", "no link on eth0")
    t, st = run(mon, 2, 30, lambda i, t: [(v1_sync(i), A)])
    assert st[0] == "up" and not cap.events("status_down")
    mon, cap = make()
    mon.tick(0, fault="no link on eth0")
    assert mon.tick(16, fault="no link on eth0")[0] == "down"      # still so when the grace is over


def test_lower_sync_timeout_applies_at_once():
    mon, cap = make(sync_timeout=60.0)
    t, st = run(mon, 0, 30, lambda i, t: [(v1_sync(i), A)])
    mon.cfg.sync_timeout = 3.0
    t, st = run(mon, t, 5, lambda i, t: [])
    assert st[0] == "down" and "no Sync" in st[1]
