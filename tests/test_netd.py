"""The root helper, with the commands it runs replaced by a small fake."""
import json
import re

import pytest

from app.__version__ import __version__

MAC = "52:54:00:aa:00:01"


class FakeSystem:
    """Enough of ip, ufw and ifup for the helper's logic."""

    def __init__(self, mod, monkeypatch):
        self.mod, self.calls, self.fail = mod, [], set()
        self.ipt = ["-P INPUT ACCEPT", "-P OUTPUT ACCEPT", "-N ufw-before-input", "-N ufw-before-output",
                    "-A INPUT -j ufw-before-input", "-A OUTPUT -j ufw-before-output"]
        self.ufw, self.used = [], {}                       # used: address -> MAC of another device
        self.links = {
            "lo": {"ifname": "lo", "link_type": "loopback", "flags": ["UP"], "addr_info": []},
            "eth0": {"ifname": "eth0", "link_type": "ether", "address": MAC, "flags": ["UP"],
                     "addr_info": [{"family": "inet", "local": "10.0.0.5", "prefixlen": 24}]}}
        monkeypatch.setattr(mod, "run", self.run)
        monkeypatch.setattr(mod, "which", lambda name: "/bin/" + name if name in ("ufw", "ifup") else None)
        monkeypatch.setattr(mod, "has_carrier", lambda name: name in self.links)
        monkeypatch.setattr(mod, "arp_probe", lambda name, ip, **kw: self.used.get(ip))
        monkeypatch.setattr(mod, "linklocal_candidates",
                            lambda name: iter(["169.254.9.1", "169.254.9.2"]))
        monkeypatch.setattr(mod.time, "sleep", lambda s: None)

    def run(self, argv, timeout=20, check=True):
        self.calls.append(" ".join(argv))
        if argv[0] in self.fail:
            if check:
                raise self.mod.NetError("%s failed" % argv[0])
            return 1, ""
        out = getattr(self, "_" + argv[0])(argv[1:]) or ""
        return out if check else (0, out)

    def _ip(self, a):
        if a[0] == "-json":
            if "route" in a:
                return json.dumps([{"gateway": "10.0.0.1"}])
            return json.dumps(list(self.links.values()))
        if a[:2] == ["link", "add"]:
            self.links[a[5]] = {"ifname": a[5], "link": a[3], "link_type": "ether", "address": MAC,
                                "flags": [], "addr_info": [],
                                "linkinfo": {"info_kind": "vlan", "info_data": {"id": int(a[9])}}}
        elif a[:2] == ["link", "del"]:
            del self.links[a[3]]
        elif a[:2] == ["link", "set"]:
            self.links[a[3]]["flags"] = ["UP"]
        elif a[:2] == ["address", "add"]:
            host, plen = a[2].split("/")
            assert a[-1] == "noprefixroute"
            self.links[a[6]]["addr_info"].append({"family": "inet", "local": host, "prefixlen": int(plen)})
        elif a[:2] == ["address", "del"]:
            info = self.links[a[4]]["addr_info"]
            info[:] = [x for x in info if "%s/%d" % (x["local"], x["prefixlen"]) != a[2]]

    def _ufw(self, a):
        if a[:2] == ["show", "added"]:
            return "Added user rules:\n" + "".join("ufw %s\n" % r for r in self.ufw)
        if a[0] == "status":
            return "Status: active"
        if a[0] == "prepend":
            i = a.index("comment")
            # like the real one: one rule per interface and port, whatever its action
            if " ".join(a[2:i]) in [r.split(" comment ")[0].split(" ", 1)[1] for r in self.ufw]:
                return "Skipping inserting existing rule"
            self.ufw.insert(0, "%s comment '%s'" % (" ".join(a[1:i]), a[i + 1]))
        elif a[0] == "delete":
            text = " ".join(a[1:])
            self.ufw[:] = [r for r in self.ufw if r.split(" comment ")[0] != text]

    def _iptables(self, a):
        assert a[:2] == ["-w", "5"]
        a = a[2:]
        if a[0] == "-S":
            return "\n".join(self.ipt)
        if a[0] == "-F":
            self.ipt = [r for r in self.ipt if not r.startswith("-A %s " % a[1])]
        elif a[0] == "-D":
            self.ipt.remove(" ".join(["-A"] + a[1:]))
        elif a[0] == "-I":
            first = [i for i, r in enumerate(self.ipt) if r.startswith("-A")][0]
            self.ipt.insert(first, " ".join(["-A", a[1]] + a[3:]))
        else:
            self.ipt.append(" ".join(a))

    def fenced(self, hook="INPUT"):
        """Interfaces that meet our chain before UFW's."""
        out = []
        for r in self.ipt:
            if r.startswith("-A %s -j ufw-" % hook):
                break
            if r.startswith("-A %s " % hook):
                assert r.endswith("-j ptpwatchdog-" + ("in" if hook == "INPUT" else "out"))
                out.append(r.split()[3])
        return out

    def _ifup(self, a):
        pass

    _ifdown = _ifup

    def tags(self):
        return [m for r in self.ufw for m in re.findall(r"comment '(.*)'", r)]


@pytest.fixture
def sys_(netd, monkeypatch):
    return FakeSystem(netd, monkeypatch)


@pytest.fixture
def daemon(netd, sys_):
    netd.save_config(dict(netd.DEFAULT_CONFIG, mgmt="eth0", client_user="root"))
    d = netd.Netd()
    d.start()
    return d


def ask(d, op, **kw):
    return d.handle(dict(kw, op=op))


def test_version_matches_app(netd):
    assert netd.VERSION == __version__


def test_management_rules_at_start(daemon, sys_):
    assert sys_.tags() == ["ptpwatchdog/allow/eth0/ssh/22", "ptpwatchdog/allow/eth0/ui/5080"]


def test_vlan_lifecycle(netd, daemon, sys_):
    sys_.ufw.append("allow 22/tcp")                        # somebody's own broad rule
    r = ask(daemon, "vlan_add", parent="eth0", vlan_id=10, mode="linklocal")
    assert r == {"ok": True, "result": {"name": "eth0.10", "state": "ok", "detail": "169.254.9.1/16"}}
    assert "ptpwatchdog/deny/eth0.10" in sys_.tags()
    assert ask(daemon, "listen_set", interfaces=["eth0.10"])["ok"]
    vlan = [t for t in sys_.tags() if "eth0.10" in t]
    assert vlan == ["ptpwatchdog/allow/eth0.10/ptp", "ptpwatchdog/allow/eth0.10/igmp",
                    "ptpwatchdog/deny/eth0.10"]
    rules = [r.split(" comment ")[0] for r in sys_.ufw]
    assert rules.index("deny in on eth0.10") < rules.index("allow 22/tcp")

    # someone deletes the interface: it comes back
    del sys_.links["eth0.10"]
    daemon.reconcile()
    assert netd.ipv4_of(sys_.links["eth0.10"]) == ["169.254.9.1/16"]
    # a new daemon (reboot) knows it too
    del sys_.links["eth0.10"]
    netd.Netd().start()
    assert "eth0.10" in sys_.links

    assert ask(daemon, "vlan_remove", name="eth0.10")["ok"]
    assert "eth0.10" not in sys_.links and not [t for t in sys_.tags() if "eth0.10" in t]
    assert "allow 22/tcp" in sys_.ufw


def test_steady_state_changes_nothing(daemon, sys_):
    ask(daemon, "vlan_add", parent="eth0", vlan_id=10, mode="linklocal")
    ask(daemon, "listen_set", interfaces=["eth0", "eth0.10"])
    daemon.reconcile()
    sys_.calls.clear()
    daemon.reconcile()
    assert not [c for c in sys_.calls if "-json" not in c and c not in ("ufw show added", "iptables -w 5 -S")], sys_.calls


def test_addresses_in_use_are_never_taken(netd, daemon, sys_):
    sys_.used = {"10.1.0.9": "00:1d:c1:00:00:01", "169.254.9.1": "00:1d:c1:00:00:02"}
    r = ask(daemon, "vlan_add", parent="eth0", vlan_id=11, mode="static", address="10.1.0.9/24")
    assert not r["ok"] and "00:1d:c1:00:00:01" in r["error"]
    assert "eth0.11" not in sys_.links and daemon.cfg["vlans"] == []
    r = ask(daemon, "vlan_add", parent="eth0", vlan_id=11, mode="linklocal")
    assert r["result"]["detail"] == "169.254.9.2/16"
    r = ask(daemon, "vlan_update", name="eth0.11", mode="static", address="10.1.0.9/24")
    assert not r["ok"]
    assert netd.ipv4_of(sys_.links["eth0.11"])[0].startswith("169.254.")      # back to what it was
    # a device shows up later with our address: we give it up
    sys_.used = {"169.254.9.1": "aa", "169.254.9.2": "bb"}
    daemon.next_check.clear()
    daemon.reconcile()
    assert netd.ipv4_of(sys_.links["eth0.11"]) == []
    assert daemon.vlan_state["eth0.11"]["state"] == "conflict"


@pytest.mark.parametrize("req, words", [
    (dict(parent="eth0", vlan_id=0, mode="none"), "1 to 4094"),
    (dict(parent="eth0", vlan_id=True, mode="none"), "1 to 4094"),
    (dict(parent="eth0", vlan_id="10", mode="none"), "1 to 4094"),
    (dict(parent="nope", vlan_id=5, mode="none"), "no interface"),
    (dict(parent="lo", vlan_id=5, mode="none"), "cannot have VLANs"),
    (dict(parent="eth0; reboot", vlan_id=5, mode="none"), "not an interface name"),
    (dict(parent="-d", vlan_id=5, mode="none"), "not an interface name"),
    (dict(parent="eth0", vlan_id=5, mode="dhcp"), "address mode"),
    (dict(parent="eth0", vlan_id=5, mode="static", address="10.0.0.0/24"), "network or broadcast"),
    (dict(parent="eth0", vlan_id=5, mode="static", address="10.0.0.9"), "in this format"),
    (dict(parent="eth0", vlan_id=5, mode="static", address="10.0.0.5/24"), "is the address of this machine"),
])
def test_bad_vlan_requests(daemon, sys_, req, words):
    r = ask(daemon, "vlan_add", **req)
    assert not r["ok"] and words in r["error"]
    assert set(sys_.links) == {"lo", "eth0"} and daemon.cfg["vlans"] == []


def test_interfaces_of_others_are_left_alone(daemon, sys_):
    sys_.run(["ip", "link", "add", "link", "eth0", "name", "eth0.20", "type", "vlan", "id", "20"])
    assert "has the interface" in ask(daemon, "vlan_add", parent="eth0", vlan_id=20, mode="none")["error"]
    assert not ask(daemon, "vlan_remove", name="eth0.20")["ok"]
    assert "eth0.20" in sys_.links
    assert ask(daemon, "nonsense") == {"ok": False, "error": "the request is not known"}
    assert ask(daemon, 5) == {"ok": False, "error": "the request is not known"}


INTERFACES = """source {dir}/interfaces.d/*
auto lo
iface lo inet loopback

# The primary network interface
allow-hotplug eth0
iface eth0 inet dhcp
    hostname old
    mtu 1500

# something else
iface eth1 inet manual
"""


@pytest.fixture
def ifupdown(netd, sys_, tmp_path):
    (tmp_path / "interfaces").write_text(INTERFACES.format(dir=tmp_path))
    (tmp_path / "resolv.conf").write_text("search example.org\nnameserver 9.9.9.9\n")
    return tmp_path


class NoThread:
    def __init__(self, target, **kw):
        self.target = target

    def start(self):
        pass


def change(netd, daemon, monkeypatch, **kw):
    monkeypatch.setattr(netd.threading, "Thread", NoThread)
    req = dict(dict(address="10.0.0.7/24", gateway="10.0.0.1", dns=["10.0.0.2"]), **kw)
    return ask(daemon, "mgmt_set", **req)


def test_management_change_confirm(netd, daemon, sys_, ifupdown, monkeypatch):
    assert change(netd, daemon, monkeypatch)["ok"]
    assert not ask(daemon, "mgmt_confirm")["ok"]           # not applied yet
    daemon._apply_mgmt()
    text = (ifupdown / "interfaces").read_text()
    assert ("allow-hotplug eth0\niface eth0 inet static\n    address 10.0.0.7/24\n"
            "    gateway 10.0.0.1\n    dns-nameservers 10.0.0.2\n    mtu 1500\n\n# something else\n"
            "iface eth1 inet manual\n") in text
    assert "hostname" not in text and "iface lo inet loopback" in text
    assert (ifupdown / "resolv.conf").read_text() == "search example.org\nnameserver 10.0.0.2\n"
    assert ask(daemon, "mgmt_pending")["result"]["applied"]
    assert ask(daemon, "mgmt_confirm")["ok"]
    netd.Netd().start()                                    # a restart now changes nothing
    assert (ifupdown / "interfaces").read_text() == text


def run_loop_once(d):
    class Once:
        n = 0

        def wait(self, t):
            self.n += 1
            return self.n > 1
    d.pending_deadline = 0
    d.loop(Once())


@pytest.mark.parametrize("how", ["timeout", "restart", "ifup fails", "undo"])
def test_management_change_is_undone(netd, daemon, sys_, ifupdown, monkeypatch, how):
    before = (ifupdown / "interfaces").read_text(), (ifupdown / "resolv.conf").read_text()
    assert change(netd, daemon, monkeypatch)["ok"]
    assert not change(netd, daemon, monkeypatch)["ok"]     # one at a time
    if how == "ifup fails":
        sys_.fail = {"ifup"}
    daemon._apply_mgmt()
    if how == "ifup fails":                                # it keeps trying, and keeps the backup
        assert netd.load_config()["pending"] and not ask(daemon, "mgmt_confirm")["ok"]
        sys_.fail = set()
        sys_.calls.clear()
        run_loop_once(daemon)
        assert "ifup --force eth0" in sys_.calls
    d = daemon
    if how == "restart":
        d = netd.Netd()
        d.start()
    elif how != "ifup fails":
        assert (ifupdown / "interfaces").read_text() != before[0]
        if how == "undo":
            assert ask(d, "mgmt_revert")["ok"]
        run_loop_once(d)
    assert ((ifupdown / "interfaces").read_text(), (ifupdown / "resolv.conf").read_text()) == before
    assert d.cfg["pending"] is None and netd.load_config()["pending"] is None
    assert "previous settings" in d.last_mgmt_result


@pytest.mark.parametrize("kw, words", [
    (dict(gateway="10.9.9.9"), "gateway"), (dict(gateway="10.0.0.7"), "gateway"),
    (dict(gateway="x"), "IPv4"), (dict(dns=["x"]), "IPv4"), (dict(address="10.0.0.255/24"), "broadcast"),
])
def test_bad_management_requests(netd, daemon, sys_, ifupdown, monkeypatch, kw, words):
    r = change(netd, daemon, monkeypatch, **kw)
    assert not r["ok"] and words in r["error"] and daemon.cfg["pending"] is None


def test_management_address_in_use(netd, daemon, sys_, ifupdown, monkeypatch):
    sys_.used = {"10.0.0.7": "aa:bb"}
    assert "in use by aa:bb" in change(netd, daemon, monkeypatch)["error"]


def test_management_not_editable(netd, daemon, sys_, ifupdown, monkeypatch):
    (ifupdown / "interfaces").write_text("iface eth0 inet static\n address 1.2.3.4/24\n"
                                         "iface eth0 inet static\n address 1.2.3.5/24\n")
    assert "with an editor" in change(netd, daemon, monkeypatch)["error"]
    (ifupdown / "interfaces").write_text("")
    assert "cannot change" in change(netd, daemon, monkeypatch)["error"]


def test_vlan_names(netd):
    assert netd.vlan_name("enp1s0", 4094) == "enp1s0.4094"
    assert netd.vlan_name("enx001122334455", 20) == "vlan20"


def test_vlans_are_fenced_off_before_ufw(netd, daemon, sys_):
    ask(daemon, "vlan_add", parent="eth0", vlan_id=10, mode="none")
    fence = [i for i, c in enumerate(sys_.calls) if c.startswith("iptables -w 5 -I")]
    made = [i for i, c in enumerate(sys_.calls) if c.startswith("ip link add")]
    assert len(fence) == 2 and max(fence) < made[0]        # never without it, not even for a moment
    assert sys_.fenced() == sys_.fenced("OUTPUT") == ["eth0.10"]
    assert [r for r in sys_.ipt if r.startswith("-A ptpwatchdog-in")] == [
        "-A ptpwatchdog-in -d 224.0.0.0/4 -p igmp -j RETURN",
        "-A ptpwatchdog-in -d 224.0.1.128/29 -p udp -m udp --dport 319:320 -j RETURN",
        "-A ptpwatchdog-in -j DROP"]
    # moved behind UFW's chains, or emptied, by something else: put right
    sys_.ipt.remove("-A INPUT -i eth0.10 -j ptpwatchdog-in")
    sys_.ipt.append("-A INPUT -i eth0.10 -j ptpwatchdog-in")
    sys_.ipt.remove("-A ptpwatchdog-out -j DROP")
    daemon.reconcile()
    assert sys_.fenced() == ["eth0.10"] and "-A ptpwatchdog-out -j DROP" in sys_.ipt
    assert len([r for r in sys_.ipt if "-i eth0.10" in r]) == 1
    # no firewall, no VLAN
    sys_.fail = {"iptables"}
    assert not ask(daemon, "vlan_add", parent="eth0", vlan_id=11, mode="none")["ok"]
    assert "eth0.11" not in sys_.links
    sys_.fail = set()
    ask(daemon, "vlan_remove", name="eth0.10")
    assert sys_.fenced() == sys_.fenced("OUTPUT") == []


@pytest.mark.parametrize("action", ["allow", "deny", "limit"])
def test_a_rule_made_by_hand_for_the_same_port(netd, sys_, action):
    sys_.ufw = ["%s in on eth0 to any port 22 proto tcp" % action, "allow in on eth0 to any port 443 proto tcp"]
    cfg = dict(netd.DEFAULT_CONFIG, mgmt="eth0")
    netd.ufw_sync(cfg)
    assert netd.ufw_status(cfg)["in_sync"] and len(sys_.ufw) == 3
    assert "allow in on eth0 to any port 443 proto tcp" in sys_.ufw
    assert not netd.ufw_sync(cfg)


def test_ufw_is_not_switched_on_without_the_rules(netd, sys_, monkeypatch):
    netd.save_config(dict(netd.DEFAULT_CONFIG, mgmt="eth0"))
    monkeypatch.setattr(netd, "ssh_sessions_elsewhere", lambda cfg: [])
    monkeypatch.setattr(sys_, "_ufw", lambda a: "")        # takes nothing
    with pytest.raises(netd.NetError):
        netd.firewall_enable()
    assert "ufw --force enable" not in sys_.calls


def test_ssh_sessions_elsewhere(netd, sys_, monkeypatch):
    sys_.links["eth0"]["addr_info"].append({"family": "inet6", "local": "fe80::1", "prefixlen": 64})
    lines = ["0 0 10.0.0.5:22 10.0.0.9:5000", "0 0 [fe80::1]%eth0:22 [fe80::9]:5000",
             "0 0 [fe80::1%eth0]:22 [fe80::9%eth0]:5000", "0 0 [::ffff:10.0.0.5]:22 [::ffff:10.0.0.9]:5000",
             "0 0 127.0.0.1:22 127.0.0.1:5000", "0 0 10.9.0.5:443 10.9.0.9:5000"]
    monkeypatch.setattr(sys_, "_ss", lambda a: "\n".join(lines), raising=False)
    cfg = dict(netd.DEFAULT_CONFIG, mgmt="eth0")
    assert netd.ssh_sessions_elsewhere(cfg) == []
    lines += ["0 0 10.9.0.5:22 10.9.0.9:5000", "0 0 [fe80::1%eth1]:22 [fe80::9%eth1]:5000"]
    assert netd.ssh_sessions_elsewhere(cfg) == ["10.9.0.5", "fe80::1"]


@pytest.mark.parametrize("broken", ["ifdown hangs", "disk full"])
def test_interface_always_comes_back_up(netd, daemon, sys_, ifupdown, monkeypatch, broken):
    before = (ifupdown / "interfaces").read_text()
    assert change(netd, daemon, monkeypatch)["ok"]
    if broken == "ifdown hangs":
        def ifdown(a):
            raise netd.NetError("ifdown did not finish within 60 s")
        monkeypatch.setattr(sys_, "_ifdown", ifdown)
        daemon._apply_mgmt()
        assert daemon.cfg["pending"]["applied"]
        return
    real = netd.write_file

    def full(path, *a, **kw):
        if str(path).endswith("interfaces"):
            raise OSError(28, "No space left on device")
        return real(path, *a, **kw)
    daemon._apply_mgmt()                                   # goes well; going back does not
    monkeypatch.setattr(netd, "write_file", full)
    for _ in range(netd.REVERT_TRIES + 2):
        sys_.calls.clear()
        run_loop_once(daemon)
        assert "ifup --force eth0" in sys_.calls and daemon.cfg["pending"]
        assert "tries to set" in daemon.last_mgmt_result
    monkeypatch.setattr(netd, "write_file", real)
    run_loop_once(daemon)
    assert (ifupdown / "interfaces").read_text() == before and daemon.cfg["pending"] is None


def test_global_rp_filter_moves_to_the_interfaces(netd, daemon, sys_, tmp_path):
    def conf(name):
        return tmp_path / "proc/ipv4/conf" / name / "rp_filter"
    for name, value in (("all", 2), ("default", 1), ("eth0", 0), ("eth1", 2), ("eth0.10", 0)):
        conf(name).parent.mkdir(parents=True)
        conf(name).write_text("%d\n" % value)
    ask(daemon, "vlan_add", parent="eth0", vlan_id=10, mode="none")
    assert [conf(n).read_text().strip() for n in ("all", "default", "eth0", "eth1", "eth0.10")] == list("02220")
