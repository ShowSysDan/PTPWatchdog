#!/usr/bin/python3
"""
ptpwatchdog-netd: the small root helper behind PTPWatchdog's Network page.

The web app never runs as root. Everything that needs root (VLAN interfaces,
the management address, the UFW rules) is done here, on request, over a Unix
socket only the web app's account can open. Every request is validated again
on this side and nothing goes through a shell.

What it owns:
  * VLAN interfaces added on the Network page. Their definition lives in
    /etc/ptpwatchdog/network.json (not in the distribution's network config),
    they are created at boot and put back if something removes them.
    They are listen-only: no routes ever (noprefixroute), no IPv6, and the
    firewall lets in nothing but PTP and IGMP, and out nothing but IGMP. So
    the UI, syslog and Uptime Kuma can only ever use the untagged management
    interface.
  * The management (untagged) interface's static address, on request, through
    ifupdown (/etc/network/interfaces) or NetworkManager, whichever runs it.
    A change is rolled back by itself unless it is confirmed in time.
  * UFW rules tagged "ptpwatchdog/...", and the iptables chains
    ptpwatchdog-in and ptpwatchdog-out.

An interface or rule it did not create is never changed or removed, with one
exception: an untagged UFW rule for exactly the same interface and port as one
of ours, because UFW can't hold both.

update.sh copies this file, root-owned, to /usr/local/lib/ptpwatchdog/.
Standard library only, Python 3.9+.

  ptpwatchdog_netd.py configure --mgmt enp1s0 --client-user dan ...
  ptpwatchdog_netd.py firewall-enable
  ptpwatchdog_netd.py serve
  ptpwatchdog_netd.py status
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import ipaddress
import json
import logging
import os
import pwd
import re
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

VERSION = "2.0.0"                 # same as app/__version__.py (a test checks)

CONFIG = os.environ.get("PTPW_NETD_CONFIG", "/etc/ptpwatchdog/network.json")
SOCKET = os.environ.get("PTPW_NETD_SOCKET", "/run/ptpwatchdog/netd.sock")
INTERFACES = "/etc/network/interfaces"
RESOLV_CONF = "/etc/resolv.conf"
PROC_NET = "/proc/sys/net"
SYS_NET = "/sys/class/net"

RECONCILE_S = 10                  # how often the desired state is checked
RECHECK_S = 60                    # duplicate-address re-check, and retry after a conflict
CONFIRM_S = 180                   # management change: confirm within this, or it is undone
REVERT_TRIES, REVERT_RETRY_S = 5, 30   # when the old settings are back but ifup fails
MAX_VLANS = 32
PTP_NET = "224.0.1.128/29"        # holds 224.0.1.129 to .132
TAG = "ptpwatchdog"

IFNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")
MODES = ("linklocal", "static", "none")
LINKLOCAL = ipaddress.IPv4Network("169.254.0.0/16")

log = logging.getLogger("ptpwatchdog-netd")


class NetError(Exception):
    """Something the person asking should read."""


# --------------------------------------------------------------------------
# Running commands (never through a shell)
# --------------------------------------------------------------------------

ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
       "LC_ALL": "C", "LANG": "C"}


def which(name):
    return shutil.which(name, path=ENV["PATH"])


def run(argv, timeout=20, check=True):
    # Output goes to a file, not a pipe: ifup can leave a DHCP client running
    # that keeps a pipe open for ever.
    with tempfile.TemporaryFile() as out:
        try:
            code = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out,
                                  stderr=subprocess.STDOUT, env=ENV, timeout=timeout).returncode
        except FileNotFoundError:
            raise NetError("%s is not installed" % argv[0])
        except subprocess.TimeoutExpired:
            raise NetError("%s did not complete in %d seconds" % (argv[0], timeout))
        out.seek(0)
        text = out.read(1_000_000).decode("utf-8", "replace")
    if check and code != 0:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        raise NetError("%s was not successful: %s" % (" ".join(argv[:3]),
                                          (lines[-1] if lines else "exit code %d" % code)[:300]))
    return text if check else (code, text)


def ip(*args):
    return run(["ip", *args])


def links():
    """{name: details} for every interface, from ip -json."""
    out = {}
    for row in json.loads(ip("-json", "-details", "address", "show") or "[]"):
        name = row.get("ifname")
        if name:
            out[name] = row
    return out


def ipv4_of(link):
    return ["%s/%d" % (a["local"], a["prefixlen"]) for a in link.get("addr_info", [])
            if a.get("family") == "inet" and "local" in a]


def vlan_info(link):
    info = link.get("linkinfo") or {}
    if info.get("info_kind") != "vlan":
        return None
    return {"parent": link.get("link"), "vlan_id": (info.get("info_data") or {}).get("id")}


def has_carrier(name):
    try:
        with open("%s/%s/carrier" % (SYS_NET, name)) as fh:
            return fh.read().strip() == "1"
    except OSError:                       # down (EINVAL) or gone
        return False


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def valid_ifname(name):
    if not isinstance(name, str) or not IFNAME_RE.fullmatch(name) or name in (".", "..", "all", "default"):
        raise NetError("%r is not an interface name" % (name,))
    return name


def valid_static(text):
    """'10.1.2.3/24' -> normalized, or NetError."""
    try:
        if not isinstance(text, str) or "/" not in text:
            raise ValueError
        addr = ipaddress.IPv4Interface(text.strip())
    except ValueError:
        raise NetError("Write the address in this format: 192.168.10.5/24")
    net = addr.network
    if (addr.ip.is_multicast or addr.ip.is_loopback or addr.ip.is_unspecified or addr.ip.is_reserved
            or not 8 <= net.prefixlen <= 30):
        raise NetError("%s is not a usable host address (the prefix must be /8 to /30)" % addr)
    if addr.ip in (net.network_address, net.broadcast_address):
        raise NetError("%s is the network or broadcast address of %s" % (addr.ip, net))
    return str(addr)


def vlan_name(parent, vlan_id):
    name = "%s.%d" % (parent, vlan_id)
    return name if len(name) <= 15 else "vlan%d" % vlan_id


# --------------------------------------------------------------------------
# Duplicate address check (ARP probe, RFC 5227): never take an address a
# Dante device already uses.
# --------------------------------------------------------------------------

def arp_probe(ifname, address, probes=3, wait=0.3):
    """MAC address of whoever else answers for this address, or None."""
    want = socket.inet_aton(address)
    with open("%s/%s/address" % (SYS_NET, ifname)) as fh:
        mac = bytes.fromhex(fh.read().strip().replace(":", ""))
    frame = (b"\xff" * 6 + mac + b"\x08\x06"
             + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
             + mac + b"\0" * 4 + b"\0" * 6 + want)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
        s.bind((ifname, 0x0806))
        s.setblocking(False)
        for i in range(probes):
            s.send(frame)
            end = time.monotonic() + wait + (0.4 if i == probes - 1 else 0)
            while True:
                left = end - time.monotonic()
                if left <= 0 or not select.select([s], [], [], left)[0]:
                    break
                data = s.recv(2048)
                if len(data) >= 42 and data[28:32] == want and data[22:28] != mac:
                    return data[22:28].hex(":")
    return None


def linklocal_candidates(ifname):
    """The same addresses every time for one interface, spread over 169.254/16."""
    with open("%s/%s/address" % (SYS_NET, ifname)) as fh:
        seed = fh.read().strip() + ifname
    for n in range(8):
        h = int.from_bytes(hashlib.sha256(("%s/%d" % (seed, n)).encode()).digest()[:4], "big")
        # 169.254.0.x and 169.254.255.x are reserved
        yield "169.254.%d.%d" % (1 + (h >> 8) % 254, 1 + (h & 0xFF) % 254)


# --------------------------------------------------------------------------
# Management interface: ifupdown and NetworkManager
# --------------------------------------------------------------------------

STANZA_WORDS = ("iface", "mapping", "auto", "source", "source-directory", "no-auto-down",
                "no-scripts", "rename", "template")
REPLACED_OPTIONS = ("address", "netmask", "broadcast", "network", "gateway",
                    "dns-nameservers", "dns-nameserver", "metric", "hostname", "leasetime", "client")


class Ifupdown:
    """Edits the one 'iface NIC inet ...' stanza in /etc/network/interfaces."""
    name = "ifupdown"

    def __init__(self, iface):
        self.iface = iface

    @staticmethod
    def _files():
        out, todo = [], [INTERFACES]
        while todo:
            path = todo.pop(0)
            if path in out or not os.path.isfile(path):
                continue
            out.append(path)
            with open(path, encoding="utf-8", errors="surrogateescape") as fh:
                for line in fh:
                    words = line.split()
                    if len(words) >= 2 and words[0] in ("source", "source-directory"):
                        for w in words[1:]:
                            pattern = w if os.path.isabs(w) else os.path.join(os.path.dirname(path), w)
                            for hit in sorted(glob.glob(pattern)):
                                if os.path.isdir(hit):
                                    todo += [f for f in sorted(glob.glob(hit + "/*"))
                                             if re.match(r"^[A-Za-z0-9_-]+$", os.path.basename(f))]
                                else:
                                    todo.append(hit)
        return out

    def _find(self):
        """[(path, lines, start, end)] of every IPv4 stanza for the interface."""
        hits = []
        for path in self._files():
            with open(path, encoding="utf-8", errors="surrogateescape") as fh:
                lines = fh.read().splitlines()
            i = 0
            while i < len(lines):
                w = lines[i].split()
                if len(w) >= 4 and w[0] == "iface" and w[1] == self.iface and w[2] == "inet":
                    j = i + 1
                    while j < len(lines):
                        nxt = lines[j].split()
                        if nxt and (nxt[0] in STANZA_WORDS or nxt[0].startswith("allow-")):
                            break
                        j += 1
                    end = j                     # leave trailing blanks / comments outside
                    while end > i + 1 and (not lines[end - 1].strip()
                                           or lines[end - 1].lstrip().startswith("#")):
                        end -= 1
                    hits.append((path, lines, i, end))
                    i = j
                else:
                    i += 1
        return hits

    def applies(self):
        return bool(self._find()) and which("ifup") is not None

    def method(self):
        hits = self._find()
        return hits[0][1][hits[0][2]].split()[3] if hits else None

    def why_not_editable(self):
        hits = self._find()
        if len(hits) != 1:
            return "%s has %d IPv4 entries for %s. To correct this, change it with an editor" % (INTERFACES, len(hits), self.iface)
        path, lines, start, end = hits[0]
        if any(ln.rstrip().endswith("\\") for ln in lines[start:end]):
            return "the entry for %s in %s continues on more than one line. To correct this, change it with an editor" % (self.iface, path)
        if self.method() not in ("dhcp", "static"):
            return "%s uses the method %r in %s. To correct this, change it with an editor" % (self.iface, self.method(), path)
        return None

    def backup(self):
        path = self._find()[0][0]
        files = {}
        for p in [path] + ([RESOLV_CONF] if self._owns_resolv() else []):
            with open(p, encoding="utf-8", errors="surrogateescape") as fh:
                files[p] = fh.read()
        return {"files": files}

    @staticmethod
    def _owns_resolv():
        """A plain resolv.conf nothing else manages: ifupdown alone never writes it."""
        return (os.path.isfile(RESOLV_CONF) and not os.path.islink(RESOLV_CONF)
                and which("resolvconf") is None)

    def _cycle(self, write):
        """Whatever goes wrong on the way, the interface is brought up again."""
        try:
            run(["ifdown", "--force", self.iface], timeout=60, check=False)
        except NetError as exc:
            log.warning("%s (going on)", exc)
        try:
            write()
        finally:
            run(["ifup", "--force", self.iface], timeout=90)

    def apply(self, address, gateway, dns):
        path, lines, start, end = self._find()[0]
        kept = [ln for ln in lines[start + 1:end]
                if ln.split() and ln.split()[0] not in REPLACED_OPTIONS]
        new = ["iface %s inet static" % self.iface, "    address %s" % address]
        if gateway:
            new.append("    gateway %s" % gateway)
        if dns:
            new.append("    dns-nameservers %s" % " ".join(dns))
        text = "\n".join(lines[:start] + new + kept + lines[end:]) + "\n"
        owns_resolv = self._owns_resolv()

        def write():
            write_file(path, text)

        self._cycle(write)
        if dns and owns_resolv:         # after ifdown/ifup: a DHCP client may restore its own on exit
            with open(RESOLV_CONF, encoding="utf-8", errors="surrogateescape") as fh:
                old = [ln for ln in fh.read().splitlines() if not ln.split()[:1] == ["nameserver"]]
            write_file(RESOLV_CONF, "\n".join(old + ["nameserver %s" % d for d in dns]) + "\n")

    def restore(self, backup):
        def write():
            for path, text in backup["files"].items():
                write_file(path, text)
        self._cycle(write)

    @staticmethod
    def restored(backup):
        """Are the old settings really back? (A DHCP client may since have
        written its own resolv.conf.)"""
        for path, text in backup["files"].items():
            if path != RESOLV_CONF:
                with open(path, encoding="utf-8", errors="surrogateescape") as fh:
                    if fh.read() != text:
                        return False
        return True


class NetworkManager:
    name = "NetworkManager"
    PROPS = ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.ignore-auto-dns")

    def __init__(self, iface):
        self.iface = iface

    def _uuid(self):
        if which("nmcli") is None:
            return None
        code, out = run(["nmcli", "-g", "GENERAL.CON-UUID", "device", "show", self.iface], check=False)
        uuid = out.strip()
        return uuid if code == 0 and re.match(r"^[0-9a-f-]{36}$", uuid) else None

    def _get(self, uuid):
        out = {}
        for prop in self.PROPS:
            out[prop] = run(["nmcli", "-g", prop, "connection", "show", uuid]).strip().replace("\\", "")
        return out

    def applies(self):
        return self._uuid() is not None

    def method(self):
        m = self._get(self._uuid())["ipv4.method"]
        return {"auto": "dhcp", "manual": "static"}.get(m, m)

    def why_not_editable(self):
        return None

    def backup(self):
        uuid = self._uuid()
        return {"uuid": uuid, "props": self._get(uuid)}

    def _set(self, uuid, props):
        argv = ["nmcli", "connection", "modify", uuid]
        for k, v in props.items():
            argv += [k, v]
        run(argv)
        run(["nmcli", "--wait", "60", "connection", "up", uuid], timeout=90)

    def apply(self, address, gateway, dns):
        self._set(self._uuid(), {
            "ipv4.method": "manual", "ipv4.addresses": address, "ipv4.gateway": gateway or "",
            "ipv4.dns": ",".join(dns), "ipv4.ignore-auto-dns": "yes"})

    def restore(self, backup):
        self._set(backup["uuid"], backup["props"])

    def restored(self, backup):
        return self._get(backup["uuid"]) == backup["props"]


BACKENDS = {"ifupdown": Ifupdown, "NetworkManager": NetworkManager}


def backend_for(iface):
    for cls in (Ifupdown, NetworkManager):
        b = cls(iface)
        try:
            if b.applies():
                return b
        except (NetError, OSError) as exc:
            log.warning("checking %s: %s", cls.name, exc)
    return None


def default_gateway(iface):
    for row in json.loads(ip("-json", "-4", "route", "show", "default", "dev", iface) or "[]"):
        if row.get("gateway"):
            return row["gateway"]
    return None


def nameservers():
    try:
        with open(RESOLV_CONF, encoding="utf-8", errors="replace") as fh:
            return [ln.split()[1] for ln in fh if ln.split()[:1] == ["nameserver"] and len(ln.split()) > 1]
    except OSError:
        return []


def write_file(path, text, mode=None):
    """Replace a file in one step, keeping its mode and owner."""
    st = os.stat(path) if os.path.exists(path) else None
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".ptpw-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode if mode is not None else (st.st_mode & 0o7777 if st else 0o644))
        if st:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


# --------------------------------------------------------------------------
# UFW. Our rules carry a comment that says exactly what they are, so the
# rules in place can be compared with the rules wanted by comment alone:
#   ptpwatchdog/allow/enp1s0/ssh/22     ptpwatchdog/allow/enp1s0.10/ptp
#   ptpwatchdog/allow/enp1s0/ui/5080    ptpwatchdog/allow/enp1s0.10/igmp
#                                       ptpwatchdog/deny/enp1s0.10
# IGMP matters: with the switch's membership queries dropped, IGMP snooping
# would stop sending PTP to this port after a few minutes.
# --------------------------------------------------------------------------

def rule_args(tag):
    p = tag.split("/")
    base = [p[1], "in", "on", p[2]]
    if p[1] == "deny":
        return base
    if p[3] in ("ssh", "ui"):
        return base + ["to", "any", "port", p[4], "proto", "tcp"]
    if p[3] == "ptp":
        return base + ["to", PTP_NET, "port", "319:320", "proto", "udp"]
    if p[3] == "igmp":
        return base + ["to", "224.0.0.0/4", "proto", "igmp"]
    raise ValueError(tag)


def wanted_tags(cfg):
    """{interface: [tags, in the order UFW must check them]}"""
    mgmt, out = cfg["mgmt"], {}
    out[mgmt] = (["%s/allow/%s/ssh/%d" % (TAG, mgmt, p) for p in cfg["ssh_ports"]]
                 + ["%s/allow/%s/ui/%d" % (TAG, mgmt, cfg["ui_port"])])
    managed = [v["name"] for v in cfg["vlans"]]
    for name in managed + [n for n in cfg["listen"] if n not in managed]:
        tags = out.setdefault(name, [])
        if name in cfg["listen"]:
            tags += ["%s/allow/%s/ptp" % (TAG, name), "%s/allow/%s/igmp" % (TAG, name)]
        if name in managed:                # and nothing else, whatever other rules say
            tags.append("%s/deny/%s" % (TAG, name))
    return out


def ufw_added():
    """(our tags in order, the other rules as text)."""
    ours, others = [], []
    for line in ufw("show", "added").splitlines():
        if not line.startswith("ufw "):
            continue
        m = re.search(r"comment '(%s/[^']+)'" % TAG, line)
        if m:
            ours.append(m.group(1))
        else:
            others.append(line[4:])
    return ours, others


def ufw_sync(cfg):
    """Make our tagged rules match cfg. True when something changed."""
    want = wanted_tags(cfg)
    have, _ = ufw_added()
    changed = False
    by_iface = {}
    for tag in have:
        by_iface.setdefault(tag.split("/")[2], []).append(tag)
    for name in list(by_iface) + [n for n in want if n not in by_iface]:
        old, new = by_iface.get(name, []), want.get(name, [])
        if old == new:
            continue
        if any("/deny/" in t for t in old + new):
            # A VLAN: the order matters (first match wins), so lay it down afresh.
            for tag in old:
                _ufw_delete(tag)
            gone, add = [], new
        else:
            # The management interface: allow rules only. New ones go in before
            # old ones go out, so SSH and the UI are never without one.
            gone, add = [t for t in old if t not in new], [t for t in new if t not in old]
            if not gone and not add:
                continue                       # same rules, other order: no matter here
        changed = True
        for tag in reversed(add):
            _ufw_add(tag)
        for tag in gone:
            _ufw_delete(tag)
    if changed and not _same_rules(want, ufw_added()[0]):
        raise NetError("UFW did not accept all the rules. To see them, do: sudo ufw show added")
    return changed


def ufw(*args, check=True):
    """Never cut short lightly: some of these reload the whole firewall."""
    return run(["ufw", *args], timeout=180, check=check)


def _same_rules(want, have):
    return {t for tags in want.values() for t in tags} == set(have)


def _ufw_add(tag):
    argv = ["prepend", *rule_args(tag), "comment", tag]
    ufw(*argv)
    if tag in ufw_added()[0]:
        return
    # UFW keeps one rule per interface and port, and skips ours when somebody
    # already made one by hand (even one that denies). Ours has to take its place.
    log.warning("replacing the UFW rule already there for: %s", " ".join(rule_args(tag)[1:]))
    for action in ("allow", "deny", "limit", "reject"):
        ufw("delete", action, *rule_args(tag)[1:], check=False)
    ufw(*argv)


def _ufw_delete(tag):
    try:
        ufw("delete", *rule_args(tag))
    except (ValueError, IndexError):
        log.warning("not removing the UFW rule tagged %r: not understood", tag)


# UFW's stock before.rules accept ping, mDNS, SSDP and DHCP replies on every
# interface before any "ufw deny" is looked at, and it lets everything out. So
# the VLANs also get a fence of their own in front of UFW's chains. RETURN hands
# a packet on to UFW, which has the last word.
FENCE = {
    "INPUT": ("ptpwatchdog-in", "-i",
              [["-d", "224.0.0.0/4", "-p", "igmp", "-j", "RETURN"],
               ["-d", PTP_NET, "-p", "udp", "-m", "udp", "--dport", "319:320", "-j", "RETURN"],
               ["-j", "DROP"]]),
    "OUTPUT": ("ptpwatchdog-out", "-o",
               [["-d", "224.0.0.0/4", "-p", "igmp", "-j", "RETURN"],
                ["-j", "DROP"]]),
}


def iptables(*args):
    return run(["iptables", "-w", "5", *args])


def fence_sync(names):
    """Fence off exactly these interfaces. True when something changed."""
    rows = [ln.split() for ln in iptables("-S").splitlines()]
    changed = False
    for hook, (chain, flag, body) in FENCE.items():
        if ["-N", chain] not in rows:
            iptables("-N", chain)
        if [r[2:] for r in rows if r[:2] == ["-A", chain]] != body:
            changed = True
            iptables("-F", chain)
            for rule in body:
                iptables("-A", chain, *rule)
        # Only a jump ahead of UFW's own counts
        hooked, seen_ufw, stale = set(), False, []
        for r in rows:
            if r[:2] != ["-A", hook]:
                continue
            if r[-1] == chain and len(r) == 6 and r[2] == flag:
                if r[3] in names and not seen_ufw and r[3] not in hooked:
                    hooked.add(r[3])
                else:
                    stale.append(r[3])
            elif r[-1].startswith("ufw-"):
                seen_ufw = True
        for name in names:
            if name not in hooked:
                changed = True
                iptables("-I", hook, "1", flag, name, "-j", chain)
        for name in stale:
            changed = True
            if name in names:                  # -D takes the first: ours. Put that back after.
                iptables("-D", hook, flag, name, "-j", chain)
                iptables("-D", hook, flag, name, "-j", chain)
                iptables("-I", hook, "1", flag, name, "-j", chain)
            else:
                iptables("-D", hook, flag, name, "-j", chain)
    return changed


def ufw_status(cfg):
    if which("ufw") is None:
        return {"installed": False, "active": False}
    active = "Status: active" in ufw("status")
    ours, others = ufw_added()
    # Rules that are not ours, allow something in, and name no interface
    broad = [r for r in others if re.match(r"^(allow|limit)\b", r)
             and " on " not in r and not re.match(r"^(allow|limit) out\b", r)]
    return {"installed": True, "active": active, "in_sync": _same_rules(wanted_tags(cfg), ours),
            "rules": [{"action": t.split("/")[1], "interface": t.split("/")[2],
                       "what": " ".join(t.split("/")[3:]) or "everything else"} for t in ours],
            "broad": broad}


# --------------------------------------------------------------------------
# The daemon's state
# --------------------------------------------------------------------------

DEFAULT_CONFIG = {"mgmt": "", "ui_port": 5080, "ssh_ports": [22], "client_user": "",
                  "vlans": [], "listen": [], "pending": None}


def load_config():
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except FileNotFoundError:
        cfg = {}
    return {**DEFAULT_CONFIG, **cfg}


def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG), mode=0o755, exist_ok=True)
    write_file(CONFIG, json.dumps(cfg, indent=2) + "\n", mode=0o600)


def rp_filter_per_interface():
    """The kernel uses the higher of all/rp_filter and the interface's own, so a
    global 1 or 2 would drop PTP on the VLANs whatever is set there. Hand the
    global value down to each interface: the others stay just as protected."""
    base = PROC_NET + "/ipv4/conf"
    try:
        level = read_int(base + "/all/rp_filter")
        if not level:
            return
        for name in os.listdir(base):
            path = "%s/%s/rp_filter" % (base, name)
            if name != "all" and (read_int(path) or 0) < level:
                with open(path, "w") as fh:
                    fh.write(str(level))
        with open(base + "/all/rp_filter", "w") as fh:
            fh.write("0")
        log.info("moved net.ipv4.conf.all.rp_filter=%d to the interfaces", level)
    except OSError as exc:
        log.warning("rp_filter: %s", exc)


class Netd:
    def __init__(self):
        self.cfg = load_config()
        self.lock = threading.RLock()          # one change at a time
        self.vlan_state = {}                   # name -> {"state","detail"}
        self.next_check = {}                   # name -> when to probe its address again
        self.pending_deadline = None           # monotonic; None = nothing applied yet
        self.fw_error = ""
        self.last_mgmt_result = ""
        self.revert_tries = 0

    def save(self):
        save_config(self.cfg)

    # ---- VLAN interfaces ---------------------------------------------------

    def _find_vlan(self, name):
        for v in self.cfg["vlans"]:
            if v["name"] == name:
                return v
        raise NetError("%r is not a VLAN of PTPWatchdog" % (name,))

    @staticmethod
    def _is_ours(link, v):
        return vlan_info(link) == {"parent": v["parent"], "vlan_id": v["vlan_id"]}

    @staticmethod
    def _sysctls(name):
        """Listen-only. rp_filter off: multicast from a source this host has no
        route to (every Dante device here) would otherwise be dropped."""
        for path, value in (("ipv6/conf/%s/disable_ipv6", "1"),
                            ("ipv4/conf/%s/rp_filter", "0"),
                            ("ipv4/conf/%s/arp_ignore", "1"),
                            ("ipv4/conf/%s/arp_announce", "2"),
                            ("ipv4/conf/%s/accept_redirects", "0"),
                            ("ipv4/conf/%s/forwarding", "0")):
            full = os.path.join(PROC_NET, path % name)
            try:
                with open(full) as fh:
                    if fh.read().strip() == value:
                        continue
                with open(full, "w") as fh:
                    fh.write(value)
            except FileNotFoundError:
                pass                           # no IPv6 in this kernel
            except OSError as exc:
                log.warning("%s: %s", full, exc)

    @staticmethod
    def _create_link(v):
        ip("link", "add", "link", v["parent"], "name", v["name"], "type", "vlan",
           "id", str(v["vlan_id"]))

    def _ensure(self, v):
        """Bring one VLAN interface to its definition. Returns (state, detail)."""
        name, now = v["name"], time.monotonic()
        all_links = links()
        if v["parent"] not in all_links:
            return "error", "there is no interface %s" % v["parent"]
        if name not in all_links:
            fence_sync([x["name"] for x in self.cfg["vlans"] if x["name"] != name] + [name])
            self._create_link(v)
            self.next_check.pop(name, None)
            log.info("created %s (VLAN %d on %s)", name, v["vlan_id"], v["parent"])
            if which("udevadm"):               # let udev finish: it applies sysctl.d to new interfaces
                run(["udevadm", "settle", "--timeout=5"], check=False)
            if which("nmcli"):
                run(["nmcli", "device", "set", name, "managed", "no"], check=False)
            all_links = links()
        elif not self._is_ours(all_links[name], v):
            return "error", "there is a different interface with the name %s" % name
        rp_filter_per_interface()              # first: it also raises this one's
        self._sysctls(name)
        if "UP" not in all_links[v["parent"]].get("flags", []):
            ip("link", "set", "dev", v["parent"], "up")
        if "UP" not in all_links[name].get("flags", []):
            ip("link", "set", "dev", name, "up")
            for _ in range(20):
                if has_carrier(name):
                    break
                time.sleep(0.05)
        return self._ensure_address(v, ipv4_of(all_links[name]), now)

    def _ensure_address(self, v, have, now):
        name, mode = v["name"], v["mode"]
        if mode == "none":
            good = []
        elif mode == "static":
            good = [a for a in have if a == v["address"]]
        else:
            good = [a for a in have if ipaddress.IPv4Interface(a).ip in LINKLOCAL][:1]
        for a in have:
            if a not in good:
                ip("address", "del", a, "dev", name)
        if mode == "none":
            return "ok", "listening without an address"
        if not has_carrier(name):
            return "waiting", "no link on %s" % v["parent"]
        last = self.vlan_state.get(name, {})
        if now < self.next_check.get(name, 0) and (good or last.get("state") == "conflict"):
            return ("ok", good[0]) if good else (last["state"], last["detail"])
        self.next_check[name] = now + RECHECK_S
        if good:                               # still the only one using it?
            other = arp_probe(name, good[0].split("/")[0], probes=1)
            if not other:
                return "ok", good[0]
            ip("address", "del", good[0], "dev", name)
            log.warning("%s: %s is also used by %s, gave it up", name, good[0], other)
        for addr in ([v["address"]] if mode == "static"
                     else [c + "/16" for c in linklocal_candidates(name)]):
            other = arp_probe(name, addr.split("/")[0])
            if other:
                detail = "%s is in use by %s" % (addr.split("/")[0], other)
                log.warning("%s: %s", name, detail)
                continue
            ip("address", "add", addr, "brd", "+", "dev", name, "noprefixroute")
            log.info("%s: address %s", name, addr)
            return "ok", addr
        return "conflict", detail + ", listening without an address"

    def reconcile(self):
        """Put every VLAN and firewall rule back the way it should be."""
        with self.lock:
            for v in self.cfg["vlans"]:
                try:
                    state, detail = self._ensure(v)
                except (NetError, OSError) as exc:
                    state, detail = "error", str(exc)
                if self.vlan_state.get(v["name"], {}).get("state") != state:
                    log.info("%s: %s (%s)", v["name"], state, detail)
                self.vlan_state[v["name"]] = {"state": state, "detail": detail}
            self._firewall()

    def _firewall(self):
        try:
            if which("ufw") is None:
                raise NetError("UFW is not installed. On the server, do: sudo bash install.sh")
            changed = fence_sync([v["name"] for v in self.cfg["vlans"]])
            if self.cfg["mgmt"] and ufw_sync(self.cfg) or changed:
                log.info("firewall rules updated")
            self.fw_error = ""
        except (NetError, OSError) as exc:
            if str(exc) != self.fw_error:
                log.error("firewall: %s", exc)
            self.fw_error = str(exc)

    # ---- requests ----------------------------------------------------------

    def _check_free_address(self, address, but=None):
        host = address.split("/")[0]
        for name, link in links().items():
            if name != but and host in [a.split("/")[0] for a in ipv4_of(link)]:
                raise NetError("%s is the address of this machine on %s" % (host, name))
        for v in self.cfg["vlans"]:
            if v["name"] != but and (v["address"] or "").split("/")[0] == host:
                raise NetError("%s is the address of %s" % (host, v["name"]))

    @staticmethod
    def _mode(req):
        mode = req.get("mode")
        if mode not in MODES:
            raise NetError("The address mode must be one of: " + ", ".join(MODES))
        return mode, valid_static(req.get("address")) if mode == "static" else None

    def op_vlan_add(self, req):
        parent, vid = valid_ifname(req.get("parent")), req.get("vlan_id")
        if isinstance(vid, bool) or not isinstance(vid, int) or not 1 <= vid <= 4094:
            raise NetError("The VLAN ID must be 1 to 4094")
        mode, address = self._mode(req)
        with self.lock:
            if len(self.cfg["vlans"]) >= MAX_VLANS:
                raise NetError("The maximum is %d VLANs" % MAX_VLANS)
            now = links()
            if parent not in now:
                raise NetError("There is no interface %s" % parent)
            if not can_carry_vlans(now[parent]):
                raise NetError("%s cannot have VLANs. Select a wired Ethernet port" % parent)
            name = vlan_name(parent, vid)
            for other, link in now.items():
                if other == name or vlan_info(link) == {"parent": parent, "vlan_id": vid}:
                    raise NetError("VLAN %d on %s has the interface %s at this time" % (vid, parent, other))
            if any(v["name"] == name or (v["parent"], v["vlan_id"]) == (parent, vid)
                   for v in self.cfg["vlans"]):
                raise NetError("VLAN %d on %s is in the list" % (vid, parent))
            if address:
                self._check_free_address(address)
            v = {"parent": parent, "vlan_id": vid, "name": name, "mode": mode, "address": address}
            try:
                state, detail = self._ensure(v)
                if state in ("error", "conflict"):
                    raise NetError(detail.replace(", listening without an address", ""))
            except (NetError, OSError) as exc:
                self._drop_link(v)
                raise NetError("VLAN %d is not added: %s" % (vid, exc))
            self.cfg["vlans"].append(v)
            self.vlan_state[name] = {"state": state, "detail": detail}
            self.save()
            self._firewall()
            log.info("VLAN added: %s", v)
        return {"name": name, "state": state, "detail": detail}

    def _drop_link(self, v):
        self.next_check.pop(v["name"], None)
        self.vlan_state.pop(v["name"], None)
        link = links().get(v["name"])
        if link and self._is_ours(link, v):
            ip("link", "del", "dev", v["name"])

    def op_vlan_update(self, req):
        mode, address = self._mode(req)
        with self.lock:
            v = self._find_vlan(req.get("name"))
            if address:
                self._check_free_address(address, but=v["name"])
            old = dict(v)
            v.update(mode=mode, address=address)
            self.next_check.pop(v["name"], None)
            try:
                state, detail = self._ensure(v)
                if state in ("error", "conflict"):
                    raise NetError(detail.replace(", listening without an address", ""))
            except (NetError, OSError) as exc:
                v.clear()
                v.update(old)
                self.next_check.pop(v["name"], None)
                self.reconcile()
                raise NetError("The VLAN is not changed: %s" % exc)
            self.vlan_state[v["name"]] = {"state": state, "detail": detail}
            self.save()
            log.info("VLAN changed: %s", v)
        return {"name": v["name"], "state": state, "detail": detail}

    def op_vlan_remove(self, req):
        with self.lock:
            v = self._find_vlan(req.get("name"))
            self._drop_link(v)
            self.cfg["vlans"].remove(v)
            self.cfg["listen"] = [n for n in self.cfg["listen"] if n != v["name"]]
            self.save()
            self._firewall()
            log.info("VLAN removed: %s", v)
        return {"name": v["name"]}

    def op_listen_set(self, req):
        """The interfaces that have a PTP listener: UFW lets PTP in on these."""
        names = req.get("interfaces")
        if not isinstance(names, list) or len(names) > 64:
            raise NetError("interfaces must be a list")
        names = sorted({valid_ifname(n) for n in names})
        with self.lock:
            if names != self.cfg["listen"]:
                self.cfg["listen"] = names
                self.save()
                log.info("listeners on: %s", ", ".join(names) or "none")
            self._firewall()
            if self.fw_error:
                raise NetError("Firewall: " + self.fw_error)
        return {}

    # ---- management address ---------------------------------------------------

    def op_mgmt_set(self, req):
        iface = self.cfg["mgmt"]
        address = valid_static(req.get("address"))
        net = ipaddress.IPv4Interface(address)
        gateway = (req.get("gateway") or "").strip() or None
        dns = req.get("dns") or []
        try:
            if gateway:
                gw = ipaddress.IPv4Address(gateway)
                if gw not in net.network or gw in (net.ip, net.network.network_address,
                                                   net.network.broadcast_address):
                    raise NetError("The gateway must be a different address in %s" % net.network)
                gateway = str(gw)
            if not isinstance(dns, list) or len(dns) > 3:
                raise NetError("The maximum is 3 DNS servers")
            dns = [str(ipaddress.IPv4Address(d)) for d in dns]
        except ValueError:
            raise NetError("The gateway and DNS servers must be IPv4 addresses")
        with self.lock:
            if self.cfg["pending"]:
                raise NetError("A different change is not completed. Keep that change or go back")
            backend = backend_for(iface)
            why = "PTPWatchdog cannot change the system that sets it" if not backend else backend.why_not_editable()
            if why:
                raise NetError("PTPWatchdog cannot change %s: %s" % (iface, why))
            self._check_free_address(address, but=iface)
            if str(net.ip) not in [a.split("/")[0] for a in ipv4_of(links().get(iface, {}))]:
                other = arp_probe(iface, str(net.ip))
                if other:
                    raise NetError("%s is in use by %s" % (net.ip, other))
            # On disk before anything is touched: a crash or a power cut halfway
            # is undone when the helper starts again.
            self.cfg["pending"] = {"backend": backend.name, "backup": backend.backup(),
                                   "address": address, "gateway": gateway, "dns": dns,
                                   "applied": False}
            self.save()
            self.last_mgmt_result = ""
        threading.Thread(target=self._apply_mgmt, daemon=True).start()
        return {"confirm_seconds": CONFIRM_S}

    def _apply_mgmt(self):
        time.sleep(2)                          # let the web page answer first
        with self.lock:
            p = self.cfg["pending"]
            if not p:
                return
            try:
                BACKENDS[p["backend"]](self.cfg["mgmt"]).apply(p["address"], p["gateway"], p["dns"])
                log.info("management address now %s, waiting for confirmation", p["address"])
                p["applied"] = True
                self.save()
                self.pending_deadline = time.monotonic() + CONFIRM_S
            except Exception as exc:           # noqa: BLE001 - whatever happens, go back
                log.exception("management change failed")
                self._revert("the change was not successful: %s" % exc)
        self.reconcile()

    def _revert(self, why):
        p = self.cfg["pending"]
        if not p:
            return
        log.warning("putting the previous management settings back: %s", why)
        backend = BACKENDS[p["backend"]](self.cfg["mgmt"])
        self.revert_tries += 1
        p["applied"] = False                   # too late to confirm it
        error, restored = None, False
        try:
            backend.restore(p["backup"])
        except (NetError, OSError) as exc:
            error = exc
            log.error("while restoring: %s", exc)
        try:
            restored = backend.restored(p["backup"])
        except (NetError, OSError) as exc:
            log.error("while checking the restored settings: %s", exc)
        if not restored or (error and self.revert_tries < REVERT_TRIES):
            # Keep the backup until it is really back, and try again.
            self.last_mgmt_result = "PTPWatchdog tries to set the previous settings again: %s" % (error or why)
            self.pending_deadline = time.monotonic() + REVERT_RETRY_S
            return
        self.last_mgmt_result = "The previous settings are back: %s" % why
        self.cfg["pending"] = None
        self.pending_deadline = None
        self.revert_tries = 0
        self.save()

    def op_mgmt_confirm(self, _req):
        with self.lock:
            if not self.cfg["pending"] or not self.cfg["pending"]["applied"]:
                raise NetError("There is no change to keep")
            log.info("management change confirmed: %s", self.cfg["pending"]["address"])
            self.cfg["pending"] = None
            self.pending_deadline = None
            self.last_mgmt_result = ""
            self.save()
        return {}

    def op_mgmt_revert(self, _req):
        with self.lock:
            if not self.cfg["pending"] or not self.cfg["pending"]["applied"]:
                raise NetError("There is no change to undo")
            self.pending_deadline = time.monotonic() + 2       # answer first
        return {}

    # ---- status (takes no lock: a change in progress must not hold it up) ----

    def op_status(self, _req):
        now, cfg = links(), self.cfg
        managed = {v["name"]: v for v in list(cfg["vlans"])}
        out = []
        for name, link in now.items():
            if name == "lo":
                continue
            v = managed.get(name)
            out.append({
                "name": name, "mac": link.get("address"), "up": "UP" in link.get("flags", []),
                "carrier": has_carrier(name), "speed": link_speed(name), "addresses": ipv4_of(link),
                "vlan": vlan_info(link), "mgmt": name == cfg["mgmt"], "managed": bool(v),
                "can_carry_vlans": can_carry_vlans(link)})
        vlans = [dict(v, present=v["name"] in now,
                      **self.vlan_state.get(v["name"], {"state": "waiting", "detail": "starting"}))
                 for v in managed.values()]
        return {"version": VERSION, "interfaces": out, "vlans": vlans, "listen": cfg["listen"],
                "mgmt": self._mgmt_status(now), "firewall": self._fw_status(),
                "forwarding": read_int(PROC_NET + "/ipv4/ip_forward") == 1}

    def op_mgmt_pending(self, _req):
        """Cheap: every page asks this to show the confirm banner."""
        return self._pending()

    def _pending(self):
        p, due = self.cfg["pending"], self.pending_deadline
        if not p:
            return None
        return {"address": p["address"], "applied": p["applied"],
                "seconds_left": None if due is None else max(0, int(due - time.monotonic()))}

    def _fw_status(self):
        try:
            return dict(ufw_status(self.cfg), error=self.fw_error)
        except (NetError, OSError) as exc:
            return {"installed": True, "active": False, "error": str(exc)}

    def _mgmt_status(self, now):
        iface = self.cfg["mgmt"]
        out = {"interface": iface, "addresses": ipv4_of(now.get(iface, {})), "gateway": None,
               "dns": nameservers(), "backend": None, "method": None, "editable": False,
               "reason": "", "result": self.last_mgmt_result, "pending": self._pending()}
        if iface not in now:
            out["reason"] = "there is no interface %s" % iface
            return out
        try:
            out["gateway"] = default_gateway(iface)
            backend = backend_for(iface)
            if backend is None:
                out["reason"] = ("a different system than /etc/network/interfaces and NetworkManager "
                                 "sets it, and PTPWatchdog can change only these two")
            else:
                why = backend.why_not_editable()
                out.update(backend=backend.name, method=backend.method(), editable=not why,
                           reason=why or "")
        except (NetError, OSError) as exc:
            out["reason"] = str(exc)
        return out

    # ---- background --------------------------------------------------------

    def start(self):
        with self.lock:
            if self.cfg["pending"]:
                self._revert("the machine or the helper restarted before you accepted the new address")
        self.reconcile()

    def loop(self, stop):
        next_run = time.monotonic() + RECONCILE_S
        while not stop.wait(0.5):
            try:
                due = self.pending_deadline
                if due is not None and time.monotonic() >= due:
                    with self.lock:
                        if self.pending_deadline is not None:   # not confirmed meanwhile
                            self._revert("the change was not kept")
                    self.reconcile()
                if time.monotonic() >= next_run:
                    self.reconcile()
                    next_run = time.monotonic() + RECONCILE_S
            except Exception:                  # noqa: BLE001 - keep running
                log.exception("background check failed")
                next_run = time.monotonic() + RECONCILE_S

    def handle(self, req):
        op = req.get("op") if isinstance(req, dict) else None
        fn = getattr(self, "op_%s" % op, None) if isinstance(op, str) else None
        if fn is None:
            return {"ok": False, "error": "the request is not known"}
        try:
            return {"ok": True, "result": fn(req)}
        except NetError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:               # noqa: BLE001
            log.exception("request %r failed", op)
            return {"ok": False, "error": "internal error: %s" % exc}


def can_carry_vlans(link):
    name = link.get("ifname", "")
    return (link.get("link_type") == "ether" and not vlan_info(link)
            and (link.get("linkinfo") or {}).get("info_kind") in (None, "bond", "veth")
            and not os.path.isdir("%s/%s/wireless" % (SYS_NET, name)))


def read_int(path):
    try:
        with open(path) as fh:
            return int(fh.read())
    except (OSError, ValueError):
        return None


def link_speed(name):
    speed = read_int("%s/%s/speed" % (SYS_NET, name))
    return speed if speed and speed > 0 else None


# --------------------------------------------------------------------------
# Socket server: one JSON object per line in, one out
# --------------------------------------------------------------------------

class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        cred = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        uid = struct.unpack("3i", cred)[1]
        if uid not in self.server.allowed:
            log.warning("refused a connection from uid %d", uid)
            return
        try:
            req = json.loads(self.rfile.readline(65536))
        except (ValueError, OSError):
            return
        try:
            self.wfile.write(json.dumps(self.server.netd.handle(req)).encode() + b"\n")
        except OSError:
            pass                               # the web app gave up waiting


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def client_uid(cfg):
    try:
        return pwd.getpwnam(cfg["client_user"]).pw_uid
    except KeyError:
        sys.exit("There is no user %r (in %s). Do: sudo bash install.sh" % (cfg["client_user"], CONFIG))


def serve():
    netd = Netd()
    if not netd.cfg["mgmt"]:
        sys.exit("%s does not give a management interface. Do: sudo bash install.sh" % CONFIG)
    uid = client_uid(netd.cfg)
    try:
        os.unlink(SOCKET)
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    server = Server(SOCKET, Handler)
    os.umask(old)
    os.chown(SOCKET, uid, -1)
    server.allowed, server.netd = {0, uid}, netd
    stop = threading.Event()

    def background():
        try:
            netd.start()
        except Exception:                      # noqa: BLE001
            log.exception("startup check failed")
        netd.loop(stop)

    threading.Thread(target=background, daemon=True).start()
    log.info("ready: version %s, management interface %s", VERSION, netd.cfg["mgmt"])
    server.serve_forever()


# --------------------------------------------------------------------------
# Commands install.sh uses
# --------------------------------------------------------------------------

def configure(args):
    valid_ifname(args.mgmt)
    cfg = load_config()
    if cfg["pending"] and cfg["mgmt"] != args.mgmt:
        raise NetError("A change of the management address is not completed. Complete that change first")
    if args.mgmt not in links():
        raise NetError("There is no interface %s" % args.mgmt)
    cfg.update(mgmt=args.mgmt, client_user=args.client_user)
    if args.ui_port:
        cfg["ui_port"] = args.ui_port
    if args.ssh_port:
        cfg["ssh_ports"] = sorted(set(args.ssh_port))
    client_uid(cfg)
    save_config(cfg)


def ssh_sessions_elsewhere(cfg):
    """Addresses with a live SSH session that did not come in on the
    management interface: switching the firewall on would cut these off."""
    here = {a.get("local") for a in links().get(cfg["mgmt"], {}).get("addr_info", [])}
    out = set()
    text = run(["ss", "-Htn", "state", "established"])
    for line in text.splitlines():
        words = line.split()
        if len(words) < 4:
            continue
        host, _, port = words[2].rpartition(":")
        # [fe80::1]%eno1 or [fe80::1%eno1]; every interface can have the same fe80:: address
        host, _, zone = re.sub(r"[][]", "", host).replace("::ffff:", "").partition("%")
        if port.isdigit() and int(port) in cfg["ssh_ports"] and (
                host not in here or zone not in ("", cfg["mgmt"])):
            try:
                if ipaddress.ip_address(host).is_loopback:
                    continue
            except ValueError:
                pass
            out.add(host)
    return sorted(out)


def firewall_enable(force=False):
    cfg = load_config()
    elsewhere = ssh_sessions_elsewhere(cfg)
    if elsewhere and not force:
        raise NetError("An SSH session is connected to %s, which is not an address of the management "
                       "interface %s. If the firewall is on, that session stops."
                       % (", ".join(elsewhere), cfg["mgmt"]))
    # SSH and UI rules first (this raises unless they are all in), only then switch it on.
    ufw_sync(cfg)
    ufw("default", "deny", "incoming")
    ufw("--force", "enable")
    status = ufw_status(cfg)
    if not status["active"] or not status["in_sync"]:
        raise NetError("UFW is not on with the correct rules. To see its status, do: sudo ufw status verbose")
    print("UFW is on. It accepts SSH and the web UI on %s only." % cfg["mgmt"])
    for rule in status["broad"]:
        print("NOTE: Your UFW rule '%s' has no interface. Thus, it also has an effect on interfaces other than %s."
              % (rule, cfg["mgmt"]))


def main(argv=None):
    p = argparse.ArgumentParser(description="PTPWatchdog network helper (runs as root)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    sub.add_parser("status")
    f = sub.add_parser("firewall-enable")
    f.add_argument("--force", action="store_true",
                   help="even if an SSH session is not on the management interface")
    c = sub.add_parser("configure")
    c.add_argument("--mgmt", required=True)
    c.add_argument("--client-user", required=True)
    c.add_argument("--ui-port", type=int)
    c.add_argument("--ssh-port", type=int, action="append")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(message)s")
    try:
        if args.cmd == "serve":
            serve()
        elif args.cmd == "configure":
            configure(args)
        elif args.cmd == "firewall-enable":
            firewall_enable(args.force)
        else:
            print(json.dumps(Netd().op_status({}), indent=2))
    except NetError as exc:
        sys.exit("ERROR: %s" % exc)


if __name__ == "__main__":
    main()
