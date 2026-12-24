"""
Everything this app sends (syslog, Uptime Kuma) leaves through the management
interface, enforced per socket with SO_BINDTODEVICE and not left to routing.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import urllib.parse

_interface = ""


def configure(interface: str) -> None:
    global _interface
    _interface = interface


def tie(sock: socket.socket) -> None:
    """Restrict a socket to the management interface."""
    if _interface:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, _interface.encode())


def connect(address, timeout) -> socket.socket:
    """TCP over IPv4 through the management interface."""
    last = None
    for *_, addr in socket.getaddrinfo(address[0], address[1], socket.AF_INET, socket.SOCK_STREAM):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(timeout)
            tie(s)
            s.connect(addr)
            return s
        except OSError as exc:
            last = exc
            s.close()
    raise last or OSError("no IPv4 address for %s" % address[0])


def http_get(url: str, timeout: float, insecure: bool = False) -> int:
    """GET url and return the status code. Redirects are not followed and
    proxy settings are not used."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    conn._create_connection = lambda addr, t=None, src=None: connect(addr, timeout)
    try:
        conn.request("GET", parts.path + ("?" + parts.query if parts.query else ""),
                     headers={"User-Agent": "PTPWatchdog"})
        resp = conn.getresponse()
        resp.read(65536)
        return resp.status
    finally:
        conn.close()
