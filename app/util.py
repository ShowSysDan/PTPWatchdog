"""Small helpers shared by routes and services (no Flask, no DB)."""
import ipaddress
import re

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def valid_address(value: str) -> bool:
    """IPv4 address or DNS name (SNMP and syslog go over IPv4)."""
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return bool(_HOST_RE.match(value)) and not value.replace(".", "").isdigit()
