"""
Startup configuration, read from the environment (the systemd unit loads .env
with EnvironmentFile=; run.py loads it with python-dotenv).

Only server-level items are here. Syslog, Uptime Kuma, thresholds and the
listeners are in the database, edited in the web UI (app/services/settings.py).
VLANs and addresses belong to the network helper (netd/ptpwatchdog_netd.py).
"""
import os
from datetime import timedelta

_HERE = os.path.dirname(os.path.abspath(__file__))


def _bool(name, default="0"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


class Config:
    # Optional. Empty = generated once and kept in the database.
    SECRET_KEY = os.environ.get("SECRET_KEY", "").strip() or None
    MAX_CONTENT_LENGTH = 256 * 1024

    DATABASE_PATH = os.environ.get("DATABASE_PATH") or os.path.join(_HERE, "data", "ptpwatchdog.db")
    # The untagged interface: the web UI, syslog and Uptime Kuma use this one
    # only. Empty = not tied to an interface (development).
    MGMT_INTERFACE = os.environ.get("MGMT_INTERFACE", "").strip()
    WEB_PORT = int(os.environ.get("PTPWATCHDOG_PORT", "5080"))
    NETD_SOCKET = os.environ.get("PTPW_NETD_SOCKET", "/run/ptpwatchdog/netd.sock")

    # Its own cookie name, so it never collides with the family's shared
    # "session" cookie.
    SESSION_COOKIE_NAME = "ptpwatchdog"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE")
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)

    # 0 = serve the pages only, listen to nothing.
    RUN_WATCHER = _bool("RUN_WATCHER", "1")


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False

    @classmethod
    def check(cls):
        if not cls.MGMT_INTERFACE:
            raise RuntimeError("MGMT_INTERFACE is not set (.env): the interface with the untagged, "
                               "fixed address. install.sh sets it.")


config = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "default": ProductionConfig,      # development only when asked for (FLASK_ENV=development)
}
