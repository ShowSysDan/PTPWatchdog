"""
Startup configuration, read from the environment (the systemd unit loads .env
with EnvironmentFile=; run.py loads it with python-dotenv).

Only server-level items are here. Syslog, Uptime Kuma, thresholds and the
listeners are in the database, edited in the web UI (app/services/settings.py).
VLANs and addresses are made by the network helper (netd/ptpwatchdog_netd.py).
"""
import os
from datetime import timedelta

_HERE = os.path.dirname(os.path.abspath(__file__))


def _bool(name, default="0"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


class Config:
    MAX_CONTENT_LENGTH = 256 * 1024

    # The family's shared PostgreSQL database, and this app's own schema in it.
    # Two PTPWatchdog machines on one database each need their own schema.
    DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
    DATABASE_SCHEMA = os.environ.get("DATABASE_SCHEMA", "").strip() or "ptpwatchdog"
    # The schema with the shared users and app_sessions tables (321Theater's).
    AUTH_DB_SCHEMA = os.environ.get("AUTH_DB_SCHEMA", "").strip() or "shared"
    # Our name in 321Theater's list of apps (services/access.py). Never change it on
    # a live machine: another key is a new app, without users.
    THEATER_APP_KEY = os.environ.get("THEATER_APP_KEY", "").strip() or "ptpwatchdog"
    # The address shown there. Empty = http://<management address>:<port>.
    PUBLIC_URL = os.environ.get("PTPWATCHDOG_URL", "").strip()
    # For the copy of the configuration that starts the watcher when the
    # database is down. systemd sets STATE_DIRECTORY.
    STATE_DIR = os.environ.get("STATE_DIRECTORY") or os.path.join(_HERE, "data")
    # The untagged interface: the web UI, the database, syslog and Uptime
    # Kuma use this one only. Empty = not tied to an interface (development).
    MGMT_INTERFACE = os.environ.get("MGMT_INTERFACE", "").strip()
    WEB_PORT = int(os.environ.get("PTPWATCHDOG_PORT", "5080"))
    NETD_SOCKET = os.environ.get("PTPW_NETD_SOCKET", "/run/ptpwatchdog/netd.sock")

    # The family's shared sign-in cookie. These must match the other apps.
    SESSION_COOKIE_NAME = "session"
    SESSION_COOKIE_DOMAIN = os.environ.get("SESSION_COOKIE_DOMAIN", "").strip() or None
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
