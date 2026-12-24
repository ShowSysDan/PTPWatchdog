"""
PTPWatchdog: PTP clock monitor for Dante / AES67 networks, with the VLAN
interfaces it listens on. Flask app factory.

Startup order: config -> logging -> database -> settings (syslog) -> event
writer -> auth hooks -> blueprints -> watcher thread.
"""
import logging
import os
from datetime import datetime

from flask import Flask, jsonify, render_template, request

from app import db
from app.__version__ import __version__
from app.extensions import limiter
from config import config

logger = logging.getLogger("ptpwatchdog")


def create_app(config_name: str = "default", overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    cfg = config[config_name]
    if hasattr(cfg, "check"):
        cfg.check()
    app.config.from_object(cfg)
    app.config.update(overrides or {})

    from app.services import egress, events, netclient, settings, watcher
    from app.services.syslog_service import apply_syslog, configure_logging
    configure_logging(app.debug)
    egress.configure(app.config["MGMT_INTERFACE"])
    netclient.configure(app.config["NETD_SOCKET"])

    db.configure(app.config["DATABASE_PATH"])
    db.migrate()
    settings.on_change(apply_syslog)
    settings.load(force=True)                 # also turns syslog on
    events.start()
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = settings.flask_secret_key()
    limiter.init_app(app)

    from app.routes.auth import auth_bp, init_auth
    from app.routes.main import main_bp
    from app.routes.network import network_bp
    from app.routes.settings import settings_bp
    init_auth(app)
    for bp in (auth_bp, main_bp, network_bp, settings_bp):
        app.register_blueprint(bp)
    _register_filters(app)
    _register_errors(app)

    @app.context_processor
    def _globals():
        return {"version": __version__}

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
                                "base-uri 'none'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        if request.endpoint != "static":
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    if app.config["RUN_WATCHER"]:
        watcher.start(os.path.join(os.path.dirname(os.path.abspath(app.config["DATABASE_PATH"])),
                                   "watcher.lock"))
    logger.info("STARTUP version=%s database=%s management=%s watcher=%s", __version__,
                app.config["DATABASE_PATH"], app.config["MGMT_INTERFACE"] or "any",
                "on" if app.config["RUN_WATCHER"] else "off")
    return app


def _register_errors(app):
    def _json():
        return request.path.startswith("/api/") or request.is_json

    @app.errorhandler(db.DatabaseUnavailable)
    def _db_down(exc):
        logger.error("DB_UNAVAILABLE path=%r: %s", request.path[:200], exc)
        if _json():
            return jsonify({"error": "Database unavailable"}), 503
        return render_template("error.html", code=503, title="Database unavailable",
                               message="PTPWatchdog can't use its database file right now (is the "
                                       "disk full?). It keeps watching with the settings it has."), 503

    for code, title in ((400, "Bad request"), (403, "No access"), (404, "Not found"),
                        (405, "Not allowed"), (413, "Too large"), (429, "Too many attempts"),
                        (500, "Something went wrong")):
        def handler(exc, code=code, title=title):
            msg = title if code in (404, 500) else (getattr(exc, "description", "") or title)
            if _json():
                return jsonify({"error": msg}), code
            return render_template("error.html", code=code, title=title, message=msg), code
        app.register_error_handler(code, handler)


def _register_filters(app):
    @app.template_filter("dur")
    def dur(seconds):
        if seconds is None:
            return ""
        s = int(seconds)
        if s < 90:
            return "%d s" % max(s, 0)
        if s < 5400:
            return "%d min" % round(s / 60)
        if s < 129600:
            return "%d h" % round(s / 3600)
        return "%d days" % round(s / 86400)

    @app.template_filter("when")
    def when(ts):
        """A Unix time in this machine's time zone."""
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")

    @app.template_filter("num")
    def num(value):
        return "{:,}".format(int(value or 0))
