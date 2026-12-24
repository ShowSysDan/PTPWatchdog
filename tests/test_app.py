"""The web app through Flask's test client, with the helper faked."""
import re

import pytest

from app import create_app, db
from app.services import auth_service, events, netclient, settings, watcher

PW = "correct horse battery"


@pytest.fixture
def helper(monkeypatch):
    calls = []

    def call(op, timeout=0, **args):
        calls.append((op, args))
        if op in ("status", "mgmt_pending"):
            raise netclient.HelperDown("down")
        if op == "vlan_add":
            return {"name": "eth0.%d" % args["vlan_id"], "state": "ok", "detail": "169.254.1.1/16"}
        if op == "mgmt_set":
            return {"confirm_seconds": 180}
        return {}
    monkeypatch.setattr(netclient, "call", call)
    monkeypatch.setattr(netclient, "_acked", None)
    return calls


@pytest.fixture
def app(tmp_path, helper):
    settings._listeners.clear()
    app = create_app("development", {"DATABASE_PATH": str(tmp_path / "t.db"), "RUN_WATCHER": False,
                                     "MGMT_INTERFACE": "", "TESTING": True, "RATELIMIT_ENABLED": False})
    auth_service.create("boss", PW, True)
    auth_service.create("guest", PW, False)
    return app


class Browser:
    def __init__(self, app, user=None):
        self.c = app.test_client()
        if user:
            assert self.post("/login", username=user, password=PW).status_code == 302

    def token(self):
        m = re.search(r'csrf_token" value="(\w+)"', self.c.get("/account", follow_redirects=True).text)
        return m.group(1)

    def get(self, url):
        return self.c.get(url)

    def post(self, url, **data):
        return self.c.post(url, data=dict(data, csrf_token=self.token()))

    def says(self, url="/account"):
        return " ".join(re.findall(r'class="flash[^>]*>([^<]*)<', self.c.get(url).text))


def rules(app):
    return [r for r in app.url_map.iter_rules() if r.endpoint != "static"]


def fill(rule):
    return re.sub(r"<[^>]+>", lambda m: {"name": "eth0.10"}.get(m.group(0).split(":")[-1].strip("<>"), "1")
                  if "any" not in m.group(0) else re.search(r"\((\w+)", m.group(0)).group(1), rule.rule)


def test_everything_needs_a_sign_in(app):
    b = app.test_client()
    for r in rules(app):
        if r.endpoint in ("auth.login", "auth.login_post", "main.healthz"):
            continue
        for method in r.methods - {"HEAD", "OPTIONS"}:
            resp = b.open(fill(r), method=method)
            assert resp.status_code == (401 if r.rule.startswith("/api/") else 302), r
            assert resp.status_code == 401 or "/login" in resp.location


def test_viewers_can_change_nothing(app, helper):
    v = Browser(app, "guest")
    helper.clear()
    for r in rules(app):
        if "POST" in r.methods and r.endpoint not in ("auth.login_post", "auth.logout", "auth.change_password"):
            assert v.post(fill(r)).status_code == 403, r
    assert v.get("/settings").status_code == 403
    assert helper == []
    for url in ("/", "/events", "/network", "/account", "/api/status"):
        assert v.get(url).status_code == 200


def test_csrf_is_required(app, helper):
    b = Browser(app, "boss")
    helper.clear()
    for r in rules(app):
        if "POST" in r.methods and r.endpoint != "auth.login_post":
            assert b.c.post(fill(r)).status_code == 400, r
    assert {c[0] for c in helper} <= {"mgmt_pending"}


def test_bad_login_and_open_redirect(app):
    b = Browser(app)
    assert b.post("/login", username="boss", password="nope").status_code == 401
    assert b.post("/login", username="nobody", password="nope").status_code == 401
    r = b.post("/login", username="boss", password=PW, next="//evil.example")
    assert r.location == "/"


def test_password_change_ends_other_sessions(app):
    a, b = Browser(app, "guest"), Browser(app, "guest")
    a.post("/account/password", current=PW, new="another password", again="another password")
    assert a.get("/").status_code == 200 and b.get("/").status_code == 302
    boss = Browser(app, "boss")
    boss.post("/users/2/remove")
    assert a.get("/").status_code == 302


def test_last_admin_stays(app):
    b = Browser(app, "boss")
    b.post("/users/1/remove")
    b.post("/users/1/viewer")
    assert auth_service.get(1)["is_admin"]


def test_add_vlan_makes_a_listener(app, helper):
    b = Browser(app, "boss")
    helper.clear()
    b.post("/network/vlans/add", vlan_id="10", parent="eth0", mode="linklocal", address="",
           label="Main Stage", listen="1", kuma_url="https://kuma.example/api/push/tok")
    row = db.query("SELECT * FROM listeners")[0]
    assert (row["label"], row["interface"], row["enabled"]) == ("Main Stage", "eth0.10", 1)
    changes = [c for c in helper if c[0] not in ("mgmt_pending", "status")]
    assert [c[0] for c in changes] == ["vlan_add", "listen_set"]
    assert changes[1][1] == {"interfaces": ["eth0.10"]}
    # a name already taken: refused before the interface is made
    helper.clear()
    b.post("/network/vlans/add", vlan_id="11", parent="eth0", mode="none", label="main stage", listen="1")
    assert "vlan_add" not in [c[0] for c in helper]
    # the push URL is a secret: on no page, and not in the log
    for url in ("/", "/network", "/listeners/1", "/events"):
        assert "api/push/tok" not in b.get(url).text
    events.flush()
    assert "api/push/tok" not in str(events.search(limit=1000))
    b.post("/network/vlans/eth0.10/remove")
    assert db.query("SELECT * FROM listeners") == []
    assert helper[-1] == ("mgmt_pending", {}) or ("listen_set", {"interfaces": []}) in helper


def test_listener_thresholds(app, helper):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="FOH", interface="eth0")
    base = dict(label="FOH", threshold="5", window="", stable="", sync_timeout="1.5", forget_after="",
                startup_grace="", ignore_seq="1")
    b.post("/listeners/1/save", **base)
    row = db.query("SELECT * FROM listeners")[0]
    assert (row["threshold"], row["window"], row["sync_timeout"], row["ignore_seq"]) == (5, None, 1.5, 1)
    cfg = watcher.Watcher._config(row, settings.load())
    assert (cfg.threshold, cfg.window, cfg.ignore_seq) == (5, 60, True)
    assert b.post("/listeners/1/save", **dict(base, threshold="0")).status_code == 400
    assert b.post("/listeners/1/save", **dict(base, stable="nan")).status_code == 400
    assert b.post("/listeners/add", label="Two", interface="eth0").status_code == 302
    assert len(db.query("SELECT * FROM listeners")) == 1
    assert b.get("/listeners/1").status_code == 200 and b.get("/listeners/9").status_code == 404


def test_settings(app):
    b = Browser(app, "boss")
    form = {s.key: settings.store(s.default) for s in settings.SPEC if s.kind != "bool"}
    form["kuma_url"] = "https://kuma.example/api/push/secret1"
    b.post("/settings", **dict(form, syslog_host="10.0.0.9", syslog_enabled="1"))
    v = settings.load()
    assert v["syslog_host"] == "10.0.0.9" and v["kuma_url"].endswith("secret1")
    assert "secret1" not in b.get("/settings").text
    b.post("/settings", **dict(form, kuma_url="", syslog_host="10.0.0.9"))      # blank keeps it
    assert settings.load()["kuma_url"].endswith("secret1") and not settings.load()["syslog_enabled"]
    b.post("/settings", **dict(form, kuma_url="", kuma_url_clear="1"))
    assert settings.load()["kuma_url"] == ""
    assert b.post("/settings", **dict(form, window="x")).status_code == 400
    events.flush()
    assert "secret1" not in str(events.search(limit=1000))


def test_repeats_are_held_back(app, monkeypatch):
    lines = []
    monkeypatch.setattr(watcher.event_log, "log", lambda level, msg, *a, **k: lines.append(msg % a))
    log = watcher.ListenerLog(1, "Main Stage")
    for _ in range(50):
        log.warning("event=sync_missed domain=v1/_DFLT missed=1")
    log.error("event=status_down reason=\"x\"")
    assert len(lines) == 11 and lines[0].startswith('vlan="Main Stage" event=sync_missed')
    log.release(watcher.time.monotonic() + 61)
    assert "event=repeats_held name=sync_missed count=40" in lines[-1]


def test_event_search(app):
    log = watcher.ListenerLog(None, "FOH")
    log.warning("event=leader_change old=10.0.0.1 new=10.0.0.2 pct=100%")
    log.info("event=started")
    events.flush()
    assert [e["event"] for e in events.search(level="problems")] == ["leader_change"]
    hit = events.search(text="0%")[0]
    assert hit["label"] == "FOH" and hit["message"] == "old=10.0.0.1 new=10.0.0.2 pct=100%"
    assert events.search(text="100_") == []


def test_visitors_cannot_choose_the_event_name(app):
    Browser(app).post("/login", username="x event=LOGIN", password="nope")
    events.flush()
    assert events.search(text="x event")[0]["event"] == "LOGIN_FAIL"


@pytest.mark.parametrize("url", ["http://[kuma/api/push/x", "http://kuma:99999/api/push/x",
                                 "http://:80/x", "ftp://kuma/x", "http://kuma"])
def test_unusable_kuma_urls(url):
    with pytest.raises(ValueError):
        settings.parse(settings.BY_KEY["kuma_url"], url)


def test_live_pages_refresh_themselves_not_the_form(app, helper):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0")
    page = b.post("/listeners/1/save", label="")
    assert page.status_code == 400 and 'data-live="/listeners/1"' in page.text
    assert b.get("/listeners/1").status_code == 200
