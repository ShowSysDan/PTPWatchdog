"""The web app through Flask's test client, with the helper faked."""
import re
import time

import pytest

from werkzeug.security import generate_password_hash

from app import create_app, db
from app.services import events, live, netclient, settings, vlans, watcher

PW = "correct horse battery"
HASH = generate_password_hash(PW, "pbkdf2:sha256:1000")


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


def make_app(url, state):
    settings._listeners.clear()
    return create_app("development", {"DATABASE_URL": url, "STATE_DIR": str(state), "RUN_WATCHER": False,
                                      "MGMT_INTERFACE": "", "TESTING": True, "RATELIMIT_ENABLED": False})


def add_user(pg, name, user=1, admin=0, **more):
    cols = dict(username=name, password_hash=HASH, is_app_user=user, is_app_admin=admin, **more)
    return pg("INSERT INTO shared.users (%s) VALUES (%s) RETURNING id"
              % (", ".join(cols), ", ".join(["%s"] * len(cols))), list(cols.values()))[0][0]


@pytest.fixture
def app(pg, pg_url, tmp_path, helper):
    add_user(pg, "boss", 1, 1)
    add_user(pg, "guest", 1, 0)
    app = make_app(pg_url, tmp_path)
    yield app
    events.flush()


class Browser:
    def __init__(self, app, user=None):
        self.c = app.test_client()
        if user:
            assert self.post("/login", username=user, password=PW).status_code == 302

    def token(self):
        m = re.search(r'csrf_token" value="(\w+)"', self.c.get("/", follow_redirects=True).text)
        return m.group(1)

    def get(self, url):
        return self.c.get(url)

    def post(self, url, **data):
        return self.c.post(url, data=dict(data, csrf_token=self.token()))

    def says(self, url="/"):
        return " ".join(re.findall(r'class="flash[^>]*>([^<]*)<', self.c.get(url).text))


def rules(app):
    return [r for r in app.url_map.iter_rules() if r.endpoint != "static"]


def fill(rule):
    return re.sub(r"<[^>]+>", lambda m: {"name": "eth0.10"}.get(m.group(0).split(":")[-1].strip("<>"), "1")
                  if "any" not in m.group(0) else re.search(r"\((\w+)", m.group(0)).group(1), rule.rule)


def test_everything_needs_a_sign_in(app):
    b = app.test_client()
    for r in rules(app):
        if r.endpoint in ("auth.login", "auth.login_post", "auth.logout", "main.healthz"):
            continue
        for method in r.methods - {"HEAD", "OPTIONS"}:
            resp = b.open(fill(r), method=method)
            assert resp.status_code == (401 if r.rule.startswith("/api/") else 302), r
            assert resp.status_code == 401 or "/login" in resp.location


def test_viewers_can_change_nothing(app, helper):
    v = Browser(app, "guest")
    helper.clear()
    for r in rules(app):
        if "POST" in r.methods and r.endpoint not in ("auth.login_post", "auth.logout"):
            assert v.post(fill(r)).status_code == 403, r
    for url in ("/settings", "/network"):
        assert v.get(url).status_code == 403
        assert url not in v.get("/").text
    assert helper == []
    for url in ("/", "/events", "/api/status"):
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


def test_app_user_and_app_admin_are_separate_rights(app, pg):
    for name, user, admin in (("nobody", 0, 0), ("only_admin", 0, 1)):
        add_user(pg, name, user, admin, role="admin")
        b = Browser(app)
        assert b.post("/login", username=name, password=PW).status_code == 403
        assert b.get("/").status_code == 302
    for n, flag in enumerate(("is_locked", "pending_approval")):
        add_user(pg, "off%d" % n, 1, 1, **{flag: 1})
        assert Browser(app).post("/login", username="off%d" % n, password=PW).status_code == 403


def session_of(browser):
    return browser.c.get_cookie("session").value


def test_session_is_shared_with_the_other_apps(app, pg):
    # made by a sister app, with flags that must not be believed
    uid = add_user(pg, "sso", 1, 0)
    pg("INSERT INTO shared.app_sessions (sid, user_id, data, expires_at)"
       " VALUES ('a-session-of-another-app', %s, %s, now() at time zone 'utc' + interval '1 hour')",
       (uid, '{"user_id": %d, "username": "sso", "is_app_admin": true, "_csrf_token": "abc"}' % uid))
    c = app.test_client()
    c.set_cookie("session", "a-session-of-another-app")
    assert c.get("/").status_code == 200 and c.get("/settings").status_code == 403
    # looking doesn't make it last longer
    left = pg("SELECT expires_at - now() at time zone 'utc' < interval '61 min' FROM shared.app_sessions"
              " WHERE sid = 'a-session-of-another-app'")
    assert left == [(True,)]
    # signed out there = signed out here, and it isn't written back
    pg("DELETE FROM shared.app_sessions")
    assert c.get("/").status_code == 302
    assert not pg("SELECT 1 FROM shared.app_sessions WHERE sid = 'a-session-of-another-app'")


def test_no_access_page_keeps_the_shared_session(app, pg):
    uid = add_user(pg, "outsider", 0, 0)
    pg("INSERT INTO shared.app_sessions (sid, user_id, data, expires_at)"
       " VALUES ('a-session-of-another-app', %s, %s, now() + interval '1 day')", (uid, '{"user_id": %d}' % uid))
    c = app.test_client()
    c.set_cookie("session", "a-session-of-another-app")
    page = c.get("/")
    assert page.status_code == 403 and "does not have access" in page.text and "Sign out" in page.text
    assert c.get("/api/status").status_code == 403
    assert pg("SELECT user_id FROM shared.app_sessions") == [(uid,)]


def test_login_changes_the_id_and_logout_ends_it(app, pg):
    b = Browser(app)
    b.token()
    before = session_of(b)
    b.post("/login", username="boss", password=PW)
    assert "_role_checked_at" not in pg("SELECT data FROM shared.app_sessions WHERE user_id > 0")[0][0]
    after = session_of(b)
    assert before != after and pg("SELECT sid FROM shared.app_sessions") == [(after,)]
    other = app.test_client()
    other.set_cookie("session", after)
    assert other.get("/").status_code == 200
    assert b.post("/logout").status_code == 302
    assert other.get("/").status_code == 302 and b.get("/").status_code == 302
    assert not pg("SELECT 1 FROM shared.app_sessions WHERE user_id IS NOT NULL")


def test_lost_rights_count_at_once_for_changes(app, pg):
    b, tok = Browser(app, "boss"), None
    tok = b.token()
    pg("UPDATE shared.users SET is_app_admin = 0 WHERE username = 'boss'")
    assert b.c.post("/network/recheck", data={"csrf_token": tok}).status_code == 403
    pg("UPDATE shared.users SET is_locked = 1 WHERE username = 'boss'")
    assert b.c.post("/network/recheck", data={"csrf_token": tok}).status_code == 403
    assert b.get("/").status_code == 403
    pg("DELETE FROM shared.users WHERE username = 'boss'")
    assert b.get("/").status_code == 302


def test_only_admins_see_who_did_what(app):
    Browser(app).post("/login", username="mallory", password="nope")
    watcher.ListenerLog(None, "FOH").warning("event=leader_change old=a new=b")
    events.flush()
    boss, guest = Browser(app, "boss"), Browser(app, "guest")
    for url in ("/", "/events", "/events?level=changes", "/events?q=LOGIN_FAIL"):
        assert "mallory" not in guest.get(url).text
    assert "mallory" in boss.get("/events").text and "leader_change" in guest.get("/events").text


def test_database_down(app, pg, pg_url, tmp_path, monkeypatch):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0", kuma_url="https://kuma.example/api/push/tok")
    db.configure("postgresql://x:s3cret@127.0.0.1:1/none", "ptpwatchdog")
    live.refresh()
    assert [r["label"] for r in live.current()[0]] == ["Main"]        # keeps what it has
    for url in ("/", "/login", "/events", "/api/status"):
        r = b.get(url)
        assert r.status_code == 503 and "s3cret" not in r.text
    assert b.c.post("/login", data={"username": "boss", "password": PW}).status_code == 503
    assert b.get("/healthz").status_code == 503 and b.get("/static/js/app.js").status_code == 200
    # and a restart in that state starts from the kept copy
    monkeypatch.setattr(live, "_listeners", None)
    app2 = make_app("postgresql://x:s3cret@127.0.0.1:1/none", tmp_path)
    rows, values = live.current()
    assert rows[0]["interface"] == "eth0" and values["retention_days"] == 7
    assert (tmp_path / "config.json").stat().st_mode & 0o77 == 0
    # back again: no restart needed
    db.configure(pg_url, "ptpwatchdog")
    assert app2.test_client().get("/login").status_code == 200


def test_events_wait_for_the_database(app, pg_url, monkeypatch):
    monkeypatch.setattr(db, "RETRY_S", 0.0)
    real = time.sleep
    monkeypatch.setattr(events.time, "sleep", lambda s: real(min(s, 0.05)))
    db.configure("postgresql://x:y@127.0.0.1:1/none", "ptpwatchdog")
    watcher.ListenerLog(None, "FOH").warning("event=sync_lost while=down \0 \udc80")
    real(0.3)
    db.configure(pg_url, "ptpwatchdog")
    for _ in range(100):
        real(0.05)
        if events.search(text="while=down"):
            return
    raise AssertionError("the event was lost")


def test_missing_rights_are_named(pg, pg_url, app):
    pg("DROP ROLE IF EXISTS ptpw_test")
    pg("CREATE ROLE ptpw_test LOGIN")
    try:
        db.configure(pg_url.replace("postgres@", "ptpw_test@"), "ptpw_other")
        assert db.problems("shared") == ['GRANT CREATE ON DATABASE "postgres" TO "ptpw_test";',
                                         'GRANT USAGE ON SCHEMA "shared" TO "ptpw_test";']
        pg("GRANT USAGE ON SCHEMA shared TO ptpw_test; GRANT SELECT ON shared.users TO ptpw_test;"
           "CREATE SCHEMA ptpw_other AUTHORIZATION ptpw_test")
        assert db.problems("shared") == ['GRANT SELECT, INSERT, UPDATE, DELETE ON "shared".app_sessions'
                                         ' TO "ptpw_test";']
        pg("GRANT SELECT, INSERT, UPDATE, DELETE ON shared.app_sessions TO ptpw_test")
        assert db.problems("shared") == []
        db.migrate()                              # works without CREATE on the database
        assert db.query("SELECT * FROM listeners") == []
    finally:
        db.configure(pg_url, "ptpwatchdog")
        pg("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'ptpw_test'")
        pg("DROP OWNED BY ptpw_test CASCADE; DROP ROLE ptpw_test")


@pytest.mark.parametrize("url", ["", "nonsense", "postgresql://u:p@ss:w0rd@h/db", "postgresql://u:p%zz@h/db"])
def test_bad_database_url_is_not_quoted(url):
    with pytest.raises(RuntimeError) as e:
        db.configure(url, "ptpwatchdog")
    assert "p@ss" not in str(e.value) and "w0rd" not in str(e.value) and "%zz" not in str(e.value)


def test_odd_input(app):
    b = Browser(app, "boss")
    assert b.get("/events?q=%00").status_code == 400
    assert b.get("/events?before=99999999999999999999999").status_code == 200
    assert b.get("/listeners/99999999999999999999").status_code == 404
    assert b.get("/events?q=%25_%5C").status_code == 200


def test_vlan_records(app, helper, monkeypatch):
    here = []
    monkeypatch.setattr(netclient, "status", lambda: {
        "error": "", "interfaces": [{"name": "eth0", "can_carry_vlans": True, "mgmt": True, "carrier": True,
                                     "speed": 0, "addresses": [], "mac": "", "vlan": None, "managed": False}],
        "vlans": [dict(v) for v in here], "listen": [], "mgmt": {"addresses": [], "dns": [], "pending": None},
        "firewall": {"installed": True, "active": True, "in_sync": True}, "outdated": False})
    v = {"name": "eth0.10", "parent": "eth0", "vlan_id": 10, "mode": "static", "address": "10.1.0.5/24",
         "state": "ok", "detail": "10.1.0.5/24"}
    here.append(v)
    b = Browser(app, "boss")
    b.post("/network/vlans/add", vlan_id="10", parent="eth0", mode="static", address="10.1.0.5/24",
           label="Main", listen="1")
    assert "not on this machine" not in b.get("/network").text
    here.clear()                                  # a new machine, same database
    assert "not on this machine" in b.get("/network").text
    vlans.copy()
    assert len(vlans.missing(netclient.status())) == 1       # an empty machine doesn't wipe the records
    helper.clear()
    b.post("/network/vlans/eth0.10/restore")
    assert ("vlan_add", {"parent": "eth0", "vlan_id": 10, "mode": "static", "address": "10.1.0.5/24"}) in helper
    b.post("/network/vlans/eth0.10/forget")
    assert db.query("SELECT * FROM vlans") == [] and db.query("SELECT * FROM listeners") == []


def test_add_vlan_makes_a_listener(app, helper):
    b = Browser(app, "boss")
    helper.clear()
    b.post("/network/vlans/add", vlan_id="10", parent="eth0", mode="linklocal", address="",
           label="Main Stage", listen="1", kuma_url="https://kuma.example/api/push/tok")
    row = db.query("SELECT * FROM listeners")[0]
    assert (row["label"], row["interface"], row["enabled"]) == ("Main Stage", "eth0.10", True)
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
    assert v["retention_days"] == 7 and v["syslog_host"] == "10.0.0.9" and v["kuma_url"].endswith("secret1")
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
                                 "http://:80/x", "ftp://kuma/x", "http://kuma", "http://kuma/api/push/x\x7f", "http://kuma/\x01"])
def test_unusable_kuma_urls(url):
    with pytest.raises(ValueError):
        settings.parse(settings.BY_KEY["kuma_url"], url)


def test_live_pages_refresh_themselves_not_the_form(app, helper):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0")
    page = b.post("/listeners/1/save", label="")
    assert page.status_code == 400 and 'data-live="/listeners/1"' in page.text
    assert b.get("/listeners/1").status_code == 200


def test_kuma_test_button(app, monkeypatch):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0", kuma_url="https://kuma.example/api/push/tok")
    assert "/listeners/1/kuma-test" in b.get("/listeners/1").text
    asked = []
    monkeypatch.setattr(watcher, "test_kuma", lambda i: asked.append(i) or "")
    b.post("/listeners/1/kuma-test")
    b.post("/settings/kuma-test")
    assert asked == [1, None]
    monkeypatch.undo()
    b.post("/listeners/1/kuma-test")                # no watcher in this test
    assert "did not send" in b.says()


def test_firewall_list_is_sent_again_after_a_vlan_went(app, helper, monkeypatch):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0.10")
    real = vlans.forget

    def down(name):
        raise db.DatabaseUnavailable("down")
    monkeypatch.setattr(vlans, "forget", down)
    assert b.post("/network/vlans/eth0.10/remove").status_code == 503
    monkeypatch.setattr(vlans, "forget", real)
    helper.clear()
    live.refresh()                                # the listener is still there, the helper dropped it
    assert ("listen_set", {"interfaces": ["eth0.10"]}) in helper


def test_removed_listener_does_not_lose_events(app, monkeypatch):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0")
    events.flush()
    real, calls = events._write, []

    def write(rows):
        calls.append(len(rows))
        if len(calls) == 1:
            raise events.psycopg2.errors.ForeignKeyViolation("listener is gone")
        real(rows)
    monkeypatch.setattr(events, "_write", write)
    watcher.ListenerLog(1, "Main").warning("event=sync_lost kept=yes")
    for _ in range(60):
        time.sleep(0.05)
        if events.search(text="kept=yes"):
            return
    raise AssertionError("lost")


def test_older_events_stay_in_order(app):
    db.execute("DELETE FROM events")
    for ts in (5000, 1000, 3000):                # as after a late import
        db.execute("INSERT INTO events (ts, label, level, event, message) VALUES (%s, 'x', 'info', 'e', '')", (ts,))
    rows = events.search()
    assert [r["ts"] for r in rows] == [5000, 3000, 1000]
    assert [r["ts"] for r in events.search(before=rows[0]["id"])] == [3000, 1000]


def test_a_stuck_server_does_not_hold_us(app, monkeypatch):
    monkeypatch.setattr(db, "ANSWER_S", 0.5)
    db._waiting.limit = 0.5
    began = time.monotonic()
    try:
        with pytest.raises(db.DatabaseUnavailable):
            db.query("SELECT pg_sleep(8)")
    finally:
        db._waiting.limit = 15.0
    assert time.monotonic() - began < 3 and db.query("SELECT 1 AS x") == [{"x": 1}]


def test_ignore_button(app, tmp_path):
    b = Browser(app, "boss")
    b.post("/listeners/add", label="Main", interface="eth0")
    assert "Ignore in Uptime Kuma" not in b.get("/listeners/1").text      # nothing to ignore it in
    b.post("/listeners/1/save", label="Main", kuma_url="https://kuma.example/api/push/tok")
    assert "Ignore in Uptime Kuma" in b.get("/listeners/1").text
    assert b.post("/listeners/1/ignore", **{"for": "x"}).status_code == 400
    assert b.post("/listeners/1/ignore").status_code == 400
    for choice, words in (("1h", "ignores this network for Uptime Kuma until 20"), ("on", "until an admin stops this")):
        b.post("/listeners/1/ignore", **{"for": choice})
        for url in ("/", "/listeners/1"):
            assert words in b.get(url).text
        assert "Stop ignoring" in b.get("/listeners/1").text
        assert b.get("/api/status").json["listeners"][0]["ignored"] is True
        assert watcher.ignored(live.current()[0][0])
    # kept over a restart without the database, also "until I stop it"
    assert live._from_file() and watcher.ignored(live.current()[0][0])
    b.post("/listeners/1/save", label="Main", kuma_url_clear="1")        # no URL left: it can still be stopped
    assert "Stop ignoring" in b.get("/listeners/1").text
    b.post("/listeners/1/ignore", **{"for": "stop"})
    assert not watcher.ignored(live.current()[0][0]) and "Stop ignoring" not in b.get("/listeners/1").text
    db.execute("UPDATE listeners SET ignore_until = %s", (time.time() - 1,))
    assert "ignores this network" not in b.get("/").text
    events.flush()
    assert {"LISTENER_IGNORE", "LISTENER_IGNORE_STOP"} <= {e["event"] for e in events.search()}


def test_new_column_on_an_older_database(app, pg, pg_url):
    pg("ALTER TABLE ptpwatchdog.listeners DROP COLUMN ignore_until")
    db.configure(pg_url, "ptpwatchdog")
    assert db.query("SELECT ignore_until FROM listeners") == []


def test_a_reader_does_not_hold_up_a_start(app, pg_url):
    other = db.psycopg2.connect(pg_url)                   # such as pg_dump
    try:
        other.cursor().execute("SELECT * FROM ptpwatchdog.listeners")
        db.configure(pg_url, "ptpwatchdog")
        began = time.monotonic()
        assert db.query("SELECT 1 AS x") and time.monotonic() - began < 2
    finally:
        other.close()
