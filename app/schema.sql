-- PTPWatchdog schema (SQLite). Runs on every start: every statement must stay
-- IF NOT EXISTS. Times are Unix seconds (UTC).

CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash  TEXT NOT NULL,
    is_admin       INTEGER NOT NULL DEFAULT 0,
    session_stamp  TEXT NOT NULL,              -- new on every password change: ends old sessions
    created_at     REAL NOT NULL
);

-- One PTP listener per interface. NULL in a threshold column = the default
-- from the Settings page. VLAN interfaces themselves are not stored here:
-- the network helper owns them (/etc/ptpwatchdog/network.json).
CREATE TABLE IF NOT EXISTS listeners (
    id             INTEGER PRIMARY KEY,
    label          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    interface      TEXT NOT NULL UNIQUE,
    enabled        INTEGER NOT NULL DEFAULT 1,
    kuma_url       TEXT,
    threshold      INTEGER,
    window         INTEGER,
    stable         REAL,
    sync_timeout   REAL,
    forget_after   REAL,
    startup_grace  REAL,
    ignore_seq     INTEGER,
    created_at     REAL NOT NULL
);

-- The event log: PTP events and the audit trail (listener_id NULL). The label
-- is copied in, so history outlives a removed listener.
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY,
    ts           REAL NOT NULL,
    listener_id  INTEGER REFERENCES listeners (id) ON DELETE SET NULL,
    label        TEXT,
    level        TEXT NOT NULL,                -- info, warning, error
    event        TEXT NOT NULL,                -- e.g. sync_lost, VLAN_ADD
    message      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_listener_ts ON events (listener_id, ts);

-- App settings edited on the Settings page (app/services/settings.py).
-- One row per changed setting, a missing key has its default.
CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  REAL NOT NULL,
    updated_by  TEXT
);
