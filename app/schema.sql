-- PTPWatchdog's own tables, in DATABASE_SCHEMA (the search_path). Runs at every
-- start: every statement must stay IF NOT EXISTS. A new column goes in the
-- CREATE TABLE and in an ALTER TABLE below it, inside a check like the one for
-- ignore_until: ALTER locks the table even when the column is there, so a running
-- pg_dump would keep everybody out.
-- Times are Unix seconds (UTC). Accounts are not here: they are in the shared
-- schema, which 321Theater owns.

-- One PTP listener per interface. NULL in a threshold column = the default
-- from the Settings page.
CREATE TABLE IF NOT EXISTS listeners (
    id             SERIAL PRIMARY KEY,
    label          TEXT NOT NULL,
    interface      TEXT NOT NULL UNIQUE,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    kuma_url       TEXT,
    threshold      INTEGER,
    "window"       INTEGER,
    stable         DOUBLE PRECISION,
    sync_timeout   DOUBLE PRECISION,
    forget_after   DOUBLE PRECISION,
    startup_grace  DOUBLE PRECISION,
    ignore_seq     BOOLEAN,
    ignore_until   DOUBLE PRECISION,           -- Uptime Kuma hears "up" until then, 'infinity' = until stopped
    created_at     DOUBLE PRECISION NOT NULL
);
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'listeners'::regclass
                   AND attname = 'ignore_until' AND NOT attisdropped) THEN
        ALTER TABLE listeners ADD COLUMN ignore_until DOUBLE PRECISION;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS listeners_label ON listeners (lower(label));

-- The VLAN interfaces, as last set up in the web UI. The root helper makes them
-- from its own copy (/etc/ptpwatchdog/network.json), so they come up at boot
-- without the database, and it never takes orders from this table by itself:
-- an admin can put them back from here on a new machine (services/vlans.py).
CREATE TABLE IF NOT EXISTS vlans (
    name        TEXT PRIMARY KEY,
    parent      TEXT NOT NULL,
    vlan_id     INTEGER NOT NULL,
    mode        TEXT NOT NULL,                 -- linklocal, static, none
    address     TEXT NOT NULL DEFAULT '',
    updated_at  DOUBLE PRECISION NOT NULL
);

-- The last days of events, for the web UI (syslog keeps the full record): PTP
-- events and the audit trail (label NULL). The label is copied in, so history
-- outlives a removed listener.
CREATE TABLE IF NOT EXISTS events (
    id           BIGSERIAL PRIMARY KEY,
    ts           DOUBLE PRECISION NOT NULL,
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
    updated_at  DOUBLE PRECISION NOT NULL,
    updated_by  TEXT
);
