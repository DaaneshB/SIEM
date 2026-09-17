-- soc_core event store.
--
-- Hybrid layout: the columns are the fields the dashboard and detection
-- engine filter on, and `ocsf` holds the complete event document so nothing
-- is lost to the column list. Adding a query dimension later means adding a
-- column and a backfill, not re-ingesting from the sensors.
--
-- `uid` is a deterministic hash of (source, raw line, time) -- see
-- soc_core.ocsf.base.event_uid -- which makes INSERT OR IGNORE an idempotent
-- upsert. Re-running a backfill over the same log is a no-op.

CREATE TABLE IF NOT EXISTS events (
    uid             TEXT    PRIMARY KEY,
    time_ms         INTEGER NOT NULL,
    class_uid       INTEGER NOT NULL,
    type_uid        INTEGER NOT NULL,
    activity_id     INTEGER NOT NULL,
    severity_id     INTEGER NOT NULL,
    source          TEXT    NOT NULL,
    src_ip          TEXT,
    dst_port        INTEGER,
    http_method     TEXT,
    http_path       TEXT,
    http_status     INTEGER,
    attack_class    TEXT,
    technique_uid   TEXT,
    tactic_uid      TEXT,
    rule_name       TEXT,
    action_id       INTEGER,
    disposition_id  INTEGER,
    is_alert        INTEGER NOT NULL DEFAULT 0,
    ingested_at_ms  INTEGER NOT NULL,
    ocsf            TEXT    NOT NULL
);

-- Time is the primary access pattern for every SIEM query, so it leads every
-- composite index rather than standing alone.
CREATE INDEX IF NOT EXISTS idx_events_time        ON events (time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_time    ON events (src_ip, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_attack_time ON events (attack_class, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_time ON events (source, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_alert_time  ON events (is_alert, time_ms DESC);

-- Sensor operational events: the IPS's INFO/ERROR lines (startup banners,
-- firewall failures, shutdown). Deliberately a *separate table* rather than
-- low-severity rows in `events`.
--
-- Why: "how many events did we see" and "how many alerts fired" are the two
-- numbers an analyst reads first, and mixing sensor housekeeping into them
-- makes both wrong. But dropping the lines entirely leaves the SIEM unable to
-- answer "is my sensor still alive?", which is the question that matters most
-- when a sensor dies quietly. Separate table, separate panel, separate counts.

CREATE TABLE IF NOT EXISTS ops_events (
    uid            TEXT    PRIMARY KEY,
    time_ms        INTEGER NOT NULL,
    source         TEXT    NOT NULL,
    level          TEXT    NOT NULL,   -- INFO | ERROR
    kind           TEXT    NOT NULL,   -- startup | shutdown | block_failure | ...
    src_ip         TEXT,
    message        TEXT    NOT NULL,
    ingested_at_ms INTEGER NOT NULL,
    raw            TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ops_time        ON ops_events (time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_ops_source_time ON ops_events (source, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_ops_kind_time   ON ops_events (kind, time_ms DESC);
