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

-- Covering indexes for the dashboard's aggregates.
--
-- Measured at 50,000 events before these existed: a dashboard refresh
-- (stats + timeline + attack matrix + correlation + sensor health) took
-- 190 ms, and `stats` alone ran seven separate full scans. The scans were
-- expensive for a specific reason worth writing down: every row carries the
-- full OCSF document in `ocsf`, 887 bytes on average, so counting 50,000
-- rows meant reading 67 MB. GROUP BY on an indexed column took 1.3 ms;
-- GROUP BY on an unindexed one took 10 ms for the same rows.
--
-- Each of these makes a specific aggregate index-only, so it never touches
-- the table and never reads a document. Leave-one-out at 50,000 events,
-- measuring the dashboard refresh against all four present (61 ms):
--
--     without idx_events_source_alert     80 ms
--     without idx_events_class            70 ms
--     without idx_events_attack_matrix    97 ms
--     without idx_events_correlate       111 ms  (and threshold 16 -> 44 ms)
--
-- A fifth candidate on (severity_id) was measured and dropped: it bought
-- 2 ms and cost insert throughput like the rest.
--
-- The trade is real and is the reason these are listed with their numbers:
-- ingest falls from 52,500 to 41,000 events/second (-22%) and the database
-- grows 9%. That is worth it here because the sensor advertises 10,000
-- packets/second, so ingest keeps 4x headroom, while dashboard latency is
-- the number a human actually waits on. If ingest ever becomes the
-- constraint, this is the first thing to revisit.
--
-- Moving `ocsf` to a side table was measured as the alternative and not
-- taken: it gave an identical dashboard total (60 ms) and only helped the
-- *filtered* aggregates (26 ms -> 12 ms), in exchange for a schema
-- migration, a join on every detail read and a second write path to keep
-- consistent. If filtered views become the dominant access pattern, or the
-- store grows past roughly a million rows, that is the next step and the
-- numbers are in docs/plans/T5_plan.md.
--
-- These are added to this file rather than to a migration script because
-- every statement here is idempotent and EventStore replays the file when a
-- named object is missing, so an existing database picks a new index up the
-- next time it is opened. The one-time build cost on a large existing store
-- is paid at that open.
--
-- Note what that does *not* cover. The replay is additive: CREATE TABLE IF
-- NOT EXISTS is a no-op once the table exists, so adding a column to the
-- `events` definition below would give a fresh database the column and
-- leave every existing one without it, with reads returning NULL and
-- nothing erroring. A column change goes in _MIGRATIONS in
-- sqlite_store.py, against a bumped SCHEMA_VERSION, as well as here.
CREATE INDEX IF NOT EXISTS idx_events_source_alert ON events (source, time_ms, is_alert);
-- Per-port totals: Cowrie and our own listener are one source on six ports.
CREATE INDEX IF NOT EXISTS idx_events_source_port  ON events (source, dst_port, time_ms, is_alert);
CREATE INDEX IF NOT EXISTS idx_events_class        ON events (class_uid);
CREATE INDEX IF NOT EXISTS idx_events_attack_matrix
    ON events (technique_uid, tactic_uid, attack_class, is_alert, severity_id);
CREATE INDEX IF NOT EXISTS idx_events_correlate
    ON events (src_ip, time_ms, source, is_alert, attack_class);

-- Every column an aggregate groups or filters on, by time. One sensor, or one
-- time range, had no index holding the other columns, so each of the eight
-- aggregates in stats() read the documents: 8 s at 500,000 events, now 1.8 s
-- (0.8 s of it the list of paths), and 60 ms for the last 24 hours. It costs
-- ingest about 10% and 5% more disk. See _events() in sqlite_store.py.
CREATE INDEX IF NOT EXISTS idx_events_facets
    ON events (time_ms, source, is_alert, severity_id, attack_class,
               technique_uid, tactic_uid, class_uid, dst_port, src_ip);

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
