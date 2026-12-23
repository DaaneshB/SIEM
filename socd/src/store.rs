//! SQLite store, writing the same schema `soc_core.store` owns.
//!
//! The schema is *not* duplicated here. It is read from
//! `soc_core/store/schema.sql`, or created by the Python side first. Two
//! copies of a schema is two things to keep in sync, and the Python package
//! is the owner -- the dashboard and the query API are both Python.
//!
//! WAL mode matters: the dashboard reads while this writes.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde_json::Value;

pub struct Store {
    conn: Connection,
}

/// Schema applied when the database does not exist yet, so `socd` can run
/// before the Python tooling has ever touched the file. Kept minimal and
/// identical in shape to `soc_core/store/schema.sql`; the authoritative copy
/// lives there.
const BOOTSTRAP: &str = r#"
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
CREATE INDEX IF NOT EXISTS idx_events_time        ON events (time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_time    ON events (src_ip, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_attack_time ON events (attack_class, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_time ON events (source, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_alert_time  ON events (is_alert, time_ms DESC);

CREATE TABLE IF NOT EXISTS ops_events (
    uid            TEXT    PRIMARY KEY,
    time_ms        INTEGER NOT NULL,
    source         TEXT    NOT NULL,
    level          TEXT    NOT NULL,
    kind           TEXT    NOT NULL,
    src_ip         TEXT,
    message        TEXT    NOT NULL,
    ingested_at_ms INTEGER NOT NULL,
    raw            TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ops_time        ON ops_events (time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_ops_source_time ON ops_events (source, time_ms DESC);
CREATE INDEX IF NOT EXISTS idx_ops_kind_time   ON ops_events (kind, time_ms DESC);
"#;

const INSERT_EVENT: &str = "
INSERT OR IGNORE INTO events (
    uid, time_ms, class_uid, type_uid, activity_id, severity_id, source,
    src_ip, dst_port, http_method, http_path, http_status, attack_class,
    technique_uid, tactic_uid, rule_name, action_id, disposition_id,
    is_alert, ingested_at_ms, ocsf
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
    ?17, ?18, ?19, ?20, ?21
)";

const INSERT_OPS: &str = "
INSERT OR IGNORE INTO ops_events (
    uid, time_ms, source, level, kind, src_ip, message, ingested_at_ms, raw
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn =
            Connection::open(path).with_context(|| format!("opening store {}", path.display()))?;
        // WAL so the Python dashboard can read while this writes. NORMAL
        // synchronous because losing the last few events to a power cut is
        // acceptable for telemetry and fsync-per-insert is not.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 10_000)?;
        conn.execute_batch(BOOTSTRAP)?;
        Ok(Self { conn })
    }

    #[allow(dead_code)] // tests only
    pub fn count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?)
    }

    /// Insert one OCSF event. Returns true if it was new.
    ///
    /// `INSERT OR IGNORE` on the deterministic uid is what makes re-ingest
    /// idempotent -- and the uid function is shared with Python precisely so
    /// that swapping collectors does not double every count.
    pub fn insert(&self, event: &Value) -> Result<bool> {
        let cols = Columns::from_event(event);
        let changed = self.conn.execute(
            INSERT_EVENT,
            params![
                cols.uid,
                cols.time_ms,
                cols.class_uid,
                cols.type_uid,
                cols.activity_id,
                cols.severity_id,
                cols.source,
                cols.src_ip,
                cols.dst_port,
                cols.http_method,
                cols.http_path,
                cols.http_status,
                cols.attack_class,
                cols.technique_uid,
                cols.tactic_uid,
                cols.rule_name,
                cols.action_id,
                cols.disposition_id,
                cols.is_alert,
                now_ms(),
                serde_json::to_string(event)?,
            ],
        )?;
        Ok(changed > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_ops(
        &self,
        uid: &str,
        time_ms: i64,
        source: &str,
        level: &str,
        kind: &str,
        src_ip: Option<&str>,
        message: &str,
        raw: &str,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            INSERT_OPS,
            params![
                uid,
                time_ms,
                source,
                level,
                kind,
                src_ip,
                message,
                now_ms(),
                raw
            ],
        )?;
        Ok(changed > 0)
    }

    /// Batch insert inside one transaction.
    ///
    /// Committing per event is what makes a naive SQLite writer slow; one
    /// transaction per batch is most of the difference. Returns (inserted,
    /// duplicates).
    // KNOWN GAP: the ingest loop does not call this yet; it inserts per
    // event. Kept for the tests and the planned batched writer.
    #[allow(dead_code)]
    pub fn insert_batch(&mut self, events: &[Value]) -> Result<(usize, usize)> {
        let tx = self.conn.transaction()?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx.prepare_cached(INSERT_EVENT)?;
            for event in events {
                let cols = Columns::from_event(event);
                inserted += stmt.execute(params![
                    cols.uid,
                    cols.time_ms,
                    cols.class_uid,
                    cols.type_uid,
                    cols.activity_id,
                    cols.severity_id,
                    cols.source,
                    cols.src_ip,
                    cols.dst_port,
                    cols.http_method,
                    cols.http_path,
                    cols.http_status,
                    cols.attack_class,
                    cols.technique_uid,
                    cols.tactic_uid,
                    cols.rule_name,
                    cols.action_id,
                    cols.disposition_id,
                    cols.is_alert,
                    now_ms(),
                    serde_json::to_string(event)?,
                ])?;
            }
        }
        tx.commit()?;
        Ok((inserted, events.len() - inserted))
    }
}

pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The indexed column projection, derived in one place -- the same discipline
/// as `soc_core.store.sqlite_store._extract`, and for the same reason: a
/// column populated by one writer and left null by another is a filter that
/// silently returns the wrong rows.
struct Columns {
    uid: String,
    time_ms: i64,
    class_uid: i64,
    type_uid: i64,
    activity_id: i64,
    severity_id: i64,
    source: String,
    src_ip: Option<String>,
    dst_port: Option<i64>,
    http_method: Option<String>,
    http_path: Option<String>,
    http_status: Option<i64>,
    attack_class: Option<String>,
    technique_uid: Option<String>,
    tactic_uid: Option<String>,
    rule_name: Option<String>,
    action_id: Option<i64>,
    disposition_id: Option<i64>,
    is_alert: i64,
}

impl Columns {
    fn from_event(event: &Value) -> Self {
        let text = |path: &[&str]| -> Option<String> {
            let mut node = event;
            for key in path {
                node = node.get(*key)?;
            }
            node.as_str().map(str::to_string)
        };
        let int = |path: &[&str]| -> Option<i64> {
            let mut node = event;
            for key in path {
                node = node.get(*key)?;
            }
            node.as_i64()
        };

        let attack_class = event
            .get("enrichments")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|e| e.get("name").and_then(Value::as_str) == Some("attack_class"))
                    .and_then(|e| e.get("value"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });

        let attacks = event
            .get("attacks")
            .or_else(|| event.get("finding_info").and_then(|f| f.get("attacks")))
            .and_then(Value::as_array);
        let technique_uid = attacks
            .and_then(|a| a.first())
            .and_then(|a| a.get("technique"))
            .and_then(|t| t.get("uid"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let tactic_uid = attacks
            .and_then(|a| a.first())
            .and_then(|a| a.get("tactic"))
            .and_then(|t| t.get("uid"))
            .and_then(Value::as_str)
            .map(str::to_string);

        let time_ms = int(&["time"]).unwrap_or(0);
        let source = text(&["metadata", "log_provider"]).unwrap_or_else(|| "unknown".into());

        Self {
            uid: text(&["metadata", "uid"]).unwrap_or_else(|| format!("noraw-{time_ms}")),
            time_ms,
            class_uid: int(&["class_uid"]).unwrap_or(0),
            type_uid: int(&["type_uid"]).unwrap_or(0),
            activity_id: int(&["activity_id"]).unwrap_or(0),
            severity_id: int(&["severity_id"]).unwrap_or(0),
            source,
            src_ip: text(&["src_endpoint", "ip"]),
            dst_port: int(&["dst_endpoint", "port"]),
            http_method: text(&["http_request", "http_method"]),
            http_path: text(&["http_request", "url", "path"]),
            http_status: int(&["http_response", "code"]),
            attack_class,
            technique_uid,
            tactic_uid,
            rule_name: text(&["finding_info", "analytic", "name"]),
            action_id: int(&["action_id"]),
            disposition_id: int(&["disposition_id"]),
            is_alert: i64::from(
                event
                    .get("is_alert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "class_uid": 2004, "type_uid": 200401, "activity_id": 1,
            "severity_id": 4, "time": 1_780_000_000_000i64,
            "is_alert": true, "action_id": 2, "disposition_id": 2,
            "src_endpoint": {"ip": "198.51.100.23"},
            "dst_endpoint": {"port": 80},
            "metadata": {"uid": "abc123", "log_provider": "ips"},
            "finding_info": {"analytic": {"name": "SQL Injection (Union Based)"}},
            "attacks": [{"technique": {"uid": "T1190"}, "tactic": {"uid": "TA0001"}}],
            "enrichments": [{"name": "attack_class", "value": "sqli"}]
        })
    }

    #[test]
    fn insert_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.db")).unwrap();
        assert!(store.insert(&sample()).unwrap());
        assert!(!store.insert(&sample()).unwrap());
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn columns_are_projected() {
        let cols = Columns::from_event(&sample());
        assert_eq!(cols.src_ip.as_deref(), Some("198.51.100.23"));
        assert_eq!(cols.attack_class.as_deref(), Some("sqli"));
        assert_eq!(cols.technique_uid.as_deref(), Some("T1190"));
        assert_eq!(cols.source, "ips");
        assert_eq!(cols.is_alert, 1);
    }

    #[test]
    fn batch_reports_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("t.db")).unwrap();
        let events = vec![sample(), sample()];
        let (inserted, duplicates) = store.insert_batch(&events).unwrap();
        assert_eq!((inserted, duplicates), (1, 1));
    }
}
