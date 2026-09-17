//! The ingest listener: line-delimited JSON over localhost TCP.
//!
//! Protocol specified and reference-implemented in Python first
//! (`soc_core/ingest/protocol.py`, `receiver.py`), so this is the second
//! implementation of a contract that already had tests. That order was
//! deliberate -- writing the Rust against a moving spec would have made any
//! disagreement between the two impossible to attribute.
//!
//! Threaded, not async. The expected client count is two, the work per line is
//! a parse plus an insert, and adding an async runtime would introduce a
//! concurrency model to reason about for no measurable gain at this rate.

use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::matcher::Matcher;
use crate::ocsf;
use crate::store::{now_ms, Store};

/// Wire-format version, matching `protocol.PROTOCOL_VERSION`.
pub const PROTOCOL_VERSION: u64 = 1;

/// Cap on one line. The payload field is attacker-controlled by definition, so
/// this bound is a security control: without it a single hostile request could
/// make the collector allocate without limit.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub struct Counters {
    pub received: AtomicU64,
    pub stored: AtomicU64,
    pub rejected: AtomicU64,
}

pub struct Listener {
    pub db_path: PathBuf,
    pub matcher: Arc<Matcher>,
    pub taxonomy: Arc<std::collections::BTreeMap<String, ocsf::AttackClass>>,
    pub counters: Arc<Counters>,
    pub verbose: bool,
}

impl Listener {
    pub fn serve(self: Arc<Self>, addr: &str) -> Result<()> {
        let listener = TcpListener::bind(addr)
            .with_context(|| format!("binding ingest listener on {addr}"))?;
        eprintln!(
            "socd: ingest listening on {} (protocol v{})",
            listener.local_addr()?,
            PROTOCOL_VERSION
        );
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let this = Arc::clone(&self);
                    thread::spawn(move || {
                        if let Err(err) = this.handle(stream) {
                            eprintln!("socd: ingest connection ended: {err}");
                        }
                    });
                }
                Err(err) => eprintln!("socd: accept failed: {err}"),
            }
        }
        Ok(())
    }

    fn handle(&self, stream: TcpStream) -> Result<()> {
        stream.set_nodelay(true).ok();
        // One store handle per connection: SQLite connections are not
        // thread-safe to share and opening one is cheap.
        let store = Store::open(&self.db_path)?;
        let reader = BufReader::with_capacity(64 * 1024, stream);

        for line in reader.split(b'\n') {
            let line = match line {
                Ok(line) => line,
                Err(_) => break,
            };
            if line.len() > MAX_LINE_BYTES {
                self.counters.rejected.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            self.counters.received.fetch_add(1, Ordering::Relaxed);
            match self.consume(&line, &store) {
                Ok(true) => {
                    self.counters.stored.fetch_add(1, Ordering::Relaxed);
                }
                Ok(false) => {}
                Err(_) => {
                    // Malformed input from a sensor is a sensor bug, not a
                    // reason to drop the whole stream. Skip the line and keep
                    // reading.
                    self.counters.rejected.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }

    fn consume(&self, line: &[u8], store: &Store) -> Result<bool> {
        let message: Value = serde_json::from_slice(line)?;
        let kind = message.get("kind").and_then(Value::as_str).unwrap_or("");
        let time_ms = message
            .get("time_ms")
            .and_then(Value::as_i64)
            .unwrap_or_else(now_ms);

        match kind {
            "hello" => {
                let sensor = message
                    .get("sensor")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let version = message.get("protocol").and_then(Value::as_u64).unwrap_or(0);
                if version != PROTOCOL_VERSION {
                    // Visible rather than silently dropping every event from a
                    // mismatched sensor.
                    eprintln!(
                        "socd: sensor {sensor} speaks protocol v{version}, \
                         this socd speaks v{PROTOCOL_VERSION}"
                    );
                } else if self.verbose {
                    eprintln!("socd: sensor {sensor} connected");
                }
                Ok(false)
            }
            "ips_detection" => {
                let event = self.ips_event(&message, time_ms)?;
                store.insert(&event)
            }
            "http_activity" => {
                let event = self.http_event(&message, time_ms)?;
                store.insert(&event)
            }
            "ops_event" => {
                let message_text = message
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let raw = String::from_utf8_lossy(line).to_string();
                store.insert_ops(
                    &ocsf::event_uid("ips:ops", &raw, time_ms),
                    time_ms,
                    "ips",
                    message.get("level").and_then(Value::as_str).unwrap_or("INFO"),
                    message
                        .get("ops_kind")
                        .and_then(Value::as_str)
                        .unwrap_or("info"),
                    message.get("src_ip").and_then(Value::as_str),
                    message_text,
                    &raw,
                )
            }
            _ => Ok(false),
        }
    }

    fn attack_for(&self, uid: &str) -> ocsf::AttackClass {
        self.taxonomy
            .get(uid)
            .cloned()
            .unwrap_or_else(|| self.unclassified())
    }

    fn unclassified(&self) -> ocsf::AttackClass {
        self.taxonomy
            .get("unclassified")
            .cloned()
            .unwrap_or(ocsf::AttackClass {
                uid: "unclassified".into(),
                label: "Unclassified Detection".into(),
                technique_uid: "T1595".into(),
                technique_name: "Active Scanning".into(),
                tactic_uid: "TA0043".into(),
                tactic_name: "Reconnaissance".into(),
                severity_id: 2,
            })
    }

    /// Resolve an IPS rule name to an attack class via the rule pack.
    ///
    /// The pack carries `legacy_names`, so a historical rule name from
    /// `ips_events.log` resolves exactly as `soc_core.taxonomy` resolves it --
    /// without Rust needing its own copy of the alias table.
    fn class_for_rule_name(&self, name: &str) -> String {
        let folded = name.trim().to_lowercase();
        let stripped = strip_generated_suffix(&folded);
        for index in 0..self.matcher.rule_count() {
            let rule = self.matcher.rule(index);
            if rule.title.to_lowercase() == stripped {
                return rule.attack_class.clone();
            }
            for legacy in rule.legacy_names.values() {
                if legacy.to_lowercase() == folded {
                    return rule.attack_class.clone();
                }
            }
        }
        "unclassified".to_string()
    }

    fn ips_event(&self, message: &Value, time_ms: i64) -> Result<Value> {
        let rule = message.get("rule").cloned().unwrap_or(Value::Null);
        let rule_name = rule.get("name").and_then(Value::as_str);
        let rule_pattern = rule.get("pattern").and_then(Value::as_str);
        let src_ip = message.get("src_ip").and_then(Value::as_str);
        let dst_port = message
            .get("dst_port")
            .and_then(Value::as_u64)
            .map(|p| p as u16);
        let payload = message.get("payload").and_then(Value::as_str);
        let blocked = message
            .get("blocked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let response_time_ms = message
            .get("response_time_s")
            .and_then(Value::as_f64)
            .map(|s| s * 1000.0);

        let attack = self.attack_for(&self.class_for_rule_name(rule_name.unwrap_or("")));
        let uid = ocsf::event_uid(
            "ips",
            &format!(
                "{}|{}|{}|{}",
                rule_name.unwrap_or(""),
                src_ip.unwrap_or(""),
                dst_port.unwrap_or(0),
                payload.unwrap_or("")
            ),
            time_ms,
        );

        let mut event = ocsf::detection_finding(
            time_ms,
            &uid,
            rule_name.unwrap_or("IPS detection"),
            &attack,
            src_ip,
            dst_port,
            rule_name,
            rule_pattern,
            payload,
            blocked,
            response_time_ms,
            "ips",
            None,
        );
        event["metadata"]["uid"] = Value::String(uid);
        Ok(event)
    }

    fn http_event(&self, message: &Value, time_ms: i64) -> Result<Value> {
        let src_ip = message.get("src_ip").and_then(Value::as_str);
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let path = message.get("path").and_then(Value::as_str).unwrap_or("");
        let status = message
            .get("status_code")
            .and_then(Value::as_u64)
            .map(|s| s as u16);
        let size = message
            .get("response_size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let user_agent = message
            .get("user_agent")
            .and_then(Value::as_str)
            .unwrap_or("");
        let referrer = message.get("referrer").and_then(Value::as_str).unwrap_or("");
        let target = message.get("target").and_then(Value::as_str);

        // The sensor may have classified already. If it did, trust its label;
        // if it did not, run the matcher here. Re-matching a labelled request
        // would let sensor and collector disagree about the same event.
        let attack = match message.get("attack_label").and_then(Value::as_str) {
            Some(label) => Some(self.attack_for(&self.class_for_rule_name(label))),
            None => {
                let request = crate::matcher::Request {
                    path,
                    method,
                    user_agent,
                    referrer,
                    dst_port: None,
                    ..Default::default()
                };
                self.matcher
                    .matches(&request)
                    .first()
                    .map(|hit| self.attack_for(&hit.attack_class))
            }
        };

        let uid = ocsf::event_uid(
            "labctl",
            &format!(
                "{}|{}|{}|{}|{}",
                src_ip.unwrap_or(""),
                method,
                path,
                status.unwrap_or(0),
                user_agent
            ),
            time_ms,
        );
        let summary = format!("{method} {path} -> {}", status.unwrap_or(0));
        let mut event = ocsf::http_activity(
            time_ms,
            src_ip,
            method,
            path,
            status,
            size,
            user_agent,
            referrer,
            target,
            attack.as_ref(),
            "labctl",
            None,
            Some(&summary),
        );
        event["metadata"]["uid"] = Value::String(uid);
        Ok(event)
    }
}

/// `"SQL Injection Attempt [2]"` -> `"sql injection attempt"`.
///
/// The compiler names a pattern after its Sigma rule title with an index when
/// no legacy name exists. Mirrors `soc_core.taxonomy._GENERATED_SUFFIX_RE`.
fn strip_generated_suffix(name: &str) -> String {
    let trimmed = name.trim_end();
    if let Some(open) = trimmed.rfind(" [") {
        if trimmed.ends_with(']') {
            let inner = &trimmed[open + 2..trimmed.len() - 1];
            if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
                return trimmed[..open].trim_end().to_string();
            }
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_a_generated_index() {
        assert_eq!(
            strip_generated_suffix("sql injection attempt [2]"),
            "sql injection attempt"
        );
    }

    #[test]
    fn leaves_a_real_bracket_alone() {
        assert_eq!(
            strip_generated_suffix("rce (bash injection)"),
            "rce (bash injection)"
        );
        assert_eq!(strip_generated_suffix("weird [abc]"), "weird [abc]");
    }
}
