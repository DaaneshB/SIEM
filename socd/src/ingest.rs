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

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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
///
/// Enforced while reading. It used to be compared after `split(b'\n')` had
/// buffered the whole line, so one stream with no newline grew until the
/// process was killed -- the comment above was not true of the code.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// Concurrent connections, like the Python receiver's `max_clients`. Beyond
/// it the idlest connection is evicted if it has been silent for
/// `EVICT_IDLE`; otherwise the new one is closed.
pub const MAX_CLIENTS: usize = 8;

/// How long a client must have been silent before it may be evicted, and then
/// only when every slot is taken. Deliberately not a plain idle timeout:
/// what a sensor sends after the server's close, before it notices, is lost
/// without an error, so an idle sensor is left alone until its slot is needed.
pub const EVICT_IDLE: Duration = Duration::from_secs(30);

/// The connected clients: a handle to shut each one down, and when it last
/// sent a line.
#[derive(Default)]
struct Slots {
    next_id: u64,
    clients: HashMap<u64, (TcpStream, Instant)>,
}

impl Slots {
    /// Take a slot for `stream`, evicting the idlest client if all are taken
    /// and it has been silent for `evict_idle`. None: no slot to give.
    fn admit(&mut self, stream: &TcpStream, evict_idle: Duration) -> std::io::Result<Option<u64>> {
        if self.clients.len() >= MAX_CLIENTS {
            let idlest = self
                .clients
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(id, (_, seen))| (*id, seen.elapsed()));
            match idlest {
                Some((id, idle)) if idle >= evict_idle => {
                    eprintln!(
                        "socd: all {MAX_CLIENTS} client slots in use; evicting a \
                         connection idle for {}s",
                        idle.as_secs()
                    );
                    if let Some((old, _)) = self.clients.remove(&id) {
                        old.shutdown(Shutdown::Both).ok();
                    }
                }
                _ => return Ok(None),
            }
        }
        let id = self.next_id;
        self.next_id += 1;
        self.clients
            .insert(id, (stream.try_clone()?, Instant::now()));
        Ok(Some(id))
    }

    fn touch(&mut self, id: u64) {
        if let Some((_, seen)) = self.clients.get_mut(&id) {
            *seen = Instant::now();
        }
    }
}

/// Read one line of at most `MAX_LINE_BYTES` into `line` (without the
/// newline). Ok(None) at end of stream; Ok(Some(false)) for an over-long line,
/// which has been discarded up to and including its newline.
fn read_capped_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> std::io::Result<Option<bool>> {
    line.clear();
    let n = reader
        .by_ref()
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        return Ok(Some(true));
    }
    if line.len() <= MAX_LINE_BYTES {
        return Ok(Some(true)); // the last line, unterminated, at end of stream
    }
    // Over the cap: drop the rest of it in buffer-sized steps, never holding
    // more than the reader's own buffer.
    line.clear();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(Some(false));
        }
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            reader.consume(i + 1);
            return Ok(Some(false));
        }
        let len = buf.len();
        reader.consume(len);
    }
}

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
    /// `RulePack::label_aliases`.
    pub aliases: Arc<HashMap<String, String>>,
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
        let slots = Arc::new(Mutex::new(Slots::default()));
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let admitted = slots.lock().unwrap().admit(&stream, EVICT_IDLE);
                    let id = match admitted {
                        Ok(Some(id)) => id,
                        Ok(None) => {
                            eprintln!("socd: {MAX_CLIENTS} clients connected; refusing another");
                            continue;
                        }
                        Err(err) => {
                            eprintln!("socd: could not take a client slot: {err}");
                            continue;
                        }
                    };
                    let this = Arc::clone(&self);
                    let slots = Arc::clone(&slots);
                    thread::spawn(move || {
                        if let Err(err) = this.handle(stream, id, &slots) {
                            eprintln!("socd: ingest connection ended: {err}");
                        }
                        slots.lock().unwrap().clients.remove(&id);
                    });
                }
                Err(err) => eprintln!("socd: accept failed: {err}"),
            }
        }
        Ok(())
    }

    fn handle(&self, stream: TcpStream, id: u64, slots: &Mutex<Slots>) -> Result<()> {
        stream.set_nodelay(true).ok();
        // One store handle per connection: SQLite connections are not
        // thread-safe to share and opening one is cheap.
        let store = Store::open(&self.db_path)?;
        let mut reader = BufReader::with_capacity(64 * 1024, stream);
        let mut line: Vec<u8> = Vec::with_capacity(4096);

        loop {
            match read_capped_line(&mut reader, &mut line) {
                Ok(None) | Err(_) => break,
                Ok(Some(false)) => {
                    self.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Ok(Some(true)) => {}
            }
            slots.lock().unwrap().touch(id);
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
        let time_ms = ocsf::message_time_ms(message.get("time_ms"), now_ms());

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
                let mut event = self.ips_event(&message, time_ms)?;
                ocsf::clamp_event_time(&mut event, now_ms())?;
                store.insert(&event)
            }
            "http_activity" => {
                let mut event = self.http_event(&message, time_ms)?;
                ocsf::clamp_event_time(&mut event, now_ms())?;
                // After the clamp, from the built event, as receiver.py does.
                let uid = ocsf::http_uid_from_event(&event);
                event["metadata"]["uid"] = Value::String(uid);
                store.insert(&event)
            }
            "ops_event" => {
                let message_text = message.get("message").and_then(Value::as_str).unwrap_or("");
                let raw = String::from_utf8_lossy(line).to_string();
                store.insert_ops(
                    &ocsf::event_uid("ips:ops", &raw, time_ms),
                    time_ms,
                    "ips",
                    message
                        .get("level")
                        .and_then(Value::as_str)
                        .unwrap_or("INFO"),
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
        self.aliases
            .get(&folded)
            .or_else(|| self.aliases.get(&stripped))
            .cloned()
            .unwrap_or_else(|| "unclassified".to_string())
    }

    fn ips_event(&self, message: &Value, time_ms: i64) -> Result<Value> {
        let rule = message.get("rule").cloned().unwrap_or(Value::Null);
        let rule_name = rule.get("name").and_then(Value::as_str);
        let rule_pattern = rule.get("pattern").and_then(Value::as_str);
        let src_ip = message.get("src_ip").and_then(Value::as_str);
        // Range-checked like the receiver's `_port`: `as u16` alone wrapped
        // 70000 to 4464 and stored a port nobody sent.
        let dst_port = message
            .get("dst_port")
            .and_then(Value::as_u64)
            .filter(|p| *p <= 65_535)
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
        // `identity.detection_uid`, as the receiver computes it: the payload
        // part is the receiver's 2048-character cap.
        let payload_part: Option<String> = payload.map(|p| p.chars().take(2048).collect());
        let uid = ocsf::identity_uid(&[
            Some("ips".to_string()),
            rule_name.map(str::to_string),
            src_ip.map(str::to_string),
            dst_port.map(|p| p.to_string()),
            Some(time_ms.to_string()),
            payload_part,
        ]);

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
        // An integer HTTP status or nothing, like the receiver's `_status`.
        let status = message
            .get("status_code")
            .and_then(Value::as_u64)
            .filter(|s| (100..=599).contains(s))
            .map(|s| s as u16);
        let size = message
            .get("response_size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let user_agent = message
            .get("user_agent")
            .and_then(Value::as_str)
            .unwrap_or("");
        let referrer = message
            .get("referrer")
            .and_then(Value::as_str)
            .unwrap_or("");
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

#[cfg(test)]
mod line_cap_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn a_line_with_no_newline_never_grows_past_the_cap() {
        // 10 MB with no newline, then one good line.
        let mut data = vec![b'a'; 10 * 1024 * 1024];
        data.extend_from_slice(b"\n{\"ok\":1}\n");
        let mut reader = BufReader::with_capacity(64 * 1024, Cursor::new(data));
        let mut line = Vec::new();
        assert_eq!(
            read_capped_line(&mut reader, &mut line).unwrap(),
            Some(false)
        );
        assert!(line.capacity() <= MAX_LINE_BYTES + 64 * 1024 + 1);
        assert_eq!(
            read_capped_line(&mut reader, &mut line).unwrap(),
            Some(true)
        );
        assert_eq!(line, b"{\"ok\":1}");
        assert_eq!(read_capped_line(&mut reader, &mut line).unwrap(), None);
    }

    #[test]
    fn exactly_the_cap_is_accepted_and_an_unterminated_tail_is_read() {
        let mut data = vec![b'b'; MAX_LINE_BYTES];
        data.extend_from_slice(b"\ntail");
        let mut reader = BufReader::new(Cursor::new(data));
        let mut line = Vec::new();
        assert_eq!(
            read_capped_line(&mut reader, &mut line).unwrap(),
            Some(true)
        );
        assert_eq!(line.len(), MAX_LINE_BYTES);
        assert_eq!(
            read_capped_line(&mut reader, &mut line).unwrap(),
            Some(true)
        );
        assert_eq!(line, b"tail");
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;

    fn pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    #[test]
    fn a_full_table_evicts_only_a_client_that_has_been_idle_long_enough() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut slots = Slots::default();
        let mut keep = Vec::new();
        for _ in 0..MAX_CLIENTS {
            let (client, server) = pair(&listener);
            assert!(slots.admit(&server, EVICT_IDLE).unwrap().is_some());
            keep.push((client, server));
        }
        let (_c, extra) = pair(&listener);
        assert_eq!(slots.admit(&extra, EVICT_IDLE).unwrap(), None);

        // Client 0 has just sent; client 1 is now the idlest.
        slots.touch(0);
        assert!(slots.admit(&extra, Duration::ZERO).unwrap().is_some());
        assert!(slots.clients.contains_key(&0));
        assert!(!slots.clients.contains_key(&1));
        assert_eq!(slots.clients.len(), MAX_CLIENTS);
        // The evicted client sees its connection close.
        let mut buf = [0u8; 1];
        assert_eq!(keep[1].0.read(&mut buf).unwrap(), 0);
    }
}
