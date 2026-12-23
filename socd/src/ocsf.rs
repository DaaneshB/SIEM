//! OCSF event construction, byte-compatible with `soc_core.ocsf`.
//!
//! Two classes only, the same two the Python side emits:
//!   * HTTP Activity     (4002) -- web request telemetry
//!   * Detection Finding (2004) -- signature detections and blocks
//!
//! Every enum value here was taken from `soc_core/ocsf/constants.py`, which in
//! turn was verified against `ocsf/ocsf-schema@main`. Notably **GET is
//! activity_id 3, not 1** -- the enum is alphabetical over the IANA method
//! registry. Getting it wrong still produces a valid-looking event, which is
//! why it has a test on both sides.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const CLASS_HTTP_ACTIVITY: u32 = 4002;
pub const CLASS_DETECTION_FINDING: u32 = 2004;

pub const CATEGORY_FINDINGS: u32 = 2;
pub const CATEGORY_NETWORK: u32 = 4;

pub const SEVERITY_INFORMATIONAL: u8 = 1;

pub const ACTION_ALLOWED: u8 = 1;
pub const ACTION_DENIED: u8 = 2;
pub const ACTION_OBSERVED: u8 = 3;

pub const DISPOSITION_UNKNOWN: u8 = 0;
pub const DISPOSITION_ALLOWED: u8 = 1;
pub const DISPOSITION_BLOCKED: u8 = 2;

pub const OCSF_VERSION: &str = "1.5.0";
pub const PRODUCT_NAME: &str = "soc-platform";
pub const VENDOR_NAME: &str = "DaaneshB";

/// `type_uid = class_uid * 100 + activity_id`.
pub fn type_uid(class_uid: u32, activity_id: u32) -> u32 {
    class_uid * 100 + activity_id
}

/// Deterministic event identity: `sha256(source \0 time_ms \0 raw)[..32]`.
///
/// Identical to `soc_core.ocsf.base.event_uid`, including the NUL separators
/// and the 32-hex-character truncation. It has to be: the two implementations
/// write to the same store, and a uid that differs between them would make
/// `INSERT OR IGNORE` stop being idempotent across a language switch --
/// every event would double the first time the collector was swapped.
pub fn event_uid(source: &str, raw: &str, time_ms: i64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.update([0u8]);
    hasher.update(time_ms.to_string().as_bytes());
    hasher.update([0u8]);
    hasher.update(raw.as_bytes());
    hex(&hasher.finalize())[..32].to_string()
}

/// `soc_core.ocsf.identity.event_uid`: sha256 over the parts joined by NUL,
/// a missing part as "", truncated to 32 hex characters.
///
/// The identity for *pushed* messages, which have no raw line. socd used
/// [`event_uid`] with its own `a|b|c` raw string here, so the same message
/// stored under one uid in Python and another in socd: swapping collectors
/// would have doubled every pushed event.
pub fn identity_uid(parts: &[Option<String>]) -> String {
    let mut hasher = Sha256::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            hasher.update([0u8]);
        }
        hasher.update(part.as_deref().unwrap_or("").as_bytes());
    }
    hex(&hasher.finalize())[..32].to_string()
}

/// A JSON value as Python's `str()` renders it in identity parts.
fn py_str(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        other => Some(other.to_string()),
    }
}

/// `identity.http_activity_uid`, read from a built (and clamped) event the
/// way `receiver.py` reads it.
pub fn http_uid_from_event(event: &Value) -> String {
    let req = event.get("http_request");
    let resp = event.get("http_response");
    identity_uid(&[
        Some("http".to_string()),
        py_str(event.pointer("/metadata/log_provider")).or(Some("unknown".into())),
        py_str(event.get("time")),
        py_str(event.pointer("/src_endpoint/ip")),
        py_str(req.and_then(|r| r.get("http_method"))),
        py_str(req.and_then(|r| r.pointer("/url/path"))),
        py_str(resp.and_then(|r| r.get("code"))),
        py_str(req.and_then(|r| r.get("user_agent"))),
        py_str(resp.and_then(|r| r.get("length"))),
        py_str(req.and_then(|r| r.get("referrer"))),
        py_str(event.pointer("/dst_endpoint/hostname")),
    ])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// HTTP method -> OCSF activity_id. Alphabetical over the IANA registry.
pub fn http_activity_id(method: &str) -> u32 {
    match method.to_ascii_uppercase().as_str() {
        "CONNECT" => 1,
        "DELETE" => 2,
        "GET" => 3,
        "HEAD" => 4,
        "OPTIONS" => 5,
        "POST" => 6,
        "PUT" => 7,
        "TRACE" => 8,
        "PATCH" => 9,
        "" => 0,
        _ => 99,
    }
}

pub fn activity_name(class_uid: u32, activity_id: u32) -> &'static str {
    if class_uid == CLASS_DETECTION_FINDING {
        return match activity_id {
            1 => "Create",
            2 => "Update",
            3 => "Close",
            _ => "Other",
        };
    }
    match activity_id {
        0 => "Unknown",
        1 => "Connect",
        2 => "Delete",
        3 => "Get",
        4 => "Head",
        5 => "Options",
        6 => "Post",
        7 => "Put",
        8 => "Trace",
        9 => "Patch",
        _ => "Other",
    }
}

pub fn severity_name(severity_id: u8) -> &'static str {
    match severity_id {
        0 => "Unknown",
        1 => "Informational",
        2 => "Low",
        3 => "Medium",
        4 => "High",
        5 => "Critical",
        6 => "Fatal",
        _ => "Other",
    }
}

pub fn action_name(action_id: u8) -> &'static str {
    match action_id {
        0 => "Unknown",
        1 => "Allowed",
        2 => "Denied",
        3 => "Observed",
        4 => "Modified",
        _ => "Other",
    }
}

pub fn disposition_name(disposition_id: u8) -> &'static str {
    match disposition_id {
        0 => "Unknown",
        1 => "Allowed",
        2 => "Blocked",
        6 => "Dropped",
        _ => "Unknown",
    }
}

/// Attack class metadata, mirroring `soc_core.taxonomy`.
#[derive(Debug, Clone)]
pub struct AttackClass {
    pub uid: String,
    pub label: String,
    pub technique_uid: String,
    pub technique_name: String,
    pub tactic_uid: String,
    pub tactic_name: String,
    pub severity_id: u8,
}

pub fn base_event(
    class_uid: u32,
    activity_id: u32,
    time_ms: i64,
    severity_id: u8,
    source: &str,
    raw: Option<&str>,
    message: Option<&str>,
) -> Map<String, Value> {
    let category_uid = if class_uid == CLASS_DETECTION_FINDING {
        CATEGORY_FINDINGS
    } else {
        CATEGORY_NETWORK
    };
    let mut event = Map::new();
    event.insert("activity_id".into(), json!(activity_id));
    event.insert(
        "activity_name".into(),
        json!(activity_name(class_uid, activity_id)),
    );
    event.insert("category_uid".into(), json!(category_uid));
    event.insert(
        "category_name".into(),
        json!(if category_uid == CATEGORY_FINDINGS {
            "Findings"
        } else {
            "Network Activity"
        }),
    );
    event.insert("class_uid".into(), json!(class_uid));
    event.insert(
        "class_name".into(),
        json!(if class_uid == CLASS_DETECTION_FINDING {
            "Detection Finding"
        } else {
            "HTTP Activity"
        }),
    );
    event.insert("type_uid".into(), json!(type_uid(class_uid, activity_id)));
    event.insert("severity_id".into(), json!(severity_id));
    event.insert("severity".into(), json!(severity_name(severity_id)));
    event.insert("time".into(), json!(time_ms));

    let mut metadata = json!({
        "version": OCSF_VERSION,
        "logged_time": time_ms,
        "log_provider": source,
        "product": {
            "name": PRODUCT_NAME,
            "vendor_name": VENDOR_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "feature": {"name": source}
        },
        "profiles": ["security_control"]
    });
    if let Some(raw) = raw {
        event.insert("raw_data".into(), json!(raw));
        metadata["uid"] = json!(event_uid(source, raw, time_ms));
    }
    event.insert("metadata".into(), metadata);
    if let Some(message) = message {
        event.insert("message".into(), json!(message));
    }
    event
}

#[allow(clippy::too_many_arguments)]
pub fn detection_finding(
    time_ms: i64,
    finding_uid: &str,
    title: &str,
    attack: &AttackClass,
    src_ip: Option<&str>,
    dst_port: Option<u16>,
    rule_name: Option<&str>,
    rule_pattern: Option<&str>,
    payload: Option<&str>,
    blocked: bool,
    response_time_ms: Option<f64>,
    source: &str,
    raw: Option<&str>,
) -> Value {
    let mut event = base_event(
        CLASS_DETECTION_FINDING,
        1,
        time_ms,
        attack.severity_id,
        source,
        raw,
        Some(title),
    );

    let mut finding_info = json!({
        "uid": finding_uid,
        "title": title,
        "types": [attack.label],
        "created_time": time_ms,
        "analytic": {
            "name": rule_name.unwrap_or(title),
            "type": "Rule",
            "type_id": 1,
            "uid": rule_name.unwrap_or(title)
        },
        "attacks": [attack_object(attack)]
    });
    if let Some(pattern) = rule_pattern {
        finding_info["analytic"]["algorithm"] = json!("aho-corasick literal");
        finding_info["data_sources"] = json!([format!("signature:{pattern}")]);
    }
    event.insert("finding_info".into(), finding_info);
    event.insert("status_id".into(), json!(1));
    event.insert("status".into(), json!("New"));
    event.insert("confidence_id".into(), json!(if blocked { 3 } else { 2 }));
    event.insert(
        "confidence".into(),
        json!(if blocked { "High" } else { "Medium" }),
    );

    let action_id = if blocked {
        ACTION_DENIED
    } else {
        ACTION_OBSERVED
    };
    let disposition_id = if blocked {
        DISPOSITION_BLOCKED
    } else {
        DISPOSITION_UNKNOWN
    };
    event.insert("action_id".into(), json!(action_id));
    event.insert("action".into(), json!(action_name(action_id)));
    event.insert("disposition_id".into(), json!(disposition_id));
    event.insert(
        "disposition".into(),
        json!(disposition_name(disposition_id)),
    );
    event.insert("is_alert".into(), json!(true));
    event.insert("attacks".into(), json!([attack_object(attack)]));

    if blocked {
        if let Some(ip) = src_ip {
            event.insert(
                "firewall_rule".into(),
                json!({"uid": format!("DROP {ip}"), "name": format!("DROP {ip}")}),
            );
        }
    }

    let mut evidence = Map::new();
    if let Some(ip) = src_ip {
        evidence.insert("src_endpoint".into(), json!({"ip": ip}));
        event.insert("src_endpoint".into(), json!({"ip": ip}));
    }
    if let Some(port) = dst_port {
        evidence.insert("dst_endpoint".into(), json!({"port": port}));
        event.insert("dst_endpoint".into(), json!({"port": port}));
    }
    if let Some(payload) = payload {
        // Truncated to 512, matching the Python side exactly. An analyst needs
        // enough payload to judge, not the whole packet, and unbounded
        // payloads make the store unqueryable.
        let clipped: String = payload.chars().take(512).collect();
        evidence.insert("data".into(), json!({"payload": clipped}));
    }
    if !evidence.is_empty() {
        event.insert("evidences".into(), json!([Value::Object(evidence)]));
    }

    let mut enrichments = vec![];
    if let Some(ms) = response_time_ms {
        enrichments.push(json!({
            "name": "response_time_ms",
            "provider": "ips.post_detection",
            "value": format!("{ms}")
        }));
    }
    enrichments.push(json!({
        "name": "attack_class",
        "provider": "soc_core.taxonomy",
        "value": attack.uid,
        "data": {"label": attack.label, "technique": attack.technique_uid}
    }));
    event.insert("enrichments".into(), json!(enrichments));

    if let Some(ip) = src_ip {
        event.insert(
            "observables".into(),
            json!([{
                "name": "src_endpoint.ip", "type": "IP Address",
                "type_id": 2, "value": ip
            }]),
        );
    }
    Value::Object(event)
}

#[allow(clippy::too_many_arguments)]
pub fn http_activity(
    time_ms: i64,
    src_ip: Option<&str>,
    method: &str,
    path: &str,
    status_code: Option<u16>,
    response_size: u64,
    user_agent: &str,
    referrer: &str,
    target: Option<&str>,
    attack: Option<&AttackClass>,
    source: &str,
    raw: Option<&str>,
    message: Option<&str>,
) -> Value {
    let activity_id = http_activity_id(method);
    let severity_id = attack
        .map(|a| a.severity_id)
        .unwrap_or(SEVERITY_INFORMATIONAL);
    let mut event = base_event(
        CLASS_HTTP_ACTIVITY,
        activity_id,
        time_ms,
        severity_id,
        source,
        raw,
        message,
    );
    if activity_id == 99 {
        // OCSF mandates activity_name carry the source-specific label when
        // activity_id is 99, or the method is silently lost.
        event.insert("activity_name".into(), json!(method.to_uppercase()));
    }

    let mut http_request = json!({
        "http_method": if method.is_empty() { "UNKNOWN".to_string() } else { method.to_uppercase() },
        "url": {"path": path, "text": path}
    });
    if !user_agent.is_empty() {
        http_request["user_agent"] = json!(user_agent);
    }
    if !referrer.is_empty() {
        http_request["referrer"] = json!(referrer);
    }
    event.insert("http_request".into(), http_request);

    if let Some(code) = status_code {
        event.insert(
            "http_response".into(),
            json!({"code": code, "length": response_size}),
        );
        event.insert("status_id".into(), json!(if code < 400 { 1 } else { 2 }));
        event.insert(
            "status".into(),
            json!(if code < 400 { "Success" } else { "Failure" }),
        );
    }
    if let Some(ip) = src_ip {
        event.insert("src_endpoint".into(), json!({"ip": ip}));
    }
    if let Some(target) = target {
        event.insert("dst_endpoint".into(), json!({"hostname": target}));
    }

    match attack {
        Some(attack) => {
            event.insert("attacks".into(), json!([attack_object(attack)]));
            // labctl reads the target's access log after the fact; it is not
            // inline and cannot block. Reporting Denied would misrepresent the
            // sensor's capability.
            event.insert("action_id".into(), json!(ACTION_OBSERVED));
            event.insert("action".into(), json!(action_name(ACTION_OBSERVED)));
            event.insert("disposition_id".into(), json!(DISPOSITION_ALLOWED));
            event.insert(
                "disposition".into(),
                json!(disposition_name(DISPOSITION_ALLOWED)),
            );
            event.insert("is_alert".into(), json!(true));
            event.insert(
                "enrichments".into(),
                json!([{
                    "name": "attack_class",
                    "provider": "soc_core.taxonomy",
                    "value": attack.uid,
                    "data": {"label": attack.label, "technique": attack.technique_uid}
                }]),
            );
        }
        None => {
            event.insert("action_id".into(), json!(ACTION_ALLOWED));
            event.insert("action".into(), json!(action_name(ACTION_ALLOWED)));
            event.insert("disposition_id".into(), json!(DISPOSITION_ALLOWED));
            event.insert(
                "disposition".into(),
                json!(disposition_name(DISPOSITION_ALLOWED)),
            );
            event.insert("is_alert".into(), json!(false));
        }
    }

    let mut observables = vec![];
    if let Some(ip) = src_ip {
        observables.push(json!({
            "name": "src_endpoint.ip", "type": "IP Address",
            "type_id": 2, "value": ip
        }));
    }
    if !path.is_empty() {
        observables.push(json!({
            "name": "http_request.url.path", "type": "URL String",
            "type_id": 6, "value": path
        }));
    }
    event.insert("observables".into(), json!(observables));
    Value::Object(event)
}

fn attack_object(attack: &AttackClass) -> Value {
    json!({
        "technique": {"uid": attack.technique_uid, "name": attack.technique_name},
        "tactic": {"uid": attack.tactic_uid, "name": attack.tactic_name},
        "version": "17.1"
    })
}

/// Taxonomy loaded from the rule pack, so Rust never hard-codes a class.
pub fn taxonomy_from_pack(raw: &Value) -> BTreeMap<String, AttackClass> {
    let mut out = BTreeMap::new();
    if let Some(map) = raw.get("taxonomy").and_then(Value::as_object) {
        for (uid, entry) in map {
            out.insert(
                uid.clone(),
                AttackClass {
                    uid: uid.clone(),
                    label: entry
                        .get("label")
                        .and_then(Value::as_str)
                        .unwrap_or(uid)
                        .to_string(),
                    technique_uid: entry
                        .get("technique_uid")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    technique_name: entry
                        .get("technique_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    tactic_uid: entry
                        .get("tactic_uid")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    tactic_name: entry
                        .get("tactic_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    severity_id: entry
                        .get("severity_id")
                        .and_then(Value::as_u64)
                        .unwrap_or(1) as u8,
                },
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_is_activity_three_not_one() {
        // The enum is alphabetical over the IANA method registry. Assuming
        // GET=1 still validates and is still wrong, so both languages pin it.
        assert_eq!(http_activity_id("GET"), 3);
        assert_eq!(http_activity_id("POST"), 6);
    }

    #[test]
    fn type_uid_arithmetic() {
        assert_eq!(type_uid(4002, 3), 400203);
        assert_eq!(type_uid(2004, 1), 200401);
    }

    #[test]
    fn uid_is_deterministic_and_source_scoped() {
        let a = event_uid("ips", "line", 1);
        assert_eq!(a, event_uid("ips", "line", 1));
        assert_ne!(a, event_uid("labctl", "line", 1));
        assert_ne!(a, event_uid("ips", "line", 2));
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn unknown_method_keeps_its_label() {
        let event = http_activity(
            1,
            Some("192.0.2.1"),
            "PROPFIND",
            "/",
            Some(207),
            0,
            "",
            "",
            None,
            None,
            "labctl",
            None,
            None,
        );
        assert_eq!(event["activity_id"], 99);
        assert_eq!(event["activity_name"], "PROPFIND");
    }

    #[test]
    fn payload_evidence_is_truncated_to_512() {
        let attack = AttackClass {
            uid: "sqli".into(),
            label: "SQL Injection".into(),
            technique_uid: "T1190".into(),
            technique_name: "x".into(),
            tactic_uid: "TA0001".into(),
            tactic_name: "y".into(),
            severity_id: 4,
        };
        let payload = "A".repeat(5000);
        let event = detection_finding(
            1,
            "u",
            "t",
            &attack,
            Some("192.0.2.1"),
            Some(80),
            None,
            None,
            Some(&payload),
            true,
            None,
            "ips",
            None,
        );
        let stored = event["evidences"][0]["data"]["payload"].as_str().unwrap();
        assert_eq!(stored.len(), 512);
    }
}

/// `soc_core.ocsf.base.TIME_MIN_MS`: 2000-01-01T00:00:00Z.
pub const TIME_MIN_MS: i64 = 946_684_800_000;
/// `TIME_MAX_SKEW_MS`: how far ahead of this clock a sensor may be.
pub const TIME_MAX_SKEW_MS: i64 = 300_000;
/// `TIME_ABSURD_MAX_MS`: 9999-12-31T23:59:59.999Z. Above it, not a date.
pub const TIME_ABSURD_MAX_MS: i64 = 253_402_300_799_999;
/// `TIME_FLAG`.
pub const TIME_FLAG: &str = "time_out_of_range";

/// Port of `soc_core.ocsf.base.clamp_event_time`.
///
/// socd stored whatever `time` a sensor sent: seconds-for-milliseconds landed
/// in 1970 and a far-future value moved the threshold evaluator's lookback
/// anchor to a window with no real events in it -- both of which the Python
/// receiver clamps and flags. Same bounds, same flag, same
/// `unmapped.original_time`, so swapping collectors changes nothing stored.
pub fn clamp_event_time(event: &mut Value, now_ms: i64) -> anyhow::Result<()> {
    let original = event
        .get("time")
        .and_then(Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("time must be epoch milliseconds (int)"))?;
    if !(0..=TIME_ABSURD_MAX_MS).contains(&original) {
        anyhow::bail!("time {original} is not an expressible date");
    }
    let upper = now_ms + TIME_MAX_SKEW_MS;
    if (TIME_MIN_MS..=upper).contains(&original) {
        return Ok(());
    }
    let clamped = if original < TIME_MIN_MS {
        TIME_MIN_MS
    } else {
        upper
    };
    let obj = event
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("event is not an object"))?;
    obj.insert("time".into(), json!(clamped));
    let unmapped = obj.entry("unmapped").or_insert_with(|| json!({}));
    if let Some(u) = unmapped.as_object_mut() {
        u.insert("original_time".into(), json!(original));
    }
    let enrichments = obj.entry("enrichments").or_insert_with(|| json!([]));
    if let Some(list) = enrichments.as_array_mut() {
        list.push(json!({
            "name": TIME_FLAG,
            "provider": "soc_core.ocsf.base",
            "value": original.to_string(),
            "data": {
                "clamped_to": clamped,
                "accepted_range_ms": [TIME_MIN_MS, upper],
            },
        }));
    }
    eprintln!(
        "socd: event time {original} outside [{TIME_MIN_MS}, {upper}]; clamped to {clamped} \
         and flagged as {TIME_FLAG}"
    );
    Ok(())
}

/// A message's `time_ms` as the Python receiver reads it: an integer, or a
/// float with no fractional part; anything else means "now".
pub fn message_time_ms(value: Option<&Value>, now_ms: i64) -> i64 {
    match value {
        Some(v) => v
            .as_i64()
            .or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e15)
                    .map(|f| f as i64)
            })
            .filter(|t| *t != 0)
            .unwrap_or(now_ms),
        None => now_ms,
    }
}

#[cfg(test)]
mod clamp_tests {
    use super::*;

    const NOW: i64 = 1_780_000_000_000;

    #[test]
    fn seconds_for_milliseconds_is_clamped_and_flagged() {
        let mut e = json!({"time": 1_734_000_000i64});
        clamp_event_time(&mut e, NOW).unwrap();
        assert_eq!(e["time"], json!(TIME_MIN_MS));
        assert_eq!(e["unmapped"]["original_time"], json!(1_734_000_000i64));
        assert_eq!(e["enrichments"][0]["name"], json!(TIME_FLAG));
    }

    #[test]
    fn far_future_is_clamped_to_now_plus_skew() {
        let mut e = json!({"time": 99_999_999_999_999i64});
        clamp_event_time(&mut e, NOW).unwrap();
        assert_eq!(e["time"], json!(NOW + TIME_MAX_SKEW_MS));
    }

    #[test]
    fn not_a_date_is_rejected_and_a_good_time_untouched() {
        let mut bad = json!({"time": TIME_ABSURD_MAX_MS + 1});
        assert!(clamp_event_time(&mut bad, NOW).is_err());
        let mut ok = json!({"time": NOW});
        clamp_event_time(&mut ok, NOW).unwrap();
        assert!(ok.get("enrichments").is_none());
    }

    #[test]
    fn message_time_reads_like_python() {
        assert_eq!(message_time_ms(Some(&json!(NOW)), 5), NOW);
        assert_eq!(message_time_ms(Some(&json!(1.78e12)), 5), 1_780_000_000_000);
        assert_eq!(message_time_ms(Some(&json!(1.5)), 5), 5);
        assert_eq!(message_time_ms(Some(&json!("x")), 5), 5);
        assert_eq!(message_time_ms(Some(&json!(0)), 5), 5);
        assert_eq!(message_time_ms(None, 5), 5);
    }
}
