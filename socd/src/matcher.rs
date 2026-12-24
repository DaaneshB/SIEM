//! The matcher: one Aho-Corasick automaton across every rule's keywords.
//!
//! Same algorithm as the Python IPS's `PatternMatcher`, so a throughput
//! comparison between them measures the language and the implementation
//! rather than two different algorithms.
//!
//! The structural win over the Python side is that **one** automaton spans
//! all rules. Python builds one automaton over all patterns too, but then
//! re-folds the haystack per call and walks rule lists to resolve a hit;
//! here a pattern id indexes straight back to its rule.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::Result;

use crate::normalize;
use crate::rulepack::{FieldSelection, Rule, RulePack};

/// A rule that fired, plus which literal did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub rule_index: usize,
    pub rule_id: String,
    pub rule_title: String,
    pub attack_class: String,
    /// The pattern that matched, or `None` for a field-bound selection.
    pub keyword: Option<String>,
    /// The pre-consolidation rule name, when the pattern has one. Emitted so
    /// a finding from socd is indistinguishable from one the Python path
    /// produced -- and so historical log lines keep resolving.
    pub legacy_name: Option<String>,
}

/// The fields a field-bound selection can bind to. Names follow Sigma's
/// `webserver` taxonomy (W3C extended log format), not invented ones, so a
/// rule written here is recognisable to anyone who has read SigmaHQ.
#[derive(Debug, Default, Clone)]
pub struct Request<'a> {
    pub path: &'a str,
    pub method: &'a str,
    pub user_agent: &'a str,
    pub referrer: &'a str,
    pub payload: &'a str,
    pub raw: &'a str,
    pub status: Option<u16>,
    pub dst_port: Option<u16>,
}

impl<'a> Request<'a> {
    fn field(&self, name: &str) -> Option<String> {
        match name {
            "c-uri" => Some(normalize::normalize(self.path)),
            "c-uri-stem" => Some(normalize::normalize(
                self.path.split('?').next().unwrap_or(""),
            )),
            "c-uri-query" => Some(normalize::normalize(
                self.path.split_once('?').map(|(_, q)| q).unwrap_or(""),
            )),
            // Not normalised: a user agent is not percent-encoded, and
            // decoding one would only create ways for it to stop matching.
            "c-useragent" => Some(self.user_agent.to_lowercase()),
            "cs-method" => Some(self.method.to_lowercase()),
            "cs-referer" => Some(normalize::normalize(self.referrer)),
            "payload" => Some(normalize::normalize(self.payload)),
            "sc-status" => self.status.map(|s| s.to_string()),
            "dst_port" => self.dst_port.map(|p| p.to_string()),
            _ => None,
        }
    }

    fn searchable(&self) -> String {
        normalize::searchable(&[
            self.path,
            self.method,
            self.user_agent,
            self.referrer,
            self.payload,
            self.raw,
        ])
    }
}

pub struct Matcher {
    rules: Vec<Rule>,
    automaton: Option<AhoCorasick>,
    /// pattern id -> (rule index, the literal). Lets a hit resolve to its rule
    /// in O(1) instead of scanning rule lists.
    pattern_owners: Vec<(usize, String)>,
}

impl Matcher {
    pub fn build(pack: &RulePack) -> Result<Self> {
        let rules = pack.rules.clone();
        let mut patterns: Vec<String> = Vec::new();
        let mut pattern_owners: Vec<(usize, String)> = Vec::new();

        for (index, rule) in rules.iter().enumerate() {
            for keyword in &rule.keywords {
                if keyword.is_empty() {
                    // An empty needle matches at every position and would
                    // swamp every detection. The compiler should never emit
                    // one; skipping is cheaper than trusting it.
                    continue;
                }
                patterns.push(keyword.clone());
                pattern_owners.push((index, keyword.clone()));
            }
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    // Standard, scanned with find_overlapping_iter below. A
                    // leftmost (non-overlapping) scan consumes the text it
                    // matched, so a keyword from one rule could hide an
                    // overlapping keyword from another -- `../../etc/passwd`
                    // reported path traversal and silently dropped the
                    // credential rule's `/etc/passwd`. The parity harness
                    // caught it the first time socd actually ran. Overlapping
                    // matches are reported in order of end position, which is
                    // the Python side's "pattern ending earliest" ordering.
                    .match_kind(MatchKind::Standard)
                    .ascii_case_insensitive(false) // already folded, both sides
                    .build(&patterns)?,
            )
        };

        Ok(Self {
            rules,
            automaton,
            pattern_owners,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn pattern_count(&self) -> usize {
        self.pattern_owners.len()
    }

    pub fn rule(&self, index: usize) -> &Rule {
        &self.rules[index]
    }

    /// Every rule that fires on a request.
    ///
    /// All of them, not the first. Two rules firing on one request is
    /// information: usually a multi-stage payload, sometimes two rules that
    /// overlap and one that should be tightened. Returning only the first
    /// hides both.
    pub fn matches(&self, request: &Request<'_>) -> Vec<Hit> {
        let mut hits: Vec<Hit> = Vec::new();
        let mut fired: Vec<bool> = vec![false; self.rules.len()];

        if let Some(automaton) = &self.automaton {
            let haystack = request.searchable();
            for found in automaton.find_overlapping_iter(&haystack) {
                let (rule_index, keyword) = &self.pattern_owners[found.pattern().as_usize()];
                if fired[*rule_index] {
                    continue;
                }
                let rule = &self.rules[*rule_index];
                if !self.port_matches(rule, request) {
                    continue;
                }
                fired[*rule_index] = true;
                hits.push(Hit {
                    rule_index: *rule_index,
                    rule_id: rule.id.clone(),
                    rule_title: rule.title.clone(),
                    attack_class: rule.attack_class.clone(),
                    keyword: Some(keyword.clone()),
                    legacy_name: rule.legacy_name_for(keyword).map(str::to_string),
                });
            }
        }

        for (index, rule) in self.rules.iter().enumerate() {
            if fired[index] || rule.field_selections.is_empty() {
                continue;
            }
            if !self.port_matches(rule, request) {
                continue;
            }
            // A rule's selections are ANDed, matching Sigma's `condition:
            // selection` over a single map.
            let all = rule
                .field_selections
                .iter()
                .all(|selection| Self::selection_matches(selection, request));
            if all {
                hits.push(Hit {
                    rule_index: index,
                    rule_id: rule.id.clone(),
                    rule_title: rule.title.clone(),
                    attack_class: rule.attack_class.clone(),
                    keyword: None,
                    legacy_name: None,
                });
            }
        }

        hits
    }

    /// Ports scope a rule when the caller knows the destination port.
    ///
    /// An unknown port matches everything rather than nothing: a request read
    /// from an access log has no port, and dropping those would silently
    /// disable every rule on the web sensor.
    fn port_matches(&self, rule: &Rule, request: &Request<'_>) -> bool {
        match (rule.ports.is_empty(), request.dst_port) {
            (true, _) => true,
            (false, None) => true,
            (false, Some(port)) => rule.ports.contains(&port),
        }
    }

    fn selection_matches(selection: &FieldSelection, request: &Request<'_>) -> bool {
        let Some(actual) = request.field(&selection.field) else {
            return false;
        };
        let test = |value: &String| match selection.op.as_str() {
            "contains" => actual.contains(value.as_str()),
            "startswith" => actual.starts_with(value.as_str()),
            "endswith" => actual.ends_with(value.as_str()),
            "equals" => actual == *value,
            _ => false,
        };
        if selection.require_all {
            selection.values.iter().all(test)
        } else {
            selection.values.iter().any(test)
        }
    }

    /// Match a bare request string, for the parity harness.
    ///
    /// Mirrors `soc_core.detect.evaluate.match_text` so both languages run the
    /// same vectors through the same shape of input. A parity test that fed
    /// the two different inputs would prove nothing.
    pub fn matches_text(&self, text: &str) -> Vec<Hit> {
        let mut parts = text.splitn(2, ' ');
        let method = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let path = rest.split(' ').next().unwrap_or("");
        let method = if !method.is_empty() && method.chars().all(|c| c.is_ascii_uppercase()) {
            method
        } else {
            ""
        };
        // Python's harness sniffs a User-Agent out of the vector and falls
        // back to the whole string; mirrored here so a UA-bound rule sees the
        // same value on both sides.
        let user_agent = sniff_user_agent(text).unwrap_or(text);

        let request = Request {
            path: if path.is_empty() { text } else { path },
            method,
            user_agent,
            raw: text,
            ..Default::default()
        };
        self.matches(&request)
    }
}

fn sniff_user_agent(text: &str) -> Option<&str> {
    let lowered = text.to_lowercase();
    let index = lowered.find("user-agent:")?;
    let after = &text[index + "user-agent:".len()..];
    Some(after.trim_start())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rulepack::RulePack;

    fn pack(json: &str) -> RulePack {
        serde_json::from_str(json).expect("test pack")
    }

    const SQLI: &str = r#"{
      "version": 1, "rules": [{
        "id": "a", "title": "SQL Injection Attempt", "attack_class": "sqli",
        "severity_id": 4, "ports": [80, 443],
        "keywords": ["union select", "' or '1'='1"],
        "legacy_names": {"union select": "SQL Injection (Union Based)"}
      }]
    }"#;

    #[test]
    fn matches_a_keyword_and_reports_the_legacy_name() {
        let matcher = Matcher::build(&pack(SQLI)).unwrap();
        let hits = matcher.matches_text("GET /s?q=1 union select 1 HTTP/1.1");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].attack_class, "sqli");
        assert_eq!(
            hits[0].legacy_name.as_deref(),
            Some("SQL Injection (Union Based)")
        );
    }

    #[test]
    fn matches_an_encoded_payload() {
        let matcher = Matcher::build(&pack(SQLI)).unwrap();
        assert_eq!(
            matcher
                .matches_text("GET /s?q=1%27%20OR%20%271%27=%271 HTTP/1.1")
                .len(),
            1
        );
    }

    #[test]
    fn benign_request_produces_nothing() {
        let matcher = Matcher::build(&pack(SQLI)).unwrap();
        assert!(matcher.matches_text("GET /index.html HTTP/1.1").is_empty());
    }

    #[test]
    fn a_rule_fires_at_most_once_per_request() {
        let matcher = Matcher::build(&pack(SQLI)).unwrap();
        let hits = matcher.matches_text("GET /?a=union select&b=' or '1'='1 HTTP/1.1");
        assert_eq!(hits.len(), 1, "two patterns, one rule, one hit");
    }

    #[test]
    fn overlapping_keywords_from_two_rules_both_fire() {
        // `../../` belongs to one rule, `/etc/passwd` to another, and they
        // share the slash between them. A non-overlapping scan reported only
        // the first.
        let matcher = Matcher::build(&pack(
            r#"{
          "version": 1, "rules": [
            {"id": "t", "title": "Traversal", "attack_class": "path_traversal",
             "severity_id": 4, "ports": [], "keywords": ["../../"]},
            {"id": "c", "title": "Credential", "attack_class": "credential_access",
             "severity_id": 4, "ports": [], "keywords": ["/etc/passwd"]}
          ]
        }"#,
        ))
        .unwrap();
        let hits = matcher.matches_text("GET /ftp/../../etc/passwd HTTP/1.1");
        let mut classes: Vec<&str> = hits.iter().map(|h| h.attack_class.as_str()).collect();
        classes.sort();
        assert_eq!(classes, vec!["credential_access", "path_traversal"]);
    }

    #[test]
    fn unknown_port_does_not_disable_a_port_scoped_rule() {
        let matcher = Matcher::build(&pack(SQLI)).unwrap();
        let request = Request {
            path: "/s?q=1 union select 1",
            dst_port: None,
            ..Default::default()
        };
        assert_eq!(matcher.matches(&request).len(), 1);
    }

    #[test]
    fn wrong_port_does_disable_it() {
        let matcher = Matcher::build(&pack(SQLI)).unwrap();
        let request = Request {
            path: "/s?q=1 union select 1",
            dst_port: Some(9999),
            ..Default::default()
        };
        assert!(matcher.matches(&request).is_empty());
    }

    #[test]
    fn field_bound_selection_matches_the_user_agent() {
        let json = r#"{
          "version": 1, "rules": [{
            "id": "b", "title": "Automated Scanner User-Agent",
            "attack_class": "scanner", "severity_id": 2, "ports": [],
            "keywords": [],
            "field_selections": [
              {"field": "c-useragent", "op": "contains",
               "require_all": false, "values": ["sqlmap", "nikto"]}
            ]
          }]
        }"#;
        let matcher = Matcher::build(&pack(json)).unwrap();
        let request = Request {
            user_agent: "sqlmap/1.7.2",
            ..Default::default()
        };
        assert_eq!(matcher.matches(&request).len(), 1);

        let clean = Request {
            user_agent: "Mozilla/5.0",
            ..Default::default()
        };
        assert!(matcher.matches(&clean).is_empty());
    }

    #[test]
    fn empty_keyword_is_skipped_not_matched_everywhere() {
        let json = r#"{"version":1,"rules":[{"id":"c","title":"t",
          "attack_class":"sqli","severity_id":4,"ports":[],"keywords":["",""]}]}"#;
        let matcher = Matcher::build(&pack(json)).unwrap();
        assert_eq!(matcher.pattern_count(), 0);
        assert!(matcher.matches_text("anything").is_empty());
    }
}
