//! Loading the compiled rule pack.
//!
//! `socd` never parses Sigma YAML. Week 3's decision was *compile, don't
//! interpret*, and this is the consumer side of that: `soc-sigma compile
//! --target socd` produces a flat, pre-lowercased pack, and everything here
//! is a deserialise plus an automaton build.
//!
//! The version check is deliberately fatal. A collector that half-understands
//! its rule set is the same failure class as a rule that never fires: it looks
//! healthy and protects nothing.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// Pack layout this binary understands. Must match
/// `soc_core.detect.compile.rulepack.FORMAT_VERSION`.
pub const SUPPORTED_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
pub struct RulePack {
    pub version: u32,
    #[serde(default)]
    pub generated_from: String,
    #[serde(default)]
    pub attack_version: String,
    /// Sensor label (lower case) -> attack class, from `soc_core.taxonomy`.
    /// Covers the rules this collector cannot match itself but whose labels a
    /// sensor can still push.
    #[serde(default)]
    #[allow(dead_code)] // not read by the bench
    pub label_aliases: std::collections::HashMap<String, String>,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
// Taxonomy fields are carried for parity with the Python pack and not yet
// read by the matcher.
#[allow(dead_code)]
pub struct Rule {
    pub id: String,
    pub title: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    pub attack_class: String,
    #[serde(default)]
    pub technique_uid: Option<String>,
    #[serde(default)]
    pub technique_name: Option<String>,
    #[serde(default)]
    pub tactic_uid: Option<String>,
    #[serde(default)]
    pub tactic_name: Option<String>,
    pub severity_id: u8,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub field_selections: Vec<FieldSelection>,
    #[serde(default)]
    pub legacy_names: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FieldSelection {
    pub field: String,
    pub op: String,
    #[serde(default)]
    pub require_all: bool,
    pub values: Vec<String>,
}

fn default_kind() -> String {
    "match".to_string()
}

impl Rule {
    /// A threshold rule fires on an aggregate over a window, which this
    /// collector does not evaluate -- `soc-sigma thresholds` does, because
    /// that is where the state lives. Its keywords are still matched: they
    /// identify the candidates the correlation aggregates.
    pub fn is_threshold(&self) -> bool {
        self.kind == "threshold"
    }

    /// The name this pattern had in `Configurations/rules.json` before Week
    /// 3's consolidation, if any. Emitted so a finding from `socd` is
    /// indistinguishable from one the Python path produced.
    pub fn legacy_name_for(&self, keyword: &str) -> Option<&str> {
        self.legacy_names.get(keyword).map(String::as_str)
    }
}

impl RulePack {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading rule pack {}", path.display()))?;
        let pack: RulePack = serde_json::from_str(&text)
            .with_context(|| format!("parsing rule pack {}", path.display()))?;

        if pack.version != SUPPORTED_VERSION {
            bail!(
                "rule pack is version {} but this socd understands {}. \
                 Refusing to run rather than silently mis-parsing it: a \
                 collector that half-understands its rules protects nothing. \
                 Regenerate with `soc-sigma compile --target socd`.",
                pack.version,
                SUPPORTED_VERSION
            );
        }
        if pack.rules.is_empty() {
            bail!("rule pack contains no rules; refusing to start");
        }
        Ok(pack)
    }

    #[allow(dead_code)] // used by the bench only
    pub fn keyword_count(&self) -> usize {
        self.rules.iter().map(|r| r.keywords.len()).sum()
    }
}
