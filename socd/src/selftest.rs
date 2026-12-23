//! `socd selftest` -- the Rust half of the cross-language parity harness.
//!
//! Reads a vector file produced by `soc-sigma export-vectors`, runs each
//! vector through the production matcher, and writes its verdict as JSON. A
//! Python test then diffs that against `soc_core.detect`'s own result for the
//! same vectors.
//!
//! This is why both implementations were kept instead of deleting the Python
//! one. "The Rust version is faster" is an assertion; "the Rust version is
//! faster *and* returns the same answers on 108 vectors" is a result. Deleting
//! the Python would have made the second half unprovable.
//!
//! It runs the *production* matcher, not a test-only path. A parity harness
//! that exercised different code than production would prove nothing.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::matcher::Matcher;

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // deserialised for format checks, not read
pub struct VectorFile {
    #[serde(default)]
    pub rulepack_version: u32,
    pub vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // expect_* are read by the Python harness, not here
pub struct Vector {
    pub id: String,
    pub text: String,
    /// The rule the Python side expects to fire, or null for benign.
    #[serde(default)]
    pub expect_rule: Option<String>,
    #[serde(default)]
    pub expect_class: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Verdict {
    pub id: String,
    pub matched: bool,
    /// Every rule that fired, sorted, so a diff is order-independent.
    pub rules: Vec<String>,
    pub classes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SelftestReport {
    pub implementation: &'static str,
    pub version: &'static str,
    pub rules: usize,
    pub patterns: usize,
    pub verdicts: Vec<Verdict>,
}

pub fn run(matcher: &Matcher, vectors_path: &Path) -> Result<SelftestReport> {
    let text = fs::read_to_string(vectors_path)
        .with_context(|| format!("reading vectors {}", vectors_path.display()))?;
    let file: VectorFile = serde_json::from_str(&text)
        .with_context(|| format!("parsing vectors {}", vectors_path.display()))?;

    let verdicts = file
        .vectors
        .iter()
        .map(|vector| {
            let hits = matcher.matches_text(&vector.text);
            let mut rules: Vec<String> = hits.iter().map(|h| h.rule_title.clone()).collect();
            let mut classes: Vec<String> = hits.iter().map(|h| h.attack_class.clone()).collect();
            rules.sort();
            rules.dedup();
            classes.sort();
            classes.dedup();
            Verdict {
                id: vector.id.clone(),
                matched: !hits.is_empty(),
                rules,
                classes,
            }
        })
        .collect();

    Ok(SelftestReport {
        implementation: "socd",
        version: env!("CARGO_PKG_VERSION"),
        rules: matcher.rule_count(),
        patterns: matcher.pattern_count(),
        verdicts,
    })
}
