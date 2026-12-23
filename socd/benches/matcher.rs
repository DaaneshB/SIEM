//! Throughput benchmark. The Python half lives in
//! `tools/benchmark_matcher.py`, and both run the same corpus so the numbers
//! are comparable rather than merely both present.
//!
//!     cargo bench
//!     python tools/benchmark_matcher.py

// The bench compiles the binary's modules as its own, so everything the bench
// does not call is dead code from its point of view.
#![allow(dead_code, unused_imports)]

use std::path::Path;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};

// The benchmark reaches into the binary's modules via `include!`, because a
// bin-only crate has no library target to depend on. Splitting socd into a lib
// plus a thin bin would be cleaner and is noted in the README as a follow-up;
// it was not worth restructuring the crate before it had ever been compiled.
#[path = "../src/matcher.rs"]
mod matcher;
#[path = "../src/normalize.rs"]
mod normalize;
#[path = "../src/rulepack.rs"]
mod rulepack;

use matcher::{Matcher, Request};
use rulepack::RulePack;

fn corpus() -> Vec<String> {
    let path = Path::new("../samples/benign.log");
    let attacks = Path::new("../samples/access.log");
    let mut lines: Vec<String> = Vec::new();
    for candidate in [path, attacks] {
        if let Ok(text) = std::fs::read_to_string(candidate) {
            lines.extend(text.lines().map(str::to_string));
        }
    }
    if lines.is_empty() {
        // Keep the bench runnable from any working directory.
        lines.push(
            r#"198.51.100.7 - - [10/Jul/2026:12:00:00 +0000] "GET /?id=1 union select 1 HTTP/1.1" 500 12 "-" "sqlmap/1.7""#
                .to_string(),
        );
    }
    lines
}

fn bench_matcher(c: &mut Criterion) {
    let pack = RulePack::load(Path::new("rulepack.json"))
        .expect("run `soc-sigma compile --target socd --out socd/rulepack.json` first");
    let matcher = Matcher::build(&pack).expect("matcher");
    let lines = corpus();

    let mut group = c.benchmark_group("matcher");
    group.throughput(Throughput::Elements(lines.len() as u64));
    group.bench_function("match_lines", |b| {
        b.iter_batched(
            || &lines,
            |lines| {
                let mut hits = 0usize;
                for line in lines {
                    let request = Request {
                        path: line,
                        raw: line,
                        ..Default::default()
                    };
                    hits += matcher.matches(&request).len();
                }
                hits
            },
            BatchSize::SmallInput,
        )
    });
    group.finish();

    c.bench_function("normalize", |b| {
        let sample = "/s?q=1%27%20OR%20%271%27=%271&next=%2Fadmin";
        b.iter(|| normalize::normalize(sample))
    });
}

criterion_group!(benches, bench_matcher);
criterion_main!(benches);
