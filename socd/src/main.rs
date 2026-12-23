//! socd -- the SOC platform collector.
//!
//! Tails logs, accepts pushed events, matches compiled Sigma, writes OCSF.
//!
//! Python keeps the rule tooling, the compilers, the query API and the
//! dashboard; this owns the data plane. The split is deliberate and is
//! argued in WEEK4_PLAN.md: collection and matching have a throughput
//! property worth paying for, and a Flask dashboard does not.
//!
//!   socd run       --rulepack rulepack.json --db soc_events.db
//!   socd tail      --source labctl --path access.log
//!   socd selftest  --vectors vectors.json
//!   socd info

mod access_log;
mod ingest;
mod matcher;
mod normalize;
mod ocsf;
mod rulepack;
mod selftest;
mod store;
mod tail;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;

use crate::matcher::Matcher;
use crate::rulepack::RulePack;
use crate::store::Store;

#[derive(Parser)]
#[command(
    name = "socd",
    version,
    about = "SOC platform collector (Rust data plane)"
)]
struct Cli {
    /// Compiled rule pack from `soc-sigma compile --target socd`.
    #[arg(long, global = true, default_value = "rulepack.json")]
    rulepack: PathBuf,

    /// Event store. Shared with the Python tooling and the dashboard.
    #[arg(
        long,
        global = true,
        env = "SOC_STORE_PATH",
        default_value = "soc_events.db"
    )]
    db: PathBuf,

    #[arg(long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Listen for pushed events, and optionally tail log files alongside.
    Run {
        #[arg(long, default_value = "127.0.0.1:5140")]
        listen: String,
        /// `--tail labctl=/path/access.log`, repeatable.
        #[arg(long = "tail", value_parser = parse_tail_spec)]
        tails: Vec<(String, PathBuf)>,
        #[arg(long, default_value_t = 250)]
        poll_ms: u64,
    },
    /// Tail one log file and exit on Ctrl-C.
    Tail {
        #[arg(long)]
        source: String,
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value_t = 250)]
        poll_ms: u64,
        #[arg(long)]
        from_start: bool,
    },
    /// Run the parity vectors and print verdicts as JSON.
    Selftest {
        #[arg(long)]
        vectors: PathBuf,
    },
    /// Print what was loaded, for a quick sanity check.
    Info,
}

fn parse_tail_spec(raw: &str) -> Result<(String, PathBuf), String> {
    match raw.split_once('=') {
        Some((source, path)) if !source.is_empty() && !path.is_empty() => {
            Ok((source.to_string(), PathBuf::from(path)))
        }
        _ => Err("expected source=/path/to/log, e.g. labctl=/var/log/access.log".into()),
    }
}

fn load(cli: &Cli) -> Result<(RulePack, Matcher, BTreeMap<String, ocsf::AttackClass>)> {
    let pack = RulePack::load(&cli.rulepack)?;
    let matcher = Matcher::build(&pack)?;
    // Taxonomy comes from the pack, so Rust never hard-codes an attack class
    // and cannot drift from soc_core.taxonomy.
    let raw: Value = serde_json::from_str(&std::fs::read_to_string(&cli.rulepack)?)?;
    let taxonomy = ocsf::taxonomy_from_pack(&raw);
    Ok((pack, matcher, taxonomy))
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Command::Info => {
            let (pack, matcher, taxonomy) = load(&cli)?;
            println!("rule pack v{} ({})", pack.version, pack.generated_from);
            println!("  attack version : {}", pack.attack_version);
            println!("  rules          : {}", matcher.rule_count());
            println!("  patterns       : {}", matcher.pattern_count());
            println!("  taxonomy       : {} classes", taxonomy.len());
            let thresholds: Vec<&str> = pack
                .rules
                .iter()
                .filter(|r| r.is_threshold())
                .map(|r| r.title.as_str())
                .collect();
            if !thresholds.is_empty() {
                println!(
                    "  threshold rules: {} (keywords matched here; the rate logic \
                     runs in `soc-sigma thresholds`, which is where state lives)",
                    thresholds.join(", ")
                );
            }
            println!("  store          : {}", cli.db.display());
            Ok(())
        }

        Command::Selftest { vectors } => {
            let (_, matcher, _) = load(&cli)?;
            let report = selftest::run(&matcher, vectors)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }

        Command::Tail {
            source,
            path,
            poll_ms,
            from_start,
        } => {
            let (_, matcher, taxonomy) = load(&cli)?;
            let store = Store::open(&cli.db)?;
            let matcher = Arc::new(matcher);
            let taxonomy = Arc::new(taxonomy);
            eprintln!("socd: tailing {} as source={}", path.display(), source);
            let mut tailer = tail::Tailer::new(path, *poll_ms, *from_start);
            let mut stored = 0u64;
            tailer.follow(|line| {
                if let Some(event) = event_from_access_line(line, &matcher, &taxonomy, source) {
                    if store.insert(&event).unwrap_or(false) {
                        stored += 1;
                        if cli.verbose {
                            eprintln!("socd: stored {stored}");
                        }
                    }
                }
            })
        }

        Command::Run {
            listen,
            tails,
            poll_ms,
        } => {
            let (pack, matcher, taxonomy) = load(&cli)?;
            eprintln!(
                "socd: rule pack v{} -- {} rules, {} patterns",
                pack.version,
                matcher.rule_count(),
                matcher.pattern_count()
            );
            let matcher = Arc::new(matcher);
            let taxonomy = Arc::new(taxonomy);
            let counters = Arc::new(ingest::Counters::default());

            for (source, path) in tails.clone() {
                let matcher = Arc::clone(&matcher);
                let taxonomy = Arc::clone(&taxonomy);
                let db = cli.db.clone();
                let poll = *poll_ms;
                let verbose = cli.verbose;
                thread::spawn(move || {
                    let store = match Store::open(&db) {
                        Ok(store) => store,
                        Err(err) => {
                            eprintln!("socd: tail {}: {err}", path.display());
                            return;
                        }
                    };
                    eprintln!("socd: tailing {} as source={source}", path.display());
                    let mut tailer = tail::Tailer::new(&path, poll, false);
                    let _ = tailer.follow(|line| {
                        if let Some(event) =
                            event_from_access_line(line, &matcher, &taxonomy, &source)
                        {
                            match store.insert(&event) {
                                Ok(true) if verbose => eprintln!("socd: {source} +1"),
                                Err(err) => eprintln!("socd: insert failed: {err}"),
                                _ => {}
                            }
                        }
                    });
                });
            }

            let listener = Arc::new(ingest::Listener {
                db_path: cli.db.clone(),
                matcher: Arc::clone(&matcher),
                taxonomy: Arc::clone(&taxonomy),
                aliases: Arc::new(pack.label_aliases),
                counters: Arc::clone(&counters),
                verbose: cli.verbose,
            });

            {
                let counters = Arc::clone(&counters);
                thread::spawn(move || loop {
                    thread::sleep(std::time::Duration::from_secs(60));
                    eprintln!(
                        "socd: ingest received={} stored={} rejected={}",
                        counters.received.load(Ordering::Relaxed),
                        counters.stored.load(Ordering::Relaxed),
                        counters.rejected.load(Ordering::Relaxed),
                    );
                });
            }

            listener.serve(listen).context("ingest listener failed")
        }
    }
}

/// Map one access-log line to an OCSF HTTP Activity event.
fn event_from_access_line(
    line: &str,
    matcher: &Matcher,
    taxonomy: &BTreeMap<String, ocsf::AttackClass>,
    source: &str,
) -> Option<Value> {
    let parsed = access_log::parse(line)?;
    let request = matcher::Request {
        path: parsed.path,
        method: parsed.method,
        user_agent: parsed.user_agent,
        referrer: parsed.referrer,
        raw: line,
        status: parsed.status,
        dst_port: None,
        payload: "",
    };
    let attack = matcher
        .matches(&request)
        .first()
        .and_then(|hit| taxonomy.get(&hit.attack_class))
        .cloned();

    let time_ms = parse_clf_time(parsed.timestamp).unwrap_or_else(store::now_ms);
    let summary = format!(
        "{} {} -> {}",
        parsed.method,
        parsed.path,
        parsed.status.unwrap_or(0)
    );
    let mut event = ocsf::http_activity(
        time_ms,
        Some(parsed.ip),
        parsed.method,
        parsed.path,
        parsed.status,
        parsed.size,
        parsed.user_agent,
        parsed.referrer,
        None,
        attack.as_ref(),
        source,
        Some(line),
        Some(&summary),
    );
    // The raw line is the identity input, matching soc_core so the same line
    // ingested by either implementation produces the same uid.
    event["metadata"]["uid"] = Value::String(ocsf::event_uid(source, line, time_ms));
    Some(event)
}

/// `10/Jul/2026:12:00:00 +0000` -> epoch milliseconds.
///
/// Hand-rolled to avoid a date dependency for one format. The combined log
/// format always carries an explicit offset, so unlike the IPS's naive local
/// timestamps this needs no SOC_IPS_LOG_TZ equivalent -- see docs/SCHEMA.md §4
/// for why that distinction cost a silent correlation failure in Week 1.
fn parse_clf_time(text: &str) -> Option<i64> {
    let (date_part, offset_part) = text.split_once(' ')?;
    let mut fields = date_part.split(['/', ':']);
    let day: i64 = fields.next()?.parse().ok()?;
    let month = month_number(fields.next()?)?;
    let year: i64 = fields.next()?.parse().ok()?;
    let hour: i64 = fields.next()?.parse().ok()?;
    let minute: i64 = fields.next()?.parse().ok()?;
    let second: i64 = fields.next()?.parse().ok()?;

    let days = days_from_civil(year, month, day);
    let mut epoch = days * 86_400 + hour * 3_600 + minute * 60 + second;

    let sign = match offset_part.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let offset_hours: i64 = offset_part.get(1..3)?.parse().ok()?;
    let offset_minutes: i64 = offset_part.get(3..5)?.parse().ok()?;
    epoch -= sign * (offset_hours * 3_600 + offset_minutes * 60);
    Some(epoch * 1000)
}

fn month_number(name: &str) -> Option<i64> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

/// Howard Hinnant's days_from_civil. Proleptic Gregorian, no dependency.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clf_time_parses_with_offset() {
        // 2026-07-03T12:00:00Z
        assert_eq!(
            parse_clf_time("03/Jul/2026:12:00:00 +0000"),
            Some(1_783_080_000_000)
        );
    }

    #[test]
    fn clf_time_applies_the_offset() {
        let utc = parse_clf_time("03/Jul/2026:12:00:00 +0000").unwrap();
        let plus_two = parse_clf_time("03/Jul/2026:12:00:00 +0200").unwrap();
        assert_eq!(utc - plus_two, 2 * 3_600 * 1000);
    }

    #[test]
    fn epoch_zero_round_trips() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(parse_clf_time("01/Jan/1970:00:00:00 +0000"), Some(0));
    }

    #[test]
    fn tail_spec_parsing() {
        assert!(parse_tail_spec("labctl=/var/log/access.log").is_ok());
        assert!(parse_tail_spec("nonsense").is_err());
    }
}
