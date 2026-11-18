//! A usability and correctness bench for saiife Data Shield stage 1 (never
//! shipped). See `docs/superpowers/research/2026-11-18-shield-bench.md`.
//!
//! - [`gen`]: the deterministic synthetic company dataset (SQLite);
//! - [`questions`]: about 200 coworker questions with reference queries;
//! - [`shield`]: the Data Shield dataset build (plan 43, real code);
//! - [`run`]: each question through plan 44 (real code), the fake planner
//!   ([`planner`]) and the plan 45 stub ([`method`]);
//! - [`report`]: the Markdown report.
#![forbid(unsafe_code)]

pub mod gen;
pub mod method;
pub mod planner;
pub mod questions;
pub mod report;
pub mod run;
pub mod shield;

use std::path::Path;
use std::time::{Duration, Instant};

/// Everything one bench run produced.
pub struct BenchRun {
    pub outcomes: Vec<run::Outcome>,
    pub meta: report::Meta,
}

/// Generates the dataset into `work/company.sqlite` (when missing), builds
/// the Data Shield dataset in `work/bench`, and runs every question.
/// `work` must be a private directory the caller owns (it is never the
/// source tree).
pub fn bench(
    work: &Path,
    size_name: &str,
    seed: u64,
    identifier_rule: bool,
    careful_planner: bool,
) -> Result<BenchRun, String> {
    let size = gen::Size::parse(size_name).ok_or("unknown size")?;
    let source = work.join("company.sqlite");
    let t = Instant::now();
    let gen_time = if source.exists() {
        let have = gen::generated_with(&source)?;
        if have != (size.customers, size.invoices, seed) {
            return Err(format!(
                "{} was generated with another size or seed; use a fresh --work",
                source.display()
            ));
        }
        Duration::ZERO
    } else {
        gen::generate(&source, size, seed)?;
        t.elapsed()
    };
    let root = work.join("bench");
    let built = shield::build(&source, &root)?;
    let opened = shield::open(&root)?;
    let src =
        rusqlite::Connection::open_with_flags(&source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("source: {e}"))?;
    // The subject picks need temp tables: a separate in-memory-temp
    // connection to the same read-only file.
    let pick =
        rusqlite::Connection::open_with_flags(&source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("source: {e}"))?;
    pick.execute_batch("PRAGMA temp_store = MEMORY;")
        .map_err(|e| format!("source: {e}"))?;
    let subjects = questions::subjects(&pick)?;
    let qs = questions::build(&subjects);
    let snap =
        saiife_shield::snapshot::open_ro(&opened.snapshot).map_err(|e| format!("snapshot: {e}"))?;
    let keys = saiife_shield::standin::KeySet::generate("2026-11-18T00:00:00Z")
        .map_err(|e| format!("keys: {e}"))?;
    let engine = method::StubEngine {
        identifier_output_rule: identifier_rule,
        wall: std::time::Duration::from_secs(10),
    };
    let runner = run::Runner {
        opened: &opened,
        source: &src,
        snapshot: &snap,
        planner: &planner::FakePlanner {
            careful: careful_planner,
        },
        engine: &engine,
        keys,
        seed,
    };
    let outcomes: Vec<run::Outcome> = qs.iter().map(|q| runner.run(q)).collect();
    let (customers, invoices) = {
        let c: i64 = src
            .query_row("SELECT COUNT(*) FROM customers", [], |r| r.get(0))
            .map_err(|e| format!("source: {e}"))?;
        let i: i64 = src
            .query_row("SELECT COUNT(*) FROM invoices", [], |r| r.get(0))
            .map_err(|e| format!("source: {e}"))?;
        (c as u64, i as u64)
    };
    Ok(BenchRun {
        outcomes,
        meta: report::Meta {
            size: size_name.to_string(),
            seed,
            customers,
            invoices,
            source_bytes: std::fs::metadata(&source).map(|m| m.len()).unwrap_or(0),
            shield_bytes: built.bytes,
            gen_time,
            build_phases: built.phases,
            classes: built.classes,
            identifier_rule,
            careful_planner,
        },
    })
}
