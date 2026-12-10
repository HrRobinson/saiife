//! A usability and correctness bench for saiife Data Shield stage 1 (never
//! shipped). See `docs/superpowers/research/2026-11-18-shield-bench.md`.
//!
//! - [`gen`]: the deterministic synthetic company dataset (SQLite);
//! - [`questions`]: about 200 coworker questions with reference queries;
//! - [`shield`]: the Data Shield dataset build (plan 43, real code), with
//!   the time and peak RSS ([`rss`]) of each phase;
//! - [`run`]: each question through plan 44 (real code), the fake planner
//!   ([`planner`]), plan 45 (real code, [`method`]), the simulated coworker
//!   ([`coworker`]) and the leak check ([`leak`]);
//! - [`report`]: the Markdown report; [`gate`]: the CI gate.
//!
//! Linux only: the build's memory check reads `/proc/self`, and the
//! calculator's sandbox is Landlock and seccomp. Elsewhere [`bench`]
//! refuses to run; the crate still builds.
#![forbid(unsafe_code)]

pub mod coworker;
pub mod gate;
pub mod gen;
pub mod leak;
pub mod method;
pub mod ner;
pub mod planner;
pub mod questions;
pub mod report;
pub mod rss;
pub mod run;
pub mod shield;

pub use gate::{check_gate, Gate};

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Everything one bench run produced.
pub struct BenchRun {
    pub outcomes: Vec<run::Outcome>,
    pub meta: report::Meta,
}

/// How to run the bench.
pub struct BenchOpts {
    /// `small`, `medium`, `3m` or a customer count.
    pub size: String,
    pub seed: u64,
    /// The fake planner's two meaning checks (see [`planner::trap`]).
    pub careful_planner: bool,
    /// The `saiife` binary whose `__blind-calc` runs the methods.
    pub calc_bin: PathBuf,
    pub ner: ner::NerSource,
}

/// The build phases of the last run in a work dir (for `estimate`).
pub const PHASES_FILE: &str = "build-phases.json";

/// The `saiife` binary next to the running executable: the bench's own
/// target dir (`target/release/shield-bench` → `target/release/saiife`), or
/// for a test binary up to four levels up (`target/debug/deps/…` or
/// `target/debug/build/<pkg>/<hash>/out/…` → `target/debug/saiife`).
/// `SAIIFE_CALC_BIN` overrides it.
pub fn default_calc_bin() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("SAIIFE_CALC_BIN") {
        return Ok(PathBuf::from(p));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
    let name = format!("saiife{}", std::env::consts::EXE_SUFFIX);
    // `target/debug/deps/bench-<hash>` (2 levels to `target/debug`), or
    // Cargo's newer build-dir layout `target/debug/build/<pkg>/<hash>/out/
    // bench-<hash>` (5 levels).
    let mut dir = exe.parent();
    for _ in 0..5 {
        let Some(d) = dir else { break };
        let p = d.join(&name);
        if p.is_file() {
            return Ok(p);
        }
        dir = d.parent();
    }
    Err(format!(
        "no {name} next to {} (build it: cargo build -p saiife, or pass --calc)",
        exe.display()
    ))
}

/// Generates the dataset into `work/company.sqlite` (when missing), builds
/// the Data Shield dataset in `work/bench`, and runs every question.
/// `work` must be a private directory the caller owns (it is never the
/// source tree).
pub fn bench(work: &Path, opts: &BenchOpts) -> Result<BenchRun, String> {
    if !rss::SUPPORTED {
        return Err(
            "the bench runs on Linux only (the build's memory check reads /proc, \
                    the calculator's sandbox is Landlock)"
                .into(),
        );
    }
    if !opts.calc_bin.is_file() {
        return Err(format!("no calculator at {}", opts.calc_bin.display()));
    }
    let (size_name, seed) = (opts.size.as_str(), opts.seed);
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
    if let Ok(j) = serde_json::to_vec_pretty(&built.phases) {
        let _ = std::fs::write(work.join(PHASES_FILE), j);
    }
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
    let snapshot_sha256 = saiife_shield::snapshot::hash_file(&opened.snapshot)
        .map_err(|e| format!("snapshot: {e}"))?;
    let keys = saiife_shield::standin::KeySet::generate("2026-11-18T00:00:00Z")
        .map_err(|e| format!("keys: {e}"))?;
    let engine = method::RealEngine {
        caps: saiife_shield::calc::Caps {
            list_cap: run::LIST_CAP,
            ..Default::default()
        },
        calc_bin: opts.calc_bin.clone(),
        // Plan 49 T8 (owner decision D1): strict, then masked.
        mask_identifiers: true,
        job_timeout: method::JOB_TIMEOUT,
    };
    let leaks = leak::LeakIndex::load(&src, &opened.manifest.schema)?;
    let runner = run::Runner {
        opened: &opened,
        source: &src,
        snapshot: &snap,
        snapshot_sha256: &snapshot_sha256,
        planner: &planner::FakePlanner {
            careful: opts.careful_planner,
        },
        engine: &engine,
        ner: &opts.ner,
        leaks: &leaks,
        keys,
        seed,
    };
    let mut outcomes: Vec<run::Outcome> = Vec::with_capacity(qs.len());
    for q in &qs {
        let o = runner.run(q);
        // The calculator not confined, not reachable, timed out or on another snapshot:
        // nothing can be measured, stop (never count it as a refusal).
        if let Some(r) = &o.reason {
            if let Some(class) = r.strip_prefix("calculate: ") {
                let class = class.split(' ').next().unwrap_or("");
                if method::fatal(class) {
                    return Err(format!("{}: {r}", o.id));
                }
            }
        }
        outcomes.push(o);
    }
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
            careful_planner: opts.careful_planner,
            ner: opts.ner.name().to_string(),
            leak_not_checked: leaks.not_checked.clone(),
        },
    })
}
