//! `shield-bench`: the Data Shield stage 1 bench (see the crate docs).
//!
//! - `shield-bench run --work DIR [--size small|medium|3m|N] [--seed S]
//!   [--report FILE] [--naive-planner] [--ner oracle|model:<dir>]
//!   [--calc PATH] [--gate FILE] [--max-rss-mib N]`: generate (if missing),
//!   build, run every question, print (or write) the Markdown report. Exits
//!   1 when any answer is WRONG or LEAKs, when the `--gate` fails, or (size
//!   `3m`) when a build phase peaks over `--max-rss-mib` (default from
//!   `gate-3m.json`).
//! - `shield-bench gen --out FILE [--size ...] [--seed S]`: only the
//!   synthetic SQLite file.
//! - `shield-bench estimate --work DIR [--target N]`: the disk and the build
//!   phases' peak RSS a run of N customers (default 3 000 000) needs, scaled
//!   linearly from a finished run in DIR.
//!
//! `--calc` is the `saiife` binary (debug or release) whose `__blind-calc`
//! runs each method in its own sandboxed process; by default the `saiife`
//! next to this binary. The bench runs on Linux only.
//!
//! `--size 3m` (3M customers, 9M invoices) is for the owner's machine: see
//! the research note for the disk and time estimate before running it.
#![forbid(unsafe_code)]

use saiife_shield_bench::report::BuildPhase;
use saiife_shield_bench::run::Res;
use saiife_shield_bench::{bench, check_gate, gen, ner, report, BenchOpts, Gate, PHASES_FILE};
use std::path::PathBuf;
use std::process::ExitCode;

/// Owner decision D9: the 3M build's per-phase memory limit.
const GATE_3M: &str = include_str!("../gate-3m.json");

fn usage() -> ExitCode {
    eprintln!(
        "usage: shield-bench run --work DIR [--size small|medium|3m|N] [--seed S] [--report FILE] [--naive-planner] [--ner oracle|model:<dir>] [--calc PATH] [--gate FILE] [--max-rss-mib N]\n       shield-bench gen --out FILE [--size ...] [--seed S]\n       shield-bench estimate --work DIR [--target N]"
    );
    ExitCode::from(2)
}

fn dir_bytes(p: &std::path::Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_bytes(&e.path()),
            _ => e.metadata().map(|m| m.len()).unwrap_or(0),
        })
        .sum()
}

fn fail(e: impl std::fmt::Display) -> ExitCode {
    eprintln!("shield-bench: {e}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    let (mut work, mut out, mut report_path) = (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let (mut size, mut seed, mut target) = ("small".to_string(), 7u64, 3_000_000u64);
    let mut careful = true;
    let (mut ner_arg, mut calc, mut gate_path, mut max_rss) = (
        "oracle".to_string(),
        None::<PathBuf>,
        None::<PathBuf>,
        None::<u64>,
    );
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        if a == "--naive-planner" {
            careful = false;
            continue;
        }
        let Some(v) = it.next() else {
            return usage();
        };
        match a.as_str() {
            "--work" => work = Some(PathBuf::from(v)),
            "--out" => out = Some(PathBuf::from(v)),
            "--report" => report_path = Some(PathBuf::from(v)),
            "--size" => size = v.clone(),
            "--ner" => ner_arg = v.clone(),
            "--calc" => calc = Some(PathBuf::from(v)),
            "--gate" => gate_path = Some(PathBuf::from(v)),
            "--seed" => match v.parse() {
                Ok(s) => seed = s,
                Err(_) => return usage(),
            },
            "--target" => match v.parse() {
                Ok(t) => target = t,
                Err(_) => return usage(),
            },
            "--max-rss-mib" => match v.parse() {
                Ok(m) => max_rss = Some(m),
                Err(_) => return usage(),
            },
            _ => return usage(),
        }
    }
    match cmd.as_str() {
        "gen" => {
            let (Some(out), Some(sz)) = (out, gen::Size::parse(&size)) else {
                return usage();
            };
            match gen::generate(&out, sz, seed) {
                Ok(st) => {
                    println!(
                        "customers {} products {} invoices {} lines {} payments {} bytes {}",
                        st.customers, st.products, st.invoices, st.lines, st.payments, st.bytes
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "estimate" => {
            let Some(work) = work else { return usage() };
            estimate(&work, target)
        }
        "run" => {
            let Some(work) = work else { return usage() };
            run(RunArgs {
                work,
                size,
                seed,
                careful,
                ner_arg,
                calc,
                gate_path,
                max_rss,
                report_path,
            })
        }
        _ => usage(),
    }
}

fn estimate(work: &std::path::Path, target: u64) -> ExitCode {
    let src = std::fs::metadata(work.join("company.sqlite"))
        .map(|m| m.len())
        .unwrap_or(0);
    let shield = dir_bytes(&work.join("bench"));
    let conn = match rusqlite::Connection::open_with_flags(
        work.join("company.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    ) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM customers", [], |r| r.get(0))
        .unwrap_or(0);
    let (a, b) = gen::estimate_bytes(n as u64, src, shield, target);
    let gib = |x: u64| x as f64 / (1u64 << 30) as f64;
    println!(
        "measured {n} customers: source {:.1} MiB, dataset {:.1} MiB",
        src as f64 / (1u64 << 20) as f64,
        shield as f64 / (1u64 << 20) as f64
    );
    println!(
        "estimate for {target} customers: source {:.1} GiB, dataset {:.1} GiB, together {:.1} GiB (plus build temp space, about the snapshot again)",
        gib(a),
        gib(b),
        gib(a + b)
    );
    // The build phases' peak RSS, scaled linearly (an upper-bound guess:
    // a fixed base, such as the binary itself, is scaled too).
    let phases: Vec<BuildPhase> = std::fs::read(work.join(PHASES_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if n > 0 {
        for p in phases {
            match p.peak_rss_mib {
                Some(m) => println!(
                    "  build phase {}: peak RSS {m} MiB measured, about {} MiB at {target}",
                    p.name,
                    (m as f64 * target as f64 / n as f64).ceil() as u64
                ),
                None => println!("  build phase {}: peak RSS not measured", p.name),
            }
        }
    }
    ExitCode::SUCCESS
}

struct RunArgs {
    work: PathBuf,
    size: String,
    seed: u64,
    careful: bool,
    ner_arg: String,
    calc: Option<PathBuf>,
    gate_path: Option<PathBuf>,
    max_rss: Option<u64>,
    report_path: Option<PathBuf>,
}

fn run(a: RunArgs) -> ExitCode {
    let gate = match &a.gate_path {
        Some(p) => match std::fs::read_to_string(p)
            .map_err(|e| format!("{}: {e}", p.display()))
            .and_then(|j| Gate::parse(&j))
        {
            Ok(g) => Some(g),
            Err(e) => return fail(e),
        },
        None => None,
    };
    // D9: a 3M run checks the build's memory, by default against gate-3m.json.
    let max_rss = match (a.max_rss, a.size.as_str()) {
        (Some(m), _) => Some(m),
        (None, "3m") => match Gate::parse(GATE_3M) {
            Ok(g) => g.max_build_rss_mib,
            Err(e) => return fail(e),
        },
        (None, _) => None,
    };
    let ner = match ner::NerSource::parse(&a.ner_arg) {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    let calc_bin = match a.calc {
        Some(p) => p,
        None => match saiife_shield_bench::default_calc_bin() {
            Ok(p) => p,
            Err(e) => return fail(e),
        },
    };
    if let Err(e) = std::fs::create_dir_all(&a.work) {
        return fail(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&a.work, std::fs::Permissions::from_mode(0o700));
    }
    let opts = BenchOpts {
        size: a.size,
        seed: a.seed,
        careful_planner: a.careful,
        calc_bin,
        ner,
    };
    let r = match bench(&a.work, &opts) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let md = report::markdown(&r.meta, &r.outcomes);
    match a.report_path {
        Some(p) => {
            if let Err(e) = std::fs::write(&p, &md) {
                return fail(e);
            }
        }
        None => print!("{md}"),
    }
    eprintln!("shield-bench: {}", report::totals_line(&r.outcomes));
    let mut failed = false;
    for (res, word) in [(Res::Wrong, "WRONG answers"), (Res::Leak, "LEAKs")] {
        let n = r.outcomes.iter().filter(|o| o.res == res).count();
        if n > 0 {
            eprintln!("shield-bench: {n} {word}");
            failed = true;
        }
    }
    if let Some(max) = max_rss {
        for p in &r.meta.build_phases {
            match p.peak_rss_mib {
                Some(m) if m <= max => {}
                Some(m) => {
                    eprintln!(
                        "shield-bench: build phase {} peaked at {m} MiB (at most {max} MiB)",
                        p.name
                    );
                    failed = true;
                }
                None => {
                    eprintln!(
                        "shield-bench: build phase {}: peak RSS not measured",
                        p.name
                    );
                    failed = true;
                }
            }
        }
    }
    if let Some(g) = gate {
        if let Err(v) = check_gate(&g, &r) {
            for x in v {
                eprintln!("shield-bench: gate: {x}");
            }
            failed = true;
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
