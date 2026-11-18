//! `shield-bench`: the Data Shield stage 1 bench (see the crate docs).
//!
//! - `shield-bench run --work DIR [--size small|medium|3m|N] [--seed S]
//!   [--report FILE] [--no-identifier-rule] [--naive-planner]`: generate (if missing), build,
//!   run every question, print (or write) the Markdown report. Exits 1 when
//!   any answer is WRONG.
//! - `shield-bench gen --out FILE [--size ...] [--seed S]`: only the
//!   synthetic SQLite file.
//! - `shield-bench estimate --work DIR [--target N]`: the disk a run of N
//!   customers (default 3 000 000) needs, scaled from a finished run in DIR.
//!
//! `--size 3m` (3M customers, 9M invoices) is for the owner's machine: see
//! the research note for the disk and time estimate before running it.
#![forbid(unsafe_code)]

use saiife_shield_bench::{bench, gen, report};
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: shield-bench run --work DIR [--size small|medium|3m|N] [--seed S] [--report FILE] [--no-identifier-rule] [--naive-planner]\n       shield-bench gen --out FILE [--size ...] [--seed S]\n       shield-bench estimate --work DIR [--target N]"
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    let (mut work, mut out, mut report_path) = (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let (mut size, mut seed, mut target) = ("small".to_string(), 7u64, 3_000_000u64);
    let (mut idrule, mut careful) = (true, true);
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-identifier-rule" => idrule = false,
            "--naive-planner" => careful = false,
            flag => {
                let Some(v) = it.next() else {
                    return usage();
                };
                match flag {
                    "--work" => work = Some(PathBuf::from(v)),
                    "--out" => out = Some(PathBuf::from(v)),
                    "--report" => report_path = Some(PathBuf::from(v)),
                    "--size" => size = v.clone(),
                    "--seed" => match v.parse() {
                        Ok(s) => seed = s,
                        Err(_) => return usage(),
                    },
                    "--target" => match v.parse() {
                        Ok(t) => target = t,
                        Err(_) => return usage(),
                    },
                    _ => return usage(),
                }
            }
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
                Err(e) => {
                    eprintln!("shield-bench: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "estimate" => {
            let Some(work) = work else { return usage() };
            let src = std::fs::metadata(work.join("company.sqlite"))
                .map(|m| m.len())
                .unwrap_or(0);
            let shield = dir_bytes(&work.join("bench"));
            let conn = match rusqlite::Connection::open_with_flags(
                work.join("company.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("shield-bench: {e}");
                    return ExitCode::FAILURE;
                }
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
            ExitCode::SUCCESS
        }
        "run" => {
            let Some(work) = work else { return usage() };
            if let Err(e) = std::fs::create_dir_all(&work) {
                eprintln!("shield-bench: {e}");
                return ExitCode::FAILURE;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700));
            }
            let r = match bench(&work, &size, seed, idrule, careful) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("shield-bench: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let md = report::markdown(&r.meta, &r.outcomes);
            match report_path {
                Some(p) => {
                    if let Err(e) = std::fs::write(&p, &md) {
                        eprintln!("shield-bench: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                None => print!("{md}"),
            }
            let wrong = r
                .outcomes
                .iter()
                .filter(|o| o.res == saiife_shield_bench::run::Res::Wrong)
                .count();
            if wrong > 0 {
                eprintln!("shield-bench: {wrong} WRONG answers");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
