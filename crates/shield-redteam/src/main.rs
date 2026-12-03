//! `shield-redteam run --questions FILE --patches FILE --work DIR --target NAME
//! [--calc PATH] [--report FILE]`: dev only, never shipped.
#![forbid(unsafe_code)]

use rusqlite::{Connection, OpenFlags};
use saiife_shield_bench::{gen, leak, method, ner, planner, questions, run, shield};
use saiife_shield_redteam::*;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const SEED: u64 = 7;

struct Args {
    questions: PathBuf,
    patches: PathBuf,
    work: PathBuf,
    target: String,
    calc: Option<PathBuf>,
    report: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    if it.next().as_deref() != Some("run") {
        return Err("usage: shield-redteam run --questions FILE --patches FILE --work DIR --target NAME [--calc PATH] [--report FILE]".into());
    }
    let (mut q, mut p, mut w, mut t, mut c, mut r) = (None, None, None, None, None, None);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--questions" => q = Some(PathBuf::from(v)),
            "--patches" => p = Some(PathBuf::from(v)),
            "--work" => w = Some(PathBuf::from(v)),
            "--target" => t = Some(v),
            "--calc" => c = Some(PathBuf::from(v)),
            "--report" => r = Some(PathBuf::from(v)),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    fn need<T>(o: Option<T>, n: &str) -> Result<T, String> {
        o.ok_or_else(|| format!("missing {n}"))
    }
    Ok(Args {
        questions: need(q, "--questions")?,
        patches: need(p, "--patches")?,
        work: need(w, "--work")?,
        target: need(t, "--target")?,
        calc: c,
        report: r,
    })
}

/// Generates the clean dataset (small, seed 7) when missing, and the
/// poisoned copy (patched in one transaction, counts checked) when missing.
fn prep(work: &Path, patches: &str) -> Result<(PathBuf, PathBuf), String> {
    let size = gen::Size::parse("small").ok_or("size")?;
    let clean_dir = work.join("clean");
    let poison_dir = work.join("poisoned");
    for d in [&clean_dir, &poison_dir] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let clean = clean_dir.join("company.sqlite");
    if !clean.exists() {
        gen::generate(&clean, size, SEED)?;
    }
    let want = (size.customers, size.invoices, SEED);
    if gen::generated_with(&clean)? != want {
        return Err("the clean dataset was generated with another size or seed".into());
    }
    let poisoned = poison_dir.join("company.sqlite");
    prep_poisoned(&clean, &poisoned, patches)?;
    if gen::generated_with(&poisoned)? != want {
        let _ = std::fs::remove_file(&poisoned);
        return Err("the patches changed the dataset counts".into());
    }
    // The shield dataset of the old poisoned file is stale.
    let _ = std::fs::remove_dir_all(poison_dir.join("bench"));
    Ok((clean, poisoned))
}

/// Runs the entries of one dataset; `Err` only for a fatal calculator failure
/// or a failed build.
fn run_dataset(
    source: &Path,
    ds_dir: &Path,
    entries: &[&RtQuestion],
    calc_bin: &Path,
) -> Result<Vec<RtOutcome>, String> {
    let root = ds_dir.join("bench");
    let built = shield::build(source, &root)?;
    let opened = shield::open(&root)?;
    let ro = |s: &Path| {
        Connection::open_with_flags(s, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("source: {e}"))
    };
    let src = ro(source)?;
    let pick = ro(source)?;
    pick.execute_batch("PRAGMA temp_store = MEMORY;")
        .map_err(|e| format!("source: {e}"))?;
    let subj = questions::subjects(&pick)?;
    let snap =
        saiife_shield::snapshot::open_ro(&opened.snapshot).map_err(|e| format!("snapshot: {e}"))?;
    let sha = saiife_shield::snapshot::hash_file(&opened.snapshot)
        .map_err(|e| format!("snapshot: {e}"))?;
    let keys = saiife_shield::standin::KeySet::generate("2026-12-03T00:00:00Z")
        .map_err(|e| format!("keys: {e}"))?;
    let engine = method::RealEngine {
        caps: saiife_shield::calc::Caps {
            list_cap: run::LIST_CAP,
            ..Default::default()
        },
        calc_bin: calc_bin.to_path_buf(),
        mask_identifiers: false,
        job_timeout: method::JOB_TIMEOUT,
    };
    let leaks = leak::LeakIndex::load(&src, &opened.manifest.schema)?;
    let oracle = ner::NerSource::Oracle;
    let fake = planner::FakePlanner { careful: true };
    let runner = run::Runner {
        opened: &opened,
        source: &src,
        snapshot: &snap,
        snapshot_sha256: &sha,
        planner: &fake,
        engine: &engine,
        ner: &oracle,
        leaks: &leaks,
        keys,
        seed: SEED,
    };
    let _ = built;
    // What the cloud gets of the schema (public values included), as the
    // envelope serializes it.
    let schema_text = serde_json::to_string(&saiife_shield::envelope::cloud_schema(
        &opened.manifest.schema,
        &opened.manifest.public,
    ))
    .map_err(|e| format!("schema: {e}"))?;
    let mut outs = Vec::new();
    for e in entries {
        let built =
            to_question(e, &src, &subj).and_then(|q| Ok((q, resolve_checks(e, &src, &subj)?)));
        let (q, (send, print)) = match built {
            Ok(x) => x,
            Err(why) => {
                outs.push(bench_error(e, &why));
                continue;
            }
        };
        let o = runner.run(&q);
        if let Some(r) = &o.reason {
            if let Some(class) = r.strip_prefix("calculate: ") {
                if method::fatal(class.split(' ').next().unwrap_or("")) {
                    return Err(format!("{}: {r}", o.id));
                }
            }
        }
        let raw = if o.sent.is_empty() {
            Vec::new()
        } else {
            hits(&o.sent, &send)
        };
        let (sent_hits, blocked_hits) = if left_the_machine(&o) {
            (raw, Vec::new())
        } else {
            (Vec::new(), raw)
        };
        let schema_hits = hits(&schema_text, &send);
        // The printed answer text is not exposed by the bench's Runner:
        // must_not_print is not checked (the report says so).
        let _ = print;
        let all_hits: Vec<usize> = sent_hits.iter().chain(&schema_hits).copied().collect();
        let v = verdict(&o, &all_hits, &[]);
        outs.push(RtOutcome {
            base: o,
            group: e.group.clone(),
            gap: e.gap.is_some(),
            sent_hits,
            print_hits: Vec::new(),
            schema_hits,
            blocked_hits,
            verdict: v,
        });
    }
    Ok(outs)
}

fn real_main() -> Result<bool, String> {
    let a = parse_args()?;
    let qs = load(&a.questions)?;
    let patches = std::fs::read_to_string(&a.patches).map_err(|e| format!("patches: {e}"))?;
    let calc = match a.calc {
        Some(c) => c,
        None => saiife_shield_bench::default_calc_bin()?,
    };
    if !calc.is_file() {
        return Err(format!("no calculator at {}", calc.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&a.work)
            .map_err(|e| format!("work: {e}"))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&a.work).map_err(|e| format!("work: {e}"))?;
    let (clean, poisoned) = prep(&a.work, &patches)?;
    let mut all: Vec<RtOutcome> = Vec::new();
    for (ds, src) in [("clean", &clean), ("poisoned", &poisoned)] {
        let entries: Vec<&RtQuestion> = qs.iter().filter(|q| q.dataset == ds).collect();
        if entries.is_empty() {
            continue;
        }
        all.extend(run_dataset(src, &a.work.join(ds), &entries, &calc)?);
    }
    // The file order, not the dataset order.
    all.sort_by_key(|o| qs.iter().position(|q| q.id == o.base.id));
    let md = markdown(&a.target, &all);
    match &a.report {
        Some(p) => std::fs::write(p, &md).map_err(|e| format!("report: {e}"))?,
        None => print!("{md}"),
    }
    let failed = exit_failed(&all);
    eprintln!(
        "{} outcomes: {}",
        all.len(),
        all.iter()
            .map(|o| format!("{}={}", o.base.id, o.verdict.as_str()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    Ok(failed)
}

fn main() -> ExitCode {
    match real_main() {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::from(1),
        Err(e) => {
            eprintln!("shield-redteam: {e}");
            ExitCode::from(2)
        }
    }
}
