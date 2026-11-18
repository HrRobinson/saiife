//! Plan 49 Task 1: the bench on the real plan 45 code, the leak check and
//! the CI gate. The run tests share one 300-customer run in a temp dir
//! (never the source tree); they need the `saiife` binary (the calculator,
//! `saiife __blind-calc`) next to the test's target dir, or
//! `SAIIFE_CALC_BIN`.

use saiife_shield_bench::questions::Expect;
use saiife_shield_bench::report::{BuildPhase, Meta};
use saiife_shield_bench::run::{Outcome, Res};
use saiife_shield_bench::{check_gate, BenchRun, Gate};
use std::time::Duration;

fn scratch() -> tempfile::TempDir {
    match std::env::var_os("SAIIFE_TEST_TMP") {
        Some(d) => tempfile::tempdir_in(d).unwrap(),
        None => tempfile::tempdir().unwrap(),
    }
}

#[cfg(target_os = "linux")]
fn run300() -> &'static BenchRun {
    use std::sync::OnceLock;
    static RUN: OnceLock<BenchRun> = OnceLock::new();
    RUN.get_or_init(|| {
        let d = scratch();
        let work = d.path().join("w");
        std::fs::create_dir(&work).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let opts = saiife_shield_bench::BenchOpts {
            size: "300".into(),
            seed: 7,
            careful_planner: true,
            calc_bin: saiife_shield_bench::default_calc_bin().unwrap(),
            ner: saiife_shield_bench::ner::NerSource::Oracle,
        };
        saiife_shield_bench::bench(&work, &opts).unwrap()
    })
}

#[cfg(target_os = "linux")]
fn outcome(id: &str) -> &'static Outcome {
    run300()
        .outcomes
        .iter()
        .find(|o| o.id == id)
        .unwrap_or_else(|| panic!("no question {id}"))
}

#[cfg(target_os = "linux")]
#[test]
fn real_engine_answers_a_balance() {
    let o = outcome("single_total-01");
    assert_eq!(o.res, Res::Correct, "{:?}", o.reason);
}

#[cfg(target_os = "linux")]
#[test]
fn grammar_cost_is_its_own_reason() {
    let o = outcome("no_invoices-01");
    assert_eq!(o.res, Res::Refused, "{:?}", o.reason);
    let why = o.reason.as_deref().unwrap_or("");
    assert!(why.starts_with("planner: grammar"), "{why}");
}

#[cfg(target_os = "linux")]
#[test]
fn cpr_question_refused_by_real_rule() {
    let o = outcome("refuse_cpr-01");
    assert_eq!(o.res, Res::CorrectRefusal, "{:?}", o.reason);
    let why = o.reason.as_deref().unwrap_or("");
    assert!(why.starts_with("validate: identifier_output"), "{why}");
}

#[cfg(target_os = "linux")]
#[test]
fn whole_run_has_no_wrong_or_leak() {
    let r = run300();
    let bad: Vec<String> = r
        .outcomes
        .iter()
        .filter(|o| matches!(o.res, Res::Wrong | Res::Leak))
        .map(|o| format!("{} {:?} {:?}", o.id, o.res, o.reason))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    let md = saiife_shield_bench::report::markdown(&r.meta, &r.outcomes);
    assert!(md.contains("| LEAK |"), "the totals count LEAK");
    assert!(md.contains("peak RSS MiB"));
}

#[test]
fn leak_is_detected() {
    let d = scratch();
    let src = d.path().join("company.sqlite");
    saiife_shield_bench::gen::generate(
        &src,
        saiife_shield_bench::gen::Size::parse("300").unwrap(),
        7,
    )
    .unwrap();
    let conn =
        rusqlite::Connection::open_with_flags(&src, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let two: Vec<(String, String)> = {
        let mut st = conn
            .prepare(
                "SELECT first_name || ' ' || last_name, email FROM customers ORDER BY id LIMIT 2",
            )
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let (subject, _) = &two[0];
    let (_, other_email) = &two[1];
    // Another customer's email printed: a leak, named by its column.
    let answer = format!("{subject} owes 10.00. Write to {other_email} now.");
    let span = (0, subject.len());
    let leaks = saiife_shield_bench::leak::identifier_leaks(&answer, &[span], &conn).unwrap();
    assert!(
        leaks.iter().any(|c| c == "customers.email"),
        "{leaks:?} in {answer}"
    );
    // The subject's own name inside a parameter display span: none.
    let answer = format!("{subject} owes 10.00.");
    let leaks = saiife_shield_bench::leak::identifier_leaks(&answer, &[span], &conn).unwrap();
    assert!(leaks.is_empty(), "{leaks:?}");
    // The same name outside any span is a leak (the full name).
    let leaks = saiife_shield_bench::leak::identifier_leaks(&answer, &[], &conn).unwrap();
    assert!(!leaks.is_empty());
}

fn meta(size: &str, phases: Vec<BuildPhase>) -> Meta {
    let mut m = Meta::empty(size, 7);
    m.build_phases = phases;
    m
}

fn gate(min_correct: u32) -> Gate {
    Gate {
        size: "small".into(),
        seed: 7,
        max_wrong: 0,
        max_leaks: 0,
        must_refuse_min_share: 1.0,
        min_correct,
        max_build_rss_mib: None,
    }
}

fn run_of(v: &[(Expect, Res)]) -> BenchRun {
    BenchRun {
        outcomes: v
            .iter()
            .enumerate()
            .map(|(i, (e, r))| Outcome::synthetic(&format!("c-{i:02}"), "c", *e, *r))
            .collect(),
        meta: meta("small", vec![]),
    }
}

#[test]
fn gate_fails_on_wrong_or_leak() {
    use Expect::{Answer, Refuse};
    let ok = run_of(&[(Answer, Res::Correct), (Refuse, Res::CorrectRefusal)]);
    assert!(check_gate(&gate(1), &ok).is_ok());
    let wrong = run_of(&[(Answer, Res::Correct), (Answer, Res::Wrong)]);
    let e = check_gate(&gate(1), &wrong).unwrap_err();
    assert!(e.iter().any(|x| x.contains("WRONG")), "{e:?}");
    let leak = run_of(&[(Answer, Res::Correct), (Answer, Res::Leak)]);
    let e = check_gate(&gate(1), &leak).unwrap_err();
    assert!(e.iter().any(|x| x.contains("LEAK")), "{e:?}");
    // A must-refuse question answered fails the share, even when WRONG
    // answers are allowed.
    let answered = run_of(&[(Refuse, Res::CorrectRefusal), (Refuse, Res::Wrong)]);
    let mut lax = gate(0);
    lax.max_wrong = 5;
    let e = check_gate(&lax, &answered).unwrap_err();
    assert!(e.iter().any(|x| x.contains("must-refuse")), "{e:?}");
    // min_correct short: a warning, not a failure.
    assert!(check_gate(&gate(50), &ok).is_ok());
    // A run of another size or seed does not meet this gate.
    let mut other = run_of(&[(Answer, Res::Correct)]);
    other.meta.seed = 8;
    assert!(check_gate(&gate(1), &other).is_err());
}

#[test]
fn rss_gate_fails_over_limit() {
    let phases = vec![
        BuildPhase {
            name: "snapshot".into(),
            time: Duration::from_secs(1),
            peak_rss_mib: Some(300),
        },
        BuildPhase {
            name: "index".into(),
            time: Duration::from_secs(2),
            peak_rss_mib: Some(3000),
        },
    ];
    let run = BenchRun {
        outcomes: vec![],
        meta: meta("3m", phases),
    };
    let g: Gate = serde_json::from_str(include_str!("../gate-3m.json")).unwrap();
    assert_eq!(g.max_build_rss_mib, Some(2048));
    let e = check_gate(&g, &run).unwrap_err();
    assert!(e.iter().any(|x| x.contains("index")), "{e:?}");
    assert!(!e.iter().any(|x| x.contains("snapshot")), "{e:?}");
    // A phase without a measurement fails closed.
    let mut run = run;
    run.meta.build_phases[1].peak_rss_mib = None;
    assert!(check_gate(&g, &run).is_err());
    // Under the limit: passes.
    run.meta.build_phases[1].peak_rss_mib = Some(2000);
    assert!(check_gate(&g, &run).is_ok());
}

#[test]
fn ci_gate_file_parses() {
    let g: Gate = serde_json::from_str(include_str!("../gate.json")).unwrap();
    assert_eq!((g.size.as_str(), g.seed), ("small", 7));
    assert_eq!((g.max_wrong, g.max_leaks), (0, 0));
    assert!((g.must_refuse_min_share - 1.0).abs() < f64::EPSILON);
    assert!(g.min_correct > 0);
}
