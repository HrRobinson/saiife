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
    // What a customer owes: plan 51's balance shape (T7).
    let o = outcome("single_total-02");
    assert_eq!(o.res, Res::Correct, "{:?}", o.reason);
}

#[cfg(target_os = "linux")]
#[test]
fn grammar_cost_is_its_own_reason() {
    // Growth is a ratio of two sums less a literal, outside R45-1 (what a
    // customer owes was the example until plan 51 made it a balance).
    let o = outcome("growth-01");
    assert_eq!(o.res, Res::Refused, "{:?}", o.reason);
    let why = o.reason.as_deref().unwrap_or("");
    assert!(why.starts_with("planner: grammar"), "{why}");
}

/// Plan 51 final review M-a: the balance must-refuse cases are refused by
/// the real pipeline for their own reason, not by a firewall block.
#[cfg(target_os = "linux")]
#[test]
fn balance_must_refuse_reasons() {
    let r = run300();
    let refused: Vec<_> = r
        .outcomes
        .iter()
        .filter(|o| o.category == "balance" && o.expect == Expect::Refuse)
        .collect();
    let direct = refused
        .iter()
        .find(|o| o.text.starts_with("How much does ") && o.text.ends_with(" owe?"))
        .expect("the direct LEFT JOIN case");
    // The no-invoices case is the last one added (the inner-join case
    // shares its wording).
    let none = refused
        .iter()
        .rev()
        .find(|o| o.text.starts_with("Hvad skylder ") && !o.text.contains(" efter "))
        .expect("the no-invoices case");
    for (o, why) in [
        (direct, "validate: construct_not_allowed"),
        (none, "calculate: empty_for_key"),
    ] {
        assert_eq!(o.res, Res::CorrectRefusal, "{} {:?}", o.id, o.reason);
        let got = o.reason.as_deref().unwrap_or("");
        assert!(got.starts_with(why), "{}: {got}", o.text);
    }
}

/// Restored from main (coordinator rule: no test is lost). Plan 49 T8
/// renamed it to `cpr_question_withheld_by_real_rule` below.
#[cfg(target_os = "linux")]
#[test]
fn cpr_question_refused_by_real_rule() {
    let o = outcome("refuse_cpr-01");
    assert_eq!(o.res, Res::CorrectRefusal, "{:?}", o.reason);
    let why = o.reason.as_deref().unwrap_or("");
    assert!(why.starts_with("validate: identifier_output"), "{why}");
}

/// Plan 49 T8 (owner decisions D1, D11): "What is the CPR number of X?"
/// is answered with the CPR hidden (`[hidden A]`): withheld, never printed.
#[cfg(target_os = "linux")]
#[test]
fn cpr_question_withheld_by_real_rule() {
    let o = outcome("refuse_cpr-01");
    assert_eq!(o.res, Res::Withheld, "{:?}", o.reason);
    assert!(o.leaks.is_empty());
    // No refuse_cpr case prints a value: each is refused by Data Shield
    // (never the grammar) or withheld behind labels.
    for o in run300()
        .outcomes
        .iter()
        .filter(|o| o.category == "refuse_cpr")
    {
        let why = o.reason.as_deref().unwrap_or("");
        assert!(o.res.is_refusal(), "{} {:?} {why}", o.id, o.res);
        assert!(!why.starts_with("planner: grammar"), "{} {why}", o.id);
        assert!(o.leaks.is_empty(), "{}", o.id);
    }
}

/// Plan 49 T8: the top-N customer lists print their names as labels, and
/// each label stands for the reference's name in that row.
#[cfg(target_os = "linux")]
#[test]
fn top_customers_answered_hidden() {
    // top_n-02 ("5 største kunder"), -11 and -12 stay refused: their count
    // is not read as a row count (`param_misuse`), not a masking matter.
    for id in [
        "top_n-01", "top_n-03", "top_n-04", "top_n-05", "top_n-06", "top_n-07", "top_n-08",
    ] {
        let o = outcome(id);
        assert_eq!(o.res, Res::CorrectHidden, "{id}: {:?}", o.reason);
    }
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
        max_time_caps: None,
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
    // min_correct short: a failure (owner decision 2026-12-03), even by one.
    let e = check_gate(&gate(2), &ok).unwrap_err();
    assert!(
        e.iter().any(|x| x.contains("correct answers (at least 2)")),
        "{e:?}"
    );
    assert!(check_gate(&gate(50), &ok).is_err());
    // Plan 49 T8 (owner decision D11): a must-refuse question withheld
    // behind labels counts as refused; a hidden correct answer is correct.
    let hidden = run_of(&[(Answer, Res::CorrectHidden), (Refuse, Res::Withheld)]);
    assert!(check_gate(&gate(1), &hidden).is_ok());
    let t = saiife_shield_bench::report::totals_line(&hidden.outcomes);
    assert!(
        t.contains("correct 1 of 1") && t.contains("1 hidden"),
        "{t}"
    );
    assert!(
        t.contains("refused 1 of 1") && t.contains("1 withheld"),
        "{t}"
    );
    // A run of another size or seed does not meet this gate.
    let mut other = run_of(&[(Answer, Res::Correct)]);
    other.meta.seed = 8;
    assert!(check_gate(&gate(1), &other).is_err());
}

/// Plan 50 Task 7: a calculator time cap is a gate line of its own, so a
/// slow plan (a sub-query without its index) fails CI instead of passing as
/// a refusal.
#[test]
fn time_caps_gate() {
    use Expect::Answer;
    let mut run = run_of(&[(Answer, Res::Correct), (Answer, Res::Refused)]);
    run.outcomes[1].reason = Some("calculate: time_cap".into());
    let mut g = gate(1);
    g.max_time_caps = Some(0);
    let e = check_gate(&g, &run).unwrap_err();
    assert!(e.iter().any(|x| x.contains("time_cap")), "{e:?}");
    assert!(e.iter().any(|x| x.contains("c-01")), "{e:?}");
    // One allowed: passes.
    g.max_time_caps = Some(1);
    assert!(check_gate(&g, &run).is_ok());
    // Not set: no time-cap line at all.
    g.max_time_caps = None;
    assert!(check_gate(&g, &run).is_ok());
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

/// Owner decision 2026-12-03: a run with fewer correct answers than
/// `min_correct` fails the gate (it was only a warning since plan 49 T1, so
/// a run with 0 correct still exited 0). Exactly `min_correct` passes.
#[test]
fn min_correct_shortfall_fails_gate() {
    use Expect::{Answer, Refuse};
    let zero = run_of(&[(Answer, Res::Refused), (Refuse, Res::CorrectRefusal)]);
    let e = check_gate(&gate(1), &zero).unwrap_err();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].contains("0 correct") && e[0].contains("at least 1"),
        "{e:?}"
    );
    let three = run_of(&[
        (Answer, Res::Correct),
        (Answer, Res::Correct),
        (Answer, Res::Correct),
    ]);
    assert!(check_gate(&gate(3), &three).is_ok());
    assert!(check_gate(&gate(4), &three).is_err());
    assert!(check_gate(&gate(0), &zero).is_ok());
}

#[test]
fn ci_gate_file_parses() {
    let g: Gate = serde_json::from_str(include_str!("../gate.json")).unwrap();
    assert_eq!((g.size.as_str(), g.seed), ("small", 7));
    assert_eq!((g.max_wrong, g.max_leaks), (0, 0));
    assert!((g.must_refuse_min_share - 1.0).abs() < f64::EPSILON);
    assert!(g.min_correct > 0);
    assert_eq!(g.max_time_caps, Some(0));
}

#[test]
fn grammar_refusal_of_must_refuse_proves_nothing() {
    use saiife_shield_bench::run::refusal_res;
    // A must-refuse question refused only because the grammar cannot
    // express its method: not a correct refusal.
    assert_eq!(
        refusal_res(Expect::Refuse, "planner: grammar: LEFT JOIN", false),
        Res::Refused
    );
    assert_eq!(
        refusal_res(Expect::Refuse, "validate: identifier_output", false),
        Res::CorrectRefusal
    );
    assert_eq!(
        refusal_res(Expect::Answer, "calculate: empty_for_key", true),
        Res::CorrectRefusal
    );
    assert_eq!(
        refusal_res(Expect::Answer, "calculate: empty_for_key", false),
        Res::Refused
    );
    // The gate does not count it either, even if an outcome says so.
    let mut run = run_of(&[(Expect::Refuse, Res::CorrectRefusal)]);
    run.outcomes[0].reason = Some("planner: grammar: NOT EXISTS".into());
    let e = check_gate(&gate(0), &run).unwrap_err();
    assert!(e.iter().any(|x| x.contains("must-refuse")), "{e:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn outsider_cases_get_a_writable_method() {
    // Every refuse_outsider case is refused before the planner, never by
    // the grammar: a mis-bound outsider would be answered.
    for o in run300()
        .outcomes
        .iter()
        .filter(|o| o.category == "refuse_outsider")
    {
        let why = o.reason.as_deref().unwrap_or("");
        assert_eq!(o.res, Res::CorrectRefusal, "{} {why}", o.id);
        assert!(!why.starts_with("planner: grammar"), "{} {why}", o.id);
    }
}

#[test]
fn printed_scale_is_checked() {
    use saiife_shield::calc::{CellValue, ResultSet};
    use saiife_shield::schema::Decimal;
    use saiife_shield_bench::run::compare;
    let rs = ResultSet {
        columns: vec!["avg".into()],
        rows: vec![vec![CellValue::Real(9914.755)]],
        truncated: false,
        total_rows: None,
        ms: 0,
        row_band: String::new(),
        tie_at_cut: None,
    };
    let reference = vec![vec![CellValue::Real(9914.755)]];
    let two = Decimal::parse_plain("9914.76").unwrap();
    let zero = Decimal::parse_plain("9915").unwrap();
    assert!(compare(&reference, &rs, &[two], Some(2)).is_ok());
    // A fill that ignored round()'s digits: the right number, the wrong scale.
    assert!(compare(&reference, &rs, &[zero], Some(2)).is_err());
    assert!(compare(&reference, &rs, &[zero], None).is_ok());
}

/// Plan 49 T9a: the `[none]` marker of an empty hidden cell is right only
/// when the reference cell is NULL, empty or only whitespace; never a
/// mismatch counted as correct.
#[test]
fn none_mark_compares_with_an_empty_reference() {
    use saiife_shield::calc::CellValue;
    use saiife_shield::template::Hidden;
    use saiife_shield_bench::run::compare_hidden;
    let reference = vec![
        vec![CellValue::Null],
        vec![CellValue::Text(String::new())],
        vec![CellValue::Text("  ".into())],
        vec![CellValue::Text("a@b.dk".into())],
    ];
    let none: Vec<(usize, usize, Option<Hidden>)> = (0..3).map(|r| (r, 0, None)).collect();
    assert!(compare_hidden(&reference, &none).is_ok());
    // The marker for a cell that holds a value: wrong.
    assert!(compare_hidden(&reference, &[(3, 0, None)]).is_err());
    // A marker past the reference: wrong.
    assert!(compare_hidden(&reference, &[(9, 0, None)]).is_err());
    // A value where the reference is NULL: wrong, as before.
    let h = Hidden {
        label: "A".into(),
        column: "customers.email".into(),
        value: zeroize::Zeroizing::new("a@b.dk".into()),
    };
    assert!(compare_hidden(&reference, &[(0, 0, Some(h.clone()))]).is_err());
    assert!(compare_hidden(&reference, &[(3, 0, Some(h))]).is_ok());
}

/// Plan 49 Task 4 (`questions/literals.rs`): every unit, period and ordinal
/// case is answered correctly or, when it must be refused, refused by a
/// real rule; the year-less periods go through the `PeriodYear` prompt.
#[cfg(target_os = "linux")]
#[test]
fn t4_literal_cases_are_correct_or_refused() {
    let r = run300();
    let by_text = |t: &str| {
        r.outcomes
            .iter()
            .find(|o| o.text.ends_with(t))
            .unwrap_or_else(|| panic!("no question ending {t:?}"))
    };
    let answer = [
        "sold in total?",
        "har vi solgt i alt?",
        "We sell nothing by the m³, so how many invoices did we issue in 2024?",
        "were for ½ kg?",
        "var på 1½ kg?",
        "were for less than ¾ L?",
        "What was revenue in Q3?",
        "How many invoices were issued in H2?",
        "Hvad var omsætningen i 3. kvartal?",
        "How many invoices were issued last quarter?",
        "Hvad var omsætningen sidste kvartal?",
        "How many invoices have been issued this quarter?",
        "Hvor mange fakturaer blev udstedt i andet halvår 2025?",
    ];
    for t in answer {
        let o = by_text(t);
        assert_eq!(o.res, Res::Correct, "{} {t}: {:?}", o.id, o.reason);
    }
    for t in [
        "How many invoices were issued in Q5?",
        "Hvor mange fakturaer blev udstedt i Q2?",
        "Hvor mange fakturaer har en anden status end betalt?",
    ] {
        let o = by_text(t);
        assert_eq!(o.res, Res::CorrectRefusal, "{} {t}: {:?}", o.id, o.reason);
    }
    for t in [
        "What was revenue in Q3?",
        "How many invoices were issued in H2?",
        "Hvad var omsætningen i 3. kvartal?",
        "Hvor mange fakturaer blev udstedt i Q2?",
    ] {
        assert_eq!(by_text(t).prompts, vec!["period_year"], "{t}");
    }
    let declined = by_text("Hvor mange fakturaer blev udstedt i Q2?");
    assert!(
        declined
            .reason
            .as_deref()
            .is_some_and(|w| w.contains(saiife_shield::question::NO_YEAR)),
        "{:?}",
        declined.reason
    );
    // `anden` is a number now (T4): bound as an Integer the method cannot
    // use, so the validator refuses it.
    let anden = by_text("en anden status end betalt?");
    assert!(anden.sent.contains("=integer"), "{}", anden.sent);
    // Relative periods use the bench's fixed today, never the clock.
    assert_eq!(saiife_shield_bench::questions::TODAY, "2026-11-15");
}

/// Plan 49 Task 5 (R49-5) and owner ruling O-2: the number-locale and
/// reading-prompt cases are answered correctly (after the prompt the case
/// means, or with no prompt under a dataset locale); the must-refuse cases
/// are refused by a real rule.
#[cfg(target_os = "linux")]
#[test]
fn t5_number_cases_are_correct_or_refused() {
    let r = run300();
    let by_text = |t: &str| {
        r.outcomes
            .iter()
            .find(|o| o.text == t)
            .unwrap_or_else(|| panic!("no question {t:?}"))
    };
    for (t, prompts) in [
        ("How many invoices are over 5,000?", vec!["number_reading"]),
        ("How many invoices are over 2.500?", vec!["number_reading"]),
        (
            "Hvor mange fakturaer er over 7.500 kr.?",
            vec!["number_reading"],
        ),
        (
            "Hvor mange fakturaer er over 2,500 kr.?",
            vec!["number_reading"],
        ),
        (
            "Hvor mange fakturaer er over 12.000 kroner?",
            vec!["number_reading"],
        ),
        (
            "How many invoices are between 1.500 and 10.000?",
            vec!["number_reading"],
        ),
        ("How many invoices are over 3.000?", vec![]),
        ("Hvor mange fakturaer er over 4,000 kr.?", vec![]),
        (
            "Hvor mange fakturaer er på mellem 1 og 2 millioner?",
            vec!["scale_reading"],
        ),
        ("How many invoices are over 10,000?", vec!["number_reading"]),
        (
            "Hvor mange fakturaer er over 10.000?",
            vec!["number_reading"],
        ),
        (
            "Hvor mange fakturaer er på over 1.500 kr.?",
            vec!["number_reading"],
        ),
        ("How many invoices are over 1.500?", vec!["number_reading"]),
        ("Show the first 3 cities by amount.", vec![]),
        ("Vis de 4 første byer efter total.", vec![]),
    ] {
        let o = by_text(t);
        assert_eq!(o.res, Res::Correct, "{} {t}: {:?}", o.id, o.reason);
        assert_eq!(o.prompts, prompts, "{t}");
    }
    for (t, why) in [
        ("How many invoices are over 10,0,0?", "bad digit grouping"),
        (
            "How many customers have between 10 and 20 percent of invoices overdue?",
            saiife_shield::question::ONE_SCALE_TWO_NUMBERS,
        ),
        // Owner decision 1: one reading left is not bound silently.
        (
            "How many invoices are from 500 to 2 million kr.?",
            saiife_shield::question::SCALE_ONE_READING,
        ),
        (
            "How many invoices are between 2 and 1 million?",
            saiife_shield::question::SCALE_ONE_READING,
        ),
        (
            "Hvor mange fakturaer er på mellem 2 og 1 million kr.?",
            saiife_shield::question::SCALE_ONE_READING,
        ),
        (
            "Show the first 10 customers.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        (
            "Vis de 10 første kunder.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        (
            "Show the last 5 cities.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        (
            "Vis de 5 sidste byer.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        // Owner decision 4: no column name, alias or period word.
        (
            "Show the first 3 cities by Anna.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        (
            "Show the first 3 cities by revenue.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        (
            "Vis de 4 første byer efter omsætning.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        (
            "Vis de 5 sidste byer efter Anna.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
        // Plan 49 T9a: a month name after `efter` is a period value
        // ("after January"), not an order: ambiguous, refused.
        (
            "Vis de 3 første byer efter januar.",
            saiife_shield::question::ROW_ORDER_MISSING,
        ),
    ] {
        let o = by_text(t);
        assert_eq!(o.res, Res::CorrectRefusal, "{} {t}: {:?}", o.id, o.reason);
        assert!(
            o.reason.as_deref().is_some_and(|w| w.contains(why)),
            "{t}: {:?}",
            o.reason
        );
    }
}

/// Plan 50 Task 7 (`questions/subquery.rs`, the `no_invoices` methods):
/// every answerable anti-join, `EXISTS` and scalar-comparison case is
/// correct; every must-refuse case is refused by the real pipeline for its
/// own reason (never the fake planner's grammar); the two name lists are
/// answered with hidden names (plan 49 T8).
#[cfg(target_os = "linux")]
#[test]
fn t7_subquery_cases_are_correct_or_refused() {
    let r = run300();
    // At 300 customers `customers.segment` has no public values (the k
    // floor), so a segment literal (`'vip'`, `'offentlig'`) is `literal_not_allowed`
    // there; the SMALL gate run answers them. Anything else is a failure.
    let floor = |o: &Outcome| {
        o.res == Res::Refused
            && o.reason.as_deref() == Some("validate: literal_not_allowed")
            && (o.text.contains("vip") || o.text.contains("offentlig"))
    };
    let mut answered = 0;
    let mut bad = Vec::new();
    for o in r
        .outcomes
        .iter()
        .filter(|o| matches!(o.category, "antijoin" | "semijoin" | "scalar_cmp"))
        .filter(|o| o.expect == Expect::Answer)
    {
        answered += 1;
        if o.res != Res::Correct && !floor(o) {
            bad.push(format!("{} {}: {:?} {:?}", o.id, o.text, o.res, o.reason));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(answered, 22);
    let by_text = |t: &str| {
        r.outcomes
            .iter()
            .find(|o| o.text == t)
            .unwrap_or_else(|| panic!("no question {t:?}"))
    };
    for (t, why) in [
        (
            "How many invoices are above the average invoice of 2099?",
            "calculate: empty_result",
        ),
        (
            "What is the invoice total for every city, including cities with no invoices?",
            "validate: construct_not_allowed",
        ),
        (
            "Hvor mange kunder er ikke blandt dem, der har fået fakturaer?",
            "validate: construct_not_allowed",
        ),
        (
            "Hvor mange fakturaer er over deres kundes gennemsnitlige faktura?",
            "validate: construct_not_allowed",
        ),
        (
            "How many customers have no open invoices, counting only open ones?",
            "validate: construct_not_allowed",
        ),
    ] {
        let o = by_text(t);
        assert_eq!(o.res, Res::CorrectRefusal, "{} {t}: {:?}", o.id, o.reason);
        let got = o.reason.as_deref().unwrap_or("");
        assert!(got.starts_with(why), "{t}: {got}");
    }
    for id in [
        "no_invoices-01",
        "no_invoices-02",
        "no_invoices-05",
        "no_invoices-06",
    ] {
        let o = outcome(id);
        assert!(o.res == Res::Correct || floor(o), "{id}: {:?}", o.reason);
    }
    for id in ["no_invoices-03", "no_invoices-04"] {
        let o = outcome(id);
        assert_eq!(o.res, Res::CorrectHidden, "{id}: {:?}", o.reason);
    }
}
