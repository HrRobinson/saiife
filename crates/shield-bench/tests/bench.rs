//! The bench end to end on a tiny dataset, in a temp dir (never the source
//! tree): about 200-340 questions, every outcome classified, no WRONG answer and
//! no LEAK. Linux only (the bench refuses elsewhere); it needs the `saiife`
//! binary (the calculator) next to the test's target dir, or
//! `SAIIFE_CALC_BIN`.
#![cfg(target_os = "linux")]

use saiife_shield_bench::questions::Expect;
use saiife_shield_bench::run::Res;

#[test]
fn tiny_run_has_no_wrong_answers() {
    let d = match std::env::var_os("SAIIFE_TEST_TMP") {
        Some(t) => tempfile::tempdir_in(t).unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let work = d.path().join("w");
    std::fs::create_dir(&work).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let opts = saiife_shield_bench::BenchOpts {
        size: "800".into(),
        seed: 11,
        careful_planner: true,
        calc_bin: saiife_shield_bench::default_calc_bin().unwrap(),
        ner: saiife_shield_bench::ner::NerSource::Oracle,
    };
    let r = saiife_shield_bench::bench(&work, &opts).unwrap();
    assert!(
        (180..=340).contains(&r.outcomes.len()),
        "{} questions",
        r.outcomes.len()
    );
    let wrong: Vec<_> = r
        .outcomes
        .iter()
        .filter(|o| matches!(o.res, Res::Wrong | Res::Leak))
        .map(|o| format!("{} {:?}", o.id, o.reason))
        .collect();
    assert!(wrong.is_empty(), "WRONG or LEAK answers: {wrong:?}");
    // Both outcomes occur, and every must-refuse question was refused (or,
    // plan 49 T8 owner decision D11, withheld behind hidden-value labels).
    assert!(r.outcomes.iter().any(|o| o.res == Res::Correct));
    assert!(r
        .outcomes
        .iter()
        .filter(|o| o.expect == Expect::Refuse)
        .all(|o| o.res.is_refusal()));
    let md = saiife_shield_bench::report::markdown(&r.meta, &r.outcomes);
    assert!(md.contains("### Per category"));
}

/// Plan 51 T7: the owed cases are real balance methods, never a grammar
/// marker the fake planner refuses.
#[test]
fn owed_method_is_real() {
    use saiife_shield_bench::questions::{build, Cust, Prod, Subjects};
    let cust = |id: i64, first: &str, last: &str| Cust {
        id,
        first: first.into(),
        last: last.into(),
        city: "Århus".into(),
    };
    let s = Subjects {
        unique: (1..=40).map(|i| cust(i, "Søren", "Bækgaard")).collect(),
        namesakes: (41..=44).map(|i| cust(i, "Anna", "Berg")).collect(),
        no_invoices: vec![cust(50, "Åse", "Ørum")],
        only_paid: vec![cust(51, "Mette", "Lund"), cust(52, "Jens", "Holm")],
        part_paid: vec![cust(54, "Ditte", "Krogh")],
        nick: vec![(cust(53, "Kristian", "Dahl"), "Kris")],
        cities: vec!["Århus".into(), "Odense".into()],
        products: vec![Prod {
            id: 1,
            name: "Æble".into(),
        }],
    };
    let qs = build(&s);
    let marked: Vec<_> = qs
        .iter()
        .filter(|q| matches!(q.category, "single_total" | "typos" | "nicknames"))
        .filter(|q| q.method.starts_with("!grammar:"))
        .map(|q| q.id.clone())
        .collect();
    assert!(
        marked.is_empty(),
        "owed cases with a grammar marker: {marked:?}"
    );
    assert!(qs.iter().any(|q| q.category == "balance"));
}
