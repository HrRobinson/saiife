//! The bench end to end on a tiny dataset, in a temp dir (never the source
//! tree): about 200-300 questions, every outcome classified, no WRONG answer and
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
        (180..=300).contains(&r.outcomes.len()),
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
