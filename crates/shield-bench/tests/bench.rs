//! The bench end to end on a tiny dataset, in a temp dir (never the source
//! tree): about 200 questions, every outcome classified, no WRONG answer.

use saiife_shield_bench::questions::Expect;
use saiife_shield_bench::run::Res;

#[test]
fn tiny_run_has_no_wrong_answers() {
    let d = tempfile::tempdir().unwrap();
    let work = d.path().join("w");
    std::fs::create_dir(&work).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let r = saiife_shield_bench::bench(&work, "800", 11, true, true).unwrap();
    assert!(
        (180..=230).contains(&r.outcomes.len()),
        "{} questions",
        r.outcomes.len()
    );
    let wrong: Vec<_> = r
        .outcomes
        .iter()
        .filter(|o| o.res == Res::Wrong)
        .map(|o| format!("{} {:?}", o.id, o.reason))
        .collect();
    assert!(wrong.is_empty(), "WRONG answers: {wrong:?}");
    // Both outcomes occur, and every must-refuse question was refused.
    assert!(r.outcomes.iter().any(|o| o.res == Res::Correct));
    assert!(r
        .outcomes
        .iter()
        .filter(|o| o.expect == Expect::Refuse)
        .all(|o| o.res == Res::CorrectRefusal));
    let md = saiife_shield_bench::report::markdown(&r.meta, &r.outcomes);
    assert!(md.contains("### Per category"));
}
