//! Plan 49 Task 1: the build's peak RSS per phase (Linux only). Its own test
//! binary, so no parallel test resets the process's peak.
#![cfg(target_os = "linux")]

use saiife_shield_bench::rss::{peak_mib, reset_peak};

fn scratch() -> tempfile::TempDir {
    match std::env::var_os("SAIIFE_TEST_TMP") {
        Some(d) => tempfile::tempdir_in(d).unwrap(),
        None => tempfile::tempdir().unwrap(),
    }
}

#[test]
fn rss_is_measured() {
    reset_peak().unwrap();
    // 64 MiB, every page touched.
    let v = vec![1u8; 64 << 20];
    assert_eq!(v.iter().map(|b| u64::from(*b)).sum::<u64>(), 64 << 20);
    let peak = peak_mib().unwrap();
    assert!(peak >= 64, "peak {peak} MiB");
    drop(v);

    let d = scratch();
    let src = d.path().join("company.sqlite");
    saiife_shield_bench::gen::generate(
        &src,
        saiife_shield_bench::gen::Size::parse("300").unwrap(),
        7,
    )
    .unwrap();
    let built = saiife_shield_bench::shield::build(&src, &d.path().join("bench")).unwrap();
    assert!(built.phases.len() >= 3, "{:?}", built.phases);
    for p in &built.phases {
        assert!(p.peak_rss_mib.is_some_and(|m| m > 0), "{p:?}");
    }
    let table = saiife_shield_bench::report::build_table(&built.phases);
    assert!(table.contains("peak RSS MiB"), "{table}");
    for p in &built.phases {
        assert!(
            table.contains(&format!("| {} |", p.name)),
            "{} missing in {table}",
            p.name
        );
    }
}
