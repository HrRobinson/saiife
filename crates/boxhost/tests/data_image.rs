//! The data image against the host's real e2fsprogs (skipped when absent).
#![cfg(unix)]

use saiife_boxhost::data_image::{build, Imager};
use saiife_boxhost::tools::Tools;
use std::path::Path;
use std::process::Command;

#[test]
fn real_mke2fs_holds_the_snapshot() {
    let find = |n: &str| {
        ["/usr/bin", "/usr/sbin", "/sbin"]
            .iter()
            .map(|d| Path::new(d).join(n))
            .find(|p| p.exists())
    };
    let (Some(_mke2fs), Some(debugfs)) = (find("mke2fs"), find("debugfs")) else {
        eprintln!("skipped: no mke2fs or debugfs in /usr/bin, /usr/sbin or /sbin");
        return;
    };
    let d = tempfile::tempdir().unwrap();
    let boxd = d.path().join("box");
    std::fs::create_dir(&boxd).unwrap();
    // synthetic, a few blocks, non-trivial bytes
    let body: Vec<u8> = "Ægir Østergård og Åse Sørensen, 4 200,50 kr\n"
        .repeat(5000)
        .into_bytes();
    let live = d.path().join("live.sqlite");
    std::fs::write(&live, &body).unwrap();
    let snap = std::fs::File::open(&live).unwrap();
    let tools = Tools::system(Path::new("/nonexistent-p52-t2"));
    let img = build(&tools, Imager::Mke2fs, &snap, body.len() as u64, &boxd).unwrap();
    assert!(img.bytes >= 64 * 1024 * 1024);
    let out = Command::new(&debugfs)
        .args(["-R", "cat /snapshot.sqlite"])
        .arg(&img.path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, body);
    // no journal, the label, and nothing else at the root
    let feat = Command::new(&debugfs)
        .args(["-R", "stats"])
        .arg(&img.path)
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&feat.stdout);
    assert!(s.contains("shield-data"), "{s}");
    assert!(!s.contains("has_journal"), "{s}");
    let ls = Command::new(&debugfs)
        .args(["-R", "ls -p /"])
        .arg(&img.path)
        .output()
        .unwrap();
    let ls = String::from_utf8_lossy(&ls.stdout);
    assert!(ls.contains("snapshot.sqlite"), "{ls}");
    assert_eq!(std::fs::read_dir(&boxd).unwrap().count(), 1);
}
