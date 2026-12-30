//! `saiife doctor` against a fake locked-mode tree (`--root`): never root,
//! never the real /etc, /opt, /var or /run.

// Locked-mode checks of a fake Unix tree; `doctor` is refused on Windows (19a).
#![cfg(unix)]

mod common;

use assert_cmd::Command;
#[cfg(target_os = "linux")]
use serde_json::Value;
use std::path::Path;

fn doctor(root: &Path, args: &[&str]) -> std::process::Output {
    Command::cargo_bin("saiife")
        .unwrap()
        .arg("doctor")
        .args(args)
        .arg("--root")
        .arg(root)
        .env("HOME", root.join("home"))
        .env("XDG_RUNTIME_DIR", root.join("no-runtime"))
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap()
}

#[cfg(target_os = "linux")]
fn check<'v>(report: &'v Value, id: &str) -> &'v Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id} in {report:#}"))
}

/// `fake_install` makes the Linux tree, and `--root` takes the build
/// host's layout: on macOS the paths differ, so Linux only. The macOS
/// doctor runs against a macOS tree in saiife-system (`macos_tests`) and on
/// a real Mac in the locked-macos job.
#[cfg(target_os = "linux")]
#[test]
fn doctor_json_exit_matches_report() {
    let tmp = tempfile::tempdir().unwrap();
    saiife_system::testing::fake_install(tmp.path());

    let out = doctor(tmp.path(), &["--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["saiife_doctor"], 1);
    // No daemon runs under the fake tree.
    assert_eq!(report["exit"], 2, "{report:#}");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(check(&report, "keys")["status"], "pass");
    assert_eq!(check(&report, "daemon.unit")["status"], "fail");

    let out = doctor(tmp.path(), &[]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("PASS  keys  audit signing key\n"), "{text}");
    // The fake tree has no polkit: one re-authentication warning.
    // On macOS system.supported fails too (locked mode needs Linux).
    let fails = if cfg!(target_os = "linux") { 2 } else { 3 };
    assert!(
        text.contains(&format!("doctor: {fails} failures, 1 warnings\n")),
        "{text}"
    );
}

#[test]
fn doctor_not_installed_exits_0() {
    let tmp = tempfile::tempdir().unwrap();
    let out = doctor(tmp.path(), &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains(
        "INFO  install.record  install record: locked mode is not installed: developer mode checks only"
    ));
}

/// An unknown key in the project's config is a warning (exit 1).
#[test]
fn doctor_names_an_unknown_project_key() {
    let env = common::Env::new(&["claude"]);
    let tree = tempfile::tempdir().unwrap();
    let root = tree.path().to_str().unwrap();
    env.write(".saiife/config.toml", "version = 2\npakcs = []\n");
    let out = env.saiife(&["doctor", "--root", root]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("WARN  project.config"), "{text}");
    assert!(
        text.contains("does not know the key \"pakcs\"")
            && text.contains("did you mean \"packs\"?"),
        "{text}"
    );
    assert_eq!(out.status.code(), Some(1), "{text}");
    env.write(".saiife/config.toml", "version = 2\npacks = []\n");
    let out = env.saiife(&["doctor", "--root", root]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("project.config"), "{text}");
}

/// The layout's `config.toml` on this OS.
fn write_system_config(root: &Path, text: &str) {
    let p = saiife_system::Layout::under(root).at(saiife_system::layout::CONFIG);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// Developer mode reads `[guard] fail` too, so `doctor` and `status` name a
/// value that is neither `"open"` nor `"closed"`.
#[test]
fn unknown_fail_value_is_named_by_doctor_and_status() {
    let tmp = tempfile::tempdir().unwrap();
    write_system_config(tmp.path(), "version = 2\n[guard]\nfail = \"Closed\"\n");
    let out = doctor(tmp.path(), &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["exit"], 1, "{v:#}");
    let c = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "config.guard-fail")
        .unwrap_or_else(|| panic!("{v:#}"));
    assert_eq!(c["status"], "warn");
    let status = || {
        let out = common::Env::new(&["claude"]).saiife(&[
            "status",
            "--root",
            tmp.path().to_str().unwrap(),
        ]);
        common::stdout(&out)
    };
    // `doctor` quotes the value; `status`, which an agent may run, does not.
    let detail = c["detail"].as_str().unwrap().to_string();
    let shown = status();
    assert!(detail.contains("[guard] fail = \"Closed\""), "{detail}");
    assert!(
        shown.contains("[guard] fail is not a known value"),
        "{shown}"
    );
    assert!(!shown.contains("Closed"), "{shown}");
    for text in [detail, shown] {
        assert!(
            text.contains("\"open\"") && text.contains("\"closed\""),
            "{text}"
        );
    }

    // A project with nothing else wrong does not pass with it either.
    let env = common::Env::new(&["claude"]);
    assert_eq!(common::code(&env.saiife(&["init"])), 0);
    let guarded = || env.saiife(&["status", "--root", tmp.path().to_str().unwrap()]);
    let out = guarded();
    assert_eq!(common::code(&out), 1, "{}", common::stdout(&out));
    assert!(!common::stdout(&out).contains("All checks passed"));

    // The exact values say nothing.
    for value in ["open", "closed"] {
        write_system_config(
            tmp.path(),
            &format!("version = 2\n[guard]\nfail = \"{value}\"\n"),
        );
        assert_eq!(doctor(tmp.path(), &[]).status.code(), Some(0), "{value}");
        assert!(!status().contains("[guard] fail"), "{value}");
        assert_eq!(common::code(&guarded()), 0, "{value}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_sees_running_daemon() {
    use common::daemon::{Opts, TestDaemon};
    let d = TestDaemon::start(Opts::default());
    let tmp = tempfile::tempdir().unwrap();
    saiife_system::testing::fake_install(tmp.path());
    std::fs::write(
        tmp.path().join("etc/saiife/config.toml"),
        d.config_text(&Opts::default()),
    )
    .unwrap();

    let out = doctor(tmp.path(), &["--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let health = check(&report, "daemon.health");
    assert_eq!(health["status"], "pass", "{report:#}");
    let detail = health["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("chain ")
            && detail.contains(", head seq ")
            && detail.contains(", last checkpoint seq "),
        "{detail}"
    );
}

#[test]
fn doctor_user_other_than_self_needs_root() {
    if rustix::process::geteuid().is_root() {
        return; // The real-root job covers root.
    }
    let tmp = tempfile::tempdir().unwrap();
    let out = doctor(tmp.path(), &["--user", "not-me-saiife-test"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "saiife: --user not-me-saiife-test needs root\n"
    );
    assert!(out.stdout.is_empty());
}

/// `fake_install` makes the Linux tree, and `--root` takes the build
/// host's layout: on macOS the paths differ, so Linux only. The macOS
/// doctor runs against a macOS tree in saiife-system (`macos_tests`) and on
/// a real Mac in the locked-macos job.
#[cfg(target_os = "linux")]
#[test]
fn doctor_output_escapes_hostile_names() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    saiife_system::testing::fake_install(tmp.path());
    let p = tmp.path().join("etc/saiife/policy.d/\x1b[31mevil\n.toml");
    std::fs::write(&p, "").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();

    let out = doctor(tmp.path(), &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out.stdout.contains(&0x1b), "raw ESC in text output");
    let text = String::from_utf8(out.stdout).unwrap();
    let line = text.lines().find(|l| l.contains("paths.owner")).unwrap();
    assert!(line.contains("\\x1b[31mevil⏎.toml"), "{line}");

    let out = doctor(tmp.path(), &["--json"]);
    assert!(!out.stdout.contains(&0x1b), "raw ESC in JSON output");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let detail = check(&report, "paths.owner")["detail"].as_str().unwrap();
    assert!(detail.contains("\x1b[31mevil\n.toml"), "{detail}");
}

#[test]
fn doctor_user_name_is_escaped() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let out = doctor(tmp.path(), &["--user", "x\x1b[2Jy"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "saiife: --user x\\x1b[2Jy needs root\n"
    );
}

/// The secret is never printed. The per-user host checks (the `.secrets`
/// finding) run on Linux only. Linux only for the reason above.
#[cfg(target_os = "linux")]
#[test]
fn doctor_as_user_checks_self() {
    let tmp = tempfile::tempdir().unwrap();
    saiife_system::testing::fake_install(tmp.path());
    let home = tempfile::tempdir().unwrap();
    let netrc = home.path().join(".netrc");
    std::fs::write(
        &netrc,
        "machine example.com login me password hunter2-s3cr3t\n",
    )
    .unwrap();

    let out = Command::cargo_bin("saiife")
        .unwrap()
        .args(["doctor", "--json", "--root"])
        .arg(tmp.path())
        .env("HOME", home.path())
        .env("XDG_RUNTIME_DIR", home.path().join("no-runtime"))
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("hunter2-s3cr3t"), "{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let found: Vec<&Value> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["id"].as_str().is_some_and(|id| id.ends_with(".secrets"))
                && c["status"] == "warn"
                && c["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains(&netrc.display().to_string()))
        })
        .collect();
    assert_eq!(
        found.len(),
        usize::from(cfg!(target_os = "linux")),
        "{report:#}"
    );

    let out = Command::cargo_bin("saiife")
        .unwrap()
        .args(["doctor", "--root"])
        .arg(tmp.path())
        .env("HOME", home.path())
        .env("XDG_RUNTIME_DIR", home.path().join("no-runtime"))
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("hunter2-s3cr3t"), "{text}");
    assert_eq!(
        text.contains(&format!("{}: holds a password", netrc.display())),
        cfg!(target_os = "linux"),
        "{text}"
    );
}

#[test]
fn doctor_text_ends_with_one_next_line() {
    let tmp = tempfile::tempdir().unwrap();
    let out = doctor(tmp.path(), &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    let last = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap();
    assert!(last.starts_with("Next: "), "{text}");
    assert_eq!(
        text.lines().filter(|l| l.starts_with("Next: ")).count(),
        1,
        "{text}"
    );
}

#[test]
fn doctor_json_has_next_step() {
    let tmp = tempfile::tempdir().unwrap();
    let out = doctor(tmp.path(), &["--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!v["next_step"].as_str().unwrap_or("").is_empty(), "{v:#}");
}

/// Locked-only checks are skipped, not failed, with no `installed.toml`.
#[test]
fn developer_mode_doctor_not_failed_by_locked_only_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let out = doctor(tmp.path(), &[]);
    assert_ne!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// A system config that cannot be used is named by `doctor` and `status`
/// with the reason and the repair, also in a project with nothing else
/// wrong. Both work while it is broken, and pass again once it is repaired.
#[test]
fn damaged_system_config_is_named_by_doctor_and_status() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_str().unwrap();
    let config = saiife_system::Layout::under(tmp.path()).at(saiife_system::layout::CONFIG);
    let env = common::Env::new(&["claude"]);
    assert_eq!(common::code(&env.saiife(&["init"])), 0);
    let status = || env.saiife(&["status", "--root", root]);
    let elsewhere = tmp.path().join("elsewhere.toml");
    std::fs::write(&elsewhere, "version = 2\n").unwrap();

    for (what, reason) in [
        ("broken", "line 2"),
        ("symlink", "symlinks are not followed"),
        ("directory", "not a regular file"),
    ] {
        match what {
            "broken" => write_system_config(tmp.path(), "version = 2\n[guard\n"),
            "symlink" => std::os::unix::fs::symlink(&elsewhere, &config).unwrap(),
            _ => std::fs::create_dir(&config).unwrap(),
        }
        let out = doctor(tmp.path(), &["--json"]);
        assert_eq!(out.status.code(), Some(1), "{what}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let c = v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "config.valid")
            .unwrap_or_else(|| panic!("{v:#}"));
        assert_eq!(c["status"], "warn", "{what}");
        let out = status();
        assert_eq!(common::code(&out), 1, "{what}: {}", common::stdout(&out));
        for text in [
            c["detail"].as_str().unwrap().to_string(),
            common::stdout(&out),
        ] {
            for part in ["etc/saiife/config.toml", reason, "counts as", "remove it"] {
                assert!(text.contains(part), "{what}: {part}: {text}");
            }
        }
        if what == "directory" {
            std::fs::remove_dir(&config).unwrap();
        } else {
            std::fs::remove_file(&config).unwrap();
        }
        // Missing again: the default, and nothing to say.
        assert_eq!(doctor(tmp.path(), &[]).status.code(), Some(0), "{what}");
        let out = status();
        assert_eq!(common::code(&out), 0, "{what}: {}", common::stdout(&out));
        assert!(!common::stdout(&out).contains("config.toml: "), "{what}");
    }
}
