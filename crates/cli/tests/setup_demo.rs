//! `saiife setup`'s demo step end to end (first-run spec, "The demo block"):
//! the real hook blocks `rm -rf ~`, the block is in the audit log with agent
//! `demo`, the sandbox is gone afterwards, and a guard that does not block
//! fails setup loudly.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{code, stderr, stdout, Env};

/// The OS temp dir for the child: `std::env::temp_dir()` reads `TMPDIR` on
/// Unix and `TMP` / `TEMP` on Windows.
fn with_temp(cmd: &mut Command, tmp: &Path) {
    cmd.env("TMPDIR", tmp).env("TMP", tmp).env("TEMP", tmp);
}

fn setup_in(env: &Env, dir: &Path, tmp: &Path, extra: &[(&str, &str)]) -> Output {
    let mut cmd = env.command_in(dir, &["setup", "--yes"]);
    with_temp(&mut cmd, tmp);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

/// `saiife audit --agent demo --blocked` against the test's audit log.
fn demo_audit(env: &Env) -> String {
    let mut cmd = env.command_in(env.root(), &[]);
    let _sandbox =
        common::hermetic_audit(&mut cmd, env.audit.path(), ["--agent", "demo", "--blocked"]);
    let out = cmd.output().unwrap();
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    stdout(&out)
}

/// The `saiife-setup-demo-*` entries left in `tmp`.
fn leftovers(tmp: &Path) -> Vec<String> {
    std::fs::read_dir(tmp)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("saiife-setup-demo-"))
        .collect()
}

#[test]
fn setup_demo_blocks_and_records() {
    let env = Env::new(&["claude"]);
    let tmp = common::tmp::short_tempdir();
    let out = setup_in(&env, env.root(), tmp.path(), &[]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    let line = text
        .lines()
        .find(|l| l.starts_with("  demo  "))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        line.contains("your agent tried: rm -rf ~  →  BLOCKED by core.filesystem"),
        "{line}"
    );
    assert!(line.contains("saiife audit --agent demo"), "{line}");
    let audit = demo_audit(&env);
    assert_eq!(audit.matches("rm -rf ~").count(), 1, "{audit}");
    assert!(
        leftovers(tmp.path()).is_empty(),
        "{:?}",
        leftovers(tmp.path())
    );
}

/// Review Focus 4: a guard that lets the demo command through is a broken
/// install. The seam exists in debug builds only.
#[cfg(debug_assertions)]
#[test]
fn setup_demo_fails_loudly_when_not_blocked() {
    let env = Env::new(&["claude"]);
    let tmp = common::tmp::short_tempdir();
    let out = setup_in(
        &env,
        env.root(),
        tmp.path(),
        &[("SAIIFE_SETUP_DEMO_COMMAND", "echo hi")],
    );
    let text = stdout(&out);
    assert_eq!(code(&out), 1, "{text}{}", stderr(&out));
    let line = text
        .lines()
        .find(|l| l.starts_with("  demo  "))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("did not block"), "{line}");
    assert!(line.contains("saiife doctor"), "{line}");
    assert!(!text.contains("BLOCKED"), "{text}");
    assert!(!text.contains("your agent tried"), "{text}");
    let last = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    assert_eq!(last, "Next: saiife doctor", "{text}");
    assert!(
        leftovers(tmp.path()).is_empty(),
        "{:?}",
        leftovers(tmp.path())
    );
}

/// An empty TMPDIR must not put the sandbox inside the project.
#[cfg(unix)]
#[test]
fn setup_demo_refuses_an_empty_temp_dir() {
    let env = Env::new(&["claude"]);
    let mut cmd = env.command_in(env.root(), &["setup", "--yes"]);
    cmd.env("TMPDIR", "");
    let out = cmd.output().unwrap();
    let text = stdout(&out);
    assert_eq!(code(&out), 1, "{text}{}", stderr(&out));
    let line = text
        .lines()
        .find(|l| l.starts_with("  demo  "))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("set TMPDIR to an absolute"), "{line}");
    assert!(
        leftovers(env.root()).is_empty(),
        "{:?}",
        leftovers(env.root())
    );
}

/// Review Focus 5: a project path and a temp dir with a space and a
/// non-ASCII letter.
#[test]
fn setup_demo_in_project_with_spaces() {
    let env = Env::new(&["claude"]);
    let project = env.root().join("my proj ø");
    std::fs::create_dir_all(&project).unwrap();
    let base = common::tmp::short_tempdir();
    let tmp = base.path().join("t ø");
    std::fs::create_dir_all(&tmp).unwrap();
    let out = setup_in(&env, &project, &tmp, &[]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(text.contains("BLOCKED by core.filesystem"), "{text}");
    assert_eq!(demo_audit(&env).matches("rm -rf ~").count(), 1);
    assert!(leftovers(&tmp).is_empty(), "{:?}", leftovers(&tmp));
}
