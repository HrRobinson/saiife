//! CLI acceptance tests — spawn the built binary and assert the contract.

use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn test_deny_exits_1_with_reason() {
    Command::cargo_bin("saiife")
        .unwrap()
        .args(["test", "git reset --hard"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("BLOCKED"))
        .stderr(predicate::str::contains("uncommitted"));
}

#[test]
fn test_allow_exits_0() {
    Command::cargo_bin("saiife")
        .unwrap()
        .args(["test", "git status"])
        .assert()
        .success();
}

#[test]
fn explain_prints_pack_rule_reason() {
    Command::cargo_bin("saiife")
        .unwrap()
        .args(["explain", "git reset --hard"])
        .assert()
        .success()
        .stdout(predicate::str::contains("DENY"))
        .stdout(predicate::str::contains("core.git"))
        .stdout(predicate::str::contains("uncommitted"));
}

#[test]
fn explain_allow_shows_carveout() {
    Command::cargo_bin("saiife")
        .unwrap()
        .args(["explain", "git push --force-with-lease"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ALLOW"))
        .stdout(predicate::str::contains("core.git"));
}

#[test]
fn check_denies_via_hook_json() {
    let audit = tempfile::tempdir().unwrap();
    Command::cargo_bin("saiife")
        .unwrap()
        .arg("check")
        .env("SAIIFE_AUDIT_DIR", audit.path())
        .env("HOME", audit.path().join("home"))
        .env("USERPROFILE", audit.path().join("home"))
        .env("SAIIFE_DATA_DIR", audit.path().join("data"))
        .current_dir(audit.path())
        .write_stdin(
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git reset --hard"}}"#,
        )
        .assert()
        .success()
        .stdout(predicate::str::contains("deny"));
}

#[test]
fn check_fails_open_on_garbage() {
    // Malformed JSON must NOT block — fail open (allow).
    let audit = tempfile::tempdir().unwrap();
    Command::cargo_bin("saiife")
        .unwrap()
        .arg("check")
        .env("SAIIFE_AUDIT_DIR", audit.path())
        .env("HOME", audit.path().join("home"))
        .env("USERPROFILE", audit.path().join("home"))
        .env("SAIIFE_DATA_DIR", audit.path().join("data"))
        .current_dir(audit.path())
        .write_stdin("{not json at all")
        .assert()
        .success()
        // Allow is silence: an explicit "allow" would skip the agent's own
        // permission prompts (Claude) or count as a failed hook (Codex).
        .stdout(predicate::str::is_empty());
}

#[test]
fn bare_saiife_says_new_here() {
    // No subcommand: clap prints the help (stderr, exit 2); the text starts
    // with the `before_help` line.
    let out = Command::cargo_bin("saiife").unwrap().output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("New here? Run: saiife setup"), "{text}");
}
