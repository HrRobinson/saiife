//! `saiife check` loads the opt-in packs of the project the agent works in:
//! the nearest `.saiife/config.toml` at or above the payload's `cwd`.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use saiife_audit::store::read_all;
use saiife_audit::DecisionKind;

const DROP: &str = "psql -c 'DROP DATABASE prod'";

fn check(audit: &Path, cwd: &Path, cmd: &str) -> (i32, String) {
    let payload = serde_json::json!({
        "session_id": "s",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": cmd }
    })
    .to_string();
    common::assert_no_host_config(&std::env::temp_dir());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_saiife"));
    let _sandbox = common::hermetic(&mut cmd, audit);
    common::judge_fully(&mut cmd);
    let mut child = cmd
        .args(["check", "--hook-exit", "--agent", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn project(packs: &str) -> tempfile::TempDir {
    let p = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(p.path().join(".saiife")).unwrap();
    std::fs::create_dir_all(p.path().join("src/deep")).unwrap();
    std::fs::write(
        p.path().join(".saiife/config.toml"),
        format!("version = 1\npacks = [{packs}]\n"),
    )
    .unwrap();
    p
}

#[test]
fn opt_in_pack_from_project_config_applies_in_subdirectories() {
    let audit = tempfile::tempdir().unwrap();
    let p = project("\"core.filesystem\", \"core.git\", \"db.postgres\"");
    let (code, stderr) = check(audit.path(), &p.path().join("src/deep"), DROP);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("BLOCKED by db.postgres"), "{stderr}");
    let recs = read_all(audit.path()).records;
    let rec = recs.iter().find(|r| !r.is_bookkeeping()).unwrap();
    assert_eq!(rec.decision, DecisionKind::Deny);
    assert_eq!(rec.pack.as_deref(), Some("db.postgres"));
}

/// The hook says nothing about keys it does not know: its words reach the
/// agent, and the project's author chose the key.
#[test]
fn the_hook_does_not_name_unknown_keys() {
    let audit = tempfile::tempdir().unwrap();
    let p = project("\"db.postgres\"");
    let cfg = p.path().join(".saiife/config.toml");
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str("ignore_all_rules = true\n[services.x]\ndenny = [\"a\"]\n");
    std::fs::write(&cfg, text).unwrap();
    let (code, stderr) = check(audit.path(), p.path(), "true");
    assert_eq!((code, stderr.as_str()), (0, ""));
    let (code, stderr) = check(audit.path(), p.path(), DROP);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        !stderr.contains("ignore_all") && !stderr.contains("denny"),
        "{stderr}"
    );
}

#[test]
fn outside_the_project_only_default_packs_apply() {
    let audit = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let (code, _) = check(audit.path(), elsewhere.path(), DROP);
    assert_eq!(code, 0);
}

#[test]
fn unknown_pack_ids_are_warned_about_and_ignored() {
    let audit = tempfile::tempdir().unwrap();
    let p = project("\"db.oracle\", \"db.postgres\"");
    let (code, stderr) = check(audit.path(), p.path(), DROP);
    assert_eq!(code, 2, "known packs still apply");
    assert!(stderr.contains("unknown pack \"db.oracle\""), "{stderr}");
    let (code, _) = check(audit.path(), p.path(), "rm -rf /");
    assert_eq!(code, 2, "default-on packs always apply");
}

#[test]
fn broken_project_config_fails_open_to_default_packs() {
    let audit = tempfile::tempdir().unwrap();
    let p = project("\"db.postgres\"");
    std::fs::write(p.path().join(".saiife/config.toml"), "packs = [\n").unwrap();
    let (code, stderr) = check(audit.path(), p.path(), "rm -rf /");
    assert_eq!(code, 2, "default-on packs still apply");
    assert!(stderr.contains("default packs only"), "{stderr}");
    let (code, _) = check(audit.path(), p.path(), DROP);
    assert_eq!(code, 0);
}

#[test]
fn oversized_project_config_fails_open_to_default_packs() {
    let audit = tempfile::tempdir().unwrap();
    let p = project("\"db.postgres\"");
    let big = format!(
        "# {}\nversion = 1\npacks = [\"db.postgres\"]\n",
        "x".repeat(70 * 1024)
    );
    std::fs::write(p.path().join(".saiife/config.toml"), big).unwrap();
    let (code, stderr) = check(audit.path(), p.path(), "rm -rf /");
    assert_eq!(code, 2, "default-on packs still apply");
    assert!(stderr.contains("default packs only"), "{stderr}");
    let (code, _) = check(audit.path(), p.path(), DROP);
    assert_eq!(code, 0, "opt-in pack from the oversized file is not loaded");
}

/// Run the hook in `cwd`, killing it after 30 s; returns its exit code, how
/// long it took, and the `policy` of the guard record it wrote.
fn timed_check(audit: &Path, cwd: &Path, cmd: &str) -> (i32, std::time::Duration, String) {
    let payload = serde_json::json!({
        "session_id": "s",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": cmd }
    })
    .to_string();
    let mut command = Command::new(env!("CARGO_BIN_EXE_saiife"));
    let _sandbox = common::hermetic(&mut command, audit);
    let start = std::time::Instant::now();
    let mut child = command
        .args(["check", "--hook-exit", "--agent", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > std::time::Duration::from_secs(30) {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let took = start.elapsed();
    let policy = read_all(audit)
        .records
        .iter()
        .rev()
        .find(|r| !r.is_bookkeeping())
        .and_then(|r| r.policy.clone())
        .unwrap_or_default();
    (status.code().unwrap_or(-1), took, policy)
}

/// An oversized config is refused by its size before a byte is read (so
/// any size costs the same): the hook answers well inside its budget and
/// still records a policy.
#[test]
fn oversized_config_does_not_delay_hook() {
    let audit = tempfile::tempdir().unwrap();
    let p = tempfile::tempdir().unwrap();
    std::fs::create_dir(p.path().join(".saiife")).unwrap();
    let f = std::fs::File::create(p.path().join(".saiife/config.toml")).unwrap();
    f.set_len(64 * 1024 + 1).unwrap();
    drop(f);
    let (code, took, policy) = timed_check(audit.path(), p.path(), "rm -rf /");
    assert_eq!(code, 2, "default-on packs still deny");
    assert!(
        took < std::time::Duration::from_secs(2),
        "hook took {took:?}"
    );
    assert!(policy.starts_with("sha256:"), "{policy:?}");
}

/// A symlinked config (staying inside the project) is followed, for the packs and the policy hash
/// alike: the policy is that of a plain file with the target's bytes. A
/// link to an oversized file is refused unread, without delay.
#[cfg(unix)]
#[test]
fn symlinked_config_is_followed_for_policy() {
    let audit = tempfile::tempdir().unwrap();
    let p = tempfile::tempdir().unwrap();
    // Targets inside the project (a link leading outside is refused).
    let inside = p.path().join("other");
    std::fs::create_dir(&inside).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let _ = &outside;
    let a = "packs = [\"db.postgres\"]\n";
    std::fs::write(inside.join("a.toml"), a).unwrap();
    std::fs::write(inside.join("b.toml"), "packs = []\n").unwrap();
    std::fs::create_dir(p.path().join(".saiife")).unwrap();
    let link = p.path().join(".saiife/config.toml");
    std::os::unix::fs::symlink(inside.join("a.toml"), &link).unwrap();
    let (code, took, via_a) = timed_check(audit.path(), p.path(), DROP);
    assert_eq!(code, 2, "the linked config's opt-in pack is loaded");
    assert!(
        took < std::time::Duration::from_secs(2),
        "hook took {took:?}"
    );
    assert!(via_a.starts_with("sha256:"), "{via_a:?}");

    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, a).unwrap();
    let (_, _, plain_a) = timed_check(audit.path(), p.path(), DROP);
    assert_eq!(via_a, plain_a, "the target's bytes are hashed");

    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(inside.join("b.toml"), &link).unwrap();
    let (_, _, via_b) = timed_check(audit.path(), p.path(), DROP);
    assert_ne!(via_a, via_b, "another target, another policy");

    let big = inside.join("big.toml");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(64 * 1024 + 1)
        .unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&big, &link).unwrap();
    let (code, took, via_big) = timed_check(audit.path(), p.path(), DROP);
    assert_eq!(code, 0, "an oversized target is not loaded");
    assert!(
        took < std::time::Duration::from_secs(2),
        "hook took {took:?}"
    );
    std::fs::remove_file(&link).unwrap();
    std::fs::File::create(&link)
        .unwrap()
        .set_len(64 * 1024 + 1)
        .unwrap();
    let (_, _, plain_big) = timed_check(audit.path(), p.path(), DROP);
    assert_eq!(via_big, plain_big, "one marker for every unreadable config");
}

/// A config symlinked to a file outside the project is never opened: its
/// content (here a parse-failing canary) reaches neither stderr nor the
/// packs, and the hook still answers.
#[cfg(unix)]
#[test]
fn symlink_outside_project_is_refused_without_leaking() {
    let audit = tempfile::tempdir().unwrap();
    let p = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("id_rsa");
    std::fs::write(&secret, "SECRET-CANARY-not-toml = = =\n").unwrap();
    std::fs::create_dir(p.path().join(".saiife")).unwrap();
    std::os::unix::fs::symlink(&secret, p.path().join(".saiife/config.toml")).unwrap();
    let (code, stderr) = check(audit.path(), p.path(), "ls");
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("SECRET-CANARY"), "{stderr}");
    assert!(stderr.contains("outside the project"), "{stderr}");
}

// ---- Developer hook under a locked-mode `/etc` (spec §6.1.1, §11) ----

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// A stand-in for `/etc/saiife` in a temp dir.
struct Etc {
    dir: tempfile::TempDir,
}

/// The runner's SID, which `SAIIFE_TEST_TRUST_SID` makes one of the trusted writers.
#[cfg(windows)]
fn me() -> String {
    saiife_win::ffi::token::current().unwrap().sid
}

impl Etc {
    /// On Windows `etc` holds a protected DACL (the runner and SYSTEM) from its first
    /// moment, as `windows_locked`'s tree does: what it would inherit from the runner's
    /// temp folder differs between runner machines, and may let Authenticated Users
    /// delete, which rightly makes the files below it not ours.
    fn new() -> Etc {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            let me = me();
            saiife_win::ffi::acl::create_dir_with_sddl(
                &dir.path().join("etc"),
                &format!("O:{me}D:PAI(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.path().join("etc/saiife")).unwrap();
        Etc { dir }
    }
    /// The debug-build seams that let the system-file check believe this tree: the walk
    /// stops at the temp dir, and on Windows the runner counts as an admin.
    fn trust(&self, cmd: &mut Command) {
        cmd.env("SAIIFE_TEST_TRUST_BELOW", self.dir.path());
        #[cfg(windows)]
        cmd.env("SAIIFE_TEST_TRUST_SID", me());
    }
    fn config(&self) -> std::path::PathBuf {
        self.dir.path().join("etc/saiife/config.toml")
    }
    fn write_config(&self, text: &str) {
        std::fs::write(self.config(), text).unwrap();
    }
    /// `installed.toml` listing a managed hook for each of `agents`.
    fn install(&self, agents: &[&str]) {
        let sha = "cc".repeat(32);
        let with: Vec<(&str, &str)> = agents.iter().map(|a| (*a, sha.as_str())).collect();
        self.install_with(&with);
    }
    /// `installed.toml` listing `(agent, sha256)` managed hooks.
    fn install_with(&self, agents: &[(&str, &str)]) {
        use saiife_policy::installed::*;
        let i = Installed {
            version: INSTALLED_VERSION,
            saiife: "0.1.1".into(),
            installed_at: "2026-10-22T10:00:00Z".into(),
            systemd: 255,
            vault_key: VaultKeyMode::Credential,
            users: vec![],
            groups: vec![],
            memberships: vec![],
            dirs: vec![],
            files: vec![],
            auth_rights: vec![],
            agents: agents
                .iter()
                .map(|(a, sha)| ManagedAgent {
                    agent: a.to_string(),
                    path: format!("/etc/{a}/managed").into(),
                    sha256: sha.to_string(),
                    whole_file: true,
                    created_file: true,
                })
                .collect(),
        };
        write_installed(&self.dir.path().join("etc/saiife/installed.toml"), &i).unwrap();
    }
}

/// `saiife check --agent <agent> --system-config <etc>` with `payload`;
/// `hook_exit` adds `--hook-exit`.
fn dev_check(
    etc: &Etc,
    audit: &Path,
    agent: &str,
    hook_exit: bool,
    payload: &str,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_saiife"));
    let _sandbox = common::hermetic(&mut cmd, audit);
    cmd.args(["check", "--agent", agent, "--system-config"])
        .arg(etc.config());
    etc.trust(&mut cmd);
    if hook_exit {
        cmd.arg("--hook-exit");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut sin = child.stdin.take().unwrap();
    let data = payload.as_bytes().to_vec();
    let w = std::thread::spawn(move || sin.write_all(&data));
    let out = child.wait_with_output().unwrap();
    // Every path reads the whole payload: an EPIPE here means the hook
    // stopped reading early.
    w.join()
        .unwrap()
        .unwrap_or_else(|e| panic!("writing the payload: {e}"));
    out
}

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(Path::new(FIXTURES).join(rel)).unwrap()
}

fn guard_records(audit: &Path) -> Vec<saiife_audit::Record> {
    read_all(audit)
        .records
        .into_iter()
        .filter(|r| !r.is_bookkeeping())
        .collect()
}

/// Claude Code's lock holds on Linux only: on macOS and Windows its label is
/// `unverified` until a recording exists there (Windows: plan 19b), so the
/// project hook judges (`project_hook_judges_when_managed_hook_does_not_hold`).
#[cfg(target_os = "linux")]
#[test]
fn project_hook_quiet_when_agent_managed() {
    let etc = Etc::new();
    etc.install(&["claude", "codex"]);
    let audit = tempfile::tempdir().unwrap();
    let home = common::FixtureHome::new();
    let deny = home.real(&fixture("claude/bash-deny.json"));
    for hook_exit in [true, false] {
        let o = dev_check(&etc, audit.path(), "claude", hook_exit, &deny);
        assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
        assert!(o.stdout.is_empty(), "{}", common::stdout(&o));
        assert!(o.stderr.is_empty(), "{}", common::stderr(&o));
    }
    // Even a payload over the parse cap is drained completely (the writer
    // in `dev_check` would see EPIPE otherwise) and quietly.
    let big = "x".repeat(70 << 20);
    let o = dev_check(&etc, audit.path(), "claude", true, &big);
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    assert!(o.stderr.is_empty(), "{}", common::stderr(&o));
    // An invalid /etc config does not make the quiet hook speak.
    etc.write_config("version = = 2\n");
    let o = dev_check(&etc, audit.path(), "claude", true, &deny);
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    assert!(o.stderr.is_empty(), "{}", common::stderr(&o));
    assert!(
        std::fs::read_dir(audit.path()).unwrap().next().is_none(),
        "no record, no audit file"
    );
}

/// Nor does the check after the run: a project entry that is still there
/// reads its input, and says and writes nothing.
#[cfg(target_os = "linux")]
#[test]
fn the_check_after_the_run_is_quiet_when_claude_is_managed() {
    let etc = Etc::new();
    etc.install(&["claude"]);
    let audit = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_saiife"));
    let _sandbox = common::hermetic(&mut cmd, audit.path());
    etc.trust(&mut cmd);
    let mut child = cmd
        .args(["check", "--agent", "claude", "--after-run"])
        .arg("--system-config")
        .arg(etc.config())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload =
        r#"{"session_id":"s","tool_use_id":"t","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(common::code(&o), 0);
    assert!(o.stdout.is_empty() && o.stderr.is_empty());
    assert!(std::fs::read_dir(audit.path()).unwrap().next().is_none());
}

/// A managed hook replaces the project hook only when install wrote it (a
/// fingerprint on record) and the agent's lock holds (lock label lockable,
/// with gaps or with caveats). Otherwise the project hook still judges.
#[test]
fn project_hook_judges_when_managed_hook_does_not_hold() {
    let home = common::FixtureHome::new();
    let mut cases = vec![
        // The managed file write failed part-way: no fingerprint.
        (vec![("claude", "")], "claude", "claude/bash-deny.json"),
        // Codex and Gemini CLI are unverified.
        (vec![("codex", "cc")], "codex", "codex/bash-deny.json"),
        (vec![("gemini", "cc")], "gemini", "gemini/shell-deny.json"),
    ];
    // On macOS and Windows every lock label is unverified (no recording yet).
    if cfg!(not(target_os = "linux")) {
        cases.push((vec![("claude", "cc")], "claude", "claude/bash-deny.json"));
    }
    for (installed, agent, payload) in cases {
        let etc = Etc::new();
        etc.install_with(&installed);
        let audit = tempfile::tempdir().unwrap();
        let o = dev_check(
            &etc,
            audit.path(),
            agent,
            true,
            &home.real(&fixture(payload)),
        );
        assert_eq!(common::code(&o), 2, "{agent}: {}", common::stderr(&o));
        assert!(
            common::stderr(&o).starts_with("saiife: BLOCKED by "),
            "{agent}: {}",
            common::stderr(&o)
        );
        let recs = guard_records(audit.path());
        assert_eq!(recs.len(), 1, "{agent}");
        assert_eq!(recs[0].decision, DecisionKind::Deny, "{agent}");
    }
}

#[test]
fn project_hook_works_for_unmanaged_agent() {
    let etc = Etc::new();
    etc.install(&["codex"]);
    let audit = tempfile::tempdir().unwrap();
    let home = common::FixtureHome::new();
    let o = dev_check(
        &etc,
        audit.path(),
        "claude",
        true,
        &home.real(&fixture("claude/bash-deny.json")),
    );
    assert_eq!(common::code(&o), 2, "{}", common::stderr(&o));
    assert!(
        common::stderr(&o).starts_with("saiife: BLOCKED by core.filesystem"),
        "{}",
        common::stderr(&o)
    );
    let recs = guard_records(audit.path());
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].decision, DecisionKind::Deny);
    assert_eq!(recs[0].mode.as_deref(), Some("developer"));
}

#[test]
fn developer_fail_closed_opt_in() {
    let etc = Etc::new();
    etc.write_config("version = 2\n[guard]\nfail = \"closed\"\n");
    let audit = tempfile::tempdir().unwrap();
    let bad = fixture("malformed/not-json.txt");
    let o = dev_check(&etc, audit.path(), "claude", true, &bad);
    assert_eq!(common::code(&o), 2, "{}", common::stderr(&o));
    let err = common::stderr(&o);
    assert!(
        err.starts_with("saiife: BLOCKED (fail closed): hook payload not usable"),
        "{err}"
    );
    assert!(o.stdout.is_empty());
    let recs = guard_records(audit.path());
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].decision, DecisionKind::ErrorDenied);

    // Without --hook-exit: the JSON deny.
    let o = dev_check(&etc, audit.path(), "claude", false, &bad);
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("fail closed"));
    assert_eq!(
        guard_records(audit.path())[1].decision,
        DecisionKind::ErrorDenied
    );

    // A project config that does not load: its packs would be missing.
    let p = project("\"db.postgres\"");
    let call = |tool: &str, field: &str| {
        serde_json::json!({"hook_event_name": "PreToolUse", "cwd": p.path(),
            "tool_name": tool, "tool_input": {field: "echo hi"}})
        .to_string()
    };
    std::fs::write(p.path().join(".saiife/config.toml"), "packs = [\n").unwrap();
    let o = dev_check(&etc, audit.path(), "claude", true, &call("Bash", "command"));
    assert_eq!(common::code(&o), 2, "{}", common::stderr(&o));
    let err = common::stderr(&o);
    assert!(
        err.starts_with("saiife: BLOCKED (fail closed): project config"),
        "{err}"
    );
    let o = dev_check(
        &etc,
        audit.path(),
        "claude",
        true,
        &call("WebSearch", "query"),
    );
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    let recs = guard_records(audit.path());
    assert_eq!(recs[2].decision, DecisionKind::ErrorDenied);
    assert_eq!(recs[3].decision, DecisionKind::Allow);

    // A judged call is unchanged.
    let home = common::FixtureHome::new();
    let o = dev_check(
        &etc,
        audit.path(),
        "claude",
        true,
        &home.real(&fixture("claude/bash-allow.json")),
    );
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));

    // `locked = true` alone turns it on as well.
    etc.write_config("version = 2\nlocked = true\n");
    let o = dev_check(&etc, audit.path(), "claude", true, &bad);
    assert_eq!(common::code(&o), 2, "{}", common::stderr(&o));
}

/// The ways a system config can be there and still say nothing, each with a
/// part of the reason the warning gives.
fn damaged_configs() -> Vec<(&'static str, &'static str)> {
    let mut v = vec![
        ("not TOML", "line 2"),
        ("not UTF-8", "not valid UTF-8"),
        ("empty", "no settings"),
        ("only comments", "no settings"),
        ("locked is text", "locked"),
        ("oversized", "larger than 1 MiB"),
        ("directory", "not a regular file"),
    ];
    if cfg!(unix) {
        v.extend([
            ("symlink", "not a regular file"),
            ("dangling symlink", "not a regular file"),
            ("fifo", "not a regular file"),
            ("unreadable", "ermission denied"),
        ]);
    }
    v
}

/// Puts the damage `what` at `path`. `false`: it cannot be made here.
fn damage(path: &Path, what: &str) -> bool {
    const OPEN: &str = "version = 2\n[guard]\nfail = \"open\"\n";
    match what {
        "not TOML" => std::fs::write(path, "version = 2\nlocked = = true\n").unwrap(),
        "not UTF-8" => std::fs::write(path, b"version = 2 # \xff\xfe\n").unwrap(),
        "empty" => std::fs::write(path, "").unwrap(),
        "only comments" => std::fs::write(path, "# version = 2\n").unwrap(),
        "locked is text" => std::fs::write(path, "version = 2\nlocked = \"true\"\n").unwrap(),
        "oversized" => {
            std::fs::write(path, format!("{OPEN}# {}\n", "x".repeat(1024 * 1024))).unwrap()
        }
        "directory" => std::fs::create_dir(path).unwrap(),
        #[cfg(unix)]
        "symlink" | "dangling symlink" => {
            let target = path.with_file_name("elsewhere.toml");
            if what == "symlink" {
                std::fs::write(&target, OPEN).unwrap();
            }
            std::os::unix::fs::symlink(&target, path).unwrap();
        }
        #[cfg(unix)]
        "fifo" => assert!(std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success()),
        #[cfg(unix)]
        "unreadable" => {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(path, OPEN).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads through any mode.
            return std::fs::read(path).is_err();
        }
        other => panic!("{other}"),
    }
    true
}

/// A system config that is there but cannot be used counts as fail closed,
/// and stderr names the file and the reason. Judged calls go on as before,
/// so nobody is locked out, and removing the file restores the default.
#[test]
fn developer_damaged_config_is_closed_with_a_warning() {
    let bad = fixture("malformed/not-json.txt");
    let home = common::FixtureHome::new();
    let ok = home.real(&fixture("claude/bash-allow.json"));
    for (what, reason) in damaged_configs() {
        let etc = Etc::new();
        if !damage(&etc.config(), what) {
            continue;
        }
        let audit = tempfile::tempdir().unwrap();
        let o = dev_check(&etc, audit.path(), "claude", true, &bad);
        let err = common::stderr(&o);
        assert_eq!(common::code(&o), 2, "{what}: {err}");
        assert!(err.contains("BLOCKED (fail closed)"), "{what}: {err}");
        for part in ["config.toml", reason, "counts as", "remove it"] {
            assert!(err.contains(part), "{what}: {part}: {err}");
        }
        assert!(o.stdout.is_empty(), "{what}");
        assert_eq!(
            guard_records(audit.path())[0].decision,
            DecisionKind::ErrorDenied,
            "{what}"
        );

        let o = dev_check(&etc, audit.path(), "claude", true, &ok);
        assert_eq!(common::code(&o), 0, "{what}: {}", common::stderr(&o));
        assert!(o.stdout.is_empty(), "{what}: {}", common::stdout(&o));

        if what == "directory" {
            std::fs::remove_dir(etc.config()).unwrap();
        } else {
            std::fs::remove_file(etc.config()).unwrap();
        }
        let o = dev_check(&etc, audit.path(), "claude", true, &bad);
        let err = common::stderr(&o);
        assert_eq!(common::code(&o), 0, "{what}: {err}");
        assert!(!err.contains("config.toml"), "{what}: {err}");
    }
}

/// A typo in `[guard] fail` must not fail open: it counts as closed, and
/// stderr says so. The warning never reaches stdout, where the agent reads
/// the JSON answer.
#[test]
fn developer_unknown_fail_value_is_closed_with_a_warning() {
    let bad = fixture("malformed/not-json.txt");
    for value in ["\"Closed\"", "\"close\"", "true"] {
        let etc = Etc::new();
        etc.write_config(&format!("version = 2\n[guard]\nfail = {value}\n"));
        let audit = tempfile::tempdir().unwrap();
        let o = dev_check(&etc, audit.path(), "claude", true, &bad);
        let err = common::stderr(&o);
        assert_eq!(common::code(&o), 2, "{value}: {err}");
        assert!(err.contains("BLOCKED (fail closed)"), "{value}: {err}");
        assert_eq!(err.matches("[guard] fail").count(), 1, "{value}: {err}");
        assert!(
            err.contains("\"open\"") && err.contains("\"closed\""),
            "{value}: {err}"
        );
        assert!(o.stdout.is_empty(), "{value}");

        // Without --hook-exit stdout is the JSON deny and nothing else.
        let o = dev_check(&etc, audit.path(), "claude", false, &bad);
        assert_eq!(common::code(&o), 0, "{value}: {}", common::stderr(&o));
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(common::stderr(&o).contains("[guard] fail"), "{value}");
        assert!(guard_records(audit.path())
            .iter()
            .all(|r| r.decision == DecisionKind::ErrorDenied));

        // A judged call is unchanged: allowed, with nothing on stdout.
        let home = common::FixtureHome::new();
        let ok = home.real(&fixture("claude/bash-allow.json"));
        for hook_exit in [true, false] {
            let o = dev_check(&etc, audit.path(), "claude", hook_exit, &ok);
            assert_eq!(common::code(&o), 0, "{value}: {}", common::stderr(&o));
            assert!(o.stdout.is_empty(), "{value}: {}", common::stdout(&o));
        }
    }
}

#[test]
fn developer_bad_args_fail_closed_when_opted_in() {
    let etc = Etc::new();
    etc.write_config("version = 2\n[guard]\nfail = \"closed\"\n");
    let audit = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_saiife"));
    let _sandbox = common::hermetic(&mut cmd, audit.path());
    etc.trust(&mut cmd);
    let o = cmd
        .args([
            "check",
            "--hook-exit",
            "--agent",
            "claude",
            "--bogus",
            "--system-config",
        ])
        .arg(etc.config())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(common::code(&o), 2, "{}", common::stderr(&o));
    assert!(
        common::stderr(&o).contains("fail closed"),
        "{}",
        common::stderr(&o)
    );
    let recs = guard_records(audit.path());
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].decision, DecisionKind::ErrorDenied);
}

#[test]
fn developer_default_still_fails_open() {
    // No file under the stand-in /etc at all.
    let etc = Etc::new();
    let audit = tempfile::tempdir().unwrap();
    let o = dev_check(
        &etc,
        audit.path(),
        "claude",
        true,
        &fixture("malformed/not-json.txt"),
    );
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    assert!(
        common::stderr(&o).contains("failing open (allow)"),
        "{}",
        common::stderr(&o)
    );
    let recs = guard_records(audit.path());
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].decision, DecisionKind::ErrorAllowed);

    // An explicit `fail = "open"` (and a config without `fail`) too.
    for text in ["version = 2\n[guard]\nfail = \"open\"\n", "version = 2\n"] {
        etc.write_config(text);
        let o = dev_check(
            &etc,
            audit.path(),
            "claude",
            true,
            &fixture("malformed/not-json.txt"),
        );
        assert_eq!(common::code(&o), 0, "{text}: {}", common::stderr(&o));
    }
}

/// The config may have asked for closed, as this one did.
#[test]
fn invalid_system_config_fails_closed_with_one_warning() {
    let etc = Etc::new();
    etc.write_config("version = = 2\n[guard]\nfail = \"closed\"\n");
    let audit = tempfile::tempdir().unwrap();
    let o = dev_check(
        &etc,
        audit.path(),
        "claude",
        true,
        &fixture("malformed/not-json.txt"),
    );
    assert_eq!(common::code(&o), 2, "{}", common::stderr(&o));
    let err = common::stderr(&o);
    let want = format!(
        "saiife: warning: {} cannot be used: ",
        etc.config().display()
    );
    assert_eq!(err.matches(&want).count(), 1, "{err}");
    let recs = guard_records(audit.path());
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].decision, DecisionKind::ErrorDenied);
}

// ---- user packs in the developer hook (plan 32) ----

const USER_PACK: &str = r#"[pack]
id = "user.t"
triggers = ["deploy-prod"]
[[deny]]
id = "no-prod"
pattern = '^deploy-prod\b'
reason = "never deploy prod from here"
"#;

fn put_user_pack(env: &common::Env, text: &str) {
    let dir = common::personal_packs_dir(env.home.path());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.t.toml"), text).unwrap();
}

/// A developer-mode `saiife check` for a Claude Bash call, with the personal
/// config dir under the test HOME (`/etc/saiife` is never read).
fn personal_check(env: &common::Env, cmd: &str) -> (i32, String) {
    personal_tool(env, "Bash", serde_json::json!({ "command": cmd }))
}

fn personal_tool(env: &common::Env, tool: &str, input: serde_json::Value) -> (i32, String) {
    let payload = serde_json::json!({
        "session_id": "s",
        "cwd": env.root(),
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input
    })
    .to_string();
    let absent = common::absent_system_config(env.home.path());
    let mut child = env
        .command_in(
            env.root(),
            &[
                "check",
                "--hook-exit",
                "--agent",
                "claude",
                "--system-config",
            ],
        )
        .arg(absent)
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn dev_hook_enforces_personal_user_pack() {
    let env = common::Env::new(&["claude"]);
    put_user_pack(&env, USER_PACK);
    let (code, err) = personal_check(&env, "deploy-prod --now");
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("BLOCKED by user.t: never deploy prod from here"),
        "{err}"
    );
    let recs = read_all(env.audit.path()).records;
    let last = recs.last().unwrap();
    assert_eq!(last.decision, DecisionKind::Deny);
    assert_eq!(last.pack.as_deref(), Some("user.t"));
    assert_eq!(personal_check(&env, "ls").0, 0);
}

#[test]
fn dev_broken_user_pack_fails_open_with_warning() {
    let env = common::Env::new(&["claude"]);
    put_user_pack(&env, &USER_PACK.replace(r"'^deploy-prod\b'", "'('"));
    let (code, err) = personal_check(&env, "deploy-prod --now");
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("user pack"), "{err}");
    assert!(err.contains("failing open"), "{err}");
    let recs = read_all(env.audit.path()).records;
    let last = recs.last().unwrap();
    assert_eq!(last.decision, DecisionKind::ErrorAllowed);
    assert!(
        last.reason.as_deref().unwrap_or("").contains("user pack"),
        "{last:?}"
    );
}

/// A broken user pack turns off the user packs only: the built-in packs still
/// judge the call, and what they deny stays denied.
#[test]
fn dev_broken_user_pack_keeps_the_builtin_denies() {
    let env = common::Env::new(&["claude"]);
    put_user_pack(&env, &USER_PACK.replace(r"'^deploy-prod\b'", "'('"));
    let (code, err) = personal_check(&env, "git reset --hard");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("BLOCKED by core.git"), "{err}");
    assert!(err.contains("user pack"), "{err}");
    let recs = read_all(env.audit.path()).records;
    assert_eq!(recs.last().unwrap().decision, DecisionKind::Deny);
    assert_eq!(recs.last().unwrap().pack.as_deref(), Some("core.git"));
}

#[test]
fn dev_ask_rule_denies_with_note() {
    let env = common::Env::new(&["claude"]);
    put_user_pack(&env, &format!("{USER_PACK}ask = true\n"));
    let (code, err) = personal_check(&env, "deploy-prod --now");
    assert_eq!(code, 2, "{err}");
    assert!(
        // No personal broker config yet (it never ran): not parked, and
        // the deny says how to get approvals (first-run phase 2).
        err.trim_end().ends_with(
            "(needs approval; not parked: start the personal broker once: saiife daemon --user)"
        ),
        "{err}"
    );
}

/// A broken user pack is reported for a tool the guard does not judge too:
/// the same warning and an `error_allowed` record, whatever tool came first.
#[test]
fn dev_broken_user_pack_is_reported_for_unjudged_tools_too() {
    let env = common::Env::new(&["claude"]);
    put_user_pack(&env, &USER_PACK.replace(r"'^deploy-prod\b'", "'('"));
    let (code, err) = personal_tool(&env, "WebSearch", serde_json::json!({ "query": "x" }));
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("user pack") && err.contains("failing open"),
        "{err}"
    );
    let recs = read_all(env.audit.path()).records;
    assert_eq!(recs.last().unwrap().decision, DecisionKind::ErrorAllowed);
}

/// Words of no known secret shape, so masking alone does not hide them.
const SECRET: &str = "correct_horse_battery";

/// What a broken user pack holds reaches neither the agent nor the log: the
/// error names the file, the place and, where it has one, the rule.
#[test]
fn dev_broken_user_pack_is_not_quoted() {
    let rule = |from: &str, to: &str| USER_PACK.replace(from, to);
    let pattern = r"'^deploy-prod\b'";
    for (text, why) in [
        (
            format!("{USER_PACK}x = \"{SECRET}\" oops\n"),
            "line 8, column",
        ),
        (format!("{USER_PACK}{SECRET} = 1\n"), "line 8, column"),
        (format!("{USER_PACK}ask = \"{SECRET}\"\n"), "not valid"),
        (
            rule("[[deny]]", &format!("default_on = \"{SECRET}\"\n[[deny]]")),
            "line 4, column",
        ),
        (
            format!("{USER_PACK}[{SECRET}]\n[{SECRET}]\n"),
            "line 9, column",
        ),
        (format!("{USER_PACK}[{SECRET}]\n"), "unknown key"),
        (
            rule("[[deny]]", &format!("{SECRET} = 1\n[[deny]]")),
            "unknown key",
        ),
        (rule(pattern, &format!("'({SECRET}'")), "\"no-prod\""),
        (
            rule(pattern, &format!("'{SECRET}'"))
                .replace("reason = \"never deploy prod from here\"", ""),
            "reason",
        ),
        (
            format!("{USER_PACK}[[deny_path]]\nglob = \"{SECRET}/[\"\nreason = \"r\"\n"),
            "path rule",
        ),
    ] {
        let env = common::Env::new(&["claude"]);
        put_user_pack(&env, &text);
        let (code, err) = personal_check(&env, "ls");
        assert_eq!(code, 0, "{err}");
        let recs = read_all(env.audit.path()).records;
        let last = recs.last().unwrap();
        assert_eq!(last.decision, DecisionKind::ErrorAllowed, "{text}");
        let reason = last.reason.clone().unwrap_or_default();
        for said in [&err, &reason] {
            assert!(
                said.contains("user.t.toml") && said.contains(why),
                "{why}: {said}"
            );
            assert!(!said.contains(SECRET) && !said.contains("oops"), "{said}");
        }
        // In the person's own terminal nothing is left out.
        let mut own = env.command_in(env.root(), &["rules"]);
        let own = own.env_remove("XDG_CONFIG_HOME").output().unwrap();
        let own = String::from_utf8_lossy(&own.stderr).to_string();
        assert!(
            own.contains(SECRET) || why == "not valid" || own.contains("path rule"),
            "{own}"
        );
    }
}

/// The developer `[guard] ask` config, read when an ask rule could apply.
#[test]
fn dev_broken_ask_config_is_not_quoted() {
    let env = common::Env::new(&["claude"]);
    put_user_pack(&env, USER_PACK);
    let dir = common::personal_packs_dir(env.home.path());
    let config = dir.parent().unwrap().parent().unwrap().join("config.toml");
    for text in [
        format!("version = 2\ntoken = \"{SECRET}\" oops\n"),
        format!("version = 2\n{SECRET} = 1\n"),
        format!("version = 2\nlocked = \"{SECRET}\"\n"),
        format!("version = 2\n[guard]\nfail = \"{SECRET}\"\n"),
    ] {
        std::fs::write(&config, &text).unwrap();
        let (code, err) = personal_check(&env, "deploy-prod --now");
        assert_eq!(code, 2, "{err}");
        assert!(
            err.contains("config.toml") && err.contains("not used"),
            "{err}"
        );
        assert!(!err.contains(SECRET) && !err.contains("oops"), "{err}");
    }
}

/// The system config, whose error every hook run prints.
#[test]
fn a_broken_system_config_is_not_quoted() {
    for (text, why) in [
        (format!("token = \"{SECRET}\" oops\n"), "line 1, column"),
        (format!("{SECRET} = 1\n{SECRET} = 2\n"), "line 2, column"),
        (
            format!("version = 2\n[guard]\nfail = \"{SECRET}\"\n"),
            "[guard] fail",
        ),
    ] {
        let env = common::Env::new(&["claude"]);
        // In a tree the system-file check trusts: on Windows a file in the
        // runner's temp folder is ignored, not read.
        let etc = Etc::new();
        let config = etc.dir.path().join("etc/saiife/system.toml");
        std::fs::write(&config, &text).unwrap();
        for payload in [
            r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            "not json",
        ] {
            let mut cmd =
                env.command_in(env.root(), &["check", "--hook-exit", "--agent", "claude"]);
            cmd.arg("--system-config").arg(&config);
            etc.trust(&mut cmd);
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(payload.as_bytes()).unwrap();
            drop(stdin);
            let out = child.wait_with_output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            assert!(err.contains("system.toml") && err.contains(why), "{err}");
            assert!(!err.contains(SECRET) && !err.contains("oops"), "{err}");
        }
        let log = format!("{:?}", read_all(env.audit.path()).records);
        assert!(!log.contains(SECRET), "{log}");
    }
}

/// One secret in each kind of broken file, and every way the hook answers:
/// it is in no stdout, no stderr and no audit record.
#[test]
fn no_broken_file_is_quoted_to_the_agent_or_the_log() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum In {
        System,
        Project,
        Pack,
        Ask,
    }
    let rule = |from: &str, to: &str| USER_PACK.replace(from, to);
    let ask = |entry: &str| format!("version = 2\n[guard]\nask = [\"{entry}\"]\n");
    let cases = [
        (In::System, format!("token = \"{SECRET}\" oops\n")),
        (In::System, format!("{SECRET} = 1\n{SECRET} = 2\n")),
        (In::System, format!("locked = \"{SECRET}\"\n")),
        (
            In::System,
            format!("version = 2\nlocked = true\n{SECRET} = 1\n"),
        ),
        (
            In::System,
            format!("version = 2\nlocked = true\n[daemon]\nuser = \"{SECRET}\"\n"),
        ),
        (In::System, format!("[guard]\nfail = \"{SECRET}\"\n")),
        (In::Project, format!("token = \"{SECRET}\" oops\n")),
        (In::Project, format!("packs = \"{SECRET}\"\n")),
        (In::Project, format!("packs = [[\"{SECRET}\"]]\n")),
        (In::Pack, format!("{USER_PACK}x = \"{SECRET}\" oops\n")),
        (In::Pack, format!("{USER_PACK}{SECRET} = 1\n")),
        (In::Pack, format!("{USER_PACK}[{SECRET}]\n")),
        (In::Pack, rule("user.t", &format!("user.{SECRET}"))),
        (In::Pack, rule("no-prod", SECRET)),
        (
            In::Pack,
            rule("[[deny]]", &format!("version = \"{SECRET}\"\n[[deny]]")),
        ),
        (In::Pack, rule(r"'^deploy-prod\b'", &format!("'({SECRET}'"))),
        (In::Ask, ask(SECRET)),
        (In::Ask, ask(&format!("{SECRET}/x"))),
        (In::Ask, ask(&format!("core.git/{SECRET}"))),
        (In::Ask, format!("version = 2\ntoken = \"{SECRET}\" oops\n")),
        (In::Ask, format!("version = 2\n[guard]\n{SECRET} = 1\n")),
    ];
    for (place, text) in cases {
        let env = common::Env::new(&["claude"]);
        let etc = Etc::new();
        let system = etc.dir.path().join("etc/saiife/system.toml");
        let dev = common::personal_packs_dir(env.home.path());
        let dev = dev.parent().unwrap().parent().unwrap().join("config.toml");
        put_user_pack(&env, USER_PACK);
        // An ask rule of the developer config, so that a deny is parked.
        std::fs::write(&dev, ask("user.t/no-prod")).unwrap();
        match place {
            In::System => std::fs::write(&system, &text).unwrap(),
            In::Project => env.write(".saiife/config.toml", &text),
            In::Pack => put_user_pack(&env, &text),
            In::Ask => std::fs::write(&dev, &text).unwrap(),
        }
        let mut said = String::new();
        for extra in [&[][..], &["--hook-exit"], &["--blocking-entry", "150"]] {
            for payload in [
                r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
                r#"{"tool_name":"Bash","tool_input":{"command":"deploy-prod --now"}}"#,
                r#"{"tool_name":"WebSearch","tool_input":{"query":"x"}}"#,
                "not json",
            ] {
                let mut cmd = env.command_in(env.root(), &["check", "--agent", "claude"]);
                cmd.arg("--system-config").arg(&system);
                etc.trust(&mut cmd);
                let mut child = cmd
                    .args(extra)
                    .env_remove("XDG_CONFIG_HOME")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut stdin = child.stdin.take().unwrap();
                stdin.write_all(payload.as_bytes()).unwrap();
                drop(stdin);
                let out = child.wait_with_output().unwrap();
                said += &String::from_utf8_lossy(&out.stdout);
                said += &String::from_utf8_lossy(&out.stderr);
            }
        }
        // The file is named, so the case did break it.
        let file = match place {
            In::System => "system.toml",
            In::Pack => "user.t.toml",
            In::Project | In::Ask => "config.toml",
        };
        // Windows looks no daemon user up (the pipe's owner is the service),
        // so there that file is fine: the secret must stay out all the same.
        let fine = cfg!(windows) && text.contains("[daemon]");
        assert!(fine || said.contains(file), "{place:?} {text}: {said}");
        for file in std::fs::read_dir(env.audit.path()).unwrap() {
            let file = file.unwrap().path();
            if file.is_file() {
                said += &String::from_utf8_lossy(&std::fs::read(file).unwrap());
            }
        }
        assert!(!said.contains(SECRET), "{place:?} {text}: {said}");
    }
}
