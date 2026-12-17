//! The run of Claude Code's personal blocking entry answers a call that it
//! could not judge with a block (exit 2), through the real binary. The base
//! run of the same call still allows it.
// Debug builds only: the `SAIIFE_TEST_CHECK_FAULT` seam.
#![cfg(debug_assertions)]

mod common;

use common::{code, stderr, stdout, Env};
use serde_json::{json, Value};
use std::io::Write as _;
use std::process::{Command, Output, Stdio};

const ENTRY: [&str; 2] = ["--blocking-entry", "150"];

fn hook(e: &Env, extra: &[&str], fault: Option<&str>) -> Command {
    let config = common::absent_system_config(e.home.path());
    let mut c = e.command_in(
        e.root(),
        &[
            "check",
            "--hook-exit",
            "--agent",
            "claude",
            "--system-config",
        ],
    );
    c.arg(config).args(extra);
    c.env_remove("XDG_CONFIG_HOME");
    // A loaded machine must not run out of time unless the test says so.
    c.env("SAIIFE_TEST_DEADLINE_SCALE", "100");
    if let Some(f) = fault {
        c.env("SAIIFE_TEST_CHECK_FAULT", f);
    }
    c
}

fn feed(mut c: Command, payload: &[u8]) -> Output {
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(payload);
    child.wait_with_output().unwrap()
}

fn call(tool: &str, input: Value) -> Vec<u8> {
    json!({"hook_event_name": "PreToolUse", "session_id": "s", "tool_use_id": "t",
           "tool_name": tool, "tool_input": input})
    .to_string()
    .into_bytes()
}

fn bash(command: &str) -> Vec<u8> {
    call("Bash", json!({ "command": command }))
}

/// The last guard record's decision and reason.
fn last_record(e: &Env) -> (String, String) {
    let mut lines: Vec<Value> = std::fs::read_dir(e.audit.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .flat_map(|p| {
            let text = std::fs::read_to_string(p).unwrap();
            text.lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect::<Vec<Value>>()
        })
        .filter(|r| r["kind"] == "guard")
        .collect();
    let r = lines.pop().unwrap();
    let text = |k: &str| r[k].as_str().unwrap_or("").to_string();
    (text("decision"), text("reason"))
}

/// Not judged: the blocking run blocks with advice, the base run allows.
fn only_the_blocking_run_blocks(fault: Option<&str>, payload: &[u8], why: &str) {
    let e = Env::new(&[]);
    let o = feed(hook(&e, &ENTRY, fault), payload);
    let err = stderr(&o);
    assert_eq!(code(&o), 2, "{why}: {err}");
    assert!(stdout(&o).is_empty(), "{why}");
    assert!(err.contains(why), "{why}: {err}");
    assert!(
        err.contains("In your own terminal run: saiife status"),
        "{err}"
    );
    assert!(!err.contains("failing open"), "{err}");
    let (decision, reason) = last_record(&e);
    assert_eq!(decision, "error_denied", "{why}");
    assert!(reason.contains(why), "{reason}");

    let e = Env::new(&[]);
    let o = feed(hook(&e, &[], fault), payload);
    assert_eq!(code(&o), 0, "{why}: {}", stderr(&o));
    assert!(stdout(&o).is_empty(), "{why}");
    assert!(!stderr(&o).contains("BLOCKED"), "{}", stderr(&o));
    assert_eq!(last_record(&e).0, "error_allowed", "{why}");
}

#[test]
fn a_crash_blocks() {
    only_the_blocking_run_blocks(Some("panic"), &bash("echo hi"), "guard crashed");
    let read = call("Read", json!({"file_path": "a.txt"}));
    only_the_blocking_run_blocks(Some("panic"), &read, "guard crashed");
}

#[test]
fn running_out_of_time_blocks() {
    only_the_blocking_run_blocks(Some("timeout"), &bash("echo hi"), "latency budget");
}

#[test]
fn a_payload_that_cannot_be_used_blocks() {
    for broken in [&b""[..], b"{", b"[]"] {
        only_the_blocking_run_blocks(None, broken, "hook payload not usable");
    }
    // Not text.
    only_the_blocking_run_blocks(None, b"\xff\xfe", "could not read hook payload");
    let no_path = call("Edit", json!({"old_string": "a"}));
    only_the_blocking_run_blocks(None, &no_path, "no path to judge");
}

#[cfg(unix)]
#[test]
fn a_payload_that_cannot_be_read_blocks() {
    let e = Env::new(&[]);
    // Reading a directory is an error.
    let run = |extra: &[&str]| {
        let dir = std::fs::File::open(e.root()).unwrap();
        hook(&e, extra, None).stdin(dir).output().unwrap()
    };
    let o = run(&ENTRY);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("could not read hook payload"));
    let o = run(&[]);
    assert_eq!(code(&o), 0);
    assert!(stderr(&o).contains("failing open"), "{}", stderr(&o));
}

/// On Windows both runs already deny a path with an unknown variable.
#[cfg(unix)]
#[test]
fn what_the_guard_cannot_follow_blocks() {
    let line = bash("cd \"$SOMEWHERE\" && cat notes.txt");
    only_the_blocking_run_blocks(None, &line, "working directory unknown");
}

#[test]
fn bad_arguments_block() {
    let e = Env::new(&[]);
    for args in [
        &["--blocking-entry", "150", "--from-the-future"][..],
        &["--blocking-entry=150", "--from-the-future"],
        &["--from-the-future", "--blocking-entry"],
        &["--blocking-entry"],
        &["--blocking-entries", "150"],
        &["--blocking-entry", "150", "--help"],
    ] {
        let o = feed(hook(&e, args, None), &bash("echo hi"));
        assert_eq!(code(&o), 2, "{args:?}: {}", stderr(&o));
        assert!(stdout(&o).is_empty(), "{args:?}");
        let err = stderr(&o);
        assert!(err.contains("saiife status"), "{args:?}: {err}");
        assert_eq!(last_record(&e).0, "error_denied", "{args:?}");
    }
    // The base run, and help that a person asks for, are as before.
    let o = feed(hook(&e, &["--from-the-future"], None), &bash("echo hi"));
    assert_eq!(code(&o), 0);
    assert!(stderr(&o).contains("failing open"), "{}", stderr(&o));
    let o = feed(hook(&e, &["--help"], None), b"");
    assert_eq!(code(&o), 0);
    assert!(stdout(&o).contains("Usage"), "{}", stdout(&o));
}

/// User packs that do not load: the user's own rules did not judge the call.
/// A tool the guard does not judge at all is not held up.
#[test]
fn broken_user_packs_block_guarded_tools_only() {
    let e = Env::new(&[]);
    let packs = common::personal_packs_dir(e.home.path());
    std::fs::create_dir_all(&packs).unwrap();
    std::fs::write(packs.join("broken.toml"), "[pack").unwrap();
    let o = feed(hook(&e, &ENTRY, None), &bash("echo hi"));
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("user pack"), "{}", stderr(&o));
    let o = feed(hook(&e, &[], None), &bash("echo hi"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let o = feed(hook(&e, &ENTRY, None), &call("WebSearch", json!({})));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn what_is_judged_is_answered_as_before() {
    let e = Env::new(&[]);
    for extra in [&ENTRY[..], &[]] {
        for allowed in [
            bash("echo hi"),
            call("Read", json!({"file_path": "a.txt"})),
            call("WebSearch", json!({"query": "x"})),
        ] {
            let o = feed(hook(&e, extra, None), &allowed);
            assert_eq!(code(&o), 0, "{extra:?}: {}", stderr(&o));
            assert!(stdout(&o).is_empty() && stderr(&o).is_empty());
            assert_eq!(last_record(&e).0, "allow");
        }
        let o = feed(hook(&e, extra, None), &bash("git reset --hard"));
        assert_eq!(code(&o), 2);
        assert!(stderr(&o).contains("BLOCKED by core.git"), "{}", stderr(&o));
        assert_eq!(last_record(&e).0, "deny");
    }
}
