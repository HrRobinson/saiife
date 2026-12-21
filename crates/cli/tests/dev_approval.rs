//! First-run phase 2 end to end: in developer mode a command whose deny rule
//! is in the developer `[guard] ask` is parked with a real personal broker
//! (`saiife daemon --user`, every path in a temp dir), `saiife approve <id>`
//! grants it once, and every failure is the plain deny (fail closed).
#![cfg(target_os = "linux")]

mod common;

use common::personal::TestBroker;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

/// A user pack whose one rule denies `echo zz-park …` and asks.
const PACK: &str = "[pack]\nid = \"user.park\"\ntriggers = [\"zz-park\"]\n[[deny]]\nid = \"zz\"\npattern = '^echo\\s+zz-park\\b'\nreason = \"parks\"\nask = true\n";
/// Another rule of the same pack that only denies.
const PACK_PLAIN: &str = "[pack]\nid = \"user.plain\"\ntriggers = [\"zz-plain\"]\n[[deny]]\nid = \"pp\"\npattern = '^echo\\s+zz-plain\\b'\nreason = \"plain\"\n";

const LABEL: &str = "workflow aid, not a boundary";

/// A running broker with [`PACK`] and [`PACK_PLAIN`] loaded.
fn world() -> TestBroker {
    let b = TestBroker::start(None);
    let dir = b.config_dir().join("policy.d/packs");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("park.toml"), PACK).unwrap();
    fs::write(dir.join("plain.toml"), PACK_PLAIN).unwrap();
    let o = b.run_cli(&["policy", "reload"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    b
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A project dir under the broker's tree, with its own `.saiife/config.toml`
/// (so it is its own project root).
fn project(b: &TestBroker, name: &str) -> PathBuf {
    let p = b.path().join(name);
    fs::create_dir_all(p.join(".saiife")).unwrap();
    fs::write(p.join(".saiife/config.toml"), "").unwrap();
    p
}

/// The Claude Code hook for `command` in `cwd`.
fn hook(b: &TestBroker, cwd: &Path, command: &str) -> Output {
    let payload = serde_json::json!({
        "session_id": "s1",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "toolu_1",
    })
    .to_string();
    let mut child = b
        .cli(&["check", "--hook-exit", "--agent", "claude"])
        .current_dir(cwd)
        // About what is decided, not how fast: a loaded machine must not
        // turn the park's deadline into a plain deny.
        .env("SAIIFE_TEST_DEADLINE_SCALE", "10")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// The request id from the hook's `Needs approval: request #<id>.` line.
fn parked_id(o: &Output) -> u64 {
    let e = err(o);
    assert_eq!(o.status.code(), Some(2), "{e}");
    let rest = e
        .split("Needs approval: request #")
        .nth(1)
        .unwrap_or_else(|| panic!("not parked: {e}"));
    rest.split('.').next().unwrap().parse().unwrap()
}

/// The developer hook's own audit records (guard records only).
fn hook_records(b: &TestBroker) -> Vec<Value> {
    let dir = b.path().join("hookaudit");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|rd| rd.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    files.retain(|p| p.extension().is_some_and(|e| e == "jsonl"));
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let text = fs::read_to_string(f).unwrap();
        for l in common::complete_lines(&text) {
            let v: Value = serde_json::from_str(l).unwrap();
            if v["kind"] == "guard" {
                out.push(v);
            }
        }
    }
    out
}

fn approve(b: &TestBroker, id: u64) -> Output {
    let o = b.run_cli(&["approve", &id.to_string()]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    o
}

#[test]
fn ask_rule_parks_then_one_grant() {
    let b = world();
    let p = project(&b, "p1");
    let id = parked_id(&hook(&b, &p, "echo zz-park now"));
    let last = hook_records(&b).pop().unwrap();
    assert_eq!(last["decision"], "ask", "{last}");
    assert_eq!(last["reason"], format!("needs approval: request #{id}"));
    // The agent is never told how to approve.
    let o = approve(&b, id);
    // No key: the approve screen and the broker's record say so.
    assert!(err(&o).contains(LABEL), "{}", err(&o));
    let approved: Vec<Value> = b
        .records()
        .into_iter()
        .filter(|r| r["kind"] == "approval" && r["action"] == "approved")
        .collect();
    assert_eq!(approved.len(), 1, "{approved:?}");
    assert_eq!(approved[0]["assurance"], LABEL, "{}", approved[0]);
    // The retry is allowed once and recorded `approved`.
    let o = hook(&b, &p, "echo zz-park now");
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let last = hook_records(&b).pop().unwrap();
    assert_eq!(last["decision"], "approved", "{last}");
    assert_eq!(last["reason"], format!("approved: request #{id}"));
    // A second retry is parked again: one approval, one use.
    let again = parked_id(&hook(&b, &p, "echo zz-park now"));
    assert_ne!(again, id);
}

#[test]
fn broker_down_is_plain_deny() {
    let mut b = world();
    let p = project(&b, "p1");
    let id = parked_id(&hook(&b, &p, "echo zz-park now"));
    approve(&b, id);
    b.stop();
    let o = hook(&b, &p, "echo zz-park now");
    let e = err(&o);
    assert_eq!(o.status.code(), Some(2), "{e}");
    assert!(
        e.contains("BLOCKED by user.park: parks (needs approval; not parked: "),
        "{e}"
    );
    assert_eq!(hook_records(&b).pop().unwrap()["decision"], "deny");
}

#[test]
fn edited_command_is_not_granted() {
    let b = world();
    let p = project(&b, "p1");
    let id = parked_id(&hook(&b, &p, "echo zz-park a"));
    approve(&b, id);
    let other = parked_id(&hook(&b, &p, "echo zz-park b"));
    assert_ne!(other, id);
    // The approved one still works once.
    assert_eq!(hook(&b, &p, "echo zz-park a").status.code(), Some(0));
}

#[test]
fn grant_is_per_project() {
    let b = world();
    let p1 = project(&b, "p1");
    let p2 = project(&b, "p2");
    let id = parked_id(&hook(&b, &p1, "echo zz-park now"));
    approve(&b, id);
    let other = parked_id(&hook(&b, &p2, "echo zz-park now"));
    assert_ne!(other, id);
    assert_eq!(hook(&b, &p1, "echo zz-park now").status.code(), Some(0));
}

#[test]
fn unknown_ask_entry_is_plain_deny_with_warning() {
    let b = world();
    let p = project(&b, "p1");
    // Written after the broker loaded its config: only the hook reads it.
    b.write_config("version = 2\n[guard]\nask = [\"user.park/no-such-rule\"]\n");
    let o = hook(&b, &p, "echo zz-park now");
    let e = err(&o);
    assert_eq!(o.status.code(), Some(2), "{e}");
    assert!(e.contains("developer [guard] ask not used"), "{e}");
    assert!(
        e.contains("a rule that pack user.park does not have") && !e.contains("no-such-rule"),
        "{e}"
    );
    assert!(!e.contains("Needs approval"), "{e}");
    assert_eq!(hook_records(&b).pop().unwrap()["decision"], "deny");
}

#[test]
fn compound_with_other_deny_is_plain_deny() {
    let b = world();
    let p = project(&b, "p1");
    let o = hook(&b, &p, "echo zz-park now; echo zz-plain x");
    let e = err(&o);
    assert_eq!(o.status.code(), Some(2), "{e}");
    assert!(!e.contains("Needs approval"), "{e}");
    assert_eq!(hook_records(&b).pop().unwrap()["decision"], "deny");
}

/// `saiife setup` in a terminal (debug seam: answers on stdin) walks one real
/// approval with the running broker: the demo rule is written, the demo
/// command parked, approved (no key: labelled), allowed once, then parked
/// again and withdrawn.
#[test]
fn setup_walks_one_approval() {
    let b = TestBroker::start(None);
    let p = b.path().join("proj");
    fs::create_dir_all(&p).unwrap();
    let mut child = b
        .cli(&["setup", "--no-demo"])
        .current_dir(&p)
        .env("SAIIFE_TEST_SETUP_INTERACTIVE", "1")
        .env("SAIIFE_TEST_DEADLINE_SCALE", "10")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all("y\n".repeat(30).as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("  approval  "))
        .unwrap_or_else(|| panic!("no approval line: {out}{}", err(&o)));
    assert!(
        line.starts_with("one real approval: request #")
            && line.ends_with("(one approval, one use)"),
        "{line}\n{out}{}",
        err(&o)
    );
    assert!(err(&o).contains(LABEL), "{}", err(&o));
    let pack = b.config_dir().join("policy.d/packs/user.saiife-demo.toml");
    assert!(pack.is_file());
    // The demo rule was shown before it was written.
    assert!(out.contains("approval-demo"), "{out}");
    let recs = b.records();
    let action = |a: &str| {
        recs.iter()
            .filter(|r| r["kind"] == "approval" && r["action"] == a)
            .count()
    };
    assert_eq!(action("approved"), 1);
    assert_eq!(action("grant_used"), 1);
    assert_eq!(
        action("rejected"),
        1,
        "the second try's request is withdrawn"
    );
    // Run again: the rule is already there; one more real approval.
    let mut child = b
        .cli(&["setup", "--no-demo"])
        .current_dir(&p)
        .env("SAIIFE_TEST_SETUP_INTERACTIVE", "1")
        .env("SAIIFE_TEST_DEADLINE_SCALE", "10")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all("y\n".repeat(30).as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        out.contains("  approval  one real approval: request #"),
        "{out}{}",
        err(&o)
    );
}

/// Without a person, setup with a running broker changes nothing.
#[test]
fn setup_without_a_person_writes_no_rule() {
    let b = TestBroker::start(None);
    let p = b.path().join("proj");
    fs::create_dir_all(&p).unwrap();
    let o = b
        .cli(&["setup", "--yes", "--no-demo"])
        .current_dir(&p)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        out.contains("  approval  try one real approval: run saiife setup in a terminal"),
        "{out}{}",
        err(&o)
    );
    assert!(!b.config_dir().join("policy.d/packs").exists());
    assert!(b.records().iter().all(|r| r["kind"] != "approval"));
}
