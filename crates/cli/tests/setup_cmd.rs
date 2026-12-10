//! `saiife setup` end to end (first-run spec, "saiife setup").

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{code, stderr, stdout, Env};

/// The last line of `text` that is not blank.
fn last_line(text: &str) -> &str {
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
}

#[test]
fn setup_yes_guards_project_without_tty() {
    let env = Env::new(&["claude"]);
    let out = env.saiife(&["setup", "--yes", "--no-demo"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(env
        .read(".claude/settings.json")
        .contains("saiife check --hook-exit --agent claude"));
    assert!(env.root().join(".saiife/config.toml").exists());
    assert!(last_line(&text).starts_with("Next: "), "{text}");
    for id in ["platform", "agents", "guard", "packs", "rules", "demo"] {
        assert!(text.contains(&format!("  {id}  ")), "step {id}: {text}");
    }
    assert!(text.contains("skipped (--no-demo)"), "{text}");
}

#[test]
fn setup_twice_is_idempotent() {
    let env = Env::new(&["claude"]);
    let first = env.saiife(&["setup", "--yes", "--no-demo"]);
    assert_eq!(code(&first), 0, "{}", stderr(&first));
    let cfg = std::fs::read(env.root().join(".saiife/config.toml")).unwrap();
    let hooks = std::fs::read(env.root().join(".claude/settings.json")).unwrap();
    let second = env.saiife(&["setup", "--yes", "--no-demo"]);
    assert_eq!(code(&second), 0, "{}", stderr(&second));
    assert!(
        stdout(&second).contains("already set up"),
        "{}",
        stdout(&second)
    );
    assert_eq!(
        std::fs::read(env.root().join(".saiife/config.toml")).unwrap(),
        cfg
    );
    assert_eq!(
        std::fs::read(env.root().join(".claude/settings.json")).unwrap(),
        hooks
    );
}

/// Setup's `Next:` line is the one next step: init's "Next steps:" heading
/// and its `saiife status` hint do not compete with it.
#[test]
fn setup_shows_no_competing_next_steps() {
    let env = Env::new(&["claude"]);
    let out = env.saiife(&["setup", "--yes", "--no-demo"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(text.contains("To finish:"), "{text}");
    assert!(!text.contains("Next steps:"), "{text}");
    assert!(!text.contains("Check the setup any time"), "{text}");
    assert_eq!(text.matches("Next: ").count(), 1, "{text}");
}

#[test]
fn setup_json_is_one_object() {
    let env = Env::new(&["claude"]);
    let out = env.saiife(&["setup", "--yes", "--no-demo", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value =
        serde_json::from_str(&stdout(&out)).unwrap_or_else(|e| panic!("{e}: {}", stdout(&out)));
    let ids: Vec<&str> = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["platform", "agents", "guard", "packs", "rules", "demo", "approval", "activity"]
    );
    assert_eq!(v["steps"][2]["status"], "done");
    assert!(!v["next_step"].as_str().unwrap().is_empty());
}

#[test]
fn setup_never_prompts_without_tty() {
    let env = Env::new(&["claude"]);
    let out = env
        .saiife_within(&["setup"], Duration::from_secs(60))
        .expect("setup waited for input with stdin closed");
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
}

#[test]
fn setup_with_no_agent_still_guards_the_project() {
    let env = Env::new(&[]);
    let out = env.saiife(&["setup", "--yes", "--no-demo"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(
        text.contains("no agent found; this project is guarded for when you install one"),
        "{text}"
    );
    assert!(env.root().join(".saiife/config.toml").exists());
}

#[test]
fn setup_unknown_agent_fails_but_later_steps_run() {
    let env = Env::new(&[]);
    let out = env.saiife(&["setup", "--yes", "--no-demo", "--agent", "nope"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 1, "{text}{}", stderr(&out));
    assert!(text.contains("unknown agent"), "{text}");
    assert!(text.contains("  approval  "), "{text}");
    // A failed step makes `saiife doctor` the next step.
    assert_eq!(last_line(&text), "Next: saiife doctor", "{text}");
}

/// A mistyped `--agent` fails the agents step and guards no agent the
/// person did not name, even one on PATH.
#[test]
fn setup_mistyped_agent_does_not_guard_path_agents() {
    let env = Env::new(&["claude"]);
    let out = env.saiife(&["setup", "--yes", "--no-demo", "--agent", "cluade"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    assert!(
        !env.root().join(".claude/settings.json").exists(),
        "{}",
        stdout(&out)
    );
}

/// With `saiife` off PATH the hooks cannot run: `--json` says so in the
/// guard step instead of claiming the project is guarded.
#[test]
fn setup_json_reports_hooks_that_cannot_run() {
    let env = Env::bare(&["claude"]);
    let out = env.saiife(&["setup", "--yes", "--no-demo", "--json"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let v: serde_json::Value =
        serde_json::from_str(&stdout(&out)).unwrap_or_else(|e| panic!("{e}: {}", stdout(&out)));
    let guard = &v["steps"][2];
    assert_eq!(guard["id"], "guard");
    assert_eq!(guard["status"], "failed");
    let line = guard["line"].as_str().unwrap();
    assert!(line.contains("not on your PATH"), "{line}");
    assert!(!line.contains("this project is guarded"), "{line}");
    assert_eq!(v["next_step"], "saiife doctor", "{v:#}");
}

/// The developer hook judging one Bash command: its exit code.
fn hook_verdict(env: &Env, command: &str) -> i32 {
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    })
    .to_string();
    let audit = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env.exe());
    let _sandbox = common::hermetic(&mut cmd, audit.path());
    let mut child = cmd
        .args(["check", "--hook-exit", "--agent", "claude"])
        .current_dir(audit.path())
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
    let out = child.wait_with_output().unwrap();
    code(&out)
}

/// Spec: an agent may run `saiife setup` (it only adds protection), while
/// turning saiife off stays blocked.
#[test]
fn agent_may_run_setup_but_not_init_off() {
    let env = Env::bare(&[]);
    common::assert_no_host_config(&std::env::temp_dir());
    assert_eq!(hook_verdict(&env, "saiife setup --yes"), 0);
    assert_eq!(hook_verdict(&env, "saiife init --off"), 2);
}
