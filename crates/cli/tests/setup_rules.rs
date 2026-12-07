//! `saiife setup`, the never-rules step (first-run spec, "saiife setup").

mod common;

use std::path::PathBuf;

use common::{code, stderr, stdout, Env};

/// `saiife setup --yes --no-demo [extra]` in the project root, with no
/// system config on the machine.
fn setup(env: &Env, extra: &[&str]) -> std::process::Output {
    let absent = common::absent_system_config(env.home.path());
    env.command_in(env.root(), &["setup", "--yes", "--no-demo"])
        .args(extra)
        .env("SAIIFE_TEST_SYSTEM_CONFIG", &absent)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap()
}

fn rules_line(text: &str) -> &str {
    text.lines()
        .find(|l| l.starts_with("  rules  "))
        .unwrap_or("")
}

#[test]
fn setup_without_rules_files_says_where() {
    let env = Env::new(&["claude"]);
    let out = setup(&env, &[]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    let line = rules_line(&text);
    assert!(line.contains("saiife rules import"), "{text}");
    assert!(
        line.contains("no CLAUDE.md, AGENTS.md or GEMINI.md here"),
        "{text}"
    );
}

#[test]
fn setup_noninteractive_never_imports() {
    let env = Env::new(&["claude"]);
    env.write("CLAUDE.md", "- never run deploy-prod\n");
    let out = setup(&env, &[]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(
        rules_line(&text).contains("run in your terminal: saiife rules import"),
        "{text}"
    );
    let packs: PathBuf = common::personal_packs_dir(env.home.path());
    assert!(!packs.exists(), "{packs:?} was written");
}

/// From a subdirectory of a guarded project, the rules files at the
/// project root are found (as the packs and guard steps find the root).
#[test]
fn setup_in_a_subdirectory_finds_the_root_rules_files() {
    let env = Env::new(&["claude"]);
    assert_eq!(code(&setup(&env, &[])), 0);
    env.write("CLAUDE.md", "- never run deploy-prod\n");
    let sub = env.root().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let absent = common::absent_system_config(env.home.path());
    let out = env
        .command_in(&sub, &["setup", "--yes", "--no-demo"])
        .env("SAIIFE_TEST_SYSTEM_CONFIG", &absent)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(
        rules_line(&text).contains("run in your terminal: saiife rules import"),
        "{text}"
    );
}

#[test]
fn setup_json_puts_the_rules_line_in_the_step() {
    let env = Env::new(&["claude"]);
    env.write("CLAUDE.md", "- never run deploy-prod\n");
    let out = setup(&env, &["--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    let step = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "rules")
        .unwrap();
    assert_eq!(step["status"], "skipped");
    assert_eq!(step["line"], "run in your terminal: saiife rules import");
}
