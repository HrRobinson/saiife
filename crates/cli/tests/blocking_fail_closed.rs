//! The run of Claude Code's personal blocking entry answers a call that it
//! could not judge with a block (exit 2), through the real binary. The base
//! run of the same call still allows it, unless saiife crashed.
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

const CRASHED: &str = "BLOCKED: saiife could not check this command, so it was blocked. \
     Write it another way, or run it yourself in your own terminal.";

/// A crash while judging blocks in every run, for every agent and kind of call: with
/// exit 2, or in the answer. Nothing of the call or of the crash is said.
#[test]
fn a_crash_blocks() {
    let calls = [
        ("claude", bash("echo secret-word")),
        (
            "claude",
            call("Read", json!({"file_path": "secret-word.txt"})),
        ),
        (
            "claude",
            call("Write", json!({"file_path": "secret-word", "content": "x"})),
        ),
        ("codex", bash("echo secret-word")),
        (
            "codex",
            call(
                "apply_patch",
                json!({"command": "*** Begin Patch\n*** Add File: secret-word\n+x\n*** End Patch"}),
            ),
        ),
        (
            "gemini",
            call("run_shell_command", json!({"command": "echo secret-word"})),
        ),
        (
            "gemini",
            call("read_file", json!({"file_path": "secret-word"})),
        ),
    ];
    for fault in ["panic", "panic-early"] {
        for (agent, payload) in &calls {
            for hook_exit in [true, false] {
                let why = format!("{fault} {agent} {hook_exit}");
                let e = Env::new(&[]);
                let config = common::absent_system_config(e.home.path());
                let mut c = e.command_in(e.root(), &["check", "--agent", agent]);
                c.arg("--system-config").arg(config);
                c.args(hook_exit.then_some("--hook-exit"));
                c.env_remove("XDG_CONFIG_HOME");
                c.env("SAIIFE_TEST_CHECK_FAULT", fault);
                let o = feed(c, payload);
                let (out, err) = (stdout(&o), stderr(&o));
                if hook_exit {
                    assert_eq!((code(&o), out.as_str()), (2, ""), "{why}: {err}");
                    assert_eq!(err.trim(), format!("saiife: {CRASHED}"), "{why}");
                } else {
                    assert_eq!((code(&o), err.as_str()), (0, ""), "{why}");
                    let answer: Value = serde_json::from_str(&out).unwrap();
                    let answer = &answer["hookSpecificOutput"];
                    assert_eq!(answer["permissionDecision"], "deny", "{why}");
                    assert_eq!(answer["permissionDecisionReason"], CRASHED, "{why}");
                }
                let record = last_record(&e);
                let expected = ("error_denied".to_string(), "guard crashed".to_string());
                assert_eq!(record, expected, "{why}");
            }
        }
    }
    // The blocking entry's run says what it said before.
    let e = Env::new(&[]);
    let o = feed(hook(&e, &ENTRY, Some("panic")), &bash("echo hi"));
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("BLOCKED (fail closed): guard crashed."));
    assert!(stderr(&o).contains("In your own terminal run: saiife status"));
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

const CONFIG: &str = ".saiife/config.toml";

/// A project config that does not say which packs are on: its opt-in packs
/// would be missing. Blocked where saiife fails closed (the blocking run, and
/// `/etc/saiife`), else allowed and recorded as not judged whole.
#[test]
fn a_broken_project_config_blocks() {
    for (text, why) in [
        ("packs = [\n", "TOML"),
        ("packs = \"db.postgres\"\n", "`packs` is not a list"),
        (
            "packs = [\"db.postgres\", \"db.nobody\"]\n",
            "unknown pack \"db.nobody\"",
        ),
        ("packs = [\"db.postgres\", 7]\n", "not text"),
        ("packs = [[\"db.postgres\"]]\n", "not text"),
    ] {
        let e = Env::new(&[]);
        e.write(CONFIG, text);
        let read = call("Read", json!({"file_path": "a.txt"}));
        for guarded in [bash("echo hi"), read] {
            let o = feed(hook(&e, &ENTRY, None), &guarded);
            let err = stderr(&o);
            assert_eq!(code(&o), 2, "{why}: {err}");
            assert!(stdout(&o).is_empty());
            assert!(err.contains(why), "{err}");
            assert!(
                err.contains("config.toml") && err.contains("in an editor"),
                "{err}"
            );
            assert!(
                !err.contains("default packs only") && !err.contains("ignored"),
                "{err}"
            );
            let (decision, reason) = last_record(&e);
            assert_eq!(decision, "error_denied");
            assert!(reason.contains(why), "{reason}");

            let o = feed(hook(&e, &[], None), &guarded);
            let err = stderr(&o);
            assert_eq!(code(&o), 0, "{why}: {err}");
            assert!(err.contains(why) && !err.contains("BLOCKED"), "{err}");
            let (decision, reason) = last_record(&e);
            assert_eq!(decision, "error_allowed", "{why}");
            assert!(
                reason.contains(why) && reason.contains("config.toml"),
                "{reason}"
            );
        }
        // What the other packs deny stays a plain deny.
        let o = feed(hook(&e, &[], None), &bash("git reset --hard"));
        assert_eq!(code(&o), 2);
        assert_eq!(last_record(&e).0, "deny");
        // Nothing to judge: not held up.
        let o = feed(hook(&e, &ENTRY, None), &call("WebSearch", json!({})));
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(last_record(&e).0, "allow");
    }
}

#[cfg(unix)]
#[test]
fn a_project_config_that_cannot_be_read_blocks() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new(&[]);
    e.write(CONFIG, "packs = []\n");
    let file = e.root().join(CONFIG);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&file).is_ok() {
        return; // root reads it all the same
    }
    let o = feed(hook(&e, &ENTRY, None), &bash("echo hi"));
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("config.toml"), "{}", stderr(&o));
    let o = feed(hook(&e, &[], None), &bash("echo hi"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(last_record(&e).0, "error_allowed");
}

#[test]
fn a_project_config_that_is_fine_changes_nothing() {
    let e = Env::new(&[]);
    e.write(CONFIG, "version = 1\npacks = [\"db.postgres\"]\n");
    for extra in [&ENTRY[..], &[]] {
        let o = feed(hook(&e, extra, None), &bash("echo hi"));
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert!(stderr(&o).is_empty(), "{}", stderr(&o));
        assert_eq!(last_record(&e).0, "allow");
        // An agent can neither break it nor switch packs off in it.
        let path = e.root().join(CONFIG).display().to_string();
        for write in [
            call("Write", json!({"file_path": path, "content": "packs = ["})),
            call(
                "Edit",
                json!({"file_path": CONFIG, "old_string": "a", "new_string": "b"}),
            ),
            bash("echo 'packs = [' > .saiife/config.toml"),
            bash("rm -r .saiife"),
        ] {
            let o = feed(hook(&e, extra, None), &write);
            assert_eq!(code(&o), 2, "{}", String::from_utf8_lossy(&write));
            assert!(stderr(&o).contains("core.self"), "{}", stderr(&o));
        }
    }
}

/// Something is there and cannot be looked at: not the same as no project.
/// Only a config that is really missing is.
#[cfg(unix)]
#[test]
fn a_project_config_that_is_no_file_blocks() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let mode = |p: &std::path::Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
    };
    type Damage = fn(&std::path::Path);
    let damages: [(&str, Damage); 5] = [
        ("directory", |d| {
            std::fs::create_dir_all(d.join(CONFIG)).unwrap()
        }),
        ("dangling link", |d| {
            std::fs::create_dir(d.join(".saiife")).unwrap();
            symlink("nowhere", d.join(CONFIG)).unwrap();
        }),
        ("dangling folder", |d| {
            symlink("nowhere", d.join(".saiife")).unwrap()
        }),
        ("link to itself", |d| {
            std::fs::create_dir(d.join(".saiife")).unwrap();
            symlink("config.toml", d.join(CONFIG)).unwrap();
        }),
        ("shut folder", |d| {
            std::fs::create_dir(d.join(".saiife")).unwrap()
        }),
    ];
    for (what, damage) in damages {
        let e = Env::new(&[]);
        let shut = e.root().join(".saiife");
        damage(e.root());
        if what == "shut folder" {
            e.write(CONFIG, "packs = []\n");
            mode(&shut, 0o000);
            if std::fs::read_dir(&shut).is_ok() {
                continue; // root reads it all the same
            }
        }
        let blocking = feed(hook(&e, &ENTRY, None), &bash("echo hi"));
        let base = feed(hook(&e, &[], None), &bash("echo hi"));
        let record = last_record(&e);
        if what == "shut folder" {
            mode(&shut, 0o700);
        }
        let err = stderr(&blocking);
        assert_eq!(code(&blocking), 2, "{what}: {err}");
        assert!(err.contains(".saiife"), "{what}: {err}");
        assert_eq!(code(&base), 0, "{what}: {}", stderr(&base));
        assert_eq!(record.0, "error_allowed", "{what}");
    }
    // Missing: no `.saiife`, one without a config, one that is a file.
    let missing: [Damage; 3] = [
        |_| {},
        |d| std::fs::create_dir(d.join(".saiife")).unwrap(),
        |d| std::fs::write(d.join(".saiife"), "").unwrap(),
    ];
    for prepare in missing {
        let e = Env::new(&[]);
        prepare(e.root());
        let o = feed(hook(&e, &ENTRY, None), &bash("echo hi"));
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(last_record(&e).0, "allow");
    }
}

fn within(cwd: &str, payload: &[u8]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(payload).unwrap();
    v["cwd"] = json!(cwd);
    v.to_string().into_bytes()
}

const DROP_DB: &str = "psql -c 'DROP DATABASE prod'";

/// An unusable config in a subfolder does not switch off the packs of the
/// project above it: anybody can make a folder.
#[cfg(unix)]
#[test]
fn a_broken_nested_config_keeps_the_packs_above_it() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let mode = |p: &std::path::Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
    };
    for what in [
        "directory",
        "dead link",
        "dead folder",
        "link outside",
        "shut folder",
        "shut file",
        "not TOML",
        "many directories",
        "many files",
        "mixed",
    ] {
        let e = Env::new(&[]);
        e.write(CONFIG, "packs = [\"db.postgres\"]\n");
        let sub = e.root().join("sub");
        let (dir, file) = (sub.join(".saiife"), sub.join(CONFIG));
        std::fs::create_dir(&sub).unwrap();
        if what != "dead folder" {
            std::fs::create_dir(&dir).unwrap();
        }
        let mut cwd = sub.clone();
        match what {
            "directory" => std::fs::create_dir(&file).unwrap(),
            "dead link" => symlink("nowhere", &file).unwrap(),
            "dead folder" => symlink("nowhere", &dir).unwrap(),
            "link outside" => symlink("/etc/hostname", &file).unwrap(),
            "shut folder" => mode(&dir, 0o000),
            "shut file" => {
                std::fs::write(&file, "packs = []\n").unwrap();
                mode(&file, 0o000);
            }
            "not TOML" => std::fs::write(&file, "packs = [\n").unwrap(),
            _ => {
                // More than are named in the message.
                for i in 0..40 {
                    if what == "many directories" || (what == "mixed" && i % 7 != 6) {
                        std::fs::create_dir_all(cwd.join(CONFIG)).unwrap();
                    } else {
                        std::fs::create_dir_all(cwd.join(".saiife")).unwrap();
                        std::fs::write(cwd.join(CONFIG), "packs = [\n").unwrap();
                    }
                    cwd.push("d");
                }
                std::fs::create_dir_all(&cwd).unwrap();
            }
        }
        if std::fs::read_dir(&dir).is_ok() && what == "shut folder"
            || std::fs::read(&file).is_ok() && what == "shut file"
        {
            continue; // root reads it all the same
        }
        let cwd = cwd.display().to_string();
        let run = |extra: &[&str], command: &str| {
            let o = feed(hook(&e, extra, None), &within(&cwd, &bash(command)));
            let (decision, reason) = last_record(&e);
            (code(&o), stderr(&o), decision, reason)
        };
        let drop = run(&[], DROP_DB);
        let echo = run(&[], "echo hi");
        let blocked = run(&ENTRY, "echo hi");
        if what == "shut folder" {
            mode(&dir, 0o700);
        }
        assert_eq!((drop.0, drop.2.as_str()), (2, "deny"), "{what}: {}", drop.1);
        assert!(
            drop.1.contains("BLOCKED by db.postgres"),
            "{what}: {}",
            drop.1
        );
        assert_eq!((echo.0, echo.2.as_str()), (0, "error_allowed"), "{what}");
        assert!(echo.1.contains("using the packs of"), "{what}: {}", echo.1);
        assert_eq!(
            (blocked.0, blocked.2.as_str()),
            (2, "error_denied"),
            "{what}: {}",
            blocked.1
        );
        assert!(blocked.3.contains("sub/"), "{what}: {}", blocked.3);
        assert!(blocked.3.len() < 2500, "{what}: {}", blocked.3.len());
    }
}

/// The worst trees the path length allows: a broken config on every level, of
/// the largest size or of none. They must not use up the hook's time: reading
/// stops at some point, with every built-in pack on.
#[cfg(unix)]
#[test]
fn broken_configs_on_every_level_keep_the_packs_above_them() {
    use std::os::unix::fs::symlink;
    for what in [
        "full files",
        "folders",
        "dead links",
        "links to a device",
        "folder links",
    ] {
        let e = Env::new(&[]);
        e.write(CONFIG, "packs = [\"db.postgres\"]\n");
        let keys: String = (0..7000).map(|i| format!("k{i}=1\n")).collect();
        let text = format!("{keys}oops oops\n");
        assert!(text.len() < 65536);
        let full = e.root().join("full.toml");
        std::fs::write(&full, text).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("config.toml"), "packs = []\n").unwrap();
        let mut cwd = e.root().to_path_buf();
        // Every level's config path must fit the system's path limit
        // (PATH_MAX 4096 on Linux, 1024 on macOS, both counting the NUL).
        let limit = if cfg!(target_os = "macos") {
            1024
        } else {
            4096
        };
        while cwd.as_os_str().len() + "/d/".len() + CONFIG.len() < limit {
            cwd.push("d");
            let file = cwd.join(CONFIG);
            if what == "folder links" {
                std::fs::create_dir(&cwd).unwrap();
                symlink(outside.path(), cwd.join(".saiife")).unwrap();
                continue;
            }
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            match what {
                "full files" => std::fs::hard_link(&full, &file).unwrap(),
                "folders" => std::fs::create_dir(&file).unwrap(),
                "dead links" => symlink("nowhere", &file).unwrap(),
                _ => symlink("/dev/null", &file).unwrap(),
            }
        }
        let cwd = cwd.display().to_string();
        let started = std::time::Instant::now();
        let o = feed(hook(&e, &[], None), &within(&cwd, &bash(DROP_DB)));
        assert_eq!(code(&o), 2, "{what}: {}", stderr(&o));
        assert!(stderr(&o).contains("BLOCKED by db.postgres"), "{what}");
        assert!(
            stderr(&o).contains("every built-in pack is on"),
            "{what}: {}",
            stderr(&o)
        );
        let o = feed(hook(&e, &ENTRY, None), &within(&cwd, &bash("echo hi")));
        assert_eq!(code(&o), 2, "{what}: {}", stderr(&o));
        assert_eq!(last_record(&e).0, "error_denied", "{what}");
        // Two runs; a debug build on a busy machine takes a few seconds.
        let took = started.elapsed();
        assert!(took.as_secs() < 30, "{what}: {took:?}");
    }
}

/// A folder name or a path the system cannot hold has no config: no problem,
/// and the project above still counts.
#[test]
fn a_cwd_too_long_for_the_system_keeps_the_project() {
    let e = Env::new(&[]);
    e.write(CONFIG, "packs = [\"db.postgres\"]\n");
    let sep = std::path::MAIN_SEPARATOR;
    let shown = common::canonical_shown(e.root());
    // On Windows this one is the verbatim spelling (`\\?\`), where only `\`
    // separates folders; elsewhere it is the same path.
    let canonical = std::fs::canonicalize(e.root()).unwrap();
    let canonical = canonical.display();
    for deep in [
        format!("{shown}{sep}{}", "n".repeat(300)),
        format!("{shown}{}", format!("{sep}d").repeat(1500)),
        format!("{shown}{}", format!("{sep}deep").repeat(1500)),
        format!("{canonical}{sep}{}", "n".repeat(300)),
        format!("{canonical}{}", format!("{sep}d").repeat(1500)),
    ] {
        for extra in [&ENTRY[..], &[]] {
            let o = feed(hook(&e, extra, None), &within(&deep, &bash(DROP_DB)));
            let at = format!("{} bytes, {extra:?}", deep.len());
            let levels: Vec<String> = std::path::Path::new(&deep)
                .ancestors()
                .map(|d| (d, std::fs::symlink_metadata(d.join(CONFIG))))
                .filter(|(d, m)| m.is_ok() || d.as_os_str().len() == deep.len())
                .map(|(d, m)| format!("{} {:?}", d.as_os_str().len(), m.map(|m| m.len())))
                .collect();
            assert_eq!(
                code(&o),
                2,
                "{at}: {} {:?} {levels:?}",
                stderr(&o),
                last_record(&e)
            );
            let said = stderr(&o);
            assert!(said.contains("BLOCKED by db.postgres"), "{said}");
            let o = feed(hook(&e, extra, None), &within(&deep, &bash("echo hi")));
            assert_eq!(code(&o), 0, "{}", stderr(&o));
            assert_eq!(last_record(&e).0, "allow");
        }
    }
}

/// An agent cannot make such an entry either.
#[test]
fn an_agent_cannot_plant_a_project_config() {
    let e = Env::new(&[]);
    std::fs::create_dir(e.root().join("sub")).unwrap();
    e.write("x", "");
    for command in [
        "mkdir -p sub/.saiife/config.toml",
        "mkdir sub/.saiife",
        "mkdir -p .saiife",
        "cd sub && mkdir -p .saiife/config.toml",
        "ln -s nowhere sub/.saiife/config.toml",
        "ln -s nowhere sub/.saiife",
        "ln -s ../x sub/.saiife",
        "mv x sub/.saiife/config.toml",
        "mv x sub/.saiife",
        "cp x sub/.saiife/config.toml",
        "cp -r x sub/.saiife",
        "touch sub/.saiife/config.toml",
        "touch sub/.saiife",
        "install -D x sub/.saiife/config.toml",
        "mkfifo sub/.saiife/config.toml",
        "chmod 000 sub/.saiife",
    ] {
        let o = feed(hook(&e, &[], None), &bash(command));
        let said = stderr(&o);
        assert!(
            code(&o) == 2 && said.contains("core.self"),
            "{command}: {said}"
        );
    }
    for command in ["mkdir -p sub/src", "mkdir my.saiife", "mkdir .saiife-old"] {
        let o = feed(hook(&e, &[], None), &bash(command));
        assert_eq!(code(&o), 0, "{command}: {}", stderr(&o));
    }
}

/// What the file holds is not repeated: it may be a secret that landed there.
#[test]
fn a_broken_project_config_is_not_quoted() {
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    for (text, why) in [
        (
            format!("version = 1\ntoken = \"{secret}\" oops\n"),
            "line 2, column",
        ),
        (
            format!("version = 1\n{secret} {secret}\n"),
            "line 2, column",
        ),
        (format!("{secret} = 1\n{secret} = 2\n"), "line 2, column"),
        (format!("packs = [\"{secret}\"]\n"), "unknown pack"),
        (
            format!("packs = [\"{}\"]\n", "long".repeat(2000)),
            "unknown pack",
        ),
        (
            format!("packs = [{}]\n", "\"many\", ".repeat(5000)),
            "unknown pack",
        ),
    ] {
        let e = Env::new(&[]);
        e.write(CONFIG, &text);
        for extra in [&ENTRY[..], &[]] {
            let o = feed(hook(&e, extra, None), &bash("echo hi"));
            let (err, reason) = (stderr(&o), last_record(&e).1);
            for said in [&err, &reason] {
                assert!(said.contains(why) && said.contains("config.toml"), "{said}");
                assert!(!said.contains(&secret) && !said.contains("oops"), "{said}");
            }
            assert!(reason.len() < 1500, "{}", reason.len());
        }
    }
}
