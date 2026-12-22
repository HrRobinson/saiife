//! Who gets Claude Code's blocking entry, and every command that adds or
//! removes it, with a real personal broker and a paired phone.
// Debug builds only: the soft key seam.
#![cfg(all(unix, debug_assertions))]

mod common;

use common::phone::{both, git, has_entry, record, World, LOCAL, SHARED};
use common::{code, stdout};
use saiife_agents::claude_blocking;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Output, Stdio};

const ADDED: &str = "  claude  .claude/settings.local.json (added: Claude Code blocks tool calls when saiife cannot start, crashes or times out. Undo: saiife workspace block-on-failure off)";

fn ok(o: &Output) -> String {
    assert_eq!(code(o), 0, "{}", both(o));
    stdout(o)
}

fn read(p: &Path, rel: &str) -> String {
    fs::read_to_string(p.join(rel)).unwrap()
}

fn exclude(p: &Path) -> String {
    read(p, ".git/info/exclude")
}

/// The same machine and commands with and without a broker: the same files
/// and the same output, and nothing personal in the project.
#[test]
fn init_without_a_phone_changes_nothing_new() {
    let no_broker = World::prepare(1);
    let no_phone = World::new(0);
    let mut seen = Vec::new();
    for w in [&no_broker, &no_phone] {
        let p = w.project("p");
        let before = exclude(&p);
        let mut out = String::new();
        for _ in 0..2 {
            let o = w.init(&p);
            assert!(o.stderr.is_empty(), "{}", both(&o));
            out += &ok(&o).replace(&p.display().to_string(), "<p>");
        }
        // The check after each run is personal: the file and git's
        // exclude line, never a blocking entry.
        assert!(!has_entry(&p));
        assert!(exclude(&p).ends_with("/.claude/settings.local.json\n"));
        let _ = before;
        assert!(!out.contains("block"), "{out}");
        assert!(record(w, &p).1.get("claude_blocking").is_none());
        seen.push((out, read(&p, SHARED)));
    }
    assert_eq!(seen[0], seen[1]);
}

#[test]
fn init_with_a_phone_adds_it() {
    let w = World::new(1);
    let p = w.project("p");
    let out = ok(&w.init(&p));
    assert!(out.lines().any(|l| l == ADDED), "{out}");
    assert!(has_entry(&p));
    // The shared file has nothing of it, and git sees nothing personal.
    assert!(!read(&p, SHARED).contains("onFailure"));
    assert!(!read(&p, SHARED).contains("--blocking-entry"));
    assert!(exclude(&p).ends_with("/.claude/settings.local.json\n"));
    git(&p, &["add", "-A"]);
    let o = std::process::Command::new("git")
        .arg("-C")
        .arg(&p)
        .args(["ls-files"])
        .output()
        .unwrap();
    assert!(stdout(&o).contains(SHARED) && !stdout(&o).contains(LOCAL));
    let b = record(&w, &p).1["claude_blocking"].clone();
    assert_eq!(b["dir"], p.display().to_string());
    // The check after each run, written first, created the file; init
    // records that it did, so `--off` still deletes it.
    assert_eq!(b["created_file"], false);
    let created = record(&w, &p).1["created"].clone();
    assert!(
        created.as_array().unwrap().iter().any(|c| c == LOCAL),
        "{created}"
    );
}

#[test]
fn init_twice_is_quiet() {
    let w = World::new(1);
    let p = w.ready("p");
    let before = read(&p, LOCAL);
    let out = ok(&w.init(&p));
    assert!(!out.contains("settings.local.json"), "{out}");
    assert_eq!(read(&p, LOCAL), before);
    assert_eq!(record(&w, &p).1["claude_blocking"]["created_file"], false);
}

#[test]
fn init_repairs_a_changed_entry() {
    let w = World::new(1);
    let p = w.ready("p");
    fs::write(
        p.join(LOCAL),
        read(&p, LOCAL).replace("\"block\"", "\"allow\""),
    )
    .unwrap();
    let out = ok(&w.init(&p));
    assert!(out.contains("(blocking entry repaired)"), "{out}");
    assert!(has_entry(&p));
}

#[test]
fn init_removes_it_when_the_phone_is_gone() {
    let mut w = World::new(1);
    let p = w.ready("p");
    // Gone without saiife's help: the key is out of the store.
    w.b.stop();
    let keys = w.b.state_dir().join("state/touch/credentials.json");
    // A store that is not there says nothing.
    fs::rename(&keys, keys.with_extension("away")).unwrap();
    w.b.spawn_and_wait();
    kept(&w, &p, "cannot check the paired phone");
    w.b.stop();
    fs::write(&keys, r#"{"v":1,"credentials":[]}"#).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();
    w.b.spawn_and_wait();
    let out = ok(&w.init(&p));
    assert!(
        out.contains("(blocking entry removed: no paired phone"),
        "{out}"
    );
    assert!(!has_entry(&p));
    assert!(record(&w, &p).1.get("claude_blocking").is_none());
}

/// The way out that every line about a kept entry names.
const WAY_OUT: &str = "To remove it: saiife workspace block-on-failure off)";

/// Nothing but the broker's word, locked mode or the user's own command takes
/// an entry out: everything else could be the work of the guarded agent.
#[track_caller]
fn kept(w: &World, p: &Path, why: &str) {
    let o = w.init(p);
    let out = ok(&o);
    let line = out.lines().find(|l| l.contains("(blocking entry kept: "));
    let line = line.unwrap_or_else(|| panic!("{}", both(&o)));
    assert!(line.contains(why) && line.ends_with(WAY_OUT), "{line}");
    assert!(has_entry(p));
}

#[test]
fn a_downgrade_keeps_it_with_a_warning() {
    let w = World::new(1);
    let p = w.ready("p");
    w.claude("echo '2.1.294 (Claude Code)'");
    kept(&w, &p, "Claude Code 2.1.294 does not support");
    // It is not added for an old one; a phone owner is told why.
    let q = w.project("q");
    let out = ok(&w.init(&q));
    assert!(
        out.contains("no blocking entry: Claude Code 2.1.294"),
        "{out}"
    );
    assert!(!has_entry(&q));
}

/// What can be planted in or around the project does not take it out.
#[test]
fn a_place_that_is_no_longer_right_keeps_it() {
    let w = World::new(1);
    let p = w.ready("p");
    git(&p, &["add", "-f", LOCAL]);
    kept(&w, &p, "git tracks");
    git(&p, &["rm", "-q", "--cached", LOCAL]);
    let nested = w.ready("outer/b");
    fs::remove_dir_all(nested.join(".git")).unwrap();
    git(nested.parent().unwrap(), &["init", "-q"]);
    kept(&w, &nested, "is inside the repository");
    // The shared hook's record is gone or says otherwise.
    fs::write(record(&w, &p).0, "{").unwrap();
    w.init(&p);
    assert!(has_entry(&p));
}

/// The choice on disk says "off", but nobody ran the command.
#[test]
fn a_planted_choice_keeps_it() {
    let w = World::new(1);
    let p = w.ready("p");
    fs::write(w.b.path().join("hookdata/claude-block-on-failure-off"), "").unwrap();
    kept(&w, &p, "block-on-failure is off");
}

#[test]
fn what_cannot_be_told_changes_nothing() {
    let mut w = World::new(1);
    let (with, without) = (w.ready("with"), w.project("without"));
    w.claude("exit 1");
    let out = ok(&w.init(&with));
    assert!(
        out.contains("(blocking entry kept: cannot read the version"),
        "{out}"
    );
    assert!(has_entry(&with));
    let out = ok(&w.init(&without));
    assert!(
        out.contains("no blocking entry: cannot read the version"),
        "{out}"
    );
    assert!(!has_entry(&without));
    // The broker is down.
    w.claude("echo '2.1.346 (Claude Code)'");
    w.b.stop();
    let out = ok(&w.init(&with));
    assert!(
        out.contains("(blocking entry kept: cannot check the paired phone"),
        "{out}"
    );
    assert!(has_entry(&with));
    ok(&w.init(&without));
    assert!(!has_entry(&without));
}

#[test]
fn init_off_removes_it() {
    let w = World::new(1);
    let off = |p: &Path| ok(&w.run(p, &["init", "--off"]));
    let p = w.ready("p");
    let out = off(&p);
    assert!(out.contains("blocking entry removed from"), "{out}");
    assert!(!p.join(".claude").exists(), "saiife created all of it");

    // A file of the user's stays, also when nothing is left in it.
    let p = w.project("mine");
    fs::create_dir(p.join(".claude")).unwrap();
    fs::write(p.join(LOCAL), "{\"permissions\": {}}\n").unwrap();
    ok(&w.init(&p));
    assert!(has_entry(&p));
    off(&p);
    assert_eq!(read(&p, LOCAL), "{\n  \"permissions\": {}\n}\n");

    // No record at all: the entry is found by its command.
    let p = w.ready("no-record");
    fs::remove_file(record(&w, &p).0).unwrap();
    off(&p);
    assert!(!has_entry(&p));
}

#[test]
fn init_off_reports_a_file_it_cannot_change() {
    let w = World::new(1);
    let p = w.ready("p");
    let broken = format!("// mine\n{}", read(&p, LOCAL));
    fs::write(p.join(LOCAL), &broken).unwrap();
    let o = w.run(&p, &["init", "--off"]);
    assert_eq!(code(&o), 1, "{}", both(&o));
    let out = stdout(&o);
    assert!(out.contains("FAILED"), "{out}");
    assert!(out.contains(&p.join(LOCAL).display().to_string()), "{out}");
    assert!(out.contains("by hand"), "{out}");
    assert_eq!(read(&p, LOCAL), broken);
    // The record stays, so a later command still finds the project.
    assert!(record(&w, &p).1.get("claude_blocking").is_some());
    fs::write(p.join(LOCAL), broken.trim_start_matches("// mine\n")).unwrap();
    revoke(&w, 0);
    assert!(!has_entry(&p));
}

fn revoke(w: &World, n: usize) -> String {
    ok(&w.run(w.b.path(), &["workspace", "revoke", &w.phones[n].0]))
}

#[test]
fn revoke_of_the_last_phone_removes_everywhere() {
    let w = World::new(1);
    let (p, q) = (w.ready("p"), w.ready("q"));
    let out = revoke(&w, 0);
    for d in [&p, &q] {
        assert!(!has_entry(d));
        assert!(out.contains(&d.display().to_string()), "{out}");
        // The shared hook stays.
        assert!(read(d, SHARED).contains("saiife check"));
    }
}

#[test]
fn revoke_with_another_phone_left_keeps_it() {
    let w = World::new(2);
    let p = w.ready("p");
    let out = revoke(&w, 0);
    assert!(has_entry(&p));
    assert!(!out.contains("claude"), "{out}");
    revoke(&w, 1);
    assert!(!has_entry(&p));
}

/// The device is revoked but `devices.json` cannot be saved: the answer is an
/// error, and the entries go all the same.
#[test]
fn revoke_syncs_after_an_error() {
    if rustix::process::geteuid().is_root() {
        return; // root writes through a read-only folder
    }
    let w = World::new(1);
    let p = w.ready("p");
    let mode = |m| fs::set_permissions(w.devices_dir(), fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let o = w.run(w.b.path(), &["workspace", "revoke", &w.phones[0].0]);
    mode(0o700);
    assert_ne!(code(&o), 0, "{}", both(&o));
    assert!(!has_entry(&p), "{}", both(&o));
}

/// `saiife workspace pair`, answered by a browser; its stdout and stderr.
fn pair(w: &World) -> Output {
    let mut child = w
        .cmd(w.b.path(), &["workspace", "pair", "--local"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut url = String::new();
    out.read_line(&mut url).unwrap();
    let frag = url.trim().split_once("#pair=").unwrap().1;
    let (pair_id, secret, _, _) = saiife_wire::pair::parse_fragment(frag).unwrap();
    let d = saiife_wire::sig::TestDevice::generate();
    let pk = d.public_raw();
    let args = serde_json::json!({
        "pair_id": pair_id, "device_pub": saiife_wire::b64::enc(&pk), "label": "browser",
        "proof": saiife_wire::b64::enc(&saiife_wire::pair::proof(&secret, &pair_id, &pk)),
    });
    saiife_ipc::client::Client::connect_named(
        &w.b.socket_dir(),
        saiife_ipc::msg::LINK_SOCKET_NAME,
        common::daemon::own_uid(),
        common::personal::dl(),
    )
    .unwrap()
    .call(
        saiife_ipc::msg::OP_WORKSPACE_PAIR_FINISH,
        args.as_object().unwrap().clone(),
        common::personal::dl(),
    )
    .unwrap();
    child.stdin.take().unwrap().write_all(b"y\n").unwrap();
    let mut rest = Vec::new();
    out.read_to_end(&mut rest).unwrap();
    let mut o = child.wait_with_output().unwrap();
    o.stdout = rest;
    o
}

#[test]
fn pair_adds_to_every_recorded_project() {
    let mut w = World::prepare(1);
    // Set up before the phone was there.
    let (p, q) = (w.ready("p"), w.ready("q"));
    assert!(!has_entry(&p) && !has_entry(&q));
    w.b.spawn_and_wait();
    let o = pair(&w);
    let out = ok(&o);
    for d in [&p, &q] {
        assert!(has_entry(d), "{}", both(&o));
        assert!(
            out.contains(&format!("{}\n{ADDED}\n", d.display())),
            "{out}"
        );
        assert!(record(&w, d).1.get("claude_blocking").is_some());
    }
}

/// A browser alone cannot approve commands: the projects are left alone.
#[test]
fn pair_of_a_browser_changes_no_project() {
    let mut w = World::prepare(0);
    let p = w.ready("p");
    fs::write(w.b.path().join("hookdata/projects/bad.json"), "{").unwrap();
    w.b.spawn_and_wait();
    let o = pair(&w);
    let out = ok(&o);
    assert!(!has_entry(&p));
    assert_eq!(out.matches("Paired ").count(), 1, "{out}");
    assert!(
        !out.contains("claude") && !out.contains("bad.json"),
        "{out}"
    );
}

#[test]
fn one_bad_project_does_not_stop_the_others() {
    let mut w = World::prepare(1);
    let (a, gone, z) = (w.ready("a"), w.ready("gone"), w.ready("z"));
    fs::remove_dir_all(&gone).unwrap();
    for n in ["0", "f"] {
        let f = w.b.path().join(format!("hookdata/projects/{n}.json"));
        fs::write(f, "{").unwrap();
    }
    w.b.spawn_and_wait();
    let out = ok(&pair(&w));
    assert!(has_entry(&a) && has_entry(&z), "{out}");
    assert_eq!(out.matches("the record is unreadable").count(), 2, "{out}");
    assert!(out.contains(&gone.display().to_string()), "{out}");
    assert!(out.contains("the project folder is gone; skipped"), "{out}");
}

#[test]
fn block_on_failure_off_removes_and_stays_off() {
    let mut w = World::new(1);
    let p = w.ready("p");
    let choice = |a: &str| {
        let mut args = vec!["workspace", "block-on-failure", a];
        args.extend((a == "off").then_some("--yes"));
        ok(&w.run(w.b.path(), &args))
    };
    // With nobody to ask it wants `--yes`, and changes nothing.
    let o = w.run(w.b.path(), &["workspace", "block-on-failure", "off"]);
    assert_eq!(code(&o), 1, "{}", both(&o));
    assert!(both(&o).contains("--yes"), "{}", both(&o));
    assert!(has_entry(&p));
    assert!(choice("status").starts_with("block-on-failure: on\n"));
    let out = choice("off");
    assert!(
        out.contains("(blocking entry removed: block-on-failure is off.)"),
        "{out}"
    );
    assert!(!has_entry(&p));
    assert!(choice("status").starts_with("block-on-failure: off\n"));
    let out = ok(&w.init(&p));
    assert!(!out.contains("block"), "{out}");
    ok(&pair(&w));
    assert!(!has_entry(&p));
    let out = choice("on");
    assert!(out.contains(ADDED), "{out}");
    assert!(has_entry(&p));
    // Off needs no broker: it is the step before saiife is removed.
    w.b.stop();
    let o = w.run(
        w.b.path(),
        &["workspace", "block-on-failure", "off", "--yes"],
    );
    ok(&o);
    assert!(!has_entry(&p));
}

/// `--root` names another system tree; whether this machine is locked is read
/// from its own.
#[test]
fn a_made_up_root_is_not_a_locked_machine() {
    let w = World::new(1);
    let p = w.ready("p");
    let root = w.b.path().join("root");
    let installed = saiife_system::Layout::under(&root).at(saiife_system::layout::INSTALLED);
    fs::create_dir_all(installed.parent().unwrap()).unwrap();
    fs::write(&installed, "agents = []\n").unwrap();
    let root = root.to_str().unwrap();
    w.run(&p, &["init", "--agent", "claude", "--root", root]);
    assert!(has_entry(&p));
}

#[test]
fn locked_host_gets_nothing() {
    let w = World::new(1);
    let p = w.ready("p");
    let config = w.b.path().join("system.toml");
    fs::write(&config, "version = 2\nlocked = true\n").unwrap();
    let o = w
        .cmd(&p, &["init", "--agent", "claude"])
        .env("SAIIFE_TEST_SYSTEM_CONFIG", &config)
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(
        out.contains("(blocking entry removed: this machine is in locked mode"),
        "{}",
        both(&o)
    );
    assert!(!has_entry(&p));
}

/// Settings of an organisation: not added there, and an entry that is there
/// stays, since the agent can write one of the files this is read from.
#[test]
fn managed_machine_is_not_given_one_and_keeps_one() {
    let w = World::new(1);
    let (p, q) = (w.ready("p"), w.project("q"));
    let why = "an organisation manages Claude Code";
    let remote = w.b.home().join(".claude/remote-settings.json");
    let managed = w.b.path().join("managed/managed-settings.json");
    let profile = w.b.path().join("profiles/com.anthropic.claudecode.plist");
    let mut files = vec![(managed, "{}"), (remote, "{\"model\": \"x\"}")];
    if cfg!(target_os = "macos") {
        files.push((profile, ""));
    }
    for (file, text) in files {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        kept(&w, &p, why);
        let out = ok(&w.init(&q));
        assert!(
            out.contains("no blocking entry: ") && out.contains(why),
            "{out}"
        );
        assert!(!has_entry(&q));
        fs::remove_file(file).unwrap();
    }
    ok(&w.init(&q));
    assert!(has_entry(&q));
}

#[test]
fn not_on_path_is_never_added() {
    let w = World::new(1);
    let link = w.bin().join("saiife");
    let why = "the saiife on your PATH";
    let p = w.ready("p");
    for other in [false, true] {
        let _ = fs::remove_file(&link);
        if other {
            common::fake_exe(&w.bin(), "saiife", "echo 'saiife 0.0.1'");
        }
        // `init` itself runs by its full path.
        kept(&w, &p, why);
        let q = w.project(&format!("q{other}"));
        let out = ok(&w.init(&q));
        assert!(
            out.contains("no blocking entry: ") && out.contains(why),
            "{out}"
        );
        assert!(!has_entry(&q));
    }
}

#[test]
fn touch_rm_of_the_phone_key_removes_it() {
    let w = World::new(1);
    let p = w.ready("p");
    ok(&w.run(w.b.path(), &["touch", "rm", &w.phones[0].1]));
    assert!(!has_entry(&p));
}

#[test]
fn touch_rm_of_another_key_keeps_it() {
    let w = World::new(2);
    let p = w.ready("p");
    ok(&w.run(w.b.path(), &["touch", "rm", &w.phones[0].1]));
    assert!(has_entry(&p));
}

/// Removal looks in the project itself: without a record of the entry (a
/// crash between the file and the record), and where none would be written
/// any more.
#[test]
fn removal_does_not_need_the_record_or_the_place() {
    let w = World::new(1);
    let (no_record, nested) = (w.ready("a"), w.ready("outer/b"));
    let (path, mut v) = record(&w, &no_record);
    v.as_object_mut().unwrap().remove("claude_blocking");
    fs::write(path, v.to_string()).unwrap();
    fs::remove_dir_all(nested.join(".git")).unwrap();
    git(nested.parent().unwrap(), &["init", "-q"]);
    assert!(claude_blocking::place(&nested, None).is_err());
    revoke(&w, 0);
    assert!(!has_entry(&no_record) && !has_entry(&nested));
}

#[test]
fn a_project_in_a_repository_subfolder_is_told_why() {
    let w = World::new(1);
    let outer = w.b.path().join("outer");
    fs::create_dir(&outer).unwrap();
    git(&outer, &["init", "-q"]);
    let p = outer.join("b");
    fs::create_dir_all(p.join(".saiife")).unwrap();
    fs::write(p.join(".saiife/config.toml"), "").unwrap();
    let out = ok(&w.init(&p));
    assert!(
        out.contains("this project is inside the repository"),
        "{out}"
    );
    assert!(!has_entry(&p));
}

#[test]
fn status_says_what_the_entry_is() {
    let w = World::new(1);
    let p = w.ready("p");
    let files = |p: &Path| {
        let o = std::process::Command::new("sh")
            .arg("-c")
            .arg("find . -path ./.git/index -prune -o -type f -exec cksum {} + | sort")
            .current_dir(p)
            .output()
            .unwrap();
        stdout(&o)
    };
    let before = files(&p);
    let status = || w.run(&p, &["status"]);
    let out = ok(&status());
    let line = "  claude  blocks tool calls when saiife cannot start, crashes or times out (.claude/settings.local.json)";
    assert!(out.lines().any(|l| l == line), "{out}");
    assert_eq!(files(&p), before, "status changes nothing");
    let text = read(&p, LOCAL);
    fs::write(p.join(LOCAL), text.replace("\"block\"", "\"allow\"")).unwrap();
    let o = status();
    assert_eq!(code(&o), 1);
    assert!(stdout(&o).contains("was changed"), "{}", both(&o));
    // The blocking entry alone taken out (the file also holds the check
    // after each run).
    fs::write(p.join(LOCAL), &text).unwrap();
    claude_blocking::remove(&p, false).unwrap();
    let o = status();
    assert_eq!(code(&o), 1);
    assert!(stdout(&o).contains("was removed"), "{}", both(&o));
    // Switched off by the user: nothing to say.
    ok(&w.run(&p, &["workspace", "block-on-failure", "off", "--yes"]));
    ok(&status());
}

/// With and without a broker, and no phone: the same status as ever.
#[test]
fn status_without_a_phone_is_unchanged() {
    for w in [World::prepare(1), World::new(0)] {
        let p = w.ready("p");
        let out = ok(&w.run(&p, &["status"]));
        assert!(!out.contains("block") && !out.contains("phone"), "{out}");
    }
}
