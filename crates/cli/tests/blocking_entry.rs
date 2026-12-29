//! The personal blocking entry end to end: a real personal broker, the files
//! `saiife init` writes, and a Claude Code that runs both hooks of a call.
// Debug builds only: the soft key seam.
#![cfg(all(unix, debug_assertions))]

mod common;

use common::claude_sim::{Outcome, Session};
use common::phone::{both, git, has_entry, World, LOCAL, SHARED};
use common::{code, stdout};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Asks for `echo zz-park …`, and only denies `echo zz-plain …`.
const PACK: &str = "[pack]\nid = \"user.park\"\ntriggers = [\"zz-park\", \"zz-plain\"]\n[[deny]]\nid = \"zz\"\npattern = '^echo\\s+zz-park\\b'\nreason = \"parks\"\nask = true\n[[deny]]\nid = \"pp\"\npattern = '^echo\\s+zz-plain\\b'\nreason = \"plain\"\n";

const CMD: &str = "echo zz-park now";

/// A broker with [`PACK`], `phones` paired phones and a project set up by
/// `saiife init`, with a plugin switched on: so only the blocking entry can be
/// the reason for a wait.
fn world(phones: usize) -> (World, PathBuf) {
    let w = World::new(phones);
    let packs = w.b.config_dir().join("policy.d/packs");
    fs::create_dir_all(&packs).unwrap();
    fs::write(packs.join("park.toml"), PACK).unwrap();
    let o = w.run(w.b.path(), &["policy", "reload"]);
    assert_eq!(code(&o), 0, "{}", both(&o));
    let p = w.project("p");
    fs::create_dir(p.join(".claude")).unwrap();
    let plugin = json!({"enabledPlugins": {"x@y": true}});
    fs::write(p.join(SHARED), plugin.to_string()).unwrap();
    // `init` adds no entry when git, claude or the broker answers too late, as
    // a machine that has just started may: then it is run again.
    let mut said = String::new();
    for _ in 0..3 {
        let o = w.init(&p);
        said = both(&o);
        assert_eq!(code(&o), 0, "{said}");
        if phones == 0 || has_entry(&p) {
            break;
        }
    }
    assert_eq!(has_entry(&p), phones > 0, "{said}");
    (w, p)
}

/// The broker's records of `action` on requests.
fn requests(w: &World, action: &str) -> Vec<u64> {
    w.b.records()
        .iter()
        .filter(|r| r["kind"] == "approval" && r["action"] == action)
        .map(|r| r["id"].as_u64().unwrap())
        .collect()
}

/// Waits for the request after the first `seen` ones.
fn next_request(w: &World, seen: usize) -> u64 {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(n) = requests(w, "created").get(seen) {
            return *n;
        }
        assert!(Instant::now() < end, "no request: {:?}", w.b.records());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn decide(w: &World, verb: &str, n: u64) {
    let o = w.run(w.b.path(), &[verb, &n.to_string()]);
    assert_eq!(code(&o), 0, "{}", both(&o));
}

/// Runs `call` and decides the request it makes with `verb`.
fn answered(w: &World, verb: &str, call: impl FnOnce() -> Outcome + Send) -> Outcome {
    let seen = requests(w, "created").len();
    std::thread::scope(|s| {
        let run = s.spawn(call);
        decide(w, verb, next_request(w, seen));
        run.join().unwrap()
    })
}

/// The hooks' own guard records, oldest first.
fn hook_records(w: &World) -> Vec<Value> {
    let mut files: Vec<PathBuf> = fs::read_dir(w.b.path().join("hookaudit"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|f| {
            let text = fs::read_to_string(f).unwrap();
            text.lines()
                .map(|l| serde_json::from_str::<Value>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .filter(|r| r["kind"] == "guard")
        .collect()
}

/// How many decisions `saiife audit` lists.
fn listed(w: &World) -> usize {
    let o = w.run(w.b.path(), &["audit"]);
    assert_eq!(code(&o), 0, "{}", both(&o));
    stdout(&o).matches("zz-").count()
}

#[test]
fn approval_allows_once() {
    let (w, p) = world(1);
    let s = Session::new(&p);
    let o = answered(&w, "approve", || s.bash(&w, &p, CMD, "t1"));
    assert!(o.ran, "{}", o.text());
    // One request, one approval, for both runs.
    assert_eq!(requests(&w, "created").len(), 1);
    let recs = hook_records(&w);
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert!(recs.iter().all(|r| r["decision"] == "approved"), "{recs:?}");
    assert_eq!(recs[0]["call"], recs[1]["call"]);
    assert_eq!(recs.iter().filter(|r| r["hook"] == "blocking").count(), 1);
    assert_eq!(listed(&w), 1);
    // The same command as a new call: asked again, and not run unanswered.
    let cut = Session {
        cut: Some(("saiife", Duration::from_secs(6))),
        ..s.clone()
    };
    let o = cut.bash(&w, &p, CMD, "t2");
    assert!(!o.ran);
    assert_eq!(requests(&w, "created").len(), 2);
    // The same id once more: both runs had their answer.
    let o = cut.bash(&w, &p, CMD, "t1");
    assert!(!o.ran, "{}", o.text());
    let o = w.run(w.b.path(), &["audit", "verify"]);
    assert_eq!(code(&o), 0, "{}", both(&o));
}

#[test]
fn fast_approval_allows() {
    let (w, p) = world(1);
    let mut s = Session::new(&p);
    // On failure, which step of the check before the wait was slow.
    s.env.push(("SAIIFE_TEST_STEP_TIMES", "1".into()));
    for n in 0..20 {
        let o = answered(&w, "approve", || s.bash(&w, &p, CMD, &format!("t{n}")));
        // On failure, what each run did: a base record without `call`
        // missed the blocking entry on disk; the broker's records say
        // whether the blocking run announced itself.
        assert!(
            o.ran,
            "round {n}: {}\nhook records: {:#?}\nbroker records: {:#?}",
            o.text(),
            hook_records(&w).iter().rev().take(2).collect::<Vec<_>>(),
            w.b.records()
                .iter()
                .filter(|r| r["kind"] == "approval")
                .rev()
                .take(6)
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn approved_earlier_then_run_again() {
    let (w, p) = world(1);
    // Asked by a session that cannot wait.
    let o = Session::old(&p).bash(&w, &p, CMD, "t1");
    assert!(!o.ran);
    let asked = requests(&w, "created");
    assert_eq!(asked.len(), 1);
    decide(&w, "approve", asked[0]);
    let s = Session::new(&p);
    let o = s.bash(&w, &p, CMD, "t2");
    assert!(o.ran, "{}", o.text());
    assert_eq!(requests(&w, "created").len(), 1);
}

/// The same in a Claude Code that does not block: the approval still answers
/// both runs.
#[test]
fn an_old_claude_code_uses_the_approval_on_the_next_try() {
    let (w, p) = world(1);
    let s = Session::old(&p);
    assert!(!s.bash(&w, &p, CMD, "t1").ran);
    decide(&w, "approve", requests(&w, "created")[0]);
    let o = s.bash(&w, &p, CMD, "t2");
    assert!(o.ran, "{}", o.text());
    assert!(!s.bash(&w, &p, CMD, "t3").ran);
}

#[test]
fn rejection_blocks() {
    let (w, p) = world(1);
    let s = Session::new(&p);
    let o = answered(&w, "reject", || s.bash(&w, &p, CMD, "t1"));
    assert!(!o.ran);
    assert!(
        o.text().contains("rejected. It was not run."),
        "{}",
        o.text()
    );
    assert_eq!(listed(&w), 1);
}

/// Nobody answers until Claude Code's timeout: the blocking entry blocks.
#[test]
fn no_answer_blocks() {
    let (w, p) = world(1);
    let s = Session {
        cut: Some(("saiife", Duration::from_secs(8))),
        ..Session::new(&p)
    };
    let o = s.bash(&w, &p, CMD, "t1");
    assert!(!o.ran);
    assert!(
        o.took >= Duration::from_secs(8),
        "both waited: {}",
        o.text()
    );
}

#[test]
fn a_killed_blocking_run_blocks() {
    let (w, p) = world(1);
    let s = Session {
        cut: Some(("--blocking-entry", Duration::from_millis(1))),
        ..Session::new(&p)
    };
    // Also for a command the guard allows.
    assert!(!s.bash(&w, &p, "ls", "t1").ran);
}

#[test]
fn a_killed_base_run_is_harmless() {
    let (w, p) = world(1);
    let s = Session {
        cut: Some(("SAIIFE_HOOK_TIMEOUT", Duration::from_millis(1))),
        ..Session::new(&p)
    };
    let o = answered(&w, "reject", || s.bash(&w, &p, CMD, "t1"));
    assert!(!o.ran, "{}", o.text());
    // The blocking run waits on its own, and the phone's yes counts.
    let o = answered(&w, "approve", || s.bash(&w, &p, CMD, "t2"));
    assert!(o.ran, "{}", o.text());
}

/// In personal mode a program the agent runs can do what its user can: delete
/// the entry, or revoke the phone, which the broker does without a touch. No
/// text rule stands in the way here. Blocking on failure is then gone; what
/// needs an approval still does not run without one.
#[test]
fn without_the_entry_nothing_more_is_allowed() {
    let (w, p) = world(1);
    let s = soon(&Session::new(&p));
    let denied = |id: &str| {
        for cmd in [CMD, "echo zz-plain now"] {
            not_waited(&s.bash(&w, &p, cmd, id));
        }
    };
    fs::remove_file(p.join(LOCAL)).unwrap();
    denied("t1");
    assert!(both(&w.run(&p, &["status"])).contains("The blocking saiife entry was removed"));
    let revoke = json!({"device_id": w.phones[0].0});
    let v = w.b.call("workspace.revoke", revoke);
    assert!(v.is_ok(), "the broker refused a revoke");
    denied("t2");
    assert_eq!(code(&w.init(&p)), 0);
    assert!(!has_entry(&p));
}

/// What is denied without a wait is denied soon: below the 10 s an old entry
/// may have.
fn soon(s: &Session) -> Session {
    Session {
        env: Vec::new(),
        ..s.clone()
    }
}

#[track_caller]
fn not_waited(o: &Outcome) {
    assert!(!o.ran);
    assert!(o.took < Duration::from_secs(10), "{:?}", o.took);
}

#[test]
fn old_claude_code_never_waits() {
    let (w, p) = world(1);
    not_waited(&soon(&Session::old(&p)).bash(&w, &p, CMD, "t1"));
    // One started from a hook or the Bash tool of a newer one inherits that
    // one's variables.
    for ai_agent in ["claude-code_2-1-346_harness", "claude-code_2-1-346_agent"] {
        let s = Session {
            ai_agent: ai_agent.into(),
            env_session: "outer".into(),
            ..soon(&Session::old(&p))
        };
        not_waited(&s.bash(&w, &p, CMD, "t2"));
    }
}

/// The entry was written after this session started.
#[test]
fn stale_session() {
    let (w, p) = world(1);
    let s = Session {
        settings: vec![p.join(SHARED)],
        ..soon(&Session::new(&p))
    };
    not_waited(&s.bash(&w, &p, CMD, "t1"));
}

/// A wait needs everything as `saiife init` left it.
#[test]
fn a_changed_entry_or_a_managed_machine_does_not_wait() {
    let (w, p) = world(1);
    let s = soon(&Session::new(&p));
    fs::create_dir(w.b.path().join("managed")).unwrap();
    let managed = w.b.path().join("managed/managed-settings.json");
    fs::write(&managed, "{}").unwrap();
    not_waited(&s.bash(&w, &p, CMD, "t1"));
    fs::remove_file(managed).unwrap();
    let text = fs::read_to_string(p.join(LOCAL)).unwrap();
    fs::write(p.join(LOCAL), text.replace("\"block\"", "\"allow\"")).unwrap();
    not_waited(&s.bash(&w, &p, CMD, "t2"));
}

/// Claude Code loads the personal file of the repository's root also for a
/// session in a subfolder, but not the shared one there.
#[test]
fn started_in_a_subfolder() {
    let (w, p) = world(1);
    let sub = p.join("sub");
    fs::create_dir(&sub).unwrap();
    let s = Session {
        settings: vec![p.join(LOCAL)],
        project: sub.clone(),
        ..Session::new(&p)
    };
    let o = answered(&w, "approve", || s.bash(&w, &sub, CMD, "t1"));
    assert!(o.ran, "{}", o.text());
    assert_eq!(hook_records(&w).len(), 1);
    assert_eq!(listed(&w), 1);
}

#[test]
fn an_ordinary_decision_is_the_same_in_both_runs() {
    let (w, p) = world(1);
    let s = Session::new(&p);
    let o = s.bash(&w, &p, "echo zz-plain x", "t1");
    assert!(!o.ran);
    // The path check finds this saiife and leaves the call to them.
    let said: Vec<_> = o.texts.iter().filter(|t| !t.is_empty()).collect();
    assert_eq!((said.len(), o.texts.len()), (2, 3), "{}", o.text());
    assert_eq!(said[0], said[1]);
    assert!(
        said[0].contains("BLOCKED by user.park: plain"),
        "{}",
        o.text()
    );
    assert!(s.bash(&w, &p, "echo zz-fine", "t2").ran);
    // Two records each, and one line each.
    assert_eq!(hook_records(&w).len(), 4);
    assert_eq!(listed(&w), 2);
}

#[test]
fn no_broker_is_a_deny() {
    let (mut w, p) = world(1);
    let s = Session::new(&p);
    w.b.stop();
    let o = s.bash(&w, &p, CMD, "t1");
    assert!(!o.ran);
    assert!(o.text().contains("not parked"), "{}", o.text());
}

#[test]
fn binary_gone() {
    let (w, p) = world(1);
    let s = Session::new(&p);
    fs::remove_file(w.bin().join("saiife")).unwrap();
    let o = s.bash(&w, &p, "ls", "t1");
    assert!(!o.ran);
    assert!(
        o.text().contains("saiife could not run (exit 127)"),
        "{}",
        o.text()
    );
    assert!(o.text().contains(LOCAL), "{}", o.text());
    // The way out without a working saiife.
    fs::remove_file(p.join(LOCAL)).unwrap();
    assert!(s.bash(&w, &p, "ls", "t2").ran);
}

#[test]
fn a_teammate_sees_no_difference() {
    let (w, p) = world(1);
    git(&p, &["add", "-A"]);
    git(&p, &["commit", "-qm", "x"]);
    let clone = w.b.path().join("clone");
    git(
        &p,
        &["clone", "-q", p.to_str().unwrap(), clone.to_str().unwrap()],
    );
    assert!(!clone.join(LOCAL).exists());
    // With saiife and no phone: `init` changes no file.
    let other = World::new(0);
    let files = |d: &Path| {
        let o = std::process::Command::new("git")
            .arg("-C")
            .arg(d)
            .args(["status", "--porcelain", "--ignored"])
            .output()
            .unwrap();
        stdout(&o)
    };
    assert_eq!(files(&clone), "");
    assert_eq!(code(&other.init(&clone)), 0);
    // Only the personal file, which git ignores: the check after each run,
    // no blocking entry.
    assert_eq!(files(&clone), "!! .claude/settings.local.json\n");
    assert!(!has_entry(&clone));
    assert!(!fs::read_to_string(clone.join(SHARED))
        .unwrap()
        .contains("--after-run"));
    // Without saiife every call runs.
    fs::remove_file(other.bin().join("saiife")).unwrap();
    assert!(Session::new(&clone).bash(&other, &clone, "ls", "t1").ran);
}

/// Without a phone nothing is new: no second request id, no call in the
/// record, the plain pending deny.
#[test]
fn without_a_phone_nothing_changes() {
    let (w, p) = world(0);
    let s = soon(&Session::new(&p));
    let o = s.bash(&w, &p, CMD, "t1");
    not_waited(&o);
    // Beside it only the path check, which says nothing.
    let mut said = o.texts.clone();
    said.retain(|t| !t.is_empty());
    assert_eq!((said.len(), o.texts.len()), (1, 2), "{}", o.text());
    let n = requests(&w, "created")[0];
    assert_eq!(
        said[0],
        format!("saiife: Needs approval: request #{n}. Run the same command again after it is approved.\n")
    );
    let recs = hook_records(&w);
    assert_eq!(recs.len(), 1);
    assert!(recs[0].get("call").is_none() && recs[0].get("hook").is_none());
    // The next try uses the approval, also with the same tool call id.
    decide(&w, "approve", n);
    assert!(s.bash(&w, &p, CMD, "t1").ran);
    not_waited(&s.bash(&w, &p, CMD, "t1"));
}
