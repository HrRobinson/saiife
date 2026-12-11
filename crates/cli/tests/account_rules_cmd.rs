//! `saiife account-rules`: argument parsing, and the
//! commands against the in-process daemon world of tests/approvals_cmd.rs
//! (no hub: the ops that wait for one time out).

mod common;

use common::{code, stdout, Env};

#[test]
fn account_rules_help_lists_the_actions() {
    let env = Env::new(&[]);
    let out = env.saiife(&["account-rules", "--help"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    for word in [
        "create", "enable", "repin", "status", "accept", "sign", "disable",
    ] {
        assert!(text.contains(word), "{word} missing: {text}");
    }
}

#[test]
fn account_rules_sign_takes_a_draft_or_a_file() {
    let env = Env::new(&[]);
    let out = env.saiife(&[
        "account-rules",
        "sign",
        "--draft",
        "0f8fad5b-d9cb-469f-a165-70867728950e",
        "--file",
        "b.json",
    ]);
    assert_eq!(code(&out), 2);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot be used with"), "{err}");
}

#[test]
fn account_rules_enable_loosen_takes_three_modes() {
    let env = Env::new(&[]);
    let out = env.saiife(&["account-rules", "enable", "--loosen", "sometimes"]);
    assert_eq!(code(&out), 2);
    let err = String::from_utf8_lossy(&out.stderr);
    for m in ["signed", "local", "never"] {
        assert!(err.contains(m), "{m} missing: {err}");
    }
}

/// `--yes` alone never pins a chain; the typed fingerprint does.
#[test]
fn account_rules_enable_yes_without_fingerprint_refuses() {
    let env = Env::new(&[]);
    for verb in ["enable", "repin"] {
        let out = env.saiife(&["account-rules", verb, "--yes"]);
        assert_eq!(code(&out), 2, "{verb}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("--fingerprint"), "{verb}: {err}");
    }
    let out = env.saiife(&["account-rules", "enable", "--help"]);
    let text = stdout(&out);
    assert!(text.contains("--fingerprint"), "{text}");
}

#[cfg(all(unix, debug_assertions))]
#[path = "common/approvals_world.rs"]
mod approvals_world;

#[cfg(all(unix, debug_assertions))]
mod world {
    use super::approvals_world::*;
    use super::common::daemon::own_group;
    use std::fs;
    use std::process::Output;
    use std::time::Duration;

    /// The world, the own user in `[admin] groups` when `admin`.
    fn rules_world(admin: bool) -> World {
        let w = world();
        let mut text = config_text(w.path(), w.m.port, "");
        if admin {
            text = text.replace(
                "[approval]",
                &format!("[admin]\ngroups = [{:?}]\n\n[approval]", own_group()),
            );
        }
        fs::write(w.path().join("etc/config.toml"), &text).unwrap();
        *w.ctx.policy.lock().unwrap() = policy_of(w.path(), w.m.port, &text);
        w.ctx
            .account_rules
            .set_request_wait(Duration::from_millis(300));
        w
    }

    fn rules(w: &World, args: &[&str]) -> Output {
        w.cli("account-rules", args)
    }

    fn all(o: &Output) -> String {
        stdout(o) + &stderr(o)
    }

    fn is_root() -> bool {
        rustix::process::geteuid().is_root()
    }

    /// What changes the system config of a locked host needs root, before
    /// anything is asked of the daemon or the hub.
    #[test]
    fn account_rules_config_changes_need_root_on_a_locked_host() {
        if is_root() {
            return;
        }
        let w = rules_world(true);
        let before = fs::read(w.path().join("etc/config.toml")).unwrap();
        for verb in ["enable", "repin", "disable", "create", "accept"] {
            let args: &[&str] = match verb {
                "create" | "accept" => &[verb],
                "disable" => &[verb, "--yes"],
                _ => &[verb, "--yes", "--fingerprint", "aaaaa-aaaaa-aaaaa-aaaaa"],
            };
            let o = rules(&w, args);
            assert_eq!(o.status.code(), Some(2), "{verb}: {}", all(&o));
            let text = all(&o);
            assert!(
                text.contains(&format!("sudo saiife account-rules {verb}")),
                "{verb}: {text}"
            );
        }
        assert_eq!(fs::read(w.path().join("etc/config.toml")).unwrap(), before);
    }

    #[test]
    fn account_rules_status_off() {
        let w = rules_world(true);
        let o = rules(&w, &["status", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", all(&o));
        let v: serde_json::Value = serde_json::from_str(stdout(&o).trim()).unwrap();
        assert_eq!(v["enabled"], false, "{v}");
        assert_eq!(v["stale"], false, "{v}");
        assert!(v.get("ok").is_none() && v.get("id").is_none(), "{v}");
        let o = rules(&w, &["status"]);
        assert_eq!(o.status.code(), Some(0), "{}", all(&o));
        assert!(stdout(&o).contains("account rules: off"), "{}", all(&o));
    }

    #[test]
    fn account_rules_are_for_admins_only() {
        let w = rules_world(false);
        let o = rules(&w, &["status"]);
        assert_eq!(o.status.code(), Some(2), "{}", all(&o));
        assert!(all(&o).contains("[admin] groups"), "{}", all(&o));
    }

    #[test]
    fn account_rules_accept_without_rules_is_refused() {
        let w = rules_world(true);
        let o = rules(&w, &["accept"]);
        assert_eq!(o.status.code(), Some(2), "{}", all(&o));
        // Accept needs root on a locked host, before the daemon is asked.
        let want = if is_root() {
            "not enabled"
        } else {
            "sudo saiife account-rules accept"
        };
        assert!(all(&o).contains(want), "{}", all(&o));
    }

    /// No hub link: the bundle is read, then the probe times out (exit 5,
    /// "try again"), and nothing is signed.
    #[test]
    fn account_rules_sign_without_the_hub_says_try_again() {
        let w = rules_world(true);
        let file = w.path().join("bundle.json");
        fs::write(
            &file,
            r#"{"version":1,"min_saiife":"0.1.0","guard":{"packs":["core.git"]}}"#,
        )
        .unwrap();
        let o = rules(&w, &["sign", "--file", file.to_str().unwrap(), "--yes"]);
        assert_eq!(o.status.code(), Some(5), "{}", all(&o));
        assert!(all(&o).contains("try again"), "{}", all(&o));
    }

    #[test]
    fn account_rules_sign_refuses_an_invalid_bundle() {
        let w = rules_world(true);
        let file = w.path().join("bundle.json");
        fs::write(&file, r#"{"version":2,"min_saiife":"0.1.0"}"#).unwrap();
        let o = rules(&w, &["sign", "--file", file.to_str().unwrap(), "--yes"]);
        assert_eq!(o.status.code(), Some(2), "{}", all(&o));
        assert!(all(&o).contains("version"), "{}", all(&o));
    }

    #[test]
    fn account_rules_drafts_without_the_hub_say_try_again() {
        let w = rules_world(true);
        let o = rules(&w, &["sign"]);
        assert_eq!(o.status.code(), Some(5), "{}", all(&o));
        assert!(all(&o).contains("try again"), "{}", all(&o));
    }
}
