//! `saiife setup`'s `approval` step end to end (first-run spec, "The
//! approval step (phase 1 …)" and phase 2): without a reachable daemon or
//! broker the machine is told how to try one approval and never to enrol a key; against the
//! in-process locked daemon of tests/touch_cmd.rs a soft key that is not
//! enrolled gets `saiife touch enrol`, and an enrolled one `saiife touch test`.

#[cfg(all(unix, debug_assertions))]
#[path = "common/approvals_world.rs"]
mod approvals_world;
mod common;

use common::{absent_system_config, stderr, stdout, Env};

/// The step's line without a person and without a running personal broker
/// (first-run phase 2: the broker's flow replaced phase 1's row 4 wherever
/// the personal broker is the machine's daemon).
const ROW4: &str = "try one real approval: start the personal broker (saiife daemon --user), then run saiife setup in a terminal";

/// The `  approval  ` line of setup's text output.
fn approval_line(text: &str) -> &str {
    text.lines()
        .find_map(|l| l.strip_prefix("  approval  "))
        .unwrap_or_else(|| panic!("no approval step line: {text}"))
}

#[test]
fn setup_without_daemon_prints_row4_or_enrol_never() {
    let env = Env::new(&["claude"]);
    let absent = absent_system_config(env.root());
    // Without and (debug builds) with key support: no daemon and no broker
    // can be reached, so it is row 4 either way.
    let mut runs = vec![None];
    if cfg!(debug_assertions) {
        runs.push(Some(env.root().join("soft-key.json")));
    }
    for soft in runs {
        let mut cmd = env.command_in(env.root(), &["setup", "--yes", "--no-demo"]);
        cmd.env("SAIIFE_TEST_SYSTEM_CONFIG", &absent)
            .stdin(std::process::Stdio::null());
        match &soft {
            Some(p) => cmd.env("SAIIFE_TEST_TOUCH_SOFT", p),
            None => cmd.env_remove("SAIIFE_TEST_TOUCH_SOFT"),
        };
        let start = std::time::Instant::now();
        let out = cmd.output().unwrap();
        let text = stdout(&out);
        assert_eq!(
            approval_line(&text),
            ROW4,
            "{soft:?}: {text}{}",
            stderr(&out)
        );
        assert!(!text.contains("touch enrol"), "{soft:?}: {text}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    }
}

#[test]
fn setup_json_puts_the_approval_line_in_the_step() {
    let env = Env::new(&["claude"]);
    let mut cmd = env.command_in(env.root(), &["setup", "--yes", "--no-demo", "--json"]);
    cmd.env(
        "SAIIFE_TEST_SYSTEM_CONFIG",
        absent_system_config(env.root()),
    );
    let out = cmd.output().unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&stdout(&out)).unwrap_or_else(|e| panic!("{e}: {}", stdout(&out)));
    let step = &v["steps"][6];
    assert_eq!(step["id"], "approval");
    assert_eq!(step["status"], "skipped");
    assert_eq!(step["line"], ROW4);
    // Guarded, no key to enrol: the audit is the next step.
    assert_eq!(v["next_step"], "saiife audit", "{v:#}");
}

/// Against the in-process locked daemon (debug builds: the soft key seam).
#[cfg(all(unix, debug_assertions))]
mod with_daemon {
    use super::{approval_line, stderr, stdout};
    use crate::approvals_world::*;
    use crate::common::daemon::own_user;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use saiife_touch::soft::SoftAuthenticator;
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    /// The world, with the own user an approver (who may manage touch devices).
    fn touch_world() -> World {
        let w = world();
        let text = config_text(w.path(), w.m.port, "").replace(
            "approvers = [\"boss\"]",
            &format!("approvers = [\"boss\", {:?}]", own_user()),
        );
        *w.ctx.policy.lock().unwrap() = policy_of(w.path(), w.m.port, &text);
        w
    }

    /// A new soft key file at `p` (the seam's format).
    fn soft_key(p: &Path) -> PathBuf {
        let (_, pkcs8, id, counter) = SoftAuthenticator::new_es256().parts();
        let f = json!({
            "alg": "es256",
            "pkcs8": URL_SAFE_NO_PAD.encode(pkcs8),
            "credential_id": URL_SAFE_NO_PAD.encode(id),
            "counter": counter,
        });
        std::fs::write(p, f.to_string()).unwrap();
        p.to_path_buf()
    }

    /// `saiife setup --yes --no-demo` in the world's project: the daemon
    /// found as the host's system config (`SAIIFE_TEST_SYSTEM_CONFIG`).
    fn setup(w: &World, key: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_saiife"))
            .env_clear()
            .env("HOME", w.path().join("home"))
            .env("XDG_RUNTIME_DIR", w.path().join("no-runtime"))
            .env("PATH", "/usr/bin:/bin")
            .env("SAIIFE_DATA_DIR", w.path().join("data"))
            .env("SAIIFE_AUDIT_DIR", w.path().join("audit"))
            .env("SAIIFE_TEST_PKTTYAGENT", w.path().join("no-pkttyagent"))
            .env(
                "SAIIFE_TEST_SYSTEM_CONFIG",
                w.path().join("etc/config.toml"),
            )
            .env("SAIIFE_TEST_TOUCH_SOFT", key)
            .stdin(Stdio::null())
            .args(["setup", "--yes", "--no-demo"])
            .current_dir(w.path().join("project"))
            .output()
            .unwrap()
    }

    #[test]
    fn no_key_enrolled_says_enrol() {
        let w = touch_world();
        let key = soft_key(&w.path().join("soft.json"));
        let out = setup(&w, &key);
        let text = stdout(&out);
        assert_eq!(
            approval_line(&text),
            "enrol a security key for approvals: saiife touch enrol",
            "{text}{}",
            stderr(&out)
        );
    }

    #[test]
    fn enrolled_key_without_tty_says_touch_test() {
        let w = touch_world();
        let key = soft_key(&w.path().join("soft.json"));
        let o = w
            .cli_cmd("touch", &["enrol", "--label", "key1"])
            .env("SAIIFE_TEST_TOUCH_SOFT", &key)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
        let out = setup(&w, &key);
        let text = stdout(&out);
        assert_eq!(
            approval_line(&text),
            "run: saiife touch test",
            "{text}{}",
            stderr(&out)
        );
    }
}
