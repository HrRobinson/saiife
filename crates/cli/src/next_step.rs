//! The one next step `saiife doctor` ends with (first-run design): a problem
//! to fix, else the setup, touch or audit command that moves the user on.

use std::path::Path;
use std::time::Duration;

use saiife_agents::config::CONFIG_REL;

use crate::text::sanitize;

/// What is known about the security key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchState {
    /// This build or machine has no key support.
    NoSupport,
    /// Support exists but the key state could not be read.
    Unreachable,
    /// Support exists and no key is enrolled.
    NoKey,
    Enrolled,
}

pub struct NextCtx {
    pub locked: bool,
    pub guarded: bool,
    pub touch: TouchState,
}

/// The single next step: a one-line command or `fix: ...`, safe to print.
pub fn next_step(report: Option<&saiife_system::doctor::Report>, ctx: &NextCtx) -> String {
    if let Some(c) = report.and_then(|r| r.first_problem()) {
        let line = if c.detail.is_empty() {
            format!("fix: {}", c.title)
        } else {
            format!("fix: {}: {}", c.title, c.detail)
        };
        return sanitize(&line);
    }
    if !ctx.guarded {
        return "saiife setup".into();
    }
    if ctx.touch == TouchState::NoKey {
        return "saiife touch enrol".into();
    }
    if ctx.locked {
        "all good"
    } else {
        "saiife audit"
    }
    .into()
}

/// The project at or above `cwd` is guarded: it has a config or an integrity record.
pub fn guarded(cwd: &Path) -> bool {
    let root = crate::project::project_root(cwd);
    root.join(CONFIG_REL).is_file() || crate::project::has_record(&root)
}

/// Whether a security key can be used here: in-process or a working helper
/// is yes; a broken or missing helper is no. `saiife setup` and `saiife
/// doctor` both decide by this, so they never disagree.
pub(crate) fn key_usable(s: &crate::touch_cmd::KeySupport) -> bool {
    use crate::touch_cmd::KeySupport;
    match s {
        KeySupport::Soft | KeySupport::InProcess | KeySupport::Helper { .. } => true,
        KeySupport::HelperBroken(_) | KeySupport::None => false,
    }
}

/// The security key's state for the next step and setup's approval step.
/// `NoSupport` when `has_support` is false ([`key_usable`]); else the
/// `touch.list` call `saiife touch ls` makes, to the locked daemon or the
/// personal broker (`system_config`: as `--system-config`), connect and
/// answer both bounded by `timeout`: no answer is `Unreachable`, no device
/// `NoKey`, one or more `Enrolled`. It never waits longer than `timeout`
/// for the daemon.
pub(crate) fn touch_state_for(
    has_support: bool,
    system_config: Option<&Path>,
    timeout: Duration,
) -> TouchState {
    if !has_support {
        return TouchState::NoSupport;
    }
    probe(system_config, timeout)
}

#[cfg(any(unix, windows))]
fn probe(system_config: Option<&Path>, timeout: Duration) -> TouchState {
    match crate::broker::resolve_here(system_config) {
        Ok(t) => listed(&t, timeout),
        Err(_) => TouchState::Unreachable,
    }
}

#[cfg(not(any(unix, windows)))]
fn probe(_system_config: Option<&Path>, _timeout: Duration) -> TouchState {
    TouchState::Unreachable
}

/// `touch.list {all: false}` on `t`, one deadline for the connect and the answer.
#[cfg(any(unix, windows))]
fn listed(t: &crate::broker::Target, timeout: Duration) -> TouchState {
    use serde_json::{Map, Value};
    let deadline = std::time::Instant::now() + timeout;
    let Ok(mut c) = crate::broker::connect(t, deadline) else {
        return TouchState::Unreachable;
    };
    let mut args = Map::new();
    args.insert("all".into(), Value::Bool(false));
    let Ok(ans) = c.call_answer(saiife_ipc::msg::OP_TOUCH_LIST, args, deadline) else {
        return TouchState::Unreachable;
    };
    if ans.get("ok") != Some(&Value::Bool(true)) {
        return TouchState::Unreachable;
    }
    match ans.get("credentials").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => TouchState::Enrolled,
        _ => TouchState::NoKey,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiife_system::doctor::{Check, Report, Status};

    fn ctx(locked: bool, guarded: bool, touch: TouchState) -> NextCtx {
        NextCtx {
            locked,
            guarded,
            touch,
        }
    }

    #[test]
    fn problem_beats_context() {
        let r = Report {
            checks: vec![Check::new("x", Status::Fail, "daemon up\x1b", "down")],
        };
        let s = next_step(Some(&r), &ctx(true, false, TouchState::NoKey));
        assert!(
            s.starts_with("fix: daemon up") && s.ends_with(": down"),
            "{s}"
        );
        assert!(!s.contains('\x1b'), "{s}");
    }

    #[test]
    fn unguarded_says_setup() {
        let s = next_step(None, &ctx(false, false, TouchState::NoKey));
        assert_eq!(s, "saiife setup");
    }

    #[test]
    fn no_key_says_enrol() {
        let s = next_step(None, &ctx(false, true, TouchState::NoKey));
        assert_eq!(s, "saiife touch enrol");
    }

    #[test]
    fn unreachable_never_says_enrol() {
        for t in [TouchState::Unreachable, TouchState::NoSupport] {
            assert_eq!(next_step(None, &ctx(false, true, t)), "saiife audit");
        }
    }

    /// A daemon that takes the connection but never answers: the probe
    /// gives up at the deadline, as `Unreachable`, and never hangs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_silent_daemon_is_unreachable_within_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join(saiife_ipc::msg::SOCKET_NAME);
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let t = crate::broker::Target::Locked {
            config: dir.path().join("config.toml"),
            socket_dir: dir.path().to_path_buf(),
            owner_uid: rustix::process::getuid().as_raw(),
        };
        let start = std::time::Instant::now();
        let state = listed(&t, Duration::from_millis(500));
        let took = start.elapsed();
        assert_eq!(state, TouchState::Unreachable);
        assert!(
            took >= Duration::from_millis(400),
            "it gave up early: {took:?}"
        );
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn no_usable_support_never_probes() {
        let start = std::time::Instant::now();
        let s = touch_state_for(false, None, Duration::from_secs(30));
        assert_eq!(s, TouchState::NoSupport);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_broken_helper_is_no_support() {
        use crate::touch_cmd::KeySupport;
        assert!(key_usable(&KeySupport::InProcess));
        assert!(!key_usable(&KeySupport::HelperBroken("old".into())));
        assert!(!key_usable(&KeySupport::None));
    }

    #[test]
    fn locked_all_pass_says_all_good() {
        let s = next_step(None, &ctx(true, true, TouchState::Enrolled));
        assert_eq!(s, "all good");
    }
}
