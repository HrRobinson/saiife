//! The one next step `saiife doctor` ends with (first-run design): a problem
//! to fix, else the setup, touch or audit command that moves the user on.

use std::path::Path;

use saiife_agents::config::CONFIG_REL;

use crate::text::sanitize;

/// What is known about the security key.
#[allow(dead_code)]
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

    #[test]
    fn locked_all_pass_says_all_good() {
        let s = next_step(None, &ctx(true, true, TouchState::Enrolled));
        assert_eq!(s, "all good");
    }
}
