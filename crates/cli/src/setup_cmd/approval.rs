//! Setup step `approval` (first-run spec, "The approval step (phase 1 …)").
//! It runs a real approval only where the machine already supports one,
//! and otherwise prints one next step. Rows, first match wins:
//!
//! 1. Locked mode, this user is an approver, `[guard] ask` names a rule:
//!    how to see and approve a parked command. Nothing is created.
//! 2. A security key is enrolled: offer one real `saiife touch test`.
//! 3. Key support and a reachable daemon or broker, but no key: enrol one.
//! 4. Anything else: approvals come with the personal broker.
//!
//! The step never fakes an approval and never creates a request.
//!
//! Phase 2: on a host whose daemon is the personal broker (developer mode)
//! the step is [`super::approval_demo`] instead: one real approval.

use std::sync::OnceLock;
use std::time::Duration;

use saiife_system::layout::CONFIG;
use saiife_system::Layout;

use super::{Asker, Ctx, StepResult, StepStatus};
use crate::next_step::{touch_state_for, TouchState};

/// How long the daemon or broker has to answer `touch.list`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

const LINE_APPROVER: &str =
    "approvals: run saiife approvals to see parked commands; approve with saiife approve <id>";
const QUESTION: &str = "Touch your key now to check it works?";
const LINE_TOUCH_TEST: &str = "run: saiife touch test";
const LINE_TOUCH_OK: &str = "your key works for approvals (saiife touch test passed)";
const LINE_TOUCH_FAILED: &str = "the touch test failed (see above); try again: saiife touch test";
const LINE_ENROL: &str = "enrol a security key for approvals: saiife touch enrol";
const LINE_LATER: &str = "approvals for agent commands need the personal broker (saiife daemon --user); for now see what is blocked: saiife packs";

/// The spec table's row for this machine (1-4): the first that matches.
pub fn row(locked_approver_ask: bool, touch: TouchState) -> u8 {
    match (locked_approver_ask, touch) {
        (true, _) => 1,
        (false, TouchState::Enrolled) => 2,
        (false, TouchState::NoKey) => 3,
        (false, TouchState::Unreachable | TouchState::NoSupport) => 4,
    }
}

/// The key's state, probed once per run: the step and setup's `Next:`
/// line share it, so setup waits for the daemon at most once. Without key
/// support (the `platform` step's answer) nothing is probed.
pub fn touch(ctx: &Ctx) -> TouchState {
    static STATE: OnceLock<TouchState> = OnceLock::new();
    *STATE.get_or_init(|| touch_state_for(ctx.key_support, None, PROBE_TIMEOUT))
}

pub fn step(ctx: &Ctx, ask: &mut dyn Asker) -> StepResult {
    // Phase 2: wherever the personal broker is this machine's daemon, one
    // real approval with it replaces the rows below.
    if !ctx.locked {
        if let Some(target) = super::approval_demo::personal_target() {
            let mut flow =
                super::approval_demo::Real::new(target, ctx.exe.clone(), std::env::temp_dir());
            let interactive = ctx.interactive;
            let mut show = |l: &str| {
                if interactive {
                    outln!("      {}", crate::text::sanitize(l));
                }
            };
            return super::approval_demo::run(interactive, ask, &mut flow, &mut show);
        }
    }
    // Row 1 needs no probe: a locked approver is told how to approve.
    let approver = locked_approver_ask(ctx);
    let state = if approver {
        TouchState::NoSupport
    } else {
        touch(ctx)
    };
    step_for(ctx, ask, row(approver, state), &touch_test)
}

/// The step for `row`; `test` runs `saiife touch test` and says whether it passed.
fn step_for(ctx: &Ctx, ask: &mut dyn Asker, row: u8, test: &dyn Fn(&Ctx) -> bool) -> StepResult {
    let (status, line) = match row {
        1 => (StepStatus::Done, LINE_APPROVER),
        2 if ctx.interactive && ask.yes_no(QUESTION, true) => {
            if test(ctx) {
                (StepStatus::Done, LINE_TOUCH_OK)
            } else {
                (StepStatus::Failed, LINE_TOUCH_FAILED)
            }
        }
        2 => (StepStatus::Skipped, LINE_TOUCH_TEST),
        3 => (StepStatus::Skipped, LINE_ENROL),
        _ => (StepStatus::Skipped, LINE_LATER),
    };
    StepResult {
        id: "approval",
        status,
        line: line.into(),
    }
}

/// `saiife touch test`, on the terminal (the key's prompts go to the person).
fn touch_test(ctx: &Ctx) -> bool {
    std::process::Command::new(&ctx.exe)
        .args(["touch", "test"])
        .status()
        .is_ok_and(|s| s.success())
}

/// Row 1: locked mode, `[guard] ask` names a rule, and this user is in
/// `[approval] approvers` (by name or `group:`). Read-only; any failure to
/// read is "no".
fn locked_approver_ask(ctx: &Ctx) -> bool {
    if !ctx.locked {
        return false;
    }
    let layout = ctx
        .system_root
        .clone()
        .map(Layout::under)
        .unwrap_or_else(Layout::system);
    let Ok(loaded) = saiife_policy::load_system(&layout.at(CONFIG)) else {
        return false;
    };
    let cfg = &loaded.config;
    !cfg.guard.ask.is_empty() && is_approver(&cfg.approval.approvers)
}

/// Whether the running user is one of `approvers`, as the daemon matches a
/// peer: a user entry by name, a `group:<g>` entry by the user's groups.
#[cfg(unix)]
fn is_approver(approvers: &[String]) -> bool {
    use saiife_policy::Directory as _;
    let dir = saiife_policy::Getent;
    let Some(name) = dir.name_of(rustix::process::getuid().as_raw()) else {
        return false;
    };
    listed(&dir, approvers, &name)
}

#[cfg(windows)]
fn is_approver(approvers: &[String]) -> bool {
    let Some(name) = crate::win_locked::own_account_name() else {
        return false;
    };
    listed(&saiife_policy::WinDirectory::system(), approvers, &name)
}

#[cfg(not(any(unix, windows)))]
fn is_approver(_approvers: &[String]) -> bool {
    false
}

/// Whether `name` is in `approvers`, its groups looked up in `dir` only
/// when a `group:` entry asks.
#[cfg(any(unix, windows))]
fn listed(dir: &dyn saiife_policy::Directory, approvers: &[String], name: &str) -> bool {
    let mut groups: Option<Vec<String>> = None;
    approvers.iter().any(|a| match a.strip_prefix("group:") {
        Some(g) => groups
            .get_or_insert_with(|| dir.groups_of(name))
            .iter()
            .any(|x| x == g),
        None => saiife_policy::users::names_account(dir, a, name),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn rows_first_match_wins() {
        assert_eq!(row(true, TouchState::Enrolled), 1);
        assert_eq!(row(false, TouchState::Enrolled), 2);
        assert_eq!(row(false, TouchState::NoKey), 3);
        assert_eq!(row(false, TouchState::Unreachable), 4);
        assert_eq!(row(false, TouchState::NoSupport), 4);
    }

    fn ctx(interactive: bool) -> Ctx {
        Ctx {
            cwd: PathBuf::from("."),
            interactive,
            json: !interactive,
            locked: false,
            system_root: None,
            exe: PathBuf::new(),
            builtin: Vec::new(),
            agents: Vec::new(),
            key_support: true,
            judge: Box::new(|_| None),
        }
    }

    /// Answers `answer` and counts the questions.
    struct Says(bool, usize);

    impl Asker for Says {
        fn yes_no(&mut self, question: &str, default_yes: bool) -> bool {
            assert_eq!(question, QUESTION);
            assert!(default_yes);
            self.1 += 1;
            self.0
        }
    }

    /// `step_for` with a touch test that passes when `passes`; the number
    /// of questions and of touch tests run.
    fn run(interactive: bool, row: u8, answer: bool, passes: bool) -> (StepResult, usize, usize) {
        let ran = Cell::new(0);
        let test = |_: &Ctx| {
            ran.set(ran.get() + 1);
            passes
        };
        let mut ask = Says(answer, 0);
        let r = step_for(&ctx(interactive), &mut ask, row, &test);
        (r, ask.1, ran.get())
    }

    #[test]
    fn row_lines() {
        let (r, asked, ran) = run(true, 1, true, true);
        assert_eq!((r.id, r.status), ("approval", StepStatus::Done));
        assert_eq!((asked, ran), (0, 0), "row 1 creates nothing");
        assert_eq!(r.line, LINE_APPROVER);
        let (r, _, _) = run(true, 3, true, true);
        assert_eq!(r.status, StepStatus::Skipped);
        assert_eq!(r.line, LINE_ENROL);
        let (r, _, _) = run(true, 4, true, true);
        assert_eq!(r.status, StepStatus::Skipped);
        assert_eq!(r.line, LINE_LATER);
    }

    #[test]
    fn touch_test_runs_only_when_interactive_and_wanted() {
        // No person (json, --yes or no TTY): no question, no spawn.
        let (r, asked, ran) = run(false, 2, true, true);
        assert_eq!((r.status, asked, ran), (StepStatus::Skipped, 0, 0));
        assert_eq!(r.line, LINE_TOUCH_TEST);
        // The person says no.
        let (r, asked, ran) = run(true, 2, false, true);
        assert_eq!((r.status, asked, ran), (StepStatus::Skipped, 1, 0));
        assert_eq!(r.line, LINE_TOUCH_TEST);
        // Yes: one real touch, its result is the step's.
        let (r, asked, ran) = run(true, 2, true, true);
        assert_eq!((r.status, asked, ran), (StepStatus::Done, 1, 1));
        assert_eq!(r.line, LINE_TOUCH_OK);
        let (r, _, ran) = run(true, 2, true, false);
        assert_eq!((r.status, ran), (StepStatus::Failed, 1));
        assert_eq!(r.line, LINE_TOUCH_FAILED);
    }

    #[test]
    fn developer_mode_is_never_row_1() {
        assert!(!locked_approver_ask(&ctx(false)));
    }
}
