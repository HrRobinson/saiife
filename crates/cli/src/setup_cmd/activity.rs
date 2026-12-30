//! Setup step `activity` (T-R1, spec §5.4): the owner's opt-in to
//! content-free activity counts for their saiife account.
//!
//! Nothing on the machine says it is paired with the hosted hub (`--hub` is
//! a flag of `saiife workspace serve`), so the step asks only when the daemon
//! has at least one paired Workspace device; otherwise it is skipped with a
//! one-line hint. Without a person (`--yes`, `--json`, no TTY) it never turns
//! activity on (TR1-7): consent needs a human answer. So the step reads its
//! own answer ([`crate::activity_cfg::consent`]) instead of the setup
//! `Asker`, whose end of input is the default: here end of input and a read
//! error are no; only an empty line takes the default, yes.

use super::{Asker, Ctx, StepResult, StepStatus};

#[cfg(unix)]
const LINE_NO_HUB: &str =
    "activity counts: after you pair workspace.saiife.com, run: saiife workspace activity on";
#[cfg(unix)]
const LINE_RUN: &str = "run: saiife workspace activity on";
#[cfg(unix)]
const LINE_NO: &str = "activity counts stay off; later: saiife workspace activity on";

/// What the machine says before the step asks anything.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// No paired Workspace device (or no daemon to ask).
    NoHub,
    /// A hub target is there already, by this name.
    On(String),
    Off,
}

#[cfg(not(unix))]
pub fn step(_ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    StepResult {
        id: "activity",
        status: StepStatus::Skipped,
        line: "activity counts need the Workspace link (Linux, macOS)".into(),
    }
}

#[cfg(unix)]
pub fn step(ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    use crate::activity_cfg::{set, ApplyError};
    let (target, found) = match probe(ctx) {
        Some((t, p)) => (Some(t), p),
        None => (None, Probe::NoHub),
    };
    // The question on stderr, the answer from stdin, as the setup `Asker`.
    let mut err = std::io::stderr();
    let mut input = std::io::stdin().lock();
    step_for(ctx, &mut err, &mut input, found, &mut || match &target {
        Some(t) => set(t, true),
        None => Err(ApplyError::Failed("no daemon to change".into())),
    })
}

/// The daemon's target and what it says: the config's hub target, then
/// whether any Workspace device is paired. `None` when there is no daemon
/// to ask or its config cannot be read.
#[cfg(unix)]
fn probe(ctx: &Ctx) -> Option<(crate::broker::Target, Probe)> {
    use saiife_system::layout::CONFIG;
    use saiife_system::Layout;
    use serde_json::{Map, Value};
    use std::time::Duration;

    let flag = ctx
        .system_root
        .clone()
        .filter(|_| ctx.locked)
        .map(|r| Layout::under(r).at(CONFIG));
    let target = crate::broker::resolve_here(flag.as_deref()).ok()?;
    let text = std::fs::read_to_string(target.config()).ok()?;
    if let Ok(Some(name)) = crate::activity_cfg::hub_target(&text) {
        return Some((target, Probe::On(name)));
    }
    let devices = crate::secret_cmd::linux::call_within(
        &target,
        saiife_ipc::msg::OP_WORKSPACE_DEVICES,
        Map::new(),
        Duration::from_secs(2),
    )
    .ok()?;
    let paired = devices
        .get("devices")
        .and_then(Value::as_array)
        .is_some_and(|d| !d.is_empty());
    Some((target, if paired { Probe::Off } else { Probe::NoHub }))
}

/// The step for `probe`; `set` turns activity on and says what happened.
#[cfg(unix)]
fn step_for(
    ctx: &Ctx,
    out: &mut dyn std::io::Write,
    input: &mut dyn std::io::BufRead,
    probe: Probe,
    set: &mut dyn FnMut() -> Result<String, crate::activity_cfg::ApplyError>,
) -> StepResult {
    use crate::activity_cfg::{consent, ApplyError};
    let (status, line) = match probe {
        Probe::NoHub => (StepStatus::Skipped, LINE_NO_HUB.to_string()),
        Probe::On(name) => (
            StepStatus::Done,
            format!("activity counts are on (target {name})"),
        ),
        Probe::Off if !ctx.interactive => (StepStatus::Skipped, LINE_RUN.to_string()),
        Probe::Off if !consent(out, input) => (StepStatus::Skipped, LINE_NO.to_string()),
        Probe::Off => match set() {
            Ok(m) => (StepStatus::Done, m),
            // Not root on a locked host: the line says how; setup did not fail.
            Err(ApplyError::NeedsRoot(m)) => (StepStatus::Skipped, m),
            Err(ApplyError::Failed(m) | ApplyError::NotConfirmed(m)) => (StepStatus::Failed, m),
        },
    };
    StepResult {
        id: "activity",
        status,
        line,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::activity_cfg::{ApplyError, QUESTION};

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
            key_support: false,
            judge: Box::new(|_| None),
        }
    }

    /// `step_for` with `typed` on stdin and a `set` that answers `result`;
    /// the step, the number of questions and of writes.
    fn run(
        interactive: bool,
        probe: Probe,
        typed: &str,
        result: fn() -> Result<String, ApplyError>,
    ) -> (StepResult, usize, usize) {
        let mut sets = 0;
        let mut set = || {
            sets += 1;
            result()
        };
        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(typed.as_bytes().to_vec());
        let r = step_for(&ctx(interactive), &mut out, &mut input, probe, &mut set);
        let asked = String::from_utf8(out)
            .unwrap()
            .matches(&format!("{QUESTION} [Y/n] "))
            .count();
        (r, asked, sets)
    }

    fn on() -> Result<String, ApplyError> {
        Ok("activity counts are on (target saiife-activity)".into())
    }

    #[test]
    fn activity_step_non_interactive_never_enables() {
        // Even a typed "yes" is never asked for, and nothing is written.
        let (r, asked, sets) = run(false, Probe::Off, "y\n", on);
        assert_eq!((r.id, r.status), ("activity", StepStatus::Skipped));
        assert_eq!((asked, sets), (0, 0));
        assert_eq!(r.line, "run: saiife workspace activity on");
    }

    #[test]
    fn activity_step_yes_enables() {
        // An empty line takes the default, yes; so does a typed yes.
        for typed in ["\n", "y\n", "yes\n"] {
            let (r, asked, sets) = run(true, Probe::Off, typed, on);
            assert_eq!(
                (r.status, asked, sets),
                (StepStatus::Done, 1, 1),
                "{typed:?}"
            );
            assert_eq!(r.line, "activity counts are on (target saiife-activity)");
        }
        // No: nothing written.
        let (r, asked, sets) = run(true, Probe::Off, "n\n", on);
        assert_eq!((r.status, asked, sets), (StepStatus::Skipped, 1, 0));
        assert_eq!(r.line, LINE_NO);
        // Yes, but not root: skipped with the sudo line, setup does not fail.
        let (r, _, _) = run(true, Probe::Off, "\n", || {
            Err(ApplyError::NeedsRoot(
                "run it as root: sudo saiife workspace activity on".into(),
            ))
        });
        assert_eq!(r.status, StepStatus::Skipped);
        assert!(
            r.line.contains("sudo saiife workspace activity on"),
            "{}",
            r.line
        );
        let (r, _, _) = run(true, Probe::Off, "\n", || {
            Err(ApplyError::Failed("would not load".into()))
        });
        assert_eq!(r.status, StepStatus::Failed);
        // Already on: nothing asked.
        let (r, asked, sets) = run(true, Probe::On("saiife-activity".into()), "\n", on);
        assert_eq!((r.status, asked, sets), (StepStatus::Done, 0, 0));
        assert_eq!(r.line, "activity counts are on (target saiife-activity)");
    }

    #[test]
    fn activity_step_end_of_input_is_no() {
        // Ctrl-D, or a terminal that hung up: no answer is no consent.
        let (r, asked, sets) = run(true, Probe::Off, "", on);
        assert_eq!((r.status, asked, sets), (StepStatus::Skipped, 1, 0));
        assert_eq!(r.line, LINE_NO);
    }

    #[test]
    fn activity_step_no_hub_is_skipped() {
        for interactive in [true, false] {
            let (r, asked, sets) = run(interactive, Probe::NoHub, "y\n", on);
            assert_eq!((r.status, asked, sets), (StepStatus::Skipped, 0, 0));
            assert_eq!(r.line, LINE_NO_HUB);
        }
    }
}
