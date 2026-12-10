//! `saiife setup`: one command from "installed" to "this project is guarded"
//! (first-run spec, "saiife setup"). Steps, in order: `platform`, `agents`,
//! `guard`, `packs`, `rules`, `demo`, `approval`, `activity`, then one
//! `Next:` line.
//! Each step prints one status line; a failed step makes the exit code 1,
//! and the later steps still run.

mod activity;
mod approval;
mod approval_demo;
mod demo;
mod packs;
mod platform;
mod rules;

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use saiife_agents::Agent;
use saiifeguard::Pack;

use crate::init_cmd;

/// The `saiife setup` flags.
pub struct SetupArgs {
    pub agents: Vec<String>,
    pub yes: bool,
    pub no_demo: bool,
    pub json: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepStatus {
    Done,
    Skipped,
    Failed,
}

/// One step's outcome: its id, status and the one line it prints.
#[derive(Debug, serde::Serialize)]
pub struct StepResult {
    pub id: &'static str,
    pub status: StepStatus,
    pub line: String,
}

/// Asks the person a yes/no question. Without a person (`--yes`, `--json`,
/// no TTY) the answer is the default; a step that needs a person to confirm
/// a write checks `ctx.interactive` instead of asking.
pub trait Asker {
    fn yes_no(&mut self, question: &str, default_yes: bool) -> bool;
}

/// The active guard engine's verdict on a shell command: `Some(reason)` when
/// it blocks it, `None` when it allows it.
pub type Judge = Box<dyn Fn(&str) -> Option<String>>;

/// What every step may read.
///
/// Output rule for steps: print previews and prompts only when
/// `interactive` (which already implies `!json`). In non-interactive text
/// mode (`--yes` or no TTY) a step may print its preview lines to stdout
/// only when `!json`. With `json`, nothing goes to stdout: everything the
/// step has to say goes into its `StepResult::line`.
pub struct Ctx {
    pub cwd: PathBuf,
    /// stdin is a TTY, and neither `--yes` nor `--json` was given.
    pub interactive: bool,
    /// `--json`: stdout carries only the one JSON object.
    pub json: bool,
    pub locked: bool,
    pub system_root: Option<PathBuf>,
    /// `std::env::current_exe()`.
    pub exe: PathBuf,
    pub builtin: Vec<Pack>,
    /// The agents resolved in the `agents` step.
    pub agents: Vec<String>,
    pub key_support: bool,
    /// The active guard engine's verdict on a shell command: `Some(reason)`
    /// when it blocks it, `None` when it allows it.
    pub judge: Judge,
}

/// Takes every default without asking.
struct Defaults;

impl Asker for Defaults {
    fn yes_no(&mut self, _question: &str, default_yes: bool) -> bool {
        default_yes
    }
}

/// Asks on the terminal: the question on stderr, the answer from stdin.
/// An empty answer, or end of input, is the default.
struct Terminal;

impl Asker for Terminal {
    fn yes_no(&mut self, question: &str, default_yes: bool) -> bool {
        let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
        loop {
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "{question} {hint} ");
            let _ = err.flush();
            drop(err);
            let mut answer = String::new();
            match std::io::stdin().lock().read_line(&mut answer) {
                Ok(0) | Err(_) => return default_yes,
                Ok(_) => {}
            }
            match answer.trim().to_ascii_lowercase().as_str() {
                "" => return default_yes,
                "y" | "yes" => return true,
                "n" | "no" => return false,
                _ => {}
            }
        }
    }
}

/// `saiife setup`. `system_root`: the hidden `--root` (tests); the real `/`
/// otherwise. `judge`: the active guard engine (see [`Ctx::judge`]).
pub fn run(
    builtin: &[Pack],
    args: SetupArgs,
    system_root: Option<PathBuf>,
    judge: Judge,
) -> ExitCode {
    let Ok(cwd) = std::env::current_dir() else {
        eprintln!("saiife: cannot read the current directory; cd into your project and run `saiife setup` again");
        return ExitCode::from(2);
    };
    let mut steps: Vec<StepResult> = Vec::new();
    let json = args.json;
    let show = |r: &StepResult| {
        if !json {
            print_step(r);
        }
    };

    // 1. platform
    let locked = init_cmd::is_locked(system_root.clone());
    let key_support = platform::key_support();
    let r = StepResult {
        id: "platform",
        status: StepStatus::Done,
        line: platform::line(std::env::consts::OS, locked, key_support),
    };
    show(&r);
    steps.push(r);

    // 2. agents
    let (r, agents) = resolve_agents(&args.agents, saiife_agents::detect::detect_agents);
    show(&r);
    steps.push(r);

    let ctx = Ctx {
        cwd,
        interactive: (std::io::stdin().is_terminal() || interactive_seam())
            && !args.yes
            && !args.json,
        json: args.json,
        locked,
        system_root,
        exe: std::env::current_exe().unwrap_or_default(),
        builtin: builtin.to_vec(),
        agents,
        key_support,
        judge,
    };

    // 3. guard
    let (r, init_lines) = guard(&ctx);
    show(&r);
    if !args.json {
        for l in &init_lines {
            outln!("      {}", crate::text::sanitize(l));
        }
    }
    steps.push(r);

    // 4..7
    let mut terminal = Terminal;
    let mut defaults = Defaults;
    let ask: &mut dyn Asker = if ctx.interactive {
        &mut terminal
    } else {
        &mut defaults
    };
    for r in later_steps(&ctx, args.no_demo, ask)
        .into_iter()
        .chain([activity::step(&ctx, ask)])
    {
        show(&r);
        steps.push(r);
    }

    // The Data Shield offer: not a step, so it never fails setup. Text mode
    // only; `--json` carries steps and `next_step` only.
    #[cfg(target_os = "linux")]
    if !args.json && blind_ready(&ctx.exe) {
        outln!("Data Shield runs here: try the demo dataset in the saiife repository, examples/blind-demo/README.md");
    }

    let next = next_line(&ctx, &steps);
    if args.json {
        let v = serde_json::json!({ "steps": steps, "next_step": next });
        outln!("{v}");
    } else {
        outln!("\nNext: {}", crate::text::sanitize(&next));
    }
    if steps.iter().any(|s| s.status == StepStatus::Failed) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Debug builds only: `SAIIFE_TEST_SETUP_INTERACTIVE=1` makes setup ask its
/// questions on stdin without a TTY, so a test can walk the approval step.
fn interactive_seam() -> bool {
    cfg!(debug_assertions)
        && std::env::var_os("SAIIFE_TEST_SETUP_INTERACTIVE").is_some_and(|v| v == "1")
}

/// `saiife blind status` exits 0 = the Data Shield daemon answers. Its output
/// is discarded, and a status that does not exit within three seconds counts
/// as not answering (the child is killed).
#[cfg(target_os = "linux")]
fn blind_ready(exe: &std::path::Path) -> bool {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let Ok(mut child) = Command::new(exe)
        .args(["blind", "status"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// `  <id>  <line>`.
fn print_step(r: &StepResult) {
    outln!("  {}  {}", r.id, crate::text::sanitize(&r.line));
}

/// Steps `packs`, `rules`, `demo` (unless `--no-demo`) and `approval`, run
/// in that order (each may see what the one before wrote).
fn later_steps(ctx: &Ctx, no_demo: bool, ask: &mut dyn Asker) -> Vec<StepResult> {
    let packs = packs::step(ctx, ask);
    let rules = rules::step(ctx, ask);
    let demo = if no_demo {
        StepResult {
            id: "demo",
            status: StepStatus::Skipped,
            line: "skipped (--no-demo)".into(),
        }
    } else {
        demo::step(ctx, ask)
    };
    let approval = approval::step(ctx, ask);
    vec![packs, rules, demo, approval]
}

/// Step 2: the `--agent` values, validated as `init` validates them, else
/// the supported agents `found` on PATH. The names go to `init` as given.
fn resolve_agents(
    given: &[String],
    found: impl FnOnce() -> Vec<Agent>,
) -> (StepResult, Vec<String>) {
    let mut agents: Vec<Agent> = Vec::new();
    let mut unknown: Vec<&str> = Vec::new();
    let from_flag = !given.is_empty();
    if from_flag {
        for name in given {
            match Agent::from_name(name) {
                Some(a) if !agents.contains(&a) => agents.push(a),
                Some(_) => {}
                None => unknown.push(name),
            }
        }
    } else {
        agents = found();
    }
    let names: Vec<String> = agents.iter().map(|a| a.name().to_string()).collect();
    let result = if !unknown.is_empty() {
        let list: Vec<String> = unknown.iter().map(|n| format!("{n:?}")).collect();
        StepResult {
            id: "agents",
            status: StepStatus::Failed,
            line: format!(
                "unknown agent {} (choose claude, codex or gemini); run `saiife setup --agent claude` with a supported agent",
                list.join(", ")
            ),
        }
    } else if names.is_empty() {
        StepResult {
            id: "agents",
            status: StepStatus::Done,
            line: "no agent found; this project is guarded for when you install one".into(),
        }
    } else {
        let how = if from_flag {
            "given with --agent"
        } else {
            "found on PATH"
        };
        StepResult {
            id: "agents",
            status: StepStatus::Done,
            line: format!("{} ({how})", names.join(", ")),
        }
    };
    (result, names)
}

/// Step 3: the same code as `saiife init` for the resolved agents. Its
/// output lines come back to be shown under the step.
fn guard(ctx: &Ctx) -> (StepResult, Vec<String>) {
    let mut lines: Vec<String> = Vec::new();
    let mut collect = |text: &str| {
        lines.extend(
            text.lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string),
        )
    };
    // The agents step resolved the agents: an empty list means no agent
    // hook, never "whatever is on PATH" (a mistyped --agent must not guard
    // agents the person did not name).
    let opts = init_cmd::RunOpts {
        allow_no_agent: true,
        detect: false,
        quiet_hints: true,
    };
    let outcome = init_cmd::run_with(
        &ctx.builtin,
        &ctx.agents,
        &[],
        ctx.system_root.clone(),
        opts,
        &mut collect,
    );
    let (status, line) = guard_result(&outcome);
    // The PATH warning is in the step line; do not print it twice.
    if let Some(init_cmd::PathProblem::NotOnPath(w) | init_cmd::PathProblem::OtherBinary(w)) =
        &outcome.path_problem
    {
        lines.retain(|l| l.trim() != w.trim());
    }
    (
        StepResult {
            id: "guard",
            status,
            line,
        },
        lines,
    )
}

/// The guard step's status and line for what init did. It never says
/// "guarded" when init warned that the hooks cannot run.
fn guard_result(o: &init_cmd::RunOutcome) -> (StepStatus, String) {
    use init_cmd::PathProblem;
    if o.code != 0 {
        return (
            StepStatus::Failed,
            "could not guard this project (see the error above); fix it, then run `saiife setup` again".into(),
        );
    }
    let done = if o.changed {
        "this project is guarded"
    } else {
        "already set up"
    };
    match &o.path_problem {
        None => (StepStatus::Done, done.into()),
        Some(PathProblem::NotOnPath(w)) => (
            StepStatus::Failed,
            format!("hooks written, but they cannot run: {}", w.trim()),
        ),
        Some(PathProblem::OtherBinary(w)) => (StepStatus::Done, format!("{done}; {}", w.trim())),
    }
}

/// The one next step. A failed step comes first: its line says what went
/// wrong, and `saiife doctor` checks the whole install. Otherwise as
/// `saiife doctor` picks it: the project is guarded when the guard step
/// succeeded; the key's state is the approval step's.
fn next_line(ctx: &Ctx, steps: &[StepResult]) -> String {
    if steps.iter().any(|s| s.status == StepStatus::Failed) {
        return "saiife doctor".into();
    }
    let guarded = steps
        .iter()
        .any(|s| s.id == "guard" && s.status == StepStatus::Done);
    crate::next_step::next_step(
        None,
        &crate::next_step::NextCtx {
            locked: ctx.locked,
            guarded,
            touch: approval::touch(ctx),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn ctx() -> Ctx {
        Ctx {
            cwd: PathBuf::from("."),
            interactive: false,
            json: false,
            locked: false,
            system_root: None,
            exe: PathBuf::new(),
            builtin: Vec::new(),
            agents: Vec::new(),
            key_support: false,
            judge: Box::new(|_| None),
        }
    }

    #[test]
    fn agents_from_flag_are_validated_and_deduped() {
        let (r, a) = resolve_agents(&names(&["claude", "codex", "claude"]), || {
            panic!("no PATH lookup when --agent is given")
        });
        assert_eq!(r.status, StepStatus::Done);
        assert_eq!(a, ["claude", "codex"]);
        assert_eq!(r.line, "claude, codex (given with --agent)");
    }

    #[test]
    fn unknown_agent_fails_the_step_and_keeps_the_known_ones() {
        let (r, a) = resolve_agents(&names(&["nope", "gemini"]), Vec::new);
        assert_eq!(r.status, StepStatus::Failed);
        assert!(r.line.contains("unknown agent \"nope\""), "{}", r.line);
        assert_eq!(a, ["gemini"]);
    }

    #[test]
    fn agents_found_on_path_or_none() {
        let (r, a) = resolve_agents(&[], || vec![Agent::Claude]);
        assert_eq!((r.status, a), (StepStatus::Done, names(&["claude"])));
        assert_eq!(r.line, "claude (found on PATH)");
        let (r, a) = resolve_agents(&[], Vec::new);
        assert!(a.is_empty());
        assert_eq!(r.status, StepStatus::Done);
        assert_eq!(
            r.line,
            "no agent found; this project is guarded for when you install one"
        );
    }

    #[test]
    fn later_steps_keep_their_order_and_no_demo_skips_the_demo() {
        // Hermetic: developer mode (no system config read) and no key
        // support, so the approval step probes no daemon or broker.
        let steps = later_steps(&ctx(), true, &mut Defaults);
        let ids: Vec<&str> = steps.iter().map(|s| s.id).collect();
        assert_eq!(ids, ["packs", "rules", "demo", "approval"]);
        assert_eq!(steps[2].status, StepStatus::Skipped);
        assert_eq!(steps[2].line, "skipped (--no-demo)");
        assert_eq!(steps[3].status, StepStatus::Skipped);
    }

    fn outcome(
        code: u8,
        changed: bool,
        path_problem: Option<init_cmd::PathProblem>,
    ) -> init_cmd::RunOutcome {
        init_cmd::RunOutcome {
            code,
            changed,
            path_problem,
        }
    }

    #[test]
    fn guard_line_follows_what_init_did() {
        use init_cmd::PathProblem::{NotOnPath, OtherBinary};
        assert_eq!(
            guard_result(&outcome(0, true, None)),
            (StepStatus::Done, "this project is guarded".into())
        );
        assert_eq!(
            guard_result(&outcome(0, false, None)),
            (StepStatus::Done, "already set up".into())
        );
        assert_eq!(guard_result(&outcome(1, true, None)).0, StepStatus::Failed);
        let (status, line) = guard_result(&outcome(0, true, Some(NotOnPath("WARNING: x".into()))));
        assert_eq!(status, StepStatus::Failed);
        assert!(
            line.contains("WARNING: x") && !line.contains("guarded"),
            "{line}"
        );
        let (status, line) =
            guard_result(&outcome(0, false, Some(OtherBinary("WARNING: y".into()))));
        assert_eq!(status, StepStatus::Done);
        assert_eq!(line, "already set up; WARNING: y");
    }

    #[test]
    fn a_failed_step_makes_doctor_the_next_step() {
        let steps = [
            StepResult {
                id: "guard",
                status: StepStatus::Done,
                line: "this project is guarded".into(),
            },
            StepResult {
                id: "demo",
                status: StepStatus::Failed,
                line: "the guard did not block \"echo hi\" (exit 0)".into(),
            },
        ];
        assert_eq!(next_line(&ctx(), &steps), "saiife doctor");
    }

    #[test]
    fn defaults_answer_with_the_default() {
        assert!(Defaults.yes_no("q?", true));
        assert!(!Defaults.yes_no("q?", false));
    }

    #[test]
    fn step_status_serializes_lowercase() {
        let r = StepResult {
            id: "guard",
            status: StepStatus::Failed,
            line: "x".into(),
        };
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::json!({"id": "guard", "status": "failed", "line": "x"})
        );
    }
}
