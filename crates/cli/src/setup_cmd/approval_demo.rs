//! Setup step `approval` with the personal broker (first-run phase 2): one
//! real approval, end to end, on every OS where the broker runs.
//!
//! Interactive only (a person must approve). Each sub-step asks first where
//! it changes something, and a "no" ends the step without a failure:
//!
//! 1. broker: start `saiife daemon --user` in the background when it does
//!    not answer (never a system service);
//! 2. rule: add the demo user pack ([`DEMO_PACK`], one `ask = true` rule on
//!    the harmless sentinel command [`DEMO_COMMAND`]), shown before it is
//!    written; then the broker reloads its policy;
//! 3. park: the agent hook judges [`DEMO_COMMAND`] in a throwaway sandbox
//!    (the command is only ever text) and the broker parks it;
//! 4. approve: `saiife approve <id>` on this terminal (its own screen: the
//!    touch, or "workflow aid, not a boundary");
//! 5. retry: the hook allows the same command once; the next try is parked
//!    again (that request is withdrawn).
//!
//! Without a person the step changes nothing and prints how to try it.
//! Setup only adds protection: the demo rule denies a command nobody runs,
//! and no built-in rule is ever put in `[guard] ask`.
//! Phase 3 adds sub-steps (phone pairing) beside these: each one is a
//! [`Flow`] method and a few lines in [`run`].

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::demo::{self, Sandbox};
use super::{Asker, StepResult, StepStatus};
use crate::broker::{self, Target};

/// The demo pack's id (its file is `<id>.toml` in the user packs dir).
pub const DEMO_PACK_ID: &str = "user.saiife-demo";
/// The sentinel command the demo rule denies: harmless if it ever ran.
pub const DEMO_COMMAND: &str = "echo saiife-approval-demo";
/// The demo user pack, written exactly as shown.
pub const DEMO_PACK: &str = "\
# Written by saiife setup: a demo rule for trying one approval.
# It only denies `echo saiife-approval-demo`. Delete this file to remove it.
[pack]
id = \"user.saiife-demo\"
triggers = [\"saiife-approval-demo\"]

[[deny]]
id = \"approval-demo\"
pattern = '^echo\\s+saiife-approval-demo$'
reason = \"setup demo: this command needs your approval\"
ask = true
";

/// How long a started broker gets to answer.
const START_WAIT: Duration = Duration::from_secs(15);
/// The deadline of one broker call.
const CALL_WAIT: Duration = Duration::from_secs(5);

const Q_START: &str =
    "Start the personal broker now (saiife daemon --user, as you, in the background)?";
const Q_RULE: &str = "Add this demo rule?";

/// The demo pack file as found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackState {
    Missing,
    /// Present with exactly [`DEMO_PACK`].
    Same,
    /// Present with other content: never overwritten.
    Different,
}

/// What a hook run said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Retry {
    Allowed,
    Parked(u64),
    /// Anything else, with the hook's gist.
    Other(String),
}

/// The side effects of the flow, so its order and consent are testable.
pub trait Flow {
    fn reachable(&mut self) -> bool;
    fn start_broker(&mut self) -> Result<(), String>;
    /// The demo pack's path, for the preview.
    fn pack_path(&self) -> PathBuf;
    fn pack_state(&mut self) -> PackState;
    fn write_pack(&mut self) -> Result<(), String>;
    /// The broker reloads its policy; the developer `[guard] ask` must then
    /// name the demo rule.
    fn reload(&mut self) -> Result<(), String>;
    /// The hook judges [`DEMO_COMMAND`] in the sandbox.
    fn hook(&mut self) -> Retry;
    /// `saiife approve <id>` on the terminal; whether it approved.
    fn approve(&mut self, id: u64) -> bool;
    /// Withdraw this user's own request `id` (best effort).
    fn withdraw(&mut self, id: u64);
}

fn result(status: StepStatus, line: impl Into<String>) -> StepResult {
    StepResult {
        id: "approval",
        status,
        line: line.into(),
    }
}

/// The step. `interactive`: a person answers (see `Ctx::interactive`);
/// `show` prints a preview line (interactive text mode only).
pub fn run(
    interactive: bool,
    ask: &mut dyn Asker,
    flow: &mut dyn Flow,
    show: &mut dyn FnMut(&str),
) -> StepResult {
    use StepStatus::{Done, Failed, Skipped};
    let up = flow.reachable();
    if !interactive {
        let line = if up {
            "try one real approval: run saiife setup in a terminal"
        } else {
            "try one real approval: start the personal broker (saiife daemon --user), then run saiife setup in a terminal"
        };
        return result(Skipped, line);
    }
    // 1. broker
    if !up {
        if !ask.yes_no(Q_START, true) {
            return result(
                Skipped,
                "approvals need the personal broker: saiife daemon --user",
            );
        }
        if let Err(e) = flow.start_broker() {
            return result(
                Failed,
                format!("the personal broker did not start ({e}); try: saiife daemon --user"),
            );
        }
        show(KEEP_RUNNING);
    }
    // 2. rule
    match flow.pack_state() {
        PackState::Same => {}
        PackState::Different => {
            return result(
                Skipped,
                format!(
                    "{} exists and differs from the demo rule; left as is",
                    crate::text::sanitize(&flow.pack_path().display().to_string())
                ),
            )
        }
        PackState::Missing => {
            show(&format!(
                "setup will write {}:",
                crate::text::sanitize(&flow.pack_path().display().to_string())
            ));
            for l in DEMO_PACK.lines() {
                show(&format!("    {l}"));
            }
            if !ask.yes_no(Q_RULE, true) {
                return result(Skipped, "no demo rule added; nothing was parked");
            }
            if let Err(e) = flow.write_pack() {
                return result(Failed, format!("could not add the demo rule: {e}"));
            }
        }
    }
    if let Err(e) = flow.reload() {
        return result(
            Failed,
            format!("the broker did not load the demo rule: {e}"),
        );
    }
    // 3. park
    let id = match flow.hook() {
        Retry::Parked(id) => id,
        Retry::Allowed => {
            return result(
                Failed,
                format!("{DEMO_COMMAND:?} was allowed without an approval: your install is broken; run saiife doctor"),
            )
        }
        Retry::Other(why) => {
            return result(Failed, format!("the demo command was not parked ({why})"))
        }
    };
    show(&format!(
        "your agent tried: {DEMO_COMMAND}  →  parked as request #{id}; approve it with: saiife approve {id}"
    ));
    // 4. approve
    if !ask.yes_no(&format!("Approve request #{id} now?"), true) {
        flow.withdraw(id);
        return result(
            Skipped,
            format!("request #{id} not approved (withdrawn); later: saiife approvals, saiife approve <id>"),
        );
    }
    if !flow.approve(id) {
        flow.withdraw(id);
        return result(
            Failed,
            format!("request #{id} was not approved (see above); try again: saiife setup"),
        );
    }
    // 5. retry: once allowed, then parked again.
    match flow.hook() {
        Retry::Allowed => {}
        Retry::Parked(again) => {
            flow.withdraw(again);
            return result(
                Failed,
                format!("the approved retry was parked again (#{again}): run saiife doctor"),
            );
        }
        Retry::Other(why) => {
            return result(
                Failed,
                format!("the approved retry was not allowed ({why})"),
            )
        }
    }
    let once = match flow.hook() {
        Retry::Parked(again) => {
            flow.withdraw(again);
            "; the next try was parked again (one approval, one use)"
        }
        Retry::Allowed => {
            return result(
                Failed,
                "the approval allowed the command twice: run saiife doctor",
            )
        }
        Retry::Other(_) => "",
    };
    result(
        Done,
        format!("one real approval: request #{id} parked, approved, then allowed once{once}"),
    )
}

/// How to keep the broker running after this session, per OS.
#[cfg(target_os = "linux")]
const KEEP_RUNNING: &str =
    "the broker runs until you log out; to start it at login: saiife daemon --user --print-unit systemd";
#[cfg(target_os = "macos")]
const KEEP_RUNNING: &str =
    "the broker runs until you log out; to start it at login: saiife daemon --user --print-unit launchd";
#[cfg(windows)]
const KEEP_RUNNING: &str =
    "the broker runs until you log off; to start it at logon: saiife daemon --user --autostart on";
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const KEEP_RUNNING: &str = "the broker runs until you log out";

/// The real flow: the personal broker `target`, this binary `exe`, and a
/// sandbox made on first use and removed on drop.
pub struct Real {
    pub target: Target,
    pub exe: PathBuf,
    pub temp: PathBuf,
    sandbox: Option<Sandbox>,
}

impl Real {
    pub fn new(target: Target, exe: PathBuf, temp: PathBuf) -> Real {
        Real {
            target,
            exe,
            temp,
            sandbox: None,
        }
    }

    fn call(&self, op: &str, args: Map<String, Value>) -> Result<Map<String, Value>, String> {
        let deadline = Instant::now() + CALL_WAIT;
        let mut c = broker::connect(&self.target, deadline)
            .map_err(|e| crate::text::sanitize(&broker::unreachable(&self.target, &e)))?;
        c.call(op, args, deadline)
            .map_err(|e| crate::text::sanitize(&e.to_string()))
    }

    fn sandbox(&mut self) -> Result<PathBuf, String> {
        if self.sandbox.is_none() {
            if !self.temp.is_absolute() {
                return Err("the temp dir is not an absolute path; set TMPDIR".into());
            }
            let s = Sandbox::create(&self.temp)
                .map_err(|e| format!("no sandbox in the temp dir: {e}"))?;
            self.sandbox = Some(s);
        }
        Ok(self
            .sandbox
            .as_ref()
            .map(Sandbox::project)
            .unwrap_or_default())
    }
}

impl Flow for Real {
    fn reachable(&mut self) -> bool {
        broker::connect(&self.target, Instant::now() + Duration::from_secs(2)).is_ok()
    }

    fn start_broker(&mut self) -> Result<(), String> {
        let mut cmd = std::process::Command::new(&self.exe);
        cmd.args(["daemon", "--user"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // Its own process group: a Ctrl-C in this terminal does not stop it.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            cmd.creation_flags(0x0000_0008 | 0x0000_0200);
        }
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let end = Instant::now() + START_WAIT;
        while Instant::now() < end {
            if self.reachable() {
                return Ok(());
            }
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!("it exited ({st})"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(format!(
            "it did not answer within {} s",
            START_WAIT.as_secs()
        ))
    }

    fn pack_path(&self) -> PathBuf {
        crate::rules_cmd::store::packs_dir(&self.target).join(format!("{DEMO_PACK_ID}.toml"))
    }

    fn pack_state(&mut self) -> PackState {
        match std::fs::read(self.pack_path()) {
            Ok(b) if b == DEMO_PACK.as_bytes() => PackState::Same,
            Ok(_) => PackState::Different,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PackState::Missing,
            // Unreadable, a dir, a dangling link: never written over.
            Err(_) => PackState::Different,
        }
    }

    fn write_pack(&mut self) -> Result<(), String> {
        let dir = crate::rules_cmd::store::packs_dir(&self.target);
        crate::rules_cmd::store::write_pack(&dir, DEMO_PACK_ID, DEMO_PACK, false).map(|_| ())
    }

    fn reload(&mut self) -> Result<(), String> {
        let ans = self.call(saiife_ipc::msg::OP_POLICY_RELOAD, Map::new())?;
        if ans.get("result").and_then(Value::as_str) != Some("loaded") {
            let why = ans
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("no reason");
            return Err(format!("rejected: {}", crate::text::sanitize(why)));
        }
        let ask = crate::dev_ask::load(self.target.config())?;
        if !ask
            .iter()
            .any(|a| a == &format!("{DEMO_PACK_ID}/approval-demo"))
        {
            return Err("the developer [guard] ask does not list the demo rule".into());
        }
        Ok(())
    }

    fn hook(&mut self) -> Retry {
        let project = match self.sandbox() {
            Ok(p) => p,
            Err(e) => return Retry::Other(e),
        };
        let body = demo::payload_for(&project, DEMO_COMMAND);
        match demo::hook(&self.exe, &project, &body, demo::HOOK_TIMEOUT) {
            Ok((Some(0), _)) => Retry::Allowed,
            Ok((Some(2), err)) => match parked_id(&err) {
                Some(id) => Retry::Parked(id),
                None => Retry::Other(demo::stderr_gist(&err)),
            },
            Ok((code, err)) => Retry::Other(format!(
                "exit {}: {}",
                code.map_or_else(|| "killed".into(), |c| c.to_string()),
                demo::stderr_gist(&err)
            )),
            Err(e) => Retry::Other(crate::text::sanitize(&e.to_string())),
        }
    }

    fn approve(&mut self, id: u64) -> bool {
        std::process::Command::new(&self.exe)
            .args(["approve", &id.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn withdraw(&mut self, id: u64) {
        let mut a = Map::new();
        a.insert("request".into(), id.into());
        a.insert("action".into(), "reject".into());
        a.insert("note".into(), "saiife setup demo".into());
        let _ = self.call(saiife_ipc::msg::OP_APPROVAL_DECIDE, a);
    }
}

/// The request id of the hook's `Needs approval: request #<id>.` line.
fn parked_id(stderr: &str) -> Option<u64> {
    let rest = stderr.split("Needs approval: request #").nth(1)?;
    rest.split('.').next()?.trim().parse().ok()
}

/// The personal broker this setup talks to, or `None` (a locked host, or
/// one whose target cannot be resolved: the phase 1 rows apply).
pub fn personal_target() -> Option<Target> {
    broker::resolve_here(None).ok().filter(|t| !t.is_locked())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A scripted flow that logs every call.
    struct Fake {
        up: bool,
        pack: PackState,
        hooks: VecDeque<Retry>,
        approves: bool,
        log: Vec<String>,
    }

    impl Fake {
        fn new(up: bool, pack: PackState, hooks: &[Retry]) -> Fake {
            Fake {
                up,
                pack,
                hooks: hooks.iter().cloned().collect(),
                approves: true,
                log: Vec::new(),
            }
        }
    }

    impl Flow for Fake {
        fn reachable(&mut self) -> bool {
            self.log.push("reachable".into());
            self.up
        }
        fn start_broker(&mut self) -> Result<(), String> {
            self.log.push("start".into());
            self.up = true;
            Ok(())
        }
        fn pack_path(&self) -> PathBuf {
            PathBuf::from("/c/policy.d/packs/user.saiife-demo.toml")
        }
        fn pack_state(&mut self) -> PackState {
            self.pack
        }
        fn write_pack(&mut self) -> Result<(), String> {
            self.log.push("write".into());
            Ok(())
        }
        fn reload(&mut self) -> Result<(), String> {
            self.log.push("reload".into());
            Ok(())
        }
        fn hook(&mut self) -> Retry {
            self.log.push("hook".into());
            self.hooks
                .pop_front()
                .unwrap_or(Retry::Other("no more".into()))
        }
        fn approve(&mut self, id: u64) -> bool {
            self.log.push(format!("approve {id}"));
            self.approves
        }
        fn withdraw(&mut self, id: u64) {
            self.log.push(format!("withdraw {id}"));
        }
    }

    /// Answers from a list, logging each question.
    struct Answers(VecDeque<bool>, Vec<String>);

    impl Asker for Answers {
        fn yes_no(&mut self, q: &str, default_yes: bool) -> bool {
            assert!(default_yes, "{q}");
            self.1.push(q.to_string());
            self.0.pop_front().unwrap_or(true)
        }
    }

    fn go(
        interactive: bool,
        answers: &[bool],
        f: &mut Fake,
    ) -> (StepResult, Vec<String>, Vec<String>) {
        let mut a = Answers(answers.iter().copied().collect(), Vec::new());
        let mut shown = Vec::new();
        let r = run(interactive, &mut a, f, &mut |l| shown.push(l.to_string()));
        (r, a.1, shown)
    }

    #[test]
    fn the_whole_walk_in_order() {
        let mut f = Fake::new(
            false,
            PackState::Missing,
            &[Retry::Parked(4), Retry::Allowed, Retry::Parked(5)],
        );
        let (r, asked, shown) = go(true, &[], &mut f);
        assert_eq!(r.status, StepStatus::Done, "{}", r.line);
        assert_eq!(
            r.line,
            "one real approval: request #4 parked, approved, then allowed once; the next try was parked again (one approval, one use)"
        );
        assert_eq!(
            f.log,
            [
                "reachable",
                "start",
                "write",
                "reload",
                "hook",
                "approve 4",
                "hook",
                "hook",
                "withdraw 5"
            ]
        );
        assert_eq!(asked, [Q_START, Q_RULE, "Approve request #4 now?"]);
        // The rule is shown, line by line, before it is written.
        assert!(
            shown.iter().any(|l| l.contains("approval-demo")),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|l| l.contains("saiife approve 4")),
            "{shown:?}"
        );
    }

    #[test]
    fn without_a_person_nothing_changes() {
        for up in [false, true] {
            let mut f = Fake::new(up, PackState::Missing, &[]);
            let (r, asked, shown) = go(false, &[], &mut f);
            assert_eq!(r.status, StepStatus::Skipped);
            assert!(
                r.line.contains("run saiife setup in a terminal"),
                "{}",
                r.line
            );
            assert_eq!(f.log, ["reachable"]);
            assert!(asked.is_empty() && shown.is_empty());
        }
    }

    #[test]
    fn each_no_stops_without_a_failure() {
        let mut f = Fake::new(false, PackState::Missing, &[]);
        let (r, _, _) = go(true, &[false], &mut f);
        assert_eq!(r.status, StepStatus::Skipped);
        assert_eq!(f.log, ["reachable"]);
        let mut f = Fake::new(true, PackState::Missing, &[]);
        let (r, _, _) = go(true, &[false], &mut f);
        assert_eq!(r.status, StepStatus::Skipped);
        assert_eq!(f.log, ["reachable"]);
        let mut f = Fake::new(true, PackState::Same, &[Retry::Parked(9)]);
        let (r, asked, _) = go(true, &[false], &mut f);
        assert_eq!(r.status, StepStatus::Skipped);
        assert_eq!(asked, ["Approve request #9 now?"]);
        assert_eq!(f.log, ["reachable", "reload", "hook", "withdraw 9"]);
    }

    #[test]
    fn a_different_pack_is_never_overwritten() {
        let mut f = Fake::new(true, PackState::Different, &[]);
        let (r, asked, _) = go(true, &[], &mut f);
        assert_eq!(r.status, StepStatus::Skipped);
        assert!(r.line.contains("left as is"), "{}", r.line);
        assert!(asked.is_empty());
        assert!(!f.log.contains(&"write".to_string()));
    }

    /// Fail closed: an allow without approval, a retry that is not allowed,
    /// or a second allow all fail the step.
    #[test]
    fn surprises_fail_the_step() {
        let mut f = Fake::new(true, PackState::Same, &[Retry::Allowed]);
        assert_eq!(go(true, &[], &mut f).0.status, StepStatus::Failed);
        let mut f = Fake::new(true, PackState::Same, &[Retry::Parked(1), Retry::Parked(2)]);
        let (r, _, _) = go(true, &[], &mut f);
        assert_eq!(r.status, StepStatus::Failed);
        assert!(f.log.contains(&"withdraw 2".to_string()));
        let mut f = Fake::new(
            true,
            PackState::Same,
            &[Retry::Parked(1), Retry::Allowed, Retry::Allowed],
        );
        assert_eq!(go(true, &[], &mut f).0.status, StepStatus::Failed);
        let mut f = Fake::new(true, PackState::Same, &[Retry::Parked(1)]);
        f.approves = false;
        let (r, _, _) = go(true, &[], &mut f);
        assert_eq!(r.status, StepStatus::Failed);
        assert!(f.log.contains(&"withdraw 1".to_string()));
    }

    #[test]
    fn parked_id_reads_the_hook_line() {
        assert_eq!(
            parked_id("saiife: warning: x\nNeeds approval: request #12. Run the same command again after it is approved.\n"),
            Some(12)
        );
        assert_eq!(parked_id("BLOCKED by x: y"), None);
    }

    /// The demo pack is a valid user pack whose one rule asks and denies
    /// exactly the sentinel command.
    #[test]
    fn demo_pack_denies_only_the_sentinel() {
        use saiifeguard::userpack::{load_user_packs, UserSrc};
        let packs = load_user_packs(
            &[UserSrc {
                source: "<demo>",
                text: DEMO_PACK,
            }],
            saiifeguard::canon::PathStyle::host(),
            saiifeguard::profile::Profile::Host,
        )
        .unwrap();
        assert_eq!(packs[0].id, DEMO_PACK_ID);
        assert_eq!(packs[0].ask_ids, ["approval-demo"]);
        assert!(saiifeguard::builtins::pack_rule_denies(
            &packs[0],
            "approval-demo",
            DEMO_COMMAND
        ));
        for other in [
            "echo hi",
            "echo saiife-approval-demox",
            "printf saiife-approval-demo",
        ] {
            assert!(
                !saiifeguard::builtins::pack_rule_denies(&packs[0], "approval-demo", other),
                "{other}"
            );
        }
    }
}
