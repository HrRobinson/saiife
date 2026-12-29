//! `saiife check`: hook mode. Read the agent's pre-tool JSON on stdin, decide,
//! audit, and answer in the agent's contract. FAIL OPEN on every error but a
//! crash ([`Fail::crashed`]), unless `/etc/saiife` asks for fail closed (spec
//! §11) or this is the run of Claude Code's blocking entry
//! ([`Entry::Blocking`]). For an agent whose managed hook replaces it (written
//! by install, and the agent's lock holds:
//! `saiife_agents::lock::replaces_project_hook`) it stays quiet: the managed
//! hook judges and records the call (spec §6.1.1).

use std::cell::OnceCell;
use std::io::Read;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use saiife_audit::chain::{append_chained, sha256_hex, written_unchained};
use saiife_audit::mask::mask_cut;
use saiife_audit::{store, DecisionKind, NewRecord, Record};
use saiifeguard::builtins::Catalog;
use saiifeguard::canon::PathStyle;
use saiifeguard::canon::PathVars;
use saiifeguard::engine::{AllowTrace, Decision, Engine, DEFAULT_BUDGET};
use saiifeguard::payload::{context_from_hook_json_bounded, HookContext, PayloadError};
use saiifeguard::profile::Profile;
use saiifeguard::userpack::{load_user_packs, UserSrc};
use saiifeguard::Pack;

use crate::after_run::Judged;
use crate::check_managed::SYSTEM_CONFIG;
use crate::eval::{self, Plan, PARSE_MAX_BYTES};
use crate::paths::path_vars;
use crate::project::project_packs_known;
use crate::system_view::{self, SystemView};
use crate::text::for_agent;
use crate::warn;

/// Which hook entry started this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// The shared one (every agent, and the only one for most users).
    Base,
    /// Claude Code's personal entry that blocks the call when saiife fails,
    /// with its timeout in seconds when its flag holds a usable one.
    Blocking(Option<u64>),
}

/// How a call the guard could not judge is answered.
#[derive(Debug, Clone, Copy)]
struct Fail {
    /// `/etc/saiife` asks for fail closed, or this is the blocking run.
    closed: bool,
    /// The blocking entry's run: its block says what a person can do.
    blocking: bool,
    /// Deny with exit 2 + stderr instead of the JSON payload.
    hook_exit: bool,
}

impl Fail {
    /// The call was not judged, for `reason`. Fail open: `open_warning` (if
    /// any) on stderr, an `error_allowed` record, allow. Fail closed: an
    /// `error_denied` record and a deny.
    fn unjudged(
        self,
        audit: &Audit,
        input: &str,
        reason: &str,
        open_warning: Option<&str>,
    ) -> ExitCode {
        if !self.closed {
            if let Some(w) = open_warning {
                warn(w);
            }
            audit.write(input, DecisionKind::ErrorAllowed, None, Some(reason));
            return allow();
        }
        audit.write(input, DecisionKind::ErrorDenied, None, Some(reason));
        self.deny(reason)
    }

    /// saiife crashed while judging the call: an `error_denied` record
    /// (`write`) and a deny, also where other errors fail open. Nothing of the
    /// crash or of the call is said.
    fn crashed(self, write: impl FnOnce(DecisionKind, &str)) -> ExitCode {
        // The record must not cost the answer.
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            write(DecisionKind::ErrorDenied, GUARD_CRASHED);
        }));
        if self.blocking {
            self.deny(GUARD_CRASHED)
        } else {
            deny_out(self.hook_exit, CRASHED)
        }
    }

    /// The fail closed answer, without a record.
    fn deny(self, reason: &str) -> ExitCode {
        if self.blocking {
            closed_deny(self.hook_exit, &format!("{reason}. {WHAT_TO_DO}"))
        } else {
            closed_deny(self.hook_exit, reason)
        }
    }
}

/// The recorded reason of a call saiife crashed on.
const GUARD_CRASHED: &str = "guard crashed";

/// The answer to it.
const CRASHED: &str = "BLOCKED: saiife could not check this command, so it was blocked. \
     Write it another way, or run it yourself in your own terminal.";

/// Runs `judge`. A crash anywhere in it blocks the call: the exit code of a
/// panic would let the agent run it.
pub(crate) fn crash_blocks(
    cli_packs: &[String],
    hook_exit: bool,
    agent: &str,
    entry: Entry,
    judge: impl FnOnce() -> ExitCode,
) -> ExitCode {
    // The default message names files and may quote the command.
    std::panic::set_hook(Box::new(|_| {}));
    std::panic::catch_unwind(AssertUnwindSafe(judge)).unwrap_or_else(|_| {
        let fail = Fail {
            closed: true,
            blocking: matches!(entry, Entry::Blocking(_)),
            hook_exit,
        };
        fail.crashed(|kind, why| {
            let audit = Audit::new(agent, HookContext::default(), cli_packs);
            audit.write("", kind, None, Some(why));
        })
    })
}

/// Ends the blocking run's answer to a call it could not judge.
const WHAT_TO_DO: &str = "saiife could not judge this tool call, so it was blocked. \
     Try it again, or in smaller steps. In your own terminal run: saiife status.";

/// Fail closed: exit 2 + `saiife: BLOCKED (fail closed): <reason>`, or the
/// JSON deny without `--hook-exit`.
fn closed_deny(hook_exit: bool, reason: &str) -> ExitCode {
    let msg = format!("BLOCKED (fail closed): {reason}");
    if hook_exit {
        warn(&msg);
        ExitCode::from(2)
    } else {
        emit_deny(&msg)
    }
}

/// `/etc/saiife` as the developer hook sees it (`system_config` overrides
/// the path in tests).
fn system_view(system_config: Option<&Path>) -> SystemView {
    system_view::read(system_config.unwrap_or(Path::new(SYSTEM_CONFIG)))
}

/// Read and discard all of stdin, so the agent gets no EPIPE.
fn drain_stdin() {
    let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
}

/// [`judge`], then a note of the call it let through, for the check after the
/// run ([`crate::after_run`]).
pub fn run(
    cli_packs: &[String],
    hook_exit: bool,
    agent: &str,
    system_config: Option<&Path>,
    profile: Profile,
    entry: Entry,
) -> ExitCode {
    let mut seen = None;
    let code = crash_blocks(cli_packs, hook_exit, agent, entry, || {
        judge(
            cli_packs,
            hook_exit,
            agent,
            system_config,
            profile,
            entry,
            &mut seen,
        )
    });
    // Without `--hook-exit` a deny exits 0 too.
    if let (Some(call), true) = (seen, hook_exit && code == ExitCode::SUCCESS) {
        call.remember();
    }
    code
}

/// Allows a call that another run judges: nothing is recorded or said.
pub(crate) fn let_pass() -> ExitCode {
    drain_stdin();
    allow()
}

/// Blocks a call (exit 2) without judging it, for `reason`, and records that.
pub(crate) fn block_unjudged(agent: &str, reason: &str) -> ExitCode {
    let ctx = match eval::read_payload(&mut std::io::stdin().lock()) {
        eval::Stdin::Whole(buf) => context_from_hook_json_bounded(&buf, PARSE_MAX_BYTES),
        _ => HookContext::default(),
    };
    let fail = Fail {
        closed: true,
        blocking: false,
        hook_exit: true,
    };
    fail.unjudged(&Audit::new(agent, ctx, &[]), "", reason, None)
}

/// Whether the managed hook stands in for `agent`'s project hooks.
pub(crate) fn is_managed(agent: &str, system_config: Option<&Path>) -> bool {
    system_view(system_config).is_managed(agent)
}

/// `seen`: set to the call, once it is read.
///
/// `cli_packs`: `--pack` ids. The project's own packs are added from the
/// `.saiife/config.toml` at or above the payload's `cwd`. Only the active
/// built-in packs are compiled. `system_config`: the `/etc` config to read
/// (default `/etc/saiife/config.toml`).
fn judge(
    cli_packs: &[String],
    hook_exit: bool,
    agent: &str,
    system_config: Option<&Path>,
    profile: Profile,
    entry: Entry,
    seen: &mut Option<Judged>,
) -> ExitCode {
    // The hook's own clock: a waiting hook's watchdog counts from here.
    let started = Instant::now();
    let view = system_view(system_config);
    if view.is_managed(agent) {
        // The managed hook judges and records this call: no second record,
        // and nothing on stderr.
        drain_stdin();
        note_guard_check(profile);
        return allow();
    }
    view.print_warnings();
    // From here on: what the blocking run cannot judge, it blocks.
    let blocking = matches!(entry, Entry::Blocking(_));
    let fail = Fail {
        closed: view.fail_closed || blocking,
        blocking,
        hook_exit,
    };
    let payload = eval::read_payload(&mut std::io::stdin().lock());
    note_guard_check(profile);
    let buf = match payload {
        eval::Stdin::Whole(buf) => buf,
        eval::Stdin::TooLarge(head) => {
            // Not parsed: denied in every mode, whatever tool it names.
            let audit = Audit::new(agent, HookContext::default(), cli_packs);
            let fail = Fail {
                closed: true,
                ..fail
            };
            return fail.unjudged(&audit, "", &eval::over_the_cap(&head), None);
        }
        eval::Stdin::Unreadable => {
            let audit = Audit::new(agent, HookContext::default(), cli_packs);
            return fail.unjudged(
                &audit,
                "",
                "could not read hook payload",
                Some("could not read hook payload; failing open (allow)"),
            );
        }
    };
    let mut audit = Audit::new(
        agent,
        context_from_hook_json_bounded(&buf, PARSE_MAX_BYTES),
        cli_packs,
    );
    let two = TwoRuns::of(entry, agent, profile, &audit.ctx);
    audit.run = two.run;
    if test_fault("panic-early") {
        panic!("SAIIFE_TEST_CHECK_FAULT");
    }
    let plan = eval::plan(&buf, Some(agent));
    *seen = Judged::of(agent, profile, &audit.ctx, &plan);
    let fail = Fail {
        closed: fail.closed || eval::must_fail_closed(&plan, &buf),
        ..fail
    };
    match plan {
        Plan::TooLarge { command, .. } => fail.unjudged(
            &audit,
            &command,
            &eval::shell_too_large_reason(&command),
            None,
        ),
        Plan::Shell { command, dialects } => {
            let user = match user_or_absent(fail, &mut audit, profile, &command) {
                Ok(u) => u,
                Err(code) => return code,
            };
            let audit = audit;
            let park_config =
                system_config.map_or_else(crate::broker::system_config, Path::to_path_buf);
            // The hook's timeout, when this call may wait for a decision
            // ([`TwoRuns::timeout`]). The value can be inherited, so the
            // hook waits only on one of the [`Basis`] reasons, and only
            // with a watchdog that answers before Claude Code's timeout.
            let timeout = two.timeout(
                agent,
                profile,
                std::env::var_os("SAIIFE_HOOK_TIMEOUT").as_deref(),
            );
            let session = audit.ctx.session.clone();
            let park = |c: &crate::dev_park::Call, late: &Late| {
                let (cwd, session) = (c.cwd.to_path_buf(), session.clone());
                let found = Arc::new(OnceLock::new());
                let tell = Arc::clone(&found);
                let n = plan_wait(
                    timeout,
                    late,
                    |n| (watchdog_at(started, n), hard_stop_at(started, n)),
                    move |n| {
                        let covered = || {
                            PLATFORM_MAY_WAIT
                                && saiife_agents::claude_wait::hook_covers_timeout(n, &cwd)
                        };
                        let b = two.basis(covered, || blocks_on_failure(n, session.as_deref()));
                        let _ = tell.set(b);
                        b != Basis::None
                    },
                );
                let basis = n.and(found.get().copied()).unwrap_or(Basis::None);
                let wait = two.wait(basis, n.unwrap_or(0));
                let c = crate::dev_park::Call {
                    run: two.run.map(|r| crate::dev_park::HookRun {
                        live: r.blocking && basis == Basis::Live,
                        ..r
                    }),
                    ..*c
                };
                crate::dev_park::park(&c, &park_config, wait, &|n| late.created(n))
            };
            // Built inside `decide`'s unwind guard: a panic while reading
            // the project config, building the engine or hashing the policy
            // blocks too.
            decide_asked(&audit, &command, fail, &park, |c| {
                let (engine, _) = active_engine(fail, &audit, cli_packs, &user, profile)?;
                let d = engine.evaluate_call(c, dialects);
                let hit = ask_hit(&engine, (c, dialects), &d, &user.ask, dev_ask);
                Ok((d, hit))
            })
        }
        Plan::Files(call) => {
            let user = match user_or_absent(fail, &mut audit, profile, &call.input()) {
                Ok(u) => u,
                Err(code) => return code,
            };
            let audit = audit;
            decide_asked(
                &audit,
                &call.input(),
                fail,
                &|_, _| Err(String::new()),
                |_| {
                    let (engine, vars) = active_engine(fail, &audit, cli_packs, &user, profile)?;
                    let d = eval::judge_files(&engine, &vars, &call);
                    let hit = files_ask_note(&engine, &d, &user.ask);
                    Ok((d, hit))
                },
            )
        }
        // A write (an apply_patch without file headers, an Edit without a
        // path): never recorded as a judged allow.
        Plan::NoPath => fail.unjudged(&audit, "", "no path to judge", None),
        Plan::Other => {
            // A broken user pack is reported for a tool the guard does not
            // judge too, so the warning and the record do not depend on
            // which tool happened to be called first. There is nothing to
            // judge, so the blocking run does not hold the tool up for it.
            let fail = Fail {
                closed: view.fail_closed,
                ..fail
            };
            if let Err(code) = user_or_absent(fail, &mut audit, profile, "") {
                return code;
            }
            audit.write("", DecisionKind::Allow, None, Some("tool not guarded"));
            allow()
        }
        Plan::Unusable(e) => unusable(fail, &audit, "", &e),
    }
}

/// FU1: how long the box hook waits, at most, for its guard_checks send.
const GUARD_SEND_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// FU1: in a box (`--profile box`), tell the guest init one guard check
/// ran (`guard_checks`, n = 1) on its local socket at the fixed path
/// (`GuestEnv::system()`, never an inherited env). Best-effort: bounded,
/// every error ignored, and it never touches the verdict, the exit code,
/// stdout or stderr. A signal for the host's `guard_skipped` audit flag only.
fn note_guard_check(profile: Profile) {
    if profile == Profile::Box {
        send_guard_check(saiife_guest::GuestEnv::system(), GUARD_SEND_WAIT);
    }
}

/// Sends one `guard_checks` to `env`'s local socket, waiting at most
/// `wait` (a stuck connect is left behind on its thread; the hook exits).
pub(crate) fn send_guard_check(env: saiife_guest::GuestEnv, wait: std::time::Duration) {
    #[cfg(target_os = "linux")]
    {
        let mut env = env;
        env.timing.local_deadline = wait;
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("guard-checks".into())
            .spawn(move || {
                let ev = saiife_guest::Event::GuardChecks { n: 1 };
                let _ = saiife_guest::send_local_event(&env, &ev);
                let _ = tx.send(());
            });
        if spawned.is_ok() {
            let _ = rx.recv_timeout(wait);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (env, wait);
}

/// `saiife check` (without `--managed`) got arguments it cannot parse. For
/// an agent with a managed hook: quiet, as `run`. Otherwise it fails open
/// (or closed, when `/etc/saiife` says so or it is the blocking entry's run) and records that like every
/// other failure (spec §1.2 rule 5). `--agent`, `--hook-exit` and
/// `--system-config` are taken from `args` when present.
pub fn arg_error(args: &[String], error: &str) -> ExitCode {
    let config = crate::check_managed::flag_value(args, "--system-config").map(Path::new);
    let view = system_view(config);
    let agent = agent_from_args(args).unwrap_or("unknown");
    if view.is_managed(agent) {
        drain_stdin();
        return allow();
    }
    view.print_warnings();
    let reason = format!("bad hook arguments: {error}");
    let blocking = names_blocking_entry(args);
    if view.fail_closed || blocking {
        record_arg_error(args, &reason, DecisionKind::ErrorDenied);
        let fail = Fail {
            closed: true,
            blocking,
            hook_exit: args.iter().any(|a| a == "--hook-exit"),
        };
        return fail.deny(&reason);
    }
    warn(&format!(
        "bad hook arguments ({error}); failing open (allow)"
    ));
    record_arg_error(args, &reason, DecisionKind::ErrorAllowed);
    allow()
}

/// Whether arguments that cannot be parsed are the blocking entry's: any word
/// that starts with its flag (`--blocking-entry=150`, a misspelled one).
pub fn names_blocking_entry(args: &[String]) -> bool {
    args.iter().any(|a| a.starts_with("--blocking-entr"))
}

/// Record a call with bad arguments as `decision` with `reason`. Best
/// effort and never panics: the agent is taken from `--agent` in `args` if
/// present, the payload is read up to the usual bound (draining the rest,
/// so the agent gets no EPIPE).
fn record_arg_error(args: &[String], reason: &str, decision: DecisionKind) {
    let _ = std::panic::catch_unwind(|| {
        let agent = agent_from_args(args).unwrap_or("unknown");
        let mut bytes = Vec::new();
        let mut stdin = std::io::stdin().lock();
        let _ = (&mut stdin)
            .take(PARSE_MAX_BYTES as u64)
            .read_to_end(&mut bytes);
        let _ = std::io::copy(&mut stdin, &mut std::io::sink());
        let buf = String::from_utf8_lossy(&bytes);
        let audit = Audit::new(
            agent,
            context_from_hook_json_bounded(&buf, PARSE_MAX_BYTES),
            &[],
        );
        audit.write("", decision, None, Some(reason));
    });
}

/// The value of `--agent <name>` or `--agent=<name>`.
pub(crate) fn agent_from_args(args: &[String]) -> Option<&str> {
    args.iter().enumerate().find_map(|(i, a)| {
        if a == "--agent" {
            args.get(i + 1).map(String::as_str)
        } else {
            a.strip_prefix("--agent=")
        }
    })
}

/// Why an `ask = true` user rule's deny was not parked when the developer
/// config does not exist yet: the personal broker never ran.
const NOT_SET_UP: &str = "not parked: start the personal broker once: saiife daemon --user";
/// Why an ask rule's deny of a file call was not parked.
const ONLY_SHELL: &str = "only shell commands can be approved";
/// Why an ask rule's deny was not parked when the record would not show the
/// exact command: what an approver saw would not be what runs.
const CANNOT_APPROVE: &str = "cannot be approved: the command contains masked or overlong content";
/// The answer when this user already has the most pending requests.
const TOO_MANY_PENDING: &str =
    "Too many pending approval requests (20); ask an approver to decide the open ones.";

/// What the hook does with a deny by an ask rule (first-run phase 2).
#[derive(Debug, Clone, PartialEq, Eq)]
enum AskHit {
    /// The rule is in the developer `[guard] ask` and only ask rules deny
    /// the command: park it with the personal broker.
    Park { rule_id: String },
    /// An ask rule denied, but the call cannot be parked: the deny says why.
    Note(String),
}

/// The developer `[guard] ask`, read only for a deny. An error is warned
/// about; the deny then stands as a plain deny.
fn dev_ask() -> Result<Vec<String>, String> {
    let Some(config) = crate::dev_ask::config_path() else {
        return Ok(Vec::new());
    };
    let r = crate::dev_ask::load(&config);
    if let Err(e) = &r {
        warn(&format!(
            "developer [guard] ask not used ({}); the deny stands",
            crate::text::sanitize(e)
        ));
    }
    r
}

/// The ask step for `d`, a decision on the shell `command`: `None` unless an
/// ask rule denied it. `user_ask`: the user packs' `ask = true` rules;
/// `dev`: the developer `[guard] ask`, read only when a rule with an id
/// denied. A compound command another rule denies too is a plain deny, as
/// in locked mode (`eval::askable`).
fn ask_hit(
    engine: &Engine,
    (command, dialects): (&str, saiifeguard::payload::Dialects),
    d: &Decision,
    user_ask: &[String],
    dev: impl FnOnce() -> Result<Vec<String>, String>,
) -> Option<AskHit> {
    let Decision::Deny { pack, pattern, .. } = d else {
        return None;
    };
    let id = engine.rule_id(pack, pattern)?;
    let key = format!("{pack}/{id}");
    match dev() {
        Ok(list) if list.contains(&key) => {
            eval::askable(engine, command, dialects, pack, id, &list).then(|| AskHit::Park {
                rule_id: id.to_string(),
            })
        }
        Ok(_) if user_ask.contains(&key) => Some(AskHit::Note(NOT_SET_UP.into())),
        _ => None,
    }
}

/// A file call denied by an `ask = true` user rule: said, never parked.
fn files_ask_note(engine: &Engine, d: &Decision, user_ask: &[String]) -> Option<AskHit> {
    let Decision::Deny { pack, pattern, .. } = d else {
        return None;
    };
    let id = engine.rule_id(pack, pattern)?;
    user_ask
        .contains(&format!("{pack}/{id}"))
        .then(|| AskHit::Note(ONLY_SHELL.into()))
}

/// The developer's own user packs (`<broker config dir>/policy.d/packs`),
/// compiled for one profile.
#[derive(Default)]
struct DevUser {
    packs: Vec<Pack>,
    /// `(pack id, SHA-256 of its file)`, for the policy hash.
    files: Vec<(String, String)>,
    /// `pack/rule_id` of every kept `ask = true` deny.
    ask: Vec<String>,
}

impl DevUser {
    /// Read and compile the personal user packs for `profile`. `Err` is the
    /// reason (`user pack …`) of the first one that does not load: the caller
    /// fails open with it (D3), it never denies for this alone.
    fn load(profile: Profile) -> Result<Self, String> {
        let files = dev_user_packs().map_err(|e| for_agent(&e))?;
        if files.is_empty() {
            return Ok(Self::default());
        }
        let packs = compile_user_packs(&files, profile).map_err(|e| for_agent(&e.to_string()))?;
        let ask = packs
            .iter()
            .flat_map(|p| p.ask_ids.iter().map(move |r| format!("{}/{r}", p.id)))
            .collect();
        Ok(Self {
            packs,
            files: files.into_iter().map(|f| (f.id, f.sha256)).collect(),
            ask,
        })
    }
}

/// `files` compiled strictly for `profile`: the one place a user pack file
/// becomes a [`Pack`] outside the managed worker.
pub(crate) fn compile_user_packs(
    files: &[saiife_policy::userpacks::UserPackFile],
    profile: Profile,
) -> Result<Vec<Pack>, saiifeguard::userpack::UserPackError> {
    let srcs: Vec<UserSrc> = files
        .iter()
        .map(|f| UserSrc {
            source: &f.path,
            text: &f.text,
        })
        .collect();
    load_user_packs(&srcs, PathStyle::host(), profile)
}

/// The user pack files of this developer: `policy.d/packs` beside the
/// personal broker config. No home directory means no packs.
pub(crate) fn dev_user_packs() -> Result<Vec<saiife_policy::userpacks::UserPackFile>, String> {
    let home = saiife_win::profile::home_dir();
    // The runtime dir is not needed to find a config dir: any absolute value
    // satisfies `personal_paths`, as `audit --broker` does.
    let env = |k: &str| match k {
        "XDG_RUNTIME_DIR" => Some(std::ffi::OsString::from("/")),
        _ => std::env::var_os(k),
    };
    let paths = match saiife_system::personal::personal_paths(&env, home.as_deref()) {
        Ok(p) => p,
        Err(_) if home.is_none() => return Ok(Vec::new()),
        Err(e) => return Err(format!("user pack directory: {e}")),
    };
    let dir = saiife_system::personal::user_packs_dir(&paths);
    saiife_policy::userpacks::read_user_packs(&dir, &mut Vec::new())
        .map_err(|e| format!("user pack {e}"))
}

/// The user packs for this call. When they do not load, the built-in and
/// project packs still judge the call (D3's fail-open covers the user-pack
/// layer only): the user packs count as absent, stderr warns, and `audit`
/// remembers the error so an allowed call is recorded as `error_allowed`
/// naming it. A deny stays a normal deny. When `/etc/saiife` asks for fail
/// closed, the call is denied instead (`Err`).
fn user_or_absent(
    fail: Fail,
    audit: &mut Audit,
    profile: Profile,
    input: &str,
) -> Result<DevUser, ExitCode> {
    match DevUser::load(profile) {
        Ok(u) => Ok(u),
        Err(why) if fail.closed => Err(fail.unjudged(audit, input, &why, None)),
        Err(why) => {
            warn(&format!(
                "{why} (not loaded); the user packs are off, the built-in packs still apply; failing open (allow)"
            ));
            audit.pack_error = Some(why);
            Ok(DevUser::default())
        }
    }
}

/// `engine_for` the built-in packs and the payload's `cwd`: its warnings
/// printed, its policy hash handed to `audit` for the records of this call.
/// Packs that should be on and are not: `Err` with the reason when failing
/// closed, else a warning that `audit` remembers, as [`user_or_absent`].
fn active_engine(
    fail: Fail,
    audit: &Audit,
    cli_packs: &[String],
    user: &DevUser,
    profile: Profile,
) -> Result<(Engine, PathVars), String> {
    if test_fault("panic") {
        panic!("SAIIFE_TEST_CHECK_FAULT");
    }
    let active = engine_for(
        &Catalog::builtin(),
        cli_packs,
        audit.ctx.cwd.as_deref(),
        user,
        profile,
    );
    let _ = audit.policy.set(active.policy);
    if let Some(why) = active.missing {
        if fail.closed {
            return Err(why);
        }
        let _ = audit.missing.set(why);
    }
    for w in &active.warnings {
        warn(w);
    }
    Ok((active.engine, active.vars))
}

/// Whether a test asked for this fault (`SAIIFE_TEST_CHECK_FAULT`: `panic`,
/// `panic-early` (before the engine) or `timeout`). Debug builds only: a
/// release build reads no variable.
fn test_fault(fault: &str) -> bool {
    cfg!(debug_assertions) && std::env::var("SAIIFE_TEST_CHECK_FAULT").is_ok_and(|v| v == fault)
}

/// The most that is said about a project config in an answer and a record.
const MAX_PROBLEMS_BYTES: usize = 2000;

/// What `engine_for` built.
struct Active {
    engine: Engine,
    /// The path bindings, for expanding globs.
    vars: PathVars,
    /// Broken packs among those compiled, and problems with the project
    /// config.
    warnings: Vec<String>,
    /// Why a pack or rule that should judge this call does not: a project
    /// config that is not usable, a broken built-in pack.
    missing: Option<String>,
    /// `policy_hash` of exactly the packs compiled and the config bytes
    /// they were chosen from.
    policy: String,
}

/// The engine for this call: default-on packs, `--pack` ids, and the packs
/// of the project that `cwd` (or this process's directory) belongs to,
/// with path rules bound to that directory and this machine's saiife dirs.
/// Only these packs of `catalog` are compiled. The project root is looked
/// up once and its config read once (bounded), for the packs and the
/// policy hash alike.
fn engine_for(
    catalog: &Catalog,
    cli_packs: &[String],
    cwd: Option<&str>,
    user: &DevUser,
    profile: Profile,
) -> Active {
    // A cwd that is not a whole path is never looked up (no project), and
    // the call is not judged whole.
    let bad_cwd = cwd.and_then(|c| crate::eval::whole_path_cwd(c).err());
    let start = match cwd {
        Some(c) => PathBuf::from(c),
        None => std::env::current_dir().unwrap_or_default(),
    };
    let project = match bad_cwd {
        Some(_) => Default::default(),
        None => project_packs_known(
            &start,
            |id| catalog.knows(id),
            || catalog.headers().into_iter().map(|h| h.0).collect(),
        ),
    };
    let mut enabled = cli_packs.to_vec();
    enabled.extend(project.enabled);
    let (mut packs, pack_warnings) = catalog.load_active(&enabled);
    let mut warnings: Vec<String> = pack_warnings
        .iter()
        .map(|w| format!("pack warning ({}): {}", w.source, w.message))
        .collect();
    warnings.extend(project.warnings);
    let mut missing: Vec<String> = pack_warnings
        .iter()
        .filter(|w| w.dropped)
        .map(|w| format!("pack {}: {}", w.source, w.message))
        .collect();
    if let Some(why) = bad_cwd {
        missing.push(why);
    }
    // A `--pack` typo would judge with fewer packs than the hook asks for.
    let unknown: Vec<&str> = cli_packs
        .iter()
        .filter(|id| !catalog.knows(id))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        missing.push(format!(
            "--pack names a pack saiife does not know: {} (`saiife packs` lists them)",
            mask_cut(&unknown.join(", "), MAX_PROBLEMS_BYTES)
        ));
    }
    if !project.problems.is_empty() {
        missing.push(format!(
            "project config not usable: {}. A person has to fix that file in an editor",
            mask_cut(&project.problems.join("; "), MAX_PROBLEMS_BYTES)
        ));
    }
    let config = match (&project.root, &project.config_sha256) {
        (None, _) => CONFIG_NONE,
        (Some(_), Some(hash)) => hash.as_str(),
        (Some(_), None) => CONFIG_UNAVAILABLE,
    };
    let ids: Vec<&str> = packs.iter().map(|p| p.id.as_str()).collect();
    let hashes: Vec<(&str, &str)> = user
        .files
        .iter()
        .map(|(id, sha)| (id.as_str(), sha.as_str()))
        .collect();
    let policy = policy_hash(env!("CARGO_PKG_VERSION"), &ids, config, &hashes, profile);
    // The user packs follow the built-ins (their ids are `user.`-prefixed, so
    // they never replace one), compiled strictly for `profile`.
    packs.extend(user.packs.iter().cloned());
    let vars = path_vars(Some(&start), project.root.as_deref());
    // The engine's 50 ms is the hook's latency contract; a test build may scale it
    // (`deadline_scale`), a release build never does.
    let budget = if test_fault("timeout") {
        Duration::ZERO
    } else {
        crate::deadline_scale::scaled(DEFAULT_BUDGET)
    };
    let engine = Engine::new(packs)
        .with_budget(budget)
        .with_paths(vars.clone());
    Active {
        engine,
        vars,
        warnings,
        missing: (!missing.is_empty()).then(|| missing.join("; ")),
        policy,
    }
}

/// The payload could not be judged: record why, and allow (or deny, when
/// failing closed).
fn unusable(fail: Fail, audit: &Audit, input: &str, e: &PayloadError) -> ExitCode {
    fail.unjudged(
        audit,
        input,
        &format!("hook payload not usable: {e}"),
        Some(&format!(
            "hook payload not usable ({e}); failing open (allow)"
        )),
    )
}

/// Judge `command` with `evaluate`, audit the decision and answer the hook.
/// Split out so the crash path can be tested with a panicking evaluator.
#[cfg(test)]
fn decide(
    audit: &Audit,
    command: &str,
    fail: Fail,
    evaluate: impl FnOnce(&str) -> Decision,
) -> ExitCode {
    decide_asked(audit, command, fail, &|_, _| Err(String::new()), |c| {
        Ok((evaluate(c), None))
    })
}

/// How a call is parked with the personal broker ([`crate::dev_park::park`];
/// a fake in tests).
/// The [`Late`] handle arms the watchdog when the call waits.
type Park<'a> =
    dyn Fn(&crate::dev_park::Call, &Late) -> Result<crate::dev_park::Parked, String> + 'a;

/// [`decide`], where `evaluate` also says what to do with an ask rule's
/// deny ([`AskHit`]), or why the call is not judged; `park` parks one.
fn decide_asked(
    audit: &Audit,
    command: &str,
    fail: Fail,
    park: &Park,
    evaluate: impl FnOnce(&str) -> Result<(Decision, Option<AskHit>), String>,
) -> ExitCode {
    let hook_exit = fail.hook_exit;
    // A command that makes the engine panic was not judged: it is blocked.
    // (Release keeps the default panic=unwind, so this is reachable.)
    let (decision, hit) = match std::panic::catch_unwind(AssertUnwindSafe(|| evaluate(command))) {
        Ok(Ok(d)) => d,
        Ok(Err(why)) => return fail.unjudged(audit, command, &why, None),
        Err(_) => {
            return fail.crashed(|kind, why| {
                audit.write(command, kind, None, Some(why));
            })
        }
    };
    if let (
        Decision::Deny {
            pack,
            pattern,
            reason,
            via_inline,
        },
        Some(hit),
    ) = (&decision, hit)
    {
        let deny = AskDeny {
            pack,
            pattern,
            reason,
            via_inline: via_inline.as_deref(),
        };
        return asked(audit, command, hook_exit, deny, hit, park);
    }
    match &decision {
        Decision::Deny {
            pack,
            pattern,
            reason,
            ..
        } => audit.write(
            command,
            DecisionKind::Deny,
            Some((pack, pattern)),
            Some(reason),
        ),
        Decision::Allow {
            trace:
                AllowTrace::AllowRule {
                    pack,
                    pattern,
                    reason,
                },
        } => audit.write(
            command,
            DecisionKind::Allow,
            Some((pack, pattern)),
            Some(reason),
        ),
        Decision::Allow {
            trace: AllowTrace::NoMatch,
        } => audit.write(command, DecisionKind::Allow, None, None),
        Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        } => return fail.unjudged(audit, command, "guard exceeded its latency budget", None),
        Decision::Allow {
            trace: AllowTrace::Unjudgeable { reason },
        } => return fail.unjudged(audit, command, reason, None),
    }

    match decision {
        Decision::Deny {
            pack,
            reason,
            via_inline,
            ..
        } => {
            // Same "BLOCKED by <pack>: <reason> (inline: ...)" shape as
            // `test`/`explain`: the hook path is what a real user hits.
            let where_ = via_inline
                .as_deref()
                .map(|i| format!(" (inline: {i})"))
                .unwrap_or_default();
            deny_out(hook_exit, &format!("BLOCKED by {pack}: {reason}{where_}"))
        }
        Decision::Allow { .. } => allow(),
    }
}

/// Deny with `msg`: exit 2 and stderr (`--hook-exit`), else the JSON deny.
fn deny_out(hook_exit: bool, msg: &str) -> ExitCode {
    if hook_exit {
        warn(msg);
        ExitCode::from(2)
    } else {
        emit_deny(msg)
    }
}

/// The deny an ask rule made.
struct AskDeny<'a> {
    pack: &'a String,
    pattern: &'a String,
    reason: &'a str,
    via_inline: Option<&'a str>,
}

/// Whether the record shows `command` whole: nothing masked, nothing cut.
fn shown_whole(command: &str) -> bool {
    command.chars().count() <= saiife_audit::record::MAX_INPUT_CHARS
        && saiife_audit::mask::mask(command) == command
}

/// An ask rule's deny (first-run phase 2): parked with the personal broker
/// when `hit` says so and the command is shown whole; a grant allows it
/// once (record `approved`), a new request denies naming it (record `ask`).
/// Anything else is the plain deny, saying why it was not parked (fail
/// closed: no allow without a grant).
fn asked(
    audit: &Audit,
    command: &str,
    hook_exit: bool,
    d: AskDeny,
    hit: AskHit,
    park: &Park,
) -> ExitCode {
    let rule = Some((d.pack, d.pattern));
    let plain = |note: &str| plain_deny(audit, command, hook_exit, &d, note);
    let rule_id = match hit {
        AskHit::Note(n) => return plain(&n),
        AskHit::Park { rule_id } => rule_id,
    };
    if !shown_whole(command) {
        return plain(CANNOT_APPROVE);
    }
    let cwd = match &audit.ctx.cwd {
        Some(c) => PathBuf::from(c),
        None => std::env::current_dir().unwrap_or_default(),
    };
    let call = crate::dev_park::Call {
        agent: &audit.agent,
        tool: audit.ctx.tool.as_deref().unwrap_or("unknown"),
        input: command,
        session: audit.ctx.session.as_deref(),
        pack: d.pack,
        rule_id: &rule_id,
        cwd: &cwd,
        run: None,
    };
    let owned = OwnedDeny {
        pack: d.pack.clone(),
        pattern: d.pattern.clone(),
        reason: d.reason.to_string(),
        via_inline: d.via_inline.map(str::to_string),
    };
    let late_audit = audit.clone();
    let late_command = command.to_string();
    let late = Late::new(
        Box::new(move |req| {
            use std::io::Write as _;
            let code = late_deny(&late_audit, &late_command, hook_exit, &owned, req);
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            if code == ExitCode::SUCCESS {
                0
            } else {
                2
            }
        }),
        Arc::new(|code| std::process::exit(code)),
    );
    let parked = std::panic::catch_unwind(AssertUnwindSafe(|| park(&call, &late)))
        .unwrap_or_else(|_| Err("saiife crashed".into()));
    if !late.claim() {
        // The watchdog has answered and ends the process: say nothing more.
        loop {
            std::thread::park();
        }
    }
    use crate::dev_park::Parked;
    match parked {
        Ok(Parked::Granted(n)) => {
            let reason = format!("approved: request #{n}");
            audit.write(command, DecisionKind::Approved, rule, Some(&reason));
            allow()
        }
        Ok(Parked::Pending(n)) => pending_deny(audit, command, rule, hook_exit, n, ""),
        Ok(Parked::PendingOldBroker(n)) => {
            pending_deny(audit, command, rule, hook_exit, n, RESTART_BROKER)
        }
        Ok(Parked::TooMany) => {
            audit.write(command, DecisionKind::Deny, rule, Some(TOO_MANY_PENDING));
            deny_out(hook_exit, TOO_MANY_PENDING)
        }
        Ok(Parked::Ended(n, state)) => {
            let reason = format!("request #{n} {state}");
            audit.write(command, DecisionKind::Deny, rule, Some(&reason));
            deny_out(hook_exit, &ended_text(n, &state))
        }
        Err(why) if why.is_empty() => plain("not parked"),
        Err(why) => plain(&format!("not parked: {why}")),
    }
}

/// The plain deny of an ask rule's call that was not parked, saying why
/// (`note`).
fn plain_deny(audit: &Audit, command: &str, hook_exit: bool, d: &AskDeny, note: &str) -> ExitCode {
    let reason = format!("{} (needs approval; {note})", d.reason);
    audit.write(
        command,
        DecisionKind::Deny,
        Some((d.pack, d.pattern)),
        Some(&reason),
    );
    let where_ = d
        .via_inline
        .map(|i| format!(" (inline: {i})"))
        .unwrap_or_default();
    deny_out(
        hook_exit,
        &format!("BLOCKED by {}: {reason}{where_}", d.pack),
    )
}

/// Added to the pending deny when the broker is from before the blocking
/// entry.
const RESTART_BROKER: &str = " Restart the saiife personal broker to wait for the phone.";

/// The deny naming pending request `n` (record `ask`); `more` ends the text.
fn pending_deny(
    audit: &Audit,
    command: &str,
    rule: Option<(&String, &String)>,
    hook_exit: bool,
    n: u64,
    more: &str,
) -> ExitCode {
    let reason = format!("needs approval: request #{n}");
    audit.write(command, DecisionKind::Ask, rule, Some(&reason));
    // Said to the agent: it must not be told how to approve.
    deny_out(
        hook_exit,
        &format!(
            "Needs approval: request #{n}. Run the same command again after it is approved.{more}"
        ),
    )
}

/// The watchdog fires this long before the hook's own timeout.
const WATCHDOG_MARGIN: Duration = Duration::from_secs(10);

/// When the watchdog of a hook started at `started` with timeout `n`
/// seconds fires: `n - 10` s after the start.
fn watchdog_at(started: Instant, n: u64) -> Instant {
    started + Duration::from_secs(n).saturating_sub(WATCHDOG_MARGIN)
}

/// The hard stop of a waiting hook comes this long before the hook's own
/// timeout.
const HARD_STOP_MARGIN: Duration = Duration::from_secs(5);

/// When the hard stop of a hook started at `started` with timeout `n`
/// seconds comes: `n - 5` s after the start.
fn hard_stop_at(started: Instant, n: u64) -> Instant {
    started + Duration::from_secs(n).saturating_sub(HARD_STOP_MARGIN)
}

/// Whether a hook may wait on this platform: Linux only. A hook killed at
/// its timeout does not block the tool. On macOS `Instant` stands still
/// while the machine sleeps but Claude Code's timer may not, so after a
/// sleep the hook could be killed before the watchdog's deny. Windows has
/// no entry that waits.
pub(crate) const PLATFORM_MAY_WAIT: bool = cfg!(target_os = "linux");

/// The hook timeout (seconds) under which this call may wait for a
/// decision: Claude Code's entry, the host profile, a platform that may wait
/// ([`PLATFORM_MAY_WAIT`]), a valid `SAIIFE_HOOK_TIMEOUT` value `v`. Another
/// agent's hook keeps its 10 s timeout; the box guest never waits.
fn hook_timeout_for(
    agent: &str,
    profile: Profile,
    platform_may_wait: bool,
    v: Option<&std::ffi::OsStr>,
) -> Option<u64> {
    if !platform_may_wait || agent != "claude" || profile != Profile::Host {
        return None;
    }
    crate::dev_park::hook_timeout(v)
}

/// How long the base run looks for the blocking run of the same call: both
/// start together, so it is there soon or not at all.
const TWIN_GRACE: Duration = Duration::from_secs(2);

/// How long the look for a blocking entry on disk may take. As long as the
/// twin's grace: a look that misses makes the base run block a call its twin
/// has had approved (and spends the approval), so a slow disk may take as
/// long here as the twin may take to show up. Only a slow read waits.
const LOOK_LIMIT: Duration = TWIN_GRACE;

/// Why a hook may wait for a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
    None,
    /// Every saiife entry that can run carries a timeout that covers it
    /// ([`saiife_agents::claude_wait`]).
    Covered,
    /// Claude Code blocks the call when the blocking entry's run fails, and
    /// that run is live: no other hook's timeout can let the call through.
    /// The blocking run knows it about itself; the base run has to hear it
    /// from the broker.
    Live,
}

/// The one or two hook runs of this tool call (Claude Code's shared entry and
/// its personal blocking entry), as this run sees them.
#[derive(Debug, Clone, Copy)]
struct TwoRuns {
    entry: Entry,
    /// There is a blocking entry: this run is its, or one is on disk.
    expected: bool,
    /// This run, when there can be two and the call has an id. Its `live` is
    /// false here.
    run: Option<crate::dev_park::HookRun>,
}

impl TwoRuns {
    /// Without a blocking entry on disk nothing at all is different for the
    /// base run.
    fn of(entry: Entry, agent: &str, profile: Profile, ctx: &HookContext) -> Self {
        let blocking = matches!(entry, Entry::Blocking(_));
        let possible = agent == "claude"
            && profile == Profile::Host
            && saiife_agents::claude_wait::blocking_platform();
        // Scaled in a debug build only, like the twin's grace: missing the
        // look makes the base run block a call its twin has had approved.
        let look = crate::deadline_scale::scaled(LOOK_LIMIT);
        let expected = possible && (blocking || within(look, blocking_entry_on_disk));
        let call = crate::dev_park::call_id(ctx.session.as_deref(), ctx.tool_use_id.as_deref());
        TwoRuns {
            entry,
            expected,
            run: call
                .filter(|_| expected)
                .map(|call| crate::dev_park::HookRun {
                    call,
                    blocking,
                    live: false,
                }),
        }
    }

    /// The timeout (seconds) of this run's entry, when it may wait at all.
    /// `inherited`: the value of `SAIIFE_HOOK_TIMEOUT`, which says nothing
    /// about the blocking entry's run. Two runs that the broker cannot tell
    /// to be of one call would need two approvals: no wait.
    fn timeout(
        &self,
        agent: &str,
        profile: Profile,
        inherited: Option<&std::ffi::OsStr>,
    ) -> Option<u64> {
        if self.expected && self.run.is_none() {
            return None;
        }
        match self.entry {
            Entry::Base => hook_timeout_for(
                agent,
                profile,
                PLATFORM_MAY_WAIT || self.expected,
                inherited,
            ),
            Entry::Blocking(n) => n.filter(|_| self.expected),
        }
    }

    /// `covered` and `blocks` are the two checks; the second is for the
    /// blocking run only.
    fn basis(&self, covered: impl FnOnce() -> bool, blocks: impl FnOnce() -> bool) -> Basis {
        match self.entry {
            Entry::Blocking(_) if self.run.is_some() && blocks() => Basis::Live,
            _ if covered() => Basis::Covered,
            Entry::Base if self.run.is_some() => Basis::Live,
            _ => Basis::None,
        }
    }

    /// The wait under an entry with timeout `n`.
    fn wait(&self, basis: Basis, n: u64) -> crate::dev_park::Wait {
        use crate::dev_park::{wait_for, Wait};
        match (basis, self.entry) {
            (Basis::None, _) => Wait::No,
            (Basis::Covered, _) => Wait::For(wait_for(n)),
            (Basis::Live, Entry::Base) => Wait::IfTwin {
                grace: crate::deadline_scale::scaled(TWIN_GRACE),
                then: wait_for(n),
            },
            // It has announced itself: the broker knows at once or never.
            (Basis::Live, Entry::Blocking(_)) => Wait::IfTwin {
                grace: Duration::ZERO,
                then: wait_for(n),
            },
        }
    }
}

/// The folder Claude Code was started in.
fn claude_project_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
}

/// Whether Claude Code may have a blocking entry for this session. One in a
/// place that is not certain counts too: it only makes this run name its call.
fn blocking_entry_on_disk() -> bool {
    use saiife_agents::claude_blocking::{loaded_from, maybe_there};
    claude_project_dir().is_some_and(|d| maybe_there(&loaded_from(&d).unwrap_or(d)))
}

/// What must hold for the blocking run to say that Claude Code blocks the
/// call when it fails.
#[derive(Debug, Clone)]
struct BlockingChecks {
    platform: bool,
    /// Managed settings, or not certain that there are none.
    managed: bool,
    /// The Claude Code that started this hook.
    version: Option<saiife_agents::claude_blocking::Version>,
    /// The flag's value.
    timeout: u64,
    /// The entry in the settings file that Claude Code loads.
    entry: Option<saiife_agents::claude_blocking::EntryState>,
}

/// Any doubt is no.
fn blocking_may_wait(c: &BlockingChecks) -> bool {
    use saiife_agents::claude_blocking::{EntryState, MIN_VERSION, TIMEOUT_SECS};
    c.platform
        && !c.managed
        && c.version.is_some_and(|v| v >= MIN_VERSION)
        && c.timeout == TIMEOUT_SECS
        && c.entry == Some(EntryState::Exact)
}

/// [`blocking_may_wait`] on this machine, in the blocking entry's run.
fn blocks_on_failure(timeout: u64, session: Option<&str>) -> bool {
    use saiife_agents::{claude_blocking, claude_wait};
    let env = |k| std::env::var_os(k);
    blocking_may_wait(&BlockingChecks {
        platform: timed("platform", claude_wait::blocking_platform),
        managed: timed("managed", || {
            claude_wait::managed_machine(|| timed("user name", own_name))
        }),
        version: timed("version", || {
            claude_blocking::running_version(
                env("AI_AGENT").as_deref(),
                env("CLAUDE_CODE_SESSION_ID").as_deref(),
                session,
            )
        }),
        timeout,
        entry: timed("entry", || {
            claude_project_dir()
                .and_then(|d| claude_blocking::loaded_from(&d))
                .and_then(|d| claude_blocking::state(&d).ok())
        }),
    })
}

/// Runs a step of [`blocks_on_failure`]. A debug build with
/// `SAIIFE_TEST_STEP_TIMES` says on stderr when it starts and how long it took, so
/// a step that never ends shows too.
fn timed<T>(step: &str, f: impl FnOnce() -> T) -> T {
    #[cfg(debug_assertions)]
    if std::env::var_os("SAIIFE_TEST_STEP_TIMES").is_some() {
        eprintln!("step {step}: starts");
        let start = Instant::now();
        let out = f();
        eprintln!("step {step}: {:?}", start.elapsed());
        return out;
    }
    let _ = step;
    f()
}

/// The user's login name, for the folder of their macOS profiles.
pub(crate) fn own_name() -> Option<String> {
    #[cfg(target_os = "macos")]
    return saiife_ipc::client::system_entry(rustix::process::getuid().as_raw()).map(|e| e.name);
    #[cfg(not(target_os = "macos"))]
    None
}

/// The `timeout` when the hook may wait under it: the watchdog and the hard
/// stop are armed for `at` first (what `verify` reads can hang), then `verify` must say yes
/// within [`VERIFY_LIMIT`]. No timeout or no watchdog: `None`, nothing
/// verified. Not verified: `None` with the watchdog off again.
fn plan_wait(
    timeout: Option<u64>,
    late: &Late,
    at: impl FnOnce(u64) -> (Instant, Instant),
    verify: impl FnOnce(u64) -> bool + Send + 'static,
) -> Option<u64> {
    let n = timeout?;
    let (watchdog, hard_stop) = at(n);
    if !late.arm(watchdog, hard_stop) {
        return None;
    }
    // Scaled in a debug build only, like the look and the twin's grace: a
    // base run that misses it does not wait, and blocks a call its twin has
    // had approved. The watchdog is armed already.
    let limit = crate::deadline_scale::scaled(VERIFY_LIMIT);
    if !within(limit, move || verify(n)) {
        late.disarm();
        return None;
    }
    Some(n)
}

/// How long the check that the hook may wait can take: the entry may really
/// be an old one, so the plain deny must still land well inside 10 s.
const VERIFY_LIMIT: Duration = Duration::from_secs(2);

/// Whether `f` says yes within `limit`, on its own thread. No thread, no
/// answer in time or a panic: false.
fn within(limit: Duration, f: impl FnOnce() -> bool + Send + 'static) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("hook-verify".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .is_ok()
        && rx.recv_timeout(limit).unwrap_or(false)
}

/// [`AskDeny`], owned, for the watchdog's thread.
struct OwnedDeny {
    pack: String,
    pattern: String,
    reason: String,
    via_inline: Option<String>,
}

/// What the watchdog answers: the pending deny when the request is known,
/// else the plain deny. Never an allow.
fn late_deny(
    audit: &Audit,
    command: &str,
    hook_exit: bool,
    d: &OwnedDeny,
    request: Option<u64>,
) -> ExitCode {
    match request {
        Some(n) => {
            let rule = Some((&d.pack, &d.pattern));
            pending_deny(audit, command, rule, hook_exit, n, "")
        }
        None => {
            let d = AskDeny {
                pack: &d.pack,
                pattern: &d.pattern,
                reason: &d.reason,
                via_inline: d.via_inline.as_deref(),
            };
            plain_deny(
                audit,
                command,
                hook_exit,
                &d,
                "not parked: the hook ran out of time",
            )
        }
    }
}

/// What the watchdog runs when it fires, with the request id if known: it
/// answers and returns the exit code that goes with the answer.
type LateFire = Box<dyn FnOnce(Option<u64>) -> i32 + Send>;

/// Ends the process with an exit code (a fake in tests).
type LateExit = Arc<dyn Fn(i32) + Send + Sync>;

/// Set to true to stop a thread in [`wait_until`].
type Cancel = Arc<(Mutex<bool>, Condvar)>;

/// Waits until `at`, or until `cancel` is set (`None`). At `at` the lock is
/// returned still held, so what the caller does with it comes before any
/// later [`stop`].
fn wait_until(cancel: &Cancel, at: Instant) -> Option<MutexGuard<'_, bool>> {
    let (m, cv) = &**cancel;
    let mut cancelled = m.lock().unwrap_or_else(|p| p.into_inner());
    while !*cancelled {
        let now = Instant::now();
        if now >= at {
            return Some(cancelled);
        }
        cancelled = cv
            .wait_timeout(cancelled, at - now)
            .unwrap_or_else(|p| p.into_inner())
            .0;
    }
    None
}

/// Sets `cancel`.
fn stop(cancel: &Cancel) {
    let (m, cv) = &**cancel;
    *m.lock().unwrap_or_else(|p| p.into_inner()) = true;
    cv.notify_all();
}

/// The backstops of a waiting hook, two threads once armed.
///
/// The watchdog answers with [`late_deny`] unless the main thread has
/// finished first, even when a broker call hangs. Exactly one of the two
/// answers: whoever takes `done` first.
///
/// The hard stop comes later and ends the process with the deny code, with
/// no record and no output, whoever has the answer: the one that has it can
/// hang in the audit write or the output. [`Late::claim`] does not stop it.
struct Late {
    done: Arc<AtomicBool>,
    request: Arc<Mutex<Option<u64>>>,
    watchdog: Cancel,
    hard_stop: Cancel,
    fire: Mutex<Option<(LateFire, LateExit)>>,
}

impl Late {
    fn new(fire: LateFire, exit: LateExit) -> Self {
        Late {
            done: Arc::default(),
            request: Arc::default(),
            watchdog: Cancel::default(),
            hard_stop: Cancel::default(),
            fire: Mutex::new(Some((fire, exit))),
        }
    }

    /// The broker created request `n`.
    fn created(&self, n: u64) {
        *self.request.lock().unwrap_or_else(|p| p.into_inner()) = Some(n);
    }

    /// Starts the watchdog to fire at `at` and the hard stop for
    /// `hard_stop`. False when one of them cannot run (already armed, no
    /// thread): then the hook must not wait, and neither is left running.
    fn arm(&self, at: Instant, hard_stop: Instant) -> bool {
        let Some((fire, exit)) = self.fire.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            return false;
        };
        let (cancel, hard_exit) = (Arc::clone(&self.hard_stop), Arc::clone(&exit));
        let hard = std::thread::Builder::new()
            .name("hook-hard-stop".into())
            .spawn(move || {
                if wait_until(&cancel, hard_stop).is_some() {
                    hard_exit(2);
                }
            });
        if hard.is_err() {
            return false;
        }
        let (done, request, cancel) = (
            Arc::clone(&self.done),
            Arc::clone(&self.request),
            Arc::clone(&self.watchdog),
        );
        let watchdog = std::thread::Builder::new()
            .name("hook-watchdog".into())
            .spawn(move || {
                let Some(held) = wait_until(&cancel, at) else {
                    return;
                };
                // Taken under the lock, so `disarm` knows who has it.
                if done.swap(true, Ordering::SeqCst) {
                    return;
                }
                drop(held);
                // This thread has the only answer now: it must end the
                // process whatever happens, with the deny code (2) when the
                // handler panics. Nothing here may panic unguarded.
                let code = std::panic::catch_unwind(AssertUnwindSafe(move || {
                    let req = *request.lock().unwrap_or_else(|p| p.into_inner());
                    fire(req)
                }))
                .unwrap_or_else(|panic| {
                    // Dropping a panic's payload could panic again.
                    std::mem::forget(panic);
                    2
                });
                exit(code);
            });
        if watchdog.is_err() {
            stop(&self.hard_stop);
            return false;
        }
        true
    }

    /// The main thread's end: false when the watchdog has already taken
    /// it (then the main thread must not answer). Stops the watchdog, not
    /// the hard stop: the main thread's answer can still hang.
    fn claim(&self) -> bool {
        let won = !self.done.swap(true, Ordering::SeqCst);
        stop(&self.watchdog);
        won
    }

    /// The hook does not wait after all: stops both without taking the
    /// answer. If the watchdog has already taken it, [`Late::claim`] still
    /// says so and the hard stop stays, since that answer can hang.
    fn disarm(&self) {
        stop(&self.watchdog);
        if !self.done.load(Ordering::SeqCst) {
            stop(&self.hard_stop);
        }
    }
}

/// What the agent is told when its request ended (`state`: rejected,
/// expired, ...) while the hook waited.
fn ended_text(n: u64, state: &str) -> String {
    format!("Request #{n} was {state}. It was not run.")
}

/// Everything about this hook call except the decision, so each exit path
/// writes a complete record with one call.
#[derive(Clone)]
struct Audit {
    dir: Option<PathBuf>,
    agent: String,
    ctx: HookContext,
    project: String,
    /// `--pack` ids, for the policy hash of a call that built no engine.
    cli_packs: Vec<String>,
    /// Set by `active_engine` from the engine it built; a call that built
    /// none gets the `--pack` ids with the config `unavailable` marker.
    policy: OnceCell<String>,
    /// Why the user packs are off for this call (they did not load).
    pack_error: Option<String>,
    /// [`Active::missing`], when failing open.
    missing: OnceCell<String>,
    /// Set when this call can have two hook runs, which both write a record.
    run: Option<crate::dev_park::HookRun>,
}

impl Audit {
    fn new(agent: &str, ctx: HookContext, cli_packs: &[String]) -> Self {
        let project = ctx.cwd.clone().unwrap_or_else(|| {
            std::env::current_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_default()
        });
        let dir = store::default_dir();
        if dir.is_none() {
            warn("could not determine the audit directory; this decision is not audited");
        }
        Self {
            dir,
            agent: agent.to_string(),
            ctx,
            project,
            cli_packs: cli_packs.to_vec(),
            policy: OnceCell::new(),
            pack_error: None,
            missing: OnceCell::new(),
            run: None,
        }
    }

    /// `sha256:<hex>` of the rules in force for this call. Never reads a
    /// file: without an engine nothing is known beyond the `--pack` ids.
    fn policy(&self) -> &str {
        self.policy.get_or_init(|| {
            let ids: Vec<&str> = self.cli_packs.iter().map(String::as_str).collect();
            policy_hash(
                env!("CARGO_PKG_VERSION"),
                &ids,
                CONFIG_UNAVAILABLE,
                &[],
                Profile::Host,
            )
        })
    }

    /// Best-effort: a failed write is reported on stderr and otherwise ignored.
    fn write(
        &self,
        input: &str,
        decision: DecisionKind,
        rule: Option<(&String, &String)>,
        reason: Option<&str>,
    ) {
        let Some(dir) = &self.dir else {
            return;
        };
        // An allowed call was judged without some of its packs: say so.
        let missing: Vec<&str> = [self.pack_error.as_ref(), self.missing.get()]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let missing = missing.join("; ");
        let (decision, reason) = match decision {
            DecisionKind::Allow if !missing.is_empty() => {
                (DecisionKind::ErrorAllowed, Some(missing.as_str()))
            }
            _ => (decision, reason),
        };
        let mut rec = Record::new(
            NewRecord {
                agent: &self.agent,
                project: &self.project,
                session: self.ctx.session.as_deref(),
                tool: self.ctx.tool.as_deref().unwrap_or("unknown"),
                input,
                decision,
                pack: rule.map(|(p, _)| p.as_str()),
                rule: rule.map(|(_, r)| r.as_str()),
                reason,
                mode: "developer",
                policy: Some(self.policy()),
                permission_mode: self.ctx.permission_mode.as_deref(),
            },
            env!("CARGO_PKG_VERSION"),
        );
        if let Some(run) = &self.run {
            rec.set_call(&crate::dev_park::call_hex(&run.call), run.blocking);
        }
        if let Err(e) = append_chained(dir, rec) {
            match written_unchained(&e) {
                Some(u) => warn(&format!("{u}; decision unaffected")),
                None => warn(&format!("audit write failed ({e}); decision unaffected")),
            }
        }
    }
}

/// The policy's config part when there is no project config.
const CONFIG_NONE: &str = "none";
/// The policy's config part when the config could not be read (refused,
/// too large, a symlink) or no engine was built for the call.
const CONFIG_UNAVAILABLE: &str = "unavailable";

/// `sha256:<hex>` over the saiife version, the sorted unique active pack ids
/// and `config`: the hex SHA-256 of the project config's bytes, or
/// `CONFIG_NONE` / `CONFIG_UNAVAILABLE`. `user` is `(id, sha256)` of each user
/// pack, one line each sorted by id; `profile box` follows when the box
/// profile is used. With neither, the text is what it was before user packs.
fn policy_hash(
    version: &str,
    active_pack_ids: &[&str],
    config: &str,
    user: &[(&str, &str)],
    profile: Profile,
) -> String {
    let mut ids: Vec<&str> = active_pack_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut text = format!(
        "saiife-policy-v1\nsaiife {version}\npacks {}\nconfig {config}\n",
        ids.join(",")
    );
    let mut user: Vec<&(&str, &str)> = user.iter().collect();
    user.sort_unstable();
    for (id, sha) in user {
        text.push_str(&format!("user {id} {sha}\n"));
    }
    if profile == Profile::Box {
        text.push_str("profile box\n");
    }
    format!("sha256:{}", sha256_hex(text.as_bytes()))
}

/// Allow = exit 0 with NOTHING on stdout, for every agent and both modes.
/// An explicit `permissionDecision: "allow"` would skip Claude Code's own
/// permission prompts, and Codex treats an allow without `updatedInput` as a
/// failed hook. Silence means "no objection": the agent's normal flow runs.
fn allow() -> ExitCode {
    ExitCode::SUCCESS
}

/// Emit a PreToolUse "deny" response with a reason and exit 0 (the JSON
/// carries the block decision).
fn emit_deny(reason: &str) -> ExitCode {
    let payload = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    });
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    // The deny only works if the agent can read it. When stdout is gone,
    // fail closed: the reason on stderr and exit 2 (the universal block).
    if writeln!(out, "{payload}")
        .and_then(|()| out.flush())
        .is_err()
    {
        crate::warn(&format!("BLOCKED: {reason}"));
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A look at the agent's settings that takes a second (a loaded machine,
    /// a slow disk) still finds the blocking entry; one that never answers
    /// gives up.
    #[test]
    fn a_slow_look_still_counts() {
        assert!(LOOK_LIMIT >= TWIN_GRACE);
        assert!(within(LOOK_LIMIT, || {
            std::thread::sleep(Duration::from_secs(1));
            true
        }));
        assert!(!within(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(1));
            true
        }));
    }

    #[test]
    fn agent_is_taken_from_args_when_present() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            agent_from_args(&a(&["check", "--agent", "codex", "--x"])),
            Some("codex")
        );
        assert_eq!(
            agent_from_args(&a(&["check", "--agent=gemini"])),
            Some("gemini")
        );
        assert_eq!(agent_from_args(&a(&["check", "--x", "--agent"])), None);
        assert_eq!(agent_from_args(&a(&["check"])), None);
    }

    const OPEN: Fail = Fail {
        closed: false,
        blocking: false,
        hook_exit: true,
    };
    const CLOSED: Fail = Fail {
        closed: true,
        blocking: false,
        hook_exit: true,
    };

    /// Failing closed, every call the guard could not judge is denied and
    /// recorded `error_denied`; a judged allow is still an allow.
    #[test]
    fn fail_closed_denies_what_was_not_judged() {
        let dir = tempfile::tempdir().unwrap();
        let audit = audit_in(dir.path());
        let code = decide(&audit, "rm -rf /tmp/x", CLOSED, |_| panic!("engine bug"));
        assert_eq!(code, ExitCode::from(2));
        let timeout = || Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        };
        assert_eq!(
            decide(&audit, "x", CLOSED, |_| timeout()),
            ExitCode::from(2)
        );
        let unjudgeable = || Decision::Allow {
            trace: AllowTrace::Unjudgeable {
                reason: "glob too large to judge".into(),
            },
        };
        assert_eq!(
            decide(&audit, "y", CLOSED, |_| unjudgeable()),
            ExitCode::from(2)
        );
        let allow = || Decision::Allow {
            trace: AllowTrace::NoMatch,
        };
        assert_eq!(decide(&audit, "ls", CLOSED, |_| allow()), ExitCode::SUCCESS);
        let recs = store::read_all(dir.path()).records;
        let kinds: Vec<_> = recs[1..].iter().map(|r| r.decision).collect();
        assert_eq!(
            kinds,
            [
                DecisionKind::ErrorDenied,
                DecisionKind::ErrorDenied,
                DecisionKind::ErrorDenied,
                DecisionKind::Allow
            ]
        );
        assert_eq!(recs[1].reason.as_deref(), Some("guard crashed"));
        assert_eq!(
            recs[2].reason.as_deref(),
            Some("guard exceeded its latency budget")
        );
        // Open, the same calls are allowed.
        assert_eq!(decide(&audit, "x", OPEN, |_| timeout()), ExitCode::SUCCESS);
    }

    /// Fail policy under `Strictest`: a note from the POSIX or cmd reading and a
    /// timeout are recorded and follow `Fail`: `error_allowed` in developer mode,
    /// `error_denied` in locked. A panic is `error_denied`, and a PowerShell
    /// reading it cannot read a deny, in both.
    #[test]
    fn fail_policy_under_strictest() {
        use saiifeguard::payload::Dialects;
        use saiifeguard::wintable::Dialect::{Posix, PowerShell};
        const STRICTEST: Dialects = Dialects::Strictest(PowerShell, Posix);
        let engine = Engine::new(Vec::new());
        let timeout = || Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        };
        for (fail, code, kind) in [
            (OPEN, ExitCode::SUCCESS, DecisionKind::ErrorAllowed),
            (CLOSED, ExitCode::from(2), DecisionKind::ErrorDenied),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let audit = audit_in(dir.path());
            // cmd: `%h%d`. POSIX: a brace expansion too large to judge.
            for cmd in ["git log --format=%h%d", "echo a{1..99999999}b"] {
                let got = decide(&audit, cmd, fail, |c| engine.evaluate_call(c, STRICTEST));
                assert_eq!(got, code, "{cmd}");
            }
            assert_eq!(decide(&audit, "x", fail, |_| timeout()), code);
            let crash = decide(&audit, "y", fail, |_| panic!("engine bug"));
            assert_eq!(crash, ExitCode::from(2));
            let got = decide(&audit, "iex $x", fail, |c| {
                engine.evaluate_call(c, STRICTEST)
            });
            assert_eq!(got, ExitCode::from(2));
            let recs = store::read_all(dir.path()).records;
            let kinds: Vec<_> = recs.iter().rev().take(5).map(|r| r.decision).collect();
            let crash = DecisionKind::ErrorDenied;
            assert_eq!(kinds, [DecisionKind::Deny, crash, kind, kind, kind]);
        }
    }

    fn audit_in(dir: &std::path::Path) -> Audit {
        Audit {
            dir: Some(dir.to_path_buf()),
            agent: "claude".into(),
            ctx: HookContext::default(),
            project: "/p".into(),
            cli_packs: Vec::new(),
            policy: OnceCell::new(),
            pack_error: None,
            missing: OnceCell::new(),
            run: None,
        }
    }

    const BROKEN_CORE: &str = r#"
[pack]
id = "core.broken"
triggers = ["thing"]
[[deny]]
pattern = '('
reason = "bad regex"
[[deny]]
pattern = '^thing\s+wipe'
reason = "wipes the thing"
"#;
    const OPT_IN: &str = r#"
[pack]
id = "opt.thing"
default_on = false
triggers = ["thing"]
[[deny]]
pattern = '^thing\s+drop'
reason = "drops the thing"
"#;

    /// `check` compiles only the active packs, yet still reports a broken
    /// built-in's warning and judges exactly as before: the default-on pack
    /// denies, the opt-in pack applies only once the project enables it.
    #[test]
    fn lazy_packs_keep_warnings() {
        let cat =
            Catalog::from_sources(&[("<t>core.broken", BROKEN_CORE), ("<t>opt.thing", OPT_IN)]);
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let Active {
            engine,
            warnings,
            missing,
            ..
        } = engine_for(&cat, &[], Some(cwd), &DevUser::default(), Profile::Host);
        let missing = missing.expect("a dropped rule does not judge the call");
        assert!(missing.contains("core.broken"), "{missing}");
        assert!(
            warnings.iter().any(
                |w| w.starts_with("pack warning (<t>core.broken): skipping uncompilable regex")
            ),
            "{warnings:?}"
        );
        assert!(engine.evaluate("thing wipe").is_deny());
        assert!(!engine.evaluate("thing drop").is_deny());

        std::fs::create_dir(p.path().join(".saiife")).unwrap();
        std::fs::write(
            p.path().join(".saiife/config.toml"),
            "packs = [\"opt.thing\"]\n",
        )
        .unwrap();
        let Active {
            engine, warnings, ..
        } = engine_for(&cat, &[], Some(cwd), &DevUser::default(), Profile::Host);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(engine.evaluate("thing wipe").is_deny());
        assert!(engine.evaluate("thing drop").is_deny());
        let engine = engine_for(
            &cat,
            &["opt.thing".into()],
            None,
            &DevUser::default(),
            Profile::Host,
        )
        .engine;
        assert!(engine.evaluate("thing drop").is_deny());
    }

    /// A `--pack` id that no pack has (a typo in the hook's command) is
    /// named, so the call is not judged with fewer packs than asked for.
    #[test]
    fn an_unknown_cli_pack_is_missing() {
        let cat = Catalog::from_sources(&[("<t>opt.thing", OPT_IN)]);
        let run = |packs: &[String]| {
            engine_for(&cat, packs, None, &DevUser::default(), Profile::Host).missing
        };
        assert_eq!(run(&["opt.thing".into()]), None);
        let missing = run(&["opt.thing".into(), "opt.thnig".into()]).expect("named");
        assert!(
            missing.contains("--pack") && missing.contains("opt.thnig"),
            "{missing}"
        );
    }

    /// A payload cwd that is not a whole path is not looked up: the project's
    /// packs are unknown, so the call is not judged whole.
    #[test]
    fn a_cwd_that_is_not_a_whole_path_is_missing() {
        let cat = Catalog::from_sources(&[("<t>opt.thing", OPT_IN)]);
        let a = engine_for(&cat, &[], Some("proj"), &DevUser::default(), Profile::Host);
        let missing = a.missing.expect("named");
        assert!(missing.contains("cwd"), "{missing}");
    }

    #[test]
    fn engine_panic_blocks_and_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let code = decide(&audit_in(dir.path()), "rm -rf /tmp/x", OPEN, |_| {
            panic!("engine bug")
        });
        assert_eq!(code, ExitCode::from(2));
        let recs = store::read_all(dir.path()).records;
        // Genesis line, then the record.
        assert_eq!(recs.len(), 2);
        let r = &recs[1];
        assert_eq!(r.decision, DecisionKind::ErrorDenied);
        assert_eq!(r.input, "rm -rf /tmp/x");
        assert_eq!(r.reason.as_deref(), Some("guard crashed"));
    }

    #[test]
    fn normal_decision_still_flows_through_decide() {
        let dir = tempfile::tempdir().unwrap();
        let code = decide(&audit_in(dir.path()), "ls", OPEN, |_| Decision::Allow {
            trace: AllowTrace::NoMatch,
        });
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            store::read_all(dir.path()).records[1].decision,
            DecisionKind::Allow
        );
    }

    /// The policy hash names the packs actually compiled (a broken
    /// default-on pack still counts, an opt-in one only once enabled) and
    /// the exact config bytes they were chosen from.
    #[test]
    fn policy_names_the_compiled_packs_and_config() {
        let cat =
            Catalog::from_sources(&[("<t>core.broken", BROKEN_CORE), ("<t>opt.thing", OPT_IN)]);
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(
            engine_for(&cat, &[], Some(cwd), &DevUser::default(), Profile::Host).policy,
            policy_hash(v, &["core.broken"], CONFIG_NONE, &[], Profile::Host)
        );
        std::fs::create_dir(p.path().join(".saiife")).unwrap();
        let cfg = "packs = [\"opt.thing\"]\n";
        std::fs::write(p.path().join(".saiife/config.toml"), cfg).unwrap();
        assert_eq!(
            engine_for(&cat, &[], Some(cwd), &DevUser::default(), Profile::Host).policy,
            policy_hash(
                v,
                &["core.broken", "opt.thing"],
                &sha256_hex(cfg.as_bytes()),
                &[],
                Profile::Host
            )
        );
        // Unparseable bytes are still the config in force: hashed as read.
        std::fs::write(p.path().join(".saiife/config.toml"), "packs = [\n").unwrap();
        assert_eq!(
            engine_for(&cat, &[], Some(cwd), &DevUser::default(), Profile::Host).policy,
            policy_hash(
                v,
                &["core.broken"],
                &sha256_hex(b"packs = [\n"),
                &[],
                Profile::Host
            )
        );
    }

    /// A call that built no engine never reads the config: its policy is
    /// the `--pack` ids with the `unavailable` marker.
    #[test]
    fn policy_without_engine_is_the_unavailable_marker() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = audit_in(dir.path());
        a.cli_packs = vec!["db.postgres".into()];
        assert_eq!(
            a.policy(),
            policy_hash(
                env!("CARGO_PKG_VERSION"),
                &["db.postgres"],
                CONFIG_UNAVAILABLE,
                &[],
                Profile::Host
            )
        );
    }

    #[test]
    fn policy_hash_changes_with_config() {
        let h = |v: &str, ids: &[&str], cfg: Option<&[u8]>| {
            policy_hash(
                v,
                ids,
                &cfg.map_or_else(|| CONFIG_NONE.to_string(), sha256_hex),
                &[],
                Profile::Host,
            )
        };
        let base = h("0.1.0", &["a", "b"], Some(b"x"));
        assert!(base.starts_with("sha256:") && base.len() == 7 + 64);
        assert_eq!(base, h("0.1.0", &["a", "b"], Some(b"x")));
        assert_ne!(base, h("0.1.0", &["a", "b"], Some(b"y")));
        assert_ne!(base, h("0.1.0", &["a", "b"], None));
        assert_ne!(base, h("0.1.0", &["a", "b", "c"], Some(b"x")));
        assert_ne!(base, h("0.2.0", &["a", "b"], Some(b"x")));
        assert_ne!(
            base,
            policy_hash("0.1.0", &["a", "b"], CONFIG_UNAVAILABLE, &[], Profile::Host)
        );
        assert_eq!(base, h("0.1.0", &["b", "a", "a"], Some(b"x")));
    }

    #[test]
    fn policy_hash_text_is_exact() {
        let want = format!(
            "sha256:{}",
            sha256_hex(b"saiife-policy-v1\nsaiife 1\npacks a,b\nconfig none\n")
        );
        assert_eq!(
            policy_hash("1", &["b", "a"], CONFIG_NONE, &[], Profile::Host),
            want
        );
        let want = format!(
            "sha256:{}",
            sha256_hex(b"saiife-policy-v1\nsaiife 1\npacks a\nconfig unavailable\n")
        );
        assert_eq!(
            policy_hash("1", &["a"], CONFIG_UNAVAILABLE, &[], Profile::Host),
            want
        );
    }

    #[test]
    fn dev_hash_unchanged_without_user_packs() {
        let want = format!(
            "sha256:{}",
            sha256_hex(b"saiife-policy-v1\nsaiife 1\npacks a,b\nconfig none\n")
        );
        assert_eq!(
            policy_hash("1", &["b", "a"], CONFIG_NONE, &[], Profile::Host),
            want
        );
    }

    /// FU1: the guard_checks send reaches a listener at the guest's local
    /// socket path, as one `{"t":"guard_checks","n":1}` frame.
    #[cfg(target_os = "linux")]
    #[test]
    fn guard_check_send_reaches_the_local_socket() {
        use std::os::unix::net::UnixListener;
        let t = tempfile::tempdir().unwrap();
        let mut env = saiife_guest::GuestEnv::system();
        env.root = t.path().to_path_buf();
        let sock = env.path(saiife_boxproto::ports::GUEST_LOCAL_SOCK);
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        let l = UnixListener::bind(&sock).unwrap();
        send_guard_check(env, std::time::Duration::from_secs(2));
        let (mut s, _) = l.accept().unwrap();
        let ev: saiife_guest::Event = saiife_boxproto::frame::read_msg(&mut s).unwrap().unwrap();
        assert_eq!(ev, saiife_guest::Event::GuardChecks { n: 1 });
    }

    /// FU1: no socket (off the box, or the guest is gone): it returns
    /// quickly (no output and an unchanged verdict are pinned on the binary
    /// by `hook_exit::box_profile_guard_send_changes_no_outcome`).
    #[test]
    fn guard_check_send_without_a_socket_is_quick() {
        let t = tempfile::tempdir().unwrap();
        let mut env = saiife_guest::GuestEnv::system();
        env.root = t.path().to_path_buf();
        let t0 = std::time::Instant::now();
        send_guard_check(env, std::time::Duration::from_millis(250));
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn dev_hash_names_the_box_profile() {
        let want = format!(
            "sha256:{}",
            sha256_hex(b"saiife-policy-v1\nsaiife 1\npacks a,b\nconfig none\nprofile box\n")
        );
        let boxed = policy_hash("1", &["b", "a"], CONFIG_NONE, &[], Profile::Box);
        assert_eq!(boxed, want);
        assert_ne!(
            boxed,
            policy_hash("1", &["b", "a"], CONFIG_NONE, &[], Profile::Host)
        );
    }

    #[test]
    fn dev_hash_lists_user_packs() {
        let want = format!(
            "sha256:{}",
            sha256_hex(
                b"saiife-policy-v1\nsaiife 1\npacks a\nconfig none\nuser user.a aa\nuser user.b bb\n"
            )
        );
        // Sorted by id, whatever the order given.
        assert_eq!(
            policy_hash(
                "1",
                &["a"],
                CONFIG_NONE,
                &[("user.b", "bb"), ("user.a", "aa")],
                Profile::Host
            ),
            want
        );
        assert_ne!(
            want,
            policy_hash(
                "1",
                &["a"],
                CONFIG_NONE,
                &[("user.a", "ab"), ("user.b", "bb")],
                Profile::Host
            )
        );
    }

    /// A user pack is judged after the built-ins, and an `ask` rule's deny
    /// is parked when the developer `[guard] ask` lists it, noted when the
    /// developer config does not exist yet, plain otherwise.
    #[test]
    fn user_pack_denies_and_ask_rule_is_noted() {
        let text = "[pack]\nid = \"user.t\"\ntriggers = [\"zz\"]\n[[deny]]\nid = \"plain\"\npattern = '^zz plain'\nreason = \"r1\"\n[[deny]]\nid = \"asked\"\npattern = '^zz asked'\nreason = \"r2\"\nask = true\n";
        let packs = load_user_packs(
            &[UserSrc {
                source: "<t>",
                text,
            }],
            PathStyle::host(),
            Profile::Host,
        )
        .unwrap();
        let user = DevUser {
            ask: vec!["user.t/asked".into()],
            files: vec![("user.t".into(), "ab".into())],
            packs,
        };
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let cat = Catalog::from_sources(&[]);
        let a = engine_for(&cat, &[], Some(cwd), &user, Profile::Host);
        let posix = saiifeguard::payload::Dialects::One(saiifeguard::wintable::Dialect::Posix);
        let hit = |cmd: &str, dev: Vec<String>| {
            let d = a.engine.evaluate(cmd);
            assert!(d.is_deny(), "{cmd}");
            ask_hit(&a.engine, (cmd, posix), &d, &user.ask, || Ok(dev))
        };
        assert_eq!(hit("zz plain", vec![]), None);
        assert_eq!(
            hit("zz asked", vec![]),
            Some(AskHit::Note(NOT_SET_UP.into()))
        );
        assert_eq!(
            hit("zz asked", vec!["user.t/asked".into()]),
            Some(AskHit::Park {
                rule_id: "asked".into()
            })
        );
        // Another rule denies the same line too: a plain deny.
        assert_eq!(hit("zz asked; zz plain", vec!["user.t/asked".into()]), None);
        // A developer config that does not load: a plain deny.
        let d = a.engine.evaluate("zz asked");
        assert_eq!(
            ask_hit(
                &a.engine,
                ("zz asked", posix),
                &d,
                &[],
                || Err("bad".into())
            ),
            None
        );
    }

    fn deny() -> (String, String) {
        ("user.t".to_string(), "^zz".to_string())
    }

    /// `asked` with `park` answering `answer`: exit code, the records after
    /// genesis, and how often `park` ran.
    fn run_asked(
        command: &str,
        hit: AskHit,
        answer: Result<crate::dev_park::Parked, String>,
    ) -> (ExitCode, Vec<Record>, usize) {
        let dir = tempfile::tempdir().unwrap();
        let audit = audit_in(dir.path());
        let calls = std::cell::Cell::new(0);
        let park = |c: &crate::dev_park::Call, _late: &Late| {
            calls.set(calls.get() + 1);
            assert_eq!(c.input, command);
            assert_eq!(c.pack, "user.t");
            answer.clone()
        };
        let (pack, pattern) = deny();
        let d = AskDeny {
            pack: &pack,
            pattern: &pattern,
            reason: "r",
            via_inline: None,
        };
        let code = asked(&audit, command, true, d, hit, &park);
        let recs = store::read_all(dir.path()).records;
        (code, recs[1..].to_vec(), calls.get())
    }

    fn park_hit() -> AskHit {
        AskHit::Park {
            rule_id: "asked".into(),
        }
    }

    #[test]
    fn a_grant_allows_once_and_is_recorded_approved() {
        use crate::dev_park::Parked;
        let (code, recs, calls) = run_asked("zz asked", park_hit(), Ok(Parked::Granted(7)));
        assert_eq!((code, calls), (ExitCode::SUCCESS, 1));
        assert_eq!(recs[0].decision, DecisionKind::Approved);
        assert_eq!(recs[0].reason.as_deref(), Some("approved: request #7"));
        let (code, recs, _) = run_asked("zz asked", park_hit(), Ok(Parked::Pending(8)));
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(recs[0].decision, DecisionKind::Ask);
        assert_eq!(
            recs[0].reason.as_deref(),
            Some("needs approval: request #8")
        );
        let (code, recs, _) = run_asked("zz asked", park_hit(), Ok(Parked::TooMany));
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(recs[0].decision, DecisionKind::Deny);
    }

    /// A request that ended while the hook waited (rejected, expired, ...):
    /// a plain deny that names it, never an allow.
    #[test]
    fn ended_request_is_a_plain_deny_naming_it() {
        use crate::dev_park::Parked;
        for s in ["rejected", "expired", "send_failed", "weird"] {
            let (code, recs, calls) =
                run_asked("zz asked", park_hit(), Ok(Parked::Ended(9, s.into())));
            assert_eq!((code, calls), (ExitCode::from(2), 1), "{s}");
            assert_eq!(recs[0].decision, DecisionKind::Deny, "{s}");
            assert_eq!(
                recs[0].reason.as_deref(),
                Some(format!("request #9 {s}").as_str())
            );
        }
        assert_eq!(
            ended_text(9, "rejected"),
            "Request #9 was rejected. It was not run."
        );
    }

    /// A grant after a wait is the same `approved` record and allow.
    #[test]
    fn granted_after_wait_is_recorded_approved() {
        use crate::dev_park::Parked;
        let (code, recs, calls) = run_asked("zz asked", park_hit(), Ok(Parked::Granted(12)));
        assert_eq!((code, calls), (ExitCode::SUCCESS, 1));
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].decision, DecisionKind::Approved);
        assert_eq!(recs[0].reason.as_deref(), Some("approved: request #12"));
    }

    /// A watchdog that runs `fire` and does not end the test process.
    fn quiet(fire: impl FnOnce(Option<u64>) + Send + 'static) -> Late {
        Late::new(
            Box::new(move |r| {
                fire(r);
                2
            }),
            Arc::new(|_| {}),
        )
    }

    /// A hard stop too far away to matter in a test.
    fn far() -> Instant {
        Instant::now() + Duration::from_secs(600)
    }

    /// The watchdog of a waiting hook fires 10 s before the hook's own
    /// timeout, even while the main thread is stuck (a hung broker call),
    /// and then the main thread may not write. Finished first: it never
    /// fires.
    #[test]
    fn watchdog_fires_before_the_timeout() {
        let t0 = std::time::Instant::now();
        assert_eq!(
            watchdog_at(t0, 150),
            t0 + std::time::Duration::from_secs(140)
        );
        assert_eq!(watchdog_at(t0, 31), t0 + std::time::Duration::from_secs(21));
        assert_eq!(hard_stop_at(t0, 150), t0 + Duration::from_secs(145));
        assert_eq!(hard_stop_at(t0, 31), t0 + Duration::from_secs(26));
        let ms = std::time::Duration::from_millis;
        for req in [Some(7), None] {
            let (tx, rx) = std::sync::mpsc::channel();
            let late = quiet(move |r| {
                let _ = tx.send(r);
            });
            if let Some(n) = req {
                late.created(n);
            }
            assert!(late.arm(std::time::Instant::now() + ms(30), far()));
            // The main thread is "stuck" here; the watchdog fires anyway.
            assert_eq!(rx.recv_timeout(ms(5000)).unwrap(), req);
            assert!(!late.claim(), "no second answer after the watchdog");
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let late = quiet(move |r| {
            let _ = tx.send(r);
        });
        assert!(late.arm(std::time::Instant::now() + ms(30), far()));
        assert!(late.claim());
        assert!(rx.recv_timeout(ms(200)).is_err(), "finished first");
        // Not armed: the main thread always has its end.
        assert!(quiet(|_| {}).claim());

        // What the watchdog writes: the pending deny when the request is
        // known, else the plain deny; never an allow.
        let dir = tempfile::tempdir().unwrap();
        let audit = audit_in(dir.path());
        let deny = OwnedDeny {
            pack: "user.t".into(),
            pattern: "^zz".into(),
            reason: "r".into(),
            via_inline: None,
        };
        assert_eq!(
            late_deny(&audit, "zz asked", true, &deny, Some(8)),
            ExitCode::from(2)
        );
        assert_eq!(
            late_deny(&audit, "zz asked", true, &deny, None),
            ExitCode::from(2)
        );
        let recs = store::read_all(dir.path()).records;
        assert_eq!(recs[1].decision, DecisionKind::Ask);
        assert_eq!(
            recs[1].reason.as_deref(),
            Some("needs approval: request #8")
        );
        assert_eq!(recs[2].decision, DecisionKind::Deny);
        assert_eq!(
            recs[2].reason.as_deref(),
            Some("r (needs approval; not parked: the hook ran out of time)")
        );
    }

    /// The check that the hook may wait reads files that can hang: the
    /// watchdog already runs while it does, and its answer is the only one.
    #[test]
    fn watchdog_armed_before_verification() {
        let ms = std::time::Duration::from_millis;
        let soon = move |_| (std::time::Instant::now() + ms(20), far());
        for verdict in [true, false] {
            let (tx, rx) = std::sync::mpsc::channel();
            let late = quiet(move |r| {
                let _ = tx.send(r);
            });
            let (seen_tx, seen) = std::sync::mpsc::channel();
            plan_wait(Some(150), &late, soon, move |n| {
                assert_eq!(n, 150);
                let _ = seen_tx.send(rx.recv_timeout(ms(1500)).is_ok());
                verdict
            });
            assert!(seen.recv().unwrap(), "fired during the verification");
            assert!(!late.claim(), "no second answer after the watchdog");
        }
        // Covered, and the watchdog still runs after the verification.
        let (tx, rx) = std::sync::mpsc::channel();
        let late = quiet(move |r| {
            let _ = tx.send(r);
        });
        let at = std::time::Instant::now() + ms(300);
        assert_eq!(
            plan_wait(Some(150), &late, |_| (at, far()), |_| true),
            Some(150)
        );
        assert_eq!(rx.recv_timeout(ms(5000)).unwrap(), None);
        // The watchdog cannot run (already used): not even a verification.
        let asked = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&asked);
        let verify = move |_| {
            a.store(true, Ordering::SeqCst);
            true
        };
        assert_eq!(plan_wait(Some(150), &late, soon, verify), None);
        assert!(!asked.load(Ordering::SeqCst));
        // No timeout: nothing is armed.
        let late = quiet(|_| {});
        assert_eq!(plan_wait(None, &late, soon, |_| true), None);
        assert!(
            late.arm(std::time::Instant::now() + ms(5000), far()),
            "not armed"
        );
        assert!(late.claim());
    }

    /// Not covered: no wait, and the watchdog is off, so the plain path
    /// keeps the answer.
    #[test]
    fn failed_verification_disarms_the_watchdog() {
        let ms = std::time::Duration::from_millis;
        let (tx, rx) = std::sync::mpsc::channel();
        let late = quiet(move |r| {
            let _ = tx.send(r);
        });
        let at = std::time::Instant::now() + ms(500);
        assert_eq!(
            plan_wait(Some(150), &late, |_| (at, far()), |_| false),
            None
        );
        // Armed and cancelled: its handler is gone without having run.
        assert_eq!(
            rx.recv_timeout(ms(5000)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
        assert!(std::time::Instant::now() < at, "cancelled, not fired");
        assert!(!late.arm(at, far()), "it was armed");
        assert!(late.claim(), "the main thread keeps the answer");
    }

    /// A verification that hangs or panics is no wait, soon enough for the
    /// plain deny under an old entry's 10 s timeout.
    #[test]
    fn slow_or_panicking_verification_means_no_wait() {
        let ms = std::time::Duration::from_millis;
        assert!(VERIFY_LIMIT <= ms(2000));
        let never = move |_| (far(), far());
        let t0 = std::time::Instant::now();
        let late = quiet(|_| {});
        let slow = move |_| {
            std::thread::sleep(ms(6000));
            true
        };
        assert_eq!(plan_wait(Some(150), &late, never, slow), None);
        assert!(t0.elapsed() < ms(5000));
        assert!(late.claim());
        let late = quiet(|_| {});
        assert_eq!(
            plan_wait(Some(150), &late, never, |_| panic!("verification")),
            None
        );
        assert!(late.claim());
    }

    /// The watchdog has taken the only answer, so it must end the process:
    /// with the answer's code, or the deny code when the answer panics.
    #[test]
    fn watchdog_handler_panic_still_exits() {
        let ms = std::time::Duration::from_millis;
        let fires: [(LateFire, i32); 3] = [
            (Box::new(|_| panic!("handler")), 2),
            (Box::new(|_| 0), 0),
            (Box::new(|_| 2), 2),
        ];
        for (fire, want) in fires {
            let (tx, rx) = std::sync::mpsc::channel();
            let exit = move |code| {
                let _ = tx.send(code);
            };
            let late = Late::new(fire, Arc::new(exit));
            assert!(late.arm(std::time::Instant::now(), far()));
            assert_eq!(rx.recv_timeout(ms(5000)), Ok(want));
            assert!(!late.claim());
        }
    }

    /// The hard stop ends the process with the deny code when the answer
    /// hangs: the watchdog's own, or the main thread's after it claimed.
    #[test]
    fn hard_stop_exits_when_an_answer_hangs() {
        let ms = Duration::from_millis;
        let setup = || {
            let (tx, rx) = std::sync::mpsc::channel();
            // The handler never returns (a blocked audit write or output).
            let hang: LateFire = Box::new(|_| loop {
                std::thread::park();
            });
            let exit = move |code| {
                let _ = tx.send(code);
            };
            (Late::new(hang, Arc::new(exit)), rx)
        };
        let soon = || Instant::now() + ms(50);
        // The watchdog has the answer and hangs in it.
        let (late, exits) = setup();
        assert!(late.arm(Instant::now(), soon()));
        assert_eq!(exits.recv_timeout(ms(5000)), Ok(2));
        // The main thread has the answer and hangs.
        let (late, exits) = setup();
        assert!(late.arm(far(), soon()));
        assert!(late.claim());
        assert_eq!(exits.recv_timeout(ms(5000)), Ok(2));
        // The watchdog took the answer during a verification that then
        // failed: its hang is still ended.
        let (late, exits) = setup();
        let at = |_| (Instant::now(), Instant::now() + ms(400));
        let slow_no = move |_| {
            std::thread::sleep(ms(200));
            false
        };
        assert_eq!(plan_wait(Some(150), &late, at, slow_no), None);
        assert!(!late.claim());
        assert_eq!(exits.recv_timeout(ms(5000)), Ok(2));
    }

    /// Not covered: the hard stop is off again, like the watchdog.
    #[test]
    fn failed_verification_stops_the_hard_stop() {
        let (tx, exits) = std::sync::mpsc::channel();
        let exit = move |code| {
            let _ = tx.send(code);
        };
        let late = Late::new(Box::new(|_| 2), Arc::new(exit));
        let stop = Instant::now() + Duration::from_millis(400);
        assert_eq!(
            plan_wait(Some(150), &late, |_| (far(), stop), |_| false),
            None
        );
        assert!(late.claim());
        // Both threads are gone, and with them the only senders.
        assert_eq!(
            exits.recv_timeout(Duration::from_secs(5)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
        assert!(Instant::now() < stop, "stopped, not fired");
    }

    /// Never a wait off Linux (macOS, Windows), under the box profile, for
    /// another agent or with a bad value.
    #[test]
    fn no_wait_off_linux_or_in_a_box() {
        let v = Some(std::ffi::OsStr::new("150"));
        // What this platform gets: a wait on Linux alone.
        assert_eq!(
            hook_timeout_for("claude", Profile::Host, PLATFORM_MAY_WAIT, v),
            (std::env::consts::OS == "linux").then_some(150)
        );
        assert_eq!(
            hook_timeout_for("claude", Profile::Host, true, v),
            Some(150)
        );
        assert_eq!(hook_timeout_for("claude", Profile::Host, false, v), None);
        assert_eq!(hook_timeout_for("claude", Profile::Box, true, v), None);
        assert_eq!(hook_timeout_for("claude", Profile::Box, false, v), None);
        assert_eq!(hook_timeout_for("codex", Profile::Host, true, v), None);
        assert_eq!(hook_timeout_for("gemini", Profile::Host, true, v), None);
        assert_eq!(
            hook_timeout_for(
                "claude",
                Profile::Host,
                true,
                Some(std::ffi::OsStr::new("30"))
            ),
            None
        );
        assert_eq!(hook_timeout_for("claude", Profile::Host, true, None), None);
    }

    /// Locked mode never waits: the managed hook does not read the
    /// variable (and does not use the developer park at all).
    #[test]
    fn managed_hook_ignores_the_variable() {
        let managed = include_str!("check_managed.rs");
        for word in [
            "SAIIFE_HOOK_TIMEOUT",
            "wait_from_env",
            "dev_park",
            "OP_APPROVAL_SHOW",
        ] {
            assert!(!managed.contains(word), "{word}");
        }
        // Only the developer path reads it, once, for `hook_timeout_for`.
        let here = include_str!("check.rs");
        assert_eq!(
            here.matches(concat!("var_os(\"SAIIFE_HOOK", "_TIMEOUT\")"))
                .count(),
            1
        );
    }

    /// No broker, a broker error, a crash, masked or cut input: the plain
    /// deny, never an allow.
    #[test]
    fn every_park_failure_is_a_plain_deny() {
        let (code, recs, calls) = run_asked("zz asked", park_hit(), Err("broker down".into()));
        assert_eq!((code, calls), (ExitCode::from(2), 1));
        assert_eq!(recs[0].decision, DecisionKind::Deny);
        assert_eq!(
            recs[0].reason.as_deref(),
            Some("r (needs approval; not parked: broker down)")
        );
        // Masked (a token-shaped value) or overlong: never sent to the broker.
        let secret = format!(
            "zz asked {}",
            concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789")
        );
        let long = format!("zz asked {}", "x".repeat(5000));
        for cmd in [secret.as_str(), long.as_str()] {
            let (code, recs, calls) =
                run_asked(cmd, park_hit(), Ok(crate::dev_park::Parked::Granted(1)));
            assert_eq!((code, calls), (ExitCode::from(2), 0), "{cmd}");
            assert_eq!(recs[0].decision, DecisionKind::Deny);
            assert!(recs[0].reason.as_deref().unwrap().contains(CANNOT_APPROVE));
        }
        // A note is never parked.
        let (code, _, calls) = run_asked(
            "zz asked",
            AskHit::Note(NOT_SET_UP.into()),
            Ok(crate::dev_park::Parked::Granted(1)),
        );
        assert_eq!((code, calls), (ExitCode::from(2), 0));
    }

    fn two(entry: Entry, expected: bool, call: bool) -> TwoRuns {
        TwoRuns {
            entry,
            expected,
            run: (expected && call).then_some(crate::dev_park::HookRun {
                call: [1; 32],
                blocking: entry != Entry::Base,
                live: false,
            }),
        }
    }

    const BLOCKING: Entry = Entry::Blocking(Some(150));

    #[test]
    fn who_may_wait_and_why() {
        let env = std::ffi::OsStr::new("150");
        let timeout = |t: TwoRuns| t.timeout("claude", Profile::Host, Some(env));
        // Without a blocking entry: as before it existed.
        let alone = PLATFORM_MAY_WAIT.then_some(150);
        assert_eq!(timeout(two(Entry::Base, false, true)), alone);
        // With one, on every platform that can have one.
        assert_eq!(timeout(two(Entry::Base, true, true)), Some(150));
        assert_eq!(timeout(two(BLOCKING, true, true)), Some(150));
        // The blocking run takes its flag, never the inherited value.
        assert_eq!(timeout(two(Entry::Blocking(None), true, true)), None);
        // Two runs that cannot be told to be of one call.
        assert_eq!(timeout(two(Entry::Base, true, false)), None);
        assert_eq!(timeout(two(BLOCKING, true, false)), None);
        // Not a call that can have a blocking entry (another agent, a box).
        assert_eq!(timeout(two(BLOCKING, false, true)), None);

        use crate::dev_park::Wait;
        let wait = |t: TwoRuns, covered, blocks| t.wait(t.basis(|| covered, || blocks), 150);
        let full = Duration::from_secs(120);
        let base = two(Entry::Base, true, true);
        let if_twin = |grace| Wait::IfTwin { grace, then: full };
        assert_eq!(wait(base, true, false), Wait::For(full));
        let grace = crate::deadline_scale::scaled(TWIN_GRACE);
        assert_eq!(wait(base, false, false), if_twin(grace));
        let alone = two(Entry::Base, false, true);
        assert_eq!(wait(alone, true, true), Wait::For(full));
        assert_eq!(wait(alone, false, true), Wait::No);
        let blocking = two(BLOCKING, true, true);
        for covered in [true, false] {
            assert_eq!(wait(blocking, covered, true), if_twin(Duration::ZERO));
        }
        assert_eq!(wait(blocking, true, false), Wait::For(full));
        assert_eq!(wait(blocking, false, false), Wait::No);
    }

    #[test]
    fn two_runs_only_for_claude_on_the_host() {
        let ctx = HookContext {
            session: Some("s1".into()),
            tool_use_id: Some("t1".into()),
            ..HookContext::default()
        };
        let of = |agent, profile, ctx: &HookContext| TwoRuns::of(BLOCKING, agent, profile, ctx);
        let here = saiife_agents::claude_wait::blocking_platform();
        let t = of("claude", Profile::Host, &ctx);
        assert_eq!((t.expected, t.run.is_some()), (here, here));
        assert!(t.run.is_none_or(|r| r.blocking && !r.live));
        for (agent, profile) in [("codex", Profile::Host), ("claude", Profile::Box)] {
            let t = of(agent, profile, &ctx);
            assert!(!t.expected && t.run.is_none(), "{agent}");
        }
        let t = of("claude", Profile::Host, &HookContext::default());
        assert_eq!((t.expected, t.run), (here, None));
    }

    #[test]
    fn blocking_checks_table() {
        use saiife_agents::claude_blocking::{EntryState, Version};
        let good = BlockingChecks {
            platform: true,
            managed: false,
            version: Some(Version(2, 1, 295)),
            timeout: 150,
            entry: Some(EntryState::Exact),
        };
        assert!(blocking_may_wait(&good));
        let broken: [fn(&mut BlockingChecks); 8] = [
            |c| c.platform = false,
            |c| c.managed = true,
            |c| c.version = Some(Version(2, 1, 294)),
            |c| c.version = None,
            |c| c.timeout = 149,
            |c| c.entry = Some(EntryState::Changed),
            |c| c.entry = Some(EntryState::Absent),
            |c| c.entry = None,
        ];
        for (i, b) in broken.iter().enumerate() {
            let mut c = good.clone();
            b(&mut c);
            assert!(!blocking_may_wait(&c), "{i}");
        }
    }
}
