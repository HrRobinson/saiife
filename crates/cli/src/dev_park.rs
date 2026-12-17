//! Parking a developer-mode ask deny with the personal broker (first-run
//! phase 2). The developer hook calls [`park`] for a deny whose rule is in
//! the developer `[guard] ask` and that only ask rules deny. The broker
//! (`saiife daemon --user`) owns the approval store and the one-use grants,
//! exactly as the locked daemon does for `check --managed`: `grant.consume`
//! first (an approved grant for this exact call), else `approval.create`.
//! The broker computes the grant key from the peer and the call's agent,
//! project root, tool and exact command (`raw_sha256`); the hook never
//! sends a key.
//!
//! With a wait (the Claude Code entry's `SAIIFE_HOOK_TIMEOUT` prefix,
//! [`hook_timeout`] and [`wait_for`]; the caller waits only when the entry
//! that runs the hook carries that value), a new request is watched with
//! `approval.show` until it is sent (then `grant.consume` again with the
//! same arguments) or the wait is over. Every other ending is a deny.
//!
//! Claude Code can run two hooks for one tool call: the shared entry's and the
//! personal blocking entry's ([`HookRun`]). Both name the call, so that one
//! approval answers both. [`Wait::IfTwin`] waits only when the broker says
//! that the blocking entry's run of this call is live: then Claude Code blocks
//! the call whatever happens to the other hook.
//!
//! Every failure is an `Err`: the caller keeps its plain deny (fail closed).
//! A locked host never parks here (its daemon judges managed agents).

use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, Instant};

use saiife_ipc::client::{Client, ClientError};
use saiife_ipc::msg::{ErrorCode, OP_APPROVAL_CREATE, OP_APPROVAL_SHOW, OP_GRANT_CONSUME};
use serde_json::{Map, Value};

use crate::broker::{self, Target};

/// The whole park (connect, consume, create) must finish within this.
const PARK_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest session id sent (masked, then cut).
const MAX_SESSION: usize = 256;
/// How often a waiting hook asks for its request's state.
const POLL_EVERY: Duration = Duration::from_secs(1);
/// The longest wait: the hook's timeout leaves at least 30 s for the rest.
const MAX_WAIT: Duration = Duration::from_secs(120);
/// What the hook's own timeout must leave past the wait.
const TIMEOUT_MARGIN_SECS: u64 = 30;
/// A network call during a wait may run this far past the wait's end.
const CALL_SLACK: Duration = Duration::from_secs(5);
/// How often the broker is asked whether the call's blocking run is live.
const TWIN_EVERY: Duration = Duration::from_millis(200);
/// The longest state name shown (cut past it).
const MAX_STATE: usize = 32;

/// What the broker did with the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Parked {
    /// An approved grant for this exact call was used up: allow once.
    Granted(u64),
    /// A new pending request: deny, naming it.
    Pending(u64),
    /// The same, and the broker is too old to wait with the blocking entry.
    PendingOldBroker(u64),
    /// This user already has the most pending requests the broker keeps.
    TooMany,
    /// The request ended in the named state (rejected, expired, ...)
    /// while the hook waited: deny, naming both.
    Ended(u64, String),
}

/// The hook's own timeout in seconds, from the value of
/// `SAIIFE_HOOK_TIMEOUT` (which the Claude Code entry sets in front of the
/// command): a decimal `n` (1 to 4 digits) in 31..=600. Anything else:
/// `None` (no wait). The value alone is not trusted: the caller waits only
/// when the entry that runs the hook carries it
/// (`saiife_agents::claude_wait::hook_covers_timeout`).
pub(crate) fn hook_timeout(v: Option<&OsStr>) -> Option<u64> {
    let s = v?.to_str()?;
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = s.parse().ok()?;
    (TIMEOUT_MARGIN_SECS + 1..=600).contains(&n).then_some(n)
}

/// How long a hook with timeout `n` seconds waits: `min(120, n - 30)` s.
pub(crate) fn wait_for(n: u64) -> Duration {
    Duration::from_secs(n.saturating_sub(TIMEOUT_MARGIN_SECS)).min(MAX_WAIT)
}

/// [`wait_for`] of [`hook_timeout`].
#[cfg(test)]
fn wait_from_env(v: Option<&OsStr>) -> Option<Duration> {
    hook_timeout(v).map(wait_for)
}

/// The broker calls [`ask`] makes (the IPC client; a fake in tests).
trait Broker {
    fn call(
        &mut self,
        op: &str,
        args: Map<String, Value>,
        deadline: Instant,
    ) -> Result<Map<String, Value>, ClientError>;
}

impl Broker for Client {
    fn call(
        &mut self,
        op: &str,
        args: Map<String, Value>,
        deadline: Instant,
    ) -> Result<Map<String, Value>, ClientError> {
        Client::call(self, op, args, deadline)
    }
}

/// Whether a new request is watched, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    No,
    For(Duration),
    /// For `then`, once the broker says that the call's blocking run is live;
    /// it is asked for at most `grace`.
    IfTwin {
        grace: Duration,
        then: Duration,
    },
}

/// How a wait is paced: how often it polls (for the request, for the other
/// run) and the longest one network call may take.
#[derive(Debug, Clone, Copy)]
struct Pace {
    poll: Duration,
    twin: Duration,
    call: Duration,
}

/// Which run of a tool call this hook is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HookRun {
    pub call: [u8; 32],
    /// The blocking entry's run.
    pub blocking: bool,
    /// Claude Code blocks the call when this run fails.
    pub live: bool,
}

/// The id of a tool call for the broker and the audit log: a hash of the
/// session and Claude Code's id of the call. `None` without both.
pub(crate) fn call_id(session: Option<&str>, tool_use_id: Option<&str>) -> Option<[u8; 32]> {
    let (s, t) = (
        session.filter(|s| !s.is_empty())?,
        tool_use_id.filter(|t| !t.is_empty())?,
    );
    let hash = saiife_audit::chain::sha256_hex(format!("saiife.hook-call.v1\0{s}\0{t}").as_bytes());
    let mut out = [0; 32];
    for (o, pair) in out.iter_mut().zip(hash.as_bytes().chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// `call` as the broker and the audit log take it.
pub(crate) fn call_hex(call: &[u8; 32]) -> String {
    call.iter().map(|b| format!("{b:02x}")).collect()
}

/// Why [`ask`] failed: the broker's error, or an answer without what it
/// must hold.
#[derive(Debug)]
enum AskError {
    Client(ClientError),
    Bad(&'static str),
}

impl From<ClientError> for AskError {
    fn from(e: ClientError) -> Self {
        AskError::Client(e)
    }
}

/// The denied call, as the hook judged it. `input` is the exact command,
/// already known to be shown whole in the record (nothing masked or cut).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Call<'a> {
    pub agent: &'a str,
    pub tool: &'a str,
    pub input: &'a str,
    pub session: Option<&'a str>,
    pub pack: &'a str,
    pub rule_id: &'a str,
    pub cwd: &'a Path,
    /// Set when this call can have two hook runs.
    pub run: Option<HookRun>,
}

/// Park `call` with the personal broker of this user. `system_config`
/// decides locked mode as every CLI command decides it (a locked host:
/// `Err`).
/// With `wait`, a new request is watched for that long (module docs).
/// `created` learns the new request's id as soon as the broker gives it.
pub(crate) fn park(
    call: &Call,
    system_config: &Path,
    wait: Wait,
    created: &dyn Fn(u64),
) -> Result<Parked, String> {
    let target = broker::resolve(None, system_config, &|k| std::env::var_os(k))?;
    if target.is_locked() {
        return Err("this host is in locked mode".into());
    }
    let (cwd, root) = scope(call.cwd).ok_or("the project root cannot be resolved")?;
    let call_time = crate::deadline_scale::scaled(PARK_TIMEOUT);
    let deadline = Instant::now() + call_time;
    let mut client = broker::connect(&target, deadline).map_err(|e| unreachable(&target, &e))?;
    let args = args(call, &cwd, &root);
    let pace = Pace {
        poll: POLL_EVERY,
        twin: TWIN_EVERY,
        call: call_time,
    };
    ask(&mut client, args, deadline, (wait, pace), created).map_err(|e| match e {
        AskError::Client(e) => failed(&target, &e),
        AskError::Bad(why) => why.into(),
    })
}

/// `grant.consume` (a grant: allow once), else `approval.create` (a new
/// request), both by `deadline`; as `wait` says, the new request is then
/// watched ([`watch`]).
fn ask(
    b: &mut dyn Broker,
    args: Map<String, Value>,
    deadline: Instant,
    (wait, pace): (Wait, Pace),
    created: &dyn Fn(u64),
) -> Result<Parked, AskError> {
    let ans = b.call(OP_GRANT_CONSUME, args.clone(), deadline)?;
    match ans.get("granted") {
        Some(Value::Bool(true)) => ans
            .get("approval")
            .and_then(Value::as_u64)
            .map(Parked::Granted)
            .ok_or(AskError::Bad(
                "the broker sent a grant without its approval",
            )),
        Some(Value::Bool(false)) => {
            let n = match b.call(OP_APPROVAL_CREATE, args.clone(), deadline) {
                Ok(ans) => ans
                    .get("request")
                    .and_then(Value::as_u64)
                    .ok_or(AskError::Bad("the broker's answer has no request"))?,
                Err(ClientError::Refused { code, message })
                    if code == ErrorCode::Denied.as_str()
                        && message.starts_with("approvals_full") =>
                {
                    return Ok(Parked::TooMany)
                }
                Err(e) => return Err(e.into()),
            };
            created(n);
            Ok(match wait {
                Wait::No => Parked::Pending(n),
                Wait::For(total) => watch(b, &args, n, total, pace),
                Wait::IfTwin { grace, then } => match ans.get("call_blocking") {
                    Some(Value::Bool(true)) => watch(b, &args, n, then, pace),
                    Some(Value::Bool(false)) if twin_is_live(b, &args, n, grace, pace) => {
                        watch(b, &args, n, then, pace)
                    }
                    None if args.get("live") == Some(&Value::Bool(true)) => {
                        Parked::PendingOldBroker(n)
                    }
                    _ => Parked::Pending(n),
                },
            })
        }
        _ => Err(AskError::Bad("the broker's answer has no granted")),
    }
}

/// Whether the broker says within `grace` that the blocking run of this call
/// is live. An error or another answer: no.
fn twin_is_live(
    b: &mut dyn Broker,
    args: &Map<String, Value>,
    n: u64,
    grace: Duration,
    pace: Pace,
) -> bool {
    let end = Instant::now() + grace;
    while Instant::now() < end {
        std::thread::sleep(pace.twin.min(end.saturating_duration_since(Instant::now())));
        let mut show = Map::new();
        show.insert("request".into(), n.into());
        show.insert("call".into(), args.get("call").cloned().unwrap_or_default());
        // Never long past `grace`: this hook may have to answer soon.
        let deadline = end.max(Instant::now() + pace.twin);
        match b.call(OP_APPROVAL_SHOW, show, deadline) {
            Ok(ans) => match ans.get("call_blocking") {
                Some(Value::Bool(true)) => return true,
                Some(Value::Bool(false)) => {}
                _ => return false,
            },
            Err(_) => return false,
        }
    }
    false
}

/// Polls request `n` every `w.poll` until `total` has passed. `pending`
/// and `approved`: on. `sent`: `grant.consume` with the same `args`
/// (a grant allows once). Any other state: [`Parked::Ended`]. A failed
/// poll or consume, lockdown included, or the end of the wait: the plain
/// pending deny. Each call's deadline is `min(w.call, time left + 5 s)`.
fn watch(
    b: &mut dyn Broker,
    args: &Map<String, Value>,
    n: u64,
    total: Duration,
    w: Pace,
) -> Parked {
    let end = Instant::now() + total;
    let call_deadline = || {
        let left = end.saturating_duration_since(Instant::now());
        Instant::now() + w.call.min(left + CALL_SLACK)
    };
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Parked::Pending(n);
        }
        std::thread::sleep(w.poll.min(left));
        let mut show = Map::new();
        show.insert("request".into(), n.into());
        let state = match b.call(OP_APPROVAL_SHOW, show, call_deadline()) {
            Ok(ans) => ans
                .get("item")
                .and_then(|i| i.get("state"))
                .and_then(Value::as_str)
                .map(str::to_string),
            Err(_) => None,
        };
        let Some(state) = state else {
            return Parked::Pending(n);
        };
        match state.as_str() {
            "pending" | "approved" => continue,
            "sent" => {
                return match b.call(OP_GRANT_CONSUME, args.clone(), call_deadline()) {
                    Ok(ans) if ans.get("granted") == Some(&Value::Bool(true)) => ans
                        .get("approval")
                        .and_then(Value::as_u64)
                        .map_or(Parked::Pending(n), Parked::Granted),
                    _ => Parked::Pending(n),
                };
            }
            other => {
                let shown: String = crate::text::sanitize(other)
                    .chars()
                    .take(MAX_STATE)
                    .collect();
                return Parked::Ended(n, shown);
            }
        }
    }
}

/// The canonical cwd and the canonical project root above it (else the cwd):
/// the grant's scope, as `check --managed` sends it.
fn scope(cwd: &Path) -> Option<(String, String)> {
    let canon = |p: &Path| {
        std::fs::canonicalize(p)
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
    };
    let root = saiife_agents::config::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    Some((canon(cwd)?, canon(&root)?))
}

/// The arguments of `grant.consume` and `approval.create`: the call's
/// record fields (`project` is the canonical cwd), the SHA-256 of the
/// exact command and the canonical project root.
fn args(call: &Call, cwd: &str, root: &str) -> Map<String, Value> {
    let mut rec = Map::new();
    rec.insert("agent".into(), call.agent.into());
    rec.insert("project".into(), cwd.into());
    rec.insert("tool".into(), call.tool.into());
    rec.insert("input".into(), call.input.into());
    if let Some(s) = call.session {
        rec.insert(
            "session".into(),
            saiife_audit::mask::mask_cut(s, MAX_SESSION).into(),
        );
    }
    rec.insert("pack".into(), call.pack.into());
    rec.insert("rule_id".into(), call.rule_id.into());
    let mut a = Map::new();
    a.insert("rec".into(), Value::Object(rec));
    a.insert(
        "raw_sha256".into(),
        saiife_audit::chain::sha256_hex(call.input.as_bytes()).into(),
    );
    a.insert("project".into(), root.into());
    if let Some(run) = call.run {
        a.insert("call".into(), call_hex(&run.call).into());
        if run.blocking {
            a.insert("blocking".into(), true.into());
            a.insert("live".into(), run.live.into());
        }
    }
    a
}

fn unreachable(t: &Target, e: &ClientError) -> String {
    crate::text::sanitize(&broker::unreachable(t, e))
}

fn failed(t: &Target, e: &ClientError) -> String {
    match e {
        ClientError::Refused { message, .. } => {
            format!(
                "the personal broker refused it: {}",
                crate::text::sanitize(message)
            )
        }
        other => unreachable(t, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_carry_the_exact_command_hash_and_scope() {
        let call = Call {
            agent: "claude",
            tool: "Bash",
            input: "git push --force",
            session: Some("s1"),
            pack: "core.git",
            rule_id: "force-push",
            cwd: Path::new("/p/sub"),
            run: None,
        };
        let a = args(&call, "/p/sub", "/p");
        assert_eq!(a["project"], "/p");
        assert_eq!(
            a["raw_sha256"],
            saiife_audit::chain::sha256_hex(b"git push --force")
        );
        let rec = &a["rec"];
        assert_eq!(rec["project"], "/p/sub");
        assert_eq!(rec["input"], "git push --force");
        assert_eq!(rec["pack"], "core.git");
        assert_eq!(rec["rule_id"], "force-push");
        assert_eq!(rec["agent"], "claude");
        assert_eq!(rec["tool"], "Bash");
        assert_eq!(rec["session"], "s1");
    }

    /// A broker that answers each op from a script, in order, and records
    /// what was asked (op and args).
    struct Fake {
        answers: std::collections::VecDeque<(&'static str, Result<Value, ClientError>)>,
        seen: Vec<(String, Map<String, Value>)>,
    }

    impl Fake {
        fn new(answers: Vec<(&'static str, Result<Value, ClientError>)>) -> Self {
            Fake {
                answers: answers.into(),
                seen: Vec::new(),
            }
        }

        fn ops(&self) -> Vec<&str> {
            self.seen.iter().map(|(o, _)| o.as_str()).collect()
        }
    }

    impl Broker for Fake {
        fn call(
            &mut self,
            op: &str,
            args: Map<String, Value>,
            _deadline: Instant,
        ) -> Result<Map<String, Value>, ClientError> {
            self.seen.push((op.to_string(), args));
            let (want, ans) = self
                .answers
                .pop_front()
                .unwrap_or_else(|| panic!("no answer left for {op}"));
            assert_eq!(op, want, "op order");
            ans.map(|v| v.as_object().cloned().unwrap())
        }
    }

    fn consume(granted: bool) -> (&'static str, Result<Value, ClientError>) {
        let v = if granted {
            serde_json::json!({"granted": true, "approval": 5})
        } else {
            serde_json::json!({"granted": false})
        };
        (OP_GRANT_CONSUME, Ok(v))
    }

    fn created() -> (&'static str, Result<Value, ClientError>) {
        (OP_APPROVAL_CREATE, Ok(serde_json::json!({"request": 5})))
    }

    fn state(s: &str) -> (&'static str, Result<Value, ClientError>) {
        (
            OP_APPROVAL_SHOW,
            Ok(serde_json::json!({"item": {"id": 5, "state": s}})),
        )
    }

    fn the_args() -> Map<String, Value> {
        let call = Call {
            agent: "claude",
            tool: "Bash",
            input: "git push --force",
            session: Some("s1"),
            pack: "core.git",
            rule_id: "force-push",
            cwd: Path::new("/home/dev/shop"),
            run: None,
        };
        args(&call, "/home/dev/shop", "/home/dev/shop")
    }

    const PACE: Pace = Pace {
        poll: Duration::from_millis(2),
        twin: Duration::from_millis(2),
        call: Duration::from_secs(3),
    };

    fn fast(total: Duration) -> (Wait, Pace) {
        (Wait::For(total), PACE)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(3)
    }

    #[test]
    fn wait_then_grant_allows() {
        let mut f = Fake::new(vec![
            consume(false),
            created(),
            state("pending"),
            state("pending"),
            state("sent"),
            consume(true),
        ]);
        let got = ask(
            &mut f,
            the_args(),
            soon(),
            fast(Duration::from_secs(10)),
            &|_| {},
        )
        .unwrap();
        assert_eq!(got, Parked::Granted(5));
        // The consume after `sent` resends the same arguments.
        assert_eq!(f.seen[5].1, the_args());
        assert_eq!(f.seen[0].1, f.seen[1].1);
        assert_eq!(f.seen[2].1, {
            let mut m = Map::new();
            m.insert("request".into(), 5.into());
            m
        });
        assert!(f.answers.is_empty());
    }

    #[test]
    fn wait_times_out_and_denies() {
        let mut answers = vec![consume(false), created()];
        answers.extend((0..10_000).map(|_| state("pending")));
        let mut f = Fake::new(answers);
        let total = Duration::from_millis(60);
        let t0 = Instant::now();
        let got = ask(&mut f, the_args(), soon(), fast(total), &|_| {}).unwrap();
        assert_eq!(got, Parked::Pending(5));
        assert!(t0.elapsed() >= total);
        assert_eq!(
            f.ops().iter().filter(|o| **o == OP_GRANT_CONSUME).count(),
            1,
            "no consume after the first"
        );
        assert!(f.ops().contains(&OP_APPROVAL_SHOW));
    }

    #[test]
    fn every_ending_but_sent_denies() {
        for s in ["rejected", "expired", "send_failed", "weird"] {
            let mut f = Fake::new(vec![consume(false), created(), state("pending"), state(s)]);
            let got = ask(
                &mut f,
                the_args(),
                soon(),
                fast(Duration::from_secs(10)),
                &|_| {},
            )
            .unwrap();
            assert_eq!(got, Parked::Ended(5, s.to_string()), "{s}");
            assert_eq!(f.ops().last(), Some(&OP_APPROVAL_SHOW), "{s}");
        }
    }

    #[test]
    fn poll_error_denies() {
        let mut f = Fake::new(vec![
            consume(false),
            created(),
            state("pending"),
            (OP_APPROVAL_SHOW, Err(ClientError::Timeout)),
        ]);
        let got = ask(
            &mut f,
            the_args(),
            soon(),
            fast(Duration::from_secs(10)),
            &|_| {},
        )
        .unwrap();
        assert_eq!(got, Parked::Pending(5));
        // An answer without a state is an error too.
        let mut f = Fake::new(vec![
            consume(false),
            created(),
            (OP_APPROVAL_SHOW, Ok(serde_json::json!({"item": {}}))),
        ]);
        let got = ask(
            &mut f,
            the_args(),
            soon(),
            fast(Duration::from_secs(10)),
            &|_| {},
        )
        .unwrap();
        assert_eq!(got, Parked::Pending(5));
    }

    #[test]
    fn sent_but_consume_refused_denies() {
        let lockdown = ClientError::Refused {
            code: ErrorCode::Denied.as_str().into(),
            message: "lockdown".into(),
        };
        for last in [consume(false), (OP_GRANT_CONSUME, Err(lockdown))] {
            let mut f = Fake::new(vec![consume(false), created(), state("sent"), last]);
            let got = ask(
                &mut f,
                the_args(),
                soon(),
                fast(Duration::from_secs(10)),
                &|_| {},
            )
            .unwrap();
            assert_eq!(got, Parked::Pending(5));
            assert!(f.answers.is_empty());
        }
    }

    #[test]
    fn no_wait_without_the_variable() {
        let mut f = Fake::new(vec![consume(false), created()]);
        let seen = std::cell::Cell::new(None);
        let no = (Wait::No, PACE);
        let got = ask(&mut f, the_args(), soon(), no, &|n| seen.set(Some(n))).unwrap();
        assert_eq!(got, Parked::Pending(5));
        assert_eq!(seen.get(), Some(5), "the new request is reported");
        assert_eq!(f.ops(), vec![OP_GRANT_CONSUME, OP_APPROVAL_CREATE]);
    }

    #[test]
    fn bad_timeout_value_means_no_wait() {
        let w = |s: Option<&str>| wait_from_env(s.map(OsStr::new));
        for bad in [
            None,
            Some(""),
            Some("abc"),
            Some("30"),
            Some("601"),
            Some("-5"),
            Some("150 "),
            Some("1e3"),
        ] {
            assert_eq!(w(bad), None, "{bad:?}");
        }
        assert_eq!(w(Some("150")), Some(Duration::from_secs(120)));
        assert_eq!(w(Some("60")), Some(Duration::from_secs(30)));
    }

    #[test]
    fn a_locked_host_never_parks() {
        let t = tempfile::tempdir().unwrap();
        let cfg = t.path().join("config.toml");
        std::fs::write(&cfg, "version = 2\nlocked = true\n").unwrap();
        let call = Call {
            agent: "claude",
            tool: "Bash",
            input: "x",
            session: None,
            pack: "p",
            rule_id: "r",
            cwd: t.path(),
            run: None,
        };
        assert!(park(&call, &cfg, Wait::No, &|_| {}).is_err());
    }

    #[test]
    fn a_call_id_needs_both_parts() {
        let id = call_id(Some("s1"), Some("toolu_1")).unwrap();
        assert_eq!(
            call_hex(&id),
            saiife_audit::chain::sha256_hex(b"saiife.hook-call.v1\0s1\0toolu_1")
        );
        assert_ne!(call_id(Some("s1"), Some("toolu_2")), Some(id));
        for (s, t) in [(None, Some("t")), (Some("s"), None), (Some(""), Some("t"))] {
            assert_eq!(call_id(s, t), None);
        }
        assert_eq!(call_id(Some("s"), Some("")), None);
    }

    #[test]
    fn args_name_the_run_only_when_there_can_be_two() {
        assert!(!["call", "blocking", "live"]
            .iter()
            .any(|k| the_args().contains_key(*k)));
        let a = run_args(false, false);
        assert_eq!(a["call"], "01".repeat(32));
        assert!(!a.contains_key("blocking") && !a.contains_key("live"));
        let a = run_args(true, false);
        assert_eq!(
            (&a["blocking"], &a["live"]),
            (&Value::Bool(true), &Value::Bool(false))
        );
    }

    fn run_args(blocking: bool, live: bool) -> Map<String, Value> {
        let call = Call {
            agent: "claude",
            tool: "Bash",
            input: "git push --force",
            session: Some("s1"),
            pack: "core.git",
            rule_id: "force-push",
            cwd: Path::new("/home/dev/shop"),
            run: Some(HookRun {
                call: [1; 32],
                blocking,
                live,
            }),
        };
        args(&call, "/home/dev/shop", "/home/dev/shop")
    }

    /// `grant.consume`'s or `approval.show`'s answer with what the broker
    /// says of the blocking run.
    fn twin(
        mut a: (&'static str, Result<Value, ClientError>),
        live: bool,
    ) -> (&'static str, Result<Value, ClientError>) {
        a.1.as_mut().unwrap()["call_blocking"] = live.into();
        a
    }

    fn if_twin(grace: Duration) -> (Wait, Pace) {
        let then = Duration::from_secs(10);
        (Wait::IfTwin { grace, then }, PACE)
    }

    #[test]
    fn waits_once_the_other_run_is_live() {
        // Live at once, or after a few looks.
        for late in [0, 3] {
            let mut answers = vec![twin(consume(false), late == 0), created()];
            answers.extend((0..late).map(|_| twin(state("pending"), false)));
            if late > 0 {
                answers.push(twin(state("pending"), true));
            }
            answers.extend([state("pending"), state("sent"), consume(true)]);
            let mut f = Fake::new(answers);
            let wait = if_twin(Duration::from_secs(10));
            let got = ask(&mut f, run_args(false, false), soon(), wait, &|_| {}).unwrap();
            assert_eq!(got, Parked::Granted(5));
            assert!(f.answers.is_empty());
            if late > 0 {
                assert_eq!(f.seen[2].1["call"], "01".repeat(32));
            }
        }
    }

    #[test]
    fn no_wait_without_the_other_run() {
        let args = || run_args(false, false);
        // Never live.
        let mut answers = vec![twin(consume(false), false), created()];
        answers.extend((0..10_000).map(|_| twin(state("pending"), false)));
        let mut f = Fake::new(answers);
        let t0 = Instant::now();
        let wait = if_twin(Duration::from_millis(50));
        let got = ask(&mut f, args(), soon(), wait, &|_| {}).unwrap();
        assert_eq!(got, Parked::Pending(5));
        assert!(t0.elapsed() < Duration::from_secs(2));
        // A failed look, and a broker that does not know the question.
        for last in [(OP_APPROVAL_SHOW, Err(ClientError::Timeout)), state("sent")] {
            let mut f = Fake::new(vec![twin(consume(false), false), created(), last]);
            let wait = if_twin(Duration::from_secs(10));
            let got = ask(&mut f, args(), soon(), wait, &|_| {}).unwrap();
            assert_eq!(got, Parked::Pending(5));
            assert!(f.answers.is_empty());
        }
    }

    #[test]
    fn an_old_broker_means_no_wait() {
        for (live, want) in [
            (false, Parked::Pending(5)),
            (true, Parked::PendingOldBroker(5)),
        ] {
            let mut f = Fake::new(vec![consume(false), created()]);
            let wait = if_twin(Duration::from_secs(10));
            let got = ask(&mut f, run_args(live, live), soon(), wait, &|_| {}).unwrap();
            assert_eq!(got, want);
        }
    }
}
