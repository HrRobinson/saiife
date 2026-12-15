//! `saiife approvals`, `saiife approve`, `saiife reject` (spec §6.10.1):
//! the approver's side of ask-gated requests. On Windows same-user approval is off (W16),
//! so `approve` works from a second account, and the daemon refuses the agent's own.
//!
//! Exit codes: 0 done, 2 refused (the rule is printed), 5 the daemon
//! cannot be reached (or could not record the decision: `unrecorded`).
//! Before `approve` the CLI prints what is approved. When the request is
//! the caller's own (so `same_user = "reauth"` applies), on Linux it then
//! starts `pkttyagent` if there is no graphical session to ask in
//! (decision 7), and stops it, its own child, afterwards (SIGTERM, then
//! SIGKILL after 1 s); on macOS it sends the external form of an empty
//! authorization reference as `auth` and holds the reference until the
//! daemon answers (plan 13, decision 3; the daemon refuses same-user
//! approvals on macOS in this version, so a second account approves).
//! `approvals show --json` prints the whole masked request: `--full` only
//! changes the text output.

#[cfg(not(any(unix, windows)))]
use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Subcommand};

#[derive(Args, Clone, Copy, Default)]
pub struct ListArgs {
    /// Every request, whatever its state.
    #[arg(long, conflicts_with = "pending")]
    pub all: bool,
    /// Only the requests waiting for a decision (the default).
    #[arg(long)]
    pub pending: bool,
    /// Machine-readable output: one JSON array.
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand)]
pub enum ApprovalsAction {
    /// List the requests (the default).
    List(ListArgs),
    /// Show one request: what would be sent, masked.
    Show {
        /// The request's id.
        id: u64,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
        /// The whole masked body, not the first 2000 characters (text
        /// output; `--json` always has the whole masked body).
        #[arg(long)]
        full: bool,
    },
}

pub enum Decision {
    Approve {
        id: u64,
        note: Option<String>,
        accept_truncated: bool,
    },
    Reject {
        id: u64,
        note: Option<String>,
    },
}

#[cfg(not(any(unix, windows)))]
pub fn run(
    _config: Option<PathBuf>,
    _list: ListArgs,
    _action: Option<ApprovalsAction>,
) -> ExitCode {
    eprintln!("saiife: {}", saiife_system::NOT_SUPPORTED_OS);
    ExitCode::from(5)
}

#[cfg(not(any(unix, windows)))]
pub fn decide(_config: Option<PathBuf>, d: Decision) -> ExitCode {
    match d {
        Decision::Approve {
            id,
            note,
            accept_truncated,
        } => {
            let _ = (id, note, accept_truncated);
        }
        Decision::Reject { id, note } => {
            let _ = (id, note);
        }
    }
    eprintln!("saiife: {}", saiife_system::NOT_SUPPORTED_OS);
    ExitCode::from(5)
}

/// Same-user re-authentication on macOS (plan 13, decision 3): the CLI
/// makes an empty authorization reference and sends its external form as
/// `auth`; the daemon's own `security authorize` acquires
/// `com.saiife.approve` on it, so the prompt shows in this login session.
/// The reference must stay alive until `approval.decide` answers.
#[cfg(target_os = "macos")]
pub(crate) mod mac {
    use security_framework::authorization::Authorization;

    /// 64 lowercase hex characters of a 32-byte external form.
    pub(crate) fn hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// An empty authorization (no rights, no prompt) and its external form
    /// in hex. Keep the `Authorization` until the daemon has answered:
    /// dropping it frees the reference the external form names.
    pub(crate) fn external_form() -> Result<(Authorization, String), String> {
        let auth = Authorization::default()
            .map_err(|e| format!("cannot create an authorization reference: {e}"))?;
        let ext = auth
            .make_external_form()
            .map_err(|e| format!("cannot externalize the authorization reference: {e}"))?;
        let bytes: [u8; 32] = ext.bytes.map(|c| c as u8);
        Ok((auth, hex(&bytes)))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn hex_is_64_lowercase() {
            let mut b = [0u8; 32];
            b[0] = 0xAB;
            b[31] = 0x01;
            let h = hex(&b);
            assert_eq!(h.len(), 64);
            assert!(h.starts_with("ab00"));
            assert!(h.ends_with("01"));
        }

        /// macOS CI: an empty reference needs no prompt and has a 32-byte
        /// external form.
        #[test]
        fn external_form_is_32_bytes() {
            let (_auth, h) = external_form().unwrap();
            assert_eq!(h.len(), 64);
            assert!(h
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        }
    }
}

#[cfg(unix)]
pub(crate) use linux::prepare_reauth;
#[cfg(any(unix, windows))]
pub use linux::{decide, run};

/// The daemon target and calls, for `saiife touch` (plan 27).
#[cfg(any(unix, windows))]
pub(crate) mod client {
    pub(crate) use super::linux::{
        answer, call, call_raw, connect, finish, prepare_reauth, target, Stop,
    };
}

#[cfg(any(unix, windows))]
mod linux {
    use super::{ApprovalsAction, Decision, ListArgs};
    use crate::broker::{self, Target};
    use crate::text::sanitize;
    use saiife_ipc::client::{Client, ClientError};
    use saiife_touch::{TouchClass, TouchError, TouchRequest};
    use serde_json::{json, Map, Value};
    use std::path::PathBuf;
    use std::process::ExitCode;
    #[cfg(target_os = "linux")]
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    /// A decision may wait for the approver to authenticate (the daemon
    /// gives polkit 120 s).
    const CALL_TIMEOUT: Duration = Duration::from_secs(150);
    #[cfg(target_os = "linux")]
    #[cfg_attr(debug_assertions, allow(dead_code))]
    const PKTTYAGENT: &str = "/usr/bin/pkttyagent";
    /// The body shown without `--full`, in characters.
    const BODY_CHARS: usize = 2000;
    /// The command / operation column, in characters.
    const WHAT_CHARS: usize = 60;

    /// Exit 2 (`Refused`) or 5 (`Unavailable`); a touch error as
    /// [`crate::touch_cmd::exit_for`] says (D5).
    pub(crate) enum Stop {
        Refused(Vec<String>),
        Unavailable(String),
        Touch(TouchError),
    }

    fn unavailable(m: impl Into<String>) -> Stop {
        Stop::Unavailable(m.into())
    }

    pub(crate) fn finish(r: Result<(), Stop>) -> ExitCode {
        match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(Stop::Refused(lines)) => {
                for l in lines {
                    eprintln!("saiife: {l}");
                }
                ExitCode::from(2)
            }
            Err(Stop::Unavailable(m)) => {
                eprintln!("saiife: {m}");
                ExitCode::from(5)
            }
            Err(Stop::Touch(e)) => {
                eprintln!("saiife: touch: {e}");
                ExitCode::from(crate::touch_cmd::exit_for(e))
            }
        }
    }

    pub(crate) fn connect(t: &Target) -> Result<Client, Stop> {
        broker::connect(t, Instant::now() + CONNECT_TIMEOUT)
            .map_err(|e| unavailable(broker::unreachable(t, &e)))
    }

    /// One call; a refusal comes back as `Stop::Refused` (with the rule
    /// when there is one), anything else as `Unavailable`.
    pub(crate) fn call(
        c: &mut Client,
        op: &str,
        args: Map<String, Value>,
    ) -> Result<Map<String, Value>, Stop> {
        answer(call_raw(c, op, args)?)
    }

    /// One call: the daemon's answer, whether ok or an error. Only a
    /// daemon that cannot be reached is `Unavailable`.
    pub(crate) fn call_raw(
        c: &mut Client,
        op: &str,
        args: Map<String, Value>,
    ) -> Result<Map<String, Value>, Stop> {
        c.call_answer(op, args, Instant::now() + CALL_TIMEOUT)
            .map_err(|e: ClientError| unavailable(format!("cannot reach the saiife daemon: {e}")))
    }

    /// An answer of [`call_raw`] as [`call`] gives it.
    pub(crate) fn answer(ans: Map<String, Value>) -> Result<Map<String, Value>, Stop> {
        if ans.get("ok") == Some(&Value::Bool(true)) {
            return Ok(ans);
        }
        let s = |k: &str| ans.get(k).and_then(Value::as_str).unwrap_or_default();
        let message = sanitize(s("message"));
        match s("error") {
            // `unrecorded`: the decision is made but not on record; like
            // an unreachable daemon, the caller must check (exit 5).
            "unavailable" | "unrecorded" => Err(unavailable(message)),
            _ if !s("rule").is_empty() => Err(Stop::Refused(vec![
                format!("refused ({})", sanitize(s("rule"))),
                message,
            ])),
            _ => Err(Stop::Refused(vec![message])),
        }
    }

    /// The locked daemon (a flag or a locked host) or the personal broker.
    pub(crate) fn target(config: Option<PathBuf>) -> Result<Target, Stop> {
        broker::resolve_here(config.as_deref()).map_err(Stop::Unavailable)
    }

    fn args<const N: usize>(a: [(&str, Value); N]) -> Map<String, Value> {
        a.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
    }

    pub fn run(
        config: Option<PathBuf>,
        list: ListArgs,
        action: Option<ApprovalsAction>,
    ) -> ExitCode {
        finish(target(config).and_then(|t| match action {
            None => list_cmd(&t, list),
            Some(ApprovalsAction::List(l)) => list_cmd(&t, l),
            Some(ApprovalsAction::Show { id, json, full }) => show_cmd(&t, id, json, full),
        }))
    }

    fn list_cmd(config: &Target, l: ListArgs) -> Result<(), Stop> {
        let mut c = connect(config)?;
        let mut a = Map::new();
        if !l.all {
            a.insert("states".into(), json!(["pending"]));
        }
        let ans = call(&mut c, "approval.list", a)?;
        let items = ans.get("items").cloned().unwrap_or(json!([]));
        if l.json {
            outln!("{items}");
            return Ok(());
        }
        let now = time::OffsetDateTime::now_utc();
        let rows: Vec<[String; 6]> = items
            .as_array()
            .map(|v| v.iter().map(|i| row(i, now)).collect())
            .unwrap_or_default();
        if rows.is_empty() {
            outln!(
                "{}",
                if l.all {
                    "no requests"
                } else {
                    "no pending requests"
                }
            );
            return Ok(());
        }
        let head = ["ID", "AGE", "USER", "TYPE", "REQUEST", "STATE"].map(String::from);
        let mut w = [0usize; 6];
        for r in std::iter::once(&head).chain(rows.iter()) {
            for (i, c) in r.iter().enumerate() {
                w[i] = w[i].max(c.chars().count());
            }
        }
        for r in std::iter::once(&head).chain(rows.iter()) {
            let mut line = String::new();
            for (i, c) in r.iter().enumerate() {
                if i > 0 {
                    line.push_str("  ");
                }
                line.push_str(c);
                if i < 5 {
                    line.push_str(&" ".repeat(w[i] - c.chars().count()));
                }
            }
            outln!("{}", line.trim_end());
        }
        Ok(())
    }

    fn cut(s: &str, n: usize) -> String {
        if s.chars().count() > n {
            format!("{}…", s.chars().take(n).collect::<String>())
        } else {
            s.to_string()
        }
    }

    /// `service operation`, or the masked command.
    fn what(i: &Value) -> String {
        let s = |k: &str| i[k].as_str().unwrap_or("");
        let w = if i["type"] == "command" {
            s("input").to_string()
        } else if let Some(e) = i["env"].as_str() {
            format!("{} {} (env {e})", s("service"), s("operation"))
        } else if i["env_base"] == true {
            format!("{} {} (env base)", s("service"), s("operation"))
        } else {
            format!("{} {}", s("service"), s("operation"))
        };
        cut(&sanitize(&w), WHAT_CHARS)
    }

    fn row(i: &Value, now: time::OffsetDateTime) -> [String; 6] {
        let s = |k: &str| sanitize(i[k].as_str().unwrap_or(""));
        [
            i["id"].as_u64().map(|n| n.to_string()).unwrap_or_default(),
            age(i["created"].as_str().unwrap_or(""), now),
            s("user"),
            s("type"),
            what(i),
            s("state"),
        ]
    }

    fn age(created: &str, now: time::OffsetDateTime) -> String {
        let Ok(t) =
            time::OffsetDateTime::parse(created, &time::format_description::well_known::Rfc3339)
        else {
            return "?".into();
        };
        match (now - t).whole_seconds().max(0) {
            s @ 0..=59 => format!("{s}s"),
            s @ 60..=3599 => format!("{}m", s / 60),
            s @ 3600..=86_399 => format!("{}h", s / 3600),
            s => format!("{}d", s / 86_400),
        }
    }

    fn show_cmd(config: &Target, id: u64, as_json: bool, full: bool) -> Result<(), Stop> {
        let mut c = connect(config)?;
        let ans = call(&mut c, "approval.show", args([("request", json!(id))]))?;
        let item = ans.get("item").cloned().unwrap_or(Value::Null);
        if as_json {
            outln!("{item}");
            return Ok(());
        }
        let s = |k: &str| sanitize(item[k].as_str().unwrap_or(""));
        outln!("request #{id}  {}", s("state"));
        outln!(
            "  requester  {} (uid {}), agent {}",
            s("user"),
            item["uid"],
            s("agent")
        );
        outln!("  project    {}", s("project"));
        if item["scope"].is_string() {
            // The project tree a command grant covers.
            outln!("  scope      {}", s("scope"));
        }
        outln!("  type       {}", s("type"));
        if let Some(class) = item["touch_class"].as_str() {
            // A class this version cannot read is the strictest (plan 26).
            let pin = TouchClass::from_name(class).is_none_or(TouchClass::needs_uv);
            outln!(
                "  touch:     {} (your enrolled key{})",
                sanitize(class),
                if pin { ", and its PIN" } else { "" }
            );
        }
        let mcp = item["type"] == "mcp";
        if item["type"] == "command" {
            outln!("  command    {}", s("input"));
        } else if mcp {
            // A gateway tool call: `service` is `mcp:<server>`.
            let service = s("service");
            outln!(
                "  server     {}",
                service.strip_prefix("mcp:").unwrap_or(&service)
            );
            outln!("  tool       {}", s("operation"));
            if item["env"].is_string() {
                outln!("  env        {}", s("env"));
            } else if item["env_base"] == true {
                outln!("  env        base");
            }
        } else {
            outln!("  request    {} {}", s("service"), s("operation"));
            if item["env"].is_string() {
                // The environment the request was asked under: it is
                // sent under that one or not at all.
                outln!("  env        {}", s("env"));
            } else if item["env_base"] == true {
                // Asked under the base config: sent under it or not at all.
                outln!("  env        base");
            }
            if !item["capability"].is_null() {
                outln!("  capability {}", s("capability"));
            }
        }
        outln!("  created    {}   expires {}", s("created"), s("expires"));
        if let Some(a) = item["amount"].as_object() {
            outln!(
                "  amount     {} {} (minor units)",
                a.get("minor").map(|v| v.to_string()).unwrap_or_default(),
                sanitize(a.get("currency").and_then(Value::as_str).unwrap_or(""))
            );
        }
        if let Some(p) = item["params"].as_object().filter(|p| !p.is_empty()) {
            outln!("  params");
            for (k, v) in p {
                outln!(
                    "    {} = {}",
                    sanitize(k),
                    sanitize(v.as_str().unwrap_or(""))
                );
            }
        }
        if let Some(h) = item["headers"].as_array().filter(|h| !h.is_empty()) {
            outln!("  headers");
            for kv in h {
                outln!(
                    "    {}: {}",
                    sanitize(kv[0].as_str().unwrap_or("")),
                    sanitize(kv[1].as_str().unwrap_or(""))
                );
            }
        }
        if !item["decided_by"].is_null() {
            outln!("  decided by uid {}", item["decided_by"]);
        }
        if !item["note"].is_null() {
            outln!("  note       {}", s("note"));
        }
        if let Some(body) = item["body_display"].as_str() {
            let what = if mcp { "arguments" } else { "body" };
            outln!("  {what} sha256 {}", s("body_sha256"));
            let (shown, was_cut): (String, bool) = if full || body.chars().count() <= BODY_CHARS {
                (body.to_string(), false)
            } else {
                (body.chars().take(BODY_CHARS).collect(), true)
            };
            outln!("  {what} (masked)");
            for line in shown.split('\n') {
                outln!("    {}", sanitize(line));
            }
            if was_cut {
                outln!("  … (cut; use --full)");
            }
            if item["body_truncated"] == true && mcp {
                outln!(
                    "  WARNING: the arguments are over 4 KiB, so they are shown cut. Approve them only knowingly, with --accept-truncated."
                );
            } else if item["body_truncated"] == true {
                outln!(
                    "  WARNING: the body is over 1 MiB, so even the full masked body above is cut. Approve it only knowingly, with --accept-truncated."
                );
            }
        }
        Ok(())
    }

    // ------------------------------------------------------- decisions

    /// The calls of one decision, so a test can stand in for the daemon
    /// (no socket in a unit test).
    trait Rpc {
        /// One call, as [`call`] makes it.
        fn call(&mut self, op: &str, args: Map<String, Value>) -> Result<Map<String, Value>, Stop>;
        /// A new connection for the next call (D6: never one left idle
        /// through a touch or a wait).
        fn reconnect(&mut self) -> Result<(), Stop>;
    }

    /// The real daemon: one connection at a time.
    struct Live<'a> {
        config: &'a Target,
        c: Client,
    }

    impl Rpc for Live<'_> {
        fn call(&mut self, op: &str, args: Map<String, Value>) -> Result<Map<String, Value>, Stop> {
            call(&mut self.c, op, args)
        }

        fn reconnect(&mut self) -> Result<(), Stop> {
            self.c = connect(self.config)?;
            Ok(())
        }
    }

    /// Where the daemon says the caller can give the touch of a request.
    #[derive(Debug, PartialEq, Eq)]
    enum Route {
        /// A key on this machine, or a daemon that does not say (today's way).
        Local,
        /// Only the paired phone: it decides, this command only waits.
        Phone,
        /// Nothing usable (an unknown answer counts too: fail closed).
        NoKey,
    }

    fn route(item: &Value) -> Route {
        match item.get("touch_where") {
            None => Route::Local,
            Some(Value::String(w)) => match w.as_str() {
                "machine" => Route::Local,
                "phone" => Route::Phone,
                _ => Route::NoKey,
            },
            Some(_) => Route::NoKey,
        }
    }

    fn no_usable_key(id: u64) -> String {
        format!(
            "request #{id} needs a touch from a security key enrolled on this machine (saiife touch enrol) or from the paired phone app with an attested key; neither is set up for you"
        )
    }

    fn approve_on_phone(id: u64) -> String {
        format!(
            "request #{id} needs a touch and no security key is enrolled on this machine: approve it in the saiife app on your paired phone"
        )
    }

    /// How long and how often the phone is asked about a request.
    const PHONE_WAIT: Duration = Duration::from_secs(120);
    const PHONE_INTERVAL: Duration = Duration::from_secs(2);

    pub fn decide(config: Option<PathBuf>, d: Decision) -> ExitCode {
        finish(target(config).and_then(|t| decide_inner(&t, d)))
    }

    fn decide_inner(config: &Target, d: Decision) -> Result<(), Stop> {
        let c = connect(config)?;
        let mut live = Live { config, c };
        decide_via(
            &mut live,
            config.is_locked(),
            crate::deadline_scale::scaled(PHONE_WAIT),
            PHONE_INTERVAL,
            d,
            &mut |rpc, id| touch_for(rpc, id),
            &mut |m| eprintln!("saiife: {m}"),
        )
    }

    /// `approve` / `reject`. `touch` gives the touch of a request at this
    /// machine; `say` prints a notice on stderr.
    fn decide_via(
        rpc: &mut dyn Rpc,
        locked: bool,
        wait: Duration,
        interval: Duration,
        d: Decision,
        touch: &mut dyn FnMut(&mut dyn Rpc, u64) -> Result<Value, Stop>,
        say: &mut dyn FnMut(&str),
    ) -> Result<(), Stop> {
        let (id, action, note, ack) = match d {
            Decision::Approve {
                id,
                note,
                accept_truncated,
            } => (id, "approve", note, accept_truncated),
            Decision::Reject { id, note } => (id, "reject", note, false),
        };
        let mut a = args([("request", json!(id)), ("action", json!(action))]);
        if let Some(n) = note {
            a.insert("note".into(), json!(n));
        }
        if ack {
            a.insert("ack_truncated".into(), json!(true));
        }
        // The re-authentication prompt is for an approval only, and only
        // when the request is the caller's own (`same_user = "reauth"`).
        // What is approved is printed first, so a password prompt is never
        // answered blind.
        let _held = if action == "approve" {
            let shown = rpc.call("approval.show", args([("request", json!(id))]))?;
            say(&format!(
                "approving {}",
                request_summary(id, &shown["item"])
            ));
            if shown["item"]["touch_class"].is_string() {
                match route(&shown["item"]) {
                    Route::Local => {
                        let asr = touch(rpc, id)?;
                        a.insert("touch".into(), asr);
                        // D6: a touch may take 120 s; the decision goes over a
                        // new connection, never one left idle that long.
                        rpc.reconnect()?;
                    }
                    Route::NoKey => return Err(unavailable(no_usable_key(id))),
                    Route::Phone => {
                        // The phone decides; this never sends a decision and
                        // never starts a local touch.
                        say(&approve_on_phone(id));
                        wait_for_phone_via(rpc, id, wait, interval)?;
                        outln!("request #{id} approved on your phone");
                        return Ok(());
                    }
                }
            } else if !locked {
                // The personal broker without a touch: say what this is.
                say(WORKFLOW_AID_LINE);
            }
            let uid = shown["item"]["uid"].as_u64();
            // The personal broker needs no re-authentication for the
            // user's own requests (spec 6.10.2): no prompt agent.
            if locked && is_own_uid(uid) {
                Some(prepare_reauth(&mut a).map_err(unavailable)?)
            } else {
                None
            }
        } else {
            None
        };
        let ans = rpc.call("approval.decide", a)?;
        let state = ans.get("state").and_then(Value::as_str).unwrap_or(action);
        outln!("request #{id} {state}");
        Ok(())
    }

    /// Waits for the paired phone to decide request `id`: polls
    /// `approval.show` (a new connection each time, every 2 s) for up to
    /// `wait`. `sent` is success. Never decides anything.
    fn wait_for_phone_via(
        rpc: &mut dyn Rpc,
        id: u64,
        wait: Duration,
        interval: Duration,
    ) -> Result<(), Stop> {
        let deadline = Instant::now() + wait;
        loop {
            rpc.reconnect()?;
            let shown = rpc
                .call("approval.show", args([("request", json!(id))]))
                .map_err(|e| match e {
                    Stop::Refused(lines) => unavailable(lines.join(": ")),
                    other => other,
                })?;
            let state = shown["item"]["state"].as_str().unwrap_or("unknown");
            match state {
                "sent" => return Ok(()),
                // Approved on the phone, not yet sent: keep waiting.
                "approved" | "pending" => {}
                // A send that failed, or that a stop cut off.
                "send_failed" => {
                    return Err(Stop::Refused(vec![format!(
                        "request #{id} is send_failed: its approval record says why; after an interruption or an upstream failure it may have been sent"
                    )]))
                }
                other => {
                    return Err(Stop::Refused(vec![format!(
                        "request #{id} is {}",
                        sanitize(other)
                    )]))
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(unavailable(if state == "approved" {
                    format!(
                        "request #{id} is approved but not yet sent: run saiife approve {id} again"
                    )
                } else {
                    format!(
                        "request #{id} is still waiting: approve it in the app, or run saiife approve {id} again"
                    )
                }));
            }
            std::thread::sleep(interval.min(deadline - now));
        }
    }

    /// Shown when the personal broker approves without a touch (first-run
    /// phase 2; the broker's record says the same).
    pub(crate) const WORKFLOW_AID_LINE: &str = "workflow aid, not a boundary: any program running as you could approve this; to require a touch, enrol a security key: saiife touch enrol";

    /// The touch an approval of request `id` needs (D6): the key's
    /// assertion over the challenge of `touch.begin {purpose: "approve"}`,
    /// as the `touch` argument of `approval.decide`. The key is picked
    /// first, so no challenge is issued (and no code shown) for a build or
    /// seam with no key. A touch error stops here: nothing is decided and
    /// the request stays pending.
    fn touch_for(c: &mut dyn Rpc, id: u64) -> Result<Value, Stop> {
        let key = crate::touch_cmd::pick().map_err(Stop::Unavailable)?;
        let b = c.call(
            "touch.begin",
            args([("purpose", json!("approve")), ("request", json!(id))]),
        )?;
        let class = sanitize(b.get("class").and_then(Value::as_str).unwrap_or_default());
        let r: TouchRequest = serde_json::from_value(Value::Object(b)).map_err(|e| {
            unavailable(format!(
                "the saiife daemon sent a touch answer this saiife cannot read: {e}"
            ))
        })?;
        eprintln!(
            "saiife: touch needed ({class}); code {}; check that the same code shows wherever you started this",
            sanitize(&r.short_code)
        );
        let asr = key.request(&r).map_err(Stop::Touch)?;
        serde_json::to_value(asr).map_err(|e| unavailable(format!("cannot encode the touch: {e}")))
    }

    /// Whether a re-authentication could be asked for this request's uid.
    #[cfg(unix)]
    fn is_own_uid(uid: Option<u64>) -> bool {
        uid == Some(u64::from(rustix::process::getuid().as_raw()))
    }

    /// Windows has no same-user approval (W16): nothing to prepare, and the daemon refuses.
    #[cfg(not(unix))]
    fn is_own_uid(_uid: Option<u64>) -> bool {
        false
    }

    /// What keeps the prompt possible until the daemon answers.
    /// Linux: `pkttyagent` for a terminal-only session (maybe none).
    #[cfg(target_os = "linux")]
    pub(crate) type Held = Option<Agent>;
    /// macOS: the authorization reference whose external form is `auth`.
    #[cfg(target_os = "macos")]
    pub(crate) type Held = security_framework::authorization::Authorization;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(crate) type Held = ();

    /// Prepares a same-user re-authentication (`approve`, `lockdown off`):
    /// starts the prompt agent (Linux), or adds the external form of a
    /// fresh, empty authorization reference to `args` as `auth` (macOS; no
    /// `pkttyagent`). Keep the result until the daemon has answered. (The
    /// macOS daemon refuses same-user approvals in this version; `auth` is
    /// sent so the CLI is ready when they return.)
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_reauth(_args: &mut Map<String, Value>) -> Result<Held, String> {
        Ok(start_agent())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn prepare_reauth(args: &mut Map<String, Value>) -> Result<Held, String> {
        let (auth, hex) = super::mac::external_form()?;
        args.insert("auth".into(), json!(hex));
        Ok(auth)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn prepare_reauth(_args: &mut Map<String, Value>) -> Result<Held, String> {
        Ok(())
    }

    /// `request #<id>: <type> <service operation | command> [amount]`,
    /// sanitized, for the line printed before a password prompt.
    fn request_summary(id: u64, item: &Value) -> String {
        let s = |k: &str| sanitize(item[k].as_str().unwrap_or(""));
        let mut out = format!("request #{id}: {} {}", s("type"), what(item));
        if let Some(a) = item["amount"].as_object() {
            out.push_str(&format!(
                " (amount {} {} minor units)",
                a.get("minor").map(|v| v.to_string()).unwrap_or_default(),
                sanitize(a.get("currency").and_then(Value::as_str).unwrap_or(""))
            ));
        }
        out
    }

    #[cfg(target_os = "linux")]
    /// `pkttyagent` is for a terminal-only session: `SSH_TTY` is set, or
    /// there is neither `DISPLAY` nor `WAYLAND_DISPLAY`.
    fn wants_agent(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
        let set = |k: &str| var(k).is_some_and(|v| !v.is_empty());
        set("SSH_TTY") || (!set("DISPLAY") && !set("WAYLAND_DISPLAY"))
    }

    #[cfg(all(target_os = "linux", debug_assertions))]
    fn agent_path() -> PathBuf {
        std::env::var_os("SAIIFE_TEST_PKTTYAGENT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(PKTTYAGENT))
    }

    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    fn agent_path() -> PathBuf {
        PathBuf::from(PKTTYAGENT)
    }

    #[cfg(target_os = "linux")]
    /// How long a stopped `pkttyagent` gets to exit on SIGTERM.
    const AGENT_STOP: Duration = Duration::from_secs(1);

    #[cfg(target_os = "linux")]
    /// Our own `pkttyagent` child; stopped and reaped through its handle
    /// when dropped (never by name): SIGTERM, then SIGKILL after 1 s.
    pub(crate) struct Agent(Child);

    #[cfg(target_os = "linux")]
    impl Drop for Agent {
        fn drop(&mut self) {
            if let Ok(None) = self.0.try_wait() {
                // Our own child's pid (not reaped yet, so not reused).
                if let Some(pid) = rustix::process::Pid::from_raw(self.0.id() as i32) {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
                }
                let deadline = Instant::now() + AGENT_STOP;
                while Instant::now() < deadline {
                    if !matches!(self.0.try_wait(), Ok(None)) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    /// Start `pkttyagent` for this process when the session is
    /// terminal-only; `None` when it is not needed or cannot run (then a
    /// hint says how a prompt could appear). Linux only: macOS has no
    /// polkit (see [`prepare_reauth`]).
    fn start_agent() -> Option<Agent> {
        if !wants_agent(|k| std::env::var_os(k)) {
            return None;
        }
        let path = agent_path();
        if !path.is_file() {
            eprintln!(
                "saiife: hint: {} is missing, so no password prompt can appear in this terminal; install polkit's pkttyagent, or approve from a graphical session",
                path.display()
            );
            return None;
        }
        let child = Command::new(path)
            .arg("--process")
            .arg(std::process::id().to_string())
            .arg("--fallback")
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .ok()?;
        // Let it register with polkit before the daemon asks. pkttyagent
        // has no readiness signal; 150 ms is enough for a local polkitd,
        // and a late agent only means polkit finds none (reauth_unavailable,
        // the safe side).
        std::thread::sleep(Duration::from_millis(150));
        Some(Agent(child))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::VecDeque;

        /// A daemon that answers from a script and records every call.
        struct Fake {
            /// `approval.show` answers, in order; the last one repeats.
            shows: VecDeque<Result<Map<String, Value>, String>>,
            calls: Vec<String>,
            connects: usize,
        }

        fn show(state: &str, touch_where: Option<&str>) -> Result<Map<String, Value>, String> {
            let mut item = json!({
                "type": "command", "command": "git push --force", "state": state,
                "touch_class": "egress:external", "uid": 1000,
            });
            if let Some(w) = touch_where {
                item["touch_where"] = json!(w);
            }
            Ok(args([("ok", json!(true)), ("item", item)]))
        }

        impl Fake {
            fn new(shows: Vec<Result<Map<String, Value>, String>>) -> Fake {
                Fake {
                    shows: shows.into(),
                    calls: vec![],
                    connects: 0,
                }
            }
        }

        impl Rpc for Fake {
            fn call(
                &mut self,
                op: &str,
                _a: Map<String, Value>,
            ) -> Result<Map<String, Value>, Stop> {
                self.calls.push(op.into());
                match op {
                    "approval.show" => {
                        let next = if self.shows.len() > 1 {
                            self.shows.pop_front().unwrap()
                        } else {
                            self.shows.front().cloned().unwrap()
                        };
                        next.map_err(Stop::Unavailable)
                    }
                    "approval.decide" => Ok(args([("ok", json!(true)), ("state", json!("sent"))])),
                    other => panic!("unexpected call {other}"),
                }
            }

            fn reconnect(&mut self) -> Result<(), Stop> {
                self.connects += 1;
                Ok(())
            }
        }

        struct Outcome {
            result: Result<(), Stop>,
            said: Vec<String>,
            picked: usize,
        }

        fn approve(fake: &mut Fake, wait_ms: u64) -> Outcome {
            let mut said = Vec::new();
            let mut picked = 0;
            let result = decide_via(
                fake,
                false,
                Duration::from_millis(wait_ms),
                Duration::from_millis(5),
                Decision::Approve {
                    id: 7,
                    note: None,
                    accept_truncated: false,
                },
                &mut |_, _| {
                    picked += 1;
                    Ok(json!({}))
                },
                &mut |m| said.push(m.to_string()),
            );
            Outcome {
                result,
                said,
                picked,
            }
        }

        fn code(r: &Result<(), Stop>) -> u8 {
            match r {
                Ok(()) => 0,
                Err(Stop::Refused(_)) => 2,
                Err(Stop::Unavailable(_)) => 5,
                Err(Stop::Touch(_)) => 6,
            }
        }

        fn message(r: &Result<(), Stop>) -> String {
            match r {
                Err(Stop::Refused(l)) => l.join("\n"),
                Err(Stop::Unavailable(m)) => m.clone(),
                _ => String::new(),
            }
        }

        #[test]
        fn approve_with_only_a_phone_waits_for_the_phone() {
            let mut f = Fake::new(vec![
                show("pending", Some("phone")),
                show("pending", Some("phone")),
                show("approved", Some("phone")),
                show("sent", Some("phone")),
            ]);
            let o = approve(&mut f, 2000);
            assert_eq!(code(&o.result), 0, "{}", message(&o.result));
            assert_eq!(o.picked, 0, "no local key was picked");
            assert!(
                o.said
                    .iter()
                    .any(|m| m.contains("approve it in the saiife app")),
                "{:?}",
                o.said
            );
            assert!(
                f.calls.iter().all(|c| c == "approval.show"),
                "{:?}",
                f.calls
            );
            // The first show plus one connection per poll.
            assert!(f.connects >= 3, "{}", f.connects);
        }

        #[test]
        fn phone_reject_exits_2() {
            let mut f = Fake::new(vec![
                show("pending", Some("phone")),
                show("pending", Some("phone")),
                show("rejected", Some("phone")),
            ]);
            let o = approve(&mut f, 2000);
            assert_eq!(code(&o.result), 2);
            assert!(
                message(&o.result).contains("rejected"),
                "{}",
                message(&o.result)
            );
        }

        #[test]
        fn phone_wait_times_out_exits_5() {
            let mut f = Fake::new(vec![show("pending", Some("phone"))]);
            let o = approve(&mut f, 40);
            assert_eq!(code(&o.result), 5);
            assert_eq!(
                message(&o.result),
                "request #7 is still waiting: approve it in the app, or run saiife approve 7 again"
            );
            assert!(f.calls.iter().all(|c| c == "approval.show"));
        }

        #[test]
        fn phone_wait_ends_approved_not_sent_exits_5() {
            let mut f = Fake::new(vec![
                show("pending", Some("phone")),
                show("approved", Some("phone")),
            ]);
            let o = approve(&mut f, 40);
            assert_eq!(code(&o.result), 5);
            assert_eq!(
                message(&o.result),
                "request #7 is approved but not yet sent: run saiife approve 7 again"
            );
            assert!(f.calls.iter().all(|c| c == "approval.show"));
        }

        #[test]
        fn a_poll_refusal_exits_5_and_decides_nothing() {
            struct Refusing(Vec<String>);
            impl Rpc for Refusing {
                fn call(
                    &mut self,
                    op: &str,
                    _a: Map<String, Value>,
                ) -> Result<Map<String, Value>, Stop> {
                    self.0.push(op.into());
                    if self.0.len() == 1 {
                        return show("pending", Some("phone")).map_err(Stop::Unavailable);
                    }
                    Err(Stop::Refused(vec![
                        "refused (not_approver)".into(),
                        "no".into(),
                    ]))
                }
                fn reconnect(&mut self) -> Result<(), Stop> {
                    Ok(())
                }
            }
            let mut f = Refusing(vec![]);
            let r = decide_via(
                &mut f,
                false,
                Duration::from_millis(2000),
                Duration::from_millis(5),
                Decision::Approve {
                    id: 7,
                    note: None,
                    accept_truncated: false,
                },
                &mut |_, _| panic!("no local touch"),
                &mut |_| {},
            );
            assert_eq!(code(&r), 5);
            assert!(message(&r).contains("not_approver"), "{}", message(&r));
            assert!(f.0.iter().all(|c| c == "approval.show"), "{:?}", f.0);
        }

        #[test]
        fn a_poll_error_exits_5_and_decides_nothing() {
            let mut f = Fake::new(vec![
                show("pending", Some("phone")),
                Err("cannot reach the saiife daemon: gone".into()),
            ]);
            let o = approve(&mut f, 2000);
            assert_eq!(code(&o.result), 5);
            assert!(message(&o.result).contains("cannot reach"));
            assert!(!f.calls.iter().any(|c| c == "approval.decide"));
        }

        #[test]
        fn approval_decide_is_never_sent_in_the_phone_branch() {
            for last in ["sent", "rejected", "pending"] {
                let mut f = Fake::new(vec![
                    show("pending", Some("phone")),
                    show(last, Some("phone")),
                ]);
                let o = approve(&mut f, 40);
                assert_eq!(o.picked, 0);
                assert!(
                    f.calls.iter().all(|c| c == "approval.show"),
                    "{last}: {:?}",
                    f.calls
                );
            }
        }

        #[test]
        fn approve_with_no_usable_key_says_so() {
            let mut f = Fake::new(vec![show("pending", Some("none"))]);
            let o = approve(&mut f, 40);
            assert_eq!(o.picked, 0);
            assert_eq!(code(&o.result), 5);
            assert_eq!(
                message(&o.result),
                "request #7 needs a touch from a security key enrolled on this machine (saiife touch enrol) or from the paired phone app with an attested key; neither is set up for you"
            );
            assert_eq!(f.calls, vec!["approval.show"]);
        }

        #[test]
        fn unknown_touch_where_is_treated_as_none() {
            for w in ["somewhere", "", "Phone"] {
                let mut f = Fake::new(vec![show("pending", Some(w))]);
                let o = approve(&mut f, 40);
                assert_eq!(o.picked, 0, "{w}");
                assert_eq!(code(&o.result), 5, "{w}");
                assert_eq!(message(&o.result), no_usable_key(7), "{w}");
                assert_eq!(f.calls, vec!["approval.show"], "{w}");
            }
        }

        #[test]
        fn a_machine_key_or_no_answer_takes_todays_path() {
            for w in [Some("machine"), None] {
                let mut f = Fake::new(vec![show("pending", w)]);
                let o = approve(&mut f, 40);
                assert_eq!(o.picked, 1, "{w:?}");
                assert_eq!(code(&o.result), 0);
                assert_eq!(f.calls, vec!["approval.show", "approval.decide"]);
            }
        }
    }
}
