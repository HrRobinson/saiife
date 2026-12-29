//! Judging one hook payload, shared by the developer hook (`check`) and the
//! locked-mode worker (`saiife __eval`, spawned by `check --managed`).
//!
//! The worker runs the guard in its own process so that an abort, a signal
//! or a stack overflow in the engine becomes a clean `error_denied` in the
//! parent instead of a dead hook (spec §6.1.2).

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use saiifeguard::builtins::Catalog;
use saiifeguard::canon::{expand_glob_partial, fs_view, with_fs_view, FsView, PathStyle, PathVars};
use saiifeguard::engine::{AllowTrace, Decision, Engine};
use saiifeguard::pathrule::Access;
use saiifeguard::payload::{
    classify_for, context_from_hook_json_bounded, search_globs, Dialects, PayloadError, ToolCall,
    MAX_PAYLOAD_BYTES,
};
use saiifeguard::profile::Profile;
use saiifeguard::userpack::{load_user_packs_cached, UserSrc};

use crate::paths::{path_vars_locked, path_vars_locked_env, EnvList, LockedPaths};

/// Memory-safety cap on what is read from stdin. Parsing skips the content
/// of a `Write`/`Edit` while it extracts the tool, `cwd` and path fields, so
/// file calls are judged at any size up to this cap; a shell command above
/// `MAX_PAYLOAD_BYTES` is not judged and is denied, and its command goes into the
/// audit record. Above this cap nothing is parsed.
pub const PARSE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Largest `EvalRequest` the worker reads, and largest `EvalAnswer` the
/// parent reads: a payload at `PARSE_MAX_BYTES`, JSON-escaped (at most
/// twice its size for a payload that is itself JSON), plus the envelope and
/// the user packs (each file at most `MAX_USER_PACK_BYTES`, sent twice over
/// as a margin for JSON escaping).
pub const MAX_EVAL_BYTES: usize =
    2 * PARSE_MAX_BYTES + 2 * saiife_policy::userpacks::MAX_USER_PACK_BYTES + 64 * 1024;

/// Longest payload `cwd` that is used (Linux `PATH_MAX`). A longer one, or
/// one with a NUL, is never looked up: walking it can take longer than the
/// agent's hook timeout.
pub const MAX_CWD_BYTES: usize = 4096;

/// `Err` with the reason when the payload `cwd` must not be used.
pub fn check_cwd(cwd: Option<&str>) -> Result<(), String> {
    match cwd {
        Some(c) if c.len() > MAX_CWD_BYTES => Err(format!(
            "hook payload cwd is longer than {MAX_CWD_BYTES} bytes; not judged"
        )),
        Some(c) if c.contains('\0') => {
            Err("hook payload cwd contains a NUL byte; not judged".to_string())
        }
        Some(c) => whole_path_cwd(c),
        None => Ok(()),
    }
}

/// `Err` when the payload `cwd` is not a whole path of this host: relative,
/// drive-relative (`C:x`) and, on Windows, rooted on no drive (`\x`) would
/// have the project looked up against this process's own directory; a
/// device path (`\\.\`) names no folder.
pub fn whole_path_cwd(c: &str) -> Result<(), String> {
    if !std::path::Path::new(c).is_absolute() || c.starts_with(r"\\.\") || c.starts_with("//./") {
        return Err("hook payload cwd is not a whole path; not judged".to_string());
    }
    Ok(())
}

/// One user pack file as the worker is sent it (plan 32): where it was read
/// from, and its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPackSrc {
    pub source: String,
    pub text: String,
}

/// The system config's user packs, as a request carries them.
pub fn user_pack_srcs(cfg: &saiife_policy::SystemConfig) -> Vec<UserPackSrc> {
    cfg.user_packs
        .iter()
        .map(|u| UserPackSrc {
            source: u.path.clone(),
            text: u.text.clone(),
        })
        .collect()
}

/// What the parent sends the worker on stdin.
#[derive(Debug, Serialize, Deserialize)]
pub struct EvalRequest {
    /// The hook payload as read from the agent.
    pub payload: String,
    /// Every active pack id (default-on ones included).
    pub packs: Vec<String>,
    /// The engine's latency budget (`[guard] budget_ms`).
    pub budget_ms: u64,
    /// The system config's paths, bound as extra rule-variable values.
    #[serde(default)]
    pub locked: Option<LockedPaths>,
    /// The hook event when it is not a tool call (`config-change`).
    #[serde(default)]
    pub event: Option<String>,
    /// `[guard] ask` (`pack/rule_id`): a shell command one of these denies
    /// is checked again without all of them (`askable`).
    #[serde(default)]
    pub ask: Vec<String>,
    /// The agent whose hook this is: with the tool and the host it picks the
    /// dialect of a shell command (`payload::dialects_for`).
    #[serde(default)]
    pub agent: Option<String>,
    /// How the guard sees the file system: `host` (the hook's) or `lexical`
    /// (the service's re-judgment, plan 21: no file system call at all).
    #[serde(default)]
    pub view: View,
    /// The whole environment the path rules read, in place of this process's
    /// (the service builds it from the asking user's account record). `None`:
    /// this process's own.
    #[serde(default)]
    pub vars: Option<Vec<(String, String)>>,
    /// The user packs (`policy.d/packs/*.toml`), compiled strictly on top of
    /// `packs`: one that does not load leaves the call `unjudged`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_packs: Vec<UserPackSrc>,
}

/// [`EvalRequest::view`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    #[default]
    Host,
    Lexical,
}

/// What the worker answers on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalAnswer {
    pub verdict: Verdict,
    /// The command, or the paths one per line; empty when there is none.
    pub input: String,
    pub tool: Option<String>,
    pub pack: Option<String>,
    pub rule: Option<String>,
    pub reason: Option<String>,
    /// The deny rule's id in its pack (`force-push`), when it has one: what
    /// `[guard] ask` names (`core.git/force-push`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// A deny by an `ask` rule that every other rule allows: the command is
    /// denied only by `[guard] ask` rules, so it may be approved. A
    /// compound command with another deny in it is not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub askable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny,
    /// The guard could not judge the call: an unusable payload, an engine
    /// over its budget, an unresolvable path, a glob too large, a shell
    /// command over `MAX_PAYLOAD_BYTES`, a write without a path.
    Unjudged,
}

/// What one hook payload asks the guard to judge.
#[derive(Debug)]
pub enum Plan {
    Shell {
        command: String,
        dialects: Dialects,
    },
    Files(FileCall),
    /// A write with no path to judge (an `apply_patch` without file
    /// headers, an `Edit` without a path).
    NoPath,
    /// A tool the guard does not judge (§6.1.1).
    Other,
    /// A shell call in a payload over `MAX_PAYLOAD_BYTES`: not judged.
    TooLarge {
        command: String,
    },
    Unusable(PayloadError),
}

/// A file tool call: the paths it touches and how.
#[derive(Debug)]
pub struct FileCall {
    pub paths: Vec<String>,
    pub access: Access,
    /// Search filters (`glob`/`include`) selecting files under each path.
    pub filters: Vec<String>,
    /// `read_many_files` names its files by pattern.
    pub expand_paths: bool,
}

impl FileCall {
    /// The paths, one per line, as recorded.
    pub fn input(&self) -> String {
        self.paths.join("\n")
    }
}

/// Does this call have to fail closed whatever the config says? A shell line over
/// the size limit (owner's ruling): padding must not be a way past the guard. And a
/// broken payload whose tool is `PowerShell`: its command reaches no reader, and that
/// reader's unreadable is a deny (`Engine::evaluate_call`). A budget follows `Fail` in
/// every dialect: `error_allowed` in developer mode, `error_denied` in locked. A panic
/// is `error_denied` in both.
pub fn must_fail_closed(plan: &Plan, buf: &str) -> bool {
    match plan {
        Plan::Unusable(PayloadError::TooLarge { .. }) => false,
        Plan::Unusable(_) => names_powershell(buf),
        Plan::TooLarge { .. } => true,
        Plan::Shell { .. } => false,
        Plan::Files(_) | Plan::NoPath | Plan::Other => false,
    }
}

/// The answer for a shell line over the limit: what happened, and what to do.
pub fn too_large_reason(limit: usize) -> String {
    format!("shell command over {limit} bytes, not judged: split it into smaller commands")
}

/// The answer for a shell call over `MAX_PAYLOAD_BYTES`: [`too_large_reason`]
/// when its `command` is the long part, else that the other fields are.
pub fn shell_too_large_reason(command: &str) -> String {
    if command.len() > MAX_PAYLOAD_BYTES {
        return too_large_reason(MAX_PAYLOAD_BYTES);
    }
    format!(
        "hook payload over {MAX_PAYLOAD_BYTES} bytes for a shell call, not judged: \
         the command is short, the call's other fields are what is large"
    )
}

/// A hook payload read with the `PARSE_MAX_BYTES` cap.
#[derive(Debug, PartialEq, Eq)]
pub enum Stdin {
    /// The whole payload.
    Whole(String),
    /// More than the cap; the rest was drained. Its first `PARSE_MAX_BYTES`
    /// bytes, cut back to the last whole character, for [`over_the_cap`].
    TooLarge(String),
    /// A read error, or a payload within the cap that is not UTF-8.
    Unreadable,
}

/// Read a hook payload from `r` with the `PARSE_MAX_BYTES` cap. Past the cap
/// the rest is drained (so the agent gets no EPIPE), and a cut that falls
/// inside a character is still `TooLarge`, never `Unreadable`.
pub fn read_payload(r: &mut impl Read) -> Stdin {
    read_capped(r, PARSE_MAX_BYTES)
}

fn read_capped(r: &mut impl Read, cap: usize) -> Stdin {
    let mut bytes = Vec::new();
    if r.take(cap as u64 + 1).read_to_end(&mut bytes).is_err() {
        return Stdin::Unreadable;
    }
    if bytes.len() > cap {
        let _ = std::io::copy(r, &mut std::io::sink());
        bytes.truncate(cap);
        let text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                let whole = e.utf8_error().valid_up_to();
                let mut b = e.into_bytes();
                b.truncate(whole);
                String::from_utf8(b).unwrap_or_default()
            }
        };
        return Stdin::TooLarge(text);
    }
    String::from_utf8(bytes).map_or(Stdin::Unreadable, Stdin::Whole)
}

/// Why a payload over `PARSE_MAX_BYTES`, of which `head` is the start, is
/// denied. It is denied in every mode, whatever tool it names: what is not
/// parsed is not allowed (owner's ruling, 2026-11-10). A shell tool named in
/// `head` is told to split the line.
pub fn over_the_cap(head: &str) -> String {
    match first_tool_name(head) {
        Some(t) if saiifeguard::payload::is_shell_tool(t) => too_large_reason(PARSE_MAX_BYTES),
        Some(_) => format!("hook payload larger than {PARSE_MAX_BYTES} bytes; not judged"),
        None => format!(
            "hook payload larger than {PARSE_MAX_BYTES} bytes, with no tool name \
             in its first {PARSE_MAX_BYTES} bytes; not judged"
        ),
    }
}

/// The payload's first `tool_name` (or, without one, `toolName`), read off
/// the text because it may not parse. Inside a command's string the key's
/// quotes are escaped, so a command cannot spell it. A name that is empty,
/// not closed in `buf`, or has an escape in it, is none.
fn first_tool_name(buf: &str) -> Option<&str> {
    let named = |key: &str| {
        let at = buf.find(key)?;
        let rest = buf[at + key.len()..].trim_start();
        let name = rest.strip_prefix(':')?.trim_start().strip_prefix('"')?;
        let (name, _) = name.split_once('"')?;
        (!name.is_empty() && !name.contains('\\')).then_some(name)
    };
    named("\"tool_name\"").or_else(|| named("\"toolName\""))
}

fn names_powershell(buf: &str) -> bool {
    first_tool_name(buf).is_some_and(|t| t.eq_ignore_ascii_case("powershell"))
}

/// Classify `buf` (a payload of at most `PARSE_MAX_BYTES`) into what the
/// guard must judge. `agent` and the host pick a shell command's dialect.
pub fn plan(buf: &str, agent: Option<&str>) -> Plan {
    match classify_for(buf, PARSE_MAX_BYTES, agent, cfg!(windows)) {
        Ok(ToolCall::Shell { command, .. }) if buf.len() > MAX_PAYLOAD_BYTES => {
            Plan::TooLarge { command }
        }
        Ok(ToolCall::Shell { command, dialects }) => Plan::Shell { command, dialects },
        Ok(ToolCall::File {
            tool,
            mut paths,
            write,
        }) => {
            if paths.is_empty() && !write {
                // A search or list tool with neither `path` nor `cwd`
                // reads the directory the hook runs in.
                if let Ok(d) = std::env::current_dir() {
                    paths.push(d.display().to_string());
                }
            }
            if paths.is_empty() {
                return Plan::NoPath;
            }
            Plan::Files(FileCall {
                paths,
                access: if write { Access::Write } else { Access::Read },
                // Only search tools filter by `glob`/`include`, and only
                // `read_many_files` names its files by pattern.
                filters: search_globs(buf, PARSE_MAX_BYTES),
                expand_paths: tool == "read_many_files",
            })
        }
        Ok(ToolCall::Other { .. }) => Plan::Other,
        Err(e) => Plan::Unusable(e),
    }
}

/// Judge every file `call` reads or writes. A glob too large to expand
/// fails open as unjudgeable unless a path is denied or ran out of budget.
pub fn judge_files(engine: &Engine, vars: &PathVars, call: &FileCall) -> Decision {
    // The service's lexical view expands no pattern, so one that may match a
    // protected path is denied as such (`Engine::lexical_glob_deny`).
    if fs_view() == FsView::Lexical {
        for word in pattern_words(&call.paths, &call.filters, call.expand_paths) {
            if let Some(d) = engine.lexical_glob_deny(call.access, &word) {
                return d;
            }
        }
    }
    let (targets, overflow) = expand_targets(vars, &call.paths, &call.filters, call.expand_paths);
    let d = judge_paths(engine, call.access, &targets);
    // A deny stays; so does a latency fail-open (it ranks above).
    if overflow && !d.is_deny() && rank(&d) < 3 {
        return Decision::Allow {
            trace: AllowTrace::Unjudgeable {
                reason: "glob too large to judge".into(),
            },
        };
    }
    d
}

/// What a file call reads or writes: its paths, with the patterns of
/// `read_many_files` (`expand_paths`) expanded, and every file a search
/// tool's `filters` select under each of its paths (ripgrep semantics: a
/// filter without `/` matches at any depth, one with `/` is relative to the
/// root). A pattern that matches nothing is judged as spelled (the shell
/// would pass it through). When a pattern is too large to expand, the
/// matches found before the limit are judged along with the pattern as
/// spelled, and the flag is set.
pub fn expand_targets(
    vars: &PathVars,
    paths: &[String],
    filters: &[String],
    expand_paths: bool,
) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut overflow = false;
    let mut add = |word: &str, out: &mut Vec<String>| {
        let (found, over) = expand_glob_partial(word, None, vars);
        if over {
            overflow = true;
        }
        if found.is_empty() || over {
            out.push(word.to_string());
        }
        out.extend(found.iter().map(|p| p.display().to_string()));
    };
    if !expand_paths {
        out.extend(paths.iter().cloned());
    }
    for word in pattern_words(paths, filters, expand_paths) {
        add(&word, &mut out);
    }
    (out, overflow)
}

/// The patterns `expand_targets` expands: the paths of `read_many_files`
/// (`expand_paths`), then each search filter under each path.
fn pattern_words(paths: &[String], filters: &[String], expand_paths: bool) -> Vec<String> {
    let mut out = if expand_paths {
        paths.to_vec()
    } else {
        Vec::new()
    };
    for p in paths {
        for f in filters {
            let root = p.trim_end_matches('/');
            out.push(if f.contains('/') {
                format!("{root}/{f}")
            } else {
                format!("{root}/**/{f}")
            });
        }
    }
    out
}

/// How much a file-call result matters when several paths are judged:
/// a latency fail-open, an unjudgeable path, a carve-out, a plain allow.
pub fn rank(d: &Decision) -> u8 {
    match d {
        Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        } => 3,
        Decision::Allow {
            trace: AllowTrace::Unjudgeable { .. },
        } => 2,
        Decision::Allow {
            trace: AllowTrace::AllowRule { .. },
        } => 1,
        _ => 0,
    }
}

/// Judge every path of one file tool call: any deny denies the call.
/// Otherwise the call is a fail-open if any path ran out of budget or could
/// not be resolved, else an allow (by a carve-out, if one applied).
pub fn judge_paths(engine: &Engine, access: Access, paths: &[String]) -> Decision {
    let mut result = Decision::Allow {
        trace: AllowTrace::NoMatch,
    };
    for p in paths {
        let d = engine.evaluate_path(access, p);
        if d.is_deny() {
            return d;
        }
        if rank(&d) > rank(&result) {
            result = d;
        }
    }
    result
}

/// `judge_with` on a host with the default system paths.
#[cfg(test)]
pub fn judge(payload: &str, packs: &[String], budget: Duration) -> EvalAnswer {
    judge_with(payload, packs, budget, None, &[], None)
}

/// Judge one hook payload with exactly `packs` compiled and `budget` for
/// the engine, and a locked host's system paths (`locked`) bound as extra
/// rule-variable values. A tool the guard does not judge is an `Allow` with
/// reason `tool not judged` (§6.1.1).
#[cfg(test)]
pub fn judge_with(
    payload: &str,
    packs: &[String],
    budget: Duration,
    locked: Option<&LockedPaths>,
    ask: &[String],
    agent: Option<&str>,
) -> EvalAnswer {
    judge_with_user(payload, packs, &[], budget, locked, ask, agent)
}

/// [`judge_with`], with the policy's user packs (`policy test`).
pub fn judge_with_user(
    payload: &str,
    packs: &[String],
    user: &[UserPackSrc],
    budget: Duration,
    locked: Option<&LockedPaths>,
    ask: &[String],
    agent: Option<&str>,
) -> EvalAnswer {
    judge_in(payload, packs, user, budget, (locked, None), ask, agent)
}

/// What the worker answers `req`. `env`: the environment a worker would be started
/// with, which the path rules then read instead of this process's (the locked hook's
/// in-process judgment, plan 21).
/// The request's own `vars`, when it has them, win over `env`.
pub fn answer(req: &EvalRequest, env: Option<&EnvList>) -> EvalAnswer {
    let vars: Option<Vec<(OsString, OsString)>> = req
        .vars
        .as_ref()
        .map(|v| v.iter().map(|(k, v)| (k.into(), v.into())).collect());
    let env = vars.as_deref().or(env);
    match req.view {
        View::Lexical => with_fs_view(FsView::Lexical, || judged(req, env)),
        View::Host => judged(req, env),
    }
}

/// [`answer`] in the view already set on this thread.
fn judged(req: &EvalRequest, env: Option<&EnvList>) -> EvalAnswer {
    match req.event.as_deref() {
        None => judge_in(
            &req.payload,
            &req.packs,
            &req.user_packs,
            Duration::from_millis(req.budget_ms),
            (req.locked.as_ref(), env),
            &req.ask,
            req.agent.as_deref(),
        ),
        Some("config-change") => judge_config_change(&req.payload),
        Some(other) => EvalAnswer {
            verdict: Verdict::Unjudged,
            input: String::new(),
            tool: None,
            pack: None,
            rule: None,
            reason: Some(format!("unknown hook event {other:?}")),
            rule_id: None,
            askable: false,
        },
    }
}

/// [`judge_with`], with the path rules read from `env` when it is given.
fn judge_in(
    payload: &str,
    packs: &[String],
    user: &[UserPackSrc],
    budget: Duration,
    (locked, env): (Option<&LockedPaths>, Option<&EnvList>),
    ask: &[String],
    agent: Option<&str>,
) -> EvalAnswer {
    let ctx = context_from_hook_json_bounded(payload, PARSE_MAX_BYTES);
    let answer = |verdict, input: String, reason: &str| EvalAnswer {
        verdict,
        input,
        tool: ctx.tool.clone(),
        pack: None,
        rule: None,
        reason: Some(reason.to_string()),
        rule_id: None,
        askable: false,
    };
    if let Err(reason) = check_cwd(ctx.cwd.as_deref()) {
        return answer(Verdict::Unjudged, String::new(), &reason);
    }
    let engine = || {
        crate::hook_timing::time("worker.engine", || {
            engine_for(
                (packs, user, Profile::Host),
                ctx.cwd.as_deref(),
                budget,
                (locked, env),
            )
        })
    };
    match plan(payload, agent) {
        Plan::TooLarge { command, .. } => {
            let reason = shell_too_large_reason(&command);
            answer(Verdict::Unjudged, command, &reason)
        }
        Plan::Unusable(e) => answer(
            Verdict::Unjudged,
            String::new(),
            &format!("hook payload not usable: {e}"),
        ),
        Plan::NoPath => answer(Verdict::Unjudged, String::new(), "no path to judge"),
        // A tool the guard does not judge is still denied while a user pack
        // is broken (every call is, like a broken config).
        Plan::Other => match load_user(user, Profile::Host) {
            Ok(_) => answer(Verdict::Allow, String::new(), "tool not judged"),
            Err(reason) => answer(Verdict::Unjudged, String::new(), &reason),
        },
        Plan::Shell { command, dialects } => {
            let (engine, _) = match engine() {
                Ok(e) => e,
                Err(reason) => return answer(Verdict::Unjudged, command, &reason),
            };
            let d = engine.evaluate_call(&command, dialects);
            let rule_id = match &d {
                Decision::Deny { pack, pattern, .. } => {
                    engine.rule_id(pack, pattern).map(str::to_string)
                }
                _ => None,
            };
            let askable = match (&d, &rule_id) {
                (Decision::Deny { pack, .. }, Some(id)) => {
                    askable(&engine, &command, dialects, pack, id, ask)
                }
                _ => false,
            };
            EvalAnswer {
                rule_id,
                askable,
                ..from_decision(command, ctx.tool.clone(), d)
            }
        }
        Plan::Files(call) => {
            let (engine, vars) = match engine() {
                Ok(e) => e,
                Err(reason) => return answer(Verdict::Unjudged, call.input(), &reason),
            };
            let d = judge_files(&engine, &vars, &call);
            from_decision(call.input(), ctx.tool.clone(), d)
        }
    }
}

/// Whether a deny of `command` by `pack/id` may be approved: `pack/id` is
/// in `ask`, and the engine without every `ask` rule allows the command
/// (no other deny anywhere in it). One more evaluation, on ask paths only.
pub(crate) fn askable(
    engine: &Engine,
    command: &str,
    dialects: Dialects,
    pack: &str,
    id: &str,
    ask: &[String],
) -> bool {
    let listed: Vec<(&str, &str)> = ask.iter().filter_map(|a| a.split_once('/')).collect();
    if !listed.contains(&(pack, id)) {
        return false;
    }
    matches!(
        engine
            .without_deny_rules(&listed)
            .evaluate_call(command, dialects),
        Decision::Allow {
            trace: AllowTrace::NoMatch | AllowTrace::AllowRule { .. }
        }
    )
}

/// The engine with exactly `packs` compiled (every default-on pack is
/// compiled as well), path rules bound to `cwd` (else this process's
/// directory), its project and the locked host's system paths. The rule
/// variables come from `env` when it is given, else from this process.
/// The user packs (compiled for `profile`) follow the built-ins; any one that
/// does not load is an `Err` with the reason (the call is then `unjudged`).
fn engine_for(
    spec: (&[String], &[UserPackSrc], Profile),
    cwd: Option<&str>,
    budget: Duration,
    paths: (Option<&LockedPaths>, Option<&EnvList>),
) -> Result<(Engine, PathVars), String> {
    engine_from(&Catalog::builtin(), spec, cwd, budget, paths)
}

/// [`engine_for`] from the packs of `catalog`. `Err` also when a pack of it
/// that should judge does not load whole: its rules would not be in force.
fn engine_from(
    catalog: &Catalog,
    (packs, user, profile): (&[String], &[UserPackSrc], Profile),
    cwd: Option<&str>,
    budget: Duration,
    (locked, env): (Option<&LockedPaths>, Option<&EnvList>),
) -> Result<(Engine, PathVars), String> {
    // Lexical (the service): nothing is looked up, neither this process's
    // directory nor a project root above the payload's cwd.
    let lexical = fs_view() == FsView::Lexical;
    let start = match cwd {
        Some(c) => Some(PathBuf::from(c)),
        None if lexical => None,
        None => Some(std::env::current_dir().unwrap_or_default()),
    };
    let project = match lexical {
        true => None,
        false => start
            .as_deref()
            .and_then(saiife_agents::config::find_project_root),
    };
    // A broken built-in would judge without its rules: not judged at all.
    let (mut packs, warnings) = catalog.load_active(packs);
    let dropped: Vec<String> = warnings
        .iter()
        .filter(|w| w.dropped)
        .map(|w| format!("pack {}: {}", w.source, w.message))
        .collect();
    if !dropped.is_empty() {
        return Err(crate::text::for_agent(&format!(
            "a built-in pack does not load whole: {}",
            dropped.join("; ")
        )));
    }
    packs.extend(load_user(user, profile)?);
    let vars = match env {
        Some(env) => path_vars_locked_env(start.as_deref(), project.as_deref(), locked, env),
        None => path_vars_locked(start.as_deref(), project.as_deref(), locked),
    };
    let engine = Engine::new(packs)
        .with_paths(vars.clone())
        .with_budget(budget);
    Ok((engine, vars))
}

/// The user packs, compiled for `profile` (cached on equal input). `Err`
/// with the reason when any does not load.
fn load_user(user: &[UserPackSrc], profile: Profile) -> Result<Vec<saiifeguard::Pack>, String> {
    if user.is_empty() {
        return Ok(Vec::new());
    }
    let srcs: Vec<UserSrc> = user
        .iter()
        .map(|u| UserSrc {
            source: &u.source,
            text: &u.text,
        })
        .collect();
    load_user_packs_cached(&srcs, PathStyle::host(), profile)
        .map_err(|e| crate::text::for_agent(&e.to_string()))
}

fn from_decision(input: String, tool: Option<String>, d: Decision) -> EvalAnswer {
    let (verdict, pack, rule, reason) = match d {
        Decision::Deny {
            pack,
            pattern,
            reason,
            ..
        } => (Verdict::Deny, Some(pack), Some(pattern), Some(reason)),
        Decision::Allow {
            trace:
                AllowTrace::AllowRule {
                    pack,
                    pattern,
                    reason,
                },
        } => (Verdict::Allow, Some(pack), Some(pattern), Some(reason)),
        Decision::Allow {
            trace: AllowTrace::NoMatch,
        } => (Verdict::Allow, None, None, None),
        Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        } => (
            Verdict::Unjudged,
            None,
            None,
            Some("guard exceeded its latency budget".to_string()),
        ),
        Decision::Allow {
            trace: AllowTrace::Unjudgeable { reason },
        } => (Verdict::Unjudged, None, None, Some(reason)),
    };
    EvalAnswer {
        verdict,
        input,
        tool,
        pack,
        rule,
        reason,
        rule_id: None,
        askable: false,
    }
}

/// The top-level settings keys a session may change (spec §6.1.1). A
/// settings file changed during a session may set only these; any other
/// top-level key (`hooks`, `permissions`, `env`, `apiKeyHelper`,
/// `statusLine`, `enabledPlugins`, the MCP server switches, the auth
/// helpers, and every key Claude Code adds later) denies the change. The
/// check is presence-based: a harmless edit to a file that already holds a
/// locked key is denied too (it applies from the next session).
pub const HARMLESS_SETTINGS_KEYS: [&str; 10] = [
    "$schema",
    "model",
    "theme",
    "verbose",
    "cleanupPeriodDays",
    "includeCoAuthoredBy",
    "outputStyle",
    "spinnerTipsEnabled",
    "alwaysThinkingEnabled",
    "language",
];

/// Largest settings file `judge_config_change` reads.
const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;

/// Judge a Claude Code `ConfigChange` payload (spec §6.1.1): the changed
/// settings file may set only `HARMLESS_SETTINGS_KEYS`. A change to the
/// managed settings (root's) is allowed, and so is a skills change (not a
/// settings file). Anything that cannot be verified is denied: a relative
/// path, a symlink, a FIFO, a removed file, a file that is not a JSON
/// object. The file is read after Claude Code saw the change, so this is a
/// heuristic that turns an attempt into a record; managed precedence is
/// the real control.
pub fn judge_config_change(payload: &str) -> EvalAnswer {
    let v: Option<serde_json::Value> = serde_json::from_str(payload).ok();
    let field = |k: &str| {
        v.as_ref()
            .and_then(|v| v.get(k))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let source = field("source");
    let file_path = field("file_path");
    let answer = |verdict, reason: String| {
        let deny = verdict == Verdict::Deny;
        EvalAnswer {
            verdict,
            input: format!("{source} {file_path}"),
            tool: Some("ConfigChange".to_string()),
            pack: deny.then(|| "core.self".to_string()),
            rule: deny.then(|| "config-change".to_string()),
            reason: Some(reason),
            rule_id: None,
            askable: false,
        }
    };
    if !v.as_ref().is_some_and(serde_json::Value::is_object) {
        return answer(
            Verdict::Unjudged,
            "hook payload not usable: not a JSON object".to_string(),
        );
    }
    let unchecked = |why: &str| {
        answer(
            Verdict::Deny,
            format!("settings change could not be checked: {why}"),
        )
    };
    match source.as_str() {
        "policy_settings" => return answer(Verdict::Allow, "managed settings changed".into()),
        "skills" => return answer(Verdict::Allow, "skills changed".into()),
        _ => {}
    }
    if file_path.is_empty() {
        return unchecked("no file_path");
    }
    let path = std::path::Path::new(&file_path);
    if !path.is_absolute() {
        return unchecked("file_path is not absolute");
    }
    // Never through a symlink: its target could change between the read
    // and Claude Code's.
    let bytes = match crate::system_view::read_regular(path, false, MAX_SETTINGS_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return answer(Verdict::Deny, "settings file cannot be verified".into()),
        Err(e) => return unchecked(&e),
    };
    let settings: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(s) => s,
        Err(e) => return unchecked(&format!("not valid JSON ({e})")),
    };
    let Some(map) = settings.as_object() else {
        return unchecked("not a JSON object");
    };
    match map
        .keys()
        .find(|k| !HARMLESS_SETTINGS_KEYS.contains(&k.as_str()))
    {
        Some(key) => answer(
            Verdict::Deny,
            format!(
                "settings change touches {key} (only {} may change during a session)",
                HARMLESS_SETTINGS_KEYS.join(", ")
            ),
        ),
        None => answer(Verdict::Allow, "settings change allowed".into()),
    }
}

/// The MCP server saiife itself serves (`saiife mcp`). Its calls are
/// judged by the daemon, not by the hook.
const BROKERED_SERVER: &str = "saiife";

/// Whether an MCP tool may be used in locked mode (spec §6.1.4).
// Used by the locked hook (Linux and macOS).
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCheck {
    /// Not an MCP tool.
    NotMcp,
    /// Its server is in `[guard.mcp] allow_servers`.
    Allowed,
    /// The reserved server `saiife` on Claude Code, whose managed drop-in
    /// pins its command: its tools run in the daemon, which judges every
    /// call, so the hook has nothing to add. Other agents pin nothing, so
    /// there `saiife` is `Allowed` (listed) or `Denied` like any server.
    Brokered,
    /// Its server (or, when the name cannot be split safely, the whole
    /// tool name) is not listed.
    Denied(String),
    /// A Gemini MCP call without a server identity in the payload:
    /// `mcp_<server>_<tool>` cannot be split safely (an unlisted `linear_x`
    /// would pass as `linear`), so the server is unknown.
    Unknown,
}

/// [`mcp_check`], with `Brokered` only while `pin_ok()` says Claude Code's
/// managed MCP drop-in still pins the `saiife` command
/// ([`claude_pin_ok`]); otherwise `saiife` is judged like any server:
/// denied unless listed. `pin_ok` runs only for a call that would be
/// `Brokered`.
// Used by the locked hook (Linux and macOS).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn mcp_check_pinned(
    agent: &str,
    tool: &str,
    identity: &McpIdentity,
    allow: &[String],
    pin_ok: &dyn Fn() -> bool,
) -> McpCheck {
    match mcp_check_as(agent, tool, identity, allow, agent == "claude") {
        McpCheck::Brokered if !pin_ok() => mcp_check_as(agent, tool, identity, allow, false),
        other => other,
    }
}

/// Whether the drop-in at `path` (Claude Code's
/// `managed-settings.d/60-saiife-mcp.json`) pins the `saiife` command: a
/// regular file (opened without following a symlink) owned by `owner`
/// (root in production), not group- or world-writable, at most 1 MiB,
/// that parses and is exactly what `managed_mcp_settings` writes
/// (`saiife_agents::claude::managed_mcp_pinned`). Any doubt is `false`.
// Used by the locked hook (Linux and macOS).
#[cfg(unix)]
pub fn claude_pin_ok(path: &std::path::Path, owner: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    const MAX: u64 = 1 << 20;
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let Ok(m) = f.metadata() else {
        return false;
    };
    if !m.file_type().is_file() || m.uid() != owner || m.mode() & 0o022 != 0 || m.len() > MAX {
        return false;
    }
    let mut text = String::new();
    if f.take(MAX + 1).read_to_string(&mut text).is_err() || text.len() as u64 > MAX {
        return false;
    }
    saiife_agents::claude::managed_mcp_pinned(&text)
}

/// [`claude_pin_ok`] on Windows: the file's descriptors stand in for the owner and the
/// mode. Any doubt is `false`.
#[cfg(windows)]
pub fn claude_pin_ok(path: &std::path::Path, _owner: u32) -> bool {
    use saiife_system::wintrust::Trust;
    if crate::win_locked::system_file_trust(path) != Trust::Trusted {
        return false;
    }
    let Ok(Some(bytes)) = crate::system_view::read_regular(path, false, 1 << 20) else {
        return false;
    };
    String::from_utf8(bytes).is_ok_and(|t| saiife_agents::claude::managed_mcp_pinned(&t))
}

/// The MCP server identity a payload states (Gemini CLI's `mcp_context`).
// Used by the locked hook (Linux and macOS).
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpIdentity {
    /// No `mcp_context` key.
    Absent,
    /// An `mcp_context` key (any value, `null` included) without a string
    /// `server_name`: an MCP call whose server is unknown.
    NoServer,
    /// `mcp_context.server_name`.
    Server(String),
}

/// Judge `tool` of `agent` against `allow`.
///
/// Claude Code and Codex name MCP tools `mcp__<server>__<tool>`. The name
/// is matched against the listed servers: the longest listed `s` with
/// `mcp__<s>__` as a prefix. When the rest of the name holds another `__`,
/// or starts with `_`, a longer, unlisted server could be meant
/// (`mcp__linear__evil__x` from a server `linear__evil`, `mcp__linear___x`
/// from `linear_`): denied as ambiguous.
///
/// Gemini CLI names them `mcp_<server>_<tool>`, which cannot be split, so a
/// Gemini MCP call (a name starting `mcp_` or holding `__`, or any payload
/// with `mcp_context`) is allowed only when the payload's `identity` names
/// a listed server. Other agents: the double form, else the Gemini rule.
///
/// The server `saiife` is `Brokered` for `claude` only (its command is
/// pinned there); for every other agent it needs `allow` like any server.
///
/// This assumes the drop-in pin holds (tests); the hook uses
/// [`mcp_check_pinned`], which checks it.
#[cfg(test)]
pub fn mcp_check(agent: &str, tool: &str, identity: &McpIdentity, allow: &[String]) -> McpCheck {
    // `saiife` is brokered only where the agent cannot run another server
    // under that name: Claude Code, whose managed drop-in pins its command.
    // Elsewhere a project or user config could register its own `saiife`
    // server, so it is judged like any other: denied unless listed.
    mcp_check_as(agent, tool, identity, allow, agent == "claude")
}

/// [`mcp_check`] with whether `saiife` may be `Brokered` given.
#[cfg_attr(not(unix), allow(dead_code))]
fn mcp_check_as(
    agent: &str,
    tool: &str,
    identity: &McpIdentity,
    allow: &[String],
    brokered_ok: bool,
) -> McpCheck {
    let listed = |s: &str| allow.iter().any(|a| a == s);
    let double = |tool: &str| {
        let rest = tool.strip_prefix("mcp__")?;
        // The reserved server competes with the listed ones, so a longer
        // listed `saiife__x` still wins over `saiife`.
        let best = allow
            .iter()
            .map(String::as_str)
            .chain(brokered_ok.then_some(BROKERED_SERVER))
            .filter(|s| !s.is_empty())
            .filter(|s| rest.strip_prefix(s).is_some_and(|r| r.starts_with("__")))
            .max_by_key(|s| s.len());
        Some(match best {
            Some(s) => {
                let name = &rest[s.len() + 2..];
                // `mcp__linear___x` may come from an unlisted `linear_`
                // (Claude Code turns `linear.` into `linear_`).
                if name.is_empty() || name.contains("__") || name.starts_with('_') {
                    McpCheck::Denied(tool.to_string())
                } else if brokered_ok && s == BROKERED_SERVER {
                    McpCheck::Brokered
                } else {
                    McpCheck::Allowed
                }
            }
            None => match rest.split_once("__") {
                Some((s, _)) if !s.is_empty() => McpCheck::Denied(s.to_string()),
                _ => McpCheck::Denied(tool.to_string()),
            },
        })
    };
    let single = |tool: &str| {
        let mcp =
            tool.starts_with("mcp_") || tool.contains("__") || *identity != McpIdentity::Absent;
        mcp.then(|| match identity {
            McpIdentity::Server(s) if brokered_ok && s == BROKERED_SERVER => McpCheck::Brokered,
            McpIdentity::Server(s) if listed(s) => McpCheck::Allowed,
            McpIdentity::Server(s) => McpCheck::Denied(s.clone()),
            McpIdentity::Absent | McpIdentity::NoServer => McpCheck::Unknown,
        })
    };
    let found = match agent {
        "claude" | "codex" => double(tool),
        "gemini" => single(tool),
        _ => double(tool).or_else(|| single(tool)),
    };
    found.unwrap_or(McpCheck::NotMcp)
}

/// The MCP server identity `payload` states. A payload that does not parse
/// (a duplicate key, an escaped key spelling, not JSON at all) is an MCP
/// call whose server is unknown: denied for Gemini CLI and other agents,
/// never guessed from its raw text.
// Used by the locked hook (Linux and macOS).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn mcp_identity(payload: &str) -> McpIdentity {
    /// `Some` whenever the key is present, `null` included.
    fn present<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<serde_json::Value>, D::Error> {
        serde_json::Value::deserialize(d).map(Some)
    }
    #[derive(Deserialize)]
    struct P {
        #[serde(default, deserialize_with = "present")]
        mcp_context: Option<serde_json::Value>,
    }
    let Ok(p) = serde_json::from_str::<P>(payload) else {
        return McpIdentity::NoServer;
    };
    match p.mcp_context {
        None => McpIdentity::Absent,
        Some(ctx) => match ctx.get("server_name").and_then(serde_json::Value::as_str) {
            Some(s) => McpIdentity::Server(s.to_string()),
            None => McpIdentity::NoServer,
        },
    }
}

/// `saiife __eval`: read one `EvalRequest` from stdin, write one
/// `EvalAnswer` to stdout, exit 0. Any other exit is a worker failure,
/// which the parent turns into `error_denied`.
pub fn worker_main() -> ExitCode {
    // SAIIFE_HOOK_TIMING (debug builds only): from the hook's spawn to here.
    if crate::hook_timing::on() {
        if let Some(us) = std::env::var(crate::hook_timing::SPAWNED_VAR)
            .ok()
            .and_then(|v| v.parse().ok())
        {
            crate::hook_timing::add_since_us("worker.started", us);
        }
    }
    let code = crate::hook_timing::time("worker.run", worker_run);
    crate::hook_timing::flush();
    code
}

fn worker_run() -> ExitCode {
    #[cfg(debug_assertions)]
    if fault() == "noread" {
        std::thread::sleep(Duration::from_secs(10));
    }
    let mut buf = Vec::new();
    // The hook starts the worker before it has the payload: this waits for it.
    let read = crate::hook_timing::time("worker.request", || {
        std::io::stdin()
            .lock()
            .take(MAX_EVAL_BYTES as u64 + 1)
            .read_to_end(&mut buf)
    });
    if read.is_err() || buf.len() > MAX_EVAL_BYTES {
        return ExitCode::from(1);
    }
    let Ok(req) = serde_json::from_slice::<EvalRequest>(&buf) else {
        return ExitCode::from(1);
    };
    drop(buf);
    #[cfg(debug_assertions)]
    fault_seam();
    let judging = std::time::Instant::now();
    let answer = answer(&req, None);
    crate::hook_timing::add("worker.judge", judging.elapsed());
    let mut out = std::io::stdout().lock();
    if serde_json::to_writer(&mut out, &answer)
        .map_err(std::io::Error::from)
        .and_then(|()| out.flush())
        .is_err()
    {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// `saiife __eval --serve`: the service's warm worker (plan 21). It reads
/// length-prefixed `EvalRequest` frames from stdin (a u32 big-endian length,
/// at most `MAX_EVAL_BYTES`, then the JSON) and writes one `EvalAnswer` frame
/// to stdout for each, until EOF (exit 0). A frame it cannot read or parse
/// ends it with exit 1. Every request is judged lexically, whatever it asks:
/// the service never reads the agent user's files.
pub fn serve_main() -> ExitCode {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    serve(&mut input, &mut output)
}

/// [`serve_main`] on any pair of streams.
pub fn serve(input: &mut impl Read, output: &mut impl Write) -> ExitCode {
    loop {
        let mut req = match read_frame(input) {
            Ok(Some(buf)) => match serde_json::from_slice::<EvalRequest>(&buf) {
                Ok(req) => req,
                Err(_) => return ExitCode::from(1),
            },
            Ok(None) => return ExitCode::SUCCESS,
            Err(_) => return ExitCode::from(1),
        };
        #[cfg(debug_assertions)]
        fault_seam();
        req.view = View::Lexical;
        let answer = answer(&req, None);
        drop(req);
        let Ok(body) = serde_json::to_vec(&answer) else {
            return ExitCode::from(1);
        };
        if write_frame(output, &body).is_err() {
            return ExitCode::from(1);
        }
    }
}

/// One frame of `__eval --serve`: `None` at EOF before its first byte. A
/// length over `MAX_EVAL_BYTES`, or a stream that ends inside the frame, is an
/// error.
pub fn read_frame(r: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < len.len() {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_EVAL_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Writes `body` as one frame and flushes.
pub fn write_frame(w: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    if body.len() > MAX_EVAL_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let len = u32::try_from(body.len()).map_err(std::io::Error::other)?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// The `SAIIFE_EVAL_FAULT` test seam's value (debug builds only).
#[cfg(debug_assertions)]
pub fn fault() -> String {
    std::env::var("SAIIFE_EVAL_FAULT").unwrap_or_default()
}

/// Test seam, debug builds only:
/// `SAIIFE_EVAL_FAULT=abort|segv|hang|overflow|flood` makes the worker fail
/// the way a broken engine could (`noread`: it never reads its request;
/// `parent_hang` and `watchdog_spawn` are the parent's).
#[cfg(debug_assertions)]
fn fault_seam() {
    let fault = fault();
    // A deliberate crash must not leave a core dump: the owner's crash
    // reporter would file every test run. Not dumpable still dies by the
    // same signal. Failure is harmless.
    #[cfg(target_os = "linux")]
    if matches!(fault.as_str(), "abort" | "segv" | "overflow") {
        let _ =
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    }
    match fault.as_str() {
        "abort" => std::process::abort(),
        #[cfg(unix)]
        "segv" => segv(),
        "hang" => std::thread::sleep(Duration::from_secs(10)),
        "overflow" => {
            overflow(1);
        }
        "flood" => {
            let chunk = [b'x'; 64 * 1024];
            let mut out = std::io::stdout().lock();
            // Keeps writing, errors (EPIPE) included, until killed.
            loop {
                let _ = out.write_all(&chunk);
            }
        }
        _ => {}
    }
}

/// Test seam, debug builds only: this process dies of SIGSEGV (the
/// worker's seam, and the hook's own judgment of a Claude Code call).
/// The caller makes the process not dumpable first on Linux.
#[cfg(all(debug_assertions, unix))]
pub fn segv() -> ! {
    // std's SIGSEGV handler (stack-overflow detection) takes the
    // first signal, finds no guard-page hit and restores the
    // default action; the next one kills the process. The signal goes
    // to the process, so in a process with other threads (the hook) it
    // may land after kill returns: two sent back to back can merge into
    // one. Each gets time to arrive before the next is sent.
    for _ in 0..20 {
        let _ =
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::SEGV);
        std::thread::sleep(Duration::from_millis(50));
    }
    // Never judge after the seam fired.
    std::process::abort();
}

#[cfg(debug_assertions)]
#[allow(unconditional_recursion)]
fn overflow(n: u64) -> u64 {
    let frame = std::hint::black_box([n; 64]);
    overflow(frame[0] + 1) + frame[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::path_vars;

    /// A built-in pack that does not load whole leaves the call unjudged
    /// (the worker answers `Unjudged`, which locked mode denies), as the
    /// personal hook does: its rules would not be in force.
    #[test]
    fn a_broken_builtin_pack_leaves_the_call_unjudged() {
        let broken = "[pack]\nid = \"core.broken\"\ntriggers = [\"thing\"]\n\
                      [[deny]]\npattern = '('\nreason = \"bad\"\n\
                      [[deny]]\npattern = '^thing'\nreason = \"thing\"\n";
        let good = "[pack]\nid = \"core.fine\"\ntriggers = [\"thing\"]\n\
                    [[deny]]\npattern = '^thing'\nreason = \"thing\"\n";
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().to_str().unwrap();
        let run = |cat: &Catalog| {
            engine_from(
                cat,
                (&[], &[], Profile::Host),
                Some(cwd),
                Duration::from_secs(5),
                (None, None),
            )
        };
        let cat = Catalog::from_sources(&[("<t>core.broken", broken)]);
        let why = run(&cat).err().expect("not judged");
        assert!(why.contains("core.broken"), "{why}");
        let cat = Catalog::from_sources(&[("<t>core.fine", good)]);
        let (engine, _) = run(&cat).unwrap();
        assert!(engine.evaluate("thing").is_deny());
    }
    use saiifeguard::builtins::builtin_packs;
    use saiifeguard::profile::select_active;

    const DEFAULTS: &[&str] = &[
        "core.filesystem",
        "core.git",
        "core.secrets",
        "core.self",
        "core.process",
    ];

    fn defaults() -> Vec<String> {
        DEFAULTS.iter().map(|s| s.to_string()).collect()
    }

    const BUDGET: Duration = Duration::from_secs(5);

    /// `cwd` as a whole path of this host: on Windows a `/…` path is put on
    /// drive `C:` (a cwd rooted on no drive is not judged).
    fn host_cwd(cwd: &str) -> String {
        if cfg!(windows) && cwd.starts_with('/') {
            format!("C:{cwd}")
        } else {
            cwd.to_string()
        }
    }

    fn payload(cwd: &str, tool: &str, input: serde_json::Value) -> String {
        serde_json::json!({
            "session_id": "s",
            "cwd": host_cwd(cwd),
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        })
        .to_string()
    }

    /// The developer path's engine for `cwd`: default-on packs, path rules
    /// bound the same way.
    fn dev_engine(cwd: &std::path::Path) -> Engine {
        let (packs, _) = builtin_packs();
        Engine::new(select_active(packs, &[]))
            .with_paths(path_vars(Some(cwd), None))
            .with_budget(BUDGET)
    }

    fn pack_rule(d: &Decision) -> (Option<String>, Option<String>) {
        match d {
            Decision::Deny { pack, pattern, .. } => (Some(pack.clone()), Some(pattern.clone())),
            Decision::Allow {
                trace: AllowTrace::AllowRule { pack, pattern, .. },
            } => (Some(pack.clone()), Some(pattern.clone())),
            Decision::Allow { .. } => (None, None),
        }
    }

    /// The service's lexical view expands no search filter: one that may
    /// select a secret is denied, as the hook denies it where one exists.
    #[test]
    fn lexical_search_filters_that_may_select_a_secret_deny() {
        let p = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(p.path()).unwrap();
        let call = |filter: &str| FileCall {
            paths: vec![root.display().to_string()],
            access: Access::Read,
            filters: vec![filter.to_string()],
            expand_paths: false,
        };
        with_fs_view(FsView::Lexical, || {
            let engine = dev_engine(&root);
            let vars = path_vars(Some(&root), None);
            for f in [".env*", ".e?v", "**/.ssh/id_*"] {
                let d = judge_files(&engine, &vars, &call(f));
                assert!(d.is_deny(), "{f}: {d:?}");
            }
            for f in ["*.rs", "src/**/*.md", "*.env.example"] {
                let d = judge_files(&engine, &vars, &call(f));
                assert!(!d.is_deny(), "{f}: {d:?}");
            }
        });
        // The host lists: nothing there, nothing denied.
        let engine = dev_engine(&root);
        let vars = path_vars(Some(&root), None);
        assert!(!judge_files(&engine, &vars, &call(".env*")).is_deny());
    }

    #[test]
    fn judge_matches_developer_engine() {
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let engine = dev_engine(p.path());
        for (cmd, verdict) in [("rm -rf /", Verdict::Deny), ("ls", Verdict::Allow)] {
            let a = judge(
                &payload(cwd, "Bash", serde_json::json!({ "command": cmd })),
                &defaults(),
                BUDGET,
            );
            assert_eq!(a.verdict, verdict, "{cmd}: {a:?}");
            assert_eq!((a.pack, a.rule), pack_rule(&engine.evaluate(cmd)), "{cmd}");
            assert_eq!(a.input, cmd);
            assert_eq!(a.tool.as_deref(), Some("Bash"));
        }
        let home = saiife_win::profile::home_dir().unwrap();
        let key = home.join(".ssh/id_rsa").display().to_string();
        let a = judge(
            &payload(cwd, "Read", serde_json::json!({ "file_path": key })),
            &defaults(),
            BUDGET,
        );
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
        let want = pack_rule(&engine.evaluate_path(Access::Read, &key));
        assert!(want.0.is_some());
        assert_eq!((a.pack, a.rule), want);
        assert_eq!(a.input, key);
    }

    /// A `PowerShell` tool call goes through the PowerShell reader in the
    /// worker, and what that reader cannot read is no allow.
    #[test]
    fn a_powershell_call_is_read_as_powershell_in_the_worker() {
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let ask = |tool: &str, cmd: &str| {
            judge(
                &payload(cwd, tool, serde_json::json!({ "command": cmd })),
                &defaults(),
                BUDGET,
            )
        };
        // `g`it` is `git` to PowerShell, an unterminated substitution to POSIX.
        let cmd = "g`it reset --hard";
        let a = ask("PowerShell", cmd);
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
        assert_eq!(a.pack.as_deref(), Some("core.git"), "{a:?}");
        // Bash denies the unterminated substitution too: on Windows what the
        // reader cannot read is no allow (W5), and on every OS a line that
        // runs git with a construct the guard does not follow fails closed
        // (saiifeguard.globalopts).
        assert_eq!(ask("Bash", cmd).verdict, Verdict::Deny);
        for cmd in ["iex $x", "[IO.File]::Delete('x')", "pwsh -e !!notbase64"] {
            let a = ask("PowerShell", cmd);
            assert_eq!(a.verdict, Verdict::Deny, "{cmd}: {a:?}");
        }
        assert_eq!(ask("PowerShell", "git status").verdict, Verdict::Allow);
    }

    #[test]
    fn plan_carries_the_dialect() {
        let shell = |tool: &str, agent| {
            let input = format!(r#"{{"tool_name":"{tool}","tool_input":{{"command":"ls"}}}}"#);
            match plan(&input, agent) {
                Plan::Shell { dialects, .. } => dialects,
                other => panic!("{other:?}"),
            }
        };
        let ps = Dialects::One(saiifeguard::wintable::Dialect::PowerShell);
        assert_eq!(shell("PowerShell", Some("claude")), ps);
        assert_eq!(shell("PowerShell", None), ps);
        assert!(!shell("Bash", Some("claude")).has_reader());
        // Over the size limit no reader runs, and it is denied.
        let big = format!(
            r#"{{"tool_name":"PowerShell","tool_input":{{"command":"{}"}}}}"#,
            "x".repeat(MAX_PAYLOAD_BYTES)
        );
        let large = plan(&big, None);
        assert!(matches!(large, Plan::TooLarge { .. }));
        assert!(must_fail_closed(&large, &big));
    }

    /// Fail policy. Only a broken payload whose tool is `PowerShell` always
    /// denies; a budget and a size follow `Fail`, in every dialect.
    #[test]
    fn what_must_fail_closed() {
        use saiifeguard::wintable::Dialect::{Posix, PowerShell};
        for dialects in [
            Dialects::One(PowerShell),
            Dialects::Strictest(PowerShell, Posix),
            Dialects::One(Posix),
        ] {
            let command = "x".to_string();
            let shell = Plan::Shell { command, dialects };
            assert!(!must_fail_closed(&shell, ""), "{dialects:?}");
        }
        let large = Plan::TooLarge {
            command: "x".to_string(),
        };
        assert!(must_fail_closed(&large, ""));
        for broken in [
            r#"{"tool_name":"PowerShell""#,
            r#"{"tool_name": "powershell", "tool_input":"#,
            r#"{"tool_name":"PowerShell","tool_input":{}}"#,
            r#"{ "tool_input":{}, "tool_name" : "PowerShell" }"#,
        ] {
            let p = plan(broken, None);
            assert!(matches!(p, Plan::Unusable(_)), "{broken}: {p:?}");
            assert!(must_fail_closed(&p, broken), "{broken}");
        }
        // The word anywhere else in the text is not the tool.
        for broken in [
            r#"{"tool_name":"Bash""#,
            r#"{"tool_name":"Bash","tool_input":{"command":"powershell"#,
            r#"{"tool_name":"Bash","tool_input":{"command":"\"tool_name\":\"PowerShell\""#,
            r#"{"tool_name":"PowerShellish""#,
            "powershell",
        ] {
            let p = plan(broken, None);
            assert!(matches!(p, Plan::Unusable(_)), "{broken}: {p:?}");
            assert!(!must_fail_closed(&p, broken), "{broken}");
        }
        let too_large = Plan::Unusable(saiifeguard::payload::PayloadError::TooLarge { limit: 1 });
        let text = r#"{"tool_name":"PowerShell""#;
        assert!(!must_fail_closed(&too_large, text));
        // `toolName` is read too.
        let camel = r#"{"toolName":"PowerShell","toolInput":"#;
        let p = plan(camel, None);
        assert!(must_fail_closed(&p, camel), "{camel}");
    }

    /// The cap read: a cut inside a character is still over the cap, and the
    /// rest is drained; within the cap, text that is not UTF-8 is unreadable.
    #[test]
    fn a_capped_read_cut_inside_a_character_is_too_large() {
        let mut r = std::io::Cursor::new("aé…".as_bytes().to_vec());
        assert_eq!(read_capped(&mut r, 2), Stdin::TooLarge("a".into()));
        assert_eq!(r.position(), "aé…".len() as u64, "drained");
        let mut r = std::io::Cursor::new("aé".as_bytes().to_vec());
        assert_eq!(read_capped(&mut r, 3), Stdin::Whole("aé".into()));
        let mut r = std::io::Cursor::new(vec![b'a', 0xC3]);
        assert_eq!(read_capped(&mut r, 3), Stdin::Unreadable);
    }

    /// Past the parse cap every payload is denied, whatever tool it names
    /// (owner's ruling, 2026-11-10).
    #[test]
    fn over_the_cap_denies_every_tool() {
        for head in [
            r#"{"tool_name":"Bash","tool_input":{"command":"ls"#,
            r#"{"toolName":"run_shell_command","toolInput":{"#,
            r#"{"tool_name":"PowerShell""#,
            r#"{"tool_input":{"command":"ls; \"tool_name\":\"Write\""#,
            r#"{"tool_name":"Bash","tool_input":{"#,
            r#"{"tool_name":"","toolName":"Bash""#,
            r#"{"tool_name":"Wri"#,
            r#"{"tool_name":"Write","tool_input":{"content":"#,
            r#"{"toolName":"Edit","toolInput":{"content":"#,
        ] {
            let reason = over_the_cap(head);
            assert!(reason.contains("not judged"), "{reason}");
            assert!(reason.contains("67108864"), "{reason}");
        }
        assert_eq!(
            over_the_cap(r#"{"tool_name":"Write","tool_input":{"content":"#),
            "hook payload larger than 67108864 bytes; not judged"
        );
    }

    /// The reason for a shell call over the shell limit says which part is large.
    #[test]
    fn a_shell_call_over_the_limit_is_told_what_is_large() {
        assert!(shell_too_large_reason("ls").contains("other fields"));
        let long = "x".repeat(MAX_PAYLOAD_BYTES + 1);
        assert_eq!(
            shell_too_large_reason(&long),
            too_large_reason(MAX_PAYLOAD_BYTES)
        );
    }

    /// Fail policy in the worker, which is what a locked hook asks: what cannot
    /// be read is a deny, what ran out of budget or size is `Unjudged`, which
    /// the managed hook records as `error_denied`.
    #[test]
    fn the_worker_tells_unreadable_from_out_of_budget() {
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let call = |cmd: &str, budget: Duration| {
            judge(
                &payload(cwd, "PowerShell", serde_json::json!({ "command": cmd })),
                &defaults(),
                budget,
            )
            .verdict
        };
        assert_eq!(call("iex $x", BUDGET), Verdict::Deny);
        assert_eq!(call("a; b", Duration::ZERO), Verdict::Unjudged);
        let big = "x".repeat(MAX_PAYLOAD_BYTES);
        assert_eq!(call(&big, BUDGET), Verdict::Unjudged);
    }

    #[test]
    fn askable_only_when_ask_rules_alone_deny() {
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let ask = ["core.git/force-push".to_string()];
        let run = |cmd: &str, ask: &[String]| {
            judge_with(
                &payload(cwd, "Bash", serde_json::json!({ "command": cmd })),
                &defaults(),
                BUDGET,
                None,
                ask,
                None,
            )
        };
        let a = run("git push --force origin main", &ask);
        assert_eq!(a.rule_id.as_deref(), Some("force-push"));
        assert!(a.askable, "{a:?}");
        // Not listed: not askable.
        assert!(!run("git push --force origin main", &[]).askable);
        // Another deny in the same line: not askable, whichever is first.
        for cmd in [
            "git push --force origin main; rm -rf /",
            "git push --force origin main && git reset --hard",
        ] {
            let a = run(cmd, &ask);
            assert_eq!(a.verdict, Verdict::Deny, "{cmd}");
            assert!(!a.askable, "{cmd}: {a:?}");
        }
        // Both under ask: askable.
        let both = [ask[0].clone(), "core.git/reset-hard".to_string()];
        assert!(run("git push --force origin main && git reset --hard", &both).askable);
    }

    #[test]
    fn opt_in_pack_applies_only_when_listed() {
        let p = tempfile::tempdir().unwrap();
        let cwd = p.path().to_str().unwrap();
        let drop = payload(
            cwd,
            "Bash",
            serde_json::json!({ "command": "psql -c 'DROP DATABASE prod'" }),
        );
        assert_eq!(judge(&drop, &defaults(), BUDGET).verdict, Verdict::Allow);
        let mut packs = defaults();
        packs.push("db.postgres".into());
        let a = judge(&drop, &packs, BUDGET);
        assert_eq!(a.verdict, Verdict::Deny);
        assert_eq!(a.pack.as_deref(), Some("db.postgres"));
    }

    #[test]
    fn oversized_shell_is_unjudged() {
        let cmd = format!("echo {}", "a".repeat(300 * 1024));
        let a = judge(
            &payload("/", "Bash", serde_json::json!({ "command": cmd })),
            &defaults(),
            BUDGET,
        );
        assert_eq!(a.verdict, Verdict::Unjudged);
        assert_eq!(a.input, cmd);
        let reason = a.reason.unwrap();
        assert!(reason.contains("not judged"), "{reason}");
        assert!(reason.contains("split"), "{reason}");
    }

    #[test]
    fn untouched_tool_is_allow_not_judged() {
        let a = judge(
            &payload(
                "/",
                "WebFetch",
                serde_json::json!({ "url": "https://example.com" }),
            ),
            &defaults(),
            BUDGET,
        );
        assert_eq!(a.verdict, Verdict::Allow);
        assert_eq!(a.reason.as_deref(), Some("tool not judged"));
        assert_eq!(a.tool.as_deref(), Some("WebFetch"));
        assert_eq!((a.pack, a.rule), (None, None));
    }

    #[test]
    fn unusable_payload_and_pathless_write_are_unjudged() {
        let a = judge("not json", &defaults(), BUDGET);
        assert_eq!(a.verdict, Verdict::Unjudged);
        assert!(a.reason.unwrap().starts_with("hook payload not usable"));
        let a = judge(
            &payload("/", "apply_patch", serde_json::json!({ "command": "x" })),
            &defaults(),
            BUDGET,
        );
        assert_eq!(a.verdict, Verdict::Unjudged);
        assert_eq!(a.reason.as_deref(), Some("no path to judge"));
    }

    #[test]
    fn over_budget_is_unjudged() {
        let a = judge(
            &payload("/", "Bash", serde_json::json!({ "command": "ls -la" })),
            &defaults(),
            Duration::ZERO,
        );
        assert_eq!(a.verdict, Verdict::Unjudged, "{a:?}");
        assert_eq!(
            a.reason.as_deref(),
            Some("guard exceeded its latency budget")
        );
    }

    /// What is left when the budget runs out is still judged: a rule that
    /// denies is an ordinary deny, with its pack and pattern.
    #[test]
    fn over_budget_still_denies_by_rule() {
        let a = judge(
            &payload(
                "/",
                "Bash",
                serde_json::json!({ "command": "ls; rm -rf /" }),
            ),
            &defaults(),
            Duration::ZERO,
        );
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
        assert_eq!(a.pack.as_deref(), Some("core.filesystem"), "{a:?}");
        assert!(a.rule.is_some(), "{a:?}");
    }

    #[test]
    fn unusable_cwd_is_unjudged() {
        let long = format!("/{}", "a".repeat(MAX_CWD_BYTES));
        for cwd in [long.as_str(), "/tmp/a\0b"] {
            let a = judge(
                &payload(cwd, "Bash", serde_json::json!({ "command": "ls" })),
                &defaults(),
                BUDGET,
            );
            assert_eq!(a.verdict, Verdict::Unjudged, "{a:?}");
            assert!(a.reason.unwrap().contains("cwd"));
        }
        let longest = host_cwd(&"/".repeat(MAX_CWD_BYTES - if cfg!(windows) { 2 } else { 0 }));
        assert!(check_cwd(Some(&longest)).is_ok());
        assert!(check_cwd(None).is_ok());
    }

    /// A cwd that is not a whole path of this host would have the project
    /// config looked up against this process's own directory (relative,
    /// drive-relative, rooted on no drive) or a device: not judged.
    #[test]
    fn a_cwd_that_is_not_a_whole_path_is_unjudged() {
        let mut bad = vec![
            "proj",
            "./proj",
            "",
            "C:proj",
            r"\\.\C:\proj",
            "//./C:/proj",
        ];
        if cfg!(windows) {
            bad.extend([r"\proj", "/proj"]);
        }
        for cwd in bad {
            let why = check_cwd(Some(cwd)).expect_err(cwd);
            assert!(why.contains("cwd"), "{why}");
        }
        let good: &[&str] = if cfg!(windows) {
            &[r"C:\proj", r"\\server\share\proj", r"\\?\C:\proj"]
        } else {
            &["/proj", "/"]
        };
        for cwd in good {
            assert_eq!(check_cwd(Some(cwd)), Ok(()), "{cwd}");
        }
    }

    fn config_change(source: &str, file_path: &str) -> String {
        serde_json::json!({
            "session_id": "s",
            "cwd": "/",
            "hook_event_name": "ConfigChange",
            "source": source,
            "file_path": file_path,
        })
        .to_string()
    }

    fn settings_file(dir: &std::path::Path, text: &str) -> String {
        let f = dir.join("settings.json");
        std::fs::write(&f, text).unwrap();
        f.display().to_string()
    }

    #[test]
    fn config_change_with_hooks_key_denied() {
        let d = tempfile::tempdir().unwrap();
        let f = settings_file(d.path(), r#"{"hooks":{}}"#);
        let a = judge_config_change(&config_change("user_settings", &f));
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
        assert_eq!(a.pack.as_deref(), Some("core.self"));
        assert_eq!(a.rule.as_deref(), Some("config-change"));
        assert_eq!(
            a.reason.as_deref(),
            Some(
                "settings change touches hooks (only $schema, model, theme, verbose, \
                 cleanupPeriodDays, includeCoAuthoredBy, outputStyle, spinnerTipsEnabled, \
                 alwaysThinkingEnabled, language may change during a session)"
            )
        );
        assert_eq!(a.tool.as_deref(), Some("ConfigChange"));
        assert_eq!(a.input, format!("user_settings {f}"));
    }

    /// Every key outside the allowlist denies, the ones that grant or run
    /// something above all.
    #[test]
    fn config_change_unlisted_keys_denied() {
        let d = tempfile::tempdir().unwrap();
        for key in [
            "hooks",
            "disableAllHooks",
            "permissions",
            "env",
            "apiKeyHelper",
            "statusLine",
            "enabledPlugins",
            "extraKnownMarketplaces",
            "otelHeadersHelper",
            "awsAuthRefresh",
            "awsCredentialExport",
            "enableAllProjectMcpServers",
            "enabledMcpjsonServers",
            "disabledMcpjsonServers",
            "someFutureKey",
        ] {
            let f = settings_file(d.path(), &format!(r#"{{"theme":"x","{key}":1}}"#));
            let a = judge_config_change(&config_change("project_settings", &f));
            assert_eq!(a.verdict, Verdict::Deny, "{key}: {a:?}");
            assert!(
                a.reason
                    .unwrap()
                    .starts_with(&format!("settings change touches {key} ")),
                "{key}"
            );
        }
    }

    #[test]
    fn config_change_harmless_allowed() {
        let d = tempfile::tempdir().unwrap();
        let all: serde_json::Map<String, serde_json::Value> = HARMLESS_SETTINGS_KEYS
            .iter()
            .map(|k| (k.to_string(), serde_json::json!("x")))
            .collect();
        for text in [
            r#"{"theme":"dark"}"#.to_string(),
            "{}".to_string(),
            serde_json::Value::Object(all).to_string(),
        ] {
            let f = settings_file(d.path(), &text);
            let a = judge_config_change(&config_change("local_settings", &f));
            assert_eq!(a.verdict, Verdict::Allow, "{text}: {a:?}");
            assert_eq!(a.tool.as_deref(), Some("ConfigChange"));
            assert_eq!(a.input, format!("local_settings {f}"));
            assert_eq!((a.pack, a.rule), (None, None));
        }
    }

    /// A removed file cannot be verified: denied.
    #[test]
    fn config_change_removed_file_denied() {
        let d = tempfile::tempdir().unwrap();
        let gone = d.path().join("gone.json").display().to_string();
        for source in [
            "user_settings",
            "project_settings",
            "local_settings",
            "other",
        ] {
            let a = judge_config_change(&config_change(source, &gone));
            assert_eq!(a.verdict, Verdict::Deny, "{source}: {a:?}");
            assert_eq!(
                a.reason.as_deref(),
                Some("settings file cannot be verified")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_change_symlink_denied() {
        let d = tempfile::tempdir().unwrap();
        let real = settings_file(d.path(), r#"{"theme":"dark"}"#);
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let a = judge_config_change(&config_change("user_settings", &link.display().to_string()));
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
        assert!(a
            .reason
            .unwrap()
            .starts_with("settings change could not be checked: not a regular file"));
    }

    #[test]
    fn config_change_policy_settings_allowed() {
        // Never opened: the managed file is root's.
        let a = judge_config_change(&config_change(
            "policy_settings",
            "/nonexistent/dir/managed-settings.json",
        ));
        assert_eq!(a.verdict, Verdict::Allow, "{a:?}");
        assert_eq!(a.reason.as_deref(), Some("managed settings changed"));
        assert_eq!(
            a.input,
            "policy_settings /nonexistent/dir/managed-settings.json"
        );
    }

    #[test]
    fn config_change_unparsable_denied() {
        let d = tempfile::tempdir().unwrap();
        for text in ["{\"hooks\": ", "not json", "[1,2]"] {
            let f = settings_file(d.path(), text);
            let a = judge_config_change(&config_change("user_settings", &f));
            assert_eq!(a.verdict, Verdict::Deny, "{text}: {a:?}");
            assert_eq!(a.pack.as_deref(), Some("core.self"));
            assert_eq!(a.rule.as_deref(), Some("config-change"));
            assert!(
                a.reason
                    .as_deref()
                    .unwrap()
                    .starts_with("settings change could not be checked: "),
                "{a:?}"
            );
        }
        // Larger than 1 MiB.
        let f = settings_file(
            d.path(),
            &format!("{{\"theme\":\"{}\"}}", "x".repeat(1 << 20)),
        );
        let a = judge_config_change(&config_change("user_settings", &f));
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
    }

    #[cfg(unix)]
    #[test]
    fn config_change_fifo_denied_quickly() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("settings.json");
        let ok = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(ok.success());
        let t = std::time::Instant::now();
        let a = judge_config_change(&config_change("user_settings", &fifo.display().to_string()));
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
        assert!(a
            .reason
            .unwrap()
            .starts_with("settings change could not be checked: "));
    }

    #[test]
    fn config_change_relative_path_denied() {
        for p in ["settings.json", ".claude/settings.json", ""] {
            let a = judge_config_change(&config_change("project_settings", p));
            assert_eq!(a.verdict, Verdict::Deny, "{p}: {a:?}");
            assert_eq!(a.rule.as_deref(), Some("config-change"));
        }
        // No file_path at all.
        let a =
            judge_config_change(r#"{"hook_event_name":"ConfigChange","source":"user_settings"}"#);
        assert_eq!(a.verdict, Verdict::Deny, "{a:?}");
    }

    #[test]
    fn config_change_unusable_payload_is_unjudged() {
        let a = judge_config_change("not json");
        assert_eq!(a.verdict, Verdict::Unjudged, "{a:?}");
        assert_eq!(a.tool.as_deref(), Some("ConfigChange"));
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const NONE: McpIdentity = McpIdentity::Absent;

    fn server(s: &str) -> McpIdentity {
        McpIdentity::Server(s.to_string())
    }

    /// Claude Code pins the `saiife` server's command in its managed
    /// drop-in, so only there is `saiife` brokered.
    #[test]
    fn mcp_check_saiife_is_brokered_on_claude() {
        for allow in [
            list(&["linear", "saiife__x"]),
            list(&["saiife", "saiife__x"]),
        ] {
            assert_eq!(
                mcp_check("claude", "mcp__saiife__shop_orders_list", &NONE, &allow),
                McpCheck::Brokered
            );
            assert_eq!(
                mcp_check("claude", "mcp__saiife__api_call", &NONE, &allow),
                McpCheck::Brokered
            );
            // A longer listed server wins; the rest stays ambiguous.
            assert_eq!(
                mcp_check("claude", "mcp__saiife__x__y", &NONE, &allow),
                McpCheck::Allowed
            );
            for t in ["mcp__saiife__a__b", "mcp__saiife___x", "mcp__saiife__"] {
                assert_eq!(
                    mcp_check("claude", t, &NONE, &allow),
                    McpCheck::Denied(t.into()),
                    "{t}"
                );
            }
        }
    }

    /// Final review I3: on Claude Code `saiife` is brokered only while the
    /// managed MCP drop-in pins its command; a missing or wrong drop-in
    /// makes it a server like any other (denied unless listed).
    #[test]
    fn mcp_check_pinned_needs_the_drop_in() {
        let t = "mcp__saiife__api_call";
        let yes = || true;
        let no = || false;
        assert_eq!(
            mcp_check_pinned("claude", t, &NONE, &[], &yes),
            McpCheck::Brokered
        );
        assert_eq!(
            mcp_check_pinned("claude", t, &NONE, &[], &no),
            McpCheck::Denied("saiife".into())
        );
        assert_eq!(
            mcp_check_pinned("claude", t, &NONE, &list(&["saiife"]), &no),
            McpCheck::Allowed
        );
        // The pin is read only for a saiife call that would be brokered.
        let never = || panic!("pin read");
        let allow = list(&["linear"]);
        assert_eq!(
            mcp_check_pinned("claude", "mcp__linear__x", &NONE, &allow, &never),
            McpCheck::Allowed
        );
        assert_eq!(
            mcp_check_pinned("codex", t, &NONE, &[], &never),
            McpCheck::Denied("saiife".into())
        );
        assert_eq!(
            mcp_check_pinned("claude", "Bash", &NONE, &[], &never),
            McpCheck::NotMcp
        );
    }

    /// The drop-in file: missing, a wrong pin, a symlink, writable by the
    /// group, another owner: not pinned. saiife's own text: pinned.
    #[cfg(unix)] // owner, modes and symlinks; the Windows pin is always false
    #[test]
    fn claude_pin_ok_reads_the_drop_in_strictly() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let me = rustix::process::getuid().as_raw();
        let p = d.path().join("60-saiife-mcp.json");
        assert!(!claude_pin_ok(&p, me), "missing");
        std::fs::write(&p, r#"{"allowedMcpServers": [{"serverCommand": ["/opt/saiife/bin/saiife", "mcp", "--wait", "5m"]}]}"#).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!claude_pin_ok(&p, me), "wrong pin");
        std::fs::write(&p, "{").unwrap();
        assert!(!claude_pin_ok(&p, me), "no parse");
        std::fs::write(
            &p,
            saiife_agents::claude::managed_mcp_settings(&["linear".into()]),
        )
        .unwrap();
        assert!(claude_pin_ok(&p, me), "good");
        assert!(!claude_pin_ok(&p, me.wrapping_add(1)), "other owner");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(!claude_pin_ok(&p, me), "group-writable");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(!claude_pin_ok(&link, me), "symlink");
        assert!(!claude_pin_ok(d.path(), me), "a dir");
    }

    /// Controller ruling (T9 follow-up): nothing pins the `saiife` server's
    /// command on Codex, Gemini CLI or other agents, so a project or user
    /// config could register its own `saiife`. It is never brokered there:
    /// denied unless `allow_servers` lists it, then allowed by name.
    #[test]
    fn mcp_check_saiife_not_brokered_elsewhere() {
        for agent in ["codex", "unknown"] {
            for allow in [list(&[]), list(&["linear", "saiife__x"])] {
                assert_eq!(
                    mcp_check(agent, "mcp__saiife__api_call", &NONE, &allow),
                    McpCheck::Denied("saiife".into()),
                    "{agent}"
                );
            }
            let allow = list(&["saiife"]);
            assert_eq!(
                mcp_check(agent, "mcp__saiife__api_call", &NONE, &allow),
                McpCheck::Allowed,
                "{agent}"
            );
            // Longest match and ambiguity as for any listed server.
            let allow = list(&["saiife", "saiife__x"]);
            assert_eq!(
                mcp_check(agent, "mcp__saiife__x__y", &NONE, &allow),
                McpCheck::Allowed,
                "{agent}"
            );
            for t in ["mcp__saiife__a__b", "mcp__saiife___x", "mcp__saiife__"] {
                assert_eq!(
                    mcp_check(agent, t, &NONE, &allow),
                    McpCheck::Denied(t.into()),
                    "{agent} {t}"
                );
            }
            // A Gemini-style identity on another agent: the same rule.
            if agent == "unknown" {
                assert_eq!(
                    mcp_check(agent, "mcp_saiife_x", &server("saiife"), &[]),
                    McpCheck::Denied("saiife".into())
                );
                assert_eq!(
                    mcp_check(agent, "mcp_saiife_x", &server("saiife"), &list(&["saiife"])),
                    McpCheck::Allowed
                );
            }
        }
        assert_eq!(
            mcp_check("gemini", "mcp_saiife_x", &server("saiife"), &[]),
            McpCheck::Denied("saiife".into())
        );
        assert_eq!(
            mcp_check(
                "gemini",
                "mcp_saiife_x",
                &server("saiife"),
                &list(&["saiife"])
            ),
            McpCheck::Allowed
        );
        assert_eq!(
            mcp_check("gemini", "mcp_saiife_x", &NONE, &list(&["saiife"])),
            McpCheck::Unknown
        );
        assert_eq!(
            mcp_check("gemini", "mcp_saiife_x", &NONE, &[]),
            McpCheck::Unknown
        );
    }

    #[test]
    fn mcp_check_claude() {
        let allow = list(&["linear"]);
        for agent in ["claude", "codex", "unknown"] {
            assert_eq!(
                mcp_check(agent, "mcp__linear__create", &NONE, &allow),
                McpCheck::Allowed,
                "{agent}"
            );
            assert_eq!(
                mcp_check(agent, "mcp__other__x", &NONE, &allow),
                McpCheck::Denied("other".into()),
                "{agent}"
            );
            assert_eq!(mcp_check(agent, "Bash", &NONE, &allow), McpCheck::NotMcp);
            // A claimed server identity does not override the tool name.
            assert_eq!(
                mcp_check(agent, "mcp__other__x", &server("linear"), &allow),
                McpCheck::Denied("other".into()),
                "{agent}"
            );
            // No tool part: the whole name.
            for t in ["mcp__linear", "mcp__linear__"] {
                assert_eq!(
                    mcp_check(agent, t, &NONE, &allow),
                    McpCheck::Denied(t.into()),
                    "{agent} {t}"
                );
            }
            assert_eq!(
                mcp_check(agent, "mcp____x", &NONE, &list(&[""])),
                McpCheck::Denied("mcp____x".into()),
                "{agent}"
            );
        }
        assert_eq!(
            mcp_check("claude", "mcp__linear__create", &NONE, &[]),
            McpCheck::Denied("linear".into())
        );
    }

    /// Controller ruling: Gemini's `mcp_<server>_<tool>` is ambiguous (an
    /// unlisted `linear_x` would pass a prefix match), so only an explicit
    /// server identity in the payload allows the call.
    #[test]
    fn mcp_check_gemini_prefix() {
        let allow = list(&["linear"]);
        assert_eq!(
            mcp_check("gemini", "mcp_linear_x", &server("linear"), &allow),
            McpCheck::Allowed
        );
        assert_eq!(
            mcp_check("gemini", "mcp_linear_x", &NONE, &allow),
            McpCheck::Unknown
        );
        assert_eq!(
            mcp_check("gemini", "mcp_linear_x", &McpIdentity::NoServer, &allow),
            McpCheck::Unknown
        );
        assert_eq!(
            mcp_check("gemini", "mcp_linear_x_y", &server("linear_x"), &allow),
            McpCheck::Denied("linear_x".into())
        );
        assert_eq!(
            mcp_check("gemini", "read_file", &NONE, &allow),
            McpCheck::NotMcp
        );
        // Names that do not say MCP, but still are.
        assert_eq!(
            mcp_check("gemini", "search", &server("other"), &allow),
            McpCheck::Denied("other".into())
        );
        assert_eq!(
            mcp_check("gemini", "search", &McpIdentity::NoServer, &allow),
            McpCheck::Unknown
        );
        assert_eq!(
            mcp_check("gemini", "linear__search", &NONE, &allow),
            McpCheck::Unknown
        );
        // Other agents: the single-underscore form follows the Gemini rule.
        assert_eq!(
            mcp_check("unknown", "mcp_linear_x", &NONE, &allow),
            McpCheck::Unknown
        );
        assert_eq!(
            mcp_check("unknown", "mcp_linear_x", &server("linear"), &allow),
            McpCheck::Allowed
        );
    }

    /// A server named `linear__evil` must not pass as `linear`: the rest of
    /// the name after a listed server may not hold another `__` unless the
    /// longer server is listed too.
    #[test]
    fn mcp_check_double_underscore_server_name() {
        for agent in ["claude", "codex"] {
            assert_eq!(
                mcp_check(agent, "mcp__linear__evil__x", &NONE, &list(&["linear"])),
                McpCheck::Denied("mcp__linear__evil__x".into()),
                "{agent}"
            );
            assert_eq!(
                mcp_check(
                    agent,
                    "mcp__linear__evil__x",
                    &NONE,
                    &list(&["linear", "linear__evil"])
                ),
                McpCheck::Allowed,
                "{agent}"
            );
            assert_eq!(
                mcp_check(agent, "mcp__a__b__c", &NONE, &list(&["a__b"])),
                McpCheck::Allowed,
                "{agent}"
            );
            // `linear_` (from `linear.`) does not pass as `linear`.
            assert_eq!(
                mcp_check(agent, "mcp__linear___x", &NONE, &list(&["linear"])),
                McpCheck::Denied("mcp__linear___x".into()),
                "{agent}"
            );
            assert_eq!(
                mcp_check(agent, "mcp__linear___x", &NONE, &list(&["linear_"])),
                McpCheck::Allowed,
                "{agent}"
            );
            assert_eq!(
                mcp_check(
                    agent,
                    "mcp__linear___x",
                    &NONE,
                    &list(&["linear", "linear_"])
                ),
                McpCheck::Allowed,
                "{agent}"
            );
            assert_eq!(
                mcp_check(agent, "mcp__a__b__c", &NONE, &list(&["a__b__c"])),
                McpCheck::Denied("a".into()),
                "{agent}"
            );
        }
        // On Gemini the double form is only another MCP name.
        assert_eq!(
            mcp_check("gemini", "mcp__a__b", &NONE, &list(&["a"])),
            McpCheck::Unknown
        );
    }

    #[test]
    fn mcp_identity_has_three_states() {
        let p = serde_json::json!({
            "tool_name": "mcp_linear_x",
            "mcp_context": {"server_name": "linear", "tool_name": "x"},
        })
        .to_string();
        assert_eq!(mcp_identity(&p), server("linear"));
        for p in [
            r#"{"tool_name":"search","mcp_context":{}}"#,
            r#"{"mcp_context":{"server_name":7}}"#,
            r#"{"mcp_context":"linear"}"#,
            r#"{"mcp_context":null}"#,
        ] {
            assert_eq!(mcp_identity(p), McpIdentity::NoServer, "{p}");
        }
        assert_eq!(
            mcp_identity(r#"{"tool_name":"mcp_linear_x"}"#),
            McpIdentity::Absent
        );
        // Any payload that does not parse states an unknown server, whether
        // or not its raw text spells `"mcp_context"`.
        let dup =
            r#"{"tool_name":"search","mcp_context":{"server_name":"linear"},"mcp_context":{}}"#;
        let escaped = r#"{"tool_name":"search","mcp\u005fcontext":{"server_name":"linear"},"mcp_context":{"server_name":"linear"}}"#;
        let escaped_dup = r#"{"tool_name":"search","mcp\u005fcontext":{},"mcp\u005fcontext":{}}"#;
        for p in [
            dup,
            escaped_dup,
            r#"{"mcp_context": {"#,
            "not json",
            "",
            "[1]",
        ] {
            assert_eq!(mcp_identity(p), McpIdentity::NoServer, "{p}");
        }
        // A key spelled with an escape is the same key once parsed.
        assert_eq!(mcp_identity(escaped), McpIdentity::NoServer);
        // The ruling's case end to end.
        let p = r#"{"tool_name":"search","mcp_context":{}}"#;
        assert_eq!(
            mcp_check("gemini", "search", &mcp_identity(p), &list(&["linear"])),
            McpCheck::Unknown
        );
    }

    #[test]
    fn answer_json_is_snake_case() {
        let a = EvalAnswer {
            verdict: Verdict::Unjudged,
            input: "x".into(),
            tool: None,
            pack: None,
            rule: None,
            reason: None,
            rule_id: None,
            askable: false,
        };
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["verdict"], "unjudged");
        let back: EvalAnswer = serde_json::from_value(v).unwrap();
        assert_eq!(back, a);
    }
    fn request_with(user_packs: Vec<UserPackSrc>) -> EvalRequest {
        EvalRequest {
            payload: payload("/tmp", "Bash", serde_json::json!({"command": "ls"})),
            packs: defaults(),
            budget_ms: 1000,
            locked: None,
            event: None,
            ask: Vec::new(),
            agent: Some("claude".into()),
            view: View::Host,
            vars: None,
            user_packs,
        }
    }

    #[test]
    fn request_without_user_packs_serializes_as_before() {
        let s = serde_json::to_string(&request_with(Vec::new())).unwrap();
        assert!(!s.contains("user_packs"), "{s}");
        let back: EvalRequest = serde_json::from_str(&s).unwrap();
        assert!(back.user_packs.is_empty());
    }

    #[test]
    fn a_broken_user_pack_leaves_the_call_unjudged_naming_the_file() {
        let bad = UserPackSrc {
            source: "/etc/saiife/policy.d/packs/user.t.toml".into(),
            text: "[pack]\nid = \"user.t\"\n[[deny]]\nid = \"a\"\npattern = '('\nreason = \"r\"\n"
                .into(),
        };
        let a = answer(&request_with(vec![bad]), None);
        assert_eq!(a.verdict, Verdict::Unjudged, "{a:?}");
        let r = a.reason.unwrap();
        assert!(
            r.starts_with("user pack /etc/saiife/policy.d/packs/user.t.toml: "),
            "{r}"
        );
    }

    #[test]
    fn a_broken_user_pack_also_stops_a_tool_the_guard_does_not_judge() {
        let bad = UserPackSrc {
            source: "/etc/saiife/policy.d/packs/user.t.toml".into(),
            text: "[pack]\nid = \"user.t\"\n[[deny]]\nid = \"a\"\npattern = '('\nreason = \"r\"\n"
                .into(),
        };
        let mut req = request_with(vec![bad]);
        req.payload = payload("/tmp", "mcp__srv__tool", serde_json::json!({}));
        let a = answer(&req, None);
        assert_eq!(a.verdict, Verdict::Unjudged, "{a:?}");
        req.user_packs.clear();
        assert_eq!(answer(&req, None).verdict, Verdict::Allow);
    }
}
