//! `saiife mcp pins` (design note `2026-12-09-mcp-tool-pinning`): the MCP
//! tool pins of the daemon's gateway. A tool that is new or changed since
//! it was pinned is withheld from agents until a person approves it here.
//!
//! - `list [--server S] [--json]` (the default): every pin and withheld
//!   tool. Approvers also see what changed.
//! - `approve <server> [<tool>...] [--yes]`: prints the diff of each
//!   withheld tool (all of the server's when none is named), then approves
//!   exactly those versions: with a touch of your key when you have one,
//!   else the same-user re-authentication of approvals (locked host), or
//!   a y/N question (`--yes` skips it).
//! - `forget <server> [<tool>]`: the tool is new next time (withheld until
//!   approved); without a tool, the whole server is first sight again.
//!
//! Exit codes as `saiife approvals`: 0 done, 2 refused, 5 unavailable.

use clap::{Args, Subcommand};

#[derive(Args)]
pub struct PinsArgs {
    #[command(subcommand)]
    pub action: Option<PinsAction>,
}

#[derive(Subcommand)]
pub enum PinsAction {
    /// List the pins and the withheld tools (the default).
    List {
        /// One server only.
        #[arg(long)]
        server: Option<String>,
        /// Machine-readable output: one JSON array.
        #[arg(long)]
        json: bool,
    },
    /// Review and approve withheld tools of a server.
    Approve {
        server: String,
        /// The tools (default: every withheld tool of the server).
        tools: Vec<String>,
        /// Do not ask before approving (a touch is still needed when you
        /// have a key).
        #[arg(long)]
        yes: bool,
    },
    /// Forget a pin (or every pin of a server).
    Forget {
        server: String,
        tool: Option<String>,
        /// Do not ask first.
        #[arg(long)]
        yes: bool,
    },
}

#[cfg(any(unix, windows))]
pub fn run(config: Option<std::path::PathBuf>, a: PinsArgs) -> std::process::ExitCode {
    imp::run(config, a)
}

#[cfg(any(unix, windows))]
mod imp {
    use super::{PinsAction, PinsArgs};
    use crate::approvals_cmd::client::{call, connect, finish, prepare_reauth, target, Stop};
    use crate::broker::Target;
    use crate::text::sanitize;
    use saiife_touch::TouchRequest;
    use serde_json::{json, Map, Value};
    use std::io::IsTerminal as _;
    use std::path::PathBuf;
    use std::process::ExitCode;

    const OP: &str = "mcp.pins";

    pub fn run(config: Option<PathBuf>, a: PinsArgs) -> ExitCode {
        finish(target(config).and_then(|t| match a.action {
            None => list(&t, None, false),
            Some(PinsAction::List { server, json }) => list(&t, server, json),
            Some(PinsAction::Approve { server, tools, yes }) => approve(&t, &server, &tools, yes),
            Some(PinsAction::Forget { server, tool, yes }) => forget(&t, &server, tool, yes),
        }))
    }

    fn args<const N: usize>(a: [(&str, Value); N]) -> Map<String, Value> {
        a.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
    }

    fn rows(t: &Target, server: Option<&str>) -> Result<(Vec<Value>, bool), Stop> {
        let mut a = args([("action", json!("list"))]);
        if let Some(s) = server {
            a.insert("server".into(), json!(s));
        }
        let ans = call(&mut connect(t)?, OP, a)?;
        let rows = ans
            .get("pins")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok((rows, ans.get("full") == Some(&Value::Bool(true))))
    }

    fn s(v: &Value, k: &str) -> String {
        sanitize(v.get(k).and_then(Value::as_str).unwrap_or(""))
    }

    /// `sha256:` and the first 12 hex digits.
    fn short(h: &str) -> String {
        h.chars().take(19).collect()
    }

    fn list(t: &Target, server: Option<String>, as_json: bool) -> Result<(), Stop> {
        let (rows, _) = rows(t, server.as_deref())?;
        if as_json {
            outln!("{}", Value::Array(rows));
            return Ok(());
        }
        if rows.is_empty() {
            outln!("no MCP tool pins");
            return Ok(());
        }
        outln!(
            "{:<20} {:<32} {:<8} {:<20} PINNED BY",
            "SERVER",
            "TOOL",
            "STATUS",
            "HASH"
        );
        let mut withheld = 0;
        for r in &rows {
            if s(r, "status") != "pinned" {
                withheld += 1;
            }
            outln!(
                "{:<20} {:<32} {:<8} {:<20} {}",
                s(r, "server"),
                s(r, "tool"),
                s(r, "status"),
                short(&s(r, "hash")),
                s(r, "pinned_by")
            );
        }
        if withheld > 0 {
            outln!();
            outln!(
                "{withheld} tool(s) withheld from agents; review: saiife mcp pins approve <server>"
            );
        }
        Ok(())
    }

    /// The diff, line by line, sanitized for the terminal.
    fn print_diff(r: &Value) {
        let changed: Vec<String> = r
            .get("changed")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(sanitize).collect())
            .unwrap_or_default();
        let what = if changed.is_empty() {
            String::new()
        } else {
            format!(" ({})", changed.join(", "))
        };
        outln!(
            "== {}/{}: {}{what}",
            s(r, "server"),
            s(r, "tool"),
            s(r, "status")
        );
        if r.get("pinned_hash").is_some() {
            outln!("   pinned: {}", s(r, "pinned_hash"));
        }
        outln!("   now:    {}", s(r, "hash"));
        for l in r.get("diff").and_then(Value::as_str).unwrap_or("").lines() {
            outln!("   {}", sanitize(l));
        }
    }

    fn confirm(question: &str, yes: bool) -> Result<(), Stop> {
        if yes {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            return Err(Stop::Refused(vec![format!(
                "{question}: not a terminal; add --yes to confirm"
            )]));
        }
        eprint!("saiife: {question} [y/N] ");
        let mut l = String::new();
        let _ = std::io::stdin().read_line(&mut l);
        match l.trim() {
            "y" | "Y" | "yes" => Ok(()),
            _ => Err(Stop::Refused(vec!["not confirmed: nothing changed".into()])),
        }
    }

    /// `begin`, then the proof: the touch (`assertion`) when the daemon
    /// issued one, else the question (and the re-authentication's prompt
    /// agent on a locked host). The answer of `action`.
    fn decide(
        t: &Target,
        mut a: Map<String, Value>,
        op: &str,
        question: &str,
        yes: bool,
    ) -> Result<Map<String, Value>, Stop> {
        let mut b = a.clone();
        b.insert("action".into(), json!("begin"));
        b.insert("op".into(), json!(op));
        let begun = call(&mut connect(t)?, OP, b)?;
        let _held = match begun.get("touch").filter(|v| !v.is_null()) {
            Some(tr) => {
                let key = crate::touch_cmd::pick().map_err(Stop::Unavailable)?;
                let r: TouchRequest = serde_json::from_value(tr.clone()).map_err(|e| {
                    Stop::Unavailable(format!(
                        "the saiife daemon sent a touch answer this saiife cannot read: {e}"
                    ))
                })?;
                eprintln!(
                    "saiife: touch your key to {question} (code {})",
                    sanitize(&r.short_code)
                );
                let asr = key.request(&r).map_err(Stop::Touch)?;
                a.insert(
                    "assertion".into(),
                    serde_json::to_value(asr)
                        .map_err(|e| Stop::Unavailable(format!("cannot encode the touch: {e}")))?,
                );
                None
            }
            None => {
                confirm(question, yes)?;
                if t.is_locked() {
                    Some(prepare_reauth(&mut a).map_err(Stop::Unavailable)?)
                } else {
                    None
                }
            }
        };
        a.insert("action".into(), json!(op));
        // A touch or a prompt may take long: a new connection.
        call(&mut connect(t)?, OP, a)
    }

    fn approve(t: &Target, server: &str, tools: &[String], yes: bool) -> Result<(), Stop> {
        let (rows, full) = rows(t, Some(server))?;
        if !full {
            return Err(Stop::Refused(vec![
                "only an approver can review and approve MCP tools".into(),
            ]));
        }
        let withheld: Vec<&Value> = rows.iter().filter(|r| s(r, "status") != "pinned").collect();
        for want in tools {
            if !withheld.iter().any(|r| s(r, "tool") == *want) {
                return Err(Stop::Refused(vec![format!(
                    "{}/{} is not withheld (nothing to approve)",
                    sanitize(server),
                    sanitize(want)
                )]));
            }
        }
        let chosen: Vec<&Value> = withheld
            .into_iter()
            .filter(|r| tools.is_empty() || tools.contains(&s(r, "tool")))
            .collect();
        if chosen.is_empty() {
            outln!("nothing withheld for {}", sanitize(server));
            return Ok(());
        }
        for r in &chosen {
            print_diff(r);
        }
        let list: Vec<Value> = chosen
            .iter()
            .map(|r| json!({"tool": r["tool"], "hash": r["hash"]}))
            .collect();
        let n = list.len();
        let a = args([("server", json!(server)), ("tools", Value::Array(list))]);
        let question = format!("approve {n} tool(s) of {}", sanitize(server));
        let ans = decide(t, a, "approve", &question, yes)?;
        for v in ans
            .get("approved")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            outln!(
                "pinned {}/{} {}",
                sanitize(server),
                s(v, "tool"),
                short(&s(v, "hash"))
            );
        }
        Ok(())
    }

    fn forget(t: &Target, server: &str, tool: Option<String>, yes: bool) -> Result<(), Stop> {
        let mut a = args([("server", json!(server))]);
        let question = match &tool {
            Some(x) => {
                a.insert("tool".into(), json!(x));
                format!(
                    "forget the pin of {}/{} (withheld until approved again)",
                    sanitize(server),
                    sanitize(x)
                )
            }
            None => format!(
                "forget every pin of {} (its next tool list is trusted as first sight)",
                sanitize(server)
            ),
        };
        let ans = decide(t, a, "forget", &question, yes)?;
        for v in ans
            .get("forgotten")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            outln!(
                "forgot {}/{}",
                sanitize(server),
                sanitize(v.as_str().unwrap_or(""))
            );
        }
        Ok(())
    }
}
