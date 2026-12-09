//! `mcp.pins` (design note `2026-12-09-mcp-tool-pinning`): list the MCP
//! tool pins, and approve or forget them. Machine local (the control
//! socket).
//!
//! Who may approve or forget: an approver, root on a locked host, the own
//! user of the personal broker. The proof follows the approvals:
//! - a caller with an enrolled touch key touches (class `ask`), over a
//!   challenge from `begin` bound to exactly the (tool, hash) pairs shown;
//! - a locked-host approver without a key re-authenticates as a same-user
//!   approval does (`same_user`): an agent running as the approver cannot
//!   approve its own tools in silence;
//! - root, or the personal broker's own user, without a key: host access.
//!
//! The text of a withheld tool (and its diff) goes only to someone who may
//! approve: an agent must not read a poisoned description through here.

use std::collections::BTreeMap;
use std::sync::Arc;

use saiife_audit::Record;
use saiife_ipc::msg::{err, ok, ErrorCode, Request};
use saiife_ipc::peer::PeerCred;
use saiife_policy::valid_server_name;
use saiife_touch::{
    challenge, short_code, ActionRecord, Assertion, TouchClass, TouchError, TouchEvidence,
    TouchRequest, LOCAL_RP_ID,
};
use serde_json::{json, Map, Value};

use crate::approvers::Refusal;
use crate::mcp_pins::{self, PinError, PinEvent, Row};
use crate::ops::{Conn, Ctx, Mode};
use crate::touch::{unix_now, IssueKey};

/// At most this many tools in one approve.
pub const MAX_TOOLS: usize = 100;
/// The touch class of a pin approve or forget (an existing class: no new
/// wire class; it needs UV).
pub const CLASS: TouchClass = TouchClass::Ask;

/// Write the records of `events` (and one journal line each). A failed
/// write is a warning: what they report is withheld either way.
pub(crate) async fn record_events(ctx: &Ctx, events: Vec<PinEvent>) {
    for ev in events {
        let (reason, extra) = ev.fields();
        eprintln!("saiife: {reason}");
        let mut r = ctx.event(ev.event());
        r.reason = Some(reason);
        r.extra.extend(extra);
        if let Err(e) = ctx.writer.append(r).await {
            eprintln!(
                "saiife: warning: cannot write the {} record: {e}",
                ev.event()
            );
        }
    }
}

pub async fn handle(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    match req.args.get("action").and_then(Value::as_str) {
        None | Some("list") => list(ctx, &conn.peer, &req).await,
        Some("begin") => begin(ctx, &conn.peer, &req).await,
        Some("approve") => change(ctx, conn, &req, true).await,
        Some("forget") => change(ctx, conn, &req, false).await,
        Some(_) => bad(req.id, "action is list, begin, approve or forget"),
    }
}

fn bad(id: u64, m: &str) -> Value {
    err(id, ErrorCode::BadRequest, m)
}

/// Whether `peer` may approve or forget pins.
async fn may_pin(ctx: &Ctx, peer: &PeerCred) -> bool {
    if ctx.mode == Mode::Locked && cfg!(unix) && peer.uid == 0 {
        return true;
    }
    crate::approval_ops::is_approver(ctx, peer).await
}

// ------------------------------------------------------------ list

fn row_json(r: &Row, full: bool) -> Value {
    let mut o = Map::new();
    o.insert("server".into(), r.server.clone().into());
    o.insert("tool".into(), r.tool.clone().into());
    o.insert("status".into(), r.status.as_str().into());
    let hash = match (&r.withheld, &r.pin) {
        (Some(w), _) => Some(w.hash.clone()),
        (None, Some(p)) => Some(p.hash.clone()),
        (None, None) => None,
    };
    o.insert("hash".into(), json!(hash));
    if let Some(p) = &r.pin {
        o.insert("pinned_hash".into(), p.hash.clone().into());
        o.insert("pinned_at".into(), p.at.clone().into());
        o.insert("pinned_by".into(), p.by.clone().into());
    }
    if let Some(w) = &r.withheld {
        o.insert("seen_at".into(), w.at.clone().into());
        if full {
            let (changed, diff) = match &r.pin {
                Some(p) => (
                    mcp_pins::changed_parts(&p.view, &w.view),
                    mcp_pins::diff(&p.view, &w.view),
                ),
                None => (Vec::new(), mcp_pins::diff_new(&w.view)),
            };
            o.insert("changed".into(), json!(changed));
            o.insert("diff".into(), diff.into());
        }
    }
    Value::Object(o)
}

async fn list(ctx: &Arc<Ctx>, peer: &PeerCred, req: &Request) -> Value {
    let id = req.id;
    let server = match server_arg(req, false) {
        Ok(s) => s,
        Err(v) => return v,
    };
    let full = may_pin(ctx, peer).await;
    match ctx.mcp_pins.list(server.as_deref()) {
        Ok(rows) => {
            let mut m = Map::new();
            m.insert(
                "pins".into(),
                Value::Array(rows.iter().map(|r| row_json(r, full)).collect()),
            );
            m.insert("full".into(), full.into());
            ok(id, m)
        }
        Err(e) => err(id, ErrorCode::Unavailable, &e.to_string()),
    }
}

// ------------------------------------------------------------ args

fn server_arg(req: &Request, required: bool) -> Result<Option<String>, Value> {
    match req.args.get("server") {
        None | Some(Value::Null) if !required => Ok(None),
        Some(Value::String(s)) if valid_server_name(s) => Ok(Some(s.clone())),
        _ => Err(bad(req.id, "server must be a valid mcp server name")),
    }
}

fn valid_tool(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn valid_hash(s: &str) -> bool {
    s.len() == 71
        && s.strip_prefix("sha256:").is_some_and(|h| {
            h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// `tools: [{tool, hash}]`: 1 to [`MAX_TOOLS`], no tool twice.
fn tools_arg(req: &Request) -> Result<Vec<(String, String)>, Value> {
    let m = "tools must be 1 to 100 of {tool, hash}, each tool once";
    let Some(Value::Array(a)) = req.args.get("tools") else {
        return Err(bad(req.id, m));
    };
    if a.is_empty() || a.len() > MAX_TOOLS {
        return Err(bad(req.id, m));
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for v in a {
        let (Some(t), Some(h)) = (
            v.get("tool").and_then(Value::as_str),
            v.get("hash").and_then(Value::as_str),
        ) else {
            return Err(bad(req.id, m));
        };
        if !valid_tool(t) || !valid_hash(h) || out.iter().any(|(x, _)| x == t) {
            return Err(bad(req.id, m));
        }
        out.push((t.to_string(), h.to_string()));
    }
    Ok(out)
}

/// `tool` of a forget: one tool, or absent for the whole server.
fn forget_tool_arg(req: &Request) -> Result<Option<String>, Value> {
    match req.args.get("tool") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if valid_tool(s) => Ok(Some(s.clone())),
        _ => Err(bad(req.id, "tool must be a tool name")),
    }
}

/// What the touch is bound to.
enum What {
    Approve(Vec<(String, String)>),
    Forget(Option<String>),
}

impl What {
    fn op(&self) -> &'static str {
        match self {
            What::Approve(_) => "approve",
            What::Forget(_) => "forget",
        }
    }

    fn of(req: &Request, op: &str) -> Result<What, Value> {
        match op {
            "approve" => Ok(What::Approve(tools_arg(req)?)),
            "forget" => Ok(What::Forget(forget_tool_arg(req)?)),
            _ => Err(bad(req.id, "op is approve or forget")),
        }
    }
}

/// The action record's fields of `what` on `server`.
fn fields(server: &str, what: &What) -> BTreeMap<String, String> {
    let mut f = BTreeMap::new();
    f.insert("type".to_string(), "mcp_pin".to_string());
    f.insert("op".to_string(), what.op().to_string());
    f.insert("server".to_string(), server.to_string());
    match what {
        What::Approve(tools) => {
            for (t, h) in tools {
                f.insert(format!("tool.{t}"), h.clone());
            }
        }
        What::Forget(t) => {
            f.insert("tool".to_string(), t.clone().unwrap_or_else(|| "*".into()));
        }
    }
    f.insert(saiife_touch::SHOWN.into(), saiife_touch::SHOWN_ALL.into());
    f
}

fn summary(server: &str, what: &What) -> String {
    let s = match what {
        What::Approve(tools) => {
            let names: Vec<&str> = tools.iter().map(|(t, _)| t.as_str()).collect();
            format!("approve mcp {server} tools {}", names.join(" "))
        }
        What::Forget(Some(t)) => format!("forget the mcp pin of {server} {t}"),
        What::Forget(None) => format!("forget every mcp pin of {server}"),
    };
    let mut s = s;
    if s.len() > 200 {
        s.truncate(197);
        s.push_str("...");
    }
    s
}

// ------------------------------------------------------------ begin

async fn begin(ctx: &Arc<Ctx>, peer: &PeerCred, req: &Request) -> Value {
    let id = req.id;
    let server = match server_arg(req, true) {
        Ok(Some(s)) => s,
        Ok(None) => return bad(id, "server is required"),
        Err(v) => return v,
    };
    let op = req.args.get("op").and_then(Value::as_str).unwrap_or("");
    let what = match What::of(req, op) {
        Ok(w) => w,
        Err(v) => return v,
    };
    if !may_pin(ctx, peer).await {
        return refused(
            ctx,
            peer,
            id,
            &server,
            "not_approver",
            "only an approver can approve or forget mcp tool pins",
        )
        .await;
    }
    let uid = peer.uid;
    let c = Arc::clone(ctx);
    let creds = tokio::task::spawn_blocking(move || c.touch.credentials_of(uid))
        .await
        .unwrap_or_default();
    if creds.is_empty() {
        let mut m = Map::new();
        m.insert("touch".into(), Value::Null);
        return ok(id, m);
    }
    let (f, s) = (fields(&server, &what), summary(&server, &what));
    let c = Arc::clone(ctx);
    let issued = tokio::task::spawn_blocking(move || {
        let t = &c.touch;
        let i = t.issue(
            IssueKey::McpPin(uid),
            uid,
            CLASS,
            s.clone(),
            f.clone(),
            unix_now(),
        )?;
        Ok::<_, String>(ActionRecord {
            instance_id: t.instance_id(),
            request_id: 0,
            class: CLASS,
            summary: s,
            fields: f,
            nonce: i.nonce,
            expires_at: i.expires_at,
        })
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    let rec = match issued {
        Ok(r) => r,
        Err(e) => return err(id, ErrorCode::Busy, &e),
    };
    let c = challenge(&rec);
    let tr = TouchRequest {
        rp_id: LOCAL_RP_ID.into(),
        challenge: c,
        allow: creds.into_iter().map(|c| c.id).collect(),
        uv: CLASS.needs_uv(),
        summary: rec.summary.clone(),
        short_code: short_code(&c),
    };
    let mut m = Map::new();
    m.insert("touch".into(), json!(tr));
    m.insert("expires_at".into(), rec.expires_at.into());
    m.insert("class".into(), CLASS.name().into());
    ok(id, m)
}

// ------------------------------------------------------------ approve, forget

/// A `daemon` record of a refused pin change, and `forbidden` with the rule.
async fn refused(
    ctx: &Ctx,
    peer: &PeerCred,
    id: u64,
    server: &str,
    rule: &str,
    why: &str,
) -> Value {
    let mut r = ctx.event("mcp_pin_refused");
    r.reason = Some(why.to_string());
    r.extra.insert("server".into(), server.into());
    r.extra.insert("rule".into(), rule.into());
    r.extra.insert("by_uid".into(), peer.uid.into());
    if let Err(e) = ctx.writer.append(r).await {
        eprintln!("saiife: warning: cannot write the mcp_pin_refused record: {e}");
    }
    let mut m = Map::new();
    m.insert("rule".into(), rule.into());
    saiife_ipc::msg::err_with(id, ErrorCode::Forbidden, why, m)
}

/// The proof `peer` gives for `what` (see the module docs): `Ok(evidence)`
/// or the refusal answer.
async fn proof(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    req: &Request,
    server: &str,
    what: &What,
) -> Result<Option<TouchEvidence>, Value> {
    let peer = &conn.peer;
    let id = req.id;
    let uid = peer.uid;
    let c = Arc::clone(ctx);
    let has_key = tokio::task::spawn_blocking(move || !c.touch.credentials_of(uid).is_empty())
        .await
        .unwrap_or(true);
    if has_key {
        let asr: Assertion =
            match req.args.get("assertion") {
                None | Some(Value::Null) => return Err(refused(
                    ctx,
                    peer,
                    id,
                    server,
                    "touch_unavailable",
                    "this needs a touch of your key: begin it first (saiife mcp pins approve does)",
                )
                .await),
                Some(v) => match serde_json::from_value(v.clone()) {
                    Ok(a) => a,
                    Err(_) => return Err(bad(id, "assertion is not a touch assertion")),
                },
            };
        let want = fields(server, what);
        let c = Arc::clone(ctx);
        let done = tokio::task::spawn_blocking(move || {
            let t = &c.touch;
            let instance = t.instance_id();
            let (ev, rec) = t.consume(
                &IssueKey::McpPin(uid),
                uid,
                |i| ActionRecord {
                    instance_id: instance,
                    request_id: 0,
                    class: i.class,
                    summary: i.summary.clone(),
                    fields: i.fields.clone(),
                    nonce: i.nonce,
                    expires_at: i.expires_at,
                },
                &asr,
                LOCAL_RP_ID,
                unix_now(),
            )?;
            // The touch approved exactly what this request names.
            if rec.fields != want || rec.class != CLASS {
                return Err(TouchError::Mismatch);
            }
            Ok(ev)
        })
        .await
        .unwrap_or(Err(TouchError::Unavailable));
        return match done {
            Ok(ev) => Ok(Some(ev)),
            Err(e) => Err(refused(ctx, peer, id, server, e.rule(), &e.to_string()).await),
        };
    }
    if ctx.mode == Mode::Personal || (cfg!(unix) && uid == 0) {
        return Ok(None);
    }
    // A locked-host approver without a key: the same-user re-authentication.
    let Some(cfg) = ctx.policy().system.map(|s| s.approval.clone()) else {
        return Err(err(
            id,
            ErrorCode::Unavailable,
            "no valid policy is loaded: nobody can approve",
        ));
    };
    let Some(name) = ctx.peer_name(peer).await else {
        let why = Refusal::NotApprover;
        return Err(refused(ctx, peer, id, server, why.rule(), &why.to_string()).await);
    };
    let auth = match crate::approval_ops::auth_arg(&req.args) {
        Ok(a) => a,
        Err(e) => return Err(bad(id, &e)),
    };
    let c = Arc::clone(ctx);
    let p = peer.clone();
    let start = conn.start_time;
    let detail = summary(server, what);
    let r = tokio::task::spawn_blocking(move || {
        let no_start = crate::approval_ops::NoStartTime(c.reauth.as_ref());
        let reauth: &dyn crate::reauth::Reauth = match start {
            Some(_) => c.reauth.as_ref(),
            None => &no_start,
        };
        crate::approvers::may_decide(
            &cfg,
            c.directory.as_ref(),
            &name,
            (p.uid, p.sid.as_deref()),
            reauth,
            &p,
            start.unwrap_or(0),
            c.proc.as_ref(),
            &c.reauth_cooldowns,
            &detail,
            auth,
        )
    })
    .await
    .unwrap_or_else(|e| Err(Refusal::ReauthError(e.to_string())));
    match r {
        Ok(()) => Ok(None),
        Err(why) => Err(refused(ctx, peer, id, server, why.rule(), &why.to_string()).await),
    }
}

fn by_of(peer: &PeerCred, name: Option<&str>) -> String {
    match name {
        Some(n) => format!("uid {} ({n})", peer.uid),
        None => format!("uid {}", peer.uid),
    }
}

fn pin_error(id: u64, e: &PinError) -> Value {
    let code = match e {
        PinError::Unavailable(_) | PinError::Save(_) => ErrorCode::Unavailable,
        _ => ErrorCode::BadRequest,
    };
    let mut m = Map::new();
    m.insert("rule".into(), e.rule().into());
    saiife_ipc::msg::err_with(id, code, &e.to_string(), m)
}

fn change_record(
    ctx: &Ctx,
    event: &str,
    peer: &PeerCred,
    by: &str,
    server: &str,
    tool: &str,
    ev: Option<&TouchEvidence>,
) -> Record {
    let mut r = ctx.event(event);
    r.extra.insert("server".into(), server.into());
    r.extra.insert("tool".into(), tool.into());
    r.extra.insert("by".into(), by.into());
    r.extra.insert("by_uid".into(), peer.uid.into());
    if let Some(sid) = &peer.sid {
        r.extra.insert("by_sid".into(), sid.clone().into());
    }
    match ev {
        Some(ev) => crate::approvals::record_with_touch(r, ev),
        None => r,
    }
}

async fn change(ctx: &Arc<Ctx>, conn: &Conn, req: &Request, approve: bool) -> Value {
    let id = req.id;
    let peer = &conn.peer;
    let server = match server_arg(req, true) {
        Ok(Some(s)) => s,
        Ok(None) => return bad(id, "server is required"),
        Err(v) => return v,
    };
    let what = match What::of(req, if approve { "approve" } else { "forget" }) {
        Ok(w) => w,
        Err(v) => return v,
    };
    if !may_pin(ctx, peer).await {
        return refused(
            ctx,
            peer,
            id,
            &server,
            "not_approver",
            "only an approver can approve or forget mcp tool pins",
        )
        .await;
    }
    // Checked before any prompt: nothing to do is refused without one.
    if let Some(why) = ctx.mcp_pins.unavailable() {
        return pin_error(id, &PinError::Unavailable(why));
    }
    let evidence = match proof(ctx, conn, req, &server, &what).await {
        Ok(e) => e,
        Err(v) => return v,
    };
    let name = ctx.peer_name(peer).await;
    let by = by_of(peer, name.as_deref());
    match &what {
        What::Approve(tools) => {
            let done = match ctx.mcp_pins.approve(&server, tools, &by) {
                Ok(d) => d,
                Err(e) => return pin_error(id, &e),
            };
            for (tool, old, new) in &done {
                let mut r = change_record(
                    ctx,
                    "mcp_tool_pinned",
                    peer,
                    &by,
                    &server,
                    tool,
                    evidence.as_ref(),
                );
                r.extra.insert("hash".into(), new.hash.clone().into());
                r.extra.insert(
                    "old_hash".into(),
                    json!(old.as_ref().map(|p| p.hash.clone())),
                );
                r.reason = Some(format!("mcp {server}: tool {tool} approved by {by}"));
                if let Err(e) = ctx.writer.append(r).await {
                    // Not on record: not pinned.
                    let _ = ctx.mcp_pins.undo_approve(&server, &done);
                    return err(
                        id,
                        ErrorCode::Unrecorded,
                        &format!("nothing was pinned: the record could not be written: {e}"),
                    );
                }
            }
            let mut m = Map::new();
            m.insert(
                "approved".into(),
                json!(done
                    .iter()
                    .map(|(t, _, p)| json!({"tool": t, "hash": p.hash}))
                    .collect::<Vec<_>>()),
            );
            ok(id, m)
        }
        What::Forget(tool) => {
            let gone = match ctx.mcp_pins.forget(&server, tool.as_deref()) {
                Ok(g) => g,
                Err(e) => return pin_error(id, &e),
            };
            let mut r = change_record(
                ctx,
                "mcp_tool_forgotten",
                peer,
                &by,
                &server,
                tool.as_deref().unwrap_or("*"),
                evidence.as_ref(),
            );
            let hashes: BTreeMap<&str, &str> = gone
                .iter()
                .map(|(t, p)| (t.as_str(), p.hash.as_str()))
                .collect();
            r.extra.insert("tools".into(), json!(hashes));
            r.reason = Some(match tool {
                Some(t) => {
                    format!("mcp {server}: pin of {t} forgotten by {by}; withheld until approved")
                }
                None => format!("mcp {server}: every pin forgotten by {by}; first sight again"),
            });
            if let Err(e) = ctx.writer.append(r).await {
                // Not on record: put the pins back.
                let _ = ctx.mcp_pins.restore(&server, gone);
                return err(
                    id,
                    ErrorCode::Unrecorded,
                    &format!("nothing was forgotten: the record could not be written: {e}"),
                );
            }
            let mut m = Map::new();
            m.insert(
                "forgotten".into(),
                json!(gone.iter().map(|(t, _)| t.clone()).collect::<Vec<_>>()),
            );
            ok(id, m)
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
