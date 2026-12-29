//! Approval requests of connector calls (spec §6.10.1, §8.7): step 8 of
//! the pipeline stores a request ([`create`]), an approver decides it
//! (`approval.decide`), and the daemon sends the stored, sealed request
//! ([`send`]); the requester fetches the result (`api.result`,
//! `GET /v1/requests/{id}`).
//!
//! Who sees what (decision 4): approvers see every request, a requester
//! its own; an admin who is not an approver sees only its own. A request
//! the caller may not see answers exactly as an unknown id.
//!
//! The store does blocking IO under a std mutex and the vault holds its
//! own: both are used off the runtime thread (`spawn_blocking`), the store
//! first and never inside the vault's lock. `may_decide` (directory
//! lookups, up to 120 s of re-authentication) runs there too.

use crate::api_ops::unrecorded;
use crate::api_ops::{answer, DaemonEnv, Groups};
use crate::approvals::{
    aad, result_aad, state_name, Amount, ApprovalType, Filter, NewRequest, PendingFull,
    Request as ApprovalRequest, SendDisplay, State, Store, StoreError,
};
use crate::approvers::{may_decide, Refusal};
use crate::hook_calls::{CallId, Role, Used};
use crate::ops::{Conn, Ctx, VERSION};
use crate::reauth::{parse_auth_hex, Reauth, ReauthResult, Subject};
use crate::touch::{unix_now, IssueKey};
use crate::vault::VaultError;
use crate::workspace_link::Refused;
use saiife_audit::{DecisionKind, Record};
use saiife_broker::pipeline::MAY_HAVE_BEEN_SENT;
use saiife_broker::pipeline::{self, Outcome, PendingCall, StoredCall};
use saiife_ipc::msg::{
    err, err_with, ok, ErrorCode, Request, MAX_RECORD_BYTES, OP_APPROVAL_CREATE,
    OP_APPROVAL_DECIDE, OP_APPROVAL_LIST, OP_APPROVAL_SHOW, OP_GRANT_CONSUME,
};
use saiife_ipc::peer::PeerCred;
use saiife_touch::{Assertion, TouchClass, TouchError, TouchEvidence, LOCAL_RP_ID};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

/// The rule of a request still `approved` at start: the daemon stopped
/// between the approval and the end of the send, so it may have been sent. It
/// is never sent again by itself (that could send a write twice).
pub const INTERRUPTED: &str = "interrupted";
/// The rule of an approved connector request whose environment changed
/// between the ask and the send (rebound scope, or an environment no
/// longer defined): nothing is sent.
pub const ENV_CHANGED: &str = "env_changed";
/// The note of a request its requester rejected (withdrew).
pub const CANCELLED: &str = "cancelled by requester";
/// At most this many pending requests per uid; more are denied
/// (`approvals_full`), so an agent cannot flood its approvers.
pub const MAX_PENDING_PER_UID: usize = 20;

fn now() -> SystemTime {
    crate::import_backup::now()
}

/// `f` on the store, on a blocking thread. `None`: no store, or the task
/// failed.
async fn on_store<T: Send + 'static>(
    ctx: &Arc<Ctx>,
    f: impl FnOnce(&Ctx, &Store) -> T + Send + 'static,
) -> Option<T> {
    ctx.approvals.as_ref().ok()?;
    let c = Arc::clone(ctx);
    tokio::task::spawn_blocking(move || match &c.approvals {
        Ok(s) => Some(f(&c, s)),
        Err(_) => None,
    })
    .await
    .ok()
    .flatten()
}

/// Whether `uid` is listed in `[approval] approvers` (by name or a current
/// group). Lookups are the context's cached, off-thread ones; any failure
/// is no.
pub(crate) async fn is_approver(ctx: &Ctx, peer: &PeerCred) -> bool {
    // The personal broker: its own user approves (§6.10.2).
    if ctx.mode == crate::ops::Mode::Personal {
        return ctx.peer_is_own(peer);
    }
    let approvers = match ctx.policy().system {
        Some(s) => s.approval.approvers.clone(),
        None => return false,
    };
    peer_listed(ctx, peer, &approvers).await
}

/// Whether `peer` is named in `approvers` (user names and `group:<name>`
/// entries, as `[approval] approvers`). Lookups are the context's cached,
/// off-thread ones; any failure is no. Mode-blind: the caller decides what
/// the personal broker's own user is.
pub(crate) async fn peer_listed(ctx: &Ctx, peer: &PeerCred, approvers: &[String]) -> bool {
    if approvers.is_empty() {
        return false;
    }
    let Some(name) = ctx.peer_name(peer).await else {
        return false;
    };
    // Windows: a `group:` entry matches the token's groups, and a user entry the peer's
    // SID (W12). `name` is the canonical `DOMAIN\name`, which a policy's `approver`
    // never equals as text. Nothing else counts: a lookup of the name's groups would
    // count the Administrators a non-elevated admin's token holds deny-only.
    if let Some(sid) = peer.sid.as_deref() {
        let (groups, users): (Vec<&String>, Vec<&String>) =
            approvers.iter().partition(|a| a.starts_with("group:"));
        let wanted: Vec<String> = groups
            .iter()
            .filter_map(|a| a.strip_prefix("group:").map(str::to_string))
            .collect();
        if ctx.token_in_any_group(&peer.group_sids, &wanted).await {
            return true;
        }
        let users: Vec<String> = users.into_iter().cloned().collect();
        return ctx
            .token_in_any_group(std::slice::from_ref(&sid.to_string()), &users)
            .await;
    }
    let mut groups: Option<Vec<String>> = None;
    for a in approvers {
        match a.strip_prefix("group:") {
            Some(g) => {
                if groups.is_none() {
                    groups = Some(ctx.groups_of(&name).await);
                }
                if groups.iter().flatten().any(|x| x == g) {
                    return true;
                }
            }
            None if *a == name => return true,
            None => {}
        }
    }
    false
}

// ------------------------------------------------------------ create

/// The display is the request itself only when masking changed none of it
/// (step 8 already refused a body it would change, and a binary raw body
/// as `body_not_displayable`): only then may an identical pending request
/// be given back (decision 8). A body without a display (plan 15's binary
/// raw upload, should one ever reach here) is never faithful: its hash
/// alone is not what the approver reads.
fn display_is_faithful(p: &PendingCall) -> bool {
    p.operation == p.stored.operation
        && p.project == p.stored.project
        && *p.params.get() == p.stored.params
        && p.headers == p.stored.headers
        && p.body_sha256 == p.stored.body_sha256
        && (p.body_sha256.is_none() || p.body_display.is_some())
}

/// The class a new connector request is stored with: the stronger of the
/// broker's class (of the real capability) and the daemon's (of the masked
/// one), so masking can never weaken it. A name this version cannot read
/// is the strictest (`deploy`), as at decide.
fn combined_class(broker: Option<&str>, daemon: Option<&str>) -> Option<String> {
    let strictest = |n: &str| TouchClass::from_name(n).unwrap_or(TouchClass::Deploy);
    TouchClass::stronger(broker.map(strictest), daemon.map(strictest)).map(|c| c.name().to_string())
}

/// Step 8 for the daemon: seal `p`'s exact request (bound to its id), store
/// it with the masked display copy, and write its `approval`/`created`
/// record. Errs with the deny rule; nothing is left pending on an error.
pub(crate) async fn create(ctx: &Arc<Ctx>, p: &PendingCall, agent: &str) -> Result<u64, String> {
    if ctx.approvals.is_err() {
        return Err("approvals_unavailable".into());
    }
    let ttl = ctx
        .policy()
        .system
        .map(|s| s.approval.timeout)
        .unwrap_or_else(|| saiife_policy::ApprovalCfg::default().timeout);
    let exact = Zeroizing::new(
        serde_json::to_vec(&p.stored).map_err(|_| "approvals_unavailable".to_string())?,
    );
    let faithful = display_is_faithful(p);
    // Fail closed: the class comes from the environment-applied snapshot of
    // the call's env. Without a snapshot, or for a service it does not know,
    // the request cannot be classified, so nothing is stored.
    let touch_class = {
        const UNCLASSIFIED: &str = "touch_policy_unavailable";
        let policy = ctx.policy();
        let g = policy.gateway.as_deref().ok_or(UNCLASSIFIED)?;
        let cfg = &g.snapshot_for(p.stored.env.as_deref()).config;
        if !cfg.services.contains_key(&p.stored.service) {
            return Err(UNCLASSIFIED.into());
        }
        let here =
            saiife_policy::touch::class_for_call(cfg, &p.stored.service, p.capability.as_deref());
        combined_class(p.touch_class, here)
    };
    let new = NewRequest {
        uid: p.stored.uid,
        sid: p.stored.sid.clone(),
        user: p.stored.user.clone(),
        session: p.stored.session.clone(),
        agent: agent.to_string(),
        project: p.project.clone(),
        kind: ApprovalType::Connector,
        service: Some(p.stored.service.clone()),
        operation: Some(p.operation.clone()),
        capability: p.capability.clone(),
        params: p.params.clone(),
        input: None,
        grant_key: None,
        scope: None,
        ask_rule: None,
        touch_class,
        tool: None,
        host: None,
        send: SendDisplay {
            body_display: p.body_display.clone(),
            body_sha256: p.body_sha256.clone(),
            body_truncated: p.body_truncated,
            amount: p
                .amount
                .clone()
                .map(|(minor, currency)| Amount { minor, currency }),
            headers: p.headers.clone(),
            env: p.stored.env.clone(),
            env_base: p.stored.env_recorded && p.stored.env.is_none(),
            target: p.target.clone(),
            faithful,
        },
    };
    store_new(ctx, new, Some(exact), ttl).await
}

/// Step 9 of an mcp call (plan 17): seal `p`'s exact call (bound to its
/// id), store it with the masked display copy (type `mcp`: `service`
/// `mcp:<server>`, `operation` the tool, `body_display` the arguments) and
/// write its `approval`/`created` record. An identical pending request
/// gives its id back. Errs with the deny rule; nothing is left pending on
/// an error.
pub(crate) async fn create_mcp(
    ctx: &Arc<Ctx>,
    p: &crate::mcp_ops::PendingMcp,
    agent: &str,
) -> Result<u64, String> {
    if ctx.approvals.is_err() {
        return Err("approvals_unavailable".into());
    }
    let ttl = ctx
        .policy()
        .system
        .map(|s| s.approval.timeout)
        .unwrap_or_else(|| saiife_policy::ApprovalCfg::default().timeout);
    let exact = Zeroizing::new(
        serde_json::to_vec(&p.stored).map_err(|_| "approvals_unavailable".to_string())?,
    );
    let new = NewRequest {
        uid: p.stored.uid,
        sid: p.stored.sid.clone(),
        user: p.stored.user.clone(),
        session: p.stored.session.clone(),
        agent: agent.to_string(),
        project: p.project.clone(),
        kind: ApprovalType::Mcp,
        service: Some(format!("mcp:{}", p.stored.server)),
        operation: Some(p.tool.clone()),
        capability: None,
        params: Default::default(),
        input: None,
        grant_key: None,
        scope: None,
        ask_rule: None,
        touch_class: None,
        tool: None,
        host: None,
        send: SendDisplay {
            body_display: Some(p.display.clone()),
            body_sha256: Some(p.stored.arguments_sha256.clone()),
            body_truncated: p.truncated,
            amount: None,
            headers: Vec::new(),
            env: p.stored.env.clone(),
            env_base: p.stored.env_recorded && p.stored.env.is_none(),
            target: None,
            // Step 9 refused a tool name or arguments masking would change
            // (`masked_content`); the project must be unchanged too.
            // A cut display is still compared whole by its SHA-256.
            faithful: p.tool == p.stored.tool && p.project == p.stored.project,
        },
    };
    store_new(ctx, new, Some(exact), ttl).await
}

/// Store request `new` (with `exact` sealed to its id, when given) under
/// the per-uid cap and write its `approval`/`created` record. Errs with
/// the deny rule; nothing is left pending on an error.
async fn store_new(
    ctx: &Arc<Ctx>,
    new: NewRequest,
    exact: Option<Zeroizing<Vec<u8>>>,
    ttl: Duration,
) -> Result<u64, String> {
    let created = on_store(ctx, move |c, s| {
        // Store lock, then the vault's (inside `seal`): the only order.
        s.create_dedup(
            new,
            |id| match &exact {
                Some(b) => c.vault.seal(&aad(id), b).map(Some),
                None => Ok(None),
            },
            ttl,
            now(),
            Some(MAX_PENDING_PER_UID),
        )
    })
    .await;
    let r = match created {
        // The same command is already waiting: its id, no new record.
        Some(Ok((r, false))) => return Ok(r.id),
        Some(Ok((r, true))) => r,
        Some(Err(e))
            if e.get_ref()
                .is_some_and(|x| x.downcast_ref::<PendingFull>().is_some()) =>
        {
            return Err("approvals_full".into());
        }
        Some(Err(e)) => {
            let vault = e
                .get_ref()
                .and_then(|x| x.downcast_ref::<VaultError>())
                .is_some();
            if !vault {
                eprintln!("saiife: warning: cannot store an approval request: {e}");
            }
            return Err(if vault {
                "vault_unavailable"
            } else {
                "approvals_unavailable"
            }
            .into());
        }
        None => return Err("approvals_unavailable".into()),
    };
    if let Err(e) = ctx.writer.append(ctx.approval_record(&r, "created")).await {
        // No record, no request: it expires at once and nobody can approve it.
        eprintln!(
            "saiife: warning: approval #{} not recorded ({e}); expiring it",
            r.id
        );
        let id = r.id;
        on_store(ctx, move |_, s| {
            s.transition(id, &[State::Pending], State::Expired, None, None, now())
        })
        .await;
        return Err("unrecorded".into());
    }
    // A new request only (a dedupe hit returned above). It may be approved
    // from the Workspace with a touch: a hub wake-up (content-free).
    ctx.workspace.note_wake();
    ctx.notify(
        saiife_policy::Event::ApprovalCreated,
        Some(r.id),
        r.service.as_deref(),
        r.operation.as_deref(),
        Some(r.uid),
        &format!(
            "approval #{} needed: {}",
            r.id,
            crate::approvals::offhost_summary(&r)
        ),
    );
    Ok(r.id)
}

// ------------------------------------------------------------ ops

pub async fn handle(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    match req.op.as_str() {
        OP_APPROVAL_LIST => list(ctx, &conn.peer, req).await,
        OP_APPROVAL_SHOW => show(ctx, &conn.peer, req).await,
        OP_APPROVAL_DECIDE => decide(ctx, conn, req).await,
        OP_GRANT_CONSUME => {
            // The grant's call key (not its slot) and scope, as
            // `grant_consume` computes them: the co-signer checks the call.
            let used = call_fields(&req).ok().map(|f| crate::hooks::UsedGrant {
                key: crate::grants::hex(&f.key(&conn.peer)),
                project: f.key_project,
            });
            let (v, granted) = grant_consume(ctx, &conn.peer, req).await;
            conn.steps().granted = granted;
            // The co-signer lets the service's `ask` deny pass only for the
            // call this connection's grant was for (plan 21).
            if let (Some(_), Some(used)) = (granted, used) {
                ctx.hooks.granted(conn.id, used);
            }
            v
        }
        OP_APPROVAL_CREATE => {
            let v = command_create(ctx, &conn.peer, req).await;
            conn.steps().created = v
                .get("ok")
                .filter(|o| **o == Value::Bool(true))
                .and_then(|_| v.get("request"))
                .and_then(Value::as_u64);
            v
        }
        other => err(
            req.id,
            ErrorCode::UnknownOp,
            &format!("unknown op {other:?}"),
        ),
    }
}

pub(crate) fn unavailable(id: u64, ctx: &Ctx) -> Value {
    let why = match &ctx.approvals {
        Err(e) => format!("approvals are unavailable: {e}"),
        Ok(_) => "approvals are unavailable".into(),
    };
    err(id, ErrorCode::Unavailable, &why)
}

pub(crate) fn unknown(id: u64, rid: u64) -> Value {
    err(
        id,
        ErrorCode::BadRequest,
        &format!("no approval request #{rid} (or not yours)"),
    )
}

/// A request as `approval.list` / `show` give it: the file (§8.10) less
/// the sealed request and the grant key. Everything left is masked.
pub fn item(r: &ApprovalRequest) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("request_sealed");
        o.remove("grant_key");
    }
    v
}

/// The longest masked body `approval.list` keeps of a body it cuts, in
/// characters.
const LIST_BODY_CHARS: usize = 200;
/// `approval.list` gives a request whole when its body and headers take at
/// most this many bytes of JSON.
const LIST_WHOLE_BYTES: usize = 16 * 1024;
/// What all bodies and headers given whole in one list take at most: the
/// answer has to fit one sealed message to the Workspace.
const LIST_WHOLE_TOTAL: usize = 256 * 1024;

/// Whether a header of this name carries a credential, so that its value is
/// never listed. A name in doubt does: the request is then only shown in part.
fn credential_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    if n == "idempotency-key" || n == "x-idempotency-key" {
        return false;
    }
    [
        "authoriz",
        "authentic",
        "token",
        "secret",
        "passw",
        "cookie",
        "credential",
        "apikey",
        "bearer",
        "jwt",
        "signature",
    ]
    .iter()
    .any(|w| n.contains(w))
        || n.split('-')
            .any(|w| matches!(w, "auth" | "key" | "pwd" | "session" | "sig"))
}

fn json_len(v: &impl serde::Serialize) -> usize {
    serde_json::to_string(v).map_or(usize::MAX, |s| s.len())
}

/// [`item`] for `approval.list`, with `complete`: whether the approver has
/// all of the request here (`show` has the body and headers in full).
/// `room` is what is left of [`LIST_WHOLE_TOTAL`].
///
/// Complete: the body and `headers` are whole. Otherwise `incomplete` names
/// why, and `headers` is absent, so a reader that does not know `complete`
/// never finds a whole request: `body_cut` (the first [`LIST_BODY_CHARS`]
/// characters and `…`), `headers_left_out`, `header_hidden` (a credential:
/// `headers_partial` has every header as `{name, value}` or `{name, hidden:
/// true}`), `body_truncated` (stored cut), `body_not_shown` (only its hash),
/// `masked` (masking changed what is shown) and `target_not_shown`.
pub fn brief(r: &ApprovalRequest, room: &mut usize) -> Value {
    let mut v = item(r);
    let Some(o) = v.as_object_mut() else {
        return v;
    };
    o.remove("headers");
    let mut why: Vec<&str> = Vec::new();
    let size = json_len(&r.body_display).saturating_add(json_len(&r.headers));
    let fits = size <= LIST_WHOLE_BYTES.min(*room);
    if fits {
        *room -= size;
    }
    if let Some(b) = r.body_display.as_deref().filter(|_| !fits) {
        if b.chars().count() > LIST_BODY_CHARS {
            let cut: String = b.chars().take(LIST_BODY_CHARS).collect();
            o.insert("body_display".into(), format!("{cut}…").into());
            why.push("body_cut");
        }
    }
    if !fits && !r.headers.is_empty() {
        why.push("headers_left_out");
    } else if r.headers.iter().any(|(k, _)| credential_header(k)) {
        why.push("header_hidden");
        let shown = r.headers.iter().map(|(k, x)| match credential_header(k) {
            true => json!({"name": k, "hidden": true}),
            false => json!({"name": k, "value": x}),
        });
        o.insert("headers_partial".into(), shown.collect());
    }
    if r.body_truncated {
        why.push("body_truncated");
    }
    if r.body_display.is_none() && r.body_sha256.is_some() {
        why.push("body_not_shown");
    }
    // A command is stored only when its input is the exact command.
    if r.kind != ApprovalType::Command && !r.display_faithful {
        why.push("masked");
    }
    if r.kind == ApprovalType::Connector && r.target.is_none() {
        why.push("target_not_shown");
    }
    o.insert("complete".into(), why.is_empty().into());
    if why.is_empty() {
        o.insert("headers".into(), json!(r.headers));
    } else {
        o.insert("incomplete".into(), json!(why));
    }
    v
}

fn parse_state(s: &str) -> Option<State> {
    [
        State::Pending,
        State::Approved,
        State::Rejected,
        State::Expired,
        State::Sent,
        State::SendFailed,
    ]
    .into_iter()
    .find(|st| state_name(*st) == s)
}

async fn list(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> Value {
    let id = req.id;
    let mut states = Vec::new();
    match req.args.get("states") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            for s in a {
                match s.as_str().and_then(parse_state) {
                    Some(st) => states.push(st),
                    None => return err(id, ErrorCode::BadRequest, "states: unknown state"),
                }
            }
        }
        Some(_) => return err(id, ErrorCode::BadRequest, "states is a list"),
    }
    // `own: true`: only the caller's requests (`saiife status`), even for
    // an approver.
    let own = req.args.get("own").and_then(Value::as_bool) == Some(true);
    let uid = (own || !is_approver(ctx, peer).await).then_some(peer.uid);
    let sid = peer.sid.clone();
    let Some(items) = on_store(ctx, move |_, s| s.list(Filter { uid, sid, states })).await else {
        return unavailable(id, ctx);
    };
    let mut m = Map::new();
    let mut room = LIST_WHOLE_TOTAL;
    m.insert(
        "items".into(),
        Value::Array(
            items
                .iter()
                .map(|r| with_effective_class(ctx, r, brief(r, &mut room)))
                .collect(),
        ),
    );
    ok(id, m)
}

/// The approval request's id: arg `request` (a frame's own `id` is the
/// frame's, so the spec's `id` cannot be an argument).
pub(crate) fn request_id(req: &Request) -> Result<u64, Value> {
    req.args
        .get("request")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            err(
                req.id,
                ErrorCode::BadRequest,
                "takes the approval request's id in request",
            )
        })
}

/// Whether `peer` made request `r`.
fn is_requester(r: &ApprovalRequest, peer: &PeerCred) -> bool {
    crate::ops::same_principal(r.uid, r.sid.as_deref(), peer.uid, peer.sid.as_deref())
}

/// Request `rid` when `peer` may see it.
pub(crate) async fn visible(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    rid: u64,
) -> Result<Option<ApprovalRequest>, ()> {
    let r = on_store(ctx, move |_, s| s.get(rid)).await.ok_or(())?;
    match r {
        Some(r) if is_requester(&r, peer) || is_approver(ctx, peer).await => Ok(Some(r)),
        _ => Ok(None),
    }
}

async fn show(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> Value {
    let id = req.id;
    let rid = match request_id(&req) {
        Ok(r) => r,
        Err(v) => return v,
    };
    match visible(ctx, peer, rid).await {
        Err(()) => unavailable(id, ctx),
        Ok(None) => unknown(id, rid),
        Ok(Some(r)) => {
            let mut m = Map::new();
            let mut it = with_effective_class(ctx, &r, item(&r));
            // Personal mode only: where the caller can give the touch.
            if ctx.mode == crate::ops::Mode::Personal {
                if let Some(o) = it.as_object_mut().filter(|o| o.contains_key("touch_class")) {
                    o.insert(
                        "touch_where".into(),
                        touch_where(ctx, peer.uid).await.into(),
                    );
                }
            }
            m.insert("item".into(), it);
            // A base hook run asks whether its call's blocking run is live.
            // A show has no call fields: the slot is the shown request's.
            match hook_call(ctx, &req, &r.agent) {
                Ok(None) => {}
                Ok(Some(call)) => {
                    let live = is_requester(&r, peer)
                        && slot_of(&r).is_some_and(|slot| {
                            let k = CallId {
                                uid: peer.uid,
                                sid: peer.sid.clone(),
                                slot,
                                call,
                            };
                            ctx.hook_calls.is_blocking(&k, Instant::now())
                        });
                    m.insert("call_blocking".into(), live.into());
                }
                Err(v) => return v,
            }
            ok(id, m)
        }
    }
}

/// Where `uid` can give a touch: `machine` (a local security key), `phone`
/// (no local key, an attested app key) or `none` (neither; an unreadable
/// touch store or a failed lookup too: fail closed).
async fn touch_where(ctx: &Arc<Ctx>, uid: u32) -> &'static str {
    let c = Arc::clone(ctx);
    tokio::task::spawn_blocking(move || {
        if c.touch.is_unreadable() {
            return "none";
        }
        let creds = c.touch.credentials_of(uid);
        if creds
            .iter()
            .any(|c| c.kind == "fido2" && c.rp_id == saiife_touch::LOCAL_RP_ID)
        {
            "machine"
        } else if creds.iter().any(crate::touch_ops::is_attested_app_key) {
            "phone"
        } else {
            "none"
        }
    })
    .await
    .unwrap_or("none")
}

/// `v` (the [`item`] or [`brief`] of `r`) with `touch_class` the class a
/// decision needs now (D8), not only the stored one: `approval.list` and
/// `approval.show` agree.
fn with_effective_class(ctx: &Ctx, r: &ApprovalRequest, v: Value) -> Value {
    with_class(effective_class(ctx, r), v)
}

/// `v` with `touch_class`, when there is a class.
fn with_class(class: Option<TouchClass>, mut v: Value) -> Value {
    if let (Some(c), Some(o)) = (class, v.as_object_mut()) {
        o.insert("touch_class".into(), c.name().into());
    }
    v
}

/// The touch class approving `r` needs (D8): the stronger of the stored
/// class and the class under the current policy. Only connector requests
/// get a class *now*, from the environment-applied snapshot of `r.env`
/// (as `create` classifies); no gateway, an environment with no snapshot
/// or a service the snapshot does not know give none *now*, so the stored
/// class still counts: never weaker. A stored class this version cannot
/// read is the strictest (`deploy`, needs UV), never none.
pub(crate) fn effective_class(ctx: &Ctx, r: &ApprovalRequest) -> Option<TouchClass> {
    let strictest = |n: &str| TouchClass::from_name(n).unwrap_or(TouchClass::Deploy);
    let stored = r.touch_class.as_deref().map(strictest);
    let now = match r.kind {
        ApprovalType::Connector => class_now(ctx, r).map(strictest),
        ApprovalType::Command | ApprovalType::Mcp => None,
    };
    TouchClass::stronger(stored, now)
}

/// The touch class a REMOTE approval of `r` needs (the phone app or the
/// browser Workspace). A connector request: its [`effective_class`], else
/// [`TouchClass::Ask`] for a plain `ask`, so a remote approval always has
/// a verified touch. An MCP request: its `effective_class` raised to at
/// least `ask`, so a remote approval always needs user verification (a
/// class that already needs it stays); one with no class gets none (it is
/// not approved remotely), in every mode. A command request in personal
/// mode: the same, but one with no class gets `ask` too, never none, so
/// the attested phone app can approve it with user verification. In any
/// other mode a command request with no class gets none, as before. Local
/// decisions and views keep `effective_class`: a local `saiife approvals
/// approve` of a plain ask needs no touch.
pub(crate) fn remote_class(ctx: &Ctx, r: &ApprovalRequest) -> Option<TouchClass> {
    let effective = effective_class(ctx, r);
    let at_least_ask = |c| TouchClass::stronger(Some(c), Some(TouchClass::Ask)).unwrap_or(c);
    match r.kind {
        ApprovalType::Connector => effective.or(Some(TouchClass::Ask)),
        ApprovalType::Command if ctx.mode == crate::ops::Mode::Personal => {
            Some(TouchClass::stronger(effective, Some(TouchClass::Ask)).unwrap_or(TouchClass::Ask))
        }
        ApprovalType::Command | ApprovalType::Mcp => effective.map(at_least_ask),
    }
}

/// Whether `ev` may approve a command request remotely: a touch of the
/// paired phone app's key (`via` "app") with user verification, which
/// `verify` sets only for an attested key whose authData has the UV bit.
/// A browser passkey, or an app key without credible UV, does not.
pub(crate) fn command_evidence_ok(ev: &TouchEvidence) -> bool {
    ev.via == "app" && ev.user_verified
}

/// The class name of connector request `r` under the current policy.
fn class_now(ctx: &Ctx, r: &ApprovalRequest) -> Option<&'static str> {
    let policy = ctx.policy();
    let g = policy.gateway.as_deref()?;
    let snap = match r.env.as_deref() {
        Some(e) => g.by_env.get(e)?,
        None => &g.snap,
    };
    let service = r.service.as_deref()?;
    if !snap.config.services.contains_key(service) {
        return None;
    }
    saiife_policy::touch::class_for_call(&snap.config, service, r.capability.as_deref())
}

/// The re-authentication of a caller whose process start time is not
/// known: available as the real one says, but every check is an error.
pub(crate) struct NoStartTime<'a>(pub(crate) &'a dyn Reauth);

impl Reauth for NoStartTime<'_> {
    fn available(&self) -> bool {
        self.0.available()
    }
    fn off_text(&self) -> Option<&'static str> {
        self.0.off_text()
    }
    fn check(&self, _who: &Subject, _d: &str, _t: Duration) -> ReauthResult {
        ReauthResult::Error("the approver's process start time is unknown".into())
    }
}

/// The optional `auth` argument (macOS): absent or null is `None`; anything
/// but 64 lowercase hex characters is a bad request.
pub(crate) fn auth_arg(args: &Map<String, Value>) -> Result<Option<[u8; 32]>, String> {
    match args.get("auth") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => parse_auth_hex(s).map(Some),
        Some(_) => Err("auth is 64 lowercase hex characters".into()),
    }
}

/// Refuse a decision on `r` by `by`: an `approval`/`refused` record with
/// `rule`, and `forbidden` with the rule.
pub(crate) async fn refuse(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    by: &PeerCred,
    id: u64,
    rule: &str,
    why: &str,
) -> Value {
    let mut rec = decided_record(ctx, r, "refused", by);
    rec.rule = Some(rule.into());
    rec.reason = Some(why.into());
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!(
            "saiife: warning: cannot record a refused approval of #{}: {e}",
            r.id
        );
    }
    let mut m = Map::new();
    m.insert("rule".into(), rule.into());
    err_with(
        id,
        ErrorCode::Forbidden,
        &format!("refused ({rule}): {why}"),
        m,
    )
}

/// An `approval` record of `action` for `r`, decided by `by`.
fn decided_record(ctx: &Ctx, r: &ApprovalRequest, action: &str, by: &PeerCred) -> Record {
    let mut rec = ctx.approval_record(r, action);
    rec.extra.insert("by_uid".into(), by.uid.into());
    // Windows: every elevated admin's uid is 0, so `by_uid` alone names nobody.
    if let Some(sid) = &by.sid {
        rec.extra.insert("by_sid".into(), sid.clone().into());
    }
    rec
}

async fn decide(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let peer = conn.peer.clone();
    let rid = match request_id(&req) {
        Ok(r) => r,
        Err(v) => return v,
    };
    let approve = match req.args.get("action").and_then(Value::as_str) {
        Some("approve") => true,
        Some("reject") => false,
        _ => {
            return err(
                id,
                ErrorCode::BadRequest,
                "action is \"approve\" or \"reject\"",
            )
        }
    };
    let note = match req.args.get("note") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if let Err(e) = crate::approvals::check_note(s) {
                return err(id, ErrorCode::BadRequest, &e.to_string());
            }
            Some(s.clone())
        }
        Some(_) => return err(id, ErrorCode::BadRequest, "note is a string"),
    };
    let auth = match auth_arg(&req.args) {
        Ok(a) => a,
        Err(e) => return err(id, ErrorCode::BadRequest, &e),
    };
    let r = match visible(ctx, &peer, rid).await {
        Err(()) => return unavailable(id, ctx),
        Ok(None) => return unknown(id, rid),
        Ok(Some(r)) => r,
    };
    let Some(cfg) = ctx.policy().system.map(|s| s.approval.clone()) else {
        return err(
            id,
            ErrorCode::Unavailable,
            "no valid policy is loaded: nobody can approve",
        );
    };

    // A body too large to show whole is approved only knowingly. Checked
    // first: no re-authentication prompt for an approval refused anyway.
    let ack = req.args.get("ack_truncated").and_then(Value::as_bool) == Some(true);
    if approve && r.body_truncated && !ack {
        let why = if r.kind == ApprovalType::Mcp {
            "the arguments are over 4 KiB and shown cut; approve with ack_truncated (--accept-truncated)"
        } else {
            "the body is over 1 MiB and shown cut; approve with ack_truncated (--accept-truncated)"
        };
        return refuse(ctx, &r, &peer, id, "truncated_not_acknowledged", why).await;
    }

    // A touch-class approval needs a `touch` argument that is an assertion.
    // Checked before who may decide, as the acknowledgement is: no
    // re-authentication prompt for an approval refused anyway. It is
    // verified (and its challenge spent) only after that, below.
    let early_touch = match effective_class(ctx, &r).filter(|_| approve) {
        None => None,
        Some(class) => match touch_arg(&r, &req, class) {
            Ok(a) => Some(a),
            Err(e) => return touch_refused(ctx, &r, &peer, id, e).await,
        },
    };

    // The requester may always withdraw its own request: a rejection that
    // lets nothing through needs no approver and no re-authentication.
    let cancel = !approve && is_requester(&r, &peer);
    let note = if cancel {
        Some(match note {
            // (Within the note limit; a note too long for the prefix is dropped.)
            Some(n)
                if !n.is_empty() && n.len() + CANCELLED.len() + 2 <= crate::approvals::NOTE_MAX =>
            {
                format!("{CANCELLED}: {n}")
            }
            _ => CANCELLED.to_string(),
        })
    } else {
        note
    };

    // Who may decide: the daemon's own name for the peer uid, never the
    // client's; the lookups and any re-authentication off the runtime.
    let refusal = if cancel {
        None
    } else if ctx.mode == crate::ops::Mode::Personal {
        match ctx.peer_is_own(&peer) {
            true => None,
            false => Some(Refusal::NotApprover),
        }
    } else {
        match ctx.peer_name(&peer).await {
            None => Some(Refusal::NotApprover),
            Some(name) => {
                let c = Arc::clone(ctx);
                let peer = peer.clone();
                let start = conn.start_time;
                let requester = r.uid;
                let requester_sid = r.sid.clone();
                let detail = crate::approvals::reauth_detail(&r);
                tokio::task::spawn_blocking(move || {
                    // Re-authentication names the approver's process: without
                    // its start time it cannot run (fail closed).
                    let no_start = NoStartTime(c.reauth.as_ref());
                    let reauth: &dyn Reauth = match start {
                        Some(_) => c.reauth.as_ref(),
                        None => &no_start,
                    };
                    may_decide(
                        &cfg,
                        c.directory.as_ref(),
                        &name,
                        (requester, requester_sid.as_deref()),
                        reauth,
                        &peer,
                        start.unwrap_or(0),
                        c.proc.as_ref(),
                        &c.reauth_cooldowns,
                        &detail,
                        auth,
                    )
                })
                .await
                .unwrap_or_else(|e| Err(Refusal::ReauthError(e.to_string())))
                .err()
            }
        }
    };
    if let Some(why) = refusal {
        return refuse(ctx, &r, &peer, id, why.rule(), &why.to_string()).await;
    }

    // A touch-class approval needs an assertion over the challenge issued
    // for this request (`touch.begin`). A rejection or a withdrawal lets
    // nothing through and needs none. The class is taken again: a reload
    // during the re-authentication can only make it stronger (D8), and a
    // class that appeared meanwhile still needs its `touch` argument.
    let evidence = match effective_class(ctx, &r).filter(|_| approve) {
        None => None,
        Some(class) => {
            let asr = match early_touch {
                Some(a) => Ok(a),
                None => touch_arg(&r, &req, class),
            };
            match asr {
                Ok(asr) => match touch_for(ctx, &r, &peer, asr, class).await {
                    Ok(ev) => Some(ev),
                    Err(e) => return touch_refused(ctx, &r, &peer, id, e).await,
                },
                Err(e) => return touch_refused(ctx, &r, &peer, id, e).await,
            }
        }
    };

    match apply_decision(ctx, rid, approve, &peer, note, evidence.as_ref(), None).await {
        Ok(action) => {
            let mut m = Map::new();
            m.insert("request".into(), rid.into());
            m.insert("state".into(), action.into());
            ok(id, m)
        }
        Err(DecideErr::Unavailable) => unavailable(id, ctx),
        Err(DecideErr::Unknown) => unknown(id, rid),
        Err(DecideErr::Other(code, m)) => err(id, code, &m),
    }
}

/// Why [`apply_decision`] did not decide.
enum DecideErr {
    Unavailable,
    Unknown,
    Other(ErrorCode, String),
}

/// The one tail of every decision, from a local peer ([`decide`]) or the
/// Workspace ([`decide_remote`]): the store transition by `by`, the
/// `approval` record (with the touch evidence and `workspace`, when
/// given), failing an approval that is not on record, and then sending
/// (connector, MCP) or keeping the grant (command). Returns the state name.
///
/// No approval comes out of a lockdown (either scope): an approval under
/// it is refused (`lockdown`) before the state moves, so the request stays
/// pending; a rejection still goes through.
async fn apply_decision(
    ctx: &Arc<Ctx>,
    rid: u64,
    approve: bool,
    by: &PeerCred,
    note: Option<String>,
    evidence: Option<&TouchEvidence>,
    workspace: Option<Value>,
) -> Result<&'static str, DecideErr> {
    if approve {
        if let Some(l) = ctx.lockdown.get() {
            return Err(DecideErr::Other(
                ErrorCode::Lockdown,
                format!(
                    "request #{rid} cannot be approved: {}",
                    crate::lockdown::message(&l)
                ),
            ));
        }
    }
    let to = if approve {
        State::Approved
    } else {
        State::Rejected
    };
    let who = (by.uid, by.sid.clone());
    let moved = on_store(ctx, move |_, s| {
        s.transition_by(rid, &[State::Pending], to, Some(who), note, now())
    })
    .await;
    let r = match moved {
        None => return Err(DecideErr::Unavailable),
        Some(Ok(r)) => r,
        Some(Err(StoreError::WrongState {
            state,
            newly_expired,
        })) => {
            if let Some(gone) = newly_expired {
                ctx.record_expired(vec![*gone]).await;
            }
            return Err(DecideErr::Other(
                ErrorCode::BadRequest,
                format!("request #{rid} is {}", state_name(state)),
            ));
        }
        Some(Err(StoreError::Unknown)) => return Err(DecideErr::Unknown),
        Some(Err(e)) => return Err(DecideErr::Other(ErrorCode::BadRequest, e.to_string())),
    };
    let action = if approve { "approved" } else { "rejected" };
    let mut rec = decided_record(ctx, &r, action, by);
    if approve && evidence.is_none() && ctx.mode == crate::ops::Mode::Personal {
        rec.extra.insert("assurance".into(), WORKFLOW_AID.into());
    }
    let workspace_device = workspace
        .as_ref()
        .and_then(|w| w.get("device"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(w) = workspace {
        rec.extra.insert("workspace".into(), w);
    }
    if let Some(ev) = evidence {
        rec = crate::approvals::record_with_touch(rec, ev);
    }
    if let Err(e) = ctx.writer.append(rec).await {
        if approve {
            // An approval that is not on record is not acted on.
            fail(
                ctx,
                &r,
                "unrecorded",
                &format!("the approval was not recorded: {e}"),
            )
            .await;
        }
        return Err(DecideErr::Other(
            ErrorCode::Unrecorded,
            format!("request #{rid} is {action}, but its record could not be written: {e}"),
        ));
    }
    if approve && matches!(r.kind, ApprovalType::Connector | ApprovalType::Mcp) {
        let c = Arc::clone(ctx);
        let by = by.uid;
        tokio::spawn(async move { send(c, r, by).await });
    } else if approve {
        // A command: the grant is kept before the answer, so the command
        // can run as soon as the approver is told. It names the device
        // that approved (from the Workspace, or by its passkey's touch):
        // revoking that device drops it.
        let device = approving_device(ctx, workspace_device.as_deref(), evidence);
        match grant(ctx, &r, device.as_deref()).await {
            Ok(()) => {}
            Err((ErrorCode::Lockdown, why)) => {
                return Err(DecideErr::Other(
                    ErrorCode::Lockdown,
                    format!("request #{rid} is approved, but lockdown came on: {why}"),
                ))
            }
            Err((code, why)) => {
                return Err(DecideErr::Other(
                    code,
                    format!("request #{rid} is approved, but its grant could not be kept: {why}"),
                ))
            }
        }
    }
    Ok(action)
}

// ------------------------------------------------- the Workspace's decisions

/// The device owner as a peer: its uid, and on Windows the SID the
/// directory resolves for its name (none when it cannot: then the identity
/// checks fail closed, see `approvers::approver_standing`).
pub(crate) fn owner_peer(ctx: &Ctx, owner_uid: u32, owner_user: &str) -> PeerCred {
    PeerCred {
        uid: owner_uid,
        gid: owner_uid,
        pid: 0,
        sid: ctx.directory.sid_of(owner_user),
        group_sids: Vec::new(),
    }
}

/// Whether the device owner is a listed approver: the personal broker's own
/// user, else the policy's list (`peer_is_listed`, as the CLI's decision
/// does; a SID-bearing owner never matches by name alone).
fn owner_is_approver(ctx: &Ctx, owner: &PeerCred, owner_user: &str) -> bool {
    if ctx.mode == crate::ops::Mode::Personal {
        return ctx.peer_is_own(owner);
    }
    match ctx.policy().system {
        Some(s) => {
            crate::approvers::peer_is_listed(&s.approval, ctx.directory.as_ref(), owner_user, owner)
        }
        None => false,
    }
}

/// Request `rid` when the device owner may see it: its requester, or a
/// listed approver ([`owner_is_approver`]). `Err`: no store.
async fn visible_to_owner(
    ctx: &Arc<Ctx>,
    owner: &PeerCred,
    owner_user: &str,
    rid: u64,
) -> Result<Option<ApprovalRequest>, ()> {
    let r = on_store(ctx, move |_, s| s.get(rid)).await.ok_or(())?;
    Ok(r.filter(|r| is_requester(r, owner) || owner_is_approver(ctx, owner, owner_user)))
}

/// Whether the device owner may decide (approve) request `r`: the CLI's
/// identity checks (`approver_standing`), then `same_user`: `deny` refuses
/// the requester, `reauth` lets them through because the UV touch is the
/// re-authentication. The personal broker's own user decides alone.
pub(crate) fn owner_may_decide(
    ctx: &Ctx,
    owner: &PeerCred,
    owner_user: &str,
    r: &ApprovalRequest,
) -> Result<(), Refusal> {
    use crate::approvers::{approver_standing, Standing};
    if ctx.mode == crate::ops::Mode::Personal {
        return match ctx.peer_is_own(owner) {
            true => Ok(()),
            false => Err(Refusal::NotApprover),
        };
    }
    // A request with a SID against an owner whose SID cannot be resolved:
    // the owner's standing is unknown, and a name alone is never enough (it
    // is what the CLI's decision avoids), so they are no approver of it
    // (`not_approver`), whatever `same_user` says.
    if r.sid.is_some() && owner.sid.is_none() {
        return Err(Refusal::NotApprover);
    }
    let Some(cfg) = ctx.policy().system.map(|s| s.approval.clone()) else {
        return Err(Refusal::NotApprover);
    };
    match approver_standing(
        &cfg,
        ctx.directory.as_ref(),
        owner_user,
        (r.uid, r.sid.as_deref()),
        owner,
    )? {
        Standing::Other => Ok(()),
        Standing::SameUser => match cfg.same_user {
            saiife_policy::SameUser::Deny => Err(Refusal::SameUserDenied),
            saiife_policy::SameUser::Reauth => Ok(()),
        },
    }
}

/// Request `rid` as a Workspace touch would decide it: visible to the owner
/// (requester or approver), pending, and decidable by them
/// ([`owner_may_decide`]), so a doomed approval is refused before its touch
/// is spent. `Err(None)`: the store is unavailable.
pub(crate) async fn request_to_approve(
    ctx: &Arc<Ctx>,
    owner_uid: u32,
    owner_user: &str,
    rid: u64,
) -> Result<Result<ApprovalRequest, Refusal>, ApprovalLookup> {
    let peer = owner_peer(ctx, owner_uid, owner_user);
    let r = match visible_to_owner(ctx, &peer, owner_user, rid).await {
        Err(()) => return Err(ApprovalLookup::Unavailable),
        Ok(None) => return Err(ApprovalLookup::Unknown),
        Ok(Some(r)) => r,
    };
    if r.state != State::Pending {
        return Err(ApprovalLookup::NotPending);
    }
    Ok(owner_may_decide(ctx, &peer, owner_user, &r).map(|()| r))
}

/// Why [`request_to_approve`] has no request to approve.
pub(crate) enum ApprovalLookup {
    Unavailable,
    Unknown,
    NotPending,
}

/// `approval.list` from the Workspace: the pending requests the device
/// owner may decide, each masked and marked whole or not as `approval.list`
/// gives them ([`brief`]), plus `touch_class`: the class a remote approval needs
/// ([`remote_class`], so a plain ask says `ask`). A non-approver gets none; an unavailable
/// store is `unavailable`.
pub(crate) async fn list_remote(
    ctx: &Arc<Ctx>,
    owner_uid: u32,
    owner_user: &str,
) -> Result<Vec<Value>, Refused> {
    let owner = owner_peer(ctx, owner_uid, owner_user);
    let filter = Filter {
        uid: None,
        sid: None,
        states: vec![State::Pending],
    };
    let Some(items) = on_store(ctx, move |_, s| s.list(filter)).await else {
        return Err(Refused::new(
            ErrorCode::Unavailable,
            "unavailable",
            "approvals are not available on this machine",
        ));
    };
    if !owner_is_approver(ctx, &owner, owner_user) {
        return Ok(Vec::new());
    }
    let mut room = LIST_WHOLE_TOTAL;
    Ok(items
        .iter()
        .filter(|r| owner_may_decide(ctx, &owner, owner_user, r).is_ok())
        .map(|r| with_class(remote_class(ctx, r), brief(r, &mut room)))
        .collect())
}

/// The rule of a remote command approval without an attested app touch.
pub(crate) const COMMAND_NEEDS_APP: &str = "command_needs_app";
/// Why [`COMMAND_NEEDS_APP`] refused.
pub(crate) const COMMAND_NEEDS_APP_WHY: &str = "a command is approved on the machine or with the \
     paired phone app (an attested key with fingerprint or face unlock); browser passkeys \
     cannot approve commands";

/// An `approval`/`refused` record of a decision from the Workspace, and the
/// refusal that answers it.
async fn refuse_remote(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    owner: &PeerCred,
    device: &saiife_wire::device::Device,
    code: ErrorCode,
    rule: &'static str,
    why: &str,
) -> Refused {
    let mut rec = decided_record(ctx, r, "refused", owner);
    rec.extra.insert(
        "workspace".into(),
        json!({"device": device.id, "label": device.label}),
    );
    rec.rule = Some(rule.into());
    rec.reason = Some(why.into());
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!(
            "saiife: warning: cannot record a refused approval of #{}: {e}",
            r.id
        );
    }
    Refused::new(code, rule, format!("refused ({rule}): {why}"))
}

/// A decision on approval request `rid` by the Workspace device `device`
/// of `owner_user` (uid `owner_uid`), as [`decide`] makes one for a local
/// peer: the same visibility, the same identity checks
/// ([`owner_may_decide`] over `approver_standing`, which `may_decide` also
/// uses) and the same tail ([`apply_decision`]), recorded with
/// `extra.workspace = {device, label}`. An approval needs `evidence` (the
/// verified UV touch for exactly this request): it replaces the polkit
/// re-authentication of `same_user = "reauth"`. A request cut short for
/// display is not approved from the browser (it has no way to acknowledge
/// the cut). A request's own requester may withdraw it without being an
/// approver.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn decide_remote(
    ctx: &Arc<Ctx>,
    owner_uid: u32,
    owner_user: &str,
    rid: u64,
    approve: bool,
    note: Option<String>,
    evidence: Option<TouchEvidence>,
    device: &saiife_wire::device::Device,
) -> Result<Value, Refused> {
    let owner = owner_peer(ctx, owner_uid, owner_user);
    let unavailable = || {
        Refused::new(
            ErrorCode::Unavailable,
            "unavailable",
            "approvals are not available on this machine",
        )
    };
    let not_found = || {
        Refused::new(
            ErrorCode::BadRequest,
            "not_found",
            format!("no approval request #{rid} (or not yours)"),
        )
    };
    // An unknown request, and one the owner may not see, answer alike.
    let r = match visible_to_owner(ctx, &owner, owner_user, rid).await {
        Err(()) => return Err(unavailable()),
        Ok(None) => return Err(not_found()),
        Ok(Some(r)) => r,
    };
    if ctx.policy().system.is_none() {
        return Err(Refused::new(
            ErrorCode::Unavailable,
            "unavailable",
            "no valid policy is loaded: nobody can approve",
        ));
    }
    let forbid = ErrorCode::Forbidden;
    if approve && r.body_truncated {
        return Err(refuse_remote(
            ctx,
            &r,
            &owner,
            device,
            forbid,
            "truncated_not_acknowledged",
            "the request is shown cut and cannot be approved from the browser: \
             approve it with `saiife approvals approve --accept-truncated`",
        )
        .await);
    }
    // The requester may always withdraw its own request.
    let cancel = !approve && is_requester(&r, &owner);
    let note = if cancel {
        Some(match note {
            Some(n)
                if !n.is_empty() && n.len() + CANCELLED.len() + 2 <= crate::approvals::NOTE_MAX =>
            {
                format!("{CANCELLED}: {n}")
            }
            _ => CANCELLED.to_string(),
        })
    } else {
        note
    };
    if !cancel {
        if let Err(why) = owner_may_decide(ctx, &owner, owner_user, &r) {
            return Err(refuse_remote(
                ctx,
                &r,
                &owner,
                device,
                forbid,
                why.rule(),
                &why.to_string(),
            )
            .await);
        }
    }
    if approve && evidence.is_none() {
        return Err(Refused::new(
            forbid,
            "touch_required",
            format!("approving request #{rid} needs a touch"),
        ));
    }
    if approve
        && r.kind == ApprovalType::Command
        && !evidence.as_ref().is_some_and(command_evidence_ok)
    {
        return Err(refuse_remote(
            ctx,
            &r,
            &owner,
            device,
            forbid,
            COMMAND_NEEDS_APP,
            COMMAND_NEEDS_APP_WHY,
        )
        .await);
    }
    let ws = json!({"device": device.id, "label": device.label});
    match apply_decision(ctx, rid, approve, &owner, note, evidence.as_ref(), Some(ws)).await {
        Ok(action) => Ok(json!({"request": rid, "state": action})),
        Err(DecideErr::Unavailable) => Err(unavailable()),
        Err(DecideErr::Unknown) => Err(not_found()),
        Err(DecideErr::Other(code, m)) => Err(Refused::new(
            code,
            match code {
                ErrorCode::Unrecorded => "unrecorded",
                ErrorCode::Internal => "internal",
                ErrorCode::Lockdown => "lockdown",
                _ => "invalid",
            },
            m,
        )),
    }
}

/// Why [`touch_for`] did not verify a touch.
enum TouchRefused {
    /// The `touch` argument is not an assertion.
    BadRequest(String),
    /// Refused as `refuse` records it; the request stays pending.
    Refused(Refusal),
}

/// The `touch` argument of an approval of `r`, which needs a touch of
/// class `class`. Absent or null: refused (`touch_unavailable`, recorded
/// by [`touch_refused`]). Not an assertion: a bad request. Neither spends
/// the challenge: nothing was verified.
fn touch_arg(
    r: &ApprovalRequest,
    req: &Request,
    class: TouchClass,
) -> Result<Assertion, TouchRefused> {
    let rid = r.id;
    let Some(t) = req.args.get("touch").filter(|t| !t.is_null()) else {
        return Err(TouchRefused::Refused(Refusal::TouchUnavailable(format!(
            "request #{rid} needs a touch ({}) from an enrolled device",
            class.name()
        ))));
    };
    serde_json::from_value(t.clone())
        .map_err(|e| TouchRefused::BadRequest(format!("touch is not an assertion: {e}")))
}

/// The answer to a decision whose touch was refused: `bad_request`, or an
/// `approval`/`refused` record and `forbidden`. The request stays pending.
async fn touch_refused(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    peer: &PeerCred,
    id: u64,
    e: TouchRefused,
) -> Value {
    match e {
        TouchRefused::BadRequest(m) => err(id, ErrorCode::BadRequest, &m),
        TouchRefused::Refused(why) => refuse(ctx, r, peer, id, why.rule(), &why.to_string()).await,
    }
}

/// Verifies `asr`, the parsed `touch` argument of a decision on `r` (see
/// [`touch_arg`]), as a touch of class `class` by `peer`, against the live
/// `Approve(r.id)` challenge and the peer's own credentials (D6). The
/// action record is built from `r`, the request `decide` loaded, and the
/// challenge's nonce and expiry; nothing but the assertion comes from the
/// client. Once here the challenge is spent whatever the outcome; an
/// absent or unparsable `touch` never gets here, so it spends nothing.
async fn touch_for(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    peer: &PeerCred,
    asr: Assertion,
    class: TouchClass,
) -> Result<TouchEvidence, TouchRefused> {
    let rid = r.id;
    let c = Arc::clone(ctx);
    let r = r.clone();
    let uid = peer.uid;
    tokio::task::spawn_blocking(move || {
        let instance = c.touch.instance_id();
        c.touch.consume(
            &IssueKey::Approve(rid),
            uid,
            |i| crate::approvals::action_record(&r, class, instance, i.nonce, i.expires_at),
            &asr,
            LOCAL_RP_ID,
            unix_now(),
        )
    })
    .await
    .unwrap_or(Err(TouchError::Unavailable))
    .map(|(ev, _)| ev)
    .map_err(|e| TouchRefused::Refused(Refusal::from(e)))
}

// ------------------------------------------------------------ commands

/// The fields of the guard record a hook sends with `grant.consume` and
/// `approval.create` (spec §6.10.4).
struct CallFields {
    agent: String,
    /// The record's project (the cwd), shown to approvers.
    project: String,
    /// The canonical project root (arg `project`): what the key holds.
    key_project: String,
    tool: String,
    /// As the record shows it (the hook sends only whole, unmasked ones).
    input: String,
    /// SHA-256 of the exact command judged (arg `raw_sha256`).
    raw_sha256: [u8; 32],
    session: Option<String>,
    pack: Option<String>,
    rule_id: Option<String>,
}

impl CallFields {
    /// The grant key for this call by `peer`: computed here, never taken
    /// from the client.
    fn key(&self, peer: &PeerCred) -> [u8; 32] {
        if let Some(sid) = &peer.sid {
            return crate::grants::grant_key_for_sid(
                sid,
                &self.agent,
                &self.key_project,
                &self.tool,
                &self.input,
                &self.raw_sha256,
            );
        }
        crate::grants::grant_key(
            peer.uid,
            &self.agent,
            &self.key_project,
            &self.tool,
            &self.input,
            &self.raw_sha256,
        )
    }

    /// `pack/rule_id`, when the record names both.
    fn ask(&self) -> Option<String> {
        Some(format!(
            "{}/{}",
            self.pack.as_ref()?,
            self.rule_id.as_ref()?
        ))
    }
}

/// `call` of `req`: which tool call of Claude Code this hook run is for, as
/// 64 lowercase hex. `None` outside personal mode and for any other agent:
/// the argument is ignored there. The agent's name is only the caller's
/// claim, so this keeps a mistake out, not a hostile program.
fn hook_call(ctx: &Ctx, req: &Request, agent: &str) -> Result<Option<[u8; 32]>, Value> {
    if ctx.mode != crate::ops::Mode::Personal || agent != "claude" {
        return Ok(None);
    }
    let Some(v) = req.args.get("call").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    v.as_str()
        .and_then(|s| crate::grants::unhex(s).filter(|k| crate::grants::hex(k) == s))
        .map(Some)
        .ok_or_else(|| {
            err(
                req.id,
                ErrorCode::BadRequest,
                "call is 64 lowercase hex digits",
            )
        })
}

/// Whether `req` sets the flag `name`.
fn flag(req: &Request, name: &str) -> bool {
    req.args.get(name).and_then(Value::as_bool) == Some(true)
}

/// `rec` of `req`: `agent`, `project`, `tool` and `input` are strings.
fn call_fields(req: &Request) -> Result<CallFields, Value> {
    let bad = |m: &str| err(req.id, ErrorCode::BadRequest, m);
    let Some(rec) = req.args.get("rec").and_then(Value::as_object) else {
        return Err(bad("takes the guard record in rec"));
    };
    if !matches!(serde_json::to_vec(rec), Ok(b) if b.len() <= MAX_RECORD_BYTES) {
        return Err(bad(&format!("rec is larger than {MAX_RECORD_BYTES} bytes")));
    }
    let text = |k: &str| rec.get(k).and_then(Value::as_str).map(str::to_string);
    let (Some(agent), Some(project), Some(tool), Some(input)) =
        (text("agent"), text("project"), text("tool"), text("input"))
    else {
        return Err(bad("rec needs agent, project, tool and input"));
    };
    let raw_sha256 = req
        .args
        .get("raw_sha256")
        .and_then(Value::as_str)
        .and_then(crate::grants::unhex);
    let key_project = req.args.get("project").and_then(Value::as_str);
    let (Some(raw_sha256), Some(key_project)) = (raw_sha256, key_project) else {
        return Err(bad("takes raw_sha256 (64 hex) and project"));
    };
    Ok(CallFields {
        agent,
        project,
        key_project: key_project.to_string(),
        tool,
        input,
        raw_sha256,
        session: text("session"),
        pack: text("pack"),
        rule_id: text("rule_id"),
    })
}

/// An absolute path in normal form: no `.` or `..` components, no `//`,
/// no trailing `/` (except `/` itself).
fn normal_absolute(p: &str) -> bool {
    p == "/"
        || (p.starts_with('/')
            && !p.ends_with('/')
            && p[1..]
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".."))
}

/// The record's project (the cwd) must be the key's project root or lie
/// below it, at a component boundary: a grant cannot be scoped to another
/// tree than the one the command runs in. Checked lexically: the hook
/// canonicalizes both, and the daemon (another uid, `ProtectHome=`) does no
/// filesystem access here.
fn project_ok(f: &CallFields) -> bool {
    within_project(&f.project, &f.key_project)
}

/// Whether `project` (a cwd) is the project root `root` or below it, by
/// the rules of [`project_ok`]. The co-signer checks a co-signed body's
/// `cwd` against the root of the grant its hook used (plan 21).
pub(crate) fn within_project(project: &str, root: &str) -> bool {
    if cfg!(windows) {
        return windows_within(project, root);
    }
    normal_absolute(project)
        && normal_absolute(root)
        && std::path::Path::new(project).starts_with(root)
}

/// No `.` or `..` component in `p`, past a device prefix (`\\?\`, `\\.\`, `\??\`).
fn windows_no_dots(p: &str) -> bool {
    let body = [r"\\?\", r"\\.\", r"\??\", "//?/", "//./"]
        .iter()
        .find_map(|pre| p.strip_prefix(pre))
        .unwrap_or(p);
    body.split(['\\', '/']).all(|c| c != "." && c != "..")
}

/// [`project_ok`] on Windows, where the hook sends `std::fs::canonicalize`'s paths
/// (`\\?\C:\…`). Both sides are read by the guard's Windows path rules (W6): the verbatim
/// prefix goes, the drive letter is one case and `\` and `/` are one separator, so the same
/// directory compares equal however it was spelled. Neither may be relative or hold a `.`
/// or `..`, and neither may be one the rules cannot read. A UNC or device path is taken only
/// as exactly the project root: a share or device is never "below" a root here.
fn windows_within(project: &str, root: &str) -> bool {
    use saiifeguard::canon::PathVars;
    use saiifeguard::winpath;
    if !windows_no_dots(project) || !windows_no_dots(root) {
        return false;
    }
    let vars = PathVars::new();
    let (Ok(p), Ok(r)) = (
        winpath::read(project, None, &vars),
        winpath::read(root, None, &vars),
    ) else {
        // A device path (`\\?\Volume{…}`) has no form: only itself, spelled the same.
        let device = |s: &str| s.starts_with(r"\\?\") || s.starts_with(r"\\.\");
        return device(project) && project == root;
    };
    if p.starts_with("//") || r.starts_with("//") {
        return p == r;
    }
    let base = r.trim_end_matches('/');
    p == r
        || p.strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Lockdown `all` answers every hook step with `lockdown`: no grant is
/// used up and no request made while it is on.
fn locked_down(ctx: &Ctx, id: u64) -> Option<Value> {
    ctx.lockdown
        .get()
        .filter(|l| l.scope == saiife_broker::pipeline::LockScope::All)
        .map(|l| err(id, ErrorCode::Lockdown, &crate::lockdown::message(&l)))
}

/// Any lockdown, `all` or `connectors`, answers `lockdown`.
fn locked_down_any(ctx: &Ctx, id: u64) -> Option<Value> {
    ctx.lockdown
        .get()
        .map(|l| err(id, ErrorCode::Lockdown, &crate::lockdown::message(&l)))
}

/// `grant.consume {rec}`: use up the caller's grant for this exact call.
/// `{granted: true, approval}` once; `{granted: false}` when there is
/// none (or it lapsed). A failure to save the use is an error: the call
/// is not allowed. The second value is the approval granted, if any.
///
/// A grant is for one tool call. Claude Code may run two saiife hooks for it
/// (`crate::hook_calls`): with `call` the other run of the same call gets the
/// same answer, once. `blocking: true` says this is the blocking entry's run,
/// and `live: true` (from that run only) that it is certain Claude Code blocks
/// the call when it fails; the answer's `call_blocking` says whether such a
/// run is known for this call.
async fn grant_consume(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> (Value, Option<u64>) {
    let id = req.id;
    let f = match call_fields(&req) {
        Ok(f) => f,
        Err(v) => return (v, None),
    };
    // Any lockdown (`connectors` too): no grant is used while it is on.
    if let Some(v) = locked_down_any(ctx, id) {
        return (v, None);
    }
    if !project_ok(&f) {
        let mut m = Map::new();
        m.insert("rule".into(), "project_mismatch".into());
        return (
            err_with(
                id,
                ErrorCode::Denied,
                "project_mismatch: the project is not the cwd or above it",
                m,
            ),
            None,
        );
    }
    // The grant's slot: this call in this folder and session.
    let key = crate::grants::slot_key(&f.key(peer), &f.project, f.session.as_deref());
    let call = match hook_call(ctx, &req, &f.agent) {
        Ok(c) => c.map(|call| CallId {
            uid: peer.uid,
            sid: peer.sid.clone(),
            slot: key,
            call,
        }),
        Err(v) => return (v, None),
    };
    let role = match flag(&req, "blocking") {
        true => Role::Blocking,
        false => Role::Base,
    };
    let mut m = Map::new();
    // Held until the use is remembered: the call's other run waits here.
    let mut turn = None;
    let mut epoch = 0;
    if let Some(k) = &call {
        turn = Some(ctx.hook_calls.turn().await);
        epoch = ctx.hook_calls.epoch();
        let at = Instant::now();
        if role == Role::Blocking && flag(&req, "live") {
            ctx.hook_calls.note_blocking(k, at);
        }
        m.insert(
            "call_blocking".into(),
            ctx.hook_calls.is_blocking(k, at).into(),
        );
        let same = match ctx.hook_calls.take_used(k, role, at) {
            Used::No => None,
            Used::Same(approval) => Some(Some(approval)),
            Used::Spent => Some(None),
        };
        if let Some(same) = same {
            // Lockdown may have come on since the check above.
            if let Some(v) = locked_down_any(ctx, id) {
                return (v, None);
            }
            m.insert("granted".into(), same.is_some().into());
            if let Some(a) = same {
                m.insert("approval".into(), a.into());
            }
            return (ok(id, m), same);
        }
    }
    let c = Arc::clone(ctx);
    let used = tokio::task::spawn_blocking(move || c.grants.consume(&key, now()))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
    // Lockdown came on during the use: the grant is spent, the call is
    // still refused.
    if let (Ok(Some(_)), Some(v)) = (&used, locked_down_any(ctx, id)) {
        return (v, None);
    }
    let granted = match used {
        Ok(Some(approval)) => {
            // The use is on record before the call is allowed.
            if let Err(e) = ctx
                .writer
                .append(grant_used_record(ctx, peer, approval, &f).await)
                .await
            {
                let v = err(
                    id,
                    ErrorCode::Unrecorded,
                    &format!("the use of approval #{approval} could not be recorded: {e}"),
                );
                return (v, None);
            }
            if let Some(k) = &call {
                ctx.hook_calls
                    .note_used(k, role, approval, epoch, Instant::now());
            }
            m.insert("granted".into(), true.into());
            m.insert("approval".into(), approval.into());
            Some(approval)
        }
        Ok(None) => {
            m.insert("granted".into(), false.into());
            None
        }
        Err(e) => {
            let v = err(
                id,
                ErrorCode::Unavailable,
                &format!("the command grants are unavailable: {e}"),
            );
            return (v, None);
        }
    };
    drop(turn);
    (ok(id, m), granted)
}

/// The `approval`/`grant_used` record of approval `approval`, used by
/// `peer` for call `f`.
async fn grant_used_record(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    approval: u64,
    f: &CallFields,
) -> Record {
    let stored = on_store(ctx, move |_, s| s.get(approval)).await.flatten();
    let mut rec = match &stored {
        Some(r) => ctx.approval_record(r, "grant_used"),
        None => {
            let mut rec = ctx.record("approval", &f.input);
            rec.extra.insert("action".into(), "grant_used".into());
            rec.extra.insert("id".into(), approval.into());
            rec.extra.insert("approval".into(), approval.into());
            rec.extra.insert("type".into(), "command".into());
            rec.uid = Some(peer.uid);
            rec.sid = peer.sid.clone();
            rec.agent = f.agent.clone();
            rec.project = f.project.clone();
            rec
        }
    };
    rec.decision = DecisionKind::Allow;
    rec
}

/// Refuse an `approval.create` with `rule` (`not_ask`,
/// `ask_rule_mismatch`): an `approval`/`refused` record (no request is
/// made) and `denied` with the rule.
async fn refuse_create(
    ctx: &Arc<Ctx>,
    peer: &PeerCred,
    id: u64,
    f: &CallFields,
    rule: &str,
    why: &str,
) -> Value {
    let mut rec = ctx.record("approval", &f.input);
    rec.uid = Some(peer.uid);
    rec.sid = peer.sid.clone();
    rec.user = ctx.peer_name(peer).await;
    rec.agent = f.agent.clone();
    rec.project = f.project.clone();
    rec.session = f.session.clone();
    rec.decision = DecisionKind::Deny;
    rec.pack = f.pack.clone();
    rec.rule = Some(rule.into());
    rec.reason = Some(why.into());
    rec.extra.insert("action".into(), "refused".into());
    rec.extra.insert("type".into(), "command".into());
    if let Some(r) = &f.rule_id {
        rec.extra.insert("rule_id".into(), r.clone().into());
    }
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!("saiife: warning: cannot record a refused command request: {e}");
    }
    let mut m = Map::new();
    m.insert("rule".into(), rule.into());
    err_with(id, ErrorCode::Denied, &format!("{rule}: {why}"), m)
}

/// `approval.create {rec}`: a command request for a call a `[guard] ask`
/// rule denied (`pack` and `rule_id` in `rec` name it), keyed for the
/// caller's uid. `{request}`; the request counts toward the per-uid cap.
/// With `call` ([`grant_consume`]) both hook runs of one tool call get one
/// request, whatever became of it since the first asked.
async fn command_create(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> Value {
    let id = req.id;
    let f = match call_fields(&req) {
        Ok(f) => f,
        Err(v) => return v,
    };
    let Some(sys) = ctx.policy().system else {
        return err(id, ErrorCode::Unavailable, "no valid policy is loaded");
    };
    let asked = f.ask().is_some_and(|a| sys.guard.ask.contains(&a));
    if !asked {
        return refuse_create(
            ctx,
            peer,
            id,
            &f,
            "not_ask",
            "the call's rule is not in [guard] ask",
        )
        .await;
    }
    if let Some(v) = locked_down(ctx, id) {
        return v;
    }
    if !project_ok(&f) {
        return refuse_create(
            ctx,
            peer,
            id,
            &f,
            "project_mismatch",
            "the project is not the cwd or above it",
        )
        .await;
    }
    // The shown input must be the exact command: never ask an approver
    // about one the grant could not be used for.
    let shown: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(f.input.as_bytes()).into();
    if shown != f.raw_sha256 {
        return refuse_create(
            ctx,
            peer,
            id,
            &f,
            "raw_mismatch",
            "the input is not the exact command (sha256 differs)",
        )
        .await;
    }
    // The claimed rule must deny the submitted command itself.
    let (pack, rule_id, input) = (
        f.pack.clone().unwrap_or_default(),
        f.rule_id.clone().unwrap_or_default(),
        f.input.clone(),
    );
    // A user pack's rule is checked against the pack file the daemon holds.
    let user = sys.user_packs.iter().find(|u| u.id == pack).cloned();
    let matches = tokio::task::spawn_blocking(move || match user {
        Some(u) => {
            let src = [saiifeguard::userpack::UserSrc {
                source: &u.path,
                text: &u.text,
            }];
            saiifeguard::userpack::load_user_packs_cached(
                &src,
                saiifeguard::canon::PathStyle::host(),
                saiifeguard::profile::Profile::Host,
            )
            .ok()
            .and_then(|v| v.into_iter().next())
            .is_some_and(|p| saiifeguard::builtins::pack_rule_denies(&p, &rule_id, &input))
        }
        None => saiifeguard::builtins::builtin_rule_denies(&pack, &rule_id, &input),
    })
    .await
    .unwrap_or(false);
    if !matches {
        return refuse_create(
            ctx,
            peer,
            id,
            &f,
            "ask_rule_mismatch",
            "the claimed [guard] ask rule does not deny this command",
        )
        .await;
    }
    if ctx.approvals.is_err() {
        return unavailable(id, ctx);
    }
    let call = match hook_call(ctx, &req, &f.agent) {
        Ok(c) => c.map(|call| CallId {
            uid: peer.uid,
            sid: peer.sid.clone(),
            slot: crate::grants::slot_key(&f.key(peer), &f.project, f.session.as_deref()),
            call,
        }),
        Err(v) => return v,
    };
    // Held until the request is linked: the call's other run waits here.
    let mut turn = None;
    if let Some(k) = &call {
        turn = Some(ctx.hook_calls.turn().await);
        if let Some(rid) = ctx.hook_calls.linked(k, Instant::now()) {
            let mut m = Map::new();
            m.insert("request".into(), rid.into());
            return ok(id, m);
        }
    }
    let touch_class = personal_command_class(ctx, peer).await.map(str::to_string);
    let new = NewRequest {
        uid: peer.uid,
        sid: peer.sid.clone(),
        user: ctx.peer_name(peer).await.unwrap_or_default(),
        session: f.session.clone(),
        agent: f.agent.clone(),
        project: f.project.clone(),
        kind: ApprovalType::Command,
        service: None,
        operation: None,
        capability: None,
        params: Default::default(),
        input: Some(f.input.clone()),
        grant_key: Some(crate::grants::hex(&f.key(peer))),
        scope: Some(f.key_project.clone()),
        ask_rule: f.ask(),
        touch_class,
        tool: Some(f.tool.clone()),
        host: Some(crate::signals::hostname()),
        send: SendDisplay::default(),
    };
    let made = store_new(ctx, new, None, sys.approval.timeout).await;
    if let (Some(k), Ok(rid)) = (&call, &made) {
        ctx.hook_calls.link(k, *rid, Instant::now());
    }
    drop(turn);
    match made {
        Ok(rid) => {
            let mut m = Map::new();
            m.insert("request".into(), rid.into());
            ok(id, m)
        }
        Err(rule) => {
            let code = match rule.as_str() {
                "approvals_full" => ErrorCode::Denied,
                "unrecorded" => ErrorCode::Unrecorded,
                _ => ErrorCode::Unavailable,
            };
            let mut m = Map::new();
            m.insert("rule".into(), rule.clone().into());
            err_with(
                id,
                code,
                &format!("{rule}: no approval request was made"),
                m,
            )
        }
    }
}

/// The touch class a personal broker's command request needs (first-run
/// phase 2): a touch on the own user's enrolled key (`egress:external`: no
/// PIN; the command reaches the real system) when one is enrolled, else
/// none, and then its approval is a workflow aid, not a boundary
/// ([`WORKFLOW_AID`]). A touch store that cannot be read, or a lookup that
/// fails, counts as a key: the touch is required and the approval is
/// refused visibly, never let through without one (fail closed). Locked
/// mode: none (its approvers re-authenticate).
async fn personal_command_class(ctx: &Arc<Ctx>, peer: &PeerCred) -> Option<&'static str> {
    if ctx.mode != crate::ops::Mode::Personal {
        return None;
    }
    let c = Arc::clone(ctx);
    let uid = peer.uid;
    let enrolled = tokio::task::spawn_blocking(move || {
        c.touch.is_unreadable() || !c.touch.credentials_of(uid).is_empty()
    })
    .await
    // Cannot tell: ask for the touch (an approval then needs one).
    .unwrap_or(true);
    enrolled.then_some(TouchClass::EgressExternal.name())
}

/// What a personal broker's approval without a touch is, on its record and
/// on the approve screen: any program running as the user could approve.
pub const WORKFLOW_AID: &str = "workflow aid, not a boundary";

/// The grant slot of command request `r`: its call key (`grant_key`)
/// bound to its folder (`project`, the cwd) and session
/// (`grants::slot_key`). The only way the daemon finds a request's grant
/// (keep, revoke). `None` when the request has no valid grant key: no
/// grant (fail closed).
fn slot_of(r: &ApprovalRequest) -> Option<[u8; 32]> {
    let call = r.grant_key.as_deref().and_then(crate::grants::unhex)?;
    Some(crate::grants::slot_key(
        &call,
        &r.project,
        r.session.as_deref(),
    ))
}

/// Keep the grant of approved command request `r` for `[approval]
/// grant_ttl`, then move it to `sent` (its record says so). A grant that
/// cannot be kept is `send_failed` (`grants_unavailable`); one kept while
/// lockdown came on is revoked and `send_failed` (`lockdown`, see
/// [`revoke_if_locked_down`]). `Err`: the code to answer and why.
/// The Workspace device an approval came from: the one that sent it
/// (`from`), else the device whose passkey made the touch. `None`: no
/// device approved (a local approval without a device's touch).
fn approving_device(
    ctx: &Ctx,
    from: Option<&str>,
    evidence: Option<&TouchEvidence>,
) -> Option<String> {
    if let Some(d) = from {
        return Some(d.to_string());
    }
    let cred = &evidence?.credential_id;
    ctx.workspace
        .devices()
        .into_iter()
        .find(|d| d.touch_credentials.iter().any(|c| c == cred))
        .map(|d| d.id)
}

async fn grant(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    device: Option<&str>,
) -> Result<(), (ErrorCode, String)> {
    let Some(key) = slot_of(r) else {
        let why = "the request has no valid grant key";
        fail(ctx, r, "grant_invalid", why).await;
        return Err((ErrorCode::Internal, why.into()));
    };
    let ttl = ctx
        .policy()
        .system
        .map(|s| s.approval.grant_ttl)
        .unwrap_or_else(|| saiife_policy::ApprovalCfg::default().grant_ttl);
    let c = Arc::clone(ctx);
    let rid = r.id;
    let by = device.map(str::to_string);
    let kept = tokio::task::spawn_blocking(move || {
        c.grants.insert_by(key, rid, now() + ttl, by.as_deref())
    })
    .await
    .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
    match kept {
        Ok(()) => {
            revoke_if_locked_down(ctx, r, key).await?;
            if let Some(d) = device {
                revoke_if_device_revoked(ctx, r, key, d).await?;
            }
            let none = Detail {
                rule: None,
                reason: None,
                limit: None,
                status: None,
                resp_bytes: None,
                asked_via: None,
            };
            finish(ctx, r, State::Sent, None, none).await;
            Ok(())
        }
        Err(e) => {
            let why = format!("the grant could not be saved: {e}");
            fail(ctx, r, "grants_unavailable", &why).await;
            Err((ErrorCode::Internal, why))
        }
    }
}

/// After the grant of `r` is kept in its slot `key` ([`slot_of`]),
/// lockdown is checked again: one that came on since [`apply_decision`] checked (and possibly after it
/// dropped every grant) revokes it, and `r` fails with rule `lockdown`.
/// Lockdown drops grants after its flag is set, and this runs after the
/// grant is in, so no grant outlives a lockdown either way. A revocation
/// that cannot be saved is gone from memory all the same.
async fn revoke_if_locked_down(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    key: [u8; 32],
) -> Result<(), (ErrorCode, String)> {
    let Some(l) = ctx.lockdown.get() else {
        return Ok(());
    };
    let c = Arc::clone(ctx);
    let revoked = match tokio::task::spawn_blocking(move || c.grants.revoke(&key)).await {
        Ok(r) => r,
        // The blocking task did not finish: revoke here (fail closed).
        Err(_) => ctx.grants.revoke(&key),
    };
    if let Err(e) = revoked {
        eprintln!(
            "saiife: warning: the grant of approval #{} is revoked, but that could not be saved: {e}",
            r.id
        );
    }
    let why = crate::lockdown::message(&l);
    fail(ctx, r, "lockdown", &why).await;
    Err((ErrorCode::Lockdown, why))
}

/// After the grant of `r` is kept in its slot `key`, the device that
/// approved is checked again: one revoked since (its revoke may have
/// dropped its grants before this one was in) revokes the grant, and `r`
/// fails with rule `device_revoked`. The revoke marks the device before it
/// drops grants, and this runs after the grant is in, so no grant of a
/// revoked device outlives the revoke either way.
async fn revoke_if_device_revoked(
    ctx: &Arc<Ctx>,
    r: &ApprovalRequest,
    key: [u8; 32],
    device: &str,
) -> Result<(), (ErrorCode, String)> {
    // Devices are never deleted, and an approval names only a device the
    // Workspace checked (or whose passkey made the touch): one revoked.
    let revoked = ctx
        .workspace
        .device(device)
        .is_some_and(|d| d.state == saiife_wire::device::DeviceState::Revoked);
    if !revoked {
        return Ok(());
    }
    if let Err(e) = ctx.grants.revoke(&key) {
        eprintln!(
            "saiife: warning: the grant of approval #{} is revoked, but that could not be saved: {e}",
            r.id
        );
    }
    let why = format!("device {device} was revoked; approve the request again");
    fail(ctx, r, "device_revoked", &why).await;
    Err((ErrorCode::Forbidden, why))
}

// ------------------------------------------------------------ send

/// Approved -> SendFailed with `rule`, a result saying so (when it can be
/// sealed) and the `approval`/`send_failed` record.
async fn fail(ctx: &Arc<Ctx>, r: &ApprovalRequest, rule: &str, message: &str) {
    let result = failure_result(rule, message);
    finish(
        ctx,
        r,
        State::SendFailed,
        Some(result),
        rule_record(rule, message),
    )
    .await;
}

fn failure_result(rule: &str, message: &str) -> Value {
    json!({"ok": false, "error": "denied", "rule": rule, "message": message})
}

/// [`failure_result`] for a command: saiife sent nothing (`sent: false`).
fn command_failed(rule: &str, message: &str) -> Value {
    let mut v = failure_result(rule, message);
    v["sent"] = false.into();
    v["reason"] = message.into();
    v
}

/// What the `send_failed` / `sent` record carries besides the action.
struct Detail {
    rule: Option<String>,
    reason: Option<String>,
    limit: Option<String>,
    status: Option<u16>,
    resp_bytes: Option<usize>,
    /// How the request came in (`cli`, `http`).
    asked_via: Option<String>,
}

fn rule_record(rule: &str, message: &str) -> Detail {
    Detail {
        rule: Some(rule.into()),
        reason: Some(message.into()),
        limit: None,
        status: None,
        resp_bytes: None,
        asked_via: None,
    }
}

/// Seal `v` as the result of `rid` and keep it. A sealed result over the
/// store's cap is replaced by a small `result_too_large` one (`true`).
fn keep_result(
    c: &Ctx,
    s: &Store,
    rid: u64,
    v: &Value,
    status: Option<u16>,
    resp_bytes: Option<usize>,
) -> bool {
    let seal = |v: &Value| {
        let bytes = Zeroizing::new(serde_json::to_vec(v).unwrap_or_default());
        c.vault.seal(&result_aad(rid), &bytes)
    };
    // Store calls hold the store's lock only inside; the vault's is taken
    // and released in `seal`, never around a store call.
    let mut too_large = false;
    let sealed = match seal(v) {
        Ok(sealed) if sealed.len() > s.result_cap() => {
            too_large = true;
            eprintln!(
                "saiife: warning: the result of approval #{rid} ({} bytes sealed) is over the store's cap of {} bytes; keeping a note instead",
                sealed.len(),
                s.result_cap()
            );
            seal(&json!({"ok": false, "error": "result_too_large",
                "message": "the result was too large to keep",
                "status": status, "resp_bytes": resp_bytes}))
        }
        other => other,
    };
    let problem = match sealed {
        Ok(sealed) => s
            .put_result(rid, sealed, now())
            .err()
            .map(|e| format!("cannot keep the result of #{rid}: {e}")),
        Err(e) => Some(format!("cannot seal the result of #{rid}: {e}")),
    };
    if let Some(p) = problem {
        eprintln!("saiife: warning: {p}");
        result_unavailable(s, rid);
    }
    too_large
}

/// Mark `rid`'s result as not kept (best effort: a store that cannot be
/// written leaves no result either way).
fn result_unavailable(s: &Store, rid: u64) {
    if let Err(e) = s.mark_result_unavailable(rid) {
        eprintln!("saiife: warning: cannot note that the result of #{rid} is unavailable: {e}");
    }
}

/// What the requester gets for a result that could not be kept. The state is
/// all that is left to say whether a connector request went out.
fn unavailable_result(state: State) -> Value {
    let then = match state {
        State::Sent => "the request was sent",
        _ => MAY_HAVE_BEEN_SENT,
    };
    json!({"ok": false, "error": "result_unavailable",
        "message": format!("the result could not be kept (it could not be sealed or written); {then}")})
}

/// Store the sealed result (if any), move to `to`, and write the record
/// of the state the store actually holds.
async fn finish(ctx: &Arc<Ctx>, r: &ApprovalRequest, to: State, result: Option<Value>, d: Detail) {
    let rid = r.id;
    let (status, resp_bytes) = (d.status, d.resp_bytes);
    let stored = on_store(ctx, move |c, s| {
        let too_large = result
            .as_ref()
            .is_some_and(|v| keep_result(c, s, rid, v, status, resp_bytes));
        let moved = s.transition(rid, &[State::Approved], to, None, None, now());
        let now_held = match &moved {
            Ok(r) => Some(r.clone()),
            Err(_) => s.get(rid),
        };
        (moved.map(|_| ()), now_held, too_large)
    })
    .await;
    let (moved, held, too_large) = match stored {
        Some(x) => x,
        None => (Err(StoreError::Unknown), None, false),
    };
    if let Err(e) = &moved {
        eprintln!(
            "saiife: warning: approval #{rid} could not be marked {}: {e}",
            state_name(to)
        );
    }
    let r = held.unwrap_or_else(|| r.clone());
    // The record says what the store holds: `sent` / `send_failed` once
    // moved; otherwise the intended action, with the state still held.
    let action = match r.state {
        State::Sent | State::SendFailed => state_name(r.state),
        _ => state_name(to),
    };
    let mut rec = ctx.approval_record(&r, action);
    rec.rule = d.rule;
    rec.reason = d.reason;
    if r.state != to {
        rec.extra
            .insert("stored_state".into(), state_name(r.state).into());
        rec.rule = Some("store_failed".into());
        rec.reason = Some(format!(
            "the request could not be marked {}; it is {}",
            state_name(to),
            state_name(r.state)
        ));
    }
    if action == "send_failed" || r.state != to {
        rec.decision = DecisionKind::Deny;
    }
    if let Some(l) = d.limit {
        rec.extra.insert("limit".into(), l.into());
    }
    if let Some(s) = d.status {
        rec.extra.insert("status".into(), s.into());
    }
    if let Some(v) = d.asked_via {
        rec.extra.insert("asked_via".into(), v.into());
    }
    if too_large {
        rec.extra.insert("result_too_large".into(), true.into());
        rec.extra.insert("resp_bytes".into(), json!(resp_bytes));
    }
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!("saiife: warning: cannot record approval #{rid} {action}: {e}");
    }
}

/// The sealed call `stored` is the one request `r`'s approver signed
/// (WYSIWYS): the same uid and service, the body hash the touch's action
/// record bound (`body_sha256`) and the target it showed. The send then
/// sends only bytes that hash to it, only to that target
/// (`pipeline::send_approved`), so a body or target changed after the
/// approval is refused, never sent.
fn stored_matches(
    r: &ApprovalRequest,
    stored: &StoredCall,
) -> Result<(), (&'static str, &'static str)> {
    if stored.uid != r.uid {
        return Err((
            "stored_request_invalid",
            "the stored request is another uid's",
        ));
    }
    if r.service.as_deref() != Some(stored.service.as_str()) {
        return Err((
            "stored_request_invalid",
            "the stored request is another service's",
        ));
    }
    if stored.body_sha256 != r.body_sha256 {
        return Err((
            "body_changed",
            "the stored body is not the one the approver was shown",
        ));
    }
    // A display the approver read as the request itself is the sealed
    // call's: operation, params, headers, project and environment.
    if r.display_faithful
        && (r.operation.as_deref() != Some(stored.operation.as_str())
            || r.params != stored.params
            || r.headers != stored.headers
            || r.project != stored.project
            || r.env != stored.env)
    {
        return Err((
            "stored_request_invalid",
            "the stored request is not the one the approver was shown",
        ));
    }
    // A shown target is the sealed one; the send then goes only there.
    if r.target.is_some() && stored.target != r.target {
        return Err((
            "target_changed",
            "the stored target is not the one the approver was shown",
        ));
    }
    Ok(())
}

/// Send approved request `r` (spec §6.10.1 step 4): only the sealed stored
/// request, under the policy in force now (decision 2). A stop waits for
/// it like any connector call.
pub(crate) async fn send(ctx: Arc<Ctx>, r: ApprovalRequest, by: u32) {
    let _busy = ctx.calls.enter();
    let rid = r.id;
    let opened = on_store(&ctx, move |c, s| {
        let sealed = s.sealed_request(rid).ok_or(VaultError::Crypto)?;
        // The store's lock is released: now the vault's.
        c.vault.open_sealed(&aad(rid), &sealed)
    })
    .await;
    let exact =
        match opened {
            Some(Ok(b)) => b,
            Some(Err(_)) => return fail(
                &ctx,
                &r,
                "vault_unavailable",
                "the stored request cannot be opened (vault unavailable or the request altered)",
            )
            .await,
            None => {
                return fail(
                    &ctx,
                    &r,
                    "approvals_unavailable",
                    "the approval store is unavailable",
                )
                .await
            }
        };
    if r.kind == ApprovalType::Mcp {
        return send_mcp(Arc::clone(&ctx), r, by, exact).await;
    }
    let Ok(stored) = serde_json::from_slice::<StoredCall>(&exact) else {
        return fail(
            &ctx,
            &r,
            "stored_request_invalid",
            "the stored request cannot be read",
        )
        .await;
    };
    drop(exact);
    if let Err((rule, why)) = stored_matches(&r, &stored) {
        return fail(&ctx, &r, rule, why).await;
    }
    let (g, env_name, groups) = match send_env(
        &ctx,
        (&stored.user, r.sid.as_deref()),
        stored.env.as_deref(),
        stored.env_recorded,
    )
    .await
    {
        Ok(x) => x,
        Err((rule, message)) => return fail(&ctx, &r, rule, message).await,
    };
    let snap = g.snapshot_for(env_name.as_deref());
    let env = DaemonEnv {
        ctx: &ctx,
        config: &snap.config,
        groups,
        agent: r.agent.clone(),
    };
    let up = ctx.upstream.as_ref().ok();
    let (call, outcome, trace) =
        pipeline::send_approved(&stored, snap, &g.catalog, &ctx.limiter, &env, up).await;
    let asked_via = stored.via.clone();
    drop(stored);
    if let Outcome::Limited { limit } = &outcome {
        ctx.notify_limit(
            r.uid,
            r.service.as_deref().unwrap_or(""),
            r.operation.as_deref().unwrap_or(""),
            limit,
        );
    }

    // The connector record of the send: `via = approval`, linked by id,
    // with how the request first came in.
    let mut rec = pipeline::record(&call, snap, &trace, &outcome, &r.agent, VERSION);
    rec.extra.insert("approval".into(), rid.into());
    rec.extra.insert("approved_by".into(), by.into());
    rec.extra
        .insert("asked_via".into(), asked_via.clone().into());
    let recorded = ctx.writer.append(rec).await;

    let detail = Detail {
        rule: match &outcome {
            Outcome::Denied { rule } => Some(rule.clone()),
            _ => None,
        },
        reason: match &outcome {
            Outcome::UpstreamFailed { reason } => Some(format!("upstream failed: {reason}")),
            Outcome::Limited { limit } => Some(format!("limit reached: {limit}")),
            _ => None,
        },
        limit: match &outcome {
            Outcome::Limited { limit } => Some(limit.to_string()),
            _ => None,
        },
        status: trace.status,
        resp_bytes: trace.resp_bytes,
        asked_via: Some(asked_via),
    };
    let sent = matches!(outcome, Outcome::Done { .. }) || outcome.is_post_send_deny();
    let to = if sent { State::Sent } else { State::SendFailed };
    let arrived = crate::api_ops::may_have_arrived(&outcome);
    let mut result = answer(0, outcome);
    if let Some(o) = result.as_object_mut() {
        o.remove("id");
    }
    if let Err(e) = recorded {
        // As for a direct call: an unrecorded result is withheld.
        result = json!({"ok": false, "error": "unrecorded",
            "message": unrecorded(&e, arrived)});
    }
    finish(&ctx, &r, to, Some(result), detail).await;
}

/// The policy, environment and groups an approved request of `user` is
/// sent under, chosen as for a new call: locked mode takes the scope's
/// environment as it is now, developer mode the one the request was asked
/// under (`env`). An approved request is sent under the environment it was
/// asked under or not at all (`env_changed`): locked mode refuses a scope
/// rebound to another environment (or from the base config to one) since
/// the ask, developer mode an environment no longer defined (never the
/// base config instead). Only a request sealed before the environment was
/// recorded (`env_recorded` false, no `env`) is not checked. `sid` is the
/// requester's on Windows, for a scope that names it (see [`Groups::of`]).
/// `Err` is the failure's rule and message.
async fn send_env(
    ctx: &Arc<Ctx>,
    (user, sid): (&str, Option<&str>),
    env: Option<&str>,
    env_recorded: bool,
) -> Result<SendEnv, (&'static str, &'static str)> {
    let state = ctx.policy();
    let Some(g) = state.gateway.clone() else {
        return Err(("policy_invalid", "no valid policy is loaded"));
    };
    let groups = if user.is_empty() {
        Vec::new()
    } else {
        ctx.groups_of(user).await
    };
    let groups = Groups::of(ctx, &g, user, sid, groups).await;
    let mode = crate::api_ops::gateway_mode(ctx);
    let env_name = match g.select_env(mode, &groups, user, env) {
        Ok((e, _)) => e.map(str::to_string),
        Err(_) => {
            return Err((
                crate::ops::UNKNOWN_ENV_RULE,
                "the scope's environment has no policy snapshot",
            ))
        }
    };
    if (env_recorded || env.is_some()) && env_name.as_deref() != env {
        let message = match mode {
            saiife_policy::Mode::Locked => {
                "the scope's environment changed since the request was asked"
            }
            saiife_policy::Mode::Developer => {
                "the environment the request was asked under is no longer defined"
            }
        };
        return Err((ENV_CHANGED, message));
    }
    Ok((g, env_name, groups))
}

/// What [`send_env`] chose: the policy, the environment and the groups.
type SendEnv = (Arc<crate::ops::GatewayPolicy>, Option<String>, Groups);

/// [`send`] for an mcp request: the sealed `StoredMcpCall`, re-run through
/// steps 3–8 under the policy in force now, then sent through the daemon's
/// tool caller. Its `connector` record has `via = approval`.
async fn send_mcp(ctx: Arc<Ctx>, r: ApprovalRequest, by: u32, exact: Zeroizing<Vec<u8>>) {
    use crate::mcp_ops::{self, McpOutcome, StoredMcpCall};
    let rid = r.id;
    let Ok(stored) = serde_json::from_slice::<StoredMcpCall>(&exact) else {
        return fail(
            &ctx,
            &r,
            "stored_request_invalid",
            "the stored request cannot be read",
        )
        .await;
    };
    drop(exact);
    let service = format!("mcp:{}", stored.server);
    if stored.uid != r.uid || r.service.as_deref() != Some(service.as_str()) {
        return fail(
            &ctx,
            &r,
            "stored_request_invalid",
            "the stored request is another uid's or another server's",
        )
        .await;
    }
    let (g, env_name, groups) = match send_env(
        &ctx,
        (&stored.user, r.sid.as_deref()),
        stored.env.as_deref(),
        stored.env_recorded,
    )
    .await
    {
        Ok(x) => x,
        Err((rule, message)) => return fail(&ctx, &r, rule, message).await,
    };
    let snap = g.snapshot_for(env_name.as_deref());
    let tools = Arc::clone(&ctx.tool_caller);
    let (call, outcome, trace) = mcp_ops::send_approved(
        &ctx,
        tools.as_ref(),
        &stored,
        r.body_sha256.as_deref(),
        snap,
        &groups,
        &r.agent,
    )
    .await;
    let asked_via = stored.via.clone();
    drop(stored);
    if let McpOutcome::Limited { limit } = &outcome {
        ctx.notify_limit(
            r.uid,
            r.service.as_deref().unwrap_or(""),
            r.operation.as_deref().unwrap_or(""),
            limit,
        );
    }
    // The connector record of the send: `via = approval`, linked by id,
    // with how the call first came in.
    let mut rec = mcp_ops::mcp_record(&call, snap, &trace, &outcome, &r.agent, VERSION);
    rec.extra.insert("approval".into(), rid.into());
    rec.extra.insert("approved_by".into(), by.into());
    rec.extra
        .insert("asked_via".into(), asked_via.clone().into());
    let recorded = ctx.writer.append(rec).await;
    let detail = Detail {
        rule: match &outcome {
            McpOutcome::Denied { rule } => Some(rule.clone()),
            _ => None,
        },
        reason: match &outcome {
            McpOutcome::UpstreamFailed { reason } => Some(format!("upstream failed: {reason}")),
            McpOutcome::Limited { limit } => Some(format!("limit reached: {limit}")),
            _ => None,
        },
        limit: match &outcome {
            McpOutcome::Limited { limit } => Some(limit.to_string()),
            _ => None,
        },
        status: None,
        resp_bytes: trace.resp_bytes,
        asked_via: Some(asked_via),
    };
    let to = if matches!(outcome, McpOutcome::Done { .. }) {
        State::Sent
    } else {
        State::SendFailed
    };
    let arrived = mcp_ops::may_have_arrived(&outcome);
    let mut result = mcp_ops::answer(0, outcome);
    if let Some(o) = result.as_object_mut() {
        o.remove("id");
    }
    if let Err(e) = recorded {
        // As for a direct call: an unrecorded result is withheld.
        result = json!({"ok": false, "error": "unrecorded",
            "message": unrecorded(&e, arrived)});
    }
    finish(&ctx, &r, to, Some(result), detail).await;
}

/// At start: every request still `approved` was interrupted between its
/// approval and its send. Each becomes `send_failed` (`rule =
/// interrupted`) with a result saying so; it is never sent by itself. Nothing
/// on disk tells whether a request went out before the stop, so its result and
/// record say that it may have. saiife sends nothing for a command: that result
/// carries `sent: false`.
/// Returns the `approval`/`send_failed` records, for the start records.
pub fn reconcile_interrupted(ctx: &Ctx) -> Vec<Record> {
    let Ok(store) = &ctx.approvals else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in store.list(Filter {
        uid: None,
        sid: None,
        states: vec![State::Approved],
    }) {
        // A command's grant may or may not have been kept: revoke it, so
        // the command needs a new approval.
        if r.kind == ApprovalType::Command {
            if let Some(key) = slot_of(&r) {
                if let Err(e) = ctx.grants.revoke(&key) {
                    eprintln!(
                        "saiife: warning: cannot save the revoked grant of #{}: {e}",
                        r.id
                    );
                }
            }
        }
        let command = r.kind == ApprovalType::Command;
        let message = if command {
            "saiife stopped before it finished keeping this approval: the approval is revoked, and the command needs a new approval".to_string()
        } else {
            format!(
                "saiife stopped between the approval and the end of the send; {MAY_HAVE_BEEN_SENT}"
            )
        };
        let result = if command {
            command_failed(INTERRUPTED, &message)
        } else {
            failure_result(INTERRUPTED, &message)
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&result).unwrap_or_default());
        let kept = ctx
            .vault
            .seal(&result_aad(r.id), &bytes)
            .map_err(|_| ())
            .and_then(|sealed| store.put_result(r.id, sealed, now()).map_err(|_| ()));
        if kept.is_err() {
            result_unavailable(store, r.id);
        }
        match store.transition(
            r.id,
            &[State::Approved],
            State::SendFailed,
            None,
            None,
            now(),
        ) {
            Ok(r) => {
                eprintln!(
                    "saiife: warning: approval #{} was interrupted: {message}",
                    r.id
                );
                let mut rec = ctx.approval_record(&r, "send_failed");
                rec.decision = DecisionKind::Deny;
                rec.rule = Some(INTERRUPTED.into());
                rec.reason = Some(message);
                out.push(rec);
            }
            Err(e) => eprintln!(
                "saiife: warning: cannot settle interrupted approval #{}: {e}",
                r.id
            ),
        }
    }
    out
}

// ------------------------------------------------------------ results

/// What a requester learns about its request.
pub(crate) enum ResultView {
    /// No such request, or not the caller's.
    Unknown,
    /// Pending or approved (being sent).
    Waiting(State),
    /// Decided: `rejected`, `expired`, `sent` or `send_failed`, with the
    /// stored result (the api.call answer) of a send while it is kept.
    Done { state: State, result: Option<Value> },
}

/// Request `rid` as `uid` may see it: the requester only (decision 4).
/// `Err` when the store is unavailable.
pub(crate) async fn result_for(
    ctx: &Arc<Ctx>,
    uid: u32,
    sid: Option<&str>,
    rid: u64,
) -> Result<ResultView, ()> {
    let sid = sid.map(str::to_string);
    let got = on_store(ctx, move |c, s| {
        let r = s.get(rid)?;
        if !crate::ops::same_principal(r.uid, r.sid.as_deref(), uid, sid.as_deref()) {
            return None;
        }
        let done = matches!(r.state, State::Sent | State::SendFailed);
        let result = done
            .then(|| s.get_result(rid))
            .flatten()
            .and_then(|sealed| c.vault.open_sealed(&result_aad(rid), &sealed).ok())
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .or_else(|| {
                (done && r.result_ref.as_deref() == Some(crate::approvals::RESULT_UNAVAILABLE))
                    .then(|| unavailable_result(r.state))
            });
        // saiife sends nothing for a command, whatever became of the reason.
        let failed = r.state == State::SendFailed;
        let reason_lost = |v: &Value| v["error"] == "result_unavailable";
        let result =
            if r.kind == ApprovalType::Command && failed && result.as_ref().is_none_or(reason_lost)
            {
                Some(command_failed(
                    "send_failed",
                    "the approval could not be used: the command needs a new approval",
                ))
            } else {
                result
            };
        Some((r, result))
    })
    .await
    .ok_or(())?;
    let Some((r, result)) = got else {
        return Ok(ResultView::Unknown);
    };
    Ok(match r.state {
        // Past its expiry but not swept yet: expired all the same.
        State::Pending if r.expires <= crate::approvals::ts(now()) => ResultView::Done {
            state: State::Expired,
            result: None,
        },
        State::Pending | State::Approved => ResultView::Waiting(r.state),
        state => ResultView::Done { state, result },
    })
}

/// `api.result {id}`: `{id, state}` while it waits or once it was rejected
/// or expired, plus `result` (the answer `api.call` would have given) once
/// it was sent or failed to send.
pub(crate) async fn api_result(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> Value {
    let id = req.id;
    let rid = match request_id(&req) {
        Ok(r) => r,
        Err(v) => return v,
    };
    let view = match result_for(ctx, peer.uid, peer.sid.as_deref(), rid).await {
        Ok(v) => v,
        Err(()) => return unavailable(id, ctx),
    };
    let mut m = Map::new();
    m.insert("request".into(), rid.into());
    match view {
        ResultView::Unknown => return unknown(id, rid),
        ResultView::Waiting(s) => {
            m.insert("state".into(), state_name(s).into());
        }
        ResultView::Done { state, result } => {
            m.insert("state".into(), state_name(state).into());
            if let Some(r) = result {
                m.insert("result".into(), r);
            }
        }
    }
    ok(id, m)
}

#[cfg(test)]
mod requester_tests {
    use super::*;

    fn peer(uid: u32, sid: Option<&str>) -> PeerCred {
        PeerCred {
            uid,
            gid: 0,
            pid: 1,
            sid: sid.map(str::to_string),
            group_sids: Vec::new(),
        }
    }

    fn request(uid: u32, sid: Option<&str>) -> ApprovalRequest {
        serde_json::from_value(json!({
            "id": 1, "created": "c", "expires": "e", "uid": uid, "sid": sid, "user": "u",
            "session": null, "agent": "a", "project": "p", "type": "connector",
            "service": null, "operation": null, "capability": null, "params": {},
            "input": null, "grant_key": null, "state": "pending"
        }))
        .unwrap()
    }

    const A: &str = "S-1-5-21-1-2-3-1001";
    const B: &str = "S-1-5-21-1-2-3-1002";

    /// `visible` and withdraw: another admin, with the same uid 0, did not make it.
    #[test]
    fn the_requester_is_a_sid_on_windows() {
        let r = request(0, Some(A));
        assert!(is_requester(&r, &peer(0, Some(A))));
        assert!(!is_requester(&r, &peer(0, Some(B))));
        // The same SID elevated later: same person, another label.
        assert!(is_requester(&r, &peer(0x4000_0001, Some(A))));
    }

    /// A label collision is no identity either.
    #[test]
    fn a_shared_label_is_not_the_requester() {
        let r = request(0x4000_0001, Some(A));
        assert!(!is_requester(&r, &peer(0x4000_0001, Some(B))));
    }

    /// What a Windows hook sends (`std::fs::canonicalize`) matches its project however
    /// each side is spelled; a sibling with the same prefix does not.
    #[test]
    fn a_hook_shaped_windows_path_matches_its_project() {
        let root = r"\\?\C:\Users\a\p";
        for cwd in [
            r"\\?\C:\Users\a\p",
            r"\\?\C:\Users\a\p\sub\dir",
            r"C:\Users\a\p\sub",
            r"\\?\c:\Users\a\p\sub",
            "C:/Users/a/p/sub",
        ] {
            assert!(windows_within(cwd, root), "{cwd}");
        }
        assert!(windows_within(r"\\?\C:\Users\a\p\sub", r"c:\Users\a\p"));
        assert!(windows_within(r"\\?\C:\w\x", r"\\?\C:\"));
        for cwd in [r"\\?\C:\Users\a\pp", r"\\?\C:\Users\a", r"\\?\D:\Users\a\p"] {
            assert!(!windows_within(cwd, root), "{cwd}");
        }
    }

    #[test]
    fn dots_and_relative_windows_paths_are_refused() {
        let root = r"\\?\C:\Users\a\p";
        for cwd in [
            r"\\?\C:\Users\a\p\..\q",
            r"\\?\C:\Users\a\p\sub\..",
            r"C:\Users\a\p\.\sub",
            r"p\sub",
            r"sub",
            r"C:p\sub",
            "",
        ] {
            assert!(!windows_within(cwd, root), "{cwd:?}");
        }
        // A `..` in the root lets nothing in either.
        assert!(!windows_within(r"\\?\C:\Users\x", r"\\?\C:\Users\a\.."));
        assert!(!windows_within(r"\\?\C:\Users\a\p", r"Users\a\p"));
    }

    /// A share or a device is a project only as itself, never as a root with paths below.
    #[test]
    fn unc_and_device_windows_paths_only_as_themselves() {
        let unc = r"\\?\UNC\server\share\p";
        assert!(windows_within(unc, unc));
        assert!(windows_within(r"\\server\share\p", unc));
        assert!(!windows_within(r"\\?\UNC\server\share\p\sub", unc));
        assert!(!windows_within(unc, r"\\?\C:\"));
        assert!(!windows_within(r"\\?\C:\p", unc));
        let dev = r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\p";
        assert!(windows_within(dev, dev));
        assert!(!windows_within(&format!(r"{dev}\sub"), dev));
        assert!(!windows_within(dev, r"\\?\C:\"));
        assert!(!windows_within(r"\\.\PhysicalDrive0", r"\\?\C:\"));
        assert!(!windows_within(r"\\?\C:\p", r"\\.\PhysicalDrive0"));
    }

    #[test]
    fn unix_requesters_stay_uids() {
        let r = request(1000, None);
        assert!(is_requester(&r, &peer(1000, None)));
        assert!(!is_requester(&r, &peer(1001, None)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use saiife_broker::mask::Masker;
    use serde_json::json;

    fn pending(body_display: Option<&str>, body_sha256: Option<&str>) -> PendingCall {
        let stored: StoredCall = serde_json::from_value(json!({
            "uid": 1000, "user": "u", "session": null, "project": "/p",
            "service": "s3_ask", "operation": "s3.put_object",
            "params": {"bucket": "reports", "key": "logo.png"},
            "body_b64": null, "body_sha256": body_sha256, "headers": [],
            "overlay": null, "via": "cli",
        }))
        .unwrap();
        PendingCall {
            operation: stored.operation.clone(),
            capability: None,
            params: Masker::new(&[]).mask_params(&stored.params),
            project: stored.project.clone(),
            body_display: body_display.map(str::to_string),
            body_truncated: false,
            body_sha256: body_sha256.map(str::to_string),
            amount: None,
            headers: vec![],
            target: None,
            touch_class: None,
            stored,
        }
    }

    /// A connector request shown whole, with `more` over it.
    fn listed(more: Value) -> ApprovalRequest {
        let mut v = json!({
            "id": 1, "created": "c", "expires": "e", "uid": 1000, "user": "u",
            "session": null, "agent": "a", "project": "/p", "type": "connector",
            "service": "git", "operation": "push", "capability": null,
            "params": {"branch": "main"}, "input": null, "grant_key": null,
            "state": "pending", "request_sealed": "c2VhbGVk", "decided_by": null,
            "note": null, "result_ref": null, "body_display": "{\"a\":1}",
            "body_sha256": "ab".repeat(32), "headers": [["X-Run", "1"]],
            "target": "POST https://git.example/push", "display_faithful": true,
        });
        for (k, x) in more.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::from_value(v).unwrap()
    }

    fn brief_of(more: Value) -> Value {
        brief(&listed(more), &mut { LIST_WHOLE_TOTAL })
    }

    /// Nothing is cut or hidden: the list has the whole request and says so.
    #[test]
    fn list_gives_a_whole_request_and_says_so() {
        let body = "é".repeat(5000);
        let v = brief_of(json!({"body_display": body}));
        assert_eq!(v["complete"], true, "{v}");
        assert_eq!(v["body_display"], body);
        assert_eq!(v["headers"], json!([["X-Run", "1"]]));
        assert!(v.get("incomplete").is_none(), "{v}");
        assert!(v.get("headers_partial").is_none(), "{v}");
        assert!(v.get("request_sealed").is_none(), "{v}");
        // A request with no headers says that it has none.
        let v = brief_of(json!({"headers": []}));
        assert_eq!((&v["complete"], &v["headers"]), (&json!(true), &json!([])));
        // An MCP request has no target of its own.
        let v = brief_of(json!({"type": "mcp", "headers": [], "target": null}));
        assert_eq!(v["complete"], true, "{v}");
    }

    /// Whatever is cut, hidden or unknown is named, and `headers` is then
    /// absent: a reader that knows only `headers` sees no whole request.
    #[test]
    fn list_marks_every_request_that_is_not_whole() {
        let long = "x".repeat(LIST_WHOLE_BYTES);
        for (more, why) in [
            (
                json!({"body_display": long, "headers": []}),
                json!(["body_cut"]),
            ),
            (
                json!({"body_display": long}),
                json!(["body_cut", "headers_left_out"]),
            ),
            (
                json!({"headers": [["X-Run", long]]}),
                json!(["headers_left_out"]),
            ),
            (json!({"body_truncated": true}), json!(["body_truncated"])),
            (json!({"body_display": null}), json!(["body_not_shown"])),
            (json!({"display_faithful": false}), json!(["masked"])),
            (json!({"target": null}), json!(["target_not_shown"])),
            (
                json!({"type": "mcp", "headers": [], "display_faithful": false}),
                json!(["masked"]),
            ),
        ] {
            let v = brief_of(more);
            assert_eq!(v["complete"], false, "{why}");
            assert_eq!(v["incomplete"], why);
            assert!(v.get("headers").is_none(), "{why}");
        }
        // A cut body keeps the form older readers know as cut.
        let v = brief_of(json!({"body_display": long}));
        assert_eq!(v["body_display"], format!("{}…", "x".repeat(200)));
    }

    /// The value of a header that carries a credential is never listed; its
    /// name is, marked, beside the other headers.
    #[test]
    fn list_hides_credential_header_values() {
        let v = brief_of(json!({"headers": [
            ["X-Run", "1"], ["Authorization", "v-hide-1"], ["X-Api-Key", "v-hide-2"],
        ]}));
        assert_eq!(v["complete"], false, "{v}");
        assert_eq!(v["incomplete"], json!(["header_hidden"]));
        assert!(v.get("headers").is_none(), "{v}");
        assert_eq!(
            v["headers_partial"],
            json!([
                {"name": "X-Run", "value": "1"},
                {"name": "Authorization", "hidden": true},
                {"name": "X-Api-Key", "hidden": true},
            ])
        );
        assert!(!v.to_string().contains("v-hide"), "{v}");
        for n in [
            "authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "X-Auth",
            "X-Auth-Key",
            "X-GitHub-Token",
            "PRIVATE-TOKEN",
            "X-Client-Secret",
            "X-Amz-Signature",
            "apikey",
            "X_Api_Key",
            "X-Session-Id",
            "X-Password",
            "Ocp-Apim-Subscription-Key",
        ] {
            assert!(credential_header(n), "{n}");
        }
        for n in [
            "Accept",
            "Content-Type",
            "Idempotency-Key",
            "X-Reason",
            "If-Match",
        ] {
            assert!(!credential_header(n), "{n}");
        }
    }

    /// The whole list stays bounded: a request past the bound is cut and
    /// marked, and a small one is still whole.
    #[test]
    fn list_bounds_its_whole_requests_together() {
        let big = listed(json!({"body_display": "x".repeat(LIST_WHOLE_BYTES - 100)}));
        let mut room = LIST_WHOLE_TOTAL;
        let all: Vec<Value> = (0..40).map(|_| brief(&big, &mut room)).collect();
        let whole = all.iter().filter(|v| v["complete"] == true).count();
        assert_eq!(whole, LIST_WHOLE_TOTAL / LIST_WHOLE_BYTES);
        assert_eq!(
            all[39]["incomplete"],
            json!(["body_cut", "headers_left_out"])
        );
        let small = brief(&listed(json!({"headers": []})), &mut 0);
        assert_eq!(small["complete"], true, "{small}");
    }

    /// WYSIWYS at send: the sealed call is sent only when its body hash is
    /// the one the approval's action record bound (and its uid and
    /// service are the request's). A body changed after the touch is
    /// refused as `body_changed`.
    #[test]
    fn send_binds_the_signed_body_hash() {
        let sha = "ab".repeat(32);
        let p = pending(Some("{}"), Some(&sha));
        let mut r: ApprovalRequest = serde_json::from_value(json!({
            "id": 1, "created": "c", "expires": "e", "uid": 1000, "user": "u",
            "session": null, "agent": "a", "project": "/p", "type": "connector",
            "service": "s3_ask", "operation": "s3.put_object", "capability": null,
            "params": {}, "input": null, "grant_key": null, "state": "approved",
            "request_sealed": null, "decided_by": null, "note": null,
            "body_display": "{}", "body_sha256": sha,
        }))
        .unwrap();
        assert_eq!(stored_matches(&r, &p.stored), Ok(()));
        // The touch signed this hash (its action record's `body_sha256`).
        let rec = crate::approvals::action_record(
            &r,
            saiife_touch::TouchClass::Deploy,
            [0; 16],
            [0; 32],
            0,
        );
        assert_eq!(rec.fields["body_sha256"], sha);
        // A changed body: the sealed call's hash differs from the signed one.
        let mut changed = p.stored.clone();
        changed.body_sha256 = Some("cd".repeat(32));
        assert_eq!(stored_matches(&r, &changed).unwrap_err().0, "body_changed");
        changed.body_sha256 = None;
        assert_eq!(stored_matches(&r, &changed).unwrap_err().0, "body_changed");
        let mut other = p.stored.clone();
        other.service = "other".into();
        assert_eq!(
            stored_matches(&r, &other).unwrap_err().0,
            "stored_request_invalid"
        );
        other = p.stored.clone();
        other.uid = 1001;
        assert_eq!(
            stored_matches(&r, &other).unwrap_err().0,
            "stored_request_invalid"
        );
        // A faithful display is the sealed call itself.
        r.display_faithful = true;
        r.params = p.stored.params.clone();
        assert_eq!(stored_matches(&r, &p.stored), Ok(()));
        let mut edited = p.stored.clone();
        edited.params.insert("key".into(), "other.png".into());
        assert_eq!(
            stored_matches(&r, &edited).unwrap_err().0,
            "stored_request_invalid"
        );
        edited = p.stored.clone();
        edited.headers.push(("x-a".into(), "1".into()));
        assert_eq!(
            stored_matches(&r, &edited).unwrap_err().0,
            "stored_request_invalid"
        );
        // The shown target is the sealed one.
        let t = "PUT https://reports.s3.eu-west-1.amazonaws.com/{key}";
        r.target = Some(t.into());
        let mut sealed = p.stored.clone();
        sealed.target = Some(t.into());
        assert_eq!(stored_matches(&r, &sealed), Ok(()));
        sealed.target = Some("PUT https://evil.example/{key}".into());
        assert_eq!(stored_matches(&r, &sealed).unwrap_err().0, "target_changed");
        sealed.target = None;
        assert_eq!(stored_matches(&r, &sealed).unwrap_err().0, "target_changed");
        r.target = None;
        r.body_sha256 = None;
        assert_eq!(stored_matches(&r, &p.stored).unwrap_err().0, "body_changed");
    }

    /// The stored class is the stronger of the broker's and the daemon's;
    /// an unreadable name is the strictest.
    #[test]
    fn combined_class_is_the_stronger() {
        assert_eq!(combined_class(None, None), None);
        assert_eq!(
            combined_class(Some("deploy"), None).as_deref(),
            Some("deploy")
        );
        assert_eq!(
            combined_class(None, Some("deploy")).as_deref(),
            Some("deploy")
        );
        assert_eq!(
            combined_class(Some("egress:external"), Some("deploy")).as_deref(),
            Some("deploy")
        );
        assert_eq!(
            combined_class(Some("deploy"), Some("egress:external")).as_deref(),
            Some("deploy")
        );
        assert_eq!(
            combined_class(Some("egress:external"), None).as_deref(),
            Some("egress:external")
        );
        assert_eq!(
            combined_class(Some("future"), None).as_deref(),
            Some("deploy")
        );
    }

    /// Plan 15's binary raw body meets plan 17's dedupe: a body the
    /// approver is not shown is never faithful, so it is never deduped.
    #[test]
    fn body_without_display_is_never_faithful() {
        let h = "ab".repeat(32);
        assert!(display_is_faithful(&pending(Some("text upload"), Some(&h))));
        assert!(display_is_faithful(&pending(None, None)));
        assert!(!display_is_faithful(&pending(None, Some(&h))));
    }

    /// A connector call to a `deploy`-marked operation is stored with its
    /// touch class; an unmarked one with none.
    #[tokio::test]
    async fn connector_create_sets_the_class() {
        let d = tempfile::tempdir().unwrap();
        let (mut ctx, _join) = crate::ops::test_ctx(d.path(), crate::ops::Mode::Locked, 0);
        let store = crate::approvals::Store::open(&d.path().join("approvals")).unwrap();
        let key = d.path().join("vault-key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(
            &key,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        let v = crate::vault::open(&key, &d.path().join("vault").join("vault.bin"));
        assert!(matches!(v, crate::vault::VaultState::Ready(_)));
        let c = Arc::get_mut(&mut ctx).unwrap();
        c.approvals = Ok(store);
        c.vault = crate::vault::Shared::new(v);
        let cfg: saiife_policy::SystemConfig = toml::from_str(
            "version = 2\nlocked = true\n[services.s3_ask]\nconnector = \"s3\"\n\
             deploy = [\"objects:write\"]\n",
        )
        .unwrap();
        let g = crate::ops::GatewayPolicy::build(
            &cfg,
            &[],
            saiife_broker::Catalog::default(),
            saiife_policy::Mode::Locked,
        )
        .unwrap();
        *ctx.policy.lock().unwrap() = crate::ops::PolicyState {
            ok: true,
            system: Some(Arc::new(cfg)),
            gateway: Some(Arc::new(g)),
            ..crate::ops::PolicyState::invalid(0)
        };
        assert_eq!(ctx.workspace.wakes(), 0);
        let mut marked = pending(None, None);
        marked.capability = Some("objects:write".into());
        let id = create(&ctx, &marked, "claude").await.unwrap();
        let r = ctx.approvals.as_ref().unwrap().get(id).unwrap();
        assert_eq!(r.touch_class.as_deref(), Some("deploy"));
        // A new request raises one content-free hub wake-up; the same one
        // again (deduped) raises none.
        assert_eq!(ctx.workspace.wakes(), 1);
        let again = create(&ctx, &marked, "claude").await.unwrap();
        assert_eq!(again, id);
        assert_eq!(ctx.workspace.wakes(), 1);

        let mut plain = pending(Some("other"), None);
        plain.capability = Some("objects:read".into());
        let id = create(&ctx, &plain, "claude").await.unwrap();
        let r = ctx.approvals.as_ref().unwrap().get(id).unwrap();
        assert_eq!(r.touch_class, None);

        // An unparsable or missing capability on a deploy-marked service is
        // the strictest class, never none.
        for cap in [Some("not a capability"), None] {
            let mut bad = pending(Some("third"), None);
            bad.capability = cap.map(str::to_string);
            let id = create(&ctx, &bad, "claude").await.unwrap();
            let r = ctx.approvals.as_ref().unwrap().get(id).unwrap();
            assert_eq!(r.touch_class.as_deref(), Some("deploy"), "{cap:?}");
        }

        // Final review Minor 2: the masked capability classifies weaker
        // than the real one (the masker rewrote its qualifier); the broker's
        // class of the real one still counts.
        let mut masked = pending(Some("fourth"), None);
        masked.capability = Some("objects:read".into());
        masked.touch_class = Some("deploy");
        let id = create(&ctx, &masked, "claude").await.unwrap();
        let r = ctx.approvals.as_ref().unwrap().get(id).unwrap();
        assert_eq!(r.touch_class.as_deref(), Some("deploy"));

        // A service the snapshot does not know cannot be classified.
        let before = ctx
            .approvals
            .as_ref()
            .unwrap()
            .list(crate::approvals::Filter::default())
            .len();
        let mut unknown = pending(Some("fourth"), None);
        unknown.stored.service = "nope".into();
        let e = create(&ctx, &unknown, "claude").await.unwrap_err();
        assert_eq!(e, "touch_policy_unavailable");
        assert_eq!(
            ctx.approvals
                .as_ref()
                .unwrap()
                .list(crate::approvals::Filter::default())
                .len(),
            before
        );
    }

    /// No gateway snapshot: the request is refused and nothing is stored.
    #[tokio::test]
    async fn connector_create_without_a_gateway_refuses() {
        let d = tempfile::tempdir().unwrap();
        let (mut ctx, _join) = crate::ops::test_ctx(d.path(), crate::ops::Mode::Locked, 0);
        let store = crate::approvals::Store::open(&d.path().join("approvals")).unwrap();
        Arc::get_mut(&mut ctx).unwrap().approvals = Ok(store);
        let e = create(&ctx, &pending(None, None), "claude")
            .await
            .unwrap_err();
        assert_eq!(e, "touch_policy_unavailable");
        assert!(ctx
            .approvals
            .as_ref()
            .unwrap()
            .list(crate::approvals::Filter::default())
            .is_empty());
    }

    #[test]
    fn auth_arg_is_optional_hex() {
        let a = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(auth_arg(&a(json!({}))), Ok(None));
        assert_eq!(auth_arg(&a(json!({"auth": null}))), Ok(None));
        assert_eq!(
            auth_arg(&a(json!({"auth": "0f".repeat(32)}))),
            Ok(Some([0x0f; 32]))
        );
        for bad in [json!("0F".repeat(32)), json!("ab"), json!(7), json!([1])] {
            assert!(auth_arg(&a(json!({ "auth": bad }))).is_err(), "{bad}");
        }
    }

    /// Windows' withdraw through `decide`, with peers that carry a SID as the pipe's do:
    /// another SID with the same label 0 does not see the request and cannot withdraw
    /// it; the requester's SID can. The end-to-end half is windows_daemon.rs's
    /// `the_requester_withdraws_its_own_request`.
    #[tokio::test]
    async fn another_sid_with_the_same_label_cannot_withdraw() {
        const A: &str = "S-1-5-21-1-2-3-1001";
        const B: &str = "S-1-5-21-1-2-3-1002";
        let d = tempfile::tempdir().unwrap();
        let (mut ctx, _join) = crate::ops::test_ctx(d.path(), crate::ops::Mode::Locked, 0);
        let store = crate::approvals::Store::open(&d.path().join("approvals")).unwrap();
        Arc::get_mut(&mut ctx).unwrap().approvals = Ok(store);
        let cfg: saiife_policy::SystemConfig =
            toml::from_str("version = 2\nlocked = true\n").unwrap();
        *ctx.policy.lock().unwrap() = crate::ops::PolicyState {
            system: Some(Arc::new(cfg)),
            ..crate::ops::PolicyState::invalid(0)
        };
        let new = NewRequest {
            uid: 0,
            sid: Some(A.into()),
            user: "a".into(),
            session: None,
            agent: "claude".into(),
            project: "/w".into(),
            kind: ApprovalType::Command,
            service: None,
            operation: None,
            capability: None,
            params: Default::default(),
            input: Some("git push --force".into()),
            grant_key: None,
            scope: None,
            ask_rule: None,
            touch_class: None,
            tool: None,
            host: None,
            send: SendDisplay::default(),
        };
        let rid = ctx
            .approvals
            .as_ref()
            .unwrap()
            .create(new, |_| Ok(None), Duration::from_secs(600), now())
            .unwrap()
            .id;
        let as_sid = |sid: &str| {
            Conn::new(
                PeerCred {
                    uid: 0,
                    gid: 0,
                    pid: 1,
                    sid: Some(sid.into()),
                    group_sids: Vec::new(),
                },
                Some(1),
            )
        };
        let withdraw = || Request {
            id: 4,
            op: OP_APPROVAL_DECIDE.into(),
            args: json!({"request": rid, "action": "reject"})
                .as_object()
                .unwrap()
                .clone(),
        };
        let state = || ctx.approvals.as_ref().unwrap().get(rid).unwrap();

        let v = decide(&ctx, &as_sid(B), withdraw()).await;
        assert_eq!(v["ok"], false, "{v}");
        assert!(v.to_string().contains("(or not yours)"), "{v}");
        assert_eq!(state().state, State::Pending);

        let v = decide(&ctx, &as_sid(A), withdraw()).await;
        assert_eq!(v["ok"], true, "{v}");
        let r = state();
        assert_eq!(r.state, State::Rejected);
        assert_eq!(r.note.as_deref(), Some(CANCELLED));
        assert_eq!(r.decided_by_sid.as_deref(), Some(A));
    }

    /// Windows' accounts as the locked-windows CI has them: a policy names `approver`,
    /// and the daemon's lookup of the pipe peer's SID says `HOST\approver`.
    struct CiAccounts;

    const AGENT_SID: &str = "S-1-5-21-1-2-3-1003";
    const APPROVER_SID: &str = "S-1-5-21-1-2-3-1004";

    impl saiife_policy::WinAccounts for CiAccounts {
        fn lookup_name(&self, name: &str) -> Result<(String, String), String> {
            let bare = name
                .rsplit('\\')
                .next()
                .unwrap_or(name)
                .to_ascii_lowercase();
            match bare.as_str() {
                "agent" => Ok((AGENT_SID.into(), r"HOST\agent".into())),
                "approver" => Ok((APPROVER_SID.into(), r"HOST\approver".into())),
                "administrators" => Ok((
                    saiife_win::sid::ADMINISTRATORS.into(),
                    r"BUILTIN\Administrators".into(),
                )),
                _ => Err(format!("no account {name}")),
            }
        }
        fn lookup_sid(&self, sid: &str) -> Result<String, String> {
            match sid {
                AGENT_SID => Ok(r"HOST\agent".into()),
                APPROVER_SID => Ok(r"HOST\approver".into()),
                _ => Err(format!("no SID {sid}")),
            }
        }
        /// The approver is a non-elevated admin: Windows lists it in Administrators by
        /// name, while its token holds that group deny-only.
        fn local_groups_of(&self, user: &str) -> Result<Vec<String>, String> {
            Ok(match user.to_ascii_lowercase().ends_with("approver") {
                true => vec!["Users".into(), "Administrators".into()],
                false => vec!["Users".into()],
            })
        }
        fn local_group_members(&self, group: &str) -> Result<Vec<String>, String> {
            Err(format!("no group {group}"))
        }
    }

    fn sid_conn(sid: &str) -> Conn {
        Conn::new(
            PeerCred {
                uid: saiife_win::sid::uid_of(sid, false),
                gid: 0,
                pid: 1,
                sid: Some(sid.into()),
                group_sids: Vec::new(),
            },
            Some(1),
        )
    }

    fn windows_ctx(d: &std::path::Path) -> (Arc<Ctx>, std::thread::JoinHandle<()>) {
        let (mut ctx, join) = crate::ops::test_ctx(d, crate::ops::Mode::Locked, 0);
        let store = crate::approvals::Store::open(&d.join("approvals")).unwrap();
        let c = Arc::get_mut(&mut ctx).unwrap();
        c.approvals = Ok(store);
        c.directory = Arc::new(saiife_policy::WinDirectory::new(CiAccounts));
        let cfg: saiife_policy::SystemConfig = toml::from_str(
            "version = 2\nlocked = true\n[approval]\napprovers = [\"approver\"]\nsame_user = \"deny\"\n",
        )
        .unwrap();
        *ctx.policy.lock().unwrap() = crate::ops::PolicyState {
            system: Some(Arc::new(cfg)),
            ..crate::ops::PolicyState::invalid(0)
        };
        (ctx, join)
    }

    /// locked-windows CI run 9: `approvers = ["approver"]` never matched the daemon's
    /// `HOST\approver`, so the second account saw no request ("or not yours") and was
    /// no approver for lockdown. The entry names the account when the SIDs agree.
    #[tokio::test]
    async fn a_bare_approver_name_matches_its_windows_account() {
        let d = tempfile::tempdir().unwrap();
        let (ctx, _join) = windows_ctx(d.path());
        let new = NewRequest {
            uid: saiife_win::sid::uid_of(AGENT_SID, false),
            sid: Some(AGENT_SID.into()),
            user: r"HOST\agent".into(),
            session: None,
            agent: "claude".into(),
            project: "/w".into(),
            kind: ApprovalType::Command,
            service: None,
            operation: None,
            capability: None,
            params: Default::default(),
            input: Some("git push --force".into()),
            grant_key: None,
            scope: None,
            ask_rule: None,
            touch_class: None,
            tool: None,
            host: None,
            send: SendDisplay::default(),
        };
        let rid = ctx
            .approvals
            .as_ref()
            .unwrap()
            .create(new, |_| Ok(None), Duration::from_secs(600), now())
            .unwrap()
            .id;
        assert!(is_approver(&ctx, &sid_conn(APPROVER_SID).peer).await);
        assert!(!is_approver(&ctx, &sid_conn(AGENT_SID).peer).await);
        // A reject, as this request carries no grant key; both pass the same checks.
        let reject = Request {
            id: 4,
            op: OP_APPROVAL_DECIDE.into(),
            args: json!({"request": rid, "action": "reject"})
                .as_object()
                .unwrap()
                .clone(),
        };
        let v = decide(&ctx, &sid_conn(APPROVER_SID), reject).await;
        assert_eq!(v["ok"], true, "{v}");
        let r = ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(r.state, State::Rejected);
        assert_eq!(r.decided_by_sid.as_deref(), Some(APPROVER_SID));
    }

    /// The same run's lockdown half: the approver is an approver, so `lockdown off`
    /// meets same_user = "deny" (`reauth_required`), not `forbidden`.
    #[tokio::test]
    async fn a_bare_approver_name_is_an_approver_for_lockdown() {
        let d = tempfile::tempdir().unwrap();
        let (ctx, _join) = windows_ctx(d.path());
        let off = || Request {
            id: 5,
            op: saiife_ipc::msg::OP_LOCKDOWN_SET.into(),
            args: json!({"on": false}).as_object().unwrap().clone(),
        };
        let v = crate::lockdown::set(&ctx, &sid_conn(APPROVER_SID), off()).await;
        assert_eq!(v["ok"], false, "{v}");
        assert!(v.to_string().contains("reauth_required"), "{v}");
        let v = crate::lockdown::set(&ctx, &sid_conn(AGENT_SID), off()).await;
        assert!(v.to_string().contains("[approval] approvers"), "{v}");
    }

    /// Review finding 2: a non-elevated admin's token holds Administrators deny-only
    /// (`peer_facts` leaves it out of `group_sids`), while its name's local groups list
    /// it. On Windows only the token counts, so it is no approver for
    /// `group:Administrators`: no request to see, and no lockdown off.
    #[tokio::test]
    async fn a_deny_only_administrators_is_no_group_approver() {
        let d = tempfile::tempdir().unwrap();
        let (ctx, _join) = windows_ctx(d.path());
        let cfg: saiife_policy::SystemConfig = toml::from_str(
            "version = 2\nlocked = true\n[approval]\napprovers = [\"group:Administrators\"]\n\
             same_user = \"deny\"\n",
        )
        .unwrap();
        ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
        let lowered = sid_conn(APPROVER_SID);
        assert!(!is_approver(&ctx, &lowered.peer).await);
        let off = Request {
            id: 6,
            op: saiife_ipc::msg::OP_LOCKDOWN_SET.into(),
            args: json!({"on": false}).as_object().unwrap().clone(),
        };
        let v = crate::lockdown::set(&ctx, &lowered, off.clone()).await;
        assert!(v.to_string().contains("[approval] approvers"), "{v}");
        // Elevated, the token holds the group: an approver.
        let mut elevated = sid_conn(APPROVER_SID);
        elevated.peer.group_sids = vec![saiife_win::sid::ADMINISTRATORS.into()];
        assert!(is_approver(&ctx, &elevated.peer).await);
    }

    /// [`windows_ctx`] with `[[scope]] users = ["agent"]` bound to `prod`, as the
    /// gateway's policy.
    fn scoped_ctx(d: &std::path::Path) -> (Arc<Ctx>, std::thread::JoinHandle<()>) {
        let (ctx, join) = windows_ctx(d);
        let cfg: saiife_policy::SystemConfig = toml::from_str(
            "version = 2\nlocked = true\n[[scope]]\nname = \"shop\"\nusers = [\"agent\"]\n\
             env = \"prod\"\n[environments.prod]\n",
        )
        .unwrap();
        let g = crate::ops::GatewayPolicy::build(
            &cfg,
            &[],
            saiife_broker::Catalog::default(),
            saiife_policy::Mode::Locked,
        )
        .unwrap();
        *ctx.policy.lock().unwrap() = crate::ops::PolicyState {
            ok: true,
            system: Some(Arc::new(cfg)),
            gateway: Some(Arc::new(g)),
            ..crate::ops::PolicyState::invalid(0)
        };
        (ctx, join)
    }

    /// locked-windows CI: `[[scope]] users = ["agent"]` never matched the daemon's
    /// `HOST\agent`, so the scope's rules did not apply to it. It matches by SID, and
    /// another account is still in no scope.
    #[tokio::test]
    async fn a_bare_scope_name_gives_its_windows_account_the_scope() {
        let d = tempfile::tempdir().unwrap();
        let (ctx, _join) = scoped_ctx(d.path());
        assert!(crate::api_ops::has_scope(&ctx, &sid_conn(AGENT_SID).peer).await);
        assert!(!crate::api_ops::has_scope(&ctx, &sid_conn(APPROVER_SID).peer).await);
    }

    /// The scope's environment applies to an approved request of `HOST\agent` (the
    /// request was asked under `prod`), and not to another account's.
    #[tokio::test]
    async fn a_bare_scope_name_binds_its_windows_account_to_the_scope_env() {
        let d = tempfile::tempdir().unwrap();
        let (ctx, _join) = scoped_ctx(d.path());
        let (_, env, _) = send_env(&ctx, (r"HOST\agent", Some(AGENT_SID)), Some("prod"), true)
            .await
            .unwrap();
        assert_eq!(env.as_deref(), Some("prod"));
        let other = send_env(
            &ctx,
            (r"HOST\approver", Some(APPROVER_SID)),
            Some("prod"),
            true,
        )
        .await;
        assert_eq!(other.err().map(|e| e.0), Some(ENV_CHANGED));
    }

    /// Bad `auth` hex is a bad request, before anything is looked up.
    #[tokio::test]
    async fn bad_auth_hex_is_bad_request() {
        let d = tempfile::tempdir().unwrap();
        let (ctx, _join) = crate::ops::test_ctx(d.path(), crate::ops::Mode::Locked, 0);
        let conn = Conn::new(
            PeerCred {
                uid: 1000,
                gid: 1000,
                pid: 1,
                sid: None,
                group_sids: Vec::new(),
            },
            Some(1),
        );
        for bad in [json!("AB".repeat(32)), json!("abc"), json!(1)] {
            let req = Request {
                id: 4,
                op: OP_APPROVAL_DECIDE.into(),
                args: json!({"request": 1, "action": "approve", "auth": bad})
                    .as_object()
                    .unwrap()
                    .clone(),
            };
            let v = decide(&ctx, &conn, req).await.to_string();
            assert!(v.contains("bad_request"), "{v}");
            assert!(v.contains("auth is 64 lowercase hex characters"), "{v}");
        }
    }
}

/// Touch-class approvals (plan 26, Task 8): `touch.begin {purpose:
/// "approve"}` and the touch `approval.decide` needs, through
/// `dispatch_conn` as a client sends them.
#[cfg(all(test, unix))]
pub(crate) mod touch_tests {
    use super::*;
    use crate::touch::TouchState;
    use saiife_broker::mask::Masker;
    use saiife_touch::soft::SoftAuthenticator;
    use saiife_touch::{reverify, Assertion, Touch as _, TouchRequest, LOCAL_RP_ID};
    use std::path::Path;

    pub(crate) const OWN: u32 = 1000;
    pub(crate) const MARKED: &str = "version = 2\n[services.s3_ask]\nconnector = \"s3\"\n\
                          deploy = [\"objects:write\"]\n";
    pub(crate) const PLAIN: &str = "version = 2\n[services.s3_ask]\nconnector = \"s3\"\n";
    pub(crate) const LOCKED: &str = "version = 2\nlocked = true\n[approval]\n\
                          approvers = [\"ann\", \"bob\"]\nsame_user = \"deny\"\n\
                          [services.s3_ask]\nconnector = \"s3\"\ndeploy = [\"objects:write\"]\n";
    const PASSWD: &str = "agent:x:1000:1000::/home/agent:/bin/sh\n\
                          ann:x:4242:4242::/home/ann:/bin/sh\n\
                          bob:x:4343:4343::/home/bob:/bin/sh\n";
    const GROUP: &str = "agent:x:1000:\nann:x:4242:\nbob:x:4343:\n";

    /// A connector call of `OWN` to `s3_ask` with capability `cap`; `key`
    /// tells requests apart.
    pub(crate) fn call(key: &str, cap: &str) -> PendingCall {
        let stored: StoredCall = serde_json::from_value(json!({
            "uid": OWN, "user": "agent", "session": null, "project": "/p",
            "service": "s3_ask", "operation": "s3.put_object",
            "params": {"bucket": "reports", "key": key},
            "body_b64": null, "body_sha256": null, "headers": [],
            "overlay": null, "via": "cli",
        }))
        .unwrap();
        PendingCall {
            operation: stored.operation.clone(),
            capability: Some(cap.into()),
            params: Masker::new(&[]).mask_params(&stored.params),
            project: stored.project.clone(),
            body_display: None,
            body_truncated: false,
            body_sha256: None,
            amount: None,
            headers: vec![],
            target: None,
            // The daemon classifies alone here (the broker's class is
            // tested in `connector_create_sets_the_class`).
            touch_class: None,
            stored,
        }
    }

    /// Replaces the context's policy (a reload).
    fn set_policy(ctx: &Ctx, text: &str) {
        let cfg: saiife_policy::SystemConfig = toml::from_str(text).unwrap();
        let mode = match cfg.locked {
            true => saiife_policy::Mode::Locked,
            false => saiife_policy::Mode::Developer,
        };
        let g =
            crate::ops::GatewayPolicy::build(&cfg, &[], saiife_broker::Catalog::default(), mode)
                .unwrap();
        *ctx.policy.lock().unwrap() = crate::ops::PolicyState {
            ok: true,
            system: Some(Arc::new(cfg)),
            gateway: Some(Arc::new(g)),
            ..crate::ops::PolicyState::invalid(0)
        };
    }

    pub(crate) struct World {
        pub(crate) d: tempfile::TempDir,
        pub(crate) ctx: Arc<Ctx>,
        _join: std::thread::JoinHandle<()>,
        pub(crate) soft: SoftAuthenticator,
    }

    /// A context with a store, a vault and `policy`; `soft` is enrolled
    /// for `OWN` unless `enrol` is false.
    pub(crate) fn world_in(mode: crate::ops::Mode, own: u32, policy: &str, enrol: bool) -> World {
        let d = tempfile::tempdir().unwrap();
        let (mut ctx, join) = crate::ops::test_ctx(d.path(), mode, own);
        let store = crate::approvals::Store::open(&d.path().join("approvals")).unwrap();
        let key = d.path().join("vault-key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(
            &key,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        let v = crate::vault::open(&key, &d.path().join("vault").join("vault.bin"));
        assert!(matches!(v, crate::vault::VaultState::Ready(_)));
        let c = Arc::get_mut(&mut ctx).unwrap();
        c.approvals = Ok(store);
        c.vault = crate::vault::Shared::new(v);
        c.directory = Arc::new(saiife_policy::FixedDirectory::from_text(PASSWD, GROUP));
        set_policy(&ctx, policy);
        let soft = SoftAuthenticator::new_es256();
        if enrol {
            ctx.touch
                .add(soft.credential(LOCAL_RP_ID, own, "key"))
                .unwrap();
        }
        World {
            d,
            ctx,
            _join: join,
            soft,
        }
    }

    pub(crate) fn personal(policy: &str) -> World {
        world_in(crate::ops::Mode::Personal, OWN, policy, true)
    }

    fn conn(uid: u32) -> Conn {
        Conn::new(
            PeerCred {
                uid,
                gid: uid,
                pid: 1,
                sid: None,
                group_sids: Vec::new(),
            },
            Some(1),
        )
    }

    pub(crate) async fn op(ctx: &Arc<Ctx>, uid: u32, op: &str, args: Value) -> Value {
        let req = Request {
            id: 7,
            op: op.into(),
            args: args.as_object().unwrap().clone(),
        };
        crate::ops::dispatch_conn(ctx, &conn(uid), req).await
    }

    pub(crate) async fn ask(w: &World, key: &str, cap: &str) -> u64 {
        create(&w.ctx, &call(key, cap), "claude").await.unwrap()
    }

    pub(crate) async fn begin(ctx: &Arc<Ctx>, uid: u32, rid: u64) -> Value {
        op(
            ctx,
            uid,
            saiife_ipc::msg::OP_TOUCH_BEGIN,
            json!({"purpose": "approve", "request": rid}),
        )
        .await
    }

    /// `touch.begin`'s answer as the client reads it.
    pub(crate) fn treq(v: &Value) -> TouchRequest {
        assert_eq!(v["ok"], true, "{v}");
        serde_json::from_value(v.clone()).unwrap()
    }

    pub(crate) async fn decide_with(
        ctx: &Arc<Ctx>,
        uid: u32,
        rid: u64,
        action: &str,
        touch: Option<&Assertion>,
    ) -> Value {
        let mut args = json!({"request": rid, "action": action});
        if let Some(t) = touch {
            args["touch"] = serde_json::to_value(t).unwrap();
        }
        op(ctx, uid, OP_APPROVAL_DECIDE, args).await
    }

    fn state(w: &World, rid: u64) -> State {
        w.ctx.approvals.as_ref().unwrap().get(rid).unwrap().state
    }

    pub(crate) fn records(d: &Path) -> Vec<Value> {
        let mut files: Vec<_> = std::fs::read_dir(d.join("audit"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        files.sort();
        files
            .iter()
            .flat_map(|f| {
                std::fs::read_to_string(f)
                    .unwrap()
                    .lines()
                    .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The `approval` records of request `rid` with `action`.
    pub(crate) fn approval_records(w: &World, rid: u64, action: &str) -> Vec<Value> {
        records(w.d.path())
            .into_iter()
            .filter(|r| r["kind"] == "approval" && r["id"] == rid && r["action"] == action)
            .collect()
    }

    pub(crate) fn refused_rule(v: &Value) -> &str {
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["error"], "forbidden", "{v}");
        v["rule"].as_str().unwrap()
    }

    /// Nothing of `rid` was sent (or tried): no approved, sent or failed record.
    fn nothing_sent(w: &World, rid: u64) {
        for a in ["approved", "sent", "send_failed"] {
            assert!(approval_records(w, rid, a).is_empty(), "{a}");
        }
        assert!(records(w.d.path())
            .iter()
            .all(|r| r["kind"] != "connector" || r["approval"] != rid));
    }

    fn flip_signature(a: &mut Assertion) {
        match a {
            Assertion::Ctap2 { signature, .. } => signature[5] ^= 1,
            Assertion::WebAuthn { signature, .. } => signature[5] ^= 1,
        }
    }

    #[tokio::test]
    async fn marked_request_needs_a_touch() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:write").await;
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        assert!(
            v["message"].as_str().unwrap().contains(&format!(
                "request #{rid} needs a touch (deploy) from an enrolled device"
            )),
            "{v}"
        );
        assert_eq!(state(&w, rid), State::Pending);
        let refused = approval_records(&w, rid, "refused");
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["rule"], "touch_unavailable");
        nothing_sent(&w, rid);
    }

    #[tokio::test]
    async fn touch_approves_and_is_recorded() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:write").await;
        let b = begin(&w.ctx, OWN, rid).await;
        assert_eq!(b["class"], "deploy", "{b}");
        assert!(b["expires_at"].as_u64().is_some(), "{b}");
        let tr = treq(&b);
        assert_eq!(tr.rp_id, LOCAL_RP_ID);
        assert!(tr.uv);
        assert_eq!(tr.allow, vec![w.soft.credential_id()]);
        assert_eq!(tr.short_code, saiife_touch::short_code(&tr.challenge));
        let asr = w.soft.request(&tr).unwrap();
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&asr)).await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["state"], "approved", "{v}");
        let rec = approval_records(&w, rid, "approved");
        assert_eq!(rec.len(), 1);
        let t = &rec[0]["touch"];
        let id = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            w.soft.credential_id(),
        );
        assert_eq!(t["cred_id"], id, "{t}");
        assert_eq!(t["uv"], true, "{t}");
        assert_eq!(t["via"], "local", "{t}");
        let hex: String = tr.challenge.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(t["challenge"], hex, "{t}");
        let enrolled = w.soft.credential(LOCAL_RP_ID, OWN, "key");
        assert_eq!(reverify(t, &enrolled), Ok(()));
        // The counter was saved.
        assert_eq!(w.ctx.touch.credentials_of(OWN)[0].sign_count, 1);
    }

    #[tokio::test]
    async fn same_assertion_twice_is_refused() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:write").await;
        let tr = treq(&begin(&w.ctx, OWN, rid).await);
        let good = w.soft.request(&tr).unwrap();
        let mut bad = good.clone();
        flip_signature(&mut bad);
        // 1. A bad signature: refused, and the challenge is burned.
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&bad)).await;
        assert_eq!(refused_rule(&v), "touch_failed");
        // 2. The untampered assertion now: no live challenge.
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&good)).await;
        assert_eq!(refused_rule(&v), "touch_failed");
        assert!(v["message"].as_str().unwrap().contains("no live challenge"));
        // 3. A new challenge (a new nonce): the old assertion is for another.
        let tr2 = treq(&begin(&w.ctx, OWN, rid).await);
        assert_ne!(tr2.challenge, tr.challenge);
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&good)).await;
        assert_eq!(refused_rule(&v), "touch_mismatch");
        assert_eq!(state(&w, rid), State::Pending);
        nothing_sent(&w, rid);
    }

    #[tokio::test]
    async fn restart_forgets_challenges() {
        let mut w = personal(MARKED);
        let rid = ask(&w, "a", "objects:write").await;
        let tr = treq(&begin(&w.ctx, OWN, rid).await);
        let asr = w.soft.request(&tr).unwrap();
        // The daemon restarts: the touch state is opened again from disk.
        let (fresh, why) = TouchState::open(&w.d.path().join("state"));
        assert!(why.is_none());
        assert_eq!(fresh.instance_id(), w.ctx.touch.instance_id());
        assert_eq!(fresh.credentials_of(OWN).len(), 1);
        Arc::get_mut(&mut w.ctx).unwrap().touch = Arc::new(fresh);
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&asr)).await;
        assert_eq!(refused_rule(&v), "touch_failed");
        assert_eq!(state(&w, rid), State::Pending);
        nothing_sent(&w, rid);
    }

    #[tokio::test]
    async fn touch_for_request_a_cannot_approve_b() {
        let w = personal(MARKED);
        let a = ask(&w, "a", "objects:write").await;
        let b = ask(&w, "b", "objects:write").await;
        assert_ne!(a, b);
        let tr_a = treq(&begin(&w.ctx, OWN, a).await);
        let asr_a = w.soft.request(&tr_a).unwrap();
        treq(&begin(&w.ctx, OWN, b).await);
        let v = decide_with(&w.ctx, OWN, b, "approve", Some(&asr_a)).await;
        assert_eq!(refused_rule(&v), "touch_mismatch");
        assert_eq!(state(&w, a), State::Pending);
        assert_eq!(state(&w, b), State::Pending);
        nothing_sent(&w, a);
        nothing_sent(&w, b);
    }

    #[tokio::test]
    async fn challenge_of_another_uid_is_refused() {
        let w = world_in(crate::ops::Mode::Locked, 0, LOCKED, false);
        let ann = SoftAuthenticator::new_es256();
        let bob = SoftAuthenticator::new_es256();
        w.ctx
            .touch
            .add(ann.credential(LOCAL_RP_ID, 4242, "ann"))
            .unwrap();
        w.ctx
            .touch
            .add(bob.credential(LOCAL_RP_ID, 4343, "bob"))
            .unwrap();
        let rid = ask(&w, "a", "objects:write").await;
        let tr = treq(&begin(&w.ctx, 4242, rid).await);
        assert_eq!(tr.allow, vec![ann.credential_id()]);
        let asr = ann.request(&tr).unwrap();
        let v = decide_with(&w.ctx, 4343, rid, "approve", Some(&asr)).await;
        assert_eq!(refused_rule(&v), "touch_mismatch");
        assert_eq!(state(&w, rid), State::Pending);
        nothing_sent(&w, rid);
        // A requester that is no approver cannot begin one.
        let v = begin(&w.ctx, 1000, rid).await;
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["error"], "forbidden", "{v}");
        // An uninvolved uid sees no such request.
        let v = begin(&w.ctx, 5555, rid).await;
        assert!(
            v["message"].as_str().unwrap().contains("(or not yours)"),
            "{v}"
        );
    }

    /// D6: Bob's own live challenge answered by Ann's enrolled key. Ann's
    /// key is enrolled, but not for Bob: refused, the request pending.
    #[tokio::test]
    async fn another_approvers_key_cannot_answer_my_challenge() {
        let w = world_in(crate::ops::Mode::Locked, 0, LOCKED, false);
        let ann = SoftAuthenticator::new_es256();
        let bob = SoftAuthenticator::new_es256();
        w.ctx
            .touch
            .add(ann.credential(LOCAL_RP_ID, 4242, "ann"))
            .unwrap();
        w.ctx
            .touch
            .add(bob.credential(LOCAL_RP_ID, 4343, "bob"))
            .unwrap();
        let rid = ask(&w, "a", "objects:write").await;
        let tr = treq(&begin(&w.ctx, 4343, rid).await);
        assert_eq!(tr.allow, vec![bob.credential_id()]);
        // Ann's key signs Bob's request (a real key would refuse: it is not
        // in `allow`).
        let asr = ann.assert_ctap(&tr.rp_id, &tr.challenge);
        let v = decide_with(&w.ctx, 4343, rid, "approve", Some(&asr)).await;
        assert_eq!(refused_rule(&v), "touch_mismatch");
        assert!(
            v["message"]
                .as_str()
                .unwrap()
                .contains("not enrolled for you"),
            "{v}"
        );
        assert_eq!(state(&w, rid), State::Pending);
        let refused = approval_records(&w, rid, "refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0]["rule"], "touch_mismatch");
        assert_eq!(refused[0]["by_uid"], 4343);
        nothing_sent(&w, rid);
        // Ann's counter did not move.
        assert_eq!(w.ctx.touch.credentials_of(4242)[0].sign_count, 0);
    }

    /// Counts re-authentication prompts; every one is denied.
    struct CountingReauth(std::sync::atomic::AtomicUsize);

    impl Reauth for CountingReauth {
        fn available(&self) -> bool {
            true
        }
        fn check(&self, _who: &Subject, _d: &str, _t: Duration) -> ReauthResult {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ReauthResult::Denied("counted".into())
        }
    }

    /// Final review Minor 5: a same-user approval in locked mode that has
    /// no usable `touch` is refused before the re-authentication prompt.
    #[tokio::test]
    async fn missing_touch_is_refused_before_the_prompt() {
        const SAME: &str = "version = 2\nlocked = true\n[approval]\n\
                            approvers = [\"agent\"]\nsame_user = \"reauth\"\n\
                            [services.s3_ask]\nconnector = \"s3\"\n\
                            deploy = [\"objects:write\"]\n";
        let mut w = world_in(crate::ops::Mode::Locked, 0, SAME, false);
        let counter = Arc::new(CountingReauth(Default::default()));
        Arc::get_mut(&mut w.ctx).unwrap().reauth = counter.clone();
        let prompts = || counter.0.load(std::sync::atomic::Ordering::SeqCst);
        let rid = ask(&w, "a", "objects:write").await;
        // No touch: refused (`touch_unavailable`, recorded), no prompt.
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        assert_eq!(prompts(), 0);
        let refused = approval_records(&w, rid, "refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0]["rule"], "touch_unavailable");
        // A touch that is no assertion: a bad request, no prompt.
        let v = op(
            &w.ctx,
            OWN,
            OP_APPROVAL_DECIDE,
            json!({"request": rid, "action": "approve", "touch": {"kind": "nope"}}),
        )
        .await;
        assert_eq!(v["error"], "bad_request", "{v}");
        assert_eq!(prompts(), 0);
        // With a parsable touch the prompt runs first (and is denied here).
        let fake = SoftAuthenticator::new_es256().assert_ctap(LOCAL_RP_ID, &[0; 32]);
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&fake)).await;
        assert_eq!(refused_rule(&v), "reauth_failed");
        assert_eq!(prompts(), 1);
        assert_eq!(state(&w, rid), State::Pending);
    }

    #[tokio::test]
    async fn uv_missing_for_deploy() {
        let mut w = personal(MARKED);
        w.soft.uv = false;
        let rid = ask(&w, "a", "objects:write").await;
        let tr = treq(&begin(&w.ctx, OWN, rid).await);
        let asr = w.soft.request(&tr).unwrap();
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&asr)).await;
        assert_eq!(refused_rule(&v), "touch_failed");
        assert!(
            v["message"].as_str().unwrap().contains("user verification"),
            "{v}"
        );
        assert_eq!(state(&w, rid), State::Pending);
    }

    #[tokio::test]
    async fn no_device_is_unavailable() {
        let w = world_in(crate::ops::Mode::Personal, OWN, MARKED, false);
        let rid = ask(&w, "a", "objects:write").await;
        let v = begin(&w.ctx, OWN, rid).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        let refused = approval_records(&w, rid, "refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0]["rule"], "touch_unavailable");
        assert_eq!(state(&w, rid), State::Pending);
    }

    #[tokio::test]
    async fn reject_needs_no_touch() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:write").await;
        let v = decide_with(&w.ctx, OWN, rid, "reject", None).await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["state"], "rejected", "{v}");
        let rec = approval_records(&w, rid, "rejected");
        assert_eq!(rec.len(), 1);
        assert!(rec[0].get("touch").is_none(), "{}", rec[0]);
    }

    #[tokio::test]
    async fn reload_removing_a_mark_keeps_the_touch() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:write").await;
        set_policy(&w.ctx, PLAIN);
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        assert_eq!(state(&w, rid), State::Pending);
        // The stored class is shown, and a touch still approves.
        let s = op(&w.ctx, OWN, OP_APPROVAL_SHOW, json!({"request": rid})).await;
        assert_eq!(s["item"]["touch_class"], "deploy", "{s}");
        let tr = treq(&begin(&w.ctx, OWN, rid).await);
        let asr = w.soft.request(&tr).unwrap();
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&asr)).await;
        assert_eq!(v["state"], "approved", "{v}");
    }

    #[tokio::test]
    async fn mark_added_after_ask_needs_touch() {
        let w = personal(PLAIN);
        let rid = ask(&w, "a", "objects:write").await;
        let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(r.touch_class, None);
        set_policy(&w.ctx, MARKED);
        let s = op(&w.ctx, OWN, OP_APPROVAL_SHOW, json!({"request": rid})).await;
        assert_eq!(s["item"]["touch_class"], "deploy", "{s}");
        // Final review Minor 10: the list shows the same, effective class.
        let l = op(&w.ctx, OWN, OP_APPROVAL_LIST, json!({})).await;
        let items = l["items"].as_array().unwrap();
        let it = items.iter().find(|i| i["id"] == rid).unwrap();
        assert_eq!(it["touch_class"], "deploy", "{l}");
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        assert_eq!(state(&w, rid), State::Pending);
    }

    #[tokio::test]
    async fn unmarked_request_unchanged() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:read").await;
        let s = op(&w.ctx, OWN, OP_APPROVAL_SHOW, json!({"request": rid})).await;
        assert!(s["item"].get("touch_class").is_none(), "{s}");
        let v = begin(&w.ctx, OWN, rid).await;
        assert_eq!(v["error"], "bad_request", "{v}");
        assert!(v["message"]
            .as_str()
            .unwrap()
            .contains(&format!("request #{rid} needs no touch")));
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["state"], "approved", "{v}");
        let rec = approval_records(&w, rid, "approved");
        assert_eq!(rec.len(), 1);
        assert!(rec[0].get("touch").is_none(), "{}", rec[0]);
    }

    /// Owner decision 2026-12-04: a remote approval of a plain ask needs a
    /// touch of class `ask`, but a local `saiife approvals approve` stays
    /// touch-free: no touch is begun, none is asked for, none is recorded.
    #[tokio::test]
    async fn local_approve_of_a_plain_ask_needs_no_touch() {
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:read").await;
        let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(
            remote_class(&w.ctx, &r),
            Some(saiife_touch::TouchClass::Ask)
        );
        let v = begin(&w.ctx, OWN, rid).await;
        assert_eq!(v["error"], "bad_request", "{v}");
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["state"], "approved", "{v}");
        let rec = approval_records(&w, rid, "approved");
        assert_eq!(rec.len(), 1);
        assert!(rec[0].get("touch").is_none(), "{}", rec[0]);
    }

    /// `effective_class` (the local list, show and decision) is unchanged
    /// for a plain ask: none. Only `remote_class` falls back to `ask`, and
    /// only for a connector request; a marked class always wins.
    #[tokio::test]
    async fn effective_class_of_a_plain_ask_is_unchanged() {
        use saiife_touch::TouchClass as C;
        let w = personal(MARKED);
        let rid = ask(&w, "a", "objects:read").await;
        let mut r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(effective_class(&w.ctx, &r), None);
        let s = op(&w.ctx, OWN, OP_APPROVAL_SHOW, json!({"request": rid})).await;
        assert!(s["item"].get("touch_class").is_none(), "{s}");
        let l = op(&w.ctx, OWN, OP_APPROVAL_LIST, json!({})).await;
        let it = l["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == rid)
            .unwrap()
            .clone();
        assert!(it.get("touch_class").is_none(), "{l}");
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
        // A marked request keeps its class remotely too.
        let marked = ask(&w, "b", "objects:write").await;
        let m = w.ctx.approvals.as_ref().unwrap().get(marked).unwrap();
        assert_eq!(remote_class(&w.ctx, &m), Some(C::Deploy));
        // MCP calls are not connector asks: no fallback. A personal command
        // with no class is `ask`; never weaker.
        r.kind = ApprovalType::Command;
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
        r.kind = ApprovalType::Mcp;
        assert_eq!(remote_class(&w.ctx, &r), None);
    }

    /// A stored class this version cannot read is the strictest, never none.
    #[tokio::test]
    async fn unreadable_stored_class_is_deploy() {
        let w = world_in(crate::ops::Mode::Personal, OWN, PLAIN, false);
        let mut r: ApprovalRequest = serde_json::from_value(json!({
            "id": 1, "created": "c", "expires": "e", "uid": OWN, "user": "u",
            "session": null, "agent": "a", "project": "p", "type": "connector",
            "service": "s3_ask", "operation": null, "capability": "objects:read",
            "params": {}, "input": null, "grant_key": null, "state": "pending",
            "request_sealed": null, "decided_by": null, "note": null, "result_ref": null
        }))
        .unwrap();
        assert_eq!(effective_class(&w.ctx, &r), None);
        r.touch_class = Some("future-class".into());
        assert_eq!(
            effective_class(&w.ctx, &r),
            Some(saiife_touch::TouchClass::Deploy)
        );
        // An unknown environment, or a service the policy lost, keeps the
        // stored class.
        r.touch_class = Some("egress:external".into());
        r.env = Some("gone".into());
        assert_eq!(
            effective_class(&w.ctx, &r),
            Some(saiife_touch::TouchClass::EgressExternal)
        );
        // An mcp request gets no class from the policy now.
        set_policy(&w.ctx, MARKED);
        r.env = None;
        r.touch_class = None;
        r.capability = None;
        assert_eq!(
            effective_class(&w.ctx, &r),
            Some(saiife_touch::TouchClass::Deploy)
        );
        r.kind = ApprovalType::Mcp;
        assert_eq!(effective_class(&w.ctx, &r), None);
    }

    // ------------------------------------------- the Workspace's decisions

    use saiife_policy::{Directory, GroupEntry, UserEntry};

    const SID_ANN: &str = "S-1-5-21-1-2-3-1001";
    const SID_BOB: &str = "S-1-5-21-1-2-3-1002";

    /// ann and bob have SIDs (Windows accounts), carl and ghost none (ghost
    /// is an account whose SID cannot be resolved).
    struct SidDir;

    const ACCOUNTS: [(&str, u32, Option<&str>); 5] = [
        ("ann", 4242, Some(SID_ANN)),
        ("bob", 4343, Some(SID_BOB)),
        ("carl", 4545, None),
        ("ghost", 4444, None),
        ("dave", 7777, None),
    ];

    impl Directory for SidDir {
        fn user(&self, name: &str) -> Option<UserEntry> {
            ACCOUNTS
                .iter()
                .find(|a| a.0 == name)
                .map(|a| UserEntry { uid: a.1, gid: a.1 })
        }
        fn name_of(&self, uid: u32) -> Option<String> {
            ACCOUNTS.iter().find(|a| a.1 == uid).map(|a| a.0.into())
        }
        fn group(&self, _: &str) -> Option<GroupEntry> {
            None
        }
        fn groups_of(&self, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn sid_of(&self, name: &str) -> Option<String> {
            ACCOUNTS
                .iter()
                .find(|a| a.0 == name)
                .and_then(|a| a.2.map(String::from))
        }
    }

    struct Remote {
        d: tempfile::TempDir,
        ctx: Arc<Ctx>,
        _join: std::thread::JoinHandle<()>,
    }

    fn remote(same_user: &str) -> Remote {
        let d = tempfile::tempdir().unwrap();
        let (mut ctx, join) = crate::ops::test_ctx(d.path(), crate::ops::Mode::Locked, 9);
        let store = crate::approvals::Store::open(&d.path().join("approvals")).unwrap();
        let c = Arc::get_mut(&mut ctx).unwrap();
        c.approvals = Ok(store);
        c.directory = Arc::new(SidDir);
        set_policy(
            &ctx,
            &format!(
                "version = 2\nlocked = true\n[approval]\n\
                 approvers = [\"ann\", \"bob\", \"carl\", \"ghost\"]\nsame_user = \"{same_user}\"\n"
            ),
        );
        Remote {
            d,
            ctx,
            _join: join,
        }
    }

    fn made_by(w: &Remote, uid: u32, sid: Option<&str>) -> u64 {
        let n = NewRequest {
            uid,
            sid: sid.map(String::from),
            user: "requester".into(),
            session: None,
            agent: "agent".into(),
            project: "erp".into(),
            kind: ApprovalType::Connector,
            service: Some("stripe".into()),
            operation: Some("refund".into()),
            capability: None,
            params: Default::default(),
            input: None,
            grant_key: None,
            scope: None,
            ask_rule: None,
            touch_class: Some("deploy".into()),
            tool: None,
            host: None,
            send: Default::default(),
        };
        w.ctx
            .approvals
            .as_ref()
            .unwrap()
            .create(n, |_| Ok(None), Duration::from_secs(600), SystemTime::now())
            .unwrap()
            .id
    }

    fn device() -> saiife_wire::device::Device {
        saiife_wire::device::Device {
            id: "dev-1".into(),
            label: "phone".into(),
            owner_user: "x".into(),
            public_key: String::new(),
            state: saiife_wire::device::DeviceState::Active,
            added_at: 0,
            touch_credentials: Vec::new(),
            read_key: None,
            touch_key: None,
        }
    }

    async fn remote_decide(
        w: &Remote,
        user: &str,
        uid: u32,
        rid: u64,
        approve: bool,
    ) -> Result<Value, Refused> {
        decide_remote(&w.ctx, uid, user, rid, approve, None, None, &device()).await
    }

    fn rule(r: Result<Value, Refused>) -> String {
        r.err().map(|e| e.rule.to_string()).unwrap_or_default()
    }

    /// The request's SID is the owner's resolved SID: the requester, so
    /// `deny` refuses (and records it); a withdrawal is allowed.
    #[tokio::test]
    async fn remote_same_sid_is_the_requester() {
        let w = remote("deny");
        let rid = made_by(&w, 4242, Some(SID_ANN));
        assert_eq!(
            rule(remote_decide(&w, "ann", 4242, rid, true).await),
            "same_user"
        );
        let rec = records(w.d.path())
            .into_iter()
            .find(|r| r["kind"] == "approval" && r["action"] == "refused")
            .unwrap();
        assert_eq!(rec["rule"], "same_user");
        assert_eq!(rec["workspace"]["device"], "dev-1");
        assert_eq!(rec["by_sid"], SID_ANN);
        // The requester withdraws: no approver check, noted as cancelled.
        let a = remote_decide(&w, "ann", 4242, rid, false).await.unwrap();
        assert_eq!(a["state"], "rejected");
        let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert!(r.note.unwrap().starts_with(CANCELLED));
    }

    /// The request has a SID and the owner's cannot be resolved: the owner
    /// is no approver of it (`not_approver`, recorded), under `deny` and
    /// `reauth` alike, for approving and for rejecting; it is no requester
    /// either, so it cannot withdraw it.
    #[tokio::test]
    async fn remote_unresolved_owner_sid_fails_closed() {
        for same_user in ["deny", "reauth"] {
            let w = remote(same_user);
            let rid = made_by(&w, 4444, Some(SID_ANN));
            for approve in [true, false] {
                let e = remote_decide(&w, "ghost", 4444, rid, approve).await;
                assert_eq!(rule(e), "not_approver", "{same_user} approve={approve}");
            }
            let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
            assert_eq!(r.state, State::Pending, "{same_user}");
            let rec = records(w.d.path())
                .into_iter()
                .find(|r| r["kind"] == "approval" && r["action"] == "refused")
                .unwrap();
            assert_eq!(rec["rule"], "not_approver", "{same_user}");
            assert!(list_remote(&w.ctx, 4444, "ghost").await.unwrap().is_empty());
        }
    }

    /// Another SID: an approver decides (the touch is still required to approve).
    #[tokio::test]
    async fn remote_other_sid_may_decide() {
        let w = remote("deny");
        let rid = made_by(&w, 4242, Some(SID_ANN));
        assert_eq!(
            rule(remote_decide(&w, "bob", 4343, rid, true).await),
            "touch_required"
        );
        let a = remote_decide(&w, "bob", 4343, rid, false).await.unwrap();
        assert_eq!(a["state"], "rejected");
        let rec = records(w.d.path())
            .into_iter()
            .find(|r| r["kind"] == "approval" && r["action"] == "rejected")
            .unwrap();
        assert_eq!(rec["by_sid"], SID_BOB);
        assert_eq!(rec["workspace"]["label"], "phone");
        // The listing agrees: bob sees ann's, not his own.
        let own = made_by(&w, 4343, Some(SID_BOB));
        let pending = made_by(&w, 4242, Some(SID_ANN));
        let items = list_remote(&w.ctx, 4343, "bob").await.unwrap();
        let ids: Vec<_> = items.iter().map(|i| i["id"].as_u64().unwrap()).collect();
        assert_eq!(ids, vec![pending], "{own}");
        // Stored without its target: marked, and without `headers`.
        assert_eq!(items[0]["complete"], false);
        assert_eq!(
            items[0]["incomplete"],
            json!(["masked", "target_not_shown"])
        );
        assert!(items[0].get("headers").is_none());
    }

    /// uid-only requests behave as before.
    #[tokio::test]
    async fn remote_uid_only_requests() {
        let w = remote("deny");
        let own = made_by(&w, 4545, None);
        assert_eq!(
            rule(remote_decide(&w, "carl", 4545, own, true).await),
            "same_user"
        );
        let other = made_by(&w, 4242, None);
        assert_eq!(
            rule(remote_decide(&w, "carl", 4545, other, true).await),
            "touch_required"
        );
        // A user who is no approver, neither requester: unknown to them.
        let e = decide_remote(&w.ctx, 7777, "dave", other, false, None, None, &device()).await;
        assert_eq!(rule(e), "not_found");
        // A requester who is no approver sees the request but may not approve it
        // (a recorded refusal).
        let w = remote("deny");
        let mine = made_by(&w, 7777, None);
        assert_eq!(
            rule(remote_decide(&w, "dave", 7777, mine, true).await),
            "not_approver"
        );
        let rec = records(w.d.path())
            .into_iter()
            .find(|r| r["kind"] == "approval" && r["action"] == "refused")
            .unwrap();
        assert_eq!(rec["rule"], "not_approver");
        assert_eq!(rec["workspace"]["device"], "dev-1");
        // A store that is gone is `unavailable`, not an empty list.
        let mut w = remote("deny");
        Arc::get_mut(&mut w.ctx).unwrap().approvals = Err("gone".into());
        assert!(list_remote(&w.ctx, 4545, "carl").await.is_err());
    }

    /// A personal broker policy that asks for `core.git/force-push`.
    const ASK_FORCE_PUSH: &str = "version = 2\n[guard]\nask = [\"core.git/force-push\"]\n";

    /// `approval.create` by `OWN` for `git push --force origin main` in
    /// `/w/sub` (project root `/w`), as the developer hook sends it.
    async fn create_command(w: &World) -> u64 {
        let v = op(&w.ctx, OWN, OP_APPROVAL_CREATE, command_args()).await;
        assert_eq!(v["ok"], true, "{v}");
        v["request"].as_u64().unwrap()
    }

    /// The hook's arguments for `git push --force origin main` in `/w/sub`
    /// (`approval.create` and `grant.consume` take the same).
    fn command_args() -> Value {
        command_args_for("git push --force origin main")
    }

    fn command_args_for(cmd: &str) -> Value {
        use sha2::Digest;
        let raw: [u8; 32] = sha2::Sha256::digest(cmd.as_bytes()).into();
        json!({
            "rec": {"agent": "claude", "project": "/w/sub", "tool": "Bash",
                    "input": cmd, "pack": "core.git", "rule_id": "force-push"},
            "raw_sha256": crate::grants::hex(&raw),
            "project": "/w",
        })
    }

    /// First-run phase 2: with a key enrolled, a personal command request
    /// needs a touch on it (no PIN); the touch approves it.
    #[tokio::test]
    async fn personal_command_with_key_needs_touch() {
        let w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(r.touch_class.as_deref(), Some("egress:external"));
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        assert_eq!(state(&w, rid), State::Pending);
        let tr = treq(&begin(&w.ctx, OWN, rid).await);
        assert!(!tr.uv);
        let asr = w.soft.request(&tr).unwrap();
        let v = decide_with(&w.ctx, OWN, rid, "approve", Some(&asr)).await;
        assert_eq!(v["ok"], true, "{v}");
        let rec = approval_records(&w, rid, "approved").remove(0);
        assert!(rec.get("assurance").is_none(), "{rec}");
    }

    /// Without a key the approval goes through and its record says it is a
    /// workflow aid, not a boundary. Locked mode never gets the label.
    #[tokio::test]
    async fn personal_approval_without_touch_is_labelled() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_command(&w).await;
        let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(r.touch_class, None);
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        let rec = approval_records(&w, rid, "approved").remove(0);
        assert_eq!(rec["assurance"], WORKFLOW_AID, "{rec}");
        // A rejection lets nothing through: no label.
        let rid = create_command(&w).await;
        decide_with(&w.ctx, OWN, rid, "reject", None).await;
        let rec = approval_records(&w, rid, "rejected").remove(0);
        assert!(rec.get("assurance").is_none(), "{rec}");
    }

    /// An unreadable touch store is never "no key": the personal command
    /// request needs the touch, and an approval without one is refused.
    #[tokio::test]
    async fn personal_unreadable_touch_store_requires_the_touch() {
        let mut w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let td = tempfile::tempdir().unwrap();
        let _ = crate::touch::TouchState::open(td.path());
        std::fs::write(td.path().join("state/touch/credentials.json"), "{").unwrap();
        let (bad, why) = crate::touch::TouchState::open(td.path());
        assert!(why.is_some() && bad.is_unreadable());
        Arc::get_mut(&mut w.ctx).unwrap().touch = Arc::new(bad);
        let rid = create_command(&w).await;
        let r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(r.touch_class.as_deref(), Some("egress:external"));
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(refused_rule(&v), "touch_unavailable");
        assert_eq!(state(&w, rid), State::Pending);
        assert!(approval_records(&w, rid, "approved").is_empty());
    }

    /// A remote approval of a command needs user verification: its class
    /// is raised to at least `ask`; a stronger stored class stays; a
    /// command with no class still needs no touch (and is refused remotely).
    #[tokio::test]
    async fn remote_class_of_a_command_needs_uv() {
        use saiife_touch::TouchClass as C;
        let w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let mut r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        assert_eq!(r.kind, ApprovalType::Command);
        assert_eq!(r.touch_class.as_deref(), Some("egress:external"));
        assert_eq!(effective_class(&w.ctx, &r), Some(C::EgressExternal));
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
        r.touch_class = Some("deploy".into());
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Deploy));
        // Personal mode: no stored class is `ask`, not none, so the attested
        // phone app can approve it with UV.
        r.touch_class = None;
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
    }

    /// A personal command request that carries no class is remotely
    /// approvable, with user verification: class `ask`, never none.
    #[tokio::test]
    async fn remote_class_of_a_command_without_class_is_ask() {
        use saiife_touch::TouchClass as C;
        let w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let mut r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        r.touch_class = None;
        assert_eq!(effective_class(&w.ctx, &r), None);
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
    }

    /// Locked mode is unchanged: a command with no class is not remotely
    /// approvable; one with a stored class still needs at least `ask`.
    #[tokio::test]
    async fn remote_class_of_a_locked_command_without_class_stays_none() {
        use saiife_touch::TouchClass as C;
        let mut w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let mut r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        Arc::get_mut(&mut w.ctx).unwrap().mode = crate::ops::Mode::Locked;
        r.touch_class = None;
        assert_eq!(remote_class(&w.ctx, &r), None);
        r.touch_class = Some("egress:external".into());
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
    }

    /// An MCP request with no class stays none, in every mode.
    #[tokio::test]
    async fn remote_class_of_mcp_without_class_stays_none() {
        let mut w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let mut r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        r.kind = ApprovalType::Mcp;
        r.touch_class = None;
        assert_eq!(remote_class(&w.ctx, &r), None);
        Arc::get_mut(&mut w.ctx).unwrap().mode = crate::ops::Mode::Locked;
        assert_eq!(remote_class(&w.ctx, &r), None);
    }

    /// The same floor for an MCP request; none stays none.
    #[tokio::test]
    async fn remote_class_of_mcp_needs_uv() {
        use saiife_touch::TouchClass as C;
        let w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let mut r = w.ctx.approvals.as_ref().unwrap().get(rid).unwrap();
        r.kind = ApprovalType::Mcp;
        r.touch_class = Some("egress:external".into());
        assert_eq!(remote_class(&w.ctx, &r), Some(C::Ask));
        r.touch_class = None;
        assert_eq!(remote_class(&w.ctx, &r), None);
    }

    /// Touch evidence as `verify` would make it, from `via` with `uv`.
    fn evidence(via: &'static str, uv: bool) -> TouchEvidence {
        TouchEvidence {
            credential_id: "cred".into(),
            kind: if via == "local" { "fido2" } else { "webauthn" },
            user_verified: uv,
            sign_count: 1,
            challenge_hex: String::new(),
            label: "key".into(),
            via,
            flags: if uv { 0x05 } else { 0x01 },
            auth_data: Vec::new(),
            client_data: None,
            client_data_hash: [0; 32],
            signature: Vec::new(),
            preimage_hex: String::new(),
            action: String::new(),
        }
    }

    /// Only an attested app key with user verification approves a command
    /// remotely.
    #[test]
    fn command_evidence_needs_an_attested_app_key() {
        assert!(!command_evidence_ok(&evidence("web", true)));
        assert!(!command_evidence_ok(&evidence("web", false)));
        assert!(!command_evidence_ok(&evidence("local", true)));
        assert!(!command_evidence_ok(&evidence("app", false)));
        assert!(command_evidence_ok(&evidence("app", true)));
    }

    /// A browser touch, or an app touch without (credible) user
    /// verification, does not approve a command remotely: refused
    /// `command_needs_app`, recorded, and the request stays pending. A
    /// rejection needs no touch, and an attested app touch approves.
    #[tokio::test]
    async fn decide_remote_refuses_a_browser_touch_for_a_command() {
        let w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        for ev in [evidence("web", true), evidence("app", false)] {
            let e = decide_remote(&w.ctx, OWN, "agent", rid, true, None, Some(ev), &device())
                .await
                .unwrap_err();
            assert_eq!(e.rule, "command_needs_app", "{e:?}");
            assert_eq!(state(&w, rid), State::Pending);
        }
        let refused = approval_records(&w, rid, "refused");
        assert_eq!(refused.len(), 2, "{refused:?}");
        for rec in &refused {
            assert_eq!(rec["rule"], "command_needs_app", "{rec}");
            assert_eq!(rec["workspace"]["device"], "dev-1", "{rec}");
        }
        assert!(approval_records(&w, rid, "approved").is_empty());
        // The attested app key with UV approves; the grant is kept.
        let a = decide_remote(
            &w.ctx,
            OWN,
            "agent",
            rid,
            true,
            None,
            Some(evidence("app", true)),
            &device(),
        )
        .await
        .unwrap();
        assert_eq!(a["state"], "approved", "{a}");
        assert_eq!(approval_records(&w, rid, "approved").len(), 1);
        // A rejection still needs no touch.
        let other = create_command(&w).await;
        let a = decide_remote(&w.ctx, OWN, "agent", other, false, None, None, &device())
            .await
            .unwrap();
        assert_eq!(a["state"], "rejected", "{a}");
    }

    /// A command approved from phone P leaves a grant that names P;
    /// revoking P drops it unused, so the command needs a new approval.
    #[tokio::test]
    async fn revoking_the_approving_phone_drops_its_grant() {
        let w = personal(ASK_FORCE_PUSH);
        let rid = create_command(&w).await;
        let ev = Some(evidence("app", true));
        let a = decide_remote(&w.ctx, OWN, "agent", rid, true, None, ev, &device())
            .await
            .unwrap();
        assert_eq!(a["state"], "approved", "{a}");
        let (gone, saved) = w.ctx.grants.revoke_device("dev-1");
        saved.unwrap();
        assert_eq!(gone, vec![rid]);
        let v = consume(&w).await;
        assert_eq!(v["granted"], false, "{v}");
        // Another device's revoke leaves a grant alone; a new approval works.
        let again = create_command(&w).await;
        assert_ne!(again, rid);
        let ev = Some(evidence("app", true));
        decide_remote(&w.ctx, OWN, "agent", again, true, None, ev, &device())
            .await
            .unwrap();
        assert!(w.ctx.grants.revoke_device("dev-2").0.is_empty());
        let v = consume(&w).await;
        assert_eq!(v["granted"], true, "{v}");
        assert_eq!(v["approval"], again, "{v}");
    }

    /// A local approval names the device whose passkey made the touch, and
    /// none without one.
    #[tokio::test]
    async fn the_approving_device_is_the_sender_or_the_touch() {
        let w = personal(ASK_FORCE_PUSH);
        assert_eq!(
            approving_device(&w.ctx, Some("dev-9"), None).as_deref(),
            Some("dev-9")
        );
        assert_eq!(approving_device(&w.ctx, None, None), None);
        // A credential no device holds names none.
        let ev = evidence("app", true);
        assert_eq!(approving_device(&w.ctx, None, Some(&ev)), None);
    }

    // ------------------------------------------------------------- lockdown

    fn lock_down(ctx: &Ctx, scope: saiife_broker::pipeline::LockScope) {
        ctx.lockdown
            .set(Some(saiife_broker::pipeline::Lockdown {
                scope,
                reason: "test".into(),
                by_uid: OWN,
                since: "t".into(),
            }))
            .unwrap();
    }

    const SCOPES: [saiife_broker::pipeline::LockScope; 2] = [
        saiife_broker::pipeline::LockScope::All,
        saiife_broker::pipeline::LockScope::Connectors,
    ];

    async fn consume(w: &World) -> Value {
        op(&w.ctx, OWN, OP_GRANT_CONSUME, command_args()).await
    }

    /// Under any lockdown no approval goes through, locally or from the
    /// Workspace: `lockdown`, the request stays pending, no grant is kept,
    /// nothing is recorded approved. A rejection still works.
    #[tokio::test]
    async fn no_approval_under_lockdown() {
        for scope in SCOPES {
            let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
            let rid = create_command(&w).await;
            // Another command: another request.
            let v = op(
                &w.ctx,
                OWN,
                OP_APPROVAL_CREATE,
                command_args_for("git push --force origin dev"),
            )
            .await;
            let other = v["request"].as_u64().unwrap();
            assert_ne!(other, rid);
            lock_down(&w.ctx, scope);
            let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
            assert_eq!(v["ok"], false, "{scope:?}: {v}");
            assert_eq!(v["error"], "lockdown", "{scope:?}: {v}");
            assert_eq!(state(&w, rid), State::Pending, "{scope:?}");
            assert!(w.ctx.grants.is_empty(), "{scope:?}");
            assert!(approval_records(&w, rid, "approved").is_empty());
            let e = decide_remote(
                &w.ctx,
                OWN,
                "agent",
                rid,
                true,
                None,
                Some(evidence("app", true)),
                &device(),
            )
            .await
            .unwrap_err();
            assert_eq!(e.rule, "lockdown", "{scope:?}: {e:?}");
            assert_eq!(e.code, ErrorCode::Lockdown, "{scope:?}");
            assert_eq!(state(&w, rid), State::Pending, "{scope:?}");
            assert!(w.ctx.grants.is_empty(), "{scope:?}");
            assert!(approval_records(&w, rid, "approved").is_empty());
            // Rejections still work, locally and remotely.
            let v = decide_with(&w.ctx, OWN, rid, "reject", None).await;
            assert_eq!(v["state"], "rejected", "{scope:?}: {v}");
            let a = decide_remote(&w.ctx, OWN, "agent", other, false, None, None, &device())
                .await
                .unwrap();
            assert_eq!(a["state"], "rejected", "{scope:?}: {a}");
        }
    }

    /// Turning lockdown on drops every grant: after it is off again the
    /// approved command needs approval again.
    #[tokio::test]
    async fn lockdown_on_drops_grants() {
        for scope in ["all", "connectors"] {
            let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
            let rid = create_command(&w).await;
            let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
            assert_eq!(v["ok"], true, "{v}");
            assert_eq!(w.ctx.grants.len(), 1);
            let v = op(
                &w.ctx,
                OWN,
                saiife_ipc::msg::OP_LOCKDOWN_SET,
                json!({"on": true, "scope": scope}),
            )
            .await;
            assert_eq!(v["ok"], true, "{scope}: {v}");
            assert!(w.ctx.grants.is_empty(), "{scope}");
            let v = op(
                &w.ctx,
                OWN,
                saiife_ipc::msg::OP_LOCKDOWN_SET,
                json!({"on": false}),
            )
            .await;
            assert_eq!(v["ok"], true, "{scope}: {v}");
            assert!(w.ctx.lockdown.get().is_none());
            let v = consume(&w).await;
            assert_eq!(v["ok"], true, "{scope}: {v}");
            assert_eq!(v["granted"], false, "{scope}: {v}");
        }
    }

    /// Widening `connectors` to `all` drops grants kept meanwhile too.
    #[tokio::test]
    async fn widening_lockdown_drops_grants() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        lock_down(&w.ctx, saiife_broker::pipeline::LockScope::Connectors);
        let key = crate::grants::grant_key(OWN, "a", "/w", "Bash", "x", &[0; 32]);
        w.ctx
            .grants
            .insert(key, 1, SystemTime::now() + Duration::from_secs(60))
            .unwrap();
        let v = op(
            &w.ctx,
            OWN,
            saiife_ipc::msg::OP_LOCKDOWN_SET,
            json!({"on": true, "scope": "all"}),
        )
        .await;
        assert_eq!(v["ok"], true, "{v}");
        assert!(w.ctx.grants.is_empty());
    }

    /// A lockdown that comes on between the approval's check and the grant
    /// being kept: the re-check after keeping it revokes the grant and the
    /// request fails (`lockdown`), never `sent`.
    #[tokio::test]
    async fn grant_kept_during_lockdown_is_revoked() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_command(&w).await;
        // The decision's transition, past the lockdown check.
        let r = w
            .ctx
            .approvals
            .as_ref()
            .unwrap()
            .transition_by(
                rid,
                &[State::Pending],
                State::Approved,
                Some((OWN, None)),
                None,
                SystemTime::now(),
            )
            .unwrap();
        lock_down(&w.ctx, saiife_broker::pipeline::LockScope::Connectors);
        let (code, why) = grant(&w.ctx, &r, None).await.unwrap_err();
        assert_eq!(code, ErrorCode::Lockdown, "{why}");
        assert!(w.ctx.grants.is_empty());
        assert_eq!(state(&w, rid), State::SendFailed);
        let failed = approval_records(&w, rid, "send_failed");
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0]["rule"], "lockdown", "{}", failed[0]);
        assert!(approval_records(&w, rid, "sent").is_empty());
        // Even with lockdown off again, the command needs a new approval.
        w.ctx.lockdown.set(None).unwrap();
        let v = consume(&w).await;
        assert_eq!(v["granted"], false, "{v}");
    }

    /// `grant.consume` refuses under a `connectors` lockdown too (and
    /// leaves the grant unused).
    #[tokio::test]
    async fn grant_consume_refuses_under_connectors_lockdown() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_command(&w).await;
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        // Straight into the flag, as no grant must be usable even if one
        // survived the drop.
        lock_down(&w.ctx, saiife_broker::pipeline::LockScope::Connectors);
        let v = consume(&w).await;
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["error"], "lockdown", "{v}");
        assert!(approval_records(&w, rid, "grant_used").is_empty());
    }

    /// [`command_args`] with the record's cwd and session given (the key's
    /// project root stays `/w`).
    fn command_args_at(cwd: &str, session: Option<&str>) -> Value {
        let mut v = command_args();
        v["rec"]["project"] = cwd.into();
        if let Some(s) = session {
            v["rec"]["session"] = s.into();
        }
        v
    }

    async fn create_at(w: &World, cwd: &str, session: Option<&str>) -> u64 {
        let v = op(
            &w.ctx,
            OWN,
            OP_APPROVAL_CREATE,
            command_args_at(cwd, session),
        )
        .await;
        assert_eq!(v["ok"], true, "{v}");
        v["request"].as_u64().unwrap()
    }

    async fn consume_at(w: &World, cwd: &str, session: Option<&str>) -> Value {
        let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, command_args_at(cwd, session)).await;
        assert_eq!(v["ok"], true, "{v}");
        v
    }

    /// The call key of [`command_args`] for `OWN`.
    fn call_key() -> [u8; 32] {
        use sha2::Digest;
        let cmd = "git push --force origin main";
        let raw: [u8; 32] = sha2::Sha256::digest(cmd.as_bytes()).into();
        crate::grants::grant_key(OWN, "claude", "/w", "Bash", cmd, &raw)
    }

    /// A grant is good only in the folder it was asked in: the same call
    /// from the project root (inside the same scope) finds nothing, and
    /// leaves the grant for its own folder.
    #[tokio::test]
    async fn grant_is_bound_to_cwd() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_at(&w, "/w/sub", None).await;
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        let v = consume_at(&w, "/w", None).await;
        assert_eq!(v["granted"], false, "{v}");
        assert_eq!(w.ctx.grants.len(), 1);
        let v = consume_at(&w, "/w/sub", None).await;
        assert_eq!(v["granted"], true, "{v}");
        assert_eq!(v["approval"], rid, "{v}");
    }

    /// A grant is good only in the Claude session it was asked in: another
    /// session, or none, finds nothing; its own session uses it once.
    #[tokio::test]
    async fn grant_is_bound_to_session() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_at(&w, "/w/sub", Some("s1")).await;
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        let v = consume_at(&w, "/w/sub", Some("s2")).await;
        assert_eq!(v["granted"], false, "{v}");
        let v = consume_at(&w, "/w/sub", None).await;
        assert_eq!(v["granted"], false, "{v}");
        assert_eq!(w.ctx.grants.len(), 1);
        let v = consume_at(&w, "/w/sub", Some("s1")).await;
        assert_eq!(v["granted"], true, "{v}");
        assert_eq!(v["approval"], rid, "{v}");
        let v = consume_at(&w, "/w/sub", Some("s1")).await;
        assert_eq!(v["granted"], false, "{v}");
    }

    /// [`grant_kept_during_lockdown_is_revoked`] for a request with a
    /// session: the slot the grant was kept in is the one revoked.
    #[tokio::test]
    async fn lockdown_revokes_the_slot() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_at(&w, "/w/sub", Some("s1")).await;
        let r = w
            .ctx
            .approvals
            .as_ref()
            .unwrap()
            .transition_by(
                rid,
                &[State::Pending],
                State::Approved,
                Some((OWN, None)),
                None,
                SystemTime::now(),
            )
            .unwrap();
        lock_down(&w.ctx, saiife_broker::pipeline::LockScope::Connectors);
        let (code, why) = grant(&w.ctx, &r, None).await.unwrap_err();
        assert_eq!(code, ErrorCode::Lockdown, "{why}");
        assert!(w.ctx.grants.is_empty());
        assert_eq!(state(&w, rid), State::SendFailed);
        w.ctx.lockdown.set(None).unwrap();
        let v = consume_at(&w, "/w/sub", Some("s1")).await;
        assert_eq!(v["granted"], false, "{v}");
    }

    /// At start, the grant of an interrupted command request is revoked in
    /// its slot (cwd and session): the same call finds nothing.
    #[tokio::test]
    async fn interrupted_command_grant_slot_is_revoked() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_at(&w, "/w/sub", Some("s1")).await;
        w.ctx
            .approvals
            .as_ref()
            .unwrap()
            .transition_by(
                rid,
                &[State::Pending],
                State::Approved,
                Some((OWN, None)),
                None,
                SystemTime::now(),
            )
            .unwrap();
        let slot = crate::grants::slot_key(&call_key(), "/w/sub", Some("s1"));
        w.ctx
            .grants
            .insert(slot, rid, SystemTime::now() + Duration::from_secs(600))
            .unwrap();
        let recs = reconcile_interrupted(&w.ctx);
        assert_eq!(recs.len(), 1);
        assert!(w.ctx.grants.is_empty());
        let v = consume_at(&w, "/w/sub", Some("s1")).await;
        assert_eq!(v["granted"], false, "{v}");
    }

    /// A pending command request is reused only for the same call from the
    /// same folder and session; another session or folder makes a new one.
    #[tokio::test]
    async fn dedup_is_per_cwd_and_session() {
        let w = world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false);
        let rid = create_at(&w, "/w/sub", Some("s1")).await;
        let other_session = create_at(&w, "/w/sub", Some("s2")).await;
        assert_ne!(other_session, rid);
        let no_session = create_at(&w, "/w/sub", None).await;
        assert_ne!(no_session, rid);
        let other_cwd = create_at(&w, "/w", Some("s1")).await;
        assert_ne!(other_cwd, rid);
        assert_eq!(create_at(&w, "/w/sub", Some("s1")).await, rid);
    }

    // ------------------------------------------- two hook runs of one call

    /// A `call` argument.
    fn x(n: u8) -> String {
        crate::grants::hex(&[n; 32])
    }

    /// [`command_args_at`] `/w/sub`, session `s1`, for `call`; `blocking`:
    /// from the blocking entry's run, which says it is live.
    fn hook_args(call: &str, blocking: bool) -> Value {
        let mut v = command_args_at("/w/sub", Some("s1"));
        v["call"] = call.into();
        if blocking {
            v["blocking"] = true.into();
            v["live"] = true.into();
        }
        v
    }

    async fn hook_consume(w: &World, call: &str, blocking: bool) -> Value {
        let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, hook_args(call, blocking)).await;
        assert_eq!(v["ok"], true, "{v}");
        v
    }

    async fn hook_create(w: &World, call: &str, blocking: bool) -> u64 {
        let v = op(&w.ctx, OWN, OP_APPROVAL_CREATE, hook_args(call, blocking)).await;
        assert_eq!(v["ok"], true, "{v}");
        v["request"].as_u64().unwrap()
    }

    async fn call_blocking(w: &World, uid: u32, rid: u64, call: &str) -> Value {
        let v = op(
            &w.ctx,
            uid,
            OP_APPROVAL_SHOW,
            json!({"request": rid, "call": call}),
        )
        .await;
        v["call_blocking"].clone()
    }

    /// Asks for the command again and approves it: a new grant in the slot.
    async fn approve_again(w: &World) -> u64 {
        let rid = create_at(w, "/w/sub", Some("s1")).await;
        let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(w.ctx.grants.len(), 1);
        rid
    }

    fn hook_world() -> World {
        world_in(crate::ops::Mode::Personal, OWN, ASK_FORCE_PUSH, false)
    }

    #[tokio::test]
    async fn the_same_call_gets_the_same_answer() {
        for base_first in [true, false] {
            let w = hook_world();
            let rid = approve_again(&w).await;
            for blocking in [!base_first, base_first] {
                let v = hook_consume(&w, &x(1), blocking).await;
                assert_eq!(v["granted"], true, "{v}");
                assert_eq!(v["approval"], rid, "{v}");
            }
            assert_eq!(approval_records(&w, rid, "grant_used").len(), 1);
            for blocking in [true, false] {
                let v = hook_consume(&w, &x(1), blocking).await;
                assert_eq!(v["granted"], false, "{v}");
                assert!(v.get("approval").is_none(), "{v}");
            }
        }
    }

    #[tokio::test]
    async fn a_third_run_never_uses_a_newer_grant() {
        let w = hook_world();
        approve_again(&w).await;
        for blocking in [false, true] {
            assert_eq!(hook_consume(&w, &x(1), blocking).await["granted"], true);
        }
        let newer = approve_again(&w).await;
        for blocking in [false, true] {
            assert_eq!(hook_consume(&w, &x(1), blocking).await["granted"], false);
        }
        assert_eq!(w.ctx.grants.len(), 1);
        let v = hook_consume(&w, &x(2), false).await;
        assert_eq!(v["approval"], newer, "{v}");
    }

    #[tokio::test]
    async fn another_call_gets_nothing() {
        let w = hook_world();
        approve_again(&w).await;
        assert_eq!(hook_consume(&w, &x(1), false).await["granted"], true);
        assert_eq!(hook_consume(&w, &x(2), true).await["granted"], false);
        let v = consume_at(&w, "/w/sub", Some("s1")).await;
        assert_eq!(v["granted"], false, "{v}");
        // The other run still has its answer.
        assert_eq!(hook_consume(&w, &x(1), true).await["granted"], true);
    }

    #[tokio::test]
    async fn the_answer_is_bound() {
        let w = hook_world();
        approve_again(&w).await;
        assert_eq!(hook_consume(&w, &x(1), false).await["granted"], true);
        let set = |path: &str, to: &str| {
            let mut v = hook_args(&x(1), true);
            *v.pointer_mut(path).unwrap() = to.into();
            v
        };
        let mut other_command = command_args_for("git push --force origin dev");
        other_command["rec"]["session"] = "s1".into();
        for k in ["call", "blocking", "live"] {
            other_command[k] = hook_args(&x(1), true)[k].clone();
        }
        for args in [
            set("/rec/project", "/w"),
            set("/rec/session", "s2"),
            set("/rec/tool", "Shell"),
            set("/rec/agent", "codex"),
            set("/project", "/"),
            other_command,
        ] {
            let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, args.clone()).await;
            assert_eq!(v["granted"], false, "{args}: {v}");
        }
        let v = op(&w.ctx, 4242, OP_GRANT_CONSUME, hook_args(&x(1), true)).await;
        assert_ne!(v["granted"], true, "{v}");
        assert_eq!(hook_consume(&w, &x(1), true).await["granted"], true);
    }

    #[tokio::test]
    async fn concurrent_twins_both_get_it() {
        let w = hook_world();
        for n in 0..100 {
            let rid = approve_again(&w).await;
            let call = x(n);
            let (a, b) = tokio::join!(
                hook_consume(&w, &call, false),
                hook_consume(&w, &call, true)
            );
            assert_eq!((&a["granted"], &b["granted"]), (&json!(true), &json!(true)));
            assert_eq!(approval_records(&w, rid, "grant_used").len(), 1);
        }
    }

    #[tokio::test]
    async fn an_unrecorded_use_is_not_remembered() {
        let w = hook_world();
        approve_again(&w).await;
        w.ctx.writer.stop(None).await.unwrap();
        let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, hook_args(&x(1), false)).await;
        assert_eq!(v["error"], "unrecorded", "{v}");
        for blocking in [true, false] {
            assert_eq!(hook_consume(&w, &x(1), blocking).await["granted"], false);
        }
    }

    #[tokio::test]
    async fn one_call_never_opens_two_requests() {
        for action in ["approve", "reject"] {
            let w = hook_world();
            assert_eq!(hook_consume(&w, &x(1), true).await["granted"], false);
            let rid = hook_create(&w, &x(1), false).await;
            let v = decide_with(&w.ctx, OWN, rid, action, None).await;
            assert_eq!(v["ok"], true, "{v}");
            assert_eq!(hook_create(&w, &x(1), true).await, rid, "{action}");
            assert_ne!(hook_create(&w, &x(2), true).await, rid, "{action}");
        }
        // Both at once.
        let w = hook_world();
        let call = x(3);
        let (a, b) = tokio::join!(hook_create(&w, &call, false), hook_create(&w, &call, true));
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn lockdown_forgets() {
        for scope in ["all", "connectors"] {
            let w = hook_world();
            approve_again(&w).await;
            assert_eq!(hook_consume(&w, &x(1), false).await["granted"], true);
            let lock = |on: bool| {
                op(
                    &w.ctx,
                    OWN,
                    saiife_ipc::msg::OP_LOCKDOWN_SET,
                    json!({"on": on, "scope": scope, "reason": "test"}),
                )
            };
            let v = lock(true).await;
            assert_eq!(v["ok"], true, "{v}");
            let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, hook_args(&x(1), true)).await;
            assert_eq!(v["error"], "lockdown", "{v}");
            w.ctx.lockdown.set(None).unwrap();
            let v = hook_consume(&w, &x(1), true).await;
            assert_eq!(v["granted"], false, "{scope}: {v}");
        }
    }

    #[tokio::test]
    async fn blocking_is_per_call() {
        let w = hook_world();
        let rid = hook_create(&w, &x(1), false).await;
        assert_eq!(call_blocking(&w, OWN, rid, &x(1)).await, false);
        // The blocking entry's run, but not certain that it blocks.
        let mut v = hook_args(&x(1), true);
        v["live"] = false.into();
        let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, v).await;
        assert_eq!(v["call_blocking"], false, "{v}");
        // A base run cannot announce one.
        let mut v = hook_args(&x(1), true);
        v["blocking"] = false.into();
        let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, v).await;
        assert_eq!(v["call_blocking"], false, "{v}");
        let v = hook_consume(&w, &x(1), true).await;
        assert_eq!(v["call_blocking"], true, "{v}");
        assert_eq!(hook_consume(&w, &x(1), false).await["call_blocking"], true);
        assert_eq!(call_blocking(&w, OWN, rid, &x(1)).await, true);
        assert_eq!(call_blocking(&w, OWN, rid, &x(2)).await, false);
        assert_ne!(call_blocking(&w, 4242, rid, &x(1)).await, true);
        // Without `call` there is no such answer.
        let v = op(&w.ctx, OWN, OP_APPROVAL_SHOW, json!({"request": rid})).await;
        assert!(v.get("call_blocking").is_none(), "{v}");
        let v = consume_at(&w, "/w/sub", Some("s1")).await;
        assert!(v.get("call_blocking").is_none(), "{v}");
    }

    #[tokio::test]
    async fn call_is_64_lowercase_hex() {
        let w = hook_world();
        let rid = hook_create(&w, &x(1), false).await;
        for bad in [
            json!(""),
            json!("ab"),
            json!(1),
            json!("AB".repeat(32)),
            json!("+1".repeat(32)),
        ] {
            let mut args = hook_args(&x(1), true);
            args["call"] = bad.clone();
            for o in [OP_GRANT_CONSUME, OP_APPROVAL_CREATE] {
                let v = op(&w.ctx, OWN, o, args.clone()).await;
                assert_eq!(v["error"], "bad_request", "{o} {bad}: {v}");
            }
            let v = op(
                &w.ctx,
                OWN,
                OP_APPROVAL_SHOW,
                json!({"request": rid, "call": bad}),
            )
            .await;
            assert_eq!(v["error"], "bad_request", "{v}");
        }
    }

    /// The two hook runs are Claude Code's: another agent's `call` changes
    /// nothing, not even a malformed one.
    #[tokio::test]
    async fn only_claude_links_its_hook_runs() {
        for agent in ["codex", "gemini", "Claude", ""] {
            let w = hook_world();
            let args = |call: &str| {
                let mut v = hook_args(call, true);
                v["rec"]["agent"] = agent.into();
                v
            };
            let v = op(&w.ctx, OWN, OP_APPROVAL_CREATE, args(&x(1))).await;
            let rid = v["request"].as_u64().unwrap();
            let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, args("no hex")).await;
            assert_eq!(v["granted"], false, "{agent}: {v}");
            assert!(v.get("call_blocking").is_none(), "{agent}: {v}");
            assert!(call_blocking(&w, OWN, rid, &x(1)).await.is_null());
            let v = decide_with(&w.ctx, OWN, rid, "approve", None).await;
            assert_eq!(v["ok"], true, "{v}");
            let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, args(&x(1))).await;
            assert_eq!(v["granted"], true, "{agent}: {v}");
            let mut base = args(&x(1));
            base["blocking"] = false.into();
            let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, base).await;
            assert_eq!(v["granted"], false, "{agent}: {v}");
        }
    }

    #[tokio::test]
    async fn locked_mode_ignores_call() {
        let policy = format!("{ASK_FORCE_PUSH}[approval]\napprovers = [\"ann\"]\n");
        let w = world_in(crate::ops::Mode::Locked, 0, &policy, false);
        let mut bad = hook_args(&x(1), true);
        bad["call"] = "no hex".into();
        for args in [
            command_args_at("/w/sub", Some("s1")),
            hook_args(&x(1), true),
            bad,
        ] {
            let v = op(&w.ctx, OWN, OP_GRANT_CONSUME, args.clone()).await;
            assert_eq!(v, json!({"id": 7, "ok": true, "granted": false}), "{args}");
            let v = op(&w.ctx, OWN, OP_APPROVAL_CREATE, args).await;
            let rid = v["request"].as_u64().unwrap();
            assert_eq!(v, json!({"id": 7, "ok": true, "request": rid}));
            assert!(call_blocking(&w, OWN, rid, &x(1)).await.is_null());
        }
        assert!(!w.ctx.hook_calls.any());
    }
}
