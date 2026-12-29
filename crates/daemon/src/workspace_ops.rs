//! The Workspace link ops (plan 29, Tasks 3 and 4).
//!
//! Task 3, the machine side on the control socket (`saiife.sock`):
//! `workspace.pair.begin`, `.pair.status`, `.pair.confirm`, `workspace.devices`
//! and `workspace.revoke`. These are the only ways to add or remove a
//! trusted device; `link.sock` has no route to them.
//!
//! Task 4, `link.sock`: [`dispatch_link`] and [`execute`], in
//! `crate::workspace_link` and re-exported here.

use crate::ops::{Conn, Ctx};
use crate::touch::{unix_now, IssueKey, Issued};
use crate::workspace::ClaimOutcome;
// Task 4, link.sock (`crate::workspace_link`).
pub use crate::workspace_link::{dispatch_link, execute, Refused, Via, HANDLED, LATER};
use saiife_audit::{DecisionKind, Record};
use saiife_ipc::msg::{
    err, err_with, ok, ErrorCode, Request, OP_WORKSPACE_DEVICES, OP_WORKSPACE_HUB_RELEASE,
    OP_WORKSPACE_PAIR_BEGIN, OP_WORKSPACE_PAIR_CONFIRM, OP_WORKSPACE_PAIR_STATUS,
    OP_WORKSPACE_REVOKE,
};
use saiife_ipc::peer::{comm, PeerCred};
use saiife_touch::{Assertion, Credential, TouchClass, TouchError, LOCAL_RP_ID};
use saiife_wire::pair::{self, DeviceKind, PairStatus};
use saiife_wire::WireError;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The polkit `--detail` of confirming a pairing (as `lockdown::OFF_DETAIL`).
pub const PAIR_DETAIL: &str = "workspace pair";
/// The polkit `--detail` of revoking a device.
pub const REVOKE_DETAIL: &str = "workspace revoke";
/// The longest label a person gives an offer (as the wire's device labels).
const MAX_LABEL_CHARS: usize = 40;
/// A hub pairing accepted while another local user owns the hub claim.
pub const CLAIM_OF_ANOTHER_USER: &str = "the device is paired on this machine, but the hub \
     claim was not sent: this machine's hub claim belongs to another local user and stays \
     theirs; release it (admin: saiife workspace hub release) only to move the machine to \
     another account";
/// A further hub pairing of the user who owns the hub claim, accepted by
/// somebody else.
pub const CLAIM_STANDS: &str = "the device is paired on this machine; no hub claim was sent, \
     because this machine's hub claim already belongs to the user of this pairing: nothing \
     more is needed (if the machine was removed from its account, that user must pair again \
     and accept it themselves)";
/// The same while that user's own claim still waits for the hub's answer.
pub const CLAIM_WAITS: &str = "the device is paired on this machine; no second hub claim was \
     sent, because a claim of the same user already waits for the hub's answer: nothing more \
     is needed unless the hub does not confirm it (saiife workspace activity status)";
/// A hub pairing accepted while another local user's claim waits for the
/// hub's answer (there is nothing to release yet).
pub const CLAIM_OF_ANOTHER_WAITS: &str = "the device is paired on this machine, but the hub \
     claim was not sent: another local user's pairing is waiting for the hub's answer (10 \
     minutes at most); pair again after that";
/// A hub pairing accepted while a release of the hub claim waits, or begun
/// before one that is already over.
pub const CLAIM_WHILE_RELEASING: &str = "the device is paired on this machine, but the hub \
     claim was not sent: a release of the hub claim was requested; pair again once it is done";

/// The hub confirmed a claim, but the activity owner could not be saved (the
/// reason of the `activity_owner_not_saved` record; no path).
pub const OWNER_NOT_SAVED: &str = "the hub confirmed the claim, but the activity owner could \
     not be saved; no activity is sent until the daemon's state dir is writable and the hub \
     confirms the claim again";

/// `workspace.pair.begin | .pair.status | .pair.confirm | workspace.devices |
/// workspace.revoke` on the control socket.
///
/// Who: root and `[admin] groups`, or an `[approval] approvers` member (in
/// the personal broker, its own user). `pair.begin`, `pair.status`,
/// `devices` and a reject need nothing more. Granting power (`pair.confirm`
/// with `accept: true`, `revoke`) makes an approver pass
/// [`crate::lockdown::may_turn_off`], i.e. `same_user` re-authentication,
/// refused like `lockdown off`. `pair.status` is for the user who began the
/// offer only; `pair.confirm` for that user or an admin.
pub async fn handle(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    match req.op.as_str() {
        OP_WORKSPACE_PAIR_BEGIN => begin(ctx, conn, req).await,
        OP_WORKSPACE_PAIR_STATUS => status(ctx, conn, req).await,
        OP_WORKSPACE_PAIR_CONFIRM => confirm(ctx, conn, req).await,
        OP_WORKSPACE_DEVICES => devices(ctx, conn, req).await,
        OP_WORKSPACE_REVOKE => revoke(ctx, conn, req).await,
        OP_WORKSPACE_HUB_RELEASE => hub_release(ctx, conn, req).await,
        other => err(
            req.id,
            ErrorCode::UnknownOp,
            &format!("unknown op {other:?}"),
        ),
    }
}

/// What the caller is.
struct Caller {
    admin: bool,
    /// The daemon's own lookup of the caller's name.
    name: String,
}

/// A `workspace` record for `action`, with the caller's identity.
async fn record(ctx: &Arc<Ctx>, conn: &Conn, action: &str) -> Record {
    let peer = &conn.peer;
    let mut rec = ctx.record("workspace", action);
    rec.uid = Some(peer.uid);
    rec.sid = peer.sid.clone();
    rec.user = ctx.peer_name(peer).await;
    rec.extra.insert("action".into(), action.into());
    rec.extra.insert(
        "peer".into(),
        json!({"pid": peer.pid, "comm": comm(peer.pid)}),
    );
    rec
}

async fn append(ctx: &Arc<Ctx>, rec: Record) {
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!("saiifed: warning: cannot write workspace record: {e}");
    }
}

/// Writes a `deny` record with `rule` and answers `code`.
async fn refuse(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    id: u64,
    action: &str,
    code: ErrorCode,
    rule: &str,
    why: &str,
) -> Value {
    let mut rec = record(ctx, conn, action).await;
    rec.decision = DecisionKind::Deny;
    rec.rule = Some(rule.into());
    rec.reason = Some(why.into());
    append(ctx, rec).await;
    let mut m = Map::new();
    m.insert("rule".into(), rule.into());
    err_with(id, code, why, m)
}

/// Admin or approver, else a `forbidden` answer (and a `deny` record).
async fn caller(ctx: &Arc<Ctx>, conn: &Conn, id: u64, action: &str) -> Result<Caller, Value> {
    let admin = ctx.peer_is_admin(&conn.peer).await;
    if !admin && !crate::approval_ops::is_approver(ctx, &conn.peer).await {
        return Err(refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Forbidden,
            "forbidden",
            "the Workspace is for root, [admin] groups and [approval] approvers",
        )
        .await);
    }
    // A pairing belongs to a user name; only the daemon's own lookup counts.
    match ctx.peer_name(&conn.peer).await.filter(|n| !n.is_empty()) {
        Some(name) => Ok(Caller { admin, name }),
        None => Err(err(
            id,
            ErrorCode::Unavailable,
            "cannot resolve your user name",
        )),
    }
}

/// The re-authentication that grants power: none for an admin; an approver
/// passes `may_turn_off` (same text and rule as a refused `lockdown off`).
async fn power(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    id: u64,
    action: &str,
    who: &Caller,
    (detail, what): (&'static str, &str),
    auth: Option<[u8; 32]>,
) -> Result<(), Value> {
    if who.admin {
        return Ok(());
    }
    match crate::lockdown::may_turn_off(ctx, conn, detail, auth).await {
        Ok(()) => Ok(()),
        Err(r) => {
            let (rule, why) = crate::lockdown::off_refusal(&r, what);
            Err(refuse(
                ctx,
                conn,
                id,
                action,
                ErrorCode::Forbidden,
                rule,
                &format!("refused ({rule}): {why}"),
            )
            .await)
        }
    }
}

fn str_arg<'a>(req: &'a Request, name: &str) -> Result<&'a str, Value> {
    match req.args.get(name) {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 256 => Ok(s),
        _ => Err(err(
            req.id,
            ErrorCode::BadRequest,
            &format!("{} takes {name}: a string", req.op),
        )),
    }
}

fn auth_of(req: &Request) -> Result<Option<[u8; 32]>, Value> {
    crate::approval_ops::auth_arg(&req.args).map_err(|e| err(req.id, ErrorCode::BadRequest, &e))
}

/// The answer to a change whose record could not be written.
fn unrecorded(id: u64, what: &str, e: &str) -> Value {
    err(
        id,
        ErrorCode::Unrecorded,
        &format!("{what}, but its record could not be written: {e}"),
    )
}

fn wire_code(e: &WireError) -> ErrorCode {
    match e {
        WireError::PairFull => ErrorCode::Busy,
        WireError::Store(_) => ErrorCode::Unavailable,
        WireError::Malformed(_) => ErrorCode::BadRequest,
        _ => ErrorCode::Internal,
    }
}

/// `workspace.pair.begin {label?}` -> `{pair_id, fragment, machine_id,
/// expires_at, origins}`. The fragment holds the offer's secret: it is only in this
/// answer, never in a record or a log.
async fn begin(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let label = match req.args.get("label") {
        None | Some(Value::Null) => None,
        Some(Value::String(s))
            if s.chars().count() <= MAX_LABEL_CHARS && !s.chars().any(char::is_control) =>
        {
            Some(s.clone())
        }
        Some(_) => {
            return err(
                id,
                ErrorCode::BadRequest,
                "label is a string of at most 40 characters without control characters",
            )
        }
    };
    let who = match caller(ctx, conn, id, "pair_offer").await {
        Ok(w) => w,
        Err(e) => return e,
    };
    let now = ctx.workspace.now();
    let offer = match ctx.workspace.begin_pair(&who.name, label.clone(), now) {
        Ok(o) => o,
        Err(e) => return err(id, wire_code(&e), &e.to_string()),
    };
    let mut rec = record(ctx, conn, "pair_offer").await;
    rec.extra.insert("label".into(), json!(label));
    rec.extra
        .insert("pair_id".into(), offer.pair_id.clone().into());
    rec.extra
        .insert("expires_at".into(), offer.expires_at.into());
    if let Err(e) = ctx.writer.append(rec).await {
        // The fragment is withheld; the offer lapses unused.
        return unrecorded(id, "the offer is open", &e);
    }
    let mut m = Map::new();
    m.insert("pair_id".into(), offer.pair_id.clone().into());
    m.insert("fragment".into(), pair::fragment(&offer).into());
    m.insert("machine_id".into(), offer.machine_id.clone().into());
    m.insert("expires_at".into(), offer.expires_at.into());
    // The effective `[workspace] origins`, so `pair` can say when the hosted
    // Workspace's origin is missing.
    m.insert(
        "origins".into(),
        crate::workspace_touch::origins(ctx).into(),
    );
    ok(id, m)
}

/// `workspace.pair.status {pair_id}` -> the wire's `PairStatus`: once a
/// device answered also its `kind` (`browser` or `phone`) and
/// `can_approve_commands`, as the machine verified them. Only for the
/// user who began the offer (not even an admin: the short code is for the
/// person at the screen).
async fn status(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let pair_id = match str_arg(&req, "pair_id") {
        Ok(p) => p.to_string(),
        Err(e) => return e,
    };
    let who = match caller(ctx, conn, id, "pair_status").await {
        Ok(w) => w,
        Err(e) => return e,
    };
    let now = ctx.workspace.now();
    if ctx
        .workspace
        .offer_owner(&pair_id, now)
        .is_some_and(|o| o != who.name)
    {
        return refuse(
            ctx,
            conn,
            id,
            "pair_status",
            ErrorCode::Forbidden,
            "forbidden",
            "this pairing was begun by another user",
        )
        .await;
    }
    let st = serde_json::to_value(ctx.workspace.pair_status(&pair_id, now)).unwrap_or(Value::Null);
    let mut m = st.as_object().cloned().unwrap_or_default();
    m.remove("id");
    ok(id, m)
}

/// `workspace.pair.confirm {pair_id, accept, accept_phone?, auth?, touch?}`
/// -> `{device_id, state}` (`active` or `rejected`). Accepting a phone needs
/// `accept_phone: true` (else `phone_not_confirmed`, before any prompt): a
/// caller that does not know about phones, such as an older CLI, asked its
/// user about a browser. The user who began the offer or an
/// admin may confirm. A reject grants nothing and needs no
/// re-authentication; an accept does (an approver passes `may_turn_off`),
/// and in the personal broker, once the user has a touch credential, also
/// `touch`: a touch of a local security key (see [`pair_touch_needed`]).
/// A hub pairing accepted by the user who began it queues a claim; the hub's
/// answer to it, not this accept, makes that uid the activity owner
/// ([`crate::workspace::ActivityOwner`]). For an accepted hub pairing the
/// answer adds `hub_claim`: `"pending"` (that claim waits for the hub),
/// `"sent"` (accepted by somebody else: a claim that makes no owner) or
/// `"not_sent"`, with a `warning`, when another local user owns the hub
/// claim or waits for it, when the offer's user does and somebody else
/// accepted, or when a release was requested: the device then pairs locally
/// only.
async fn confirm(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let pair_id = match str_arg(&req, "pair_id") {
        Ok(p) => p.to_string(),
        Err(e) => return e,
    };
    let Some(accept) = req.args.get("accept").and_then(Value::as_bool) else {
        return err(
            id,
            ErrorCode::BadRequest,
            "workspace.pair.confirm takes accept: true|false",
        );
    };
    let accept_phone = match req.args.get("accept_phone") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return err(
                id,
                ErrorCode::BadRequest,
                "workspace.pair.confirm takes accept_phone: true|false",
            )
        }
    };
    let auth = match auth_of(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let touch = match touch_arg(&req) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let action = if accept { "paired" } else { "pair_rejected" };
    let who = match caller(ctx, conn, id, action).await {
        Ok(w) => w,
        Err(e) => return e,
    };
    let now = ctx.workspace.now();
    // The personal broker's own user counts as an admin; the offer must
    // still be its own (the pairing touch is bound to the caller's uid).
    let personal = ctx.mode == crate::ops::Mode::Personal;
    if (!who.admin || personal)
        && ctx
            .workspace
            .offer_owner(&pair_id, now)
            .is_none_or(|o| o != who.name)
    {
        return refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Forbidden,
            "forbidden",
            "only the user who began this pairing, or an admin, can confirm it",
        )
        .await;
    }
    if accept && ctx.workspace.locked() {
        return refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Unavailable,
            "workspace_locked",
            "the Workspace is locked (see the daemon's start warning); nothing is paired",
        )
        .await;
    }
    // Nothing waiting: say so before any prompt.
    let PairStatus::Requested {
        short_code,
        label,
        device_id,
        kind,
        can_approve_commands,
    } = ctx.workspace.pair_status(&pair_id, now)
    else {
        return err(
            id,
            ErrorCode::BadRequest,
            "no device is waiting under this pair_id (it expired, or no device answered)",
        );
    };
    if accept && kind == DeviceKind::Phone && !accept_phone {
        return refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Forbidden,
            "phone_not_confirmed",
            if can_approve_commands {
                PHONE_NOT_CONFIRMED
            } else {
                PHONE_NOT_CONFIRMED_NO_COMMANDS
            },
        )
        .await;
    }
    if accept {
        if let Err(e) = power(
            ctx,
            conn,
            id,
            action,
            &who,
            (PAIR_DETAIL, "pairing a device"),
            auth,
        )
        .await
        {
            return e;
        }
    }
    let approved_by = if accept {
        let offer = PairOffer {
            pair_id: &pair_id,
            device_id: &device_id,
            short_code: &short_code,
            kind,
            can_approve_commands,
        };
        match pair_touch(ctx, conn, id, action, offer, touch).await {
            Ok(a) => a,
            Err(e) => return e,
        }
    } else {
        None
    };
    // The personal broker marks the uid "touch required" before any device
    // or passkey is saved: a later pairing or first enrolment then needs a
    // local key's touch even if every device is revoked. Not saved: refused.
    if accept && personal {
        let (c, uid) = (Arc::clone(ctx), conn.peer.uid);
        let marked = tokio::task::spawn_blocking(move || c.touch_required.set(uid))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
        if let Err(e) = marked {
            return refuse(
                ctx,
                conn,
                id,
                action,
                ErrorCode::Unavailable,
                "touch_required_not_saved",
                &format!("the touch-required marker could not be saved ({e}); nothing is paired"),
            )
            .await;
        }
    }
    // The prompt can take minutes: an offer that expired meanwhile is gone.
    let now = ctx.workspace.now();
    // Read before the confirm spends the offer: only the user who began it
    // can become the activity owner (the accepting uid of its hub claim).
    let accepter = (accept
        && ctx.workspace.offer_owner(&pair_id, now).as_deref() == Some(who.name.as_str()))
    .then(|| (conn.peer.uid, conn.peer.sid.clone()));
    // The held passkey is stored first (in a blocking task: it writes the
    // touch files); a device save that fails takes it out again.
    let added: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let not_saved: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let confirmed = {
        let (ctx, pair_id, added, not_saved) = (
            Arc::clone(ctx),
            pair_id.clone(),
            Arc::clone(&added),
            Arc::clone(&not_saved),
        );
        tokio::task::spawn_blocking(move || {
            ctx.workspace.confirm_pair_with(
                &pair_id,
                accept,
                now,
                &|c| match ctx.touch.add(c.clone()) {
                    Ok(()) => {
                        *added.lock().unwrap_or_else(|e| e.into_inner()) = Some(c.id.clone());
                        Ok(())
                    }
                    Err(e) => {
                        *not_saved.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.clone());
                        Err(e)
                    }
                },
                accepter,
            )
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
    };
    // A device save that failed after the credential was stored takes the
    // credential out again; a rollback that fails is logged and audited.
    let mut orphan = String::new();
    if confirmed.is_err() {
        let stored = added.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(cid) = stored {
            let r = take_passkeys(ctx, &[saiife_wire::b64::enc(&cid)]).await;
            audit_removal(ctx, conn, &device_id, &r, PAIR_KEEPS).await;
            if !r.failed.is_empty() {
                orphan = format!(
                    "; its passkey {} could not be removed again and stays in the touch store",
                    r.failed[0].0
                );
            }
        }
    }
    let (device, claim) = match confirmed {
        Ok(Some((d, c))) => (Some(d), c),
        Ok(None) => (None, ClaimOutcome::NotHub),
        Err(e) => {
            let rule = if ctx.workspace.locked() {
                "workspace_locked"
            } else {
                "workspace_not_saved"
            };
            return refuse(
                ctx,
                conn,
                id,
                action,
                ErrorCode::Internal,
                rule,
                &format!("the device was not paired: {e}{orphan}"),
            )
            .await;
        }
    };
    if accept && device.is_none() {
        return err(
            id,
            ErrorCode::BadRequest,
            "the pairing lapsed before it was confirmed; begin a new one",
        );
    }
    let mut rec = record(ctx, conn, action).await;
    rec.extra.insert("device".into(), device_id.clone().into());
    rec.extra.insert("label".into(), label.into());
    rec.extra.insert("pair_id".into(), pair_id.into());
    rec.extra.insert("device_kind".into(), kind.name().into());
    rec.extra
        .insert("can_approve_commands".into(), can_approve_commands.into());
    if let Some(d) = &device {
        rec.extra
            .insert("owner".into(), d.owner_user.clone().into());
        rec.extra.insert("short_code".into(), short_code.into());
    }
    let state = if accept { "active" } else { "rejected" };
    // `extra.passkey` is the stored credential's id, or null.
    let passkey = device
        .as_ref()
        .and_then(|d| d.touch_credentials.first().cloned());
    let reason = not_saved.lock().unwrap_or_else(|e| e.into_inner()).take();
    if accept {
        rec.extra.insert("passkey".into(), json!(passkey));
    }
    if let Some(by) = approved_by {
        rec.extra.insert("approved_by".into(), by.into());
    }
    if let Err(e) = ctx.writer.append(rec).await {
        return unrecorded(id, &format!("the device is {state}"), &e);
    }
    let (hub_claim, hub_warning) = match claim {
        ClaimOutcome::NotHub => (None, None),
        ClaimOutcome::Pending => (Some("pending"), None),
        ClaimOutcome::Queued => (Some("sent"), None),
        ClaimOutcome::RefusedOtherOwner => (Some("not_sent"), Some(CLAIM_OF_ANOTHER_USER)),
        ClaimOutcome::RefusedOtherAttempt => (Some("not_sent"), Some(CLAIM_OF_ANOTHER_WAITS)),
        ClaimOutcome::OwnerHasClaim => (Some("not_sent"), Some(CLAIM_STANDS)),
        ClaimOutcome::OwnerWaits => (Some("not_sent"), Some(CLAIM_WAITS)),
        ClaimOutcome::ReleaseWaiting => (Some("not_sent"), Some(CLAIM_WHILE_RELEASING)),
    };
    let mut m = Map::new();
    m.insert("device_id".into(), device_id.into());
    m.insert("state".into(), state.into());
    if let Some(c) = hub_claim {
        m.insert("hub_claim".into(), c.into());
    }
    if let Some(w) = hub_warning {
        m.insert("warning".into(), w.into());
    }
    if let Some(p) = passkey {
        m.insert("passkey".into(), p.into());
    } else if let Some(why) = reason {
        m.insert("passkey".into(), "not_saved".into());
        m.insert("passkey_reason".into(), why.into());
    }
    ok(id, m)
}

/// The `touch` argument of `workspace.pair.confirm`: an assertion, or
/// `None` when absent or null.
fn touch_arg(req: &Request) -> Result<Option<Assertion>, Value> {
    match req.args.get("touch") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| {
            err(
                req.id,
                ErrorCode::BadRequest,
                &format!("touch is not an assertion: {e}"),
            )
        }),
    }
}

/// What a pairing touch is bound to: the waiting offer.
#[derive(Clone, Copy)]
struct PairOffer<'a> {
    pair_id: &'a str,
    device_id: &'a str,
    short_code: &'a str,
    kind: DeviceKind,
    can_approve_commands: bool,
}

impl PairOffer<'_> {
    fn summary(&self) -> String {
        format!("pair {} {}", self.kind.name(), self.short_code)
    }

    fn fields(&self, uid: u32) -> BTreeMap<String, String> {
        let mut f = BTreeMap::new();
        f.insert("action".to_string(), "pair".to_string());
        f.insert("pair_id".to_string(), self.pair_id.to_string());
        f.insert("device_id".to_string(), self.device_id.to_string());
        f.insert("device_kind".to_string(), self.kind.name().to_string());
        f.insert(
            "can_approve_commands".to_string(),
            self.can_approve_commands.to_string(),
        );
        f.insert("uid".to_string(), uid.to_string());
        f
    }
}

/// The text of a `phone_not_confirmed` refusal. An older CLI shows it after
/// it asked about a browser.
const PHONE_NOT_CONFIRMED: &str = "a PHONE wants to pair, not a browser, and it would be able to \
     approve commands on this machine; nothing is paired. If you expect a phone, update saiife \
     and run saiife workspace pair --hosted or --local again, as before: it asks you about the \
     phone";
const PHONE_NOT_CONFIRMED_NO_COMMANDS: &str = "a PHONE wants to pair, not a browser; nothing is \
     paired. If you expect a phone, update saiife and run saiife workspace pair --hosted or \
     --local again, as before: it asks you about the phone";

/// The text of a `pairing_needs_key` refusal.
const NEEDS_KEY: &str = "pairing a device needs a touch of a security key enrolled on this \
     machine, and a paired device cannot approve a new one: pair with an enrolled security key; \
     if none can be used, host recovery clears the requirement (with the daemon stopped, \
     remove your uid from state/touch_required.json)";

/// Whether pairing a device for `peer` needs a touch of one of its local
/// security keys (the personal broker only: there the user's own account
/// is all the other checks see, so an agent running as the user could pair
/// its own device). `Ok(None)`: no touch (the locked daemon, whose path is
/// re-authentication; or a uid with no touch credential that never paired
/// or enrolled, where host access is the proof, as for the first `touch
/// enrol`). `Ok(Some(local))`: the uid has a credential or is marked
/// "touch required" (`crate::touch_required`), and `local` are its `fido2`
/// keys of [`LOCAL_RP_ID`] (a paired device's credential never counts;
/// empty means none can approve). `Err`: the touch store cannot tell, so
/// the pairing is refused.
async fn pair_touch_needed(ctx: &Arc<Ctx>, peer: &PeerCred) -> Result<Option<Vec<Credential>>, ()> {
    if ctx.mode != crate::ops::Mode::Personal {
        return Ok(None);
    }
    if ctx.touch.is_unreadable() {
        return Err(());
    }
    let c = Arc::clone(ctx);
    let uid = peer.uid;
    let (all, marked) = tokio::task::spawn_blocking(move || {
        (c.touch.credentials_of(uid), c.touch_required.is_set(uid))
    })
    .await
    .map_err(|_| ())?;
    if all.is_empty() && !marked {
        return Ok(None);
    }
    Ok(Some(
        all.into_iter()
            .filter(|c| c.kind == "fido2" && c.rp_id == LOCAL_RP_ID)
            .collect(),
    ))
}

/// The touch check of an accepted pairing, after `power`: `Ok(None)` when
/// none is needed, `Ok(Some(credential id))` when a local key approved,
/// else the refusal (with its `deny` record). The challenge of
/// `IssueKey::Pair(uid)` is spent whatever the outcome, and its record is
/// rebuilt from the offer waiting now, so a touch begun for another offer
/// or device does not verify.
async fn pair_touch(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    id: u64,
    action: &str,
    offer: PairOffer<'_>,
    touch: Option<Assertion>,
) -> Result<Option<String>, Value> {
    let forbid = |rule: &'static str, why: String| async move {
        refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Forbidden,
            rule,
            &format!("refused ({rule}): {why}"),
        )
        .await
    };
    let local = match pair_touch_needed(ctx, &conn.peer).await {
        Ok(None) => return Ok(None),
        Ok(Some(l)) => l,
        Err(()) => {
            return Err(forbid(
                "pair_touch_required",
                "the touch devices cannot be read, so the touch a pairing needs cannot be \
                 checked; nothing is paired"
                    .into(),
            )
            .await)
        }
    };
    if local.is_empty() {
        return Err(forbid("pairing_needs_key", NEEDS_KEY.into()).await);
    }
    let Some(asr) = touch else {
        return Err(forbid(
            "pair_touch_required",
            "pairing a device needs a touch of one of your security keys (saiife workspace pair \
             --hosted or --local asks for it)"
                .into(),
        )
        .await);
    };
    let uid = conn.peer.uid;
    let (summary, fields) = (offer.summary(), offer.fields(uid));
    let c = Arc::clone(ctx);
    let ids: Vec<Vec<u8>> = local.into_iter().map(|c| c.id).collect();
    let checked = tokio::task::spawn_blocking(move || {
        let t = &c.touch;
        let key = IssueKey::Pair(uid);
        if !ids.iter().any(|i| i.as_slice() == asr.credential_id()) {
            // Not one of the local keys: refused, and the challenge burned.
            let _ = t.take(&key, uid);
            return Err(TouchError::Mismatch);
        }
        let inst = t.instance_id();
        let build = move |e: &Issued| {
            let mut i = e.clone();
            i.class = TouchClass::Enrol;
            i.summary = summary;
            i.fields = fields;
            crate::touch_ops::admin_record(inst, &i)
        };
        t.consume(&key, uid, build, &asr, LOCAL_RP_ID, unix_now())
            .map(|(ev, _)| ev.credential_id)
    })
    .await
    .unwrap_or(Err(TouchError::Unavailable));
    match checked {
        Ok(cid) => Ok(Some(cid)),
        Err(e) => Err(forbid(e.rule(), e.to_string()).await),
    }
}

/// `touch.begin {purpose: "pair", pair_id}` (from `touch_ops`): `{needed:
/// false}` when the pairing needs no touch, else the `TouchRequest` the
/// user's local security keys answer, with `needed: true`, `class` and
/// `expires_at`. For the user who began the offer, once a device answered.
pub(crate) async fn begin_pair_touch(ctx: &Arc<Ctx>, conn: &Conn, req: &Request) -> Value {
    let id = req.id;
    let pair_id = match str_arg(req, "pair_id") {
        Ok(p) => p.to_string(),
        Err(e) => return e,
    };
    let action = "pair_touch";
    let who = match caller(ctx, conn, id, action).await {
        Ok(w) => w,
        Err(e) => return e,
    };
    let now = ctx.workspace.now();
    if ctx
        .workspace
        .offer_owner(&pair_id, now)
        .is_none_or(|o| o != who.name)
    {
        return refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Forbidden,
            "forbidden",
            "only the user who began this pairing can touch for it",
        )
        .await;
    }
    let PairStatus::Requested {
        short_code,
        device_id,
        kind,
        can_approve_commands,
        ..
    } = ctx.workspace.pair_status(&pair_id, now)
    else {
        return err(
            id,
            ErrorCode::BadRequest,
            "no device is waiting under this pair_id (it expired, or no device answered)",
        );
    };
    let refusal = |rule: &'static str, why: &'static str| async move {
        refuse(
            ctx,
            conn,
            id,
            action,
            ErrorCode::Forbidden,
            rule,
            &format!("refused ({rule}): {why}"),
        )
        .await
    };
    let local = match pair_touch_needed(ctx, &conn.peer).await {
        Ok(None) => {
            let mut m = Map::new();
            m.insert("needed".into(), false.into());
            return ok(id, m);
        }
        Ok(Some(l)) if l.is_empty() => return refusal("pairing_needs_key", NEEDS_KEY).await,
        Ok(Some(l)) => l,
        Err(()) => {
            return refusal(
                "pair_touch_required",
                "the touch devices cannot be read, so a pairing cannot be approved",
            )
            .await
        }
    };
    let offer = PairOffer {
        pair_id: &pair_id,
        device_id: &device_id,
        short_code: &short_code,
        kind,
        can_approve_commands,
    };
    let uid = conn.peer.uid;
    let (summary, fields) = (offer.summary(), offer.fields(uid));
    let c = Arc::clone(ctx);
    let issued = tokio::task::spawn_blocking(move || {
        let t = &c.touch;
        t.issue(
            IssueKey::Pair(uid),
            uid,
            TouchClass::Enrol,
            summary,
            fields,
            unix_now(),
        )
        .map(|i| crate::touch_ops::admin_record(t.instance_id(), &i))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    let rec = match issued {
        Ok(r) => r,
        Err(e) => return err(id, ErrorCode::Busy, &e),
    };
    let tr = crate::touch_ops::touch_request(&rec, local.into_iter().map(|c| c.id).collect());
    let mut m = match serde_json::to_value(&tr) {
        Ok(Value::Object(m)) => m,
        _ => return err(id, ErrorCode::Internal, "cannot encode the touch request"),
    };
    m.insert("needed".into(), true.into());
    m.insert("class".into(), TouchClass::Enrol.name().into());
    m.insert("expires_at".into(), rec.expires_at.into());
    ok(id, m)
}

/// Whether `uid` has a phone now that can approve a command: an attested app
/// key in the touch store that belongs to a device still paired. Both are
/// needed: a key can be removed while the device stays, and a revoke can fail
/// to take the key out of the store. "No" takes Claude Code's blocking entry
/// away, so it must be certain: `None` when a store cannot be read, the lookup
/// fails, or these stores never knew a phone or lost their key file (they may
/// not be the ones the entry was added with).
async fn can_approve_commands(ctx: &Arc<Ctx>, uid: u32) -> Option<bool> {
    let c = Arc::clone(ctx);
    tokio::task::spawn_blocking(move || {
        if c.touch.is_unreadable() || c.workspace.locked() {
            return None;
        }
        let devices = c.workspace.devices();
        let can = c
            .touch
            .credentials_of(uid)
            .iter()
            .filter(|k| crate::touch_ops::is_attested_app_key(k))
            .map(|k| saiife_wire::b64::enc(&k.id))
            .any(|id| {
                devices.iter().any(|d| {
                    d.state == saiife_wire::device::DeviceState::Active
                        && d.touch_credentials.contains(&id)
                })
            });
        let known = devices.iter().any(|d| !d.touch_credentials.is_empty());
        (can || (known && c.touch.has_file())).then_some(can)
    })
    .await
    .unwrap_or(None)
}

/// `workspace.devices {}` -> `{devices: [Device without public_key]}`; in
/// personal mode also [`can_approve_commands`] of the caller.
async fn devices(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    if let Err(e) = caller(ctx, conn, req.id, "devices").await {
        return e;
    }
    let list: Vec<Value> = ctx
        .workspace
        .devices()
        .iter()
        .filter_map(|d| serde_json::to_value(d).ok())
        .map(|mut v| {
            if let Some(o) = v.as_object_mut() {
                o.remove("public_key");
            }
            v
        })
        .collect();
    let mut m = Map::new();
    m.insert("devices".into(), list.into());
    if ctx.mode == crate::ops::Mode::Personal {
        if let Some(can) = can_approve_commands(ctx, conn.peer.uid).await {
            m.insert("can_approve_commands".into(), can.into());
        }
    }
    ok(req.id, m)
}

/// How long `workspace.hub.release` waits for the hub to confirm.
pub const HUB_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// `workspace.hub.release {}` -> `{released}`: the owner gives up this
/// machine's hub claim (whichever account holds it). The machine key signs
/// the release, so only this machine can do it; the hub link sends it and
/// reports the hub's confirmation. Root and `[admin] groups` only: the
/// machine may then be claimed by another hub account, so an approver must
/// not be able to take it from the admin's. Recorded (`hub_release`).
async fn hub_release(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    if let Some(k) = req.args.keys().next() {
        return err(
            id,
            ErrorCode::BadRequest,
            &format!("workspace.hub.release does not take {k:?}"),
        );
    }
    match caller(ctx, conn, id, "hub_release").await {
        Ok(who) if who.admin => {}
        Ok(_) => {
            return refuse(
                ctx,
                conn,
                id,
                "hub_release",
                ErrorCode::Forbidden,
                "forbidden",
                "releasing the hub claim is for root and [admin] groups",
            )
            .await
        }
        Err(e) => return e,
    }
    if ctx.workspace.locked() {
        return refuse(
            ctx,
            conn,
            id,
            "hub_release",
            ErrorCode::Unavailable,
            "workspace_locked",
            "the Workspace is locked (see the daemon's start warning); its key signs nothing",
        )
        .await;
    }
    let before = ctx
        .workspace
        .request_hub_release(ctx.workspace.now(), conn.peer.uid);
    let rec = record(ctx, conn, "hub_release").await;
    if let Err(e) = ctx.writer.append(rec).await {
        return unrecorded(id, "the release is queued for the hub link", &e);
    }
    let deadline = tokio::time::Instant::now() + HUB_RELEASE_WAIT;
    let released = loop {
        if ctx.workspace.hub_releases() > before {
            break true;
        }
        if tokio::time::Instant::now() >= deadline {
            break false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let mut m = Map::new();
    m.insert("released".into(), released.into());
    ok(id, m)
}

/// `workspace.revoke {device_id, auth?}` -> `{device_id, state: "revoked"}`.
/// The device is refused as soon as the daemon has marked it. When
/// `devices.json` cannot be written the answer is an `internal` error that
/// says so (the revocation is in effect but must be repeated), and the
/// `revoked` record carries `saved: false` and "not saved".
async fn revoke(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let device_id = match str_arg(&req, "device_id") {
        Ok(d) => d.to_string(),
        Err(e) => return e,
    };
    let auth = match auth_of(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let who = match caller(ctx, conn, id, "revoked").await {
        Ok(w) => w,
        Err(e) => return e,
    };
    let Some(device) = ctx.workspace.device(&device_id) else {
        return err(id, ErrorCode::BadRequest, "no such device");
    };
    // Already revoked and saved: nothing to grant, no prompt. Any passkey a
    // failed removal left behind is taken out now (a retry).
    if ctx.workspace.revoked_and_saved(&device_id) {
        ctx.web_touch.close_device(&device_id);
        if let (_, Err(e)) = ctx.grants.revoke_device(&device_id) {
            eprintln!(
                "saiife: warning: the grants of device {device_id} are dropped, but that could not be saved: {e}"
            );
        }
        let r = take_passkeys(ctx, &device.touch_credentials).await;
        audit_removal(ctx, conn, &device_id, &r, REVOKED_KEEPS).await;
        return revoked_answer(id, device_id);
    }
    if let Err(e) = power(
        ctx,
        conn,
        id,
        "revoked",
        &who,
        (REVOKE_DETAIL, "revoking a device"),
        auth,
    )
    .await
    {
        return e;
    }
    let outcome = ctx.workspace.revoke(&device_id);
    // Its steer windows end with it, whatever the outcome of the save, and
    // so do the command grants its approvals left (unused): the device is
    // marked first, so a grant kept meanwhile is dropped by its own check.
    ctx.web_touch.close_device(&device_id);
    let (grants_gone, grants_saved) = ctx.grants.revoke_device(&device_id);
    // The revoke is in effect in memory now (plan 29 ordering). Its passkeys
    // leave the touch store next; a failure there never undoes the revoke.
    let removal = take_passkeys(ctx, &device.touch_credentials).await;
    let mut rec = record(ctx, conn, "revoked").await;
    rec.extra.insert("device".into(), device_id.clone().into());
    rec.extra.insert("label".into(), device.label.into());
    rec.extra.insert("owner".into(), device.owner_user.into());
    if !grants_gone.is_empty() {
        rec.extra
            .insert("grants_dropped".into(), json!(grants_gone));
    }
    if let Err(e) = &grants_saved {
        eprintln!(
            "saiife: warning: the grants of device {device_id} are dropped, but that could not be saved: {e}"
        );
        rec.extra.insert("grants_saved".into(), false.into());
    }
    // Already revoked and saved: nothing changed, nothing to record (unless
    // grants were dropped: a revoke racing an approval).
    if matches!(outcome, Ok(false)) && grants_gone.is_empty() {
        audit_removal(ctx, conn, &device_id, &removal, REVOKED_KEEPS).await;
        return revoked_answer(id, device_id);
    }
    let mut problem = None;
    if let Err(e) = &outcome {
        rec.extra.insert("saved".into(), false.into());
        rec.reason = Some(format!("revoked, not saved: {e}"));
        problem = Some(e.to_string());
    }
    let recorded = ctx.writer.append(rec).await;
    // The removal reads after the revoke in the audit.
    audit_removal(ctx, conn, &device_id, &removal, REVOKED_KEEPS).await;
    if let Some(m) = problem {
        return err(id, ErrorCode::Internal, &m);
    }
    if let Err(e) = recorded {
        return unrecorded(id, "the device is revoked", &e);
    }
    revoked_answer(id, device_id)
}

/// The outcome of taking passkeys out of the touch store: the ids (b64u)
/// removed, and `(id, why)` for each one that could not be.
struct Removal {
    removed: Vec<String>,
    failed: Vec<(String, String)>,
}

/// Removes credentials (b64u ids) from the touch store in a blocking task.
/// An id the store does not hold is neither removed nor failed.
async fn take_passkeys(ctx: &Arc<Ctx>, creds: &[String]) -> Removal {
    if creds.is_empty() {
        return Removal {
            removed: Vec::new(),
            failed: Vec::new(),
        };
    }
    let ids: Vec<String> = creds.to_vec();
    let c = Arc::clone(ctx);
    let done = tokio::task::spawn_blocking(move || {
        let (mut removed, mut failed) = (Vec::new(), Vec::new());
        for id in ids {
            let Ok(raw) = saiife_wire::b64::dec(&id) else {
                failed.push((id, "not a credential id".to_string()));
                continue;
            };
            match c.touch.remove(&raw) {
                Ok(Some(_)) => removed.push(id),
                Ok(None) => {}
                Err(e) => failed.push((id, e)),
            }
        }
        Removal { removed, failed }
    })
    .await;
    done.unwrap_or_else(|e| Removal {
        removed: Vec::new(),
        failed: creds.iter().map(|c| (c.clone(), e.to_string())).collect(),
    })
}

/// Audits a [`Removal`] as `touch_removed {device, credentials, failed?}`.
/// A failure is a Deny record (`touch_not_removed`, with `why` first), logged
/// as well. Nothing is written when nothing was in the store.
async fn audit_removal(ctx: &Arc<Ctx>, conn: &Conn, device_id: &str, r: &Removal, why: &str) {
    if r.removed.is_empty() && r.failed.is_empty() {
        return;
    }
    let mut rec = record(ctx, conn, "touch_removed").await;
    rec.extra.insert("device".into(), device_id.into());
    rec.extra.insert("credentials".into(), json!(r.removed));
    if !r.failed.is_empty() {
        let ids: Vec<&String> = r.failed.iter().map(|(i, _)| i).collect();
        rec.extra.insert("failed".into(), json!(ids));
        let causes = r
            .failed
            .iter()
            .map(|(_, e)| e.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        rec.decision = DecisionKind::Deny;
        rec.rule = Some("touch_not_removed".into());
        rec.reason = Some(format!("{why}: {causes}"));
        eprintln!("saiifed: warning: device {device_id}: {why}: {causes}");
    }
    if let Err(e) = ctx.writer.append(rec).await {
        eprintln!("saiifed: warning: cannot write the touch_removed record: {e}");
    }
}

const PAIR_KEEPS: &str = "the device was not paired, but its passkey stays in the touch store";
const REVOKED_KEEPS: &str = "the device is revoked, but its passkey stays in the touch store";

fn revoked_answer(id: u64, device_id: String) -> Value {
    let mut m = Map::new();
    m.insert("device_id".into(), device_id.into());
    m.insert("state".into(), "revoked".into());
    ok(id, m)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ops::{Mode, PolicyState};
    use crate::reauth::{Reauth, ReauthResult, Subject};
    use crate::sessions::{Proc, ProcStat};
    use saiife_ipc::msg::{
        OP_WORKSPACE_DEVICES, OP_WORKSPACE_PAIR_BEGIN, OP_WORKSPACE_PAIR_CONFIRM,
        OP_WORKSPACE_PAIR_STATUS, OP_WORKSPACE_REVOKE,
    };
    use saiife_ipc::peer::PeerCred;
    use saiife_wire::pair::{proof, PairRequest};
    use saiife_wire::sig::TestDevice;
    use saiife_wire::{b64, pair};
    use serde_json::json;
    use std::sync::Mutex;
    use std::time::Duration;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\n\
        alice:x:1000:1000::/home/alice:/bin/sh\n\
        bob:x:1001:1001::/home/bob:/bin/sh\n\
        mallory:x:1003:1003::/home/mallory:/bin/sh\n";
    const START: u64 = 424242;

    struct FakeReauth {
        result: ReauthResult,
        calls: Mutex<Vec<String>>,
    }

    impl Reauth for FakeReauth {
        fn available(&self) -> bool {
            true
        }
        fn check(&self, _who: &Subject, detail: &str, _t: Duration) -> ReauthResult {
            self.calls.lock().unwrap().push(detail.to_string());
            self.result.clone()
        }
    }

    struct SteadyProc;
    impl Proc for SteadyProc {
        fn stat(&self, _pid: u32) -> Option<ProcStat> {
            Some(ProcStat {
                ppid: 1,
                comm: "saiife".into(),
                start_time: START,
            })
        }
        fn cmdline(&self, _pid: u32) -> Option<Vec<String>> {
            None
        }
    }

    struct Fx {
        ctx: Arc<Ctx>,
        reauth: Arc<FakeReauth>,
        dir: tempfile::TempDir,
        _join: std::thread::JoinHandle<()>,
    }

    /// A locked daemon (own uid 7) with `alice` the only approver; root is
    /// the admin.
    fn fx(same_user: &str, reauth: ReauthResult) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let (mut ctx, join) = crate::ops::test_ctx(dir.path(), Mode::Locked, 7);
        let fake = Arc::new(FakeReauth {
            result: reauth,
            calls: Mutex::new(Vec::new()),
        });
        let c = Arc::get_mut(&mut ctx).unwrap();
        c.directory = Arc::new(saiife_policy::FixedDirectory::from_text(PASSWD, ""));
        c.reauth = fake.clone();
        c.proc = Box::new(SteadyProc);
        let cfg: saiife_policy::SystemConfig = toml::from_str(&format!(
            "version = 2\nlocked = true\n[approval]\napprovers = [\"alice\"]\n\
             same_user = \"{same_user}\"\n"
        ))
        .unwrap();
        *ctx.policy.lock().unwrap() = PolicyState {
            system: Some(Arc::new(cfg)),
            ..PolicyState::invalid(0)
        };
        Fx {
            ctx,
            reauth: fake,
            dir,
            _join: join,
        }
    }

    fn conn(uid: u32) -> Conn {
        Conn::new(
            PeerCred {
                uid,
                gid: uid,
                pid: 4242,
                sid: None,
                group_sids: Vec::new(),
            },
            Some(START),
        )
    }

    fn req(op: &str, args: Value) -> Request {
        Request {
            id: 1,
            op: op.into(),
            args: args.as_object().unwrap().clone(),
        }
    }

    async fn call(f: &Fx, uid: u32, op: &str, args: Value) -> Value {
        handle(&f.ctx, &conn(uid), req(op, args)).await
    }

    const ADMIN: u32 = 0;
    const ALICE: u32 = 1000;
    const BOB: u32 = 1001;
    const MALLORY: u32 = 1003;

    /// The device side of a pairing, against the offer `begin` answered.
    fn device_request(begin: &Value, d: &TestDevice, label: &str) -> PairRequest {
        let (pair_id, secret, _, _) =
            pair::parse_fragment(begin["fragment"].as_str().unwrap()).unwrap();
        let pubkey = d.public_raw();
        PairRequest {
            pair_id: pair_id.clone(),
            device_pub: b64::enc(&pubkey),
            label: label.into(),
            proof: b64::enc(&proof(&secret, &pair_id, &pubkey)),
            passkey: None,
            app_key: None,
            read_key: None,
        }
    }

    fn finish(f: &Fx, begin: &Value, d: &TestDevice) -> String {
        let now = crate::workspace::now_secs();
        let (_, code) = f
            .ctx
            .workspace
            .finish_pair(&device_request(begin, d, "phone"), now)
            .unwrap();
        code
    }

    fn audit_text(f: &Fx) -> String {
        fn walk(p: &std::path::Path, out: &mut String) {
            for e in std::fs::read_dir(p).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if let Ok(t) = std::fs::read_to_string(&p) {
                    out.push_str(&t);
                }
            }
        }
        let mut s = String::new();
        walk(&f.dir.path().join("audit"), &mut s);
        s
    }

    #[tokio::test]
    async fn admin_pairs_without_reauth() {
        let f = fx("deny", ReauthResult::Denied(String::new()));
        let b = call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_BEGIN,
            json!({"label": "my phone"}),
        )
        .await;
        assert_eq!(b["ok"], true, "{b}");
        assert!(b["fragment"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(b["machine_id"], f.ctx.workspace.machine_id());
        assert_eq!(b["origins"], json!(["http://localhost:47810"]));
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        let c = call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "active");
        assert_eq!(c["device_id"], d.device_id());
        assert!(f.reauth.calls.lock().unwrap().is_empty());
        let list = call(&f, ADMIN, OP_WORKSPACE_DEVICES, json!({})).await;
        let devs = list["devices"].as_array().unwrap();
        assert_eq!(devs.len(), 1);
        assert!(devs[0].get("public_key").is_none(), "{list}");
        assert_eq!(devs[0]["owner_user"], "root");
        assert_eq!(devs[0]["state"], "active");
        let text = audit_text(&f);
        assert!(
            text.contains("pair_offer") && text.contains("paired"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn approver_needs_reauth_to_pair() {
        // same_user = "deny": the approver confirms its own request, refused.
        let f = fx("deny", ReauthResult::Authorized);
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        assert_eq!(b["ok"], true, "begin needs no reauth: {b}");
        finish(&f, &b, &TestDevice::generate());
        let c = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(
            c["message"]
                .as_str()
                .unwrap()
                .contains("refused (reauth_required)"),
            "{c}"
        );
        assert!(f.ctx.workspace.devices().is_empty());
        assert!(audit_text(&f).contains("reauth_required"));

        // same_user = "reauth", the person says no: refused, nothing paired.
        let f = fx("reauth", ReauthResult::Denied("no".into()));
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        finish(&f, &b, &TestDevice::generate());
        let c = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(f.ctx.workspace.devices().is_empty());

        // ... and yes: paired, and polkit was asked about PAIR_DETAIL.
        let f = fx("reauth", ReauthResult::Authorized);
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        let c = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(f.reauth.calls.lock().unwrap().as_slice(), [PAIR_DETAIL]);
        assert_eq!(f.ctx.workspace.devices().len(), 1);
    }

    #[tokio::test]
    async fn reject_needs_no_reauth_but_the_same_people() {
        let f = fx("deny", ReauthResult::Denied(String::new()));
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        let c = call(
            &f,
            MALLORY,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": false}),
        )
        .await;
        assert_eq!(c["error"], "forbidden", "{c}");
        let c = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": false}),
        )
        .await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "rejected");
        assert!(f.reauth.calls.lock().unwrap().is_empty());
        assert!(f.ctx.workspace.devices().is_empty());
        assert!(audit_text(&f).contains("pair_rejected"));
    }

    #[tokio::test]
    async fn only_the_begin_user_or_an_admin_confirms() {
        let f = fx("reauth", ReauthResult::Authorized);
        // An approver that did not begin the offer cannot confirm it.
        let mut cfg = (*f.ctx.policy().system.unwrap()).clone();
        cfg.approval.approvers = vec!["alice".into(), "bob".into()];
        f.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        finish(&f, &b, &TestDevice::generate());
        let args = json!({"pair_id": b["pair_id"], "accept": true});
        let c = call(&f, BOB, OP_WORKSPACE_PAIR_CONFIRM, args.clone()).await;
        assert_eq!(c["error"], "forbidden", "{c}");
        assert!(f.reauth.calls.lock().unwrap().is_empty());
        let c = call(&f, ADMIN, OP_WORKSPACE_PAIR_CONFIRM, args).await;
        assert_eq!(c["ok"], true, "{c}");
        // The device belongs to the user who began the offer.
        assert_eq!(f.ctx.workspace.devices()[0].owner_user, "alice");
    }

    /// Releasing the hub claim may hand the machine to another hub account,
    /// so it is for root and `[admin] groups` only: an approver could
    /// otherwise take the machine from the admin's account (review of the
    /// M1 fix). A refusal queues nothing.
    #[tokio::test]
    async fn hub_release_is_admin_only() {
        let f = fx("reauth", ReauthResult::Authorized);
        for uid in [ALICE, MALLORY] {
            let a = call(&f, uid, OP_WORKSPACE_HUB_RELEASE, json!({})).await;
            assert_eq!(a["error"], "forbidden", "{uid}: {a}");
            assert!(!f.ctx.workspace.hub_release_pending(f.ctx.workspace.now()));
        }
        assert!(audit_text(&f).contains("hub_release"));
        assert!(f.reauth.calls.lock().unwrap().is_empty());
        let a = call(&f, ADMIN, OP_WORKSPACE_HUB_RELEASE, json!({"x": 1})).await;
        assert_eq!(a["error"], "bad_request", "{a}");
    }

    #[tokio::test]
    async fn non_approver_cannot_pair() {
        let f = fx("reauth", ReauthResult::Authorized);
        for op in [
            OP_WORKSPACE_PAIR_BEGIN,
            OP_WORKSPACE_PAIR_STATUS,
            OP_WORKSPACE_PAIR_CONFIRM,
            OP_WORKSPACE_DEVICES,
            OP_WORKSPACE_REVOKE,
        ] {
            let a = call(
                &f,
                MALLORY,
                op,
                json!({"pair_id": "x", "accept": true, "device_id": "d-x"}),
            )
            .await;
            assert_eq!(a["error"], "forbidden", "{op}: {a}");
        }
        let a = call(&f, MALLORY, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        assert_eq!(a["ok"], false);
        assert!(f.reauth.calls.lock().unwrap().is_empty());
        assert!(audit_text(&f).contains("forbidden"));
    }

    #[tokio::test]
    async fn second_request_for_one_offer_is_refused() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = call(&f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        finish(&f, &b, &TestDevice::generate());
        let now = crate::workspace::now_secs();
        let second = f
            .ctx
            .workspace
            .finish_pair(&device_request(&b, &TestDevice::generate(), "other"), now);
        assert!(second.is_err());
        // The first stays the one waiting.
        let s = call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_STATUS,
            json!({"pair_id": b["pair_id"]}),
        )
        .await;
        assert_eq!(s["state"], "requested", "{s}");
        assert_eq!(s["label"], "phone");
    }

    #[tokio::test]
    async fn status_is_for_the_begin_user() {
        let f = fx("deny", ReauthResult::Authorized);
        let mut cfg = (*f.ctx.policy().system.unwrap()).clone();
        cfg.approval.approvers = vec!["alice".into(), "bob".into()];
        f.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let args = json!({"pair_id": b["pair_id"]});
        let s = call(&f, ALICE, OP_WORKSPACE_PAIR_STATUS, args.clone()).await;
        assert_eq!(s["ok"], true, "{s}");
        assert_eq!(s["state"], "waiting");
        let s = call(&f, BOB, OP_WORKSPACE_PAIR_STATUS, args.clone()).await;
        assert_eq!(s["error"], "forbidden", "{s}");
        let s = call(&f, ADMIN, OP_WORKSPACE_PAIR_STATUS, args).await;
        assert_eq!(s["error"], "forbidden", "{s}");
        let s = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_STATUS,
            json!({"pair_id": "nope"}),
        )
        .await;
        assert_eq!(s["state"], "expired", "{s}");
    }

    #[tokio::test]
    async fn records_never_hold_the_secret() {
        let f = fx("reauth", ReauthResult::Authorized);
        let b = call(&f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({"label": "x"})).await;
        let fragment = b["fragment"].as_str().unwrap().to_string();
        let (_, secret, _, _) = pair::parse_fragment(&fragment).unwrap();
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        let args = json!({"pair_id": b["pair_id"], "accept": true});
        call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_STATUS,
            json!({"pair_id": b["pair_id"]}),
        )
        .await;
        let c = call(&f, ADMIN, OP_WORKSPACE_PAIR_CONFIRM, args).await;
        assert_eq!(c["ok"], true, "{c}");
        call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        // A refused attempt writes a record too.
        call(&f, MALLORY, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let text = audit_text(&f);
        assert!(text.contains("pair_offer") && text.contains("revoked"));
        assert!(!text.contains(&fragment), "fragment in a record");
        assert!(!text.contains(&b64::enc(&secret)), "secret in a record");
        assert!(!text.contains("fragment"), "{text}");
    }

    #[tokio::test]
    async fn revoke_records_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = fx("deny", ReauthResult::Authorized);
        let (ws, w) = crate::workspace::Workspace::open(crate::workspace::dir_in(dir.path()));
        assert!(w.is_none());
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let b = call(&f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        // An approver under same_user = "deny" cannot revoke.
        let r = call(
            &f,
            ALICE,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], false, "{r}");
        assert!(
            r["message"].as_str().unwrap().contains("reauth_required"),
            "{r}"
        );
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["state"], "revoked");
        assert_eq!(r["device_id"], d.device_id());
        let (again, _) = crate::workspace::Workspace::open(crate::workspace::dir_in(dir.path()));
        assert_eq!(
            again.device(&d.device_id()).unwrap().state,
            saiife_wire::device::DeviceState::Revoked
        );
        assert!(audit_text(&f).contains("\"revoked\""));
        // Unknown devices are an error, not a silent success.
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": "d-nope"}),
        )
        .await;
        assert_eq!(r["error"], "bad_request", "{r}");
    }

    /// Revoking a device drops the unused command grants its approvals left
    /// (and only those), and the `revoked` record names them.
    #[tokio::test]
    async fn revoke_drops_the_devices_grants() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = fx("deny", ReauthResult::Authorized);
        let (ws, _) = crate::workspace::Workspace::open(crate::workspace::dir_in(dir.path()));
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let b = call(&f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(600);
        let g = &f.ctx.grants;
        g.insert_by([1; 32], 7, later, Some(&d.device_id()))
            .unwrap();
        g.insert_by([2; 32], 8, later, Some("d-other")).unwrap();
        g.insert([3; 32], 9, later).unwrap();
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let now = std::time::SystemTime::now();
        assert_eq!(g.consume(&[1; 32], now).unwrap(), None);
        assert_eq!(g.consume(&[2; 32], now).unwrap(), Some(8));
        assert_eq!(g.consume(&[3; 32], now).unwrap(), Some(9));
        let text = audit_text(&f);
        assert!(text.contains("\"grants_dropped\":[7]"), "{text}");
    }

    #[tokio::test]
    async fn a_revoke_that_cannot_be_saved_says_so_and_still_records() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = fx("deny", ReauthResult::Authorized);
        let wdir = crate::workspace::dir_in(dir.path());
        let (ws, _) = crate::workspace::Workspace::open(wdir.clone());
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let b = call(&f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        std::fs::create_dir(wdir.join(format!(".{}.tmp", crate::workspace::DEVICES_FILE))).unwrap();
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["error"], "internal");
        assert!(r["message"].as_str().unwrap().contains("NOT saved"), "{r}");
        let text = audit_text(&f);
        assert!(
            text.contains("\"revoked\"") && text.contains("not saved"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn bad_arguments_are_bad_requests() {
        let f = fx("deny", ReauthResult::Authorized);
        for (op, args) in [
            (OP_WORKSPACE_PAIR_BEGIN, json!({"label": 5})),
            (OP_WORKSPACE_PAIR_BEGIN, json!({"label": "a".repeat(41)})),
            (OP_WORKSPACE_PAIR_BEGIN, json!({"label": "a\nb"})),
            (OP_WORKSPACE_PAIR_STATUS, json!({})),
            (OP_WORKSPACE_PAIR_CONFIRM, json!({"pair_id": "x"})),
            (
                OP_WORKSPACE_PAIR_CONFIRM,
                json!({"pair_id": "x", "accept": true, "auth": 5}),
            ),
            (OP_WORKSPACE_REVOKE, json!({})),
        ] {
            let a = call(&f, ADMIN, op, args.clone()).await;
            assert_eq!(a["error"], "bad_request", "{op} {args}: {a}");
        }
        // Nothing waiting: a bad request before any prompt.
        let a = call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": "x", "accept": true}),
        )
        .await;
        assert_eq!(a["error"], "bad_request", "{a}");
    }

    /// Re-authentication that takes `secs` of the Workspace clock.
    struct SlowReauth {
        clock: Arc<std::sync::atomic::AtomicU64>,
        secs: u64,
    }

    impl Reauth for SlowReauth {
        fn available(&self) -> bool {
            true
        }
        fn check(&self, _who: &Subject, _detail: &str, _t: Duration) -> ReauthResult {
            self.clock
                .fetch_add(self.secs, std::sync::atomic::Ordering::SeqCst);
            ReauthResult::Authorized
        }
    }

    #[tokio::test]
    async fn an_offer_that_expires_during_the_prompt_is_refused() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let mut f = fx("reauth", ReauthResult::Authorized);
        let clock = Arc::new(AtomicU64::new(1_900_000_000));
        let c2 = Arc::clone(&clock);
        {
            let c = Arc::get_mut(&mut f.ctx).unwrap();
            c.workspace = Arc::new(
                crate::workspace::Workspace::memory()
                    .with_clock(Arc::new(move || c2.load(Ordering::SeqCst))),
            );
            c.reauth = Arc::new(SlowReauth {
                clock: Arc::clone(&clock),
                secs: pair::OFFER_TTL_SECS + 1,
            });
        }
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        f.ctx
            .workspace
            .finish_pair(
                &device_request(&b, &d, "phone"),
                clock.load(Ordering::SeqCst),
            )
            .unwrap();
        let c = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(c["message"].as_str().unwrap().contains("lapsed"), "{c}");
        assert!(f.ctx.workspace.devices().is_empty());
    }

    #[tokio::test]
    async fn confirm_on_a_locked_workspace_says_locked() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = fx("deny", ReauthResult::Authorized);
        let wdir = crate::workspace::dir_in(f.dir.path());
        std::fs::create_dir_all(&wdir).unwrap();
        let key = wdir.join(crate::workspace::KEY_FILE);
        std::fs::write(&key, b"not a key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (ws, w) = crate::workspace::Workspace::open(wdir);
        assert!(w.is_some());
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let c = call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": "x", "accept": true}),
        )
        .await;
        assert_eq!(c["error"], "unavailable", "{c}");
        assert_eq!(c["rule"], "workspace_locked", "{c}");
        assert!(audit_text(&f).contains("workspace_locked"));
    }

    #[tokio::test]
    async fn revoking_a_revoked_device_needs_no_prompt() {
        let f = fx("reauth", ReauthResult::Authorized);
        let b = call(&f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await;
        let args = json!({"device_id": d.device_id()});
        let r = call(&f, ADMIN, OP_WORKSPACE_REVOKE, args.clone()).await;
        assert_eq!(r["ok"], true, "{r}");
        // An approver revoking it again: nothing to grant, no prompt.
        let r = call(&f, ALICE, OP_WORKSPACE_REVOKE, args).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["state"], "revoked");
        assert!(f.reauth.calls.lock().unwrap().is_empty());
    }

    // ---- passkey enrolment (plan 31) ----

    const ORIGIN: &str = "http://localhost:47810";

    struct Pk {
        args: Value,
        id: Vec<u8>,
    }

    /// The browser side: a create-side authData with AT from the soft
    /// authenticator, a clientDataJSON, and the device key's signature.
    /// `tweak` edits (challenge, origin, type, authData) before signing.
    fn passkey_req(
        begin: &Value,
        d: &TestDevice,
        signer: &TestDevice,
        tweak: &dyn Fn(&mut String, &mut String, &mut Vec<u8>),
    ) -> Pk {
        use saiife_touch::{EnrolRequest, Touch};
        let (pair_id, secret, _, _) =
            pair::parse_fragment(begin["fragment"].as_str().unwrap()).unwrap();
        let pubkey = d.public_raw();
        let auth = saiife_touch::soft::SoftAuthenticator::new_es256();
        let mut ad = auth
            .enrol(&EnrolRequest {
                rp_id: "localhost".into(),
                rp_name: "saiife".into(),
                user_id: vec![1],
                user_name: "phone".into(),
                challenge: [0; 32],
                exclude: vec![],
            })
            .unwrap();
        let mut challenge = b64::enc(&pair::passkey_challenge(&pair_id, &pubkey));
        let mut origin = ORIGIN.to_string();
        tweak(&mut challenge, &mut origin, &mut ad);
        let cdj = format!(
            "{{\"type\":\"webauthn.create\",\"challenge\":\"{challenge}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}"
        );
        let mut att = pair::PasskeyAttestation {
            credential_id: b64::enc(&auth.credential_id()),
            authenticator_data: b64::enc(&ad),
            client_data_json: b64::enc(cdj.as_bytes()),
            device_sig: String::new(),
        };
        let msg = pair::passkey_sig_msg(&pair_id, &att).unwrap();
        att.device_sig = b64::enc(&signer.sign_domain(pair::PASSKEY_DOMAIN, &msg));
        let args = json!({
            "pair_id": pair_id,
            "device_pub": b64::enc(&pubkey),
            "label": "phone",
            "proof": b64::enc(&proof(&secret, &pair_id, &pubkey)),
            "passkey": att,
        });
        Pk {
            args,
            id: auth.credential_id(),
        }
    }

    async fn link_finish(f: &Fx, args: Value) -> Value {
        crate::workspace_link::dispatch_link(
            &f.ctx,
            &conn(ALICE),
            req(saiife_ipc::msg::OP_WORKSPACE_PAIR_FINISH, args),
        )
        .await
    }

    async fn begin(f: &Fx) -> Value {
        let b = call(f, ADMIN, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        assert_eq!(b["ok"], true, "{b}");
        b
    }

    async fn confirm_accept(f: &Fx, b: &Value) -> Value {
        call(
            f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": true}),
        )
        .await
    }

    /// The refused request leaves the offer open and nothing stored.
    async fn refused_whole(f: &Fx, b: &Value, pk: Pk) {
        let r = link_finish(f, pk.args).await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["rule"], "passkey_refused", "{r}");
        let s = call(
            f,
            ADMIN,
            OP_WORKSPACE_PAIR_STATUS,
            json!({"pair_id": b["pair_id"]}),
        )
        .await;
        assert_eq!(s["state"], "waiting", "{s}");
        assert!(f.ctx.touch.credentials_of(0).is_empty());
    }

    #[tokio::test]
    async fn pair_with_passkey_enrols_credential() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        let r = link_finish(&f, pk.args.clone()).await;
        assert_eq!(r["ok"], true, "{r}");
        // Held, not stored, until the machine confirms.
        assert!(f.ctx.touch.credentials_of(0).is_empty());
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["passkey"], b64::enc(&pk.id), "{c}");
        let creds = f.ctx.touch.credentials_of(0);
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].kind, "webauthn");
        assert_eq!(creds[0].rp_id, "localhost");
        assert_eq!(creds[0].origins, vec![ORIGIN.to_string()]);
        assert_eq!(creds[0].id, pk.id);
        let devs = f.ctx.workspace.devices();
        assert_eq!(devs[0].touch_credentials, vec![b64::enc(&pk.id)]);
        assert!(audit_text(&f).contains(&b64::enc(&pk.id)));
    }

    #[tokio::test]
    async fn passkey_with_wrong_challenge_is_refused() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|c, _, _| *c = b64::enc(&[7u8; 32]));
        refused_whole(&f, &b, pk).await;
    }

    #[tokio::test]
    async fn passkey_signed_by_another_key_is_refused() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let other = TestDevice::generate();
        let pk = passkey_req(&b, &d, &other, &|_, _, _| {});
        refused_whole(&f, &b, pk).await;
    }

    #[tokio::test]
    async fn passkey_without_uv_is_refused() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        // Flags byte: UP | AT, no UV.
        let pk = passkey_req(&b, &d, &d, &|_, _, ad| ad[32] = 0x41);
        refused_whole(&f, &b, pk).await;
    }

    #[tokio::test]
    async fn passkey_for_other_origin_is_refused() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|_, o, _| *o = "http://localhost:9".into());
        refused_whole(&f, &b, pk).await;
    }

    #[tokio::test]
    async fn pair_without_passkey_is_signed_only() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        finish(&f, &b, &d);
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert!(c.get("passkey").is_none(), "{c}");
        assert!(f.ctx.touch.credentials_of(0).is_empty());
        assert!(f.ctx.workspace.devices()[0].touch_credentials.is_empty());
    }

    #[tokio::test]
    async fn reject_stores_no_credential() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        assert_eq!(link_finish(&f, pk.args).await["ok"], true);
        let c = call(
            &f,
            ADMIN,
            OP_WORKSPACE_PAIR_CONFIRM,
            json!({"pair_id": b["pair_id"], "accept": false}),
        )
        .await;
        assert_eq!(c["state"], "rejected", "{c}");
        assert!(f.ctx.touch.credentials_of(0).is_empty());
        assert!(f.ctx.touch.all().is_empty());
        assert!(f.ctx.workspace.devices().is_empty());
    }

    #[tokio::test]
    async fn wrong_proof_with_passkey_does_not_burn_the_offer() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let mut pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        let good = pk.args["proof"].clone();
        pk.args["proof"] = json!(b64::enc(&[0u8; 32]));
        let r = link_finish(&f, pk.args.clone()).await;
        assert_eq!(r["ok"], false, "{r}");
        pk.args["proof"] = good;
        let r = link_finish(&f, pk.args).await;
        assert_eq!(r["ok"], true, "{r}");
        assert!(f.ctx.touch.all().is_empty());
    }

    #[tokio::test]
    async fn passkey_store_full_pairs_without_passkey() {
        let f = fx("deny", ReauthResult::Authorized);
        for i in 0..16u8 {
            let mut c =
                saiife_touch::soft::SoftAuthenticator::new_es256().credential("localhost", 0, "x");
            c.id = vec![i + 1; 16];
            f.ctx.touch.add(c).unwrap();
        }
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        assert_eq!(link_finish(&f, pk.args).await["ok"], true);
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "active");
        assert_eq!(c["passkey"], "not_saved", "{c}");
        assert!(c["passkey_reason"].as_str().is_some(), "{c}");
        assert_eq!(f.ctx.touch.credentials_of(0).len(), 16);
        let devs = f.ctx.workspace.devices();
        assert_eq!(devs[0].state, saiife_wire::device::DeviceState::Active);
        assert!(devs[0].touch_credentials.is_empty());
    }

    /// Pairs `d` with a passkey and confirms; returns the credential id.
    async fn paired_with_passkey(f: &Fx, d: &TestDevice) -> (Value, Vec<u8>) {
        let b = begin(f).await;
        let pk = passkey_req(&b, d, d, &|_, _, _| {});
        assert_eq!(link_finish(f, pk.args).await["ok"], true);
        let c = confirm_accept(f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["passkey"], b64::enc(&pk.id), "{c}");
        (b, pk.id)
    }

    #[tokio::test]
    async fn revoke_removes_the_passkey_and_audits_it() {
        let f = fx("deny", ReauthResult::Authorized);
        let d = TestDevice::generate();
        let (_, cid) = paired_with_passkey(&f, &d).await;
        assert_eq!(f.ctx.touch.credentials_of(0).len(), 1);
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        assert!(f.ctx.touch.credentials_of(0).is_empty());
        assert!(f.ctx.touch.all().is_empty());
        let text = audit_text(&f);
        let line = text
            .lines()
            .find(|l| l.contains("touch_removed"))
            .unwrap_or_else(|| panic!("no touch_removed record: {text}"));
        assert!(line.contains(&d.device_id()), "{line}");
        assert!(line.contains(&b64::enc(&cid)), "{line}");
    }

    #[tokio::test]
    async fn revoke_with_a_removal_failure_still_revokes_and_audits_it() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().as_raw() == 0 {
            return; // root writes through a read-only directory
        }
        let f = fx("deny", ReauthResult::Authorized);
        let d = TestDevice::generate();
        let (_, cid) = paired_with_passkey(&f, &d).await;
        let touch_dir = f.dir.path().join("state").join("state").join("touch");
        std::fs::set_permissions(&touch_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        std::fs::set_permissions(&touch_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(
            f.ctx.workspace.device(&d.device_id()).unwrap().state,
            saiife_wire::device::DeviceState::Revoked
        );
        // The credential is still there (fail closed on the revoke, not on the store).
        assert_eq!(f.ctx.touch.credentials_of(0).len(), 1);
        let text = audit_text(&f);
        let line = text
            .lines()
            .find(|l| l.contains("touch_removed"))
            .unwrap_or_else(|| panic!("no touch_removed record: {text}"));
        assert!(line.contains("touch_not_removed"), "{line}");
        assert!(line.contains(&d.device_id()), "{line}");
        assert!(line.contains(&b64::enc(&cid)), "{line}");
        // A repeated revoke retries the removal.
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        assert!(f.ctx.touch.credentials_of(0).is_empty());
    }

    #[tokio::test]
    async fn revoked_device_cannot_pair_again_with_a_passkey() {
        let f = fx("deny", ReauthResult::Authorized);
        let d = TestDevice::generate();
        paired_with_passkey(&f, &d).await;
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let b = begin(&f).await;
        let pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        let r = link_finish(&f, pk.args).await;
        assert_eq!(r["ok"], false, "{r}");
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(f.ctx.touch.credentials_of(0).is_empty());
        assert_eq!(
            f.ctx.workspace.device(&d.device_id()).unwrap().state,
            saiife_wire::device::DeviceState::Revoked
        );
    }

    #[tokio::test]
    async fn device_save_failure_after_add_removes_the_credential() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = fx("deny", ReauthResult::Authorized);
        let wdir = crate::workspace::dir_in(dir.path());
        let (ws, _) = crate::workspace::Workspace::open(wdir.clone());
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        assert_eq!(link_finish(&f, pk.args).await["ok"], true);
        // devices.json cannot be written: the save after `add` fails.
        std::fs::create_dir(wdir.join(format!(".{}.tmp", crate::workspace::DEVICES_FILE))).unwrap();
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(c["message"].as_str().unwrap().contains("not paired"), "{c}");
        // The credential `add` stored is gone again, and no device is listed.
        assert!(f.ctx.touch.all().is_empty());
        assert!(f.ctx.workspace.devices().is_empty());
        // The rollback worked: nothing says a passkey stayed behind.
        assert!(!audit_text(&f).contains("touch_not_removed"));
    }

    #[tokio::test]
    async fn offer_expiring_before_confirm_stores_nothing() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let mut f = fx("deny", ReauthResult::Authorized);
        let now = Arc::new(AtomicU64::new(crate::workspace::now_secs()));
        let clock = Arc::clone(&now);
        let (ws, _) = crate::workspace::Workspace::open(crate::workspace::dir_in(dir.path()));
        let ws = ws.with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let b = begin(&f).await;
        let d = TestDevice::generate();
        let pk = passkey_req(&b, &d, &d, &|_, _, _| {});
        assert_eq!(link_finish(&f, pk.args).await["ok"], true);
        now.fetch_add(pair::OFFER_TTL_SECS + 1, Ordering::SeqCst);
        // Through the op: nothing waits any more.
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], false, "{c}");
        // And on the Workspace itself `add` is never called for the lapsed offer.
        let at = f.ctx.workspace.now();
        let r = f
            .ctx
            .workspace
            .confirm_pair_with(
                b["pair_id"].as_str().unwrap(),
                true,
                at,
                &|_| panic!("a lapsed offer's passkey must not be stored"),
                Some((ADMIN, None)),
            )
            .unwrap();
        assert!(r.is_none());
        assert!(f.ctx.touch.all().is_empty());
        assert!(f.ctx.workspace.devices().is_empty());
    }

    /// [`fx`] with a Workspace in a dir of its own (`activity-owner.json`).
    fn fx_on_disk() -> (Fx, std::path::PathBuf) {
        let mut f = fx("deny", ReauthResult::Authorized);
        let dir = f.dir.path().join("ws");
        let (ws, _) = crate::workspace::Workspace::open(dir.clone());
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        (f, dir)
    }

    /// A device answers `b`'s offer over the hub pairing session `session`.
    fn finish_via_hub(f: &Fx, b: &Value, session: &str) -> TestDevice {
        let d = TestDevice::generate();
        let now = f.ctx.workspace.now();
        f.ctx
            .workspace
            .finish_pair_via(&device_request(b, &d, "phone"), None, Some(session), now)
            .unwrap();
        d
    }

    const CLAIM: &str = "0123456789abcdef0123456789abcdef";

    /// The link of `uid` takes the only waiting claim from the outbox and
    /// reports the hub's `claim_ok` for it.
    async fn hub_confirms(f: &Fx, uid: u32) {
        let link = |op, args| {
            let (ctx, conn) = (&f.ctx, conn(uid));
            async move { crate::workspace_link::dispatch_link(ctx, &conn, req(op, args)).await }
        };
        let nonce = json!({"nonce": b64::enc(&[1u8; 32])});
        let o = link(saiife_ipc::msg::OP_WORKSPACE_HUB_OUTBOX, nonce).await;
        assert_eq!(o["claims"].as_array().map(Vec::len), Some(1), "{o}");
        let mut args = o["claims"][0].clone();
        args.as_object_mut().unwrap().remove("sig");
        args["claim"] = CLAIM.into();
        let a = link(saiife_ipc::msg::OP_WORKSPACE_HUB_CLAIM, args).await;
        assert_eq!(a, json!({"id": 1, "ok": true}));
    }

    /// The audit records of `action`, one line each.
    fn record_lines(f: &Fx, action: &str) -> Vec<String> {
        let named = format!("\"{action}\"");
        let text = audit_text(f);
        let lines = text.lines().filter(|l| l.contains(&named));
        lines.map(str::to_string).collect()
    }

    /// The user who began a hub pairing and accepts it waits for the hub;
    /// only the hub's answer makes the activity owner. Meanwhile a hub
    /// pairing of another user is paired locally, its claim is not sent and
    /// the answer says why.
    #[tokio::test]
    async fn hub_pairing_makes_an_owner_only_when_the_hub_confirms() {
        let (f, dir) = fx_on_disk();
        let b = begin(&f).await;
        finish_via_hub(&f, &b, "S1");
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["hub_claim"], "pending", "{c}");
        assert!(c.get("warning").is_none(), "{c}");
        assert_eq!(f.ctx.workspace.activity_owner(), None);
        assert!(!dir.join(crate::workspace::ACTIVITY_OWNER_FILE).exists());
        // alice's offer, accepted by the admin (not its owner): no claim,
        // before the hub's answer and after it.
        for (session, why) in [
            ("S2", CLAIM_OF_ANOTHER_WAITS),
            ("S3", CLAIM_OF_ANOTHER_USER),
        ] {
            let b2 = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
            assert_eq!(b2["ok"], true, "{b2}");
            let d2 = finish_via_hub(&f, &b2, session);
            let c = confirm_accept(&f, &b2).await;
            assert_eq!(c["ok"], true, "{c}");
            assert_eq!(c["state"], "active", "{c}");
            assert_eq!(c["hub_claim"], "not_sent", "{c}");
            assert_eq!(c["warning"], why, "{c}");
            assert!(f.ctx.workspace.device(&d2.device_id()).is_some());
            if session == "S2" {
                // The admin's claim is the only one.
                hub_confirms(&f, ADMIN).await;
            }
            let o = f.ctx.workspace.activity_owner().unwrap();
            assert_eq!((o.uid, o.user.as_str(), o.sid), (ADMIN, "root", None));
        }
        assert!(f.ctx.workspace.hub_claims(f.ctx.workspace.now()).is_empty());
        assert!(dir.join(crate::workspace::ACTIVITY_OWNER_FILE).exists());
    }

    /// An admin accepts a further pairing of the user whose claim waits or
    /// stands: no claim, and the answer never advises a release, which would
    /// undo that claim.
    #[tokio::test]
    async fn a_further_pairing_of_the_owner_accepted_by_an_admin_needs_no_claim() {
        let (f, _dir) = fx_on_disk();
        let ws = &f.ctx.workspace;
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        finish_via_hub(&f, &b, "S1");
        let id = b["pair_id"].as_str().unwrap();
        ws.confirm_pair_with(id, true, ws.now(), &|_| Ok(()), Some((ALICE, None)))
            .unwrap()
            .unwrap();
        for (session, why) in [("S2", CLAIM_WAITS), ("S3", CLAIM_STANDS)] {
            let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
            finish_via_hub(&f, &b, session);
            let c = confirm_accept(&f, &b).await;
            assert_eq!(c["state"], "active", "{c}");
            assert_eq!(c["hub_claim"], "not_sent", "{c}");
            assert_eq!(c["warning"], why, "{c}");
            assert!(!why.contains("hub release"), "{why}");
            if session == "S2" {
                // Alice's own claim is the only one.
                hub_confirms(&f, ALICE).await;
            }
            assert_eq!(ws.activity_owner().unwrap().uid, ALICE);
            assert!(ws.hub_claims(ws.now()).is_empty());
        }
    }

    /// How long a test waits for what must happen: far longer than any
    /// machine needs, so that only a bug runs into it.
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

    /// Waits (at most [`PATIENCE`]) until `done`.
    async fn until(what: &str, done: impl Fn() -> bool) {
        let end = std::time::Instant::now() + PATIENCE;
        while !done() {
            assert!(std::time::Instant::now() < end, "timed out: {what}");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The activity in `uid`'s `status`. On a slow machine a lookup may take
    /// longer than `status` waits for it, and the name is then left out: only
    /// where `want` has a name, such an answer is asked for again (at most
    /// [`PATIENCE`]).
    async fn activity_seen(ctx: &Arc<Ctx>, uid: u32, want: &Value) -> Value {
        let end = std::time::Instant::now() + PATIENCE;
        loop {
            let r = req(saiife_ipc::msg::OP_STATUS, json!({}));
            let s = crate::ops::dispatch(ctx, &conn(uid).peer, r).await;
            let a = s["workspace"]["activity"].clone();
            let left_out = a == json!({"state": "on"}) && a != *want;
            if !left_out || std::time::Instant::now() > end {
                return a;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Holds blocking threads back until it is opened.
    #[derive(Default)]
    struct Gate(std::sync::Mutex<bool>, std::sync::Condvar);

    impl Gate {
        fn wait(&self) {
            let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
            drop(self.1.wait_while(g, |open| !*open));
        }

        fn open(&self) {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
            self.1.notify_all();
        }
    }

    /// Opens the gate when the test ends, also a failed one: the runtime
    /// waits for its blocking threads.
    struct Opens(Arc<Gate>);

    impl Drop for Opens {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    /// A user directory whose lookups hang until the gate opens, and panic
    /// while told so.
    struct SlowDir {
        gate: Arc<Gate>,
        started: Arc<std::sync::atomic::AtomicUsize>,
        panics: Arc<std::sync::atomic::AtomicBool>,
        real: saiife_policy::FixedDirectory,
    }

    impl SlowDir {
        fn real(&self) -> &saiife_policy::FixedDirectory {
            use std::sync::atomic::Ordering::SeqCst;
            self.started.fetch_add(1, SeqCst);
            self.gate.wait();
            assert!(!self.panics.load(SeqCst), "a lookup panics");
            &self.real
        }
    }

    impl saiife_policy::Directory for SlowDir {
        fn user(&self, name: &str) -> Option<saiife_policy::UserEntry> {
            self.real().user(name)
        }
        fn name_of(&self, uid: u32) -> Option<String> {
            self.real().name_of(uid)
        }
        fn group(&self, name: &str) -> Option<saiife_policy::GroupEntry> {
            self.real().group(name)
        }
        fn groups_of(&self, user: &str) -> Vec<String> {
            self.real().groups_of(user)
        }
    }

    /// User lookups that hang hold no `status` up (the state comes without
    /// the name), and however many calls come, no more than the cap run;
    /// once they end, or panic, the name shows again.
    #[tokio::test]
    async fn hung_status_lookups_are_capped() {
        use std::sync::atomic::Ordering::SeqCst;
        let (mut f, _dir) = fx_on_disk();
        let b = begin(&f).await;
        finish_via_hub(&f, &b, "S1");
        confirm_accept(&f, &b).await;
        hub_confirms(&f, ADMIN).await;
        let gate = Arc::new(Gate::default());
        let opens = Opens(Arc::clone(&gate));
        let (started, panics) = (Arc::default(), Arc::default());
        Arc::get_mut(&mut f.ctx).unwrap().directory = Arc::new(SlowDir {
            gate,
            started: Arc::clone(&started),
            panics: Arc::clone(&panics),
            real: saiife_policy::FixedDirectory::from_text(PASSWD, ""),
        });
        // A connection of its own each, as the activity owner.
        let status = |ctx: &Arc<Ctx>| {
            let ctx = Arc::clone(ctx);
            async move {
                let r = req(saiife_ipc::msg::OP_STATUS, json!({}));
                let c = conn(ADMIN);
                let s = crate::ops::dispatch(&ctx, &c.peer, r);
                let s = tokio::time::timeout(PATIENCE, s).await;
                let s = s.expect("status waits for the lookups");
                assert_eq!(s["ok"], true, "{s}");
                s["workspace"]["activity"].clone()
            }
        };
        let unnamed = json!({"state": "on"});
        for _ in 0..3 {
            let calls: Vec<_> = (0..8).map(|_| tokio::spawn(status(&f.ctx))).collect();
            for c in calls {
                assert_eq!(c.await.unwrap(), unnamed);
            }
        }
        let all = crate::ops::OWNER_NAME_LOOKUPS;
        until("the first lookups", || started.load(SeqCst) >= all).await;
        let free = || f.ctx.owner_names.available_permits();
        assert_eq!(free(), 0);
        // They end: every place is back, and the name. Each decision ended
        // with its first lookup, so their number is final.
        panics.store(true, SeqCst);
        drop(opens);
        until("the places are back", || free() == all).await;
        assert_eq!(started.load(SeqCst), all);
        for _ in 0..2 * crate::ops::OWNER_NAME_LOOKUPS {
            status(&f.ctx).await;
        }
        until("the places are back", || free() == all).await;
        panics.store(false, SeqCst);
        let named = json!({"state": "on", "user": "root"});
        // Asks again on purpose: for a slow lookup, not for a cached miss.
        assert_eq!(activity_seen(&f.ctx, ADMIN, &named).await, named);
        until("the places are back", || free() == all).await;
    }

    /// Claim reports are taken in the order they came, also when the first
    /// one hangs and its link gave up on it. Few may wait, and the outbox
    /// does not wait for them.
    #[tokio::test]
    async fn a_slow_claim_report_is_not_overtaken() {
        const CLAIM2: &str = "fedcba9876543210fedcba9876543210";
        let (mut f, dir) = fx_on_disk();
        // The clock hangs once while armed: the report's blocking part asks
        // it first.
        let gate = Arc::new(Gate::default());
        let opens = Opens(Arc::clone(&gate));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hangs = Arc::clone(&armed);
        let clock = Arc::new(move || {
            if hangs.swap(false, std::sync::atomic::Ordering::SeqCst) {
                gate.wait();
            }
            crate::workspace::now_secs()
        });
        let ws = crate::workspace::Workspace::open(dir).0.with_clock(clock);
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(ws);
        let ws = Arc::clone(&f.ctx.workspace);
        for session in ["S1", "S2"] {
            let b = begin(&f).await;
            finish_via_hub(&f, &b, session);
            let id = b["pair_id"].as_str().unwrap();
            ws.confirm_pair_with(id, true, ws.now(), &|_| Ok(()), Some((ADMIN, None)))
                .unwrap()
                .unwrap();
        }
        let link = |op: &'static str, args: Value| {
            let ctx = Arc::clone(&f.ctx);
            async move {
                let c = conn(ADMIN);
                let r = crate::workspace_link::dispatch_link(&ctx, &c, req(op, args));
                let r = tokio::time::timeout(2 * PATIENCE, r).await;
                r.expect("no answer in time")
            }
        };
        let outbox = || {
            let nonce = json!({"nonce": b64::enc(&[1u8; 32])});
            link(saiife_ipc::msg::OP_WORKSPACE_HUB_OUTBOX, nonce)
        };
        let o = outbox().await;
        let report = |i: usize, claim: &str| {
            let mut args = o["claims"][i].clone();
            args.as_object_mut().unwrap().remove("sig");
            args["claim"] = claim.into();
            link(saiife_ipc::msg::OP_WORKSPACE_HUB_CLAIM, args)
        };
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let first = tokio::spawn(report(0, CLAIM));
        until("the first report hangs", || {
            !armed.load(std::sync::atomic::Ordering::SeqCst)
        })
        .await;
        // Whoever waited for it is gone; its blocking part is not.
        first.abort();
        let waiting: Vec<_> = (1..crate::workspace_link::CLAIM_REPORTS)
            .map(|_| tokio::spawn(report(1, CLAIM2)))
            .collect();
        // All of them have their place, or one got past the first.
        let overtaken = || waiting.iter().any(|r| r.is_finished());
        until("the reports wait", || {
            overtaken() || f.ctx.claim_turns.free_places(ADMIN, None) == 0
        })
        .await;
        // A report that got past the first may still be at work: time for it
        // to show. While the first one hangs nothing can happen here, so a
        // slow machine only makes this longer, it cannot fail it.
        let quiet = std::time::Instant::now() + std::time::Duration::from_millis(200);
        while std::time::Instant::now() < quiet {
            assert!(!overtaken(), "overtaken");
            assert_eq!(ws.activity_owner(), None, "overtaken");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(!overtaken(), "overtaken");
        assert_eq!(ws.activity_owner(), None);
        let full = report(1, CLAIM2).await;
        assert_eq!(full["error"], "busy", "{full}");
        // The outbox goes on, with both claims.
        assert_eq!(outbox().await["claims"].as_array().map(Vec::len), Some(2));
        drop(opens);
        for r in waiting {
            assert_eq!(r.await.unwrap()["ok"], true);
        }
        // Every place is free again: the first one's work has ended too, and
        // its older claim did not come last.
        until("the places are back", || {
            f.ctx.claim_turns.free_places(ADMIN, None) == crate::workspace_link::CLAIM_REPORTS
        })
        .await;
        assert_eq!(ws.activity_owner().unwrap().claim, CLAIM2);
        assert_eq!(report(1, CLAIM2).await["ok"], true);
    }

    /// The marker cannot be saved when the hub confirms: the device is
    /// paired, there is no owner, a `workspace` record says so (no path),
    /// and the claim waits for the next answer.
    #[tokio::test]
    async fn activity_owner_not_saved_is_recorded_and_keeps_the_claim() {
        let (f, dir) = fx_on_disk();
        let b = begin(&f).await;
        let d = finish_via_hub(&f, &b, "S1");
        let blocker = dir.join(format!(".{}.tmp", crate::workspace::ACTIVITY_OWNER_FILE));
        std::fs::create_dir(&blocker).unwrap();
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert!(f.ctx.workspace.device(&d.device_id()).is_some());
        for n in 1..=2 {
            hub_confirms(&f, ADMIN).await;
            assert_eq!(f.ctx.workspace.activity_owner(), None);
            // Said once for this attempt, however often the hub repeats it.
            let lines = record_lines(&f, "activity_owner_not_saved");
            assert_eq!(lines.len(), 1, "answer {n}: {lines:?}");
            let line = lines.last().unwrap();
            assert!(line.contains(OWNER_NOT_SAVED), "{line}");
            assert!(line.contains(&d.device_id()), "{line}");
            assert!(!line.contains(dir.to_str().unwrap()), "{line}");
            let r = req(saiife_ipc::msg::OP_STATUS, json!({}));
            let s = crate::ops::dispatch(&f.ctx, &conn(BOB).peer, r).await;
            assert_eq!(s["workspace"]["activity"], json!({"state": "not_saved"}));
        }
        assert!(record_lines(&f, "activity_owner_confirmed").is_empty());
        std::fs::remove_dir(&blocker).unwrap();
        hub_confirms(&f, ADMIN).await;
        assert_eq!(f.ctx.workspace.activity_owner().unwrap().uid, ADMIN);
        assert_eq!(record_lines(&f, "activity_owner_confirmed").len(), 1);
        assert!(!audit_text(&f).contains(CLAIM));
    }

    /// An admin accepts another user's hub offer with nothing in the way:
    /// the claim is sent, but the hub's answer makes nobody the owner.
    #[tokio::test]
    async fn hub_pairing_accepted_by_an_admin_is_sent_without_an_owner() {
        let (f, _dir) = fx_on_disk();
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        finish_via_hub(&f, &b, "S1");
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["hub_claim"], "sent", "{c}");
        assert!(c.get("warning").is_none(), "{c}");
        hub_confirms(&f, ALICE).await;
        let ws = &f.ctx.workspace;
        assert!(ws.hub_claims(ws.now()).is_empty());
        assert_eq!(ws.activity_owner(), None);
        assert!(record_lines(&f, "activity_owner_confirmed").is_empty());
    }

    /// A pairing that is not over the hub, and a reject, say nothing about
    /// a hub claim.
    #[tokio::test]
    async fn confirm_without_a_hub_session_names_no_claim() {
        let f = fx("deny", ReauthResult::Authorized);
        let b = begin(&f).await;
        finish(&f, &b, &TestDevice::generate());
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert!(c.get("hub_claim").is_none(), "{c}");
        let b = begin(&f).await;
        finish_via_hub(&f, &b, "S1");
        let args = json!({"pair_id": b["pair_id"], "accept": false});
        let c = call(&f, ADMIN, OP_WORKSPACE_PAIR_CONFIRM, args).await;
        assert_eq!(c["state"], "rejected", "{c}");
        assert!(c.get("hub_claim").is_none(), "{c}");
    }

    /// `status`: the activity owner's name is for that user and for admins;
    /// another user, also one with the owner's uid under another name, sees
    /// only that there is one.
    #[tokio::test]
    async fn activity_owner_name_is_for_the_owner_and_admins() {
        let (mut f, _dir) = fx_on_disk();
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        finish_via_hub(&f, &b, "S1");
        let ws = Arc::clone(&f.ctx.workspace);
        let id = b["pair_id"].as_str().unwrap();
        ws.confirm_pair_with(id, true, ws.now(), &|_| Ok(()), Some((ALICE, None)))
            .unwrap()
            .unwrap();
        hub_confirms(&f, ALICE).await;
        assert_eq!(ws.activity_owner().unwrap().uid, ALICE);
        let named = json!({"state": "on", "user": "alice"});
        let unnamed = json!({"state": "on"});
        for (uid, want) in [
            (ALICE, &named),
            (ADMIN, &named),
            (BOB, &unnamed),
            (MALLORY, &unnamed),
        ] {
            assert_eq!(activity_seen(&f.ctx, uid, want).await, *want, "{uid}");
        }
        let renamed = PASSWD.replace("alice", "carol");
        Arc::get_mut(&mut f.ctx).unwrap().directory =
            Arc::new(saiife_policy::FixedDirectory::from_text(&renamed, ""));
        assert_eq!(activity_seen(&f.ctx, ALICE, &unnamed).await, unnamed);
    }

    /// While a hub release waits, a hub pairing is paired locally and the
    /// answer says to pair again later.
    #[tokio::test]
    async fn hub_pairing_during_a_release_sends_no_claim() {
        let (f, _dir) = fx_on_disk();
        let b = begin(&f).await;
        let d = finish_via_hub(&f, &b, "S1");
        let ws = &f.ctx.workspace;
        ws.request_hub_release(ws.now(), ADMIN);
        let c = confirm_accept(&f, &b).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "active", "{c}");
        assert_eq!(c["hub_claim"], "not_sent", "{c}");
        assert_eq!(c["warning"], CLAIM_WHILE_RELEASING, "{c}");
        assert!(ws.device(&d.device_id()).is_some());
        assert!(ws.hub_claims(ws.now()).is_empty());
        assert_eq!(ws.activity_owner(), None);
    }

    #[tokio::test]
    async fn revoked_record_comes_before_the_removal_record() {
        let f = fx("deny", ReauthResult::Authorized);
        let d = TestDevice::generate();
        paired_with_passkey(&f, &d).await;
        let r = call(
            &f,
            ADMIN,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let text = audit_text(&f);
        let at = |needle: &str| {
            text.lines()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("no {needle} record: {text}"))
        };
        assert!(at("\"revoked\"") < at("touch_removed"), "{text}");
    }

    /// The rollback after a failed device save is `take_passkeys` +
    /// `audit_removal(PAIR_KEEPS)`; the store cannot be made to fail between
    /// `add` and the save, so this runs the pair with the touch dir
    /// unwritable: `touch_not_removed` names the credential id.
    #[tokio::test]
    async fn failed_rollback_removal_is_audited_by_credential() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let f = fx("deny", ReauthResult::Authorized);
        let d = TestDevice::generate();
        let (_, cid) = paired_with_passkey(&f, &d).await;
        let touch_dir = f.dir.path().join("state").join("state").join("touch");
        std::fs::set_permissions(&touch_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = take_passkeys(&f.ctx, &[b64::enc(&cid)]).await;
        std::fs::set_permissions(&touch_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.removed.is_empty());
        assert_eq!(r.failed.len(), 1);
        audit_removal(&f.ctx, &conn(ADMIN), &d.device_id(), &r, PAIR_KEEPS).await;
        let text = audit_text(&f);
        let line = text
            .lines()
            .find(|l| l.contains("touch_not_removed"))
            .unwrap_or_else(|| panic!("no touch_not_removed record: {text}"));
        assert!(line.contains(&b64::enc(&cid)), "{line}");
        assert!(line.contains("was not paired"), "{line}");
    }

    // --------------------------------------------- personal pairing touch

    /// The personal broker of `alice` (uid 1000): she is its own user.
    fn pfx() -> Fx {
        pfx_with(|_| {})
    }

    /// [`pfx`], `before` running on its state dir before the touch state
    /// is opened (to break the credentials file).
    fn pfx_with(before: impl FnOnce(&std::path::Path)) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let (mut ctx, join) = crate::ops::test_ctx(dir.path(), Mode::Personal, ALICE);
        let fake = Arc::new(FakeReauth {
            result: ReauthResult::Denied("no prompt in the personal broker".into()),
            calls: Mutex::new(Vec::new()),
        });
        let c = Arc::get_mut(&mut ctx).unwrap();
        c.directory = Arc::new(saiife_policy::FixedDirectory::from_text(PASSWD, ""));
        c.own_user = "alice".into();
        c.reauth = fake.clone();
        c.proc = Box::new(SteadyProc);
        let state = dir.path().join("state");
        before(&state);
        c.touch = Arc::new(crate::touch::TouchState::open(&state).0);
        c.touch_required =
            Arc::new(crate::touch_required::Marker::open(crate::touch_required::path_in(&state)).0);
        Fx {
            ctx,
            reauth: fake,
            dir,
            _join: join,
        }
    }

    /// A local security key of `uid`, enrolled directly.
    fn local_key(f: &Fx, uid: u32) -> saiife_touch::soft::SoftAuthenticator {
        let soft = saiife_touch::soft::SoftAuthenticator::new_es256();
        f.ctx
            .touch
            .add(soft.credential(saiife_touch::LOCAL_RP_ID, uid, "key"))
            .unwrap();
        soft
    }

    /// An offer begun by `uid` that a fresh device answered.
    async fn offer(f: &Fx, uid: u32) -> (Value, TestDevice) {
        let b = call(f, uid, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        assert_eq!(b["ok"], true, "{b}");
        let d = TestDevice::generate();
        finish(f, &b, &d);
        (b, d)
    }

    async fn pair_touch(f: &Fx, uid: u32, b: &Value) -> Value {
        crate::touch_ops::handle(
            &f.ctx,
            &conn(uid),
            req(
                saiife_ipc::msg::OP_TOUCH_BEGIN,
                json!({"purpose": "pair", "pair_id": b["pair_id"]}),
            ),
        )
        .await
    }

    async fn accept_with(
        f: &Fx,
        uid: u32,
        b: &Value,
        touch: Option<&saiife_touch::Assertion>,
    ) -> Value {
        let mut args = json!({"pair_id": b["pair_id"], "accept": true});
        if let Some(t) = touch {
            args["touch"] = serde_json::to_value(t).unwrap();
        }
        call(f, uid, OP_WORKSPACE_PAIR_CONFIRM, args).await
    }

    fn refused_with(v: &Value, rule: &str) {
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["error"], "forbidden", "{v}");
        assert_eq!(v["rule"], rule, "{v}");
    }

    /// The `workspace` records of `action`, parsed.
    fn workspace_records(f: &Fx, action: &str) -> Vec<Value> {
        audit_text(f)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|r| r["kind"] == "workspace" && r["action"] == action)
            .collect()
    }

    fn extra<'a>(r: &'a Value, k: &str) -> &'a Value {
        match &r[k] {
            Value::Null => &r["extra"][k],
            v => v,
        }
    }

    /// No credential at all: host access is the proof, as the first
    /// `touch enrol` (bootstrap unchanged).
    #[tokio::test]
    async fn first_pairing_needs_no_touch() {
        let f = pfx();
        let (b, d) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        assert_eq!(t["ok"], true, "{t}");
        assert_eq!(t["needed"], false, "{t}");
        let c = accept_with(&f, ALICE, &b, None).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "active");
        assert_eq!(f.ctx.workspace.devices()[0].id, d.device_id());
        assert!(f.reauth.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pairing_needs_a_local_key_touch() {
        use saiife_touch::Touch as _;
        let f = pfx();
        let soft = local_key(&f, ALICE);
        let (b, d) = offer(&f, ALICE).await;
        // Without the touch: refused, recorded, nothing paired.
        let c = accept_with(&f, ALICE, &b, None).await;
        refused_with(&c, "pair_touch_required");
        assert!(f.ctx.workspace.devices().is_empty());
        let denied = workspace_records(&f, "paired");
        assert_eq!(denied.len(), 1, "{denied:?}");
        assert_eq!(denied[0]["decision"], "deny", "{}", denied[0]);
        assert_eq!(denied[0]["rule"], "pair_touch_required", "{}", denied[0]);
        // The offer still waits: begin the touch and send it.
        let t = pair_touch(&f, ALICE, &b).await;
        assert_eq!(t["ok"], true, "{t}");
        assert_eq!(t["needed"], true, "{t}");
        assert_eq!(t["class"], "touch_enrol", "{t}");
        assert!(t["expires_at"].as_u64().is_some(), "{t}");
        let tr: saiife_touch::TouchRequest = serde_json::from_value(t.clone()).unwrap();
        assert_eq!(tr.rp_id, saiife_touch::LOCAL_RP_ID);
        assert_eq!(tr.allow, vec![soft.credential_id()]);
        assert!(tr.uv);
        let st = call(
            &f,
            ALICE,
            OP_WORKSPACE_PAIR_STATUS,
            json!({"pair_id": b["pair_id"]}),
        )
        .await;
        let code = st["short_code"].as_str().unwrap();
        assert_eq!(tr.summary, format!("pair browser {code}"));
        let asr = soft.request(&tr).unwrap();
        let c = accept_with(&f, ALICE, &b, Some(&asr)).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "active");
        assert_eq!(f.ctx.workspace.devices()[0].id, d.device_id());
        let paired: Vec<Value> = workspace_records(&f, "paired")
            .into_iter()
            .filter(|r| r["decision"] != "deny")
            .collect();
        assert_eq!(paired.len(), 1);
        assert_eq!(
            extra(&paired[0], "approved_by"),
            &json!(b64::enc(&soft.credential_id())),
            "{}",
            paired[0]
        );
        // The challenge is spent: the same touch pairs nothing more.
        let (b2, _) = offer(&f, ALICE).await;
        let c = accept_with(&f, ALICE, &b2, Some(&asr)).await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(c["rule"].as_str().unwrap().starts_with("touch_"), "{c}");
        assert_eq!(f.ctx.workspace.devices().len(), 1);
    }

    /// A touch is bound to its offer's pair_id and device: one begun for
    /// offer A never confirms offer B.
    #[tokio::test]
    async fn pair_touch_for_another_offer_is_refused() {
        use saiife_touch::Touch as _;
        let f = pfx();
        let soft = local_key(&f, ALICE);
        let (a, _) = offer(&f, ALICE).await;
        let (b, _) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &a).await;
        let tr: saiife_touch::TouchRequest = serde_json::from_value(t.clone()).unwrap();
        let asr = soft.request(&tr).unwrap();
        let c = accept_with(&f, ALICE, &b, Some(&asr)).await;
        assert_eq!(c["ok"], false, "{c}");
        assert_eq!(c["error"], "forbidden", "{c}");
        assert!(c["rule"].as_str().unwrap().starts_with("touch_"), "{c}");
        assert!(f.ctx.workspace.devices().is_empty());
        // The challenge was burned by the refused confirm: A is not paired
        // with it either.
        let c = accept_with(&f, ALICE, &a, Some(&asr)).await;
        assert_eq!(c["ok"], false, "{c}");
        assert!(f.ctx.workspace.devices().is_empty());
    }

    /// A paired device's credential (a browser passkey or the app's key)
    /// never approves a pairing: with no local key it is
    /// `pairing_needs_key`; beside a local key, its touch is refused.
    #[tokio::test]
    async fn paired_device_credentials_cannot_approve_a_pairing() {
        let f = pfx();
        let web = saiife_touch::soft::SoftAuthenticator::new_es256();
        f.ctx
            .touch
            .add(web.web_credential("localhost", ORIGIN, ALICE))
            .unwrap();
        let app = saiife_touch::soft::SoftAuthenticator::new_es256();
        f.ctx
            .touch
            .add(app.credential(saiife_touch::APP_RP_ID, ALICE, "app"))
            .unwrap();
        let (b, _) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        refused_with(&t, "pairing_needs_key");
        let m = t["message"].as_str().unwrap();
        assert!(
            m.contains("security key") && m.contains("host recovery") && !m.contains("revoke"),
            "{t}"
        );
        let c = accept_with(&f, ALICE, &b, None).await;
        refused_with(&c, "pairing_needs_key");
        let asr = web.assert_webauthn("localhost", ORIGIN, &[9; 32]);
        let c = accept_with(&f, ALICE, &b, Some(&asr)).await;
        refused_with(&c, "pairing_needs_key");
        assert!(f.ctx.workspace.devices().is_empty());

        // A webauthn credential under the local rp still does not count,
        // even over the real challenge and beside a local key.
        let f = pfx();
        let web = saiife_touch::soft::SoftAuthenticator::new_es256();
        f.ctx
            .touch
            .add(web.web_credential(saiife_touch::LOCAL_RP_ID, ORIGIN, ALICE))
            .unwrap();
        let soft = local_key(&f, ALICE);
        let (b, _) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        let tr: saiife_touch::TouchRequest = serde_json::from_value(t.clone()).unwrap();
        assert_eq!(tr.allow, vec![soft.credential_id()], "{t}");
        let asr = web.assert_webauthn(saiife_touch::LOCAL_RP_ID, ORIGIN, &tr.challenge);
        let c = accept_with(&f, ALICE, &b, Some(&asr)).await;
        refused_with(&c, "touch_mismatch");
        assert!(f.ctx.workspace.devices().is_empty());
    }

    /// An unreadable touch store cannot say "no credentials": the pairing
    /// is refused, never treated as the first one.
    #[tokio::test]
    async fn unreadable_touch_store_requires_the_touch() {
        let f = pfx_with(|state| {
            let dir = state.join("state").join("touch");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("credentials.json"), "{").unwrap();
        });
        assert!(f.ctx.touch.is_unreadable());
        let (b, _) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        refused_with(&t, "pair_touch_required");
        let c = accept_with(&f, ALICE, &b, None).await;
        refused_with(&c, "pair_touch_required");
        assert!(f.ctx.workspace.devices().is_empty());
        assert!(audit_text(&f).contains("pair_touch_required"));
    }

    /// The locked daemon is unchanged: the approver passes `may_turn_off`
    /// and no touch is asked, even with a local key enrolled.
    #[tokio::test]
    async fn locked_mode_pairing_is_unchanged() {
        let f = fx("reauth", ReauthResult::Authorized);
        local_key(&f, ALICE);
        let (b, _) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        assert_eq!(t["ok"], true, "{t}");
        assert_eq!(t["needed"], false, "{t}");
        let c = accept_with(&f, ALICE, &b, None).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(f.reauth.calls.lock().unwrap().as_slice(), [PAIR_DETAIL]);
        assert_eq!(f.ctx.workspace.devices().len(), 1);
    }

    // ------------------------------ the touch-required marker (fix round 1)

    async fn touch_call(f: &Fx, op: &str, args: Value) -> Value {
        crate::touch_ops::handle(&f.ctx, &conn(ALICE), req(op, args)).await
    }

    /// A whole `touch.begin enrol` + `touch.enrol` of `soft` (no approval).
    async fn enrol_op(f: &Fx, soft: &saiife_touch::soft::SoftAuthenticator) -> Value {
        use saiife_touch::Touch as _;
        let b = touch_call(
            f,
            saiife_ipc::msg::OP_TOUCH_BEGIN,
            json!({"purpose": "enrol", "label": "key"}),
        )
        .await;
        assert_eq!(b["ok"], true, "{b}");
        let er: saiife_touch::EnrolRequest = serde_json::from_value(b.clone()).unwrap();
        let auth_data = soft.enrol(&er).unwrap();
        let tr: saiife_touch::TouchRequest = serde_json::from_value(b["touch"].clone()).unwrap();
        let proof = soft.request(&tr).unwrap();
        touch_call(
            f,
            saiife_ipc::msg::OP_TOUCH_ENROL,
            json!({"label": "key", "auth_data": b64::enc(&auth_data), "proof": proof}),
        )
        .await
    }

    /// Pairs a device without a passkey and no touch (the first pairing).
    async fn first_pair(f: &Fx) -> TestDevice {
        let (b, d) = offer(f, ALICE).await;
        let c = accept_with(f, ALICE, &b, None).await;
        assert_eq!(c["ok"], true, "{c}");
        d
    }

    async fn revoke_as_alice(f: &Fx, d: &TestDevice) {
        let r = call(
            f,
            ALICE,
            OP_WORKSPACE_REVOKE,
            json!({"device_id": d.device_id()}),
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
    }

    /// Revoking every device does not make the next pairing a first one.
    #[tokio::test]
    async fn revoke_all_then_pair_is_refused() {
        let f = pfx();
        let d = first_pair(&f).await;
        assert!(f.ctx.touch_required.is_set(ALICE));
        revoke_as_alice(&f, &d).await;
        assert!(f.ctx.touch.credentials_of(ALICE).is_empty());
        let (b, _) = offer(&f, ALICE).await;
        refused_with(&pair_touch(&f, ALICE, &b).await, "pairing_needs_key");
        refused_with(&accept_with(&f, ALICE, &b, None).await, "pairing_needs_key");
        let devs = f.ctx.workspace.devices();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].state, saiife_wire::device::DeviceState::Revoked);
        // And the marker survives a restart (it is on disk).
        let (m, why) = crate::touch_required::Marker::open(crate::touch_required::path_in(
            &f.dir.path().join("state"),
        ));
        assert!(why.is_none(), "{why:?}");
        assert!(m.is_set(ALICE));
    }

    /// A device paired without a passkey stores no credential, yet the
    /// second pairing needs the local key's touch.
    #[tokio::test]
    async fn second_pairing_after_a_device_without_passkey_needs_a_touch() {
        use saiife_touch::Touch as _;
        let f = pfx();
        first_pair(&f).await;
        assert!(f.ctx.touch.credentials_of(ALICE).is_empty());
        let (b, _) = offer(&f, ALICE).await;
        refused_with(&accept_with(&f, ALICE, &b, None).await, "pairing_needs_key");
        let soft = local_key(&f, ALICE);
        refused_with(
            &accept_with(&f, ALICE, &b, None).await,
            "pair_touch_required",
        );
        let t = pair_touch(&f, ALICE, &b).await;
        let tr: saiife_touch::TouchRequest = serde_json::from_value(t.clone()).unwrap();
        let c = accept_with(&f, ALICE, &b, Some(&soft.request(&tr).unwrap())).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(f.ctx.workspace.devices().len(), 2);
    }

    /// The first enrolment without any device is host-approved and marks
    /// the uid; once marked, the host bootstrap is refused even with every
    /// device revoked, and nothing is enrolled.
    #[tokio::test]
    async fn enrol_bootstrap_needs_an_unmarked_uid() {
        let f = pfx();
        let v = enrol_op(&f, &saiife_touch::soft::SoftAuthenticator::new_es256()).await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["approved_by"], "host", "{v}");
        assert!(f.ctx.touch_required.is_set(ALICE));

        let f = pfx();
        let d = first_pair(&f).await;
        revoke_as_alice(&f, &d).await;
        let v = enrol_op(&f, &saiife_touch::soft::SoftAuthenticator::new_es256()).await;
        refused_with(&v, "touch_required_marker");
        assert!(f.ctx.touch.credentials_of(ALICE).is_empty());
        assert!(f.ctx.touch.all().is_empty());
    }

    /// `touch.remove` of the last key leaves the uid marked: no host
    /// bootstrap and no touch-free pairing after it.
    #[tokio::test]
    async fn touch_remove_leaves_the_marker_set() {
        use saiife_touch::Touch as _;
        let f = pfx();
        let soft = saiife_touch::soft::SoftAuthenticator::new_es256();
        assert_eq!(enrol_op(&f, &soft).await["ok"], true);
        let id = b64::enc(&soft.credential_id());
        let b = touch_call(
            &f,
            saiife_ipc::msg::OP_TOUCH_BEGIN,
            json!({"purpose": "remove", "credential": id}),
        )
        .await;
        let tr: saiife_touch::TouchRequest = serde_json::from_value(b.clone()).unwrap();
        let v = touch_call(
            &f,
            saiife_ipc::msg::OP_TOUCH_REMOVE,
            json!({"credential": id, "assertion": soft.request(&tr).unwrap()}),
        )
        .await;
        assert_eq!(v["ok"], true, "{v}");
        assert!(f.ctx.touch.credentials_of(ALICE).is_empty());
        assert!(f.ctx.touch_required.is_set(ALICE));
        let (b, _) = offer(&f, ALICE).await;
        refused_with(&accept_with(&f, ALICE, &b, None).await, "pairing_needs_key");
        let v = enrol_op(&f, &saiife_touch::soft::SoftAuthenticator::new_es256()).await;
        refused_with(&v, "touch_required_marker");
    }

    /// A corrupt or unreadable marker file is set for everyone.
    #[tokio::test]
    async fn unreadable_marker_is_set() {
        for bad in [&b"{oops"[..], b"\x00\x01"] {
            let f = pfx_with(|state| {
                let p = crate::touch_required::path_in(state);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, bad).unwrap();
            });
            assert!(f.ctx.touch_required.is_set(ALICE));
            let (b, _) = offer(&f, ALICE).await;
            refused_with(&accept_with(&f, ALICE, &b, None).await, "pairing_needs_key");
            let v = enrol_op(&f, &saiife_touch::soft::SoftAuthenticator::new_es256()).await;
            refused_with(&v, "touch_required_marker");
            assert!(f.ctx.workspace.devices().is_empty());
        }
    }

    /// A marker that cannot be saved refuses the pairing: nothing is paired.
    #[tokio::test]
    async fn marker_write_failure_refuses_the_pairing() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().as_raw() == 0 {
            return; // root writes through a read-only directory
        }
        let f = pfx();
        let (b, _) = offer(&f, ALICE).await;
        let dir = f.dir.path().join("state").join("state");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let c = accept_with(&f, ALICE, &b, None).await;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(c["ok"], false, "{c}");
        assert_eq!(c["rule"], "touch_required_not_saved", "{c}");
        assert!(f.ctx.workspace.devices().is_empty());
        assert!(!f.ctx.touch_required.is_set(ALICE));
        assert!(audit_text(&f).contains("touch_required_not_saved"));
    }

    /// Start seeds the marker from the credentials and from the devices,
    /// revoked ones included; an owner it cannot resolve sets it for all.
    #[tokio::test]
    async fn seeding_marks_credential_and_device_owners() {
        let f = pfx();
        let d = first_pair(&f).await;
        revoke_as_alice(&f, &d).await;
        local_key(&f, BOB);
        let m = crate::touch_required::Marker::memory();
        let dir = saiife_policy::FixedDirectory::from_text(PASSWD, "");
        let why =
            crate::touch_required::seed(&m, &f.ctx.touch, &f.ctx.workspace, &dir, (4242, "nobody"));
        assert!(why.is_none(), "{why:?}");
        assert!(m.is_set(ALICE), "from the revoked device");
        assert!(m.is_set(BOB), "from the credential");
        assert!(!m.is_set(MALLORY));
        // The owner name is unknown to the directory: set for everyone.
        let m = crate::touch_required::Marker::memory();
        let empty = saiife_policy::FixedDirectory::from_text("", "");
        let why = crate::touch_required::seed(
            &m,
            &f.ctx.touch,
            &f.ctx.workspace,
            &empty,
            (4242, "nobody"),
        );
        assert!(why.is_some());
        assert!(m.is_set(MALLORY));
    }

    /// In the personal broker the offer must be the caller's own, even
    /// though its own user counts as an admin.
    #[tokio::test]
    async fn personal_confirm_needs_the_callers_own_offer() {
        let f = pfx();
        let b = call(&f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
        let c = accept_with(&f, ALICE, &json!({"pair_id": "AAAAAAAAAAA"}), None).await;
        assert_eq!(c["error"], "forbidden", "{c}");
        assert_eq!(b["ok"], true);
    }

    // ------------------------- marker seeding only for a missing file (1b)

    /// The personal broker of alice with its touch store, marker and
    /// Workspace on disk under `state`, the marker seeded as start does: a
    /// daemon (re)start on that state.
    fn personal_on(state: &std::path::Path) -> Fx {
        let mut f = pfx();
        let c = Arc::get_mut(&mut f.ctx).unwrap();
        let touch = crate::touch::TouchState::open(state).0;
        // A warning (a locked Workspace) is the seeding's to handle.
        let (ws, _) = crate::workspace::Workspace::open(crate::workspace::dir_in(state));
        let (marker, _) =
            crate::touch_required::Marker::open(crate::touch_required::path_in(state));
        crate::touch_required::seed(&marker, &touch, &ws, c.directory.as_ref(), (ALICE, "alice"));
        c.touch = Arc::new(touch);
        c.workspace = Arc::new(ws);
        c.touch_required = Arc::new(marker);
        f
    }

    /// alice paired a device and revoked it, on `state`.
    async fn paired_and_revoked(state: &std::path::Path) {
        let f = personal_on(state);
        let d = first_pair(&f).await;
        revoke_as_alice(&f, &d).await;
        assert!(f.ctx.touch_required.is_set(ALICE));
    }

    /// Host recovery: alice's entry removed from the kept file holds
    /// across a restart, though her revoked device is still on record.
    #[tokio::test]
    async fn uid_removed_from_the_file_stays_unmarked_after_restart() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        let p = crate::touch_required::path_in(s.path());
        std::fs::write(&p, br#"{"v":1,"uids":[]}"#).unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.closed().is_none());
        assert!(!f.ctx.touch_required.is_set(ALICE));
        assert_eq!(
            f.ctx.workspace.devices()[0].state,
            saiife_wire::device::DeviceState::Revoked
        );
        // The first pairing after recovery is touch-free again.
        let (b, _) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        assert_eq!(t["needed"], false, "{t}");
        let c = accept_with(&f, ALICE, &b, None).await;
        assert_eq!(c["ok"], true, "{c}");
    }

    /// A deleted file is seeded again at start from the devices (revoked
    /// ones too) and the credentials.
    #[tokio::test]
    async fn deleted_file_is_seeded_again() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        let p = crate::touch_required::path_in(s.path());
        std::fs::remove_file(&p).unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.is_set(ALICE));
        assert!(!f.ctx.touch_required.is_set(BOB));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("1000"), "written at start: {text}");
        // From a credential alone, too.
        std::fs::remove_file(&p).unwrap();
        f.ctx
            .touch
            .add(
                saiife_touch::soft::SoftAuthenticator::new_es256().credential(
                    saiife_touch::LOCAL_RP_ID,
                    BOB,
                    "key",
                ),
            )
            .unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.is_set(BOB));
    }

    /// A corrupt file is set for everyone at start and not seeded over.
    #[tokio::test]
    async fn corrupt_file_is_not_seeded_over() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        let p = crate::touch_required::path_in(s.path());
        std::fs::write(&p, b"{broken").unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.is_set(ALICE));
        assert!(f.ctx.touch_required.is_set(MALLORY));
        assert_eq!(std::fs::read(&p).unwrap(), b"{broken");
    }

    // -------- a failed seeding writes an incomplete file (fix rounds 2, 3)

    fn devices_path(state: &std::path::Path) -> std::path::PathBuf {
        crate::workspace::dir_in(state).join(crate::workspace::DEVICES_FILE)
    }

    /// The marker file of `state`, parsed.
    fn marker_file(state: &std::path::Path) -> Value {
        serde_json::from_slice(&std::fs::read(crate::touch_required::path_in(state)).unwrap())
            .unwrap()
    }

    /// After a failed seeding: an incomplete file (seeded again by the next
    /// start), everyone marked, alice's pairing and host-approved first
    /// enrolment refused.
    async fn failed_seeding_refuses(f: &Fx, state: &std::path::Path, pair_rule: Option<&str>) {
        assert_eq!(marker_file(state)["incomplete"], true);
        assert!(f.ctx.touch_required.closed().is_some());
        assert!(f.ctx.touch_required.is_set(ALICE) && f.ctx.touch_required.is_set(MALLORY));
        match pair_rule {
            Some(rule) => {
                let (b, _) = offer(f, ALICE).await;
                refused_with(&accept_with(f, ALICE, &b, None).await, rule);
            }
            // A locked Workspace opens no offer at all.
            None => {
                let b = call(f, ALICE, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
                assert_eq!(b["ok"], false, "{b}");
            }
        }
        assert!(f
            .ctx
            .workspace
            .devices()
            .iter()
            .all(|d| d.state == saiife_wire::device::DeviceState::Revoked));
        let v = enrol_op(f, &saiife_touch::soft::SoftAuthenticator::new_es256()).await;
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["error"], "forbidden", "{v}");
        assert!(f.ctx.touch.credentials_of(ALICE).is_empty());
        // Still incomplete after the refusals.
        assert_eq!(marker_file(state)["incomplete"], true);
    }

    /// A later clean start seeds fully and writes the file complete.
    fn clean_start_seeds(state: &std::path::Path) {
        let f = personal_on(state);
        assert!(f.ctx.touch_required.closed().is_none());
        assert!(f.ctx.touch_required.is_set(ALICE));
        assert!(!f.ctx.touch_required.is_set(MALLORY));
        let m = marker_file(state);
        assert_eq!(m["incomplete"], false, "{m}");
        assert_eq!(m["uids"], json!([ALICE]), "{m}");
    }

    #[tokio::test]
    async fn seeding_with_an_unreadable_touch_store_writes_an_incomplete_file() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        std::fs::remove_file(crate::touch_required::path_in(s.path())).unwrap();
        let creds = s
            .path()
            .join("state")
            .join("touch")
            .join("credentials.json");
        std::fs::write(&creds, "{").unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch.is_unreadable());
        failed_seeding_refuses(&f, s.path(), Some("pair_touch_required")).await;
        std::fs::remove_file(&creds).unwrap();
        clean_start_seeds(s.path());
    }

    #[tokio::test]
    async fn seeding_with_unreadable_devices_writes_an_incomplete_file() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        std::fs::remove_file(crate::touch_required::path_in(s.path())).unwrap();
        let devices = devices_path(s.path());
        let good = std::fs::read(&devices).unwrap();
        std::fs::write(&devices, b"{ not json").unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.workspace.locked());
        failed_seeding_refuses(&f, s.path(), None).await;
        std::fs::write(&devices, good).unwrap();
        clean_start_seeds(s.path());
    }

    #[tokio::test]
    async fn seeding_with_an_unresolvable_owner_writes_an_incomplete_file() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        std::fs::remove_file(crate::touch_required::path_in(s.path())).unwrap();
        let devices = devices_path(s.path());
        let good = std::fs::read(&devices).unwrap();
        let mut list: Value = serde_json::from_slice(&good).unwrap();
        for d in list["devices"].as_array_mut().unwrap() {
            d["owner_user"] = "ghost".into();
        }
        std::fs::write(&devices, serde_json::to_vec(&list).unwrap()).unwrap();
        let f = personal_on(s.path());
        assert!(!f.ctx.workspace.locked());
        let why = crate::touch_required::seed(
            &crate::touch_required::Marker::memory(),
            &f.ctx.touch,
            &f.ctx.workspace,
            f.ctx.directory.as_ref(),
            (ALICE, "alice"),
        )
        .unwrap();
        assert!(
            why.contains("\"ghost\"")
                && why.contains("stale owner entry")
                && why.contains("as root"),
            "the start warning names the remedy: {why}"
        );
        failed_seeding_refuses(&f, s.path(), Some("pairing_needs_key")).await;
        std::fs::write(&devices, good).unwrap();
        clean_start_seeds(s.path());
    }

    /// A pairing made while the marker is closed after a failed seeding
    /// (with a local key's touch) is written to the incomplete file; the
    /// next healthy start keeps it and completes the file.
    #[tokio::test]
    async fn pairing_while_closed_is_written_and_kept() {
        use saiife_touch::Touch as _;
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        std::fs::remove_file(crate::touch_required::path_in(s.path())).unwrap();
        // A stale entry: the revoked device's owner is unknown.
        let devices = devices_path(s.path());
        let mut list: Value = serde_json::from_slice(&std::fs::read(&devices).unwrap()).unwrap();
        for d in list["devices"].as_array_mut().unwrap() {
            d["owner_user"] = "ghost".into();
        }
        std::fs::write(&devices, serde_json::to_vec(&list).unwrap()).unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.closed().is_some());
        let soft = local_key(&f, ALICE);
        let (b, d) = offer(&f, ALICE).await;
        let t = pair_touch(&f, ALICE, &b).await;
        let tr: saiife_touch::TouchRequest = serde_json::from_value(t.clone()).unwrap();
        let c = accept_with(&f, ALICE, &b, Some(&soft.request(&tr).unwrap())).await;
        assert_eq!(c["ok"], true, "{c}");
        let m = marker_file(s.path());
        assert_eq!(m["incomplete"], true, "{m}");
        assert_eq!(m["uids"], json!([ALICE]), "{m}");
        // Root removes the stale entry; the new device stays.
        let mut list: Value = serde_json::from_slice(&std::fs::read(&devices).unwrap()).unwrap();
        list["devices"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["owner_user"] != "ghost");
        assert_eq!(list["devices"][0]["id"], d.device_id());
        std::fs::write(&devices, serde_json::to_vec(&list).unwrap()).unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.closed().is_none());
        assert!(f.ctx.touch_required.is_set(ALICE));
        assert_eq!(marker_file(s.path())["incomplete"], false);
    }

    /// A uid a failed seeding found is never dropped: after the failed
    /// start alice has nothing left (every device revoked, no credential),
    /// and the healthy restart finds no trace of her in its sources (her
    /// device entries gone), yet she stays marked: her pairing and a
    /// host-approved first enrolment are still refused.
    #[tokio::test]
    async fn failed_start_then_revoke_all_keeps_alice_marked() {
        let s = tempfile::tempdir().unwrap();
        paired_and_revoked(s.path()).await;
        std::fs::remove_file(crate::touch_required::path_in(s.path())).unwrap();
        let creds = s
            .path()
            .join("state")
            .join("touch")
            .join("credentials.json");
        std::fs::write(&creds, "{").unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.closed().is_some());
        let m = marker_file(s.path());
        assert_eq!(m["incomplete"], true, "{m}");
        assert_eq!(m["uids"], json!([ALICE]), "{m}");
        assert!(f
            .ctx
            .workspace
            .devices()
            .iter()
            .all(|d| d.state == saiife_wire::device::DeviceState::Revoked));
        drop(f);
        // Healthy sources with no trace of alice.
        std::fs::remove_file(&creds).unwrap();
        let devices = devices_path(s.path());
        let mut list: Value = serde_json::from_slice(&std::fs::read(&devices).unwrap()).unwrap();
        list["devices"] = json!([]);
        std::fs::write(&devices, serde_json::to_vec(&list).unwrap()).unwrap();
        let f = personal_on(s.path());
        assert!(f.ctx.touch_required.closed().is_none());
        assert!(f.ctx.workspace.devices().is_empty());
        assert!(f.ctx.touch.credentials_of(ALICE).is_empty());
        assert!(f.ctx.touch_required.is_set(ALICE));
        let m = marker_file(s.path());
        assert_eq!(m["incomplete"], false, "{m}");
        assert_eq!(m["uids"], json!([ALICE]), "{m}");
        let (b, _) = offer(&f, ALICE).await;
        refused_with(&accept_with(&f, ALICE, &b, None).await, "pairing_needs_key");
        let v = enrol_op(&f, &saiife_touch::soft::SoftAuthenticator::new_es256()).await;
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["error"], "forbidden", "{v}");
    }

    // -------------------------------------------- a phone for commands

    /// Puts `f`'s device list and touch store in place: one paired device
    /// per credential, as a pairing leaves them.
    fn with_phones(creds: &[Credential]) -> Fx {
        let mut f = pfx();
        let dir = f.dir.path().join("state").join("devices-for-test");
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut list = saiife_wire::device::DeviceList::default();
        for (n, c) in creds.iter().enumerate() {
            f.ctx.touch.add(c.clone()).unwrap();
            let d = TestDevice::generate();
            list.devices.push(
                serde_json::from_value(json!({
                    "id": d.device_id(), "label": format!("phone {n}"), "owner_user": "alice",
                    "public_key": b64::enc(&d.public_raw()), "state": "active", "added_at": 1,
                    "touch_credentials": [b64::enc(&c.id)],
                }))
                .unwrap(),
            );
        }
        let path = dir.join("devices.json");
        std::fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (w, why) = crate::workspace::Workspace::open(dir);
        assert!(why.is_none(), "{why:?}");
        Arc::get_mut(&mut f.ctx).unwrap().workspace = Arc::new(w);
        assert_eq!(f.ctx.workspace.devices().len(), creds.len());
        f
    }

    fn phone_key(uid: u32, security: saiife_touch::KeySecurity) -> Credential {
        let s = saiife_touch::soft::SoftAuthenticator::new_es256();
        let mut c = s.credential(saiife_touch::APP_RP_ID, uid, "phone");
        c.app_attest = Some(saiife_touch::AppKeyAttestation {
            security,
            user_auth: true,
        });
        c
    }

    async fn can_approve(f: &Fx) -> Value {
        let v = call(f, ALICE, OP_WORKSPACE_DEVICES, json!({})).await;
        assert_eq!(v["ok"], true, "{v}");
        v["can_approve_commands"].clone()
    }

    #[tokio::test]
    async fn can_approve_commands_is_live() {
        use saiife_touch::KeySecurity::{Software, Tee};
        // Stores that never knew a phone do not say that it is gone.
        assert_eq!(can_approve(&pfx()).await, Value::Null);
        let key = phone_key(ALICE, Tee);
        let f = with_phones(std::slice::from_ref(&key));
        assert_eq!(can_approve(&f).await, true);
        // The key goes while the device stays.
        f.ctx.touch.remove(&key.id).unwrap().unwrap();
        assert_eq!(
            f.ctx.workspace.devices()[0].state,
            saiife_wire::device::DeviceState::Active
        );
        assert_eq!(can_approve(&f).await, false);
        std::fs::remove_file(f.dir.path().join("state/state/touch/credentials.json")).unwrap();
        assert_eq!(can_approve(&f).await, Value::Null);
        // The device is revoked while its key stays in the store.
        let f = with_phones(&[key]);
        f.ctx
            .workspace
            .revoke(&f.ctx.workspace.devices()[0].id)
            .unwrap();
        assert_eq!(f.ctx.touch.credentials_of(ALICE).len(), 1);
        assert_eq!(can_approve(&f).await, false);
        // Not a phone's attested key, or another user's.
        let soft = saiife_touch::soft::SoftAuthenticator::new_es256();
        for c in [
            phone_key(ALICE, Software),
            phone_key(ALICE + 1, Tee),
            soft.credential("workspace.example", ALICE, "browser"),
        ] {
            let f = with_phones(&[c]);
            assert_eq!(can_approve(&f).await, false);
        }
    }

    #[tokio::test]
    async fn can_approve_commands_is_personal_only() {
        let f = fx("deny", ReauthResult::Authorized);
        let v = call(&f, ADMIN, OP_WORKSPACE_DEVICES, json!({})).await;
        assert_eq!(v["ok"], true, "{v}");
        assert!(v.get("can_approve_commands").is_none(), "{v}");
        // With an unreadable touch store it is not known.
        let f = pfx_with(|state| {
            let dir = state.join("state").join("touch");
            std::fs::create_dir_all(&dir).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(dir.join("credentials.json"), "{").unwrap();
        });
        assert!(f.ctx.touch.is_unreadable());
        assert_eq!(can_approve(&f).await, Value::Null);
    }
}
