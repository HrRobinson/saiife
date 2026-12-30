//! `link.sock` (plan 29, Task 4): the Workspace link's own socket and
//! dispatcher, and the execution of verified frames against the box source.
//!
//! `link.sock` answers [`LINK_OPS`] only; every other op name is
//! `unknown_op` before its args are read, so a MachineOnly op has no route
//! from link at all. A frame passes `Workspace::check` (signature, machine,
//! epoch, time, level, replay), then the peer must be the device owner's
//! uid, then [`execute`] maps its action to the [`saiife_wire::BoxSource`].
//!
//! Records (`kind = "workspace"`): each state-changing action and each
//! refusal after a valid signature. A frame that fails before its signature
//! verifies is never recorded (anyone who reaches the socket could flood the
//! log); it bumps `Workspace::refused_unsigned` instead (`status` shows it).
//! Successful reads are not recorded, nor a box source's error on a read.

use crate::ops::{Conn, Ctx};
use crate::workspace::{ActivityOwner, ClaimAnswer, ClaimNoted, SignPurpose};
use saiife_audit::{DecisionKind, Record};
use saiife_ipc::msg::{
    err, err_with, ok, ErrorCode, Request, LINK_OPS, OP_HELLO, OP_WORKSPACE_FRAME,
    OP_WORKSPACE_HELLO, OP_WORKSPACE_HUB_CLAIM, OP_WORKSPACE_HUB_EVENTS, OP_WORKSPACE_HUB_OUTBOX,
    OP_WORKSPACE_HUB_RELEASED, OP_WORKSPACE_HUB_RULES, OP_WORKSPACE_PAIR_FINISH, OP_WORKSPACE_SIGN,
    OP_WORKSPACE_WAKE,
};
use saiife_ipc::peer::comm;
use saiife_wire::device::DeviceState;
use saiife_wire::frame::{parse_body, SignedFrame, TouchProof};
use saiife_wire::level::{actions as a, spawn_level, Level};
use saiife_wire::pair::PairRequest;
use saiife_wire::seal::{hub_claim_msg, hub_release_msg, machine_hello_msg, SealBinding};
use saiife_wire::source::{
    check_text, BoxError, BoxId, BoxSource, Decision, SpawnReq, Start, MAX_STEER_BYTES,
    MAX_TASK_BYTES,
};
use saiife_wire::verify::Verified;
use saiife_wire::{b64, WireError};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;

/// How the frame reached link: the browser on this machine, or a sealed
/// hub session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Local,
    Hub,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Local => "local",
            Via::Hub => "hub",
        }
    }
}

/// A frame the daemon will not carry out: the answer's `error`, `rule` and
/// `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub rule: &'static str,
    pub message: String,
}

impl Refused {
    pub(crate) fn new(code: ErrorCode, rule: &'static str, message: impl Into<String>) -> Refused {
        Refused {
            code,
            rule,
            message: message.into(),
        }
    }

    fn answer(&self, id: u64) -> Value {
        let mut m = Map::new();
        m.insert("rule".into(), self.rule.into());
        err_with(id, self.code, &self.message, m)
    }
}

/// Remote actions no plan of this version fills in: `box.push` (plan 39
/// makes push a CLI-only, touch-bound path) and `box.pr`. Both answer
/// `unavailable`, with or without a touch.
pub const LATER: &[&str] = &["box.push", "box.pr"];

/// The Signed actions [`execute`] carries out (every other Signed entry of
/// `saiife_wire::level::REMOTE` is in [`LATER`]; a test keeps it so).
pub const HANDLED: &[&str] = &[
    a::WORKSPACE_WHOAMI,
    a::BOX_OVERVIEW,
    a::BOX_LIST,
    a::BOX_TEMPLATES,
    a::BOX_DIFF,
    a::BOX_TERM_READ,
    a::BOX_INBOX,
    a::BOX_STOP,
    a::BOX_PAUSE,
    a::BOX_DISCARD,
    a::BOX_REORDER,
    a::BOX_SPAWN,
    a::LOCKDOWN_ON,
    a::WORKSPACE_TOUCH_BEGIN,
    a::APPROVAL_LIST,
    a::APPROVAL_REJECT,
];

/// The handled actions that change something: always recorded.
const CHANGES: &[&str] = &[
    a::BOX_LAND,
    a::BOX_STOP,
    a::BOX_PAUSE,
    a::BOX_DISCARD,
    a::BOX_REORDER,
    a::BOX_SPAWN,
    a::BOX_STEER,
    a::BOX_REVISE,
    a::BOX_RESUME,
    a::APPROVAL_APPROVE,
    a::APPROVAL_REJECT,
    a::LOCKDOWN_ON,
    a::WORKSPACE_TOUCH_BEGIN,
];

/// The most box ids a `box.reorder` takes.
const MAX_REORDER: usize = 256;
/// The longest template name and repo display name a `box.spawn` takes.
const MAX_NAME_BYTES: usize = 256;
/// The hub-hello nonce, in bytes.
const HUB_NONCE: std::ops::RangeInclusive<usize> = 16..=64;

/// `link.sock`: `hello`, `workspace.hello`, `workspace.pair.finish`,
/// `workspace.frame`, `workspace.sign`, `workspace.wake`, `workspace.hub.outbox`,
/// `workspace.hub.released`, `workspace.hub.claim`, `workspace.hub.events` and
/// `workspace.hub.rules`. Any other op is `unknown_op`, with nothing read and
/// nothing recorded.
pub async fn dispatch_link(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    if !LINK_OPS.contains(&req.op.as_str()) {
        return unknown(&req);
    }
    match req.op.as_str() {
        OP_HELLO => crate::ops::hello_in(req.id, ctx.mode.as_str()),
        OP_WORKSPACE_HELLO => hello(ctx, req),
        OP_WORKSPACE_PAIR_FINISH => pair_finish(ctx, conn, req).await,
        OP_WORKSPACE_FRAME => frame(ctx, conn, req).await,
        OP_WORKSPACE_SIGN => sign(ctx, conn, req).await,
        OP_WORKSPACE_WAKE => wake(ctx, conn, req).await,
        OP_WORKSPACE_HUB_OUTBOX => hub_outbox(ctx, conn, req).await,
        OP_WORKSPACE_HUB_RELEASED => hub_released(ctx, conn, req).await,
        OP_WORKSPACE_HUB_CLAIM => hub_claim(ctx, conn, req).await,
        OP_WORKSPACE_HUB_EVENTS => hub_events(ctx, conn, req).await,
        OP_WORKSPACE_HUB_RULES => hub_rules(ctx, conn, req).await,
        _ => unknown(&req),
    }
}

fn unknown(req: &Request) -> Value {
    err(
        req.id,
        ErrorCode::UnknownOp,
        &format!("unknown op {:?} on link.sock", req.op),
    )
}

fn locked() -> Refused {
    Refused::new(
        ErrorCode::Unavailable,
        "workspace_locked",
        "the Workspace is locked (see the daemon's start warning)",
    )
}

fn bad(message: impl Into<String>) -> Refused {
    Refused::new(ErrorCode::BadRequest, "bad_request", message)
}

/// The uid of the account `user`, by the daemon's own lookup.
pub(crate) async fn uid_of(ctx: &Arc<Ctx>, user: &str) -> Option<u32> {
    let dir = Arc::clone(&ctx.directory);
    let user = user.to_string();
    tokio::task::spawn_blocking(move || dir.user(&user).map(|u| u.uid))
        .await
        .ok()
        .flatten()
}

async fn append(ctx: &Arc<Ctx>, rec: Record) -> Result<(), String> {
    let r = ctx.writer.append(rec).await.map(|_| ());
    if let Err(e) = &r {
        eprintln!("saiifed: warning: cannot write workspace record: {e}");
    }
    r
}

/// A `workspace` record of `action`, with the link peer when there is one.
async fn base_record(ctx: &Arc<Ctx>, conn: Option<&Conn>, action: &str) -> Record {
    let mut rec = ctx.record("workspace", action);
    rec.extra.insert("action".into(), action.into());
    if let Some(conn) = conn {
        let peer = &conn.peer;
        rec.uid = Some(peer.uid);
        rec.sid = peer.sid.clone();
        rec.user = ctx.peer_name(peer).await;
        rec.extra.insert(
            "peer".into(),
            json!({"pid": peer.pid, "comm": comm(peer.pid)}),
        );
    }
    rec
}

/// A frame's record: `extra = {action, device, label, via, level}`.
async fn frame_record(
    ctx: &Arc<Ctx>,
    conn: Option<&Conn>,
    action: &str,
    device_id: &str,
    via: Via,
    level: Option<Level>,
) -> Record {
    let mut rec = base_record(ctx, conn, action).await;
    let label = ctx.workspace.device(device_id).map(|d| d.label);
    rec.extra.insert("device".into(), device_id.into());
    rec.extra.insert("label".into(), json!(label));
    rec.extra.insert("via".into(), via.as_str().into());
    // An action no table names: "unknown".
    rec.extra.insert(
        "level".into(),
        level.map_or_else(|| "unknown".into(), |l| json!(l)),
    );
    rec
}

fn deny(rec: &mut Record, r: &Refused) {
    rec.decision = DecisionKind::Deny;
    rec.rule = Some(r.rule.into());
    rec.reason = Some(r.message.clone());
}

/// `workspace.hello {}` -> `{machine_id, machine_pub, epoch, frame_version}`.
fn hello(ctx: &Arc<Ctx>, req: Request) -> Value {
    if ctx.workspace.locked() {
        return locked().answer(req.id);
    }
    let m = ctx
        .workspace
        .hello()
        .as_object()
        .cloned()
        .unwrap_or_default();
    ok(req.id, m)
}

/// The checked credential of a pairing request's passkey (plan 31).
async fn passkey_for(
    ctx: &Arc<Ctx>,
    pr: &PairRequest,
    p: &saiife_wire::pair::PasskeyAttestation,
    now: u64,
) -> Result<saiife_touch::Credential, Refused> {
    let device_pub = saiife_wire::b64::dec_n::<65>(&pr.device_pub)
        .map_err(|e| Refused::new(ErrorCode::BadRequest, e.rule(), e.to_string()))?;
    let owner = ctx.workspace.offer_owner(&pr.pair_id, now).ok_or_else(|| {
        Refused::new(
            ErrorCode::Forbidden,
            "pair_expired",
            "this pairing has expired",
        )
    })?;
    let uid = uid_of(ctx, &owner).await.ok_or_else(|| {
        Refused::new(
            ErrorCode::Unavailable,
            "owner_unknown",
            "cannot resolve the user who began this pairing",
        )
    })?;
    saiife_touch::check_label(&pr.label)
        .map_err(|m| Refused::new(ErrorCode::BadRequest, "bad_request", m))?;
    let origins = crate::workspace_touch::origins(ctx);
    crate::workspace_touch::passkey_credential(
        p,
        &pr.pair_id,
        &device_pub,
        &origins,
        uid,
        &pr.label,
        &crate::ops::now_ts(),
    )
    .map_err(|m| Refused::new(ErrorCode::BadRequest, "passkey_refused", m))
}

/// `workspace.pair.finish {pair_id, device_pub, label, proof, passkey?,
/// app_key?, read_key?, hub_session?}` -> `{device_id, short_code}`. A
/// browser sends a `passkey`, the phone app an `app_key` (its touch key)
/// and a `read_key`; a request with both a passkey and an app key is
/// refused. No peer check: the offer's proof is the authority.
/// `hub_session` (set by link for a request that came over a hub pairing
/// session, never by the device) is the hub's id of that session: once the
/// owner accepts, the hub claim names it. Records `pair_request`; a refused
/// request is not recorded (it proves nothing about who sent it).
async fn pair_finish(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    if ctx.workspace.locked() {
        return locked().answer(id);
    }
    let mut args = req.args;
    let hub_session = match args.remove("hub_session") {
        None => None,
        Some(Value::String(s)) if valid_hub_session(&s) => Some(s),
        Some(_) => {
            return bad("hub_session is 1..=255 characters of [A-Za-z0-9_-]").answer(id);
        }
    };
    let pr: PairRequest = match serde_json::from_value(Value::Object(args)) {
        Ok(p) => p,
        Err(e) => {
            return bad(format!(
                "workspace.pair.finish takes {{pair_id, device_pub, label, proof, passkey?, app_key?, read_key?}}: {e}"
            ))
            .answer(id)
        }
    };
    let now = ctx.workspace.now();
    // A passkey or an app key is checked in full before anything is held
    // (the read key is checked when the offer takes the request); one that
    // fails refuses the whole request (nothing is held, the offer stays
    // open).
    let has_passkey = pr.passkey.is_some();
    let has_app_key = pr.app_key.is_some();
    if has_passkey && has_app_key {
        return bad("a pairing takes a passkey or an app key, not both").answer(id);
    }
    let mut attest_error = None;
    let passkey = match (&pr.passkey, &pr.app_key) {
        (Some(p), _) => match passkey_for(ctx, &pr, p, now).await {
            Ok(c) => Some(c),
            Err(r) => return r.answer(id),
        },
        (None, Some(k)) => match crate::workspace_app::app_key_credential(ctx, &pr, k, now).await {
            Ok((c, why)) => {
                attest_error = why;
                Some(c)
            }
            Err(r) => return r.answer(id),
        },
        (None, None) => None,
    };
    let app_attest = passkey.as_ref().and_then(|c| c.app_attest);
    let (device, short_code) =
        match ctx
            .workspace
            .finish_pair_via(&pr, passkey, hub_session.as_deref(), now)
        {
            Ok(x) => x,
            Err(e) => {
                let code = match &e {
                    WireError::Malformed(_) => ErrorCode::BadRequest,
                    WireError::PairFull => ErrorCode::Busy,
                    WireError::Store(_) => ErrorCode::Unavailable,
                    _ => ErrorCode::Forbidden,
                };
                return Refused::new(code, e.rule(), e.to_string()).answer(id);
            }
        };
    let mut rec = base_record(ctx, Some(conn), "pair_request").await;
    rec.extra.insert("device".into(), device.id.clone().into());
    rec.extra
        .insert("label".into(), device.label.clone().into());
    rec.extra.insert("pair_id".into(), pr.pair_id.into());
    if hub_session.is_some() {
        rec.extra.insert("via".into(), Via::Hub.as_str().into());
    }
    if has_passkey {
        rec.extra.insert("passkey".into(), true.into());
    }
    if has_app_key {
        rec.extra.insert("app_key".into(), true.into());
        // M3: what the machine attested about the touch key, and why not.
        if let Some(a) = app_attest {
            rec.extra
                .insert("app_key_security".into(), json!(a.security));
            rec.extra
                .insert("app_key_user_auth".into(), a.user_auth.into());
        }
        if let Some(why) = &attest_error {
            rec.extra
                .insert("app_key_attest_error".into(), why.clone().into());
        }
    }
    if let Err(e) = append(ctx, rec).await {
        return err(
            id,
            ErrorCode::Unrecorded,
            &format!("the device waits for confirmation, but its record could not be written: {e}"),
        );
    }
    let mut m = Map::new();
    m.insert("device_id".into(), device.id.into());
    m.insert("short_code".into(), short_code.into());
    ok(id, m)
}

/// The args of `workspace.frame`: `{body, sig, touch?, via, channel_device?}`.
fn frame_args(args: &Map<String, Value>) -> Result<(SignedFrame, Via, Option<String>), String> {
    const KEYS: [&str; 5] = ["body", "sig", "touch", "via", "channel_device"];
    if let Some(k) = args.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(format!("workspace.frame does not take {k:?}"));
    }
    let s = |k: &str| match args.get(k) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(format!("workspace.frame takes {k}: a string")),
    };
    let body = s("body")?;
    let sig = s("sig")?;
    let touch = match args.get("touch") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            serde_json::from_value::<TouchProof>(v.clone())
                .map_err(|e| format!("touch is not a touch proof: {e}"))?,
        ),
    };
    let via = match args.get("via").and_then(Value::as_str) {
        Some("local") => Via::Local,
        Some("hub") => Via::Hub,
        _ => return Err("workspace.frame takes via: \"local\" or \"hub\"".into()),
    };
    let channel = match args.get("channel_device") {
        None | Some(Value::Null) => None,
        Some(Value::String(c)) => Some(c.clone()),
        Some(_) => return Err("channel_device is a string".into()),
    };
    match (via, &channel) {
        (Via::Hub, None) => Err("a hub frame takes channel_device".into()),
        (Via::Local, Some(_)) => Err("a local frame takes no channel_device".into()),
        _ => Ok((SignedFrame { body, sig, touch }, via, channel)),
    }
}

/// Whether `check` refused only after the frame's signature verified.
fn after_signature(e: &WireError) -> bool {
    matches!(
        e,
        WireError::DevicePending
            | WireError::WrongMachine
            | WireError::StaleEpoch
            | WireError::Expired
            | WireError::NotYetValid
            | WireError::UnknownAction(_)
            | WireError::MachineOnly(_)
            | WireError::Replayed
            | WireError::Busy
    )
}

fn check_refusal(e: &WireError) -> Refused {
    let code = match e {
        WireError::Malformed(_) => ErrorCode::BadRequest,
        WireError::Busy => ErrorCode::Busy,
        _ => ErrorCode::Forbidden,
    };
    Refused::new(code, e.rule(), e.to_string())
}

/// `workspace.frame` -> `{result}`.
async fn frame(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let (sf, via, channel) = match frame_args(&req.args) {
        Ok(x) => x,
        Err(m) => {
            ctx.workspace.note_unsigned();
            return bad(m).answer(id);
        }
    };
    let now = ctx.workspace.now();
    let v = match ctx.workspace.check(&sf, now) {
        Ok(v) => v,
        Err(e) => {
            let r = check_refusal(&e);
            if after_signature(&e) {
                // The body parsed and its signature verified.
                if let Ok(f) = parse_body(sf.body.as_bytes()) {
                    let level = saiife_wire::level_for(&f.action);
                    let mut rec =
                        frame_record(ctx, Some(conn), &f.action, &f.device_id, via, level).await;
                    deny(&mut rec, &r);
                    let _ = append(ctx, rec).await;
                }
            } else {
                ctx.workspace.note_unsigned();
            }
            return r.answer(id);
        }
    };
    // The daemon answers a device's frames to its owner's processes only.
    // `check` has burned the nonce already: a frame refused below is spent.
    let owner_uid = uid_of(ctx, &v.owner_user).await;
    let refused = if owner_uid != Some(conn.peer.uid) {
        Some(Refused::new(
            ErrorCode::Forbidden,
            "wrong_owner",
            "this device belongs to another user than the link process",
        ))
    } else if channel.as_ref().is_some_and(|c| *c != v.device_id) {
        Some(Refused::new(
            ErrorCode::Forbidden,
            "wrong_device",
            "the frame is signed by another device than the hub session's",
        ))
    } else {
        None
    };
    if let Some(r) = refused {
        let mut rec = frame_record(
            ctx,
            Some(conn),
            &v.frame.action,
            &v.device_id,
            via,
            Some(v.level),
        )
        .await;
        deny(&mut rec, &r);
        let _ = append(ctx, rec).await;
        return r.answer(id);
    }
    match run(ctx, &v, via, Some(conn), sf.touch.as_ref()).await {
        Ok(result) => {
            let mut m = Map::new();
            m.insert("result".into(), result);
            ok(id, m)
        }
        Err(r) => r.answer(id),
    }
}

/// One verified frame -> the answer's `result`. Exposed for plan 30's
/// tests. The caller has run `Workspace::check` and checked the peer; this
/// refuses a Touch action without a verified `touch` proof (`touch_required`,
/// also `box.spawn` with a template that reaches secrets or the network) and
/// every name in [`LATER`], and records as the module says. Records written
/// through `execute` carry no peer (no `uid`, `user` or `peer` field): it
/// has no connection; `workspace.frame` on `link.sock` records its peer.
pub async fn execute(
    ctx: &Arc<Ctx>,
    v: &Verified,
    via: Via,
    touch: Option<&TouchProof>,
) -> Result<Value, Refused> {
    run(ctx, v, via, None, touch).await
}

/// Why an action failed: a refusal by the daemon (always recorded), or the
/// box source's error (recorded for a change only).
pub(crate) enum Fail {
    Policy(Refused),
    Source(Refused),
}

async fn run(
    ctx: &Arc<Ctx>,
    v: &Verified,
    via: Via,
    conn: Option<&Conn>,
    touch: Option<&TouchProof>,
) -> Result<Value, Refused> {
    let action = v.frame.action.as_str();
    let mut level = v.level;
    // The evidence of a touch that verified, kept for the record even when
    // the action then fails.
    let mut evidence: Option<Value> = None;
    // Whether a steer window (not a touch) covered the frame.
    let mut window = false;
    let mut out = act(ctx, v, &mut level, touch, &mut evidence, &mut window).await;
    // The begin's audit detail is not part of its answer.
    let begun = match (&mut out, action) {
        (Ok(Value::Object(m)), a::WORKSPACE_TOUCH_BEGIN) => m.remove("touch_begin"),
        _ => None,
    };
    // Nor is a revise's note (a held prompt sent ahead of it): it is the
    // record's reason.
    let noted = match (&mut out, action) {
        (Ok(Value::Object(m)), a::BOX_REVISE) => m.remove(REVISE_NOTE),
        _ => None,
    };
    let changing = CHANGES.contains(&action);
    let (record, refused) = match &out {
        Ok(_) => (changing, None),
        Err(Fail::Policy(r)) => (true, Some(r)),
        Err(Fail::Source(r)) => (changing, Some(r)),
    };
    if record {
        let mut rec = frame_record(ctx, conn, action, &v.device_id, via, Some(level)).await;
        if let Some(b) = v.frame.args.get("id").and_then(Value::as_str) {
            if BoxId::parse(b).is_ok() {
                rec.extra.insert("box".into(), b.into());
            }
        }
        if let Some(tb) = begun {
            rec.extra.insert("touch_begin".into(), tb);
        }
        if let Some(Value::String(n)) = noted {
            rec.reason = Some(n);
        }
        if let Some(ev) = evidence {
            rec.extra.insert("touch".into(), ev);
        }
        if window {
            rec.extra.insert("window".into(), true.into());
        }
        if let Some(r) = refused {
            deny(&mut rec, r);
        }
        if let Err(e) = append(ctx, rec).await {
            if refused.is_none() {
                return Err(Refused::new(
                    ErrorCode::Unrecorded,
                    "unrecorded",
                    format!("{action} was done, but its record could not be written: {e}"),
                ));
            }
        }
    }
    out.map_err(|f| match f {
        Fail::Policy(r) | Fail::Source(r) => r,
    })
}

/// Why there is no template `name` to spawn from: its file was refused, or
/// there is none.
pub(crate) fn no_template(ctx: &Ctx, name: &str) -> String {
    saiife_boxes::template::refusal(&ctx.box_template_warnings, name)
        .unwrap_or_else(|| format!("no template {name:?}"))
}

pub(crate) fn invalid(message: impl Into<String>) -> Fail {
    Fail::Policy(Refused::new(ErrorCode::BadRequest, "invalid", message))
}

fn internal(e: impl std::fmt::Display) -> Fail {
    Fail::Source(Refused::new(ErrorCode::Internal, "internal", e.to_string()))
}

fn source_error(e: &BoxError) -> Fail {
    let code = match e {
        BoxError::Busy => ErrorCode::Busy,
        BoxError::Unavailable(_) => ErrorCode::Unavailable,
        BoxError::NotFound | BoxError::WrongState { .. } | BoxError::Invalid(_) => {
            ErrorCode::BadRequest
        }
    };
    Fail::Source(Refused::new(code, e.rule(), e.to_string()))
}

fn touch_required(action: &str) -> Fail {
    Fail::Policy(Refused::new(
        ErrorCode::Forbidden,
        "touch_required",
        format!("{action} needs a touch: confirm it with your passkey"),
    ))
}

/// FU1: the box's guard signal on a diff answer (unix: boxes exist there).
#[cfg(unix)]
fn add_guard(ctx: &Ctx, id: &BoxId, d: &mut Value) {
    if let (Some(o), Some(rec)) = (
        d.as_object_mut(),
        ctx.box_manager.as_ref().and_then(|m| m.get(id).ok()),
    ) {
        o.insert("guard".into(), crate::box_land::guard_json(&rec));
    }
}

#[cfg(not(unix))]
fn add_guard(_ctx: &Ctx, _id: &BoxId, _d: &mut Value) {}

/// The frame's args take only `keys`.
pub(crate) fn only(args: &Map<String, Value>, keys: &[&str]) -> Result<(), Fail> {
    match args.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(invalid(format!("unexpected argument {k:?}"))),
        None => Ok(()),
    }
}

pub(crate) fn str_arg<'a>(args: &'a Map<String, Value>, k: &str) -> Result<&'a str, Fail> {
    args.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("{k} is a string")))
}

pub(crate) fn id_arg(args: &Map<String, Value>) -> Result<BoxId, Fail> {
    BoxId::parse(str_arg(args, "id")?).map_err(|e| invalid(e.to_string()))
}

pub(crate) fn text_arg<'a>(
    args: &'a Map<String, Value>,
    k: &str,
    max: usize,
) -> Result<&'a str, Fail> {
    let s = str_arg(args, k)?;
    check_text(s, max).map_err(|e| invalid(format!("{k}: {e}")))?;
    Ok(s)
}

fn to_value<T: serde::Serialize>(t: &T) -> Result<Value, Fail> {
    serde_json::to_value(t).map_err(internal)
}

/// A box source call, off the runtime thread.
pub(crate) async fn blocking<T: Send + 'static>(
    boxes: &Arc<dyn BoxSource>,
    f: impl FnOnce(&dyn BoxSource) -> Result<T, BoxError> + Send + 'static,
) -> Result<T, Fail> {
    let boxes = Arc::clone(boxes);
    match tokio::task::spawn_blocking(move || f(boxes.as_ref())).await {
        Ok(Ok(t)) => Ok(t),
        Ok(Err(e)) => Err(source_error(&e)),
        Err(e) => Err(internal(e)),
    }
}

/// The box source a frame's action runs on, built from the verified device
/// owner (never the shared `ctx.boxes`, when there is a manager): the owner
/// sees and changes their own boxes, another user's box is `not_found`. An
/// admin or root owner also SEES every box (reads only); changing another
/// user's box is `forbidden` (plan 34 R18). `args` are the action's own
/// args (the frame's, or a begin frame's inner ones): the boxes they name
/// are checked. Audited by `run` like any refusal.
pub(crate) async fn source_for(
    ctx: &Arc<Ctx>,
    v: &Verified,
    action: &str,
    args: &Map<String, Value>,
) -> Result<Arc<dyn BoxSource>, Fail> {
    let Some(m) = ctx.box_manager.clone().filter(|_| !ctx.workspace_demo) else {
        return Ok(Arc::clone(&ctx.boxes));
    };
    if !action.starts_with("box.") {
        return Ok(Arc::clone(&ctx.boxes));
    }
    let Some(owner) = uid_of(ctx, &v.owner_user).await else {
        return Err(Fail::Policy(Refused::new(
            ErrorCode::Forbidden,
            "unknown_owner",
            "the device owner is not a user of this machine",
        )));
    };
    let admin = owner == 0 || ctx.is_admin(owner).await;
    let reads = [
        a::BOX_OVERVIEW,
        a::BOX_LIST,
        a::BOX_TEMPLATES,
        a::BOX_DIFF,
        a::BOX_TERM_READ,
        a::BOX_INBOX,
    ];
    if admin && !reads.contains(&action) {
        // An admin changes only their own boxes: every box the frame names
        // (`id`, or reorder's `ids`).
        let named = args
            .get("id")
            .into_iter()
            .chain(
                args.get("ids")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten(),
            )
            .filter_map(Value::as_str)
            .filter_map(|s| BoxId::parse(s).ok());
        for id in named {
            if m.get(&id).is_ok_and(|r| r.owner_uid != owner) {
                return Err(Fail::Policy(Refused::new(
                    ErrorCode::Forbidden,
                    "not_owner",
                    "that box belongs to another user",
                )));
            }
        }
    }
    let scope = (!(admin && reads.contains(&action))).then_some(owner);
    match crate::box_ops::workspace_source(ctx, scope) {
        Some(src) => Ok(Arc::new(src)),
        None => Ok(Arc::clone(&ctx.boxes)),
    }
}

/// A Touch action: without a proof `touch_required`; with one, the proof
/// is verified (`workspace_touch::verify_frame`) and only then is anything
/// done. `box.land` completes its pending action with the evidence,
/// `box.spawn` spawns the box the touch bound and `approval.approve`
/// decides the request (`approval_ops::decide_remote`); any other action
/// is `unavailable`. The steer actions go through [`steer`].
async fn touched(
    ctx: &Arc<Ctx>,
    v: &Verified,
    proof: Option<&TouchProof>,
    evidence: &mut Option<Value>,
) -> Result<Value, Fail> {
    use crate::workspace_touch::Proven;
    let action = v.frame.action.as_str();
    let Some(proof) = proof else {
        return Err(touch_required(action));
    };
    let owner_uid = owner_uid_of(ctx, v).await?;
    // An approval's note is checked before its touch is verified (spent).
    let note = match (action, v.frame.args.get("note")) {
        (a::APPROVAL_APPROVE, Some(Value::String(n))) => {
            crate::approvals::check_note(n).map_err(|e| invalid(e.to_string()))?;
            Some(n.clone())
        }
        (a::APPROVAL_APPROVE, Some(Value::Null) | None) => None,
        (a::APPROVAL_APPROVE, Some(_)) => return Err(invalid("note is a string")),
        _ => None,
    };
    let src = source_for(ctx, v, action, &v.frame.args).await?;
    let proven = crate::workspace_touch::verify_frame(ctx, v, owner_uid, &src, proof)
        .await
        .map_err(Fail::Policy)?;
    *evidence = Some(proven.evidence().to_audit());
    match proven {
        Proven::Pending(ev, pa) if action == a::BOX_LAND => {
            let rid = pa.request_id;
            blocking(&src, move |b| b.complete(rid, Decision::Approve, Some(ev))).await?;
            Ok(json!({}))
        }
        Proven::Web(..) if action == a::BOX_SPAWN => {
            let req = spawn_req(&v.frame.args)?;
            let id = blocking(&src, move |b| b.spawn(&req)).await?;
            Ok(json!({ "id": id }))
        }
        Proven::Approval(ev, rid) if action == a::APPROVAL_APPROVE => {
            let device = device_of(ctx, v)?;
            crate::approval_ops::decide_remote(
                ctx,
                owner_uid,
                &v.owner_user,
                rid,
                true,
                note,
                Some(ev),
                &device,
            )
            .await
            .map_err(Fail::Policy)
        }
        _ => Err(Fail::Policy(Refused::new(
            ErrorCode::Unavailable,
            "unavailable",
            format!("{action} is not available in this version"),
        ))),
    }
}

/// The frame's device, still paired.
fn device_of(ctx: &Arc<Ctx>, v: &Verified) -> Result<saiife_wire::device::Device, Fail> {
    ctx.workspace.device(&v.device_id).ok_or_else(|| {
        Fail::Policy(Refused::new(
            ErrorCode::Forbidden,
            "unknown_device",
            "this device is no longer paired",
        ))
    })
}

/// `box.steer {id, msg}`, `box.revise {id, comment}`, `box.resume {id}`.
/// A verified touch for the box opens the device's window on it
/// ([`WebTouches::open_window`](crate::workspace_touch::WebTouches)) and the
/// action runs; without a proof, an open window on exactly this box lets it
/// run (recorded `window: true`); else `touch_required`. The text is checked
/// before a proof is verified, so a bad text does not spend the touch. The
/// window opens on the verified touch, before the action runs: it stays
/// open even when the action then fails (a `WrongState`, say), since the
/// touch proved presence for that box all the same.
async fn steer(
    ctx: &Arc<Ctx>,
    v: &Verified,
    proof: Option<&TouchProof>,
    evidence: &mut Option<Value>,
    window: &mut bool,
) -> Result<Value, Fail> {
    use crate::workspace_touch::Proven;
    let action = v.frame.action.as_str();
    let args = &v.frame.args;
    let now = ctx.workspace.now();
    if proof.is_none() {
        let covered =
            id_arg(args).is_ok_and(|id| ctx.web_touch.window_open(&v.device_id, &id, now));
        if !covered {
            return Err(touch_required(action));
        }
    }
    let text_key = match action {
        a::BOX_STEER => Some("msg"),
        a::BOX_REVISE => Some("comment"),
        _ => None,
    };
    match text_key {
        Some(k) => only(args, &["id", k])?,
        None => only(args, &["id"])?,
    }
    let id = id_arg(args)?;
    let text = match text_key {
        Some(k) => Some(text_arg(args, k, MAX_STEER_BYTES)?.to_string()),
        None => None,
    };
    let owner_uid = owner_uid_of(ctx, v).await?;
    let src = source_for(ctx, v, action, args).await?;
    match proof {
        Some(p) => {
            let proven = crate::workspace_touch::verify_frame(ctx, v, owner_uid, &src, p)
                .await
                .map_err(Fail::Policy)?;
            *evidence = Some(proven.evidence().to_audit());
            if !matches!(proven, Proven::Web(..)) {
                return Err(Fail::Policy(Refused::new(
                    ErrorCode::Internal,
                    "internal",
                    "a steer touch did not verify as one",
                )));
            }
            ctx.web_touch.open_window(&v.device_id, &id, now);
        }
        None => *window = true,
    }
    let name = action.to_string();
    let note = blocking(&src, move |b| match (name.as_str(), text) {
        (a::BOX_STEER, Some(t)) => b.steer(&id, &t).map(|()| None),
        (a::BOX_REVISE, Some(t)) => b.revise_noted(&id, &t),
        _ => b.resume(&id).map(|()| None),
    })
    .await?;
    // The frame takes the note into its record, not its answer.
    Ok(match note {
        Some(n) => json!({ REVISE_NOTE: n }),
        None => json!({}),
    })
}

/// The answer key `steer` passes a revise's note to `frame` in (R25/N1).
const REVISE_NOTE: &str = "revise_note";

/// The device owner's uid.
async fn owner_uid_of(ctx: &Arc<Ctx>, v: &Verified) -> Result<u32, Fail> {
    uid_of(ctx, &v.owner_user).await.ok_or_else(|| {
        Fail::Policy(Refused::new(
            ErrorCode::Forbidden,
            "unknown_owner",
            "the device owner is not a user of this machine",
        ))
    })
}

/// The `box.spawn` args as a request (the caller has checked the template).
fn spawn_req(args: &Map<String, Value>) -> Result<SpawnReq, Fail> {
    only(args, &["template", "repo", "task", "start"])?;
    let template = text_arg(args, "template", MAX_NAME_BYTES)?.to_string();
    let repo = text_arg(args, "repo", MAX_NAME_BYTES)?.to_string();
    let task = text_arg(args, "task", MAX_TASK_BYTES)?.to_string();
    let start = match args.get("start").and_then(Value::as_str) {
        Some("now") => Start::Now,
        Some("queue") => Start::Queue,
        _ => return Err(invalid("start is \"now\" or \"queue\"")),
    };
    Ok(SpawnReq {
        template,
        repo,
        task,
        start,
    })
}

async fn act(
    ctx: &Arc<Ctx>,
    v: &Verified,
    level: &mut Level,
    touch: Option<&TouchProof>,
    evidence: &mut Option<Value>,
    window: &mut bool,
) -> Result<Value, Fail> {
    let action = v.frame.action.as_str();
    let args = &v.frame.args;
    // One lockdown gate for box power, shared with the control socket.
    if let Some(why) = crate::box_ops::power_refusal(ctx, action) {
        return Err(Fail::Policy(Refused::new(
            ErrorCode::Lockdown,
            "lockdown",
            why,
        )));
    }
    match v.level {
        // box.push and box.pr stay unavailable (the LATER check below).
        Level::Touch if matches!(action, a::BOX_PUSH | a::BOX_PR) => {}
        Level::Touch if matches!(action, a::BOX_STEER | a::BOX_REVISE | a::BOX_RESUME) => {
            return steer(ctx, v, touch, evidence, window).await
        }
        Level::Touch => return touched(ctx, v, touch, evidence).await,
        Level::MachineOnly => {
            return Err(Fail::Policy(Refused::new(
                ErrorCode::Forbidden,
                "machine_only",
                format!("{action} can only be done on the machine"),
            )))
        }
        Level::Signed => {}
    }
    if LATER.contains(&action) {
        return Err(Fail::Policy(Refused::new(
            ErrorCode::Unavailable,
            "unavailable",
            format!("{action} is not available in this version"),
        )));
    }
    let src = source_for(ctx, v, action, args).await?;
    match action {
        a::WORKSPACE_WHOAMI => {
            only(args, &[])?;
            let device = ctx.workspace.device(&v.device_id);
            let label = device.as_ref().map(|d| d.label.clone());
            // M3: the machine's verdict on this phone's app touch key
            // (`hardware_uv`, `hardware_no_uv`, `not_hardware`), so the app
            // says what the machine decided, not what its keystore claims.
            let touch_key = device.as_ref().and_then(|d| d.touch_key.clone());
            // The passkeys a touch from this browser may use, as the daemon
            // holds them (none when the owner is unknown: fail closed).
            let passkeys: Vec<String> = match (device, uid_of(ctx, &v.owner_user).await) {
                (Some(d), Some(uid)) => {
                    crate::workspace_touch::device_passkeys(ctx, uid, d.touch_credentials)
                        .await
                        .map_err(Fail::Policy)?
                        .iter()
                        .map(|c| saiife_wire::b64::enc(&c.id))
                        .collect()
                }
                _ => Vec::new(),
            };
            let mut who = json!({
                "device_id": v.device_id,
                "label": label,
                "owner_user": v.owner_user,
                "passkeys": passkeys,
                "touch_key": touch_key,
            });
            // The touch instance the phone binds a signed action to. An
            // unreadable touch store has only a random one: not named.
            if !ctx.touch.is_unreadable() {
                let id: String = ctx
                    .touch
                    .instance_id()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                who["touch_instance"] = json!(id);
            }
            Ok(who)
        }
        a::BOX_OVERVIEW => {
            only(args, &[])?;
            to_value(&blocking(&src, |b| Ok(b.overview())).await?)
        }
        a::BOX_LIST => {
            only(args, &[])?;
            to_value(&blocking(&src, |b| Ok(b.list())).await?)
        }
        a::BOX_TEMPLATES => {
            only(args, &[])?;
            to_value(&blocking(&src, |b| Ok(b.templates())).await?)
        }
        a::BOX_DIFF => {
            only(args, &["id", "max_bytes"])?;
            let id = id_arg(args)?;
            // CLI-H4: the app asks for a smaller `unified` (1..=MAX_DIFF_BYTES).
            let max = match args.get("max_bytes") {
                None => None,
                Some(x) => Some(
                    x.as_u64()
                        .filter(|n| (1..=saiife_wire::source::MAX_DIFF_BYTES as u64).contains(n))
                        .ok_or_else(|| invalid("max_bytes is an integer from 1 to 2097152"))?
                        as usize,
                ),
            };
            let gid = id.clone();
            let mut diff = blocking(&src, move |b| b.diff(&id)).await?;
            if let Some(max) = max.filter(|m| diff.unified.len() > *m) {
                // Cut at the last line end (kept) that fits; none fits: empty.
                // '\n' is ASCII, so the cut is a char boundary.
                let cut = diff.unified.as_bytes()[..max]
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map_or(0, |i| i + 1);
                diff.unified.truncate(cut);
                diff.truncated = true;
            }
            let mut d = to_value(&diff)?;
            // FU1: the box's guard signal; the source answered, so the
            // frame's owner may see this box.
            add_guard(ctx, &gid, &mut d);
            Ok(d)
        }
        a::BOX_TERM_READ => {
            only(args, &["id", "after"])?;
            let id = id_arg(args)?;
            let after = match args.get("after") {
                None | Some(Value::Null) => None,
                Some(x) => Some(x.as_u64().ok_or_else(|| invalid("after is a u64"))?),
            };
            to_value(&blocking(&src, move |b| b.terminal(&id, after)).await?)
        }
        a::BOX_INBOX => {
            only(args, &[])?;
            let items: Vec<_> = blocking(&src, |b| Ok(b.pending_actions()))
                .await?
                .iter()
                .map(|p| p.view())
                .collect();
            Ok(json!({ "items": to_value(&items)? }))
        }
        a::BOX_STOP | a::BOX_PAUSE | a::BOX_DISCARD => {
            only(args, &["id"])?;
            let id = id_arg(args)?;
            let name = action.to_string();
            blocking(&src, move |b| match name.as_str() {
                a::BOX_STOP => b.stop(&id),
                a::BOX_PAUSE => b.pause(&id),
                _ => b.discard(&id),
            })
            .await?;
            Ok(json!({}))
        }
        a::BOX_REORDER => {
            only(args, &["ids"])?;
            let list = args
                .get("ids")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid("ids is a list of box ids"))?;
            if list.len() > MAX_REORDER {
                return Err(invalid(format!("at most {MAX_REORDER} ids")));
            }
            let ids = list
                .iter()
                .map(|x| {
                    x.as_str()
                        .and_then(|s| BoxId::parse(s).ok())
                        .ok_or_else(|| invalid("ids is a list of box ids"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            blocking(&src, move |b| b.reorder(&ids)).await?;
            Ok(json!({}))
        }
        a::BOX_SPAWN => {
            let req = spawn_req(args)?;
            let templates = blocking(&src, |b| Ok(b.templates())).await?;
            let Some(t) = templates.iter().find(|t| t.name == req.template) else {
                return Err(invalid(no_template(ctx, &req.template)));
            };
            *level = spawn_level(t);
            if *level != Level::Signed {
                return touched(ctx, v, touch, evidence).await;
            }
            let id = blocking(&src, move |b| b.spawn(&req)).await?;
            Ok(json!({ "id": id }))
        }
        a::APPROVAL_LIST => {
            only(args, &[])?;
            let owner_uid = owner_uid_of(ctx, v).await?;
            let items = crate::approval_ops::list_remote(ctx, owner_uid, &v.owner_user)
                .await
                .map_err(Fail::Policy)?;
            Ok(json!({ "items": items }))
        }
        a::APPROVAL_REJECT => {
            only(args, &["id", "note"])?;
            let rid = args
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("id is a request number"))?;
            let note = match args.get("note") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    crate::approvals::check_note(s).map_err(|e| invalid(e.to_string()))?;
                    Some(s.clone())
                }
                Some(_) => return Err(invalid("note is a string")),
            };
            let owner_uid = owner_uid_of(ctx, v).await?;
            let device = device_of(ctx, v)?;
            crate::approval_ops::decide_remote(
                ctx,
                owner_uid,
                &v.owner_user,
                rid,
                false,
                note,
                None,
                &device,
            )
            .await
            .map_err(Fail::Policy)
        }
        a::WORKSPACE_TOUCH_BEGIN => crate::workspace_touch::begin(ctx, v)
            .await
            .map_err(Fail::Policy),
        a::LOCKDOWN_ON => {
            only(args, &["reason"])?;
            let reason = match args.get("reason") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err(invalid("reason is a string")),
            };
            let Some(device) = ctx.workspace.device(&v.device_id) else {
                return Err(Fail::Policy(Refused::new(
                    ErrorCode::Forbidden,
                    "unknown_device",
                    "this device is no longer paired",
                )));
            };
            if let Err(e) = crate::lockdown::set_remote_on(ctx, &device, reason).await {
                return Err(Fail::Source(Refused::new(
                    ErrorCode::Internal,
                    e.rule(),
                    e.to_string(),
                )));
            }
            Ok(json!({
                "lockdown": crate::lockdown::status_json(ctx.lockdown.get().as_ref()),
            }))
        }
        other => Err(Fail::Policy(Refused::new(
            ErrorCode::Internal,
            "unhandled",
            format!("{other} has no handler"),
        ))),
    }
}

/// `workspace.sign` -> `{sig, device_pub?}`, for the two things link needs
/// and nothing else:
/// - `{purpose: "seal", data, device_id | pair_id}`: `data` is session_id ‖
///   machine_eph (81 bytes, a real P-256 point). Exactly one binding: a
///   `device_id` must be an Active device of the peer's uid (its key comes
///   back as `device_pub`); a `pair_id` an open offer begun by the peer's
///   user. The machine key signs `seal::machine_hello_msg(session_id,
///   machine_eph, binding)` (domain `MACHINE_HELLO_DOMAIN`), so the
///   signature opens a session for that device or offer only.
/// - `{purpose: "hub_hello", data}`: a 16..=64 byte nonce ‖ this machine's
///   id, for a peer that owns an Active device or may pair on this machine
///   (root, `[admin] groups`, an `[approval] approvers` member: the people
///   `workspace.pair.begin` serves, without re-authentication; the hub
///   hello grants nothing, and the first phone pairs over the hub). Anyone
///   else: `forbidden`, rule `no_active_device`.
async fn sign(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    match sign_inner(ctx, conn, &req.args).await {
        Ok(m) => ok(id, m),
        Err(r) => r.answer(id),
    }
}

fn forbidden(rule: &'static str, message: &str) -> Refused {
    Refused::new(ErrorCode::Forbidden, rule, message)
}

/// Whether the peer's uid owns an Active device.
async fn owns_active_device(ctx: &Arc<Ctx>, peer_uid: u32) -> bool {
    let mut uids: HashMap<String, Option<u32>> = HashMap::new();
    for d in ctx.workspace.devices() {
        if d.state != DeviceState::Active {
            continue;
        }
        if !uids.contains_key(&d.owner_user) {
            let u = uid_of(ctx, &d.owner_user).await;
            uids.insert(d.owner_user.clone(), u);
        }
        if uids[&d.owner_user] == Some(peer_uid) {
            return true;
        }
    }
    false
}

/// Whether the peer may pair devices on this machine (an admin or an
/// approver, as `workspace_ops` decides for `workspace.pair.begin`).
async fn may_pair(ctx: &Arc<Ctx>, peer: &saiife_ipc::peer::PeerCred) -> bool {
    ctx.peer_is_admin(peer).await || crate::approval_ops::is_approver(ctx, peer).await
}

/// `workspace.wake`: `{}` -> `{push, seq}` for the hub link's content-free
/// wake-ups. Only a peer who may hold the hub link (as for a `hub_hello`
/// sign) learns the count. Never recorded.
async fn wake(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    if ctx.workspace.locked() {
        return locked().answer(req.id);
    }
    if let Some(k) = req.args.keys().next() {
        return bad(format!("workspace.wake does not take {k:?}")).answer(req.id);
    }
    if !owns_active_device(ctx, conn.peer.uid).await && !may_pair(ctx, &conn.peer).await {
        return forbidden(
            "no_active_device",
            "hub wake-ups are only for a user with a paired device or one who may pair",
        )
        .answer(req.id);
    }
    let push = ctx.policy().system.is_some_and(|s| s.workspace.push);
    let mut m = Map::new();
    m.insert("push".into(), push.into());
    m.insert("seq".into(), ctx.workspace.wakes().into());
    ok(req.id, m)
}

/// A hub session id as the hub makes them (b64u), at most 255 bytes (the
/// claim statement's one-byte length).
fn valid_hub_session(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether the peer may hold the hub link (as for a `hub_hello` sign).
async fn may_hold_hub_link(ctx: &Arc<Ctx>, conn: &Conn) -> bool {
    owns_active_device(ctx, conn.peer.uid).await || may_pair(ctx, &conn.peer).await
}

/// Whether the peer's link gets and answers the machine's activity batches
/// (`events` in the outbox, `workspace.hub.events`): only the activity
/// owner ([`crate::workspace::ActivityOwner`]), the uid (and, on Windows,
/// the SID) that accepted the hub pairing it began, recorded when the hub
/// confirmed its claim and kept until a confirmed hub release. The peer
/// must be that user ([`is_activity_owner`]), who must still own an active
/// device.
/// No marker, no activity (fail closed). Being allowed to pair, or owning
/// a device paired on the machine, is not enough: another local admin or
/// approver can neither read a batch nor ack it away (security review of
/// 92841e79), not even after pairing a device of their own. Returns the
/// owner it checked, so the batch is matched against that very owner.
async fn may_send_activity(ctx: &Arc<Ctx>, conn: &Conn) -> Option<ActivityOwner> {
    let o = ctx.workspace.activity_owner()?;
    (is_activity_owner(ctx, &conn.peer, &o).await && owns_active_device(ctx, conn.peer.uid).await)
        .then_some(o)
}

/// Whether `peer` is the activity owner `o`. The peer is matched as
/// [`crate::ops::same_principal`] (by SID on Windows). The marker's user
/// must still be its principal's name: on Windows its SID must resolve to
/// that name, elsewhere the name must resolve to its uid (a reused uid or
/// SID under another name inherits nothing).
pub(crate) async fn is_activity_owner(
    ctx: &Arc<Ctx>,
    peer: &saiife_ipc::peer::PeerCred,
    o: &ActivityOwner,
) -> bool {
    if !o.is(peer.uid, peer.sid.as_deref()) {
        return false;
    }
    match o.sid.as_deref() {
        // The uid is only a label there: the name comes from the SID.
        Some(sid) => ctx.principal_name(o.uid, Some(sid)).await.as_deref() == Some(&o.user),
        None => uid_of(ctx, &o.user).await == Some(o.uid),
    }
}

/// Whether the peer's link passes the account rules (the outbox's `rules`,
/// `workspace.hub.rules`): only a user who owns an active paired device.
/// Being allowed to pair is not enough, so another local admin or approver
/// can neither clear the ack nor answer the CLI's requests. This is the
/// gate the account rules shipped with; it is not the activity owner's
/// ([`may_send_activity`]).
async fn may_pass_rules(ctx: &Arc<Ctx>, conn: &Conn) -> bool {
    owns_active_device(ctx, conn.peer.uid).await
}

/// `workspace.hub.outbox {nonce}` -> `{claims, release, release_id,
/// events}`: what the hub link sends on its current connection (whose
/// challenge was `nonce`). A claim exists only for a hub pairing whose
/// device proved the offer's secret and that the owner then accepted; the
/// peer gets the claims of offers its own user began, and only its report of
/// the hub's answer to them counts
/// ([`crate::workspace::Workspace::hand_out_claim`]). `events` is the
/// pending activity batch (`{id, msg}`, `msg` the whole signed `events`
/// text), only for a peer that [`may_send_activity`] and only when the
/// batch was built for the current owner and claim (any other is never
/// served); null otherwise or with no batch. `rules` is the account
/// rules' `[{id, msg}]`, for a peer that [`may_pass_rules`] only, empty
/// otherwise (a `rules_want`, a `rules_ack` signed under `RULES_ACK_DOMAIN`
/// over `nonce`, and the CLI's requests only for an admin's link). Never
/// recorded (the accept and the release request are).
async fn hub_outbox(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    if ctx.workspace.locked() {
        return locked().answer(id);
    }
    if let Some(k) = req.args.keys().find(|k| k.as_str() != "nonce") {
        return bad(format!("workspace.hub.outbox does not take {k:?}")).answer(id);
    }
    let nonce = match req
        .args
        .get("nonce")
        .and_then(Value::as_str)
        .and_then(|s| b64::dec(s).ok())
    {
        Some(n) if HUB_NONCE.contains(&n.len()) => n,
        _ => return bad("nonce is 16..=64 bytes, b64u").answer(id),
    };
    if !may_hold_hub_link(ctx, conn).await {
        return forbidden(
            "no_active_device",
            "the hub outbox is only for a user with a paired device or one who may pair",
        )
        .answer(id);
    }
    let now = ctx.workspace.now();
    let mid = ctx.workspace.machine_id();
    let mut signed = Vec::new();
    for c in ctx.workspace.hub_claims(now) {
        if uid_of(ctx, &c.owner_user).await != Some(conn.peer.uid) {
            continue;
        }
        let Ok(msg) = hub_claim_msg(&nonce, &mid, &c.pair_session, &c.pair_id, &c.device_id) else {
            continue;
        };
        let Ok(sig) = ctx.workspace.sign(SignPurpose::HubClaim, &msg) else {
            return locked().answer(id);
        };
        signed.push((c, b64::enc(&sig)));
    }
    // Only the link of the admin who asked for the release gets it.
    let (release, release_id) = match ctx.workspace.hub_release_for(conn.peer.uid, now) {
        Some(rid) => match ctx
            .workspace
            .sign(SignPurpose::HubRelease, &hub_release_msg(&nonce, &mid))
        {
            Ok(sig) => (Value::String(b64::enc(&sig)), Value::String(rid)),
            Err(_) => return locked().answer(id),
        },
        None => (Value::Null, Value::Null),
    };
    // Only a batch built for the current owner and claim.
    let pending = match may_send_activity(ctx, conn).await {
        Some(o) => ctx.activity.pending_for(&o),
        None => None,
    };
    let events = match pending {
        Some(p) => match hub_events_msg(ctx, &nonce, &mid, &p) {
            Ok(v) => v,
            Err(()) => return locked().answer(id),
        },
        None => Value::Null,
    };
    // Account rules: the want, the ack signed over this nonce, the
    // CLI's requests.
    let sign = |msg: &[u8]| ctx.workspace.sign(SignPurpose::RulesAck, msg).ok();
    // Only the link of a paired device's owner ([`may_pass_rules`]): an
    // approver or another admin can neither read the CLI's requests nor
    // see (and so answer away) the ack.
    // The CLI's requests (and so their answers) only over an admin's link:
    // a non-admin device owner could otherwise forge the drafts, the
    // submit result or the probe the admin is shown.
    let rules = if may_pass_rules(ctx, conn).await {
        let requests = ctx.peer_is_admin(&conn.peer).await;
        let Some(rules) = ctx.account_rules.outbox(&nonce, &mid, &sign, requests) else {
            return locked().answer(id);
        };
        rules
    } else {
        Vec::new()
    };
    // Last: nothing below fails, so what is marked as handed out is sent. A
    // claim that ended meanwhile (a release request) is left out.
    let now = ctx.workspace.now();
    let (uid, sid) = (conn.peer.uid, conn.peer.sid.as_deref());
    let claims = signed
        .into_iter()
        .filter(|(c, _)| ctx.workspace.hand_out_claim(c, uid, sid, now))
        .map(|(c, sig)| {
            json!({
                "pair_session": c.pair_session,
                "pair_id": c.pair_id,
                "device_id": c.device_id,
                "sig": sig,
            })
        })
        .collect();
    let mut m = Map::new();
    m.insert("claims".into(), Value::Array(claims));
    m.insert("release".into(), release);
    m.insert("release_id".into(), release_id);
    m.insert("events".into(), events);
    m.insert("rules".into(), Value::Array(rules));
    ok(id, m)
}

/// The outbox's `events`: `{id, msg}` with `msg` the signed `events` text
/// of the pending batch `p` on the connection of `nonce`; null (with a
/// warning) for a batch that cannot be sent. `Err` when the key cannot sign.
fn hub_events_msg(
    ctx: &Arc<Ctx>,
    nonce: &[u8],
    mid: &str,
    p: &crate::activity::Pending,
) -> Result<Value, ()> {
    let msg =
        match saiife_wire::events::events_msg_v2(nonce, mid, &p.canonical, &p.epoch, p.n, &p.claim)
        {
            Ok(m) => m,
            Err(e) => {
                eprintln!("saiifed: warning: activity batch {} not sent: {e}", p.id);
                return Ok(Value::Null);
            }
        };
    let sig = ctx
        .workspace
        .sign(SignPurpose::HubEvents, &msg)
        .map_err(|_| ())?;
    match crate::activity::events_text(&p.epoch, p.n, &p.claim, &p.canonical, &sig) {
        Some(t) if t.len() <= saiife_wire::events::MAX_MSG_BYTES => {
            Ok(json!({"id": p.id, "msg": t}))
        }
        _ => {
            eprintln!(
                "saiifed: warning: activity batch {} not sent: over {} bytes",
                p.id,
                saiife_wire::events::MAX_MSG_BYTES
            );
            Ok(Value::Null)
        }
    }
}

/// `workspace.hub.events {batch, epoch, n}` or `{batch, after}` -> `{}`:
/// the hub answered the outbox's activity batch (`batch` = the outbox's
/// `events.id`; `id` is the request's own) with `events_ok` (its `epoch`
/// and `n`) or `events_later` (`after` seconds). Exactly one of the two key
/// sets. Only a peer that [`may_send_activity`] (else `forbidden`, rule
/// `not_activity_owner`); an answer for another batch than the pending one
/// (or an `events_ok` with another `epoch` or `n`) is ignored, still `{}`,
/// and so is one for a batch built for another owner or claim (that batch
/// is dropped). Never recorded.
async fn hub_events(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    const KEYS: [&str; 4] = ["batch", "epoch", "n", "after"];
    if let Some(k) = req.args.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return bad(format!("workspace.hub.events does not take {k:?}")).answer(req.id);
    }
    let int = |k: &str| req.args.get(k).and_then(Value::as_u64);
    let Some(batch) = int("batch") else {
        return bad("batch is the id of the outbox's events").answer(req.id);
    };
    let answer = if req.args.contains_key("after") {
        match int("after") {
            Some(after) if req.args.len() == 2 => crate::activity::Answer::Later(after),
            _ => return bad("after is an integer, without epoch and n").answer(req.id),
        }
    } else {
        let epoch = req.args.get("epoch").and_then(Value::as_str);
        match (epoch, int("n")) {
            (Some(e), Some(n))
                if saiife_wire::events::is_epoch(e)
                    && (1..=crate::activity::MAX_N).contains(&n) =>
            {
                crate::activity::Answer::Ok {
                    epoch: e.to_string(),
                    n,
                }
            }
            _ => return bad("epoch and n are those of the events_ok, or after").answer(req.id),
        }
    };
    let Some(owner) = may_send_activity(ctx, conn).await else {
        return forbidden(
            "not_activity_owner",
            "only the activity owner's link can acknowledge activity",
        )
        .answer(req.id);
    };
    ctx.activity.answer(batch, answer, &owner);
    ok(req.id, Map::new())
}

/// `workspace.hub.rules {msg}` -> `{}`: a hub text of the account-rules
/// family (`saiife_wire::rules::RULES_TYPES`), as the link got it (a long
/// `rules` page in consecutive chunks). Only a peer that
/// [`may_pass_rules`] (else `forbidden`, nothing changes); a text that is
/// not exactly a contract shape is `bad_request` and nothing happens. Account rules that are off (and no
/// CLI request waiting) ignore it, still `{}`. It answers a waiting CLI
/// request only over an admin's link (the only link that got the request).
async fn hub_rules(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    if let Some(k) = req.args.keys().find(|k| k.as_str() != "msg") {
        return bad(format!("workspace.hub.rules does not take {k:?}")).answer(req.id);
    }
    let Some(text) = req.args.get("msg").and_then(Value::as_str) else {
        return bad("msg is the hub's text").answer(req.id);
    };
    // Only the owner of a paired device ([`may_pass_rules`]). An
    // approver or another admin could otherwise clear or replace the ack,
    // spend statements or answer the CLI's requests (fail closed).
    if !may_pass_rules(ctx, conn).await {
        return forbidden(
            "no_active_device",
            "only the link of a paired device's owner passes the hub's account-rules messages",
        )
        .answer(req.id);
    }
    let Some(m) = saiife_wire::rules::parse_hub_rules(text) else {
        return bad("msg is not an account-rules message of the contract").answer(req.id);
    };
    let admin = ctx.peer_is_admin(&conn.peer).await;
    ctx.account_rules.hub(ctx, m, admin).await;
    ok(req.id, Map::new())
}

/// `workspace.hub.released {release}` -> `{}`: the hub confirmed the
/// release whose `release_id` the outbox gave. Counts only from the uid of
/// the admin who asked for it and only with that release's id (else
/// ignored, still `{}`).
async fn hub_released(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    if let Some(k) = req.args.keys().find(|k| k.as_str() != "release") {
        return bad(format!("workspace.hub.released does not take {k:?}")).answer(req.id);
    }
    let Some(rid) = req
        .args
        .get("release")
        .and_then(Value::as_str)
        .filter(|s| (1..=64).contains(&s.len()))
    else {
        return bad("release is the outbox's release_id").answer(req.id);
    };
    if !may_hold_hub_link(ctx, conn).await {
        return forbidden("no_active_device", "only the hub link reports a release").answer(req.id);
    }
    ctx.workspace.note_hub_released(conn.peer.uid, rid);
    ok(req.id, Map::new())
}

/// A device id as `saiife_wire::sig::device_id_of` makes them.
fn valid_device_id(s: &str) -> bool {
    s.strip_prefix("d-")
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The claim reports of one user at once: the one under way and those that
/// wait for it. A further one is `busy`, and the link repeats it.
pub(crate) const CLAIM_REPORTS: usize = 4;

/// The turns of the claim reports, one after the other for each user in the
/// order they came. A report that the daemon is slow to finish, and its link
/// no longer waits for, can so not put an older claim in place after a newer
/// one. By user, so that nobody waits for another user's reports.
#[derive(Default)]
pub struct ClaimTurns(std::sync::Mutex<HashMap<String, std::sync::Weak<UserTurns>>>);

struct UserTurns {
    places: Arc<tokio::sync::Semaphore>,
    turn: Arc<tokio::sync::Mutex<()>>,
}

/// One report's turn, until it is dropped.
struct ClaimTurn {
    _turn: tokio::sync::OwnedMutexGuard<()>,
    _place: tokio::sync::OwnedSemaphorePermit,
    _user: Arc<UserTurns>,
}

impl ClaimTurns {
    /// How many more reports of `(uid, sid)` may come now.
    #[cfg(all(test, unix))]
    pub(crate) fn free_places(&self, uid: u32, sid: Option<&str>) -> usize {
        let who = sid.map_or_else(|| uid.to_string(), str::to_string);
        let g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let user = g.get(&who).and_then(|t| t.upgrade());
        user.map_or(CLAIM_REPORTS, |t| t.places.available_permits())
    }

    /// Waits for the turn of `(uid, sid)`'s next report. `None`: too many
    /// wait already.
    async fn take(&self, uid: u32, sid: Option<&str>) -> Option<ClaimTurn> {
        // As `same_principal`: the SID where there is one.
        let who = sid.map_or_else(|| uid.to_string(), str::to_string);
        let user = {
            let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
            g.retain(|_, t| t.strong_count() > 0);
            g.get(&who).and_then(|t| t.upgrade()).unwrap_or_else(|| {
                let t = Arc::new(UserTurns {
                    places: Arc::new(tokio::sync::Semaphore::new(CLAIM_REPORTS)),
                    turn: Arc::default(),
                });
                g.insert(who, Arc::downgrade(&t));
                t
            })
        };
        let place = Arc::clone(&user.places).try_acquire_owned().ok()?;
        let turn = Arc::clone(&user.turn).lock_owned().await;
        Some(ClaimTurn {
            _turn: turn,
            _place: place,
            _user: user,
        })
    }
}

/// `workspace.hub.claim {pair_session, pair_id, device_id, claim}` -> `{}`:
/// the hub answered a claim the outbox gave this link, with the claim id
/// (`claim_ok`) or null (`claim_refused`). Counts once and only from the
/// peer that got the claim
/// ([`crate::workspace::Workspace::note_hub_claim`]); only this makes an
/// activity owner. The answer is `{}` whatever it did, so the link learns
/// nothing. Recorded, never with the claim id: `activity_owner_confirmed`
/// (a new owner, or the owner under a new claim), `hub_claim_refused` and
/// `activity_owner_not_saved` (once for each attempt); not an answer that
/// changed no owner. One user's reports are taken one at a time in the order
/// they came ([`ClaimTurns`]); `busy` when too many wait.
async fn hub_claim(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    const KEYS: [&str; 4] = ["pair_session", "pair_id", "device_id", "claim"];
    let id = req.id;
    let args = &req.args;
    // The messages repeat nothing of the args: they may hold the claim id.
    if args.len() != KEYS.len() || KEYS.iter().any(|k| !args.contains_key(*k)) {
        return bad("workspace.hub.claim takes {pair_session, pair_id, device_id, claim}")
            .answer(id);
    }
    let text = |k: &str, valid: fn(&str) -> bool| {
        let s = args.get(k).and_then(Value::as_str).filter(|s| valid(s));
        s.map(str::to_string)
    };
    let Some(session) = text("pair_session", valid_hub_session) else {
        return bad("pair_session is the outbox's pair_session").answer(id);
    };
    let Some(pair_id) = text("pair_id", |s| b64::dec_n::<8>(s).is_ok()) else {
        return bad("pair_id is the outbox's pair_id").answer(id);
    };
    let Some(device_id) = text("device_id", valid_device_id) else {
        return bad("device_id is the outbox's device_id").answer(id);
    };
    let claim = text("claim", saiife_wire::events::is_claim_id);
    if claim.is_none() && !args["claim"].is_null() {
        return bad("claim is 32 lowercase hex or null").answer(id);
    }
    // Before the first lookup: the order is the one the reports came in.
    let (uid, sid) = (conn.peer.uid, conn.peer.sid.clone());
    let Some(turn) = ctx.claim_turns.take(uid, sid.as_deref()).await else {
        return err(
            id,
            ErrorCode::Busy,
            "too many reports of claim answers wait",
        );
    };
    if !may_hold_hub_link(ctx, conn).await {
        return forbidden(
            "no_active_device",
            "only the hub link reports the answer to a claim",
        )
        .answer(id);
    }
    // Blocking: it writes the owner's file under the workspace lock.
    let noted = {
        let (ctx, device_id) = (Arc::clone(ctx), device_id.clone());
        tokio::task::spawn_blocking(move || {
            // Until this work ended, whoever still waits for it.
            let _turn = turn;
            let answer = claim
                .as_deref()
                .map_or(ClaimAnswer::Refused, ClaimAnswer::Ok);
            let now = ctx.workspace.now();
            ctx.workspace.note_hub_claim(
                uid,
                sid.as_deref(),
                &session,
                &pair_id,
                &device_id,
                answer,
                now,
            )
        })
        .await
    };
    let (noted, warning) = noted_or_unknown(noted);
    if let Some(w) = warning {
        eprintln!("{w}");
    }
    let (action, reason) = match noted {
        ClaimNoted::Confirmed | ClaimNoted::Replaced => ("activity_owner_confirmed", None),
        ClaimNoted::Refused => ("hub_claim_refused", None),
        ClaimNoted::NotSaved => (
            "activity_owner_not_saved",
            Some(crate::workspace_ops::OWNER_NOT_SAVED),
        ),
        ClaimNoted::Unknown
        | ClaimNoted::Unchanged
        | ClaimNoted::ClaimedOnly
        | ClaimNoted::StillNotSaved => return ok(id, Map::new()),
    };
    let mut rec = base_record(ctx, Some(conn), action).await;
    let device = ctx.workspace.device(&device_id);
    rec.extra.insert("device".into(), device_id.into());
    if let Some(d) = device {
        rec.extra.insert("label".into(), d.label.into());
        rec.extra.insert("owner".into(), d.owner_user.into());
    }
    rec.reason = reason.map(str::to_string);
    // A record that cannot be written is a warning: the change stands.
    let _ = append(ctx, rec).await;
    ok(id, Map::new())
}

/// What the blocking part of [`hub_claim`] did. One that panicked counts as
/// [`ClaimNoted::Unknown`], with a warning to log: a fixed text, as the panic
/// may name the args.
fn noted_or_unknown(
    r: Result<ClaimNoted, tokio::task::JoinError>,
) -> (ClaimNoted, Option<&'static str>) {
    match r {
        Ok(n) => (n, None),
        Err(_) => (
            ClaimNoted::Unknown,
            Some(
                "saiifed: warning: the hub's answer to a claim was not taken (an internal \
                 error); the hub link sends the claim again while it waits",
            ),
        ),
    }
}

async fn sign_inner(
    ctx: &Arc<Ctx>,
    conn: &Conn,
    args: &Map<String, Value>,
) -> Result<Map<String, Value>, Refused> {
    if ctx.workspace.locked() {
        return Err(locked());
    }
    const KEYS: [&str; 4] = ["purpose", "data", "device_id", "pair_id"];
    if let Some(k) = args.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(bad(format!("workspace.sign does not take {k:?}")));
    }
    // Claims, releases, activity batches and account-rules acks are signed
    // only by `workspace.hub.outbox`.
    let purpose = match args.get("purpose").and_then(Value::as_str) {
        Some("seal") => SignPurpose::Seal,
        Some("hub_hello") => SignPurpose::HubHello,
        _ => return Err(bad("purpose is \"seal\" or \"hub_hello\"")),
    };
    let data = args
        .get("data")
        .and_then(Value::as_str)
        .and_then(|s| b64::dec(s).ok())
        .ok_or_else(|| bad("data is b64u"))?;
    let opt = |k: &str| match args.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(bad(format!("{k} is a string"))),
    };
    let (device_id, pair_id) = (opt("device_id")?, opt("pair_id")?);
    let peer_uid = conn.peer.uid;
    let no_device = || {
        forbidden(
            "no_active_device",
            "the machine key signs only for a user with a paired device",
        )
    };
    let mut m = Map::new();
    let msg = match purpose {
        SignPurpose::HubClaim
        | SignPurpose::HubRelease
        | SignPurpose::HubEvents
        | SignPurpose::RulesAck => return Err(bad("purpose is \"seal\" or \"hub_hello\"")),
        SignPurpose::HubHello => {
            if device_id.is_some() || pair_id.is_some() {
                return Err(bad("a hub hello takes no device_id or pair_id"));
            }
            let mid = ctx.workspace.machine_id();
            let shape_ok = data.len() >= mid.len()
                && HUB_NONCE.contains(&(data.len() - mid.len()))
                && data.ends_with(mid.as_bytes());
            if !shape_ok {
                return Err(bad("data is not a hub hello for this machine"));
            }
            if !owns_active_device(ctx, peer_uid).await && !may_pair(ctx, &conn.peer).await {
                return Err(forbidden(
                    "no_active_device",
                    "the machine key signs a hub hello only for a user with a paired device \
                     or one who may pair on this machine",
                ));
            }
            data
        }
        SignPurpose::Seal => {
            let Ok(raw) = <[u8; 81]>::try_from(data.as_slice()) else {
                return Err(bad("seal data is session_id (16) ‖ machine_eph (65)"));
            };
            let mut sid = [0u8; 16];
            sid.copy_from_slice(&raw[..16]);
            let mut eph = [0u8; 65];
            eph.copy_from_slice(&raw[16..]);
            if !saiife_wire::sig::is_p256_point(&eph) {
                return Err(bad("machine_eph is not a P-256 point"));
            }
            let binding = match (device_id, pair_id) {
                (Some(dev), None) => {
                    if !owns_active_device(ctx, peer_uid).await {
                        return Err(no_device());
                    }
                    let d = ctx
                        .workspace
                        .device(&dev)
                        .ok_or_else(|| forbidden("unknown_device", "no such paired device"))?;
                    match d.state {
                        DeviceState::Active => {}
                        DeviceState::Pending => {
                            return Err(forbidden(
                                "device_pending",
                                "this device waits for confirmation on the machine",
                            ))
                        }
                        DeviceState::Revoked => {
                            return Err(forbidden("unknown_device", "no such paired device"))
                        }
                    }
                    if uid_of(ctx, &d.owner_user).await != Some(peer_uid) {
                        return Err(forbidden(
                            "wrong_owner",
                            "this device belongs to another user than the link process",
                        ));
                    }
                    m.insert("device_pub".into(), d.public_key.into());
                    SealBinding::Device(dev)
                }
                (None, Some(pid)) => {
                    let now = ctx.workspace.now();
                    // An offer that was spent (confirmed or rejected) is
                    // Expired even while its owner entry lingers.
                    let status = ctx.workspace.pair_status(&pid, now);
                    if matches!(status, saiife_wire::pair::PairStatus::Requested { .. }) {
                        // A device's request holds the offer: no further
                        // pairing session, so sessions opened by someone who
                        // knows only the pair_id cannot push the real
                        // device's out of the hub's bounded list (the hub
                        // claim names that session).
                        return Err(forbidden(
                            "pair_requested",
                            "this pairing offer already holds a request",
                        ));
                    }
                    let open = !matches!(status, saiife_wire::pair::PairStatus::Expired);
                    let Some(owner) = ctx.workspace.offer_owner(&pid, now).filter(|_| open) else {
                        return Err(forbidden(
                            "pair_expired",
                            "no open pairing offer under this pair_id",
                        ));
                    };
                    if uid_of(ctx, &owner).await != Some(peer_uid) {
                        return Err(forbidden(
                            "wrong_owner",
                            "this pairing was begun by another user than the link process",
                        ));
                    }
                    SealBinding::Pair(pid)
                }
                _ => return Err(bad("a seal takes exactly one of device_id and pair_id")),
            };
            machine_hello_msg(&sid, &eph, &binding)
        }
    };
    let sig = ctx.workspace.sign(purpose, &msg).map_err(|_| locked())?;
    m.insert("sig".into(), b64::enc(&sig).into());
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A claim answer whose task panicked changed nothing that is known, and
    /// the log says so without the panic's text.
    #[tokio::test]
    async fn a_panicked_claim_report_is_unknown_with_a_fixed_warning() {
        let claim = "0123456789abcdef0123456789abcdef";
        let r = tokio::task::spawn_blocking(move || -> ClaimNoted { panic!("{claim}") }).await;
        let (noted, warning) = noted_or_unknown(r);
        assert_eq!(noted, ClaimNoted::Unknown);
        let w = warning.expect("a warning");
        assert!(
            w.starts_with("saiifed: warning: ") && !w.contains(claim),
            "{w}"
        );
        assert_eq!(
            noted_or_unknown(Ok(ClaimNoted::Confirmed)),
            (ClaimNoted::Confirmed, None)
        );
    }
}
