//! The activity timeline, machine side (plan T-R1, contract 2026-12-09
//! section 1.3): audit records mapped to content-free activity items, the
//! in-batch roll-up (TR1-2) and the privacy filter.
//!
//! Privacy is by construction: an item is built only from fixed labels
//! (string literals in this file), integers, booleans and a built-in
//! `<pack>/<rule>` whose pack is in [`BUILTIN_PACKS`] and whose rule id
//! (the record's `rule_id`, never its pattern) passes a strict check and is
//! in the compiled built-in catalogue. No record string (command, path,
//! project, user, service, dataset, column, reason, label, ...) is ever
//! copied into an item. Every item is re-validated with
//! [`saiife_wire::events::validate_item`] before it leaves (TR1-5); a
//! record of an event kind that cannot be expressed in the vocabulary is
//! dropped and counted, never approximated with free text.
//!
//! Guard denies count only for the activity owner (the local user who
//! accepted the hub pairing, [`crate::workspace::ActivityOwner`]): any
//! local user can append a guard record, so a deny is matched on the uid
//! (and Windows SID) the daemon stamped from the appending peer. Another
//! user's denies are not sent and not counted as dropped.
//!
//! The timeline is the current owner's only: with no owner no record of any
//! kind is an event, and neither is a record from before the owner accepted
//! the hub pairing (`ts` below [`ActivityOwner::since`]), so an earlier
//! owner's records never reach a later owner's hub account. A batch is
//! bound to the owner it was built for ([`Pending::owner`]): it is served
//! and acked only while that is still the owner, else built again.
//!
//! [`HubTransport`] is the `type = "hub"` forward target: it hands each
//! batch to the [`Outbox`], where the hub link fetches it (signed by the
//! machine key, `workspace.hub.outbox`) and reports the hub's answer
//! (`workspace.hub.events`).

use crate::forwarder::{Clock, Host, SendError, SendFuture, Transport};
use crate::workspace::ActivityOwner;
use bytes::Bytes;
use saiife_audit::{DecisionKind, Record};
use saiife_wire::events::{validate_item, BUILTIN_PACKS, MAX_ITEMS, RULES_REASONS};
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

/// Largest approval request id the hub takes (2^53 - 1).
const MAX_REQUEST: u64 = (1 << 53) - 1;
/// Largest rolled-up count.
const MAX_COUNT: u64 = 1_000_000;

/// One attribute value. A `Str` only ever holds a fixed label from this
/// file or a built-in `<pack>/<rule>` that passed [`is_rule_id`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrVal {
    Str(String),
    Int(u64),
    Bool(bool),
}

impl AttrVal {
    fn label(s: &'static str) -> Self {
        AttrVal::Str(s.to_string())
    }

    fn to_json(&self) -> Value {
        match self {
            AttrVal::Str(s) => Value::String(s.clone()),
            AttrVal::Int(n) => Value::from(*n),
            AttrVal::Bool(b) => Value::Bool(*b),
        }
    }
}

/// One activity item (contract 1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: &'static str,
    /// Unix seconds, floored to the minute (the hour for `guard_denied`).
    pub at: u64,
    pub count: u64,
    pub attrs: Vec<(&'static str, AttrVal)>,
}

impl Item {
    fn new(kind: &'static str, at: u64, attrs: Vec<(&'static str, AttrVal)>) -> Self {
        Item {
            kind,
            at,
            count: 1,
            attrs,
        }
    }

    /// The item as the hub reads it.
    pub fn to_json(&self) -> Value {
        let mut a = Map::new();
        for (k, v) in &self.attrs {
            a.insert((*k).to_string(), v.to_json());
        }
        let mut m = Map::new();
        m.insert("kind".into(), self.kind.into());
        m.insert("at".into(), self.at.into());
        m.insert("count".into(), self.count.into());
        m.insert("attrs".into(), Value::Object(a));
        Value::Object(m)
    }

    /// Kinds whose equal items in one batch are summed (TR1-2).
    fn rolls_up(&self) -> bool {
        matches!(
            self.kind,
            "guard_denied"
                | "shield_release"
                | "shield_reveal"
                | "shield_loosen"
                | "shield_refused"
        )
    }

    fn urgent(&self) -> bool {
        matches!(self.kind, "approval_parked" | "approval_decided")
    }
}

/// What one record is to the timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mapped {
    Item(Item),
    /// Not an activity event: nothing is sent and nothing is counted.
    NotEvent,
    /// An event whose fields do not fit the vocabulary: not sent, counted.
    Dropped,
}

/// `ts` (`YYYY-MM-DDTHH:MM:SS.mmmZ`, UTC) as unix seconds; `None` for
/// anything else (strict: exact length, digits, ranges, real dates).
fn ts_unix(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    if b.len() != 24 {
        return None;
    }
    let seps = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (23, b'Z'),
    ];
    if seps.iter().any(|&(i, c)| b[i] != c) {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<u64> {
        b[from..to].iter().try_fold(0u64, |acc, &c| {
            c.is_ascii_digit().then(|| acc * 10 + u64::from(c - b'0'))
        })
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    num(20, 23)?;
    if y < 1970 || !(1..=12).contains(&mo) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = match mo {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d < 1 || d > days_in {
        return None;
    }
    // Days from the civil date (H. Hinnant's algorithm, years >= 1970).
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy / 400;
    let yoe = yy - era * 400;
    let mp = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

/// A built-in pack's rule id: `^[a-z0-9][a-z0-9-]{0,63}$`.
fn is_rule_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// The `rule` label of a guard deny: `acct` for an account pack, the
/// built-in `<pack>/<rule_id>` when `rule_id` (the record's `rule_id`,
/// never its `rule` pattern) is a `[[deny]]` id of that built-in pack,
/// else `user` (R-A3, R-A4).
fn rule_label(pack: Option<&str>, rule_id: Option<&str>) -> String {
    match pack {
        Some(p) if p.starts_with("acct.") => "acct".to_string(),
        Some(p) if BUILTIN_PACKS.contains(&p) => match rule_id {
            Some(r) if is_rule_id(r) && saiifeguard::builtins::is_builtin_rule_id(p, r) => {
                format!("{p}/{r}")
            }
            _ => "user".to_string(),
        },
        _ => "user".to_string(),
    }
}

fn agent_label(agent: &str) -> &'static str {
    match agent {
        "claude" => "claude",
        "codex" => "codex",
        "gemini" => "gemini",
        _ => "other",
    }
}

fn extra_str<'a>(rec: &'a Record, key: &str) -> Option<&'a str> {
    rec.extra.get(key).and_then(Value::as_str)
}

/// The approval request id (`extra.id`), when it is one the hub takes.
fn request_id(rec: &Record) -> Option<u64> {
    rec.extra
        .get("id")
        .and_then(Value::as_u64)
        .filter(|n| (1..=MAX_REQUEST).contains(n))
}

/// The fixed `via` label of a touch's `via` (saiife-touch `TouchEvidence`).
fn via_label(v: &str) -> Option<&'static str> {
    match v {
        "local" => Some("local"),
        "app" => Some("app"),
        "web" => Some("web"),
        _ => None,
    }
}

/// Where an approval decision came from, and whether it had a touch.
/// A touch names its channel (`touch.via`). Without a touch: an expiry is
/// the machine's own sweep (`local`); a decision with `workspace` came from
/// the Workspace, the web channel (TR1-10: a phone-app reject without a
/// touch is not told apart, so it shows as `web`); otherwise the local
/// socket. `None` (dropped) for a touch whose `via` is outside the set.
fn decided_via(rec: &Record, action: &str) -> Option<(&'static str, bool)> {
    if let Some(t) = rec.extra.get("touch") {
        let via = t.get("via").and_then(Value::as_str).and_then(via_label)?;
        return Some((via, true));
    }
    if action == "expired" {
        return Some(("local", false));
    }
    if rec.extra.contains_key("workspace") {
        return Some(("web", false));
    }
    Some(("local", false))
}

fn approval(rec: &Record, minute: u64) -> Mapped {
    let Some(action) = extra_str(rec, "action") else {
        return Mapped::NotEvent;
    };
    match action {
        "created" => {
            let Some(id) = request_id(rec) else {
                return Mapped::Dropped;
            };
            let source = match extra_str(rec, "type") {
                Some("command") => "guard",
                Some("connector" | "mcp") => "connector",
                _ => return Mapped::Dropped,
            };
            // The request's touch class is not in its `created` record.
            Mapped::Item(Item::new(
                "approval_parked",
                minute,
                vec![
                    ("request", AttrVal::Int(id)),
                    ("class", AttrVal::label("ask")),
                    ("source", AttrVal::label(source)),
                ],
            ))
        }
        "approved" | "rejected" | "expired" => {
            let outcome = match action {
                "approved" => "approved",
                "rejected" => "rejected",
                _ => "expired",
            };
            let Some(id) = request_id(rec) else {
                return Mapped::Dropped;
            };
            let Some((via, touch)) = decided_via(rec, action) else {
                return Mapped::Dropped;
            };
            Mapped::Item(Item::new(
                "approval_decided",
                minute,
                vec![
                    ("request", AttrVal::Int(id)),
                    ("outcome", AttrVal::label(outcome)),
                    ("via", AttrVal::label(via)),
                    ("touch", AttrVal::Bool(touch)),
                ],
            ))
        }
        _ => Mapped::NotEvent,
    }
}

fn box_land(rec: &Record, minute: u64) -> Mapped {
    let outcome = match (extra_str(rec, "action"), rec.decision) {
        (Some("land"), DecisionKind::Allow) => "landed",
        (Some("land"), DecisionKind::Deny | DecisionKind::ErrorDenied) => "failed",
        (Some("land"), _) => return Mapped::Dropped,
        (Some("land_rejected"), _) => "rejected",
        _ => return Mapped::NotEvent,
    };
    Mapped::Item(Item::new(
        "box_landed",
        minute,
        vec![("outcome", AttrVal::label(outcome))],
    ))
}

/// The activity kind of an `account_rules` record's `action`;
/// `None` for one that is not an event (enable, disable, a hub refusal).
fn rules_kind(action: Option<&str>) -> Option<&'static str> {
    match action? {
        "apply" => Some("rules_applied"),
        "partial" => Some("rules_partial"),
        "reject" | "too_old" => Some("rules_rejected"),
        "accept" => Some("rules_loosen_accepted"),
        _ => None,
    }
}

/// An `account_rules` record as `rules_*` with `{seq, pending_loosen,
/// reason}`: the statement seq (`rules_seq`), the pending count and the
/// ack reason, a fixed label from `RULES_REASONS` (`none` when there is
/// none). Anything else does not fit: dropped.
fn account_rules(rec: &Record, minute: u64) -> Mapped {
    let Some(kind) = rules_kind(extra_str(rec, "action")) else {
        return Mapped::NotEvent;
    };
    let int = |k: &str, hi: u64| {
        rec.extra
            .get(k)
            .and_then(Value::as_u64)
            .filter(|n| *n <= hi)
    };
    let (Some(seq), Some(pending)) = (int("rules_seq", MAX_REQUEST), int("pending_loosen", 10_000))
    else {
        return Mapped::Dropped;
    };
    let reason: &'static str = match rec.reason.as_deref() {
        None => "none",
        Some(r) => match RULES_REASONS.iter().find(|x| **x == r) {
            Some(x) => x,
            None => return Mapped::Dropped,
        },
    };
    Mapped::Item(Item::new(
        kind,
        minute,
        vec![
            ("seq", AttrVal::Int(seq)),
            ("pending_loosen", AttrVal::Int(pending)),
            ("reason", AttrVal::label(reason)),
        ],
    ))
}

fn lockdown(on: bool, minute: u64) -> Mapped {
    Mapped::Item(Item::new(
        "lockdown",
        minute,
        vec![("on", AttrVal::Bool(on))],
    ))
}

/// Whether `kind` is one that [`to_activity`] can turn into an item: an
/// unparsable line of such a kind is counted as dropped.
fn event_kind(kind: Option<&str>, decision: Option<&str>) -> bool {
    match kind {
        None | Some("guard") => decision == Some("deny"),
        Some(k) => matches!(
            k,
            "approval" | "box" | "lockdown" | "forward" | "workspace" | "account_rules"
        ),
    }
}

/// The activity item of one record (contract 1.3). `own_target` is the hub
/// target's own name: its `forward` records are not events. A guard deny
/// is an event only when the daemon stamped `owner`'s principal (uid, or
/// on Windows SID) on it: any local user can append guard records, so
/// another user's are not this timeline's. No owner means no record of any
/// kind is an event, and neither is one from before `owner.since` (its
/// `ts`, in unix seconds, below it): the timeline starts when the current
/// owner accepted the hub pairing, so an earlier owner's (or no owner's)
/// records never reach the current owner's hub account.
pub fn to_activity(rec: &Record, own_target: &str, owner: Option<&ActivityOwner>) -> Mapped {
    let kind = rec.kind();
    // First what is an event at all, then its time (a bad `ts` drops only
    // an event, so another uid's record is never counted as dropped).
    let event = match kind {
        "guard" => {
            rec.decision == DecisionKind::Deny
                && owner.is_some_and(|o| rec.uid.is_some_and(|u| o.is(u, rec.sid.as_deref())))
        }
        "approval" | "box" => true,
        "lockdown" => {
            rec.decision == DecisionKind::Allow
                && matches!(extra_str(rec, "action"), Some("on" | "off"))
        }
        "workspace" => {
            rec.decision == DecisionKind::Allow
                && extra_str(rec, "action") == Some(saiife_wire::level::actions::LOCKDOWN_ON)
        }
        "forward" => {
            extra_str(rec, "event") == Some("failing")
                && extra_str(rec, "target") != Some(own_target)
        }
        "account_rules" => rules_kind(extra_str(rec, "action")).is_some(),
        _ => false,
    };
    if !event {
        return Mapped::NotEvent;
    }
    let Some(owner) = owner else {
        return Mapped::NotEvent;
    };
    let Some(t) = ts_unix(&rec.ts) else {
        return Mapped::Dropped;
    };
    if t < owner.since {
        return Mapped::NotEvent;
    }
    let minute = t - t % 60;
    match kind {
        "guard" => Mapped::Item(Item::new(
            "guard_denied",
            t - t % 3600,
            vec![
                (
                    "rule",
                    // `rule_id`, never `rule`: the pattern of a deny (or
                    // `lockdown`) is not an id, and `would_have` is not read.
                    AttrVal::Str(rule_label(rec.pack.as_deref(), extra_str(rec, "rule_id"))),
                ),
                ("agent", AttrVal::label(agent_label(&rec.agent))),
            ],
        )),
        "approval" => approval(rec, minute),
        "box" => box_land(rec, minute),
        "lockdown" => lockdown(extra_str(rec, "action") == Some("on"), minute),
        "workspace" => lockdown(true, minute),
        "account_rules" => account_rules(rec, minute),
        "forward" => {
            // A failing record names its target; one that does not is not
            // known to be another target's.
            if extra_str(rec, "target").is_none() {
                return Mapped::Dropped;
            }
            Mapped::Item(Item::new("forward_failing", minute, Vec::new()))
        }
        _ => Mapped::NotEvent,
    }
}

/// One batch's activity: the cursor range, the items, the drop count and
/// whether it carries an approval (sent at once).
#[derive(Debug, Clone, PartialEq)]
pub struct Built {
    pub from: u64,
    pub to: u64,
    pub items: Value,
    pub dropped: usize,
    pub urgent: bool,
}

/// Adds `it` to `items`, summing it into an equal roll-up item (TR1-2).
fn push_rolled(items: &mut Vec<Item>, it: Item) {
    if it.rolls_up() {
        if let Some(same) = items
            .iter_mut()
            .find(|x| x.kind == it.kind && x.at == it.at && x.attrs == it.attrs)
        {
            same.count = same.count.saturating_add(it.count).min(MAX_COUNT);
            return;
        }
    }
    items.push(it);
}

/// The activity of a batch of audit lines (TR1-2, TR1-5). `None` when no
/// line has a `seq` (nothing to move a cursor to). `from`/`to` are the
/// lowest and highest `seq`. An unparsable line is skipped, counted as
/// dropped only when it is of an event kind. Every item is validated as
/// the hub validates it at `now`; a failing one is dropped and counted.
pub fn build_batch(
    lines: &[Bytes],
    own_target: &str,
    now: u64,
    owner: Option<&ActivityOwner>,
) -> Option<Built> {
    let mut range: Option<(u64, u64)> = None;
    let mut seen = |s: u64| {
        range = Some(range.map_or((s, s), |(a, b)| (a.min(s), b.max(s))));
    };
    let mut items: Vec<Item> = Vec::new();
    let mut dropped = 0usize;
    for line in lines {
        match serde_json::from_slice::<Record>(line) {
            Ok(rec) => {
                if let Some(s) = rec.seq {
                    seen(s);
                }
                match to_activity(&rec, own_target, owner) {
                    Mapped::Item(it) => push_rolled(&mut items, it),
                    Mapped::NotEvent => {}
                    Mapped::Dropped => dropped += 1,
                }
            }
            Err(_) => {
                let Ok(v) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                if let Some(s) = v.get("seq").and_then(Value::as_u64) {
                    seen(s);
                }
                let kind = v.get("kind").and_then(Value::as_str);
                let decision = v.get("decision").and_then(Value::as_str);
                if event_kind(kind, decision) {
                    dropped += 1;
                }
            }
        }
    }
    let (from, to) = range?;
    let mut out = Vec::new();
    let mut urgent = false;
    for it in items {
        let v = it.to_json();
        if out.len() >= MAX_ITEMS || validate_item(&v, now).is_err() {
            dropped += usize::try_from(it.count).unwrap_or(usize::MAX);
            continue;
        }
        urgent |= it.urgent();
        out.push(v);
    }
    Some(Built {
        from,
        to,
        items: Value::Array(out),
        dropped,
        urgent,
    })
}

// ---- the hub transport (plan T-R1 Task 5) ----

/// How long a batch handed to the link waits for the hub's answer. Below
/// the forwarder's [`crate::forwarder::BATCH_TIMEOUT`], so the worker never
/// cuts a wait short.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);
/// The flush interval: a batch without an approval waits until this long
/// after the last sent batch (TR1-4).
pub const HOLD: Duration = Duration::from_secs(5 * 60);
/// The first wait after a batch the hub did not answer (TR1-3).
pub const NO_ANSWER_FIRST: Duration = Duration::from_secs(5 * 60);
/// The longest wait after unanswered batches (TR1-3).
pub const NO_ANSWER_MAX: Duration = Duration::from_secs(60 * 60);
/// `events_later`'s `after`, in seconds (contract 1.2).
const LATER_SECS: std::ops::RangeInclusive<u64> = 1..=3600;
/// The batch size at which a batch is sent without waiting for the flush
/// interval (TR1-2: the forwarder's record limit for this target).
const FULL_BATCH: usize = MAX_ITEMS;
/// The reason text of an `activity_dropped` record (TR1-5). Fixed: nothing
/// about the dropped records goes in it.
pub const DROPPED_REASON: &str =
    "audit records of an activity kind did not fit the activity vocabulary and were not sent";

/// A batch waiting for the hub link (`workspace.hub.outbox`).
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub id: u64,
    pub from: u64,
    pub to: u64,
    /// [`saiife_wire::events::canonical_items`] of `items`: the bytes that
    /// are hashed into the signed message and sent as `items`.
    pub canonical: Vec<u8>,
    pub items: Value,
    /// The activity owner the batch was built for; `None` with no owner.
    /// It is served and acked only while that is still the owner
    /// ([`Pending::is_for`]).
    pub owner: Option<ActivityOwner>,
}

impl Pending {
    /// Whether the batch was built for `owner`: the same principal
    /// ([`ActivityOwner::is`]) under the same name, owner since the same
    /// time. A batch built with no owner is for nobody.
    pub fn is_for(&self, owner: &ActivityOwner) -> bool {
        self.owner.as_ref().is_some_and(|b| {
            b.is(owner.uid, owner.sid.as_deref()) && b.user == owner.user && b.since == owner.since
        })
    }
}

/// The hub's answer to a batch, as the link reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// `events_ok`: the hub is done with the batch up to `to`.
    Ok(u64),
    /// `events_later`: retry the same batch after this many seconds.
    Later(u64),
    /// Not the hub's: the batch was built for another activity owner than
    /// the current one, so it is never sent or acked; the transport builds
    /// it again for the current owner at once.
    Rebuild,
}

/// The one batch the hub link sends next, and its waiting transport.
pub struct Outbox {
    next: std::sync::atomic::AtomicU64,
    pending: Mutex<Option<(Pending, oneshot::Sender<Answer>)>>,
}

/// Ids per millisecond of the start time: a run that starts at least one
/// millisecond after another (and hands out fewer than this many ids per
/// millisecond it runs) never reuses one of its ids.
const ID_SHIFT: u32 = 10;

/// The first id of a new outbox, less one: the unix time in milliseconds
/// (capped at 2^42, about the year 2109) shifted up by [`ID_SHIFT`], so at
/// most 2^52 and an exact JSON integer everywhere; and above the base of
/// any earlier outbox of this process. The link keeps the ids it sent for
/// its whole hub connection, which can outlive a daemon run: ids that
/// restarted at 1 would be dropped as already sent.
pub(crate) fn id_base() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let now = millis.min(1 << 42) << ID_SHIFT;
    let mut prev = LAST.load(Ordering::SeqCst);
    loop {
        let base = now.max(prev + (1 << ID_SHIFT));
        match LAST.compare_exchange(prev, base, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return base,
            Err(p) => prev = p,
        }
    }
}

impl Default for Outbox {
    fn default() -> Outbox {
        Outbox {
            next: std::sync::atomic::AtomicU64::new(id_base()),
            pending: Mutex::default(),
        }
    }
}

impl Outbox {
    /// A fresh batch id, increasing for the daemon's run and unique across
    /// runs (see [`id_base`]).
    pub fn next_id(&self) -> u64 {
        self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<(Pending, oneshot::Sender<Answer>)>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes `b` the pending batch; an older one is dropped (its waiter
    /// sees no answer).
    pub fn put(&self, b: Pending) -> oneshot::Receiver<Answer> {
        let (tx, rx) = oneshot::channel();
        *self.lock() = Some((b, tx));
        rx
    }

    /// The pending batch, if any, whoever it was built for.
    pub fn pending(&self) -> Option<Pending> {
        self.lock().as_ref().map(|(p, _)| p.clone())
    }

    /// The batch the link of `owner` (the current activity owner) sends
    /// next, if any. A pending batch built for another owner is never
    /// served: it is dropped and its transport told to build it again for
    /// the current owner ([`Answer::Rebuild`]).
    pub fn pending_for(&self, owner: &ActivityOwner) -> Option<Pending> {
        let mut g = self.lock();
        let (p, _) = g.as_ref()?;
        if p.is_for(owner) {
            return Some(p.clone());
        }
        if let Some((_, tx)) = g.take() {
            let _ = tx.send(Answer::Rebuild);
        }
        None
    }

    /// The hub answered batch `id`, reported by the link of `owner` (the
    /// current activity owner). Counts only for the pending batch, and an
    /// `Ok` only with that batch's `to`, and only when the batch was built
    /// for `owner`; `true` when it counted (the batch is then no longer
    /// pending). A matching answer for a batch built for another owner
    /// acks nothing: the batch is dropped and its transport told to build
    /// it again ([`Answer::Rebuild`]). [`Answer::Rebuild`] itself never
    /// counts.
    pub fn answer(&self, id: u64, a: Answer, owner: &ActivityOwner) -> bool {
        let mut g = self.lock();
        let fits = g.as_ref().is_some_and(|(p, _)| {
            p.id == id
                && match a {
                    Answer::Ok(to) => to == p.to,
                    Answer::Later(_) => true,
                    Answer::Rebuild => false,
                }
        });
        if !fits {
            return false;
        }
        let ours = g.as_ref().is_some_and(|(p, _)| p.is_for(owner));
        if let Some((_, tx)) = g.take() {
            let _ = tx.send(if ours { a } else { Answer::Rebuild });
        }
        ours
    }

    /// Drops batch `id` if it is still pending (its transport stopped
    /// waiting), so the link never sends a batch nobody waits for.
    pub fn clear(&self, id: u64) {
        let mut g = self.lock();
        if g.as_ref().is_some_and(|(p, _)| p.id == id) {
            *g = None;
        }
    }
}

/// Clears its batch from the outbox when the wait ends in any way (an
/// answer, a timeout, or the worker dropping the send).
struct ClearOnDrop<'a>(&'a Outbox, u64);

impl Drop for ClearOnDrop<'_> {
    fn drop(&mut self) {
        self.0.clear(self.1);
    }
}

/// The `events` message text (contract 1.1), with `canonical` verbatim as
/// `items`: the hub hashes exactly the bytes that were signed. `None` when
/// `canonical` is not text (it always is: vocabulary ASCII).
pub fn events_text(from: u64, to: u64, canonical: &[u8], sig: &[u8]) -> Option<String> {
    let items = std::str::from_utf8(canonical).ok()?;
    Some(format!(
        "{{\"t\":\"events\",\"v\":1,\"from\":{from},\"to\":{to},\"items\":{items},\"sig\":\"{}\"}}",
        saiife_wire::b64::enc(sig)
    ))
}

/// `Fatal` when the `events` text of the batch, with its 64-byte
/// signature, is over `limit` bytes (the hub's [`MAX_MSG_BYTES`]).
///
/// [`MAX_MSG_BYTES`]: saiife_wire::events::MAX_MSG_BYTES
fn fits_message(from: u64, to: u64, canonical: &[u8], limit: usize) -> Result<(), SendError> {
    match events_text(from, to, canonical, &[0; 64]) {
        Some(t) if t.len() <= limit => Ok(()),
        Some(t) => Err(SendError::Fatal(format!(
            "activity batch is {} bytes, over the {limit} bytes of one message",
            t.len()
        ))),
        None => Err(SendError::Fatal("activity items are not text".into())),
    }
}

#[derive(Debug)]
struct TState {
    /// When the last batch went to the outbox ([`Clock`] time).
    last_sent: Option<Duration>,
    /// The next wait after an unanswered batch.
    backoff: Duration,
    /// The last batch was not answered `events_ok`: its resend is not held.
    retry: bool,
    /// The `to` of the last batch whose drops were recorded.
    noted_to: Option<u64>,
}

type UnixNow = Box<dyn Fn() -> u64 + Send + Sync>;

/// The `type = "hub"` target: each batch becomes one `events` message that
/// the hub link signs and sends from the [`Outbox`].
pub struct HubTransport {
    outbox: Arc<Outbox>,
    host: Weak<dyn Host>,
    target: String,
    clock: Arc<dyn Clock>,
    unix_now: UnixNow,
    state: Mutex<TState>,
}

impl HubTransport {
    pub fn new(
        outbox: Arc<Outbox>,
        host: Weak<dyn Host>,
        target: String,
        clock: Arc<dyn Clock>,
    ) -> HubTransport {
        HubTransport {
            outbox,
            host,
            target,
            clock,
            unix_now: Box::new(crate::workspace::now_secs),
            state: Mutex::new(TState {
                last_sent: None,
                backoff: NO_ANSWER_FIRST,
                retry: false,
                noted_to: None,
            }),
        }
    }

    /// The unix time items are validated at (tests fix it).
    pub fn with_unix_now(mut self, f: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.unix_now = Box::new(f);
        self
    }

    fn state(&self) -> std::sync::MutexGuard<'_, TState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One local `forward` record counting the batch's dropped records.
    fn note_dropped(&self, count: usize) {
        let Some(h) = self.host.upgrade() else {
            return;
        };
        let mut r = h.new_forward_record(&format!("forward {} activity_dropped", self.target));
        r.extra.insert("event".into(), "activity_dropped".into());
        r.extra.insert("target".into(), self.target.clone().into());
        r.extra.insert("count".into(), count.into());
        r.reason = Some(DROPPED_REASON.into());
        h.append_forward_record(r);
    }

    async fn send_batch(&self, lines: &[Bytes]) -> Result<(), SendError> {
        // Read once per batch; a gone host has no owner (nothing counted).
        let owner = self.host.upgrade().and_then(|h| h.activity_owner());
        let Some(b) = build_batch(lines, &self.target, (self.unix_now)(), owner.as_ref()) else {
            return Ok(());
        };
        let now = self.clock.now();
        {
            let st = self.state();
            if let Some(last) = st.last_sent {
                let until = last.saturating_add(HOLD);
                if !st.retry && !b.urgent && lines.len() < FULL_BATCH && now < until {
                    return Err(SendError::Wait {
                        after: until - now,
                        wake_on_append: true,
                    });
                }
            }
        }
        // Validated items always serialise; anything else is a bug, and
        // nothing is sent for it.
        let canonical = saiife_wire::events::canonical_items(&b.items)
            .map_err(|e| SendError::Fatal(format!("activity items: {e}")))?;
        // Never sendable, so never retried (the link would refuse it on
        // every poll and the cursor would never move).
        fits_message(b.from, b.to, &canonical, saiife_wire::events::MAX_MSG_BYTES)?;
        let note = {
            let mut st = self.state();
            st.last_sent = Some(now);
            let note = b.dropped > 0 && st.noted_to != Some(b.to);
            if note {
                st.noted_to = Some(b.to);
            }
            note
        };
        if note {
            self.note_dropped(b.dropped);
        }
        let id = self.outbox.next_id();
        let rx = self.outbox.put(Pending {
            id,
            from: b.from,
            to: b.to,
            canonical,
            items: b.items,
            owner,
        });
        let _clear = ClearOnDrop(&self.outbox, id);
        let answer = tokio::select! {
            a = rx => a.ok(),
            _ = self.clock.sleep(ANSWER_WAIT) => None,
        };
        let mut st = self.state();
        match answer {
            Some(a) => {
                // Only the hub's answers reset the backoff.
                if a != Answer::Rebuild {
                    st.backoff = NO_ANSWER_FIRST;
                }
                match a {
                    Answer::Ok(_) => {
                        st.retry = false;
                        Ok(())
                    }
                    Answer::Later(n) => {
                        st.retry = true;
                        Err(SendError::Wait {
                            after: Duration::from_secs(
                                n.clamp(*LATER_SECS.start(), *LATER_SECS.end()),
                            ),
                            wake_on_append: false,
                        })
                    }
                    // Built for an owner that is no longer the owner: read
                    // the same lines again and build them for the current
                    // one, not held (the worker waits its poll interval).
                    Answer::Rebuild => {
                        st.retry = true;
                        Err(SendError::Wait {
                            after: Duration::ZERO,
                            wake_on_append: false,
                        })
                    }
                }
            }
            None => {
                st.retry = true;
                let wait = st.backoff;
                st.backoff = st.backoff.saturating_mul(2).min(NO_ANSWER_MAX);
                Err(SendError::Wait {
                    after: wait,
                    wake_on_append: false,
                })
            }
        }
    }
}

impl Transport for HubTransport {
    fn send<'a>(&'a self, lines: &'a [Bytes]) -> SendFuture<'a> {
        Box::pin(self.send_batch(lines))
    }

    fn max_batch(&self) -> (usize, usize) {
        (FULL_BATCH, 1 << 20)
    }

    fn start_at_end(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiife_wire::events::{validate_items, TOUCH_CLASSES};
    use serde_json::json;

    const NOW: u64 = 1_765_280_100;
    /// `TS` is 1_765_280_096 (2025-12-09T11:34:56Z).
    const TS: &str = "2025-12-09T11:34:56.789Z";
    const MIN: u64 = 1_765_280_040;
    const HOUR: u64 = 1_765_278_000;
    /// core.git's `force-push` pattern: what a guard record's `rule` holds
    /// (its id is in `rule_id`).
    const FORCE_PUSH: &str = r"^git\s+push\b.*(?:--force\b|(?:^|\s)-f(?:\s|$))";

    fn raw(v: Value) -> Value {
        let mut base = json!({
            "v": 2, "ts": TS, "uid": OWNER_UID, "agent": "claude",
            "project": "/home/u/secret-proj", "tool": "Bash",
            "input": "rm -rf /home/u/secret-proj", "decision": "allow", "saiife": "1.0.0",
        });
        for (k, x) in v.as_object().unwrap() {
            base[k] = x.clone();
        }
        base
    }

    fn rec(v: Value) -> Record {
        serde_json::from_value(raw(v)).unwrap()
    }

    /// The test records' uid: the activity owner's.
    const OWNER_UID: u32 = 1000;

    fn owner() -> ActivityOwner {
        ActivityOwner {
            v: 2,
            user: "alice".into(),
            uid: OWNER_UID,
            sid: None,
            since: 0,
            claim: "0123456789abcdef0123456789abcdef".into(),
        }
    }

    fn map_with(v: Value, owner: Option<&ActivityOwner>) -> Mapped {
        to_activity(&rec(v), "hub", owner)
    }

    fn map(v: Value) -> Mapped {
        map_with(v, Some(&owner()))
    }

    fn batch(lines: &[Bytes], own_target: &str) -> Option<Built> {
        build_batch(lines, own_target, NOW, Some(&owner()))
    }

    fn item(v: Value) -> Value {
        match map(v) {
            Mapped::Item(i) => {
                let j = i.to_json();
                assert_eq!(validate_item(&j, NOW), Ok(()), "{j}");
                j
            }
            m => panic!("not an item: {m:?}"),
        }
    }

    fn line(v: Value) -> Bytes {
        Bytes::from(serde_json::to_vec(&raw(v)).unwrap())
    }

    #[test]
    fn ts_parses_strictly() {
        assert_eq!(ts_unix("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(ts_unix(TS), Some(1_765_280_096));
        assert_eq!(ts_unix("2024-02-29T00:00:00.000Z"), Some(1_709_164_800));
        assert_eq!(ts_unix("2000-03-01T00:00:00.000Z"), Some(951_868_800));
        for bad in [
            "",
            "2025-12-09T11:34:56Z",
            "2025-12-09T11:34:56.789",
            "2025-12-09 11:34:56.789Z",
            "2025-13-09T11:34:56.789Z",
            "2025-00-09T11:34:56.789Z",
            "2025-02-29T11:34:56.789Z",
            "2025-12-32T11:34:56.789Z",
            "2025-12-00T11:34:56.789Z",
            "2025-12-09T24:34:56.789Z",
            "2025-12-09T11:60:56.789Z",
            "2025-12-09T11:34:60.789Z",
            "2025-12-09T11:34:56.7a9Z",
            "1969-12-31T23:59:59.999Z",
            "+025-12-09T11:34:56.789Z",
            "2025-12-09T11:34:56.789Zx",
            "２025-12-09T11:34:56.789Z",
        ] {
            assert_eq!(ts_unix(bad), None, "{bad}");
        }
    }

    #[test]
    fn maps_guard_denied() {
        let v = item(json!({"kind": "guard", "decision": "deny",
            "pack": "core.git", "rule": FORCE_PUSH,
            "rule_id": "force-push", "reason": "pushes over history"}));
        assert_eq!(
            v,
            json!({"kind": "guard_denied", "at": HOUR, "count": 1,
                "attrs": {"rule": "core.git/force-push", "agent": "claude"}})
        );
        // A v1 line without `kind` is a guard record.
        let v = item(json!({"decision": "deny", "pack": "db.postgres",
            "rule": r"(?i)^(?:sudo\s+)?dropdb\b", "rule_id": "dropdb"}));
        assert_eq!(v["attrs"]["rule"], "db.postgres/dropdb");
    }

    #[test]
    fn user_pack_becomes_user() {
        for (pack, rule) in [
            (json!("my-team.rules"), json!("no-prod")),
            (json!("guard.mcp"), json!("mcp_brokered")),
            (Value::Null, json!("lockdown")),
            // A built-in pack with a rule id that is not one.
            (json!("core.git"), json!("^git push --force")),
            (json!("core.git"), Value::Null),
            (json!("core.git"), json!("Force-Push")),
        ] {
            let v = item(json!({"decision": "deny", "pack": pack, "rule": rule}));
            assert_eq!(v["attrs"]["rule"], "user", "{pack} {rule}");
            let v = item(json!({"decision": "deny", "pack": pack, "rule": "x",
                "rule_id": rule}));
            assert_eq!(v["attrs"]["rule"], "user", "{pack} rule_id {rule}");
        }
    }

    fn rules_rec(extra: Value) -> Value {
        let mut v = json!({"kind": "account_rules", "tool": "account_rules",
            "input": "account rules seq 4", "rules_chain": format!("sha256:{}", "ab".repeat(32)),
            "outcome": "applied", "tighten": 2, "loosen": 1});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn maps_account_rules() {
        for (action, kind, reason, pending, want) in [
            ("apply", "rules_applied", Value::Null, 0, "none"),
            ("partial", "rules_partial", Value::Null, 3, "none"),
            (
                "reject",
                "rules_rejected",
                json!("bad_signature"),
                0,
                "bad_signature",
            ),
            (
                "too_old",
                "rules_rejected",
                json!("min_saiife"),
                0,
                "min_saiife",
            ),
            ("accept", "rules_loosen_accepted", Value::Null, 0, "none"),
        ] {
            let v = item(rules_rec(json!({"action": action, "rules_seq": 4,
                "pending_loosen": pending, "reason": reason})));
            assert_eq!(
                v,
                json!({"kind": kind, "at": MIN, "count": 1,
                    "attrs": {"seq": 4, "pending_loosen": pending, "reason": want}}),
                "{action}"
            );
        }
        // Seq 0 (a genesis) is a seq.
        let v = item(rules_rec(
            json!({"action": "apply", "rules_seq": 0, "pending_loosen": 0}),
        ));
        assert_eq!(v["attrs"]["seq"], 0);
    }

    #[test]
    fn account_rules_that_do_not_fit_are_dropped_or_not_events() {
        for action in ["enable", "disable", "hub_refused", "x"] {
            let r = rules_rec(json!({"action": action, "rules_seq": 1, "pending_loosen": 0}));
            assert_eq!(map(r), Mapped::NotEvent, "{action}");
        }
        assert_eq!(map(rules_rec(json!({"rules_seq": 1}))), Mapped::NotEvent);
        for extra in [
            json!({"action": "reject", "rules_seq": 1, "pending_loosen": 0, "reason": "free text"}),
            json!({"action": "apply", "pending_loosen": 0}),
            json!({"action": "apply", "rules_seq": "1", "pending_loosen": 0}),
            json!({"action": "apply", "rules_seq": 9_007_199_254_740_992u64, "pending_loosen": 0}),
            json!({"action": "partial", "rules_seq": 1, "pending_loosen": 10_001}),
            json!({"action": "partial", "rules_seq": 1}),
        ] {
            assert_eq!(map(rules_rec(extra.clone())), Mapped::Dropped, "{extra}");
        }
        // Nothing of the record's own strings leaves.
        let v = item(rules_rec(
            json!({"action": "apply", "rules_seq": 1, "pending_loosen": 0}),
        ));
        assert!(!v.to_string().contains("sha256"), "{v}");
        assert!(event_kind(Some("account_rules"), None));
    }

    #[test]
    fn rule_label_comes_from_rule_id_not_the_pattern() {
        let v = item(
            json!({"kind": "guard", "decision": "deny", "pack": "core.git",
            "rule": FORCE_PUSH, "rule_id": "force-push"}),
        );
        assert_eq!(v["attrs"]["rule"], "core.git/force-push");
        // A plain-word pattern is never sent as an id.
        let v = item(
            json!({"kind": "guard", "decision": "deny", "pack": "core.git",
            "rule": "force-push"}),
        );
        assert_eq!(v["attrs"]["rule"], "user");
    }

    #[test]
    fn rule_label_refuses_ids_outside_the_catalogue() {
        for (pack, id) in [
            ("core.git", "secret-word"),
            ("core.secrets", "ssh-key"),
            ("core.git", "drop-db"),
            ("core.git", "dropdb"),
        ] {
            let v = item(json!({"kind": "guard", "decision": "deny", "pack": pack,
                "rule": "x", "rule_id": id}));
            assert_eq!(v["attrs"]["rule"], "user", "{pack}/{id}");
        }
        // Not a string: no id.
        let v = item(
            json!({"kind": "guard", "decision": "deny", "pack": "core.git",
            "rule": "x", "rule_id": ["force-push"]}),
        );
        assert_eq!(v["attrs"]["rule"], "user");
    }

    #[test]
    fn rule_label_builtin_without_id_is_user() {
        let v = item(
            json!({"kind": "guard", "decision": "deny", "pack": "core.secrets",
            "rule": "**/.ssh/id_*"}),
        );
        assert_eq!(v["attrs"]["rule"], "user");
    }

    #[test]
    fn lockdown_rewritten_deny_maps_from_rule_id() {
        let v = item(
            json!({"kind": "guard", "decision": "deny", "pack": "core.git",
            "rule": "lockdown", "rule_id": "force-push", "lockdown": true,
            "would_have": {"decision": "deny", "pack": "core.git", "rule": "zzz"}}),
        );
        assert_eq!(v["attrs"]["rule"], "core.git/force-push");
        // Without a rule id: `user`, whatever `would_have` says.
        let v = item(
            json!({"kind": "guard", "decision": "deny", "pack": "core.git",
            "rule": "lockdown",
            "would_have": {"decision": "deny", "pack": "core.git", "rule": "force-push"}}),
        );
        assert_eq!(v["attrs"]["rule"], "user");
    }

    #[test]
    fn acct_pack_becomes_acct() {
        let v = item(json!({"decision": "deny", "pack": "acct.acme-prod", "rule": "no-drop"}));
        assert_eq!(v["attrs"]["rule"], "acct");
    }

    #[test]
    fn unknown_agent_is_other() {
        for (a, want) in [
            ("claude", "claude"),
            ("codex", "codex"),
            ("gemini", "gemini"),
            ("Claude", "other"),
            ("cursor", "other"),
            ("", "other"),
        ] {
            let v = item(json!({"decision": "deny", "agent": a}));
            assert_eq!(v["attrs"]["agent"], want, "{a}");
        }
    }

    #[test]
    fn guard_allow_is_not_an_event() {
        for d in [
            "allow",
            "ask",
            "error_allowed",
            "error_denied",
            "no_verdict",
        ] {
            assert_eq!(
                map(json!({"kind": "guard", "decision": d})),
                Mapped::NotEvent,
                "{d}"
            );
        }
        // Nor are other kinds' denies.
        for k in ["hook", "connector", "secret", "policy", "checkpoint"] {
            assert_eq!(
                map(json!({"kind": k, "decision": "deny"})),
                Mapped::NotEvent,
                "{k}"
            );
        }
    }

    /// A guard deny is the owner's activity only when the daemon
    /// stamped the owner's uid on it; another local user's appends (which
    /// can name any catalogue id) are not events, and not drops either.
    #[test]
    fn other_uid_guard_deny_is_not_counted() {
        let o = owner();
        let deny = |uid: Option<u32>| {
            json!({"kind": "guard", "decision": "deny", "uid": uid,
                "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"})
        };
        assert!(matches!(
            map_with(deny(Some(1000)), Some(&o)),
            Mapped::Item(_)
        ));
        assert_eq!(map_with(deny(Some(1001)), Some(&o)), Mapped::NotEvent);
        assert_eq!(map_with(deny(None), Some(&o)), Mapped::NotEvent);
        assert_eq!(map_with(deny(Some(1000)), None), Mapped::NotEvent);
        let ssh = json!({"kind": "guard", "decision": "deny", "uid": 1001,
            "pack": "core.secrets", "rule": "x", "rule_id": "ssh-key"});
        assert_eq!(map_with(ssh, Some(&o)), Mapped::NotEvent);
        // Another uid's record with a bad ts is not dropped: it never was
        // the owner's event.
        let mut bad = deny(Some(1001));
        bad["ts"] = json!("yesterday");
        assert_eq!(map_with(bad, Some(&o)), Mapped::NotEvent);
        // A lockdown-rewritten deny of another uid: not counted either.
        let locked = json!({"kind": "guard", "decision": "deny", "uid": 1001,
            "pack": "core.git", "rule": "lockdown", "rule_id": "force-push",
            "lockdown": true});
        assert_eq!(map_with(locked, Some(&o)), Mapped::NotEvent);
        // Approval and lockdown records of any uid are the owner's timeline,
        // but with no owner there is no activity at all.
        let created = approval(json!({"action": "created", "uid": 1001}));
        assert!(matches!(
            map_with(created.clone(), Some(&o)),
            Mapped::Item(_)
        ));
        assert_eq!(map_with(created, None), Mapped::NotEvent);
        let l = json!({"kind": "lockdown", "action": "on", "uid": 1001});
        assert!(matches!(map_with(l.clone(), Some(&o)), Mapped::Item(_)));
        assert_eq!(map_with(l, None), Mapped::NotEvent);
        // In a batch: 50 other-uid denies and one of the owner's give one
        // item of count 1 and no drops.
        let mut lines: Vec<Bytes> = (1..=50)
            .map(|seq| {
                let mut d = deny(Some(1001));
                d["seq"] = json!(seq);
                line(d)
            })
            .collect();
        let mut mine = deny(Some(1000));
        mine["seq"] = json!(51);
        lines.push(line(mine));
        let b = batch(&lines, "hub").unwrap();
        assert_eq!(
            b.items,
            json!([{"kind": "guard_denied", "at": HOUR, "count": 1,
                "attrs": {"rule": "core.git/force-push", "agent": "claude"}}])
        );
        assert_eq!((b.from, b.to, b.dropped), (1, 51, 0));
        // No owner: nothing.
        let b = build_batch(&lines, "hub", NOW, None).unwrap();
        assert_eq!((b.items, b.dropped), (json!([]), 0));
    }

    #[test]
    fn owner_sid_must_match_when_set() {
        let o = ActivityOwner {
            sid: Some("S-1-5-21-1".into()),
            ..owner()
        };
        let deny = |sid: Option<&str>| {
            json!({"kind": "guard", "decision": "deny", "uid": 1000, "sid": sid,
                "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"})
        };
        assert_eq!(
            map_with(deny(Some("S-1-5-21-2")), Some(&o)),
            Mapped::NotEvent
        );
        assert_eq!(map_with(deny(None), Some(&o)), Mapped::NotEvent);
        assert!(matches!(
            map_with(deny(Some("S-1-5-21-1")), Some(&o)),
            Mapped::Item(_)
        ));
        // The SID decides, not the uid (an elevation-dependent label there).
        assert!(matches!(
            map_with(
                json!({"kind": "guard", "decision": "deny", "uid": 0, "sid": "S-1-5-21-1",
                    "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
                Some(&o)
            ),
            Mapped::Item(_)
        ));
        // An owner without a SID: a record with one is another principal.
        assert_eq!(
            map_with(deny(Some("S-1-5-21-2")), Some(&owner())),
            Mapped::NotEvent
        );
        assert!(matches!(
            map_with(deny(None), Some(&owner())),
            Mapped::Item(_)
        ));
    }

    fn approval(extra: Value) -> Value {
        let mut v = json!({"kind": "approval", "tool": "approval", "input": "#7 erp payments.create",
            "user": "alice", "session": "s-secret", "id": 7, "approval": 7, "type": "connector",
            "service": "erp", "operation": "payments.create", "note": "pay the invoice"});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn maps_approval_parked() {
        let v = item(approval(json!({"action": "created", "decision": "ask"})));
        assert_eq!(
            v,
            json!({"kind": "approval_parked", "at": MIN, "count": 1,
                "attrs": {"request": 7, "class": "ask", "source": "connector"}})
        );
        let v = item(approval(json!({"action": "created", "type": "mcp"})));
        assert_eq!(v["attrs"]["source"], "connector");
        let v = item(approval(json!({"action": "created", "type": "command"})));
        assert_eq!(v["attrs"]["source"], "guard");
        assert!(TOUCH_CLASSES.contains(&"ask"));
    }

    #[test]
    fn approval_without_a_source_or_id_is_dropped() {
        for extra in [
            json!({"action": "created", "type": "box"}),
            json!({"action": "created", "type": null}),
            json!({"action": "created", "id": 0}),
            json!({"action": "created", "id": 9_007_199_254_740_992u64}),
            json!({"action": "created", "id": "7"}),
            json!({"action": "approved", "id": null}),
        ] {
            assert_eq!(map(approval(extra.clone())), Mapped::Dropped, "{extra}");
        }
    }

    #[test]
    fn maps_approval_decided() {
        // The local socket, no touch.
        let v = item(approval(
            json!({"action": "rejected", "decision": "rejected", "by_uid": 1000}),
        ));
        assert_eq!(
            v,
            json!({"kind": "approval_decided", "at": MIN, "count": 1,
                "attrs": {"request": 7, "outcome": "rejected", "via": "local", "touch": false}})
        );
        // A touch names its channel.
        for via in ["local", "app", "web"] {
            let v = item(approval(
                json!({"action": "approved", "decision": "approved",
                "workspace": {"device": "d1", "label": "Alice's phone"},
                "touch": {"via": via, "kind": "fido2", "label": "YubiKey 5", "cred_id": "abc"}}),
            ));
            assert_eq!(
                v["attrs"],
                json!({"request": 7, "outcome": "approved", "via": via, "touch": true})
            );
        }
        // An expiry is the machine's own.
        let v = item(approval(
            json!({"action": "expired", "decision": "expired"}),
        ));
        assert_eq!(
            v["attrs"],
            json!({"request": 7, "outcome": "expired", "via": "local", "touch": false})
        );
    }

    #[test]
    fn unknown_via_is_dropped() {
        for touch in [
            json!({"via": "carrier-pigeon"}),
            json!({}),
            json!("local"),
            json!(null),
        ] {
            let r = approval(json!({"action": "approved", "touch": touch}));
            assert_eq!(map(r), Mapped::Dropped, "{touch}");
        }
    }

    #[test]
    fn remote_reject_without_touch_is_web() {
        // TR1-10: a Workspace decision without a touch is the web channel.
        let v = item(approval(
            json!({"action": "rejected", "decision": "rejected",
            "workspace": {"device": "d1", "label": "Alice's phone"}}),
        ));
        assert_eq!(
            v,
            json!({"kind": "approval_decided", "at": MIN, "count": 1,
                "attrs": {"request": 7, "outcome": "rejected", "via": "web", "touch": false}})
        );
        // A touch still names its own channel.
        let v = item(approval(json!({"action": "approved",
            "workspace": {"device": "d1", "label": "x"}, "touch": {"via": "app"}})));
        assert_eq!(v["attrs"]["via"], "app");
        assert_eq!(v["attrs"]["touch"], true);
    }

    #[test]
    fn other_approval_actions_are_not_events() {
        for a in ["refused", "sent", "grant_used", "failed", "Created"] {
            assert_eq!(map(approval(json!({"action": a}))), Mapped::NotEvent, "{a}");
        }
        assert_eq!(map(json!({"kind": "approval", "id": 7})), Mapped::NotEvent);
    }

    #[test]
    fn maps_box_landed() {
        let b = |action: &str, decision: &str| {
            json!({"kind": "box", "tool": "box", "input": "land b-1", "session": "box-b-1",
                "action": action, "box": "b-1", "decision": decision, "via": "web",
                "target_ref": "refs/heads/secret-branch", "request": "3"})
        };
        assert_eq!(
            item(b("land", "allow")),
            json!({"kind": "box_landed", "at": MIN, "count": 1, "attrs": {"outcome": "landed"}})
        );
        assert_eq!(
            item(b("land_rejected", "allow"))["attrs"]["outcome"],
            "rejected"
        );
        assert_eq!(item(b("land", "deny"))["attrs"]["outcome"], "failed");
        for a in [
            "land_applied",
            "diff_rejected",
            "push",
            "spawn",
            "guard_skipped",
        ] {
            assert_eq!(map(b(a, "allow")), Mapped::NotEvent, "{a}");
        }
        assert_eq!(map(b("land", "ask")), Mapped::Dropped);
    }

    #[test]
    fn maps_lockdown() {
        let l = |action: &str, decision: &str| {
            json!({"kind": "lockdown", "tool": "lockdown", "input": action, "action": action,
                "decision": decision, "reason": "incident 42 at acme", "scope": "all"})
        };
        assert_eq!(
            item(l("on", "allow")),
            json!({"kind": "lockdown", "at": MIN, "count": 1, "attrs": {"on": true}})
        );
        assert_eq!(item(l("off", "allow"))["attrs"]["on"], false);
        assert_eq!(map(l("on", "deny")), Mapped::NotEvent);
        assert_eq!(map(l("maybe", "allow")), Mapped::NotEvent);
        // From a Workspace device (workspace_link frame record).
        let w = json!({"kind": "workspace", "action": "lockdown.on", "decision": "allow",
            "device": "d1", "label": "phone", "via": "hub"});
        assert_eq!(item(w)["attrs"]["on"], true);
        let w = json!({"kind": "workspace", "action": "lockdown.on", "decision": "deny"});
        assert_eq!(map(w), Mapped::NotEvent);
        let w = json!({"kind": "workspace", "action": "approval.reject", "decision": "allow"});
        assert_eq!(map(w), Mapped::NotEvent);
    }

    #[test]
    fn maps_forward_failing() {
        let f = json!({"kind": "forward", "event": "failing", "target": "siem",
            "reason": "connect to siem.acme.internal:6514 refused"});
        assert_eq!(
            item(f),
            json!({"kind": "forward_failing", "at": MIN, "count": 1, "attrs": {}})
        );
        let f = json!({"kind": "forward", "event": "recovered", "target": "siem"});
        assert_eq!(map(f), Mapped::NotEvent);
        let f = json!({"kind": "forward", "event": "failing"});
        assert_eq!(map(f), Mapped::Dropped);
    }

    #[test]
    fn own_forward_record_is_not_an_event() {
        let f = json!({"kind": "forward", "event": "failing", "target": "hub"});
        assert_eq!(map(f), Mapped::NotEvent);
    }

    #[test]
    fn maps_shield_kinds_not_until_recorded() {
        // Data Shield records carry no touch channel (`via`): not events.
        for k in [
            "blind_reveal",
            "blind_loosen",
            "blind_send",
            "blind_touch",
            "blind_check_refused",
            "blind_name",
        ] {
            let r = json!({"kind": k, "decision": "deny", "dataset": "crm",
                "column": "customers.email", "touch": "ab12 c3"});
            assert_eq!(map(r), Mapped::NotEvent, "{k}");
        }
    }

    #[test]
    fn bad_ts_is_dropped() {
        for ts in [
            "2025-12-09T11:34:56Z",
            "yesterday",
            "2025-02-30T00:00:00.000Z",
        ] {
            for r in [
                json!({"decision": "deny", "ts": ts}),
                approval(json!({"action": "created", "ts": ts})),
                json!({"kind": "lockdown", "action": "on", "ts": ts}),
            ] {
                assert_eq!(map(r.clone()), Mapped::Dropped, "{r}");
            }
        }
        // A bad ts on a non-event is still nothing.
        assert_eq!(
            map(json!({"decision": "allow", "ts": "x"})),
            Mapped::NotEvent
        );
    }

    fn deny_at(seq: u64, ts: &str) -> Bytes {
        line(
            json!({"seq": seq, "ts": ts, "decision": "deny", "pack": "core.git",
            "rule": FORCE_PUSH, "rule_id": "force-push"}),
        )
    }

    #[test]
    fn rollup_sums_same_hour_rule_agent() {
        let lines = vec![
            deny_at(1, "2025-12-09T11:01:00.000Z"),
            deny_at(2, "2025-12-09T11:34:56.789Z"),
            deny_at(3, "2025-12-09T11:59:59.999Z"),
        ];
        let b = batch(&lines, "hub").unwrap();
        assert_eq!(
            b.items,
            json!([{"kind": "guard_denied", "at": HOUR, "count": 3,
                "attrs": {"rule": "core.git/force-push", "agent": "claude"}}])
        );
        assert!(!b.urgent);
        let mut lines = lines;
        lines.push(deny_at(4, "2025-12-09T10:59:59.000Z"));
        lines.push(line(json!({"seq": 5, "decision": "deny", "agent": "codex",
            "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"})));
        let b = batch(&lines, "hub").unwrap();
        let a = b.items.as_array().unwrap();
        assert_eq!(a.len(), 3, "{}", b.items);
        assert_eq!(a[0]["count"], 3);
        assert_eq!(a[1]["at"], HOUR - 3600);
        assert_eq!(a[2]["attrs"]["agent"], "codex");
    }

    #[test]
    fn shield_items_roll_up_by_minute_kind_via_touch() {
        let s = |kind, at, via, touch| Item {
            kind,
            at,
            count: 1,
            attrs: vec![
                ("via", AttrVal::label(via)),
                ("touch", AttrVal::Bool(touch)),
            ],
        };
        let mut items = Vec::new();
        push_rolled(&mut items, s("shield_reveal", MIN, "local", true));
        push_rolled(&mut items, s("shield_reveal", MIN, "local", true));
        push_rolled(&mut items, s("shield_reveal", MIN, "app", true));
        push_rolled(&mut items, s("shield_loosen", MIN, "local", true));
        push_rolled(&mut items, s("shield_reveal", MIN + 60, "local", true));
        let counts: Vec<u64> = items.iter().map(|i| i.count).collect();
        assert_eq!(counts, [2, 1, 1, 1]);
        // Count-1 kinds never roll up.
        let mut items = Vec::new();
        for _ in 0..2 {
            push_rolled(
                &mut items,
                Item::new("lockdown", MIN, vec![("on", AttrVal::Bool(true))]),
            );
        }
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn from_to_are_first_and_last_seq() {
        let lines = vec![
            line(json!({"seq": 10, "decision": "allow"})),
            line(json!({"decision": "allow"})),
            line(json!({"seq": 11, "kind": "checkpoint"})),
            Bytes::from_static(b"{\"seq\": 12, \"kind\": \"approval\", \"ts\": 5}"),
            line(json!({"seq": 13, "decision": "allow"})),
        ];
        let b = batch(&lines, "hub").unwrap();
        assert_eq!((b.from, b.to), (10, 13));
        assert_eq!(b.items, json!([]));
        // The unparsable approval line counts as dropped.
        assert_eq!(b.dropped, 1);
    }

    #[test]
    fn no_seq_lines_give_none() {
        assert_eq!(batch(&[], "hub"), None);
        let lines = vec![
            line(json!({"decision": "deny"})),
            Bytes::from_static(b"not json"),
            Bytes::from_static(b"{\"kind\": \"approval\"}"),
        ];
        assert_eq!(batch(&lines, "hub"), None);
    }

    #[test]
    fn unparsable_lines_count_only_for_event_kinds() {
        let lines = vec![
            Bytes::from_static(b"{\"seq\": 1, \"kind\": \"hook\"}"),
            Bytes::from_static(b"{\"seq\": 2, \"decision\": \"allow\"}"),
            Bytes::from_static(b"{\"seq\": 3, \"decision\": \"deny\"}"),
            Bytes::from_static(b"{\"seq\": 4, \"kind\": \"lockdown\"}"),
            Bytes::from_static(b"garbage"),
        ];
        let b = batch(&lines, "hub").unwrap();
        assert_eq!((b.from, b.to, b.dropped), (1, 4, 2));
    }

    #[test]
    fn approvals_make_a_batch_urgent_and_invalid_items_are_dropped() {
        let mut created = approval(json!({"action": "created"}));
        created["seq"] = json!(1);
        let b = batch(&[line(created)], "hub").unwrap();
        assert!(b.urgent);
        assert_eq!(b.items.as_array().unwrap().len(), 1);
        // From the future (beyond now + 300) or before 1600000000: dropped.
        let lines = vec![
            deny_at(1, "2030-01-01T00:00:00.000Z"),
            deny_at(2, "2001-01-01T00:00:00.000Z"),
            deny_at(3, "2001-01-01T00:10:00.000Z"),
        ];
        let b = batch(&lines, "hub").unwrap();
        assert_eq!(b.items, json!([]));
        assert_eq!(b.dropped, 3);
        assert!(!b.urgent);
    }

    // ---- the privacy property ----

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[self.below(xs.len() as u64) as usize]
        }
        fn chance(&mut self, pct: u64) -> bool {
            self.below(100) < pct
        }
    }

    const MARK_CHARS: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 /._-";
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    fn tail(r: &mut Rng, set: &[u8], n: u64) -> String {
        (0..n).map(|_| *r.pick(set) as char).collect()
    }

    /// A random marker that must never leave: `zq` + random text, or a
    /// secret-shaped or path-shaped string.
    fn marker(r: &mut Rng, all: &mut Vec<String>) -> String {
        let m = match r.below(5) {
            0 | 1 => {
                let n = 4 + r.below(20);
                format!("zq{}", tail(r, MARK_CHARS, n))
            }
            2 => format!("AKIA{}", tail(r, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)),
            3 => format!("ghp_{}", tail(r, ALNUM, 36)),
            _ => {
                let n = 3 + r.below(10);
                format!("/home/zq{}/proj/.env", tail(r, ALNUM, n))
            }
        };
        all.push(m.clone());
        m
    }

    /// A marker that is surely not a rule id (it has an upper-case letter).
    fn non_rule_marker(r: &mut Rng, all: &mut Vec<String>) -> String {
        let m = format!("{}Q", marker(r, all));
        all.push(m.clone());
        m
    }

    fn rand_ts(r: &mut Rng, all: &mut Vec<String>) -> Value {
        if r.chance(5) {
            return marker(r, all).into();
        }
        format!(
            "2025-11-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            1 + r.below(28),
            r.below(24),
            r.below(60),
            r.below(60),
            r.below(1000)
        )
        .into()
    }

    fn rand_record(r: &mut Rng, all: &mut Vec<String>, seq: u64) -> Value {
        let mut m = |r: &mut Rng| marker(r, all);
        let mut v = json!({
            "v": 2, "seq": seq, "saiife": "1.0.0", "uid": OWNER_UID,
            "input": m(r), "project": m(r), "user": m(r), "session": m(r),
            "reason": m(r), "tool": m(r), "host": m(r),
            "service": m(r), "operation": m(r), "note": m(r), "dataset": m(r),
            "column": m(r), "label": m(r), "device": m(r), "comm": m(r),
            "target_ref": m(r), "box": m(r), "scope": m(r),
        });
        v["agent"] = if r.chance(50) {
            (*r.pick(&["claude", "codex", "gemini"])).into()
        } else {
            m(r).into()
        };
        v["decision"] = (*r.pick(&[
            "allow",
            "deny",
            "ask",
            "approved",
            "rejected",
            "expired",
            "error_denied",
        ]))
        .into();
        v["pack"] = match r.below(5) {
            0 => Value::Null,
            1 | 2 => (*r.pick(BUILTIN_PACKS)).into(),
            3 => format!("acct.{}", m(r)).into(),
            _ => m(r).into(),
        };
        v["rule"] = if BUILTIN_PACKS.iter().any(|p| v["pack"] == *p) && r.chance(80) {
            non_rule_marker(r, all).into()
        } else if r.chance(20) {
            (*r.pick(&["force-push", "drop-db", "rm-root"])).into()
        } else {
            marker(r, all).into()
        };
        if r.chance(60) {
            v["rule_id"] = if r.chance(30) {
                (*r.pick(&["force-push", "dropdb", "drop-db", "ssh-key"])).into()
            } else {
                marker(r, all).into()
            };
        }
        v["ts"] = rand_ts(r, all);
        let mut m = |r: &mut Rng| marker(r, all);
        let kind = *r.pick(&[
            "guard",
            "",
            "approval",
            "approval",
            "box",
            "lockdown",
            "workspace",
            "forward",
            "blind_reveal",
            "blind_loosen",
            "blind_touch",
            "hook",
        ]);
        if !kind.is_empty() {
            v["kind"] = kind.into();
        }
        match kind {
            "approval" => {
                v["action"] = (*r.pick(&[
                    "created", "approved", "rejected", "expired", "refused", "sent",
                ]))
                .into();
                v["id"] = match r.below(6) {
                    0 => json!(0),
                    1 => m(r).into(),
                    _ => json!(1 + r.below(1 << 40)),
                };
                v["approval"] = v["id"].clone();
                v["type"] = match r.below(4) {
                    0 => "command".into(),
                    1 => "connector".into(),
                    2 => "mcp".into(),
                    _ => m(r).into(),
                };
                if r.chance(50) {
                    let via: Value = if r.chance(80) {
                        (*r.pick(&["local", "app", "web"])).into()
                    } else {
                        m(r).into()
                    };
                    v["touch"] = json!({"via": via, "kind": m(r), "label": m(r),
                        "cred_id": m(r), "action": {"summary": m(r)}});
                }
                if r.chance(40) {
                    v["workspace"] = json!({"device": m(r), "label": m(r)});
                }
            }
            "box" => {
                v["action"] = match r.below(4) {
                    0 | 1 => "land".into(),
                    2 => "land_rejected".into(),
                    _ => m(r).into(),
                };
                v["via"] = (*r.pick(&["cli", "web"])).into();
                v["request"] = m(r).into();
            }
            "lockdown" => {
                v["action"] = match r.below(3) {
                    0 => "on".into(),
                    1 => "off".into(),
                    _ => m(r).into(),
                };
            }
            "workspace" => {
                v["action"] = if r.chance(70) {
                    "lockdown.on".into()
                } else {
                    m(r).into()
                };
                v["via"] = (*r.pick(&["local", "hub"])).into();
            }
            "forward" => {
                v["event"] = if r.chance(70) {
                    "failing".into()
                } else {
                    m(r).into()
                };
                match r.below(3) {
                    0 => v["target"] = "hub-own".into(),
                    1 => v["target"] = m(r).into(),
                    _ => {}
                }
            }
            _ => {
                v["touch"] = m(r).into();
                v["purpose"] = m(r).into();
            }
        }
        v
    }

    fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::String(s) => out.push(s),
            Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            Value::Object(o) => o.iter().for_each(|(k, x)| {
                out.push(k);
                strings(x, out)
            }),
            _ => {}
        }
    }

    #[test]
    fn no_free_text_leaves() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        let mut kinds = std::collections::BTreeSet::new();
        let mut seq = 0u64;
        for case in 0..3000 {
            let mut all = Vec::new();
            let n = 1 + r.below(8);
            let lines: Vec<Bytes> = (0..n)
                .map(|_| {
                    seq += 1;
                    let v = rand_record(&mut r, &mut all, seq);
                    Bytes::from(serde_json::to_vec(&v).unwrap())
                })
                .collect();
            let b = batch(&lines, "hub-own").expect("lines have a seq");
            let text = serde_json::to_string(&b.items).unwrap();
            for m in &all {
                assert!(
                    !text.contains(m.as_str()),
                    "case {case}: {m:?} leaked in {text}"
                );
            }
            let mut ss = Vec::new();
            strings(&b.items, &mut ss);
            for s in ss {
                assert!(
                    s.bytes().all(|c| matches!(c,
                        b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'/' | b'-')),
                    "case {case}: {s:?} in {text}"
                );
            }
            let want = if b.items.as_array().unwrap().is_empty() {
                Err("items")
            } else {
                Ok(())
            };
            assert_eq!(validate_items(&b.items, NOW), want, "case {case}: {text}");
            assert!(saiife_wire::events::canonical_items(&b.items).is_ok());
            for it in b.items.as_array().unwrap() {
                kinds.insert(it["kind"].as_str().unwrap().to_string());
            }
        }
        // Every producible kind was exercised.
        let want = [
            "approval_decided",
            "approval_parked",
            "box_landed",
            "forward_failing",
            "guard_denied",
            "lockdown",
        ];
        assert_eq!(kinds.iter().map(String::as_str).collect::<Vec<_>>(), want);
    }

    // ---- the outbox and the hub transport (Task 5) ----

    fn pending(id: u64, to: u64) -> Pending {
        Pending {
            id,
            from: 1,
            to,
            canonical: b"[]".to_vec(),
            items: json!([]),
            owner: Some(owner()),
        }
    }

    #[test]
    fn outboxes_made_one_after_the_other_never_share_an_id() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..1000 {
            let o = Outbox::default();
            let id = o.next_id();
            assert!(seen.insert(id), "id {id} handed out twice");
            assert!(id > 1, "ids restart at 1");
            assert!(id < 1 << 53, "id {id} is not an exact JSON integer");
        }
        // A later run (here: a later outbox) starts above every earlier id.
        let a = Outbox::default();
        let first_a = a.next_id();
        for _ in 0..100 {
            a.next_id();
        }
        let b = Outbox::default();
        assert!(b.next_id() > first_a + 100);
    }

    #[test]
    fn an_oversize_batch_is_fatal_not_retried() {
        let canonical = br#"[{"at":1,"k":"x"}]"#;
        let sig = [7u8; 64];
        let len = events_text(1, 2, canonical, &sig).unwrap().len();
        assert!(fits_message(1, 2, canonical, len).is_ok());
        assert!(matches!(
            fits_message(1, 2, canonical, len - 1),
            Err(SendError::Fatal(_))
        ));
        let big = format!("[\"{}\"]", "a".repeat(saiife_wire::events::MAX_MSG_BYTES));
        assert!(matches!(
            fits_message(1, 2, big.as_bytes(), saiife_wire::events::MAX_MSG_BYTES),
            Err(SendError::Fatal(_))
        ));
    }

    #[test]
    fn outbox_answer_needs_current_id_and_to() {
        let o = Outbox::default();
        let (a, b) = (o.next_id(), o.next_id());
        assert!(b > a);
        assert!(!o.answer(a, Answer::Ok(5), &owner()), "nothing pending");
        let mut rx = o.put(pending(a, 5));
        assert_eq!(o.pending(), Some(pending(a, 5)));
        assert!(!o.answer(b, Answer::Ok(5), &owner()), "another id");
        assert!(!o.answer(b, Answer::Later(5), &owner()), "another id");
        assert!(!o.answer(a, Answer::Ok(4), &owner()), "another to");
        assert!(!o.answer(a, Answer::Ok(6), &owner()), "another to");
        assert!(rx.try_recv().is_err());
        assert!(o.answer(a, Answer::Ok(5), &owner()));
        assert_eq!(rx.try_recv(), Ok(Answer::Ok(5)));
        assert_eq!(o.pending(), None);
        assert!(!o.answer(a, Answer::Ok(5), &owner()), "answered once only");
        // A newer batch replaces the pending one: the older waiter hears
        // nothing and its id no longer counts.
        let mut old = o.put(pending(a, 5));
        let mut new = o.put(pending(b, 9));
        assert!(matches!(
            old.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(!o.answer(a, Answer::Later(3), &owner()));
        assert!(o.answer(b, Answer::Later(3), &owner()));
        assert_eq!(new.try_recv(), Ok(Answer::Later(3)));
        // `clear` drops only its own batch.
        let _rx = o.put(pending(b, 9));
        o.clear(a);
        assert!(o.pending().is_some());
        o.clear(b);
        assert_eq!(o.pending(), None);
    }

    /// Tokio's (paused) time as the transport's clock.
    struct PausedClock(tokio::time::Instant);

    impl Clock for PausedClock {
        fn now(&self) -> Duration {
            self.0.elapsed()
        }
        fn sleep(
            &self,
            d: Duration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
            Box::pin(tokio::time::sleep(d))
        }
    }

    #[derive(Default)]
    struct NoteHost(Mutex<Vec<Record>>);

    impl Host for NoteHost {
        fn new_forward_record(&self, input: &str) -> Record {
            rec(json!({"kind": "forward", "tool": "forward", "input": input,
                "project": "", "decision": "allow"}))
        }
        fn append_forward_record(&self, rec: Record) {
            self.0.lock().unwrap().push(rec);
        }
        fn notify_forward_failing(&self, _target: &str, _summary: &str) {}
        fn activity_owner(&self) -> Option<ActivityOwner> {
            Some(owner())
        }
    }

    struct Hub {
        t: HubTransport,
        o: Arc<Outbox>,
        host: Arc<NoteHost>,
    }

    fn hub() -> Hub {
        let o = Arc::new(Outbox::default());
        let host = Arc::new(NoteHost::default());
        let dyn_host: Arc<dyn Host> = host.clone();
        let t = HubTransport::new(
            Arc::clone(&o),
            Arc::downgrade(&dyn_host),
            "hub".into(),
            Arc::new(PausedClock(tokio::time::Instant::now())),
        )
        .with_unix_now(|| NOW);
        Hub { t, o, host }
    }

    impl Hub {
        /// Sends `lines`, the hub answering the batch with `f`.
        async fn send_answered(
            &self,
            lines: &[Bytes],
            f: impl FnOnce(&Pending) -> Answer,
        ) -> (Result<(), SendError>, Pending) {
            let send = self.t.send(lines);
            tokio::pin!(send);
            loop {
                if let Some(p) = self.o.pending() {
                    assert!(self.o.answer(p.id, f(&p), &owner()));
                    return (send.await, p);
                }
                // A send that ends without handing over a batch fails the
                // test instead of leaving this loop spinning.
                tokio::select! {
                    biased;
                    r = &mut send => panic!("the send ended without a batch: {r:?}"),
                    _ = tokio::task::yield_now() => {}
                }
            }
        }

        async fn send_ok(&self, lines: &[Bytes]) -> Pending {
            let (r, p) = self.send_answered(lines, |p| Answer::Ok(p.to)).await;
            assert_eq!(r, Ok(()));
            assert_eq!(self.o.pending(), None);
            p
        }
    }

    fn denies(from: u64, n: u64) -> Vec<Bytes> {
        (from..from + n).map(|s| deny_at(s, TS)).collect()
    }

    fn parked(seq: u64) -> Bytes {
        line(approval(
            json!({"seq": seq, "action": "created", "decision": "ask"}),
        ))
    }

    fn wait(after: Duration, wake_on_append: bool) -> Result<(), SendError> {
        Err(SendError::Wait {
            after,
            wake_on_append,
        })
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[tokio::test(start_paused = true)]
    async fn hub_transport_holds_then_sends_urgent_at_once() {
        let h = hub();
        assert_eq!(h.t.max_batch(), (256, 1 << 20));
        assert!(h.t.start_at_end());
        // The first batch goes at once.
        let p = h.send_ok(&denies(1, 2)).await;
        assert_eq!((p.from, p.to), (1, 2));
        assert_eq!(
            p.canonical,
            saiife_wire::events::canonical_items(&p.items).unwrap()
        );
        // A small batch without an approval waits out the flush interval,
        // woken early by appends; nothing goes to the outbox meanwhile.
        tokio::time::advance(MINUTE).await;
        assert_eq!(h.t.send(&denies(3, 1)).await, wait(4 * MINUTE, true));
        assert_eq!(h.o.pending(), None);
        // An approval goes at once.
        let p = h.send_ok(&[deny_at(3, TS), parked(4)]).await;
        assert_eq!(p.to, 4);
        assert_eq!(p.items.as_array().unwrap().len(), 2);
        // So does a full batch (256 lines).
        tokio::time::advance(MINUTE).await;
        let p = h.send_ok(&denies(5, 256)).await;
        assert_eq!(p.to, 260);
        // An empty batch is held like any other, then sent (no seq gaps).
        let allow = line(json!({"seq": 261, "decision": "allow"}));
        tokio::time::advance(MINUTE).await;
        assert_eq!(
            h.t.send(std::slice::from_ref(&allow)).await,
            wait(4 * MINUTE, true)
        );
        tokio::time::advance(4 * MINUTE).await;
        let p = h.send_ok(&[allow]).await;
        assert_eq!((p.from, p.to, p.items.clone()), (261, 261, json!([])));
        // Lines without a seq: nothing to send, done.
        assert_eq!(h.t.send(&[Bytes::from_static(b"junk")]).await, Ok(()));
        assert_eq!(h.o.pending(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn hub_transport_no_answer_backs_off_5_10_20_40_60_min() {
        let h = hub();
        let lines = denies(1, 1);
        for mins in [5, 10, 20, 40, 60, 60, 60] {
            let start = tokio::time::Instant::now();
            assert_eq!(h.t.send(&lines).await, wait(mins * MINUTE, false));
            assert_eq!(start.elapsed(), ANSWER_WAIT);
            // The link no longer sends a batch nobody waits for.
            assert_eq!(h.o.pending(), None);
        }
        // Any answer resets the backoff; the resend is not held.
        let (r, _) = h.send_answered(&lines, |_| Answer::Later(7)).await;
        assert_eq!(r, wait(Duration::from_secs(7), false));
        assert_eq!(h.t.send(&lines).await, wait(5 * MINUTE, false));
        assert_eq!(h.t.send(&lines).await, wait(10 * MINUTE, false));
        h.send_ok(&lines).await;
        assert_eq!(h.t.send(&denies(2, 1)).await, wait(5 * MINUTE, true));
        tokio::time::advance(5 * MINUTE).await;
        assert_eq!(h.t.send(&denies(2, 1)).await, wait(5 * MINUTE, false));
    }

    #[test]
    fn outbox_serves_and_acks_a_batch_only_for_its_owner() {
        let o = Outbox::default();
        let bob = ActivityOwner {
            user: "bob".into(),
            uid: 1001,
            ..owner()
        };
        let resealed = ActivityOwner {
            since: 7,
            ..owner()
        };
        let with_sid = ActivityOwner {
            sid: Some("S-1-5-21-1".into()),
            ..owner()
        };
        let a = o.next_id();
        let p = pending(a, 5);
        assert!(p.is_for(&owner()));
        for other in [&bob, &resealed, &with_sid] {
            assert!(!p.is_for(other), "{other:?}");
        }
        // Built with no owner: for nobody.
        assert!(!Pending {
            owner: None,
            ..pending(a, 5)
        }
        .is_for(&owner()));
        // Another owner's link is not served the batch: it is dropped and
        // its transport rebuilds it.
        let mut rx = o.put(pending(a, 5));
        assert_eq!(o.pending_for(&owner()), Some(pending(a, 5)));
        assert_eq!(o.pending_for(&resealed), None);
        assert_eq!(rx.try_recv(), Ok(Answer::Rebuild));
        assert_eq!(o.pending(), None);
        // Another owner's ack acks nothing: the batch is dropped and its
        // transport rebuilds it.
        let mut rx = o.put(pending(a, 5));
        assert!(!o.answer(a, Answer::Ok(5), &bob));
        assert_eq!(rx.try_recv(), Ok(Answer::Rebuild));
        assert_eq!(o.pending(), None);
        let mut rx = o.put(pending(a, 5));
        assert!(!o.answer(a, Answer::Later(3), &with_sid));
        assert_eq!(rx.try_recv(), Ok(Answer::Rebuild));
        // An answer that does not fit the batch changes nothing.
        let mut rx = o.put(pending(a, 5));
        assert!(!o.answer(a, Answer::Ok(4), &bob));
        assert!(rx.try_recv().is_err());
        // Rebuild is never an answer.
        assert!(!o.answer(a, Answer::Rebuild, &owner()));
        assert!(rx.try_recv().is_err());
        assert_eq!(o.pending(), Some(pending(a, 5)));
        assert!(o.answer(a, Answer::Ok(5), &owner()));
        assert_eq!(rx.try_recv(), Ok(Answer::Ok(5)));
    }

    #[tokio::test(start_paused = true)]
    async fn hub_transport_rebuilds_a_batch_of_another_owner_at_once() {
        let h = hub();
        let lines = denies(1, 1);
        let bob = ActivityOwner {
            user: "bob".into(),
            uid: 1001,
            ..owner()
        };
        // The first send's batch is built for the host's owner.
        let send = h.t.send(&lines);
        tokio::pin!(send);
        let p = loop {
            if let Some(p) = h.o.pending() {
                break p;
            }
            tokio::select! {
                biased;
                r = &mut send => panic!("the send ended without a batch: {r:?}"),
                _ = tokio::task::yield_now() => {}
            }
        };
        assert_eq!(p.owner, Some(owner()));
        // Another owner's link: not served, and the send ends at once
        // (no answer wait) to be read again.
        let start = tokio::time::Instant::now();
        assert_eq!(h.o.pending_for(&bob), None);
        assert_eq!(send.await, wait(Duration::ZERO, false));
        assert_eq!(start.elapsed(), Duration::ZERO);
        // The resend is built again (a new id) and not held.
        let q = h.send_ok(&lines).await;
        assert!(q.id > p.id);
        assert_eq!((q.from, q.to, q.owner), (1, 1, Some(owner())));
    }

    #[test]
    fn nothing_from_before_the_owner_is_an_event() {
        let ts = ts_unix(TS).unwrap();
        let since = |s: u64| ActivityOwner {
            since: s,
            ..owner()
        };
        let records = [
            json!({"kind": "guard", "decision": "deny", "pack": "core.git",
                "rule": FORCE_PUSH, "rule_id": "force-push"}),
            approval(json!({"action": "created", "decision": "ask"})),
            json!({"kind": "lockdown", "action": "on"}),
            json!({"kind": "forward", "event": "failing", "target": "siem"}),
        ];
        for r in &records {
            // At the owner's `since` (same second): an event.
            assert!(
                matches!(map_with(r.clone(), Some(&since(ts))), Mapped::Item(_)),
                "{r}"
            );
            // A second before: not an event, and not counted as dropped.
            assert_eq!(
                map_with(r.clone(), Some(&since(ts + 1))),
                Mapped::NotEvent,
                "{r}"
            );
            // No owner: nothing at all.
            assert_eq!(map_with(r.clone(), None), Mapped::NotEvent, "{r}");
            // A bad ts under an owner is still dropped (counted).
            let mut bad = r.clone();
            bad["ts"] = json!("yesterday");
            assert_eq!(map_with(bad, Some(&since(ts + 1))), Mapped::Dropped, "{r}");
        }
        // In a batch: the old records are neither items nor drops.
        let lines: Vec<Bytes> = records
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let mut r = r.clone();
                r["seq"] = json!(i + 1);
                line(r)
            })
            .collect();
        let b = build_batch(&lines, "hub", NOW, Some(&since(ts + 1))).unwrap();
        assert_eq!((b.from, b.to, b.items, b.dropped), (1, 4, json!([]), 0));
    }

    #[tokio::test(start_paused = true)]
    async fn hub_transport_later_waits_after() {
        let h = hub();
        let lines = denies(1, 1);
        for (after, secs) in [(90, 90), (0, 1), (1, 1), (3600, 3600), (u64::MAX, 3600)] {
            let (r, p) = h.send_answered(&lines, |_| Answer::Later(after)).await;
            assert_eq!(r, wait(Duration::from_secs(secs), false), "{after}");
            assert_eq!(p.to, 1);
            assert_eq!(h.o.pending(), None);
        }
        // The same batch again, not held by the flush interval.
        let p = h.send_ok(&lines).await;
        assert_eq!(p.to, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_items_write_one_local_note() {
        let h = hub();
        let secret = "zqSECRET-/home/u/.env";
        let bad = |seq: u64| {
            line(json!({"seq": seq, "decision": "deny", "ts": secret,
                "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push", "reason": secret}))
        };
        let lines = vec![deny_at(1, TS), bad(2), bad(3)];
        // Unanswered, then resent: still one note for the batch.
        assert_eq!(h.t.send(&lines).await, wait(5 * MINUTE, false));
        let p = h.send_ok(&lines).await;
        assert_eq!(p.items.as_array().unwrap().len(), 1);
        let notes = h.host.0.lock().unwrap().clone();
        assert_eq!(notes.len(), 1);
        let n = &notes[0];
        assert_eq!(n.kind.as_deref(), Some("forward"));
        assert_eq!(n.extra["event"], "activity_dropped");
        assert_eq!(n.extra["target"], "hub");
        assert_eq!(n.extra["count"], 2);
        assert_eq!(n.reason.as_deref(), Some(DROPPED_REASON));
        let text = serde_json::to_string(n).unwrap();
        assert!(!text.contains("zqSECRET"), "{text}");
        // Nothing dropped: no note. The next batch with drops: its own note.
        tokio::time::advance(HOLD).await;
        h.send_ok(&denies(4, 1)).await;
        assert_eq!(h.host.0.lock().unwrap().len(), 1);
        tokio::time::advance(HOLD).await;
        h.send_ok(&[bad(5)]).await;
        let notes = h.host.0.lock().unwrap().clone();
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[1].extra["count"], 1);
        // The note is not an event of its own target.
        assert_eq!(
            to_activity(&notes[1], "hub", Some(&owner())),
            Mapped::NotEvent
        );
    }

    /// TR1-2: a batch is at most 256 lines, so its message stays under the
    /// hub's limit even when every item is the longest valid one.
    #[test]
    fn full_batch_of_longest_items_fits_the_message_limit() {
        let rule = format!("container.docker/{}", "x".repeat(64));
        let reason = saiife_wire::events::RULES_REASONS
            .iter()
            .max_by_key(|r| r.len())
            .unwrap();
        let max = MAX_REQUEST;
        let candidates = [
            json!({"kind": "guard_denied", "at": HOUR, "count": 1_000_000,
                "attrs": {"rule": rule, "agent": "gemini"}}),
            json!({"kind": "approval_parked", "at": MIN, "count": 1,
                "attrs": {"request": max, "class": "secret:sensitive", "source": "connector"}}),
            json!({"kind": "approval_decided", "at": MIN, "count": 1,
                "attrs": {"request": max, "outcome": "approved", "via": "local", "touch": false}}),
            json!({"kind": "shield_refused", "at": MIN, "count": 1_000_000,
                "attrs": {"via": "local", "touch": false}}),
            json!({"kind": "rules_loosen_accepted", "at": MIN, "count": 1,
                "attrs": {"seq": max, "pending_loosen": 10_000, "reason": reason}}),
            json!({"kind": "box_landed", "at": MIN, "count": 1,
                "attrs": {"outcome": "rejected"}}),
        ];
        let longest = candidates
            .iter()
            .inspect(|c| assert_eq!(validate_item(c, NOW), Ok(()), "{c}"))
            .max_by_key(|c| {
                saiife_wire::events::canonical_items(&json!([c]))
                    .unwrap()
                    .len()
            })
            .unwrap();
        let items = Value::Array(vec![longest.clone(); MAX_ITEMS]);
        let canonical = saiife_wire::events::canonical_items(&items).unwrap();
        let text = events_text(max, max, &canonical, &[0xff; 64]).unwrap();
        assert!(
            text.len() <= saiife_wire::events::MAX_MSG_BYTES,
            "{} bytes",
            text.len()
        );
        // The text is the contract's message, `items` byte for byte.
        let v: Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.len(), 6);
        for k in ["t", "v", "from", "to", "items", "sig"] {
            assert!(keys.contains(&k), "{k}");
        }
        assert_eq!(v["items"], items);
        assert!(text.contains(std::str::from_utf8(&canonical).unwrap()));
    }
}
