//! The activity timeline, machine side (plan T-R1, contract 2026-12-09
//! section 1.3): audit records mapped to content-free activity items, the
//! in-batch roll-up (TR1-2) and the privacy filter.
//!
//! Privacy is by construction: an item is built only from fixed labels
//! (string literals in this file), integers, booleans and a built-in
//! `<pack>/<rule>` whose pack is in [`BUILTIN_PACKS`] and whose rule id
//! passes a strict check. No record string (command, path, project, user,
//! service, dataset, column, reason, label, ...) is ever copied into an
//! item. Every item is re-validated with
//! [`saiife_wire::events::validate_item`] before it leaves (TR1-5); a
//! record of an event kind that cannot be expressed in the vocabulary is
//! dropped and counted, never approximated with free text.

use bytes::Bytes;
use saiife_audit::{DecisionKind, Record};
use saiife_wire::events::{validate_item, BUILTIN_PACKS, MAX_ITEMS};
use serde_json::{Map, Value};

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
/// built-in `<pack>/<rule>`, else `user` (R-A3, R-A4).
fn rule_label(pack: Option<&str>, rule: Option<&str>) -> String {
    match pack {
        Some(p) if p.starts_with("acct.") => "acct".to_string(),
        Some(p) if BUILTIN_PACKS.contains(&p) => match rule {
            Some(r) if is_rule_id(r) => format!("{p}/{r}"),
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
        Some(k) => matches!(k, "approval" | "box" | "lockdown" | "forward" | "workspace"),
    }
}

/// The activity item of one record (contract 1.3). `own_target` is the hub
/// target's own name: its `forward` records are not events.
pub fn to_activity(rec: &Record, own_target: &str) -> Mapped {
    let kind = rec.kind();
    // First what is an event at all, then its time (a bad `ts` drops only
    // an event).
    let event = match kind {
        "guard" => rec.decision == DecisionKind::Deny,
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
        _ => false,
    };
    if !event {
        return Mapped::NotEvent;
    }
    let Some(t) = ts_unix(&rec.ts) else {
        return Mapped::Dropped;
    };
    let minute = t - t % 60;
    match kind {
        "guard" => Mapped::Item(Item::new(
            "guard_denied",
            t - t % 3600,
            vec![
                (
                    "rule",
                    AttrVal::Str(rule_label(rec.pack.as_deref(), rec.rule.as_deref())),
                ),
                ("agent", AttrVal::label(agent_label(&rec.agent))),
            ],
        )),
        "approval" => approval(rec, minute),
        "box" => box_land(rec, minute),
        "lockdown" => lockdown(extra_str(rec, "action") == Some("on"), minute),
        "workspace" => lockdown(true, minute),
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
pub fn build_batch(lines: &[Bytes], own_target: &str, now: u64) -> Option<Built> {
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
                match to_activity(&rec, own_target) {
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

    fn raw(v: Value) -> Value {
        let mut base = json!({
            "v": 2, "ts": TS, "agent": "claude", "project": "/home/u/secret-proj",
            "tool": "Bash", "input": "rm -rf /home/u/secret-proj", "decision": "allow",
            "saiife": "1.0.0",
        });
        for (k, x) in v.as_object().unwrap() {
            base[k] = x.clone();
        }
        base
    }

    fn rec(v: Value) -> Record {
        serde_json::from_value(raw(v)).unwrap()
    }

    fn map(v: Value) -> Mapped {
        to_activity(&rec(v), "hub")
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
            "pack": "core.git", "rule": "force-push", "reason": "pushes over history"}));
        assert_eq!(
            v,
            json!({"kind": "guard_denied", "at": HOUR, "count": 1,
                "attrs": {"rule": "core.git/force-push", "agent": "claude"}})
        );
        // A v1 line without `kind` is a guard record.
        let v = item(json!({"decision": "deny", "pack": "db.postgres", "rule": "drop-db"}));
        assert_eq!(v["attrs"]["rule"], "db.postgres/drop-db");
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
        }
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
            "rule": "force-push"}),
        )
    }

    #[test]
    fn rollup_sums_same_hour_rule_agent() {
        let lines = vec![
            deny_at(1, "2025-12-09T11:01:00.000Z"),
            deny_at(2, "2025-12-09T11:34:56.789Z"),
            deny_at(3, "2025-12-09T11:59:59.999Z"),
        ];
        let b = build_batch(&lines, "hub", NOW).unwrap();
        assert_eq!(
            b.items,
            json!([{"kind": "guard_denied", "at": HOUR, "count": 3,
                "attrs": {"rule": "core.git/force-push", "agent": "claude"}}])
        );
        assert!(!b.urgent);
        let mut lines = lines;
        lines.push(deny_at(4, "2025-12-09T10:59:59.000Z"));
        lines.push(line(json!({"seq": 5, "decision": "deny", "agent": "codex",
            "pack": "core.git", "rule": "force-push"})));
        let b = build_batch(&lines, "hub", NOW).unwrap();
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
        let b = build_batch(&lines, "hub", NOW).unwrap();
        assert_eq!((b.from, b.to), (10, 13));
        assert_eq!(b.items, json!([]));
        // The unparsable approval line counts as dropped.
        assert_eq!(b.dropped, 1);
    }

    #[test]
    fn no_seq_lines_give_none() {
        assert_eq!(build_batch(&[], "hub", NOW), None);
        let lines = vec![
            line(json!({"decision": "deny"})),
            Bytes::from_static(b"not json"),
            Bytes::from_static(b"{\"kind\": \"approval\"}"),
        ];
        assert_eq!(build_batch(&lines, "hub", NOW), None);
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
        let b = build_batch(&lines, "hub", NOW).unwrap();
        assert_eq!((b.from, b.to, b.dropped), (1, 4, 2));
    }

    #[test]
    fn approvals_make_a_batch_urgent_and_invalid_items_are_dropped() {
        let mut created = approval(json!({"action": "created"}));
        created["seq"] = json!(1);
        let b = build_batch(&[line(created)], "hub", NOW).unwrap();
        assert!(b.urgent);
        assert_eq!(b.items.as_array().unwrap().len(), 1);
        // From the future (beyond now + 300) or before 1600000000: dropped.
        let lines = vec![
            deny_at(1, "2030-01-01T00:00:00.000Z"),
            deny_at(2, "2001-01-01T00:00:00.000Z"),
            deny_at(3, "2001-01-01T00:10:00.000Z"),
        ];
        let b = build_batch(&lines, "hub", NOW).unwrap();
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
            "v": 2, "seq": seq, "saiife": "1.0.0",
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
            let b = build_batch(&lines, "hub-own", NOW).expect("lines have a seq");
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
            assert_eq!(validate_items(&b.items, NOW), Ok(()), "case {case}: {text}");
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
}
