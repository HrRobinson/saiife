//! The `events` contract (link -> hub `events`; v1 contract 2026-12-09
//! section 1, v2 contract 2026-12-14 section 8): the signing domains, the signed
//! messages, the canonical item bytes and the item vocabulary exactly as the
//! hub accepts it. Fail closed: anything outside the vocabulary is refused.

use crate::WireError;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Domain of the machine key's signature over [`events_msg`].
pub const EVENTS_DOMAIN: &[u8] = b"saiife-events-v1\n";

/// Domain of the machine key's signature over [`events_msg_v2`].
pub const EVENTS_DOMAIN_V2: &[u8] = b"saiife-events-v2\n";

/// Most items in one batch.
pub const MAX_ITEMS: usize = 256;
/// Largest `events` message text the hub accepts.
pub const MAX_MSG_BYTES: usize = 65_536;

/// Built-in guard pack ids (contract 1.3).
pub const BUILTIN_PACKS: &[&str] = &[
    "cloud.aws",
    "cloud.azure",
    "cloud.gcloud",
    "container.docker",
    "container.k8s",
    "core.filesystem",
    "core.git",
    "core.lock",
    "core.process",
    "core.secrets",
    "core.self",
    "db.mongo",
    "db.mysql",
    "db.postgres",
    "iac.terraform",
];

/// Touch class names (contract 1.3).
pub const TOUCH_CLASSES: &[&str] = &[
    "land",
    "push_protected",
    "deploy",
    "secret:sensitive",
    "egress:external",
    "touch_enrol",
    "touch_remove",
    "touch_test",
    "steer",
    "blind:release",
    "blind:reveal",
    "blind:keys",
    "blind:loosen",
    "blind:approve",
    "blind:name",
    "blind:show",
    "ask",
    "rules_loosen",
];

/// Account-rule refusal reasons (contract 2.4).
pub const RULES_REASONS: &[&str] = &[
    "hub_refused",
    "bad_signature",
    "threshold",
    "web_loosening",
    "chain_mismatch",
    "bad_seq",
    "bad_prev",
    "bad_window",
    "bundle_hash",
    "bundle_invalid",
    "compile_failed",
    "min_saiife",
    "internal",
];

const MAX_SAFE: u64 = (1 << 53) - 1;

pub(crate) fn push_len8(v: &mut Vec<u8>, field: &[u8], what: &str) -> Result<(), WireError> {
    let n = u8::try_from(field.len())
        .map_err(|_| WireError::Malformed(format!("{what} is longer than 255 bytes")))?;
    v.push(n);
    v.extend_from_slice(field);
    Ok(())
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What the machine key signs (domain [`EVENTS_DOMAIN`]): len8(nonce) ‖
/// machine_id (32 ASCII) ‖ SHA-256(canonical_items) ‖ u64be(from) ‖
/// u64be(to).
pub fn events_msg(
    nonce: &[u8],
    machine_id: &str,
    canonical_items: &[u8],
    from: u64,
    to: u64,
) -> Result<Vec<u8>, WireError> {
    if machine_id.len() != 32 || !is_lower_hex(machine_id) {
        return Err(WireError::Malformed(
            "machine_id is 32 lowercase hex".into(),
        ));
    }
    if from > to {
        return Err(WireError::Malformed("from is after to".into()));
    }
    let mut v = Vec::with_capacity(1 + nonce.len() + 32 + 32 + 16);
    push_len8(&mut v, nonce, "nonce")?;
    v.extend_from_slice(machine_id.as_bytes());
    v.extend_from_slice(&Sha256::digest(canonical_items));
    v.extend_from_slice(&from.to_be_bytes());
    v.extend_from_slice(&to.to_be_bytes());
    Ok(v)
}

/// A batch epoch: exactly 16 lowercase hex characters.
pub fn is_epoch(s: &str) -> bool {
    s.len() == 16 && is_lower_hex(s)
}

/// A claim id: exactly 32 lowercase hex characters.
pub fn is_claim_id(s: &str) -> bool {
    s.len() == 32 && is_lower_hex(s)
}

/// What the machine key signs (domain [`EVENTS_DOMAIN_V2`]): len8(nonce) ‖
/// machine_id (32 ASCII) ‖ SHA-256(canonical_items) ‖ len8(epoch) ‖
/// u64be(n) ‖ len8(claim). `n` is `1..=2^53-1`.
pub fn events_msg_v2(
    nonce: &[u8],
    machine_id: &str,
    canonical_items: &[u8],
    epoch: &str,
    n: u64,
    claim: &str,
) -> Result<Vec<u8>, WireError> {
    if machine_id.len() != 32 || !is_lower_hex(machine_id) {
        return Err(WireError::Malformed(
            "machine_id is 32 lowercase hex".into(),
        ));
    }
    if !is_epoch(epoch) {
        return Err(WireError::Malformed("epoch is 16 lowercase hex".into()));
    }
    if !is_claim_id(claim) {
        return Err(WireError::Malformed("claim is 32 lowercase hex".into()));
    }
    if !(1..=MAX_SAFE).contains(&n) {
        return Err(WireError::Malformed("n is outside 1..=2^53-1".into()));
    }
    let mut v = Vec::with_capacity(1 + nonce.len() + 32 + 32 + 1 + 16 + 8 + 1 + 32);
    push_len8(&mut v, nonce, "nonce")?;
    v.extend_from_slice(machine_id.as_bytes());
    v.extend_from_slice(&Sha256::digest(canonical_items));
    push_len8(&mut v, epoch.as_bytes(), "epoch")?;
    v.extend_from_slice(&n.to_be_bytes());
    push_len8(&mut v, claim.as_bytes(), "claim")?;
    Ok(v)
}

fn write_value(out: &mut Vec<u8>, v: &Value) -> Result<(), WireError> {
    match v {
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                return Err(WireError::Malformed("float in items".into()));
            }
        }
        Value::String(s) => {
            if !s.bytes().all(vocab_byte) {
                return Err(WireError::Malformed("string outside the vocabulary".into()));
            }
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, x)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, &Value::String(k.clone()))?;
                out.push(b':');
                write_value(out, &m[k])?;
            }
            out.push(b'}');
        }
        Value::Null => return Err(WireError::Malformed("null in items".into())),
    }
    Ok(())
}

fn vocab_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'/' | b'-')
}

/// The `items` array as compact JSON with bytewise-sorted keys: the bytes
/// Python's `json.dumps(items, separators=(",",":"), sort_keys=True)` gives
/// for vocabulary values. Refuses a non-array, floats, null and any string
/// outside `[a-z0-9._:/-]`.
pub fn canonical_items(items: &Value) -> Result<Vec<u8>, WireError> {
    if !items.is_array() {
        return Err(WireError::Malformed("items is not an array".into()));
    }
    let mut out = Vec::new();
    write_value(&mut out, items)?;
    Ok(out)
}

fn exact_keys(m: &Map<String, Value>, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

fn str_in(v: &Value, set: &[&str]) -> bool {
    v.as_str().is_some_and(|s| set.contains(&s))
}

fn int_in(v: &Value, lo: u64, hi: u64) -> bool {
    v.as_u64().is_some_and(|n| (lo..=hi).contains(&n))
}

fn is_rule(v: &Value) -> bool {
    let Some(s) = v.as_str() else { return false };
    if s == "user" || s == "acct" {
        return true;
    }
    if BUILTIN_PACKS.contains(&s) {
        return true;
    }
    let Some((pack, rule)) = s.split_once('/') else {
        return false;
    };
    let b = rule.as_bytes();
    BUILTIN_PACKS.contains(&pack)
        && (1..=64).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

const VIA: &[&str] = &["local", "app", "web"];

/// Validates one item exactly as the hub does (contract 1.3); `now` is the
/// unix time the hub would see. The error is a fixed code naming the part.
pub fn validate_item(item: &Value, now: u64) -> Result<(), &'static str> {
    let m = item.as_object().ok_or("shape")?;
    if !exact_keys(m, &["kind", "at", "count", "attrs"]) {
        return Err("shape");
    }
    let kind = m["kind"].as_str().ok_or("kind")?;
    let (hourly, once, keys): (bool, bool, &[&str]) = match kind {
        "guard_denied" => (true, false, &["rule", "agent"]),
        "approval_parked" => (false, true, &["request", "class", "source"]),
        "approval_decided" => (false, true, &["request", "outcome", "via", "touch"]),
        "shield_release" | "shield_reveal" | "shield_loosen" | "shield_refused" => {
            (false, false, &["via", "touch"])
        }
        "box_landed" => (false, true, &["outcome"]),
        "rules_applied" | "rules_partial" | "rules_rejected" | "rules_loosen_accepted" => {
            (false, true, &["seq", "pending_loosen", "reason"])
        }
        "lockdown" => (false, true, &["on"]),
        "forward_failing" | "hub_stale" => (false, true, &[]),
        _ => return Err("kind"),
    };
    let at = m["at"].as_u64().ok_or("at")?;
    let step = if hourly { 3600 } else { 60 };
    if at % step != 0 || at < 1_600_000_000 || at > now.saturating_add(300) {
        return Err("at");
    }
    let hi = if once { 1 } else { 1_000_000 };
    if !int_in(&m["count"], 1, hi) {
        return Err("count");
    }
    let a = m["attrs"].as_object().ok_or("attrs")?;
    if !exact_keys(a, keys) {
        return Err("attrs");
    }
    let ok = match kind {
        "guard_denied" => {
            is_rule(&a["rule"]) && str_in(&a["agent"], &["claude", "codex", "gemini", "other"])
        }
        "approval_parked" => {
            int_in(&a["request"], 1, MAX_SAFE)
                && str_in(&a["class"], TOUCH_CLASSES)
                && str_in(
                    &a["source"],
                    &["guard", "connector", "box", "blind", "rules"],
                )
        }
        "approval_decided" => {
            int_in(&a["request"], 1, MAX_SAFE)
                && str_in(&a["outcome"], &["approved", "rejected", "expired"])
                && str_in(&a["via"], VIA)
                && a["touch"].is_boolean()
        }
        "box_landed" => str_in(&a["outcome"], &["landed", "rejected", "failed"]),
        "lockdown" => a["on"].is_boolean(),
        "forward_failing" | "hub_stale" => true,
        "shield_release" | "shield_reveal" | "shield_loosen" | "shield_refused" => {
            str_in(&a["via"], VIA) && a["touch"].is_boolean()
        }
        "rules_applied" | "rules_partial" | "rules_rejected" | "rules_loosen_accepted" => {
            int_in(&a["seq"], 0, MAX_SAFE)
                && int_in(&a["pending_loosen"], 0, 10_000)
                && (str_in(&a["reason"], &["none"]) || str_in(&a["reason"], RULES_REASONS))
        }
        // A kind the first match let through but this one does not know:
        // refused, never an index into a missing attr.
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("attrs")
    }
}

/// Validates a whole batch: an array of 1 to [`MAX_ITEMS`] valid items.
pub fn validate_items(items: &Value, now: u64) -> Result<(), &'static str> {
    let a = items.as_array().ok_or("items")?;
    if a.is_empty() || a.len() > MAX_ITEMS {
        return Err("items");
    }
    a.iter().try_for_each(|i| validate_item(i, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_765_280_100;
    const AT: u64 = 1_765_280_040; // minute
    const HR: u64 = 1_765_278_000; // hour

    fn it(kind: &str, at: u64, count: u64, attrs: Value) -> Value {
        json!({"kind":kind,"at":at,"count":count,"attrs":attrs})
    }
    fn ok(v: Value) {
        assert_eq!(validate_item(&v, NOW), Ok(()), "{v}");
    }
    fn bad(v: Value, code: &str) {
        assert_eq!(validate_item(&v, NOW), Err(code), "{v}");
    }

    #[test]
    fn guard_denied() {
        let a = |r: &str| json!({"rule":r,"agent":"claude"});
        ok(it("guard_denied", HR, 5, a("core.git/force-push")));
        ok(it("guard_denied", HR, 1, a("user")));
        ok(it("guard_denied", HR, 1, a("acct")));
        bad(it("guard_denied", AT, 1, a("user")), "at");
        bad(it("guard_denied", HR, 0, a("user")), "count");
        bad(it("guard_denied", HR, 1_000_001, a("user")), "count");
        bad(it("guard_denied", HR, 1, a("user.x/y")), "attrs");
        bad(it("guard_denied", HR, 1, a("acct.x/y")), "attrs");
        bad(it("guard_denied", HR, 1, a("custom.pack/x")), "attrs");
        bad(it("guard_denied", HR, 1, a("core.git/Force")), "attrs");
        bad(it("guard_denied", HR, 1, a("core.git/-x")), "attrs");
        bad(it("guard_denied", HR, 1, a("core.git/")), "attrs");
        bad(
            it(
                "guard_denied",
                HR,
                1,
                a(&format!("core.git/a{}", "b".repeat(64))),
            ),
            "attrs",
        );
        ok(it(
            "guard_denied",
            HR,
            1,
            a(&format!("core.git/a{}", "b".repeat(63))),
        ));
        bad(
            it(
                "guard_denied",
                HR,
                1,
                json!({"rule":"user","agent":"cursor"}),
            ),
            "attrs",
        );
        bad(it("guard_denied", HR, 1, json!({"rule":"user"})), "attrs");
        bad(
            it(
                "guard_denied",
                HR,
                1,
                json!({"rule":"user","agent":"other","x":1}),
            ),
            "attrs",
        );
    }

    #[test]
    fn approvals() {
        let p = json!({"request":7,"class":"deploy","source":"guard"});
        ok(it("approval_parked", AT, 1, p.clone()));
        bad(it("approval_parked", AT, 2, p), "count");
        bad(
            it(
                "approval_parked",
                AT,
                1,
                json!({"request":0,"class":"deploy","source":"guard"}),
            ),
            "attrs",
        );
        bad(
            it(
                "approval_parked",
                AT,
                1,
                json!({"request":1.0,"class":"deploy","source":"guard"}),
            ),
            "attrs",
        );
        bad(
            it(
                "approval_parked",
                AT,
                1,
                json!({"request":1,"class":"nope","source":"guard"}),
            ),
            "attrs",
        );
        bad(
            it(
                "approval_parked",
                AT,
                1,
                json!({"request":1,"class":"ask","source":"x"}),
            ),
            "attrs",
        );
        ok(it(
            "approval_parked",
            AT,
            1,
            json!({"request":(1u64<<53)-1,"class":"rules_loosen","source":"rules"}),
        ));
        bad(
            it(
                "approval_parked",
                AT,
                1,
                json!({"request":1u64<<53,"class":"ask","source":"box"}),
            ),
            "attrs",
        );
        let d = |t: Value| json!({"request":3,"outcome":"approved","via":"web","touch":t});
        ok(it("approval_decided", AT, 1, d(json!(false))));
        bad(it("approval_decided", AT, 1, d(json!("true"))), "attrs");
        bad(
            it(
                "approval_decided",
                AT,
                1,
                json!({"request":3,"outcome":"maybe","via":"web","touch":true}),
            ),
            "attrs",
        );
        bad(
            it(
                "approval_decided",
                AT,
                1,
                json!({"request":3,"outcome":"expired","via":"cli","touch":true}),
            ),
            "attrs",
        );
        bad(
            it(
                "approval_decided",
                AT,
                1,
                json!({"request":3,"outcome":"expired","via":"app"}),
            ),
            "attrs",
        );
    }

    #[test]
    fn shield_kinds() {
        for k in [
            "shield_release",
            "shield_reveal",
            "shield_loosen",
            "shield_refused",
        ] {
            ok(it(k, AT, 40, json!({"via":"local","touch":true})));
            bad(it(k, AT, 0, json!({"via":"local","touch":true})), "count");
            bad(it(k, AT, 1, json!({"via":"phone","touch":true})), "attrs");
            bad(it(k, AT, 1, json!({"via":"local","touch":1})), "attrs");
            bad(
                it(k, AT, 1, json!({"via":"local","touch":true,"name":"x"})),
                "attrs",
            );
        }
    }

    #[test]
    fn box_lockdown_flags() {
        ok(it("box_landed", AT, 1, json!({"outcome":"landed"})));
        bad(it("box_landed", AT, 1, json!({"outcome":"ok"})), "attrs");
        bad(
            it("box_landed", AT, 2, json!({"outcome":"landed"})),
            "count",
        );
        ok(it("lockdown", AT, 1, json!({"on":true})));
        bad(it("lockdown", AT, 1, json!({"on":"yes"})), "attrs");
        bad(it("lockdown", AT, 1, json!({})), "attrs");
        for k in ["forward_failing", "hub_stale"] {
            ok(it(k, AT, 1, json!({})));
            bad(it(k, AT, 1, json!({"on":true})), "attrs");
            bad(it(k, AT, 2, json!({})), "count");
        }
    }

    #[test]
    fn rules_kinds() {
        for k in [
            "rules_applied",
            "rules_partial",
            "rules_rejected",
            "rules_loosen_accepted",
        ] {
            let a = |s: u64, p: u64, r: &str| json!({"seq":s,"pending_loosen":p,"reason":r});
            ok(it(k, AT, 1, a(0, 0, "none")));
            ok(it(k, AT, 1, a(12, 10_000, "web_loosening")));
            bad(it(k, AT, 1, a(1, 10_001, "none")), "attrs");
            bad(it(k, AT, 1, a(1, 0, "oops")), "attrs");
            bad(it(k, AT, 1, a(1, 0, "")), "attrs");
            bad(it(k, AT, 1, a(1u64 << 53, 0, "none")), "attrs");
            bad(
                it(
                    k,
                    AT,
                    1,
                    json!({"seq":-1,"pending_loosen":0,"reason":"none"}),
                ),
                "attrs",
            );
            bad(
                it(k, AT, 1, json!({"seq":1,"pending_loosen":0,"reason":null})),
                "attrs",
            );
            bad(it(k, AT, 3, a(1, 0, "none")), "count");
        }
    }

    #[test]
    fn envelope() {
        let a = json!({"on":true});
        bad(it("nope", AT, 1, a.clone()), "kind");
        bad(it("lockdown", AT + 1, 1, a.clone()), "at");
        bad(it("lockdown", 1_599_999_960, 1, a.clone()), "at");
        ok(it("lockdown", (NOW + 300) / 60 * 60, 1, a.clone()));
        bad(
            it("lockdown", (NOW + 300) / 60 * 60 + 60, 1, a.clone()),
            "at",
        );
        bad(json!({"kind":"lockdown","at":AT,"count":1}), "shape");
        bad(
            json!({"kind":"lockdown","at":AT,"count":1,"attrs":{"on":true},"x":1}),
            "shape",
        );
        bad(
            json!({"kind":"lockdown","at":(AT as f64),"count":1,"attrs":{"on":true}}),
            "at",
        );
        bad(
            json!({"kind":"lockdown","at":AT,"count":1.0,"attrs":{"on":true}}),
            "count",
        );
        bad(
            json!({"kind":"lockdown","at":AT,"count":"1","attrs":{"on":true}}),
            "count",
        );
        bad(json!("x"), "shape");
    }

    #[test]
    fn batches() {
        let one = it("lockdown", AT, 1, json!({"on":false}));
        assert_eq!(
            validate_items(&Value::Array(vec![one.clone(); 1]), NOW),
            Ok(())
        );
        assert_eq!(
            validate_items(&Value::Array(vec![one.clone(); 256]), NOW),
            Ok(())
        );
        assert_eq!(
            validate_items(&Value::Array(vec![one.clone(); 257]), NOW),
            Err("items")
        );
        assert_eq!(validate_items(&json!({}), NOW), Err("items"));
        assert_eq!(
            validate_items(&json!([one, {"kind":"x"}]), NOW),
            Err("shape")
        );
    }

    #[test]
    fn empty_items_are_invalid() {
        assert_eq!(validate_items(&json!([]), NOW), Err("items"));
    }

    #[test]
    fn a_bare_builtin_pack_is_a_rule() {
        let a = |r: &str| json!({"rule":r,"agent":"claude"});
        for p in BUILTIN_PACKS {
            ok(it("guard_denied", HR, 1, a(p)));
        }
        for r in [
            "core.unknown",
            "core.git/",
            "acct.x",
            "user.x",
            "core.git\n",
            "Core.git",
            "",
        ] {
            bad(it("guard_denied", HR, 1, a(r)), "attrs");
        }
    }

    #[test]
    fn epoch_and_claim_id_are_strict() {
        assert!(is_epoch("00112233aabbccdd"));
        assert!(is_claim_id("0123456789abcdef0123456789abcdef"));
        for e in [
            "00112233AABBCCDD",
            "00112233aabbccd",
            "00112233aabbccdde",
            "00112233aabbccd\n",
            "00112233aabbccdg",
            "",
        ] {
            assert!(!is_epoch(e), "{e:?}");
        }
        for c in [
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcde\n",
            "0123456789abcdef0123456789abcdeg",
            "",
        ] {
            assert!(!is_claim_id(c), "{c:?}");
        }
    }

    #[test]
    fn canonical_rules() {
        let c = canonical_items(&json!([{"b":1,"a":[true,false],"c":"x.y/z-1:2_3"}])).unwrap();
        assert_eq!(c, br#"[{"a":[true,false],"b":1,"c":"x.y/z-1:2_3"}]"#);
        assert!(canonical_items(&json!([1.5])).is_err());
        assert!(canonical_items(&json!({"a":1})).is_err());
        assert!(canonical_items(&json!(["A"])).is_err());
        assert!(canonical_items(&json!(["a\"b"])).is_err());
        assert!(canonical_items(&json!(["é"])).is_err());
        assert!(canonical_items(&json!([null])).is_err());
        assert_eq!(canonical_items(&json!([])).unwrap(), b"[]");
    }
}
