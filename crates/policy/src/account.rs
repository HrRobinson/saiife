//! The account rule bundle (contract §2.6, R-R1): the signed rule set as
//! canonical JSON, its merge into the local config and the item-wise
//! tighten/loosen classification (AR-5).
//!
//! The canonical form is byte-identical to the hub's `canonicalize`: five
//! top-level keys, sorted keys, compact, serde_json string escaping.

use crate::effective::canonical_json;
use crate::system::{SameUser, SystemConfig};
use crate::userpacks::UserPackFile;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

/// The largest canonical bundle.
pub const MAX_BUNDLE_BYTES: usize = 262_144;
const MAX_TEXT_BYTES: usize = 65_536;
const MAX_GUARD_ENTRIES: usize = 64;
const MAX_PACKS: usize = 32;
const MAX_SECONDS: u64 = 86_400;

/// A bundle as the machine applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// Kept as validated text (`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`) so the
    /// canonical form keeps leading zeros like the hub's; compare with
    /// [`too_new`].
    pub min_saiife: String,
    pub packs: BTreeSet<String>,
    pub ask: BTreeSet<String>,
    pub timeout: Option<u64>,
    pub grant_ttl: Option<u64>,
    pub same_user: Option<SameUser>,
    pub acct_packs: BTreeMap<String, String>,
}

impl Bundle {
    /// Nothing set, any version may apply it.
    pub fn empty() -> Bundle {
        Bundle {
            min_saiife: "0.0.0".to_string(),
            packs: BTreeSet::new(),
            ask: BTreeSet::new(),
            timeout: None,
            grant_ttl: None,
            same_user: None,
            acct_packs: BTreeMap::new(),
        }
    }
}

/// The field of the bundle that is wrong (the hub's `BadBundle.field`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleError {
    pub field: &'static str,
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid rule bundle: {}", self.field)
    }
}

impl std::error::Error for BundleError {}

fn err<T>(field: &'static str) -> Result<T, BundleError> {
    Err(BundleError { field })
}

fn lower_digit(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn digit_dash(b: u8) -> bool {
    lower_digit(b) || b == b'-'
}

/// `acct.` + 1..=48 of `[a-z0-9-]`, not starting with `-`.
pub fn valid_acct_pack_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("acct.") else {
        return false;
    };
    (1..=48).contains(&rest.len()) && rest.bytes().next().is_some_and(lower_digit) && {
        rest.bytes().all(digit_dash)
    }
}

/// `[a-z][a-z0-9]*\.[a-z0-9][a-z0-9-]{0,47}`, not `user.` or `acct.`.
fn builtin_ok(v: &str) -> bool {
    if v.starts_with("user.") || v.starts_with("acct.") {
        return false;
    }
    let Some((ns, name)) = v.split_once('.') else {
        return false;
    };
    ns.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && ns.bytes().all(lower_digit)
        && (1..=48).contains(&name.len())
        && name.bytes().next().is_some_and(lower_digit)
        && name.bytes().all(digit_dash)
}

fn rule_ok(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes().next().is_some_and(lower_digit)
        && v.bytes().all(digit_dash)
}

fn ask_ok(v: &str) -> bool {
    match v.split_once('/') {
        Some((pack, rule)) => (builtin_ok(pack) || valid_acct_pack_id(pack)) && rule_ok(rule),
        None => false,
    }
}

fn parse_min(s: &str) -> Option<(u16, u16, u16)> {
    let mut it = s.split('.');
    let mut part = || {
        let p = it.next()?;
        ((1..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u16>().ok())
            .flatten()
    };
    let t = (part()?, part()?, part()?);
    it.next().is_none().then_some(t)
}

fn object<'a>(
    v: &'a Value,
    allowed: &[&str],
    field: &'static str,
) -> Result<&'a Map<String, Value>, BundleError> {
    match v {
        Value::Object(m) if m.keys().all(|k| allowed.contains(&k.as_str())) => Ok(m),
        _ => err(field),
    }
}

fn id_set(
    v: Option<&Value>,
    field: &'static str,
    ok: fn(&str) -> bool,
) -> Result<BTreeSet<String>, BundleError> {
    let Some(v) = v else {
        return Ok(BTreeSet::new());
    };
    let Value::Array(items) = v else {
        return err(field);
    };
    let mut out = BTreeSet::new();
    for x in items {
        match x.as_str() {
            Some(s) if ok(s) => {
                out.insert(s.to_string());
            }
            _ => return err(field),
        }
    }
    // Counted after de-duplication (contract §2.6).
    if out.len() > MAX_GUARD_ENTRIES {
        return err(field);
    }
    Ok(out)
}

fn seconds(v: &Value, field: &'static str) -> Result<u64, BundleError> {
    match v {
        Value::Number(n) => match n.as_u64() {
            Some(s) if (1..=MAX_SECONDS).contains(&s) => Ok(s),
            _ => err(field),
        },
        _ => err(field),
    }
}

/// Validates a bundle object as the hub's `canonicalize` does: `guard`,
/// `approval`, `pack` and the two guard lists default to empty; `version` and
/// `min_saiife` are required.
pub fn parse_bundle_value(v: &Value) -> Result<Bundle, BundleError> {
    let top = object(
        v,
        &["version", "min_saiife", "guard", "approval", "pack"],
        "keys",
    )?;
    match top.get("version") {
        Some(Value::Number(n)) if n.as_u64() == Some(1) => {}
        _ => return err("version"),
    }
    let min_saiife = match top.get("min_saiife").and_then(Value::as_str) {
        Some(m) if parse_min(m).is_some() => m.to_string(),
        _ => return err("min_saiife"),
    };
    let empty = Value::Object(Map::new());
    let guard = object(
        top.get("guard").unwrap_or(&empty),
        &["packs", "ask"],
        "guard",
    )?;
    let packs = id_set(guard.get("packs"), "guard.packs", builtin_ok)?;
    let ask = id_set(guard.get("ask"), "guard.ask", ask_ok)?;

    let approval = object(
        top.get("approval").unwrap_or(&empty),
        &["timeout", "grant_ttl", "same_user"],
        "approval",
    )?;
    let timeout = approval
        .get("timeout")
        .map(|v| seconds(v, "approval.timeout"))
        .transpose()?;
    let grant_ttl = approval
        .get("grant_ttl")
        .map(|v| seconds(v, "approval.grant_ttl"))
        .transpose()?;
    let same_user = match approval.get("same_user") {
        None => None,
        Some(Value::String(s)) if s == "deny" => Some(SameUser::Deny),
        Some(Value::String(s)) if s == "reauth" => Some(SameUser::Reauth),
        Some(_) => return err("approval.same_user"),
    };

    let mut listed: Vec<(String, String)> = Vec::new();
    match top.get("pack") {
        None => {}
        Some(Value::Array(items)) if items.len() <= MAX_PACKS => {
            for p in items {
                let m = match p {
                    Value::Object(m) if m.len() == 2 => m,
                    _ => return err("pack"),
                };
                let (Some(id), Some(text)) = (m.get("id"), m.get("text")) else {
                    return err("pack");
                };
                let Some(id) = id.as_str().filter(|s| valid_acct_pack_id(s)) else {
                    return err("pack.id");
                };
                let Some(text) = text.as_str().filter(|t| t.len() <= MAX_TEXT_BYTES) else {
                    return err("pack.text");
                };
                listed.push((id.to_string(), text.to_string()));
            }
        }
        Some(_) => return err("pack"),
    }
    // Duplicates after the loop, like the hub: a bad text of a later pack wins.
    let acct_packs: BTreeMap<String, String> = listed.iter().cloned().collect();
    if acct_packs.len() != listed.len() {
        return err("pack.id");
    }
    let b = Bundle {
        min_saiife,
        packs,
        ask,
        timeout,
        grant_ttl,
        same_user,
        acct_packs,
    };
    if canonical_bytes(&b).len() > MAX_BUNDLE_BYTES {
        return err("too_large");
    }
    Ok(b)
}

/// The canonical bytes of `b`.
pub fn canonical_bytes(b: &Bundle) -> Vec<u8> {
    let mut approval = Map::new();
    if let Some(t) = b.timeout {
        approval.insert("timeout".into(), json!(t));
    }
    if let Some(t) = b.grant_ttl {
        approval.insert("grant_ttl".into(), json!(t));
    }
    if let Some(s) = b.same_user {
        let s = match s {
            SameUser::Deny => "deny",
            SameUser::Reauth => "reauth",
        };
        approval.insert("same_user".into(), json!(s));
    }
    let pack: Vec<Value> = b
        .acct_packs
        .iter()
        .map(|(id, text)| json!({"id": id, "text": text}))
        .collect();
    let v = json!({
        "approval": approval,
        "guard": {"ask": b.ask, "packs": b.packs},
        "min_saiife": &b.min_saiife,
        "pack": pack,
        "version": 1,
    });
    canonical_json(&v).into_bytes()
}

/// Strict parse: valid, and byte-identical to its own canonical form.
pub fn parse_canonical(bytes: &[u8]) -> Result<Bundle, BundleError> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return err("too_large");
    }
    let v: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(_) => return err("not_canonical"),
    };
    let b = parse_bundle_value(&v)?;
    if canonical_bytes(&b) != bytes {
        return err("not_canonical");
    }
    Ok(b)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `"sha256:" + hex(sha256(bytes))`.
pub fn bundle_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

/// True when `b.min_saiife` is newer than `version` (AR-10). An unparsable
/// `version` counts as too old to be sure: fail closed.
pub fn too_new(b: &Bundle, version: &str) -> bool {
    let mut it = version.split(|c: char| !c.is_ascii_digit());
    let mut part = || it.next().and_then(|p| p.parse::<u32>().ok());
    match (part(), part(), part()) {
        (Some(a), Some(m), Some(p)) => {
            let (ba, bm, bp) = parse_min(&b.min_saiife).unwrap_or((u16::MAX, 0, 0));
            (u32::from(ba), u32::from(bm), u32::from(bp)) > (a, m, p)
        }
        _ => parse_min(&b.min_saiife) != Some((0, 0, 0)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ItemKind {
    PackOn,
    PackOff,
    AcctAdd,
    AcctRemove,
    AcctChange,
    AskAdd,
    AskRemove,
    Timeout,
    GrantTtl,
    SameUser,
}

impl ItemKind {
    /// Every kind, in order.
    pub const ALL: [ItemKind; 10] = [
        ItemKind::PackOn,
        ItemKind::PackOff,
        ItemKind::AcctAdd,
        ItemKind::AcctRemove,
        ItemKind::AcctChange,
        ItemKind::AskAdd,
        ItemKind::AskRemove,
        ItemKind::Timeout,
        ItemKind::GrantTtl,
        ItemKind::SameUser,
    ];

    /// The kind's name, as [`Item::hash`] uses it.
    pub fn name(self) -> &'static str {
        match self {
            ItemKind::PackOn => "pack_on",
            ItemKind::PackOff => "pack_off",
            ItemKind::AcctAdd => "acct_add",
            ItemKind::AcctRemove => "acct_remove",
            ItemKind::AcctChange => "acct_change",
            ItemKind::AskAdd => "ask_add",
            ItemKind::AskRemove => "ask_remove",
            ItemKind::Timeout => "timeout",
            ItemKind::GrantTtl => "grant_ttl",
            ItemKind::SameUser => "same_user",
        }
    }

    /// The kind named `name` ([`ItemKind::name`]).
    pub fn from_name(name: &str) -> Option<ItemKind> {
        ItemKind::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// One change between two bundles. `key` is the pack id, the ask entry, the
/// acct pack id, or the field name of an approval item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: ItemKind,
    pub key: String,
}

impl Item {
    /// Hex sha256 of `kind:key`.
    pub fn hash(&self) -> String {
        hex(&Sha256::digest(
            format!("{}:{}", self.kind.name(), self.key).as_bytes(),
        ))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub tighten: Vec<Item>,
    pub loosen: Vec<Item>,
}

fn eff_secs(local: Duration, account: Option<u64>) -> Duration {
    match account {
        Some(s) => local.min(Duration::from_secs(s)),
        None => local,
    }
}

fn eff_same_user(local: SameUser, account: Option<SameUser>) -> SameUser {
    if local == SameUser::Deny || account == Some(SameUser::Deny) {
        SameUser::Deny
    } else {
        SameUser::Reauth
    }
}

/// Item-wise on the merged effective layer (AR-5). `local` must be the config
/// WITHOUT the account layer merged: a merged config would already hold the
/// account's packs and shorter timeouts and hide the loosen items.
/// `default_on` is the set of
/// built-in default-on pack ids (plus `core.lock` when `local.locked`).
pub fn classify(
    local: &SystemConfig,
    default_on: &BTreeSet<String>,
    applied: &Bundle,
    target: &Bundle,
) -> Changes {
    let mut c = Changes::default();
    let mut push = |loosen: bool, kind: ItemKind, key: &str| {
        let item = Item {
            kind,
            key: key.to_string(),
        };
        if loosen {
            c.loosen.push(item);
        } else {
            c.tighten.push(item);
        }
    };
    for p in target.packs.difference(&applied.packs) {
        push(false, ItemKind::PackOn, p);
    }
    for p in applied.packs.difference(&target.packs) {
        let active = local.guard.packs.contains(p)
            || default_on.contains(p)
            || (local.locked && p == crate::effective::LOCK_PACK);
        if !active {
            push(true, ItemKind::PackOff, p);
        }
    }
    for (id, text) in &target.acct_packs {
        match applied.acct_packs.get(id) {
            None => push(false, ItemKind::AcctAdd, id),
            Some(old) if old != text => push(true, ItemKind::AcctChange, id),
            Some(_) => {}
        }
    }
    for id in applied.acct_packs.keys() {
        if !target.acct_packs.contains_key(id) {
            push(true, ItemKind::AcctRemove, id);
        }
    }
    for e in target.ask.difference(&applied.ask) {
        push(true, ItemKind::AskAdd, e);
    }
    for e in applied.ask.difference(&target.ask) {
        push(false, ItemKind::AskRemove, e);
    }
    for (kind, key, local_d, old, new) in [
        (
            ItemKind::Timeout,
            "timeout",
            local.approval.timeout,
            applied.timeout,
            target.timeout,
        ),
        (
            ItemKind::GrantTtl,
            "grant_ttl",
            local.approval.grant_ttl,
            applied.grant_ttl,
            target.grant_ttl,
        ),
    ] {
        let (before, after) = (eff_secs(local_d, old), eff_secs(local_d, new));
        if after < before {
            push(false, kind, key);
        } else if after > before {
            push(true, kind, key);
        }
    }
    let before = eff_same_user(local.approval.same_user, applied.same_user);
    let after = eff_same_user(local.approval.same_user, target.same_user);
    if before != after {
        push(after == SameUser::Reauth, ItemKind::SameUser, "same_user");
    }
    c
}

/// `target` with every item of `loosen` kept at its `applied` value.
pub fn partial(applied: &Bundle, target: &Bundle, loosen: &[Item]) -> Bundle {
    let mut out = target.clone();
    for it in loosen {
        let k = it.key.as_str();
        match it.kind {
            ItemKind::PackOff => {
                out.packs.insert(k.to_string());
            }
            ItemKind::AcctRemove | ItemKind::AcctChange => {
                if let Some(t) = applied.acct_packs.get(k) {
                    out.acct_packs.insert(k.to_string(), t.clone());
                }
            }
            ItemKind::AskAdd => {
                out.ask.remove(k);
            }
            ItemKind::Timeout => out.timeout = applied.timeout,
            ItemKind::GrantTtl => out.grant_ttl = applied.grant_ttl,
            ItemKind::SameUser => out.same_user = applied.same_user,
            ItemKind::PackOn | ItemKind::AcctAdd | ItemKind::AskRemove => {}
        }
    }
    out
}

/// What [`merge_account`] did besides changing the config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Merged {
    pub warnings: Vec<String>,
    /// The account-origin `ask` entries it added to `[guard] ask`.
    pub account_ask: Vec<String>,
}

/// Merges `b` into `local` (AR-4): packs union, approval values the stricter,
/// acct packs as user packs, ask entries only for an active pack.
/// `Err` only when an acct pack's header does not parse.
pub fn merge_account(local: &mut SystemConfig, b: &Bundle) -> Result<Merged, String> {
    // Parse every acct pack first: on Err `local` stays untouched.
    let mut files: Vec<UserPackFile> = Vec::new();
    for (id, text) in &b.acct_packs {
        let path = format!("account-rules/current.json#{id}");
        let sha = hex(&Sha256::digest(text.as_bytes()));
        let f = crate::userpacks::parse_header(
            Path::new(&path),
            text.clone(),
            sha,
            valid_acct_pack_id,
            "acct",
        )
        .map_err(|e| e.to_string())?;
        if f.id != *id {
            return Err(format!("{path}: pack id {:?} differs from {id:?}", f.id));
        }
        files.push(f);
    }
    let mut out = Merged::default();
    for p in &b.packs {
        if !local.guard.packs.contains(p) {
            local.guard.packs.push(p.clone());
        }
    }
    if let Some(t) = b.timeout {
        local.approval.timeout = local.approval.timeout.min(Duration::from_secs(t));
    }
    if let Some(t) = b.grant_ttl {
        local.approval.grant_ttl = local.approval.grant_ttl.min(Duration::from_secs(t));
    }
    if b.same_user == Some(SameUser::Deny) {
        local.approval.same_user = SameUser::Deny;
    }
    for f in &files {
        for r in &f.ask {
            let entry = format!("{}/{r}", f.id);
            if !local.guard.ask.contains(&entry) {
                local.guard.ask.push(entry);
            }
        }
    }
    local.user_packs.extend(files);
    for e in &b.ask {
        let pack = e.split_once('/').map_or("", |(p, _)| p);
        let active = local.guard.packs.iter().any(|p| p == pack) || b.acct_packs.contains_key(pack);
        if !active {
            out.warnings.push(format!(
                "account rules: ask entry {e} dropped, pack {pack} is not active"
            ));
        } else if !local.guard.ask.contains(e) {
            local.guard.ask.push(e.clone());
            out.account_ask.push(e.clone());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Contract §2.6, verbatim (also the hub's test_bundle.py EXAMPLE).
    const EXAMPLE: &str = concat!(
        r#"{"approval":{"grant_ttl":600,"same_user":"deny","timeout":900},"#,
        r#""guard":{"ask":["core.git/force-push"],"packs":["cloud.aws","core.git"]},"#,
        r#""min_saiife":"3.2.0","pack":[{"id":"acct.no-prod-db","text":"…user-pack TOML…"}],"#,
        r#""version":1}"#
    );

    fn example() -> Value {
        serde_json::from_str(EXAMPLE).unwrap()
    }

    fn canon(v: &Value) -> Result<Vec<u8>, BundleError> {
        parse_bundle_value(v).map(|b| canonical_bytes(&b))
    }

    fn local(toml: &str) -> SystemConfig {
        toml::from_str(&format!("version = 2\n{toml}")).unwrap()
    }

    fn set(path: &[&str], value: Value) -> Value {
        let mut v = example();
        let mut cur = &mut v;
        for k in &path[..path.len() - 1] {
            cur = &mut cur[*k];
        }
        cur[path[path.len() - 1]] = value;
        v
    }

    #[test]
    fn contract_example_is_canonical() {
        let shuffled = json!({
            "version": 1,
            "pack": [{"text": "…user-pack TOML…", "id": "acct.no-prod-db"}],
            "min_saiife": "3.2.0",
            "guard": {
                "packs": ["core.git", "cloud.aws", "core.git"],
                "ask": ["core.git/force-push", "core.git/force-push"],
            },
            "approval": {"timeout": 900, "same_user": "deny", "grant_ttl": 600},
        });
        assert_eq!(canon(&shuffled).unwrap(), EXAMPLE.as_bytes());
        assert_eq!(canon(&example()).unwrap(), EXAMPLE.as_bytes());
        let b = parse_canonical(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(b.min_saiife, "3.2.0");
        assert_eq!(canonical_bytes(&b), EXAMPLE.as_bytes());
    }

    #[test]
    fn canonical_fills_empty_parts_and_sorts_packs() {
        let v = json!({
            "version": 1, "min_saiife": "3.2.0",
            "guard": {"packs": [], "ask": []}, "approval": {},
            "pack": [{"id": "acct.b", "text": "b"}, {"id": "acct.a", "text": "ä"}],
        });
        let want = concat!(
            r#"{"approval":{},"guard":{"ask":[],"packs":[]},"min_saiife":"3.2.0","#,
            r#""pack":[{"id":"acct.a","text":"ä"},{"id":"acct.b","text":"b"}],"version":1}"#
        );
        assert_eq!(canon(&v).unwrap(), want.as_bytes());
        // Absent parts default the same way.
        let v = json!({"version": 1, "min_saiife": "3.2.0",
            "pack": [{"id": "acct.b", "text": "b"}, {"id": "acct.a", "text": "ä"}]});
        assert_eq!(canon(&v).unwrap(), want.as_bytes());
    }

    #[test]
    fn control_characters_escape_like_the_hub() {
        let v = json!({"version": 1, "min_saiife": "1.0.0",
            "pack": [{"id": "acct.a", "text": "a\"b\\c\n\t\u{1}\u{7f}"}]});
        let out = String::from_utf8(canon(&v).unwrap()).unwrap();
        assert!(out.contains(r#""text":"a\"b\\c\n\t\u0001"#), "{out}");
        assert!(out.contains('\u{7f}'));
    }

    #[test]
    fn refusals_name_the_field() {
        let many = |n: usize, f: &dyn Fn(usize) -> Value| Value::Array((0..n).map(f).collect());
        let packs33 = many(33, &|i| json!({"id": format!("acct.p{i}"), "text": ""}));
        let big = many(
            5,
            &|i| json!({"id": format!("acct.p{i}"), "text": "x".repeat(65536)}),
        );
        let cases: Vec<(&str, Value, &str)> = vec![
            ("version_2", set(&["version"], json!(2)), "version"),
            ("version_bool", set(&["version"], json!(true)), "version"),
            (
                "min_short",
                set(&["min_saiife"], json!("1.2")),
                "min_saiife",
            ),
            (
                "min_nl",
                set(&["min_saiife"], json!("3.2.0\n")),
                "min_saiife",
            ),
            (
                "min_5",
                set(&["min_saiife"], json!("12345.0.0")),
                "min_saiife",
            ),
            ("blind", set(&["blind"], json!({})), "keys"),
            ("guard_extra", set(&["guard", "extra"], json!([])), "guard"),
            (
                "approval_extra",
                set(&["approval", "extra"], json!(1)),
                "approval",
            ),
            (
                "same_user_allow",
                set(&["approval", "same_user"], json!("allow")),
                "approval.same_user",
            ),
            (
                "timeout_0",
                set(&["approval", "timeout"], json!(0)),
                "approval.timeout",
            ),
            (
                "timeout_86401",
                set(&["approval", "timeout"], json!(86401)),
                "approval.timeout",
            ),
            (
                "ttl_float",
                set(&["approval", "grant_ttl"], json!(600.0)),
                "approval.grant_ttl",
            ),
            (
                "ttl_neg",
                set(&["approval", "grant_ttl"], json!(-1)),
                "approval.grant_ttl",
            ),
            (
                "pack_upper",
                set(&["guard", "packs"], json!(["Core.git"])),
                "guard.packs",
            ),
            (
                "packs_user",
                set(&["guard", "packs"], json!(["user.x"])),
                "guard.packs",
            ),
            (
                "packs_acct",
                set(&["guard", "packs"], json!(["acct.x"])),
                "guard.packs",
            ),
            (
                "packs_65",
                set(
                    &["guard", "packs"],
                    many(65, &|i| json!(format!("core.p{i}"))),
                ),
                "guard.packs",
            ),
            (
                "ask_user",
                set(&["guard", "ask"], json!(["user.a/b"])),
                "guard.ask",
            ),
            (
                "ask_no_rule",
                set(&["guard", "ask"], json!(["core.git"])),
                "guard.ask",
            ),
            (
                "ask_upper",
                set(&["guard", "ask"], json!(["core.git/Force"])),
                "guard.ask",
            ),
            (
                "ask_65",
                set(
                    &["guard", "ask"],
                    many(65, &|i| json!(format!("core.git/r{i}"))),
                ),
                "guard.ask",
            ),
            (
                "pack_id_user",
                set(&["pack"], json!([{"id": "user.x", "text": ""}])),
                "pack.id",
            ),
            (
                "pack_id_dash",
                set(&["pack"], json!([{"id": "acct.-x", "text": ""}])),
                "pack.id",
            ),
            (
                "pack_extra",
                set(&["pack"], json!([{"id": "acct.x", "text": "", "on": true}])),
                "pack",
            ),
            (
                "pack_dup",
                set(
                    &["pack"],
                    json!([{"id": "acct.x", "text": "a"}, {"id": "acct.x", "text": "a"}]),
                ),
                "pack.id",
            ),
            ("packs_33", set(&["pack"], packs33), "pack"),
            (
                "text_long",
                set(
                    &["pack"],
                    json!([{"id": "acct.x", "text": "é".repeat(32769)}]),
                ),
                "pack.text",
            ),
            (
                "text_num",
                set(&["pack"], json!([{"id": "acct.x", "text": 1}])),
                "pack.text",
            ),
            ("too_large", set(&["pack"], big), "pack"),
            ("not_object", json!([]), "keys"),
        ];
        for (name, v, field) in cases {
            let e = parse_bundle_value(&v).expect_err(name);
            // `big` is 5 packs of 64 KiB: only the total is too large.
            let want = if name == "too_large" {
                "too_large"
            } else {
                field
            };
            assert_eq!(e.field, want, "{name}");
        }
    }

    #[test]
    fn limits_accept_the_edge() {
        let at = set(
            &["pack"],
            json!([{"id": "acct.x", "text": "é".repeat(32768)}]),
        );
        assert!(parse_bundle_value(&at).is_ok());
        // 64 entries after de-duplication.
        let mut packs: Vec<String> = (0..64).map(|i| format!("core.p{i}")).collect();
        packs.push("core.p0".into());
        let ask: Vec<String> = (0..60)
            .map(|i| format!("core.git/r{i}"))
            .chain((0..60).map(|i| format!("core.git/r{i}")))
            .collect();
        let v = set(&["guard"], json!({"packs": packs, "ask": ask}));
        let b = parse_bundle_value(&v).unwrap();
        assert_eq!((b.packs.len(), b.ask.len()), (64, 60));
        assert!(parse_bundle_value(&set(
            &["guard", "ask"],
            json!(["acct.no-prod-db/drop-table"])
        ))
        .is_ok());
        assert!(parse_bundle_value(&set(&["approval", "timeout"], json!(86400))).is_ok());
    }

    #[test]
    fn parse_canonical_refuses_non_canonical() {
        let spaced = serde_json::to_vec_pretty(&example()).unwrap();
        let ascii = EXAMPLE.replace('…', "\\u2026");
        let swapped = EXAMPLE.replace(r#""cloud.aws","core.git""#, r#""core.git","cloud.aws""#);
        let nl = format!("{EXAMPLE}\n");
        let dup = EXAMPLE.replace(r#""version":1}"#, r#""version":1,"version":1}"#);
        for raw in [
            spaced,
            ascii.into_bytes(),
            swapped.into_bytes(),
            nl.into_bytes(),
            dup.into_bytes(),
            b"not json".to_vec(),
        ] {
            let e = parse_canonical(&raw).unwrap_err();
            assert_eq!(
                e.field,
                "not_canonical",
                "{}",
                String::from_utf8_lossy(&raw)
            );
        }
        let e = parse_canonical(
            EXAMPLE
                .replace(r#""version":1"#, r#""version":2"#)
                .as_bytes(),
        )
        .unwrap_err();
        assert_eq!(e.field, "version");
        assert_eq!(
            parse_canonical(&vec![b' '; 262_145]).unwrap_err().field,
            "too_large"
        );
    }

    #[test]
    fn min_saiife_keeps_leading_zeros() {
        let raw = EXAMPLE.replace("\"3.2.0\"", "\"03.2.0\"");
        let b = parse_canonical(raw.as_bytes()).unwrap();
        assert_eq!(b.min_saiife, "03.2.0");
        assert_eq!(canonical_bytes(&b), raw.as_bytes());
        assert!(!too_new(&b, "3.2.0"));
        assert!(too_new(&b, "3.1.9"));
    }

    #[test]
    fn key_order_is_not_canonical() {
        let raw = r#"{"version":1,"approval":{},"guard":{"ask":[],"packs":[]},"min_saiife":"3.2.0","pack":[]}"#;
        assert_eq!(
            parse_canonical(raw.as_bytes()).unwrap_err().field,
            "not_canonical"
        );
    }

    #[test]
    fn duplicate_pack_ids_are_checked_after_each_text() {
        let v = set(
            &["pack"],
            json!([{"id": "acct.x", "text": "a"}, {"id": "acct.x", "text": 1}]),
        );
        assert_eq!(parse_bundle_value(&v).unwrap_err().field, "pack.text");
    }

    #[test]
    fn merge_error_leaves_local_untouched() {
        let mut l = local("");
        let before = l.clone();
        let mut b = base();
        b.packs = set_of(&["cloud.aws"]);
        b.timeout = Some(5);
        b.acct_packs
            .insert("acct.a".into(), "[pack]\nid = \"acct.a\"\n".into());
        b.acct_packs.insert("acct.b".into(), "bad [".into());
        assert!(merge_account(&mut l, &b).is_err());
        assert_eq!(l, before);
    }

    #[test]
    fn sha256_is_prefixed_hex() {
        assert_eq!(
            bundle_sha256(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn acct_pack_id_rule() {
        assert!(valid_acct_pack_id("acct.a"));
        assert!(valid_acct_pack_id("acct.no-prod-db"));
        assert!(valid_acct_pack_id(&format!("acct.{}", "a".repeat(48))));
        for bad in [
            "acct.",
            "acct.-x",
            "acct.A",
            "acct.a_b",
            "user.a",
            "acct.é",
            &format!("acct.{}", "a".repeat(49)),
        ] {
            assert!(!valid_acct_pack_id(bad), "{bad}");
        }
    }

    #[test]
    fn too_new_cases() {
        let mut b = Bundle::empty();
        assert!(!too_new(&b, "0.1.0"));
        b.min_saiife = "3.2.0".into();
        assert!(!too_new(&b, "3.2.0"));
        assert!(!too_new(&b, "3.10.0"));
        assert!(!too_new(&b, "4.0.0-beta.1"));
        assert!(too_new(&b, "3.1.9"));
        assert!(too_new(&b, "2.99.99"));
        assert!(!too_new(&b, "3.2.0-pre"));
        b.min_saiife = "3.10.0".into();
        assert!(too_new(&b, "3.9.9"));
        assert!(too_new(&b, "garbage"));
    }

    // --- classify ---

    fn set_of(xs: &[&str]) -> BTreeSet<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    fn base() -> Bundle {
        Bundle::empty()
    }

    fn cls(loc: &SystemConfig, applied: &Bundle, target: &Bundle) -> Changes {
        classify(
            loc,
            &set_of(&["core.git", "core.filesystem"]),
            applied,
            target,
        )
    }

    fn it(kind: ItemKind, key: &str) -> Item {
        Item {
            kind,
            key: key.into(),
        }
    }

    #[test]
    fn classify_packs() {
        let l = local("");
        let mut t = base();
        t.packs = set_of(&["cloud.aws"]);
        let c = cls(&l, &base(), &t);
        assert_eq!(
            c,
            Changes {
                tighten: vec![it(ItemKind::PackOn, "cloud.aws")],
                loosen: vec![]
            }
        );
        let c = cls(&l, &t, &base());
        assert_eq!(
            c,
            Changes {
                tighten: vec![],
                loosen: vec![it(ItemKind::PackOff, "cloud.aws")]
            }
        );
    }

    #[test]
    fn classify_pack_removal_active_anyway() {
        let mut a = base();
        a.packs = set_of(&["core.git", "db.postgres", "core.lock"]);
        // default-on: no item; in the local packs: no item; core.lock when locked: no item.
        let l = local("locked = true\n[guard]\npacks = [\"db.postgres\"]\n");
        let mut d = set_of(&["core.git", "core.filesystem"]);
        d.insert("core.lock".into());
        let c = classify(&l, &d, &a, &base());
        assert!(c.loosen.is_empty() && c.tighten.is_empty(), "{c:?}");
        // Without them being active it loosens.
        let c = classify(&local(""), &set_of(&[]), &a, &base());
        assert_eq!(c.loosen.len(), 3);
    }

    #[test]
    fn classify_acct_packs() {
        let l = local("");
        let mut a = base();
        a.acct_packs.insert("acct.x".into(), "one".into());
        let mut t = a.clone();
        t.acct_packs.insert("acct.y".into(), "new".into());
        assert_eq!(
            cls(&l, &a, &t),
            Changes {
                tighten: vec![it(ItemKind::AcctAdd, "acct.y")],
                loosen: vec![]
            }
        );
        let mut t = a.clone();
        t.acct_packs.insert("acct.x".into(), "two".into());
        assert_eq!(
            cls(&l, &a, &t),
            Changes {
                tighten: vec![],
                loosen: vec![it(ItemKind::AcctChange, "acct.x")]
            }
        );
        assert_eq!(
            cls(&l, &a, &base()),
            Changes {
                tighten: vec![],
                loosen: vec![it(ItemKind::AcctRemove, "acct.x")]
            }
        );
        assert_eq!(cls(&l, &a, &a), Changes::default());
    }

    #[test]
    fn classify_ask() {
        let l = local("");
        let mut t = base();
        t.ask = set_of(&["core.git/force-push"]);
        assert_eq!(
            cls(&l, &base(), &t),
            Changes {
                tighten: vec![],
                loosen: vec![it(ItemKind::AskAdd, "core.git/force-push")]
            }
        );
        assert_eq!(
            cls(&l, &t, &base()),
            Changes {
                tighten: vec![it(ItemKind::AskRemove, "core.git/force-push")],
                loosen: vec![]
            }
        );
    }

    #[test]
    fn classify_timeouts_use_the_effective_value() {
        let l = local(""); // timeout 1800, grant_ttl 900
        let mut a = base();
        a.timeout = Some(900);
        let mut t = base();
        t.timeout = Some(600);
        assert_eq!(
            cls(&l, &a, &t).tighten,
            vec![it(ItemKind::Timeout, "timeout")]
        );
        t.timeout = Some(901);
        assert_eq!(
            cls(&l, &a, &t).loosen,
            vec![it(ItemKind::Timeout, "timeout")]
        );
        t.timeout = None;
        assert_eq!(
            cls(&l, &a, &t).loosen,
            vec![it(ItemKind::Timeout, "timeout")]
        );
        // Longer than local: capped by local, no item.
        a.timeout = Some(2000);
        t.timeout = Some(5000);
        assert_eq!(cls(&l, &a, &t), Changes::default());
        a.timeout = None;
        assert_eq!(cls(&l, &a, &t), Changes::default());
        // grant_ttl alike.
        let mut a = base();
        a.grant_ttl = Some(600);
        let mut t = base();
        t.grant_ttl = Some(300);
        assert_eq!(
            cls(&l, &a, &t).tighten,
            vec![it(ItemKind::GrantTtl, "grant_ttl")]
        );
        assert_eq!(
            cls(&l, &t, &a).loosen,
            vec![it(ItemKind::GrantTtl, "grant_ttl")]
        );
    }

    #[test]
    fn classify_same_user() {
        let l = local("[approval]\nsame_user = \"reauth\"\n");
        let mut deny = base();
        deny.same_user = Some(SameUser::Deny);
        let mut reauth = base();
        reauth.same_user = Some(SameUser::Reauth);
        assert_eq!(
            cls(&l, &deny, &reauth).loosen,
            vec![it(ItemKind::SameUser, "same_user")]
        );
        assert_eq!(
            cls(&l, &reauth, &deny).tighten,
            vec![it(ItemKind::SameUser, "same_user")]
        );
        assert_eq!(
            cls(&l, &deny, &base()).loosen,
            vec![it(ItemKind::SameUser, "same_user")]
        );
        assert_eq!(cls(&l, &reauth, &base()), Changes::default());
        // Local deny: the account value never matters.
        assert_eq!(cls(&local(""), &deny, &reauth), Changes::default());
    }

    #[test]
    fn classify_empty_target_loosens_everything_applied() {
        let l = local("");
        let mut a = base();
        a.packs = set_of(&["db.postgres"]);
        a.acct_packs.insert("acct.x".into(), "t".into());
        a.timeout = Some(60);
        let c = cls(&l, &a, &base());
        assert_eq!(c.loosen.len(), 3, "{c:?}");
        assert!(c.tighten.is_empty());
    }

    #[test]
    fn item_hash_is_sha256_of_kind_and_key() {
        let h = it(ItemKind::PackOff, "cloud.aws").hash();
        assert_eq!(h, hex(&Sha256::digest(b"pack_off:cloud.aws")));
        assert_eq!(h.len(), 64);
        assert_ne!(h, it(ItemKind::PackOn, "cloud.aws").hash());
    }

    #[test]
    fn partial_keeps_loosen_items_at_the_applied_value() {
        let mut a = base();
        a.packs = set_of(&["db.postgres"]);
        a.acct_packs.insert("acct.x".into(), "old".into());
        a.acct_packs.insert("acct.gone".into(), "g".into());
        a.timeout = Some(600);
        a.same_user = Some(SameUser::Deny);
        let mut t = base();
        t.packs = set_of(&["cloud.aws"]);
        t.acct_packs.insert("acct.x".into(), "new".into());
        t.acct_packs.insert("acct.add".into(), "a".into());
        t.timeout = Some(1200);
        t.same_user = Some(SameUser::Reauth);
        t.ask = set_of(&["core.git/force-push"]);
        let l2 = local("[approval]\nsame_user = \"reauth\"\ntimeout = \"1h\"\n");
        let c = cls(&l2, &a, &t);
        assert_eq!(c.loosen.len(), 6, "{c:?}");
        let p = partial(&a, &t, &c.loosen);
        assert!(p.packs.contains("db.postgres") && p.packs.contains("cloud.aws"));
        assert_eq!(p.acct_packs["acct.x"], "old");
        assert!(p.acct_packs.contains_key("acct.gone") && p.acct_packs.contains_key("acct.add"));
        assert_eq!(p.timeout, Some(600));
        assert_eq!(p.same_user, Some(SameUser::Deny));
        assert!(p.ask.is_empty());
        // Nothing of the partial is looser than applied.
        assert!(cls(&l2, &a, &p).loosen.is_empty());
    }

    // --- merge ---

    const PACK: &str = "[pack]\nid = \"acct.no-prod-db\"\n\n[[deny]]\nid = \"drop-table\"\nask = true\n\n[[deny]]\nid = \"plain\"\n";

    #[test]
    fn merge_unions_and_tightens() {
        let mut l = local("[guard]\npacks = [\"db.postgres\"]\n");
        let mut b = base();
        b.packs = set_of(&["db.postgres", "cloud.aws"]);
        b.timeout = Some(60);
        b.grant_ttl = Some(99_999 % 86_400);
        b.same_user = Some(SameUser::Deny);
        let m = merge_account(&mut l, &b).unwrap();
        assert_eq!(l.guard.packs, vec!["db.postgres", "cloud.aws"]);
        assert_eq!(l.approval.timeout, Duration::from_secs(60));
        assert_eq!(l.approval.grant_ttl, Duration::from_secs(900));
        assert_eq!(l.approval.same_user, SameUser::Deny);
        assert_eq!(m, Merged::default());
        // A longer account value never loosens; reauth never loosens local deny.
        let mut l = local("");
        b.timeout = Some(86_400);
        b.same_user = Some(SameUser::Reauth);
        merge_account(&mut l, &b).unwrap();
        assert_eq!(l.approval.timeout, Duration::from_secs(1800));
        assert_eq!(l.approval.same_user, SameUser::Deny);
        let mut l = local("[approval]\nsame_user = \"reauth\"\n");
        b.same_user = Some(SameUser::Deny);
        merge_account(&mut l, &b).unwrap();
        assert_eq!(l.approval.same_user, SameUser::Deny);
    }

    #[test]
    fn merge_ask_needs_an_active_pack() {
        let mut l = local("[guard]\npacks = [\"db.postgres\"]\n");
        let mut b = base();
        b.packs = set_of(&["cloud.aws"]);
        b.ask = set_of(&["db.postgres/drop", "cloud.aws/x", "db.mysql/y"]);
        let m = merge_account(&mut l, &b).unwrap();
        assert_eq!(l.guard.ask, vec!["cloud.aws/x", "db.postgres/drop"]);
        assert_eq!(m.account_ask, vec!["cloud.aws/x", "db.postgres/drop"]);
        assert_eq!(m.warnings.len(), 1);
        assert!(m.warnings[0].contains("db.mysql/y"));
    }

    #[test]
    fn merge_ask_already_local_is_not_account_origin() {
        let mut l = local("[guard]\npacks = [\"db.postgres\"]\nask = [\"db.postgres/drop\"]\n");
        let mut b = base();
        b.ask = set_of(&["db.postgres/drop"]);
        let m = merge_account(&mut l, &b).unwrap();
        assert_eq!(l.guard.ask, vec!["db.postgres/drop"]);
        assert!(m.account_ask.is_empty());
    }

    #[test]
    fn merge_appends_acct_packs_with_their_ask_rules() {
        let mut l = local("");
        let mut b = base();
        b.acct_packs.insert("acct.no-prod-db".into(), PACK.into());
        b.ask = set_of(&["acct.no-prod-db/plain"]);
        let m = merge_account(&mut l, &b).unwrap();
        assert_eq!(l.user_packs.len(), 1);
        let u = &l.user_packs[0];
        assert_eq!(u.id, "acct.no-prod-db");
        assert_eq!(u.path, "account-rules/current.json#acct.no-prod-db");
        assert_eq!(u.sha256, hex(&Sha256::digest(PACK.as_bytes())));
        assert_eq!(u.rules, vec!["drop-table", "plain"]);
        assert_eq!(
            l.guard.ask,
            vec!["acct.no-prod-db/drop-table", "acct.no-prod-db/plain"]
        );
        assert_eq!(m.account_ask, vec!["acct.no-prod-db/plain"]);
    }

    #[test]
    fn merge_refuses_bad_acct_pack_headers() {
        for text in [
            "not toml [",
            "[pack]\nid = \"user.x\"\n",
            "[pack]\nid = \"acct.other\"\n",
            "[pack]\nversion = 1\n",
        ] {
            let mut l = local("");
            let mut b = base();
            b.acct_packs.insert("acct.no-prod-db".into(), text.into());
            assert!(merge_account(&mut l, &b).is_err(), "{text}");
        }
    }
}
