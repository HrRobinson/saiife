//! Account-rule link messages (contract 2026-12-09 section 2.2 to 2.5): the
//! texts the machine sends, the strict parser of what the hub answers, and
//! the bytes the machine key signs in a `rules_ack`.
//!
//! Anything the hub sends that does not have exactly the contract's key set
//! and types is dropped (`None`): the hub's own builders never produce it.

use serde_json::{json, Map, Value};

use crate::b64;
use crate::error::WireError;
use crate::events::{push_len8, RULES_REASONS};

/// The domain the machine key signs a `rules_ack` under.
pub const RULES_ACK_DOMAIN: &[u8] = b"saiife-rules-ack-v1\n";

/// The six hub `t` values of this family.
pub const RULES_TYPES: &[&str] = &[
    "rules",
    "rules_ack_ok",
    "rules_drafts",
    "rules_draft",
    "rules_submitted",
    "rules_refused",
];

/// `rules_refused.reason` (contract 2.5).
pub const REFUSAL_REASONS: &[&str] = &[
    "not_owner",
    "wrong_owner",
    "wrong_chain",
    "not_active",
    "ahead",
    "rate_limited",
    "bad_sig",
    "no_chain",
    "chain_exists",
    "no_draft",
    "stale",
    "bad_statement",
    "bundle_mismatch",
    "hash_mismatch",
    "too_large",
    "internal",
];

/// The `op` of a `rules_refused`.
pub const REFUSAL_OPS: &[&str] = &["want", "ack", "drafts", "draft", "submit"];

/// The hub's content refusals (`refused[i]`, `rules_submitted.refused`).
pub const CONTENT_REFUSALS: &[&str] = &["pro_required", "bundle_invalid"];

const MAX_SAFE: u64 = (1 << 53) - 1;
const MAX_PENDING: u64 = 10_000;
const MAX_STATEMENTS: usize = 64;
const MAX_DRAFTS: usize = 20;
const MAX_STATEMENT_BYTES: usize = 131_072;
const MAX_BUNDLE_BYTES: usize = 262_144;

fn bad(what: &str) -> WireError {
    WireError::Malformed(what.into())
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `sha256:` and 64 lowercase hex digits.
pub fn is_chain_id(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && is_lower_hex(h))
}

fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(n, p)| p.len() == *n && is_lower_hex(p))
}

fn is_personal_org(s: &str) -> bool {
    s.strip_prefix("acct_")
        .is_some_and(|h| h.len() == 32 && is_lower_hex(h))
}

/// Whether (outcome, pending, reason) is a combination the hub accepts.
fn ack_consistent(outcome: &str, pending: u32, reason: Option<&str>) -> bool {
    if u64::from(pending) > MAX_PENDING {
        return false;
    }
    match outcome {
        "applied" => pending == 0 && reason.is_none(),
        "partial" => pending >= 1 && reason.is_none(),
        "rejected" => pending == 0 && reason.is_some_and(|r| RULES_REASONS.contains(&r)),
        "too_old" => pending == 0 && reason == Some("min_saiife"),
        _ => false,
    }
}

/// What the machine key signs (domain [`RULES_ACK_DOMAIN`]): len8(nonce) ‖
/// machine_id (32 ASCII) ‖ len8(chain) ‖ u64be(seq) ‖ len8(outcome) ‖
/// u32be(pending_loosen) ‖ len8(reason, empty when none). An ack the hub would
/// refuse (inconsistent outcome, reason, pending) is not signed.
pub fn rules_ack_msg(
    nonce: &[u8],
    machine_id: &str,
    chain: &str,
    seq: u64,
    outcome: &str,
    pending: u32,
    reason: Option<&str>,
) -> Result<Vec<u8>, WireError> {
    if machine_id.len() != 32 || !is_lower_hex(machine_id) {
        return Err(bad("machine_id is 32 lowercase hex"));
    }
    if !is_chain_id(chain) {
        return Err(bad("chain is sha256:<64 hex>"));
    }
    if seq > MAX_SAFE {
        return Err(bad("seq is too large"));
    }
    if !ack_consistent(outcome, pending, reason) {
        return Err(bad("ack outcome, pending and reason disagree"));
    }
    let mut v = Vec::with_capacity(1 + nonce.len() + 32 + 72 + 8 + 12 + 4 + 16);
    push_len8(&mut v, nonce, "nonce")?;
    v.extend_from_slice(machine_id.as_bytes());
    push_len8(&mut v, chain.as_bytes(), "chain")?;
    v.extend_from_slice(&seq.to_be_bytes());
    push_len8(&mut v, outcome.as_bytes(), "outcome")?;
    v.extend_from_slice(&pending.to_be_bytes());
    push_len8(&mut v, reason.unwrap_or("").as_bytes(), "reason")?;
    Ok(v)
}

/// `{"t":"rules_want","chain":…,"have":…}`; `have` is set iff `chain` is.
pub fn want_text(chain: Option<&str>, have: Option<u64>) -> Result<String, WireError> {
    match (chain, have) {
        (None, None) => {}
        (Some(c), Some(h)) if is_chain_id(c) && h <= MAX_SAFE => {}
        _ => return Err(bad("rules_want: chain and have are both set or both null")),
    }
    // Keys in sorted order: the same text whether or not another crate
    // turns on serde_json's `preserve_order`.
    Ok(json!({"chain": chain, "have": have, "t": "rules_want"}).to_string())
}

/// `{"t":"rules_ack",…}` with `sig_b64u` the 64-byte signature.
pub fn ack_text(
    chain: &str,
    seq: u64,
    outcome: &str,
    pending: u32,
    reason: Option<&str>,
    sig_b64u: &str,
) -> Result<String, WireError> {
    if !is_chain_id(chain) || seq > MAX_SAFE || !ack_consistent(outcome, pending, reason) {
        return Err(bad("rules_ack is not one the hub accepts"));
    }
    b64::dec_n::<64>(sig_b64u)?;
    // Keys in sorted order (see [`want_text`]).
    Ok(json!({
        "chain": chain, "outcome": outcome, "pending_loosen": pending,
        "reason": reason, "seq": seq, "sig": sig_b64u, "t": "rules_ack",
    })
    .to_string())
}

/// `{"t":"rules_drafts"}`.
pub fn drafts_text() -> String {
    json!({"t": "rules_drafts"}).to_string()
}

/// `{"t":"rules_draft","id":…}`.
pub fn draft_text(id: &str) -> Result<String, WireError> {
    if !is_uuid(id) {
        return Err(bad("draft id is a lowercase uuid"));
    }
    Ok(json!({"id": id, "t": "rules_draft"}).to_string())
}

/// `{"t":"rules_submit",…}`: signed statement bytes, the bundle bytes when
/// the statement changes the rule set, the statement hash, the draft id.
pub fn submit_text(
    statement: &[u8],
    bundle: Option<&[u8]>,
    hash: &str,
    draft: Option<&str>,
) -> Result<String, WireError> {
    if statement.is_empty() || statement.len() > MAX_STATEMENT_BYTES {
        return Err(bad("statement size"));
    }
    if bundle.is_some_and(|b| b.len() > MAX_BUNDLE_BYTES) {
        return Err(bad("bundle size"));
    }
    if !is_chain_id(hash) || draft.is_some_and(|d| !is_uuid(d)) {
        return Err(bad("hash or draft id shape"));
    }
    // Keys in sorted order (see [`want_text`]).
    Ok(json!({
        "bundle": bundle.map(b64::enc), "draft": draft, "hash": hash,
        "statement": b64::enc(statement), "t": "rules_submit",
    })
    .to_string())
}

/// One open draft in a `rules_drafts` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftInfo {
    pub id: String,
    pub base_seq: u64,
    pub short_code: String,
    pub created_at: u64,
    pub size: u64,
}

/// A statement of a `rules` answer: signed bytes, its bundle, the hub's
/// content refusal.
pub type RulesItem = (Vec<u8>, Option<Vec<u8>>, Option<String>);

/// What the hub sends in this family, shape-checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubRules {
    Rules {
        org: String,
        chain: Option<String>,
        head: Option<u64>,
        items: Vec<RulesItem>,
    },
    AckOk {
        chain: String,
        seq: u64,
    },
    Drafts {
        chain: Option<String>,
        drafts: Vec<DraftInfo>,
    },
    Draft {
        id: String,
        base_seq: u64,
        short_code: String,
        bundle: Vec<u8>,
    },
    Submitted {
        chain: String,
        seq: u64,
        hash: String,
        refused: Option<String>,
    },
    Refused {
        op: String,
        reason: String,
        head: Option<u64>,
    },
}

fn keys(m: &Map<String, Value>, want: &[&str]) -> bool {
    m.len() == want.len() && want.iter().all(|k| m.contains_key(*k))
}

fn int(v: &Value, hi: u64) -> Option<u64> {
    v.as_u64().filter(|n| *n <= hi)
}

fn opt_int(v: &Value) -> Option<Option<u64>> {
    if v.is_null() {
        Some(None)
    } else {
        int(v, MAX_SAFE).map(Some)
    }
}

fn chain_of(v: &Value) -> Option<String> {
    v.as_str().filter(|s| is_chain_id(s)).map(str::to_string)
}

fn opt_chain(v: &Value) -> Option<Option<String>> {
    if v.is_null() {
        Some(None)
    } else {
        chain_of(v).map(Some)
    }
}

fn dec(v: &Value, max: usize) -> Option<Vec<u8>> {
    b64::dec(v.as_str()?).ok().filter(|b| b.len() <= max)
}

fn refusal(v: &Value) -> Option<Option<String>> {
    match v {
        Value::Null => Some(None),
        Value::String(s) if CONTENT_REFUSALS.contains(&s.as_str()) => Some(Some(s.clone())),
        _ => None,
    }
}

fn short_code(v: &Value) -> Option<String> {
    v.as_str()
        .filter(|s| s.len() == 6 && is_lower_hex(s))
        .map(str::to_string)
}

fn uuid_of(v: &Value) -> Option<String> {
    v.as_str().filter(|s| is_uuid(s)).map(str::to_string)
}

/// Parse a hub text of the `rules` family; `None` for any other text and for
/// every one that is not exactly a contract shape.
pub fn parse_hub_rules(text: &str) -> Option<HubRules> {
    let v: Value = serde_json::from_str(text).ok()?;
    let m = v.as_object()?;
    match m.get("t")?.as_str()? {
        "rules" => parse_rules(m),
        "rules_ack_ok" if keys(m, &["t", "chain", "seq"]) => Some(HubRules::AckOk {
            chain: chain_of(&m["chain"])?,
            seq: int(&m["seq"], MAX_SAFE)?,
        }),
        "rules_drafts" if keys(m, &["t", "chain", "drafts"]) => {
            let list = m["drafts"].as_array().filter(|a| a.len() <= MAX_DRAFTS)?;
            let drafts = list
                .iter()
                .map(parse_draft_info)
                .collect::<Option<Vec<_>>>()?;
            Some(HubRules::Drafts {
                chain: opt_chain(&m["chain"])?,
                drafts,
            })
        }
        "rules_draft" if keys(m, &["t", "id", "base_seq", "short_code", "bundle"]) => {
            Some(HubRules::Draft {
                id: uuid_of(&m["id"])?,
                base_seq: int(&m["base_seq"], MAX_SAFE)?,
                short_code: short_code(&m["short_code"])?,
                bundle: dec(&m["bundle"], MAX_BUNDLE_BYTES)?,
            })
        }
        "rules_submitted" if keys(m, &["t", "chain", "seq", "hash", "refused"]) => {
            Some(HubRules::Submitted {
                chain: chain_of(&m["chain"])?,
                seq: int(&m["seq"], MAX_SAFE)?,
                hash: chain_of(&m["hash"])?,
                refused: refusal(&m["refused"])?,
            })
        }
        "rules_refused" if keys(m, &["t", "op", "reason", "head"]) => {
            let op = m["op"].as_str().filter(|s| REFUSAL_OPS.contains(s))?;
            let reason = m["reason"]
                .as_str()
                .filter(|s| REFUSAL_REASONS.contains(s))?;
            Some(HubRules::Refused {
                op: op.to_string(),
                reason: reason.to_string(),
                head: opt_int(&m["head"])?,
            })
        }
        _ => None,
    }
}

fn parse_draft_info(v: &Value) -> Option<DraftInfo> {
    let m = v.as_object()?;
    if !keys(m, &["id", "base_seq", "short_code", "created_at", "size"]) {
        return None;
    }
    Some(DraftInfo {
        id: uuid_of(&m["id"])?,
        base_seq: int(&m["base_seq"], MAX_SAFE)?,
        short_code: short_code(&m["short_code"])?,
        created_at: int(&m["created_at"], MAX_SAFE)?,
        size: int(&m["size"], MAX_SAFE)?,
    })
}

fn parse_rules(m: &Map<String, Value>) -> Option<HubRules> {
    if !keys(
        m,
        &[
            "t",
            "org",
            "chain",
            "head",
            "statements",
            "bundles",
            "refused",
        ],
    ) {
        return None;
    }
    let org = m["org"]
        .as_str()
        .filter(|s| is_personal_org(s))?
        .to_string();
    let chain = opt_chain(&m["chain"])?;
    let head = opt_int(&m["head"])?;
    if chain.is_some() != head.is_some() {
        return None;
    }
    let st = m["statements"].as_array()?;
    let bu = m["bundles"].as_array()?;
    let re = m["refused"].as_array()?;
    if st.len() > MAX_STATEMENTS || st.len() != bu.len() || st.len() != re.len() {
        return None;
    }
    if chain.is_none() && !st.is_empty() {
        return None;
    }
    let mut items = Vec::with_capacity(st.len());
    for i in 0..st.len() {
        let s = dec(&st[i], MAX_STATEMENT_BYTES)?;
        let b = if bu[i].is_null() {
            None
        } else {
            Some(dec(&bu[i], MAX_BUNDLE_BYTES)?)
        };
        items.push((s, b, refusal(&re[i])?));
    }
    Some(HubRules::Rules {
        org,
        chain,
        head,
        items,
    })
}
