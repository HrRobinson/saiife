//! The action record and its challenge (plan 26, task 2).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ring::digest;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The domain tag of the challenge preimage (15 bytes).
const DOMAIN: &[u8] = b"saiife-touch-v1";

/// What a touch is for. Serialised as its `name()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TouchClass {
    Land,
    PushProtected,
    Deploy,
    SecretSensitive,
    EgressExternal,
    Enrol,
    Remove,
    Test,
    /// A Workspace steer window (plan 31).
    Steer,
    /// Data Shield (plan 43, spec §2.1.4): release judgment-mode fiction
    /// derived from `sensitive` columns, or an answer the k-guard cannot
    /// bring to k by generalizing (later stages).
    BlindRelease,
    /// Data Shield: a real `identifier`, `quasi` or `sensitive` value
    /// would leave (G1).
    BlindReveal,
    /// Data Shield: rotate or delete a dataset key.
    BlindKeys,
    /// Data Shield: make a column class less strict.
    BlindLoosen,
    /// Data Shield: approve a method for reuse (also needs the approver
    /// role).
    BlindApprove,
    /// Data Shield: send a proper name the dataset does not know in the
    /// stripped question (§2.1.7).
    BlindName,
    /// Data Shield (plan 49 R49-6, D2): show one hidden identifier value
    /// of the asker's own answer, locally; nothing leaves.
    BlindShow,
    /// A plain `ask` connector request (its service marks no class),
    /// approved from the phone app or the browser Workspace (owner
    /// decision 2026-12-04). Only the remote paths use it: a local
    /// `saiife approvals approve` of the same request needs no touch.
    Ask,
    /// Account rules (R3): accept the pending loosening items of an account
    /// rule set on this machine. Local only; never signable by the app.
    RulesLoosen,
}

impl TouchClass {
    pub fn name(self) -> &'static str {
        match self {
            Self::Land => "land",
            Self::PushProtected => "push_protected",
            Self::Deploy => "deploy",
            Self::SecretSensitive => "secret:sensitive",
            Self::EgressExternal => "egress:external",
            Self::Enrol => "touch_enrol",
            Self::Remove => "touch_remove",
            Self::Test => "touch_test",
            Self::Steer => "steer",
            Self::BlindRelease => "blind:release",
            Self::BlindReveal => "blind:reveal",
            Self::BlindKeys => "blind:keys",
            Self::BlindLoosen => "blind:loosen",
            Self::BlindApprove => "blind:approve",
            Self::BlindName => "blind:name",
            Self::BlindShow => "blind:show",
            Self::Ask => "ask",
            Self::RulesLoosen => "rules_loosen",
        }
    }

    pub fn from_name(s: &str) -> Option<TouchClass> {
        Some(match s {
            "land" => Self::Land,
            "push_protected" => Self::PushProtected,
            "deploy" => Self::Deploy,
            "secret:sensitive" => Self::SecretSensitive,
            "egress:external" => Self::EgressExternal,
            "touch_enrol" => Self::Enrol,
            "touch_remove" => Self::Remove,
            "touch_test" => Self::Test,
            "steer" => Self::Steer,
            "blind:release" => Self::BlindRelease,
            "blind:reveal" => Self::BlindReveal,
            "blind:keys" => Self::BlindKeys,
            "blind:loosen" => Self::BlindLoosen,
            "blind:approve" => Self::BlindApprove,
            "blind:name" => Self::BlindName,
            "blind:show" => Self::BlindShow,
            "ask" => Self::Ask,
            "rules_loosen" => Self::RulesLoosen,
            _ => return None,
        })
    }

    /// Whether the class demands user verification (D4).
    pub fn needs_uv(self) -> bool {
        !matches!(self, Self::PushProtected | Self::EgressExternal)
    }

    /// The class that can only get stronger (D8): the one needing UV if
    /// exactly one does, else `a`, else `b`.
    pub fn stronger(a: Option<TouchClass>, b: Option<TouchClass>) -> Option<TouchClass> {
        match (a, b) {
            (Some(x), Some(y)) => Some(if !x.needs_uv() && y.needs_uv() { y } else { x }),
            (x, None) => x,
            (None, y) => y,
        }
    }
}

impl Serialize for TouchClass {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for TouchClass {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        TouchClass::from_name(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown touch class {s:?}")))
    }
}

/// The action a touch approves.
///
/// `fields` carry the policy-relevant detail. Box plans use `repo`,
/// `base_commit`, `target_ref`, `diff_sha256` and `remote` (reserved names).
/// [`SHOWN`] (`shown`) is reserved too: `all` says the summary and the
/// fields show every signed byte uncut, and only then may the app sign it;
/// `part` (a cut summary or body) or no `shown` at all is not app-signable.
/// `expires_at` is in Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRecord {
    pub instance_id: [u8; 16],
    pub request_id: u64,
    pub class: TouchClass,
    pub summary: String,
    pub fields: BTreeMap<String, String>,
    pub nonce: [u8; 32],
    pub expires_at: u64,
}

/// The reserved field that says whether the fields show the whole action:
/// only [`SHOWN_ALL`] makes the action app-signable (an allowlist).
pub const SHOWN: &str = "shown";
/// [`SHOWN`]'s value when the fields show the whole action.
pub const SHOWN_ALL: &str = "all";
/// [`SHOWN`]'s value when they show only part of it (fail closed).
pub const SHOWN_PART: &str = "part";

#[derive(Serialize)]
struct Canon<'a> {
    class: &'a str,
    fields: &'a BTreeMap<String, String>,
    summary: &'a str,
}

impl ActionRecord {
    /// Compact JSON, keys sorted (D2).
    pub fn canonical_action(&self) -> String {
        let c = Canon {
            class: self.class.name(),
            fields: &self.fields,
            summary: &self.summary,
        };
        serde_json::to_string(&c).expect("a string-keyed map of strings always serialises")
    }

    pub fn action_digest(&self) -> [u8; 32] {
        sha256(self.canonical_action().as_bytes())
    }

    /// `tag || instance_id || request_id || nonce || expires_at || action_digest`
    /// (111 bytes; every field has a fixed length).
    pub fn preimage(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(111);
        v.extend_from_slice(DOMAIN);
        v.extend_from_slice(&self.instance_id);
        v.extend_from_slice(&self.request_id.to_be_bytes());
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(&self.expires_at.to_be_bytes());
        v.extend_from_slice(&self.action_digest());
        v
    }
}

/// The preimage of a touch as the app receives it: every field of the
/// challenge, so the phone can rebuild the challenge and show the action.
/// `request_id` is a decimal string, `instance_id` and `nonce` are lowercase hex.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedAction {
    pub instance_id: String,
    pub request_id: String,
    pub nonce: String,
    pub expires_at: u64,
    pub canonical: String,
}

impl ActionRecord {
    /// The record as the app gets it (see [`SignedAction`]).
    pub fn signed_action(&self) -> SignedAction {
        SignedAction {
            instance_id: hex(&self.instance_id),
            request_id: self.request_id.to_string(),
            nonce: hex(&self.nonce),
            expires_at: self.expires_at,
            canonical: self.canonical_action(),
        }
    }

    /// Whether the app may show and sign this action (an allowlist, M4): the
    /// [`SHOWN`] field says [`SHOWN_ALL`] (the builder sets it only when every
    /// signed byte is shown uncut), the class is a showable name, the summary
    /// a showable text, and every field a showable field (L19: ASCII unless
    /// its key is free text). A record without `shown` is not signable.
    pub fn signable(&self) -> bool {
        use crate::showable::{showable_field, showable_name, showable_text};
        self.fields.get(SHOWN).map(String::as_str) == Some(SHOWN_ALL)
            && showable_name(self.class.name())
            && showable_text(&self.summary)
            && self.fields.iter().all(|(k, v)| showable_field(k, v))
    }
}

/// The action-bound challenge: SHA-256 of the preimage.
pub fn challenge(a: &ActionRecord) -> [u8; 32] {
    sha256(&a.preimage())
}

/// The six-digit code shown on both screens (D9).
pub fn short_code(c: &[u8; 32]) -> String {
    format!(
        "{:06}",
        u32::from_be_bytes([0, c[0], c[1], c[2]]) % 1_000_000
    )
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub(crate) fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ActionRecord {
        let mut fields = BTreeMap::new();
        fields.insert("service".to_string(), "erp".to_string());
        fields.insert("body_sha256".to_string(), "0".repeat(64));
        fields.insert("operation".to_string(), "payments.create".to_string());
        ActionRecord {
            instance_id: [0x11; 16],
            request_id: 42,
            class: TouchClass::Deploy,
            summary: "#42 erp payments.create".to_string(),
            fields,
            nonce: [0x22; 32],
            expires_at: 1_800_000_000,
        }
    }

    const ALL: [TouchClass; 17] = [
        TouchClass::Land,
        TouchClass::PushProtected,
        TouchClass::Deploy,
        TouchClass::SecretSensitive,
        TouchClass::EgressExternal,
        TouchClass::Enrol,
        TouchClass::Remove,
        TouchClass::Test,
        TouchClass::BlindRelease,
        TouchClass::BlindReveal,
        TouchClass::BlindKeys,
        TouchClass::BlindLoosen,
        TouchClass::BlindApprove,
        TouchClass::BlindName,
        TouchClass::BlindShow,
        TouchClass::Ask,
        TouchClass::RulesLoosen,
    ];

    #[test]
    fn blind_show_needs_uv() {
        // D2: a reveal is user-verified, like every blind touch.
        assert!(TouchClass::BlindShow.needs_uv());
        assert_eq!(TouchClass::BlindShow.name(), "blind:show");
        assert_eq!(
            TouchClass::from_name("blind:show"),
            Some(TouchClass::BlindShow)
        );
    }

    #[test]
    fn signed_action_matches_challenge() {
        let a = fixture();
        let s = a.signed_action();
        assert_eq!(s.request_id, "42");
        assert_eq!(s.instance_id, "11".repeat(16));
        assert_eq!(s.nonce, "22".repeat(32));
        assert_eq!(s.canonical, a.canonical_action());
        let mut pre = Vec::new();
        pre.extend_from_slice(DOMAIN);
        pre.extend(crate::codec::unhex_vec(&s.instance_id).unwrap());
        pre.extend(s.request_id.parse::<u64>().unwrap().to_be_bytes());
        pre.extend(crate::codec::unhex_vec(&s.nonce).unwrap());
        pre.extend(s.expires_at.to_be_bytes());
        pre.extend(sha256(s.canonical.as_bytes()));
        assert_eq!(sha256(&pre), challenge(&a));
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.starts_with("{\"instance_id\":"));
        assert!(j.contains("\"request_id\":\"42\""));
        assert_eq!(serde_json::from_str::<SignedAction>(&j).unwrap(), s);
        assert!(serde_json::from_str::<SignedAction>(&j.replace('}', ",\"x\":1}")).is_err());
    }

    fn shown_all() -> ActionRecord {
        let mut a = fixture();
        a.fields.insert(SHOWN.into(), SHOWN_ALL.into());
        a
    }

    /// M4: `shown = all` is an allowlist. A record without it (or with any
    /// other value) is not app-signable.
    #[test]
    fn signable_needs_shown_all() {
        assert!(!fixture().signable(), "no shown field");
        assert!(shown_all().signable());
        for v in ["part", "", "ALL", "all "] {
            let mut a = fixture();
            a.fields.insert(SHOWN.into(), v.into());
            assert!(!a.signable(), "{v:?}");
        }
    }

    /// L19: values outside the wide keys are ASCII.
    #[test]
    fn signable_ascii_outside_wide_fields() {
        let mut a = shown_all();
        a.fields.insert("service".into(), "erp\u{0131}".into());
        assert!(!a.signable());
        let mut a = shown_all();
        a.fields.insert("param.memo".into(), "caf\u{e9}".into());
        assert!(a.signable());
        let mut a = shown_all();
        a.summary = "#42 caf\u{e9}".into();
        assert!(a.signable());
    }

    #[test]
    fn signable_rejects_bad_field() {
        assert!(shown_all().signable());
        let mut a = shown_all();
        a.summary = "a\u{202E}b".into();
        assert!(!a.signable());
        let mut a = shown_all();
        a.fields.insert("service".into(), "e\u{0301}".into());
        assert!(!a.signable());
        let mut a = shown_all();
        a.fields.insert("Bad".into(), "x".into());
        assert!(!a.signable());
        let mut a = shown_all();
        a.class = TouchClass::Land;
        assert!(a.signable());
        // `shown = part`: the fields show only part of the action.
        let mut a = shown_all();
        a.fields.insert(SHOWN.into(), SHOWN_PART.into());
        assert!(!a.signable());
        a.fields.insert(SHOWN.into(), SHOWN_ALL.into());
        assert!(a.signable());
    }

    #[test]
    fn canonical_action_is_pinned() {
        let want = format!(
            "{{\"class\":\"deploy\",\"fields\":{{\"body_sha256\":\"{}\",\"operation\":\"payments.create\",\"service\":\"erp\"}},\"summary\":\"#42 erp payments.create\"}}",
            "0".repeat(64)
        );
        assert_eq!(fixture().canonical_action(), want);
    }

    #[test]
    fn challenge_vector() {
        let a = fixture();
        assert_eq!(
            hex(&a.action_digest()),
            "88ecaf20f077c770f26a6f953e63558f39df0306fb088ead47646deda999d1b7"
        );
        assert_eq!(a.preimage().len(), 111);
        let c = challenge(&a);
        assert_eq!(
            hex(&c),
            "9759e53f34fc0f4308fe8e0d10a32b4bd0e0d85365c969948afca55866496db6"
        );
        assert_eq!(short_code(&c), "918949");
    }

    #[test]
    fn every_field_changes_the_challenge() {
        let base = challenge(&fixture());
        let mut muts: Vec<ActionRecord> = Vec::new();
        let mut a = fixture();
        a.instance_id[0] ^= 1;
        muts.push(a);
        let mut a = fixture();
        a.request_id += 1;
        muts.push(a);
        let mut a = fixture();
        a.class = TouchClass::Land;
        muts.push(a);
        let mut a = fixture();
        a.summary.push('x');
        muts.push(a);
        let mut a = fixture();
        a.fields.insert("service".into(), "erp2".into());
        muts.push(a);
        let mut a = fixture();
        let v = a.fields.remove("service").unwrap();
        a.fields.insert("service2".into(), v);
        muts.push(a);
        let mut a = fixture();
        a.nonce[31] ^= 1;
        muts.push(a);
        let mut a = fixture();
        a.expires_at += 1;
        muts.push(a);
        for m in muts {
            assert_ne!(challenge(&m), base);
        }
    }

    #[test]
    fn class_names_round_trip() {
        for c in ALL {
            assert_eq!(TouchClass::from_name(c.name()), Some(c));
            let j = serde_json::to_string(&c).unwrap();
            assert_eq!(j, format!("\"{}\"", c.name()));
            assert_eq!(serde_json::from_str::<TouchClass>(&j).unwrap(), c);
        }
        assert_eq!(TouchClass::from_name("Deploy"), None);
        assert!(serde_json::from_str::<TouchClass>("\"bogus\"").is_err());
    }

    /// Every class name is a showable name, so the app can sign any class's
    /// action (CLI-T7). The match is exhaustive: a new class breaks the
    /// build here until it is listed.
    #[test]
    fn every_class_name_is_showable() {
        use TouchClass as C;
        let every = ALL.iter().copied().chain([C::Steer]);
        let mut seen = std::collections::BTreeSet::new();
        for c in every {
            let i = match c {
                C::Land => 0,
                C::PushProtected => 1,
                C::Deploy => 2,
                C::SecretSensitive => 3,
                C::EgressExternal => 4,
                C::Enrol => 5,
                C::Remove => 6,
                C::Test => 7,
                C::Steer => 8,
                C::BlindRelease => 9,
                C::BlindReveal => 10,
                C::BlindKeys => 11,
                C::BlindLoosen => 12,
                C::BlindApprove => 13,
                C::BlindName => 14,
                C::BlindShow => 15,
                C::Ask => 16,
                C::RulesLoosen => 17,
            };
            seen.insert(i);
            assert!(crate::showable::showable_name(c.name()), "{}", c.name());
        }
        assert_eq!(seen.len(), 18, "a class is missing from the list");
    }

    #[test]
    fn needs_uv_table() {
        let want = [
            true, false, true, true, false, true, true, true, true, true, true, true, true, true,
            true, true, true,
        ];
        assert_eq!(want.len(), ALL.len());
        for (c, w) in ALL.iter().zip(want) {
            assert_eq!(c.needs_uv(), w, "{}", c.name());
        }
    }

    #[test]
    fn blind_classes_need_uv() {
        for c in &ALL[8..14] {
            assert!(c.name().starts_with("blind:"));
            assert!(c.needs_uv(), "{}", c.name());
        }
    }

    #[test]
    fn steer_class_roundtrip() {
        let c = TouchClass::Steer;
        assert_eq!(c.name(), "steer");
        assert_eq!(TouchClass::from_name("steer"), Some(c));
        assert_eq!(serde_json::to_string(&c).unwrap(), "\"steer\"");
        assert_eq!(serde_json::from_str::<TouchClass>("\"steer\"").unwrap(), c);
        assert!(c.needs_uv());
    }

    /// A plain `ask` approved remotely (owner decision 2026-12-04): its
    /// own name, and it needs user verification like the stricter classes.
    #[test]
    fn ask_class_roundtrip_and_needs_uv() {
        let c = TouchClass::Ask;
        assert_eq!(c.name(), "ask");
        assert_eq!(TouchClass::from_name("ask"), Some(c));
        assert_eq!(serde_json::to_string(&c).unwrap(), "\"ask\"");
        assert_eq!(serde_json::from_str::<TouchClass>("\"ask\"").unwrap(), c);
        assert!(c.needs_uv());
        assert!(crate::showable::showable_name(c.name()));
        // It never weakens a class that needs no UV into none, and is never
        // weaker than another UV class.
        assert_eq!(
            TouchClass::stronger(Some(TouchClass::EgressExternal), Some(c)),
            Some(c)
        );
    }

    #[test]
    fn stronger_with_steer() {
        use TouchClass::*;
        assert_eq!(
            TouchClass::stronger(Some(EgressExternal), Some(Steer)),
            Some(Steer)
        );
        assert_eq!(
            TouchClass::stronger(Some(Steer), Some(PushProtected)),
            Some(Steer)
        );
        assert_eq!(TouchClass::stronger(None, Some(Steer)), Some(Steer));
    }

    #[test]
    fn stronger_prefers_uv() {
        use TouchClass::*;
        assert_eq!(
            TouchClass::stronger(Some(EgressExternal), Some(Deploy)),
            Some(Deploy)
        );
        assert_eq!(TouchClass::stronger(Some(Deploy), None), Some(Deploy));
        assert_eq!(
            TouchClass::stronger(None, Some(EgressExternal)),
            Some(EgressExternal)
        );
        assert_eq!(TouchClass::stronger(Some(Land), Some(Deploy)), Some(Land));
        assert_eq!(TouchClass::stronger(None, None), None);
    }

    #[test]
    fn non_ascii_summary_is_stable() {
        let mut a = fixture();
        a.summary = "#1 café".to_string();
        assert_eq!(a.action_digest(), a.clone().action_digest());
        assert!(a.canonical_action().contains("café"));
        assert!(!a.canonical_action().contains("\\u"));
    }
}
